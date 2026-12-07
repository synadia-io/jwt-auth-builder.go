package authb

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

func (o *OperatorData) String() string {
	d, _ := json.MarshalIndent(o.Claim, "", "  ")
	return string(d)
}

func (o *OperatorData) Name() string {
	return o.EntityName
}

func (o *OperatorData) Subject() string {
	return o.Claim.Subject
}

func (o *OperatorData) Algorithm() nkeys.Alg {
	if o.Key != nil {
		return o.Key.Algorithm()
	}
	if o.Claim != nil {
		return nkeys.Algorithm(o.Claim.Subject)
	}
	return nkeys.AlgUnknown
}

func (o *OperatorData) resolveKey(issuerID string) (string, bool) {
	if o == nil || issuerID == "" {
		return "", false
	}
	if o.Claim != nil {
		if pub, ok := o.Claim.ResolveKey(issuerID); ok {
			return pub, true
		}
	}
	if o.Key != nil && o.Key.Matches(issuerID) {
		return o.Key.Public, true
	}
	for _, sk := range o.OperatorSigningKeys {
		if sk.Matches(issuerID) {
			return sk.Public, true
		}
	}
	return "", false
}

func (o *OperatorData) Accounts() Accounts {
	return o
}

func (o *OperatorData) SigningKeys() Keys {
	return &operatorSigningKeys{data: o}
}

func (o *OperatorData) SetAccountServerURL(url string) error {
	o.Claim.AccountServerURL = url
	return o.update()
}

func (o *OperatorData) AccountServerURL() string {
	return o.Claim.AccountServerURL
}

func (o *OperatorData) SetOperatorServiceURL(url ...string) error {
	if len(url) == 1 && url[0] == "" {
		o.Claim.OperatorServiceURLs = nil
	} else {
		o.Claim.OperatorServiceURLs = url
	}

	return o.update()
}

func (o *OperatorData) SetExpiry(exp int64) error {
	o.Claim.Expires = exp
	return o.update()
}

func (o *OperatorData) Expiry() int64 {
	return o.Claim.Expires
}

func (o *OperatorData) OperatorServiceURLs() []string {
	return o.Claim.OperatorServiceURLs
}

func (o *OperatorData) SystemAccount() (Account, error) {
	id := o.Claim.SystemAccount
	if id == "" {
		return nil, nil
	}
	return o.Accounts().Get(id)
}

func (o *OperatorData) SetSystemAccount(account Account) error {
	if account == nil {
		o.Claim.SystemAccount = ""
	} else {
		o.Claim.SystemAccount = account.Subject()
	}
	return o.update()
}

func (o *OperatorData) Add(name string) (Account, error) {
	sk, err := newKeyWithAlg(o.SigningService, nkeys.PrefixByteAccount, o.Algorithm())
	if err != nil {
		return nil, err
	}
	ac := jwt.NewAccountClaims(sk.Public)
	ac.Name = name

	ad := &AccountData{
		BaseData: BaseData{Key: sk, EntityName: name},
		Claim:    ac,
		Operator: o,
	}
	ad.Operator.AddedKeys = append(ad.Operator.AddedKeys, sk)
	if err := ad.update(); err != nil {
		return nil, err
	}
	o.AccountDatas = append(o.AccountDatas, ad)
	return ad, nil
}

func (o *OperatorData) Delete(name string) error {
	cid := CanonicalKeyID(name)
	for idx, a := range o.AccountDatas {
		if a.EntityName == name || a.Subject() == cid {
			if a.Subject() == o.Claim.SystemAccount {
				return errors.New("cannot delete system account")
			}
			o.DeletedAccounts = append(o.DeletedAccounts, a)
			o.AccountDatas = append(o.AccountDatas[:idx], o.AccountDatas[idx+1:]...)
			return nil
		}
	}
	return nil
}

func (o *OperatorData) Get(name string) (Account, error) {
	cid := CanonicalKeyID(name)
	for _, a := range o.AccountDatas {
		if a.EntityName == name || a.Subject() == cid || (a.Claim != nil && a.Claim.HasAccountID(cid)) {
			return a, nil
		}
	}
	return nil, ErrNotFound
}

func (o *OperatorData) List() []Account {
	v := make([]Account, len(o.AccountDatas))
	for i, a := range o.AccountDatas {
		v[i] = a
	}
	return v
}

func (o *OperatorData) update() error {
	if o.BaseData.readOnly {
		return fmt.Errorf("account is read-only")
	}

	var err error
	var vr jwt.ValidationResults
	o.Claim.Validate(&vr)
	if vr.IsBlocking(true) {
		return vr.Errors()[0]
	}
	token, err := o.SigningService.Sign(o.Claim, o.Key)
	if err != nil {
		return err
	}
	claims, err := jwt.DecodeOperatorClaims(token)
	if err != nil {
		return err
	}
	o.Claim = claims
	o.Token = token
	o.Modified = true

	return nil
}

func (o *OperatorData) IssueClaim(claim jwt.Claims, key string) (string, error) {
	switch claim.(type) {
	case *jwt.UserClaims:
		return "", errors.New("operators cannot issue user claims")
	case *jwt.AuthorizationResponseClaims:
		return "", errors.New("operators cannot issue authorization response claims")
	case *jwt.AuthorizationRequestClaims:
		return "", errors.New("operators cannot issue authorization request claims")
	}

	var k *Key
	if key == "" || o.Key.Matches(key) {
		k = o.Key
	} else {
		for _, sk := range o.OperatorSigningKeys {
			if sk.Matches(key) {
				k = sk
				break
			}
		}
	}
	if k == nil {
		return "", fmt.Errorf("invalid signing key %w", ErrNotFound)
	}
	return o.SigningService.Sign(claim, k)
}

func (o *OperatorData) Reissue(opts ReissueOperatorOptions) error {
	if o.BaseData.readOnly {
		return fmt.Errorf("operator is read-only")
	}
	if o.Claim == nil || o.Key == nil {
		return errors.New("operator claim or key is missing")
	}

	extSigner := hasExternalSigner(o.SigningService)
	var newKey *Key
	if opts.NewKey != nil {
		if opts.NewKey.Pair == nil {
			return errors.New("new operator key must include a valid keypair")
		}
		normalized, err := KeyFromNkey(opts.NewKey.Pair, nkeys.PrefixByteOperator)
		if err != nil {
			return fmt.Errorf("new key is not a valid operator key: %w", err)
		}
		if len(normalized.Seed) == 0 && len(opts.NewKey.Seed) > 0 {
			normalized.Seed = opts.NewKey.Seed
		}
		if !extSigner && len(normalized.Seed) == 0 {
			return errors.New("new operator key must include a private seed")
		}
		newKey = normalized
	} else {
		alg := o.Algorithm()
		requireExact := false
		if opts.Algorithm != nil {
			alg = *opts.Algorithm
			requireExact = true
		}
		var err error
		newKey, err = newKeyWithAlgRequired(o.SigningService, nkeys.PrefixByteOperator, alg, requireExact)
		if err != nil {
			return err
		}
	}
	if newKey.ID == o.Claim.Subject {
		return errors.New("new operator key must differ from the current operator key")
	}
	if o.Claim.HasSigningKey(newKey.ID) {
		return fmt.Errorf("new operator key %q is already an operator signing key", newKey.ID)
	}
	if isOperatorIDInUse(o.SigningService, o, newKey.ID) {
		return fmt.Errorf("new operator key %q is already in use by another operator", newKey.ID)
	}

	oldKey := o.Key
	oldID := o.Claim.Subject
	oldFullPub := o.Claim.SubjectPublicKey()
	if oldFullPub == "" && oldKey != nil {
		oldFullPub = oldKey.Public
	}

	// Preflight check before mutating operator key/JWT:
	// 1. Classical operators cannot retain PQ signing keys.
	// 2. Rotating without ConvertToSigningKey must have an accountSigner capable of signing every affected account.
	if !newKey.Algorithm().IsPostQuantum() {
		if opts.ConvertToSigningKey && oldKey.Algorithm().IsPostQuantum() {
			return errors.New("classical operator cannot retain post-quantum signing key")
		}
		for _, sk := range o.Claim.SigningKeys {
			if nkeys.Algorithm(sk).IsPostQuantum() {
				return errors.New("classical operator cannot have post-quantum signing keys")
			}
		}
	}

	var accountSigner *Key
	if !opts.ConvertToSigningKey {
		hasPQAccount := false
		for _, a := range o.AccountDatas {
			if a.Claim != nil && a.Claim.Issuer == oldID && nkeys.Algorithm(a.Claim.Subject).IsPostQuantum() {
				hasPQAccount = true
				break
			}
		}
		if o.Claim.StrictSigningKeyUsage {
			if len(o.OperatorSigningKeys) == 0 {
				return errors.New("reissue of strict operator requires signing keys or ConvertToSigningKey")
			}
			for _, sk := range o.OperatorSigningKeys {
				if !hasPQAccount || sk.Algorithm().IsPostQuantum() {
					accountSigner = sk
					break
				}
			}
			if accountSigner == nil {
				return errors.New("reissue of strict operator with post-quantum accounts requires a post-quantum operator signing key")
			}
		} else {
			accountSigner = newKey
			if hasPQAccount && !accountSigner.Algorithm().IsPostQuantum() {
				return fmt.Errorf("cannot re-sign post-quantum accounts with classical operator key (%s)", accountSigner.Algorithm().String())
			}
		}
	}

	// Save prior state so any operator or account re-sign failure rolls back atomically.
	origClaim := *o.Claim
	origSKs := append(jwt.StringList(nil), o.Claim.SigningKeys...)
	origOpSKs := append([]*Key(nil), o.OperatorSigningKeys...)
	origToken := o.Token
	origModified := o.Modified

	type accSnapshot struct {
		acc      *AccountData
		claim    *jwt.AccountClaims
		token    string
		modified bool
	}
	var accSnapshots []accSnapshot

	rollback := func() {
		for _, s := range accSnapshots {
			s.acc.Claim = s.claim
			s.acc.Token = s.token
			s.acc.Modified = s.modified
		}
		o.Key = oldKey
		*o.Claim = origClaim
		o.Claim.SigningKeys = origSKs
		o.OperatorSigningKeys = origOpSKs
		o.Token = origToken
		o.Modified = origModified
	}

	if opts.ConvertToSigningKey && oldFullPub != "" {
		o.Claim.SigningKeys.Add(oldFullPub)
		o.OperatorSigningKeys = append(o.OperatorSigningKeys, oldKey)
	}
	o.Claim.Subject = newKey.ID
	o.Claim.Issuer = newKey.ID
	if newKey.Algorithm().IsPostQuantum() {
		o.Claim.PublicKey = newKey.Public
	} else {
		o.Claim.PublicKey = ""
	}
	o.Key = newKey

	if err := o.update(); err != nil {
		rollback()
		return err
	}

	if !opts.ConvertToSigningKey {
		for _, a := range o.AccountDatas {
			if a.Claim != nil && a.Claim.Issuer == oldID {
				accSnapshots = append(accSnapshots, accSnapshot{
					acc:      a,
					claim:    a.Claim,
					token:    a.Token,
					modified: a.Modified,
				})
				if err := a.issue(accountSigner); err != nil {
					rollback()
					return err
				}
			}
		}
	}

	o.AddedKeys = append(o.AddedKeys, newKey)
	o.ReplacedSubjects = append(o.ReplacedSubjects, oldID)
	if !opts.ConvertToSigningKey {
		o.DeletedKeys = append(o.DeletedKeys, oldID)
	}
	return nil
}

func (o *OperatorData) MemResolver() ([]byte, error) {
	builder := NewMemResolverConfigBuilder()
	if err := builder.Add([]byte(o.Token)); err != nil {
		return nil, err
	}
	sys, err := o.SystemAccount()
	if err != nil {
		return nil, err
	}
	if !isNil(sys) {
		if err := builder.SetSystemAccount(sys.Subject()); err != nil {
			return nil, err
		}
	}
	for _, a := range o.Accounts().List() {
		ad := a.(*AccountData)
		if err := builder.Add([]byte(ad.Token)); err != nil {
			return nil, err
		}
	}
	return builder.Generate()
}

func (o *OperatorData) Tags() Tags {
	return &OperatorTags{
		o: o,
	}
}

type OperatorTags struct {
	o *OperatorData
}

func (ot *OperatorTags) Add(tag ...string) error {
	if err := NotEmpty(tag...); err != nil {
		return err
	}
	ot.o.Claim.Tags.Add(tag...)
	return ot.o.update()
}

func (ot *OperatorTags) Remove(tag string) (bool, error) {
	ok := ot.o.Claim.Tags.Contains(tag)
	if ok {
		ot.o.Claim.Tags.Remove(tag)
		err := ot.o.update()
		return ok, err
	}
	return false, nil
}

func (ot *OperatorTags) Contains(tag string) bool {
	return ot.o.Claim.Tags.Contains(tag)
}

func (ot *OperatorTags) Set(tag ...string) error {
	if err := NotEmpty(tag...); err != nil {
		return err
	}
	ot.o.Claim.Tags = tag
	return ot.o.update()
}

func (ot *OperatorTags) All() ([]string, error) {
	return ot.o.Claim.Tags, nil
}

func NotEmpty(s ...string) error {
	if s == nil {
		return errors.New("string cannot be nil")
	}
	for _, t := range s {
		if len(strings.TrimSpace(t)) == 0 {
			return errors.New("string cannot be empty")
		}
	}
	return nil
}
