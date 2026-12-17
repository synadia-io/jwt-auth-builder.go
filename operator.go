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

func (o *OperatorData) StrictSigningKeyUsage() bool {
	if o.Claim == nil {
		return false
	}
	return o.Claim.StrictSigningKeyUsage
}

func (o *OperatorData) SetStrictSigningKeyUsage(tf bool) error {
	if o.BaseData.readOnly {
		return fmt.Errorf("operator is read-only")
	}
	if tf {
		if len(o.Claim.SigningKeys) == 0 {
			return errors.New("operator requires at least one signing key before enabling strict signing key usage")
		}
		for _, a := range o.AccountDatas {
			if a.Claim != nil && a.Claim.Issuer == o.Claim.Subject {
				return fmt.Errorf("account %q is signed by the operator root key and must be re-issued with an operator signing key first", a.Name())
			}
			if a.Claim != nil && len(a.UserDatas) > 0 {
				if len(a.Claim.SigningKeys) == 0 {
					return fmt.Errorf("account %q has users and requires at least one signing key before enabling operator strict signing key usage", a.Name())
				}
				pid := a.Claim.PrincipalID()
				for _, u := range a.UserDatas {
					if u.Claim != nil && (u.Claim.Issuer == pid || !a.Claim.SigningKeys.Contains(u.Claim.Issuer)) {
						return fmt.Errorf("user %q in account %q is signed by the account principal key and must be re-issued with a signing key first", u.Name(), a.Name())
					}
				}
			}
		}
	}
	orig := o.Claim.StrictSigningKeyUsage
	o.Claim.StrictSigningKeyUsage = tf
	if err := o.update(); err != nil {
		o.Claim.StrictSigningKeyUsage = orig
		return err
	}
	return nil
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

// reissueAccountsIssuedBy re-issues with k every account that oldID issued. It
// adds an undo func to undo for each account it changes.
func (o *OperatorData) reissueAccountsIssuedBy(oldID string, k *Key, undo *[]func()) error {
	for _, a := range o.AccountDatas {
		if a.Claim != nil && a.Claim.Issuer == oldID {
			*undo = append(*undo, a.snapshot())
			if err := a.issue(k); err != nil {
				return err
			}
		}
	}
	return nil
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

func (o *OperatorData) Add(name string, opts ...AccountOptions) (Account, error) {
	opt, err := oneOpt("AccountOptions", opts)
	if err != nil {
		return nil, err
	}
	if opt.Algorithm != nil && (o.Claim == nil || !o.Claim.StrictSigningKeyUsage) {
		// the operator identity key signs the account
		if err := checkAlgBinding(*opt.Algorithm, o.Algorithm(), "account"); err != nil {
			return nil, err
		}
	}
	strict := o.Claim != nil && o.Claim.StrictSigningKeyUsage
	if strict {
		// refuse before a key is created when no operator signing key can sign it
		want := o.Algorithm()
		if opt.Algorithm != nil {
			want = *opt.Algorithm
		}
		eligible := false
		for _, k := range o.OperatorSigningKeys {
			if !want.IsPostQuantum() || k.Algorithm().IsPostQuantum() {
				eligible = true
				break
			}
		}
		if !eligible {
			return nil, fmt.Errorf("strict operator has no signing key that can sign a %s account", want.String())
		}
	}
	sk, err := newEntityKey(o.SigningService, nkeys.PrefixByteAccount, o.Algorithm(), opt.Algorithm)
	if err != nil {
		return nil, err
	}
	ac := jwt.NewAccountClaims(sk.Public)
	ac.Name = name
	if strict {
		var opSigner *Key
		for _, k := range o.OperatorSigningKeys {
			if !sk.Algorithm().IsPostQuantum() || k.Algorithm().IsPostQuantum() {
				opSigner = k
				break
			}
		}
		if opSigner == nil {
			return nil, errors.New("strict operator requires an eligible signing key to add accounts")
		}
		ac.Issuer = opSigner.ID
	}

	ad := &AccountData{
		BaseData: BaseData{Key: sk, EntityName: name},
		Claim:    ac,
		Operator: o,
	}
	if err := ad.update(); err != nil {
		return nil, err
	}
	ad.Operator.AddedKeys = append(ad.Operator.AddedKeys, sk)
	o.AccountDatas = append(o.AccountDatas, ad)
	return ad, nil
}

func (o *OperatorData) Delete(name string) error {
	cid := CanonicalKeyID(name)
	for idx, a := range o.AccountDatas {
		if a.EntityName == name || a.Subject() == cid || a.Key.Matches(name) {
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
		if a.EntityName == name || a.Subject() == cid || a.Key.Matches(name) {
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
		return fmt.Errorf("operator is read-only")
	}

	var err error
	var vr jwt.ValidationResults
	o.Claim.Validate(&vr)
	if vr.IsBlocking(true) {
		return firstBlockingValidationError(&vr)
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
	if o.BaseData.readOnly {
		return "", fmt.Errorf("operator is read-only")
	}
	switch claim.(type) {
	case *jwt.UserClaims:
		return "", errors.New("operators cannot issue user claims")
	case *jwt.ActivationClaims:
		return "", errors.New("operators cannot issue activation claims")
	case *jwt.AuthorizationResponseClaims:
		return "", errors.New("operators cannot issue authorization response claims")
	case *jwt.AuthorizationRequestClaims:
		return "", errors.New("operators cannot issue authorization request claims")
	}

	var k *Key
	isRoot := false
	if key == "" || o.Key.Matches(key) {
		k = o.Key
		isRoot = true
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

	switch c := claim.(type) {
	case *jwt.OperatorClaims:
		if !isRoot {
			return "", errors.New("operator claims must be signed by the operator root key")
		}
	case *jwt.AccountClaims:
		if isRoot && o.StrictSigningKeyUsage() {
			return "", errors.New("operator strict signing key usage requires accounts to be issued with an operator signing key")
		}
		if accountHasPQKeys(c) && !k.Algorithm().IsPostQuantum() {
			return "", fmt.Errorf("post-quantum account %q requires a post-quantum operator signing key", c.Name)
		}
	case *jwt.GenericClaims:
		if isReservedGenericType(c) {
			return "", errors.New("generic claims cannot declare a reserved NATS JWT type")
		}
	}
	return o.SigningService.Sign(claim, k)
}

func (o *OperatorData) Reissue(opts ReissueOptions) (string, error) {
	if o.BaseData.readOnly {
		return "", fmt.Errorf("operator is read-only")
	}
	if o.Claim == nil || o.Key == nil {
		return "", errors.New("operator claim or key is missing")
	}

	extSigner := hasExternalSigner(o.SigningService)

	// Check whether the outgoing operator root private seed is available.
	oldKey := o.Key
	hasOldSeed := extSigner || len(oldKey.Seed) > 0
	if !hasOldSeed && oldKey.Pair != nil {
		if seed, err := oldKey.Pair.Seed(); err == nil && len(seed) > 0 {
			oldKey.Seed = seed
			hasOldSeed = true
		}
	}
	if !opts.Force && !hasOldSeed {
		return "", errors.New("outgoing operator root private seed is required to authorize rotation (set Force for lost-key disaster recovery)")
	}

	// When Force is used without an outgoing root seed, default ConvertToSigningKey to false
	// so accounts are re-signed rather than trusting a lost/compromised key.
	convertToSK := true
	if opts.Force && !hasOldSeed {
		convertToSK = false
	}
	if opts.ConvertToSigningKey != nil {
		convertToSK = *opts.ConvertToSigningKey
	}

	var newKey *Key
	if opts.NewKey != nil {
		var err error
		newKey, err = suppliedKey(opts.NewKey, nkeys.PrefixByteOperator, "operator", extSigner)
		if err != nil {
			return "", err
		}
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
			return "", err
		}
	}
	if newKey.ID == o.Claim.Subject {
		return "", errors.New("new operator key must differ from the current operator key")
	}
	// Always forbid PQ -> classical downgrade and promoting an existing signing key (even under Force).
	if nkeys.Algorithm(o.Claim.Subject).IsPostQuantum() && !newKey.Algorithm().IsPostQuantum() {
		return "", errors.New("cannot downgrade post-quantum operator to classical Ed25519")
	}
	if o.Claim.HasSigningKey(newKey.ID) {
		return "", fmt.Errorf("new operator key %q is already an operator signing key", newKey.ID)
	}
	if isOperatorIDInUse(o.SigningService, o, newKey.ID) {
		return "", fmt.Errorf("new operator key %q is already in use by another operator", newKey.ID)
	}

	oldID := o.Claim.Subject
	oldFullPub := o.Claim.SubjectPublicKey()
	if oldFullPub == "" && oldKey != nil {
		oldFullPub = oldKey.Public
	}

	// Classical operators cannot retain PQ signing keys.
	if !newKey.Algorithm().IsPostQuantum() {
		for _, sk := range o.Claim.SigningKeys {
			if nkeys.Algorithm(sk).IsPostQuantum() {
				return "", errors.New("classical operator cannot have post-quantum signing keys")
			}
		}
	}

	var accountSigner *Key
	if !convertToSK {
		hasPQAccount := false
		for _, a := range o.AccountDatas {
			if a.Claim != nil && a.Claim.Issuer == oldID && accountHasPQKeys(a.Claim) {
				hasPQAccount = true
				break
			}
		}
		if o.Claim.StrictSigningKeyUsage {
			if len(o.OperatorSigningKeys) == 0 {
				return "", errors.New("reissue of strict operator requires signing keys or ConvertToSigningKey")
			}
			for _, sk := range o.OperatorSigningKeys {
				if !hasPQAccount || sk.Algorithm().IsPostQuantum() {
					accountSigner = sk
					break
				}
			}
			if accountSigner == nil {
				return "", errors.New("reissue of strict operator with post-quantum accounts requires a post-quantum operator signing key")
			}
		} else {
			accountSigner = newKey
			if hasPQAccount && !accountSigner.Algorithm().IsPostQuantum() {
				return "", fmt.Errorf("cannot re-sign post-quantum accounts with classical operator key (%s)", accountSigner.Algorithm().String())
			}
		}
	}

	// Snapshot prior state using value copies so any failure rolls back atomically.
	origClaim := *o.Claim
	origSKs := append(jwt.StringList(nil), o.Claim.SigningKeys...)
	origOpSKs := append([]*Key(nil), o.OperatorSigningKeys...)
	origToken := o.Token
	origModified := o.Modified

	var undo []func()
	rollback := func() {
		for _, f := range undo {
			f()
		}
		o.Key = oldKey
		*o.Claim = origClaim
		o.Claim.SigningKeys = origSKs
		o.OperatorSigningKeys = origOpSKs
		o.Token = origToken
		o.Modified = origModified
	}

	if convertToSK && oldFullPub != "" {
		o.Claim.SigningKeys.Add(oldFullPub)
		if hasOldSeed {
			o.OperatorSigningKeys = append(o.OperatorSigningKeys, oldKey)
		}
	}
	nextClaim, err := o.Claim.ChangeIdentity(newKey.Public)
	if err != nil {
		rollback()
		return "", err
	}
	*o.Claim = *nextClaim
	o.Key = newKey

	if err := o.update(); err != nil {
		rollback()
		return "", err
	}

	if !convertToSK {
		if err := o.reissueAccountsIssuedBy(oldID, accountSigner, &undo); err != nil {
			rollback()
			return "", err
		}
	}

	o.AddedKeys = append(o.AddedKeys, newKey)
	if convertToSK && len(oldKey.Seed) > 0 {
		o.AddedKeys = append(o.AddedKeys, oldKey)
	}
	o.ReplacedSubjects = append(o.ReplacedSubjects, oldID)
	if !convertToSK {
		o.DeletedKeys = append(o.DeletedKeys, oldID)
	}
	return o.Token, nil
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
