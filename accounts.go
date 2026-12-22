package authb

import (
	"errors"
	"fmt"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

func NewAccountFromJWT(token string) (Account, error) {
	return NewAccountFromJWTWithResolver(token, nil)
}

// NewAccountFromJWTWithKey decodes and verifies a read-only Account from token
// using the issuer's full public key (required for post-quantum accounts).
func NewAccountFromJWTWithKey(token string, issuerPubKey string) (Account, error) {
	ac, err := jwt.DecodeWithKey(token, issuerPubKey)
	if err != nil {
		return nil, err
	}
	acc, ok := ac.(*jwt.AccountClaims)
	if !ok {
		return nil, errors.New("not account claim")
	}
	return newReadOnlyAccount(acc, token), nil
}

// NewAccountFromJWTWithResolver decodes and verifies a read-only Account from
// token using resolver to look up post-quantum issuer keys.
func NewAccountFromJWTWithResolver(token string, resolver jwt.KeyResolver) (Account, error) {
	ac, err := DecodeAccountClaimsWithResolver(token, resolver)
	if err != nil {
		return nil, err
	}
	return newReadOnlyAccount(ac, token), nil
}

func newReadOnlyAccount(ac *jwt.AccountClaims, token string) Account {
	var key *Key
	if pub := ac.PrincipalPublicKey(); pub != "" {
		key, _ = KeyFrom(pub, nkeys.PrefixByteAccount)
	}
	return &AccountData{
		Claim: ac,
		BaseData: BaseData{
			Loaded:     ac.IssuedAt,
			EntityName: ac.Name,
			Key:        key,
			Token:      token,
			readOnly:   true,
		},
	}
}

func (a *AccountData) Name() string {
	return a.EntityName
}

func (a *AccountData) Algorithm() nkeys.Alg {
	if a.Key != nil {
		return a.Key.Algorithm()
	}
	if a.Claim != nil {
		if pub := a.Claim.PrincipalPublicKey(); pub != "" {
			return nkeys.Algorithm(pub)
		}
		return nkeys.Algorithm(a.Claim.PrincipalID())
	}
	return nkeys.AlgUnknown
}

func (a *AccountData) StrictSigningKeyUsage() bool {
	if a.Claim == nil {
		return false
	}
	return a.Claim.StrictSigningKeyUsage
}

func (a *AccountData) isStrictSigningKeyUsage() bool {
	if a.Claim != nil && a.Claim.StrictSigningKeyUsage {
		return true
	}
	if a.Operator != nil && a.Operator.Claim != nil && a.Operator.Claim.StrictSigningKeyUsage {
		return true
	}
	return false
}

func (a *AccountData) SetStrictSigningKeyUsage(tf bool) error {
	if a.BaseData.readOnly {
		return fmt.Errorf("account is read-only")
	}
	if tf {
		if len(a.Claim.SigningKeys) == 0 {
			return errors.New("account requires at least one signing key before enabling strict signing key usage")
		}
		pid := a.Claim.PrincipalID()
		for _, u := range a.UserDatas {
			if u.Claim != nil && (u.Claim.Issuer == pid || (u.Claim.Issuer == a.Claim.Subject && !a.Claim.SigningKeys.Contains(u.Claim.Issuer))) {
				return fmt.Errorf("user %q in account %q is signed by the account principal key and must be re-issued with a signing key first", u.Name(), a.Name())
			}
		}
	}
	orig := a.Claim.StrictSigningKeyUsage
	a.Claim.StrictSigningKeyUsage = tf
	if err := a.update(); err != nil {
		a.Claim.StrictSigningKeyUsage = orig
		return err
	}
	return nil
}

func (a *AccountData) resolveKey(issuerID string) (string, bool) {
	if a == nil || issuerID == "" {
		return "", false
	}
	if a.Claim != nil {
		if pub, ok := a.Claim.ResolveKey(issuerID); ok {
			return pub, true
		}
	}
	if a.Key != nil && a.Key.Matches(issuerID) {
		return a.Key.Public, true
	}
	for _, sk := range a.AccountSigningKeys {
		if sk.Matches(issuerID) {
			return sk.Public, true
		}
	}
	return "", false
}

func (a *AccountData) issue(key *Key) error {
	var err error
	// self-sign
	if key == nil {
		key = a.Key
	}
	token, err := a.Operator.SigningService.Sign(a.Claim, key)
	if err != nil {
		return err
	}
	resolver := func(issuerID string) (string, bool) {
		if key != nil && key.Matches(issuerID) {
			return key.Public, true
		}
		if a.Operator != nil {
			return a.Operator.resolveKey(issuerID)
		}
		return "", false
	}
	claim, err := DecodeAccountClaimsWithResolver(token, resolver)
	if err != nil {
		return err
	}
	a.Claim = claim
	a.Token = token
	a.Modified = true
	return nil
}

// snapshot returns a func that restores the account's claim, token and modified flag.
func (a *AccountData) snapshot() func() {
	claim, token, modified := *a.Claim, a.Token, a.Modified
	return func() {
		restored := claim
		a.Claim = &restored
		a.Token = token
		a.Modified = modified
	}
}

// reissueUsersIssuedBy re-issues with k every user that oldID issued. It adds
// an undo func to undo for each user it changes.
func (a *AccountData) reissueUsersIssuedBy(oldID string, k *Key, undo *[]func()) error {
	for _, u := range a.UserDatas {
		if u.Claim != nil && u.Claim.Issuer == oldID {
			*undo = append(*undo, u.snapshot())
			u.Claim.IssuerAccount = a.Claim.Subject
			if err := u.issue(k); err != nil {
				return fmt.Errorf("failed to re-issue user %q: %w", u.Name(), err)
			}
		}
	}
	return nil
}

func (a *AccountData) ScopedSigningKeys() ScopedKeys {
	return &accountSigningKeys{data: a}
}

func (a *AccountData) Subject() string {
	return a.Claim.Subject
}

func (a *AccountData) Issuer() string {
	return a.Claim.Issuer
}

func (a *AccountData) SetIssuer(issuer string) error {
	if a.BaseData.readOnly {
		return fmt.Errorf("account is read-only")
	}
	if issuer != "" {
		var err error
		issuer, err = CanonicalIDFor(issuer, nkeys.PrefixByteOperator)
		if err != nil {
			return err
		}
	}

	var targetKey *Key
	if issuer == "" || a.Operator.Key.Matches(issuer) {
		targetKey = a.Operator.Key
	} else {
		for i := 0; i < len(a.Operator.OperatorSigningKeys); i++ {
			if a.Operator.OperatorSigningKeys[i].Matches(issuer) {
				targetKey = a.Operator.OperatorSigningKeys[i]
				break
			}
		}
	}

	if targetKey == nil {
		return fmt.Errorf("issuer is not a registered operator key")
	}
	if a.Operator.Claim != nil && a.Operator.Claim.StrictSigningKeyUsage && (issuer == "" || a.Operator.Key.Matches(issuer)) {
		return errors.New("operator strict signing key usage requires accounts to be issued with an operator signing key")
	}
	if accountHasPQKeys(a.Claim) && !targetKey.Algorithm().IsPostQuantum() {
		return fmt.Errorf("post-quantum account %q requires a post-quantum operator signing key", a.Name())
	}
	origIssuer := a.Claim.Issuer
	a.Claim.Issuer = issuer
	if err := a.update(); err != nil {
		a.Claim.Issuer = origIssuer
		return err
	}
	return nil
}

func (a *AccountData) update() error {
	if a.BaseData.readOnly {
		return fmt.Errorf("account is read-only")
	}

	var vr jwt.ValidationResults
	a.Claim.Validate(&vr)
	if vr.IsBlocking(true) {
		return firstBlockingValidationError(&vr)
	}
	if a.Claim.Issuer == "" {
		a.Claim.Issuer = a.Operator.Key.ID
	}

	if a.Operator.Key.Matches(a.Claim.Issuer) {
		if a.Operator.Claim != nil && a.Operator.Claim.StrictSigningKeyUsage {
			return errors.New("operator strict signing key usage requires accounts to be issued with an operator signing key")
		}
		return a.issue(a.Operator.Key)
	}
	for i := 0; i < len(a.Operator.OperatorSigningKeys); i++ {
		if a.Operator.OperatorSigningKeys[i].Matches(a.Claim.Issuer) {
			return a.issue(a.Operator.OperatorSigningKeys[i])
		}
	}
	return fmt.Errorf("operator signing key %q was not found", a.Claim.Issuer)
}

func (a *AccountData) getRevocations() jwt.RevocationList {
	if a.Claim.Revocations == nil {
		a.Claim.Revocations = jwt.RevocationList{}
	}
	return a.Claim.Revocations
}

func (a *AccountData) getRevocationPrefix() nkeys.PrefixByte {
	return nkeys.PrefixByteUser
}

func (a *AccountData) Revocations() Revocations {
	return &revocations{data: a}
}

func (a *AccountData) GetTracingContext() *TracingContext {
	if a.Claim.Trace == nil {
		return nil
	}
	return &TracingContext{
		Destination: string(a.Claim.Trace.Destination),
		Sampling:    a.Claim.Trace.Sampling,
	}
}

func (a *AccountData) SetTracingContext(opts *TracingContext) error {
	if opts == nil || *opts == (TracingContext{}) {
		a.Claim.Trace = nil
	} else {
		a.Claim.Trace = opts.toTrace()
	}
	return a.update()
}

func (a *AccountData) SetExpiry(exp int64) error {
	a.Claim.Expires = exp
	return a.update()
}

func (a *AccountData) Expiry() int64 {
	return a.Claim.Expires
}

func (a *AccountData) Users() Users {
	return &UsersImpl{accountData: a}
}

func (a *AccountData) getKey(key string) (*Key, bool, error) {
	if a.Key.Matches(key) {
		return a.Key, false, nil
	}
	for _, k := range a.AccountSigningKeys {
		if k.Matches(key) {
			return k, true, nil
		}
	}
	return nil, false, errors.New("key not found")
}

// requireSigningKey fails when strict signing key usage forbids the principal
// key from signing what.
func (a *AccountData) requireSigningKey(signingKey bool, what string) error {
	if !signingKey && a.isStrictSigningKeyUsage() {
		return fmt.Errorf("account %q requires %s to be signed with a signing key", a.Name(), what)
	}
	return nil
}

// signerKey returns the account key named by key, or the principal key when
// key is empty, and checks that it may sign what.
func (a *AccountData) signerKey(key string, what string) (*Key, bool, error) {
	if key == "" {
		key = a.Key.ID
	}
	k, signingKey, err := a.getKey(key)
	if err != nil {
		return nil, false, err
	}
	if err := a.requireSigningKey(signingKey, what); err != nil {
		return nil, false, err
	}
	return k, signingKey, nil
}

// canSignWith reports whether k's private key is available to sign, either
// as a seed or through an external signer.
func (a *AccountData) canSignWith(k *Key) bool {
	if len(k.Seed) > 0 || hasExternalSigner(a.Operator.SigningService) {
		return true
	}
	if k.Pair != nil {
		if seed, err := k.Pair.Seed(); err == nil && len(seed) > 0 {
			return true
		}
	}
	return false
}

// issuerAccountFor returns the IssuerAccount value for a claim signed by k.
func (a *AccountData) issuerAccountFor(k *Key, signingKey bool) string {
	if signingKey || k.ID != a.Claim.Subject {
		return a.Claim.Subject
	}
	return ""
}

func (a *AccountData) Limits() AccountLimits {
	return &accountLimits{data: a}
}

func (a *AccountData) SetExternalAuthorizationUser(users []interface{}, accounts []interface{}, encryption string) error {
	if users == nil {
		// disable
		a.Claim.Authorization.AuthUsers = nil
		a.Claim.Authorization.AllowedAccounts = nil
		a.Claim.Authorization.XKey = ""
	} else {
		var ukeys []string
		for _, u := range users {
			switch v := u.(type) {
			case string:
				id, err := CanonicalIDFor(v, nkeys.PrefixByteUser)
				if err != nil {
					return err
				}
				ukeys = append(ukeys, id)
			case User:
				ukeys = append(ukeys, v.Subject())
			default:
				return errors.New("not a string or user")
			}
		}
		a.Claim.Authorization.AuthUsers = ukeys

		var akeys []string
		for _, acc := range accounts {
			switch v := acc.(type) {
			case string:
				if v != "*" {
					var err error
					v, err = CanonicalIDFor(v, nkeys.PrefixByteAccount)
					if err != nil {
						return err
					}
				}
				akeys = append(akeys, v)
			case Account:
				akeys = append(akeys, v.Subject())
			default:
				return errors.New("not a string or account")
			}
		}
		a.Claim.Authorization.AllowedAccounts = akeys

		if encryption != "" {
			key, err := KeyFrom(encryption, nkeys.PrefixByteCurve)
			if err != nil {
				return err
			}
			a.Claim.Authorization.XKey = key.Public
		} else {
			a.Claim.Authorization.XKey = ""
		}
	}
	return a.update()
}

func (a *AccountData) ExternalAuthorization() ([]string, []string, string) {
	config := a.Claim.Authorization
	return config.AuthUsers, config.AllowedAccounts, config.XKey
}

func (a *AccountData) IssueAuthorizationResponse(claim *jwt.AuthorizationResponseClaims, key string) (string, error) {
	return a.IssueClaim(claim, key)
}

func (a *AccountData) IssueClaim(claim jwt.Claims, key string) (string, error) {
	if a.BaseData.readOnly {
		return "", fmt.Errorf("account is read-only")
	}
	if key == "" {
		key = a.Key.ID
	}
	k, signingKey, err := a.getKey(key)
	if err != nil {
		return "", err
	}
	_, scoped := a.ScopedSigningKeys().Contains(k.Public)

	switch c := claim.(type) {
	case *jwt.OperatorClaims:
		return "", errors.New("accounts cannot issue operator claims")
	case *jwt.AccountClaims:
		if signingKey || !k.Matches(a.Claim.PrincipalID()) || c.Subject != a.Claim.Subject {
			return "", errors.New("accounts can only self-sign")
		}
	case *jwt.AuthorizationRequestClaims:
		return "", errors.New("accounts cannot issue authorization request claims")
	case *jwt.UserClaims:
		if err := a.requireSigningKey(signingKey, "users"); err != nil {
			return "", err
		}
		if scoped {
			// cannot have any sort of permission
			c.UserPermissionLimits = jwt.UserPermissionLimits{}
		}
		c.IssuerAccount = a.issuerAccountFor(k, signingKey)
	default:
		if scoped {
			return "", fmt.Errorf("scoped keys can only issue user claims")
		}
		switch c := claim.(type) {
		case *jwt.AuthorizationResponseClaims:
			if err := a.requireSigningKey(signingKey, "authorization responses"); err != nil {
				return "", err
			}
			c.IssuerAccount = a.issuerAccountFor(k, signingKey)
		case *jwt.ActivationClaims:
			if err := a.requireSigningKey(signingKey, "activation tokens"); err != nil {
				return "", err
			}
			c.IssuerAccount = a.issuerAccountFor(k, signingKey)
		case *jwt.GenericClaims:
			if isReservedGenericType(c) {
				return "", errors.New("generic claims cannot declare a reserved NATS JWT type")
			}
		}
	}
	return a.Operator.SigningService.Sign(claim, k)
}

func (a *AccountData) Reissue(opts ReissueOptions) (string, error) {
	if a.BaseData.readOnly {
		return "", fmt.Errorf("account is read-only")
	}
	if opts.Force {
		return "", errors.New("account reissue does not support Force (operator only)")
	}
	if a.Operator == nil || a.Operator.Claim == nil || a.Operator.Key == nil {
		return "", errors.New("account operator is not available")
	}
	if !nkeys.Algorithm(a.Operator.Claim.Subject).IsPostQuantum() {
		return "", errors.New("post-quantum account rotation requires a post-quantum operator")
	}
	if a.Key == nil || a.Key.Pair == nil {
		return "", errors.New("outgoing account principal key is missing")
	}
	oldPrincipalID := a.Claim.PrincipalID()
	if oldPrincipalID == "" || !a.Key.Matches(oldPrincipalID) {
		return "", fmt.Errorf("stored account key %q does not match active principal key %q", a.Key.ID, oldPrincipalID)
	}
	extSigner := hasExternalSigner(a.Operator.SigningService)
	if len(a.Key.Seed) == 0 && a.Key.Pair != nil {
		if seed, err := a.Key.Pair.Seed(); err == nil && len(seed) > 0 {
			a.Key.Seed = seed
		}
	}

	effectiveStrict := a.isStrictSigningKeyUsage()
	keepPrevSK := !effectiveStrict
	if opts.ConvertToSigningKey != nil {
		keepPrevSK = *opts.ConvertToSigningKey
	}
	if keepPrevSK && effectiveStrict {
		return "", errors.New("cannot retain outgoing principal key in signing_keys when strict signing key usage is enabled")
	}
	if keepPrevSK {
		if scope, ok := a.Claim.SigningKeys.GetScope(oldPrincipalID); ok && scope != nil {
			return "", fmt.Errorf("outgoing principal key %q is registered as a scoped signing key", oldPrincipalID)
		}
	}
	if !keepPrevSK {
		for _, u := range a.UserDatas {
			if u.Claim != nil && u.Claim.Issuer == oldPrincipalID {
				if effectiveStrict {
					return "", fmt.Errorf("user %q in account %q is signed by outgoing principal key %q and must be re-issued with a signing key under strict signing key usage", u.Name(), a.Name(), oldPrincipalID)
				}
				if a.Claim.IsClaimRevoked(u.Claim) {
					return "", fmt.Errorf("revoked user %q in account %q cannot be auto-reissued during rotation; delete the revoked user first", u.Name(), a.Name())
				}
			}
		}
	}

	// Resolve PQ operator signer (honoring operator StrictSigningKeyUsage and preferring PQ SKs).
	var opSigner *Key
	if a.Claim.Issuer != "" && !a.Operator.Key.Matches(a.Claim.Issuer) {
		for _, sk := range a.Operator.OperatorSigningKeys {
			if sk.Matches(a.Claim.Issuer) {
				opSigner = sk
				break
			}
		}
	} else if !a.Operator.Claim.StrictSigningKeyUsage {
		opSigner = a.Operator.Key
	}
	if opSigner == nil || !opSigner.Algorithm().IsPostQuantum() {
		opSigner = nil
		for _, sk := range a.Operator.OperatorSigningKeys {
			if sk.Algorithm().IsPostQuantum() {
				opSigner = sk
				break
			}
		}
		if opSigner == nil && !a.Operator.Claim.StrictSigningKeyUsage && a.Operator.Key.Algorithm().IsPostQuantum() {
			opSigner = a.Operator.Key
		}
	}
	if opSigner == nil || !opSigner.Algorithm().IsPostQuantum() {
		return "", errors.New("account rotation requires a post-quantum operator signing key")
	}

	// Resolve or generate new PQ principal key.
	var newKey *Key
	if opts.NewKey != nil {
		var err error
		newKey, err = suppliedKey(opts.NewKey, nkeys.PrefixByteAccount, "account", extSigner)
		if err != nil {
			return "", err
		}
		if !newKey.Algorithm().IsPostQuantum() {
			return "", errors.New("new account principal key must use a post-quantum algorithm (ML-DSA)")
		}
	} else {
		alg := DefaultSigningAlgorithm
		if cur := a.Algorithm(); cur.IsPostQuantum() {
			alg = cur
		}
		requireExact := false
		if opts.Algorithm != nil {
			alg = *opts.Algorithm
			requireExact = true
		}
		if !alg.IsPostQuantum() {
			return "", fmt.Errorf("account rotation target algorithm must be post-quantum (ML-DSA), got %q", alg.String())
		}
		var err error
		newKey, err = newKeyWithAlgRequired(a.Operator.SigningService, nkeys.PrefixByteAccount, alg, requireExact)
		if err != nil {
			return "", err
		}
		if !newKey.Algorithm().IsPostQuantum() {
			return "", fmt.Errorf("generated principal account key must be post-quantum (ML-DSA), got %q", newKey.Algorithm().String())
		}
	}

	if newKey.ID == oldPrincipalID || newKey.ID == a.Claim.Subject {
		return "", errors.New("new account principal key must differ from the current principal and account subject")
	}
	if a.Claim.SigningKeys.Contains(newKey.ID) {
		return "", fmt.Errorf("new account principal key %q is already a signing key of account %q", newKey.ID, a.Name())
	}
	for _, other := range a.Operator.AccountDatas {
		if other == a || other.Claim == nil {
			continue
		}
		if other.Claim.Subject == newKey.ID || other.Claim.PrincipalID() == newKey.ID || other.Claim.SigningKeys.Contains(newKey.ID) {
			return "", fmt.Errorf("new account principal key %q is already in use by account %q", newKey.ID, other.Name())
		}
	}
	if otherName, used := isAccountKeyInUseAcrossAuth(a.Operator.SigningService, a, newKey.ID); used {
		return "", fmt.Errorf("new account principal key %q is already in use by account %q", newKey.ID, otherName)
	}

	oldKey := a.Key
	origToken := a.Token

	// Clone AccountClaims from origToken, update the active principal key via SetPrincipal
	// (keeping immutable Subject intact), and optionally retain the outgoing principal key.
	nextAC, err := DecodeAccountClaimsWithResolver(origToken, a.Operator.resolveKey)
	if err != nil {
		return "", fmt.Errorf("failed to clone account claim: %w", err)
	}
	if err := nextAC.SetPrincipal(newKey.Public); err != nil {
		return "", fmt.Errorf("failed to update account principal: %w", err)
	}
	if keepPrevSK {
		oldFullPub := a.Claim.PrincipalPublicKey()
		if oldFullPub == "" && oldKey != nil {
			oldFullPub = oldKey.Public
		}
		if oldFullPub != "" {
			nextAC.SigningKeys.Add(oldFullPub)
		}
	}

	// Snapshot prior state using value copies so any failure rolls back atomically.
	origClaim := a.Claim
	origAccSKs := append([]*Key(nil), a.AccountSigningKeys...)
	origModified := a.Modified

	var undo []func()
	rollback := func() {
		for _, f := range undo {
			f()
		}
		a.Key = oldKey
		a.Claim = origClaim
		a.AccountSigningKeys = origAccSKs
		a.Token = origToken
		a.Modified = origModified
	}

	a.Claim = nextAC
	a.Claim.Issuer = opSigner.ID
	a.Key = newKey
	if keepPrevSK {
		a.AccountSigningKeys = append(a.AccountSigningKeys, oldKey)
	}

	if err := a.issue(opSigner); err != nil {
		rollback()
		return "", err
	}

	// When not retaining the outgoing principal key as a signing key (and not in strict mode),
	// re-issue any non-revoked users directly signed by oldPrincipalID with the new principal key.
	if !keepPrevSK && !effectiveStrict {
		if err := a.reissueUsersIssuedBy(oldPrincipalID, newKey, &undo); err != nil {
			rollback()
			return "", err
		}
	}

	a.Operator.AddedKeys = append(a.Operator.AddedKeys, newKey)
	if keepPrevSK && len(oldKey.Seed) > 0 {
		a.Operator.AddedKeys = append(a.Operator.AddedKeys, oldKey)
	}
	if !keepPrevSK {
		a.Operator.DeletedKeys = append(a.Operator.DeletedKeys, oldPrincipalID)
	}
	return a.Token, nil
}

type exports struct {
	*AccountData
}

func (a *AccountData) Exports() Exports {
	return &exports{a}
}

func (e *exports) Services() ServiceExports {
	return &serviceExports{e.AccountData}
}

func (e *exports) Streams() StreamExports {
	return &streamExports{e.AccountData}
}

type imports struct {
	*AccountData
}

func (a *AccountData) Imports() Imports {
	return &imports{a}
}

func (i *imports) Services() ServiceImports {
	return &serviceImports{i.AccountData}
}

func (i *imports) Streams() StreamImports {
	return &streamImports{i.AccountData}
}

func (a *AccountData) getServiceExports() []ServiceExport {
	var buf []ServiceExport
	for _, e := range a.Claim.Exports {
		if e.IsService() {
			se := &ServiceExportImpl{}
			se.data = a
			se.export = e
			buf = append(buf, se)
		}
	}
	return buf
}

func (a *AccountData) deleteExport(subject string, service bool) (bool, error) {
	if subject == "" {
		return false, errors.New("invalid subject")
	}
	if service {
		for idx, e := range a.Claim.Exports {
			if e.IsService() && e.Subject == jwt.Subject(subject) {
				a.Claim.Exports = append(a.Claim.Exports[:idx], a.Claim.Exports[idx+1:]...)
				return true, a.update()
			}
		}
	} else {
		for idx, e := range a.Claim.Exports {
			if e.IsStream() && e.Subject == jwt.Subject(subject) {
				a.Claim.Exports = append(a.Claim.Exports[:idx], a.Claim.Exports[idx+1:]...)
				return true, a.update()
			}
		}
	}

	return false, nil
}

func (a *AccountData) getServiceExport(subject string) *ServiceExportImpl {
	for _, e := range a.Claim.Exports {
		if e.IsService() && string(e.Subject) == subject {
			se := &ServiceExportImpl{}
			se.data = a
			se.export = e
			return se
		}
	}
	return nil
}

func (a *AccountData) getStreamExports() []StreamExport {
	var buf []StreamExport
	for _, e := range a.Claim.Exports {
		if e.IsStream() {
			se := &StreamExportImpl{}
			se.data = a
			se.export = e
			buf = append(buf, se)
		}
	}
	return buf
}

func (a *AccountData) getStreamExport(subject string) *StreamExportImpl {
	for _, e := range a.Claim.Exports {
		if e.IsStream() && string(e.Subject) == subject {
			se := &StreamExportImpl{}
			se.data = a
			se.export = e
			return se
		}
	}
	return nil
}

func (a *AccountData) addExport(export *jwt.Export) error {
	if export == nil {
		return errors.New("invalid export")
	}
	if export.Name == "" {
		return errors.New("export name is not specified")
	}
	if export.Type == jwt.Unknown {
		return errors.New("export type is not specified")
	}
	if export.Subject == "" {
		return errors.New("export subject is not specified")
	}
	a.Claim.Exports = append(a.Claim.Exports, export)
	return nil
}

func (a *AccountData) addImport(in *jwt.Import) error {
	if in == nil {
		return errors.New("invalid export")
	}
	if in.Name == "" {
		return errors.New("import name is not specified")
	}
	if in.Type == jwt.Unknown {
		return errors.New("import type is not specified")
	}
	if in.Subject == "" {
		return errors.New("export subject is not specified")
	}
	ak, err := CanonicalIDFor(in.Account, nkeys.PrefixByteAccount)
	if err != nil {
		return err
	}
	in.Account = ak
	a.Claim.Imports = append(a.Claim.Imports, in)
	return nil
}

func (a *AccountData) newExport(name string, subject string, kind jwt.ExportType) error {
	export := &jwt.Export{
		Name:    name,
		Subject: jwt.Subject(subject),
		Type:    kind,
	}
	return a.addExport(export)
}

func (a *AccountData) newImport(name string, account string, subject string, kind jwt.ExportType) error {
	ak, err := CanonicalIDFor(account, nkeys.PrefixByteAccount)
	if err != nil {
		return err
	}
	ii := &jwt.Import{
		Name:    name,
		Subject: jwt.Subject(subject),
		Account: ak,
		Type:    kind,
	}
	return a.addImport(ii)
}

func (a *AccountData) getServiceImports() []ServiceImport {
	var buf []ServiceImport
	for _, e := range a.Claim.Imports {
		if e.IsService() {
			se := &ServiceImportImpl{}
			se.data = a
			se.in = e
			buf = append(buf, se)
		}
	}
	return buf
}

func (a *AccountData) getStreamImports() []StreamImport {
	var buf []StreamImport
	for _, e := range a.Claim.Imports {
		if e.IsStream() {
			se := &StreamImportImpl{}
			se.data = a
			se.in = e
			buf = append(buf, se)
		}
	}
	return buf
}

func (a *AccountData) getServiceImport(subject string) *ServiceImportImpl {
	for _, e := range a.Claim.Imports {
		if e.IsService() && string(e.Subject) == subject {
			se := &ServiceImportImpl{}
			se.data = a
			se.in = e
			return se
		}
	}
	return nil
}

func (a *AccountData) getStreamImport(subject string) *StreamImportImpl {
	for _, e := range a.Claim.Imports {
		if e.IsStream() && string(e.Subject) == subject {
			se := &StreamImportImpl{}
			se.data = a
			se.in = e
			return se
		}
	}
	return nil
}

func (a *AccountData) deleteImport(subject string, service bool) (bool, error) {
	if subject == "" {
		return false, errors.New("invalid subject")
	}
	if service {
		for idx, e := range a.Claim.Imports {
			if e.IsService() && e.Subject == jwt.Subject(subject) {
				a.Claim.Imports = append(a.Claim.Imports[:idx], a.Claim.Imports[idx+1:]...)
				return true, a.update()
			}
		}
	} else {
		for idx, e := range a.Claim.Imports {
			if e.IsStream() && e.Subject == jwt.Subject(subject) {
				a.Claim.Imports = append(a.Claim.Imports[:idx], a.Claim.Imports[idx+1:]...)
				return true, a.update()
			}
		}
	}

	return false, nil
}

func (a *AccountData) Tags() Tags {
	return &AccountTags{
		a: a,
	}
}

type AccountTags struct {
	a *AccountData
}

func (at *AccountTags) Add(tag ...string) error {
	if err := NotEmpty(tag...); err != nil {
		return err
	}
	at.a.Claim.Tags.Add(tag...)
	return at.a.update()
}

func (at *AccountTags) Remove(tag string) (bool, error) {
	ok := at.a.Claim.Tags.Contains(tag)
	if ok {
		at.a.Claim.Tags.Remove(tag)
		err := at.a.update()
		return ok, err
	}
	return false, nil
}

func (at *AccountTags) Contains(tag string) bool {
	return at.a.Claim.Tags.Contains(tag)
}

func (at *AccountTags) Set(tag ...string) error {
	if err := NotEmpty(tag...); err != nil {
		return err
	}
	at.a.Claim.Tags = tag
	return at.a.update()
}

func (at *AccountTags) All() ([]string, error) {
	return at.a.Claim.Tags, nil
}

func (a *AccountData) SetClusterTraffic(traffic string) error {
	ct := jwt.ClusterTraffic(traffic)
	if err := ct.Valid(); err != nil {
		return err
	}
	a.Claim.ClusterTraffic = ct
	return a.update()
}

func (a *AccountData) ClusterTraffic() string {
	return string(a.Claim.ClusterTraffic)
}

func (a *AccountData) SubjectMappings() SubjectMappings {
	return &SubjectMappingsImpl{a}
}

type SubjectMappingsImpl struct {
	data *AccountData
}

func (m *SubjectMappingsImpl) Get(subject string) Mappings {
	if m.data.Claim.Mappings == nil {
		return nil
	}
	wm := m.data.Claim.Mappings[jwt.Subject(subject)]
	if wm == nil {
		return nil
	}
	var mm Mappings
	for _, e := range wm {
		var me Mapping
		me.Subject = string(e.Subject)
		me.Weight = e.Weight
		me.Cluster = e.Cluster
		mm = append(mm, me)
	}
	return mm
}

func (m *SubjectMappingsImpl) Set(subject string, me ...Mapping) error {
	var wm []jwt.WeightedMapping
	for _, e := range me {
		var w jwt.WeightedMapping
		w.Subject = jwt.Subject(e.Subject)
		w.Weight = e.Weight
		w.Cluster = e.Cluster
		wm = append(wm, w)
	}

	// FIXME: validation issues here need to be addressed by possibly
	//  reverting the changes and reloading from the JWT...
	mappings := jwt.Mapping(make(map[jwt.Subject][]jwt.WeightedMapping))
	mappings[jwt.Subject(subject)] = wm
	var vr jwt.ValidationResults
	mappings.Validate(&vr)
	if vr.IsBlocking(true) {
		return vr.Errors()[0]
	}

	if m.data.Claim.Mappings == nil {
		m.data.Claim.Mappings = make(map[jwt.Subject][]jwt.WeightedMapping)
	}
	m.data.Claim.AddMapping(jwt.Subject(subject), wm...)
	return m.data.update()
}

func (m *SubjectMappingsImpl) Delete(subject string) error {
	if m.data.Claim.Mappings != nil {
		delete(m.data.Claim.Mappings, jwt.Subject(subject))
		return m.data.update()
	}
	return nil
}

func (m *SubjectMappingsImpl) List() []string {
	var buf []string
	for k := range m.data.Claim.Mappings {
		buf = append(buf, string(k))
	}
	return buf
}
