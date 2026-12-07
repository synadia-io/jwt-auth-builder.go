package authb

import (
	"errors"
	"fmt"
	"time"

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
	return &AccountData{
		Claim: ac,
		BaseData: BaseData{
			Loaded:     ac.IssuedAt,
			EntityName: ac.Name,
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
		return nkeys.Algorithm(a.Claim.Subject)
	}
	return nkeys.AlgUnknown
}

func (a *AccountData) Predecessors() []jwt.AccountPredecessor {
	if a.Claim == nil || len(a.Claim.Predecessors) == 0 {
		return nil
	}
	out := make([]jwt.AccountPredecessor, len(a.Claim.Predecessors))
	copy(out, a.Claim.Predecessors)
	return out
}

func (a *AccountData) resolveKey(issuerID string) (string, bool) {
	if a == nil || issuerID == "" {
		return "", false
	}
	if pub, ok := resolveAccountKey(a.Claim, issuerID); ok {
		return pub, true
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
	if issuer != "" {
		var err error
		issuer, err = CanonicalIDFor(issuer, nkeys.PrefixByteOperator)
		if err != nil {
			return err
		}
	}

	found := issuer == "" || a.Operator.Key.Matches(issuer)
	if !found {
		for i := 0; i < len(a.Operator.OperatorSigningKeys); i++ {
			if a.Operator.OperatorSigningKeys[i].Matches(issuer) {
				found = true
				break
			}
		}
	}

	if !found {
		return fmt.Errorf("issuer is not a registered operator key")
	}
	a.Claim.Issuer = issuer
	return a.update()
}

func (a *AccountData) update() error {
	if a.BaseData.readOnly {
		return fmt.Errorf("account is read-only")
	}

	var vr jwt.ValidationResults
	a.Claim.Validate(&vr)
	if vr.IsBlocking(true) {
		return vr.Errors()[0]
	}
	if a.Claim.Issuer == "" {
		a.Claim.Issuer = a.Operator.Key.ID
	}

	if a.Operator.Key.Matches(a.Claim.Issuer) {
		return a.issue(a.Operator.Key)
	}
	for i := 0; i < len(a.Operator.OperatorSigningKeys); i++ {
		if a.Operator.OperatorSigningKeys[i].Matches(a.Claim.Issuer) {
			return a.issue(a.Operator.OperatorSigningKeys[i])
		}
	}
	return fmt.Errorf("operator signing key %q is was not found", a.Claim.Issuer)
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
	if key == "" {
		key = a.Key.ID
	}
	k, signingKey, err := a.getKey(key)
	if err != nil {
		return "", err
	}
	_, scoped := a.ScopedSigningKeys().Contains(k.ID)

	switch c := claim.(type) {
	case *jwt.OperatorClaims:
		return "", errors.New("accounts cannot issue operator claims")
	case *jwt.AccountClaims:
		if !k.Matches(c.Subject) {
			return "", errors.New("accounts can only self-sign")
		}
	case *jwt.UserClaims:
		if scoped {
			// cannot have any sort of permission
			c.UserPermissionLimits = jwt.UserPermissionLimits{}
		}
		if signingKey {
			c.IssuerAccount = a.Key.ID
		} else {
			c.IssuerAccount = ""
		}
	case *jwt.AuthorizationResponseClaims:
		if scoped {
			return "", fmt.Errorf("scoped keys can only issue user claims")
		}
		if signingKey {
			c.IssuerAccount = a.Key.ID
		} else {
			c.IssuerAccount = ""
		}
	case *jwt.AuthorizationRequestClaims:
		return "", errors.New("accounts cannot issue authorization request claims")
	case *jwt.GenericClaims:
		if scoped {
			return "", fmt.Errorf("scoped keys can only issue user claims")
		}
	}
	return a.Operator.SigningService.Sign(claim, k)
}

func (a *AccountData) Rollover(opts AccountRolloverOptions) error {
	if a.BaseData.readOnly {
		return fmt.Errorf("account is read-only")
	}
	if a.Operator == nil || a.Operator.Claim == nil || a.Operator.Key == nil {
		return errors.New("account operator is not available")
	}
	if !nkeys.Algorithm(a.Operator.Claim.Subject).IsPostQuantum() {
		return errors.New("post-quantum account rollover requires a post-quantum operator")
	}
	if len(a.Claim.Predecessors) >= jwt.MaxPredecessorChain {
		return fmt.Errorf("account %q has reached the maximum predecessor chain length (%d)", a.Name(), jwt.MaxPredecessorChain)
	}
	if a.Key == nil || a.Key.Pair == nil {
		return errors.New("outgoing account key is missing")
	}
	extSigner := hasExternalSigner(a.Operator.SigningService)
	if !extSigner && len(a.Key.Seed) == 0 {
		if seed, err := a.Key.Pair.Seed(); err != nil || len(seed) == 0 {
			return errors.New("outgoing account private seed is required to sign succession consent")
		} else {
			a.Key.Seed = seed
		}
	}

	convertToSK := true
	if opts.ConvertToSigningKey != nil {
		convertToSK = *opts.ConvertToSigningKey
	}
	if convertToSK {
		if scope, ok := a.Claim.SigningKeys.GetScope(a.Claim.Subject); ok && scope != nil {
			return fmt.Errorf("outgoing account key %q is registered as a scoped signing key and cannot be a predecessor", a.Claim.Subject)
		}
	}

	// Resolve operator signer (must be PQ).
	var opSigner *Key
	if a.Claim.Issuer == "" || a.Operator.Key.Matches(a.Claim.Issuer) {
		opSigner = a.Operator.Key
	} else {
		for _, sk := range a.Operator.OperatorSigningKeys {
			if sk.Matches(a.Claim.Issuer) {
				opSigner = sk
				break
			}
		}
	}
	if opSigner == nil || !opSigner.Algorithm().IsPostQuantum() {
		// Fall back to operator primary key if the account was previously signed by a classical signing key.
		if a.Operator.Key.Algorithm().IsPostQuantum() && !a.Operator.Claim.StrictSigningKeyUsage {
			opSigner = a.Operator.Key
		} else {
			for _, sk := range a.Operator.OperatorSigningKeys {
				if sk.Algorithm().IsPostQuantum() {
					opSigner = sk
					break
				}
			}
		}
	}
	if opSigner == nil || !opSigner.Algorithm().IsPostQuantum() {
		return errors.New("account rollover requires a post-quantum operator signing key")
	}

	// Resolve or generate new PQ successor account key.
	var newKey *Key
	if opts.NewKey != nil {
		if opts.NewKey.Pair == nil {
			return errors.New("new account key must include a valid keypair")
		}
		normalized, err := KeyFromNkey(opts.NewKey.Pair, nkeys.PrefixByteAccount)
		if err != nil {
			return fmt.Errorf("new key is not a valid account key: %w", err)
		}
		if len(normalized.Seed) == 0 && len(opts.NewKey.Seed) > 0 {
			normalized.Seed = opts.NewKey.Seed
		}
		if !normalized.Algorithm().IsPostQuantum() {
			return errors.New("new account key must use a post-quantum algorithm (ML-DSA)")
		}
		if !extSigner && len(normalized.Seed) == 0 {
			return errors.New("new account key must include a private seed")
		}
		newKey = normalized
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
			return fmt.Errorf("account rollover target algorithm must be post-quantum (ML-DSA), got %q", alg.String())
		}
		var err error
		newKey, err = newKeyWithAlgRequired(a.Operator.SigningService, nkeys.PrefixByteAccount, alg, requireExact)
		if err != nil {
			return err
		}
		if !newKey.Algorithm().IsPostQuantum() {
			return fmt.Errorf("generated successor account key must be post-quantum (ML-DSA), got %q", newKey.Algorithm().String())
		}
	}

	if a.Claim.HasAccountID(newKey.ID) {
		return errors.New("new account key must differ from the current account key and all predecessors")
	}
	if a.Claim.SigningKeys.Contains(newKey.ID) {
		return fmt.Errorf("new account key %q is already a signing key of account %q", newKey.ID, a.Name())
	}
	for _, other := range a.Operator.AccountDatas {
		if other == a || other.Claim == nil {
			continue
		}
		if other.Claim.HasAccountID(newKey.ID) || other.Claim.SigningKeys.Contains(newKey.ID) {
			return fmt.Errorf("new account key %q is already in use by account %q", newKey.ID, other.Name())
		}
	}

	now := time.Now().UTC().Unix()
	consentExp := opts.ConsentExpiresAt
	if consentExp == 0 {
		dur := opts.ConsentExpires
		if dur == 0 {
			dur = 30 * 24 * time.Hour
		}
		if dur <= 0 {
			return errors.New("succession consent expiry must be in the future")
		}
		consentExp = now + int64(dur.Seconds())
	}
	if consentExp <= now {
		return errors.New("succession consent expiry must be in the future")
	}

	authExp := opts.AuthExpiresAt
	if authExp == 0 && opts.AuthExpires != 0 {
		if opts.AuthExpires <= 0 {
			return errors.New("auth expiry must be in the future")
		}
		authExp = now + int64(opts.AuthExpires.Seconds())
	}
	if authExp > 0 && authExp <= now {
		return errors.New("auth expiry must be in the future")
	}

	audience := a.Operator.Claim.Subject
	if opts.Audience != "" {
		var err error
		audience, err = CanonicalIDFor(opts.Audience, nkeys.PrefixByteOperator)
		if err != nil {
			return fmt.Errorf("invalid audience %q: %w", opts.Audience, err)
		}
	}

	linkedAt := now
	if len(a.Claim.Predecessors) > 0 {
		if last := a.Claim.Predecessors[len(a.Claim.Predecessors)-1].LinkedAt; linkedAt < last {
			linkedAt = last
		}
	}
	if linkedAt >= consentExp {
		return errors.New("succession consent expiry must be after linked_at")
	}
	if authExp > 0 && linkedAt >= authExp {
		return errors.New("auth expiry must be after linked_at")
	}

	// If rolling the system account, verify operator primary key can sign before mutating.
	isSys := a.Operator.Claim.SystemAccount == a.Claim.Subject
	if isSys && a.Operator.BaseData.readOnly {
		return errors.New("cannot roll system account when operator is read-only")
	}

	oldKey := a.Key
	oldID := a.Claim.Subject

	// Sign SuccessionClaims consent token with the outgoing account principal key.
	sc := jwt.NewSuccessionClaims(newKey.ID)
	sc.Audience = audience
	sc.Expires = consentExp
	consentToken, err := a.Operator.SigningService.Sign(sc, oldKey)
	if err != nil {
		return fmt.Errorf("failed to sign succession consent token: %w", err)
	}

	// Snapshot prior state so any encoding/validation/operator/user failure rolls back atomically.
	origClaim := *a.Claim
	origPreds := append([]jwt.AccountPredecessor(nil), a.Claim.Predecessors...)
	origSKs := make(jwt.SigningKeys, len(a.Claim.SigningKeys))
	for k, v := range a.Claim.SigningKeys {
		origSKs[k] = v
	}
	origAccSKs := append([]*Key(nil), a.AccountSigningKeys...)
	origToken := a.Token
	origModified := a.Modified
	origSysAcc := a.Operator.Claim.SystemAccount

	type userSnapshot struct {
		u        *UserData
		claim    *jwt.UserClaims
		token    string
		modified bool
	}
	var userSnapshots []userSnapshot

	rollback := func() {
		for _, s := range userSnapshots {
			s.u.Claim = s.claim
			s.u.Token = s.token
			s.u.Modified = s.modified
		}
		a.Key = oldKey
		*a.Claim = origClaim
		a.Claim.Predecessors = origPreds
		a.Claim.SigningKeys = origSKs
		a.AccountSigningKeys = origAccSKs
		a.Token = origToken
		a.Modified = origModified
		a.Operator.Claim.SystemAccount = origSysAcc
	}

	a.Claim.Predecessors = append(a.Claim.Predecessors, jwt.AccountPredecessor{
		Account:     oldID,
		Token:       consentToken,
		LinkedAt:    linkedAt,
		AuthExpires: authExp,
	})
	if convertToSK {
		a.Claim.SigningKeys.Add(oldKey.Public)
		a.AccountSigningKeys = append(a.AccountSigningKeys, oldKey)
	}
	a.Claim.Subject = newKey.ID
	a.Claim.PublicKey = newKey.Public
	a.Claim.Issuer = opSigner.ID
	a.Key = newKey

	if err := a.issue(opSigner); err != nil {
		rollback()
		return err
	}

	// When not retaining the outgoing principal key as a signing key, re-issue any
	// users directly signed by oldID with the new account key so they remain valid.
	if !convertToSK {
		for _, u := range a.UserDatas {
			if u.Claim != nil && u.Claim.Issuer == oldID && u.Claim.IssuerAccount == "" {
				userSnapshots = append(userSnapshots, userSnapshot{
					u:        u,
					claim:    u.Claim,
					token:    u.Token,
					modified: u.Modified,
				})
				if err := u.issue(newKey); err != nil {
					rollback()
					return fmt.Errorf("failed to re-issue user %q with new account key: %w", u.Name(), err)
				}
			}
		}
	}

	if isSys {
		a.Operator.Claim.SystemAccount = newKey.ID
		if err := a.Operator.update(); err != nil {
			rollback()
			return fmt.Errorf("failed updating operator system_account: %w", err)
		}
	}

	a.Operator.AddedKeys = append(a.Operator.AddedKeys, newKey)
	a.ReplacedSubjects = append(a.ReplacedSubjects, oldID)
	if !convertToSK {
		a.Operator.DeletedKeys = append(a.Operator.DeletedKeys, oldID)
	}
	return nil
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
