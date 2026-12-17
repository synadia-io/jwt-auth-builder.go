package authb

import (
	"fmt"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

func (u *UserData) Subject() string {
	return u.Claim.Subject
}

func (u *UserData) Name() string {
	return u.Claim.Name
}

func (u *UserData) Algorithm() nkeys.Alg {
	if u.Key != nil {
		return u.Key.Algorithm()
	}
	if u.Claim != nil {
		return nkeys.Algorithm(u.Claim.Subject)
	}
	return nkeys.AlgUnknown
}

func (u *UserData) IsScoped() bool {
	if u.AccountData == nil || u.AccountData.Claim == nil || u.Claim == nil {
		return false
	}
	scope, ok := u.AccountData.Claim.SigningKeys.GetScope(u.Claim.Issuer)
	return ok && scope != nil
}

func (u *UserData) decodeToken(token string, signer *Key) (*jwt.UserClaims, error) {
	resolver := func(issuerID string) (string, bool) {
		if signer != nil && signer.Matches(issuerID) {
			return signer.Public, true
		}
		if u.AccountData != nil {
			return u.AccountData.resolveKey(issuerID)
		}
		return "", false
	}
	return DecodeUserClaimsWithResolver(token, resolver)
}

func (u *UserData) issue(key *Key) error {
	token, err := u.AccountData.Operator.SigningService.Sign(u.Claim, key)
	if err != nil {
		return err
	}
	uc, err := u.decodeToken(token, key)
	if err != nil {
		return err
	}
	u.Claim = uc
	u.Token = token
	u.Modified = true
	return nil
}

// snapshot returns a func that restores the user's claim, token and modified flag.
func (u *UserData) snapshot() func() {
	claim, token, modified := *u.Claim, u.Token, u.Modified
	return func() {
		restored := claim
		u.Claim = &restored
		u.Token = token
		u.Modified = modified
	}
}

func (u *UserData) update() error {
	if u.BaseData.readOnly {
		return fmt.Errorf("user is read-only")
	}

	token, k, err := u.sign(u.Claim)
	if err != nil {
		return err
	}
	claim, err := u.decodeToken(token, k)
	if err != nil {
		return err
	}
	u.Claim = claim
	u.Token = token
	u.Loaded = claim.IssuedAt
	u.Modified = true
	return nil
}

// sign signs c with the user's issuer, setting c.IssuerAccount, and returns
// the token and the key that signed it. the user itself is not changed.
func (u *UserData) sign(c *jwt.UserClaims) (string, *Key, error) {
	issuer := c.Issuer
	k, signingKey, err := u.AccountData.getKey(issuer)
	if err != nil {
		if !u.AccountData.Key.Matches(issuer) && !u.AccountData.Claim.SigningKeys.Contains(issuer) {
			// rotated out by another tool: the builder can't re-sign it
			return "", nil, fmt.Errorf("user %q is issued by %q, which is no longer a key of account %q: re-sign the user with a current account key, or delete it", u.Name(), CanonicalKeyID(issuer), u.AccountData.Name())
		}
		return "", nil, fmt.Errorf("user %q: the private key of issuer %q is not available", u.Name(), CanonicalKeyID(issuer))
	}
	if err := u.AccountData.requireSigningKey(signingKey, "users"); err != nil {
		return "", nil, err
	}
	c.IssuerAccount = u.AccountData.issuerAccountFor(k, signingKey)
	token, err := u.AccountData.Operator.SigningService.Sign(c, k)
	if err != nil {
		return "", nil, err
	}
	return token, k, nil
}

func (u *UserData) MaxSubscriptions() int64 {
	return u.Claim.Limits.Subs
}

func (u *UserData) SetMaxSubscriptions(max int64) error {
	if u.RejectEdits {
		return ErrUserIsScoped
	}
	u.Claim.Limits.Subs = max
	return u.update()
}

func (u *UserData) MaxPayload() int64 {
	return u.Claim.Limits.Payload
}

func (u *UserData) SetMaxPayload(max int64) error {
	if u.RejectEdits {
		return ErrUserIsScoped
	}
	u.Claim.Limits.Payload = max
	return u.update()
}

func (u *UserData) MaxData() int64 {
	return u.Claim.Limits.Data
}

func (u *UserData) SetMaxData(max int64) error {
	if u.RejectEdits {
		return ErrUserIsScoped
	}
	u.Claim.Limits.Data = max
	return u.update()
}

func (u *UserData) SetBearerToken(tf bool) error {
	if u.RejectEdits {
		return ErrUserIsScoped
	}
	u.Claim.BearerToken = tf
	return u.update()
}

func (u *UserData) BearerToken() bool {
	return u.Claim.BearerToken
}

func (u *UserData) ConnectionTypes() ConnectionTypes {
	v := &ConnectionTypesImpl{}
	v.rejectEdits = u.RejectEdits
	v.limits = &u.Claim.UserPermissionLimits
	v.accountData = u.AccountData
	v.userData = u
	return v
}

func (u *UserData) PubPermissions() Permissions {
	v := &PermissionsImpl{}
	v.rejectEdits = u.RejectEdits
	v.pub = true
	v.limits = &u.Claim.UserPermissionLimits
	v.accountData = u.AccountData
	v.userData = u
	return v
}

func (u *UserData) SubPermissions() Permissions {
	v := &PermissionsImpl{}
	v.rejectEdits = u.RejectEdits
	v.limits = &u.Claim.UserPermissionLimits
	v.accountData = u.AccountData
	v.userData = u
	return v
}

func (u *UserData) ResponsePermissions() ResponsePermissions {
	v := &ResponsePermissionsImpl{}
	v.rejectEdits = u.RejectEdits
	v.limits = &u.Claim.UserPermissionLimits
	v.accountData = u.AccountData
	v.userData = u
	return v
}

func (u *UserData) ConnectionSources() ConnectionSources {
	v := &ConnectionSourcesImpl{}
	v.rejectEdits = u.RejectEdits
	v.limits = &u.Claim.UserPermissionLimits
	v.accountData = u.AccountData
	v.userData = u
	return v
}

func (u *UserData) ConnectionTimes() ConnectionTimes {
	v := &ConnectionTimesImpl{}
	v.rejectEdits = u.RejectEdits
	v.accountData = u.AccountData
	v.userData = u
	v.limits = &u.Claim.UserPermissionLimits
	return v
}

func (u *UserData) Locale() string {
	return u.Claim.Limits.Locale
}

func (u *UserData) SetLocale(locale string) error {
	if u.RejectEdits {
		return ErrUserIsScoped
	}
	u.Claim.Limits.Locale = locale
	return u.update()
}

func (u *UserData) SetUserPermissionLimits(limits jwt.UserPermissionLimits) error {
	if u.RejectEdits {
		return ErrUserIsScoped
	}

	u.Claim.User.UserPermissionLimits = limits
	return u.update()
}

func (u *UserData) UserPermissionLimits() jwt.UserPermissionLimits {
	return u.Claim.User.UserPermissionLimits
}

func (u *UserData) Creds(expiry time.Duration) ([]byte, error) {
	if u.Key.Seed == nil {
		return nil, fmt.Errorf("user private key is not available")
	}
	if expiry <= 0 {
		return jwt.FormatUserConfig(u.Token, u.Key.Seed)
	}
	if u.BaseData.readOnly {
		return nil, fmt.Errorf("user is read-only")
	}
	// sign a copy with the expiry for these creds only; the user is unchanged.
	// encoding sets only top-level fields, so a shallow copy is enough.
	c := *u.Claim
	c.Expires = time.Now().Add(expiry).Unix()
	token, _, err := u.sign(&c)
	if err != nil {
		return nil, err
	}
	return jwt.FormatUserConfig(token, u.Key.Seed)
}

func (u *UserData) Issuer() string {
	return u.Claim.Issuer
}

// SetIssuer re-signs the user with key, which must be the account's principal
// key or one of its signing keys, given as a full public key or canonical ID.
// An empty key selects the principal key. Passing Issuer() re-signs with the
// current signer: new iat/jti, nothing else changes. Scope rules apply: a user
// can move to a scoped key only if its permissions and limits are the zero
// value, and a scoped user can't move to an unscoped key. On failure the user
// is unchanged.
func (u *UserData) SetIssuer(key string) error {
	if u.BaseData.readOnly {
		return fmt.Errorf("user is read-only")
	}
	a := u.AccountData
	if key == "" {
		key = a.Claim.PrincipalID()
	}
	id, err := CanonicalIDFor(key, nkeys.PrefixByteAccount)
	if err != nil {
		return err
	}
	k, signingKey, err := a.getKey(id)
	if err != nil {
		if a.Claim.SigningKeys.Contains(id) {
			return fmt.Errorf("user %q: the private key of signing key %q is not available", u.Name(), id)
		}
		return fmt.Errorf("user %q: %q is not the principal key or a signing key of account %q", u.Name(), id, a.Name())
	}
	if !a.canSignWith(k) {
		return fmt.Errorf("user %q: the private key of %q is not available", u.Name(), k.ID)
	}
	if err := a.requireSigningKey(signingKey, "users"); err != nil {
		return err
	}
	if err := checkAlgBinding(u.Algorithm(), k.Algorithm(), "user"); err != nil {
		return fmt.Errorf("user %q: %w", u.Name(), err)
	}

	_, toScoped := a.ScopedSigningKeys().Contains(k.Public)
	empty := u.Claim.HasEmptyPermissions()
	if toScoped && !empty {
		return fmt.Errorf("user %q has its own permissions and limits, which a scoped signing key does not allow: clear them first with SetUserPermissionLimits(jwt.UserPermissionLimits{}) (if the current signer can't sign, move to an unscoped signing key first)", u.Name())
	}
	if !toScoped && u.signerIsScoped(empty) {
		return fmt.Errorf("user %q is scoped: moving it to unscoped key %q would grant it full account access", u.Name(), k.ID)
	}

	restore := u.snapshot()
	rejectEdits := u.RejectEdits
	u.Claim.Issuer = k.ID
	u.RejectEdits = toScoped
	if err := u.update(); err != nil {
		restore()
		u.RejectEdits = rejectEdits
		return err
	}
	return nil
}

// Reissue gives the user a new identity key, signed by its current issuer, and
// returns the new public key. Name, claims and issuer are kept. On failure the
// user is unchanged.
func (u *UserData) Reissue(opts ReissueUserOptions) (string, error) {
	if u.BaseData.readOnly {
		return "", fmt.Errorf("user is read-only")
	}
	if u.Claim == nil || u.AccountData == nil || u.AccountData.Claim == nil {
		return "", fmt.Errorf("user claim or account is missing")
	}
	if u.Ephemeral && opts.NewKey == nil {
		return "", fmt.Errorf("user %q is ephemeral: its key was never stored, so reissue it with a NewKey", u.Name())
	}
	a := u.AccountData

	// the current issuer signs, under the same rules as SetIssuer
	issuer := u.Claim.Issuer
	k, signingKey, err := a.getKey(issuer)
	if err != nil {
		if !a.Key.Matches(issuer) && !a.Claim.SigningKeys.Contains(issuer) {
			return "", fmt.Errorf("user %q is issued by %q, which is no longer a key of account %q: re-sign the user with a current account key first", u.Name(), CanonicalKeyID(issuer), a.Name())
		}
		return "", fmt.Errorf("user %q: the private key of issuer %q is not available", u.Name(), CanonicalKeyID(issuer))
	}
	if !a.canSignWith(k) {
		return "", fmt.Errorf("user %q: the private key of issuer %q is not available", u.Name(), k.ID)
	}
	if err := a.requireSigningKey(signingKey, "users"); err != nil {
		return "", err
	}

	var newKey *Key
	if opts.NewKey != nil {
		// the user seed never goes through an external signer: it is always required
		newKey, err = suppliedKey(opts.NewKey, nkeys.PrefixByteUser, "user", false)
		if err != nil {
			return "", err
		}
	} else {
		alg := k.Algorithm()
		if alg == nkeys.AlgUnknown {
			alg = a.Algorithm()
		}
		if opts.Algorithm != nil {
			if err := checkAlgBinding(*opts.Algorithm, alg, "user"); err != nil {
				return "", fmt.Errorf("user %q: %w", u.Name(), err)
			}
		}
		newKey, err = newEntityKey(a.Operator.SigningService, nkeys.PrefixByteUser, alg, opts.Algorithm)
		if err != nil {
			return "", err
		}
		if len(newKey.Seed) == 0 {
			return "", fmt.Errorf("user %q: the new user key has no private seed", u.Name())
		}
	}
	if err := checkAlgBinding(newKey.Algorithm(), k.Algorithm(), "user"); err != nil {
		return "", fmt.Errorf("user %q: %w", u.Name(), err)
	}
	if newKey.ID == u.Claim.Subject {
		return "", fmt.Errorf("user %q: the new key must differ from the current user key", u.Name())
	}
	if owner, used := userKeyInUse(a.Operator, newKey.ID); used {
		return "", fmt.Errorf("user %q: the new key %q is already in use by user %q", u.Name(), newKey.ID, owner)
	}

	oldSubject := u.Claim.Subject
	oldKey := u.Key
	ephemeral := u.Ephemeral
	loaded := u.Loaded
	restore := u.snapshot()
	rollback := func() {
		restore()
		u.Key = oldKey
		u.Ephemeral = ephemeral
		u.Loaded = loaded
	}

	next, err := u.Claim.ChangeIdentity(newKey.Public)
	if err != nil {
		return "", err
	}
	u.Claim = next
	u.Key = newKey
	u.Ephemeral = false
	if err := u.update(); err != nil {
		rollback()
		return "", err
	}

	a.Operator.AddedKeys = append(a.Operator.AddedKeys, newKey)
	if !ephemeral && oldKey != nil {
		a.Operator.DeletedKeys = append(a.Operator.DeletedKeys, oldKey.ID)
	}
	u.ReplacedSubjects = append(u.ReplacedSubjects, oldSubject)
	return newKey.Public, nil
}

// userKeyInUse reports the name of a user, in any account the auth knows,
// whose current subject is id, or that is pending deletion with that subject.
func userKeyInUse(o *OperatorData, id string) (string, bool) {
	operators := []*OperatorData{o}
	if ai, ok := o.SigningService.(*AuthImpl); ok {
		operators = ai.operators
	}
	for _, op := range operators {
		for _, acc := range op.AccountDatas {
			for _, list := range [][]*UserData{acc.UserDatas, acc.DeletedUsers} {
				for _, other := range list {
					if other.Claim != nil && other.Claim.Subject == id {
						return other.Name(), true
					}
				}
			}
		}
	}
	return "", false
}

// signerIsScoped reports whether the user's current signer is a scoped key.
// A signer that is no longer a key of the account is unknown: a user with
// empty permissions then counts as scoped.
func (u *UserData) signerIsScoped(emptyPermissions bool) bool {
	if u.IsScoped() {
		return true
	}
	a := u.AccountData
	iss := u.Claim.Issuer
	known := a.Key.Matches(iss) || a.Claim.SigningKeys.Contains(iss)
	return !known && emptyPermissions
}

func (u *UserData) IssuerAccount() string {
	if u.Claim.IssuerAccount != "" {
		return u.Claim.IssuerAccount
	}
	return u.Claim.Issuer
}

func (u *UserData) Tags() Tags {
	return &UserTags{
		u: u,
	}
}

type UserTags struct {
	u *UserData
}

func (ut *UserTags) Add(tag ...string) error {
	if err := NotEmpty(tag...); err != nil {
		return err
	}
	ut.u.Claim.Tags.Add(tag...)
	return ut.u.update()
}

func (ut *UserTags) Remove(tag string) (bool, error) {
	ok := ut.u.Claim.Tags.Contains(tag)
	if ok {
		ut.u.Claim.Tags.Remove(tag)
		err := ut.u.update()
		return ok, err
	}
	return false, nil
}

func (ut *UserTags) Contains(tag string) bool {
	return ut.u.Claim.Tags.Contains(tag)
}

func (ut *UserTags) Set(tag ...string) error {
	if err := NotEmpty(tag...); err != nil {
		return err
	}
	ut.u.Claim.Tags = tag
	return ut.u.update()
}

func (ut *UserTags) All() ([]string, error) {
	return ut.u.Claim.Tags, nil
}
