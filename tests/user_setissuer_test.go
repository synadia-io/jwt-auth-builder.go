package tests

import (
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	authb "github.com/synadia-io/jwt-auth-builder.go"
)

// userState captures what a failed SetIssuer must leave unchanged.
type userState struct {
	issuer        string
	issuerAccount string
	token         string
	isScoped      bool
	limits        jwt.UserPermissionLimits
}

func stateOf(u authb.User) userState {
	return userState{
		issuer:        u.Issuer(),
		issuerAccount: u.(*authb.UserData).Claim.IssuerAccount,
		token:         u.JWT(),
		isScoped:      u.IsScoped(),
		limits:        u.UserPermissionLimits(),
	}
}

func (t *ProviderSuite) requireUnchanged(u authb.User, before userState, rejectEdits bool) {
	t.Equal(before, stateOf(u))
	t.Equal(rejectEdits, u.(*authb.UserData).RejectEdits)
}

// validates checks the user jwt against the account claim as the server would.
func (t *ProviderSuite) validates(a authb.Account, u authb.User) *jwt.UserClaims {
	ac := a.(*authb.AccountData).Claim
	uc, err := authb.DecodeUserClaimsForAccount(u.JWT(), ac)
	t.Require().NoError(err)
	t.Require().NoError(authb.ValidateUserClaimForAccount(ac, uc, false))
	return uc
}

func (t *ProviderSuite) Test_UserSetIssuerMovesAndReturns() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	sk, err := a.ScopedSigningKeys().Add()
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	t.Require().NoError(u.PubPermissions().SetAllow("x"))
	limits := u.UserPermissionLimits()
	t.Equal(a.Subject(), u.Issuer())
	t.Empty(u.(*authb.UserData).Claim.IssuerAccount)

	// to an unscoped signing key: permissions travel with the user
	t.Require().NoError(u.SetIssuer(sk))
	t.Equal(sk, u.Issuer())
	t.Equal(a.Subject(), u.(*authb.UserData).Claim.IssuerAccount)
	t.Equal(limits, u.UserPermissionLimits())
	t.False(u.IsScoped())
	t.validates(a, u)

	// back to the principal key, by full public key
	pub := a.(*authb.AccountData).Key.Public
	t.Require().NoError(u.SetIssuer(pub))
	t.Equal(a.Subject(), u.Issuer())
	t.Empty(u.(*authb.UserData).Claim.IssuerAccount)
	t.Equal(limits, u.UserPermissionLimits())

	// and to the signing key again, surviving commit and reload
	t.Require().NoError(u.SetIssuer(sk))
	t.Require().NoError(auth.Commit())
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	u, err = a.Users().Get("U")
	t.Require().NoError(err)
	t.Equal(sk, u.Issuer())
	t.Equal(a.Subject(), u.IssuerAccount())
	t.Equal(limits, u.UserPermissionLimits())
	t.validates(a, u)

	// empty key is the principal key
	t.Require().NoError(u.SetIssuer(""))
	t.Equal(a.Subject(), u.Issuer())
	t.Require().NoError(auth.Commit())
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	u, err = a.Users().Get("U")
	t.Require().NoError(err)
	t.Equal(a.Subject(), u.Issuer())
	t.Empty(u.(*authb.UserData).Claim.IssuerAccount)
}

func (t *ProviderSuite) Test_UserSetIssuerRefresh() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	sk, err := a.ScopedSigningKeys().Add()
	t.Require().NoError(err)
	u, err := a.Users().Add("U", sk)
	t.Require().NoError(err)
	t.Require().NoError(u.Tags().Add("t"))
	before := *u.(*authb.UserData).Claim

	time.Sleep(1100 * time.Millisecond)
	t.Require().NoError(u.SetIssuer(u.Issuer()))
	after := *u.(*authb.UserData).Claim
	t.Greater(after.IssuedAt, before.IssuedAt)
	t.NotEqual(before.ID, after.ID)

	// nothing else changes
	after.IssuedAt, after.ID = before.IssuedAt, before.ID
	t.Equal(before, after)
}

func (t *ProviderSuite) Test_UserSetIssuerIssuerAccountAfterAccountReissue() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	t.Empty(u.(*authb.UserData).Claim.IssuerAccount)

	_, err = a.Reissue(authb.ReissueOptions{})
	t.Require().NoError(err)
	principal := a.(*authb.AccountData).Claim.PrincipalID()
	t.NotEqual(a.Subject(), principal)

	// the new principal is not the account id, so IssuerAccount is set
	t.Require().NoError(u.SetIssuer(""))
	t.Equal(principal, u.Issuer())
	t.Equal(a.Subject(), u.(*authb.UserData).Claim.IssuerAccount)
	t.validates(a, u)

	t.Require().NoError(auth.Commit())
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	u, err = a.Users().Get("U")
	t.Require().NoError(err)
	t.Equal(principal, u.Issuer())
	t.Equal(a.Subject(), u.(*authb.UserData).Claim.IssuerAccount)
	t.validates(a, u)
}

func (t *ProviderSuite) Test_UserSetIssuerRefused() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	sk, err := a.ScopedSigningKeys().Add()
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	before := stateOf(u)

	// unknown key
	other := t.AccountKey()
	err = u.SetIssuer(other.Public)
	t.ErrorContains(err, "is not the principal key or a signing key")
	t.ErrorContains(err, other.ID)
	t.requireUnchanged(u, before, false)

	// not an account key at all
	t.Error(u.SetIssuer(t.UserKey().Public))
	t.requireUnchanged(u, before, false)

	// a signing key whose seed is missing, as when a provider loads an
	// account signing key it has no private key for
	ad := a.(*authb.AccountData)
	sks := ad.AccountSigningKeys
	ad.AccountSigningKeys = nil
	err = u.SetIssuer(sk)
	t.ErrorContains(err, "private key")
	t.ErrorContains(err, sk)
	t.requireUnchanged(u, before, false)
	ad.AccountSigningKeys = sks

	// the principal key whose seed is missing
	t.Require().NoError(u.SetIssuer(sk))
	before = stateOf(u)
	principal := ad.Key
	pub, err := authb.KeyFrom(principal.Public, nkeys.PrefixByteAccount)
	t.Require().NoError(err)
	ad.Key = pub
	err = u.SetIssuer("")
	t.ErrorContains(err, "private key")
	t.ErrorContains(err, principal.ID)
	t.requireUnchanged(u, before, false)
	ad.Key = principal
}

func (t *ProviderSuite) Test_UserSetIssuerRefusesClassicalSignerForPQUser() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	t.True(a.Algorithm().IsPostQuantum())
	edSK, err := a.ScopedSigningKeys().Add(authb.SigningKeyOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	t.True(u.Algorithm().IsPostQuantum())
	before := stateOf(u)

	err = u.SetIssuer(edSK)
	t.ErrorContains(err, "requires a post-quantum signer")
	t.requireUnchanged(u, before, false)

	// a classical user can move to it
	ed, err := a.Users().Add("ED", "", authb.UserOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.Require().NoError(err)
	t.Require().NoError(ed.SetIssuer(edSK))
	t.Equal(edSK, ed.Issuer())
	t.validates(a, ed)
}

func (t *ProviderSuite) Test_UserSetIssuerStrictAccountRefusesPrincipal() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	sk, err := a.ScopedSigningKeys().Add()
	t.Require().NoError(err)
	u, err := a.Users().Add("U", sk)
	t.Require().NoError(err)
	t.Require().NoError(a.SetStrictSigningKeyUsage(true))
	before := stateOf(u)

	t.ErrorContains(u.SetIssuer(""), "signed with a signing key")
	t.requireUnchanged(u, before, false)
	t.ErrorContains(u.SetIssuer(a.Subject()), "signed with a signing key")
	t.requireUnchanged(u, before, false)
	t.NoError(u.SetIssuer(sk))
}

func (t *ProviderSuite) Test_UserSetIssuerStrictOperatorRefusesPrincipal() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	osk, err := o.SigningKeys().Add()
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	t.Require().NoError(a.SetIssuer(osk))
	sk, err := a.ScopedSigningKeys().Add()
	t.Require().NoError(err)
	u, err := a.Users().Add("U", sk)
	t.Require().NoError(err)
	t.Require().NoError(o.SetStrictSigningKeyUsage(true))
	t.False(a.StrictSigningKeyUsage())
	before := stateOf(u)

	t.ErrorContains(u.SetIssuer(""), "signed with a signing key")
	t.requireUnchanged(u, before, false)
	t.NoError(u.SetIssuer(sk))
}

func (t *ProviderSuite) Test_UserSetIssuerScopeRules() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	sk, err := a.ScopedSigningKeys().Add()
	t.Require().NoError(err)
	r1, err := a.ScopedSigningKeys().AddScope("r1")
	t.Require().NoError(err)
	r2, err := a.ScopedSigningKeys().AddScope("r2")
	t.Require().NoError(err)

	// scoped -> scoped: the user takes the new scope
	s, err := a.Users().Add("S", r1.Key())
	t.Require().NoError(err)
	t.True(s.IsScoped())
	t.Require().NoError(s.SetIssuer(r2.Key()))
	t.Equal(r2.Key(), s.Issuer())
	t.True(s.IsScoped())
	t.True(s.(*authb.UserData).RejectEdits)
	t.Equal(jwt.UserPermissionLimits{}, s.(*authb.UserData).UserPermissionLimits())
	t.validates(a, s)

	// scoped -> unscoped: refused
	before := stateOf(s)
	err = s.SetIssuer(sk)
	t.ErrorContains(err, "full account access")
	t.requireUnchanged(s, before, true)
	err = s.SetIssuer("")
	t.ErrorContains(err, "full account access")
	t.requireUnchanged(s, before, true)

	// unscoped default user -> scoped: refused until cleared
	u, err := a.Users().Add("U", sk)
	t.Require().NoError(err)
	t.False(u.(*authb.UserData).RejectEdits)
	before = stateOf(u)
	err = u.SetIssuer(r1.Key())
	t.ErrorContains(err, "SetUserPermissionLimits(jwt.UserPermissionLimits{})")
	t.requireUnchanged(u, before, false)

	t.Require().NoError(u.SetUserPermissionLimits(jwt.UserPermissionLimits{}))
	t.Require().NoError(u.SetIssuer(r1.Key()))
	t.True(u.IsScoped())
	t.True(u.(*authb.UserData).RejectEdits)
	t.ErrorIs(u.SetLocale("x"), authb.ErrUserIsScoped)
	t.validates(a, u)

	// an unscoped key to another unscoped key: edits stay allowed
	p, err := a.Users().Add("P", "")
	t.Require().NoError(err)
	t.Require().NoError(p.SetIssuer(sk))
	t.False(p.(*authb.UserData).RejectEdits)
	t.NoError(p.SetLocale("x"))

	// RejectEdits survives commit and reload
	t.Require().NoError(auth.Commit())
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	u, err = a.Users().Get("U")
	t.Require().NoError(err)
	t.True(u.IsScoped())
	t.True(u.(*authb.UserData).RejectEdits)
}

func (t *ProviderSuite) Test_UserSetIssuerRotatedOutSignerCountsAsScoped() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	gone, err := a.ScopedSigningKeys().Add()
	t.Require().NoError(err)
	sk, err := a.ScopedSigningKeys().Add()
	t.Require().NoError(err)
	r, err := a.ScopedSigningKeys().AddScope("r")
	t.Require().NoError(err)
	u, err := a.Users().Add("U", gone)
	t.Require().NoError(err)
	t.Require().NoError(u.SetUserPermissionLimits(jwt.UserPermissionLimits{}))
	p, err := a.Users().Add("P", gone)
	t.Require().NoError(err)
	t.Require().NoError(p.PubPermissions().SetAllow("x"))
	t.Require().NoError(auth.Commit())

	t.rotateOutAccountSigningKey("O", "A", gone)

	auth, err = authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	a = t.GetAccount(auth, "O", "A")

	// empty permissions under an unknown signer: may have been scoped
	u, err = a.Users().Get("U")
	t.Require().NoError(err)
	t.Equal(gone, u.Issuer())
	before := stateOf(u)
	rejectEdits := u.(*authb.UserData).RejectEdits
	// a refresh needs the signer, which is gone
	t.ErrorContains(u.SetIssuer(u.Issuer()), "not the principal key or a signing key")
	t.requireUnchanged(u, before, rejectEdits)
	t.ErrorContains(u.SetIssuer(sk), "full account access")
	t.requireUnchanged(u, before, rejectEdits)
	t.ErrorContains(u.SetIssuer(""), "full account access")
	t.requireUnchanged(u, before, rejectEdits)
	t.Require().NoError(u.SetIssuer(r.Key()))
	t.True(u.IsScoped())
	t.validates(a, u)

	// own permissions under an unknown signer: unscoped
	p, err = a.Users().Get("P")
	t.Require().NoError(err)
	t.Require().NoError(p.SetIssuer(sk))
	t.False(p.IsScoped())
	t.Equal([]string{"x"}, []string(p.UserPermissionLimits().Pub.Allow))
	t.validates(a, p)

	t.Require().NoError(auth.Commit())
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	u, err = a.Users().Get("U")
	t.Require().NoError(err)
	t.Equal(r.Key(), u.Issuer())
	p, err = a.Users().Get("P")
	t.Require().NoError(err)
	t.Equal(sk, p.Issuer())
}

func (t *ProviderSuite) Test_UserSetIssuerRevokedUser() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	sk, err := a.ScopedSigningKeys().Add()
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	t.Require().NoError(a.Revocations().Add(u.Subject(), time.Now()))
	entries := a.Revocations().List()
	t.Require().Len(entries, 1)
	ac := a.(*authb.AccountData).Claim
	t.True(ac.IsClaimRevoked(u.(*authb.UserData).Claim))

	time.Sleep(1100 * time.Millisecond)
	t.Require().NoError(u.SetIssuer(sk))
	uc := t.validates(a, u)
	ac = a.(*authb.AccountData).Claim
	t.False(ac.IsClaimRevoked(uc))
	t.Equal(entries, a.Revocations().List())

	t.Require().NoError(auth.Commit())
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	t.Equal(entries[0].PublicKey(), a.Revocations().List()[0].PublicKey())
	t.Equal(entries[0].At(), a.Revocations().List()[0].At())
}

func (t *ProviderSuite) Test_UserSetIssuerEphemeralUser() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	sk, err := a.ScopedSigningKeys().Add()
	t.Require().NoError(err)
	uk, err := authb.KeyFor(nkeys.PrefixByteUser)
	t.Require().NoError(err)
	u, err := a.Users().AddWithIdentity("E", "", uk.Public)
	t.Require().NoError(err)
	t.True(u.(*authb.UserData).Ephemeral)

	// the account key signs, so a user without a seed can be re-signed
	t.Require().NoError(u.SetIssuer(sk))
	t.Equal(sk, u.Issuer())
	t.True(u.(*authb.UserData).Ephemeral)
	t.validates(a, u)
	t.Require().NoError(auth.Commit())
	t.False(t.Store.UserExists("O", "A", "E"))
}

func (t *ProviderSuite) Test_UserSetIssuerAcceptsFullPQPublicKey() {
	pq := nkeys.AlgMLDSA65
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O", authb.OperatorOptions{Algorithm: &pq})
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	sk, err := a.ScopedSigningKeys().Add()
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "")
	t.Require().NoError(err)

	var full string
	for _, k := range a.(*authb.AccountData).AccountSigningKeys {
		if k.ID == sk {
			full = k.Public
		}
	}
	t.Require().NotEmpty(full)
	t.NotEqual(sk, full)
	t.Require().NoError(u.SetIssuer(full))
	t.Equal(sk, u.Issuer())
	t.validates(a, u)
}
