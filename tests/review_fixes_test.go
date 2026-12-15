package tests

import (
	"encoding/json"
	"time"

	"github.com/nats-io/jwt/v2"
	authb "github.com/synadia-io/jwt-auth-builder.go"
	"github.com/synadia-io/jwt-auth-builder.go/providers/nsc"
)

// deleting a stored user and re-adding its name with a new key replaces it,
// and the store still loads
func (t *ProviderSuite) Test_DeleteThenReAddUserNameWithNewKey() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	t.Require().NoError(auth.Commit())
	oldSub := u.Subject()

	t.Require().NoError(a.Users().Delete("U"))
	u2, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	t.NotEqual(oldSub, u2.Subject())
	t.Require().NoError(auth.Commit())

	auth, err = authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	a = t.GetAccount(auth, "O", "A")
	t.Len(a.Users().List(), 1)
	got, err := a.Users().Get("U")
	t.Require().NoError(err)
	t.Equal(u2.Subject(), got.Subject())
	_, err = a.Users().Get(oldSub)
	t.ErrorIs(err, authb.ErrNotFound)
}

// deleting a stored user and re-adding its key under a new name keeps the
// new user, and the old name is gone
func (t *ProviderSuite) Test_DeleteThenReAddUserKeyWithNewName() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	t.Require().NoError(auth.Commit())
	seed := string(u.(*authb.UserData).Key.Seed)

	t.Require().NoError(a.Users().Delete("U"))
	v, err := a.Users().AddWithIdentity("V", "", seed)
	t.Require().NoError(err)
	t.Equal(u.Subject(), v.Subject())
	t.Require().NoError(auth.Commit())

	t.False(t.Store.UserExists("O", "A", "U"))
	t.True(t.Store.UserExists("O", "A", "V"))
	auth, err = authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	a = t.GetAccount(auth, "O", "A")
	t.Len(a.Users().List(), 1)
	got, err := a.Users().Get("V")
	t.Require().NoError(err)
	t.Equal(u.Subject(), got.Subject())
}

// Creds with an expiry signs a copy: the creds carry the expiry, the user
// doesn't change
func (t *ProviderSuite) Test_CredsWithExpiryLeavesUserUnchanged() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	t.Require().NoError(auth.Commit())
	ud := u.(*authb.UserData)
	token, modified, before := ud.Token, ud.Modified, *ud.Claim

	creds, err := u.Creds(time.Hour)
	t.Require().NoError(err)
	ct, err := jwt.ParseDecoratedJWT(creds)
	t.Require().NoError(err)
	uc, err := authb.DecodeUserClaimsForAccount(ct, a.(*authb.AccountData).Claim)
	t.Require().NoError(err)
	t.True(uc.Expires > time.Now().Unix())
	t.Equal(u.Subject(), uc.Subject)

	t.Equal(token, ud.Token)
	t.Equal(modified, ud.Modified)
	t.Equal(before, *ud.Claim)
	t.Zero(ud.Claim.Expires)

	// without an expiry the creds hold the user's own jwt
	creds, err = u.Creds(0)
	t.Require().NoError(err)
	ct, err = jwt.ParseDecoratedJWT(creds)
	t.Require().NoError(err)
	t.Equal(ud.Token, ct)
}

// a failed Creds call leaves the user's claim as it was
func (t *ProviderSuite) Test_CredsFailureRestoresClaim() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	sk, err := a.ScopedSigningKeys().Add()
	t.Require().NoError(err)
	_, err = a.Users().Add("U", sk)
	t.Require().NoError(err)
	t.Require().NoError(auth.Commit())

	// the user's signer is rotated out, so it can't be re-signed
	t.rotateOutAccountSigningKey("O", "A", sk)
	auth, err = authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	a = t.GetAccount(auth, "O", "A")
	u, err := a.Users().Get("U")
	t.Require().NoError(err)
	ud := u.(*authb.UserData)
	before := ud.Claim.Expires
	token := ud.Token

	_, err = u.Creds(time.Hour)
	t.Require().Error(err)
	t.Equal(before, ud.Claim.Expires)
	t.Equal(token, ud.Token)
}

func (t *ProviderSuite) Test_UnmarshalNullOperatorErrors() {
	auth, err := authb.NewAuth(nsc.NewNscProvider(t.T().TempDir(), t.T().TempDir()))
	t.Require().NoError(err)
	t.NotPanics(func() {
		err = json.Unmarshal([]byte(`{"operators":[null]}`), &auth)
	})
	t.ErrorContains(err, "operator 0 is null")
}
