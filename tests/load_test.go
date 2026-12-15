package tests

import (
	"os"
	"path/filepath"

	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/nats-io/nuid"
	authb "github.com/synadia-io/jwt-auth-builder.go"
)

// storedOperator loads what the provider has stored, bypassing the builder
// which refuses to remove a key that still issues something.
func (t *ProviderSuite) storedOperator(operator string) ([]*authb.OperatorData, *authb.OperatorData) {
	ops, err := t.Provider.Load()
	t.Require().NoError(err)
	for _, od := range ops {
		if od.EntityName == operator {
			return ops, od
		}
	}
	t.FailNow("operator not found")
	return nil, nil
}

// rotateOutAccountSigningKey removes sk from the stored account jwt without
// re-issuing the users it signed, as nsc lets a rotation leave them.
func (t *ProviderSuite) rotateOutAccountSigningKey(operator, account, sk string) {
	ops, od := t.storedOperator(operator)
	for _, ad := range od.AccountDatas {
		if ad.EntityName != account {
			continue
		}
		n := len(ad.Claim.SigningKeys)
		for k := range ad.Claim.SigningKeys {
			if authb.CanonicalKeyID(k) == sk {
				delete(ad.Claim.SigningKeys, k)
			}
		}
		t.Require().Len(ad.Claim.SigningKeys, n-1)
		token, err := ad.Claim.Encode(od.Key.Pair)
		t.Require().NoError(err)
		ad.Token = token
		ad.Modified = true
		t.Require().NoError(t.Provider.Store(ops))
		return
	}
	t.FailNow("account not found")
}

// rotateOutOperatorSigningKey removes sk from the stored operator jwt without
// re-issuing the accounts it signed.
func (t *ProviderSuite) rotateOutOperatorSigningKey(operator, sk string) {
	ops, od := t.storedOperator(operator)
	var keys []string
	for _, k := range od.Claim.SigningKeys {
		if authb.CanonicalKeyID(k) != sk {
			keys = append(keys, k)
		}
	}
	t.Require().Len(keys, len(od.Claim.SigningKeys)-1)
	od.Claim.SigningKeys = keys
	token, err := od.Claim.Encode(od.Key.Pair)
	t.Require().NoError(err)
	od.Token = token
	od.Modified = true
	t.Require().NoError(t.Provider.Store(ops))
}

func (t *ProviderSuite) Test_LoadUserWithRotatedOutSigner() {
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

	t.rotateOutAccountSigningKey("O", "A", sk)

	// the user is no longer trusted, but loads so that it can be fixed
	auth, err = authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	a = t.GetAccount(auth, "O", "A")
	u, err := a.Users().Get("U")
	t.Require().NoError(err)
	t.Equal(sk, u.Issuer())

	// edits say why they fail
	err = u.PubPermissions().SetAllow("x")
	t.Require().Error(err)
	t.Contains(err.Error(), "no longer a key of account")

	// and deleted
	t.Require().NoError(a.Users().Delete("U"))
	t.Require().NoError(auth.Commit())
	t.False(t.Store.UserExists("O", "A", "U"))
}

func (t *ProviderSuite) Test_LoadAccountWithRotatedOutSigner() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	sk, err := o.SigningKeys().Add()
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	t.Require().NoError(a.SetIssuer(sk))
	t.Require().NoError(auth.Commit())
	t.Equal(sk, t.Store.GetAccount("O", "A").Issuer)

	t.rotateOutOperatorSigningKey("O", sk)

	auth, err = authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	a = t.GetAccount(auth, "O", "A")
	t.Equal(sk, a.Issuer())

	// and deleted
	o, err = auth.Operators().Get("O")
	t.Require().NoError(err)
	t.Require().NoError(o.Accounts().Delete("A"))
	t.Require().NoError(auth.Commit())
	t.False(t.Store.AccountExists("O", "A"))
}

func (t *ProviderSuite) Test_NscStoresTrimmedNames() {
	if t.Kind != NscProvider {
		t.T().Skip("names are only paths in the nsc store")
	}
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add(" A ")
	t.Require().NoError(err)
	_, err = a.Users().Add(" U ", "")
	t.Require().NoError(err)
	t.Require().NoError(auth.Commit())
	t.True(t.Store.AccountExists("O", "A"))
	t.True(t.Store.UserExists("O", "A", "U"))

	// deletes in the same session find the stored files
	t.Require().NoError(a.Users().Delete(" U "))
	t.Require().NoError(auth.Commit())
	t.False(t.Store.UserExists("O", "A", "U"))
	t.Require().NoError(o.Accounts().Delete(" A "))
	t.Require().NoError(auth.Commit())
	t.False(t.Store.AccountExists("O", "A"))
}

func (t *ProviderSuite) Test_NscRejectsInvalidNames() {
	if t.Kind != NscProvider {
		t.T().Skip("names are only paths in the nsc store")
	}
	ts := t.Store.(*NscStore)
	for _, name := range []string{"a/b", `a\b`, "..", ".", "a\nb"} {
		auth, err := authb.NewAuth(t.Provider)
		t.Require().NoError(err)
		o, err := auth.Operators().Add("O" + nuid.Next())
		t.Require().NoError(err)
		a, err := o.Accounts().Add(name)
		if err != nil {
			// rejected by the builder already
			continue
		}
		err = auth.Commit()
		t.Error(err, name)
		t.Contains(err.Error(), "invalid account name", name)
		// nothing was written for the account
		t.False(ts.KeyExists(a.Subject()), name)
	}
	// "a/b" didn't create nested directories
	entries, err := os.ReadDir(ts.StoresDir())
	t.Require().NoError(err)
	for _, e := range entries {
		_, err := os.Stat(filepath.Join(ts.StoresDir(), e.Name(), store.Accounts, "a"))
		t.True(os.IsNotExist(err), e.Name())
	}
}

// a bad name in a later operator fails the commit before an earlier operator
// writes anything
func (t *ProviderSuite) Test_NscInvalidNameInLaterOperatorWritesNothing() {
	if t.Kind != NscProvider {
		t.T().Skip("names are only paths in the nsc store")
	}
	ts := t.Store.(*NscStore)
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o1, err := auth.Operators().Add("O1")
	t.Require().NoError(err)
	_, err = o1.Accounts().Add("A")
	t.Require().NoError(err)
	t.Require().NoError(auth.Commit())

	// O1 is modified first, then O2 has a name nsc can't store
	b, err := o1.Accounts().Add("B")
	t.Require().NoError(err)
	o2, err := auth.Operators().Add("O2")
	t.Require().NoError(err)
	_, err = o2.Accounts().Add("x/y")
	t.Require().NoError(err)

	err = auth.Commit()
	t.Require().Error(err)
	t.Contains(err.Error(), "invalid account name")
	t.False(t.Store.AccountExists("O1", "B"))
	t.False(ts.KeyExists(b.Subject()))
	t.False(t.Store.OperatorExists("O2"))
	t.False(ts.KeyExists(o2.Subject()))
}

// the operator directory uses the name as given, so surrounding control
// characters are refused rather than trimmed
func (t *ProviderSuite) Test_NscRejectsOperatorNameWithControlChars() {
	if t.Kind != NscProvider {
		t.T().Skip("names are only paths in the nsc store")
	}
	ts := t.Store.(*NscStore)
	for _, name := range []string{"O\n", "\tO", "O\r\n"} {
		auth, err := authb.NewAuth(t.Provider)
		t.Require().NoError(err)
		o, err := auth.Operators().Add(name)
		if err != nil {
			// rejected by the builder already
			continue
		}
		err = auth.Commit()
		t.Require().Error(err, "%q", name)
		t.Contains(err.Error(), "invalid operator name", "%q", name)
		t.False(ts.KeyExists(o.Subject()), "%q", name)
		_, err = os.Stat(filepath.Join(ts.StoresDir(), name))
		t.True(os.IsNotExist(err), "%q", name)
	}
}
