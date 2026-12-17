package tests

import (
	"context"
	"fmt"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	authb "github.com/synadia-io/jwt-auth-builder.go"
	"github.com/synadia-io/jwt-auth-builder.go/providers/kv"
)

// kvUserSubjects returns the subjects of the user entries stored for account.
func (t *ProviderSuite) kvUserSubjects(account string) []string {
	m, err := t.Provider.(*kv.KvProvider).GetChildren(account)
	t.Require().NoError(err)
	var subs []string
	for k := range m {
		subs = append(subs, k)
	}
	return subs
}

// claimsWithoutIdentity blanks the fields a reissue is expected to change.
func claimsWithoutIdentity(u authb.User) jwt.UserClaims {
	c := *u.(*authb.UserData).Claim
	c.Subject, c.PublicKey, c.ID, c.IssuedAt = "", "", "", 0
	return c
}

func (t *ProviderSuite) Test_UserReissue() {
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
	t.Require().NoError(u.PubPermissions().SetAllow("x"))
	t.Require().NoError(u.Tags().Add("t"))
	t.Require().NoError(auth.Commit())

	oldSub := u.Subject()
	before := claimsWithoutIdentity(u)
	pub, err := u.Reissue(authb.ReissueUserOptions{})
	t.Require().NoError(err)
	t.NotEqual(oldSub, u.Subject())
	t.Equal(authb.CanonicalKeyID(pub), u.Subject())
	t.Equal("U", u.Name())
	t.Equal(sk, u.Issuer())
	t.Equal(before, claimsWithoutIdentity(u))
	t.validates(a, u)
	od := o.(*authb.OperatorData)
	t.Contains(od.DeletedKeys, oldSub)
	t.Equal(u.Subject(), od.AddedKeys[len(od.AddedKeys)-1].ID)
	t.Equal([]string{oldSub}, u.(*authb.UserData).ReplacedSubjects)

	t.Require().NoError(auth.Commit())
	t.True(t.Store.KeyExists(u.Subject()))
	t.False(t.Store.KeyExists(oldSub))
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	t.Len(a.Users().List(), 1)
	u, err = a.Users().Get("U")
	t.Require().NoError(err)
	t.Equal(authb.CanonicalKeyID(pub), u.Subject())
	t.Equal(before, claimsWithoutIdentity(u))
	t.validates(a, u)

	switch t.Kind {
	case KvProvider:
		t.Equal([]string{u.Subject()}, t.kvUserSubjects(a.Subject()))
	case NscProvider:
		// the user's jwt file holds the new identity
		t.Equal(u.Subject(), t.Store.GetUser("O", "A", "U").Subject)
	}
}

func (t *ProviderSuite) Test_UserReissueAlgorithm() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O", authb.OperatorOptions{Algorithm: algPtr(nkeys.AlgMLDSA65)})
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A", authb.AccountOptions{Algorithm: algPtr(nkeys.AlgMLDSA65)})
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "", authb.UserOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.Require().NoError(err)
	t.Equal(nkeys.AlgEd25519, u.Algorithm())

	// default follows the signer, not the old user key
	_, err = u.Reissue(authb.ReissueUserOptions{})
	t.Require().NoError(err)
	t.Equal(nkeys.AlgMLDSA65, u.Algorithm())
	t.validates(a, u)

	// an explicit Ed25519 under a pq signer is allowed
	_, err = u.Reissue(authb.ReissueUserOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.Require().NoError(err)
	t.Equal(nkeys.AlgEd25519, u.Algorithm())
	t.validates(a, u)

	t.Require().NoError(auth.Commit())
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	u, err = a.Users().Get("U")
	t.Require().NoError(err)
	t.Equal(nkeys.AlgEd25519, u.Algorithm())

	// a pq user under a classical signer is refused
	oEd, err := auth.Operators().Add("OED", authb.OperatorOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.Require().NoError(err)
	aEd, err := oEd.Accounts().Add("A")
	t.Require().NoError(err)
	uEd, err := aEd.Users().Add("U", "")
	t.Require().NoError(err)
	t.Equal(nkeys.AlgEd25519, uEd.Algorithm())
	before := stateOf(uEd)
	sub := uEd.Subject()
	_, err = uEd.Reissue(authb.ReissueUserOptions{Algorithm: algPtr(nkeys.AlgMLDSA44)})
	t.Error(err)
	t.Equal(before, stateOf(uEd))
	t.Equal(sub, uEd.Subject())
	pqKey, err := authb.KeyForWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	t.Require().NoError(err)
	_, err = uEd.Reissue(authb.ReissueUserOptions{NewKey: pqKey})
	t.Error(err)
	t.Equal(before, stateOf(uEd))
}

func (t *ProviderSuite) Test_UserReissueNewKey() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	other, err := a.Users().Add("V", "")
	t.Require().NoError(err)

	k := t.UserKey()
	pub, err := u.Reissue(authb.ReissueUserOptions{NewKey: k})
	t.Require().NoError(err)
	t.Equal(k.Public, pub)
	t.Equal(k.ID, u.Subject())

	before := stateOf(u)
	od := o.(*authb.OperatorData)
	added, deleted := len(od.AddedKeys), len(od.DeletedKeys)

	// a key in use by another user
	vk := other.(*authb.UserData).Key
	_, err = u.Reissue(authb.ReissueUserOptions{NewKey: vk})
	t.ErrorContains(err, "already in use")
	// the current key
	_, err = u.Reissue(authb.ReissueUserOptions{NewKey: k})
	t.Error(err)
	// a key without its seed
	pubOnly, err := authb.KeyFrom(t.UserKey().Public, nkeys.PrefixByteUser)
	t.Require().NoError(err)
	_, err = u.Reissue(authb.ReissueUserOptions{NewKey: pubOnly})
	t.Error(err)
	// a key of a user in another operator
	o2, err := auth.Operators().Add("O2")
	t.Require().NoError(err)
	a2, err := o2.Accounts().Add("A2")
	t.Require().NoError(err)
	w, err := a2.Users().Add("W", "")
	t.Require().NoError(err)
	_, err = u.Reissue(authb.ReissueUserOptions{NewKey: w.(*authb.UserData).Key})
	t.ErrorContains(err, "already in use")

	t.Equal(before, stateOf(u))
	t.Equal(k.ID, u.Subject())
	t.Equal(added, len(od.AddedKeys))
	t.Equal(deleted, len(od.DeletedKeys))

	t.Require().NoError(auth.Commit())
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	u, err = a.Users().Get("U")
	t.Require().NoError(err)
	t.Equal(k.ID, u.Subject())
	t.True(t.Store.KeyExists(k.ID))
}

func (t *ProviderSuite) Test_UserReissueEphemeral() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	uk := t.UserKey()
	u, err := a.Users().AddWithIdentity("E", "", uk.Public)
	t.Require().NoError(err)
	t.True(u.(*authb.UserData).Ephemeral)

	before := stateOf(u)
	_, err = u.Reissue(authb.ReissueUserOptions{})
	t.ErrorContains(err, "ephemeral")
	t.Equal(before, stateOf(u))

	// with a NewKey the user is stored from then on
	k := t.UserKey()
	_, err = u.Reissue(authb.ReissueUserOptions{NewKey: k})
	t.Require().NoError(err)
	t.False(u.(*authb.UserData).Ephemeral)
	od := o.(*authb.OperatorData)
	t.NotContains(od.DeletedKeys, uk.ID)

	t.Require().NoError(auth.Commit())
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	u, err = a.Users().Get("E")
	t.Require().NoError(err)
	t.Equal(k.ID, u.Subject())
	t.validates(a, u)
}

func (t *ProviderSuite) Test_UserReissueScoped() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	scope, err := a.ScopedSigningKeys().AddScope("r")
	t.Require().NoError(err)
	t.Require().NoError(scope.PubPermissions().SetAllow("x"))
	u, err := a.Users().Add("U", scope.Key())
	t.Require().NoError(err)
	t.True(u.IsScoped())

	_, err = u.Reissue(authb.ReissueUserOptions{})
	t.Require().NoError(err)
	t.True(u.IsScoped())
	t.True(u.(*authb.UserData).RejectEdits)
	t.Equal(scope.Key(), u.Issuer())
	t.True(u.(*authb.UserData).Claim.HasEmptyPermissions())
	t.validates(a, u)

	t.Require().NoError(auth.Commit())
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	u, err = a.Users().Get("U")
	t.Require().NoError(err)
	t.True(u.IsScoped())
	t.True(u.(*authb.UserData).RejectEdits)
	t.ErrorIs(u.SetLocale("x"), authb.ErrUserIsScoped)
	t.validates(a, u)
}

func (t *ProviderSuite) Test_UserReissueThenDelete() {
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

	_, err = u.Reissue(authb.ReissueUserOptions{})
	t.Require().NoError(err)
	newSub := u.Subject()
	t.Require().NoError(a.Users().Delete("U"))
	t.Require().NoError(auth.Commit())

	// the store still loads, with nothing left of the user
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	t.Empty(a.Users().List())
	t.False(t.Store.KeyExists(oldSub))
	t.False(t.Store.KeyExists(newSub))
	switch t.Kind {
	case KvProvider:
		t.Empty(t.kvUserSubjects(a.Subject()))
	case NscProvider:
		t.False(t.Store.UserExists("O", "A", "U"))
	}
}

func (t *ProviderSuite) Test_UserReissueTwiceBeforeCommit() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	t.Require().NoError(auth.Commit())
	s0 := u.Subject()

	_, err = u.Reissue(authb.ReissueUserOptions{})
	t.Require().NoError(err)
	s1 := u.Subject()
	_, err = u.Reissue(authb.ReissueUserOptions{})
	t.Require().NoError(err)
	s2 := u.Subject()
	t.Require().NoError(auth.Commit())

	t.False(t.Store.KeyExists(s0))
	t.False(t.Store.KeyExists(s1))
	t.True(t.Store.KeyExists(s2))
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	t.Len(a.Users().List(), 1)
	u, err = a.Users().Get("U")
	t.Require().NoError(err)
	t.Equal(s2, u.Subject())
	if t.Kind == KvProvider {
		t.Equal([]string{s2}, t.kvUserSubjects(a.Subject()))
	}
}

func (t *ProviderSuite) Test_UserReissueRevokedUser() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	u, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	oldSub := u.Subject()
	t.Require().NoError(a.Revocations().Add(oldSub, time.Now()))
	entries := a.Revocations().List()
	t.Require().Len(entries, 1)

	_, err = u.Reissue(authb.ReissueUserOptions{})
	t.Require().NoError(err)
	uc := t.validates(a, u)
	t.False(a.(*authb.AccountData).Claim.IsClaimRevoked(uc))
	t.Equal(entries, a.Revocations().List())

	t.Require().NoError(auth.Commit())
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	t.Require().Len(a.Revocations().List(), 1)
	t.Equal(entries[0].PublicKey(), a.Revocations().List()[0].PublicKey())
	ok, err := a.Revocations().Contains(oldSub)
	t.Require().NoError(err)
	t.True(ok)
}

func (t *ProviderSuite) Test_UserReissueFailureLeavesUserUnchanged() {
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
	v, err := a.Users().Add("V", sk)
	t.Require().NoError(err)
	t.Require().NoError(auth.Commit())

	od := o.(*authb.OperatorData)
	check := func(u authb.User, opts authb.ReissueUserOptions) {
		before := stateOf(u)
		sub, key := u.Subject(), u.(*authb.UserData).Key
		added, deleted := len(od.AddedKeys), len(od.DeletedKeys)
		_, err := u.Reissue(opts)
		t.Error(err)
		t.Equal(before, stateOf(u))
		t.Equal(sub, u.Subject())
		t.Equal(key, u.(*authb.UserData).Key)
		t.Empty(u.(*authb.UserData).ReplacedSubjects)
		t.Equal(added, len(od.AddedKeys))
		t.Equal(deleted, len(od.DeletedKeys))
	}

	// a key in use by another user
	check(u, authb.ReissueUserOptions{NewKey: v.(*authb.UserData).Key})

	// an unknown algorithm
	check(u, authb.ReissueUserOptions{Algorithm: algPtr(nkeys.AlgUnknown)})

	// the signer's private key is missing
	t.Store.DeleteKey(sk)
	t.Require().NoError(auth.Reload())
	a = t.GetAccount(auth, "O", "A")
	v, err = a.Users().Get("V")
	t.Require().NoError(err)
	o, err = auth.Operators().Get("O")
	t.Require().NoError(err)
	od = o.(*authb.OperatorData)
	check(v, authb.ReissueUserOptions{})
}

func (t *ProviderSuite) Test_KvLoadsDuplicateUserNames() {
	if t.Kind != KvProvider {
		t.T().Skip("kv only")
	}
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	_, err = a.Users().Add("U", "")
	t.Require().NoError(err)
	t.Require().NoError(auth.Commit())

	// a second entry named U, as a failed cleanup would leave behind
	p := t.Provider.(*kv.KvProvider)
	k := t.UserKey()
	t.Require().NoError(p.PutKey(k))
	uc := jwt.NewUserClaims(k.Public)
	uc.Name = "U"
	token, err := uc.Encode(a.(*authb.AccountData).Key.Pair)
	t.Require().NoError(err)
	_, err = p.Kv.Put(context.Background(), fmt.Sprintf("%s.%s", a.Subject(), k.ID), []byte(token))
	t.Require().NoError(err)

	// kv keys users by id, so both load
	auth, err = authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err = auth.Operators().Get("O")
	t.Require().NoError(err)
	a, err = o.Accounts().Get("A")
	t.Require().NoError(err)
	t.Len(a.Users().List(), 2)
}

func (t *ProviderSuite) Test_StoreUsersWithSameName() {
	auth, err := authb.NewAuth(t.Provider)
	t.Require().NoError(err)
	o, err := auth.Operators().Add("O")
	t.Require().NoError(err)
	a, err := o.Accounts().Add("A")
	t.Require().NoError(err)
	u1, err := a.Users().Add("U", "")
	t.Require().NoError(err)
	t.Require().NoError(auth.Commit())
	u2, err := a.Users().Add("U", "")
	t.Require().NoError(err)

	err = auth.Commit()
	if t.Kind != NscProvider {
		// kv keys users by id
		t.Require().NoError(err)
		return
	}
	// nsc files users by name: the second would overwrite the first
	t.ErrorContains(err, `account "A" has two users named "U"`)
	t.ErrorContains(err, u1.Subject())
	t.ErrorContains(err, u2.Subject())
	t.True(t.Store.UserExists("O", "A", "U"))
	t.Equal(u1.Subject(), t.Store.GetUser("O", "A", "U").Subject)
	t.False(t.Store.KeyExists(u2.Subject()))
}
