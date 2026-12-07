package tests

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nuid"
	"github.com/stretchr/testify/require"
	authb "github.com/synadia-io/jwt-auth-builder.go"
	"github.com/synadia-io/jwt-auth-builder.go/providers/kv"
	"github.com/synadia-io/jwt-auth-builder.go/providers/nsc"
)

func (t *ProviderSuite) Test_PQAdaptiveAlgorithmInheritance() {
	// 1. Greenfield default is ML-DSA-44 and inherits down the hierarchy.
	auth, err := authb.NewAuth(t.Provider)
	t.NoError(err)

	opDefault, err := auth.Operators().Add("PQ44")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, opDefault.Algorithm())

	accDefault, err := opDefault.Accounts().Add("A44")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, accDefault.Algorithm())

	skDefault, err := accDefault.ScopedSigningKeys().Add()
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, nkeys.Algorithm(skDefault))

	usrDefault, err := accDefault.Users().Add("U44", skDefault)
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, usrDefault.Algorithm())

	// 2. Classical Ed25519 operator inherits Ed25519 across accounts, signing keys, scopes, and users.
	opClassic, err := auth.Operators().AddWithAlg("Classic", nkeys.AlgEd25519)
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, opClassic.Algorithm())

	opClassicSK, err := opClassic.SigningKeys().Add()
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, nkeys.Algorithm(opClassicSK))

	accClassic, err := opClassic.Accounts().Add("AClassic")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, accClassic.Algorithm())

	// Classical accounts still verify with bare NewAccountFromJWT (no issuer key needed).
	roClassic, err := authb.NewAccountFromJWT(accClassic.JWT())
	t.NoError(err)
	t.Equal(accClassic.Subject(), roClassic.Subject())

	scopeClassic, err := accClassic.ScopedSigningKeys().AddScope("classic-role")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, nkeys.Algorithm(scopeClassic.Key()))

	usrClassic, err := accClassic.Users().Add("UClassic", scopeClassic.Key())
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, usrClassic.Algorithm())

	// 3. ML-DSA-65 operator inherits ML-DSA-65 across its subtree.
	op65, err := auth.Operators().AddWithAlg("PQ65", nkeys.AlgMLDSA65)
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, op65.Algorithm())

	acc65, err := op65.Accounts().Add("A65")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, acc65.Algorithm())

	usr65, err := acc65.Users().Add("U65", "")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, usr65.Algorithm())

	// Persist and reload everything across both NSC and KV providers.
	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	rClassic, err := auth.Operators().Get("Classic")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, rClassic.Algorithm())
	rClassicAcc, err := rClassic.Accounts().Get("AClassic")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, rClassicAcc.Algorithm())
	// Adding a new user after Reload still inherits Ed25519!
	rClassicUsr2, err := rClassicAcc.Users().Add("UClassic2", "")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, rClassicUsr2.Algorithm())

	r65, err := auth.Operators().Get("PQ65")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, r65.Algorithm())
}

func (t *ProviderSuite) Test_PQOperatorReissueAndAccountRollover() {
	auth, err := authb.NewAuth(t.Provider)
	t.NoError(err)

	// Start with a classical Ed25519 operator, SYS account, app account A, and classical user u_legacy.
	op, err := auth.Operators().AddWithAlg("RollOp", nkeys.AlgEd25519)
	t.NoError(err)
	origOpID := op.Subject()

	sys, err := op.Accounts().Add("SYS")
	t.NoError(err)
	origSysID := sys.Subject()
	t.NoError(op.SetSystemAccount(sys))

	acc, err := op.Accounts().Add("A")
	t.NoError(err)
	origAccID := acc.Subject()

	legacyUser, err := acc.Users().Add("u_legacy", "")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, legacyUser.Algorithm())

	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	op, err = auth.Operators().Get("RollOp")
	t.NoError(err)
	acc, err = op.Accounts().Get("A")
	t.NoError(err)

	// Rolling account A before operator is PQ must fail.
	err = acc.Rollover(authb.AccountRolloverOptions{})
	t.Error(err)
	t.Contains(err.Error(), "post-quantum operator")

	// Reissue operator from Ed25519 -> ML-DSA-44 retaining Ed25519 as a signing key.
	alg44 := nkeys.AlgMLDSA44
	t.NoError(op.Reissue(authb.ReissueOperatorOptions{
		Algorithm:           &alg44,
		ConvertToSigningKey: true,
	}))
	t.Equal(nkeys.AlgMLDSA44, op.Algorithm())
	t.NotEqual(origOpID, op.Subject())
	t.Contains(op.SigningKeys().List(), origOpID)

	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	op, err = auth.Operators().Get("RollOp")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, op.Algorithm())
	t.Len(auth.Operators().List(), 1)
	acc, err = op.Accounts().Get("A")
	t.NoError(err)
	sys, err = op.Accounts().Get("SYS")
	t.NoError(err)

	// Roll account A from Ed25519 -> ML-DSA-65 with AuthExpires set.
	alg65 := nkeys.AlgMLDSA65
	t.NoError(acc.Rollover(authb.AccountRolloverOptions{
		Algorithm:      &alg65,
		ConsentExpires: 48 * time.Hour,
		AuthExpires:    24 * time.Hour,
	}))
	rolledAccID := acc.Subject()
	t.Equal(nkeys.AlgMLDSA65, acc.Algorithm())
	t.NotEqual(origAccID, rolledAccID)
	preds := acc.Predecessors()
	t.Len(preds, 1)
	t.Equal(origAccID, preds[0].Account)
	t.Greater(preds[0].LinkedAt, int64(0))
	t.Greater(preds[0].AuthExpires, preds[0].LinkedAt)
	okSK, scoped := acc.ScopedSigningKeys().Contains(origAccID)
	t.True(okSK)
	t.False(scoped)

	// Add a new PQ user alongside the legacy Ed25519 user.
	pqUser, err := acc.Users().Add("u_pq", "")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, pqUser.Algorithm())

	// Roll SYS account and verify operator.SystemAccount updates automatically.
	t.NoError(sys.Rollover(authb.AccountRolloverOptions{Algorithm: &alg44}))
	t.NotEqual(origSysID, sys.Subject())
	sa, err := op.SystemAccount()
	t.NoError(err)
	t.NotNil(sa)
	t.Equal(sys.Subject(), sa.Subject())

	// Commit & Reload: both providers cleanly persist rolled accounts, users, and updated SYS!
	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	op, err = auth.Operators().Get("RollOp")
	t.NoError(err)
	t.Len(op.Accounts().List(), 2)

	// Lookup by current name, current ID, AND predecessor ID all resolve to the rolled account.
	accByName, err := op.Accounts().Get("A")
	t.NoError(err)
	accByPred, err := op.Accounts().Get(origAccID)
	t.NoError(err)
	t.Equal(rolledAccID, accByName.Subject())
	t.Equal(rolledAccID, accByPred.Subject())
	t.Len(accByName.Predecessors(), 1)
	t.Equal(preds[0].AuthExpires, accByName.Predecessors()[0].AuthExpires)

	// Both legacy Ed25519 user and new ML-DSA-65 user survived Reload!
	uLeg, err := accByName.Users().Get("u_legacy")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, uLeg.Algorithm())
	uPQ, err := accByName.Users().Get("u_pq")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, uPQ.Algorithm())

	// Multi-hop PQ -> PQ rollover (ML-DSA-65 -> ML-DSA-87).
	alg87 := nkeys.AlgMLDSA87
	t.NoError(accByName.Rollover(authb.AccountRolloverOptions{Algorithm: &alg87}))
	t.Equal(nkeys.AlgMLDSA87, accByName.Algorithm())
	t.Len(accByName.Predecessors(), 2)

	// Guardrails: cannot roll to classical Ed25519, cannot reuse another account's key,
	// cannot rotate operator back to Ed25519 when PQ accounts exist.
	ed := nkeys.AlgEd25519
	t.Error(accByName.Rollover(authb.AccountRolloverOptions{Algorithm: &ed}))
	t.Error(op.Reissue(authb.ReissueOperatorOptions{Algorithm: &ed}))

	sysAfter, err := op.SystemAccount()
	t.NoError(err)
	sysKey := sysAfter.(*authb.AccountData).Key
	t.Error(accByName.Rollover(authb.AccountRolloverOptions{NewKey: sysKey}))
}

func (t *ProviderSuite) Test_PQExternalAuthorizationWithXWing() {
	auth, err := authb.NewAuth(t.Provider)
	t.NoError(err)

	op, err := auth.Operators().Add("O")
	t.NoError(err)
	acc, err := op.Accounts().Add("A")
	t.NoError(err)
	authUser, err := acc.Users().Add("callout", "")
	t.NoError(err)

	xwing, err := authb.KeyForWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44)
	t.NoError(err)

	// Pass canonical user ID, Account object, and X-Wing public key.
	t.NoError(acc.SetExternalAuthorizationUser([]any{authUser.Subject()}, []any{acc}, xwing.Public))
	users, accounts, xk := acc.ExternalAuthorization()
	t.Equal([]string{authUser.Subject()}, users)
	t.Equal([]string{acc.Subject()}, accounts)
	t.Equal(xwing.Public, xk)

	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	op, err = auth.Operators().Get("O")
	t.NoError(err)
	acc, err = op.Accounts().Get("A")
	t.NoError(err)
	users, accounts, xk = acc.ExternalAuthorization()
	t.Equal([]string{authUser.Subject()}, users)
	t.Equal([]string{acc.Subject()}, accounts)
	t.Equal(xwing.Public, xk)
}

func Test_PQKvProviderXWingEncryption(t *testing.T) {
	ns := NewNatsServer(t, nil)
	defer ns.Shutdown()

	xwing, err := authb.KeyForWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44)
	require.NoError(t, err)

	p, err := kv.NewKvProvider(
		kv.NatsOptions(ns.Url),
		kv.Bucket(nuid.Next()),
		kv.EncryptKey(string(xwing.Seed)),
	)
	require.NoError(t, err)
	defer p.Destroy()

	auth, err := authb.NewAuth(p)
	require.NoError(t, err)

	op, err := auth.Operators().Add("XWingOp")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA44, op.Algorithm())

	acc, err := op.Accounts().Add("A")
	require.NoError(t, err)
	u, err := acc.Users().Add("U", "")
	require.NoError(t, err)
	require.NoError(t, auth.Commit())

	// Reload from X-Wing encrypted KV bucket and verify creds work.
	require.NoError(t, auth.Reload())
	op2, err := auth.Operators().Get("XWingOp")
	require.NoError(t, err)
	acc2, err := op2.Accounts().Get("A")
	require.NoError(t, err)
	u2, err := acc2.Users().Get("U")
	require.NoError(t, err)
	require.Equal(t, u.Subject(), u2.Subject())

	creds, err := u2.Creds(time.Hour)
	require.NoError(t, err)
	tok, err := jwt.ParseDecoratedJWT(creds)
	require.NoError(t, err)
	uc, err := authb.DecodeUserClaimsForAccount(tok, acc2.(*authb.AccountData).Claim)
	require.NoError(t, err)
	require.Equal(t, u.Subject(), uc.Subject)
}

func Test_PQOptionsAlgorithmAndEmbeddedServerRollover(t *testing.T) {
	ts := NewNscStore(t)
	defer ts.Cleanup()
	p := nsc.NewNscProvider(ts.StoresDir(), ts.KeysDir())

	// Options.Algorithm controls greenfield operator default.
	algEd := nkeys.AlgEd25519
	auth, err := authb.NewAuthWithOptions(p, &authb.Options{Algorithm: &algEd})
	require.NoError(t, err)

	op, err := auth.Operators().Add("E2E")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgEd25519, op.Algorithm())

	sys, err := op.Accounts().Add("SYS")
	require.NoError(t, err)
	require.NoError(t, op.SetSystemAccount(sys))

	acc, err := op.Accounts().Add("APP")
	require.NoError(t, err)
	uLegacy, err := acc.Users().Add("legacy", "")
	require.NoError(t, err)
	legacyCreds, err := uLegacy.Creds(0)
	require.NoError(t, err)

	// Reissue operator to ML-DSA-44 and roll APP account to ML-DSA-65.
	alg44 := nkeys.AlgMLDSA44
	require.NoError(t, op.Reissue(authb.ReissueOperatorOptions{
		Algorithm:           &alg44,
		ConvertToSigningKey: true,
	}))
	alg65 := nkeys.AlgMLDSA65
	require.NoError(t, acc.Rollover(authb.AccountRolloverOptions{
		Algorithm:   &alg65,
		AuthExpires: time.Hour,
	}))
	uPQ, err := acc.Users().Add("pq", "")
	require.NoError(t, err)
	pqCreds, err := uPQ.Creds(0)
	require.NoError(t, err)
	require.NoError(t, auth.Commit())

	// Generate MemResolver config and boot embedded PQ nats-server.
	confBytes, err := op.MemResolver()
	require.NoError(t, err)
	confPath := filepath.Join(t.TempDir(), "server.conf")
	fullConf := "port: -1\nhost: 127.0.0.1\n" + string(confBytes)
	require.NoError(t, os.WriteFile(confPath, []byte(fullConf), 0o600))

	opts, err := server.ProcessConfigFile(confPath)
	require.NoError(t, err)
	opts.NoLog = true
	opts.NoSigs = true

	ns := NewNatsServer(t, opts)
	defer ns.Shutdown()

	legacyCredsFile := filepath.Join(t.TempDir(), "legacy.creds")
	pqCredsFile := filepath.Join(t.TempDir(), "pq.creds")
	require.NoError(t, os.WriteFile(legacyCredsFile, legacyCreds, 0o600))
	require.NoError(t, os.WriteFile(pqCredsFile, pqCreds, 0o600))

	ncLegacy, err := nats.Connect(ns.Url, nats.UserCredentials(legacyCredsFile))
	require.NoError(t, err)
	defer ncLegacy.Close()

	ncPQ, err := nats.Connect(ns.Url, nats.UserCredentials(pqCredsFile))
	require.NoError(t, err)
	defer ncPQ.Close()

	sub, err := ncPQ.SubscribeSync("rollover.e2e")
	require.NoError(t, err)
	require.NoError(t, ncPQ.Flush())

	require.NoError(t, ncLegacy.Publish("rollover.e2e", []byte("hi-pq")))
	require.NoError(t, ncLegacy.Flush())

	msg, err := sub.NextMsg(2 * time.Second)
	require.NoError(t, err)
	require.Equal(t, "hi-pq", string(msg.Data))
}

func (t *ProviderSuite) Test_PQReviewHardening() {
	// 1. Whitespace-padded scoped signing key cannot bypass scoped-key enforcement in IssueClaim.
	auth, err := authb.NewAuth(t.Provider)
	t.NoError(err)
	op, err := auth.Operators().Add("H")
	t.NoError(err)
	acc, err := op.Accounts().Add("A")
	t.NoError(err)
	scope, err := acc.ScopedSigningKeys().AddScope("restricted")
	t.NoError(err)
	uk, err := authb.KeyFor(nkeys.PrefixByteUser)
	t.NoError(err)
	ar := jwt.NewAuthorizationResponseClaims(uk.ID)
	_, err = acc.IssueClaim(ar, "  "+scope.Key()+"  ")
	t.Error(err)
	t.Contains(err.Error(), "scoped keys can only issue user claims")

	// 2. Deleting a PQ signing key while a user is issued by it is refused; rotating persists across Reload.
	uScoped, err := acc.Users().Add("u_scoped", scope.Key())
	t.NoError(err)
	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	op, err = auth.Operators().Get("H")
	t.NoError(err)
	acc, err = op.Accounts().Get("A")
	t.NoError(err)
	_, err = acc.ScopedSigningKeys().Delete(scope.Key())
	t.Error(err)

	newSK, err := acc.ScopedSigningKeys().Rotate(scope.Key())
	t.NoError(err)
	t.NotEmpty(newSK)
	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	op, err = auth.Operators().Get("H")
	t.NoError(err)
	acc, err = op.Accounts().Get("A")
	t.NoError(err)
	uAfterRot, err := acc.Users().Get(uScoped.Name())
	t.NoError(err)
	t.Equal(newSK, uAfterRot.Issuer())

	// 3. Rollover with ConvertToSigningKey=false re-issues direct users and persists across Commit+Reload.
	uDirect, err := acc.Users().Add("u_direct", "")
	t.NoError(err)
	t.NoError(auth.Commit())
	keepFalse := false
	alg65 := nkeys.AlgMLDSA65
	t.NoError(acc.Rollover(authb.AccountRolloverOptions{
		Algorithm:           &alg65,
		ConvertToSigningKey: &keepFalse,
	}))
	t.Equal(acc.Subject(), uDirect.Issuer())
	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	op, err = auth.Operators().Get("H")
	t.NoError(err)
	acc, err = op.Accounts().Get("A")
	t.NoError(err)
	uDirectReloaded, err := acc.Users().Get("u_direct")
	t.NoError(err)
	t.Equal(acc.Subject(), uDirectReloaded.Issuer())

	// 4. Rolling an account and deleting it before Commit cleans up replaced subjects cleanly.
	accTemp, err := op.Accounts().Add("TempRoll")
	t.NoError(err)
	t.NoError(auth.Commit())
	t.NoError(accTemp.Rollover(authb.AccountRolloverOptions{Algorithm: &alg65}))
	t.NoError(op.Accounts().Delete("TempRoll"))
	t.NoError(auth.Commit())
	t.NoError(auth.Reload())
	op, err = auth.Operators().Get("H")
	t.NoError(err)
	_, err = op.Accounts().Get("TempRoll")
	t.ErrorIs(err, authb.ErrNotFound)

	// 5. Reissue rejects another managed operator's key, and Rollover rejects public-only NewKey locally.
	op2, err := auth.Operators().Add("H2")
	t.NoError(err)
	op2Key := op2.(*authb.OperatorData).Key
	t.Error(op.Reissue(authb.ReissueOperatorOptions{NewKey: op2Key}))

	pubOnlyKP, err := nkeys.FromPublicKey(acc.(*authb.AccountData).Key.Public)
	t.NoError(err)
	pubOnlyKey, err := authb.KeyFromNkey(pubOnlyKP)
	t.NoError(err)
	t.Error(acc.Rollover(authb.AccountRolloverOptions{NewKey: pubOnlyKey}))
}

func Test_PQReviewJSONAndExternalSignerHardening(t *testing.T) {
	ts := NewNscStore(t)
	defer ts.Cleanup()
	p := nsc.NewNscProvider(ts.StoresDir(), ts.KeysDir())

	// 1. Standalone AccountData/UserData UnmarshalJSON rejects unverified PQ tokens.
	auth, err := authb.NewAuth(p)
	require.NoError(t, err)
	op, err := auth.Operators().Add("J")
	require.NoError(t, err)
	acc, err := op.Accounts().Add("A")
	require.NoError(t, err)
	usr, err := acc.Users().Add("U", "")
	require.NoError(t, err)

	accJSON, err := json.Marshal(acc.(*authb.AccountData))
	require.NoError(t, err)
	var standaloneAcc authb.AccountData
	require.Error(t, json.Unmarshal(accJSON, &standaloneAcc))
	require.Nil(t, standaloneAcc.Claim)

	usrJSON, err := json.Marshal(usr.(*authb.UserData))
	require.NoError(t, err)
	var standaloneUsr authb.UserData
	require.Error(t, json.Unmarshal(usrJSON, &standaloneUsr))
	require.Nil(t, standaloneUsr.Claim)

	// 2. Nested OperatorData.UnmarshalJSON rejects an Ed25519 account signed by an unrelated operator!
	rogueOpKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	require.NoError(t, err)
	rogueAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	require.NoError(t, err)
	rogueAccPub, _ := rogueAccKP.PublicKey()
	rogueAC := jwt.NewAccountClaims(rogueAccPub)
	rogueAC.Name = "Rogue"
	rogueTok, err := rogueAC.Encode(rogueOpKP)
	require.NoError(t, err)
	rogueKey, err := authb.KeyFromNkey(rogueAccKP)
	require.NoError(t, err)

	tamperedOp := *op.(*authb.OperatorData)
	tamperedOp.AccountDatas = append([]*authb.AccountData(nil), tamperedOp.AccountDatas...)
	tamperedOp.AccountDatas = append(tamperedOp.AccountDatas, &authb.AccountData{
		BaseData: authb.BaseData{EntityName: "Rogue", Key: rogueKey, Token: rogueTok},
	})
	tamperedBytes, err := json.Marshal(&tamperedOp)
	require.NoError(t, err)
	var parsedOp authb.OperatorData
	require.Error(t, json.Unmarshal(tamperedBytes, &parsedOp))

	// 3. Legacy Options.KeysFn omitting Key.ID works seamlessly and rejects mismatched AddWithAlg.
	ts2 := NewNscStore(t)
	defer ts2.Cleanup()
	p2 := nsc.NewNscProvider(ts2.StoresDir(), ts2.KeysDir())
	legacyKeysFn := func(pre nkeys.PrefixByte) (*authb.Key, error) {
		kp, kerr := nkeys.CreatePairWithAlg(pre, nkeys.AlgMLDSA44)
		if kerr != nil {
			return nil, kerr
		}
		pub, _ := kp.PublicKey()
		seed, _ := kp.Seed()
		// Intentionally omit ID (legacy caller shape).
		return &authb.Key{Pair: kp, Public: pub, Seed: seed}, nil
	}
	authLegacy, err := authb.NewAuthWithOptions(p2, &authb.Options{KeysFn: legacyKeysFn})
	require.NoError(t, err)
	opLeg, err := authLegacy.Operators().Add("Leg")
	require.NoError(t, err)
	_, err = opLeg.Accounts().Add("A")
	require.NoError(t, err)
	_, err = authLegacy.Operators().AddWithAlg("WrongAlg", nkeys.AlgMLDSA65)
	require.Error(t, err)

	// 4. External SignFn supports Reissue and Rollover with public-only keys.
	ts3 := NewNscStore(t)
	defer ts3.Cleanup()
	p3 := nsc.NewNscProvider(ts3.StoresDir(), ts3.KeysDir())
	extKeys := make(map[string]nkeys.KeyPair)
	extSign := func(pub string, data []byte) ([]byte, error) {
		kp := extKeys[pub]
		if kp == nil {
			return nil, fmt.Errorf("missing key %s", pub)
		}
		return kp.Sign(data)
	}
	extKeyGen := func(pre nkeys.PrefixByte, alg nkeys.Alg) (*authb.Key, error) {
		k, kerr := authb.KeyForWithAlg(pre, alg)
		if kerr != nil {
			return nil, kerr
		}
		extKeys[k.Public] = k.Pair
		return authb.KeyFrom(k.Public)
	}
	authExt, err := authb.NewAuthWithOptions(p3, &authb.Options{
		KeysWithAlgFn: extKeyGen,
		SignFn:        extSign,
	})
	require.NoError(t, err)
	extOp, err := authExt.Operators().AddWithAlg("ExtOp", nkeys.AlgEd25519)
	require.NoError(t, err)
	extAcc, err := extOp.Accounts().Add("ExtAcc")
	require.NoError(t, err)
	alg44 := nkeys.AlgMLDSA44
	require.NoError(t, extOp.Reissue(authb.ReissueOperatorOptions{Algorithm: &alg44, ConvertToSigningKey: true}))
	require.NoError(t, extAcc.Rollover(authb.AccountRolloverOptions{Algorithm: &alg44}))
	require.Equal(t, nkeys.AlgMLDSA44, extAcc.Algorithm())
	require.Len(t, extAcc.Predecessors(), 1)
}
