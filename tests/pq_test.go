package tests

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"
	nscstore "github.com/nats-io/nsc/v2/cmd/store"
	"github.com/nats-io/nuid"
	"github.com/stretchr/testify/require"
	authb "github.com/synadia-io/jwt-auth-builder.go"
	"github.com/synadia-io/jwt-auth-builder.go/providers/kv"
	"github.com/synadia-io/jwt-auth-builder.go/providers/nsc"
)

func boolPtr(v bool) *bool { return &v }
func algPtr(a nkeys.Alg) *nkeys.Alg {
	return &a
}

func (t *ProviderSuite) Test_PQGreenfieldDefaultsAndAlgInheritance() {
	// Default greenfield operator uses ML-DSA-44; accounts, signing keys, and users inherit it.
	auth, err := authb.NewAuth(t.Provider)
	t.NoError(err)

	o, err := auth.Operators().Add("PQ_OP")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, o.Algorithm())
	t.Len(o.Subject(), 60)

	osk, err := o.SigningKeys().Add()
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, nkeys.Algorithm(osk))

	a, err := o.Accounts().Add("PQ_ACC")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, a.Algorithm())
	t.Len(a.Subject(), 60)

	ask, err := a.ScopedSigningKeys().Add()
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, nkeys.Algorithm(ask))

	u, err := a.Users().Add("PQ_USR", ask)
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, u.Algorithm())
	t.Equal(ask, u.Issuer())
	t.Equal(a.Subject(), u.IssuerAccount())

	// Add with OperatorOptions supports ML-DSA-65 and Ed25519 with full adaptive inheritance.
	o65, err := auth.Operators().Add("PQ65_OP", authb.OperatorOptions{Algorithm: algPtr(nkeys.AlgMLDSA65)})
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, o65.Algorithm())
	a65, err := o65.Accounts().Add("A65")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, a65.Algorithm())
	u65, err := a65.Users().Add("U65", "")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, u65.Algorithm())

	oEd, err := auth.Operators().Add("ED_OP", authb.OperatorOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, oEd.Algorithm())
	aEd, err := oEd.Accounts().Add("AED")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, aEd.Algorithm())
	uEd, err := aEd.Users().Add("UED", "")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, uEd.Algorithm())

	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	oReloaded, err := auth.Operators().Get(o.Subject())
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, oReloaded.Algorithm())
	aReloaded, err := oReloaded.Accounts().Get(a.Subject())
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, aReloaded.Algorithm())
	uReloaded, err := aReloaded.Users().Get(u.Subject())
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, uReloaded.Algorithm())
}

func (t *ProviderSuite) Test_PQOperatorReissueAndSIGHUPRotation() {
	// Create classical Ed25519 operator + SYS + account A + user U.
	auth, err := authb.NewAuthWithOptions(t.Provider, &authb.Options{
		Algorithm: algPtr(nkeys.AlgEd25519),
	})
	t.NoError(err)

	o, err := auth.Operators().Add("OP")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, o.Algorithm())
	oldOpID := o.Subject()
	sysAcc, err := o.Accounts().Add("SYS")
	t.NoError(err)
	t.NoError(o.SetSystemAccount(sysAcc))
	oldOpJWT := o.JWT()

	a, err := o.Accounts().Add("A")
	t.NoError(err)
	u, err := a.Users().Add("U", "")
	t.NoError(err)
	t.NotNil(u)

	t.NoError(auth.Commit())

	// Start embedded nats-server using initial classical operator JWT.
	confDir := t.T().TempDir()
	opFile := filepath.Join(confDir, "O.jwt")
	t.NoError(os.WriteFile(opFile, []byte(oldOpJWT), 0o600))
	confFile := filepath.Join(confDir, "nats.conf")
	confContent := "listen: 127.0.0.1:-1\n" +
		"operator: '" + filepath.ToSlash(opFile) + "'\n" +
		"system_account: " + sysAcc.Subject() + "\n" +
		"resolver: MEMORY\n" +
		"resolver_preload: {\n" +
		"  " + sysAcc.Subject() + ": " + strings.TrimSpace(sysAcc.JWT()) + "\n" +
		"  " + a.Subject() + ": " + strings.TrimSpace(a.JWT()) + "\n" +
		"}\n"
	t.NoError(os.WriteFile(confFile, []byte(confContent), 0o600))
	opts, err := server.ProcessConfigFile(confFile)
	t.NoError(err)
	opts.NoLog = true
	opts.NoSigs = true
	srv, err := server.NewServer(opts)
	t.NoError(err)
	go srv.Start()
	t.True(srv.ReadyForConnections(5 * time.Second))
	defer srv.Shutdown()

	// Connect an authenticated client before reload, verify traffic across SIGHUP, and reconnect after.
	uCreds, err := u.Creds(0)
	t.NoError(err)
	uCredsFile := filepath.Join(confDir, "u.creds")
	t.NoError(os.WriteFile(uCredsFile, uCreds, 0o600))
	nc, err := nats.Connect(srv.ClientURL(), nats.UserCredentials(uCredsFile))
	t.NoError(err)
	defer nc.Close()
	sub, err := nc.SubscribeSync("pq.sighup")
	t.NoError(err)
	t.NoError(nc.Flush())

	// Rotate operator Ed25519 -> ML-DSA-44 (ConvertToSigningKey defaults to true).
	newOpJWT, err := o.Reissue(authb.ReissueOptions{
		Algorithm: algPtr(nkeys.AlgMLDSA44),
	})
	t.NoError(err)
	t.NotEmpty(newOpJWT)
	t.Equal(o.JWT(), newOpJWT)
	t.Equal(nkeys.AlgMLDSA44, o.Algorithm())
	t.NotEqual(oldOpID, o.Subject())
	t.Contains(o.SigningKeys().List(), oldOpID)

	// Verify reissued Operator JWT directly: SIGHUP rejects operator subject change
	// (requires rolling server restart), and restarting on newOpJWT keeps O_old accounts valid.
	newOC, err := jwt.DecodeOperatorClaims(newOpJWT)
	t.NoError(err)
	t.Equal(o.Subject(), newOC.Subject)
	t.True(newOC.HasSigningKey(oldOpID))
	t.NoError(os.WriteFile(opFile, []byte(newOpJWT), 0o600))
	t.ErrorIs(srv.Reload(), server.ErrConfigReloadNotSupported)

	// Existing connection continues exchanging messages before restart.
	t.NoError(nc.Publish("pq.sighup", []byte("still-alive")))
	msg, err := sub.NextMsg(2 * time.Second)
	t.NoError(err)
	t.Equal("still-alive", string(msg.Data))
	nc.Close()
	srv.Shutdown()

	// Restart embedded nats-server on the rotated PQ Operator JWT; existing classical user still connects.
	opts2, err := server.ProcessConfigFile(confFile)
	t.NoError(err)
	opts2.NoLog = true
	opts2.NoSigs = true
	srv2, err := server.NewServer(opts2)
	t.NoError(err)
	go srv2.Start()
	t.True(srv2.ReadyForConnections(5 * time.Second))
	defer srv2.Shutdown()

	nc2, err := nats.Connect(srv2.ClientURL(), nats.UserCredentials(uCredsFile))
	t.NoError(err)
	sub2, err := nc2.SubscribeSync("pq.restarted")
	t.NoError(err)
	t.NoError(nc2.Flush())
	t.NoError(nc2.Publish("pq.restarted", []byte("after-restart")))
	msg2, err := sub2.NextMsg(2 * time.Second)
	t.NoError(err)
	t.Equal("after-restart", string(msg2.Data))
	nc2.Close()

	// Commit and reload through the provider (checks KV stale-entry cleanup & NSC store reload).
	t.NoError(auth.Commit())
	if kvp, ok := t.Provider.(*kv.KvProvider); ok {
		_, err = kvp.Kv.Get(context.Background(), "O."+oldOpID)
		t.ErrorIs(err, jetstream.ErrKeyNotFound)
	}
	t.NoError(auth.Reload())

	o2, err := auth.Operators().Get("OP")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, o2.Algorithm())
	t.Contains(o2.SigningKeys().List(), oldOpID)
	a2, err := o2.Accounts().Get("A")
	t.NoError(err)
	t.Equal(a.Subject(), a2.Subject())

	// Downgrade PQ -> Ed25519 MUST be rejected (even with Force: true).
	_, err = o2.Reissue(authb.ReissueOptions{
		Algorithm: algPtr(nkeys.AlgEd25519),
		Force:     true,
	})
	t.Error(err)
	t.Contains(err.Error(), "cannot downgrade post-quantum operator")

	// Promoting an existing PQ signing key MUST be rejected (even with Force: true).
	pqOpSK, err := o2.SigningKeys().Add()
	t.NoError(err)
	od2 := o2.(*authb.OperatorData)
	var pqOpSKKey *authb.Key
	for _, sk := range od2.OperatorSigningKeys {
		if sk.Matches(pqOpSK) {
			pqOpSKKey = sk
			break
		}
	}
	t.NotNil(pqOpSKKey)
	_, err = o2.Reissue(authb.ReissueOptions{
		NewKey: pqOpSKKey,
		Force:  true,
	})
	t.Error(err)
	t.Contains(err.Error(), "already an operator signing key")

	// Rotate ML-DSA-44 -> ML-DSA-65 with ConvertToSigningKey: false (re-signs accounts, returns new Operator JWT).
	reissued2, err := o2.Reissue(authb.ReissueOptions{
		Algorithm:           algPtr(nkeys.AlgMLDSA65),
		ConvertToSigningKey: boolPtr(false),
	})
	t.NoError(err)
	t.Equal(o2.JWT(), reissued2)
	t.Equal(nkeys.AlgMLDSA65, o2.Algorithm())
	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	// Missing outgoing root private seed requires Force: true.
	o3, err := auth.Operators().Get("OP")
	t.NoError(err)
	o3Data := o3.(*authb.OperatorData)
	pubOnly, err := authb.KeyFrom(o3Data.Key.Public, nkeys.PrefixByteOperator)
	t.NoError(err)
	o3Data.Key = pubOnly
	_, err = o3.Reissue(authb.ReissueOptions{
		Algorithm: algPtr(nkeys.AlgMLDSA87),
	})
	t.Error(err)
	t.Contains(err.Error(), "outgoing operator root private seed")

	lostOpID := o3.Subject()
	reissuedForce, err := o3.Reissue(authb.ReissueOptions{
		Algorithm: algPtr(nkeys.AlgMLDSA87),
		Force:     true,
	})
	t.NoError(err)
	t.Equal(o3.JWT(), reissuedForce)
	t.Equal(nkeys.AlgMLDSA87, o3.Algorithm())
	// Missing root seed defaults ConvertToSigningKey=false and re-signs accounts with new operator key.
	t.NotContains(o3.SigningKeys().List(), lostOpID)
	a3, err := o3.Accounts().Get("A")
	t.NoError(err)
	t.NoError(a3.SetExpiry(time.Now().Add(time.Hour).Unix()))

	// Force-rotated operator persists and reloads cleanly on both NSC and KV providers.
	t.NoError(auth.Commit())
	t.NoError(auth.Reload())
	o4, err := auth.Operators().Get("OP")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA87, o4.Algorithm())
}

func (t *ProviderSuite) Test_PQAccountReissueImmutableSubjectAndDecoupledPrincipal() {
	// Start with classical Ed25519 operator + SYS + classical account A + classical user U_old.
	auth, err := authb.NewAuthWithOptions(t.Provider, &authb.Options{
		Algorithm: algPtr(nkeys.AlgEd25519),
	})
	t.NoError(err)

	o, err := auth.Operators().Add("OP")
	t.NoError(err)
	sysAcc, err := o.Accounts().Add("SYS")
	t.NoError(err)
	t.NoError(o.SetSystemAccount(sysAcc))

	a, err := o.Accounts().Add("A")
	t.NoError(err)
	origSub := a.Subject()
	t.Equal(nkeys.AlgEd25519, a.Algorithm())

	uOld, err := a.Users().Add("u_old", "")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, uOld.Algorithm())
	t.Equal(origSub, uOld.Issuer())

	// Account rotation MUST fail while operator is still classical.
	_, err = a.Reissue(authb.ReissueOptions{Algorithm: algPtr(nkeys.AlgMLDSA44)})
	t.Error(err)
	t.Contains(err.Error(), "requires a post-quantum operator")

	// Rotate operator to ML-DSA-44 first.
	_, err = o.Reissue(authb.ReissueOptions{Algorithm: algPtr(nkeys.AlgMLDSA44)})
	t.NoError(err)

	// Rotate SYS account (verifies Operator.Claim.SystemAccount stays identical!).
	sysOrigSub := sysAcc.Subject()
	sysRotJWT, err := sysAcc.Reissue(authb.ReissueOptions{Algorithm: algPtr(nkeys.AlgMLDSA44)})
	t.NoError(err)
	t.NotEmpty(sysRotJWT)
	t.Equal(sysOrigSub, sysAcc.Subject())
	t.Equal(nkeys.AlgMLDSA44, sysAcc.Algorithm())
	sysFromOp, err := o.SystemAccount()
	t.NoError(err)
	t.Equal(sysOrigSub, sysFromOp.Subject())

	// Rotate account A: Ed25519 -> ML-DSA-44 with immutable Subject!
	reissuedAccJWT, err := a.Reissue(authb.ReissueOptions{
		Algorithm: algPtr(nkeys.AlgMLDSA44),
	})
	t.NoError(err)
	t.NotEmpty(reissuedAccJWT)
	t.Equal(a.JWT(), reissuedAccJWT)
	t.Equal(origSub, a.Subject())
	t.Equal(nkeys.AlgMLDSA44, a.Algorithm())
	t.Contains(a.ScopedSigningKeys().List(), origSub)

	// Verify reissued Account JWT directly against the operator!
	od := o.(*authb.OperatorData)
	appliedClaims, err := jwt.DecodeWithResolver(reissuedAccJWT, od.Claim.ResolveKey)
	t.NoError(err)
	appliedAC := appliedClaims.(*jwt.AccountClaims)
	t.True(appliedAC.SigningKeys.Contains(origSub))
	t.Equal(origSub, appliedAC.Subject)
	t.Equal(nkeys.AlgMLDSA44, nkeys.Algorithm(appliedAC.PublicKey))

	// Retired original principal key (now subordinate signing key) must NOT be allowed to self-sign AccountClaims.
	_, err = a.IssueClaim(appliedAC, origSub)
	t.Error(err)
	t.Contains(err.Error(), "accounts can only self-sign")

	// New PQ user issued with active principal key automatically sets IssuerAccount = immutable Subject!
	uPQ, err := a.Users().Add("u_pq", "")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, uPQ.Algorithm())
	t.NotEqual(origSub, uPQ.Issuer())
	t.Equal(origSub, uPQ.IssuerAccount())

	// Activation token issued by rotated principal key sets IssuerAccount = immutable Subject!
	exp, err := a.Exports().Streams().Add("priv", "priv.>")
	t.NoError(err)
	t.NoError(exp.SetTokenRequired(true))
	targetAcc, err := o.Accounts().Add("TARGET")
	t.NoError(err)
	actTok, err := exp.GenerateActivation(targetAcc.Subject(), "")
	t.NoError(err)
	actDec, err := jwt.DecodeWithResolver(actTok, a.(*authb.AccountData).Claim.ResolveKey)
	t.NoError(err)
	actClaim := actDec.(*jwt.ActivationClaims)
	t.Equal(origSub, actClaim.IssuerAccount)

	// Commit + Reload through provider (NscProvider AND KvProvider must load active principal key via PrincipalID()!).
	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	oReloaded, err := auth.Operators().Get("OP")
	t.NoError(err)
	aReloaded, err := oReloaded.Accounts().Get(origSub)
	t.NoError(err)
	t.Equal(origSub, aReloaded.Subject())
	t.Equal(nkeys.AlgMLDSA44, aReloaded.Algorithm())
	t.Equal(aReloaded.(*authb.AccountData).Claim.PrincipalID(), aReloaded.(*authb.AccountData).Key.ID)

	// Both u_old and u_pq survive reload cleanly!
	uOldR, err := aReloaded.Users().Get("u_old")
	t.NoError(err)
	t.Equal(origSub, uOldR.Issuer())
	uPQR, err := aReloaded.Users().Get("u_pq")
	t.NoError(err)
	t.Equal(origSub, uPQR.IssuerAccount())

	// Second rotation: ML-DSA-44 -> ML-DSA-65 with ConvertToSigningKey: false re-issues u_pq with new principal key!
	oldP1ID := aReloaded.(*authb.AccountData).Key.ID
	rotJWT2, err := aReloaded.Reissue(authb.ReissueOptions{
		Algorithm:           algPtr(nkeys.AlgMLDSA65),
		ConvertToSigningKey: boolPtr(false),
	})
	t.NoError(err)
	t.NotEmpty(rotJWT2)
	t.Equal(origSub, aReloaded.Subject())
	t.Equal(nkeys.AlgMLDSA65, aReloaded.Algorithm())
	newP2ID := aReloaded.(*authb.AccountData).Key.ID
	t.NotEqual(oldP1ID, newP2ID)

	uPQAfter, err := aReloaded.Users().Get("u_pq")
	t.NoError(err)
	t.Equal(newP2ID, uPQAfter.Issuer())
	t.Equal(origSub, uPQAfter.IssuerAccount())

	// Reject classical downgrade target algorithm and promoting existing PQ signing key.
	_, err = aReloaded.Reissue(authb.ReissueOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.Error(err)
	pqAccSKID, err := aReloaded.ScopedSigningKeys().Add()
	t.NoError(err)
	var pqAccSK *authb.Key
	for _, sk := range aReloaded.(*authb.AccountData).AccountSigningKeys {
		if sk.Matches(pqAccSKID) {
			pqAccSK = sk
			break
		}
	}
	t.NotNil(pqAccSK)
	_, err = aReloaded.Reissue(authb.ReissueOptions{NewKey: pqAccSK})
	t.Error(err)
	t.Contains(err.Error(), "already a signing key of account")

	t.NoError(auth.Commit())
	t.NoError(auth.Reload())
}

func (t *ProviderSuite) Test_PQStrictSigningKeyUsageOperatorAndAccount() {
	auth, err := authb.NewAuth(t.Provider)
	t.NoError(err)

	o, err := auth.Operators().Add("STRICT_OP")
	t.NoError(err)

	// Cannot enable operator strict mode without a signing key.
	t.Error(o.SetStrictSigningKeyUsage(true))

	opSK, err := o.SigningKeys().Add()
	t.NoError(err)
	t.NoError(o.SetStrictSigningKeyUsage(true))
	t.True(o.StrictSigningKeyUsage())

	// Adding an account under strict operator auto-selects opSK.
	a, err := o.Accounts().Add("STRICT_ACC")
	t.NoError(err)
	t.Equal(opSK, a.Issuer())

	// Cannot set issuer back to operator root key under strict mode.
	t.Error(a.SetIssuer(""))
	t.Error(a.SetIssuer(o.Subject()))

	// Cannot delete the last operator signing key while strict mode is enabled.
	_, err = o.SigningKeys().Delete(opSK)
	t.Error(err)

	// Operator.IssueClaim must enforce operator strict mode (reject root signing of AccountClaims)
	// and reject ActivationClaims.
	_, err = o.IssueClaim(jwt.NewAccountClaims(a.Subject()), "")
	t.Error(err)
	_, err = o.IssueClaim(jwt.NewAccountClaims(a.Subject()), o.Subject())
	t.Error(err)
	_, err = o.IssueClaim(jwt.NewActivationClaims(a.Subject()), opSK)
	t.Error(err)

	// Account.Reissue under Operator.StrictSigningKeyUsage == true (with Account.StrictSigningKeyUsage == false)
	// must reject ConvertToSigningKey: true and default nil to false!
	opStrictOldPrincipal := a.(*authb.AccountData).Claim.PrincipalID()
	_, err = a.Reissue(authb.ReissueOptions{
		Algorithm:           algPtr(nkeys.AlgMLDSA65),
		ConvertToSigningKey: boolPtr(true),
	})
	t.Error(err)
	t.Contains(err.Error(), "strict signing key usage")

	opStrictRot, err := a.Reissue(authb.ReissueOptions{Algorithm: algPtr(nkeys.AlgMLDSA65)})
	t.NoError(err)
	t.NotEmpty(opStrictRot)
	t.NotContains(a.ScopedSigningKeys().List(), opStrictOldPrincipal)

	// Authorization response signing under operator strict mode rejects principal key and succeeds with signing key.
	opStrictAccSK, err := a.ScopedSigningKeys().Add()
	t.NoError(err)
	authResp := jwt.NewAuthorizationResponseClaims(a.Subject())
	_, err = a.IssueAuthorizationResponse(authResp, "")
	t.Error(err)
	respTok, err := a.IssueAuthorizationResponse(authResp, opStrictAccSK)
	t.NoError(err)
	t.NotEmpty(respTok)
	t.Equal(a.Subject(), authResp.IssuerAccount)

	// Cannot delete the last account signing key while operator strict mode is enabled.
	_, err = a.ScopedSigningKeys().Delete(opStrictAccSK)
	t.Error(err)

	// Disable operator strict mode to test per-account StrictSigningKeyUsage independently.
	t.NoError(o.SetStrictSigningKeyUsage(false))
	_, err = a.ScopedSigningKeys().Delete(opStrictAccSK)
	t.NoError(err)

	// Cannot enable account strict mode without a signing key.
	t.Error(a.SetStrictSigningKeyUsage(true))

	accSK, err := a.ScopedSigningKeys().Add()
	t.NoError(err)

	// Add a principal-signed user -> enabling account OR operator strict mode must fail until user uses a signing key.
	uRoot, err := a.Users().Add("u_root", "")
	t.NoError(err)
	t.Error(a.SetStrictSigningKeyUsage(true))
	t.Error(o.SetStrictSigningKeyUsage(true))
	t.NoError(a.Users().Delete(uRoot.Name()))

	// Enable per-account strict signing key usage.
	t.NoError(a.SetStrictSigningKeyUsage(true))
	t.True(a.StrictSigningKeyUsage())

	// Rotating the SOLE signing key under per-account strict mode must succeed atomically and re-issue u_good.
	uGood, err := a.Users().Add("u_good", accSK)
	t.NoError(err)
	t.Equal(accSK, uGood.Issuer())
	t.Equal(a.Subject(), uGood.IssuerAccount())

	rotatedAccSK, err := a.ScopedSigningKeys().Rotate(accSK)
	t.NoError(err)
	t.NotEmpty(rotatedAccSK)
	t.NotEqual(accSK, rotatedAccSK)
	t.Equal(rotatedAccSK, uGood.Issuer())
	accSK = rotatedAccSK

	// Adding user or issuing claim/activation with principal key is rejected under account strict mode.
	_, err = a.Users().Add("u_bad", "")
	t.Error(err)

	// Scoped signing key cannot generate activations or sign AccountClaims; unscoped accSK succeeds; principal key rejected.
	scope, err := a.ScopedSigningKeys().AddScope("limited")
	t.NoError(err)
	exp, err := a.Exports().Streams().Add("sec", "sec.>")
	t.NoError(err)
	t.NoError(exp.SetTokenRequired(true))
	target, err := o.Accounts().Add("T")
	t.NoError(err)
	_, err = exp.GenerateActivation(target.Subject(), "")
	t.Error(err)
	_, err = exp.GenerateActivation(target.Subject(), scope.Key())
	t.Error(err)
	_, err = a.IssueClaim(jwt.NewAccountClaims(a.Subject()), scope.Key())
	t.Error(err)
	actTok, err := exp.GenerateActivation(target.Subject(), accSK)
	t.NoError(err)
	t.NotEmpty(actTok)

	// Cannot delete in-use account signing key.
	_, err = a.ScopedSigningKeys().Delete(accSK)
	t.Error(err)
	t.Contains(err.Error(), "cannot delete account signing key")

	// Account.Reissue with ConvertToSigningKey: true is rejected under Account.StrictSigningKeyUsage!
	_, err = a.Reissue(authb.ReissueOptions{
		Algorithm:           algPtr(nkeys.AlgMLDSA87),
		ConvertToSigningKey: boolPtr(true),
	})
	t.Error(err)
	t.Contains(err.Error(), "strict signing key usage")

	// Account.Reissue with ConvertToSigningKey: nil defaults to false and succeeds!
	rotTok, err := a.Reissue(authb.ReissueOptions{Algorithm: algPtr(nkeys.AlgMLDSA87)})
	t.NoError(err)
	t.NotEmpty(rotTok)
	t.True(a.StrictSigningKeyUsage())
	t.Equal(nkeys.AlgMLDSA87, a.Algorithm())

	t.NoError(auth.Commit())
	t.NoError(auth.Reload())
	aR := t.GetAccount(auth, "STRICT_OP", "STRICT_ACC")
	t.True(aR.StrictSigningKeyUsage())
	t.Equal(nkeys.AlgMLDSA87, aR.Algorithm())
}

func Test_PQKvProviderXWingEncryption(t *testing.T) {
	ns := NewNatsServer(t, nil)
	defer ns.Shutdown()

	xwingKey, err := authb.KeyFor(nkeys.PrefixByteCurve)
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgXWingMLDSA44, xwingKey.Algorithm())

	bucket := nuid.Next()
	p, err := kv.NewKvProvider(
		kv.NatsOptions(ns.Url),
		kv.Bucket(bucket),
		kv.EncryptKey(string(xwingKey.Seed)),
	)
	require.NoError(t, err)
	defer p.Disconnect()

	auth, err := authb.NewAuth(p)
	require.NoError(t, err)
	o, err := auth.Operators().Add("XWING_OP")
	require.NoError(t, err)
	a, err := o.Accounts().Add("XWING_ACC")
	require.NoError(t, err)
	u, err := a.Users().Add("XWING_USR", "")
	require.NoError(t, err)
	require.NoError(t, auth.Commit())

	// Reload through a fresh KvProvider using the same X-Wing seed.
	p2, err := kv.NewKvProvider(
		kv.NatsOptions(ns.Url),
		kv.Bucket(bucket),
		kv.EncryptKey(string(xwingKey.Seed)),
	)
	require.NoError(t, err)
	defer p2.Disconnect()

	auth2, err := authb.NewAuth(p2)
	require.NoError(t, err)
	o2, err := auth2.Operators().Get("XWING_OP")
	require.NoError(t, err)
	a2, err := o2.Accounts().Get("XWING_ACC")
	require.NoError(t, err)
	u2, err := a2.Users().Get("XWING_USR")
	require.NoError(t, err)
	require.Equal(t, u.Subject(), u2.Subject())
	require.Equal(t, nkeys.AlgMLDSA44, u2.Algorithm())
}

func Test_PQMemResolverAndJSONRoundTrip(t *testing.T) {
	ts := NewNscStore(t)
	defer ts.Cleanup()
	p := nsc.NewNscProvider(ts.StoresDir(), ts.KeysDir())

	auth, err := authb.NewAuth(p)
	require.NoError(t, err)
	o, err := auth.Operators().Add("JSON_OP")
	require.NoError(t, err)
	a, err := o.Accounts().Add("JSON_ACC")
	require.NoError(t, err)
	_, err = a.Reissue(authb.ReissueOptions{Algorithm: algPtr(nkeys.AlgMLDSA65)})
	require.NoError(t, err)
	u, err := a.Users().Add("JSON_USR", "")
	require.NoError(t, err)

	// Out-of-order MemResolverConfigBuilder: add PQ account BEFORE PQ operator.
	cb := authb.NewMemResolverConfigBuilder()
	require.NoError(t, cb.Add([]byte(a.JWT())))
	// Generating before operator is added must fail.
	_, err = cb.GenerateConfig()
	require.Error(t, err)

	require.NoError(t, cb.Add([]byte(o.JWT())))
	require.NoError(t, cb.SetSystemAccount(a.Subject()))
	conf, err := cb.GenerateConfig()
	require.NoError(t, err)
	require.Contains(t, string(conf), o.JWT())
	require.Contains(t, string(conf), a.Subject())

	// Foreign-signed PQ account must be rejected by MemResolverConfigBuilder.
	oOther, err := auth.Operators().Add("OTHER_OP")
	require.NoError(t, err)
	aOther, err := oOther.Accounts().Add("OTHER_ACC")
	require.NoError(t, err)
	require.Error(t, cb.Add([]byte(aOther.JWT())))

	// Out-of-order foreign CLASSICAL Ed25519 account added BEFORE PQ operator must also be rejected!
	oClassical, err := auth.Operators().Add("ED_OP", authb.OperatorOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	require.NoError(t, err)
	aClassical, err := oClassical.Accounts().Add("ED_ACC")
	require.NoError(t, err)
	cbOrder := authb.NewMemResolverConfigBuilder()
	require.NoError(t, cbOrder.Add([]byte(aClassical.JWT())))
	require.Error(t, cbOrder.Add([]byte(o.JWT())))

	// Replacing the operator in an existing MemResolverConfigBuilder must re-validate accepted accounts.
	require.Error(t, cb.Add([]byte(oOther.JWT())))

	// Ephemeral user + JSON Marshal/Unmarshal round-trip + post-unmarshal mutation (no nil opts panic).
	ephemKey, err := authb.KeyFor(nkeys.PrefixByteUser)
	require.NoError(t, err)
	_, err = a.Users().AddWithIdentity("JSON_EPHEM", "", ephemKey.Public)
	require.NoError(t, err)

	raw, err := json.Marshal(auth)
	require.NoError(t, err)
	var restored authb.AuthImpl
	require.NoError(t, json.Unmarshal(raw, &restored))
	oRestored, err := restored.Operators().Get("JSON_OP")
	require.NoError(t, err)
	aRestored, err := oRestored.Accounts().Get(a.Subject())
	require.NoError(t, err)
	uRestored, err := aRestored.Users().Get(u.Subject())
	require.NoError(t, err)
	require.Equal(t, a.Subject(), uRestored.IssuerAccount())
	uEphemRestored, err := aRestored.Users().Get("JSON_EPHEM")
	require.NoError(t, err)
	require.Equal(t, ephemKey.ID, uEphemRestored.Subject())
	uPostUnmarshal, err := aRestored.Users().Add("POST_UNMARSHAL", "")
	require.NoError(t, err)
	require.NotEmpty(t, uPostUnmarshal.JWT())
}

func (t *ProviderSuite) Test_PQAuditRegressions() {
	auth, err := authb.NewAuth(t.Provider)
	t.NoError(err)

	o, err := auth.Operators().Add("AUDIT_OP")
	t.NoError(err)
	a, err := o.Accounts().Add("AUDIT_ACC")
	t.NoError(err)

	// 1. Revoked user must block auto-reissuance in Account.Reissue and ScopedSigningKeys().Rotate.
	uRev, err := a.Users().Add("u_rev", "")
	t.NoError(err)
	t.NoError(a.Revocations().Add(uRev.Subject(), time.Now().Add(time.Minute)))
	_, err = a.Reissue(authb.ReissueOptions{
		Algorithm:           algPtr(nkeys.AlgMLDSA65),
		ConvertToSigningKey: boolPtr(false),
	})
	t.Error(err)
	t.Contains(err.Error(), "revoked")
	t.NoError(a.Users().Delete("u_rev"))

	accSK, err := a.ScopedSigningKeys().Add()
	t.NoError(err)
	uRevSK, err := a.Users().Add("u_rev_sk", accSK)
	t.NoError(err)
	t.NoError(a.Revocations().Add(uRevSK.Subject(), time.Now().Add(time.Minute)))
	_, err = a.ScopedSigningKeys().Rotate(accSK)
	t.Error(err)
	t.Contains(err.Error(), "revoked")
	t.NoError(a.Users().Delete("u_rev_sk"))
	_, err = a.ScopedSigningKeys().Delete(accSK)
	t.NoError(err)

	// 2. Operator.SigningKeys().Rotate on unknown key must not leak a new signing key.
	beforeOpSKs := len(o.SigningKeys().List())
	rotUnknown, err := o.SigningKeys().Rotate("OUNKNOWNKEYTHATDOESNOTEXIST")
	t.NoError(err)
	t.Empty(rotUnknown)
	t.Len(o.SigningKeys().List(), beforeOpSKs)

	// 3. GenericClaims with reserved NATS JWT type must be rejected by both Operator and Account IssueClaim.
	gc := jwt.NewGenericClaims(a.Subject())
	gc.Data["type"] = "user"
	_, err = a.IssueClaim(gc, "")
	t.Error(err)
	t.Contains(err.Error(), "reserved")
	_, err = o.IssueClaim(gc, "")
	t.Error(err)
	t.Contains(err.Error(), "reserved")

	// 4. PQ scoped signing key reloads with RejectEdits=true and seed-based Contains/GetScope work.
	pqScope, err := a.ScopedSigningKeys().AddScope("pq-role")
	t.NoError(err)
	uScoped, err := a.Users().Add("u_pq_scoped", pqScope.Key())
	t.NoError(err)
	t.True(uScoped.IsScoped())
	t.NoError(auth.Commit())
	t.NoError(auth.Reload())
	oR, err := auth.Operators().Get("AUDIT_OP")
	t.NoError(err)
	aR, err := oR.Accounts().Get("AUDIT_ACC")
	t.NoError(err)
	uScopedR, err := aR.Users().Get("u_pq_scoped")
	t.NoError(err)
	t.True(uScopedR.IsScoped())
	t.ErrorIs(uScopedR.SetMaxSubscriptions(10), authb.ErrUserIsScoped)
	// Seed-based Contains and GetScope work for PQ scoped signing keys.
	var pqScopeSeed string
	for _, sk := range aR.(*authb.AccountData).AccountSigningKeys {
		if sk.Matches(pqScope.Key()) {
			pqScopeSeed = string(sk.Seed)
			break
		}
	}
	t.NotEmpty(pqScopeSeed)
	ok, isScoped := aR.ScopedSigningKeys().Contains(pqScopeSeed)
	t.True(ok)
	t.True(isScoped)
	gotScope, err := aR.ScopedSigningKeys().GetScope(pqScopeSeed)
	t.NoError(err)
	t.Equal("pq-role", gotScope.Role())

	// 5. Delete-then-re-add same user identity before Commit + shared identity across two accounts.
	sharedKey, err := authb.KeyFor(nkeys.PrefixByteUser)
	t.NoError(err)
	_, err = aR.Users().AddWithIdentity("u_readd", "", string(sharedKey.Seed))
	t.NoError(err)
	a2, err := oR.Accounts().Add("AUDIT_ACC2")
	t.NoError(err)
	_, err = a2.Users().AddWithIdentity("u_shared", "", string(sharedKey.Seed))
	t.NoError(err)
	t.NoError(auth.Commit())

	t.NoError(aR.Users().Delete("u_readd"))
	_, err = aR.Users().AddWithIdentity("u_readd", "", string(sharedKey.Seed))
	t.NoError(err)
	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	oR2, err := auth.Operators().Get("AUDIT_OP")
	t.NoError(err)
	aR2, err := oR2.Accounts().Get("AUDIT_ACC")
	t.NoError(err)
	_, err = aR2.Users().Get("u_readd")
	t.NoError(err)
	// Delete from AUDIT_ACC only -> AUDIT_ACC2's user sharing the same key must still reload cleanly!
	t.NoError(aR2.Users().Delete("u_readd"))
	t.NoError(auth.Commit())
	t.NoError(auth.Reload())
	oR3, err := auth.Operators().Get("AUDIT_OP")
	t.NoError(err)
	a2R, err := oR3.Accounts().Get("AUDIT_ACC2")
	t.NoError(err)
	_, err = a2R.Users().Get("u_shared")
	t.NoError(err)

	// 6. SetIssuer rejects classical operator signing key for PQ account and preserves prior issuer.
	oMix, err := auth.Operators().Add("MIX_OP", authb.OperatorOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.NoError(err)
	oldClassicalOpID := oMix.Subject()
	_, err = oMix.Reissue(authb.ReissueOptions{Algorithm: algPtr(nkeys.AlgMLDSA44)})
	t.NoError(err)
	aPQ, err := oMix.Accounts().Add("PQ_ONLY")
	t.NoError(err)
	origIssuer := aPQ.Issuer()
	t.Error(aPQ.SetIssuer(oldClassicalOpID))
	t.Equal(origIssuer, aPQ.Issuer())

	// 7. Deleting an in-use classical account signing key is rejected (prevents unloadable store).
	oEd, err := auth.Operators().Add("ED_DEL_OP", authb.OperatorOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.NoError(err)
	aEd, err := oEd.Accounts().Add("ED_DEL_ACC")
	t.NoError(err)
	cSK, err := aEd.ScopedSigningKeys().Add()
	t.NoError(err)
	_, err = aEd.Users().Add("u_ed", cSK)
	t.NoError(err)
	_, err = aEd.ScopedSigningKeys().Delete(cSK)
	t.Error(err)
	t.Contains(err.Error(), "cannot delete account signing key")
}

func Test_PQRollbackOnSignFailure(t *testing.T) {
	ts := NewNscStore(t)
	defer ts.Cleanup()
	p := nsc.NewNscProvider(ts.StoresDir(), ts.KeysDir())

	failNext := false
	failAfter := -1
	calls := 0
	signFn := func(pub string, data []byte) ([]byte, error) {
		return nil, errors.New("unused")
	}
	_ = signFn

	// Wrap real keys stored in a map so SignFn can sign legitimately and inject failures deterministically.
	keyPairs := map[string]nkeys.KeyPair{}
	auth, err := authb.NewAuthWithOptions(p, &authb.Options{
		KeysWithAlgFn: func(prefix nkeys.PrefixByte, alg nkeys.Alg) (*authb.Key, error) {
			k, err := authb.KeyForWithAlg(prefix, alg)
			if err != nil {
				return nil, err
			}
			keyPairs[k.Public] = k.Pair
			keyPairs[k.ID] = k.Pair
			return k, nil
		},
		SignFn: func(pub string, data []byte) ([]byte, error) {
			if failNext {
				failNext = false
				return nil, errors.New("injected sign failure")
			}
			if failAfter >= 0 {
				if calls == failAfter {
					failAfter = -1
					return nil, errors.New("injected mid-rotation sign failure")
				}
				calls++
			}
			kp := keyPairs[pub]
			if kp == nil {
				kp = keyPairs[authb.CanonicalKeyID(pub)]
			}
			if kp == nil {
				return nil, errors.New("missing key in test signer")
			}
			return kp.Sign(data)
		},
	})
	require.NoError(t, err)

	o, err := auth.Operators().Add("RB_OP")
	require.NoError(t, err)
	opSK, err := o.SigningKeys().Add()
	require.NoError(t, err)
	require.NoError(t, o.SetStrictSigningKeyUsage(true))

	// 1. Failing while disabling operator strict mode must roll back flag to true.
	failNext = true
	require.Error(t, o.SetStrictSigningKeyUsage(false))
	require.True(t, o.StrictSigningKeyUsage())

	// Disable operator strict mode cleanly to test account strict rollback and account rotation rollback.
	require.NoError(t, o.SetStrictSigningKeyUsage(false))
	a, err := o.Accounts().Add("RB_ACC")
	require.NoError(t, err)
	accSK, err := a.ScopedSigningKeys().Add()
	require.NoError(t, err)
	require.NotEmpty(t, opSK)
	require.NotEmpty(t, accSK)
	require.NoError(t, a.SetStrictSigningKeyUsage(true))

	// 2. Failing while disabling account strict mode must roll back flag to true.
	failNext = true
	require.Error(t, a.SetStrictSigningKeyUsage(false))
	require.True(t, a.StrictSigningKeyUsage())

	require.NoError(t, a.SetStrictSigningKeyUsage(false))
	u1, err := a.Users().Add("u1", "")
	require.NoError(t, err)
	u2, err := a.Users().Add("u2", "")
	require.NoError(t, err)

	origAccID := a.(*authb.AccountData).Key.ID
	origAccTok := a.JWT()
	origU1Issuer := u1.Issuer()
	origU1Tok := u1.JWT()
	origU2Issuer := u2.Issuer()
	origU2Tok := u2.JWT()

	// 3. Inject failure on the 2nd user re-issue during Account.Reissue(ConvertToSigningKey: false):
	// Sign calls in Account.Reissue: 0=a.issue(opSigner), 1=u1.issue, 2=u2.issue (FAIL!)
	calls = 0
	failAfter = 2
	_, err = a.Reissue(authb.ReissueOptions{
		Algorithm:           algPtr(nkeys.AlgMLDSA65),
		ConvertToSigningKey: boolPtr(false),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "injected mid-rotation sign failure")

	// Verify atomic value-copy rollback: account and BOTH users match their exact pre-rotation tokens and issuers!
	require.Equal(t, origAccID, a.(*authb.AccountData).Key.ID)
	require.Equal(t, origAccTok, a.JWT())
	require.Equal(t, origU1Issuer, u1.Issuer())
	require.Equal(t, origU1Tok, u1.JWT())
	require.Equal(t, origU2Issuer, u2.Issuer())
	require.Equal(t, origU2Tok, u2.JWT())
}

func Test_PQKeyHelpersAndCustomKeysWithAlgFn(t *testing.T) {
	ts := NewNscStore(t)
	defer ts.Cleanup()
	p := nsc.NewNscProvider(ts.StoresDir(), ts.KeysDir())

	var seenAlgs []nkeys.Alg
	auth, err := authb.NewAuthWithOptions(p, &authb.Options{
		KeysWithAlgFn: func(prefix nkeys.PrefixByte, alg nkeys.Alg) (*authb.Key, error) {
			seenAlgs = append(seenAlgs, alg)
			k, err := authb.KeyForWithAlg(prefix, alg)
			if err != nil {
				return nil, err
			}
			// Intentionally clear ID to verify normalizeReturnedKey populates it.
			k.ID = ""
			return k, nil
		},
	})
	require.NoError(t, err)
	o, err := auth.Operators().Add("CUST_OP", authb.OperatorOptions{Algorithm: algPtr(nkeys.AlgMLDSA87)})
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA87, o.Algorithm())
	require.Contains(t, seenAlgs, nkeys.AlgMLDSA87)

	k, err := authb.KeyForWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	require.Equal(t, k.ID, authb.CanonicalKeyID(k.Public))
	require.Equal(t, k.ID, authb.CanonicalKeyID(string(k.Seed)))
	require.True(t, k.Matches(k.ID))
	require.True(t, k.Matches(k.Public))

	cid, err := authb.CanonicalIDFor(k.Public, nkeys.PrefixByteAccount)
	require.NoError(t, err)
	require.Equal(t, k.ID, cid)
	cid, err = authb.CanonicalIDFor(k.ID, nkeys.PrefixByteAccount)
	require.NoError(t, err)
	require.Equal(t, k.ID, cid)
	_, err = authb.CanonicalIDFor(k.ID, nkeys.PrefixByteUser)
	require.Error(t, err)
}

func Test_NscProviderPQKeySharding(t *testing.T) {
	ts := NewNscStore(t)
	defer ts.Cleanup()
	p := nsc.NewNscProvider(ts.StoresDir(), ts.KeysDir())

	auth, err := authb.NewAuth(p)
	require.NoError(t, err)

	o44, err := auth.Operators().Add("PQ44_SHARD_OP")
	require.NoError(t, err)
	a44, err := o44.Accounts().Add("PQ44_SHARD_ACC")
	require.NoError(t, err)
	u44, err := a44.Users().Add("PQ44_SHARD_USR", "")
	require.NoError(t, err)

	o65, err := auth.Operators().Add("PQ65_SHARD_OP", authb.OperatorOptions{Algorithm: algPtr(nkeys.AlgMLDSA65)})
	require.NoError(t, err)
	oEd, err := auth.Operators().Add("ED_SHARD_OP", authb.OperatorOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	require.NoError(t, err)

	require.NoError(t, auth.Commit())

	for _, id := range []string{o44.Subject(), a44.Subject(), u44.Subject(), o65.Subject()} {
		require.Equal(t, "PQ", id[1:3])
		want := filepath.Join(ts.KeysDir(), nscstore.KeysDir, id[:1], id[1:4], id[4:6], id+nscstore.NKeyExtension)
		require.Equal(t, want, ts.KeyPath(id))
		require.Equal(t, want, nscstore.GetKeyPath(id))
		require.FileExists(t, want)
		oldPath := filepath.Join(ts.KeysDir(), nscstore.KeysDir, id[:1], id[1:3], id+nscstore.NKeyExtension)
		require.NoFileExists(t, oldPath)
	}

	edID := oEd.Subject()
	wantEd := filepath.Join(ts.KeysDir(), nscstore.KeysDir, edID[:1], edID[1:3], edID+nscstore.NKeyExtension)
	require.Equal(t, wantEd, ts.KeyPath(edID))
	require.Equal(t, wantEd, nscstore.GetKeyPath(edID))
	require.FileExists(t, wantEd)

	// Deleting the PQ account removes its account and user keys and cleans up empty PQ<alg> dirs.
	require.NoError(t, o44.Accounts().Delete("PQ44_SHARD_ACC"))
	require.NoError(t, auth.Commit())
	require.False(t, ts.KeyExists(a44.Subject()))
	require.False(t, ts.KeyExists(u44.Subject()))
	require.NoDirExists(t, filepath.Join(ts.KeysDir(), nscstore.KeysDir, "A", a44.Subject()[1:4]))
	require.NoDirExists(t, filepath.Join(ts.KeysDir(), nscstore.KeysDir, "U", u44.Subject()[1:4]))
	require.True(t, ts.KeyExists(o44.Subject()))

	// Corrupting a stored key file with a different key's seed must fail reload.
	otherKey, err := authb.KeyFor(nkeys.PrefixByteOperator)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(ts.KeyPath(o44.Subject()), otherKey.Seed, 0o600))
	require.Error(t, auth.Reload())
}
