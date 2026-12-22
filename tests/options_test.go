package tests

import (
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	authb "github.com/synadia-io/jwt-auth-builder.go"
)

func (t *ProviderSuite) Test_AddOptionsHonorAlgorithm() {
	auth, err := authb.NewAuth(t.Provider)
	t.NoError(err)

	o, err := auth.Operators().Add("O", authb.OperatorOptions{Algorithm: algPtr(nkeys.AlgMLDSA65)})
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, o.Algorithm())

	osk87, err := o.SigningKeys().Add(authb.SigningKeyOptions{Algorithm: algPtr(nkeys.AlgMLDSA87)})
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA87, nkeys.Algorithm(osk87))
	oskEd, err := o.SigningKeys().Add(authb.SigningKeyOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, nkeys.Algorithm(oskEd))

	a, err := o.Accounts().Add("A", authb.AccountOptions{Algorithm: algPtr(nkeys.AlgMLDSA87)})
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA87, a.Algorithm())
	aEd, err := o.Accounts().Add("AED", authb.AccountOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, aEd.Algorithm())

	ask, err := a.ScopedSigningKeys().Add(authb.SigningKeyOptions{Algorithm: algPtr(nkeys.AlgMLDSA44)})
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, nkeys.Algorithm(ask))
	scope, err := a.ScopedSigningKeys().AddScope("r", authb.SigningKeyOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, nkeys.Algorithm(scope.Key()))

	u, err := a.Users().Add("U", ask, authb.UserOptions{Algorithm: algPtr(nkeys.AlgMLDSA65)})
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, u.Algorithm())

	t.NoError(auth.Commit())
	t.NoError(auth.Reload())

	o, err = auth.Operators().Get("O")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, o.Algorithm())
	a, err = o.Accounts().Get("A")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA87, a.Algorithm())
	aEd, err = o.Accounts().Get("AED")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, aEd.Algorithm())
	u, err = a.Users().Get("U")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, u.Algorithm())
}

func (t *ProviderSuite) Test_AddOptionsDefaultsUnchanged() {
	// an Options.Algorithm default with options that leave Algorithm nil
	auth, err := authb.NewAuthWithOptions(t.Provider, &authb.Options{Algorithm: algPtr(nkeys.AlgMLDSA65)})
	t.NoError(err)

	o, err := auth.Operators().Add("O", authb.OperatorOptions{})
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, o.Algorithm())
	osk, err := o.SigningKeys().Add(authb.SigningKeyOptions{})
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, nkeys.Algorithm(osk))

	// the account follows its operator, not Options.Algorithm
	oEd, err := auth.Operators().Add("OED", authb.OperatorOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.NoError(err)
	a, err := oEd.Accounts().Add("A", authb.AccountOptions{})
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, a.Algorithm())
	ask, err := a.ScopedSigningKeys().Add(authb.SigningKeyOptions{})
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, nkeys.Algorithm(ask))
	scope, err := a.ScopedSigningKeys().AddScope("r")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, nkeys.Algorithm(scope.Key()))

	// the user follows its signer: an Ed25519 signing key under a PQ account
	ap, err := o.Accounts().Add("AP")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, ap.Algorithm())
	edsk, err := ap.ScopedSigningKeys().Add(authb.SigningKeyOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.NoError(err)
	u, err := ap.Users().Add("U", edsk, authb.UserOptions{})
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, u.Algorithm())
	up, err := ap.Users().Add("UP", "")
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, up.Algorithm())
}

func (t *ProviderSuite) Test_AddOptionsEd25519UserUnderPQAccount() {
	auth, err := authb.NewAuth(t.Provider)
	t.NoError(err)
	o, err := auth.Operators().Add("O")
	t.NoError(err)
	a, err := o.Accounts().Add("A")
	t.NoError(err)
	t.True(a.Algorithm().IsPostQuantum())
	sk, err := a.ScopedSigningKeys().Add()
	t.NoError(err)
	t.True(nkeys.Algorithm(sk).IsPostQuantum())

	ed := nkeys.AlgEd25519
	uPrincipal, err := a.Users().Add("up", "", authb.UserOptions{Algorithm: &ed})
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, uPrincipal.Algorithm())
	uSK, err := a.Users().Add("usk", sk, authb.UserOptions{Algorithm: &ed})
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, uSK.Algorithm())
	t.Equal(a.Subject(), uSK.IssuerAccount())

	t.NoError(auth.Commit())
	t.NoError(auth.Reload())
	o, err = auth.Operators().Get("O")
	t.NoError(err)
	a, err = o.Accounts().Get("A")
	t.NoError(err)

	// the jwts verify against the account
	od := o.(*authb.OperatorData)
	ac, err := authb.DecodeAccountClaimsWithResolver(a.JWT(), od.Claim.ResolveKey)
	t.NoError(err)
	for _, name := range []string{"up", "usk"} {
		u, err := a.Users().Get(name)
		t.NoError(err)
		t.Equal(nkeys.AlgEd25519, u.Algorithm())
		c, err := jwt.DecodeWithResolver(u.JWT(), ac.ResolveKey)
		t.NoError(err)
		uc, ok := c.(*jwt.UserClaims)
		t.True(ok)
		t.Equal(u.Subject(), uc.Subject)
		t.True(nkeys.Algorithm(uc.Issuer).IsPostQuantum())
	}
}

func (t *ProviderSuite) Test_AddOptionsPQUnderClassicalRefused() {
	auth, err := authb.NewAuthWithOptions(t.Provider, &authb.Options{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.NoError(err)
	o, err := auth.Operators().Add("O")
	t.NoError(err)
	t.Equal(nkeys.AlgEd25519, o.Algorithm())
	a, err := o.Accounts().Add("A")
	t.NoError(err)
	sk, err := a.ScopedSigningKeys().Add()
	t.NoError(err)

	pq := nkeys.AlgMLDSA44
	_, err = a.Users().Add("u", "", authb.UserOptions{Algorithm: &pq})
	t.ErrorContains(err, "requires a post-quantum signer")
	_, err = a.Users().Add("u", sk, authb.UserOptions{Algorithm: &pq})
	t.ErrorContains(err, "requires a post-quantum signer")
	t.Empty(a.Users().List())

	_, err = o.Accounts().Add("B", authb.AccountOptions{Algorithm: &pq})
	t.ErrorContains(err, "requires a post-quantum signer")
	t.Len(o.Accounts().List(), 1)

	_, err = o.SigningKeys().Add(authb.SigningKeyOptions{Algorithm: &pq})
	t.ErrorContains(err, "requires a post-quantum signer")
	t.Empty(o.SigningKeys().List())

	_, err = a.ScopedSigningKeys().Add(authb.SigningKeyOptions{Algorithm: &pq})
	t.ErrorContains(err, "requires a post-quantum signer")
	_, err = a.ScopedSigningKeys().AddScope("r", authb.SigningKeyOptions{Algorithm: &pq})
	t.ErrorContains(err, "requires a post-quantum signer")
	t.Len(a.ScopedSigningKeys().List(), 1)

	// a strict operator with only a classical signing key cannot sign a pq account
	s, err := auth.Operators().Add("S")
	t.NoError(err)
	osk, err := s.SigningKeys().Add()
	t.NoError(err)
	t.NoError(s.SetStrictSigningKeyUsage(true))
	_, err = s.Accounts().Add("C", authb.AccountOptions{Algorithm: &pq})
	t.ErrorContains(err, "strict operator has no signing key that can sign a "+pq.String()+" account")
	t.Empty(s.Accounts().List())
	c, err := s.Accounts().Add("C", authb.AccountOptions{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.NoError(err)
	t.Equal(osk, c.Issuer())
}

func (t *ProviderSuite) Test_AddOptionsUnknownAlgorithmErrors() {
	auth, err := authb.NewAuth(t.Provider)
	t.NoError(err)
	unknown := nkeys.AlgUnknown
	_, err = auth.Operators().Add("O", authb.OperatorOptions{Algorithm: &unknown})
	t.ErrorContains(err, "options Algorithm must name a key algorithm")
	o, err := auth.Operators().Add("O")
	t.NoError(err)
	_, err = o.Accounts().Add("A", authb.AccountOptions{Algorithm: &unknown})
	t.ErrorContains(err, "options Algorithm must name a key algorithm")
	t.Empty(o.Accounts().List())
}

func (t *ProviderSuite) Test_AddOptionsMoreThanOneErrors() {
	auth, err := authb.NewAuth(t.Provider)
	t.NoError(err)
	ed := nkeys.AlgEd25519

	_, err = auth.Operators().Add("X", authb.OperatorOptions{}, authb.OperatorOptions{Algorithm: &ed})
	t.ErrorContains(err, "at most one")
	t.Empty(auth.Operators().List())

	o, err := auth.Operators().Add("O")
	t.NoError(err)
	_, err = o.Accounts().Add("X", authb.AccountOptions{}, authb.AccountOptions{})
	t.ErrorContains(err, "at most one")
	_, err = o.SigningKeys().Add(authb.SigningKeyOptions{}, authb.SigningKeyOptions{})
	t.ErrorContains(err, "at most one")

	a, err := o.Accounts().Add("A")
	t.NoError(err)
	_, err = a.Users().Add("X", "", authb.UserOptions{}, authb.UserOptions{})
	t.ErrorContains(err, "at most one")
	_, err = a.ScopedSigningKeys().Add(authb.SigningKeyOptions{}, authb.SigningKeyOptions{})
	t.ErrorContains(err, "at most one")
	_, err = a.ScopedSigningKeys().AddScope("r", authb.SigningKeyOptions{}, authb.SigningKeyOptions{})
	t.ErrorContains(err, "at most one")

	t.Len(o.Accounts().List(), 1)
	t.Empty(o.SigningKeys().List())
	t.Empty(a.Users().List())
	t.Empty(a.ScopedSigningKeys().List())
}

func (t *ProviderSuite) Test_ReissueOptions() {
	auth, err := authb.NewAuthWithOptions(t.Provider, &authb.Options{Algorithm: algPtr(nkeys.AlgEd25519)})
	t.NoError(err)
	o, err := auth.Operators().Add("O")
	t.NoError(err)
	a, err := o.Accounts().Add("A")
	t.NoError(err)
	_, err = a.Users().Add("u", "")
	t.NoError(err)

	// operator: classical to pq, outgoing key kept as a signing key by default
	oldOp := o.Subject()
	_, err = o.Reissue(authb.ReissueOptions{Algorithm: algPtr(nkeys.AlgMLDSA44)})
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA44, o.Algorithm())
	t.Contains(o.SigningKeys().List(), oldOp)

	// account: Force is operator only
	_, err = a.Reissue(authb.ReissueOptions{Algorithm: algPtr(nkeys.AlgMLDSA44), Force: true})
	t.ErrorContains(err, "Force")
	t.Equal(nkeys.AlgEd25519, a.Algorithm())

	// account: ConvertToSigningKey keeps the previous principal key as a signing key
	oldPrincipal := a.Subject()
	_, err = a.Reissue(authb.ReissueOptions{
		Algorithm:           algPtr(nkeys.AlgMLDSA65),
		ConvertToSigningKey: boolPtr(true),
	})
	t.NoError(err)
	t.Equal(nkeys.AlgMLDSA65, a.Algorithm())
	t.Equal(oldPrincipal, a.Subject())
	t.Contains(a.ScopedSigningKeys().List(), oldPrincipal)
	u, err := a.Users().Get("u")
	t.NoError(err)
	t.Equal(oldPrincipal, u.Issuer())

	t.NoError(auth.Commit())
	t.NoError(auth.Reload())
	o, err = auth.Operators().Get("O")
	t.NoError(err)
	a, err = o.Accounts().Get("A")
	t.NoError(err)
	t.Contains(a.ScopedSigningKeys().List(), oldPrincipal)
}
