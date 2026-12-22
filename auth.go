package authb

import (
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

type KeysFn func(p nkeys.PrefixByte) (*Key, error)

// KeysWithAlgFn generates a keypair for prefix p with the requested algorithm.
type KeysWithAlgFn func(p nkeys.PrefixByte, alg nkeys.Alg) (*Key, error)

type Options struct {
	SignFn        jwt.SignFn
	KeysFn        KeysFn
	KeysWithAlgFn KeysWithAlgFn
	// Algorithm overrides the default algorithm for newly created greenfield
	// operators when no custom KeysFn/KeysWithAlgFn is used. When nil, defaults
	// to DefaultSigningAlgorithm (AlgMLDSA44).
	Algorithm *nkeys.Alg
}

type IssuingService interface {
	Sign(c jwt.Claims, key *Key) (string, error)
	NewKey(prefixByte nkeys.PrefixByte) (*Key, error)
}

// algIssuingService is an optional extension of IssuingService implemented by
// AuthImpl to support adaptive algorithm inheritance without breaking existing
// IssuingService mocks.
type algIssuingService interface {
	NewKeyWithAlg(prefixByte nkeys.PrefixByte, alg nkeys.Alg) (*Key, error)
}

func hasExternalSigner(svc IssuingService) bool {
	if a, ok := svc.(*AuthImpl); ok && a.opts != nil && a.opts.SignFn != nil {
		return true
	}
	return false
}

func isOperatorIDInUse(svc IssuingService, exclude *OperatorData, id string) bool {
	if a, ok := svc.(*AuthImpl); ok {
		for _, op := range a.operators {
			if op == exclude || op.Claim == nil {
				continue
			}
			if op.Claim.Subject == id || op.Claim.HasSigningKey(id) {
				return true
			}
		}
	}
	return false
}

func isAccountKeyInUseAcrossAuth(svc IssuingService, exclude *AccountData, id string) (string, bool) {
	if a, ok := svc.(*AuthImpl); ok {
		for _, op := range a.operators {
			for _, acc := range op.AccountDatas {
				if acc == exclude || acc.Claim == nil {
					continue
				}
				if acc.Claim.Subject == id || acc.Claim.PrincipalID() == id || acc.Claim.SigningKeys.Contains(id) {
					return acc.Name(), true
				}
			}
		}
	}
	return "", false
}

func normalizeReturnedKey(k *Key, requireAlg *nkeys.Alg) (*Key, error) {
	if k == nil {
		return nil, fmt.Errorf("key generator returned nil key")
	}
	if k.Pair != nil {
		if err := populateKeyFields(k); err != nil {
			return nil, err
		}
		if len(k.Seed) == 0 {
			if seed, err := k.Pair.Seed(); err == nil && len(seed) > 0 {
				k.Seed = seed
			}
		}
	} else if k.Public != "" {
		parsed, err := KeyFrom(k.Public)
		if err != nil {
			return nil, fmt.Errorf("key generator returned invalid public key: %w", err)
		}
		k.Pair = parsed.Pair
		k.ID = parsed.ID
		k.Public = parsed.Public
	} else if len(k.Seed) > 0 {
		parsed, err := KeyFrom(string(k.Seed))
		if err != nil {
			return nil, fmt.Errorf("key generator returned invalid seed: %w", err)
		}
		*k = *parsed
	} else {
		return nil, fmt.Errorf("key generator returned empty key")
	}
	if k.Public == "" || k.ID == "" {
		return nil, fmt.Errorf("key generator returned key without public key or ID")
	}
	if requireAlg != nil && *requireAlg != nkeys.AlgUnknown && k.Algorithm() != *requireAlg {
		return nil, fmt.Errorf("key generator returned %s key, expected %s", k.Algorithm().String(), requireAlg.String())
	}
	return k, nil
}

func newKeyWithAlg(svc IssuingService, p nkeys.PrefixByte, alg nkeys.Alg) (*Key, error) {
	return newKeyWithAlgRequired(svc, p, alg, false)
}

func newKeyWithAlgRequired(svc IssuingService, p nkeys.PrefixByte, alg nkeys.Alg, requireExact bool) (*Key, error) {
	var (
		k   *Key
		err error
	)
	if as, ok := svc.(algIssuingService); ok {
		k, err = as.NewKeyWithAlg(p, alg)
	} else {
		k, err = svc.NewKey(p)
	}
	if err != nil {
		return nil, err
	}
	var req *nkeys.Alg
	if requireExact {
		req = &alg
	}
	return normalizeReturnedKey(k, req)
}

// oneOpt returns the single options value passed to an Add, the zero value when
// none was passed, and an error when more than one was passed.
func oneOpt[T any](what string, opts []T) (T, error) {
	var zero T
	switch len(opts) {
	case 0:
		return zero, nil
	case 1:
		return opts[0], nil
	default:
		return zero, fmt.Errorf("at most one %s value may be specified, got %d", what, len(opts))
	}
}

// newEntityKey creates the key for a new entity: with explicit nil it uses def,
// otherwise it requires exactly the explicit algorithm.
func newEntityKey(svc IssuingService, p nkeys.PrefixByte, def nkeys.Alg, explicit *nkeys.Alg) (*Key, error) {
	if explicit == nil {
		return newKeyWithAlg(svc, p, def)
	}
	if *explicit == nkeys.AlgUnknown {
		return nil, fmt.Errorf("options Algorithm must name a key algorithm, got %s", explicit.String())
	}
	return newKeyWithAlgRequired(svc, p, *explicit, true)
}

// checkAlgBinding refuses a post-quantum subject under a classical signer
// before a key is created. for users and accounts, and for account signing
// keys (a claim listing a post-quantum signing key), this is the jwt binding;
// for operator signing keys it is jab policy, since jwt doesn't bind them.
func checkAlgBinding(subject nkeys.Alg, signer nkeys.Alg, what string) error {
	if subject.IsPostQuantum() && !signer.IsPostQuantum() {
		return fmt.Errorf("a %s %s requires a post-quantum signer, but the signer is %s", subject.String(), what, signer.String())
	}
	return nil
}

type AuthImpl struct {
	provider        AuthProvider
	operators       []*OperatorData
	opts            *Options
	hasCustomKeysFn bool
}

func NewAuth(provider AuthProvider) (*AuthImpl, error) {
	return NewAuthWithOptions(provider, nil)
}

func NewAuthWithOptions(provider AuthProvider, opts *Options) (*AuthImpl, error) {
	var cfg Options
	if opts != nil {
		cfg = *opts
	}
	hasCustomKeysFn := cfg.KeysFn != nil && reflect.ValueOf(cfg.KeysFn).Pointer() != reflect.ValueOf(KeyFor).Pointer()
	if cfg.KeysFn == nil {
		cfg.KeysFn = KeyFor
	}

	auth := &AuthImpl{provider: provider, opts: &cfg, hasCustomKeysFn: hasCustomKeysFn}
	operators, err := auth.provider.Load()
	if err != nil {
		return nil, err
	}
	auth.operators = operators
	auth.initSigningService()
	return auth, nil
}

func (a *AuthImpl) initSigningService() {
	for _, op := range a.operators {
		op.SigningService = a
	}
}

func (a *AuthImpl) defaultAlgFor(p nkeys.PrefixByte) nkeys.Alg {
	if a.opts == nil || a.opts.Algorithm == nil {
		return defaultAlgForPrefix(p)
	}
	alg := *a.opts.Algorithm
	if p == nkeys.PrefixByteCurve {
		if alg == nkeys.AlgEd25519 || alg == nkeys.AlgX25519 {
			return nkeys.AlgX25519
		}
		return DefaultCurveAlgorithm
	}
	return alg
}

func (a *AuthImpl) Sign(c jwt.Claims, key *Key) (string, error) {
	if key == nil {
		return "", fmt.Errorf("signing key is nil")
	}
	var signFn jwt.SignFn
	if a.opts != nil {
		signFn = a.opts.SignFn
	}
	kp := key.Pair
	if signFn != nil {
		var err error
		kp, err = nkeys.FromPublicKey(key.Public)
		if err != nil {
			return "", err
		}
	}
	return c.EncodeWithSigner(kp, signFn)
}

func (a *AuthImpl) NewKey(prefixByte nkeys.PrefixByte) (*Key, error) {
	return a.NewKeyWithAlg(prefixByte, a.defaultAlgFor(prefixByte))
}

func (a *AuthImpl) NewKeyWithAlg(prefixByte nkeys.PrefixByte, alg nkeys.Alg) (*Key, error) {
	if a.opts != nil && a.opts.KeysWithAlgFn != nil {
		k, err := a.opts.KeysWithAlgFn(prefixByte, alg)
		if err != nil {
			return nil, err
		}
		return normalizeReturnedKey(k, nil)
	}
	if a.hasCustomKeysFn {
		k, err := a.opts.KeysFn(prefixByte)
		if err != nil {
			return nil, err
		}
		return normalizeReturnedKey(k, nil)
	}
	if alg == nkeys.AlgUnknown {
		alg = a.defaultAlgFor(prefixByte)
	}
	return KeyForWithAlg(prefixByte, alg)
}

type OperatorsImpl struct {
	auth *AuthImpl
}

func (a *AuthImpl) MarshalJSON() ([]byte, error) {
	return json.MarshalIndent(&struct {
		Operators []*OperatorData `json:"operators"`
	}{
		Operators: a.operators,
	}, "", "  ")
}

func (a *AuthImpl) UnmarshalJSON(data []byte) error {
	var v struct {
		Operators []*OperatorData `json:"operators"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	for i, o := range v.Operators {
		if o == nil {
			return fmt.Errorf("operator %d is null", i)
		}
	}
	a.operators = v.Operators
	if a.opts == nil {
		a.opts = &Options{KeysFn: KeyFor}
	}
	a.initSigningService()
	return nil
}

func (a *AuthImpl) Operators() Operators {
	return &OperatorsImpl{auth: a}
}

func (a *OperatorsImpl) List() []Operator {
	v := make([]Operator, len(a.auth.operators))
	for i, o := range a.auth.operators {
		v[i] = o
	}
	return v
}

func (a *OperatorsImpl) Get(name string) (Operator, error) {
	cid := CanonicalKeyID(name)
	for _, o := range a.auth.operators {
		if o.EntityName == name || o.Subject() == cid || o.Key.Matches(name) {
			return o, nil
		}
	}
	return nil, ErrNotFound
}

func (a *OperatorsImpl) Add(name string, opts ...OperatorOptions) (Operator, error) {
	opt, err := oneOpt("OperatorOptions", opts)
	if err != nil {
		return nil, err
	}
	data := &OperatorData{SigningService: a.auth}
	data.EntityName = name
	data.Key, err = newEntityKey(data.SigningService, nkeys.PrefixByteOperator, a.auth.defaultAlgFor(nkeys.PrefixByteOperator), opt.Algorithm)
	if err != nil {
		return nil, err
	}
	data.Claim = jwt.NewOperatorClaims(data.Key.Public)
	data.Claim.Name = name

	if err := data.update(); err != nil {
		return nil, err
	}
	a.auth.operators = append(a.auth.operators, data)
	return data, nil
}

func (a *OperatorsImpl) Delete(name string) error {
	cid := CanonicalKeyID(name)
	idx := -1
	for i, op := range a.auth.operators {
		if op.EntityName == name || op.Subject() == cid || op.Key.Matches(name) {
			idx = i
			break
		}
	}
	if idx != -1 {
		a.auth.operators[idx] = a.auth.operators[len(a.auth.operators)-1]
		a.auth.operators = a.auth.operators[:len(a.auth.operators)-1]
	}
	return nil
}

func (a *OperatorsImpl) Import(token []byte, keys []string) (Operator, error) {
	claim, err := jwt.DecodeOperatorClaims(string(token))
	if err != nil {
		return nil, err
	}

	m := make(map[string]*Key, len(keys))
	for i, k := range keys {
		key, err := KeyFrom(k, nkeys.PrefixByteOperator, nkeys.PrefixByteSeed)
		if err != nil {
			return nil, fmt.Errorf("invalid seed at %d: %w", i, err)
		}
		if key.ID != claim.Subject && !claim.HasSigningKey(key.ID) {
			return nil, fmt.Errorf("invalid seed at %d (%s): is not referenced by the operator", i, key.ID)
		}
		m[key.ID] = key
	}
	if len(m) != len(claim.SigningKeys)+1 {
		return nil, fmt.Errorf("not all keys are provided: %d", len(keys))
	}

	var ok bool
	data := &OperatorData{SigningService: a.auth}
	data.Claim = claim
	data.EntityName = claim.Name
	data.Key, ok = m[claim.Subject]
	if !ok {
		return nil, fmt.Errorf("%s was not provided", claim.Subject)
	}
	data.AddedKeys = append(data.AddedKeys, data.Key)
	for _, k := range claim.SigningKeys {
		kid := CanonicalKeyID(k)
		key, ok := m[kid]
		if !ok {
			return nil, fmt.Errorf("%s was not provided", kid)
		}
		data.OperatorSigningKeys = append(data.OperatorSigningKeys, key)
		data.AddedKeys = append(data.AddedKeys, key)
	}
	if err := data.update(); err != nil {
		return nil, err
	}
	a.auth.operators = append(a.auth.operators, data)
	return data, nil
}

func (a *AuthImpl) Commit() error {
	return a.provider.Store(a.operators)
}

func (a *AuthImpl) Reload() error {
	var err error
	a.operators, err = a.provider.Load()
	if err != nil {
		return err
	}
	a.initSigningService()
	return nil
}

func (b *BaseData) JWT() string {
	return b.Token
}

func isNil(T any) bool {
	return T == nil || reflect.ValueOf(T).IsNil()
}

// LiveKeyIDs returns the IDs of every key that operators still use: operator,
// account and signing keys, and the keys of users that are not ephemeral.
// Providers use it to keep a key that is still in use when they delete keys.
func LiveKeyIDs(operators []*OperatorData) map[string]struct{} {
	live := make(map[string]struct{})
	addKey := func(k *Key) {
		if k == nil {
			return
		}
		id := k.ID
		if id == "" {
			id = CanonicalKeyID(k.Public)
		}
		if id != "" {
			live[id] = struct{}{}
		}
	}
	for _, o := range operators {
		addKey(o.Key)
		for _, sk := range o.OperatorSigningKeys {
			addKey(sk)
		}
		for _, a := range o.AccountDatas {
			addKey(a.Key)
			for _, sk := range a.AccountSigningKeys {
				addKey(sk)
			}
			for _, u := range a.UserDatas {
				if !u.Ephemeral {
					addKey(u.Key)
				}
			}
		}
	}
	return live
}
