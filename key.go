package authb

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

const (
	// DefaultSigningAlgorithm is the default signing algorithm used for new
	// greenfield operators when no explicit algorithm is configured.
	DefaultSigningAlgorithm = nkeys.AlgMLDSA44
	// DefaultCurveAlgorithm is the default key-encapsulation/curve algorithm
	// used for new encryption keys when no explicit algorithm is configured.
	DefaultCurveAlgorithm = nkeys.AlgXWingMLDSA44
)

type Key struct {
	Pair   nkeys.KeyPair
	ID     string
	Public string
	Seed   []byte
}

func (k *Key) Algorithm() nkeys.Alg {
	if k == nil {
		return nkeys.AlgUnknown
	}
	if k.Pair != nil {
		return k.Pair.Algorithm()
	}
	if k.ID != "" {
		return nkeys.Algorithm(k.ID)
	}
	if k.Public != "" {
		return nkeys.Algorithm(k.Public)
	}
	return nkeys.AlgUnknown
}

// Matches reports whether pubOrID matches this key's canonical ID or full public key.
func (k *Key) Matches(pubOrID string) bool {
	if k == nil || pubOrID == "" {
		return false
	}
	kid := k.ID
	if kid == "" && k.Public != "" {
		kid = CanonicalKeyID(k.Public)
	}
	if (kid != "" && pubOrID == kid) || (k.Public != "" && pubOrID == k.Public) {
		return true
	}
	// IsValidID is cheap; it skips the costly public key decode for names and full keys.
	if k.Public != "" && nkeys.IsValidID(pubOrID) && nkeys.MatchPublicKeyToID(k.Public, pubOrID) == nil {
		return true
	}
	if id := CanonicalKeyID(pubOrID); id != "" && kid != "" && id == kid {
		return true
	}
	return false
}

// CanonicalKeyID returns the canonical key ID (56 characters for Ed25519,
// 60 characters for post-quantum ML-DSA) for a full public key, seed, or
// canonical ID. If the input is already a canonical ID or cannot be normalized
// (such as a curve public key), it is returned trimmed as-is.
func CanonicalKeyID(pubOrID string) string {
	s := strings.TrimSpace(pubOrID)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "S") {
		if kp, err := nkeys.FromSeed([]byte(s)); err == nil {
			defer kp.Wipe()
			if id, err := kp.ID(); err == nil && id != "" {
				return id
			}
			if pub, err := kp.PublicKey(); err == nil && pub != "" {
				return pub
			}
		}
		return s
	}
	if nkeys.IsValidPublicKey(s) {
		if kp, err := nkeys.FromPublicKey(s); err == nil {
			if id, err := kp.ID(); err == nil && id != "" {
				return id
			}
		}
	}
	return s
}

func isValidIDForPrefix(id string, p nkeys.PrefixByte) bool {
	switch p {
	case nkeys.PrefixByteOperator:
		return nkeys.IsValidOperatorID(id)
	case nkeys.PrefixByteAccount:
		return nkeys.IsValidAccountID(id)
	case nkeys.PrefixByteUser:
		return nkeys.IsValidUserID(id)
	case nkeys.PrefixByteServer:
		return nkeys.IsValidServerID(id)
	case nkeys.PrefixByteCluster:
		return nkeys.IsValidClusterID(id)
	case nkeys.PrefixByteCurve:
		return nkeys.IsValidCurveID(id) || nkeys.IsValidPublicCurveKey(id)
	default:
		return nkeys.IsValidID(id)
	}
}

// CanonicalIDFor validates key (which may be a seed, full public key, or
// canonical key ID) against the expected prefix byte(s) and returns its
// canonical ID (or full public key for curve keys).
func CanonicalIDFor(key string, check ...nkeys.PrefixByte) (string, error) {
	s := strings.TrimSpace(key)
	if s == "" {
		return "", fmt.Errorf("invalid key - empty string")
	}
	if strings.HasPrefix(s, "S") || nkeys.IsValidPublicKey(s) {
		k, err := KeyFrom(s, check...)
		if err != nil {
			return "", err
		}
		if k.ID != "" {
			return k.ID, nil
		}
		return k.Public, nil
	}
	if len(check) == 0 {
		if nkeys.IsValidID(s) {
			return s, nil
		}
		return "", fmt.Errorf("invalid key %q", s)
	}
	for _, p := range check {
		if p == nkeys.PrefixByteSeed {
			continue
		}
		if isValidIDForPrefix(s, p) {
			return s, nil
		}
	}
	return "", fmt.Errorf("invalid key %q", s)
}

func populateKeyFields(k *Key) error {
	var err error
	k.Public, err = k.Pair.PublicKey()
	if err != nil {
		return err
	}
	id, err := k.Pair.ID()
	if err == nil && id != "" {
		k.ID = id
	} else {
		k.ID = k.Public
	}
	return nil
}

func (k *Key) MarshalJSON() ([]byte, error) {
	val := string(k.Seed)
	if val == "" {
		val = k.Public
	}
	return json.Marshal(&struct {
		Key string `json:"key"`
	}{
		Key: val,
	})
}

func (k *Key) UnmarshalJSON(data []byte) error {
	var v struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	parsed, err := KeyFrom(v.Key)
	if err != nil {
		return err
	}
	*k = *parsed
	return nil
}

func KeyFromNkey(kp nkeys.KeyPair, check ...nkeys.PrefixByte) (*Key, error) {
	if kp == nil {
		return nil, fmt.Errorf("invalid key - nil keypair")
	}
	if len(check) > 0 {
		if err := nkeys.CompatibleKeyPair(kp, check...); err != nil {
			return nil, err
		}
	}
	k := &Key{Pair: kp}
	if err := populateKeyFields(k); err != nil {
		return nil, err
	}
	k.Seed, _ = kp.Seed()
	return k, nil
}

func KeyFrom(key string, check ...nkeys.PrefixByte) (*Key, error) {
	k := &Key{}
	var err error
	key = strings.TrimSpace(key)
	if len(key) == 0 {
		return nil, fmt.Errorf("invalid key - empty string")
	}
	if key[0] == 'S' {
		k.Pair, err = nkeys.FromSeed([]byte(key))
		if err != nil {
			return nil, err
		}
		k.Seed, err = k.Pair.Seed()
		if err != nil {
			return nil, err
		}
	} else {
		k.Pair, err = nkeys.FromPublicKey(key)
		if err != nil {
			return nil, err
		}
	}
	if len(check) > 0 {
		if err = nkeys.CompatibleKeyPair(k.Pair, check...); err != nil {
			return nil, err
		}
	}
	if err = populateKeyFields(k); err != nil {
		return nil, err
	}
	return k, nil
}

// suppliedKey checks a caller-supplied rotation key for kind (such as
// "account") and returns it in normalized form. It needs a private seed unless
// extSigner is set.
func suppliedKey(k *Key, p nkeys.PrefixByte, kind string, extSigner bool) (*Key, error) {
	if k.Pair == nil {
		return nil, fmt.Errorf("new %s key must include a valid keypair", kind)
	}
	normalized, err := KeyFromNkey(k.Pair, p)
	if err != nil {
		return nil, fmt.Errorf("new key is not a valid %s key: %w", kind, err)
	}
	if len(normalized.Seed) == 0 && len(k.Seed) > 0 {
		seedKey, serr := KeyFrom(string(k.Seed), p, nkeys.PrefixByteSeed)
		if serr != nil || !seedKey.Matches(normalized.ID) {
			return nil, fmt.Errorf("new %s key seed does not match keypair", kind)
		}
		normalized = seedKey
	}
	if !extSigner && len(normalized.Seed) == 0 {
		return nil, fmt.Errorf("new %s key must include a private seed", kind)
	}
	return normalized, nil
}

func defaultAlgForPrefix(p nkeys.PrefixByte) nkeys.Alg {
	if p == nkeys.PrefixByteCurve {
		return DefaultCurveAlgorithm
	}
	return DefaultSigningAlgorithm
}

// KeyFor generates a new keypair for prefix p using the default post-quantum
// algorithm (ML-DSA-44 for signing keys, X-Wing for curve keys).
func KeyFor(p nkeys.PrefixByte) (*Key, error) {
	return KeyForWithAlg(p, defaultAlgForPrefix(p))
}

// KeyForWithAlg generates a new keypair for prefix p using the specified algorithm.
func KeyForWithAlg(p nkeys.PrefixByte, alg nkeys.Alg) (*Key, error) {
	k := &Key{}
	var err error
	if p == nkeys.PrefixByteCurve {
		switch alg {
		case nkeys.AlgEd25519:
			alg = nkeys.AlgX25519
		case nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87:
			alg = DefaultCurveAlgorithm
		}
	}
	k.Pair, err = nkeys.CreatePairWithAlg(p, alg)
	if err != nil {
		return nil, err
	}
	k.Seed, err = k.Pair.Seed()
	if err != nil {
		return nil, err
	}
	if err = populateKeyFields(k); err != nil {
		return nil, err
	}
	return k, nil
}

// decodeWithResolver decodes and verifies token as claims of type T. A nil
// resolver verifies the token as self-signed.
func decodeWithResolver[T jwt.Claims](token string, resolver jwt.KeyResolver, kind string) (T, error) {
	var zero T
	claims, err := jwt.DecodeWithResolver(token, resolver)
	if err != nil {
		return zero, err
	}
	c, ok := claims.(T)
	if !ok {
		return zero, fmt.Errorf("not %s claim", kind)
	}
	return c, nil
}

// DecodeAccountClaimsWithResolver decodes and verifies an account JWT using
// resolver to look up post-quantum operator issuer keys when needed.
func DecodeAccountClaimsWithResolver(token string, resolver jwt.KeyResolver) (*jwt.AccountClaims, error) {
	return decodeWithResolver[*jwt.AccountClaims](token, resolver, "account")
}

// DecodeUserClaimsWithResolver decodes and verifies a user JWT using resolver
// to look up post-quantum account issuer keys when needed.
func DecodeUserClaimsWithResolver(token string, resolver jwt.KeyResolver) (*jwt.UserClaims, error) {
	return decodeWithResolver[*jwt.UserClaims](token, resolver, "user")
}

// DecodeUserClaimsForAccount decodes and verifies a user JWT against an
// account claim (including its active principal key and signing keys).
func DecodeUserClaimsForAccount(token string, ac *jwt.AccountClaims) (*jwt.UserClaims, error) {
	if ac == nil {
		return nil, errors.New("account claims are required to decode user JWT")
	}
	return DecodeUserClaimsWithResolver(token, ac.ResolveKey)
}

func accountHasPQKeys(ac *jwt.AccountClaims) bool {
	if ac == nil {
		return false
	}
	if nkeys.Algorithm(ac.PrincipalPublicKey()).IsPostQuantum() || nkeys.Algorithm(ac.Subject).IsPostQuantum() {
		return true
	}
	for k := range ac.SigningKeys {
		if nkeys.Algorithm(k).IsPostQuantum() {
			return true
		}
	}
	return false
}

func firstBlockingValidationError(vr *jwt.ValidationResults) error {
	if errs := vr.Errors(); len(errs) > 0 {
		return errs[0]
	}
	for _, issue := range vr.Issues {
		if issue.Blocking || issue.TimeCheck {
			return errors.New(issue.Description)
		}
	}
	return errors.New("claim validation failed")
}

// ValidateUserClaimForAccount checks that an authorized key of the account
// issued uc, and that uc stays within the scope of a scoped signing key.
func ValidateUserClaimForAccount(ac *jwt.AccountClaims, uc *jwt.UserClaims, opStrict bool) error {
	if ac == nil || uc == nil {
		return errors.New("account and user claims are required")
	}
	if !ac.DidSignWithStrict(uc, opStrict) {
		return fmt.Errorf("user %q is not issued by an authorized signing key of account %q", uc.Name, ac.Name)
	}
	if scope, ok := ac.SigningKeys.GetScope(uc.Issuer); ok && scope != nil {
		if err := scope.ValidateScopedSigner(uc); err != nil {
			return fmt.Errorf("user %q violates signing key scope: %w", uc.Name, err)
		}
	}
	return nil
}

func isReservedGenericType(gc *jwt.GenericClaims) bool {
	if gc == nil || gc.Data == nil {
		return false
	}
	raw, ok := gc.Data["type"]
	if !ok {
		return false
	}
	var s string
	switch v := raw.(type) {
	case string:
		s = v
	case jwt.ClaimType:
		s = string(v)
	default:
		return false
	}
	switch jwt.ClaimType(strings.ToLower(strings.TrimSpace(s))) {
	case jwt.OperatorClaim, jwt.AccountClaim, jwt.UserClaim, jwt.ActivationClaim,
		jwt.AuthorizationRequestClaim, jwt.AuthorizationResponseClaim:
		return true
	default:
		return false
	}
}
