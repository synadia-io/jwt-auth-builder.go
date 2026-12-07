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
	if pubOrID == k.ID || pubOrID == k.Public {
		return true
	}
	if k.Public != "" && nkeys.MatchPublicKeyToID(k.Public, pubOrID) == nil {
		return true
	}
	if id := CanonicalKeyID(pubOrID); id != "" && id == k.ID {
		return true
	}
	return false
}

// CanonicalKeyID returns the canonical 56-character key ID for a full public
// key, seed, or canonical ID. If the input is already a canonical ID or cannot
// be normalized (such as a curve public key), it is returned trimmed as-is.
func CanonicalKeyID(pubOrID string) string {
	s := strings.TrimSpace(pubOrID)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "S") {
		if kp, err := nkeys.FromSeed([]byte(s)); err == nil {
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
		return nkeys.IsValidPublicCurveKey(id)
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
	return json.Marshal(&struct {
		Key string `json:"key"`
	}{
		Key: string(k.Seed),
	})
}

func (k *Key) UnmarshalJSON(data []byte) error {
	var v struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	var err error
	k.Seed = []byte(v.Key)
	k.Pair, err = nkeys.FromSeed(k.Seed)
	if err != nil {
		return err
	}
	return populateKeyFields(k)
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
	if p == nkeys.PrefixByteCurve && alg == nkeys.AlgEd25519 {
		alg = nkeys.AlgX25519
	}
	k.Pair, err = nkeys.CreatePairWithAlg(p, alg)
	if err != nil {
		return k, err
	}
	k.Seed, err = k.Pair.Seed()
	if err != nil {
		return k, err
	}
	if err = populateKeyFields(k); err != nil {
		return k, err
	}
	return k, nil
}

func resolveAccountKey(ac *jwt.AccountClaims, issuerID string) (string, bool) {
	if ac == nil || issuerID == "" {
		return "", false
	}
	if pub, ok := ac.ResolveKey(issuerID); ok {
		return pub, true
	}
	for _, p := range ac.Predecessors {
		if p.Account != issuerID {
			continue
		}
		if nkeys.Algorithm(p.Account) == nkeys.AlgEd25519 {
			return p.Account, true
		}
		if p.Token != "" {
			if sc, err := jwt.DecodeSuccessionClaims(p.Token); err == nil && sc.Issuer == p.Account && sc.PublicKey != "" {
				return sc.PublicKey, true
			}
		}
	}
	return "", false
}

// DecodeAccountClaimsWithResolver decodes and verifies an account JWT using
// resolver to look up post-quantum operator issuer keys when needed.
func DecodeAccountClaimsWithResolver(token string, resolver jwt.KeyResolver) (*jwt.AccountClaims, error) {
	var (
		claims jwt.Claims
		err    error
	)
	if resolver != nil {
		claims, err = jwt.DecodeWithResolver(token, resolver)
	} else {
		claims, err = jwt.Decode(token)
	}
	if err != nil {
		return nil, err
	}
	ac, ok := claims.(*jwt.AccountClaims)
	if !ok {
		return nil, errors.New("not account claim")
	}
	return ac, nil
}

// DecodeUserClaimsWithResolver decodes and verifies a user JWT using resolver
// to look up post-quantum account issuer keys when needed.
func DecodeUserClaimsWithResolver(token string, resolver jwt.KeyResolver) (*jwt.UserClaims, error) {
	var (
		claims jwt.Claims
		err    error
	)
	if resolver != nil {
		claims, err = jwt.DecodeWithResolver(token, resolver)
	} else {
		claims, err = jwt.Decode(token)
	}
	if err != nil {
		return nil, err
	}
	uc, ok := claims.(*jwt.UserClaims)
	if !ok {
		return nil, errors.New("not user claim")
	}
	return uc, nil
}

// DecodeUserClaimsForAccount decodes and verifies a user JWT against an
// account claim (including its signing keys and predecessors).
func DecodeUserClaimsForAccount(token string, ac *jwt.AccountClaims) (*jwt.UserClaims, error) {
	return DecodeUserClaimsWithResolver(token, func(issuerID string) (string, bool) {
		return resolveAccountKey(ac, issuerID)
	})
}
