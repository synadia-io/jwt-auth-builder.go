package authb

import (
	"fmt"
	"maps"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

type accountSigningKeys struct {
	data *AccountData
}

func (as *accountSigningKeys) resolveMapKey(key string) (string, jwt.Scope, bool) {
	if v, ok := as.data.Claim.SigningKeys[key]; ok {
		return key, v, true
	}
	targetID := CanonicalKeyID(key)
	for pub, v := range as.data.Claim.SigningKeys {
		if pub == targetID || CanonicalKeyID(pub) == targetID {
			return pub, v, true
		}
	}
	return "", nil, false
}

func (as *accountSigningKeys) List() []string {
	keys := as.data.Claim.SigningKeys.Keys()
	v := make([]string, len(keys))
	for i, k := range keys {
		v[i] = CanonicalKeyID(k)
	}
	return v
}

func (as *accountSigningKeys) Add(opts ...SigningKeyOptions) (string, error) {
	if as.data.BaseData.readOnly {
		return "", fmt.Errorf("account is read-only")
	}
	k, err := as.newSigningKey(opts)
	if err != nil {
		return "", err
	}
	origSKs := maps.Clone(as.data.Claim.SigningKeys)
	as.data.Claim.SigningKeys.Add(k.Public)
	err = as.data.update()
	if err != nil {
		as.data.Claim.SigningKeys = origSKs
		return "", err
	}
	as.data.AccountSigningKeys = append(as.data.AccountSigningKeys, k)
	as.data.Operator.AddedKeys = append(as.data.Operator.AddedKeys, k)
	return k.ID, nil
}

// newSigningKey creates a signing key for Add and AddScope: the account's
// algorithm by default, or exactly the one the options name.
func (as *accountSigningKeys) newSigningKey(opts []SigningKeyOptions) (*Key, error) {
	opt, err := oneOpt("SigningKeyOptions", opts)
	if err != nil {
		return nil, err
	}
	if opt.Algorithm != nil {
		// the account claim lists the key, so its issuer must be able to sign it
		if err := checkAlgBinding(*opt.Algorithm, nkeys.Algorithm(as.data.Claim.Issuer), "account signing key"); err != nil {
			return nil, err
		}
	}
	return newEntityKey(as.data.Operator.SigningService, nkeys.PrefixByteAccount, as.data.Algorithm(), opt.Algorithm)
}

func (as *accountSigningKeys) ListRoles() []string {
	m := make(map[string]string)
	for _, k := range as.data.Claim.SigningKeys.Keys() {
		scope, ok := as.data.Claim.SigningKeys.GetScope(k)
		if ok && scope != nil {
			us, uok := scope.(*jwt.UserScope)
			if uok {
				m[us.Role] = us.Role
			}
		}
	}
	var v []string
	for k := range m {
		v = append(v, k)
	}
	return v
}

func (as *accountSigningKeys) Contains(sk string) (bool, bool) {
	_, scope, ok := as.resolveMapKey(sk)
	return ok, scope != nil
}

func (as *accountSigningKeys) AddScope(role string, opts ...SigningKeyOptions) (ScopeLimits, error) {
	if as.data.BaseData.readOnly {
		return nil, fmt.Errorf("account is read-only")
	}
	k, err := as.newSigningKey(opts)
	if err != nil {
		return nil, err
	}
	origSKs := maps.Clone(as.data.Claim.SigningKeys)
	conf := jwt.NewUserScope()
	conf.Key = k.Public
	conf.Role = role
	as.data.Claim.SigningKeys.AddScopedSigner(conf)
	if err = as.data.update(); err != nil {
		as.data.Claim.SigningKeys = origSKs
		return nil, err
	}
	as.data.Operator.AddedKeys = append(as.data.Operator.AddedKeys, k)
	as.data.AccountSigningKeys = append(as.data.AccountSigningKeys, k)
	return toScopeLimits(as.data, conf), nil
}

func (as *accountSigningKeys) GetScope(key string) (ScopeLimits, error) {
	_, scope, ok := as.resolveMapKey(key)
	if ok && scope != nil {
		us := scope.(*jwt.UserScope)
		return toScopeLimits(as.data, us), nil
	}
	return nil, ErrNotFound
}

func (as *accountSigningKeys) GetScopeByRole(role string) ([]ScopeLimits, error) {
	var buf []ScopeLimits
	for _, v := range as.data.Claim.SigningKeys {
		if v != nil {
			scope, ok := v.(*jwt.UserScope)
			if ok && scope.Role == role {
				buf = append(buf, toScopeLimits(as.data, scope))
			}
		}
	}
	return buf, nil
}

func (as *accountSigningKeys) Delete(key string) (bool, error) {
	if as.data.BaseData.readOnly {
		return false, fmt.Errorf("account is read-only")
	}
	mapKey, _, ok := as.resolveMapKey(key)
	if ok {
		cid := CanonicalKeyID(mapKey)
		if as.data.isStrictSigningKeyUsage() && len(as.data.Claim.SigningKeys) <= 1 {
			return false, fmt.Errorf("cannot delete last account signing key %q while strict signing key usage is enabled", cid)
		}
		for _, u := range as.data.UserDatas {
			if u.Claim != nil && u.Claim.Issuer == cid {
				return false, fmt.Errorf("cannot delete account signing key %q while user %q is issued by it; rotate or re-issue the user first", cid, u.Name())
			}
		}
		origSKs := maps.Clone(as.data.Claim.SigningKeys)
		origAccSKs := append([]*Key(nil), as.data.AccountSigningKeys...)

		delete(as.data.Claim.SigningKeys, mapKey)
		for idx, sk := range as.data.AccountSigningKeys {
			if sk.Matches(cid) {
				as.data.AccountSigningKeys = append(as.data.AccountSigningKeys[:idx], as.data.AccountSigningKeys[idx+1:]...)
				break
			}
		}
		if err := as.data.update(); err != nil {
			as.data.Claim.SigningKeys = origSKs
			as.data.AccountSigningKeys = origAccSKs
			return false, err
		}
		as.data.Operator.DeletedKeys = append(as.data.Operator.DeletedKeys, cid)
		return true, nil
	}
	return false, nil
}

func (as *accountSigningKeys) Rotate(key string) (string, error) {
	if as.data.BaseData.readOnly {
		return "", fmt.Errorf("account is read-only")
	}
	mapKey, v, ok := as.resolveMapKey(key)
	if !ok {
		return "", nil
	}
	oldID := CanonicalKeyID(mapKey)
	for _, u := range as.data.UserDatas {
		if u.Claim != nil && u.Claim.Issuer == oldID && as.data.Claim.IsClaimRevoked(u.Claim) {
			return "", fmt.Errorf("revoked user %q in account %q cannot be auto-reissued during signing key rotation; delete the revoked user first", u.Name(), as.data.Name())
		}
	}

	k, err := newKeyWithAlg(as.data.Operator.SigningService, nkeys.PrefixByteAccount, as.data.Algorithm())
	if err != nil {
		return "", err
	}

	// Snapshot prior state for atomic rollback on update or user re-issue failure.
	// The claim snapshot keeps the original SigningKeys map: the code below
	// builds a new map and never changes the original.
	undo := []func(){as.data.snapshot()}
	origAccSKs := append([]*Key(nil), as.data.AccountSigningKeys...)
	rollback := func() {
		for _, f := range undo {
			f()
		}
		as.data.AccountSigningKeys = origAccSKs
	}

	// Build replacement signing keys map atomically (so strict accounts never dip to 0 SKs).
	nextSKs := make(jwt.SigningKeys, len(as.data.Claim.SigningKeys))
	for mk, mv := range as.data.Claim.SigningKeys {
		if mk == mapKey {
			continue
		}
		nextSKs[mk] = mv
	}
	if v == nil {
		nextSKs.Add(k.Public)
	} else {
		scopeCopy := *v.(*jwt.UserScope)
		scopeCopy.Key = k.Public
		nextSKs.AddScopedSigner(&scopeCopy)
	}
	as.data.Claim.SigningKeys = nextSKs

	nextAccSKs := make([]*Key, 0, len(as.data.AccountSigningKeys)+1)
	for _, sk := range as.data.AccountSigningKeys {
		if !sk.Matches(oldID) {
			nextAccSKs = append(nextAccSKs, sk)
		}
	}
	nextAccSKs = append(nextAccSKs, k)
	as.data.AccountSigningKeys = nextAccSKs

	if err := as.data.update(); err != nil {
		rollback()
		return "", err
	}

	if err := as.data.reissueUsersIssuedBy(oldID, k, &undo); err != nil {
		rollback()
		return "", err
	}

	as.data.Operator.AddedKeys = append(as.data.Operator.AddedKeys, k)
	as.data.Operator.DeletedKeys = append(as.data.Operator.DeletedKeys, oldID)
	return k.ID, nil
}
