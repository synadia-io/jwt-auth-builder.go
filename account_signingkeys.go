package authb

import (
	"fmt"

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

func (as *accountSigningKeys) Add() (string, error) {
	k, err := newKeyWithAlg(as.data.Operator.SigningService, nkeys.PrefixByteAccount, as.data.Algorithm())
	if err != nil {
		return "", err
	}
	as.data.Claim.SigningKeys.Add(k.Public)
	err = as.data.update()
	if err != nil {
		return "", err
	}
	as.data.AccountSigningKeys = append(as.data.AccountSigningKeys, k)
	as.data.Operator.AddedKeys = append(as.data.Operator.AddedKeys, k)
	return k.ID, nil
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
	scope, ok := as.data.Claim.SigningKeys.GetScope(sk)
	return ok, scope != nil
}

func (as *accountSigningKeys) AddScope(role string) (ScopeLimits, error) {
	k, err := newKeyWithAlg(as.data.Operator.SigningService, nkeys.PrefixByteAccount, as.data.Algorithm())
	if err != nil {
		return nil, err
	}
	conf := jwt.NewUserScope()
	conf.Key = k.Public
	conf.Role = role
	as.data.Claim.SigningKeys.AddScopedSigner(conf)
	if err = as.data.update(); err != nil {
		return nil, err
	}
	as.data.Operator.AddedKeys = append(as.data.Operator.AddedKeys, k)
	as.data.AccountSigningKeys = append(as.data.AccountSigningKeys, k)
	return toScopeLimits(as.data, conf), nil
}

func (as *accountSigningKeys) GetScope(key string) (ScopeLimits, error) {
	scope, ok := as.data.Claim.SigningKeys.GetScope(key)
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

func (as *accountSigningKeys) deleteKey(key string, allowInUse bool) (bool, error) {
	mapKey, _, ok := as.resolveMapKey(key)
	if ok {
		cid := CanonicalKeyID(mapKey)
		if !allowInUse && nkeys.Algorithm(cid).IsPostQuantum() {
			for _, u := range as.data.UserDatas {
				if u.Claim != nil && u.Claim.Issuer == cid {
					return false, fmt.Errorf("cannot delete post-quantum account signing key %q while user %q is issued by it; rotate or re-issue the user first", cid, u.Name())
				}
			}
		}
		delete(as.data.Claim.SigningKeys, mapKey)
		for idx, sk := range as.data.AccountSigningKeys {
			if sk.Matches(cid) {
				as.data.AccountSigningKeys = append(as.data.AccountSigningKeys[:idx], as.data.AccountSigningKeys[idx+1:]...)
				break
			}
		}
		as.data.Operator.DeletedKeys = append(as.data.Operator.DeletedKeys, cid)
		err := as.data.update()
		if err != nil {
			return ok, err
		}
	}
	err := as.data.Operator.update()
	return ok, err
}

func (as *accountSigningKeys) Delete(key string) (bool, error) {
	return as.deleteKey(key, false)
}

func (as *accountSigningKeys) Rotate(key string) (string, error) {
	mapKey, v, ok := as.resolveMapKey(key)
	if ok {
		oldID := CanonicalKeyID(mapKey)
		k, err := newKeyWithAlg(as.data.Operator.SigningService, nkeys.PrefixByteAccount, as.data.Algorithm())
		if err != nil {
			return "", err
		}
		_, err = as.deleteKey(mapKey, true)
		if err != nil {
			return "", err
		}
		if v == nil {
			as.data.Claim.SigningKeys.Add(k.Public)
		} else {
			scope := v.(*jwt.UserScope)
			scope.Key = k.Public
			as.data.Claim.SigningKeys.AddScopedSigner(scope)
		}
		as.data.AccountSigningKeys = append(as.data.AccountSigningKeys, k)
		as.data.Operator.AddedKeys = append(as.data.Operator.AddedKeys, k)
		err = as.data.update()
		if err != nil {
			return "", err
		}
		for _, u := range as.data.UserDatas {
			if u.Claim.Issuer == oldID {
				if err := u.issue(k); err != nil {
					return "", err
				}
			}
		}
		return k.ID, nil
	}
	return "", nil
}
