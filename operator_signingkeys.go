package authb

import (
	"fmt"

	"github.com/nats-io/nkeys"
)

type operatorSigningKeys struct {
	data *OperatorData
}

func (os *operatorSigningKeys) Add() (string, error) {
	k, err := os.add()
	if err != nil {
		return "", err
	}
	return k.ID, nil
}

func (os *operatorSigningKeys) add() (*Key, error) {
	key, err := newKeyWithAlg(os.data.SigningService, nkeys.PrefixByteOperator, os.data.Algorithm())
	if err != nil {
		return nil, err
	}
	os.data.Claim.SigningKeys.Add(key.Public)
	err = os.data.update()
	if err != nil {
		return nil, err
	}
	os.data.AddedKeys = append(os.data.AddedKeys, key)
	os.data.OperatorSigningKeys = append(os.data.OperatorSigningKeys, key)
	return key, nil
}

func (os *operatorSigningKeys) deleteKey(key string, allowInUse bool) (bool, error) {
	targetID := CanonicalKeyID(key)
	for idx, k := range os.data.Claim.SigningKeys {
		if k == key || CanonicalKeyID(k) == targetID {
			cid := CanonicalKeyID(k)
			if !allowInUse && nkeys.Algorithm(cid).IsPostQuantum() {
				for _, a := range os.data.AccountDatas {
					if a.Claim != nil && a.Claim.Issuer == cid {
						return false, fmt.Errorf("cannot delete post-quantum operator signing key %q while account %q is issued by it; rotate or re-issue the account first", cid, a.Name())
					}
				}
			}
			os.data.DeletedKeys = append(os.data.DeletedKeys, cid)
			os.data.Claim.SigningKeys = append(os.data.Claim.SigningKeys[:idx], os.data.Claim.SigningKeys[idx+1:]...)
			for skIdx, sk := range os.data.OperatorSigningKeys {
				if sk.Matches(cid) {
					os.data.OperatorSigningKeys = append(os.data.OperatorSigningKeys[:skIdx], os.data.OperatorSigningKeys[skIdx+1:]...)
					break
				}
			}
			return true, os.data.update()
		}
	}
	return false, nil
}

func (os *operatorSigningKeys) Delete(key string) (bool, error) {
	return os.deleteKey(key, false)
}

func (os *operatorSigningKeys) Rotate(key string) (string, error) {
	targetID := CanonicalKeyID(key)
	k, err := os.add()
	if err != nil {
		return "", err
	}
	ok, err := os.deleteKey(targetID, true)
	if !ok || err != nil {
		return "", err
	}

	// reissue all the accounts that were issued with the rotated signing key
	for _, a := range os.data.AccountDatas {
		if a.Claim.Issuer == targetID {
			err := a.issue(k)
			if err != nil {
				return "", err
			}
		}
	}
	return k.ID, err
}

func (os *operatorSigningKeys) List() []string {
	v := make([]string, len(os.data.Claim.SigningKeys))
	for i, k := range os.data.Claim.SigningKeys {
		v[i] = CanonicalKeyID(k)
	}
	return v
}
