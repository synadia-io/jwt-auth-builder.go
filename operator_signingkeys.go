package authb

import (
	"fmt"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

type operatorSigningKeys struct {
	data *OperatorData
}

func (os *operatorSigningKeys) Add(opts ...SigningKeyOptions) (string, error) {
	opt, err := oneOpt("SigningKeyOptions", opts)
	if err != nil {
		return "", err
	}
	if opt.Algorithm != nil {
		if err := checkAlgBinding(*opt.Algorithm, os.data.Algorithm(), "operator signing key"); err != nil {
			return "", err
		}
	}
	k, err := os.add(opt.Algorithm)
	if err != nil {
		return "", err
	}
	return k.ID, nil
}

func (os *operatorSigningKeys) add(alg *nkeys.Alg) (*Key, error) {
	key, err := newEntityKey(os.data.SigningService, nkeys.PrefixByteOperator, os.data.Algorithm(), alg)
	if err != nil {
		return nil, err
	}
	origSKs := append(jwt.StringList(nil), os.data.Claim.SigningKeys...)
	os.data.Claim.SigningKeys.Add(key.Public)
	err = os.data.update()
	if err != nil {
		os.data.Claim.SigningKeys = origSKs
		return nil, err
	}
	os.data.AddedKeys = append(os.data.AddedKeys, key)
	os.data.OperatorSigningKeys = append(os.data.OperatorSigningKeys, key)
	return key, nil
}

func (os *operatorSigningKeys) Delete(key string) (bool, error) {
	targetID := CanonicalKeyID(key)
	for idx, k := range os.data.Claim.SigningKeys {
		if k == key || CanonicalKeyID(k) == targetID {
			cid := CanonicalKeyID(k)
			if os.data.Claim.StrictSigningKeyUsage && len(os.data.Claim.SigningKeys) <= 1 {
				return false, fmt.Errorf("cannot delete last operator signing key %q while strict signing key usage is enabled", cid)
			}
			for _, a := range os.data.AccountDatas {
				if a.Claim != nil && a.Claim.Issuer == cid {
					return false, fmt.Errorf("cannot delete operator signing key %q while account %q is issued by it; rotate or re-issue the account first", cid, a.Name())
				}
			}
			origSKs := append(jwt.StringList(nil), os.data.Claim.SigningKeys...)
			origOpSKs := append([]*Key(nil), os.data.OperatorSigningKeys...)
			os.data.Claim.SigningKeys = append(os.data.Claim.SigningKeys[:idx], os.data.Claim.SigningKeys[idx+1:]...)
			for skIdx, sk := range os.data.OperatorSigningKeys {
				if sk.Matches(cid) {
					os.data.OperatorSigningKeys = append(os.data.OperatorSigningKeys[:skIdx], os.data.OperatorSigningKeys[skIdx+1:]...)
					break
				}
			}
			if err := os.data.update(); err != nil {
				os.data.Claim.SigningKeys = origSKs
				os.data.OperatorSigningKeys = origOpSKs
				return false, err
			}
			os.data.DeletedKeys = append(os.data.DeletedKeys, cid)
			return true, nil
		}
	}
	return false, nil
}

func (os *operatorSigningKeys) Rotate(key string) (string, error) {
	targetID := CanonicalKeyID(key)
	targetIdx := -1
	for idx, k := range os.data.Claim.SigningKeys {
		if k == key || CanonicalKeyID(k) == targetID {
			targetIdx = idx
			targetID = CanonicalKeyID(k)
			break
		}
	}
	if targetIdx == -1 {
		return "", nil
	}

	newKey, err := newKeyWithAlg(os.data.SigningService, nkeys.PrefixByteOperator, os.data.Algorithm())
	if err != nil {
		return "", err
	}

	// Snapshot prior state for atomic rollback on update or account re-issue failure.
	// origClaim keeps the original SigningKeys slice: the code below builds a
	// new slice and never changes the original.
	origClaim := *os.data.Claim
	origOpSKs := append([]*Key(nil), os.data.OperatorSigningKeys...)
	origToken := os.data.Token
	origModified := os.data.Modified

	var undo []func()
	rollback := func() {
		for _, f := range undo {
			f()
		}
		*os.data.Claim = origClaim
		os.data.OperatorSigningKeys = origOpSKs
		os.data.Token = origToken
		os.data.Modified = origModified
	}

	// Stage replacement key in place before removing target so strict operators never hit 0 SKs.
	nextSKs := make(jwt.StringList, 0, len(os.data.Claim.SigningKeys))
	for i, k := range os.data.Claim.SigningKeys {
		if i != targetIdx {
			nextSKs = append(nextSKs, k)
		}
	}
	nextSKs.Add(newKey.Public)
	os.data.Claim.SigningKeys = nextSKs

	nextOpSKs := make([]*Key, 0, len(os.data.OperatorSigningKeys)+1)
	for _, sk := range os.data.OperatorSigningKeys {
		if !sk.Matches(targetID) {
			nextOpSKs = append(nextOpSKs, sk)
		}
	}
	nextOpSKs = append(nextOpSKs, newKey)
	os.data.OperatorSigningKeys = nextOpSKs

	if err := os.data.update(); err != nil {
		rollback()
		return "", err
	}

	// Re-issue all accounts issued with the rotated signing key.
	if err := os.data.reissueAccountsIssuedBy(targetID, newKey, &undo); err != nil {
		rollback()
		return "", err
	}

	os.data.AddedKeys = append(os.data.AddedKeys, newKey)
	os.data.DeletedKeys = append(os.data.DeletedKeys, targetID)
	return newKey.ID, nil
}

func (os *operatorSigningKeys) List() []string {
	v := make([]string, len(os.data.Claim.SigningKeys))
	for i, k := range os.data.Claim.SigningKeys {
		v[i] = CanonicalKeyID(k)
	}
	return v
}
