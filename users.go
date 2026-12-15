package authb

import (
	"fmt"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

type UsersImpl struct {
	accountData *AccountData
}

func (a *UsersImpl) Add(name string, key string) (User, error) {
	if a.accountData.BaseData.readOnly {
		return nil, fmt.Errorf("account is read-only")
	}
	k, signingKey, err := a.accountData.signerKey(key, "users")
	if err != nil {
		return nil, err
	}
	alg := k.Algorithm()
	if alg == nkeys.AlgUnknown {
		alg = a.accountData.Algorithm()
	}
	uk, err := newKeyWithAlg(a.accountData.Operator.SigningService, nkeys.PrefixByteUser, alg)
	if err != nil {
		return nil, err
	}
	return a.add(name, k, signingKey, uk)
}

func (a *UsersImpl) ImportEphemeral(c *jwt.UserClaims, key string) (User, error) {
	if a.accountData.BaseData.readOnly {
		return nil, fmt.Errorf("account is read-only")
	}
	k, signingKey, err := a.accountData.signerKey(key, "users")
	if err != nil {
		return nil, err
	}

	subPub := c.SubjectPublicKey()
	if subPub == "" {
		subPub = c.Subject
	}
	id, err := KeyFrom(subPub, nkeys.PrefixByteUser)
	if err != nil {
		return nil, err
	}
	_, scoped := a.accountData.ScopedSigningKeys().Contains(k.Public)

	d := &UserData{
		BaseData:    BaseData{EntityName: c.Name, Key: id, Modified: true},
		AccountData: a.accountData,
		Claim:       c,
		RejectEdits: scoped,
		Ephemeral:   true,
	}
	d.Claim.Name = c.Name
	d.Claim.IssuerAccount = a.accountData.issuerAccountFor(k, signingKey)
	if scoped {
		d.Claim.UserPermissionLimits = jwt.UserPermissionLimits{}
	}
	if err := d.issue(k); err != nil {
		return nil, err
	}
	a.accountData.UserDatas = append(a.accountData.UserDatas, d)
	return d, nil
}

// add issues a new user with key uk, signed by the account key k that
// signerKey returned.
func (a *UsersImpl) add(name string, k *Key, signingKey bool, uk *Key) (User, error) {
	if a.accountData.BaseData.readOnly {
		return nil, fmt.Errorf("account is read-only")
	}
	// scope will be nil if just a signing key
	_, scoped := a.accountData.ScopedSigningKeys().Contains(k.Public)

	d := &UserData{
		BaseData:    BaseData{EntityName: name, Key: uk, Modified: true},
		AccountData: a.accountData,
		Claim:       jwt.NewUserClaims(uk.Public),
		RejectEdits: scoped,
		Ephemeral:   uk.Seed == nil,
	}
	d.Claim.Name = name
	d.Claim.IssuerAccount = a.accountData.issuerAccountFor(k, signingKey)
	if scoped {
		d.Claim.UserPermissionLimits = jwt.UserPermissionLimits{}
	}

	if err := d.issue(k); err != nil {
		return nil, err
	}
	a.accountData.UserDatas = append(a.accountData.UserDatas, d)
	// Remove any pending deletion for the same user name or subject so a
	// delete-then-re-add within one transaction does not delete the new user on Commit().
	if len(a.accountData.DeletedUsers) > 0 {
		kept := a.accountData.DeletedUsers[:0]
		for _, du := range a.accountData.DeletedUsers {
			if du.EntityName == d.EntityName || (du.Claim != nil && du.Claim.Subject == d.Claim.Subject) {
				continue
			}
			kept = append(kept, du)
		}
		a.accountData.DeletedUsers = kept
	}
	if !d.Ephemeral {
		a.accountData.Operator.AddedKeys = append(a.accountData.Operator.AddedKeys, uk)
	}
	return d, nil
}

func (a *UsersImpl) AddWithIdentity(name string, key string, id string) (User, error) {
	uk, err := KeyFrom(id, nkeys.PrefixByteUser)
	if err != nil {
		return nil, err
	}
	k, signingKey, err := a.accountData.signerKey(key, "users")
	if err != nil {
		return nil, err
	}
	return a.add(name, k, signingKey, uk)
}

func (a *UsersImpl) Get(name string) (User, error) {
	cid := CanonicalKeyID(name)
	for _, u := range a.accountData.UserDatas {
		if u.EntityName == name || u.Claim.Subject == cid || u.Key.Matches(name) {
			return u, nil
		}
	}
	return nil, ErrNotFound
}

func (a *UsersImpl) List() []User {
	v := make([]User, len(a.accountData.UserDatas))
	for idx, u := range a.accountData.UserDatas {
		v[idx] = u
	}
	return v
}

func (a *UsersImpl) Delete(name string) error {
	cid := CanonicalKeyID(name)
	for idx, u := range a.accountData.UserDatas {
		if u.EntityName == name || u.Claim.Subject == cid || u.Key.Matches(name) {
			a.accountData.DeletedUsers = append(a.accountData.DeletedUsers, u)
			a.accountData.UserDatas = append(a.accountData.UserDatas[:idx], a.accountData.UserDatas[idx+1:]...)
			if !u.Ephemeral && u.Key != nil {
				a.accountData.Operator.DeletedKeys = append(a.accountData.Operator.DeletedKeys, u.Key.ID)
			}
			return nil
		}
	}
	return nil
}
