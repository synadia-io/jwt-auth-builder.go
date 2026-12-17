package nsc

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/nats-io/nsc/v2/home"
	"github.com/synadia-io/jwt-auth-builder.go"
)

// NscProvider is an AuthProvider that stores data using the nsc Store.
type NscProvider struct {
	storesDir string
	keysDir   string
}

func NewNscProvider(storesDir string, keysDir string) *NscProvider {
	if storesDir == "" {
		storesDir = home.NscDataHome(home.StoresSubDirName)
	}
	if keysDir == "" {
		keysDir = home.NscDataHome(home.KeysSubDirName)
	}
	store.KeyStorePath = keysDir
	return &NscProvider{storesDir: storesDir, keysDir: keysDir}
}

func (a *NscProvider) MaybeMakeDir(path string) error {
	_, err := os.Stat(path)
	if err != nil && os.IsNotExist(err) {
		err = os.MkdirAll(path, 0o700)
	}
	return err
}

func (a *NscProvider) Load() ([]*authb.OperatorData, error) {
	var operators []*authb.OperatorData
	if err := a.MaybeMakeDir(a.storesDir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(a.storesDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			si, err := a.loadStore(e.Name())
			if err != nil {
				return nil, err
			}
			od, err := a.loadOperator(si)
			if err != nil {
				return nil, err
			}
			operators = append(operators, od)
		}
	}
	return operators, nil
}

func (a *NscProvider) loadStore(name string) (store.IStore, error) {
	fi, err := os.Stat(filepath.Join(a.storesDir, name, store.NSCFile))
	if err == nil && fi.Size() > 0 {
		s, err := store.LoadStore(filepath.Join(a.storesDir, name))
		if err != nil {
			return nil, err
		}
		return s, nil

	}
	return nil, err
}

func (a *NscProvider) loadOperator(si store.IStore) (*authb.OperatorData, error) {
	token, err := si.ReadRawOperatorClaim()
	if err != nil {
		return nil, err
	}
	// load like nsc does: parse without verifying, so entities whose signer
	// was rotated out still load and can be re-signed or deleted
	oc, err := si.ReadOperatorClaim()
	if err != nil {
		return nil, err
	}
	od := &authb.OperatorData{BaseData: authb.BaseData{EntityName: si.GetName(), Loaded: oc.IssuedAt, Token: string(token)}, Claim: oc}
	ks := store.NewKeyStore(od.EntityName)
	kp, err := ks.GetKeyPair(oc.Subject)
	if err != nil {
		return nil, err
	}
	if kp != nil {
		od.Key, err = authb.KeyFromNkey(kp, nkeys.PrefixByteOperator)
		if err != nil {
			return nil, err
		}
		if !od.Key.Matches(oc.Subject) {
			return nil, fmt.Errorf("stored operator key %q does not match operator subject %q", od.Key.ID, oc.Subject)
		}
	} else {
		pub := oc.SubjectPublicKey()
		if pub == "" {
			pub = oc.Subject
		}
		od.Key, err = authb.KeyFrom(pub, nkeys.PrefixByteOperator)
		if err != nil {
			return nil, err
		}
	}
	if len(oc.SigningKeys) > 0 {
		for _, sk := range oc.SigningKeys {
			skp, kerr := ks.GetKeyPair(sk)
			if kerr != nil {
				return nil, kerr
			}
			if skp != nil {
				k, err := authb.KeyFromNkey(skp, nkeys.PrefixByteOperator)
				if err != nil {
					return nil, err
				}
				if !k.Matches(sk) {
					return nil, fmt.Errorf("stored operator signing key %q does not match %q", k.ID, authb.CanonicalKeyID(sk))
				}
				od.OperatorSigningKeys = append(od.OperatorSigningKeys, k)
			}
		}
	}
	od.AccountDatas, err = a.loadAccounts(si, ks)
	if err != nil {
		return nil, err
	}
	for _, ad := range od.AccountDatas {
		ad.Operator = od
	}
	return od, err
}

func (a *NscProvider) loadAccounts(si store.IStore, ks store.KeyStore) ([]*authb.AccountData, error) {
	var datas []*authb.AccountData
	accountNames, err := si.ListSubContainers(store.Accounts)
	if err != nil {
		return nil, err
	}
	for _, name := range accountNames {
		data, err := a.loadAccount(si, ks, name)
		if err != nil {
			return nil, err
		}
		datas = append(datas, data)
	}
	return datas, nil
}

func (a *NscProvider) loadAccount(si store.IStore, ks store.KeyStore, name string) (*authb.AccountData, error) {
	ad := &authb.AccountData{BaseData: authb.BaseData{EntityName: name}}
	token, err := si.ReadRawAccountClaim(name)
	if err != nil {
		return nil, err
	}
	ad.Token = string(token)
	ad.Claim, err = si.ReadAccountClaim(name)
	if err != nil {
		return nil, err
	}
	ad.Loaded = ad.Claim.IssuedAt
	k, kerr := ks.GetKeyPair(ad.Claim.PrincipalID())
	if kerr != nil {
		return nil, kerr
	}
	if k != nil {
		ad.Key, err = authb.KeyFromNkey(k, nkeys.PrefixByteAccount)
		if err != nil {
			return nil, err
		}
		if !ad.Key.Matches(ad.Claim.PrincipalID()) {
			return nil, fmt.Errorf("stored account key %q does not match account principal %q", ad.Key.ID, ad.Claim.PrincipalID())
		}
	} else {
		pub := ad.Claim.PrincipalPublicKey()
		if pub == "" {
			pub = ad.Claim.Subject
		}
		ad.Key, err = authb.KeyFrom(pub, nkeys.PrefixByteAccount)
		if err != nil {
			return nil, err
		}
	}
	keys := ad.Claim.SigningKeys.Keys()
	for _, k := range keys {
		skp, kerr := ks.GetKeyPair(k)
		if kerr != nil {
			return nil, kerr
		}
		if skp != nil {
			sk, err := authb.KeyFromNkey(skp, nkeys.PrefixByteAccount)
			if err != nil {
				return nil, err
			}
			if !sk.Matches(k) {
				return nil, fmt.Errorf("stored account signing key %q does not match %q", sk.ID, authb.CanonicalKeyID(k))
			}
			ad.AccountSigningKeys = append(ad.AccountSigningKeys, sk)
		}
	}

	ad.UserDatas, err = a.loadUsers(si, ks, name)
	if err != nil {
		return nil, err
	}
	for _, u := range ad.UserDatas {
		u.AccountData = ad
		u.RejectEdits = u.IsScoped()
	}

	return ad, err
}

func (a *NscProvider) loadUsers(si store.IStore, ks store.KeyStore, account string) ([]*authb.UserData, error) {
	var datas []*authb.UserData
	names, err := si.ListEntries(store.Accounts, account, store.Users)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		data, err := a.loadUser(si, ks, account, name)
		if err != nil {
			return nil, err
		}
		datas = append(datas, data)
	}
	return datas, nil
}

func (a *NscProvider) loadUser(si store.IStore, ks store.KeyStore, account string, name string) (*authb.UserData, error) {
	var err error
	ud := &authb.UserData{BaseData: authb.BaseData{EntityName: name}}
	token, err := si.ReadRawUserClaim(account, name)
	if err != nil {
		return nil, err
	}
	ud.Token = string(token)
	ud.Claim, err = si.ReadUserClaim(account, name)
	if err != nil {
		return nil, err
	}
	ud.Loaded = ud.Claim.IssuedAt
	kp, err := ks.GetKeyPair(ud.Claim.Subject)
	if err != nil {
		return nil, err
	}
	if kp != nil {
		ud.Key, err = authb.KeyFromNkey(kp, nkeys.PrefixByteUser)
		if err != nil {
			return nil, err
		}
		if !ud.Key.Matches(ud.Claim.Subject) {
			return nil, fmt.Errorf("stored user key %q does not match user subject %q", ud.Key.ID, ud.Claim.Subject)
		}
	} else {
		pub := ud.Claim.SubjectPublicKey()
		if pub == "" {
			pub = ud.Claim.Subject
		}
		ud.Key, err = authb.KeyFrom(pub, nkeys.PrefixByteUser)
		if err != nil {
			return nil, err
		}
	}
	return ud, nil
}

// nscName is the name nsc stores an entity under: StoreRaw files accounts and
// users by their trimmed jwt name, so deletes have to use the same one.
func nscName(n string) string {
	return store.SafeName(n)
}

// liveUserNamed reports whether a stored (non-ephemeral) user of the account
// is filed under the nsc name n.
func liveUserNamed(account *authb.AccountData, n string) bool {
	for _, u := range account.UserDatas {
		if !u.Ephemeral && nscName(u.EntityName) == n {
			return true
		}
	}
	return false
}

// checkNames rejects names of new and modified entities that nsc can't
// store. Store runs it over every operator before any key or jwt is written.
func checkNames(o *authb.OperatorData) error {
	check := func(kind string, n string) error {
		if err := store.ValidName(n); err != nil {
			return fmt.Errorf("invalid %s name %q: %w", kind, n, err)
		}
		return nil
	}
	// the operator directory is created with the name as given, while
	// accounts and users are stored under their trimmed name
	if o.Loaded == 0 {
		if err := check("operator", o.EntityName); err != nil {
			return err
		}
	}
	for _, ad := range o.AccountDatas {
		if ad.Modified {
			if err := check("account", nscName(ad.Claim.Name)); err != nil {
				return err
			}
		}
		// nsc files a user by name, so a second user with the same name
		// would overwrite the first one's jwt
		names := make(map[string]string, len(ad.UserDatas))
		for _, ud := range ad.UserDatas {
			if ud.Ephemeral {
				continue
			}
			n := nscName(ud.Claim.Name)
			if ud.Modified {
				if err := check("user", n); err != nil {
					return err
				}
			}
			if other, ok := names[n]; ok {
				return fmt.Errorf("account %q has two users named %q (%s and %s): the nsc store keeps one user per name", ad.EntityName, n, other, ud.Claim.Subject)
			}
			names[n] = ud.Claim.Subject
		}
	}
	return nil
}

func (a *NscProvider) Store(operators []*authb.OperatorData) error {
	// check every name before any key or jwt is written, for all operators
	for _, o := range operators {
		if err := checkNames(o); err != nil {
			return err
		}
	}
	liveKeyIDs := authb.LiveKeyIDs(operators)
	for _, o := range operators {
		var err error
		ks := store.NewKeyStore(o.EntityName)
		removeIfUnused := func(id string) error {
			cid := authb.CanonicalKeyID(id)
			if cid == "" {
				return nil
			}
			if _, used := liveKeyIDs[cid]; used {
				return nil
			}
			if err := ks.Remove(cid); err != nil && !os.IsNotExist(err) {
				return err
			}
			return nil
		}
		storeIfHasSeed := func(k *authb.Key) error {
			if k == nil || k.Pair == nil {
				return nil
			}
			if len(k.Seed) == 0 {
				if seed, serr := k.Pair.Seed(); serr != nil || len(seed) == 0 {
					return nil
				} else {
					k.Seed = seed
				}
			}
			_, err := ks.Store(k.Pair)
			return err
		}

		if o.Loaded == 0 {
			nk := &store.NamedKey{Name: o.EntityName, KP: o.Key.Pair}
			_, err = store.CreateStore("", a.storesDir, nk)
			if err != nil {
				return err
			}
		}
		s, err := a.loadStore(o.EntityName)
		if err != nil {
			return err
		}
		// Persist live keys before storing JWTs. Operator keys change only
		// when the operator does.
		if o.Modified || o.Loaded == 0 {
			if err := storeIfHasSeed(o.Key); err != nil {
				return err
			}
			for _, sk := range o.OperatorSigningKeys {
				if err := storeIfHasSeed(sk); err != nil {
					return err
				}
			}
		}
		for _, k := range o.AddedKeys {
			if k == nil {
				continue
			}
			if _, used := liveKeyIDs[k.ID]; !used {
				continue
			}
			if err := storeIfHasSeed(k); err != nil {
				return err
			}
		}
		o.AddedKeys = nil

		// if the operator changed configuration save it
		if o.Modified {
			if err := s.StoreRaw([]byte(o.Token)); err != nil {
				return err
			}
		}

		for _, account := range o.AccountDatas {
			if account.Modified {
				if err := s.StoreRaw([]byte(account.Token)); err != nil {
					return err
				}
				account.Loaded = account.Claim.IssuedAt
				account.Modified = false
			}

			for _, u := range account.UserDatas {
				if u.Ephemeral {
					continue
				}
				if u.Modified {
					if err := s.StoreRaw([]byte(u.Token)); err != nil {
						return err
					}
					u.Loaded = u.Claim.IssuedAt
					u.Modified = false
				}
				// the jwt file is named by user, so a reissue just overwrote it
				u.ReplacedSubjects = nil
			}

			for _, u := range account.DeletedUsers {
				// a live user re-added under the same name was just written to this file
				if liveUserNamed(account, nscName(u.EntityName)) {
					continue
				}
				if err := s.Delete(store.Accounts, nscName(account.EntityName), store.Users, store.JwtName(nscName(u.EntityName))); err != nil && !os.IsNotExist(err) {
					return err
				}
			}
			account.DeletedUsers = nil
		}
		o.ReplacedSubjects = nil

		for _, account := range o.DeletedAccounts {
			if s.Has(store.Accounts, nscName(account.EntityName)) {
				// check for users on disk that aren't in the model (including pending DeletedUsers)
				known := make(map[string]bool)
				for _, u := range account.UserDatas {
					known[nscName(u.EntityName)] = true
				}
				for _, u := range account.DeletedUsers {
					known[nscName(u.EntityName)] = true
				}
				diskUsers, err := s.ListEntries(store.Accounts, nscName(account.EntityName), store.Users)
				if err != nil {
					return err
				}
				for _, du := range diskUsers {
					if !known[du] {
						return fmt.Errorf("account %s has unknown user %s on disk", account.EntityName, du)
					}
				}
				// delete users
				for _, u := range account.UserDatas {
					if err := s.Delete(store.Accounts, nscName(account.EntityName), store.Users, store.JwtName(nscName(u.EntityName))); err != nil && !os.IsNotExist(err) {
						return err
					}
					if !u.Ephemeral && u.Key != nil {
						if err := removeIfUnused(u.Key.ID); err != nil {
							return err
						}
					}
				}
				for _, u := range account.DeletedUsers {
					if err := s.Delete(store.Accounts, nscName(account.EntityName), store.Users, store.JwtName(nscName(u.EntityName))); err != nil && !os.IsNotExist(err) {
						return err
					}
				}
				// remove empty users dir, account jwt, account dir
				if s.Has(store.Accounts, nscName(account.EntityName), store.Users) {
					if err := s.Delete(store.Accounts, nscName(account.EntityName), store.Users); err != nil && !os.IsNotExist(err) {
						return err
					}
				}
				if err := s.Delete(store.Accounts, nscName(account.EntityName), store.JwtName(nscName(account.EntityName))); err != nil && !os.IsNotExist(err) {
					return err
				}
				if err := s.Delete(store.Accounts, nscName(account.EntityName)); err != nil && !os.IsNotExist(err) {
					return err
				}
			}
			if account.Key != nil {
				if err := removeIfUnused(account.Key.ID); err != nil {
					return err
				}
			}
			if account.Subject() != "" {
				if err := removeIfUnused(account.Subject()); err != nil {
					return err
				}
			}
			for _, sk := range account.AccountSigningKeys {
				if sk != nil {
					if err := removeIfUnused(sk.ID); err != nil {
						return err
					}
				}
			}
			account.DeletedUsers = nil
		}
		o.DeletedAccounts = nil

		// Remove deleted keys after accounts/users are stored, skipping any key still referenced live.
		for _, k := range o.DeletedKeys {
			if err := removeIfUnused(k); err != nil {
				return err
			}
		}
		o.DeletedKeys = nil
		o.Modified = false

		// update the loaded so that other mods can be detected
		o.Loaded = o.Claim.IssuedAt
	}
	return nil
}
