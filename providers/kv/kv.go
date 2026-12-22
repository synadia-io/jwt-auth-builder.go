package kv

import (
	"context"
	"errors"
	"fmt"
	"strings"

	jwt "github.com/nats-io/jwt/v2"
	nats "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"
	ab "github.com/synadia-io/jwt-auth-builder.go"
	"github.com/synadia-io/orbit.go/natscontext"
)

// KvProvider is an AuthProvider that stores data in a JetStream KeyValue store
// The data is stored in the following format:
// Operators "O.<operatorPublicKey>" -> operator JWT
// Accounts "<operatorPublicKey>.<accountPublicKey>" -> account JWT
// Users "<accountPublicKey>.<userPublicKey>" -> user JWT
// Keys "keys.<publicKey>" -> seeds
// The required arguments are a natsURL, bucket name, and an optional encryption key.
// if an optional encryption key (an nkey CurveKeys) is used, the keys will be encrypted
// and require the same key to be decrypted.
type KvProvider struct {
	Bucket     string
	Nc         *nats.Conn
	Js         jetstream.JetStream
	Kv         jetstream.KeyValue
	EncryptKey nkeys.KeyPair
}

const (
	OperatorPrefix = "O"
)

type KvProviderOptions struct {
	NatsContext string
	NatsOptions []nats.Option
	Bucket      string
	EncryptKey  string
}

type KvProviderOption func(*KvProviderOptions) error

func Bucket(bucket string) KvProviderOption {
	return func(o *KvProviderOptions) error {
		o.Bucket = bucket
		return nil
	}
}

func NatsOptions(url string, options ...nats.Option) KvProviderOption {
	return func(o *KvProviderOptions) error {
		var buf []nats.Option
		for _, o := range options {
			if o != nil {
				buf = append(buf, o)
			}
		}
		o.NatsOptions = buf
		if url != "" {
			o.NatsOptions = append(o.NatsOptions, func(options *nats.Options) error {
				options.Url = strings.TrimSpace(url)
				return nil
			})
		}
		return nil
	}
}

func NatsContext(context string) KvProviderOption {
	return func(o *KvProviderOptions) error {
		o.NatsContext = context
		return nil
	}
}

func EncryptKey(key string) KvProviderOption {
	return func(o *KvProviderOptions) error {
		o.EncryptKey = key
		return nil
	}
}

func NewKvProvider(opts ...KvProviderOption) (*KvProvider, error) {
	var err error
	config := &KvProviderOptions{}
	for _, o := range opts {
		if err := o(config); err != nil {
			return nil, err
		}
	}
	var nc *nats.Conn
	name := config.NatsContext
	if name != "" {
		nc, _, err = natscontext.Connect(name, config.NatsOptions...)
		if err != nil {
			return nil, err
		}
	} else if len(config.NatsOptions) > 0 {
		options := &nats.Options{}
		for _, o := range config.NatsOptions {
			if err := o(options); err != nil {
				return nil, err
			}
		}
		nc, err = options.Connect()
		if err != nil {
			return nil, err
		}
	}
	return NewKvProviderWithConnection(nc, config.Bucket, config.EncryptKey)
}

func NewKvProviderWithConnection(nc *nats.Conn, bucket string, encrypt string) (*KvProvider, error) {
	p := &KvProvider{Bucket: bucket}
	p.Nc = nc
	if encrypt != "" {
		kp, err := nkeys.FromCurveSeed([]byte(encrypt))
		if err != nil {
			return nil, err
		}
		p.EncryptKey = kp
	}
	if err := p.init(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *KvProvider) init() error {
	var err error
	js, err := jetstream.New(p.Nc)
	if err != nil {
		p.Disconnect()
		return err
	}
	p.Js = js
	_, err = p.Js.AccountInfo(context.Background())
	if err != nil {
		p.Disconnect()
		return err
	}
	p.Kv, err = p.Js.KeyValue(context.Background(), p.Bucket)
	if err != nil {
		if errors.Is(err, jetstream.ErrBucketNotFound) {
			p.Kv, err = p.Js.CreateKeyValue(context.Background(), jetstream.KeyValueConfig{
				Bucket: p.Bucket,
			})
			if err != nil {
				p.Disconnect()
				return err
			}
		} else {
			p.Disconnect()
			return err
		}
	}
	return nil
}

func (p *KvProvider) Disconnect() {
	p.Nc.Close()
}

// GetChildren returns entities are stored under <prefix>.<childPublicKey>
func (p *KvProvider) GetChildren(prefix string) (map[string][]byte, error) {
	entries, err := p.Kv.History(context.Background(), fmt.Sprintf("%s.*", prefix))
	if err != nil {
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return nil, nil
		}
		return nil, err
	}

	m := make(map[string][]byte)
	for _, e := range entries {
		n := e.Key()[len(prefix)+1:]
		if e.Operation() != jetstream.KeyValuePut {
			delete(m, n)
			continue
		} else {
			m[n] = e.Value()
		}
	}
	return m, nil
}

func (p *KvProvider) Load() ([]*ab.OperatorData, error) {
	datas, err := p.LoadOperators()
	if err != nil {
		return nil, err
	}
	for _, v := range datas {
		if err := p.LoadAccounts(v); err != nil {
			return nil, err
		}
		for _, a := range v.AccountDatas {
			if err := p.LoadUsers(a); err != nil {
				return nil, err
			}
		}
	}
	return datas, nil
}

func (p *KvProvider) LoadOperators() ([]*ab.OperatorData, error) {
	m, err := p.GetChildren(OperatorPrefix)
	if err != nil {
		return nil, err
	}
	operators := make([]*ab.OperatorData, 0, len(m))
	for _, v := range m {
		o := &ab.OperatorData{
			BaseData: ab.BaseData{
				Token: string(v),
			},
		}
		oc, err := parseAs[*jwt.OperatorClaims](o.Token)
		if err != nil {
			return nil, err
		}
		o.Claim = oc
		o.Modified = false
		o.Loaded = o.Claim.IssuedAt
		o.EntityName = o.Claim.Name
		o.Key, err = p.GetKey(o.Claim.Subject)
		if err != nil {
			if errors.Is(err, jetstream.ErrKeyNotFound) {
				pub := o.Claim.SubjectPublicKey()
				if pub == "" {
					pub = o.Claim.Subject
				}
				o.Key, err = ab.KeyFrom(pub, nkeys.PrefixByteOperator)
				if err != nil {
					return nil, err
				}
			} else {
				return nil, err
			}
		} else if !o.Key.Matches(o.Claim.Subject) {
			return nil, fmt.Errorf("stored operator key %q does not match operator subject %q", o.Key.ID, o.Claim.Subject)
		}
		for _, sk := range o.Claim.SigningKeys {
			k, err := p.GetKey(sk)
			if err != nil {
				if errors.Is(err, jetstream.ErrKeyNotFound) {
					continue
				}
				return nil, err
			}
			if !k.Matches(sk) {
				return nil, fmt.Errorf("stored operator signing key %q does not match %q", k.ID, ab.CanonicalKeyID(sk))
			}
			o.OperatorSigningKeys = append(o.OperatorSigningKeys, k)
		}
		operators = append(operators, o)
	}
	return operators, nil
}

func (p *KvProvider) LoadAccounts(od *ab.OperatorData) error {
	// accounts stored under <operatorPublicKey>.<accountPublicKey>
	m, err := p.GetChildren(od.Claim.Subject)
	if err != nil {
		return err
	}
	for _, v := range m {
		a := &ab.AccountData{
			Operator: od,
			BaseData: ab.BaseData{
				Token: string(v),
			},
		}
		ac, err := parseAs[*jwt.AccountClaims](a.Token)
		if err != nil {
			return err
		}
		a.Modified = false
		a.Claim = ac
		a.Loaded = a.Claim.IssuedAt
		a.EntityName = a.Claim.Name
		a.Key, err = p.GetKey(a.Claim.PrincipalID())
		if err != nil {
			if errors.Is(err, jetstream.ErrKeyNotFound) {
				pub := a.Claim.PrincipalPublicKey()
				if pub == "" {
					pub = a.Claim.Subject
				}
				a.Key, err = ab.KeyFrom(pub, nkeys.PrefixByteAccount)
				if err != nil {
					return err
				}
			} else {
				return err
			}
		} else if !a.Key.Matches(a.Claim.PrincipalID()) {
			return fmt.Errorf("stored account key %q does not match account principal %q", a.Key.ID, a.Claim.PrincipalID())
		}
		for pk := range a.Claim.SigningKeys {
			k, err := p.GetKey(pk)
			if err != nil {
				if errors.Is(err, jetstream.ErrKeyNotFound) {
					continue
				}
				return err
			}
			if !k.Matches(pk) {
				return fmt.Errorf("stored account signing key %q does not match %q", k.ID, ab.CanonicalKeyID(pk))
			}
			a.AccountSigningKeys = append(a.AccountSigningKeys, k)
		}
		od.AccountDatas = append(od.AccountDatas, a)
	}
	return nil
}

func (p *KvProvider) LoadUsers(ad *ab.AccountData) error {
	// users stored under <accountPublicKey>.<userPublicKey>
	m, err := p.GetChildren(ad.Claim.Subject)
	if err != nil {
		return err
	}
	for _, v := range m {
		u := &ab.UserData{
			AccountData: ad,
			BaseData: ab.BaseData{
				Token: string(v),
			},
		}
		uc, err := parseAs[*jwt.UserClaims](u.Token)
		if err != nil {
			return err
		}
		u.Claim = uc
		u.Modified = false
		u.Loaded = u.Claim.IssuedAt
		u.EntityName = u.Claim.Name
		u.RejectEdits = u.IsScoped()
		u.Key, err = p.GetKey(u.Claim.Subject)
		if err != nil {
			return err
		}
		if !u.Key.Matches(u.Claim.Subject) {
			return fmt.Errorf("stored user key %q does not match user subject %q", u.Key.ID, u.Claim.Subject)
		}

		ad.UserDatas = append(ad.UserDatas, u)
	}
	return nil
}

// parseAs parses a stored JWT without verifying it, as nsc loads its store:
// entities whose signer was rotated out still load and can be re-signed or
// deleted. trust is checked when JWTs are issued.
func parseAs[T jwt.Claims](token string) (T, error) {
	var zero T
	ut, err := jwt.ParseUnverified(strings.TrimSpace(token))
	if err != nil {
		return zero, err
	}
	c, ok := ut.UnverifiedClaims().(T)
	if !ok {
		return zero, fmt.Errorf("expected %T, got %s jwt", zero, ut.Type())
	}
	return c, nil
}

func (p *KvProvider) GetKey(pk string) (*ab.Key, error) {
	id := ab.CanonicalKeyID(pk)
	e, err := p.Kv.Get(context.Background(), fmt.Sprintf("keys.%s", id))
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, nil
	}
	value := e.Value()
	if p.EncryptKey != nil {
		pk, err := p.EncryptKey.PublicKey()
		if err != nil {
			return nil, err
		}
		value, err = p.EncryptKey.Open(value, pk)
		if err != nil {
			return nil, err
		}
	}
	seed := string(value)
	return ab.KeyFrom(seed)
}

func (p *KvProvider) PutKey(key *ab.Key) error {
	if key == nil {
		return errors.New("cannot store nil key")
	}
	v := key.Seed
	if len(v) == 0 && key.Pair != nil {
		if seed, err := key.Pair.Seed(); err == nil {
			v = seed
		}
	}
	if len(v) == 0 {
		return errors.New("cannot store key without private seed")
	}
	if p.EncryptKey != nil {
		pk, err := p.EncryptKey.PublicKey()
		if err != nil {
			return err
		}
		v, err = p.EncryptKey.Seal(v, pk)
		if err != nil {
			return err
		}
	}
	id := key.ID
	if id == "" {
		id = ab.CanonicalKeyID(key.Public)
	}
	_, err := p.Kv.Put(context.Background(), fmt.Sprintf("keys.%s", id), v)
	return err
}

func (p *KvProvider) DeleteKey(key string) error {
	id := ab.CanonicalKeyID(key)
	return p.Kv.Delete(context.Background(), fmt.Sprintf("keys.%s", id))
}

func (p *KvProvider) deleteEntryIfExists(kvKey string) error {
	err := p.Kv.Delete(context.Background(), kvKey)
	if err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
		return err
	}
	return nil
}

func (p *KvProvider) putKeyIfHasSeed(key *ab.Key) error {
	if key == nil {
		return nil
	}
	if len(key.Seed) == 0 && key.Pair != nil {
		if seed, err := key.Pair.Seed(); err == nil && len(seed) > 0 {
			key.Seed = seed
		}
	}
	if len(key.Seed) == 0 {
		return nil
	}
	return p.PutKey(key)
}

func (p *KvProvider) Store(operators []*ab.OperatorData) error {
	liveKeyIDs := ab.LiveKeyIDs(operators)
	for _, o := range operators {
		// 1. Persist new private keys FIRST (only for live keys) before writing JWTs or running any deletes.
		for _, k := range o.AddedKeys {
			if k == nil {
				continue
			}
			kid := k.ID
			if kid == "" {
				kid = ab.CanonicalKeyID(k.Public)
			}
			if _, ok := liveKeyIDs[kid]; !ok {
				continue
			}
			if err := p.putKeyIfHasSeed(k); err != nil {
				return err
			}
		}
		// Operator keys change only when the operator does.
		if o.Modified {
			if err := p.putKeyIfHasSeed(o.Key); err != nil {
				return err
			}
			for _, k := range o.OperatorSigningKeys {
				if err := p.putKeyIfHasSeed(k); err != nil {
					return err
				}
			}
		}

		// 2. Write operator, accounts, and users (keys are already durable).
		if len(o.ReplacedSubjects) > 0 {
			for _, a := range o.AccountDatas {
				a.Modified = true
			}
		}
		for _, a := range o.AccountDatas {
			if err := p.StoreAccount(a); err != nil {
				return err
			}
			for _, u := range a.UserDatas {
				if u.Ephemeral {
					continue
				}
				if err := p.StoreUser(u); err != nil {
					return err
				}
				// the old entries go only after the new one is written
				if err := p.deleteReplacedSubjects(u); err != nil {
					return err
				}
			}
			for _, u := range a.DeletedUsers {
				// a live user re-added with the same subject was just written to this entry
				if liveUserWithSubject(a, u.Subject()) {
					continue
				}
				if err := p.DeleteUser(u); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
					return err
				}
			}
			a.DeletedUsers = nil
		}
		if err := p.StoreOperator(o); err != nil {
			return err
		}
		o.AddedKeys = nil

		// 3. Perform destructive cleanup LAST, never deleting any key still referenced live.
		for _, a := range o.DeletedAccounts {
			if err := p.deleteEntryIfExists(fmt.Sprintf("%s.%s", o.Subject(), a.Subject())); err != nil {
				return err
			}
			for _, oldOpID := range o.ReplacedSubjects {
				if oldOpID != "" && oldOpID != o.Subject() {
					if err := p.deleteEntryIfExists(fmt.Sprintf("%s.%s", oldOpID, a.Subject())); err != nil {
						return err
					}
				}
			}
			deleteKeyIfUnused := func(id string) error {
				cid := ab.CanonicalKeyID(id)
				if cid == "" {
					return nil
				}
				if _, used := liveKeyIDs[cid]; used {
					return nil
				}
				if err := p.DeleteKey(cid); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
					return err
				}
				return nil
			}
			if a.Key != nil {
				if err := deleteKeyIfUnused(a.Key.ID); err != nil {
					return err
				}
			}
			if a.Subject() != "" {
				if err := deleteKeyIfUnused(a.Subject()); err != nil {
					return err
				}
			}
			for _, sk := range a.AccountSigningKeys {
				if sk != nil {
					if err := deleteKeyIfUnused(sk.ID); err != nil {
						return err
					}
				}
			}
			for _, u := range a.UserDatas {
				if err := p.deleteEntryIfExists(fmt.Sprintf("%s.%s", a.Subject(), u.Subject())); err != nil {
					return err
				}
				if err := p.deleteReplacedSubjects(u); err != nil {
					return err
				}
				if !u.Ephemeral && u.Key != nil {
					if err := deleteKeyIfUnused(u.Key.ID); err != nil {
						return err
					}
				}
			}
			for _, u := range a.DeletedUsers {
				if err := p.deleteEntryIfExists(fmt.Sprintf("%s.%s", a.Subject(), u.Subject())); err != nil {
					return err
				}
				if err := p.deleteReplacedSubjects(u); err != nil {
					return err
				}
			}
			a.DeletedUsers = nil
		}
		o.DeletedAccounts = nil

		for _, oldOpID := range o.ReplacedSubjects {
			if oldOpID == "" || oldOpID == o.Subject() {
				continue
			}
			for _, a := range o.AccountDatas {
				if err := p.deleteEntryIfExists(fmt.Sprintf("%s.%s", oldOpID, a.Subject())); err != nil {
					return err
				}
			}
			if err := p.deleteEntryIfExists(fmt.Sprintf("%s.%s", OperatorPrefix, oldOpID)); err != nil {
				return err
			}
		}
		o.ReplacedSubjects = nil

		for _, k := range o.DeletedKeys {
			cid := ab.CanonicalKeyID(k)
			if _, used := liveKeyIDs[cid]; used {
				continue
			}
			if err := p.DeleteKey(cid); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
				return err
			}
		}
		o.DeletedKeys = nil
	}
	return nil
}

func (p *KvProvider) StoreOperator(o *ab.OperatorData) error {
	if !o.Modified {
		return nil
	}
	if err := p.putKeyIfHasSeed(o.Key); err != nil {
		return err
	}
	for _, k := range o.OperatorSigningKeys {
		if err := p.putKeyIfHasSeed(k); err != nil {
			return err
		}
	}
	_, err := p.Kv.Put(context.Background(), fmt.Sprintf("%s.%s", OperatorPrefix, o.Subject()), []byte(o.Token))
	if err != nil {
		return err
	}
	o.Loaded = o.Claim.IssuedAt
	o.Modified = false
	return nil
}

func (p *KvProvider) StoreAccount(a *ab.AccountData) error {
	if !a.Modified {
		return nil
	}
	if err := p.putKeyIfHasSeed(a.Key); err != nil {
		return err
	}
	for _, k := range a.AccountSigningKeys {
		if err := p.putKeyIfHasSeed(k); err != nil {
			return err
		}
	}
	_, err := p.Kv.Put(context.Background(),
		fmt.Sprintf("%s.%s", a.Operator.Subject(), a.Subject()),
		[]byte(a.Token))
	if err != nil {
		return err
	}
	a.Loaded = a.Claim.IssuedAt
	a.Modified = false
	return nil
}

func (p *KvProvider) StoreUser(u *ab.UserData) error {
	if !u.Modified {
		return nil
	}
	_, err := p.Kv.Put(context.Background(),
		fmt.Sprintf("%s.%s", u.AccountData.Subject(), u.Subject()),
		[]byte(u.Token))
	if err != nil {
		return err
	}
	u.Loaded = u.Claim.IssuedAt
	u.Modified = false
	return nil
}

func (p *KvProvider) DeleteAccount(a *ab.AccountData) error {
	return p.Kv.Delete(context.Background(), fmt.Sprintf("%s.%s", a.Operator.Subject(), a.Subject()))
}

// liveUserWithSubject reports whether a stored (non-ephemeral) user of the
// account has the subject sub, which is its kv entry.
func liveUserWithSubject(a *ab.AccountData, sub string) bool {
	for _, u := range a.UserDatas {
		if !u.Ephemeral && u.Subject() == sub {
			return true
		}
	}
	return false
}

// DeleteUser removes the user's entry and the entries of subjects it had
// before a Reissue, so a user reissued and deleted before a commit leaves
// nothing behind.
func (p *KvProvider) DeleteUser(u *ab.UserData) error {
	if err := p.Kv.Delete(context.Background(), fmt.Sprintf("%s.%s", u.AccountData.Subject(), u.Subject())); err != nil {
		return err
	}
	return p.deleteReplacedSubjects(u)
}

// deleteReplacedSubjects removes the entries of subjects the user had before a
// Reissue, skipping any subject a live user of the account holds now.
func (p *KvProvider) deleteReplacedSubjects(u *ab.UserData) error {
	if len(u.ReplacedSubjects) == 0 {
		return nil
	}
	live := make(map[string]struct{}, len(u.AccountData.UserDatas))
	for _, lu := range u.AccountData.UserDatas {
		if lu.Claim != nil {
			live[lu.Claim.Subject] = struct{}{}
		}
	}
	for _, sub := range u.ReplacedSubjects {
		if _, ok := live[sub]; ok || sub == "" {
			continue
		}
		if err := p.deleteEntryIfExists(fmt.Sprintf("%s.%s", u.AccountData.Subject(), sub)); err != nil {
			return err
		}
	}
	u.ReplacedSubjects = nil
	return nil
}

func (p *KvProvider) Destroy() error {
	return p.Js.DeleteKeyValue(context.Background(), p.Bucket)
}
