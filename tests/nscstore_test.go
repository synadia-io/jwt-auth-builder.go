package tests

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/nats-io/nsc/v2/home"
	"github.com/stretchr/testify/require"
	"github.com/synadia-io/jwt-auth-builder.go"
)

type NscStore struct {
	root string
	t    *testing.T
}

func NewNscStore(t *testing.T) *NscStore {
	root := t.TempDir()
	ts := &NscStore{root: root, t: t}
	require.NoError(t, os.Mkdir(ts.StoresDir(), 0o700))
	require.NoError(t, os.Mkdir(ts.KeysDir(), 0o700))
	return ts
}

func (ts *NscStore) StoresDir() string {
	return filepath.Join(ts.root, home.StoresSubDirName)
}

func (ts *NscStore) KeysDir() string {
	return filepath.Join(ts.root, home.KeysSubDirName)
}

func (ts *NscStore) KeyPath(k string) string {
	id := authb.CanonicalKeyID(k)
	if len(id) < 3 {
		return ""
	}
	if len(id) > 6 && id[1:3] == "PQ" {
		return filepath.Join(ts.KeysDir(), store.KeysDir, id[:1], id[1:4], id[4:6], fmt.Sprintf("%s%s", id, store.NKeyExtension))
	}
	return filepath.Join(ts.KeysDir(), store.KeysDir, id[:1], id[1:3], fmt.Sprintf("%s%s", id, store.NKeyExtension))
}

func (ts *NscStore) KeyExists(k string) bool {
	fp := ts.KeyPath(k)
	if fp == "" {
		return false
	}
	_, err := os.Stat(fp)
	return err == nil
}

func (ts *NscStore) GetKey(k string) *authb.Key {
	fp := ts.KeyPath(k)
	require.NotEmpty(ts.t, fp)
	d, err := os.ReadFile(fp)
	require.NoError(ts.t, err)
	key, err := authb.KeyFrom(string(d))
	require.NoError(ts.t, err)
	return key
}

func (ts *NscStore) OperatorExists(name string) bool {
	fp := filepath.Join(ts.StoresDir(), name, fmt.Sprintf("%s.jwt", name))
	_, err := os.Stat(fp)
	return err == nil
}

func (ts *NscStore) GetOperator(name string) *jwt.OperatorClaims {
	fp := filepath.Join(ts.StoresDir(), name, store.JwtName(name))
	d, err := os.ReadFile(fp)
	require.NoError(ts.t, err)
	oc, err := jwt.DecodeOperatorClaims(string(d))
	require.NoError(ts.t, err)
	return oc
}

func (ts *NscStore) AccountExists(operator string, name string) bool {
	fp := filepath.Join(ts.StoresDir(), operator, store.Accounts, name, store.JwtName(name))
	_, err := os.Stat(fp)
	return err == nil
}

func (ts *NscStore) GetAccount(operator string, name string) *jwt.AccountClaims {
	oc := ts.GetOperator(operator)
	fp := filepath.Join(ts.StoresDir(), operator, store.Accounts, name, store.JwtName(name))
	d, err := os.ReadFile(fp)
	require.NoError(ts.t, err)
	ac, err := authb.DecodeAccountClaimsWithResolver(string(d), oc.ResolveKey)
	require.NoError(ts.t, err)
	return ac
}

func (ts *NscStore) UserExists(operator string, account string, name string) bool {
	fp := filepath.Join(ts.StoresDir(), operator, store.Accounts, account, store.Users, store.JwtName(name))
	_, err := os.Stat(fp)
	return err == nil
}

func (ts *NscStore) GetUser(operator string, account string, name string) *jwt.UserClaims {
	ac := ts.GetAccount(operator, account)
	fp := filepath.Join(ts.StoresDir(), operator, store.Accounts, account, store.Users, store.JwtName(name))
	d, err := os.ReadFile(fp)
	require.NoError(ts.t, err)
	uc, err := authb.DecodeUserClaimsForAccount(string(d), ac)
	require.NoError(ts.t, err)
	return uc
}

func (ts *NscStore) DeleteKey(k string) {
	fp := ts.KeyPath(k)
	require.NotEmpty(ts.t, fp)
	require.NoError(ts.t, os.Remove(fp))
}

func (ts *NscStore) Cleanup() {
}
