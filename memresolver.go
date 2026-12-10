/*
 * Copyright 2018-2019 The NATS Authors
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package authb

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/nats-io/jwt/v2"
)

type MemResolverConfigBuilder struct {
	operator        string
	operatorClaim   *jwt.OperatorClaims
	pendingAccounts []string
	claims          map[string]string
	pubToName       map[string]string
	dir             string
	sysAccount      string
}

func NewMemResolverConfigBuilder() *MemResolverConfigBuilder {
	cb := MemResolverConfigBuilder{}
	cb.claims = make(map[string]string)
	cb.pubToName = make(map[string]string)
	return &cb
}

func (cb *MemResolverConfigBuilder) SetOutputDir(fp string) error {
	cb.dir = fp
	return nil
}

func (cb *MemResolverConfigBuilder) SetSystemAccount(id string) error {
	cb.sysAccount = CanonicalKeyID(id)
	return nil
}

func (cb *MemResolverConfigBuilder) decodeAccountForOperator(token string, oc *jwt.OperatorClaims) (*jwt.AccountClaims, error) {
	ac, err := DecodeAccountClaimsWithResolver(token, oc.ResolveKey)
	if err != nil {
		return nil, err
	}
	if !oc.DidSign(ac) {
		return nil, fmt.Errorf("account %q is not signed by operator %q", ac.Name, oc.Name)
	}
	return ac, nil
}

func (cb *MemResolverConfigBuilder) Add(rawClaim []byte) error {
	token := strings.TrimSpace(string(rawClaim))
	ut, err := jwt.ParseUnverified(token)
	if err != nil {
		return err
	}
	switch ut.Type() {
	case jwt.OperatorClaim:
		oc, err := jwt.DecodeOperatorClaims(token)
		if err != nil {
			return err
		}
		// Validate all previously accepted and pending accounts against the new operator
		// before committing builder state (atomic on error, order-independent).
		newClaims := make(map[string]string, len(cb.claims)+len(cb.pendingAccounts))
		newPubToName := make(map[string]string, len(cb.pubToName)+len(cb.pendingAccounts)+2)
		toks := slices.AppendSeq(make([]string, 0, len(cb.claims)+len(cb.pendingAccounts)), maps.Values(cb.claims))
		for _, tok := range append(toks, cb.pendingAccounts...) {
			ac, err := cb.decodeAccountForOperator(tok, oc)
			if err != nil {
				return err
			}
			newClaims[ac.Subject] = tok
			newPubToName[ac.Subject] = ac.Name
		}
		newPubToName[oc.Subject] = oc.Name
		newPubToName["__OPERATOR__"] = oc.Subject
		cb.operator = token
		cb.operatorClaim = oc
		cb.claims = newClaims
		cb.pubToName = newPubToName
		cb.pendingAccounts = nil
	case jwt.AccountClaim:
		if cb.operatorClaim == nil {
			cb.pendingAccounts = append(cb.pendingAccounts, token)
			return nil
		}
		ac, err := cb.decodeAccountForOperator(token, cb.operatorClaim)
		if err != nil {
			return err
		}
		cb.claims[ac.Subject] = token
		cb.pubToName[ac.Subject] = ac.Name
	}
	return nil
}

func (cb *MemResolverConfigBuilder) GenerateConfig() ([]byte, error) {
	var buf bytes.Buffer

	opk := cb.pubToName["__OPERATOR__"]
	if opk == "" {
		return nil, errors.New("operator is not set")
	}
	if len(cb.pendingAccounts) > 0 {
		return nil, fmt.Errorf("%w: pending post-quantum accounts could not be verified", jwt.ErrIssuerKeyRequired)
	}
	buf.WriteString(fmt.Sprintf("// Operator %q\n", cb.pubToName[opk]))
	buf.WriteString(fmt.Sprintf("operator: %s\n\n", cb.operator))

	if cb.sysAccount != "" {
		buf.WriteString(fmt.Sprintf("system_account: %s\n\n", cb.sysAccount))
	}

	var keys []string
	for k := range cb.claims {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	buf.WriteString("resolver: MEMORY\n\n")
	buf.WriteString("resolver_preload: {\n")
	for _, k := range keys {
		v := cb.claims[k]
		buf.WriteString(fmt.Sprintf("  // Account %q\n", cb.pubToName[k]))
		buf.WriteString(fmt.Sprintf("  %s: %s\n\n", k, v))
	}
	buf.WriteString("}\n")
	return buf.Bytes(), nil
}

func JwtName(name string) string {
	return fmt.Sprintf("%s.jwt", strings.TrimSpace(name))
}

func (cb *MemResolverConfigBuilder) writeFile(dir string, name string, token string) (string, error) {
	fp := filepath.Join(dir, JwtName(name))
	err := os.WriteFile(fp, []byte(token), 0o666)
	return fp, err
}

func (cb *MemResolverConfigBuilder) GenerateDir() ([]byte, error) {
	var buf bytes.Buffer

	if err := os.MkdirAll(cb.dir, 0o700); err != nil {
		return nil, err
	}

	opk := cb.pubToName["__OPERATOR__"]
	if opk == "" {
		return nil, errors.New("operator is not set")
	}
	if len(cb.pendingAccounts) > 0 {
		return nil, fmt.Errorf("%w: pending post-quantum accounts could not be verified", jwt.ErrIssuerKeyRequired)
	}

	fn, err := cb.writeFile(cb.dir, cb.pubToName[opk], cb.operator)
	if err != nil {
		return nil, err
	}
	buf.WriteString(fmt.Sprintf("// Operator %q\n", cb.pubToName[opk]))
	buf.WriteString(fmt.Sprintf("operator: %q\n\n", filepath.Join(".", filepath.Base(fn))))

	if cb.sysAccount != "" {
		buf.WriteString(fmt.Sprintf("system_account: %s\n\n", cb.sysAccount))
	}

	var keys []string
	for k := range cb.claims {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	buf.WriteString("resolver: MEMORY\n\n")
	buf.WriteString("resolver_preload: {\n")
	for _, k := range keys {
		v := cb.claims[k]
		n := cb.pubToName[k]
		buf.WriteString(fmt.Sprintf("  // Account %q\n", n))
		fn, err := cb.writeFile(cb.dir, n, v)
		if err != nil {
			return nil, err
		}
		rel, err := filepath.Rel(cb.dir, fn)
		if err != nil {
			return nil, err
		}
		buf.WriteString(fmt.Sprintf("  %s: %q\n\n", k, rel))
	}
	buf.WriteString("}\n")

	err = os.WriteFile(filepath.Join(cb.dir, "resolver.conf"), buf.Bytes(), 0o666)
	if err != nil {
		return nil, err
	}

	return nil, nil
}

func (cb *MemResolverConfigBuilder) Generate() ([]byte, error) {
	if cb.dir != "" {
		return cb.GenerateDir()
	}
	return cb.GenerateConfig()
}
