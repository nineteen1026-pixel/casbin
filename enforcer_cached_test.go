// Copyright 2018 The casbin Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package casbin

import (
	"testing"

	"github.com/casbin/casbin/v2/model"
	"github.com/casbin/casbin/v2/persist/string-adapter"
)

func testEnforceCache(t *testing.T, e *CachedEnforcer, sub string, obj interface{}, act string, res bool) {
	t.Helper()
	if myRes, _ := e.Enforce(sub, obj, act); myRes != res {
		t.Errorf("%s, %v, %s: %t, supposed to be %t", sub, obj, act, myRes, res)
	}
}

func TestCache(t *testing.T) {
	e, _ := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	// The cache is enabled by default for NewCachedEnforcer.

	testEnforceCache(t, e, "alice", "data1", "read", true)
	testEnforceCache(t, e, "alice", "data1", "write", false)
	testEnforceCache(t, e, "alice", "data2", "read", false)
	testEnforceCache(t, e, "alice", "data2", "write", false)

	// The cache is enabled, calling RemovePolicy, LoadPolicy or RemovePolicies will
	// also operate cached items.
	_, _ = e.RemovePolicy("alice", "data1", "read")

	testEnforceCache(t, e, "alice", "data1", "read", false)
	testEnforceCache(t, e, "alice", "data1", "write", false)
	testEnforceCache(t, e, "alice", "data2", "read", false)
	testEnforceCache(t, e, "alice", "data2", "write", false)

	e, _ = NewCachedEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")

	testEnforceCache(t, e, "alice", "data1", "read", true)
	testEnforceCache(t, e, "bob", "data2", "write", true)
	testEnforceCache(t, e, "alice", "data2", "read", true)
	testEnforceCache(t, e, "alice", "data2", "write", true)

	_, _ = e.RemovePolicies([][]string{
		{"alice", "data1", "read"},
		{"bob", "data2", "write"},
	})

	testEnforceCache(t, e, "alice", "data1", "read", false)
	testEnforceCache(t, e, "bob", "data2", "write", false)
	testEnforceCache(t, e, "alice", "data2", "read", true)
	testEnforceCache(t, e, "alice", "data2", "write", true)
}

// multiplePolicyDefinitionsModelForCache defines two request/policy/matcher
// groups that disagree on the decision for the same string request values:
// the default matcher "m" allows alice/data1/read, while "m2" denies it.
const multiplePolicyDefinitionsModelForCache = `
[request_definition]
r = sub, obj, act
r2 = sub, obj, act

[policy_definition]
p = sub, obj, act
p2 = sub, obj, act, eft

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))
e2 = !some(where (p2.eft == deny))

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
m2 = r2.sub == p2.sub && r2.obj == p2.obj && r2.act == p2.act
`

const multiplePolicyDefinitionsPolicyForCache = `
p, alice, data1, read
p2, alice, data1, read, deny
`

// TestCachedEnforceContextKey reproduces the bug where the cache key of a
// CachedEnforcer did not take the EnforceContext into account. With the same
// string request values ("alice", "data1", "read") the default matcher yields
// true while the "2" matcher yields false; a missing/incorrect context in the
// cache key would make the second call return the cached (wrong) result.
func TestCachedEnforceContextKey(t *testing.T) {
	m, err := model.NewModelFromString(multiplePolicyDefinitionsModelForCache)
	if err != nil {
		t.Fatalf("NewModelFromString: %v", err)
	}
	adapter := stringadapter.NewAdapter(multiplePolicyDefinitionsPolicyForCache)
	e, _ := NewCachedEnforcer(m, adapter)
	e.EnableCache(true)

	defaultCtx := NewEnforceContext("")
	ctx2 := NewEnforceContext("2")

	// Same string request values, different EnforceContext -> different results.
	if res, _ := e.Enforce(defaultCtx, "alice", "data1", "read"); res != true {
		t.Fatalf("default context: alice/data1/read = %v, want true", res)
	}
	if res, _ := e.Enforce(ctx2, "alice", "data1", "read"); res != false {
		t.Fatalf("context 2: alice/data1/read = %v, want false", res)
	}

	// A wrong cache key would have poisoned the entry above. Re-enforce the
	// default-context call: it must still be true, not the ctx2 false result.
	if res, _ := e.Enforce(defaultCtx, "alice", "data1", "read"); res != true {
		t.Fatalf("default context after ctx2: alice/data1/read = %v, want true (cache poisoned by EnforceContext)", res)
	}

	// The two EnforceContexts must produce distinct cache keys.
	k1, ok1 := GetCacheKey(defaultCtx, "alice", "data1", "read")
	if !ok1 {
		t.Fatalf("default context: GetCacheKey returned ok=false, cache is bypassed")
	}
	k2, ok2 := GetCacheKey(ctx2, "alice", "data1", "read")
	if !ok2 {
		t.Fatalf("context 2: GetCacheKey returned ok=false, cache is bypassed")
	}
	if k1 == k2 {
		t.Fatalf("EnforceContext not part of cache key: both contexts produced key %q", k1)
	}
}
