// Copyright 2024 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package topdown

import (
	"fmt"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/metrics"
	"github.com/open-policy-agent/opa/v1/topdown/cache"
)

func TestGlobBuiltinCache(t *testing.T) {
	t.Parallel()

	ctx := BuiltinContext{}
	iter := func(*ast.Term) error { return nil }

	// A novel glob pattern is cached.
	glob1 := "foo/*"
	operands := []*ast.Term{
		ast.NewTerm(ast.String(glob1)),
		ast.NullTerm(),
		ast.NewTerm(ast.String("foo/bar")),
	}
	err := builtinGlobMatch(ctx, operands, iter)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if _, ok := globCache[globCacheKey{pattern: glob1}]; !ok {
		t.Fatalf("Expected glob to be cached: %v", glob1)
	}

	// Fill up the cache.
	for i := range regexCacheMaxSize - 1 {
		operands := []*ast.Term{
			ast.NewTerm(ast.String(fmt.Sprintf("foo/%d/*", i))),
			ast.NullTerm(),
			ast.NewTerm(ast.String(fmt.Sprintf("foo/%d/bar", i))),
		}
		err := builtinGlobMatch(ctx, operands, iter)
		if err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
	}

	if len(globCache) != regexCacheMaxSize {
		t.Fatal("Expected cache to be full")
	}

	// A new glob pattern is cached and a random pattern is evicted.
	glob2 := "bar/*"
	operands = []*ast.Term{
		ast.NewTerm(ast.String(glob2)),
		ast.NullTerm(),
		ast.NewTerm(ast.String("bar/baz")),
	}
	err = builtinGlobMatch(ctx, operands, iter)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if len(globCache) != regexCacheMaxSize {
		t.Fatalf("Expected cache be capped at %d, was %d", regexCacheMaxSize, len(globCache))
	}

	if _, ok := globCache[globCacheKey{pattern: glob2}]; !ok {
		t.Fatalf("Expected glob to be cached: %v", glob2)
	}
}

// TestGlobMatchCompileError pins the patterns glob.match rejects, and the
// message it rejects them with: both are visible to policy authors, and both
// have changed with a gobwas/glob upgrade before. Note that a malformed
// pattern is not cached, so this test does not disturb the cache assertions
// above.
func TestGlobMatchCompileError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		note    string
		pattern string
		wantErr string
	}{
		{
			note:    "unclosed pattern-alternatives list",
			pattern: "{a,b",
			wantErr: "glob: syntax error at 4: unclosed `{`",
		},
		{
			note:    "trailing backslash",
			pattern: `a\`,
			wantErr: "glob: syntax error at 2: trailing backslash",
		},
		{
			note:    "lone backslash",
			pattern: `\`,
			wantErr: "glob: syntax error at 1: trailing backslash",
		},
		{
			note:    "empty character-list",
			pattern: "[]",
			wantErr: "glob: syntax error at 2: could not parse range",
		},
		{
			note:    "unclosed character-list",
			pattern: "[abc",
			wantErr: "glob: syntax error at 4: unexpected end of input",
		},
		{
			note:    "reversed character-range",
			pattern: "[c-a]",
			wantErr: "glob: syntax error at 5: range hi character is less than lo",
		},
		{
			note:    "invalid UTF-8",
			pattern: "a\xffb",
			wantErr: "glob: syntax error at 1: invalid UTF-8 sequence",
		},
	}

	for _, tc := range tests {
		t.Run(tc.note, func(t *testing.T) {
			t.Parallel()

			operands := []*ast.Term{
				ast.NewTerm(ast.String(tc.pattern)),
				ast.NullTerm(),
				ast.NewTerm(ast.String("abc")),
			}

			err := builtinGlobMatch(BuiltinContext{}, operands, func(*ast.Term) error { return nil })
			if err == nil {
				t.Fatalf("Expected error for pattern %q", tc.pattern)
			}

			if err.Error() != tc.wantErr {
				t.Errorf("Expected error %q but got %q", tc.wantErr, err.Error())
			}
		})
	}
}

func TestGlobBuiltinInterQueryValueCache(t *testing.T) {
	t.Parallel()

	ip := []byte(`{"inter_query_builtin_value_cache": {"max_num_entries": "10"},}`)
	config, _ := cache.ParseCachingConfig(ip)
	interQueryValueCache := cache.NewInterQueryValueCache(t.Context(), config)

	ctx := BuiltinContext{InterQueryBuiltinValueCache: interQueryValueCache}
	iter := func(*ast.Term) error { return nil }

	// A novel glob pattern is cached.
	glob1 := "foo/*"
	operands := []*ast.Term{
		ast.NewTerm(ast.String(glob1)),
		ast.NullTerm(),
		ast.NewTerm(ast.String("foo/bar")),
	}
	err := builtinGlobMatch(ctx, operands, iter)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if _, ok := ctx.InterQueryBuiltinValueCache.Get(globCacheKey{pattern: glob1}.value()); !ok {
		t.Fatalf("Expected glob to be cached: %v", glob1)
	}

	// Fill up the cache.
	for i := range 9 {
		operands := []*ast.Term{
			ast.NewTerm(ast.String(fmt.Sprintf("foo/%d/*", i))),
			ast.NullTerm(),
			ast.NewTerm(ast.String(fmt.Sprintf("foo/%d/bar", i))),
		}
		err := builtinGlobMatch(ctx, operands, iter)
		if err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
	}

	// A new glob pattern is cached and a random pattern is evicted.
	glob2 := "bar/*"
	operands = []*ast.Term{
		ast.NewTerm(ast.String(glob2)),
		ast.NullTerm(),
		ast.NewTerm(ast.String("bar/baz")),
	}
	err = builtinGlobMatch(ctx, operands, iter)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if _, ok := ctx.InterQueryBuiltinValueCache.Get(globCacheKey{pattern: glob2}.value()); !ok {
		t.Fatalf("Expected glob to be cached: %v", glob2)
	}
}

func TestGlobBuiltinInterQueryValueCacheTypeMismatch(t *testing.T) {
	t.Parallel()

	ip := []byte(`{"inter_query_builtin_value_cache": {"max_num_entries": "10"},}`)
	config, _ := cache.ParseCachingConfig(ip)
	interQueryValueCache := cache.NewInterQueryValueCache(t.Context(), config)

	ctx := BuiltinContext{InterQueryBuiltinValueCache: interQueryValueCache}
	iter := func(*ast.Term) error { return nil }

	key := "foo.*"

	operands := []*ast.Term{
		ast.NewTerm(ast.String(key)),
		ast.NullTerm(),
		ast.NewTerm(ast.String("foo/bar")),
	}
	err := builtinGlobMatch(ctx, operands, iter)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if _, ok := ctx.InterQueryBuiltinValueCache.Get(globCacheKey{pattern: key}.value()); !ok {
		t.Fatalf("Expected glob to be cached: %v", key)
	}

	// update the cache entry
	ctx.InterQueryBuiltinValueCache.Insert(globCacheKey{pattern: key}.value(), "bar")

	err = builtinGlobMatch(ctx, operands, iter)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	// verify the cache entry is unchanged
	value, ok := ctx.InterQueryBuiltinValueCache.Get(globCacheKey{pattern: key}.value())
	if !ok {
		t.Fatal("Expected key \"foo.*\" in cache")
	}

	actual, ok := value.(string)
	if !ok {
		t.Fatal("Expected string value")
	}

	if actual != "bar" {
		t.Fatalf("Expected value \"bar\" but got %v", actual)
	}
}

func TestGlobMatchCacheKeyCollision(t *testing.T) {
	calls := []struct {
		pattern    string
		delimiters []string
		match      string
		exp        bool
	}{
		{pattern: "qux", delimiters: []string{"-", "x"}, match: "qux", exp: true},
		{pattern: "qux-", delimiters: []string{"x"}, match: "qux", exp: false},
		{pattern: "/private/*", delimiters: []string{"s", "a", "f", "e", "-", "/"}, match: "/private/root", exp: true},
		{pattern: "/private/*-safe", delimiters: []string{"/"}, match: "/private/root", exp: false},
	}

	run := func(t *testing.T, bctx BuiltinContext) {
		t.Helper()
		for _, call := range calls {
			delimiters := make([]*ast.Term, len(call.delimiters))
			for i, d := range call.delimiters {
				delimiters[i] = ast.StringTerm(d)
			}
			operands := []*ast.Term{ast.StringTerm(call.pattern), ast.ArrayTerm(delimiters...), ast.StringTerm(call.match)}
			err := builtinGlobMatch(bctx, operands, func(act *ast.Term) error {
				if exp := ast.BooleanTerm(call.exp); !act.Equal(exp) {
					t.Errorf("glob.match(%q, %q, %q): expected %v, got %v", call.pattern, call.delimiters, call.match, exp, act)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("query cache", func(t *testing.T) {
		run(t, BuiltinContext{})
	})

	t.Run("inter-query cache", func(t *testing.T) {
		run(t, BuiltinContext{
			InterQueryBuiltinValueCache: cache.NewInterQueryValueCache(t.Context(), nil),
			Metrics:                     metrics.New(),
		})
	})
}

func TestGlobMatchNonASCIIDelimiters(t *testing.T) {
	t.Parallel()

	calls := []struct {
		pattern    string
		delimiters []string
		match      string
		exp        bool
	}{
		{pattern: "user\u00b7*", delimiters: []string{"\u00b7"}, match: "user\u00b7\u00f7x", exp: true},
		{pattern: "user\u00b7*", delimiters: []string{"\u00b7"}, match: "admin\u00b7abc", exp: false},
		{pattern: "foo\u2022*", delimiters: []string{"\u2022"}, match: "foo\u2022bar", exp: true},
		{pattern: "foo\u2022*", delimiters: []string{"\u2022"}, match: "baz\u2022bar", exp: false},
		{pattern: "foo\u2014*", delimiters: []string{"\u2014"}, match: "foo\u2014bar", exp: true},
		{pattern: "foo\u2014*", delimiters: []string{"\u2014"}, match: "baz\u2014bar", exp: false},
		{pattern: "left\U0001F600*", delimiters: []string{"\U0001F600"}, match: "left\U0001F600right", exp: true},
		{pattern: "left\U0001F600*", delimiters: []string{"\U0001F600"}, match: "other\U0001F600right", exp: false},
		{pattern: "\u4e2d\u6587\u30fb*", delimiters: []string{"\u30fb"}, match: "\u4e2d\u6587\u30fb\u6e2c\u8a66", exp: true},
		{pattern: "\u4e2d\u6587\u30fb*", delimiters: []string{"\u30fb"}, match: "\u65e5\u672c\u30fb\u6e2c\u8a66", exp: false},
		{pattern: "foo:bar.baz", delimiters: []string{":", "."}, match: "foo:bar.baz", exp: true},
	}

	for _, call := range calls {
		t.Run(call.pattern+"/"+call.match, func(t *testing.T) {
			t.Parallel()

			delimiters := make([]*ast.Term, len(call.delimiters))
			for i, d := range call.delimiters {
				delimiters[i] = ast.StringTerm(d)
			}
			operands := []*ast.Term{ast.StringTerm(call.pattern), ast.ArrayTerm(delimiters...), ast.StringTerm(call.match)}
			err := builtinGlobMatch(BuiltinContext{}, operands, func(act *ast.Term) error {
				if exp := ast.BooleanTerm(call.exp); !act.Equal(exp) {
					t.Errorf("glob.match(%q, %q, %q): expected %v, got %v", call.pattern, call.delimiters, call.match, exp, act)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGlobMatchNonASCIIDelimiterIndexing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		note   string
		module string
		query  string
		input  string
		want   string
	}{
		{
			note: "middle dot delimiter keeps matching deny",
			module: `package test
				default allow := false
				allow if not deny
				deny if glob.match("user\u00b7*", ["\u00b7"], input.path)`,
			query: "data.test.allow = x",
			input: `{"path": "user\u00b7\u00f7x"}`,
			want:  `[map[x:false]]`,
		},
		{
			note: "bullet delimiter",
			module: `package test
				deny if glob.match("foo\u2022*", ["\u2022"], input.path)`,
			query: "data.test.deny = x",
			input: `{"path": "foo\u2022bar"}`,
			want:  `[map[x:true]]`,
		},
		{
			note: "em dash delimiter",
			module: `package test
				deny if glob.match("foo\u2014*", ["\u2014"], input.path)`,
			query: "data.test.deny = x",
			input: `{"path": "baz\u2014bar"}`,
			want:  `[]`,
		},
		{
			note: "emoji delimiter",
			module: `package test
				deny if glob.match("left😀*", ["😀"], input.path)`,
			query: "data.test.deny = x",
			input: `{"path": "left😀right"}`,
			want:  `[map[x:true]]`,
		},
		{
			note: "cjk delimiter",
			module: `package test
				deny if glob.match("\u4e2d\u6587\u30fb*", ["\u30fb"], input.path)`,
			query: "data.test.deny = x",
			input: `{"path": "\u4e2d\u6587\u30fb\u6e2c\u8a66"}`,
			want:  `[map[x:true]]`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.note, func(t *testing.T) {
			t.Parallel()

			c := ast.NewCompiler()
			mod := ast.MustParseModuleWithOpts(tc.module, ast.ParserOptions{AllFutureKeywords: true})
			c.Compile(map[string]*ast.Module{"test": mod})
			if c.Failed() {
				t.Fatal(c.Errors)
			}

			run := func(indexing bool) string {
				t.Helper()
				res, err := NewQuery(ast.MustParseBody(tc.query)).
					WithCompiler(c).
					WithInput(ast.MustParseTerm(tc.input)).
					WithIndexing(indexing).
					Run(t.Context())
				if err != nil {
					return fmt.Sprintf("error: %v", err)
				}
				return fmt.Sprintf("%v", res)
			}

			indexed, unindexed := run(true), run(false)
			if indexed != unindexed {
				t.Fatalf("indexed %v != unindexed %v", indexed, unindexed)
			}
			if indexed != tc.want {
				t.Fatalf("expected %v, got %v", tc.want, indexed)
			}
		})
	}
}
