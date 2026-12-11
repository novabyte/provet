// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/expr-lang/expr"
)

func TestCELTranslation(t *testing.T) {
	env := map[string]any{
		"list":   []int{1, 2, 3},
		"nested": [][]int{{1, 2}, {1}},
		"deep":   [][][]int{{{1, 2}}, {{3}}},
		"m":      map[string]int{"a": 1, "b": 2},
		"mm":     map[string]map[string]int{"a": {"b": 1}},
		"mixed":  []any{map[string]any{"a": 1}, []any{1, 2}},
		"msg":    map[string]any{"a": 1},
		"s":      "abc",
		"b":      []byte("abc"),
		"u":      uint(4),
		"f":      1.5,
		"ts":     time.Unix(5, 0).UTC(),
	}
	tests := []struct {
		cel  string
		want any
	}{
		{"list.all(x, x > 0)", true},
		{"list.exists(x, x == 2)", true},
		{"list.exists_one(x, x > 1)", false},
		{"list.map(x, x * 2)", []any{2, 4, 6}},
		{"list.filter(x, x % 2 == 1)", []any{1, 3}},
		{"list.map(x, x > 1, x * 10)", []any{20, 30}},
		{"m.all(k, m[k] > 0)", true},
		{"m.filter(k, k == 'a')", []any{"a"}},
		{"m.exists(k, k == 'b') && !m.exists(k, k == 'c')", true},
		// The loop variable of the outer macro is read in the inner one.
		{"nested.all(xs, xs.exists(x, x == xs.size()))", true},
		{"nested.all(a, nested.all(b, a.size() + b.size() > 2))", false},
		{"deep.all(a, a.all(b, b.all(c, c > 0 && a.size() == 1 && b.size() >= c)))", false},
		{"mm.all(k, mm[k].all(j, mm[k][j] > 0 && j == 'b'))", true},
		// Shadowing.
		{"nested.all(x, x.all(x, x > 0))", true},
		{"nested.exists(x, x.all(x, list.exists(y, y == x)))", true},
		{"list.all(list, list > 0)", true},
		{"nested.all(list, list.all(x, x <= list.size()))", true},
		// Ranges of unknown type are told apart when the expression runs.
		{"mixed.all(v, v.exists(e, e == 'a' || e == 2))", true},
		{"mixed.map(v, v.size())", []any{1, 2}},
		{"uint(list.size()) >= 3u && u % 2u == 0u && uint(1) == 1u", true},
		{"0x10u == 16 && '2u' == \"2u\"", true},
		{"s.startsWith('a') && s.endsWith('c') && s.contains('b') && s.matches('^a.c$')", true},
		{"s.size() == 3 && size(list) == 3 && b.size() == 3", true},
		{"has(msg.a) && !has(msg.b)", true},
		{"'%s and %s, 100%%'.format([s, list.size()])", "abc and 3, 100%"},
		{"string(b) == 'abc' && '%s!'.format([b]) == 'abc!'", true},
		{"int(ts) == 5", true},
	}
	// provet's bytesToString, which string(bytes) becomes.
	bytesToString := expr.Function("bytesToString", func(p ...any) (any, error) { return string(p[0].([]byte)), nil }, new(func([]byte) string))
	for _, tt := range tests {
		t.Run(tt.cel, func(t *testing.T) {
			prog, err := expr.Compile(celUintLiterals(tt.cel), append([]expr.Option{expr.Env(env), bytesToString}, celPatches()...)...)
			if err != nil {
				t.Fatal(err)
			}
			got, err := expr.Run(prog, env)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestCELTranslationErrors(t *testing.T) {
	type item struct{ A int }
	type record struct{ Items []item }
	env := map[string]any{"s": "abc", "b": []byte("abc"), "f": 1.5, "records": []record{}}
	tests := []struct{ cel, err string }{
		// Nested macros are type checked like the outer ones.
		{"records.all(r, r.Items.all(i, i.B > 0))", "has no field B"},
		{"s.all(c, c != '')", "has no method all"},
		{"'%s'.format([f]) == '1.5'", "CEL string() of float64"},
		{"'%d'.format([1]) == '1'", "has no method format"},
	}
	for _, tt := range tests {
		t.Run(tt.cel, func(t *testing.T) {
			_, err := expr.Compile(celUintLiterals(tt.cel), append([]expr.Option{expr.Env(env)}, celPatches()...)...)
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("got error %v, want one containing %q", err, tt.err)
			}
		})
	}
}

func TestCELUintLiterals(t *testing.T) {
	tests := []struct{ in, want string }{
		{"this % 2u == 0u", "this % 2 == 0"},
		{"0xFFu + 1U + 1.5", "0xFF + 1 + 1.5"},
		{`'2u' + "3u" + 4u`, `'2u' + "3u" + 4`},
		{`'it\'s 2u' == x2u`, `'it\'s 2u' == x2u`},
		{`r'\' + 2u`, `r'\' + 2`},
		{`b"2u" + rb'2u' + 2u`, `b"2u" + rb'2u' + 2`},
		{`'''a ' 2u''' + 5u`, `'''a ' 2u''' + 5`},
		{"2up", "2up"},
	}
	for _, tt := range tests {
		if got := celUintLiterals(tt.in); got != tt.want {
			t.Errorf("celUintLiterals(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
