// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/protovalidate-testing/protocolbuffers/go/buf/validate/conformance/harness"
	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"buf.build/go/protovalidate"
	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/types"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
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
		"i":      5,
		"big":    math.MaxInt - 1,
		"ubig":   uint(math.MaxUint),
		"dyn":    []any{7, 2.0},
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
		// has() of map keys; celDefaults rewrites has() of fields.
		{"has(msg.a) && !has(msg.b)", true},
		// / divides integers as CEL does, truncating and without going
		// through floats.
		{"i / 2", 2},
		{"-i / 2", -2},
		{"big / 1 == big && big / 3 == 3074457345618258602", true},
		{"u / 3u", uint(1)},
		{"ubig / 2u == 9223372036854775807u && ubig / uint(list.size()) == 6148914691236517205u", true},
		{"dyn[0] / 2", 3},
		{"f / 2.0", 0.75},
		{"'%s'.format([i / 2])", "2"},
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
	env := map[string]any{"s": "abc", "b": []byte("abc"), "f": 1.5, "i": 1, "u": uint(1), "records": []record{}}
	tests := []struct{ cel, err string }{
		// Nested macros are type checked like the outer ones.
		{"records.all(r, r.Items.all(i, i.B > 0))", "has no field B"},
		{"s.all(c, c != '')", "has no method all"},
		{"'%s'.format([f]) == '1.5'", "CEL string() of float64"},
		{"'%d'.format([1]) == '1'", "has no method format"},
		{"i / u == 1", "CEL division of an int and a uint"},
		{"has(s)", "CEL has() of something other than a field"},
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

// TestCELHasByType covers the has() calls celDefaults leaves to celTyped,
// which only the types tell: messages are strict maps.
func TestCELHasByType(t *testing.T) {
	env := types.Map{"msg": types.Map{"sub": types.Map{"a": types.Int}, "n": types.Int, "m": types.TypeOf(map[string]any{})}}
	for _, tt := range []struct {
		msg  map[string]any
		want bool
	}{
		{map[string]any{"m": map[string]any{}}, false},
		{map[string]any{"sub": map[string]any{"a": 0}, "m": map[string]any{"k": 1}}, true},
	} {
		prog, err := expr.Compile("has(msg.sub) && has(msg.m.k)", append([]expr.Option{expr.Env(env)}, celPatches()...)...)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := expr.Run(prog, map[string]any{"msg": tt.msg}); err != nil || got != tt.want {
			t.Errorf("with msg %v: got %v, %v, want %v", tt.msg, got, err, tt.want)
		}
	}
	_, err := expr.Compile("has(msg.n)", append([]expr.Option{expr.Env(env)}, celPatches()...)...)
	if want := "CEL has() of msg.n, whose presence its type doesn't tell"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("got error %v, want one containing %q", err, want)
	}
}

func TestCELRuntimeErrors(t *testing.T) {
	env := map[string]any{"i": 5, "min": math.MinInt, "u": uint(5), "zero": 0, "dyn": []any{5, 2.0}}
	tests := []struct{ cel, err string }{
		{"i / zero", "division by zero"},
		{"u / 0u", "division by zero"},
		{"dyn[0] / zero", "division by zero"},
		{"min / -1", "integer overflow"},
		{"dyn[0] / dyn[1]", "no such overload"},
	}
	for _, tt := range tests {
		t.Run(tt.cel, func(t *testing.T) {
			prog, err := expr.Compile(celUintLiterals(tt.cel), append([]expr.Option{expr.Env(env)}, celPatches()...)...)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := expr.Run(prog, env); err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("got error %v, want one containing %q", err, tt.err)
			}
		})
	}
}

// celTestFiles are the files of the messages celDefaults is tested on, with
// fields of every kind, with presence and without.
var celTestFiles = []string{`
name: "cel/v1/p3.proto" package: "cel.v1" syntax: "proto3"
dependency: "google/protobuf/wrappers.proto"
message_type {
  name: "P3"
  field { name: "i" number: 1 type: TYPE_INT64 }
  field { name: "u" number: 2 type: TYPE_UINT64 }
  field { name: "d" number: 3 type: TYPE_DOUBLE }
  field { name: "s" number: 4 type: TYPE_STRING }
  field { name: "b" number: 5 type: TYPE_BYTES }
  field { name: "flag" number: 6 type: TYPE_BOOL }
  field { name: "e" number: 7 type: TYPE_ENUM type_name: ".cel.v1.E" }
  field { name: "r" number: 8 type: TYPE_INT32 label: LABEL_REPEATED }
  field { name: "m" number: 9 type: TYPE_MESSAGE type_name: ".cel.v1.P3.MEntry" label: LABEL_REPEATED }
  field { name: "sub" number: 10 type: TYPE_MESSAGE type_name: ".cel.v1.Sub" }
  field { name: "subs" number: 11 type: TYPE_MESSAGE type_name: ".cel.v1.Sub" label: LABEL_REPEATED }
  field { name: "w" number: 12 type: TYPE_MESSAGE type_name: ".google.protobuf.Int32Value" }
  field { name: "one" number: 13 type: TYPE_INT32 oneof_index: 0 }
  field { name: "oi" number: 14 type: TYPE_INT32 oneof_index: 1 proto3_optional: true }
  oneof_decl { name: "kind" }
  oneof_decl { name: "_oi" }
  nested_type { name: "MEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_INT32 } }
}
message_type {
  name: "Sub"
  field { name: "a" number: 1 type: TYPE_INT32 }
  field { name: "oa" number: 2 type: TYPE_INT32 oneof_index: 0 proto3_optional: true }
  field { name: "r" number: 3 type: TYPE_INT32 label: LABEL_REPEATED }
  field { name: "sub" number: 4 type: TYPE_MESSAGE type_name: ".cel.v1.Sub" }
  oneof_decl { name: "_oa" }
}
enum_type { name: "E" value { name: "E_UNSPECIFIED" number: 0 } value { name: "E_ONE" number: 1 } }
`, `
name: "cel/v1/p2.proto" package: "cel.v1" syntax: "proto2"
message_type {
  name: "P2"
  field { name: "c" number: 1 type: TYPE_INT32 label: LABEL_OPTIONAL default_value: "7" }
  field { name: "u" number: 2 type: TYPE_UINT32 label: LABEL_OPTIONAL default_value: "3" }
  field { name: "f" number: 3 type: TYPE_FLOAT label: LABEL_OPTIONAL default_value: "1.5" }
  field { name: "s" number: 4 type: TYPE_STRING label: LABEL_OPTIONAL default_value: "x\"y" }
  field { name: "b" number: 5 type: TYPE_BYTES label: LABEL_OPTIONAL default_value: "\\001z" }
  field { name: "flag" number: 6 type: TYPE_BOOL label: LABEL_OPTIONAL default_value: "true" }
  field { name: "e" number: 7 type: TYPE_ENUM label: LABEL_OPTIONAL type_name: ".cel.v1.E2" default_value: "E2_TWO" }
  field { name: "sub" number: 8 type: TYPE_MESSAGE label: LABEL_OPTIONAL type_name: ".cel.v1.P2" }
}
enum_type { name: "E2" value { name: "E2_ONE" number: 1 } value { name: "E2_TWO" number: 2 } }
`}

// celTestSet returns the descriptor set of celTestFiles and their imports,
// with a message rule whose expression is rule on the message named name,
// if any.
func celTestSet(t *testing.T, name, rule string) (*descriptorpb.FileDescriptorSet, *protoregistry.Files) {
	t.Helper()
	set := &descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{
		protodesc.ToFileDescriptorProto(wrapperspb.File_google_protobuf_wrappers_proto),
	}}
	for _, text := range celTestFiles {
		file := &descriptorpb.FileDescriptorProto{}
		if err := prototext.Unmarshal([]byte(text), file); err != nil {
			t.Fatal(err)
		}
		for _, msg := range file.GetMessageType() {
			if file.GetPackage()+"."+msg.GetName() == name {
				msg.Options = &descriptorpb.MessageOptions{}
				proto.SetExtension(msg.Options, validate.E_Message, &validate.MessageRules{
					Cel: []*validate.Rule{{Id: proto.String("rule"), Expression: proto.String(rule)}},
				})
			}
		}
		set.File = append(set.File, file)
	}
	files, err := protodesc.NewFiles(set)
	if err != nil {
		t.Fatal(err)
	}
	return set, files
}

func TestCELDefaults(t *testing.T) {
	tests := []struct{ msg, cel, want string }{
		{"P3", "this.i / 2 == this.r.size()", "this.i / 2 == this.r.size()"},
		{"P3", "this.oi == 0", "(this.oi ?? 0) == 0"},
		{"P3", "this.sub.a == this.sub.oa", "(this.sub?.a ?? 0) == (this.sub?.oa ?? 0)"},
		{"P3", "this.sub.sub . sub.a", "(this.sub?.sub?.sub?.a ?? 0)"},
		{"P3", "this.sub.r.size() + this.sub.r[0]", "(this.sub?.r ?? []).size() + (this.sub?.r ?? [])[0]"},
		{"P3", "'%s'.format([this.oi])", "'%s'.format([(this.oi ?? 0)])"},
		// Wrappers read as null in CEL too.
		{"P3", "this.w > 0", "this.w > 0"},
		{"P3", "has(this.i)", "celHasValue(this.i)"},
		{"P3", "has(this.r) && has( this.m )", "celHasValue(this.r) && celHasValue(this.m)"},
		{"P3", "has(this.oi) || has(this.one) || has(this.sub) || has(this.w)", "(this.oi != nil) || (this.one != nil) || (this.sub != nil) || (this.w != nil)"},
		{"P3", "has(this.sub.a) || has(this.sub.oa)", "celHasValue(this.sub?.a ?? 0) || (this.sub?.oa != nil)"},
		{"P3", "has(this.sub.r)", "celHasValue(this.sub?.r ?? [])"},
		{"P3", "has(this.m.k) && has(this.sub.sub)", `("k" in this.m) && (this.sub?.sub != nil)`},
		{"P3", "this.subs.all(s, s.oa > 0 && has(s.sub))", "this.subs.all(s, (s.oa ?? 0) > 0 && (s.sub != nil))"},
		{"P3", "this.m.all(k, k != '') && this.subs.all(this, this.a > 0)", "this.m.all(k, k != '') && this.subs.all(this, this.a > 0)"},
		{"P3", "this.subs.all(this, this.oa > 0)", "this.subs.all(this, (this.oa ?? 0) > 0)"},
		{"P2", "this.c + this.u + this.f + this.e", "(this.c ?? 7) + (this.u ?? 3) + (this.f ?? 1.5) + (this.e ?? 2)"},
		{"P2", "this.flag && this.s + string(this.b) != ''", `(this.flag ?? true) && (this.s ?? "x\"y") + string((this.b ?? b"\x01z")) != ''`},
		{"P2", "this.sub.sub.c", "(this.sub?.sub?.c ?? 7)"},
		// Left alone: unknown variables and fields, calls, and what doesn't parse.
		{"P3", "that.oi + this.nope + dyn(this).oi + has(this.nope) + has(dyn(this).oi)", "that.oi + this.nope + dyn(this).oi + has(this.nope) + has(dyn(this).oi)"},
		{"P3", "this.oi +", "this.oi +"},
	}
	for _, tt := range tests {
		t.Run(tt.cel, func(t *testing.T) {
			_, files := celTestSet(t, "", "")
			md, err := files.FindDescriptorByName(protoreflect.FullName("cel.v1." + tt.msg))
			if err != nil {
				t.Fatal(err)
			}
			if got := celDefaults(tt.cel, celRoots{"this": celMessage(md.(protoreflect.MessageDescriptor))}); got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

// TestCELAgainstProtovalidate runs CEL rules through the conformance
// runner, which translates them for provet, and through protovalidate, and
// checks that both give the result CEL gives.
func TestCELAgainstProtovalidate(t *testing.T) {
	const (
		valid   = "no error"
		invalid = "a validation error"
		runtime = "a runtime error"
	)
	tests := []struct{ msg, input, rule, want string }{
		// has() of fields without presence: set when not the default.
		{"P3", "", "has(this.i)", invalid},
		{"P3", "i: 1", "has(this.i)", valid},
		{"P3", "d: -0.0", "has(this.d)", valid},
		{"P3", "", "has(this.r)", invalid},
		{"P3", "r: 0", "has(this.r)", valid},
		{"P3", "", "has(this.m)", invalid},
		{"P3", `m { key: "a" }`, "has(this.m)", valid},
		{"P3", "", "has(this.s) || has(this.b) || has(this.flag) || has(this.u) || has(this.e)", invalid},
		{"P3", "e: E_ONE", "has(this.s) || has(this.b) || has(this.flag) || has(this.u) || has(this.e)", valid},
		// has() of fields with presence: set even to the default.
		{"P3", "", "has(this.sub)", invalid},
		{"P3", "sub {}", "has(this.sub)", valid},
		{"P3", "", "has(this.oi)", invalid},
		{"P3", "oi: 0", "has(this.oi)", valid},
		{"P3", "", "has(this.one)", invalid},
		{"P3", "one: 0", "has(this.one)", valid},
		{"P3", "", "has(this.w)", invalid},
		{"P3", "w {}", "has(this.w)", valid},
		{"P2", "", "has(this.c)", invalid},
		{"P2", "c: 7", "has(this.c)", valid},
		// has() through unset messages, and of map keys.
		{"P3", "", "has(this.sub.a) || has(this.sub.oa) || has(this.sub.r) || has(this.sub.sub)", invalid},
		{"P3", "sub { oa: 0 }", "has(this.sub.oa) && !has(this.sub.a)", valid},
		{"P3", `m { key: "a" }`, "has(this.m.a) && !has(this.m.b)", valid},
		// Unset fields with presence read as their defaults, as do the
		// fields of unset messages.
		{"P3", "", "this.oi == 0 && this.sub.a == 0 && this.sub.oa == 0 && this.sub.sub.sub.a == 0 && this.sub.r.size() == 0", valid},
		{"P3", "subs {} subs { oa: 2 }", "this.subs.all(s, has(s.oa) ? s.oa == 2 : s.oa == 0)", valid},
		{"P2", "", "this.c == 7 && this.u == 3u && this.f == 1.5 && this.s == 'x\"y' && this.b.size() == 2 && this.flag && this.e == 2 && this.sub.c == 7", valid},
		// The rule applies to sub too, whose sub is unset.
		{"P2", "c: 1 sub { c: 2 }", "this.c + this.sub.c in [3, 9]", valid},
		// / divides integers truncating, without going through floats.
		{"P3", "i: 5", "this.i / 2 == 2", valid},
		{"P3", "i: -5", "this.i / 2 == -2", valid},
		{"P3", "i: 9007199254740993", "this.i / 1 == 9007199254740993", valid},
		{"P3", "u: 18446744073709551615", "this.u / 2u == 9223372036854775807u", valid},
		{"P3", "d: 5", "this.d / 2.0 == 2.5", valid},
		{"P2", "", "this.c / 2 == 3 && this.u / 2u == 1u", valid},
		{"P3", "i: 5", "this.i / 0 == 0", runtime},
		{"P3", "u: 5", "this.u / 0u == 0u", runtime},
		{"P3", "i: -9223372036854775808", "this.i / -1 == 0", runtime},
	}
	for _, tt := range tests {
		t.Run(tt.msg+"/"+tt.input+"/"+tt.rule, func(t *testing.T) {
			set, files := celTestSet(t, "cel.v1."+tt.msg, tt.rule)
			md, err := files.FindDescriptorByName(protoreflect.FullName("cel.v1." + tt.msg))
			if err != nil {
				t.Fatal(err)
			}
			msg := dynamicpb.NewMessage(md.(protoreflect.MessageDescriptor))
			if err := prototext.Unmarshal([]byte(tt.input), msg); err != nil {
				t.Fatal(err)
			}
			v, err := protovalidate.New()
			if err != nil {
				t.Fatal(err)
			}
			theirs := v.Validate(msg)
			if got := category(theirs); got != tt.want {
				t.Errorf("protovalidate returned %s, want %s: %v", got, tt.want, theirs)
			}
			tc, err := anypb.New(msg)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := run(&harness.TestConformanceRequest{Fdset: set, Cases: map[string]*anypb.Any{"case": tc}})
			if err != nil {
				t.Fatal(err)
			}
			result := resp.GetResults()["case"]
			var got string
			switch {
			case result.GetSuccess():
				got = valid
			case result.GetValidationError() != nil:
				got = invalid
			case result.GetRuntimeError() != "":
				got = runtime
			default:
				got = prototext.Format(result)
			}
			if got != tt.want {
				t.Errorf("provet returned %s, want %s", got, tt.want)
			}
		})
	}
}
