// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/builtin"
	"github.com/expr-lang/expr/checker"
	"github.com/expr-lang/expr/parser/operator"
	"github.com/expr-lang/expr/types"
	provetpbv1 "github.com/novabyte/provet/provetpb/v1"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// allowed is a function that takes the context of the Validate call.
var allowed = expr.Function("allowed", func(...any) (any, error) { return true, nil }, new(func(context.Context, string) bool))

// TestExprPipeline checks that provet compiles expressions as expr.Compile
// does. provet runs Expr's compile steps itself, to analyze the checked
// tree before it is optimized; a new Expr version that changes the steps
// fails here, before rules start compiling differently.
func TestExprPipeline(t *testing.T) {
	c := newExprCompiler([]expr.Option{allowed})
	env := types.Map{
		"this": types.Map{"a": types.Int, "s": types.String, "l": types.Array(types.Int), "e": types.Map{"a": types.Int}},
		"now":  types.TypeOf(time.Time{}),
		ctxVar: contextType,
	}
	for _, src := range []string{
		"this.a + 1 > 2",
		"this.s startsWith 'x' && len(this.l) > 0",
		"all(this.l, # > 0) ? '' : 'negative'",
		"(this.a ?? 0) * 3 == 6",
		"now.Year() > 2000 and this.s in ['a', 'b']",
		"len(filter(map(this.l, # * 2), # > 2)) == 1",
		"let n = this.a; n - 1 < 2 * 3",
		"isEmail(this.s) || unique(this.l)",
		"(this.e?.a ?? 0) > 1",
		"if this.a > 0 { this.s != '' } else { this.a == 0 }",
		"allowed(this.s) && allowed('x')",
		"date('2020-01-02').Year() == 2020",
	} {
		config := c.config(env)
		tree, err := parseCheck(src, config)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		ours, err := program(tree, config)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		theirs, err := expr.Compile(src, append([]expr.Option{expr.Env(env)}, c.opts...)...)
		if err != nil {
			t.Fatalf("%s: expr.Compile: %v", src, err)
		}
		if got, want := ours.Disassemble(), theirs.Disassemble(); got != want {
			t.Errorf("%s: provet's compile steps (config and program in expr.go) no longer match expr.Compile:\ngot:\n%s\nwant:\n%s", src, got, want)
		}
	}
}

// TestExprRecheck checks the path of compile that patches checked trees
// (wrapping operands that can be nil, rewriting unsigned operations,
// counting closure iterations, reading fields as variables) and checks
// them again: the programs must be those expr.Compile builds from the
// patched source, with the variables "this.<field>" named this_<field>.
func TestExprRecheck(t *testing.T) {
	md := pipelineMessage(t)
	c := newExprCompiler([]expr.Option{allowed})
	env := types.Map{
		"this_a": types.Int, "this_o": types.Int, "this_u": types.Uint, "this_l": types.Array(types.Int), "this_s": types.String,
		"now": types.TypeOf(time.Time{}), ctxVar: contextType, tickVar: tickType,
	}
	for _, tt := range []struct{ src, patched string }{
		{"this.a + 1 > 2", "this_a + 1 > 2"},
		{"this.o == 5", "$any(this_o) == 5"},
		{"this.o != nil && this.o > 0", "this_o != nil && this_o > 0"},
		{"all(this.l, # > 0)", "let $t = $tick; all(this_l, {$t(); # > 0})"},
		{"count(this.l, # > this.a) + 1 > 2", "let $t = $tick; count(this_l, {$t(); # > this_a}) + 1 > 2"},
		{"allowed(this.s)", "allowed(this_s)"},
	} {
		set, err := c.messageSet([]exprRule{{rule: &provetpbv1.Rule{Id: "r", Expression: tt.src}}}, md)
		if err != nil {
			t.Fatalf("%s: %v", tt.src, err)
		}
		theirs, err := expr.Compile(tt.patched, append([]expr.Option{expr.Env(env)}, c.opts...)...)
		if err != nil {
			t.Fatalf("%s: expr.Compile: %v", tt.patched, err)
		}
		got, want := set.programs[0].prog.Disassemble(), strings.ReplaceAll(theirs.Disassemble(), "this_", "this.")
		if got != want {
			t.Errorf("%s: provet's patched program no longer matches expr.Compile of %s:\ngot:\n%s\nwant:\n%s", tt.src, tt.patched, got, want)
		}
	}
}

// TestUnsignedOpsTyped checks that the functions unsignedOps calls as
// constants have types Expr calls without allocating, and that it calls
// them so.
func TestUnsignedOpsTyped(t *testing.T) {
	for _, fn := range unsignedOpsTypes {
		if _, ok := checker.TypedFuncIndex(reflect.TypeOf(fn), false); !ok {
			t.Errorf("Expr doesn't call %T without reflection", fn)
		}
	}
	c := newExprCompiler(nil)
	set, err := c.messageSet([]exprRule{{rule: &provetpbv1.Rule{Id: "r",
		Expression: "this.u <= 100 && this.u % 2 == 1 && this.u in [1, 2] && this.l[this.u] > 0 && len(0..this.u) > 0"}}}, pipelineMessage(t))
	if err != nil {
		t.Fatal(err)
	}
	code := set.programs[0].prog.Disassemble()
	if n := strings.Count(code, "OpCallTyped"); n != 5 || strings.Contains(code, "OpCall1") || strings.Contains(code, "OpCall2") {
		t.Errorf("got %d typed calls, want 5 and no others:\n%s", n, code)
	}
	set, err = c.messageSet([]exprRule{{rule: &provetpbv1.Rule{Id: "r",
		Expression: "this.u + this.a > 0 && -(this.o ?? this.u) < 0 && int(this.u) > 0 && bitand(this.u, 1) == 1 && " +
			"sum(this.l) > 0 && sum(this.l, #) > 0 && len(uniq(this.l)) > 0"}}}, pipelineMessage(t))
	if err != nil {
		t.Fatal(err)
	}
	code = set.programs[0].prog.Disassemble()
	// sum with a predicate also ticks.
	if n := strings.Count(code, "OpCallTyped"); n != 10 || strings.Contains(code, "OpCall1") || strings.Contains(code, "OpCall2") || strings.Contains(code, "OpCallN") {
		t.Errorf("got %d typed calls, want 10 and no others:\n%s", n, code)
	}
}

func pipelineMessage(t *testing.T) protoreflect.MessageDescriptor {
	t.Helper()
	fdp := &descriptorpb.FileDescriptorProto{}
	err := prototext.Unmarshal([]byte(`name: "pipeline.proto" package: "pipeline" syntax: "proto3"
message_type {
  name: "M"
  field { name: "a" number: 1 type: TYPE_INT64 }
  field { name: "o" number: 2 type: TYPE_INT64 proto3_optional: true oneof_index: 0 }
  field { name: "u" number: 3 type: TYPE_UINT64 }
  field { name: "l" number: 4 type: TYPE_INT64 label: LABEL_REPEATED }
  field { name: "s" number: 5 type: TYPE_STRING }
  oneof_decl { name: "_o" }
}`), fdp)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	return fd.Messages().ByName("M")
}

// TestBuiltinsClassified checks that the analysis knows every builtin of
// Expr: a new Expr version that adds one fails here, until analyze.go
// classifies it, as it does when a builtin starts or stops taking a
// predicate.
func TestBuiltinsClassified(t *testing.T) {
	for _, fn := range builtin.Builtins {
		info, ok := builtins[fn.Name]
		switch {
		case !ok:
			t.Errorf("builtin %s isn't classified in analyze.go (builtins)", fn.Name)
		case info.predicate != fn.Predicate:
			t.Errorf("analyze.go says builtin %s takes a predicate: %v, Expr says %v", fn.Name, info.predicate, fn.Predicate)
		}
	}
	for name, info := range builtins {
		if _, ok := builtin.Index[name]; !ok {
			t.Errorf("analyze.go classifies %s, which isn't a builtin of Expr", name)
		}
		if info.partial && !info.predicate {
			t.Errorf("analyze.go says %s has partial results, but it takes no predicate", name)
		}
	}
}

// TestOperatorsClassified checks that the analysis knows every operator of
// Expr: a new Expr version that adds one fails here, until analyze.go
// classifies it.
func TestOperatorsClassified(t *testing.T) {
	for _, tt := range []struct {
		kind  string
		expr  map[string]operator.Operator
		known map[string]bool
	}{
		{"binary", operator.Binary, binaryOperators},
		{"unary", operator.Unary, unaryOperators},
	} {
		for op := range tt.expr {
			if _, ok := tt.known[op]; !ok {
				t.Errorf("%s operator %s isn't classified in analyze.go", tt.kind, op)
			}
		}
		for op := range tt.known {
			if _, ok := tt.expr[op]; !ok {
				t.Errorf("analyze.go classifies %s, which isn't a %s operator of Expr", op, tt.kind)
			}
		}
	}
}

// strangeNode is a node type the analysis doesn't know.
type strangeNode struct {
	ast.NilNode
}

// TestAnalyzerFailsClosed checks that builtins, operators and node types the
// analysis doesn't know, as a newer Expr can add, are rejected.
func TestAnalyzerFailsClosed(t *testing.T) {
	a := &analyzer{this: scalarShape, use: &exprUse{}}
	if err := a.visit(&ast.BuiltinNode{Name: "newBuiltin", Arguments: []ast.Node{&ast.IntegerNode{Value: 1}}}, nil, useValue); err == nil {
		t.Error("an unknown builtin is used as a value")
	}
	pred := &ast.PredicateNode{Node: &ast.BoolNode{Value: true}}
	if err := a.visit(&ast.BuiltinNode{Name: "newBuiltin", Arguments: []ast.Node{&ast.ArrayNode{}, pred}}, nil, useNilOK); err == nil {
		t.Error("an unknown builtin takes a predicate")
	}
	if err := a.visit(&strangeNode{}, nil, useNilOK); err == nil || !strings.Contains(err.Error(), "unsupported expression") {
		t.Errorf("an unknown node type: got %v", err)
	}
	one := &ast.IntegerNode{Value: 1}
	for _, n := range []ast.Node{
		&ast.BinaryNode{Operator: "<=>", Left: one, Right: one},
		&ast.UnaryNode{Operator: "~", Node: one},
		&ast.BinaryNode{Operator: "|", Left: one, Right: one},
	} {
		if err := a.visit(n, nil, useNilOK); err == nil || !strings.Contains(err.Error(), "isn't supported in rules") {
			t.Errorf("an unknown operator: got %v", err)
		}
		if _, nilable := a.value(n, nil); !nilable {
			t.Errorf("%s: an unknown operator gives values that can't be nil", n)
		}
	}
}

// TestUnsignedOpsLeavesIntsAlone checks that operations on ints, floats
// and strings run as Expr compiles them.
func TestUnsignedOpsLeavesIntsAlone(t *testing.T) {
	c := newExprCompiler(nil)
	env := types.Map{
		"this": types.Map{
			"a": types.Int, "f": types.TypeOf(0.0), "s": types.String, "l": types.Array(types.Int), "d": types.TypeOf(time.Duration(0)),
			"fl": types.Array(types.TypeOf(0.0)),
		},
		"now": types.TypeOf(time.Time{}),
	}
	for _, src := range []string{
		"this.a < 1 && this.a <= 2 && this.a > 3 && this.a >= 4 && this.a == 5 && this.a != 6 && this.a % 7 == 0",
		"this.f < 1.5 && this.f == 2 && this.a < this.f && this.s < 'x' && this.s == 'y'",
		"this.a in [1, 2] && this.a in this.l && this.s in ['a'] && len(1..this.a) > 0 && this.l[this.a] > 0",
		"type(max(this.l)) == 'int' && len(sort(this.l)) > 0 && this.d < duration('1s') && now < now",
		"this.a + 1 > 0 && this.a - this.a * 2 < 5 && -this.a < 0 && +this.a > 0",
		"this.f + 1.5 > 0 && this.f - this.a * 2.5 < 5 && this.a * this.f > 0 && -this.f < 0",
		"this.s + 'x' != '' && this.d + duration('1s') > this.d && now - now < this.d && this.d * 2 > this.d && now + this.d > now",
		"int(this.f) > 0 && int(this.a) > 0 && int(this.s) > 0 && abs(this.a) > 0 && abs(this.f) > 0",
		"bitand(this.a, 1) == 1 && bitor(this.a, 2) > 0 && bitshl(this.a, 1) > 0 && bitnot(this.a) < 0",
		"sum(this.fl) > 0 && sum(this.fl, # * 2) > 0 && sum([1.5, this.f]) > 0 && sum(map(this.fl, # + 1)) > 0",
		"reduce(this.fl, #acc + #, 0.5) > 0.5 && reduce(['a'], #acc + #, '') != '' && sortBy(this.l, #)[0] > 0",
		"this.f + (this.f > 0 ? this.a : this.f) > 0.5 && this.f * (this.a > 0 ? this.a : this.f) < 0.5",
	} {
		config := c.config(env)
		tree, err := parseCheck(src, config)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		u := &unsignedOps{cache: &config.NtCache}
		ast.Walk(&tree.Node, u)
		if u.changed {
			t.Errorf("%s: rewritten as %s", src, tree.Node)
		}
	}
}

// TestUnsignedOpsKeepTypes checks that the nodes unsignedOps rewrites keep
// the types the checker gave them, except those whose values can have
// another type: sums that can be unsigned, max and min of numbers of
// different types, and reduce with an initial value of another type.
func TestUnsignedOpsKeepTypes(t *testing.T) {
	c := newExprCompiler(nil)
	env := types.Map{
		"this": types.Map{
			"a": types.Int, "u": types.Uint, "o": types.Int, "l": types.Array(types.Int), "ul": types.Array(types.Uint),
			"f": types.TypeOf(0.0),
		},
	}
	anyType := reflect.TypeFor[any]()
	for src, want := range map[string]reflect.Type{
		"this.u + this.a":         intType,
		"this.a - this.u":         intType,
		"this.u * this.a":         intType,
		"(this.o ?? this.u) + 1":  anyType,
		"-(this.o ?? this.u)":     anyType,
		"int(this.u)":             intType,
		"int(this.o ?? this.u)":   intType,
		"bitand(this.u, 1)":       intType,
		"bitshr(1, this.u)":       intType,
		"bitnot(this.u)":          intType,
		"uniq(this.ul)":           reflect.TypeFor[[]any](),
		"sum(this.l)":             intType,
		"sum(this.l, # * 2)":      intType,
		"sum(map(this.l, # * 2))": intType,
		"sum(1..this.a)":          intType,
		"sum([this.a, this.a])":   intType,
		"sum([this.u, this.u])":   reflect.TypeFor[uint](),
		"sum([this.a, this.u])":   anyType,
		"sum(this.ul)":            anyType,
		"sum(this.l, this.u)":     anyType,
		"sum(this.ul) + this.u":   anyType,
		"max(this.a, this.f)":     anyType,
		"min(this.u, this.a)":     anyType,
		"reduce(this.ul, #, 0)":   anyType,
	} {
		config := c.config(env)
		tree, err := parseCheck(src, config)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		before := tree.Node.Type()
		u := &unsignedOps{cache: &config.NtCache}
		ast.Walk(&tree.Node, u)
		if !u.changed {
			t.Errorf("%s: not rewritten", src)
		}
		if got := tree.Node.Type(); got != want || got != before && want != anyType {
			t.Errorf("%s: rewritten as %s of type %v, was %v, want %v", src, tree.Node, got, before, want)
		}
		if _, err := checker.Check(tree, config); err != nil {
			t.Errorf("%s: checking %s again: %v", src, tree.Node, err)
		}
		if _, err := program(tree, config); err != nil {
			t.Errorf("%s: %v", src, err)
		}
	}
}

// TestFieldRulesConvertPartially checks that field rules on lists and maps
// of messages convert only what they read of the items and values, unless
// they use `this` whole.
func TestFieldRulesConvertPartially(t *testing.T) {
	fdp := &descriptorpb.FileDescriptorProto{}
	err := prototext.Unmarshal([]byte(`name: "items.proto" package: "items" syntax: "proto3"
message_type { name: "Leaf" field { name: "a" number: 1 type: TYPE_STRING } field { name: "b" number: 2 type: TYPE_INT64 } }
message_type {
  name: "M"
  field { name: "leaves" number: 1 type: TYPE_MESSAGE type_name: ".items.Leaf" label: LABEL_REPEATED }
  field { name: "named" number: 2 type: TYPE_MESSAGE type_name: ".items.M.NamedEntry" label: LABEL_REPEATED }
  nested_type { name: "NamedEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".items.Leaf" } }
}`), fdp)
	if err != nil {
		t.Fatal(err)
	}
	file, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	md := file.Messages().ByName("M")
	msg := dynamicpb.NewMessage(md)
	if err := prototext.Unmarshal([]byte(`leaves { a: "x" b: 1 } named { key: "k" value { a: "x" b: 1 } }`), msg); err != nil {
		t.Fatal(err)
	}
	leaf := map[string]any{"a": "x", "b": 1}
	c := newExprCompiler(nil)
	for _, tt := range []struct {
		field, src string
		want       any
	}{
		{"leaves", "all(this, #.b >= 0)", []any{map[string]any{"b": 1}}},
		{"leaves", "len(this) <= 1000", []any{nil}},
		{"leaves", "len(this) == 0 || this[0].a != ''", []any{map[string]any{"a": "x"}}},
		{"leaves", "all(this, #.b >= 0) && this != nil", []any{leaf}},
		{"leaves", "all(this, # != nil)", []any{leaf}},
		{"named", "all(values(this), #.b >= 0)", map[string]any{"k": map[string]any{"b": 1}}},
		{"named", "len(this) <= 1000 && 'k' in this && all(keys(this), # != '')", map[string]any{"k": nil}},
		{"named", "this['k']?.a == 'x' || all(keys(this), this[#].b > 0)", map[string]any{"k": map[string]any{"a": "x", "b": 1}}},
		{"named", "this['k'] != nil", map[string]any{"k": leaf}},
		{"named", "len(values(this)) > 0", map[string]any{"k": leaf}},
	} {
		fd := md.Fields().ByName(protoreflect.Name(tt.field))
		set, err := c.fieldSet([]exprRule{{rule: &provetpbv1.Rule{Id: "r", Expression: tt.src}}}, fd, false, nil)
		if err != nil {
			t.Fatalf("%s: %v", tt.src, err)
		}
		if got := set.conv(msg.Get(fd)); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s converts %v, want %v", tt.src, got, tt.want)
		}
	}
}

// TestCustomRulesNeed64Bits checks that custom rules don't compile where
// int is narrower than 64 bits, as 64-bit integer fields would wrap.
func TestCustomRulesNeed64Bits(t *testing.T) {
	defer func(bits int) { intBits = bits }(intBits)
	intBits = 32
	_, err := newExprCompiler(nil).messageSet([]exprRule{{rule: &provetpbv1.Rule{Id: "r", Expression: "this.a > 0"}}}, pipelineMessage(t))
	cerr, ok := errors.AsType[*CompilationError](err)
	if !ok || cerr.RuleID != "r" || !strings.Contains(cerr.Err.Error(), "custom rules need a 64-bit platform: int is 32 bits wide here") {
		t.Errorf("got %v, want a CompilationError about the platform", err)
	}
}
