// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/conf"
	"github.com/expr-lang/expr/parser"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// celPatches translates the CEL syntax the suite uses into Expr when provet
// compiles an expression. celCalls rewrites what needs no types; celTyped
// then rewrites what depends on the types Expr's checker infers, which it
// keeps state for between its passes, so each compilation gets its own.
// What depends on the descriptors, which Expr's types don't tell, such as
// field presence, celDefaults rewrites in the source before.
//
// The functions are the harness's, for the patches to call. has only
// declares CEL's has() to Expr, so that the checker types its argument for
// celTyped, which replaces every call.
func celPatches() []expr.Option {
	return []expr.Option{
		expr.Function("has", func(...any) (any, error) { return nil, errors.New("has() was not translated") }, new(func(any) bool)),
		expr.Function("celHasValue", celHasValue, new(func(any) bool)),
		expr.Function("celDivideInt", celDivide, new(func(int, int) int)),
		expr.Function("celDivideUint", celDivide, new(func(uint, uint) uint)),
		expr.Function("celDivide", celDivide, new(func(any, any) any)),
		expr.Patch(celCalls{}),
		func(c *conf.Config) { c.Visitors = append(c.Visitors, &celTyped{}) },
	}
}

// celHasValue is CEL's has() of a field without presence: whether its value
// is not the default one. -0.0 counts as set, as it does in protobuf.
func celHasValue(p ...any) (any, error) {
	v := reflect.ValueOf(p[0])
	switch v.Kind() {
	case reflect.Invalid:
		return false, nil
	case reflect.Slice, reflect.Map, reflect.String:
		return v.Len() > 0, nil
	case reflect.Float32, reflect.Float64:
		return math.Float64bits(v.Float()) != 0, nil
	}
	return !v.IsZero(), nil
}

// celDivide divides as CEL does: integers truncated, failing on a zero
// divisor and on overflow, doubles as IEEE 754 does. An int that isn't
// negative divides with a uint, as it can be a uint literal that
// celUintLiterals stripped, or a len() that celCalls took out of uint().
func celDivide(p ...any) (any, error) {
	a, b := p[0], p[1]
	if i, ok := a.(int); ok && i >= 0 && isUint(b) {
		a = uint(i)
	}
	if i, ok := b.(int); ok && i >= 0 && isUint(a) {
		b = uint(i)
	}
	switch a := a.(type) {
	case int:
		b, ok := b.(int)
		switch {
		case !ok:
		case b == 0:
			return nil, errors.New("division by zero")
		case a == math.MinInt && b == -1:
			return nil, errors.New("integer overflow")
		default:
			return a / b, nil
		}
	case uint:
		b, ok := b.(uint)
		switch {
		case !ok:
		case b == 0:
			return nil, errors.New("division by zero")
		default:
			return a / b, nil
		}
	case float64:
		if b, ok := b.(float64); ok {
			return a / b, nil
		}
	}
	return nil, fmt.Errorf("no such overload: %T / %T", p[0], p[1])
}

func isUint(v any) bool {
	_, ok := v.(uint)
	return ok
}

// celFunctions are the Protovalidate CEL functions provet offers to Expr as
// plain functions.
var celFunctions = map[string]bool{
	"isEmail": true, "isHostname": true, "isIp": true, "isIpPrefix": true, "isUri": true,
	"isUriRef": true, "isHostAndPort": true, "isNan": true, "isInf": true, "unique": true,
}

// celOperators are the CEL string methods that are operators in Expr.
var celOperators = map[string]bool{"startsWith": true, "endsWith": true, "contains": true, "matches": true}

// celCalls rewrites CEL calls that have a direct Expr counterpart:
//
//	x.isEmail(a)            isEmail(x, a)
//	x.startsWith(y)         x startsWith y (also endsWith, contains, matches)
//	x.size(), size(x)       len(x)
//	uint(2), uint(len(x))   2, len(x)
//	'a %s'.format([x])      'a ' + string(x)
//
// uint is only dropped around values that can't be negative, where Expr's
// mixed int and uint arithmetic and comparisons give CEL's results. The %s
// of format formats like CEL's string(x), which celTyped checks.
type celCalls struct{}

func (celCalls) Visit(node *ast.Node) {
	call, ok := (*node).(*ast.CallNode)
	if !ok {
		return
	}
	switch callee := call.Callee.(type) {
	case *ast.IdentifierNode:
		if len(call.Arguments) != 1 {
			return
		}
		arg := call.Arguments[0]
		switch callee.Value {
		case "size":
			ast.Patch(node, &ast.BuiltinNode{Name: "len", Arguments: []ast.Node{arg}})
		case "uint":
			if celNonNegative(arg) {
				ast.Patch(node, arg)
			}
		}
	case *ast.MemberNode:
		name, ok := callee.Property.(*ast.StringNode)
		if !ok || !callee.Method {
			return
		}
		switch {
		case celFunctions[name.Value]:
			ast.Patch(node, &ast.CallNode{
				Callee:    &ast.IdentifierNode{Value: name.Value},
				Arguments: append([]ast.Node{callee.Node}, call.Arguments...),
			})
		case celOperators[name.Value] && len(call.Arguments) == 1:
			ast.Patch(node, &ast.BinaryNode{Operator: name.Value, Left: callee.Node, Right: call.Arguments[0]})
		case name.Value == "size" && len(call.Arguments) == 0:
			ast.Patch(node, &ast.BuiltinNode{Name: "len", Arguments: []ast.Node{callee.Node}})
		case name.Value == "format" && len(call.Arguments) == 1:
			format, ok := callee.Node.(*ast.StringNode)
			list, isList := call.Arguments[0].(*ast.ArrayNode)
			if !ok || !isList {
				return
			}
			if out, ok := celFormat(format.Value, list.Nodes); ok {
				ast.Patch(node, out)
			}
		}
	}
}

// celNonNegative reports whether n is an integer that can't be negative.
func celNonNegative(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.IntegerNode:
		return n.Value >= 0
	case *ast.BuiltinNode:
		return n.Name == "len"
	}
	return false
}

// celFormat concatenates the parts of a CEL format string with its
// arguments. It supports the %s verb and %%; it reports false for other
// verbs or a wrong number of arguments.
func celFormat(format string, args []ast.Node) (ast.Node, bool) {
	var parts []ast.Node
	var text strings.Builder
	next := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			text.WriteByte(format[i])
			continue
		}
		if i++; i == len(format) {
			return nil, false
		}
		switch format[i] {
		case '%':
			text.WriteByte('%')
		case 's':
			if next == len(args) {
				return nil, false
			}
			if text.Len() > 0 {
				parts = append(parts, &ast.StringNode{Value: text.String()})
				text.Reset()
			}
			parts = append(parts, &ast.BuiltinNode{Name: "string", Arguments: []ast.Node{args[next]}})
			next++
		default:
			return nil, false
		}
	}
	if next != len(args) {
		return nil, false
	}
	if text.Len() > 0 || len(parts) == 0 {
		parts = append(parts, &ast.StringNode{Value: text.String()})
	}
	out := parts[0]
	for _, part := range parts[1:] {
		out = &ast.BinaryNode{Operator: "+", Left: out, Right: part}
	}
	return out, true
}

// celTyped rewrites what depends on the type of a value:
//
//	l.all(x, x > 0)        all(l, # > 0)
//	m.exists(k, m[k] > 0)  any(keys(m), m[#] > 0)
//	l.exists_one(x, p)     one(l, p)
//	l.filter(x, p)         filter(l, p)
//	l.map(x, t)            map(l, t)
//	l.map(x, p, t)         map(filter(l, p), t)
//	int(timestamp)         timestamp.Unix()
//	string(bytes)          bytesToString(bytes)
//	string(x)              string(x), or a compilation error
//	i / j, u / 2           celDivideInt(i, j), celDivideUint(u, 2)
//	x / y                  celDivide(x, y), when x or y has no static type
//	u ?? 0                 u ?? uint(0)
//	has(m.k)               'k' in m, for maps
//	has(x.f)               x.f != nil, for messages, or a compilation error
//
// CEL macros iterate the elements of lists and the keys of maps, which is
// why maps are wrapped in keys(). The loop variable becomes # unless a
// nested predicate reads it, as # is that predicate's element; then it is
// bound with let to a name of its own. When the range has no static type,
// as when it is read from an any, the choice between keys and elements is
// made when the expression runs. Macros over values CEL can't iterate are
// left alone, so they fail to compile as in CEL.
//
// string(x), which also stands for the %s of format, is kept where Expr's
// string() formats x as CEL does and fails to compile elsewhere, rather
// than give a different text.
//
// Expr's / divides integers as floats, so it becomes a call that divides
// them as CEL does. The 2 in u / 2 is CEL's 2u, which celUintLiterals
// stripped. ?? defaults, which celDefaults inserts, give an unsigned
// value an unsigned default, so the result keeps its type.
//
// celDefaults rewrites has() where the descriptors tell the field; what is
// left is rewritten here if its type alone tells CEL's result: a key of a
// map, or a message field, which always has presence. Other fields, whose
// presence the types don't tell, fail to compile.
//
// Expr type checks the tree before each pass, but not the arguments of a
// call it can't resolve, such as a CEL macro: the loop variables and
// nested macros of a macro only get types once it is rewritten. celTyped
// is repeatable, so Expr runs it until a pass changes nothing, and it
// defers what has no type yet. ast.Walk visits children first, but a
// nested macro is only rewritten after its parent, so the parent treats
// the nested macro's arguments as a predicate's.
type celTyped struct {
	changed, deferred bool
	// final is set when a pass changed nothing but deferred rewrites:
	// the values they wait for have no type, so the next pass treats them
	// as unknown.
	final bool
	// names numbers the variables it declares.
	names int
}

func (v *celTyped) Reset() { v.changed, v.deferred = false, false }

func (v *celTyped) ShouldRepeat() bool {
	switch {
	case v.changed:
		v.final = false
		return true
	case v.deferred && !v.final:
		v.final = true
		return true
	}
	return false
}

func (v *celTyped) Visit(node *ast.Node) {
	switch n := (*node).(type) {
	case *ast.CallNode:
		if m, ok := celMacroOf(n); ok {
			v.macro(node, m)
		} else if id, ok := n.Callee.(*ast.IdentifierNode); ok && id.Value == "has" && len(n.Arguments) == 1 {
			v.has(node, n.Arguments[0])
		}
	case *ast.BuiltinNode:
		v.conversion(node, n)
	case *ast.BinaryNode:
		switch n.Operator {
		case "/":
			v.divide(node, n)
		case "??":
			v.unsignedDefault(n)
		}
	}
}

// typed reports whether the checker gave n a type, deferring the rewrite
// that needs it otherwise. In a final pass everything counts as typed.
func (v *celTyped) typed(n ast.Node) bool {
	if nt := n.Nature(); nt.Type != nil || nt.Nil || v.final {
		return true
	}
	v.deferred = true
	return false
}

// fresh returns a variable name CEL identifiers, which can't contain '$',
// don't use.
func (v *celTyped) fresh(base string) string {
	v.names++
	return fmt.Sprintf("%s$%d", base, v.names)
}

// celMacro is a CEL comprehension macro call: rng.name(loopVar, args...).
type celMacro struct {
	rng     ast.Node
	name    string
	loopVar string
	args    []ast.Node
}

// celMacroBuiltins maps the CEL comprehension macros to Expr builtins.
var celMacroBuiltins = map[string]string{"all": "all", "exists": "any", "exists_one": "one", "filter": "filter", "map": "map"}

func celMacroOf(call *ast.CallNode) (celMacro, bool) {
	member, ok := call.Callee.(*ast.MemberNode)
	if !ok || !member.Method || len(call.Arguments) < 2 {
		return celMacro{}, false
	}
	name, ok := member.Property.(*ast.StringNode)
	if !ok || celMacroBuiltins[name.Value] == "" || len(call.Arguments) > 3 || len(call.Arguments) == 3 && name.Value != "map" {
		return celMacro{}, false
	}
	loopVar, ok := call.Arguments[0].(*ast.IdentifierNode)
	if !ok {
		return celMacro{}, false
	}
	return celMacro{rng: member.Node, name: name.Value, loopVar: loopVar.Value, args: call.Arguments[1:]}, true
}

func (v *celTyped) macro(node *ast.Node, m celMacro) {
	if !v.typed(m.rng) {
		return
	}
	kind := celRangeKind(m.rng)
	if kind == celNotRange {
		return
	}
	// iter is the builtin that iterates the range; rng.map(x, p, t) maps
	// the elements p keeps.
	iter := &ast.BuiltinNode{Name: celMacroBuiltins[m.name], Arguments: []ast.Node{nil, v.predicate(m.loopVar, m.args[0])}}
	var out ast.Node = iter
	if len(m.args) == 2 {
		iter.Name = "filter"
		out = &ast.BuiltinNode{Name: "map", Arguments: []ast.Node{iter, v.predicate(m.loopVar, m.args[1])}}
	}
	switch kind {
	case celList:
		iter.Arguments[0] = m.rng
	case celMap:
		iter.Arguments[0] = &ast.BuiltinNode{Name: "keys", Arguments: []ast.Node{m.rng}}
	case celUnknown:
		// let r = rng; all(type(r) == "map" ? keys(r) : r, ...)
		name := v.fresh("range")
		ref := func() ast.Node { return &ast.IdentifierNode{Value: name} }
		iter.Arguments[0] = &ast.ConditionalNode{
			Ternary: true,
			Cond: &ast.BinaryNode{
				Operator: "==",
				Left:     &ast.BuiltinNode{Name: "type", Arguments: []ast.Node{ref()}},
				Right:    &ast.StringNode{Value: "map"},
			},
			Exp1: &ast.BuiltinNode{Name: "keys", Arguments: []ast.Node{ref()}},
			Exp2: ref(),
		}
		out = &ast.VariableDeclaratorNode{Name: name, Value: m.rng, Expr: out}
	}
	ast.Patch(node, out)
	v.changed = true
}

type celKind int

const (
	celNotRange celKind = iota
	celList
	celMap
	celUnknown
)

var byteSliceType = reflect.TypeFor[[]byte]()

// celRangeKind tells how a macro iterates n from the type the checker gave
// it.
func celRangeKind(n ast.Node) celKind {
	nt := n.Nature()
	switch {
	case nt.Nil || nt.Type == byteSliceType:
		return celNotRange
	case nt.Type == nil || nt.Kind == reflect.Interface:
		return celUnknown
	case nt.Kind == reflect.Slice || nt.Kind == reflect.Array:
		return celList
	case nt.Kind == reflect.Map && !nt.Strict:
		// Strict maps are messages, which CEL can't iterate.
		return celMap
	}
	return celNotRange
}

// predicate turns the body of a macro into a predicate that reads its loop
// variable name from the predicate's element.
func (v *celTyped) predicate(name string, body ast.Node) *ast.PredicateNode {
	nested := false
	celRefs(&body, name, false, func(_ *ast.Node, inPredicate bool) { nested = nested || inPredicate })
	if !nested {
		celRefs(&body, name, false, func(ref *ast.Node, _ bool) { ast.Patch(ref, &ast.PointerNode{}) })
		return &ast.PredicateNode{Node: body}
	}
	// Expr rejects a let that shadows a variable or another let in scope,
	// so the variable gets a name of its own.
	fresh := v.fresh(name)
	celRefs(&body, name, false, func(ref *ast.Node, _ bool) { ast.Patch(ref, &ast.IdentifierNode{Value: fresh}) })
	return &ast.PredicateNode{Node: &ast.VariableDeclaratorNode{Name: fresh, Value: &ast.PointerNode{}, Expr: body}}
}

// celRefs calls f for each reference to the variable name in node, with
// whether it is inside a predicate nested in node; the arguments of a CEL
// macro not rewritten yet count as one. Variables of the same name declared
// in node, by a let or a macro, shadow it, and the names of called
// functions are not references.
func celRefs(node *ast.Node, name string, inPredicate bool, f func(ref *ast.Node, inPredicate bool)) {
	switch n := (*node).(type) {
	case *ast.IdentifierNode:
		if n.Value == name {
			f(node, inPredicate)
		}
		return
	case *ast.PredicateNode:
		inPredicate = true
	case *ast.VariableDeclaratorNode:
		celRefs(&n.Value, name, inPredicate, f)
		if n.Name != name {
			celRefs(&n.Expr, name, inPredicate, f)
		}
		return
	case *ast.CallNode:
		if m, ok := celMacroOf(n); ok {
			member := n.Callee.(*ast.MemberNode)
			celRefs(&member.Node, name, inPredicate, f)
			if m.loopVar != name {
				for i := range n.Arguments[1:] {
					celRefs(&n.Arguments[i+1], name, true, f)
				}
			}
			return
		}
		if _, ok := n.Callee.(*ast.IdentifierNode); !ok {
			celRefs(&n.Callee, name, inPredicate, f)
		}
		for i := range n.Arguments {
			celRefs(&n.Arguments[i], name, inPredicate, f)
		}
		return
	}
	for _, child := range celChildren(*node) {
		celRefs(child, name, inPredicate, f)
	}
}

// celChildren returns the slots holding the children of n, other than
// those of calls, which celRefs handles itself.
func celChildren(n ast.Node) []*ast.Node {
	switch n := n.(type) {
	case *ast.UnaryNode:
		return []*ast.Node{&n.Node}
	case *ast.BinaryNode:
		return []*ast.Node{&n.Left, &n.Right}
	case *ast.ChainNode:
		return []*ast.Node{&n.Node}
	case *ast.MemberNode:
		return []*ast.Node{&n.Node, &n.Property}
	case *ast.SliceNode:
		out := []*ast.Node{&n.Node}
		if n.From != nil {
			out = append(out, &n.From)
		}
		if n.To != nil {
			out = append(out, &n.To)
		}
		return out
	case *ast.BuiltinNode:
		return slots(n.Arguments)
	case *ast.PredicateNode:
		return []*ast.Node{&n.Node}
	case *ast.SequenceNode:
		return slots(n.Nodes)
	case *ast.ConditionalNode:
		return []*ast.Node{&n.Cond, &n.Exp1, &n.Exp2}
	case *ast.ArrayNode:
		return slots(n.Nodes)
	case *ast.MapNode:
		return slots(n.Pairs)
	case *ast.PairNode:
		return []*ast.Node{&n.Key, &n.Value}
	}
	return nil
}

func slots(nodes []ast.Node) []*ast.Node {
	out := make([]*ast.Node, len(nodes))
	for i := range nodes {
		out[i] = &nodes[i]
	}
	return out
}

var timeType = reflect.TypeFor[time.Time]()

func (v *celTyped) conversion(node *ast.Node, b *ast.BuiltinNode) {
	if len(b.Arguments) != 1 || b.Name != "int" && b.Name != "string" || !v.typed(b.Arguments[0]) {
		return
	}
	t := b.Arguments[0].Nature().Type
	switch {
	case b.Name == "int" && t == timeType:
		ast.Patch(node, &ast.CallNode{Callee: &ast.MemberNode{Node: b.Arguments[0], Property: &ast.StringNode{Value: "Unix"}, Method: true}})
	case b.Name == "string" && t == byteSliceType:
		ast.Patch(node, &ast.CallNode{Callee: &ast.IdentifierNode{Value: "bytesToString"}, Arguments: b.Arguments})
	case b.Name == "string" && !celFormatsAsExpr(t):
		// Expr has no builtin by this name, so the type check reports it.
		name := "CEL string() of a value of unknown type"
		if t != nil {
			name = fmt.Sprintf("CEL string() of %s", t)
		}
		ast.Patch(node, &ast.BuiltinNode{Name: name, Arguments: b.Arguments})
	default:
		return
	}
	v.changed = true
}

// celFormatsAsExpr reports whether Expr's string(), which formats with
// fmt's %v, formats values of type t as CEL's string() and %s do. That
// holds for strings, bools and integers, but not for doubles (%s doesn't use
// %g), durations, timestamps, lists or maps. Bytes go to provet's
// bytesToString instead.
func celFormatsAsExpr(t reflect.Type) bool {
	if t == nil || t.PkgPath() != "" {
		return false
	}
	switch t.Kind() {
	case reflect.String, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return true
	}
	return false
}

type celNumber int

const (
	celNotNumber celNumber = iota
	celSigned
	celUnsigned
	celFloat
	celDynamic
)

// celNumberOf tells what number n is from the type the checker gave it.
func celNumberOf(n ast.Node) celNumber {
	nt := n.Nature()
	switch {
	case nt.Nil:
		return celNotNumber
	case nt.Type == nil || nt.Kind == reflect.Interface:
		return celDynamic
	case nt.Type.PkgPath() != "":
		// time.Duration is an int64.
		return celNotNumber
	}
	switch nt.Kind {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return celSigned
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return celUnsigned
	case reflect.Float32, reflect.Float64:
		return celFloat
	}
	return celNotNumber
}

func (v *celTyped) divide(node *ast.Node, b *ast.BinaryNode) {
	if !v.typed(b.Left) || !v.typed(b.Right) {
		return
	}
	var name string
	switch l, r := celNumberOf(b.Left), celNumberOf(b.Right); {
	case l == celSigned && r == celSigned:
		name = "celDivideInt"
	case l == celUnsigned && (r == celUnsigned || celNonNegative(b.Right)), r == celUnsigned && celNonNegative(b.Left):
		name = "celDivideUint"
	case l == celFloat || r == celFloat || l == celNotNumber || r == celNotNumber:
		return
	case l == celDynamic || r == celDynamic:
		name = "celDivide"
	default:
		// Expr has no builtin by this name, so the type check reports it.
		ast.Patch(node, &ast.BuiltinNode{Name: "CEL division of an int and a uint", Arguments: []ast.Node{b.Left, b.Right}})
		v.changed = true
		return
	}
	ast.Patch(node, &ast.CallNode{Callee: &ast.IdentifierNode{Value: name}, Arguments: []ast.Node{b.Left, b.Right}})
	v.changed = true
}

func (v *celTyped) unsignedDefault(b *ast.BinaryNode) {
	lit, ok := b.Right.(*ast.IntegerNode)
	if !ok || !v.typed(b.Left) || celNumberOf(b.Left) != celUnsigned {
		return
	}
	ast.Patch(&b.Right, &ast.ConstantNode{Value: uint(lit.Value)})
	v.changed = true
}

func (v *celTyped) has(node *ast.Node, arg ast.Node) {
	m, ok := arg.(*ast.MemberNode)
	if !ok || !celSelect(m) {
		ast.Patch(node, &ast.BuiltinNode{Name: "CEL has() of something other than a field", Arguments: []ast.Node{arg}})
		v.changed = true
		return
	}
	if !v.typed(m.Node) {
		return
	}
	base := m.Node.Nature()
	if base.Kind == reflect.Map && !base.Strict {
		ast.Patch(node, &ast.BinaryNode{Operator: "in", Left: m.Property, Right: m.Node})
		v.changed = true
		return
	}
	if !v.typed(m) {
		return
	}
	switch field := m.Nature(); {
	case base.Strict && (field.Kind == reflect.Map && field.Strict || field.Type == timeType || field.Type == durationType):
		ast.Patch(node, &ast.BinaryNode{Operator: "!=", Left: m, Right: &ast.NilNode{}})
	default:
		ast.Patch(node, &ast.BuiltinNode{Name: fmt.Sprintf("CEL has() of %s, whose presence its type doesn't tell", m), Arguments: []ast.Node{arg}})
	}
	v.changed = true
}

var durationType = reflect.TypeFor[time.Duration]()

// celSelect reports whether m selects a field with a dot, as in x.f, which
// the parser gives the location of the property.
func celSelect(m *ast.MemberNode) bool {
	p, ok := m.Property.(*ast.StringNode)
	return ok && !m.Method && !m.Optional && p.Location() == m.Location()
}

// celUintLiterals drops the u suffix of CEL unsigned integer literals such
// as 2u or 0xFFu, which Expr can't parse, outside string literals. Expr
// compares and combines int and uint values, so they keep their meaning in
// the expressions the suite uses.
func celUintLiterals(src string) string {
	var out strings.Builder
	isDigit := func(c byte) bool { return '0' <= c && c <= '9' }
	isIdent := func(c byte) bool { return c == '_' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || isDigit(c) }
	isQuote := func(i int) bool { return i < len(src) && (src[i] == '\'' || src[i] == '"') }
	for i := 0; i < len(src); {
		start := i
		switch c := src[i]; {
		case isQuote(i):
			i = celStringEnd(src, i, false)
		case isDigit(c):
			hex := c == '0' && i+1 < len(src) && (src[i+1] == 'x' || src[i+1] == 'X')
			if hex {
				i += 2
			}
			for i < len(src) && (isDigit(src[i]) || hex && strings.IndexByte("abcdefABCDEF", src[i]) >= 0) {
				i++
			}
			out.WriteString(src[start:i])
			if i < len(src) && (src[i] == 'u' || src[i] == 'U') && (i+1 == len(src) || !isIdent(src[i+1])) {
				i++
			}
			continue
		case isIdent(c):
			for i < len(src) && isIdent(src[i]) {
				i++
			}
			// r, b, rb and br prefix raw and bytes string literals.
			if prefix := strings.ToLower(src[start:i]); isQuote(i) && (prefix == "r" || prefix == "b" || prefix == "rb" || prefix == "br") {
				i = celStringEnd(src, i, strings.Contains(prefix, "r"))
			}
		default:
			i++
		}
		out.WriteString(src[start:i])
	}
	return out.String()
}

// celStringEnd returns the index after the string literal whose quote is at
// src[i], which may be tripled.
func celStringEnd(src string, i int, raw bool) int {
	quote := src[i : i+1]
	if strings.HasPrefix(src[i:], strings.Repeat(quote, 3)) {
		quote = strings.Repeat(quote, 3)
	}
	for i += len(quote); i < len(src); i++ {
		switch {
		case src[i] == '\\' && !raw:
			i++
		case strings.HasPrefix(src[i:], quote):
			return i + len(quote)
		}
	}
	return len(src)
}

// celValue is what the descriptors tell of a value a CEL expression reads:
// a message, whose fields it reads, or the value of the field fd, or of
// one of its items when item is set. unset is set when provet reads it as
// nil where CEL reads a default: the field has presence, or is read
// through one that has.
type celValue struct {
	md    protoreflect.MessageDescriptor
	fd    protoreflect.FieldDescriptor
	item  bool
	unset bool
}

// celRoots are the variables of a rule whose types the descriptors tell.
type celRoots map[string]celValue

// celOpaque are the message types provet converts to values other than
// maps of their fields: CEL doesn't read their fields either.
var celOpaque = map[protoreflect.FullName]bool{
	"google.protobuf.Any": true, "google.protobuf.Duration": true, "google.protobuf.Timestamp": true,
	"google.protobuf.Struct": true, "google.protobuf.Value": true, "google.protobuf.ListValue": true,
	"google.protobuf.BoolValue": true, "google.protobuf.BytesValue": true, "google.protobuf.StringValue": true,
	"google.protobuf.DoubleValue": true, "google.protobuf.FloatValue": true, "google.protobuf.Int32Value": true,
	"google.protobuf.Int64Value": true, "google.protobuf.UInt32Value": true, "google.protobuf.UInt64Value": true,
}

func celMessage(md protoreflect.MessageDescriptor) celValue {
	return celValue{md: md}
}

func celField(fd protoreflect.FieldDescriptor, item, unset bool) celValue {
	v := celValue{fd: fd, item: item, unset: unset}
	if m := fd.Message(); m != nil && (item || !fd.IsList() && !fd.IsMap()) && !celOpaque[m.FullName()] {
		v.md = m
	}
	return v
}

func (v celValue) list() bool {
	return v.fd != nil && v.fd.IsList() && !v.item
}

func (v celValue) isMap() bool {
	return v.fd != nil && v.fd.IsMap() && !v.item
}

// field returns the value of the field name of v, a message.
func (v celValue) field(name string) (celValue, bool) {
	if v.md == nil {
		return celValue{}, false
	}
	fd := v.md.Fields().ByName(protoreflect.Name(name))
	if fd == nil {
		return celValue{}, false
	}
	return celField(fd, false, v.unset || fd.HasPresence()), true
}

// celDefault returns an Expr literal of what CEL reads for v, a field, when
// it is unset. It reports false for messages, well-known types included,
// and for the defaults no literal gives.
func celDefault(v celValue) (string, bool) {
	switch {
	case v.list():
		return "[]", true
	case v.isMap():
		return "{}", true
	case v.fd.Message() != nil:
		return "", false
	}
	d := v.fd.Default()
	switch v.fd.Kind() {
	case protoreflect.BoolKind:
		return strconv.FormatBool(d.Bool()), true
	case protoreflect.EnumKind:
		return strconv.Itoa(int(d.Enum())), true
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind,
		protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return strconv.FormatInt(d.Int(), 10), d.Int() != math.MinInt64
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind, protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return strconv.FormatUint(d.Uint(), 10), d.Uint() <= math.MaxInt64
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		f := d.Float()
		s := strconv.FormatFloat(f, 'g', -1, 64)
		if !strings.ContainsAny(s, ".e") {
			s += ".0"
		}
		return s, !math.IsNaN(f) && !math.IsInf(f, 0)
	case protoreflect.StringKind:
		return strconv.Quote(d.String()), true
	case protoreflect.BytesKind:
		return "b" + strconv.Quote(string(d.Bytes())), true
	}
	return "", false
}

// celDefaults rewrites in src what CEL reads differently from provet, as
// the descriptors tell, where it reads fields of the variables of roots,
// or of the loop variables of macros over them:
//
//	this.c          (this.c ?? 0)             c has presence
//	this.e.a        (this.e?.a ?? 0)          e is a message, which has presence
//	has(this.c)     (this.c != nil)           c has presence
//	has(this.a)     celHasValue(this.a)       a has none: a scalar, list or map
//	has(this.m.k)   ("k" in this.m)           m is a map
//
// CEL reads an unset field as its default value, where provet reads nil
// and rejects the expression unless it guards it. Messages, well-known
// types included, are left nil: fields read through them get defaults,
// and provet rejects other uses but comparisons. Wrappers, Value and Any
// read as null in CEL too. provet populates fields without presence, so
// has() can't compare them with nil: they are set when not empty or zero.
//
// It returns src unchanged if Expr can't parse it. celTyped rewrites the
// has() calls left.
func celDefaults(src string, roots celRoots) string {
	if len(roots) == 0 {
		return src
	}
	tree, err := parser.Parse(src)
	if err != nil {
		return src
	}
	d := &celDefaulter{src: []rune(src)}
	d.walk(tree.Node, roots)
	slices.SortFunc(d.edits, func(a, b celEdit) int { return cmp.Compare(a.from, b.from) })
	var out strings.Builder
	last := 0
	for _, e := range d.edits {
		if e.from < last {
			return src
		}
		out.WriteString(string(d.src[last:e.from]))
		out.WriteString(e.text)
		last = e.to
	}
	out.WriteString(string(d.src[last:]))
	return out.String()
}

type celDefaulter struct {
	src   []rune
	edits []celEdit
}

// celEdit replaces the runes [from, to) of the source with text.
type celEdit struct {
	from, to int
	text     string
}

func (d *celDefaulter) walk(n ast.Node, scope celRoots) {
	switch n := n.(type) {
	case *ast.MemberNode:
		if d.read(n, scope) {
			return
		}
	case *ast.CallNode:
		if id, ok := n.Callee.(*ast.IdentifierNode); ok && id.Value == "has" && len(n.Arguments) == 1 && d.has(id, n.Arguments[0], scope) {
			return
		}
		if m, ok := celMacroOf(n); ok {
			d.walk(m.rng, scope)
			inner := maps.Clone(scope)
			delete(inner, m.loopVar)
			if c, ok := d.chain(m.rng, scope); ok {
				switch {
				case c.v.list():
					inner[m.loopVar] = celField(c.v.fd, true, false)
				case c.v.isMap():
					inner[m.loopVar] = celField(c.v.fd.MapKey(), false, false)
				}
			}
			for _, arg := range m.args {
				d.walk(arg, inner)
			}
			return
		}
		d.walk(n.Callee, scope)
		for _, arg := range n.Arguments {
			d.walk(arg, scope)
		}
		return
	}
	for _, child := range celChildren(n) {
		d.walk(*child, scope)
	}
}

// celChain is a read of fields from a variable, as in x.f.g, with ?. where
// it reads through fields that can be unset (changed is then set).
type celChain struct {
	text     string
	from, to int
	v        celValue
	changed  bool
}

func (d *celDefaulter) chain(n ast.Node, scope celRoots) (celChain, bool) {
	switch n := n.(type) {
	case *ast.IdentifierNode:
		v, ok := scope[n.Value]
		loc := n.Location()
		return celChain{text: n.Value, from: loc.From, to: loc.To, v: v}, ok
	case *ast.MemberNode:
		if !celSelect(n) {
			return celChain{}, false
		}
		c, ok := d.chain(n.Node, scope)
		if !ok {
			return c, false
		}
		name := n.Property.(*ast.StringNode).Value
		v, ok := c.v.field(name)
		if !ok {
			return c, false
		}
		sep := "."
		if c.v.unset {
			sep, c.changed = "?.", true
		}
		c.text += sep + name
		c.to, c.v = n.Location().To, v
		return c, true
	}
	return celChain{}, false
}

// read rewrites n if it reads fields from a variable, and reports whether
// it does.
func (d *celDefaulter) read(n *ast.MemberNode, scope celRoots) bool {
	c, ok := d.chain(n, scope)
	if !ok {
		return false
	}
	if c.v.unset {
		if def, ok := celDefault(c.v); ok {
			c.text, c.changed = "("+c.text+" ?? "+def+")", true
		}
	}
	if c.changed {
		d.edits = append(d.edits, celEdit{from: c.from, to: c.to, text: c.text})
	}
	return true
}

// has rewrites the call has(arg) if arg is a field the descriptors tell,
// and reports whether it does.
func (d *celDefaulter) has(callee *ast.IdentifierNode, arg ast.Node, scope celRoots) bool {
	m, ok := arg.(*ast.MemberNode)
	if !ok || !celSelect(m) {
		return false
	}
	c, ok := d.chain(m.Node, scope)
	if !ok {
		return false
	}
	end, ok := d.closingParen(m.Location().To)
	if !ok {
		return false
	}
	name := m.Property.(*ast.StringNode).Value
	var text string
	switch {
	case c.v.md != nil:
		v, ok := c.v.field(name)
		if !ok {
			return false
		}
		read := c.text + "." + name
		if c.v.unset {
			read = c.text + "?." + name
		}
		if v.fd.HasPresence() {
			text = "(" + read + " != nil)"
			break
		}
		if c.v.unset {
			def, _ := celDefault(v)
			read += " ?? " + def
		}
		text = "celHasValue(" + read + ")"
	case c.v.isMap():
		m := c.text
		if c.v.unset {
			m = "(" + m + " ?? {})"
		}
		text = "(" + strconv.Quote(name) + " in " + m + ")"
	default:
		return false
	}
	d.edits = append(d.edits, celEdit{from: callee.Location().From, to: end, text: text})
	return true
}

// closingParen returns the index after the ')' that follows the source at
// i, past whitespace.
func (d *celDefaulter) closingParen(i int) (int, bool) {
	for ; i < len(d.src); i++ {
		switch d.src[i] {
		case ' ', '\t', '\n', '\r':
		case ')':
			return i + 1, true
		default:
			return 0, false
		}
	}
	return 0, false
}
