// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/conf"
)

// celPatches translates the CEL syntax the suite uses into Expr when provet
// compiles an expression. celCalls rewrites what needs no types; celTyped
// then rewrites what depends on the types Expr's checker infers, which it
// keeps state for between its passes, so each compilation gets its own.
func celPatches() []expr.Option {
	return []expr.Option{
		expr.Patch(celCalls{}),
		func(c *conf.Config) { c.Visitors = append(c.Visitors, &celTyped{}) },
	}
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
//	has(x.f)                x.f != nil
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
		case "has":
			ast.Patch(node, &ast.BinaryNode{Operator: "!=", Left: arg, Right: &ast.NilNode{}})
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
		}
	case *ast.BuiltinNode:
		v.conversion(node, n)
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
