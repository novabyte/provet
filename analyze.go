// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/expr-lang/expr/ast"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The analysis walks a type checked expression, before it is optimized, for
// two things. It finds what the expression reads of `this`, so only that is
// converted. And it rejects uses of values that can be nil where nil fails
// when the expression runs: fields that can be unset, lookups of map keys
// that can be missing, and builtins that return nil when they find nothing.
// Such values may only be compared, read through with ?., given a default
// with ??, or used after a check that they aren't nil. Builtins and node
// types it doesn't know, as a newer Expr can add, are treated as unsafe.

// exprUse records how the expressions of a set use their variables.
type exprUse struct {
	// bare is set when `this` is used other than to read its fields, items
	// or values.
	bare bool
	now  bool
	ctx  bool
	// reads is what the expressions read of the fields of `this`.
	reads read
}

// read is what expressions read of a value: all of it, some of its fields,
// or, when neither, only whether it is set. items is what is read of the
// items of a list, or the values of a map, that is not read whole: through
// predicates that don't return them, or one by one. It is empty when only
// len reads the list, or len, keys or in the map.
type read struct {
	whole  bool
	fields map[string]*read
	items  *read
}

func (r *read) child(name string) *read {
	if name == itemStep {
		if r.items == nil {
			r.items = &read{}
		}
		return r.items
	}
	next := r.fields[name]
	if next == nil {
		if r.fields == nil {
			r.fields = map[string]*read{}
		}
		next = &read{}
		r.fields[name] = next
	}
	return next
}

// add records a read of path; presence reads only whether it is set.
func (r *read) add(path []string, presence bool) {
	for _, name := range path {
		if r.whole {
			return
		}
		r = r.child(name)
	}
	if !presence {
		r.whole, r.fields, r.items = true, nil, nil
	}
}

// itemsAt returns what is read of the items of the list or map at path, or
// nil if it is read whole.
func (r *read) itemsAt(path []string) *read {
	for _, name := range path {
		if r.whole {
			return nil
		}
		r = r.child(name)
	}
	if r.whole {
		return nil
	}
	return r.child(itemStep)
}

// kind is what the analysis knows a value is.
type kind uint8

const (
	// unknownKind values can hold anything: reading through them can give
	// nil.
	unknownKind kind = iota
	// scalarKind values have nothing to read through: numbers, strings,
	// bytes, times and durations.
	scalarKind
	messageKind
	listKind
	mapKind
)

// shape describes the values of an expression.
type shape struct {
	kind kind
	// md is the message type of messageKind values.
	md protoreflect.MessageDescriptor
	// item describes list items and map values; itemNil reports whether
	// they can be nil. Lookups of map keys can always give nil, as the key
	// can be missing.
	item    *shape
	itemNil bool
}

var (
	unknownShape = &shape{}
	scalarShape  = &shape{kind: scalarKind}
)

// fieldShape describes the values of fd.
func fieldShape(fd protoreflect.FieldDescriptor) *shape {
	switch {
	case fd.IsMap():
		item := valueShape(fd.MapValue())
		return &shape{kind: mapKind, item: item, itemNil: item.kind == unknownKind}
	case fd.IsList():
		item := valueShape(fd)
		return &shape{kind: listKind, item: item, itemNil: item.kind == unknownKind}
	}
	return valueShape(fd)
}

// valueShape describes one value of fd, one item of a list.
func valueShape(fd protoreflect.FieldDescriptor) *shape {
	md := fd.Message()
	if md == nil {
		return scalarShape
	}
	switch md.FullName() {
	case "google.protobuf.Struct":
		return &shape{kind: mapKind, item: unknownShape, itemNil: true}
	case "google.protobuf.ListValue":
		return &shape{kind: listKind, item: unknownShape, itemNil: true}
	case "google.protobuf.Value":
		return unknownShape
	}
	if wellKnown[md.FullName()].converted {
		return scalarShape
	}
	return &shape{kind: messageKind, md: md}
}

func listShape(item *shape, itemNil bool) *shape {
	return &shape{kind: listKind, item: item, itemNil: itemNil}
}

// itemOf describes the items of the lists or the values of the maps s
// describes, and whether they can be nil.
func itemOf(s *shape) (*shape, bool) {
	switch s.kind {
	case listKind:
		return s.item, s.itemNil
	case mapKind:
		return s.item, true
	}
	return unknownShape, true
}

// merge describes values that come from either a or b.
func merge(a, b *shape) *shape {
	switch {
	case a == b:
		return a
	case a.kind == scalarKind && b.kind == scalarKind:
		return scalarShape
	case a.kind == messageKind && b.kind == messageKind && a.md == b.md:
		return a
	case a.kind == b.kind && (a.kind == listKind || a.kind == mapKind):
		return &shape{kind: a.kind, item: merge(a.item, b.item), itemNil: a.itemNil || b.itemNil}
	}
	return unknownShape
}

// member describes what reading prop from values of base gives, and whether
// it can be nil.
func member(base *shape, prop ast.Node) (*shape, bool) {
	switch base.kind {
	case messageKind:
		if name, ok := prop.(*ast.StringNode); ok {
			if fd := base.md.Fields().ByName(protoreflect.Name(name.Value)); fd != nil {
				return fieldShape(fd), fd.HasPresence()
			}
		}
	case listKind, mapKind:
		return itemOf(base)
	}
	return unknownShape, true
}

// sameShape reports whether a and b describe the same values.
func sameShape(a, b *shape) bool {
	switch {
	case a == b:
		return true
	case a == nil || b == nil:
		return false
	}
	return a.kind == b.kind && a.md == b.md && a.itemNil == b.itemNil && sameShape(a.item, b.item)
}

// builtinUse is what the analysis knows of a builtin: how it uses its
// arguments, and what it returns.
type builtinUse struct {
	// result is what the builtin returns.
	result builtinResult
	// lists is the number of leading arguments whose items the builtin
	// reads, and fails on when they are nil, -1 for all of them. count and
	// sum only read them without a predicate.
	lists int
	// deep is set when it also reads the items of nested lists, as max
	// does, so values of unknown shape can hide nil items.
	deep bool
	// predicate is set when its second argument can be a predicate over the
	// items of the first.
	predicate bool
	// partial is set when the results of a builtin with a predicate don't
	// include the items of the list it iterates, so expressions only see
	// what the predicate reads of each item, or of each value of m when it
	// iterates values(m).
	partial bool
	// walks is the number of leading arguments it walks, lists or maps, in
	// time linear in their length, -1 for all of them; see chargeWalks.
	// count and sum only walk theirs without a predicate, whose closure
	// counts its iterations itself. len, first, last, get and take take
	// constant time.
	walks int
	// rejected explains why rules can't call it.
	rejected string
}

// builtinResult is what a builtin returns. The zero value, resultAny, is
// what the analysis assumes of builtins it doesn't know.
type builtinResult uint8

const (
	// resultAny can be nil, or anything with fields or items that can be.
	resultAny builtinResult = iota
	// resultScalar is never nil, and has no fields or items to read.
	resultScalar
	// resultValue is never nil, but anything else is unknown.
	resultValue
	// resultScalars is a list of scalars.
	resultScalars
	// resultItems is a list of items of the first argument.
	resultItems
	// resultItem is an item of the first argument, or nil.
	resultItem
	// resultScalarOrNil is a scalar, or nil.
	resultScalarOrNil
	// resultComputed depends on the arguments; see computedValue.
	resultComputed
)

const hostTimeZone = "it loads the time zone database of the host"

// builtins lists every builtin of Expr the analysis knows. Builtins missing
// from it, such as those a newer Expr adds, return values that can be nil,
// and can't take predicates.
var builtins = map[string]builtinUse{
	"all":           {result: resultScalar, predicate: true, partial: true},
	"none":          {result: resultScalar, predicate: true, partial: true},
	"any":           {result: resultScalar, predicate: true, partial: true},
	"one":           {result: resultScalar, predicate: true, partial: true},
	"filter":        {result: resultItems, predicate: true},
	"map":           {result: resultComputed, predicate: true, partial: true},
	"find":          {result: resultItem, predicate: true},
	"findIndex":     {result: resultScalarOrNil, predicate: true, partial: true},
	"findLast":      {result: resultItem, predicate: true},
	"findLastIndex": {result: resultScalarOrNil, predicate: true, partial: true},
	"count":         {result: resultScalar, lists: 1, predicate: true, partial: true, walks: 1},
	"sum":           {result: resultScalar, lists: 1, predicate: true, partial: true, walks: 1},
	"groupBy":       {result: resultComputed, predicate: true},
	"sortBy":        {result: resultItems, predicate: true},
	"reduce":        {result: resultComputed, predicate: true},
	"len":           {result: resultScalar},
	"type":          {result: resultScalar},
	"abs":           {result: resultScalar},
	"log2":          {result: resultScalar},
	"ceil":          {result: resultScalar},
	"floor":         {result: resultScalar},
	"round":         {result: resultScalar},
	"int":           {result: resultScalar},
	"float":         {result: resultScalar},
	"string":        {result: resultScalar, walks: 1},
	"trim":          {result: resultScalar},
	"trimPrefix":    {result: resultScalar},
	"trimSuffix":    {result: resultScalar},
	"upper":         {result: resultScalar},
	"lower":         {result: resultScalar},
	"split":         {result: resultScalars},
	"splitAfter":    {result: resultScalars},
	"replace":       {result: resultScalar},
	"repeat":        {result: resultScalar},
	"join":          {result: resultScalar, lists: 1, walks: 1},
	"indexOf":       {result: resultScalar},
	"lastIndexOf":   {result: resultScalar},
	"hasPrefix":     {result: resultScalar},
	"hasSuffix":     {result: resultScalar},
	"max":           {result: resultComputed, lists: -1, deep: true, walks: -1},
	"min":           {result: resultComputed, lists: -1, deep: true, walks: -1},
	"mean":          {result: resultScalar, lists: -1, deep: true, walks: -1},
	"median":        {result: resultScalar, lists: -1, deep: true, walks: -1},
	"toJSON":        {result: resultScalar, walks: 1},
	"fromJSON":      {result: resultAny},
	"toBase64":      {result: resultScalar},
	"fromBase64":    {result: resultScalar},
	"duration":      {result: resultScalar},
	"date":          {result: resultScalar},
	"first":         {result: resultItem},
	"last":          {result: resultItem},
	"get":           {result: resultItem},
	"take":          {result: resultItems},
	"keys":          {result: resultScalars, walks: 1},
	"values":        {result: resultComputed, walks: 1},
	"toPairs":       {result: resultValue, walks: 1},
	"fromPairs":     {result: resultValue, lists: 1, walks: 1},
	"merge":         {result: resultValue, walks: -1},
	"reverse":       {result: resultItems, walks: 1},
	"uniq":          {result: resultItems, walks: 1},
	"concat":        {result: resultComputed, walks: -1},
	"flatten":       {result: resultValue, walks: 1},
	"sort":          {result: resultItems, lists: 1, walks: 1},
	"bitand":        {result: resultScalar},
	"bitor":         {result: resultScalar},
	"bitxor":        {result: resultScalar},
	"bitnand":       {result: resultScalar},
	"bitshl":        {result: resultScalar},
	"bitshr":        {result: resultScalar},
	"bitushr":       {result: resultScalar},
	"bitnot":        {result: resultScalar},
	"now":           {result: resultScalar, rejected: "now() reads the clock of the host; use the variable now"},
	"timezone":      {result: resultScalar, rejected: "timezone isn't supported in rules: " + hostTimeZone},
}

// binaryOperators lists every binary operator of Expr the analysis knows,
// and whether rules can use it: the parser turns pipes (|) into calls.
// Operators missing from it, such as those a newer Expr adds, are rejected.
var binaryOperators = map[string]bool{
	"|": false, "or": true, "||": true, "and": true, "&&": true, "==": true, "!=": true, "<": true,
	">": true, ">=": true, "<=": true, "in": true, "matches": true, "contains": true, "startsWith": true,
	"endsWith": true, "..": true, "+": true, "-": true, "*": true, "/": true, "%": true, "**": true,
	"^": true, "??": true,
}

// unaryOperators lists every unary operator of Expr the analysis knows.
var unaryOperators = map[string]bool{"not": true, "!": true, "-": true, "+": true}

// itemsCanBeNil reports whether values of s can have nil items, or, when
// deep, nil items in nested lists. Values of unknown shape can be lists
// with null items.
func itemsCanBeNil(s *shape, deep bool) bool {
	switch s.kind {
	case unknownKind:
		return true
	case listKind:
		return s.itemNil || deep && (s.item.kind == listKind || s.item.kind == unknownKind) && itemsCanBeNil(s.item, true)
	}
	return false
}

// analyzer analyzes the expressions of a set.
type analyzer struct {
	// this describes `this`; thisNil reports whether it can be nil, as a
	// google.protobuf.Value holding null can.
	this    *shape
	thisNil bool
	// rules and rule describe the variables of predefined rules.
	rules, rule *shape
	use         *exprUse
	// scopes are the predicates being analyzed, innermost last.
	scopes []predicateScope
	// vars are the variables declared with let in scope.
	vars map[string]variable
	// wraps are the operands of comparisons that can be nil, which must be
	// compared as values of no static type: Expr compares two typed values
	// with instructions that fail on nil.
	wraps []*ast.Node
	// steps counts the work of the analysis, up to maxAnalysisSteps.
	steps int
}

// maxAnalysisSteps bounds the work of analyzing one expression. The
// analysis of the predicate of reduce analyzes it again, so nested reduces
// take time exponential in their depth.
const maxAnalysisSteps = 100_000

// tooComplex stops an analysis that exceeds maxAnalysisSteps.
type tooComplex struct{}

func (a *analyzer) step() {
	if a.steps++; a.steps > maxAnalysisSteps {
		panic(tooComplex{})
	}
}

// analyze analyzes the expression at root; see visit.
func (a *analyzer) analyze(root ast.Node) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(tooComplex); !ok {
				panic(r)
			}
			err = errors.New("the expression is too complex to analyze; simplify it, for example by nesting fewer reduce calls")
		}
	}()
	return a.visit(root, nil, useValue)
}

// predicateScope describes the items a predicate's # stands for, and the
// #acc of reduce.
type predicateScope struct {
	item    *shape
	itemNil bool
	acc     *shape
	accNil  bool
	// read records what is read of them, nil when not tracked.
	read *read
	// keysOf is the key of the map whose keys the predicate iterates, with
	// keys(m): m[#] can't miss there.
	keysOf string
}

// scopeOf describes the items of coll for a predicate over them.
func (a *analyzer) scopeOf(coll ast.Node, g guards) predicateScope {
	s, _ := a.value(coll, g)
	sc := predicateScope{}
	sc.item, sc.itemNil = itemOf(s)
	if b, ok := coll.(*ast.BuiltinNode); ok && b.Name == "keys" && len(b.Arguments) == 1 {
		sc.keysOf, _ = a.key(b.Arguments[0])
	}
	return sc
}

type variable struct {
	shape   *shape
	nilable bool
}

// guards are the keys of the values known not to be nil.
type guards []string

func (g guards) has(key string) bool { return slices.Contains(g, key) }

func (g guards) with(keys []string) guards {
	if len(keys) == 0 {
		return g
	}
	return append(slices.Clip(g), keys...)
}

// use is how an expression uses a value.
type use int

const (
	// useValue needs a value: nil fails.
	useValue use = iota
	// useNilOK accepts nil, as the left operand of ?? or the object of ?.
	// does.
	useNilOK
	// useNilCompare compares the value with nil, reading only whether it
	// is set.
	useNilCompare
)

// key identifies the value of a chain of reads such as this.e.a, #.b or
// x["k"], for guards; reads through ?. and . have the same key. Reads with
// keys that aren't constants have none.
func (a *analyzer) key(n ast.Node) (string, bool) {
	switch n := n.(type) {
	case *ast.IdentifierNode:
		return n.Value, true
	case *ast.PointerNode:
		return "#" + n.Name + strconv.Itoa(len(a.scopes)), true
	case *ast.ChainNode:
		return a.key(n.Node)
	case *ast.MemberNode:
		if n.Method {
			return "", false
		}
		base, ok := a.key(n.Node)
		if !ok {
			return "", false
		}
		switch prop := n.Property.(type) {
		case *ast.StringNode:
			return base + "." + strconv.Quote(prop.Value), true
		case *ast.IntegerNode:
			return base + "[" + strconv.Itoa(prop.Value) + "]", true
		}
	}
	return "", false
}

// value describes the values of n, and reports whether they can be nil
// given g.
func (a *analyzer) value(n ast.Node, g guards) (*shape, bool) {
	a.step()
	s, nilable := a.rawValue(n, g)
	if nilable {
		if k, ok := a.key(n); ok && g.has(k) {
			nilable = false
		}
	}
	return s, nilable
}

func (a *analyzer) rawValue(n ast.Node, g guards) (*shape, bool) {
	switch n := n.(type) {
	case *ast.NilNode:
		return unknownShape, true
	case *ast.IdentifierNode:
		switch n.Value {
		case "this":
			return a.this, a.thisNil
		case "rules":
			if a.rules != nil {
				return a.rules, false
			}
		case "rule":
			if a.rule != nil {
				return a.rule, false
			}
		}
		if v, ok := a.vars[n.Value]; ok {
			return v.shape, v.nilable
		}
		return scalarShape, false
	case *ast.PointerNode:
		if len(a.scopes) == 0 {
			return unknownShape, true
		}
		sc := a.scopes[len(a.scopes)-1]
		switch n.Name {
		case "":
			return sc.item, sc.itemNil
		case "index":
			return scalarShape, false
		case "acc":
			if sc.acc != nil {
				return sc.acc, sc.accNil
			}
		}
		return unknownShape, true
	case *ast.ChainNode:
		return a.value(n.Node, g)
	case *ast.MemberNode:
		if n.Method {
			return scalarShape, false
		}
		base, baseNil := a.value(n.Node, g)
		if p, ok := n.Property.(*ast.PointerNode); ok && p.Name == "" && base.kind == mapKind && len(a.scopes) > 0 {
			if k, ok := a.key(n.Node); ok && k == a.scopes[len(a.scopes)-1].keysOf {
				return base.item, base.itemNil || baseNil && n.Optional
			}
		}
		s, nilable := member(base, n.Property)
		return s, nilable || baseNil && n.Optional
	case *ast.SliceNode:
		base, baseNil := a.value(n.Node, g)
		return base, baseNil && n.Optional
	case *ast.BinaryNode:
		switch n.Operator {
		case "??":
			right, rightNil := a.value(n.Right, g)
			if _, ok := n.Left.(*ast.NilNode); ok {
				return right, rightNil
			}
			left, _ := a.value(n.Left, g)
			return merge(left, right), rightNil
		case "..":
			return listShape(scalarShape, false), false
		}
		if !binaryOperators[n.Operator] {
			return unknownShape, true
		}
		return scalarShape, false
	case *ast.UnaryNode:
		if !unaryOperators[n.Operator] {
			return unknownShape, true
		}
		return scalarShape, false
	case *ast.CallNode:
		return callValue(n)
	case *ast.ConditionalNode:
		s1, nil1 := a.value(n.Exp1, g.with(a.asserts(n.Cond, true)))
		s2, nil2 := a.value(n.Exp2, g.with(a.asserts(n.Cond, false)))
		return merge(s1, s2), nil1 || nil2
	case *ast.ArrayNode:
		if len(n.Nodes) == 0 {
			return listShape(unknownShape, false), false
		}
		item, itemNil := a.value(n.Nodes[0], g)
		for _, node := range n.Nodes[1:] {
			s, nilable := a.value(node, g)
			item, itemNil = merge(item, s), itemNil || nilable
		}
		return listShape(item, itemNil), false
	case *ast.MapNode:
		var item *shape
		itemNil := false
		for _, node := range n.Pairs {
			s, nilable := a.value(node.(*ast.PairNode).Value, g)
			if item == nil {
				item = s
			} else {
				item = merge(item, s)
			}
			itemNil = itemNil || nilable
		}
		if item == nil {
			item = unknownShape
		}
		return &shape{kind: mapKind, item: item, itemNil: itemNil}, false
	case *ast.BuiltinNode:
		return a.builtinValue(n, g)
	case *ast.VariableDeclaratorNode:
		restore := a.declare(n, g)
		defer restore()
		return a.value(n.Expr, g)
	case *ast.SequenceNode:
		if len(n.Nodes) > 0 {
			return a.value(n.Nodes[len(n.Nodes)-1], g)
		}
	case *ast.ConstantNode:
		if n.Value == nil {
			return unknownShape, true
		}
		return scalarShape, false
	case *ast.IntegerNode, *ast.FloatNode, *ast.BoolNode, *ast.StringNode, *ast.BytesNode, *ast.PredicateNode:
		return scalarShape, false
	}
	return unknownShape, true
}

// callValue describes what a call returns. provet's functions, and those
// its patches call, return values. Other functions, those of WithFunction,
// can return nil when their return type can hold it.
func callValue(n *ast.CallNode) (*shape, bool) {
	if !userFunction(n) {
		return scalarShape, false
	}
	t := n.Nature().Type
	return typeShape(t, 0), t == nil || nilKind(t)
}

// userFunction reports whether n calls a function of WithFunction rather
// than one of provet's, one its patches call, or a method.
func userFunction(n *ast.CallNode) bool {
	id, ok := n.Callee.(*ast.IdentifierNode)
	return ok && !strings.HasPrefix(id.Value, "$") && !providedFunctions()[id.Value]
}

// nilKind reports whether values of type t can be nil.
func nilKind(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Interface, reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.UnsafePointer:
		return true
	}
	return false
}

// typeShape describes the values of type t.
func typeShape(t reflect.Type, depth int) *shape {
	switch {
	case t == nil || depth > 8:
		return unknownShape
	case t == reflect.TypeFor[[]byte]():
		return scalarShape
	}
	switch t.Kind() {
	case reflect.Slice, reflect.Array:
		return listShape(typeShape(t.Elem(), depth+1), nilKind(t.Elem()))
	case reflect.Map:
		return &shape{kind: mapKind, item: typeShape(t.Elem(), depth+1), itemNil: nilKind(t.Elem())}
	case reflect.Interface, reflect.Pointer, reflect.Func, reflect.Chan, reflect.UnsafePointer:
		return unknownShape
	}
	return scalarShape
}

func (a *analyzer) builtinValue(n *ast.BuiltinNode, g guards) (*shape, bool) {
	first := func() *shape {
		if len(n.Arguments) == 0 {
			return unknownShape
		}
		s, _ := a.value(n.Arguments[0], g)
		return s
	}
	switch builtins[n.Name].result {
	case resultScalar:
		return scalarShape, false
	case resultValue:
		return unknownShape, false
	case resultScalars:
		return listShape(scalarShape, false), false
	case resultItems:
		item, itemNil := itemOf(first())
		return listShape(item, itemNil), false
	case resultItem:
		item, _ := itemOf(first())
		return item, true
	case resultScalarOrNil:
		return scalarShape, true
	case resultComputed:
		return a.computedValue(n, g, first)
	}
	return unknownShape, true
}

// computedValue describes what a builtin of resultComputed returns.
func (a *analyzer) computedValue(n *ast.BuiltinNode, g guards, first func() *shape) (*shape, bool) {
	switch n.Name {
	case "concat":
		var item *shape
		itemNil := false
		for _, arg := range n.Arguments {
			s, _ := a.value(arg, g)
			i, inil := itemOf(s)
			if item == nil {
				item = i
			} else {
				item = merge(item, i)
			}
			itemNil = itemNil || inil
		}
		if item == nil {
			item = unknownShape
		}
		return listShape(item, itemNil), false
	case "values":
		if s := first(); s.kind == mapKind {
			return listShape(s.item, s.itemNil), false
		}
		return listShape(unknownShape, true), false
	case "map":
		if len(n.Arguments) < 2 {
			return listShape(unknownShape, true), false
		}
		pred, ok := n.Arguments[1].(*ast.PredicateNode)
		if !ok {
			return listShape(unknownShape, true), false
		}
		a.scopes = append(a.scopes, a.scopeOf(n.Arguments[0], g))
		body, bodyNil := a.value(pred.Node, g)
		a.scopes = a.scopes[:len(a.scopes)-1]
		return listShape(body, bodyNil), false
	case "groupBy":
		item, itemNil := itemOf(first())
		return &shape{kind: mapKind, item: listShape(item, itemNil)}, false
	case "max", "min":
		// They return nil when their arguments are only empty lists. A
		// scalar, or a list literal with one, makes them return a value.
		return scalarShape, !slices.ContainsFunc(n.Arguments, func(arg ast.Node) bool {
			if list, ok := arg.(*ast.ArrayNode); ok {
				return slices.ContainsFunc(list.Nodes, func(item ast.Node) bool {
					s, _ := a.value(item, g)
					return s.kind == scalarKind
				})
			}
			s, _ := a.value(arg, g)
			return s.kind == scalarKind
		})
	case "reduce":
		if len(n.Arguments) >= 2 {
			if pred, ok := n.Arguments[1].(*ast.PredicateNode); ok {
				sc := a.reduceScope(n, pred, g)
				return sc.acc, sc.accNil
			}
		}
	}
	return unknownShape, true
}

// reduceScope describes the predicate of a reduce: its #acc starts as the
// initial value, or as the first item without one, then holds what the
// predicate returns.
func (a *analyzer) reduceScope(n *ast.BuiltinNode, pred *ast.PredicateNode, g guards) predicateScope {
	sc := a.scopeOf(n.Arguments[0], g)
	sc.acc, sc.accNil = sc.item, sc.itemNil
	if len(n.Arguments) > 2 {
		sc.acc, sc.accNil = a.value(n.Arguments[2], g)
	}
	for range 3 {
		a.scopes = append(a.scopes, sc)
		body, bodyNil := a.value(pred.Node, g)
		a.scopes = a.scopes[:len(a.scopes)-1]
		acc, accNil := merge(sc.acc, body), sc.accNil || bodyNil
		if sameShape(acc, sc.acc) && accNil == sc.accNil {
			return sc
		}
		sc.acc, sc.accNil = acc, accNil
	}
	sc.acc, sc.accNil = unknownShape, true
	return sc
}

// declare adds the variable n declares to the scope; restore removes it.
func (a *analyzer) declare(n *ast.VariableDeclaratorNode, g guards) (restore func()) {
	s, nilable := a.value(n.Value, g)
	if a.vars == nil {
		a.vars = map[string]variable{}
	}
	prev, had := a.vars[n.Name]
	a.vars[n.Name] = variable{shape: s, nilable: nilable}
	return func() {
		if had {
			a.vars[n.Name] = prev
		} else {
			delete(a.vars, n.Name)
		}
	}
}

// visit analyzes n, used as u, rejecting uses of values that can be nil
// where nil fails, and records what it reads of `this`.
func (a *analyzer) visit(n ast.Node, g guards, u use) error {
	a.step()
	switch n := n.(type) {
	case nil:
		return nil
	case *ast.NilNode, *ast.IntegerNode, *ast.FloatNode, *ast.BoolNode, *ast.StringNode, *ast.BytesNode, *ast.ConstantNode:
	case *ast.IdentifierNode:
		switch n.Value {
		case "now":
			a.use.now = true
		case ctxVar:
			a.use.ctx = true
		case "this":
			a.use.bare = true
		}
	case *ast.PointerNode:
		if n.Name == "" && len(a.scopes) > 0 {
			if rd := a.scopes[len(a.scopes)-1].read; rd != nil {
				// A bare # is read whole: its items can't be converted
				// partially.
				rd.add(nil, false)
			}
		}
	case *ast.ChainNode:
		return a.visit(n.Node, g, u)
	case *ast.MemberNode:
		if err := a.member(n, g); err != nil {
			return err
		}
	case *ast.SliceNode:
		if err := a.visit(n.Node, g, useNilOK); err != nil {
			return err
		}
		if _, baseNil := a.value(n.Node, g); baseNil && !n.Optional {
			return fmt.Errorf("%s can be nil, so slicing it fails; slice it with ?.[...], or check %s != nil first", text(n.Node), text(n.Node))
		}
		if err := errors.Join(a.visit(n.From, g, useValue), a.visit(n.To, g, useValue)); err != nil {
			return err
		}
	case *ast.BinaryNode:
		var err error
		switch n.Operator {
		case "==", "!=":
			err = errors.Join(a.compared(&n.Left, n.Right, g), a.compared(&n.Right, n.Left, g))
		case "??":
			err = errors.Join(a.visit(n.Left, g, useNilOK), a.visit(n.Right, g, u))
		case "&&", "and":
			err = errors.Join(a.visit(n.Left, g, useValue), a.visit(n.Right, g.with(a.asserts(n.Left, true)), useValue))
		case "||", "or":
			err = errors.Join(a.visit(n.Left, g, useValue), a.visit(n.Right, g.with(a.asserts(n.Left, false)), useValue))
		case "in":
			err = errors.Join(a.visit(n.Left, g, useValue), a.contains(n.Right, g))
		default:
			if !binaryOperators[n.Operator] {
				return fmt.Errorf("operator %s isn't supported in rules", n.Operator)
			}
			err = errors.Join(a.visit(n.Left, g, useValue), a.visit(n.Right, g, useValue))
		}
		if err != nil {
			return err
		}
	case *ast.UnaryNode:
		if !unaryOperators[n.Operator] {
			return fmt.Errorf("operator %s isn't supported in rules", n.Operator)
		}
		if err := a.visit(n.Node, g, useValue); err != nil {
			return err
		}
		if n.Operator == "-" && classOfType(n.Node.Type()) == uintClass {
			return fmt.Errorf("%s is unsigned, so negating it wraps around; subtract it from 0 or compare it instead", text(n.Node))
		}
	case *ast.ConditionalNode:
		if err := errors.Join(
			a.visit(n.Cond, g, useValue),
			a.visit(n.Exp1, g.with(a.asserts(n.Cond, true)), u),
			a.visit(n.Exp2, g.with(a.asserts(n.Cond, false)), u)); err != nil {
			return err
		}
	case *ast.CallNode:
		if err := a.call(n, g); err != nil {
			return err
		}
	case *ast.BuiltinNode:
		if err := a.builtin(n, g); err != nil {
			return err
		}
	case *ast.PredicateNode:
		return a.visit(n.Node, g, useValue)
	case *ast.VariableDeclaratorNode:
		if err := a.visit(n.Value, g, useNilOK); err != nil {
			return err
		}
		restore := a.declare(n, g)
		err := a.visit(n.Expr, g, u)
		restore()
		return err
	case *ast.SequenceNode:
		var errs []error
		for i, node := range n.Nodes {
			if i == len(n.Nodes)-1 {
				errs = append(errs, a.visit(node, g, u))
			} else {
				errs = append(errs, a.visit(node, g, useNilOK))
			}
		}
		return errors.Join(errs...)
	case *ast.ArrayNode:
		var errs []error
		for _, node := range n.Nodes {
			errs = append(errs, a.visit(node, g, useNilOK))
		}
		if err := errors.Join(errs...); err != nil {
			return err
		}
	case *ast.MapNode:
		var errs []error
		for _, node := range n.Pairs {
			pair := node.(*ast.PairNode)
			errs = append(errs, a.visit(pair.Key, g, useValue), a.visit(pair.Value, g, useNilOK))
		}
		if err := errors.Join(errs...); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%s: unsupported expression (%T)", n, n)
	}
	if u == useValue {
		if _, nilable := a.value(n, g); nilable {
			return nilError(n)
		}
	}
	return nil
}

// text renders n as an expression for error messages.
func text(n ast.Node) string {
	switch n := n.(type) {
	case *ast.PointerNode:
		return "#" + n.Name
	case *ast.ChainNode:
		return text(n.Node)
	case *ast.MemberNode:
		dot := "."
		if n.Optional {
			dot = "?."
		}
		base := text(n.Node)
		switch n.Node.(type) {
		case *ast.BinaryNode, *ast.ConditionalNode:
			base = "(" + base + ")"
		}
		if name, ok := n.Property.(*ast.StringNode); ok {
			return base + dot + name.Value
		}
		if n.Optional {
			return base + "?.[" + n.Property.String() + "]"
		}
		return base + "[" + n.Property.String() + "]"
	}
	return n.String()
}

// property renders what a member node reads: a name, or an index or key.
func property(n ast.Node) string {
	if name, ok := n.(*ast.StringNode); ok {
		return name.Value
	}
	return "[" + n.String() + "]"
}

func nilError(n ast.Node) error {
	if _, ok := n.(*ast.NilNode); ok {
		return errors.New("nil is used as a value where it fails; nil can only be compared (== or !=)")
	}
	text := text(n)
	switch n.(type) {
	case *ast.MemberNode, *ast.ChainNode, *ast.IdentifierNode, *ast.PointerNode:
		return fmt.Errorf("%s can be unset (nil); compare it, give it a default with ??, or check %s != nil first", text, text)
	}
	return fmt.Errorf("%s can be nil; compare it, give it a default with ??, or check it isn't nil first", text)
}

// member analyzes a read of a field, list item or map value. Reads of
// `this` and # through fields, list items and map values are recorded;
// anything else read through is read whole.
func (a *analyzer) member(n *ast.MemberNode, g guards) error {
	if r, ok := a.ref(n); ok {
		if err := a.chain(n, g); err != nil {
			return err
		}
		if rd := a.reads(r); rd != nil {
			rd.add(r.path, false)
		}
		return nil
	}
	if err := a.visit(n.Node, g, useNilOK); err != nil {
		return err
	}
	if _, baseNil := a.value(n.Node, g); baseNil && !n.Optional {
		if n.Method {
			return fmt.Errorf("%s can be unset (nil), so calling methods on it fails; check %s != nil first", text(n.Node), text(n.Node))
		}
		return readNilError(n)
	}
	return a.visit(n.Property, g, useValue)
}

func readNilError(n *ast.MemberNode) error {
	return fmt.Errorf("%s can be unset (nil), so reading %s from it fails; read it with ?., or check %s != nil first", text(n.Node), property(n.Property), text(n.Node))
}

// chain checks the objects a chain of reads (see ref) reads through, and the
// keys and indexes it reads them with.
func (a *analyzer) chain(n ast.Node, g guards) error {
	switch n := n.(type) {
	case *ast.ChainNode:
		return a.chain(n.Node, g)
	case *ast.MemberNode:
		if err := a.chain(n.Node, g); err != nil {
			return err
		}
		if _, baseNil := a.value(n.Node, g); baseNil && !n.Optional {
			name, _ := memberName(n)
			if r, _ := a.ref(n.Node); name == "" || slices.Contains(r.path, itemStep) {
				return readNilError(n)
			}
			object := text(n.Node)
			return fmt.Errorf("%s can be unset, so reading %s from it fails; read it with %s?.%s, or check %s != nil first",
				object, name, object, name, object)
		}
		return a.visit(n.Property, g, useValue)
	}
	return nil
}

// call analyzes calls of functions and methods. Methods can't be called on
// values that can be nil, even with ?., which Expr doesn't apply to every
// method call.
func (a *analyzer) call(n *ast.CallNode, g guards) error {
	if m, ok := n.Callee.(*ast.MemberNode); ok && m.Method {
		if err := a.visit(m.Node, g, useNilOK); err != nil {
			return err
		}
		if _, baseNil := a.value(m.Node, g); baseNil {
			return fmt.Errorf("%s can be unset (nil), so calling %s on it fails, even with ?.; check %s != nil first", text(m.Node), property(m.Property), text(m.Node))
		}
		if name, _ := m.Property.(*ast.StringNode); name != nil && name.Value == "Local" && derefType(m.Node.Type()) == timeType {
			return fmt.Errorf("%s.Local() isn't supported in rules: it converts to the time zone of the host", text(m.Node))
		}
	}
	var errs []error
	for _, arg := range n.Arguments {
		errs = append(errs, a.visit(arg, g, useValue))
	}
	if id, ok := n.Callee.(*ast.IdentifierNode); ok {
		errs = append(errs, numberArgs(id.Value, n.Arguments))
		if id.Value == "unique" && len(n.Arguments) == 1 {
			errs = append(errs, a.items(n.Arguments[0], "unique", false, g), uniqueItems(n.Arguments[0]))
		}
	}
	return errors.Join(errs...)
}

// numberArgs rejects arguments of provet's functions that take a float or
// an int whose values can be numbers of another kind: Expr's checker lets
// integers of any kind fill those parameters, and only converts integer
// literals to floats.
func numberArgs(fn string, args []ast.Node) error {
	var floats, ints []ast.Node
	switch fn {
	case "isNan":
		floats = args
	case "isInf":
		floats, ints = args[:min(len(args), 1)], args[min(len(args), 1):]
	case "isIp", "isIpPrefix":
		ints = args[min(len(args), 1):]
	}
	for _, arg := range floats {
		if bad, class := wrongNumber(arg, true); bad != nil {
			return fmt.Errorf("%s takes a float, but %s is %s; convert it with float(...), or write a float such as 0.0", fn, text(bad), class)
		}
	}
	for _, arg := range ints {
		if bad, class := wrongNumber(arg, false); bad != nil {
			return fmt.Errorf("%s takes an int, but %s is %s; convert it with int(...)", fn, text(bad), class)
		}
	}
	return nil
}

// wrongNumber returns the part of n, the argument of a parameter that takes
// a float or a signed int, whose values are numbers of another kind, and
// what they are. ?? and conditionals give values of either side. Integer
// literals passed as floats are converted by Expr's checker.
func wrongNumber(n ast.Node, float bool) (ast.Node, string) {
	switch m := n.(type) {
	case *ast.BinaryNode:
		if m.Operator == "??" {
			if bad, class := wrongNumber(m.Left, float); bad != nil {
				return bad, class
			}
			return wrongNumber(m.Right, float)
		}
	case *ast.ConditionalNode:
		if bad, class := wrongNumber(m.Exp1, float); bad != nil {
			return bad, class
		}
		return wrongNumber(m.Exp2, float)
	}
	t := n.Nature().Type
	if t == nil {
		return nil, ""
	}
	switch k := t.Kind(); {
	case k == reflect.Float32 || k == reflect.Float64:
		if !float {
			return n, "a float"
		}
	case classOfType(t) == uintClass:
		return n, "an unsigned int"
	case classOfType(t) == intClass && float && !floatLiteral(n):
		return n, "an int"
	}
	return nil, ""
}

// floatLiteral reports whether n is a number literal that Expr's checker
// converted to a float, maybe negated or combined with others by +, - and *.
func floatLiteral(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.FloatNode:
		return true
	case *ast.UnaryNode:
		return floatLiteral(n.Node)
	case *ast.BinaryNode:
		return (n.Operator == "+" || n.Operator == "-" || n.Operator == "*") && floatLiteral(n.Left) && floatLiteral(n.Right)
	}
	return false
}

func derefType(t reflect.Type) reflect.Type {
	if t != nil && t.Kind() == reflect.Pointer {
		return t.Elem()
	}
	return t
}

// items rejects arg if fn fails on its items when they can be nil.
func (a *analyzer) items(arg ast.Node, fn string, deep bool, g guards) error {
	s, _ := a.value(arg, g)
	if !itemsCanBeNil(s, deep) {
		return nil
	}
	if s.kind == unknownKind {
		return fmt.Errorf("%s can be a list with null items, which %s fails on; it only takes values of known shape", text(arg), fn)
	}
	return fmt.Errorf("the items of %s can be nil, which %s fails on; give them a default with ?? first", text(arg), fn)
}

// timeType is the type of Timestamps and of now in expressions.
var timeType = reflect.TypeFor[time.Time]()

// builtin analyzes calls of builtins. A list of messages iterated by a
// predicate that doesn't return its items, or passed to len, is not read
// whole: only what the predicate reads of each item is. Nor are maps passed
// to len or keys, or whose values such a predicate iterates with values.
func (a *analyzer) builtin(n *ast.BuiltinNode, g guards) error {
	info, known := builtins[n.Name]
	switch {
	case info.rejected != "":
		return errors.New(info.rejected)
	case !known:
		info.lists, info.deep = -1, true
	case n.Name == "date":
		if err := checkDate(n); err != nil {
			return err
		}
	}
	if len(n.Arguments) == 0 {
		return nil
	}
	var pred *ast.PredicateNode
	if len(n.Arguments) >= 2 && info.predicate {
		pred, _ = n.Arguments[1].(*ast.PredicateNode)
	}
	switch {
	case n.Name == "sortBy" && pred != nil:
		if err := sortKey(pred.Node); err != nil {
			return err
		}
	case n.Name == "uniq" && len(n.Arguments) == 1:
		if err := uniqItems(n.Arguments[0]); err != nil {
			return err
		}
	}
	if pred == nil && (n.Name != "len" || len(n.Arguments) != 1) {
		if n.Name == "keys" && len(n.Arguments) == 1 {
			if _, ok, err := a.itemsRead(n.Arguments[0], g); ok {
				return err
			}
		}
		var errs []error
		for i, arg := range n.Arguments {
			if _, ok := arg.(*ast.PredicateNode); ok {
				return fmt.Errorf("%s: predicates of builtin %s aren't supported in rules", text(arg), n.Name)
			}
			errs = append(errs, a.visit(arg, g, useValue))
			if info.lists < 0 || i < info.lists {
				errs = append(errs, a.items(arg, n.Name, info.deep, g))
			}
		}
		return errors.Join(errs...)
	}
	coll := n.Arguments[0]
	scope := a.scopeOf(coll, g)
	tracked := false
	if pred == nil || info.partial {
		items := coll
		if v, ok := coll.(*ast.BuiltinNode); ok && v.Name == "values" && len(v.Arguments) == 1 && pred != nil {
			items = v.Arguments[0]
		}
		rd, ok, err := a.itemsRead(items, g)
		if err != nil {
			return err
		}
		scope.read, tracked = rd, ok
	}
	if !tracked {
		if err := a.visit(coll, g, useValue); err != nil {
			return err
		}
	}
	if pred == nil {
		return nil
	}
	body, rest := useValue, useValue
	switch n.Name {
	case "map":
		body = useNilOK
	case "reduce":
		// What the predicate returns, and the initial value, become #acc
		// and the result, which carry whether they can be nil.
		sc := a.reduceScope(n, pred, g)
		scope.acc, scope.accNil = sc.acc, sc.accNil
		body, rest = useNilOK, useNilOK
	}
	a.scopes = append(a.scopes, scope)
	err := a.visit(pred.Node, g, body)
	a.scopes = a.scopes[:len(a.scopes)-1]
	errs := []error{err}
	for _, arg := range n.Arguments[2:] {
		errs = append(errs, a.visit(arg, g, rest))
	}
	return errors.Join(errs...)
}

// sortKey rejects keys of sortBy that can be unsigned integers, which Expr
// orders as ints.
func sortKey(key ast.Node) error {
	const convert = "convert the key with int(...), which fails for values above 2^63-1"
	switch classOfType(key.Type()) {
	case uintClass:
		return errors.New("sortBy can't order unsigned keys; " + convert)
	case anyClass:
		return errors.New("sortBy can't order keys of unknown type, which can be unsigned; " + convert)
	}
	return nil
}

// uniqItems rejects lists whose items are lists or maps, which uniq can't
// compare.
func uniqItems(list ast.Node) error {
	listOrMap := func(t reflect.Type) bool {
		if t == nil {
			return false
		}
		switch t.Kind() {
		case reflect.Map:
			return true
		case reflect.Slice, reflect.Array:
			return t != reflect.TypeFor[[]byte]()
		}
		return false
	}
	var found bool
	if lit, ok := list.(*ast.ArrayNode); ok {
		found = slices.ContainsFunc(lit.Nodes, func(item ast.Node) bool { return listOrMap(item.Nature().Type) })
	} else if nt := list.Nature(); nt.Kind == reflect.Slice || nt.Kind == reflect.Array {
		found = listOrMap(nt.Elem(nil).Type)
	}
	if found {
		return fmt.Errorf("the items of %s are lists, maps or messages, which uniq can't compare; it takes numbers, strings, bytes, bools, timestamps and durations", text(list))
	}
	return nil
}

// uniqueItems rejects values that aren't lists, and lists whose items
// unique can't compare. Items of unknown type, such as those of
// google.protobuf.Value, are left for unique to check when it runs.
func uniqueItems(list ast.Node) error {
	nt := list.Nature()
	if t := nt.Type; t != nil && t.Kind() != reflect.Interface && (t == reflect.TypeFor[[]byte]() || nt.Kind != reflect.Slice && nt.Kind != reflect.Array) {
		return fmt.Errorf("unique takes a list, but %s is %s", text(list), t)
	}
	var found string
	if lit, ok := list.(*ast.ArrayNode); ok {
		for _, item := range lit.Nodes {
			if found = notUnique(item.Nature().Type); found != "" {
				break
			}
		}
	} else if nt.Kind == reflect.Slice || nt.Kind == reflect.Array {
		found = notUnique(nt.Elem(nil).Type)
	}
	if found != "" {
		return fmt.Errorf("the items of %s are %s, which unique can't compare; it takes ints, uints, floats, strings, bytes and bools", text(list), found)
	}
	return nil
}

// notUnique describes values of type t if unique can't compare them, and
// returns "" if it can or t is unknown.
func notUnique(t reflect.Type) string {
	switch {
	case t == nil || t.Kind() == reflect.Interface:
		return ""
	case t == timeType:
		return "timestamps"
	case t == reflect.TypeFor[time.Duration]():
		return "durations"
	}
	switch t {
	case reflect.TypeFor[int](), reflect.TypeFor[uint](), reflect.TypeFor[float64](), reflect.TypeFor[string](),
		reflect.TypeFor[[]byte](), reflect.TypeFor[bool]():
		return ""
	}
	switch t.Kind() {
	case reflect.Map:
		return "maps or messages"
	case reflect.Slice, reflect.Array:
		return "lists"
	}
	return "of type " + t.String()
}

// checkDate rejects date with a time zone, which loads the time zone
// database of the host, and with arguments that are locations. It allows
// the UTC location compile passes first, so that dates without a zone parse
// as UTC wherever the rule runs.
func checkDate(n *ast.BuiltinNode) error {
	args := n.Arguments
	if len(args) > 0 {
		if c, ok := args[0].(*ast.ConstantNode); ok && c.Value == time.UTC {
			args = args[1:]
		}
	}
	if len(args) > 2 {
		return errors.New("date with a time zone isn't supported in rules: " + hostTimeZone)
	}
	for _, arg := range args {
		if derefType(arg.Type()) == reflect.TypeFor[time.Location]() {
			return fmt.Errorf("%s: date takes a string and an optional layout, not a location", text(arg))
		}
	}
	return nil
}

// compared analyzes an operand of == or != compared with other. Values that
// can be nil are fine there; when other isn't nil, they are wrapped.
func (a *analyzer) compared(operand *ast.Node, other ast.Node, g guards) error {
	if _, ok := (*operand).(*ast.NilNode); ok {
		return nil
	}
	if _, ok := other.(*ast.NilNode); ok {
		if r, ok := a.ref(*operand); ok {
			if err := a.chain(*operand, g); err != nil {
				return err
			}
			if rd := a.reads(r); rd != nil && len(r.path) > 0 {
				// Items and values nothing reads convert to nil, so
				// reading whether one is set reads it whole.
				rd.add(r.path, r.path[len(r.path)-1] != itemStep)
				return nil
			}
		}
		return a.visit(*operand, g, useNilCompare)
	}
	if _, nilable := a.value(*operand, g); nilable {
		a.wraps = append(a.wraps, operand)
		return a.visit(*operand, g, useNilOK)
	}
	return a.visit(*operand, g, useValue)
}

// asserts returns the keys of the values n being truth shows not to be nil.
func (a *analyzer) asserts(n ast.Node, truth bool) []string {
	a.step()
	switch n := n.(type) {
	case *ast.BinaryNode:
		switch n.Operator {
		case "==", "!=":
			if (n.Operator == "!=") != truth {
				return nil
			}
			other := n.Left
			if _, ok := n.Left.(*ast.NilNode); ok {
				other = n.Right
			} else if _, ok := n.Right.(*ast.NilNode); !ok {
				return nil
			}
			return a.chainKeys(other)
		case "&&", "and":
			if truth {
				return append(a.asserts(n.Left, true), a.asserts(n.Right, true)...)
			}
			return intersect(a.asserts(n.Left, false), a.asserts(n.Right, false))
		case "||", "or":
			if truth {
				return intersect(a.asserts(n.Left, true), a.asserts(n.Right, true))
			}
			return append(a.asserts(n.Left, false), a.asserts(n.Right, false)...)
		}
	case *ast.UnaryNode:
		if n.Operator == "!" || n.Operator == "not" {
			return a.asserts(n.Node, !truth)
		}
	}
	return nil
}

// chainKeys returns the keys of n and of the objects it reads through: a
// read that is not nil went through objects that are not nil either.
func (a *analyzer) chainKeys(n ast.Node) []string {
	var keys []string
	for n != nil {
		if k, ok := a.key(n); ok {
			keys = append(keys, k)
		}
		switch m := n.(type) {
		case *ast.ChainNode:
			n = m.Node
		case *ast.MemberNode:
			n = m.Node
		default:
			n = nil
		}
	}
	return keys
}

func intersect(a, b []string) []string {
	return slices.DeleteFunc(a, func(k string) bool { return !slices.Contains(b, k) })
}

// ref is a chain of reads of fields, list items and map values, such as
// this.a.b, #.a or this.m[k].c: from root, `this` (0) or the # of predicate
// scope root-1, the steps in path, which are field names or itemStep. It is
// what partial conversion tracks.
type ref struct {
	root int
	path []string
}

// itemStep is the step of a ref that reads an item of a list or a value of
// a map, whatever the index or key.
const itemStep = "[]"

func (a *analyzer) ref(n ast.Node) (ref, bool) {
	switch n := n.(type) {
	case *ast.IdentifierNode:
		if n.Value == "this" {
			return ref{}, true
		}
		if name, ok := strings.CutPrefix(n.Value, thisPrefix); ok && a.this.kind == messageKind && a.this.md.Fields().ByName(protoreflect.Name(name)) != nil {
			return ref{path: []string{name}}, true
		}
	case *ast.PointerNode:
		if n.Name == "" && len(a.scopes) > 0 {
			return ref{root: len(a.scopes)}, true
		}
	case *ast.ChainNode:
		return a.ref(n.Node)
	case *ast.MemberNode:
		if n.Method {
			return ref{}, false
		}
		r, ok := a.ref(n.Node)
		if !ok {
			return ref{}, false
		}
		step, named := memberName(n)
		switch s := a.refShape(r); s.kind {
		case messageKind:
			if !named || s.md.Fields().ByName(protoreflect.Name(step)) == nil {
				return ref{}, false
			}
		case listKind, mapKind:
			step = itemStep
		default:
			return ref{}, false
		}
		r.path = append(slices.Clip(r.path), step)
		return r, true
	}
	return ref{}, false
}

// refShape describes the values r reads.
func (a *analyzer) refShape(r ref) *shape {
	s := a.this
	if r.root > 0 {
		s = a.scopes[r.root-1].item
	}
	for _, step := range r.path {
		if step == itemStep {
			s = s.item
		} else {
			s = fieldShape(s.md.Fields().ByName(protoreflect.Name(step)))
		}
	}
	return s
}

// memberName returns the field a member node reads, if it is a constant.
func memberName(m *ast.MemberNode) (string, bool) {
	if m.Method {
		return "", false
	}
	prop, ok := m.Property.(*ast.StringNode)
	if !ok {
		return "", false
	}
	return prop.Value, true
}

// reads returns the read r is recorded in, nil when not tracked.
func (a *analyzer) reads(r ref) *read {
	if r.root > 0 {
		return a.scopes[r.root-1].read
	}
	return &a.use.reads
}

// itemsRead analyzes a use of coll, a list or map, that reads its items
// only through predicates or not at all. When coll is a ref, it returns
// what is read of the items, nil when not tracked, and reports true: coll
// isn't read whole. Otherwise the caller analyzes coll as a value.
func (a *analyzer) itemsRead(coll ast.Node, g guards) (*read, bool, error) {
	r, ok := a.ref(coll)
	if !ok || r.root > 0 && len(r.path) == 0 {
		return nil, false, nil
	}
	s, collNil := a.value(coll, g)
	if s.kind != listKind && s.kind != mapKind {
		return nil, false, nil
	}
	if err := a.chain(coll, g); err != nil {
		return nil, true, err
	}
	if collNil {
		return nil, true, nilError(coll)
	}
	if rd := a.reads(r); rd != nil {
		return rd.itemsAt(r.path), true, nil
	}
	return nil, true, nil
}

// contains analyzes coll, the right operand of in, which only reads the
// keys of maps.
func (a *analyzer) contains(coll ast.Node, g guards) error {
	if s, _ := a.value(coll, g); s.kind == mapKind {
		if _, ok, err := a.itemsRead(coll, g); ok {
			return err
		}
	}
	return a.visit(coll, g, useValue)
}

// flattenThis rewrites this.<field> into the variable "this.<field>".
type flattenThis struct {
	fields map[string]bool
}

func (f flattenThis) Visit(node *ast.Node) {
	m, ok := (*node).(*ast.MemberNode)
	if !ok {
		return
	}
	if id, ok := m.Node.(*ast.IdentifierNode); !ok || id.Value != "this" {
		return
	}
	if name, ok := memberName(m); ok && f.fields[name] {
		// The variable keeps the type of the read, for the nodes that are
		// not checked again, under calls typed by patches.
		id := &ast.IdentifierNode{Value: thisPrefix + name}
		id.SetNature(*m.Nature())
		ast.Patch(node, id)
	}
}
