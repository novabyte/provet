// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"reflect"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/builtin"
	"github.com/expr-lang/expr/checker/nature"
	"github.com/expr-lang/expr/vm/runtime"
)

// builtinFunctions are the functions provet adds to Expr: Protovalidate's
// CEL extension functions, bytesToString, and the checked integer
// arithmetic that replaces +, - and * on two ints or two uints, so overflows
// fail like they do in CEL instead of wrapping around, and $any, which
// hides the static type of values that can be nil where they are compared.
// The functions starting with $ are for provet's patches of the tree:
// expressions can't call them, as compile rejects names starting with $
// before it patches.
func builtinFunctions() []expr.Option {
	str := func(name string, fn func(string) bool) expr.Option {
		return expr.Function(name, func(p ...any) (any, error) {
			s, err := arg[string](name, p, 0, "a string")
			if err != nil {
				return nil, err
			}
			return fn(s), nil
		}, new(func(string) bool))
	}
	opts := []expr.Option{
		str("isEmail", isEmail),
		str("isHostname", isHostname),
		str("isUri", isURI),
		str("isUriRef", isURIRef),
		expr.Function("isIp", func(p ...any) (any, error) {
			s, err := arg[string]("isIp", p, 0, "a string")
			version := 0
			if err == nil && len(p) > 1 {
				version, err = arg[int]("isIp", p, 1, "an int")
			}
			if err != nil {
				return nil, err
			}
			return isIP(s, version), nil
		}, new(func(string) bool), new(func(string, int) bool)),
		expr.Function("isIpPrefix", func(p ...any) (any, error) {
			s, err := arg[string]("isIpPrefix", p, 0, "a string")
			version, strict := 0, false
			for i := 1; i < len(p) && err == nil; i++ {
				if b, ok := p[i].(bool); ok {
					strict = b
				} else {
					version, err = arg[int]("isIpPrefix", p, i, "an int or a bool")
				}
			}
			if err != nil {
				return nil, err
			}
			return isIPPrefix(s, version, strict), nil
		}, new(func(string) bool), new(func(string, int) bool), new(func(string, bool) bool), new(func(string, int, bool) bool)),
		expr.Function("isHostAndPort", func(p ...any) (any, error) {
			s, err := arg[string]("isHostAndPort", p, 0, "a string")
			var port bool
			if err == nil {
				port, err = arg[bool]("isHostAndPort", p, 1, "a bool")
			}
			if err != nil {
				return nil, err
			}
			return isHostAndPort(s, port), nil
		}, new(func(string, bool) bool)),
		expr.Function("isNan", func(p ...any) (any, error) {
			f, err := arg[float64]("isNan", p, 0, "a float")
			if err != nil {
				return nil, err
			}
			return math.IsNaN(f), nil
		}, new(func(float64) bool)),
		expr.Function("isInf", func(p ...any) (any, error) {
			f, err := arg[float64]("isInf", p, 0, "a float")
			sign := 0
			if err == nil && len(p) > 1 {
				sign, err = arg[int]("isInf", p, 1, "an int")
			}
			if err != nil {
				return nil, err
			}
			return math.IsInf(f, sign), nil
		}, new(func(float64) bool), new(func(float64, int) bool)),
		expr.Function("unique", func(p ...any) (any, error) { return uniqueValues(p[0]) }, new(func(any) bool)),
		expr.Function("bytesToString", func(p ...any) (any, error) {
			b, err := arg[[]byte]("bytesToString", p, 0, "bytes")
			if err != nil {
				return nil, err
			}
			if !utf8.Valid(b) {
				return nil, errors.New("bytesToString: invalid UTF-8")
			}
			return string(b), nil
		}, new(func([]byte) string)),
		expr.Function("$any", func(p ...any) (any, error) { return p[0], nil }, new(func(any) any)),
		expr.Function("$add", checkedAdd, new(func(int, int) int), new(func(uint, uint) uint)),
		expr.Function("$sub", checkedSub, new(func(int, int) int), new(func(uint, uint) uint)),
		expr.Function("$mul", checkedMul, new(func(int, int) int), new(func(uint, uint) uint)),
		expr.Operator("+", "$add"),
		expr.Operator("-", "$sub"),
		expr.Operator("*", "$mul"),
		expr.WithContext(ctxVar),
		expr.Patch(utcDates{}),
	}
	for name, fn := range aggregateFuncs {
		opts = append(opts, expr.Function(name, fn))
	}
	return opts
}

// utcDates passes the UTC location to date, as expr.Timezone("UTC") does,
// so that dates without a zone parse as UTC wherever rules run. Unlike
// expr.Timezone, it types the nodes it makes: Expr's checker doesn't visit
// them again under a method call it typed before, as in date(s).Hour().
type utcDates struct{}

func (utcDates) Visit(node *ast.Node) {
	b, ok := (*node).(*ast.BuiltinNode)
	if !ok || b.Name != "date" {
		return
	}
	loc := &ast.ConstantNode{Value: time.UTC}
	loc.SetType(reflect.TypeOf(time.UTC))
	date := &ast.BuiltinNode{Name: "date", Arguments: append([]ast.Node{loc}, b.Arguments...)}
	date.SetNature(*b.Nature())
	ast.Patch(node, date)
}

// ctxVar is the variable that holds the context of the Validate call, which
// Expr passes to functions that take a context.Context first.
const ctxVar = "$ctx"

// arg returns argument i of the function fn, which takes want there. The
// checker only lets values of unknown type, such as those of
// google.protobuf.Value, be of another type.
func arg[T any](fn string, p []any, i int, want string) (T, error) {
	v, ok := p[i].(T)
	if !ok {
		got := "nil"
		if p[i] != nil {
			got = fmt.Sprintf("%T", p[i])
		}
		return v, fmt.Errorf("%s: argument %d is %s, wanted %s", fn, i+1, got, want)
	}
	return v, nil
}

// uniqueValues reports whether the items of list differ, comparing them as
// CEL does: integers and floats as numbers, NaN equal to nothing, and bytes
// never equal to strings.
func uniqueValues(list any) (bool, error) {
	switch list := list.(type) {
	case []any:
		var seen uniqSet
		for _, v := range list {
			if dup, err := seen.addUnique(v, len(list)); dup || err != nil {
				return false, err
			}
		}
		return true, nil
	case []string:
		seen := make(map[string]struct{}, len(list))
		for _, s := range list {
			if !insert(&seen, s, 0) {
				return false, nil
			}
		}
		return true, nil
	case []int:
		seen := make(map[int]struct{}, len(list))
		for _, n := range list {
			if !insert(&seen, n, 0) {
				return false, nil
			}
		}
		return true, nil
	}
	rv := reflect.ValueOf(list)
	if k := rv.Kind(); k != reflect.Slice && k != reflect.Array || rv.Type() == reflect.TypeFor[[]byte]() {
		return false, fmt.Errorf("unique takes a list, not %T", list)
	}
	var seen uniqSet
	for i := range rv.Len() {
		if dup, err := seen.addUnique(rv.Index(i).Interface(), rv.Len()); dup || err != nil {
			return false, err
		}
	}
	return true, nil
}

// addUnique adds v, an item of unique, to s, and reports whether s held an
// item equal to it. size is the number of items, to size the sets.
func (s *uniqSet) addUnique(v any, size int) (dup bool, err error) {
	switch v.(type) {
	case string, []byte, bool, float64, float32, int, uint, int64, int32, int16, int8, uint64, uint32, uint16, uint8:
		return !s.add(v, size), nil
	}
	return false, fmt.Errorf("unique can't compare items of type %T; it takes ints, uints, floats, strings, bytes and bools", v)
}

var (
	errIntOverflow  = errors.New("integer overflow")
	errUintOverflow = errors.New("unsigned integer overflow")
	errDivideByZero = errors.New("integer divide by zero")
)

func checkedAdd(p ...any) (any, error) {
	switch a := p[0].(type) {
	case int:
		b := p[1].(int)
		c := a + b
		if b > 0 && c < a || b < 0 && c > a {
			return nil, errIntOverflow
		}
		return c, nil
	case uint:
		c, carry := bits.Add(a, p[1].(uint), 0)
		if carry != 0 {
			return nil, errUintOverflow
		}
		return c, nil
	}
	return nil, fmt.Errorf("+: unsupported operands %T and %T", p[0], p[1])
}

func checkedSub(p ...any) (any, error) {
	switch a := p[0].(type) {
	case int:
		b := p[1].(int)
		c := a - b
		if b > 0 && c > a || b < 0 && c < a {
			return nil, errIntOverflow
		}
		return c, nil
	case uint:
		c, borrow := bits.Sub(a, p[1].(uint), 0)
		if borrow != 0 {
			return nil, errUintOverflow
		}
		return c, nil
	}
	return nil, fmt.Errorf("-: unsupported operands %T and %T", p[0], p[1])
}

func checkedMul(p ...any) (any, error) {
	switch a := p[0].(type) {
	case int:
		b := p[1].(int)
		if a == 0 || b == 0 {
			return 0, nil
		}
		c := a * b
		if c/b != a || a == -1 && b == math.MinInt || b == -1 && a == math.MinInt {
			return nil, errIntOverflow
		}
		return c, nil
	case uint:
		hi, lo := bits.Mul(a, p[1].(uint))
		if hi != 0 {
			return nil, errUintOverflow
		}
		return lo, nil
	}
	return nil, fmt.Errorf("*: unsupported operands %T and %T", p[0], p[1])
}

// Expr's runtime compares, divides, indexes and computes with unsigned
// integers by converting them to int, so values of 2^63 and more turn
// negative: 2^64-1 <= 100 holds, equals -1, and 2^64-1 + 0 is -1.
// unsignedOps rewrites the operators and builtins that can meet unsigned
// integers into calls of the functions below, which treat integers as
// numbers and leave other values to Expr. It calls most of them as
// constants of types Expr calls without allocating; they panic to fail,
// which vm.Run turns into an error.

var comparisonFuncs = map[string]func(a, b any) bool{
	"<":  compareFunc(func(c int) bool { return c < 0 }, runtime.Less),
	"<=": compareFunc(func(c int) bool { return c <= 0 }, runtime.LessOrEqual),
	">":  compareFunc(func(c int) bool { return c > 0 }, runtime.More),
	">=": compareFunc(func(c int) bool { return c >= 0 }, runtime.MoreOrEqual),
	"==": compareFunc(func(c int) bool { return c == 0 }, runtime.Equal),
	"!=": compareFunc(func(c int) bool { return c != 0 }, func(a, b any) bool { return !runtime.Equal(a, b) }),
}

// aggregateFuncs replace the builtins of the same name, which take any
// number of arguments.
var aggregateFuncs = map[string]func(...any) (any, error){
	"$max":  extreme("max", func(best, v any) bool { return less(best, v) }),
	"$min":  extreme("min", func(best, v any) bool { return less(v, best) }),
	"$sort": sortList,
}

// integer reads v if it is an integer: signed ones in i, unsigned ones in u.
func integer(v any) (i int64, u uint64, unsigned, ok bool) {
	switch v := v.(type) {
	case int:
		return int64(v), 0, false, true
	case uint:
		return 0, uint64(v), true, true
	case int64:
		return v, 0, false, true
	case int32:
		return int64(v), 0, false, true
	case int16:
		return int64(v), 0, false, true
	case int8:
		return int64(v), 0, false, true
	case uint64:
		return 0, v, true, true
	case uint32:
		return 0, uint64(v), true, true
	case uint16:
		return 0, uint64(v), true, true
	case uint8:
		return 0, uint64(v), true, true
	}
	return 0, 0, false, false
}

// compareIntegers compares a and b as numbers if both are integers.
func compareIntegers(a, b any) (int, bool) {
	ai, au, aUnsigned, ok := integer(a)
	if !ok {
		return 0, false
	}
	bi, bu, bUnsigned, ok := integer(b)
	if !ok {
		return 0, false
	}
	switch {
	case !aUnsigned && !bUnsigned:
		return cmp.Compare(ai, bi), true
	case aUnsigned && bUnsigned:
		return cmp.Compare(au, bu), true
	case aUnsigned:
		if bi < 0 {
			return 1, true
		}
		return cmp.Compare(au, uint64(bi)), true
	}
	if ai < 0 {
		return -1, true
	}
	return cmp.Compare(uint64(ai), bu), true
}

func compareFunc(holds func(int) bool, fallback func(a, b any) bool) func(a, b any) bool {
	return func(a, b any) bool {
		if c, ok := compareIntegers(a, b); ok {
			return holds(c)
		}
		return fallback(a, b)
	}
}

func less(a, b any) bool {
	if c, ok := compareIntegers(a, b); ok {
		return c < 0
	}
	return runtime.Less(a, b)
}

// modulo is a % b with the sign of a, as Go's %.
func modulo(a, b any) any {
	ai, au, aUnsigned, aok := integer(a)
	bi, bu, bUnsigned, bok := integer(b)
	if !aok || !bok {
		return runtime.Modulo(a, b)
	}
	am, neg := au, false
	if !aUnsigned {
		am, neg = magnitude(ai), ai < 0
	}
	bm := bu
	if !bUnsigned {
		bm = magnitude(bi)
	}
	if bm == 0 {
		panic(errDivideByZero)
	}
	r := am % bm
	if neg {
		return -int(r)
	}
	if r > math.MaxInt {
		panic(errIntOverflow)
	}
	return int(r)
}

func magnitude(i int64) uint64 {
	if i < 0 {
		return uint64(-(i + 1)) + 1
	}
	return uint64(i)
}

// inList is needle in haystack, comparing integers in lists as numbers.
func inList(needle, haystack any) bool {
	v := reflect.ValueOf(haystack)
	if k := v.Kind(); k != reflect.Slice && k != reflect.Array {
		return runtime.In(needle, haystack)
	}
	for i := range v.Len() {
		item := v.Index(i).Interface()
		if c, ok := compareIntegers(item, needle); ok {
			if c == 0 {
				return true
			}
		} else if runtime.Equal(item, needle) {
			return true
		}
	}
	return false
}

// toInt converts unsigned integers to int, failing for those int can't
// hold, and returns other values as they are.
func toInt(v any) any {
	if _, u, unsigned, ok := integer(v); ok && unsigned {
		if u > math.MaxInt {
			panic(errIntOverflow)
		}
		return int(u)
	}
	return v
}

// toIndex converts an unsigned index to int, those int can't hold to the
// largest int, which is out of range of any list or string.
func toIndex(v any) any {
	if _, u, unsigned, ok := integer(v); ok && unsigned {
		return int(min(u, math.MaxInt))
	}
	return v
}

// intValue is int(v), failing for unsigned integers int can't hold.
func intValue(v any) any {
	return builtin.Int(toInt(v))
}

// arithFuncs replace +, - and * where they can meet integers of both
// signs. Two uints give a checked uint, as $add, $sub and $mul do; other
// integers give their exact result as an int, failing when int can't hold
// it.
var arithFuncs = map[string]func(a, b any) any{
	"+": arithFunc('+', runtime.Add),
	"-": arithFunc('-', runtime.Subtract),
	"*": arithFunc('*', runtime.Multiply),
}

var addValues = arithFuncs["+"]

func arithFunc(op byte, fallback func(a, b any) any) func(a, b any) any {
	return func(a, b any) any {
		ai, au, aUnsigned, aok := integer(a)
		bi, bu, bUnsigned, bok := integer(b)
		switch {
		case !aok || !bok:
			return fallback(a, b)
		case aUnsigned && bUnsigned:
			return uintOp(op, au, bu)
		}
		an, am := signMagnitude(ai, au, aUnsigned)
		bn, bm := signMagnitude(bi, bu, bUnsigned)
		neg, mag, ok := exact(op, an, am, bn, bm)
		if !ok {
			panic(errIntOverflow)
		}
		return fitInt(neg, mag)
	}
}

func uintOp(op byte, a, b uint64) uint {
	var r, over uint64
	switch op {
	case '+':
		r, over = bits.Add64(a, b, 0)
	case '-':
		r, over = bits.Sub64(a, b, 0)
	default:
		over, r = bits.Mul64(a, b)
	}
	if over != 0 {
		panic(errUintOverflow)
	}
	return uint(r)
}

func addInts(a, b int) int {
	c := a + b
	if b > 0 && c < a || b < 0 && c > a {
		panic(errIntOverflow)
	}
	return c
}

// signMagnitude returns an integer integer read as a sign and a magnitude.
func signMagnitude(i int64, u uint64, unsigned bool) (neg bool, mag uint64) {
	if unsigned {
		return false, u
	}
	return i < 0, magnitude(i)
}

// exact computes a op b on integers given as signs and magnitudes,
// reporting false when the magnitude of the result overflows.
func exact(op byte, an bool, am uint64, bn bool, bm uint64) (neg bool, mag uint64, ok bool) {
	switch op {
	case '*':
		hi, lo := bits.Mul64(am, bm)
		return an != bn, lo, hi == 0
	case '-':
		bn = !bn
	}
	switch {
	case an == bn:
		sum, carry := bits.Add64(am, bm, 0)
		return an, sum, carry == 0
	case am >= bm:
		return an, am - bm, true
	}
	return bn, bm - am, true
}

// fitInt returns the integer of sign neg and magnitude mag as an int,
// failing when int can't hold it.
func fitInt(neg bool, mag uint64) int {
	switch {
	case neg && mag <= 1<<63:
		return int(-mag)
	case !neg && mag <= math.MaxInt:
		return int(mag)
	}
	panic(errIntOverflow)
}

// negate is -v, as an int for integers of both signs.
func negate(v any) any {
	i, u, unsigned, ok := integer(v)
	if !ok {
		return runtime.Negate(v)
	}
	neg, mag := signMagnitude(i, u, unsigned)
	return fitInt(!neg, mag)
}

// bitFuncs replace Expr's bit builtins where they can meet unsigned
// integers. They work on the bits of integers as Expr's do, but read
// unsigned integers as numbers, and fail on results int can't hold instead
// of wrapping around. bitshl drops the bits it shifts out of an int, as
// Go's << and Expr's bitshl do: it only fails on unsigned values above
// 2^63-1, which an int can't hold.
var bitFuncs = map[string]func(a, b any) any{
	"bitand":  bitLogic("bitand", func(x, y uint64) uint64 { return x & y }),
	"bitor":   bitLogic("bitor", func(x, y uint64) uint64 { return x | y }),
	"bitxor":  bitLogic("bitxor", func(x, y uint64) uint64 { return x ^ y }),
	"bitnand": bitLogic("bitnand", func(x, y uint64) uint64 { return x &^ y }),
	"bitshl":  bitShift("bitshl"),
	"bitshr":  bitShift("bitshr"),
	"bitushr": bitShift("bitushr"),
}

// bitWords returns integer v in 128-bit two's complement: hi only holds
// its sign.
func bitWords(name string, v any) (hi, lo uint64) {
	i, u, unsigned, ok := integer(v)
	switch {
	case !ok:
		panic(fmt.Errorf("cannot use %T as argument (type int) to call %s", v, name))
	case unsigned:
		return 0, u
	case i < 0:
		return math.MaxUint64, uint64(i)
	}
	return 0, uint64(i)
}

func bitInt(hi, lo uint64) int {
	if (hi == 0) != (lo <= math.MaxInt) {
		panic(errIntOverflow)
	}
	return int(lo)
}

func bitLogic(name string, op func(x, y uint64) uint64) func(a, b any) any {
	return func(a, b any) any {
		ahi, alo := bitWords(name, a)
		bhi, blo := bitWords(name, b)
		return bitInt(op(ahi, bhi), op(alo, blo))
	}
}

func bitNot(v any) any {
	hi, lo := bitWords("bitnot", v)
	return bitInt(^hi, ^lo)
}

func bitShift(name string) func(a, b any) any {
	return func(a, b any) any {
		hi, x := bitWords(name, a)
		nhi, n := bitWords(name, b)
		switch {
		case nhi != 0:
			panic(fmt.Errorf("invalid operation: negative shift count %d (type int)", int(n)))
		case hi == 0 && x > math.MaxInt && name == "bitshl":
			panic(errIntOverflow)
		case hi == 0 && x > math.MaxInt:
			return bitInt(0, x>>n)
		case name == "bitshl":
			return int(x) << n
		case name == "bitshr":
			return int(x) >> n
		}
		return int(x >> n)
	}
}

// sumStart is the sum of no items: sums start from their first item rather
// than from 0, so that sums of uints are uints.
type sumStart struct{}

// sumStep adds v to the sum acc, as + does.
func sumStep(acc, v any) any {
	switch a := acc.(type) {
	case int:
		if b, ok := v.(int); ok {
			return addInts(a, b)
		}
	case sumStart:
		switch v.(type) {
		case int, uint:
			return v
		}
		acc = 0
	}
	return addValues(acc, v)
}

// sumEnd returns the sum acc, 0 if it has no items.
func sumEnd(acc any) any {
	if _, ok := acc.(sumStart); ok {
		return 0
	}
	return acc
}

// rangeSum is sum(m..n), without making the range.
func rangeSum(m, n any) any {
	a, b := runtime.ToInt(m), runtime.ToInt(n)
	switch {
	case b < a:
		return 0
	case a == b:
		return a
	}
	// The sum is count*(a+b)/2, with count 0 for 2^64.
	count := uint64(b) - uint64(a) + 1
	neg, mag, _ := exact('+', a < 0, magnitude(int64(a)), b < 0, magnitude(int64(b)))
	hi, lo := bits.Mul64(count, mag)
	if count == 0 {
		hi, lo = mag, 0
	}
	if hi > 1 {
		panic(errIntOverflow)
	}
	return fitInt(neg, hi<<63|lo>>1)
}

// sumList is sum(list) for lists that aren't literals.
func sumList(v any) any {
	switch list := v.(type) {
	case []any:
		return sumItems(len(list), func(i int) any { return list[i] })
	case []int:
		s := 0
		for _, x := range list {
			s = addInts(s, x)
		}
		return s
	}
	rv := reflect.ValueOf(v)
	if k := rv.Kind(); k != reflect.Slice && k != reflect.Array {
		panic(fmt.Errorf("invalid argument for sum (type %T)", v))
	}
	return sumItems(rv.Len(), func(i int) any { return rv.Index(i).Interface() })
}

// sumItems sums n items, keeping the sum unboxed while the items are ints,
// or uints, as the sum is.
func sumItems(n int, item func(int) any) any {
	var acc any = sumStart{}
	for i := 0; i < n; {
		acc = sumStep(acc, item(i))
		i++
		switch s := acc.(type) {
		case int:
			for ; i < n; i++ {
				x, ok := item(i).(int)
				if !ok {
					break
				}
				s = addInts(s, x)
			}
			acc = s
		case uint:
			for ; i < n; i++ {
				x, ok := item(i).(uint)
				if !ok {
					break
				}
				s = uintOp('+', uint64(s), uint64(x))
			}
			acc = s
		}
	}
	return sumEnd(acc)
}

// uniqList is Expr's uniq in linear time: the first of the items equal
// (==) to each other, in order. It fails on items it can't hash, such as
// lists and maps, rather than compare them with all the others.
func uniqList(v any) any {
	items, ok := v.([]any)
	if !ok {
		rv := reflect.ValueOf(v)
		if k := rv.Kind(); k != reflect.Slice && k != reflect.Array {
			panic(fmt.Errorf("cannot uniq %s", k))
		}
		items = make([]any, rv.Len())
		for i := range items {
			items[i] = rv.Index(i).Interface()
		}
	}
	var seen uniqSet
	out := make([]any, 0, len(items))
	for _, item := range items {
		if seen.add(item, len(items)) {
			out = append(out, item)
		}
	}
	return out
}

// uniqSet holds the items uniq keeps, by kind. Integers and floats are
// equal as == has them: integers as numbers, an integer and a float as
// float64.
type uniqSet struct {
	ints map[int64]struct{}
	// uints holds the integers int64 can't hold.
	uints  map[uint64]struct{}
	floats map[float64]struct{}
	// intFloats holds the integers kept as float64, from the first float
	// on.
	intFloats map[float64]struct{}
	strings   map[string]struct{}
	others    map[any]struct{}
}

type (
	bytesKey string
	timeKey  struct {
		sec  int64
		nsec int
	}
)

// add reports whether v is new, and keeps it if so; size is the number of
// items, to size the sets.
func (s *uniqSet) add(v any, size int) bool {
	if i, u, unsigned, ok := integer(v); ok {
		f := float64(i)
		if unsigned {
			f = float64(u)
		}
		if _, dup := s.floats[f]; dup {
			return false
		}
		var added bool
		switch {
		case unsigned && u > math.MaxInt64:
			added = insert(&s.uints, u, 0)
		case unsigned:
			added = insert(&s.ints, int64(u), size)
		default:
			added = insert(&s.ints, i, size)
		}
		if added && s.intFloats != nil {
			s.intFloats[f] = struct{}{}
		}
		return added
	}
	var key any
	switch x := v.(type) {
	case float64:
		return s.addFloat(x, size)
	case float32:
		return s.addFloat(float64(x), size)
	case string:
		return insert(&s.strings, x, size)
	case []byte:
		key = bytesKey(x)
	case time.Time:
		key = timeKey{x.Unix(), x.Nanosecond()}
	case bool, time.Duration, nil:
		key = x
	default:
		panic(fmt.Errorf("uniq can't compare items of type %T; it takes numbers, strings, bytes, bools, timestamps, durations and nil", v))
	}
	return insert(&s.others, key, size)
}

func (s *uniqSet) addFloat(f float64, size int) bool {
	if math.IsNaN(f) {
		return true
	}
	if s.intFloats == nil {
		s.intFloats = make(map[float64]struct{}, size)
		for i := range s.ints {
			s.intFloats[float64(i)] = struct{}{}
		}
		for u := range s.uints {
			s.intFloats[float64(u)] = struct{}{}
		}
	}
	if _, dup := s.intFloats[f]; dup {
		return false
	}
	return insert(&s.floats, f, size)
}

// insert adds k to the set *m, making it if needed, and reports whether k
// is new.
func insert[K comparable](m *map[K]struct{}, k K, size int) bool {
	if _, dup := (*m)[k]; dup {
		return false
	}
	if *m == nil {
		*m = make(map[K]struct{}, size)
	}
	(*m)[k] = struct{}{}
	return true
}

// extreme returns Expr's max or min, choosing v over best when better
// reports so. Like Expr's, it takes numbers and lists of them, nested or
// not, and returns a single argument that is neither as it is.
func extreme(name string, better func(best, v any) bool) func(...any) (any, error) {
	var walk func(depth int, args []any) (any, error)
	walk = func(depth int, args []any) (any, error) {
		if depth > builtin.MaxDepth {
			return nil, builtin.ErrorMaxDepth
		}
		var best any
		pick := func(v any) {
			if v != nil && (best == nil || better(best, v)) {
				best = v
			}
		}
		for _, arg := range args {
			if _, _, _, ok := integer(arg); ok || isFloat(arg) {
				pick(arg)
				continue
			}
			v := reflect.ValueOf(arg)
			if k := v.Kind(); k != reflect.Slice && k != reflect.Array {
				if depth == 0 && len(args) == 1 {
					return arg, nil
				}
				return nil, fmt.Errorf("invalid argument for %s (type %T)", name, arg)
			}
			items := make([]any, v.Len())
			for i := range items {
				items[i] = v.Index(i).Interface()
			}
			for _, item := range items {
				var nested any
				var err error
				if _, _, _, ok := integer(item); ok || isFloat(item) {
					nested = item
				} else if k := reflect.ValueOf(item).Kind(); k == reflect.Slice || k == reflect.Array {
					nested, err = walk(depth+1, []any{item})
				} else {
					err = fmt.Errorf("invalid argument for %s (type %T)", name, item)
				}
				if err != nil {
					return nil, err
				}
				pick(nested)
			}
		}
		return best, nil
	}
	return func(p ...any) (any, error) { return walk(0, p) }
}

func isFloat(v any) bool {
	switch v.(type) {
	case float64, float32:
		return true
	}
	return false
}

// sortList is Expr's sort, comparing integers as numbers.
func sortList(p ...any) (any, error) {
	if len(p) != 1 && len(p) != 2 {
		return nil, fmt.Errorf("invalid number of arguments (expected 1 or 2, got %d)", len(p))
	}
	v := reflect.ValueOf(p[0])
	var out []any
	if k := v.Kind(); k == reflect.Slice || k == reflect.Array {
		out = make([]any, v.Len())
		for i := range out {
			out[i] = v.Index(i).Interface()
		}
	}
	desc := false
	if len(p) == 2 {
		switch order := p[1].(type) {
		case string:
			switch order {
			case "asc":
			case "desc":
				desc = true
			default:
				return nil, fmt.Errorf("invalid order %s, expected asc or desc", order)
			}
		default:
			return nil, fmt.Errorf("sort order argument must be a string (got %T)", p[1])
		}
	}
	slices.SortStableFunc(out, func(a, b any) int {
		if desc {
			a, b = b, a
		}
		switch {
		case less(a, b):
			return -1
		case less(b, a):
			return 1
		}
		return 0
	})
	return out, nil
}

// numClass is what a value of a static type can hold, for unsignedOps.
type numClass uint8

const (
	otherClass numClass = iota
	intClass
	uintClass
	// anyClass values have no static type: they can hold integers of
	// either sign.
	anyClass
)

func classOfType(t reflect.Type) numClass {
	if t == nil {
		return anyClass
	}
	switch t.Kind() {
	case reflect.Interface:
		return anyClass
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		// Named integers, such as time.Duration, aren't integers to Expr.
		if t.PkgPath() == "" {
			return intClass
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		if t.PkgPath() == "" {
			return uintClass
		}
	}
	return otherClass
}

// unsignedOps rewrites a checked tree where Expr would compare, divide,
// look up, index or compute with unsigned integers wrongly, and replaces
// sum, which wraps around on overflow, and uniq, which takes quadratic time.
// The new nodes keep the types of those they replace, except sums that can
// be unsigned. It runs after the analysis, which sees the operators and
// builtins as written, and after the operands of comparisons that can be nil
// are wrapped with $any.
type unsignedOps struct {
	cache   *nature.Cache
	changed bool
}

var (
	boolType = reflect.TypeFor[bool]()
	intType  = reflect.TypeFor[int]()
)

// unsignedOpsTypes are the types of the functions unsignedOps calls as
// constants.
var unsignedOpsTypes = []any{
	comparisonFuncs["<"], modulo, inList, toInt, toIndex, intValue, addValues, negate, bitFuncs["bitand"], bitNot,
	sumStep, sumEnd, sumList, rangeSum, uniqList, untyped,
}

// unwrapAny returns the operand $any wraps, or n.
func unwrapAny(n ast.Node) ast.Node {
	if c, ok := n.(*ast.CallNode); ok && len(c.Arguments) == 1 {
		if id, ok := c.Callee.(*ast.IdentifierNode); ok && id.Value == "$any" {
			return c.Arguments[0]
		}
	}
	return n
}

func (u *unsignedOps) class(n ast.Node) numClass {
	n = unwrapAny(n)
	if _, ok := n.(*ast.NilNode); ok || n.Nature().Nil {
		return otherClass
	}
	return classOfType(n.Nature().Type)
}

// mixed reports whether Expr can meet integers of both signs, or two
// unsigned ones when they are ordered, in values of classes a and b.
func mixed(a, b numClass, ordered bool) bool {
	if a == otherClass || b == otherClass || a == intClass && b == intClass {
		return false
	}
	return ordered || a != uintClass || b != uintClass
}

// itemClass is the class of the items of the lists n gives, if it gives
// lists. The checker types a list literal by its last item when all its
// items have the same kind, so the items of literals are read one by one.
func (u *unsignedOps) itemClass(n ast.Node) (numClass, bool) {
	if list, ok := n.(*ast.ArrayNode); ok {
		c := otherClass
		for i, item := range list.Nodes {
			switch ic := u.class(item); {
			case i == 0:
				c = ic
			case ic != c:
				return anyClass, true
			}
		}
		return c, true
	}
	nt := n.Nature()
	if nt.Kind != reflect.Slice && nt.Kind != reflect.Array {
		return otherClass, false
	}
	elem := nt.Elem(u.cache)
	return classOfType(elem.Type), true
}

// mayHoldUint reports whether the values of n can be or contain unsigned
// integers, for max, min and sort.
func (u *unsignedOps) mayHoldUint(n ast.Node) bool {
	if list, ok := n.(*ast.ArrayNode); ok {
		return slices.ContainsFunc(list.Nodes, u.mayHoldUint)
	}
	return u.natureMayHoldUint(*n.Nature(), 0)
}

func (u *unsignedOps) natureMayHoldUint(nt nature.Nature, depth int) bool {
	if nt.Nil {
		return false
	}
	switch c := classOfType(nt.Type); {
	case c == uintClass || c == anyClass:
		return true
	case depth < 8 && (nt.Kind == reflect.Slice || nt.Kind == reflect.Array):
		return u.natureMayHoldUint(nt.Elem(u.cache), depth+1)
	}
	return false
}

// call calls the function of aggregateFuncs name with the type nt.
func call(name string, nt *nature.Nature, args ...ast.Node) *ast.CallNode {
	c := &ast.CallNode{Callee: &ast.IdentifierNode{Value: name}, Arguments: args}
	c.SetNature(*nt)
	return c
}

// constCall calls fn, a function of a type vm.FuncTypes lists, which Expr
// calls without allocating. With a nil nt the call is checked again.
func constCall(fn any, nt *nature.Nature, args ...ast.Node) *ast.CallNode {
	callee := &ast.ConstantNode{Value: fn}
	callee.SetType(reflect.TypeOf(fn))
	c := &ast.CallNode{Callee: callee, Arguments: args}
	if nt != nil {
		c.SetNature(*nt)
	}
	return c
}

func intNature() *nature.Nature {
	nt := nature.FromType(intType)
	return &nt
}

func (u *unsignedOps) Visit(node *ast.Node) {
	switch n := (*node).(type) {
	case *ast.BinaryNode:
		l, r := u.class(n.Left), u.class(n.Right)
		switch n.Operator {
		case "<", "<=", ">", ">=":
			if mixed(l, r, true) {
				u.patch(node, constCall(comparisonFuncs[n.Operator], n.Nature(), unwrapAny(n.Left), unwrapAny(n.Right)))
			}
		case "%":
			if mixed(l, r, true) {
				u.patch(node, constCall(modulo, n.Nature(), n.Left, n.Right))
			}
		case "==", "!=":
			if mixed(l, r, false) {
				u.patch(node, constCall(comparisonFuncs[n.Operator], n.Nature(), unwrapAny(n.Left), unwrapAny(n.Right)))
			}
		case "in":
			if e, ok := u.itemClass(n.Right); ok && mixed(l, e, false) {
				u.patch(node, constCall(inList, n.Nature(), n.Left, n.Right))
			}
		case "+", "-", "*":
			if mixed(l, r, false) {
				u.patch(node, constCall(arithFuncs[n.Operator], n.Nature(), n.Left, n.Right))
			}
		case "..":
			for _, side := range []*ast.Node{&n.Left, &n.Right} {
				if c := u.class(*side); c == uintClass || c == anyClass {
					*side = constCall(toInt, nil, *side)
					u.changed = true
				}
			}
		}
	case *ast.CallNode:
		// $add, $sub and $mul replace operators on two ints or two uints,
		// as the checker typed them before sums and the like were
		// rewritten.
		if id, ok := n.Callee.(*ast.IdentifierNode); ok && len(n.Arguments) == 2 && checkedOps[id.Value] != "" {
			l, r := u.class(n.Arguments[0]), u.class(n.Arguments[1])
			if mixed(l, r, false) {
				nt := &nature.Nature{}
				if l != anyClass && r != anyClass {
					nt = intNature()
				}
				u.patch(node, constCall(arithFuncs[checkedOps[id.Value]], nt, n.Arguments...))
			}
		}
	case *ast.UnaryNode:
		if n.Operator == "-" && u.mayBeUint(n.Node) {
			u.patch(node, constCall(negate, n.Nature(), n.Node))
		}
	case *ast.MemberNode:
		if u.class(n.Property) == uintClass && indexable(n.Node.Nature()) {
			n.Property = constCall(toIndex, intNature(), n.Property)
			u.changed = true
		}
	case *ast.SliceNode:
		if indexable(n.Node.Nature()) {
			for _, bound := range []*ast.Node{&n.From, &n.To} {
				if *bound != nil && u.class(*bound) == uintClass {
					*bound = constCall(toIndex, intNature(), *bound)
					u.changed = true
				}
			}
		}
	case *ast.BuiltinNode:
		switch n.Name {
		case "max", "min":
			// The checker types max and min of numbers as their first
			// argument, though they can return another.
			nt := n.Nature()
			numbers := !slices.ContainsFunc(n.Arguments, func(arg ast.Node) bool { return !arg.Nature().IsNumber() })
			if numbers && slices.ContainsFunc(n.Arguments, func(arg ast.Node) bool { return arg.Type() != n.Arguments[0].Type() }) {
				nt = &nature.Nature{}
			}
			if nt != n.Nature() || slices.ContainsFunc(n.Arguments, u.mayHoldUint) {
				u.patch(node, call("$"+n.Name, nt, n.Arguments...))
			}
		case "reduce":
			// The checker types reduce as its predicate, though it returns
			// its initial value for empty lists.
			if c := u.class(n); len(n.Arguments) == 3 && (c == intClass || c == uintClass) && !n.Arguments[2].Nature().Nil &&
				n.Arguments[2].Type() != n.Type() {
				u.patch(node, constCall(untyped, nil, n))
			}
		case "sort":
			if len(n.Arguments) > 0 && u.mayHoldUint(n.Arguments[0]) {
				u.patch(node, call("$sort", n.Nature(), n.Arguments...))
			}
		case "get":
			if len(n.Arguments) == 2 && u.class(n.Arguments[1]) == uintClass && indexable(n.Arguments[0].Nature()) {
				n.Arguments[1] = constCall(toIndex, intNature(), n.Arguments[1])
				u.changed = true
			}
		case "int":
			if len(n.Arguments) == 1 && u.mayBeUint(n.Arguments[0]) {
				u.patch(node, constCall(intValue, n.Nature(), n.Arguments[0]))
			}
		case "bitand", "bitor", "bitxor", "bitnand", "bitshl", "bitshr", "bitushr":
			if len(n.Arguments) == 2 && slices.ContainsFunc(n.Arguments, u.mayBeUint) {
				u.patch(node, constCall(bitFuncs[n.Name], n.Nature(), n.Arguments...))
			}
		case "bitnot":
			if len(n.Arguments) == 1 && u.mayBeUint(n.Arguments[0]) {
				u.patch(node, constCall(bitNot, n.Nature(), n.Arguments[0]))
			}
		case "sum":
			u.sum(node, n)
		case "uniq":
			if len(n.Arguments) == 1 {
				u.patch(node, constCall(uniqList, n.Nature(), n.Arguments[0]))
			}
		}
	}
}

// checkedOps are the operators of the functions that replace them on two
// ints or two uints.
var checkedOps = map[string]string{"$add": "+", "$sub": "-", "$mul": "*"}

// untyped returns v; calls of it have no static type.
func untyped(v any) any {
	return v
}

// mayBeUint reports whether n can give unsigned integers.
func (u *unsignedOps) mayBeUint(n ast.Node) bool {
	c := u.class(n)
	return c == uintClass || c == anyClass
}

// sum rewrites sum to add as + does, unless the values it adds are floats or
// other values that aren't integers. A sum of uints is a uint, but 0 for no
// items, so it has no static type.
func (u *unsignedOps) sum(node *ast.Node, n *ast.BuiltinNode) {
	list := n.Arguments[0]
	var pred *ast.PredicateNode
	if len(n.Arguments) == 2 {
		if pred, _ = n.Arguments[1].(*ast.PredicateNode); pred == nil {
			return
		}
	} else if m, ok := list.(*ast.BuiltinNode); ok && m.Name == "map" && len(m.Arguments) == 2 {
		// Like Expr's optimizer, sum what map gives without making the
		// list.
		if p, ok := m.Arguments[1].(*ast.PredicateNode); ok {
			list, pred = m.Arguments[0], p
		}
	}
	c, _ := u.itemClass(list)
	if pred != nil {
		c = u.class(pred.Node)
	}
	nt := intNature()
	switch c {
	case otherClass:
		return
	case uintClass, anyClass:
		nt = &nature.Nature{}
	}
	rng, _ := list.(*ast.BinaryNode)
	lit, _ := list.(*ast.ArrayNode)
	switch {
	case pred != nil:
		step := constCall(sumStep, nt, &ast.PointerNode{Name: "acc"}, pred.Node)
		step.SetLocation(pred.Node.Location())
		pred.Node = step
		start := &ast.ConstantNode{Value: sumStart{}}
		start.SetType(reflect.TypeFor[sumStart]())
		reduce := &ast.BuiltinNode{Name: "reduce", Arguments: []ast.Node{list, pred, start}}
		reduce.SetNature(*nt)
		reduce.SetLocation(n.Location())
		u.patch(node, constCall(sumEnd, nt, reduce))
	case rng != nil && rng.Operator == "..":
		u.patch(node, constCall(rangeSum, intNature(), rng.Left, rng.Right))
	case lit != nil && len(lit.Nodes) > 1:
		// Like Expr's optimizer, add the items of a literal without making
		// the list.
		sum := constCall(addValues, nil, lit.Nodes[0], lit.Nodes[1])
		for _, item := range lit.Nodes[2:] {
			sum.SetLocation(n.Location())
			sum = constCall(addValues, nil, sum, item)
		}
		sum.SetNature(*n.Nature())
		u.patch(node, sum)
	default:
		u.patch(node, constCall(sumList, nt, list))
	}
}

func (u *unsignedOps) patch(node *ast.Node, c *ast.CallNode) {
	ast.Patch(node, c)
	u.changed = true
}

func indexable(nt *nature.Nature) bool {
	switch nt.Kind {
	case reflect.Slice, reflect.Array, reflect.String:
		return true
	}
	return false
}
