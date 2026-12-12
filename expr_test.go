// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/expr-lang/expr"
	"github.com/novabyte/provet"
	"github.com/novabyte/provet/internal/exprhook"
)

// ruleCheck validates text against the message rule expression (see
// ruleMessage) with a new Validator, reporting whether the rule held, or
// failing the test on other errors.
func ruleCheck(t *testing.T, expression, text string, opts ...provet.ValidatorOption) bool {
	t.Helper()
	err := newValidator(t, opts...).Validate(t.Context(), ruleMessage(t, expression, text))
	if err != nil && !errors.Is(err, provet.ErrValidation) {
		t.Fatalf("%s on %q: %v", expression, text, err)
	}
	return err == nil
}

// compileErrText returns the failure of a rule that doesn't compile.
func compileErrText(t *testing.T, expression string) string {
	t.Helper()
	err := ruleResult(t, expression, ``)
	cerr, ok := errors.AsType[*provet.CompilationError](err)
	if !ok {
		t.Fatalf("%s: got %v, want a CompilationError", expression, err)
	}
	return cerr.Err.Error()
}

// TestUnsigned checks that unsigned fields compare with ints, and with each
// other, as numbers: Expr's runtime converts them to int, which turns
// values of 2^63 and more negative.
func TestUnsigned(t *testing.T) {
	t.Parallel()
	values := []string{"0", "1", "9223372036854775807", "9223372036854775808", "18446744073709551615"}
	ints := []string{"-1", "0", "1", "9223372036854775807"}
	ops := []struct {
		op   string
		want func(c int) bool
	}{
		{"<", func(c int) bool { return c < 0 }}, {"<=", func(c int) bool { return c <= 0 }},
		{">", func(c int) bool { return c > 0 }}, {">=", func(c int) bool { return c >= 0 }},
		{"==", func(c int) bool { return c == 0 }}, {"!=", func(c int) bool { return c != 0 }},
	}
	for _, n := range ints {
		for _, op := range ops {
			for _, expression := range []string{"this.u64 " + op.op + " " + n, "(this.ou64 ?? 0) " + op.op + " " + n} {
				v := newValidator(t)
				for _, u := range values {
					msg := ruleMessage(t, expression, "u64: "+u+" ou64: "+u)
					err := v.Validate(t.Context(), msg)
					if err != nil && !errors.Is(err, provet.ErrValidation) {
						t.Fatalf("%s with %s: %v", expression, u, err)
					}
					want := op.want(bigOf(u).Cmp(bigOf(n)))
					if got := err == nil; got != want {
						t.Errorf("%s with u64 = %s: got %v, want %v", expression, u, got, want)
					}
				}
			}
		}
	}

	max64 := `u64: 18446744073709551615 u32: 4294967295 ou64: 18446744073709551615 u64s: [18446744073709551615, 1] ` +
		`um { key: 18446744073709551615 value: "x" } tags: ["a", "b"]`
	for _, tt := range []struct {
		expression, text string
		want             bool
	}{
		{"this.u64 % 2 == 1", max64, true},
		{"this.u64 % 10 == 5", max64, true},
		{"this.u64 % this.u32 == 0", max64, true},
		{"this.u64 % -7 == 1", max64, true},
		{"-7 % this.u32 == -7", max64, true},
		{"this.u64 > this.u32 && this.u32 < this.u64", max64, true},
		{"this.u64s[0] > this.u64s[1]", max64, true},
		{"this.u64 > 1.5", max64, true},
		{"this.u64 == this.ou64", max64, true},
		{"this.ou64 == nil", ``, true},
		{"this.ou64 != 5", ``, true},
		{"this.ou64 == 0", ``, false},
		{"this.u64 in [1, -1]", max64, false},
		{"this.u64 in this.u64s && 1 in this.u64s", max64, true},
		{"this.u64 in [this.u32, -1] || -1 in [this.u64, 1]", max64, false},
		{"-1 in this.u64s", max64, false},
		{"this.u64 in this.um && this.um[this.u64] == 'x'", max64, true},
		{"(first(this.u64s) ?? 0) > 100 && (last(this.u64s) ?? 0) == 1", max64, true},
		{"(max(this.u64s) ?? 0) > 1 && (min(this.u64s) ?? 0) == 1", max64, true},
		{"max(this.u64, 5) > 5 && min(this.u32, -1) == -1", max64, true},
		{"(max([[this.u64], [1]]) ?? 0) > 1", max64, true},
		{"sort(this.u64s)[0] == 1 && sort(this.u64s, 'desc')[0] > 1", max64, true},
		{"sort([this.u64, -1, 0])[0] == -1", max64, true},
		{"len(this.tags[this.u64:]) == 0 && len(this.tags[:this.u64]) == 2", max64, true},
		{"get(this.tags, this.u64) == nil", max64, true},
		{"len(0..this.u32) == 4", `u32: 3`, true},
		{"unique([this.u32, 3])", `u32: 3`, false},
		{"this.start < this.end && 1.5 < 2 && this.end % 3 == 2", `start: 1 end: 2`, true},
	} {
		if got := ruleCheck(t, tt.expression, tt.text); got != tt.want {
			t.Errorf("%s on %q: got %v, want %v", tt.expression, tt.text, got, tt.want)
		}
	}

	for _, tt := range []struct{ expression, text, want string }{
		{"this.u64 % this.u32 == 0", `u64: 1`, "integer divide by zero"},
		{"this.u64 % 0 == 0", `u64: 1`, "integer divide by zero"},
		{"len(0..this.u64) > 0", max64, "integer overflow"},
		{"this.tags[this.u64] == ''", max64, "out of range"},
	} {
		err := newValidator(t).Validate(t.Context(), ruleMessage(t, tt.expression, tt.text))
		rerr, ok := errors.AsType[*provet.RuntimeError](err)
		if !ok || !strings.Contains(rerr.Err.Error(), tt.want) {
			t.Errorf("%s: got %v, want a RuntimeError containing %q", tt.expression, err, tt.want)
		}
	}
}

func bigOf(s string) *big.Int {
	n, _ := new(big.Int).SetString(s, 10)
	return n
}

// minInt64 is math.MinInt64 as an expression: its literal doesn't parse.
const minInt64 = "(-9223372036854775807 - 1)"

// intLiteral writes n, which int64 holds, as an expression.
func intLiteral(n *big.Int) string {
	if n.Cmp(big.NewInt(math.MinInt64)) == 0 {
		return minInt64
	}
	return n.String()
}

// ruleOverflow checks that the message rule expression fails on text with
// a RuntimeError about overflow: of ints, or of uints when unsigned is set.
func ruleOverflow(t *testing.T, expression, text string, unsigned bool) {
	t.Helper()
	err := ruleResult(t, expression, text)
	rerr, ok := errors.AsType[*provet.RuntimeError](err)
	if !ok {
		t.Errorf("%s on %q: got %v, want a RuntimeError", expression, text, err)
		return
	}
	msg := rerr.Err.Error()
	if !strings.Contains(msg, "integer overflow") || strings.Contains(msg, "unsigned") != unsigned {
		t.Errorf("%s on %q: got %q, want an overflow of unsigned integers: %v", expression, text, msg, unsigned)
	}
}

// TestUnsignedArithmetic checks that +, - and * on an unsigned and a signed
// integer, also as values of unknown type, give their exact result as an
// int, or fail when int can't hold it.
func TestUnsignedArithmetic(t *testing.T) {
	t.Parallel()
	uints := []string{"0", "1", "9223372036854775807", "9223372036854775808", "18446744073709551615"}
	ints := []string{"-1", "0", "1", "9223372036854775807", minInt64}
	ops := map[string]func(z, x, y *big.Int) *big.Int{"+": (*big.Int).Add, "-": (*big.Int).Sub, "*": (*big.Int).Mul}
	for op, calc := range ops {
		for _, i := range ints {
			iv := bigOf(i)
			if i == minInt64 {
				iv = big.NewInt(math.MinInt64)
			}
			for _, u := range []string{"this.u64", "(this.ou64 ?? 0)"} {
				for _, uintLeft := range []bool{true, false} {
					expression := u + " " + op + " " + i
					if !uintLeft {
						expression = i + " " + op + " " + u
					}
					v := newValidator(t)
					for _, value := range uints {
						text := "u64: " + value + " ou64: " + value
						want := calc(new(big.Int), bigOf(value), iv)
						if !uintLeft {
							want = calc(new(big.Int), iv, bigOf(value))
						}
						if !want.IsInt64() {
							ruleOverflow(t, expression+" == 0", text, false)
							continue
						}
						rule := "(" + expression + ") == " + intLiteral(want)
						if err := v.Validate(t.Context(), ruleMessage(t, rule, text)); err != nil {
							t.Errorf("%s with %s: %v", rule, value, err)
						}
					}
				}
			}
		}
	}

	max64 := `u64: 18446744073709551615 u32: 4294967295 ou64: 18446744073709551615 u64s: [18446744073709551615, 1] start: 0`
	for _, expression := range []string{
		"this.u64 + 0 <= 100",
		"this.u64 + this.start <= 100",
		"this.u64 - 1 > 0",
		"this.u64 * 1 > 0",
		"(this.start > 0 ? this.start : this.u64) + 0 > 0",
		"({'a': this.u64}.a ?? 0) + 0 > 0",
		"(first(this.u64s) ?? 0) + 0 > 0",
		"(max(this.u64s) ?? 0) - 1 > 0",
		"reduce(this.u64s, #acc + #, 0) <= 100",
		"reduce(this.u64s, #acc * #, 1) > 0",
	} {
		ruleOverflow(t, expression, max64, false)
	}
	for _, expression := range []string{
		"(this.ou64 ?? 0) + this.u64 > 0",
		"(this.ou64 ?? 0) * this.u32 > 0",
		"this.u32 - (this.ou64 ?? 0) < 0",
	} {
		ruleOverflow(t, expression, max64, true)
	}

	for _, tt := range []struct {
		expression, text string
		want             bool
	}{
		{"this.u64 + this.start == 9223372036854775807", `u64: 9223372036854775808 start: -1`, true},
		{"this.u64 - 9223372036854775807 == -9223372036854775806 && 0 - this.u64 == -1", `u64: 1`, true},
		{"this.u32 + this.start == 4294967296 && this.start - this.u32 == -4294967294", `u32: 4294967295 start: 1`, true},
		{"this.u32 * this.u32 > 9223372036854775807 && type(this.u32 * this.u32) == 'uint'", `u32: 4294967295`, true},
		{"this.u32 - this.u32 == 0 && type(this.u32 + this.start) == 'int'", `u32: 7 start: 1`, true},
		{"type((this.ou64 ?? 0) + this.u64) == 'uint' && (this.ou64 ?? 0) + this.u64 > 9223372036854775807", `u64: 9223372036854775807 ou64: 1`, true},
		{"(this.ou64 ?? 0) - this.u64 == -9223372036854775807", `u64: 9223372036854775807`, true},
		{"(this.start > 0 ? this.u64 : this.start) - 1 == 9223372036854775806", `u64: 9223372036854775807 start: 1`, true},
		{"reduce(this.u64s, #acc + #, 0) == 9223372036854775807", `u64s: [9223372036854775806, 1]`, true},
		{"reduce(this.u64s, #acc + #, -1) == 9223372036854775807", `u64s: [9223372036854775808]`, true},
		{"1.5 + this.u64 > 1.8e19 && this.u64 * 2.0 > 3.6e19 && this.u64 - 0.5 > 1e19", `u64: 18446744073709551615`, true},
		{"(this.ou64 ?? 0.5) + 1 == 1.5 && (this.ou64 ?? 'a') + 'b' == 'ab'", ``, true},
		{"(this.ou64 ?? now) - now == duration('0s')", ``, true},
		// Static types that don't hold at run time: the checker types max
		// and min of numbers as their first, reduce as its predicate.
		{"min(this.u64, -1) + this.u64 == 4 && max(1, this.u64) + 1 == 6 && max(1, this.u64) == 5", `u64: 5`, true},
		{"max(this.start, 1.5) + 1 == 2.5 && max(this.start, 1.5) != 1 && min(this.start, 0.5) * 2 == 1", `start: 1`, true},
		{"sum(this.u64s) + this.u64 == 5 && sum(this.u64s, #) * this.u64 == 0 && reduce(this.u64s, #, 0) + this.u64 == 5", `u64: 5`, true},
		{"sum(this.u64s) + this.u64 == 8 && type(sum(this.u64s) + this.u64) == 'uint'", `u64: 5 u64s: [1, 2]`, true},
		{"reduce(this.leaves, #.b, 0.5) == 0.5 && reduce(this.leaves, #.b, 0.5) + 1 == 1.5", ``, true},
	} {
		if got := ruleCheck(t, tt.expression, tt.text); got != tt.want {
			t.Errorf("%s on %q: got %v, want %v", tt.expression, tt.text, got, tt.want)
		}
	}
}

// TestUnsignedConversions checks negation, int() and the bit builtins on
// unsigned integers: they treat them as numbers, and fail on results int
// can't hold.
func TestUnsignedConversions(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"0", "1", "9223372036854775807", "9223372036854775808", "9223372036854775809", "18446744073709551615"} {
		text := "u64: " + value + " ou64: " + value
		neg := new(big.Int).Neg(bigOf(value))
		if neg.IsInt64() {
			if expression := "-(this.ou64 ?? 0) == " + intLiteral(neg); !ruleCheck(t, expression, text) {
				t.Errorf("%s with %s: got a violation", expression, value)
			}
		} else {
			ruleOverflow(t, "-(this.ou64 ?? 0) < 0", text, false)
		}
		for _, arg := range []string{"this.u64", "(this.ou64 ?? 0)"} {
			if bigOf(value).IsInt64() {
				if expression := "int(" + arg + ") == " + value + " && type(int(" + arg + ")) == 'int'"; !ruleCheck(t, expression, text) {
					t.Errorf("%s with %s: got a violation", expression, value)
				}
			} else {
				ruleOverflow(t, "int("+arg+") < 0", text, false)
			}
		}
	}

	max64 := `u64: 18446744073709551615 u32: 4294967295 ou64: 18446744073709551615 start: -5`
	for _, expression := range []string{
		"-(this.start > 0 ? this.u64 : this.start) == 5 && -(this.start > 0 ? this.start : this.u32) == -4294967295",
		"int(this.u32) == 4294967295 && int(this.start > 0 ? this.u64 : this.start) == -5 && int('12') + int(2.7) == 14",
		"bitand(this.u64, 255) == 255 && bitand(this.u64, 9223372036854775807) == 9223372036854775807",
		"bitand(this.u32, -2) == 4294967294 && bitand(this.ou64 ?? 0, 1) == 1 && bitand(-1, this.u32) == 4294967295",
		"bitor(this.u32, 0) == 4294967295 && bitxor(this.u32, 1) == 4294967294 && bitnand(1, this.u64) == 0",
		"bitnot(this.u32) == -4294967296 && bitnot(this.start) == 4 && bitnot(this.start > 0 ? this.u64 : 0) == -1",
		"bitshr(this.u64, 1) == 9223372036854775807 && bitushr(this.u64, 1) == 9223372036854775807",
		"bitshl(this.u32, 1) == 8589934590 && bitshl(1, this.u64) == 0 && bitshr(this.start, this.u64) == -1",
		"bitshr(this.start, this.u32) == -1 && bitushr(this.start, 60) == 15 && bitshl(1, 63) == " + minInt64,
		"abs(this.u64) == this.u64 && abs(this.ou64 ?? 0) == this.u64 && type(abs(this.u64)) == 'uint'",
	} {
		if !ruleCheck(t, expression, max64) {
			t.Errorf("%s: got a violation", expression)
		}
	}
	for _, expression := range []string{
		"bitand(this.u64, this.u64) > 0",
		"bitand(this.u64, -1) > 0",
		"bitand(this.ou64 ?? 0, -2) > 0",
		"bitor(this.u64, 0) > 0",
		"bitxor(this.u64, -1) > 0",
		"bitnand(this.u64, 1) > 0",
		"bitnot(this.u64) > 0",
		"bitshl(this.u64, 0) > 0",
		"bitshr(this.u64, 0) > 0",
		"bitushr(this.ou64 ?? 0, 0) > 0",
	} {
		ruleOverflow(t, expression, max64, false)
	}
	if !ruleCheck(t, "-(this.ou64 ?? 0) == 0 && int(this.ou64 ?? 0) == 0", ``) {
		t.Error("negating and converting an unset field: got a violation")
	}
	err := ruleResult(t, "bitshr(1, this.start > 0 ? this.u64 : this.start) == 0", max64)
	if rerr, ok := errors.AsType[*provet.RuntimeError](err); !ok || !strings.Contains(rerr.Err.Error(), "negative shift count") {
		t.Errorf("a negative shift count: got %v", err)
	}
}

// TestSum checks that sum adds as + does: it fails when ints overflow, sums
// uints as uints, and ints with uints exactly.
func TestSum(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		expression, text string
		want             bool
	}{
		{"sum(this.u64s) == this.u64 && sum(this.u64s, #) == this.u64 && type(sum(this.u64s)) == 'uint'",
			`u64: 18446744073709551615 u64s: [9223372036854775808, 9223372036854775807]`, true},
		{"sum(map(this.u64s, #)) == this.u64 && sum([this.u64s[0], this.u64s[1]]) == this.u64",
			`u64: 18446744073709551615 u64s: [9223372036854775808, 9223372036854775807]`, true},
		{"sum(this.u64s) == 0 && type(sum(this.u64s)) == 'int' && sum(this.u64s, #) == 0 && sum([]) == 0", ``, true},
		{"sum(this.u64s) == 7 && sum(this.u64s, # * 2) == 14 && type(sum(this.u64s, # * 2)) == 'int'", `u64s: [3, 4]`, true},
		{"sum([this.u64, " + minInt64 + "]) == 9223372036854775807", `u64: 18446744073709551615`, true},
		{"sum([this.u64, -1, 1]) == this.u64", `u64: 9223372036854775807`, true},
		{"sum([this.start, this.end, this.u32]) == 4294967296", `start: -1 end: 2 u32: 4294967295`, true},
		{"sum([this.start]) == -1 && sum([this.u64]) == this.u64 && type(sum([this.u64])) == 'uint'", `start: -1 u64: 18446744073709551615`, true},
		{"sum(this.leaves, #.b) == 9223372036854775807 && sum(map(this.leaves, #.b)) == 9223372036854775807", `leaves { b: 9223372036854775806 } leaves { b: 1 }`, true},
		{"sum(this.leaves, -#.b) == " + minInt64, `leaves { b: -9223372036854775807 } leaves { b: 1 }`, false},
		{"sum([1.5, 2.5]) == 4.0 && sum([this.start, 1.5]) == 2.5 && sum([this.u64, 0.5]) > 1.8e19", `start: 1 u64: 18446744073709551615`, true},
		{"sum(1..100) == 5050 && sum(-3..3) == 0 && sum(5..1) == 0 && sum(this.start..this.end) == 15", `start: 1 end: 5`, true},
		{"sum(" + minInt64 + "..9223372036854775807) == " + minInt64 + " && sum(0..4294967295) == 9223372034707292160", ``, true},
		{"sum(this.u32..4294967296) == 8589934591", `u32: 4294967295`, true},
	} {
		if got := ruleCheck(t, tt.expression, tt.text); got != tt.want {
			t.Errorf("%s on %q: got %v, want %v", tt.expression, tt.text, got, tt.want)
		}
	}
	for _, tt := range []struct {
		expression, text string
		unsigned         bool
	}{
		{"sum(this.u64s) <= 100", `u64s: [18446744073709551615, 1]`, true},
		{"sum(this.u64s, #) <= 100", `u64s: [18446744073709551615, 1]`, true},
		{"sum(map(this.u64s, #)) <= 100", `u64s: [18446744073709551615, 1]`, true},
		{"sum([this.start, 9223372036854775807]) > 0", `start: 1`, false},
		{"sum([this.u64, -1]) > 0", `u64: 18446744073709551615`, false},
		{"sum(this.u64s, # * this.start) > 0", `u64s: [9223372036854775807, 1] start: 1`, false},
		{"sum(this.leaves, #.b * 4611686018427387904) > 0", `leaves { b: 1 } leaves { b: 1 }`, false},
		{"sum(this.leaves, #.b) > 0", `leaves { b: 9223372036854775807 } leaves { b: 1 }`, false},
		{"sum(9223372036854775806..9223372036854775807) > 0", ``, false},
		{"sum(this.u64..9223372036854775807) > 0", `u64: 9223372036854775806`, false},
	} {
		ruleOverflow(t, tt.expression, tt.text, tt.unsigned)
	}
	err := ruleResult(t, "sum(this.vals ?? []) > 0", `vals { string_value: "a" }`)
	if _, ok := errors.AsType[*provet.CompilationError](err); !ok {
		t.Errorf("sum over Values that can be null: got %v, want a CompilationError", err)
	}
}

// TestUniq checks that uniq keeps the first of the items equal (==) to each
// other, in order, in linear time, and rejects items it can't compare.
func TestUniq(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ expression, text string }{
		{"uniq([3, 1, 3, 2, 1]) == [3, 1, 2] && uniq([]) == [] && uniq(['b', 'a', 'b']) == ['b', 'a']", ``},
		{"uniq([this.u64, 5, this.u32, 5.0]) == [5] && type(uniq([this.u64, 5])[0]) == 'uint'", `u64: 5 u32: 5`},
		{"uniq([this.u64, -1, 18446744073709551615.0]) == [this.u64, -1]", `u64: 18446744073709551615`},
		{"uniq([1, 1.0, 1.5, 1.5, 2.0, 2]) == [1, 1.5, 2.0] && len(uniq([0.0, -0.0, 0])) == 1", ``},
		{"len(uniq([0.0 / 0.0, 0.0 / 0.0])) == 2", ``},
		{"9007199254740993 == 9007199254740992.0 && len(uniq([9007199254740993, 9007199254740992.0])) == 1", ``},
		{"len(uniq([9007199254740992.0, 9007199254740993, 9007199254740992])) == 1 && len(uniq([9007199254740993, 9007199254740992])) == 2", ``},
		{"uniq([true, false, true]) == [true, false] && len(uniq([nil, this.limit, 1, nil])) == 2", ``},
		{"len(uniq([b'ab', b'ab', 'ab', b'a'])) == 3 && len(uniq([duration('1s'), duration('1000ms'), 1000000000])) == 2", ``},
		{"len(uniq([date('2020-01-01T00:00:00Z'), date('2020-01-01T01:00:00+01:00'), this.at])) == 2", `at { seconds: 1 }`},
		{"uniq(this.u64s) == [2, 1] && uniq(this.tags) == ['a'] && len(uniq(this.vals)) == 2", `u64s: [2, 1, 2] tags: ['a', 'a'] vals { number_value: 1 } vals { null_value: NULL_VALUE } vals { number_value: 1 }`},
		{"uniq(1..3) == [1, 2, 3] && uniq(map(this.leaves, #.b)) == [1]", `leaves { b: 1 } leaves { b: 1 }`},
	} {
		if !ruleCheck(t, tt.expression, tt.text) {
			t.Errorf("%s on %q: got a violation", tt.expression, tt.text)
		}
	}
	for expression, want := range map[string]string{
		"len(uniq(this.leaves)) > 0":     "the items of this.leaves are lists, maps or messages, which uniq can't compare",
		"len(uniq([[1], [2]])) > 0":      "which uniq can't compare",
		"len(uniq([1, {'a': 1}])) > 0":   "which uniq can't compare",
		"len(uniq([this.tree])) > 0":     "which uniq can't compare",
		"len(uniq(this.tags)) > 0":       "",
		"len(uniq([b'a', b'b'])) > 0":    "",
		"len(uniq(this.lv ?? [])) >= 0":  "",
		"len(uniq([this.u64s, 1])) >= 0": "which uniq can't compare",
	} {
		err := ruleResult(t, expression, ``)
		if want == "" {
			if err != nil && !errors.Is(err, provet.ErrValidation) {
				t.Errorf("%s: %v", expression, err)
			}
			continue
		}
		if cerr, ok := errors.AsType[*provet.CompilationError](err); !ok || !strings.Contains(cerr.Err.Error(), want) {
			t.Errorf("%s: got %v, want a CompilationError containing %q", expression, err, want)
		}
	}
	err := ruleResult(t, "len(uniq(this.vals)) > 0", `vals { number_value: 1 } vals { list_value {} }`)
	if rerr, ok := errors.AsType[*provet.RuntimeError](err); !ok || !strings.Contains(rerr.Err.Error(), "uniq can't compare items of type") {
		t.Errorf("uniq over a list Value: got %v, want a RuntimeError", err)
	}

	var text strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&text, "u64s: %d ", i)
	}
	msg := ruleMessage(t, "len(uniq(this.u64s)) == 20000", text.String())
	v := newValidator(t)
	start := time.Now()
	if err := v.Validate(t.Context(), msg); err != nil {
		t.Fatal(err)
	}
	// Comparing each item with the others kept takes about a second.
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("uniq of 20000 numbers took %v", took)
	}
}

// TestUnique checks that unique compares ints, uints, floats, strings, bytes
// and bools as CEL does, takes lists of any type, rejects items of other
// types known when the rule compiles, and fails when it runs on items of
// other types only known then.
func TestUnique(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		expression, text string
		want             bool
	}{
		{"unique([1, 2, 3]) && !unique([1, 2, 1]) && unique([])", ``, true},
		{"unique(this.tags)", `tags: ['a', 'b']`, true},
		{"unique(this.tags)", `tags: ['a', 'a']`, false},
		{"unique(this.u64s)", `u64s: [1, 2]`, true},
		{"unique(this.u64s)", `u64s: [2, 2]`, false},
		{"unique(this.statuses)", `statuses: [STATUS_UNSPECIFIED, STATUS_ACTIVE]`, true},
		{"unique(this.statuses)", `statuses: [STATUS_ACTIVE, STATUS_ACTIVE]`, false},
		{"unique([1.5, 2.5]) && !unique([1.5, 1.5])", ``, true},
		{"unique([true, false]) && !unique([true, true])", ``, true},
		{"unique([b'a', b'b']) && !unique([b'a', b'a'])", ``, true},
		{"unique(map(this.vals, # ?? 0))", `vals { number_value: 1 } vals { string_value: "a" }`, true},
		{"unique(map(this.vals, # ?? 0))", `vals { number_value: 1 } vals { number_value: 1 }`, false},
		{"unique(split(this.s, ','))", `s: "a,b"`, true},
		{"unique(split(this.s, ','))", `s: "a,a"`, false},
		{"unique(1..3) && unique(this.start..this.end) && unique(keys(this.named))", `start: 1 end: 3 named { key: "a" value {} }`, true},
		{"unique([1, 1.0])", ``, false},
		{"unique([this.u64, 1.0])", `u64: 1`, false},
		{"unique([this.u64, 1])", `u64: 1`, false},
		{"unique([this.u64, -1]) && unique([this.u64, 18446744073709551615.5, 1.5])", `u64: 18446744073709551615`, false},
		{"unique([b'a', 'a']) && unique([0.0 / 0.0, 0.0 / 0.0]) && unique([1, 1.5, '1', true])", ``, true},
		{"unique(concat(map(this.vals, # ?? 0), [1]))", `vals { number_value: 1 }`, false},
	} {
		if got := ruleCheck(t, tt.expression, tt.text); got != tt.want {
			t.Errorf("%s on %q: got %v, want %v", tt.expression, tt.text, got, tt.want)
		}
	}
	for expression, want := range map[string]string{
		"unique(this.ats)":            "the items of this.ats are timestamps, which unique can't compare; it takes ints, uints, floats, strings, bytes and bools",
		"unique(this.waits)":          "the items of this.waits are durations, which unique can't compare",
		"unique(this.leaves)":         "the items of this.leaves are maps or messages, which unique can't compare",
		"unique([[1], [2]])":          "are lists, which unique can't compare",
		"unique([{'a': 1}])":          "are maps or messages, which unique can't compare",
		"unique([1, duration('1s')])": "are durations, which unique can't compare",
		"unique(this.s)":              "unique takes a list, but this.s is string",
		"unique(b'ab')":               "unique takes a list",
	} {
		if got := compileErrText(t, expression); !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want it to contain %q", expression, got, want)
		}
	}
	for _, tt := range []struct{ expression, text, want string }{
		{"unique(map(this.vals, # ?? 0))", `vals { number_value: 1 } vals { list_value {} }`, "unique can't compare items of type []interface {}"},
	} {
		err := ruleResult(t, tt.expression, tt.text)
		if rerr, ok := errors.AsType[*provet.RuntimeError](err); !ok || !strings.Contains(rerr.Err.Error(), tt.want) {
			t.Errorf("%s on %q: got %v, want a RuntimeError containing %q", tt.expression, tt.text, err, tt.want)
		}
	}
}

// TestFunctionArguments checks that provet's functions reject arguments of
// other kinds of numbers when the rule compiles, as Expr's checker lets
// integers of any kind fill float and int parameters, and fail when they
// run on values of unknown type that they don't take.
func TestFunctionArguments(t *testing.T) {
	t.Parallel()
	for expression, want := range map[string]string{
		"!isNan(this.start)":                         "isNan takes a float, but this.start is an int",
		"!isInf(this.u64)":                           "isInf takes a float, but this.u64 is an unsigned int",
		"!isInf(this.f, this.u32)":                   "isInf takes an int, but this.u32 is an unsigned int",
		"isIp('1.2.3.4', this.u64)":                  "isIp takes an int, but this.u64 is an unsigned int",
		"isIpPrefix('1.2.3.0/24', this.u32, true)":   "isIpPrefix takes an int, but this.u32 is an unsigned int",
		"!isNan(this.v ?? 0)":                        "isNan takes a float, but 0 is an int",
		"!isNan(this.limit ?? 0.5)":                  "isNan takes a float, but this.limit is an int",
		"!isInf(this.start > 0 ? this.f : this.end)": "isInf takes a float, but this.end is an int",
		"isIp('1.2.3.4', this.ou64 ?? 4)":            "isIp takes an int, but this.ou64 is an unsigned int",
	} {
		if got := compileErrText(t, expression); !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want it to contain %q", expression, got, want)
		}
	}
	for _, tt := range []struct{ expression, text string }{
		{"!isNan(this.f) && !isInf(1) && !isInf(-1) && !isInf(2 * 3) && isInf(1.0 / 0.0, 1) && !isInf(this.f, -1)", `f: 1.5`},
		{"isIp('1.2.3.4', 4) && isIpPrefix('1.2.3.0/24', 4, true) && isIp('::1', int(this.u32)) && isIp('::1', this.limit ?? 6)", `u32: 6`},
		{"!isNan(this.v ?? 0.0) && !isInf(this.v ?? 0.0)", ``},
		{"!isNan(this.v ?? 0.0)", `v { number_value: 1 }`},
	} {
		if !ruleCheck(t, tt.expression, tt.text) {
			t.Errorf("%s on %q: got a violation", tt.expression, tt.text)
		}
	}
	for _, tt := range []struct{ expression, text, want string }{
		{"!isNan(this.v ?? 0.0)", `v { string_value: "x" }`, "isNan: argument 1 is string, wanted a float"},
		{"isEmail(this.v ?? '')", `v { number_value: 1 }`, "isEmail: argument 1 is float64, wanted a string"},
		{"isIp('::1', this.v ?? 6)", `v { number_value: 6 }`, "isIp: argument 2 is float64, wanted an int"},
	} {
		err := ruleResult(t, tt.expression, tt.text)
		if rerr, ok := errors.AsType[*provet.RuntimeError](err); !ok || !strings.Contains(rerr.Err.Error(), tt.want) {
			t.Errorf("%s on %q: got %v, want a RuntimeError containing %q", tt.expression, tt.text, err, tt.want)
		}
	}
}

// TestFunctionResults checks that results of WithFunction functions whose
// return type can hold nil must be guarded, as unset fields must.
func TestFunctionResults(t *testing.T) {
	t.Parallel()
	opts := []provet.ValidatorOption{
		provet.WithFunction("lookup", func(...any) (any, error) { return nil, nil }, new(func(string) any)),
		provet.WithFunction("name", func(...any) (any, error) { return "x", nil }, new(func(string) string)),
		provet.WithFunction("names", func(...any) (any, error) { return []string{"a"}, nil }, new(func() []string)),
		provet.WithFunction("counts", func(...any) (any, error) { return map[string]int(nil), nil }, new(func() map[string]int)),
	}
	for expression, want := range map[string]string{
		"len(lookup('a')) > 0":  "lookup(\"a\") can be nil",
		"lookup('a').x == 1":    "can be unset (nil), so reading x",
		"len(names()) > 0":      "names() can be nil",
		"counts()['a'] + 1 > 0": "can be unset (nil), so reading",
		"all(names(), # != '')": "names() can be nil",
	} {
		err := newValidator(t, opts...).Validate(t.Context(), ruleMessage(t, expression, ``))
		if cerr, ok := errors.AsType[*provet.CompilationError](err); !ok || !strings.Contains(cerr.Err.Error(), want) {
			t.Errorf("%s: got %v, want a CompilationError containing %q", expression, err, want)
		}
	}
	for _, expression := range []string{
		"len(lookup('a') ?? '') == 0 && lookup('a') == nil",
		"let r = lookup('a'); r == nil || len(r) > 0",
		"len(name('a')) > 0 && isEmail(name('a') + '@example.com')",
		"all(names() ?? [], len(#) > 0) && len(counts() ?? {}) == 0",
	} {
		if !ruleCheck(t, expression, ``, opts...) {
			t.Errorf("%s: got a violation", expression)
		}
	}
}

// TestAnalysisBudget checks that expressions whose analysis takes too much
// work, such as deeply nested reduce calls, fail to compile quickly.
func TestAnalysisBudget(t *testing.T) {
	t.Parallel()
	body := "#acc"
	for range 30 {
		body = "reduce(this.tags, [" + body + "], 0)"
	}
	expression := "first([reduce(this.tags, " + body + ", 0)]) != nil"
	start := time.Now()
	if got := compileErrText(t, expression); !strings.Contains(got, "the expression is too complex to analyze") {
		t.Errorf("got %q, want an expression too complex to analyze", got)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("the analysis stopped after %v", took)
	}
}

// TestSortByUnsigned checks that sortBy rejects keys that can be unsigned,
// which Expr orders as ints, and that int() of them works below 2^63.
func TestSortByUnsigned(t *testing.T) {
	t.Parallel()
	for expression, want := range map[string]string{
		"sortBy(this.u64s, #)[0] == 1":                 "sortBy can't order unsigned keys; convert the key with int(...), which fails for values above 2^63-1",
		"len(sortBy(this.leaves, this.u32)) > 0":       "sortBy can't order unsigned keys",
		"len(sortBy(this.u64s, #, 'desc')) > 0":        "sortBy can't order unsigned keys",
		"len(sortBy(this.vals, #)) > 0":                "sortBy can't order keys of unknown type, which can be unsigned",
		"len(sortBy(this.u64s, this.ou64 ?? 0)) > 0":   "keys of unknown type",
		"len(sortBy(this.tags, # == 'a' ? 1 : 2)) > 0": "",
		"len(sortBy(this.u64s, int(#), 'desc')) >= 0":  "",
		"len(sortBy(this.leaves, #.b)) >= 0":           "",
	} {
		err := ruleResult(t, expression, ``)
		if want == "" {
			if err != nil && !errors.Is(err, provet.ErrValidation) {
				t.Errorf("%s: %v", expression, err)
			}
			continue
		}
		cerr, ok := errors.AsType[*provet.CompilationError](err)
		if !ok || !strings.Contains(cerr.Err.Error(), want) || strings.Contains(cerr.Err.Error(), "rule") {
			t.Errorf("%s: got %v, want a CompilationError containing %q", expression, err, want)
		}
	}
	if expression := "sortBy(this.u64s, int(#))[0] == 1 && sortBy(this.u64s, int(#), 'desc')[0] == 9223372036854775807"; !ruleCheck(t, expression, `u64s: [9223372036854775807, 1]`) {
		t.Errorf("%s: got a violation", expression)
	}
	ruleOverflow(t, "sortBy(this.u64s, int(#))[0] == 1", `u64s: [18446744073709551615, 1]`, false)
}

// TestReservedNames checks that expressions can't write the names starting
// with $ that provet inserts, such as the context of the call.
func TestReservedNames(t *testing.T) {
	t.Parallel()
	for expression, want := range map[string]string{
		"$ctx.Value('k') != nil":                "$ctx: names starting with $ are reserved",
		"$add(1, 2) == 3":                       "$add: names starting with $ are reserved",
		"$any(this.start) == 1":                 "$any: names starting with $ are reserved",
		"$tick()":                               "$tick: names starting with $ are reserved",
		"1 | $eq(1)":                            "$eq: names starting with $ are reserved",
		"let $x = 1; $x == 1":                   "$x: names starting with $ are reserved",
		"this.tree?.$title == ''":               "$title: names starting with $ are reserved",
		"this.at != nil && this.at.$Year() > 0": "$Year: names starting with $ are reserved",
		"$env['this'] != nil":                   "$env can't be used",
	} {
		if got := compileErrText(t, expression); !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want it to contain %q", expression, got, want)
		}
	}
	for _, expression := range []string{"let x$1 = this.start; x$1 >= 0 || true", "{'$ref': 1}['$ref'] == 1"} {
		if !ruleCheck(t, expression, `start: 1`) {
			t.Errorf("%s: got a violation", expression)
		}
	}
}

// quadratic is a rule that takes time quadratic in the number of tags.
const quadratic = "all(this.tags, let x = #; count(this.tags, # == x) == 1)"

func tags(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "tags: %q ", "t"+strconv.Itoa(i))
	}
	return b.String()
}

// TestRuleIterations checks that the closures of rules count their
// iterations, against WithMaxRuleIterations and to check the context.
func TestRuleIterations(t *testing.T) {
	t.Parallel()
	t.Run("deadline", func(t *testing.T) {
		t.Parallel()
		v := newValidator(t)
		msg := ruleMessage(t, quadratic, tags(20000))
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := v.Validate(ctx, msg)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want context.DeadlineExceeded", err)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("the rule stopped after %v", took)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err := newValidator(t).Validate(ctx, ruleMessage(t, quadratic, tags(3)))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	})
	for _, tt := range []struct {
		expression, text string
		// iterations is how many the closures run.
		iterations int
	}{
		{"all(this.tags, # != '')", tags(3), 3},
		{"all(this.tags, # != '' && all(this.tags, # != ''))", tags(3), 12},
		{"map(filter(this.tags, # != 't0'), # + 'x')[1] == 't2x'", tags(3), 5},
		{"reduce(this.tags, #acc + len(#), 0) > 0", tags(4), 4},
		{"sum(this.tags, len(#)) > 0 && one(this.tags, # == 't1')", tags(3), 6},
		{"len(sortBy(this.tags, #)) == 3", tags(3), 3},
		{"sum(map(this.tags, len(#))) == 6 && sum(this.tags, 1) == 3", tags(3), 6},
		// Builtins and operators in closures that walk a list or map count
		// its items, once however deeply the closures nest.
		{"all(this.tags, # in this.tags)", tags(3), 12},
		{"all(this.u64s, sum(this.u64s) > 0)", `u64s: [1, 2, 3]`, 12},
		{"all(this.tags, len(uniq(this.tags)) > 0 && len(keys(this.named)) == 1)", tags(3) + ` named { key: "a" value {} }`, 15},
		{"all(this.tags, all(this.tags, # in this.tags))", tags(2), 14},
		{"all(this.tags, this.tags == this.tags && # in ['t0', 't1', 't2'])", tags(3), 21},
		{"all(this.tags, 1 in 1..3 && unique(this.tags) && sum(1..2) == 3)", tags(3), 12},
		{"this.start > 0", `start: 1`, 0},
	} {
		if tt.iterations > 0 {
			if !ruleCheck(t, tt.expression, tt.text, provet.WithMaxRuleIterations(tt.iterations)) {
				t.Errorf("%s: got a violation", tt.expression)
			}
			err := newValidator(t, provet.WithMaxRuleIterations(tt.iterations-1)).Validate(t.Context(), ruleMessage(t, tt.expression, tt.text))
			rerr, ok := errors.AsType[*provet.RuntimeError](err)
			want := fmt.Sprintf("exceeded %d iterations", tt.iterations-1)
			if !ok || rerr.RuleID != "rule" || !strings.Contains(rerr.Err.Error(), want) {
				t.Errorf("%s with %d iterations: got %v, want a RuntimeError containing %q", tt.expression, tt.iterations-1, err, want)
			}
		}
		if !ruleCheck(t, tt.expression, tt.text, provet.WithMaxRuleIterations(0)) {
			t.Errorf("%s without a limit: got a violation", tt.expression)
		}
	}

	// Builtins that walk a long list in a closure stop at the limit.
	var u64s strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&u64s, "u64s: %d ", i+1)
	}
	for _, expression := range []string{
		"all(this.u64s, # in this.u64s)",
		"all(this.u64s, sum(this.u64s) > 0)",
		"all(this.u64s, len(uniq(this.u64s)) > 0)",
	} {
		start := time.Now()
		err := newValidator(t, provet.WithMaxRuleIterations(25000)).Validate(t.Context(), ruleMessage(t, expression, u64s.String()))
		if rerr, ok := errors.AsType[*provet.RuntimeError](err); !ok || !strings.Contains(rerr.Err.Error(), "exceeded 25000 iterations") {
			t.Errorf("%s: got %v, want a RuntimeError about the limit", expression, err)
		}
		if took := time.Since(start); took > time.Second {
			t.Errorf("%s stopped after %v", expression, took)
		}
	}
}

// TestWithFunctionErrors checks that New rejects functions expressions
// can't call, or that would hide provet's and Expr's.
func TestWithFunctionErrors(t *testing.T) {
	t.Parallel()
	fn := func(args ...any) (any, error) { return true, nil }
	sig := new(func(string) bool)
	for _, tt := range []struct {
		name string
		fn   func(...any) (any, error)
		sigs []any
		want string
	}{
		{"ok", nil, []any{sig}, "the function is nil"},
		{"ok", fn, []any{"string"}, "signature 0 is string, not a typed nil function pointer"},
		{"ok", fn, []any{sig, nil}, "signature 1 is <nil>"},
		{"ok", fn, []any{new(func(string))}, "must return one value"},
		{"ok", fn, []any{new(func(string) (bool, int))}, "must return one value, or a value and an error"},
		{"1abc", fn, []any{sig}, "the name isn't an identifier"},
		{"a-b", fn, []any{sig}, "the name isn't an identifier"},
		{"$ctx", fn, []any{sig}, "names starting with $ are reserved"},
		{"in", fn, []any{sig}, "keyword"},
		{"matches", fn, []any{sig}, "keyword"},
		{"true", fn, []any{sig}, "keyword"},
		{"this", fn, []any{sig}, "variable of custom rules"},
		{"isEmail", fn, []any{sig}, "function provet provides"},
		{"len", fn, []any{sig}, "builtin function of Expr"},
		{"all", fn, []any{sig}, "builtin function of Expr"},
	} {
		_, err := provet.New(provet.WithFunction(tt.name, tt.fn, tt.sigs...))
		prefix := fmt.Sprintf("provet: WithFunction %q: ", tt.name)
		if err == nil || errors.Is(err, provet.ErrCompilation) || !strings.HasPrefix(err.Error(), prefix) || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("WithFunction(%q): got %v, want an error starting with %q containing %q", tt.name, err, prefix, tt.want)
		}
	}
	if _, err := provet.New(provet.WithFunction("ok", fn, sig, new(func(string, int) (bool, error)))); err != nil {
		t.Errorf("a valid function: %v", err)
	}
}

// TestCompilePanics checks that a panic while compiling a rule, here from
// an Expr option that declares a function with a bad signature, becomes a
// CompilationError.
func TestCompilePanics(t *testing.T) {
	t.Parallel()
	bad := exprhook.WithExprOptions(expr.Function("bad", func(...any) (any, error) { return nil, nil }, "not a function"))
	v, err := provet.New(bad.(provet.ValidatorOption))
	if err != nil {
		t.Fatal(err)
	}
	err = v.Validate(t.Context(), ruleMessage(t, "this.start > 0", `start: 1`))
	cerr, ok := errors.AsType[*provet.CompilationError](err)
	if !ok || !strings.Contains(cerr.Err.Error(), "panicked") || cerr.RuleID != "rule" {
		t.Errorf("got %v, want a CompilationError of the rule about a panic", err)
	}
}

// TestNowFuncNil checks that WithNowFunc(nil) restores the default clock,
// which reads now in UTC.
func TestNowFuncNil(t *testing.T) {
	t.Parallel()
	expression := "string(now) endsWith ' UTC' && now.Year() >= 2026"
	v, err := provet.New(provet.WithNowFunc(nil))
	if err != nil {
		t.Fatal(err)
	}
	msg := ruleMessage(t, expression, ``)
	for _, opts := range [][]provet.ValidateOption{nil, {provet.WithNowFunc(nil)}} {
		if err := v.Validate(t.Context(), msg, opts...); err != nil {
			t.Errorf("%v", err)
		}
	}
}

// TestTimeZones checks that rules can't depend on the time zone of the
// host, and that dates without a zone parse as UTC.
func TestTimeZones(t *testing.T) {
	t.Parallel()
	for expression, want := range map[string]string{
		"timezone('Europe/Paris') != nil":                         "timezone isn't supported",
		"date('2020-01-01', '2006-01-02', 'Local').Year() > 2000": "date with a time zone isn't supported",
		"now.Local().Year() > 2000":                               "now.Local() isn't supported",
		"this.at != nil && this.at.Local().Hour() > 0":            "this.at.Local() isn't supported",
		"date(now.Location(), '2020-01-01').Year() > 0":           "date takes a string and an optional layout",
	} {
		if got := compileErrText(t, expression); !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want it to contain %q", expression, got, want)
		}
	}
	for _, expression := range []string{
		"date('2020-01-01') == date('2020-01-01T00:00:00Z')",
		"string(date('2020-01-01')) == '2020-01-01 00:00:00 +0000 UTC'",
		"date('2020-01-02 03:04', '2006-01-02 15:04').Hour() == 3",
		"string(date('2020-01-02 03:04', '2006-01-02 15:04')) endsWith 'UTC'",
		"date('02 Jan 20 03:04 PST').Hour() == 3",
		"date('2020-01-02T03:04:05+01:00').UTC().Hour() == 2",
	} {
		if !ruleCheck(t, expression, `at { seconds: 1767225600 }`) {
			t.Errorf("%s: got a violation", expression)
		}
	}
}

// TestFieldRulesPartial checks that field rules on lists and maps of
// messages, which convert only what they read of the items and values,
// give the results of the same rules that convert them whole, as using
// `this` whole does.
func TestFieldRulesPartial(t *testing.T) {
	t.Parallel()
	texts := map[string][]string{
		"trees": {
			``,
			`trees { title: "a" leaves { b: 1 } } trees { title: "b" first { a: "y" b: 1 } }`,
			`trees { title: "" leaves { b: -1 } leaves { b: 2 } } trees { first { a: "x" } } trees {}`,
		},
		"named": {
			``,
			`named { key: "x" value { title: "a" leaves { b: 1 } } } named { key: "y" value { first { b: 1 } } }`,
			`named { key: "a" value { title: "bad" leaves { b: -1 } } } named { key: "x" value { title: "bad" } } named { key: "z" value {} }`,
		},
	}
	rules := map[string][]string{
		"trees": {
			"all(this, #.title != '')",
			"len(this) <= 2",
			"all(this, all(#.leaves, #.b >= 0))",
			"sum(this, len(#.leaves)) < 2",
			"len(this) == 0 || this[0].first?.a != 'x' && this[len(this) - 1].title != 'b'",
			"count(this, #.first != nil) <= 1 && any(this, #.first?.b == 1) || len(this) != 2",
			"findIndex(this, #.title == 'b') != 1 && all(map(this, #.first), # == nil || #.a != 'x')",
			"len(this) == 0 || this[0] != nil && this[0].title == 'a'",
		},
		"named": {
			"len(this) <= 2",
			"all(values(this), #.title != '')",
			"all(keys(this), this[#].first?.b != 1)",
			"(this['x']?.title ?? '') != 'bad' && (this.x?.leaves ?? []) == []",
			"'x' in this || len(this) == 0",
			"all(values(this), all(#.leaves, #.b >= 0)) && none(keys(this), # == 'z')",
			"this['a'] == nil || len(this['a'].leaves) == 0",
		},
	}
	v := newValidator(t)
	for field, expressions := range rules {
		for _, expression := range expressions {
			for _, text := range texts[field] {
				partial := v.Validate(t.Context(), fieldRuleMessage(t, field, expression, text))
				whole := v.Validate(t.Context(), fieldRuleMessage(t, field, "("+expression+") && this != nil", text))
				if partial != nil && !errors.Is(partial, provet.ErrValidation) {
					t.Errorf("%s on %q: %v", expression, text, partial)
				}
				if fmt.Sprint(partial) != fmt.Sprint(whole) {
					t.Errorf("%s on %q: got %v, and %v when converted whole", expression, text, partial, whole)
				}
			}
		}
	}
}
