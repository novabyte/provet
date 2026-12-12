// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

// BenchmarkExpr measures valid messages with custom rules, which Buf's
// protovalidate can't run (they are Expr, not CEL). The messages are dynamic,
// so absolute numbers are higher than for generated types.
func BenchmarkExpr(b *testing.B) {
	v := newValidator(b)
	type bench struct {
		name string
		msg  proto.Message
	}
	var benches []bench
	for _, bm := range []struct{ name, msg, text string }{
		{"field", "FieldExpr", `name: "hello world"`},
		{"message", "Order", `start: 1 end: 1000 note: "x"`},
		{"now", "NowTwice", `n: 1`},
		{"nested_presence", "HasTree", `tree { title: "t"` + strings.Repeat(` leaves { a: "aaaa" b: 123456 }`, 20) + ` }`},
		{"nested_fields", "Reads", `tree { first { a: "x" }` + strings.Repeat(` leaves { a: "aaaa" b: 123456 }`, 20) + ` } limit: 1`},
		{"field_predicate_100", "FieldItems", benchLeaves(100)},
	} {
		benches = append(benches, bench{bm.name, message(b, bm.msg, bm.text)})
	}
	for _, bm := range []struct{ name, expression, text string }{
		{"predicate_100", "all(this.leaves, #.b >= 0 && #.a != '')", benchLeaves(100)},
		{"nested_predicate", "all(this.leaves, let x = #; any(this.leaves, #.b == x.b))", benchLeaves(20)},
		{"unsigned", "this.u64 > 100 && this.u64 % 2 == 1 && this.u32 <= this.u64", `u64: 9223372036854775807 u32: 7`},
		{"mixed_arith", "this.u64 + this.start * 2 - this.u32 > 0 && (this.ou64 ?? 0) - 1 < this.u64", `u64: 1000 u32: 7 start: 3 ou64: 500`},
		{"sum_100", "sum(this.u64s) > 0", benchU64s(100)},
		{"sum_predicate_100", "sum(this.leaves, #.b) > 0", benchLeaves(100)},
		{"uniq_100", "len(uniq(this.u64s)) == 100", benchU64s(100)},
	} {
		benches = append(benches, bench{bm.name, ruleMessage(b, bm.expression, bm.text)})
	}
	for _, bm := range benches {
		if err := v.Validate(context.Background(), bm.msg); err != nil {
			b.Fatalf("%s: %v", bm.name, err)
		}
		b.Run(bm.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = v.Validate(context.Background(), bm.msg)
			}
		})
	}
}

// benchLeaves is the text of n leaves with distinct values.
func benchLeaves(n int) string {
	var s strings.Builder
	for i := range n {
		fmt.Fprintf(&s, `leaves { a: "a%d" b: %d } `, i, i)
	}
	return s.String()
}

// benchU64s is the text of n distinct u64s.
func benchU64s(n int) string {
	var s strings.Builder
	for i := range n {
		fmt.Fprintf(&s, `u64s: %d `, 1000+i)
	}
	return s.String()
}
