// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"context"
	"flag"
	"slices"
	"strings"
	"testing"

	_ "buf.build/gen/go/bufbuild/protovalidate-testing/protocolbuffers/go/buf/validate/conformance/cases"
	_ "buf.build/gen/go/bufbuild/protovalidate-testing/protocolbuffers/go/buf/validate/conformance/cases/custom_rules"
	"buf.build/go/protovalidate"
	"github.com/novabyte/provet"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

var suiteEach = flag.Bool("suite.each", false, "run BenchmarkSuite once per conformance message type")

// casesPrefix is the package of the conformance suite's message types.
const casesPrefix = "buf.validate.conformance.cases."

// suiteType is a conformance message type with the messages decoded from
// its seeds.
type suiteType struct {
	name string
	msgs []proto.Message
}

// BenchmarkSuite compares provet with Buf's protovalidate across the
// conformance suite: each op validates every seed message (see seeds) of
// every type FuzzDifferential fuzzes, the types whose rules provet
// compiles, which excludes those with CEL rules. Messages either validator
// can't compile rules for are left out, and every message is validated
// once before timing, so rules are compiled and cached outside the loop.
// The ns/msg metric is the time per message validated.
//
// It is for local investigation only:
//
//	go test -run '^$' -bench Suite -benchmem
//
// With -suite.each it runs one sub-benchmark per type instead, named
// provet/<type> and protovalidate/<type>:
//
//	go test -run '^$' -bench 'Suite/.*/String' -suite.each
func BenchmarkSuite(b *testing.B) {
	ours, err := provet.New()
	if err != nil {
		b.Fatal(err)
	}
	theirs, err := protovalidate.New()
	if err != nil {
		b.Fatal(err)
	}
	types := suiteTypes(b, ours, theirs)
	impls := []struct {
		name     string
		validate func(proto.Message) error
	}{
		{"provet", func(m proto.Message) error { return ours.Validate(context.Background(), m) }},
		{"protovalidate", func(m proto.Message) error { return theirs.Validate(m) }},
	}
	for _, impl := range impls {
		b.Run(impl.name, func(b *testing.B) {
			if !*suiteEach {
				benchmarkMessages(b, impl.validate, types...)
				return
			}
			for _, st := range types {
				b.Run(st.name, func(b *testing.B) { benchmarkMessages(b, impl.validate, st) })
			}
		})
	}
}

func benchmarkMessages(b *testing.B, validate func(proto.Message) error, types ...suiteType) {
	var n int
	for _, st := range types {
		n += len(st.msgs)
	}
	b.ReportAllocs()
	for b.Loop() {
		for _, st := range types {
			for _, msg := range st.msgs {
				_ = validate(msg)
			}
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*n), "ns/msg")
}

// suiteTypes returns the conformance message types ours compiles, sorted by
// name, each with its seed messages that neither validator fails to compile
// rules for. Validating them here compiles and caches their rules.
func suiteTypes(b *testing.B, ours *provet.Validator, theirs protovalidate.Validator) []suiteType {
	b.Helper()
	ctx := context.Background()
	var mts []protoreflect.MessageType
	for mt := range protoregistry.GlobalTypes.RangeMessages {
		if !strings.HasPrefix(string(mt.Descriptor().FullName()), casesPrefix) {
			continue
		}
		if isType[*provet.CompilationError](ours.Validate(ctx, mt.New().Interface())) {
			continue
		}
		mts = append(mts, mt)
	}
	slices.SortFunc(mts, func(a, b protoreflect.MessageType) int {
		return cmp.Compare(a.Descriptor().FullName(), b.Descriptor().FullName())
	})
	var out []suiteType
	for _, mt := range mts {
		st := suiteType{name: strings.TrimPrefix(string(mt.Descriptor().FullName()), casesPrefix)}
		for _, seed := range seeds(mt.Descriptor(), 1) {
			msg := mt.New().Interface()
			if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(seed, msg); err != nil {
				continue
			}
			if isType[*provet.CompilationError](ours.Validate(ctx, msg)) ||
				isType[*protovalidate.CompilationError](theirs.Validate(msg)) {
				continue
			}
			st.msgs = append(st.msgs, msg)
		}
		if len(st.msgs) > 0 {
			out = append(out, st)
		}
	}
	if len(out) == 0 {
		b.Fatal("no conformance case types registered")
	}
	return out
}
