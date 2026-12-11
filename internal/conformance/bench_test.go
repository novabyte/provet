// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/protovalidate-testing/protocolbuffers/go/buf/validate/conformance/cases"
	"buf.build/go/protovalidate"
	"github.com/novabyte/provet"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Generated messages from the conformance suite, compared with Buf's
// protovalidate. Run with: go test -bench . -benchmem
var benchMessages = []struct {
	name string
	msg  proto.Message
	// cancellable validates with a context that can be cancelled, which
	// provet checks between list items; protovalidate takes no context.
	cancellable bool
}{
	{"StringMinMaxLen/valid", &cases.StringMinMaxLen{Val: strings.Repeat("a", 3)}, false},
	{"StringEmail/valid", &cases.StringEmail{Val: "foo@example.com"}, false},
	{"Int64GTELTE/valid", &cases.Int64GTELTE{Val: 200}, false},
	{"MessageRequired/valid", &cases.MessageRequired{Val: &cases.TestMsg{Const: "foo"}}, false},
	{"RepeatedItemRule/valid", &cases.RepeatedItemRule{Val: []float32{1, 2, 3, 4, 5, 6, 7, 8}}, false},
	{"MapKeys/valid", &cases.MapKeys{Val: map[int64]string{-1: "a", -2: "b", -3: "c"}}, false},
	{"RepeatedUnique16/valid", &cases.RepeatedUnique{Val: strings.Fields("a b c d e f g h i j k l m n o p")}, false},
	{"MapKeys1000/valid", &cases.MapKeys{Val: negativeKeys(1000)}, false},
	{"RepeatedItemRule1000/valid", &cases.RepeatedItemRule{Val: positiveFloats(1000)}, false},
	{"RepeatedItemRule1000Cancellable/valid", &cases.RepeatedItemRule{Val: positiveFloats(1000)}, true},
	{"TimestampLTNow/valid", &cases.TimestampLTNow{Val: timestamppb.New(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))}, false},
	{"IgnoreZeroItems100/valid", ignoreZeroItems(100), false},
	{"KitchenSink/invalid", &cases.KitchenSinkMessage{Val: &cases.ComplexTestMsg{}}, false},
}

func negativeKeys(n int) map[int64]string {
	m := make(map[int64]string, n)
	for i := range n {
		m[-int64(i)-1] = "a"
	}
	return m
}

func positiveFloats(n int) []float32 {
	out := make([]float32, n)
	for i := range out {
		out[i] = float32(i + 1)
	}
	return out
}

// ignoreZeroItems returns a message of n repeated message items whose rules
// are skipped when they are empty (IGNORE_IF_ZERO_VALUE); every other item
// is empty. The conformance suite has no such type, so it is built here.
func ignoreZeroItems(n int) proto.Message {
	item := (*cases.TestMsg)(nil).ProtoReflect().Descriptor()
	text := fmt.Sprintf(`name: "bench/ignore_zero.proto" package: "bench" syntax: "proto3"
dependency: "buf/validate/validate.proto"
dependency: %q
message_type { name: "IgnoreZeroItems" field { name: "val" number: 1 type: TYPE_MESSAGE label: LABEL_REPEATED type_name: ".%s"
  options { [buf.validate.field] { repeated { items { ignore: IGNORE_IF_ZERO_VALUE } } } } } }`, item.ParentFile().Path(), item.FullName())
	fdp := &descriptorpb.FileDescriptorProto{}
	if err := prototext.Unmarshal([]byte(text), fdp); err != nil {
		panic(err)
	}
	fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
	if err != nil {
		panic(err)
	}
	msg := dynamicpb.NewMessage(fd.Messages().Get(0))
	list := msg.Mutable(fd.Messages().Get(0).Fields().Get(0)).List()
	for i := range n {
		item := &cases.TestMsg{}
		if i%2 == 0 {
			item.Const = "foo"
		}
		list.Append(protoreflect.ValueOfMessage(item.ProtoReflect()))
	}
	return msg
}

func BenchmarkValidate(b *testing.B) {
	ours, _ := provet.New()
	theirs, _ := protovalidate.New()
	for _, m := range benchMessages {
		b.Run("provet/"+m.name, func(b *testing.B) {
			ctx := context.Background()
			if m.cancellable {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				b.Cleanup(cancel)
			}
			b.ReportAllocs()
			for b.Loop() {
				_ = ours.Validate(ctx, m.msg)
			}
		})
		b.Run("protovalidate/"+m.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = theirs.Validate(m.msg)
			}
		})
	}
}

// BenchmarkNew measures creating a validator and compiling one message.
func BenchmarkNew(b *testing.B) {
	msg := &cases.KitchenSinkMessage{Val: &cases.ComplexTestMsg{}}
	b.Run("provet", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			v, _ := provet.New()
			_ = v.Validate(context.Background(), msg)
		}
	})
	b.Run("protovalidate", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			v, _ := protovalidate.New()
			_ = v.Validate(msg)
		}
	})
}
