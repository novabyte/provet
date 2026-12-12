// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"github.com/expr-lang/expr"
	"github.com/novabyte/provet"
	examplepbv1 "github.com/novabyte/provet/internal/examplepb/v1"
	"github.com/novabyte/provet/internal/exprhook"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	_ "google.golang.org/protobuf/types/known/anypb"
	_ "google.golang.org/protobuf/types/known/durationpb"
	_ "google.golang.org/protobuf/types/known/fieldmaskpb"
	_ "google.golang.org/protobuf/types/known/structpb"
	_ "google.golang.org/protobuf/types/known/timestamppb"
	_ "google.golang.org/protobuf/types/known/wrapperspb"
)

// The test schemas are FileDescriptorProtos in text format, so the tests need
// no code generation. Options set extensions in the global registry
// (buf.validate and provet.v1); extensions declared here are resolved
// dynamically. The conformance suite covers the standard rules in depth; the
// messages here cover what is specific to provet.

const testFile = `
name: "test/v1/test.proto" package: "test.v1" syntax: "proto3"
dependency: "buf/validate/validate.proto"
dependency: "provetpb/v1/provet.proto"
dependency: "google/protobuf/any.proto"
dependency: "google/protobuf/duration.proto"
dependency: "google/protobuf/field_mask.proto"
dependency: "google/protobuf/struct.proto"
dependency: "google/protobuf/timestamp.proto"
dependency: "google/protobuf/wrappers.proto"
enum_type { name: "Status" value { name: "STATUS_UNSPECIFIED" number: 0 } value { name: "STATUS_ACTIVE" number: 1 } }
message_type {
  name: "Strings"
  field { name: "name" number: 1 type: TYPE_STRING options { [buf.validate.field] { string { min_len: 2 max_len: 4 } } } }
  field { name: "email" number: 2 type: TYPE_STRING options { [buf.validate.field] { string { email: true } } } }
  field { name: "tag" number: 3 type: TYPE_STRING options { [buf.validate.field] { string { pattern: "^[a-z]+$" prefix: "x" } } } }
}
message_type {
  name: "Numbers"
  field { name: "outside" number: 1 type: TYPE_INT32 options { [buf.validate.field] { int32 { gt: 10 lt: 5 } } } }
  field { name: "ratio" number: 2 type: TYPE_DOUBLE options { [buf.validate.field] { double { gte: 0 lte: 1 finite: true } } } }
  field { name: "count" number: 3 type: TYPE_UINT64 options { [buf.validate.field] { uint64 { in: [1, 2, 3] } } } }
}
message_type {
  name: "Collections"
  field { name: "ids" number: 1 type: TYPE_STRING label: LABEL_REPEATED
    options { [buf.validate.field] { repeated { min_items: 1 unique: true items { string { uuid: true } } } } } }
  field { name: "scores" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.Collections.ScoresEntry" label: LABEL_REPEATED
    options { [buf.validate.field] { map { keys { string { min_len: 2 } } values { int32 { gte: 0 } } } } } }
  nested_type { name: "ScoresEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_INT32 } }
}
message_type {
  name: "Presence"
  options { [buf.validate.message] { oneof { fields: ["x", "y"] required: true } } }
  field { name: "a" number: 1 type: TYPE_STRING proto3_optional: true oneof_index: 1 options { [buf.validate.field] { required: true } } }
  field { name: "b" number: 2 type: TYPE_STRING oneof_index: 0 }
  field { name: "c" number: 3 type: TYPE_INT32 oneof_index: 0 }
  field { name: "x" number: 4 type: TYPE_STRING }
  field { name: "y" number: 5 type: TYPE_STRING }
  field { name: "status" number: 6 type: TYPE_ENUM type_name: ".test.v1.Status" options { [buf.validate.field] { enum { defined_only: true } } } }
  oneof_decl { name: "choice" options { [buf.validate.oneof] { required: true } } }
  oneof_decl { name: "_a" }
}
message_type {
  name: "WellKnown"
  field { name: "wrapped" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.Int32Value" options { [buf.validate.field] { int32 { gt: 0 } } } }
  field { name: "at" number: 2 type: TYPE_MESSAGE type_name: ".google.protobuf.Timestamp" options { [buf.validate.field] { timestamp { within { seconds: 60 } } } } }
  field { name: "wait" number: 3 type: TYPE_MESSAGE type_name: ".google.protobuf.Duration" options { [buf.validate.field] { duration { lt { seconds: 10 } } } } }
  field { name: "payload" number: 4 type: TYPE_MESSAGE type_name: ".google.protobuf.Any" options { [buf.validate.field] { any { in: ["type.googleapis.com/test.v1.Strings"] } } } }
  field { name: "mask" number: 5 type: TYPE_MESSAGE type_name: ".google.protobuf.FieldMask" options { [buf.validate.field] { field_mask { in: ["name"] } } } }
  field { name: "exact" number: 6 type: TYPE_MESSAGE type_name: ".google.protobuf.FieldMask" options { [buf.validate.field] { field_mask { const { paths: ["a", "b"] } } } } }
}
message_type {
  name: "LongLists"
  field { name: "code" number: 1 type: TYPE_STRING options { [buf.validate.field] { string {
    in: ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q"] } } } }
  field { name: "n" number: 2 type: TYPE_INT64 options { [buf.validate.field] { int64 {
    not_in: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17] } } } }
  field { name: "raw" number: 3 type: TYPE_BYTES options { [buf.validate.field] { bytes {
    in: ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q"] } } } }
  field { name: "ratio" number: 4 type: TYPE_DOUBLE options { [buf.validate.field] { double {
    in: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, nan] } } } }
}
message_type {
  name: "Unique"
  field { name: "flags" number: 1 type: TYPE_BOOL label: LABEL_REPEATED options { [buf.validate.field] { repeated { unique: true } } } }
  field { name: "statuses" number: 2 type: TYPE_ENUM type_name: ".test.v1.Status" label: LABEL_REPEATED options { [buf.validate.field] { repeated { unique: true } } } }
  field { name: "names" number: 3 type: TYPE_STRING label: LABEL_REPEATED options { [buf.validate.field] { repeated { unique: true } } } }
  field { name: "blobs" number: 4 type: TYPE_BYTES label: LABEL_REPEATED options { [buf.validate.field] { repeated { unique: true } } } }
  field { name: "ratios" number: 5 type: TYPE_DOUBLE label: LABEL_REPEATED options { [buf.validate.field] { repeated { unique: true } } } }
  field { name: "counts" number: 6 type: TYPE_FIXED32 label: LABEL_REPEATED options { [buf.validate.field] { repeated { unique: true } } } }
  field { name: "deltas" number: 7 type: TYPE_SINT64 label: LABEL_REPEATED options { [buf.validate.field] { repeated { unique: true } } } }
}
message_type {
  name: "Named"
  field { name: "name" number: 1 type: TYPE_STRING options { [buf.validate.field] { string { min_len: 2 } } } }
}
message_type {
  name: "Nested"
  field { name: "inner" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Named" }
  field { name: "items" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.Named" label: LABEL_REPEATED }
  field { name: "self" number: 3 type: TYPE_MESSAGE type_name: ".test.v1.Nested" }
}
message_type {
  name: "ZeroItems"
  field { name: "items" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Named" label: LABEL_REPEATED
    options { [buf.validate.field] { repeated { items { ignore: IGNORE_IF_ZERO_VALUE } } } } }
  field { name: "named" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.ZeroItems.NamedEntry" label: LABEL_REPEATED
    options { [buf.validate.field] { map { values { ignore: IGNORE_IF_ZERO_VALUE } } } } }
  nested_type { name: "NamedEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.Named" } }
}
message_type {
  name: "Custom"
  options { [provet.v1.message] { expr { id: "custom.order" message: "start must not be after end" expression: "this.start <= this.end" } } }
  field { name: "start" number: 1 type: TYPE_INT32 }
  field { name: "end" number: 2 type: TYPE_INT32 }
  field { name: "label" number: 3 type: TYPE_STRING
    options { [provet.v1.field] { expr { id: "label.lower" message: "must be lowercase" expression: "this == lower(this)" } expression: "len(this) < 5" } } }
  field { name: "emails" number: 4 type: TYPE_STRING label: LABEL_REPEATED
    options { [provet.v1.field] { items { expr { id: "email" message: "must be an email" expression: "isEmail(this)" } } } } }
  field { name: "attrs" number: 5 type: TYPE_MESSAGE type_name: ".test.v1.Custom.AttrsEntry" label: LABEL_REPEATED
    options { [provet.v1.field] { keys { expression: "len(this) <= 3" } values { expr { id: "attr.value" expression: "this == '' ? 'must not be empty' : ''" } } } } }
  field { name: "when" number: 6 type: TYPE_MESSAGE type_name: ".google.protobuf.Timestamp"
    options { [provet.v1.field] { expr { id: "when.past" message: "must be in the past" expression: "this < now" } } } }
  field { name: "limit" number: 7 type: TYPE_INT32 proto3_optional: true oneof_index: 0 }
  oneof_decl { name: "_limit" }
  nested_type { name: "AttrsEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_STRING } }
}
message_type {
  name: "Presence2"
  options { [provet.v1.message] { expr { id: "limit.set" message: "limit is required with a label" expression: "this.label == '' || this.limit != nil" } } }
  field { name: "label" number: 1 type: TYPE_STRING }
  field { name: "limit" number: 2 type: TYPE_INT32 proto3_optional: true oneof_index: 0 }
  oneof_decl { name: "_limit" }
}
message_type { name: "Leaf" field { name: "a" number: 1 type: TYPE_STRING } field { name: "b" number: 2 type: TYPE_INT64 } }
message_type {
  name: "Tree"
  field { name: "title" number: 1 type: TYPE_STRING }
  field { name: "leaves" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.Leaf" label: LABEL_REPEATED }
  field { name: "first" number: 3 type: TYPE_MESSAGE type_name: ".test.v1.Leaf" }
}
message_type {
  name: "Reads"
  options { [provet.v1.message] {
    expr { id: "tree.set" message: "tree is required" expression: "this.tree != nil" }
    expr { id: "tree.first" message: "first leaf needs a" expression: "this.tree?.first == nil || this.tree.first.a != ''" }
    expr { id: "tree.leaves" message: "leaves need b" expression: "this.tree == nil || all(this.tree.leaves, #.b > 0)" }
    expr { id: "limit" message: "limit must be positive" expression: "this.limit == nil || this.limit > 0" }
  } }
  field { name: "tree" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Tree" }
  field { name: "limit" number: 2 type: TYPE_INT32 proto3_optional: true oneof_index: 0 }
  oneof_decl { name: "_limit" }
}
message_type {
  name: "WholeThis"
  options { [provet.v1.message] { expr { id: "whole" message: "needs a title" expression: "this != nil && this.tree != nil && this.tree.title != ''" } } }
  field { name: "tree" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Tree" }
}
message_type {
  name: "FieldOnMessage"
  field { name: "tree" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Tree"
    options { [provet.v1.field] { expr { id: "tree.leaves" message: "needs a titled tree with leaves" expression: "this.title != '' && len(this.leaves) > 0" } } } }
}
message_type {
  name: "Conversions"
  field { name: "by_bool" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Conversions.ByBoolEntry" label: LABEL_REPEATED
    options { [provet.v1.field] { expr { id: "by_bool" expression: "this[true] == 'yes'" } } } }
  field { name: "by_int" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.Conversions.ByIntEntry" label: LABEL_REPEATED
    options { [provet.v1.field] { expr { id: "by_int" expression: "this[-1] == 'neg'" } } } }
  field { name: "by_uint" number: 3 type: TYPE_MESSAGE type_name: ".test.v1.Conversions.ByUintEntry" label: LABEL_REPEATED
    options { [provet.v1.field] { expr { id: "by_uint" expression: "keys(this)[0] == 2" } } } }
  field { name: "meta" number: 4 type: TYPE_MESSAGE type_name: ".google.protobuf.Struct"
    options { [provet.v1.field] { expr { id: "meta" expression: "this.name == 'x' && this.tags?.[1] == 2.0" } } } }
  field { name: "value" number: 5 type: TYPE_MESSAGE type_name: ".google.protobuf.Value"
    options { [provet.v1.field] { expr { id: "value" expression: "this == 1.5" } } } }
  field { name: "list" number: 6 type: TYPE_MESSAGE type_name: ".google.protobuf.ListValue"
    options { [provet.v1.field] { expr { id: "list" expression: "this[0] == 'a' && this[1] == true" } } } }
  field { name: "wrapped" number: 7 type: TYPE_MESSAGE type_name: ".google.protobuf.UInt32Value"
    options { [provet.v1.field] { expr { id: "wrapped" expression: "this > 3" } } } }
  field { name: "nothing" number: 8 type: TYPE_MESSAGE type_name: ".google.protobuf.Value"
    options { [provet.v1.field] { expr { id: "nothing" expression: "this == nil" } } } }
  nested_type { name: "ByBoolEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_BOOL } field { name: "value" number: 2 type: TYPE_STRING } }
  nested_type { name: "ByIntEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_SINT32 } field { name: "value" number: 2 type: TYPE_STRING } }
  nested_type { name: "ByUintEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_FIXED64 } field { name: "value" number: 2 type: TYPE_STRING } }
}
message_type {
  name: "Helpers"
  field { name: "ratio" number: 1 type: TYPE_DOUBLE options { [provet.v1.field] {
    expr { id: "nan" expression: "!isNan(this)" } expr { id: "inf" expression: "!isInf(this)" } expr { id: "pos_inf" expression: "!isInf(this, 1)" } } } }
  field { name: "tags" number: 2 type: TYPE_STRING label: LABEL_REPEATED options { [provet.v1.field] { expr { id: "unique" expression: "unique(this)" } } } }
  field { name: "blobs" number: 3 type: TYPE_BYTES label: LABEL_REPEATED options { [provet.v1.field] { expr { id: "unique_bytes" expression: "unique(this)" } } } }
  field { name: "prefix" number: 4 type: TYPE_STRING options { [provet.v1.field] { expr { id: "prefix" expression: "this == '' || isIpPrefix(this, 4, true)" } } } }
  field { name: "raw" number: 5 type: TYPE_BYTES options { [provet.v1.field] { expr { id: "raw" expression: "len(this) == 0 || bytesToString(this) startsWith 'ab'" } } } }
}
message_type {
  name: "NowTwice"
  field { name: "n" number: 1 type: TYPE_INT32 options { [provet.v1.field] {
    expr { id: "year" expression: "now.Year() == 2026" } expr { id: "unix" expression: "now.Unix() == 1767225600" } } } }
}
message_type {
  name: "Order"
  options { [provet.v1.message] { expression: "this.start <= this.end" } }
  field { name: "start" number: 1 type: TYPE_INT32 } field { name: "end" number: 2 type: TYPE_INT32 } field { name: "note" number: 3 type: TYPE_STRING }
}
message_type { name: "FieldExpr" field { name: "name" number: 1 type: TYPE_STRING options { [provet.v1.field] { expression: "len(this) < 100" } } } }
message_type {
  name: "HasTree"
  options { [provet.v1.message] { expression: "this.tree != nil" } }
  field { name: "tree" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Tree" }
}
message_type { name: "UnknownField" options { [provet.v1.message] { expression: "this.nope == 1" } } field { name: "name" number: 1 type: TYPE_STRING } }
message_type { name: "BareUnknown" options { [provet.v1.message] { expression: "this != nil && this.nope == 1" } } field { name: "name" number: 1 type: TYPE_STRING } }
message_type { name: "NestedUnknown" options { [provet.v1.message] { expression: "this.tree.nmae == ''" } }
  field { name: "tree" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Tree" } }
message_type { name: "TypeMismatch" options { [provet.v1.message] { expression: "this.n == 'x'" } } field { name: "n" number: 1 type: TYPE_INT32 } }
message_type { name: "WrongOutput" field { name: "n" number: 1 type: TYPE_INT32 options { [provet.v1.field] { expression: "this + 1" } } } }
message_type { name: "SyntaxError" field { name: "n" number: 1 type: TYPE_INT32 options { [provet.v1.field] { expression: "this >" } } } }
message_type { name: "CustomFunc" field { name: "code" number: 1 type: TYPE_STRING options { [provet.v1.field] { expr { id: "code" message: "bad code" expression: "isCode(this)" } } } } }
message_type { name: "Unguarded" options { [provet.v1.message] { expression: "this.limit > 1" } }
  field { name: "limit" number: 1 type: TYPE_INT32 proto3_optional: true oneof_index: 0 } oneof_decl { name: "_limit" } }
message_type { name: "CelField" field { name: "n" number: 1 type: TYPE_INT32 options { [buf.validate.field] { cel { id: "n" expression: "this > 1" } } } } }
message_type { name: "CelItems" field { name: "n" number: 1 type: TYPE_INT32 label: LABEL_REPEATED options { [buf.validate.field] { repeated { items { cel_expression: "this > 1" } } } } } }
message_type { name: "CelMessage" options { [buf.validate.message] { cel { id: "m" expression: "true" } } } field { name: "n" number: 1 type: TYPE_INT32 } }
message_type { name: "CelChild" field { name: "child" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.CelMessage" } }
message_type { name: "Calls" field { name: "names" number: 1 type: TYPE_STRING label: LABEL_REPEATED
  options { [provet.v1.field] { items { expr { id: "allowed" message: "not allowed" expression: "isAllowed(this)" } } } } } }
message_type { name: "CallsTwice" field { name: "name" number: 1 type: TYPE_STRING
  options { [provet.v1.field] { expr { id: "first" expression: "isAllowed(this)" } expr { id: "second" expression: "isAllowed(this + '2')" } } } } }
message_type { name: "FieldItems" field { name: "leaves" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Leaf" label: LABEL_REPEATED
  options { [provet.v1.field] { expression: "all(this, #.b >= 0)" } } } }
message_type {
  name: "KeyOrder"
  field { name: "flags" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.KeyOrder.FlagsEntry" label: LABEL_REPEATED
    options { [buf.validate.field] { map { values { string { min_len: 2 } } } } } }
  field { name: "ints" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.KeyOrder.IntsEntry" label: LABEL_REPEATED
    options { [buf.validate.field] { map { values { string { min_len: 2 } } } } } }
  field { name: "uints" number: 3 type: TYPE_MESSAGE type_name: ".test.v1.KeyOrder.UintsEntry" label: LABEL_REPEATED
    options { [buf.validate.field] { map { values { string { min_len: 2 } } } } } }
  nested_type { name: "FlagsEntry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_BOOL } field { name: "value" number: 2 type: TYPE_STRING } }
  nested_type { name: "IntsEntry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_SINT64 } field { name: "value" number: 2 type: TYPE_STRING } }
  nested_type { name: "UintsEntry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_FIXED32 } field { name: "value" number: 2 type: TYPE_STRING } }
}
message_type {
  name: "MapChecks"
  field { name: "outer" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.MapChecks.OuterEntry" label: LABEL_REPEATED }
  field { name: "nums" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.MapChecks.NumsEntry" label: LABEL_REPEATED
    options { [provet.v1.field] { values { expr { id: "overflow" expression: "this * 4 > 0" } } } } }
  field { name: "calls" number: 3 type: TYPE_MESSAGE type_name: ".test.v1.MapChecks.CallsEntry" label: LABEL_REPEATED
    options { [provet.v1.field] { values { expr { id: "allowed" message: "not allowed" expression: "isAllowed(this)" } } } } }
  field { name: "nested_calls" number: 4 type: TYPE_MESSAGE type_name: ".test.v1.MapChecks.NestedCallsEntry" label: LABEL_REPEATED }
  nested_type { name: "OuterEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.KeyOrder" } }
  nested_type { name: "NumsEntry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_INT32 } field { name: "value" number: 2 type: TYPE_INT64 } }
  nested_type { name: "CallsEntry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_STRING } }
  nested_type { name: "NestedCallsEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.Calls" } }
}
message_type {
  name: "Arith"
  field { name: "add" number: 1 type: TYPE_INT64 options { [provet.v1.field] { expr { id: "add" expression: "this + 9223372036854775807 > 0" } } } }
  field { name: "sub" number: 2 type: TYPE_INT64 options { [provet.v1.field] { expr { id: "sub" expression: "this - 9223372036854775807 < 1" } } } }
  field { name: "uadd" number: 3 type: TYPE_UINT64 options { [provet.v1.field] { expr { id: "uadd" expression: "this + this >= this" } } } }
  field { name: "usub" number: 4 type: TYPE_UINT64 options { [provet.v1.field] { expr { id: "usub" expression: "this - this - this == this" } } } }
  field { name: "umul" number: 5 type: TYPE_UINT64 options { [provet.v1.field] { expr { id: "umul" expression: "this * this >= this" } } } }
}
message_type { name: "Overflow" field { name: "n" number: 1 type: TYPE_INT64 options { [provet.v1.field] { expr { id: "overflow" expression: "this * 4 > 0" } } } } }
message_type { name: "ItemOverflow" field { name: "nums" number: 1 type: TYPE_INT64 label: LABEL_REPEATED
  options { [provet.v1.field] { items { expr { id: "overflow" expression: "this * 4 > 0" } } } } } }
message_type {
  name: "Times"
  field { name: "at" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.Timestamp" options { [buf.validate.field] { timestamp { lt { seconds: 11 } } } } }
  field { name: "wait" number: 2 type: TYPE_MESSAGE type_name: ".google.protobuf.Duration" options { [buf.validate.field] { duration { gt { nanos: 500000000 } } } } }
  field { name: "limit" number: 3 type: TYPE_MESSAGE type_name: ".google.protobuf.Duration"
    options { [provet.v1.field] { expr { id: "limit.max" message: "must be at most 1h" expression: "this <= duration('1h')" } } } }
  field { name: "plain" number: 4 type: TYPE_MESSAGE type_name: ".google.protobuf.Timestamp" }
  field { name: "waits" number: 5 type: TYPE_MESSAGE type_name: ".google.protobuf.Duration" label: LABEL_REPEATED }
}
message_type {
  name: "Guarded"
  options { [provet.v1.message] {
    expr { id: "and" message: "tree needs a title" expression: "this.tree != nil && this.tree.title != ''" }
    expr { id: "or" message: "first leaf needs a" expression: "this.tree == nil || this.tree.first == nil || this.tree.first.a != ''" }
    expr { id: "chain" message: "first leaf must not be x" expression: "(this.tree?.first?.a ?? '') != 'x'" }
    expr { id: "ternary" message: "limit must be positive" expression: "this.limit != nil ? this.limit > 0 : true" }
    expr { id: "not" message: "limit must be below 100" expression: "!(this.limit == nil) && this.limit >= 100 ? false : true" }
    expr { id: "items" message: "leaves need b" expression: "all(this.trees, #.first == nil || #.first.b > 0)" }
  } }
  field { name: "tree" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Tree" }
  field { name: "limit" number: 2 type: TYPE_INT32 proto3_optional: true oneof_index: 0 }
  field { name: "trees" number: 3 type: TYPE_MESSAGE type_name: ".test.v1.Tree" label: LABEL_REPEATED }
  oneof_decl { name: "_limit" }
}
message_type { name: "UnguardedMember" options { [provet.v1.message] { expression: "this.tree.title != ''" } }
  field { name: "tree" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Tree" } }
message_type {
  name: "Compared"
  options { [provet.v1.message] {
    expr { id: "limit" message: "limit must not be 0" expression: "this.limit != 0" }
    expr { id: "title" message: "title must not be x" expression: "this.tree?.title != 'x'" }
  } }
  field { name: "limit" number: 1 type: TYPE_INT32 proto3_optional: true oneof_index: 0 }
  field { name: "tree" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.Tree" }
  oneof_decl { name: "_limit" }
}
message_type { name: "UnguardedItem" field { name: "trees" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Tree" label: LABEL_REPEATED
  options { [provet.v1.field] { expression: "all(this, #.first.a != '')" } } } }
message_type { name: "OptionalType" options { [provet.v1.message] { expression: "this.limit == nil || this.limit == 'x'" } }
  field { name: "limit" number: 1 type: TYPE_INT32 proto3_optional: true oneof_index: 0 } oneof_decl { name: "_limit" } }
message_type { name: "ItemsOnScalar" field { name: "s" number: 1 type: TYPE_STRING options { [provet.v1.field] { items { expression: "true" } } } } }
message_type { name: "KeysOnList" field { name: "l" number: 1 type: TYPE_STRING label: LABEL_REPEATED options { [provet.v1.field] { keys { expression: "true" } } } } }
message_type { name: "NestedItems" field { name: "l" number: 1 type: TYPE_STRING label: LABEL_REPEATED options { [provet.v1.field] { items { items { expression: "true" } } } } } }
message_type { name: "NoID" field { name: "n" number: 1 type: TYPE_INT32 options { [provet.v1.field] { expr { expression: "true" } } } } }
message_type { name: "DuplicateID" field { name: "l" number: 1 type: TYPE_INT32 label: LABEL_REPEATED
  options { [provet.v1.field] { expr { id: "a" expression: "true" } items { expr { id: "a" expression: "true" } } } } } }
message_type {
  name: "Patch"
  options { [provet.v1.message] { expression: "this.name != 'root'" } }
  field { name: "name" number: 1 type: TYPE_STRING options { [buf.validate.field] { string { min_len: 2 } } } }
  field { name: "user" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.User" }
}
message_type {
  name: "User"
  options { [provet.v1.message] { expr { id: "user.adult" message: "adults only" expression: "this.age >= 18" } } }
  field { name: "email" number: 1 type: TYPE_STRING options { [buf.validate.field] { string { email: true } } } }
  field { name: "age" number: 2 type: TYPE_INT32 options { [buf.validate.field] { int32 { lte: 150 } } } }
}
message_type { name: "MessageOverflow" options { [provet.v1.message] { expr { id: "message.overflow" expression: "this.n * 4 > 0" } } }
  field { name: "n" number: 1 type: TYPE_INT64 } }
message_type { name: "EmptyExpression" field { name: "n" number: 1 type: TYPE_INT32 options { [provet.v1.field] { expr { id: "e" } } } } }
message_type { name: "EmptyShorthand" options { [provet.v1.message] { expression: "" } } field { name: "n" number: 1 type: TYPE_INT32 } }
message_type { name: "DuplicateMessageID" options { [provet.v1.message] { expr { id: "a" expression: "true" } expr { id: "a" expression: "false" } } }
  field { name: "n" number: 1 type: TYPE_INT32 } }
message_type { name: "DuplicateShorthand" options { [provet.v1.message] { expr { id: "true" expression: "this.n > 0" } expression: "true" } }
  field { name: "n" number: 1 type: TYPE_INT32 } }
message_type { name: "BadStringPattern" field { name: "s" number: 1 type: TYPE_STRING options { [buf.validate.field] { string { pattern: "(" } } } } }
message_type { name: "BadBytesPattern" field { name: "b" number: 1 type: TYPE_BYTES options { [buf.validate.field] { bytes { pattern: "[" } } } } }
message_type { name: "UniqueMessages" field { name: "leaves" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Leaf" label: LABEL_REPEATED
  options { [buf.validate.field] { repeated { unique: true } } } } }
message_type { name: "WrappedList" field { name: "counts" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.Int32Value" label: LABEL_REPEATED
  options { [buf.validate.field] { repeated { min_items: 1 max_items: 2 items { int32 { gt: 0 } } } } } } }
message_type { name: "UniqueWrappers" field { name: "counts" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.Int32Value" label: LABEL_REPEATED
  options { [buf.validate.field] { repeated { unique: true } } } } }
message_type { name: "Magic" field { name: "data" number: 1 type: TYPE_BYTES options { [buf.validate.field] { bytes { const: "ab" } } } } }
message_type {
  name: "NaNBounds"
  field { name: "gt" number: 1 type: TYPE_DOUBLE options { [buf.validate.field] { double { gt: nan } } } }
  field { name: "lte" number: 2 type: TYPE_FLOAT options { [buf.validate.field] { float { lte: nan } } } }
  field { name: "range" number: 3 type: TYPE_DOUBLE options { [buf.validate.field] { double { gt: nan lt: 1 } } } }
}
message_type {
  name: "InfBounds"
  field { name: "below" number: 1 type: TYPE_DOUBLE options { [buf.validate.field] { double { lt: inf } } } }
  field { name: "above" number: 2 type: TYPE_DOUBLE options { [buf.validate.field] { double { gt: -inf } } } }
  field { name: "in" number: 3 type: TYPE_FLOAT options { [buf.validate.field] { float { in: [inf, -inf] } } } }
  field { name: "range" number: 4 type: TYPE_DOUBLE options { [buf.validate.field] { double { gte: -inf lt: 0 } } } }
}
message_type {
  name: "Deadlines"
  field { name: "list" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.Timestamp" label: LABEL_REPEATED
    options { [buf.validate.field] { repeated { items { timestamp { lt_now: true } } } } } }
  field { name: "by_name" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.Deadlines.ByNameEntry" label: LABEL_REPEATED
    options { [buf.validate.field] { map { values { timestamp { lt_now: true } } } } } }
  nested_type { name: "ByNameEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".google.protobuf.Timestamp" } }
}
message_type {
  name: "Catalog"
  field { name: "users" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.User" label: LABEL_REPEATED }
  field { name: "by_id" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.Catalog.ByIdEntry" label: LABEL_REPEATED }
  field { name: "note" number: 3 type: TYPE_STRING options { [buf.validate.field] { string { max_len: 1 } } } }
  nested_type { name: "ByIdEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.User" } }
}
service { name: "Svc" method { name: "Do" input_type: ".test.v1.Strings" output_type: ".test.v1.Strings" } }
`

// The predefined rule extension and the message using it live in separate
// files, because the extension must be known to parse the second file.
const extFile = `
name: "test/v1/ext.proto" package: "test.v1" syntax: "proto2"
dependency: "buf/validate/validate.proto"
dependency: "provetpb/v1/provet.proto"
extension { name: "lowercase" number: 51200 type: TYPE_BOOL label: LABEL_OPTIONAL extendee: ".buf.validate.StringRules"
  options { [provet.v1.predefined] { expr { id: "string.lowercase" message: "must be lowercase" expression: "!rule || this == lower(this)" } } } }
extension { name: "cel_lowercase" number: 51201 type: TYPE_BOOL label: LABEL_OPTIONAL extendee: ".buf.validate.StringRules"
  options { [buf.validate.predefined] { cel { id: "string.cel_lowercase" expression: "true" } } } }
extension { name: "magic" number: 51202 type: TYPE_BYTES label: LABEL_OPTIONAL extendee: ".buf.validate.BytesRules"
  options { [provet.v1.predefined] { expr { id: "bytes.magic" message: "must start with the magic bytes" expression: "bytesToString(this) startsWith bytesToString(rule)" } } } }
`

const predefinedFile = `
name: "test/v1/predefined.proto" package: "test.v1" syntax: "proto3"
dependency: "buf/validate/validate.proto"
dependency: "test/v1/ext.proto"
message_type {
  name: "Predefined"
  field { name: "s" number: 1 type: TYPE_STRING options { [buf.validate.field] { string { min_len: 1 [test.v1.lowercase]: true } } } }
}
message_type {
  name: "CelPredefined"
  field { name: "s" number: 1 type: TYPE_STRING options { [buf.validate.field] { string { [test.v1.cel_lowercase]: true } } } }
}
message_type {
  name: "MagicPrefix"
  field { name: "data" number: 1 type: TYPE_BYTES options { [buf.validate.field] { bytes { [test.v1.magic]: "ab" } } } }
}
`

// schema holds the test descriptors.
type schema struct {
	files *protoregistry.Files
	types *protoregistry.Types
}

var loadSchema = sync.OnceValues(func() (*schema, error) {
	s := &schema{files: &protoregistry.Files{}, types: &protoregistry.Types{}}
	for _, text := range []string{testFile, extFile, predefinedFile} {
		fdp := &descriptorpb.FileDescriptorProto{}
		if err := (prototext.UnmarshalOptions{Resolver: s}).Unmarshal([]byte(text), fdp); err != nil {
			return nil, err
		}
		fd, err := protodesc.NewFile(fdp, s)
		if err != nil {
			return nil, err
		}
		if err := s.files.RegisterFile(fd); err != nil {
			return nil, err
		}
		for i := range fd.Extensions().Len() {
			if err := s.types.RegisterExtension(dynamicpb.NewExtensionType(fd.Extensions().Get(i))); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
})

func (s *schema) FindFileByPath(path string) (protoreflect.FileDescriptor, error) {
	if fd, err := s.files.FindFileByPath(path); err == nil {
		return fd, nil
	}
	return protoregistry.GlobalFiles.FindFileByPath(path)
}

func (s *schema) FindDescriptorByName(name protoreflect.FullName) (protoreflect.Descriptor, error) {
	if d, err := s.files.FindDescriptorByName(name); err == nil {
		return d, nil
	}
	return protoregistry.GlobalFiles.FindDescriptorByName(name)
}

func (s *schema) FindExtensionByName(name protoreflect.FullName) (protoreflect.ExtensionType, error) {
	if x, err := s.types.FindExtensionByName(name); err == nil {
		return x, nil
	}
	return protoregistry.GlobalTypes.FindExtensionByName(name)
}

func (s *schema) FindExtensionByNumber(msg protoreflect.FullName, n protoreflect.FieldNumber) (protoreflect.ExtensionType, error) {
	if x, err := s.types.FindExtensionByNumber(msg, n); err == nil {
		return x, nil
	}
	return protoregistry.GlobalTypes.FindExtensionByNumber(msg, n)
}

func (s *schema) FindMessageByName(name protoreflect.FullName) (protoreflect.MessageType, error) {
	return protoregistry.GlobalTypes.FindMessageByName(name)
}

func (s *schema) FindMessageByURL(url string) (protoreflect.MessageType, error) {
	return protoregistry.GlobalTypes.FindMessageByURL(url)
}

// message parses text into a dynamic message of the named test type.
func message(t testing.TB, name, text string) proto.Message {
	t.Helper()
	s, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.files.FindDescriptorByName(protoreflect.FullName("test.v1." + name))
	if err != nil {
		t.Fatal(err)
	}
	msg := dynamicpb.NewMessage(d.(protoreflect.MessageDescriptor))
	if err := (prototext.UnmarshalOptions{Resolver: s}).Unmarshal([]byte(text), msg); err != nil {
		t.Fatal(err)
	}
	return msg
}

// summary renders each violation as "rule_id field rule: message".
func summary(t testing.TB, err error) []string {
	t.Helper()
	if err == nil {
		return nil
	}
	verr, ok := errors.AsType[*provet.ValidationError](err)
	if !ok {
		t.Fatalf("got %T, want *ValidationError: %v", err, err)
	}
	out := make([]string, len(verr.Violations))
	for i, v := range verr.Violations {
		key := ""
		if v.ForKey {
			key = " (key)"
		}
		out[i] = v.RuleID + " " + v.Field.String() + key + " " + v.Rule.String() + ": " + v.Message
	}
	return out
}

var now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func newValidator(t testing.TB, opts ...provet.ValidatorOption) *provet.Validator {
	t.Helper()
	v, err := provet.New(append([]provet.ValidatorOption{provet.WithNowFunc(func() time.Time { return now })}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestValidate(t *testing.T) {
	t.Parallel()
	v := newValidator(t)
	long := func(field string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "%s: %d ", field, i+1)
		}
		return b.String()
	}
	longBytes := func(field string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "%s: \"%d\" ", field, i+1)
		}
		return b.String()
	}
	tests := []struct {
		name, msg, text string
		want            []string
	}{
		{"strings", "Strings", `name: "a" email: "nope" tag: "Ab"`, []string{
			"string.min_len name string.min_len: must be at least 2 characters",
			"string.email email string.email: must be a valid email address",
			"string.pattern tag string.pattern: does not match regex pattern `^[a-z]+$`",
			"string.prefix tag string.prefix: does not have prefix `x`",
		}},
		{"numbers", "Numbers", `outside: 7 ratio: inf count: 4`, []string{
			"int32.gt_lt_exclusive outside int32.gt: must be greater than 10 or less than 5",
			"double.gte_lte ratio double.gte: must be greater than or equal to 0 and less than or equal to 1",
			"double.finite ratio double.finite: must be finite",
			"uint64.in count uint64.in: must be in list [1, 2, 3]",
		}},
		{"collections", "Collections", `ids: "x" ids: "x" scores { key: "a" value: -1 }`, []string{
			"repeated.unique ids repeated.unique: repeated value must contain unique items",
			"string.uuid ids[0] repeated.items.string.uuid: must be a valid UUID",
			"string.uuid ids[1] repeated.items.string.uuid: must be a valid UUID",
			`string.min_len scores["a"] (key) map.keys.string.min_len: must be at least 2 characters`,
			`int32.gte scores["a"] map.values.int32.gte: must be greater than or equal to 0`,
		}},
		{"presence", "Presence", `x: "x" y: "y" status: 7`, []string{
			"message.oneof  : only one of x, y can be set",
			"required choice : exactly one field is required in oneof",
			"required a required: value is required",
			"enum.defined_only status enum.defined_only: value must be one of the defined enum values",
		}},
		{"well_known", "WellKnown", `wrapped { value: 0 } at { seconds: 1767225700 } wait { seconds: 10 }
			payload { type_url: "type.googleapis.com/test.v1.Numbers" } mask { paths: "email" } exact { paths: "a" }`, []string{
			"int32.gt wrapped int32.gt: must be greater than 0",
			"timestamp.within at timestamp.within: must be within 60s of now",
			"duration.lt wait duration.lt: must be less than 10s",
			"any.in payload any.in: type URL must be in the allow list",
			"field_mask.in mask field_mask.in: must only contain paths in [name]",
			"field_mask.const exact field_mask.const: must equal paths [a, b]",
		}},
		{"well_known/field_mask_const", "WellKnown", `exact { paths: ["a", "b"] }`, nil},
		{"long_lists/valid", "LongLists", `code: "q" n: 18 raw: "q" ratio: 16`, nil},
		{"long_lists/invalid", "LongLists", `code: "z" n: 17 raw: "z" ratio: nan`, []string{
			"string.in code string.in: must be in list [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, q]",
			"int64.not_in n int64.not_in: must not be in list [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]",
			"bytes.in raw bytes.in: must be in list [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, q]",
			"double.in ratio double.in: must be in list [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, NaN]",
		}},
		{"unique/valid", "Unique", `flags: [true, false] statuses: [0, 1] names: ["a", "b"] blobs: ["a", "b"]
			ratios: [1.5, 2.5] counts: [1, 2] ` + long("deltas", 20), nil},
		{"unique/invalid", "Unique", `flags: [true, true] statuses: [1, 1] names: ["a", "a"] blobs: ["a", "a"]
			ratios: [1.5, 1.5] counts: [2, 2] ` + long("deltas", 20) + `deltas: 20`, []string{
			"repeated.unique flags repeated.unique: repeated value must contain unique items",
			"repeated.unique statuses repeated.unique: repeated value must contain unique items",
			"repeated.unique names repeated.unique: repeated value must contain unique items",
			"repeated.unique blobs repeated.unique: repeated value must contain unique items",
			"repeated.unique ratios repeated.unique: repeated value must contain unique items",
			"repeated.unique counts repeated.unique: repeated value must contain unique items",
			"repeated.unique deltas repeated.unique: repeated value must contain unique items",
		}},
		{"unique/nan", "Unique", `ratios: [nan, nan]`, nil},
		{"unique/long_bytes_valid", "Unique", longBytes("blobs", 20), nil},
		{"unique/long_bytes_invalid", "Unique", longBytes("blobs", 20) + `blobs: "20"`, []string{
			"repeated.unique blobs repeated.unique: repeated value must contain unique items",
		}},
		{"nested", "Nested", `inner { name: "a" } items { name: "a" } self { inner { name: "a" } }`, []string{
			"string.min_len inner.name string.min_len: must be at least 2 characters",
			"string.min_len items[0].name string.min_len: must be at least 2 characters",
			"string.min_len self.inner.name string.min_len: must be at least 2 characters",
		}},
		{"zero_items", "ZeroItems", `items {} items { name: "a" } named { key: "z" value {} } named { key: "a" value { name: "a" } }`, []string{
			"string.min_len items[1].name string.min_len: must be at least 2 characters",
			`string.min_len named["a"].name string.min_len: must be at least 2 characters`,
		}},
		{"custom/valid", "Custom", `start: 1 end: 2 label: "ab" emails: "a@b.co" attrs { key: "k" value: "v" } when { seconds: 1 }`, nil},
		{"custom/invalid", "Custom", `start: 2 end: 1 label: "ABCDEF" emails: "nope" attrs { key: "long" value: "" } when { seconds: 1893456000 }`, []string{
			"custom.order  : start must not be after end",
			`len(this) < 5 label [provet.v1.field].expression[0]: "len(this) < 5" returned false`,
			"label.lower label [provet.v1.field].expr[0]: must be lowercase",
			"email emails[0] [provet.v1.field].items.expr[0]: must be an email",
			`len(this) <= 3 attrs["long"] (key) [provet.v1.field].keys.expression[0]: "len(this) <= 3" returned false`,
			`attr.value attrs["long"] [provet.v1.field].values.expr[0]: must not be empty`,
			"when.past when [provet.v1.field].expr[0]: must be in the past",
		}},
		{"custom/presence_unset", "Presence2", `label: "a"`, []string{"limit.set  : limit is required with a label"}},
		{"custom/presence_set", "Presence2", `label: "a" limit: 0`, nil},
		{"reads/valid", "Reads", `tree { first { a: "x" } leaves { b: 1 } } limit: 1`, nil},
		{"reads/unset", "Reads", ``, []string{"tree.set  : tree is required"}},
		{"reads/invalid", "Reads", `tree { first {} leaves { b: 0 } } limit: -1`, []string{
			"tree.first  : first leaf needs a",
			"tree.leaves  : leaves need b",
			"limit  : limit must be positive",
		}},
		{"reads/whole_this", "WholeThis", `tree {}`, []string{"whole  : needs a title"}},
		{"reads/whole_this_valid", "WholeThis", `tree { title: "t" }`, nil},
		{"field_on_message/valid", "FieldOnMessage", `tree { title: "t" leaves {} }`, nil},
		{"field_on_message/invalid", "FieldOnMessage", `tree { title: "t" }`, []string{
			"tree.leaves tree [provet.v1.field].expr[0]: needs a titled tree with leaves",
		}},
		{"conversions/valid", "Conversions", `by_bool { key: true value: "yes" } by_int { key: -1 value: "neg" } by_uint { key: 2 value: "two" }
			meta { fields { key: "name" value { string_value: "x" } } fields { key: "tags" value { list_value { values { string_value: "a" } values { number_value: 2 } } } } }
			value { number_value: 1.5 } list { values { string_value: "a" } values { bool_value: true } } wrapped { value: 4 } nothing { null_value: NULL_VALUE }`, nil},
		{"conversions/invalid", "Conversions", `by_bool { key: true value: "no" } by_int { key: -1 value: "pos" } by_uint { key: 3 value: "two" }
			meta { fields { key: "name" value { string_value: "y" } } fields { key: "tags" value { list_value { values { string_value: "a" } values { number_value: 3 } } } } }
			value { number_value: 2 } list { values { string_value: "b" } } wrapped { value: 3 } nothing { string_value: "" }`, []string{
			`by_bool by_bool [provet.v1.field].expr[0]: "this[true] == 'yes'" returned false`,
			`by_int by_int [provet.v1.field].expr[0]: "this[-1] == 'neg'" returned false`,
			`by_uint by_uint [provet.v1.field].expr[0]: "keys(this)[0] == 2" returned false`,
			`meta meta [provet.v1.field].expr[0]: "this.name == 'x' && this.tags?.[1] == 2.0" returned false`,
			`value value [provet.v1.field].expr[0]: "this == 1.5" returned false`,
			`list list [provet.v1.field].expr[0]: "this[0] == 'a' && this[1] == true" returned false`,
			`wrapped wrapped [provet.v1.field].expr[0]: "this > 3" returned false`,
			`nothing nothing [provet.v1.field].expr[0]: "this == nil" returned false`,
		}},
		{"helpers/valid", "Helpers", `ratio: 1 tags: ["a", "b"] blobs: ["a", "b"] prefix: "10.0.0.0/8" raw: "abc"`, nil},
		{"helpers/nan", "Helpers", `ratio: nan`, []string{`nan ratio [provet.v1.field].expr[0]: "!isNan(this)" returned false`}},
		{"helpers/inf", "Helpers", `ratio: inf`, []string{
			`inf ratio [provet.v1.field].expr[1]: "!isInf(this)" returned false`,
			`pos_inf ratio [provet.v1.field].expr[2]: "!isInf(this, 1)" returned false`,
		}},
		{"helpers/negative_inf", "Helpers", `ratio: -inf`, []string{`inf ratio [provet.v1.field].expr[1]: "!isInf(this)" returned false`}},
		{"helpers/invalid", "Helpers", `tags: ["a", "a"] blobs: ["a", "a"] prefix: "10.0.0.1/8" raw: "xyz"`, []string{
			`unique tags [provet.v1.field].expr[0]: "unique(this)" returned false`,
			`unique_bytes blobs [provet.v1.field].expr[0]: "unique(this)" returned false`,
			`prefix prefix [provet.v1.field].expr[0]: "this == '' || isIpPrefix(this, 4, true)" returned false`,
			`raw raw [provet.v1.field].expr[0]: "len(this) == 0 || bytesToString(this) startsWith 'ab'" returned false`,
		}},
		{"now", "NowTwice", `n: 1`, nil},
		{"times/valid", "Times", `at { seconds: 10 } wait { seconds: 1 } limit { seconds: 60 } plain { nanos: -1 }`, nil},
		// Values that aren't normalized are normalized before rules check
		// them, as Protovalidate does: at is 12s, wait is 1ns, and limit is
		// over 500 years, clamped to the range of time.Duration.
		{"times/normalized", "Times", `at { seconds: 10 nanos: 2000000000 } wait { seconds: 1 nanos: -999999999 } limit { seconds: 18446744074 }`, []string{
			"timestamp.lt at timestamp.lt: must be less than 1970-01-01T00:00:11Z",
			"duration.gt wait duration.gt: must be greater than 0.5s",
			"limit.max limit [provet.v1.field].expr[0]: must be at most 1h",
		}},
		// Negative nanos borrow from seconds, and seconds saturate at the
		// int64 range rather than wrap around.
		{"times/negative_nanos", "Times", `at { seconds: 11 nanos: -1000000001 }`, nil},
		{"times/saturated_max", "Times", `at { seconds: 9223372036854775807 nanos: 1000000000 }`, []string{
			"timestamp.lt at timestamp.lt: must be less than 1970-01-01T00:00:11Z",
		}},
		{"times/saturated_min", "Times", `at { seconds: -9223372036854775808 nanos: -1 }`, nil},
		// As in Protovalidate, a NaN bound only rejects NaN, and a range with
		// a NaN bound never fails.
		{"nan_bounds/valid", "NaNBounds", `gt: 1 lte: 1 range: 5`, nil},
		{"nan_bounds/invalid", "NaNBounds", `gt: nan lte: nan range: nan`, []string{
			"double.gt gt double.gt: must be greater than NaN",
			"float.lte lte float.lte: must be less than or equal to NaN",
		}},
		{"inf_bounds/valid", "InfBounds", `below: 1 above: 1 in: inf range: -inf`, nil},
		{"inf_bounds/invalid", "InfBounds", `below: inf above: -inf in: 1 range: 0`, []string{
			"double.lt below double.lt: must be less than Infinity",
			"double.gt above double.gt: must be greater than -Infinity",
			"float.in in float.in: must be in list [Infinity, -Infinity]",
			"double.gte_lt range double.gte: must be greater than or equal to -Infinity and less than 0",
		}},
		{"guarded/unset", "Guarded", ``, []string{"and  : tree needs a title"}},
		{"guarded/set", "Guarded", `tree { title: "t" first { a: "x" } } limit: -1 trees { first { b: 0 } } trees {}`, []string{
			"chain  : first leaf must not be x",
			"ternary  : limit must be positive",
			"items  : leaves need b",
		}},
		{"guarded/valid", "Guarded", `tree { title: "t" first { a: "y" } } limit: 5 trees { first { b: 1 } }`, nil},
		{"guarded/limit", "Guarded", `tree { title: "t" } limit: 100`, []string{"not  : limit must be below 100"}},
		// Unset fields compare as nil.
		{"compared/unset", "Compared", ``, nil},
		{"compared/set", "Compared", `limit: 0 tree { title: "x" }`, []string{
			"limit  : limit must not be 0",
			"title  : title must not be x",
		}},
		{"map_order", "Collections", `ids: "00000000-0000-0000-0000-000000000000" scores { key: "cc" value: -1 } scores { key: "aa" value: -1 } scores { key: "bb" value: -1 }`, []string{
			`int32.gte scores["aa"] map.values.int32.gte: must be greater than or equal to 0`,
			`int32.gte scores["bb"] map.values.int32.gte: must be greater than or equal to 0`,
			`int32.gte scores["cc"] map.values.int32.gte: must be greater than or equal to 0`,
		}},
		{"wrapped_list/empty", "WrappedList", ``, []string{
			"repeated.min_items counts repeated.min_items: must contain at least 1 item(s)",
		}},
		{"wrapped_list/valid", "WrappedList", `counts { value: 1 } counts { value: 2 }`, nil},
		{"wrapped_list/invalid", "WrappedList", `counts { value: 0 } counts { value: 1 } counts {}`, []string{
			"repeated.max_items counts repeated.max_items: must contain no more than 2 item(s)",
			"int32.gt counts[0] repeated.items.int32.gt: must be greater than 0",
			"int32.gt counts[2] repeated.items.int32.gt: must be greater than 0",
		}},
		{"predefined/valid", "Predefined", `s: "abc"`, nil},
		{"predefined/invalid", "Predefined", `s: "aBc"`, []string{
			"string.lowercase s string.[test.v1.lowercase]: must be lowercase",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := summary(t, v.Validate(t.Context(), message(t, tt.msg, tt.text)))
			if strings.Join(got, "\n") != strings.Join(tt.want, "\n") {
				t.Errorf("violations:\n got: %q\nwant: %q", got, tt.want)
			}
		})
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()
	v := newValidator(t)
	// The prefix names the descriptor and the rule; the rest of the text
	// comes from the failure.
	tests := []struct {
		msg, text        string
		compile          bool
		prefix, contains string
	}{
		{"UnknownField", ``, true, `provet: compiling test.v1.UnknownField rule "this.nope == 1": `, "nope"},
		{"BareUnknown", ``, true, `provet: compiling test.v1.BareUnknown rule "this != nil && this.nope == 1": `, "nope"},
		{"NestedUnknown", ``, true, `provet: compiling test.v1.NestedUnknown rule "this.tree.nmae == ''": `, "nmae"},
		{"TypeMismatch", ``, true, `provet: compiling test.v1.TypeMismatch rule "this.n == 'x'": `, "mismatched types"},
		{"WrongOutput", ``, true, `provet: compiling test.v1.WrongOutput.n rule "this + 1": `, "wanted either bool or string"},
		{"SyntaxError", ``, true, `provet: compiling test.v1.SyntaxError.n rule "this >": `, "unexpected token"},
		{"CelField", ``, true, "provet: compiling test.v1.CelField.n: ", "CEL rules are not supported"},
		{"CelItems", ``, true, "provet: compiling test.v1.CelItems.n: ", "CEL rules are not supported"},
		{"CelMessage", ``, true, "provet: compiling test.v1.CelMessage: ", "CEL rules are not supported"},
		{"CelPredefined", ``, true, "provet: compiling test.v1.cel_lowercase: ", "CEL rules are not supported"},
		{"CelChild", ``, true, "provet: compiling test.v1.CelMessage: ", "CEL rules are not supported"},
		{"Unguarded", ``, true, `provet: compiling test.v1.Unguarded rule "this.limit > 1": `, "this.limit can be unset"},
		{"UnguardedMember", ``, true, `provet: compiling test.v1.UnguardedMember rule "this.tree.title != ''": `,
			"this.tree can be unset, so reading title from it fails"},
		{"UnguardedItem", ``, true, `provet: compiling test.v1.UnguardedItem.trees rule "all(this, #.first.a != '')": `, "#.first can be unset"},
		{"OptionalType", ``, true, `provet: compiling test.v1.OptionalType rule "this.limit == nil || this.limit == 'x'": `, "mismatched types"},
		{"ItemsOnScalar", ``, true, "provet: compiling test.v1.ItemsOnScalar.s: ",
			"(provet.v1.field).items applies to the items of repeated fields, not to this field"},
		{"KeysOnList", ``, true, "provet: compiling test.v1.KeysOnList.l: ",
			"(provet.v1.field).keys and values apply to the entries of map fields, not to this field"},
		{"NestedItems", ``, true, "provet: compiling test.v1.NestedItems.l: ",
			"(provet.v1.field).items applies to the items of repeated fields, not to its items"},
		{"NoID", ``, true, "provet: compiling test.v1.NoID.n: ", `rule with expression "true" has no id`},
		{"DuplicateID", ``, true, `provet: compiling test.v1.DuplicateID.l rule "a": `, "duplicate rule id"},
		{"EmptyExpression", ``, true, `provet: compiling test.v1.EmptyExpression.n rule "e": `, "rule has no expression"},
		{"EmptyShorthand", ``, true, "provet: compiling test.v1.EmptyShorthand: ", "empty expression"},
		{"DuplicateMessageID", ``, true, `provet: compiling test.v1.DuplicateMessageID rule "a": `, "duplicate rule id"},
		{"DuplicateShorthand", ``, true, `provet: compiling test.v1.DuplicateShorthand rule "true": `, "duplicate rule id"},
		{"BadStringPattern", ``, true, "provet: compiling test.v1.BadStringPattern.s: ", "invalid string.pattern: error parsing regexp"},
		{"BadBytesPattern", ``, true, "provet: compiling test.v1.BadBytesPattern.b: ", "invalid bytes.pattern: error parsing regexp"},
		// Protovalidate fails at run time instead, and only on lists that
		// aren't empty, as its CEL has no unique() for messages.
		{"UniqueMessages", ``, true, "provet: compiling test.v1.UniqueMessages.leaves: ", "repeated.unique only supports scalar and enum items"},
		{"UniqueWrappers", ``, true, "provet: compiling test.v1.UniqueWrappers.counts: ", "repeated.unique only supports scalar and enum items"},
		{"Overflow", `n: 4611686018427387904`, false, `provet: rule "overflow" on n: `, "integer overflow"},
		{"ItemOverflow", `nums: [1, 4611686018427387904]`, false, `provet: rule "overflow" on nums[1]: `, "integer overflow"},
		{"MessageOverflow", `n: 4611686018427387904`, false, `provet: rule "message.overflow": `, "integer overflow"},
	}
	for _, tt := range tests {
		t.Run(tt.msg, func(t *testing.T) {
			t.Parallel()
			err := v.Validate(t.Context(), message(t, tt.msg, tt.text))
			_, isCompile := errors.AsType[*provet.CompilationError](err)
			_, isRuntime := errors.AsType[*provet.RuntimeError](err)
			if tt.compile && !isCompile || !tt.compile && !isRuntime {
				t.Fatalf("got %T %v, want compile=%v", err, err, tt.compile)
			}
			text := err.Error()
			if !strings.HasPrefix(text, tt.prefix) || !strings.Contains(text[len(tt.prefix):], tt.contains) {
				t.Errorf("error %q does not start with %q and then contain %q", text, tt.prefix, tt.contains)
			}
			if strings.Count(text, "provet:") != 1 {
				t.Errorf("error %q does not have exactly one prefix", text)
			}
		})
	}
	t.Run("invalid_utf8", func(t *testing.T) {
		t.Parallel()
		err := v.Validate(t.Context(), message(t, "Helpers", `raw: "\xff"`))
		if _, ok := errors.AsType[*provet.RuntimeError](err); !ok || !strings.Contains(err.Error(), "invalid UTF-8") {
			t.Errorf("got %T %v, want a runtime error about invalid UTF-8", err, err)
		}
	})
	t.Run("message_rule", func(t *testing.T) {
		t.Parallel()
		err := v.Validate(t.Context(), message(t, "MessageOverflow", `n: 4611686018427387904`))
		if rerr, ok := errors.AsType[*provet.RuntimeError](err); !ok || rerr.RuleID != "message.overflow" || len(rerr.Field) != 0 {
			t.Errorf("got %#v, want a runtime error of message.overflow without a field", err)
		}
	})
}

// TestErrorText checks the text of errors built by hand, including those
// with fields left unset.
func TestErrorText(t *testing.T) {
	t.Parallel()
	md := message(t, "Strings", ``).ProtoReflect().Descriptor()
	cause := errors.New("cause")
	tests := []struct {
		err  error
		want string
	}{
		{&provet.CompilationError{Descriptor: md, RuleID: "r", Err: cause}, `provet: compiling test.v1.Strings rule "r": cause`},
		{&provet.CompilationError{Descriptor: md, Err: cause}, "provet: compiling test.v1.Strings: cause"},
		{&provet.CompilationError{RuleID: "r", Err: cause}, `provet: compiling rule "r": cause`},
		{&provet.CompilationError{Err: cause}, "provet: compilation error: cause"},
		{&provet.CompilationError{Descriptor: md}, "provet: compiling test.v1.Strings"},
		{&provet.CompilationError{}, "provet: compilation error"},
		{(*provet.CompilationError)(nil), "provet: compilation error"},
		{&provet.RuntimeError{RuleID: "r", Field: provet.Path{{Name: "a"}}, Err: cause}, `provet: rule "r" on a: cause`},
		{&provet.RuntimeError{RuleID: "r", Err: cause}, `provet: rule "r": cause`},
		{&provet.RuntimeError{RuleID: "r"}, `provet: rule "r"`},
		{(*provet.RuntimeError)(nil), "provet: runtime error"},
		{&provet.ValidationError{Violations: []provet.Violation{{Message: "m", Field: provet.Path{{Name: "a"}}}}}, "provet: validation error: a: m"},
	}
	for _, tt := range tests {
		if got := tt.err.Error(); got != tt.want {
			t.Errorf("got %q, want %q", got, tt.want)
		}
	}
}

func TestOptions(t *testing.T) {
	invalid := `name: "a" email: "nope" tag: "Ab"`

	t.Run("fail_fast", func(t *testing.T) {
		got := summary(t, newValidator(t, provet.WithFailFast()).Validate(t.Context(), message(t, "Strings", invalid)))
		if len(got) != 1 {
			t.Errorf("got %d violations, want 1: %q", len(got), got)
		}
	})

	t.Run("fail_fast_map_order", func(t *testing.T) {
		v := newValidator(t, provet.WithFailFast())
		msg := message(t, "Collections", `ids: "00000000-0000-0000-0000-000000000000" scores { key: "cc" value: -1 } scores { key: "aa" value: -1 } scores { key: "bb" value: -1 }`)
		for range 20 {
			if got := summary(t, v.Validate(t.Context(), msg)); len(got) != 1 || !strings.Contains(got[0], `scores["aa"]`) {
				t.Fatalf("got %q, want the violation of aa", got)
			}
		}
	})

	t.Run("max_violations", func(t *testing.T) {
		v := newValidator(t, provet.WithMaxViolations(2))
		msg := message(t, "Strings", invalid)
		if got := summary(t, v.Validate(t.Context(), msg)); len(got) != 2 {
			t.Errorf("got %d violations, want 2: %q", len(got), got)
		}
		if got := summary(t, v.Validate(t.Context(), msg, provet.WithMaxViolations(0))); len(got) != 4 {
			t.Errorf("per call, no limit: got %d violations, want 4: %q", len(got), got)
		}
		if got := summary(t, v.Validate(t.Context(), msg, provet.WithFailFast())); len(got) != 1 {
			t.Errorf("per call, fail fast: got %d violations, want 1: %q", len(got), got)
		}
	})

	t.Run("now_per_call", func(t *testing.T) {
		v := newValidator(t)
		msg := message(t, "WellKnown", `at { seconds: 1767225600 }`)
		if err := v.Validate(t.Context(), msg); err != nil {
			t.Fatalf("default clock: %v", err)
		}
		later := provet.WithNowFunc(func() time.Time { return now.Add(time.Hour) })
		if got := summary(t, v.Validate(t.Context(), msg, later)); len(got) != 1 || !strings.HasPrefix(got[0], "timestamp.within") {
			t.Errorf("later clock: got %q", got)
		}
	})

	t.Run("strict_time", func(t *testing.T) {
		v := newValidator(t, provet.WithStrictTime())
		msg := message(t, "Times", `at { seconds: 10 nanos: 2000000000 } wait { seconds: 1 nanos: -1 } limit { seconds: 7200 nanos: -1 }
			plain { nanos: -1 } waits { seconds: 315576000001 } waits { seconds: 1 }`)
		// Malformed values aren't checked against the rules of the field,
		// standard or custom: at is 12s and limit 2h once normalized.
		want := []string{
			"timestamp.valid at : must be a valid timestamp",
			"duration.valid wait : must be a valid duration",
			"duration.valid limit : must be a valid duration",
			"timestamp.valid plain : must be a valid timestamp",
			"duration.valid waits[0] : must be a valid duration",
		}
		if got := summary(t, v.Validate(t.Context(), msg)); strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("got %q\nwant %q", got, want)
		}
		msg = message(t, "Times", `at { seconds: 12 } wait { nanos: 1 } limit { seconds: 7200 }`)
		want = []string{
			"timestamp.lt at timestamp.lt: must be less than 1970-01-01T00:00:11Z",
			"duration.gt wait duration.gt: must be greater than 0.5s",
			"limit.max limit [provet.v1.field].expr[0]: must be at most 1h",
		}
		if got := summary(t, v.Validate(t.Context(), msg)); strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("well formed: got %q\nwant %q", got, want)
		}
	})

	t.Run("eager_compile_error", func(t *testing.T) {
		desc := message(t, "UnknownField", ``).ProtoReflect().Descriptor()
		_, err := provet.New(provet.WithMessageDescriptors(desc))
		cerr, ok := err.(*provet.CompilationError)
		if !ok || cerr.Descriptor.FullName() != "test.v1.UnknownField" || cerr.RuleID != "this.nope == 1" {
			t.Errorf("got %#v, want a compilation error about the rule of test.v1.UnknownField", err)
		}
	})

	t.Run("nil_messages", func(t *testing.T) {
		if _, err := provet.New(provet.WithMessages(nil, message(t, "Strings", ``), nil), provet.WithMessageDescriptors(nil)); err != nil {
			t.Errorf("got %v, want nil messages skipped", err)
		}
	})

	t.Run("eager_compile_errors", func(t *testing.T) {
		var descs []protoreflect.MessageDescriptor
		for _, name := range []string{"CelField", "Strings", "NoID", "CelChild", "CelMessage"} {
			descs = append(descs, message(t, name, ``).ProtoReflect().Descriptor())
		}
		_, err := provet.New(provet.WithMessageDescriptors(descs...))
		if _, ok := errors.AsType[*provet.CompilationError](err); !ok || !errors.Is(err, provet.ErrCompilation) {
			t.Fatalf("got %#v, want compilation errors", err)
		}
		joined, ok := err.(interface{ Unwrap() []error })
		if !ok {
			t.Fatalf("got %T, want joined errors", err)
		}
		// CelChild fails with the error of CelMessage, which is only
		// reported once.
		var got []string
		for _, err := range joined.Unwrap() {
			got = append(got, string(err.(*provet.CompilationError).Descriptor.FullName()))
		}
		if want := []string{"test.v1.CelField.n", "test.v1.NoID.n", "test.v1.CelMessage"}; strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("got errors about %q, want %q", got, want)
		}
	})

	t.Run("precompiled_only", func(t *testing.T) {
		s, err := loadSchema()
		if err != nil {
			t.Fatal(err)
		}
		svc, err := s.files.FindDescriptorByName("test.v1.Svc")
		if err != nil {
			t.Fatal(err)
		}
		v := newValidator(t, provet.WithServices(svc.(protoreflect.ServiceDescriptor)), provet.WithPrecompiledOnly())
		if got := summary(t, v.Validate(t.Context(), message(t, "Strings", invalid))); len(got) != 4 {
			t.Errorf("known message: got %q", got)
		}
		_, ok := errors.AsType[*provet.CompilationError](v.Validate(t.Context(), message(t, "Numbers", ``)))
		if !ok {
			t.Error("unknown message: want a compilation error")
		}
	})

	t.Run("function", func(t *testing.T) {
		v := newValidator(t, provet.WithFunction("isCode", func(p ...any) (any, error) {
			return len(p[0].(string)) == 4, nil
		}, new(func(string) bool)))
		if err := v.Validate(t.Context(), message(t, "CustomFunc", `code: "abcd"`)); err != nil {
			t.Errorf("valid code: %v", err)
		}
		if got := summary(t, v.Validate(t.Context(), message(t, "CustomFunc", `code: "abc"`))); len(got) != 1 {
			t.Errorf("invalid code: got %q", got)
		}
	})

	t.Run("expr_options_keep_environment", func(t *testing.T) {
		// Options that would change the environment or the result type
		// don't apply to provet's expressions.
		v := newValidator(t, exprhook.WithExprOptions(expr.Env(map[string]any{}), expr.AsBool()).(provet.ValidatorOption))
		got := summary(t, v.Validate(t.Context(), message(t, "Custom", `attrs { key: "k" value: "" }`)))
		if want := `attr.value attrs["k"] [provet.v1.field].values.expr[0]: must not be empty`; len(got) != 1 || got[0] != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})
}

func TestFilter(t *testing.T) {
	t.Parallel()
	v := newValidator(t)
	msg := message(t, "Patch", `name: "root" user { email: "nope" age: 200 }`)
	noEmail := provet.FilterFunc(func(_ provet.Path, desc protoreflect.Descriptor) bool {
		fd, ok := desc.(protoreflect.FieldDescriptor)
		return !ok || fd.Name() != "email"
	})
	tests := []struct {
		name   string
		filter provet.Filter
		want   []string
	}{
		{"none", nil, []string{
			`this.name != 'root'  : "this.name != 'root'" returned false`,
			"string.email user.email string.email: must be a valid email address",
			"int32.lte user.age int32.lte: must be less than or equal to 150",
		}},
		{"mask_field", provet.FieldMaskFilter("user.email"), []string{
			"string.email user.email string.email: must be a valid email address",
		}},
		{"mask_message", provet.FieldMaskFilter("user"), []string{
			"string.email user.email string.email: must be a valid email address",
			"int32.lte user.age int32.lte: must be less than or equal to 150",
		}},
		{"mask_empty", provet.FieldMaskFilter(), []string{
			`this.name != 'root'  : "this.name != 'root'" returned false`,
			"string.email user.email string.email: must be a valid email address",
			"int32.lte user.age int32.lte: must be less than or equal to 150",
		}},
		{"mask_empty_paths", provet.FieldMaskFilter(strings.Split("", ",")...), []string{
			`this.name != 'root'  : "this.name != 'root'" returned false`,
			"string.email user.email string.email: must be a valid email address",
			"int32.lte user.age int32.lte: must be less than or equal to 150",
		}},
		{"mask_some_empty_paths", provet.FieldMaskFilter("", "user.email", ""), []string{
			"string.email user.email string.email: must be a valid email address",
		}},
		{"mask_wildcard", provet.FieldMaskFilter("user.email", "*"), []string{
			`this.name != 'root'  : "this.name != 'root'" returned false`,
			"string.email user.email string.email: must be a valid email address",
			"int32.lte user.age int32.lte: must be less than or equal to 150",
		}},
		{"func", noEmail, []string{
			`this.name != 'root'  : "this.name != 'root'" returned false`,
			"int32.lte user.age int32.lte: must be less than or equal to 150",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var opts []provet.ValidateOption
			if tt.filter != nil {
				opts = append(opts, provet.WithFilter(tt.filter))
			}
			got := summary(t, v.Validate(t.Context(), msg, opts...))
			if strings.Join(got, "\n") != strings.Join(tt.want, "\n") {
				t.Errorf("got %q\nwant %q", got, tt.want)
			}
		})
	}
	t.Run("mask_message_rules", func(t *testing.T) {
		t.Parallel()
		minor := message(t, "Patch", `user { email: "a@b.co" age: 10 }`)
		got := summary(t, v.Validate(t.Context(), minor, provet.WithFilter(provet.FieldMaskFilter("user"))))
		if want := "user.adult user : adults only"; len(got) != 1 || got[0] != want {
			t.Errorf("got %q, want %q", got, want)
		}
		if err := v.Validate(t.Context(), minor, provet.WithFilter(provet.FieldMaskFilter("user.email"))); err != nil {
			t.Errorf("partly covered message: got %v, want its rules skipped", err)
		}
	})
}

// TestUnresolvedOptions validates messages whose descriptors were parsed
// without the rule extension types, as tools that load descriptors at runtime
// may do: the rules are then unknown fields or dynamic messages.
func TestUnresolvedOptions(t *testing.T) {
	const text = `name: "test/v1/raw.proto" package: "test.v1.raw" syntax: "proto3"
dependency: "buf/validate/validate.proto"
message_type { name: "Raw" field { name: "name" number: 1 type: TYPE_STRING options { [buf.validate.field] { string { min_len: 2 } } } } }`
	fdp := &descriptorpb.FileDescriptorProto{}
	if err := prototext.Unmarshal([]byte(text), fdp); err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(fdp)
	if err != nil {
		t.Fatal(err)
	}
	dynamic := &protoregistry.Types{}
	field := validate.File_buf_validate_validate_proto.Extensions().ByName("field")
	if err := dynamic.RegisterExtension(dynamicpb.NewExtensionType(field)); err != nil {
		t.Fatal(err)
	}
	for name, resolver := range map[string]*protoregistry.Types{"unknown_fields": {}, "dynamic_extension": dynamic} {
		t.Run(name, func(t *testing.T) {
			parsed := &descriptorpb.FileDescriptorProto{}
			if err := (proto.UnmarshalOptions{Resolver: resolver}).Unmarshal(raw, parsed); err != nil {
				t.Fatal(err)
			}
			fd, err := protodesc.NewFile(parsed, protoregistry.GlobalFiles)
			if err != nil {
				t.Fatal(err)
			}
			msg := dynamicpb.NewMessage(fd.Messages().ByName("Raw"))
			msg.Set(msg.Descriptor().Fields().ByName("name"), protoreflect.ValueOfString("a"))
			got := summary(t, newValidator(t).Validate(t.Context(), msg))
			if want := "string.min_len name string.min_len: must be at least 2 characters"; len(got) != 1 || got[0] != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// TestUnknownRules validates a message whose predefined rule extension was
// left as an unknown field when its descriptor was parsed.
func TestUnknownRules(t *testing.T) {
	s, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	file, err := s.files.FindFileByPath("test/v1/predefined.proto")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(protodesc.ToFileDescriptorProto(file))
	if err != nil {
		t.Fatal(err)
	}
	// The global registry knows buf.validate but not test.v1.lowercase.
	parsed := &descriptorpb.FileDescriptorProto{}
	if err = (proto.UnmarshalOptions{Resolver: protoregistry.GlobalTypes}).Unmarshal(raw, parsed); err != nil {
		t.Fatal(err)
	}
	fd, err := protodesc.NewFile(parsed, s)
	if err != nil {
		t.Fatal(err)
	}
	newMessage := func(value string) proto.Message {
		msg := dynamicpb.NewMessage(fd.Messages().ByName("Predefined"))
		msg.Set(msg.Descriptor().Fields().ByName("s"), protoreflect.ValueOfString(value))
		return msg
	}

	t.Run("rejected", func(t *testing.T) {
		err := newValidator(t).Validate(t.Context(), newMessage("aB"))
		if _, ok := errors.AsType[*provet.CompilationError](err); !ok || !strings.Contains(err.Error(), "unknown rules") {
			t.Errorf("got %T %v, want a compilation error about unknown rules", err, err)
		}
	})
	t.Run("allowed", func(t *testing.T) {
		v := newValidator(t, provet.WithAllowUnknownRules())
		if err := v.Validate(t.Context(), newMessage("aB")); err != nil {
			t.Errorf("unknown rule: got %v, want it ignored", err)
		}
		got := summary(t, v.Validate(t.Context(), newMessage("")))
		if want := "string.min_len s string.min_len: must be at least 1 characters"; len(got) != 1 || got[0] != want {
			t.Errorf("known rule: got %q, want %q", got, want)
		}
	})
	t.Run("resolved", func(t *testing.T) {
		got := summary(t, newValidator(t, provet.WithExtensionTypeResolver(s.types)).Validate(t.Context(), newMessage("aB")))
		if want := "string.lowercase s string.[test.v1.lowercase]: must be lowercase"; len(got) != 1 || got[0] != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})
}
func TestValidationError(t *testing.T) {
	v := newValidator(t)
	msg := message(t, "Collections", `ids: "x" scores { key: "a" value: 1 }`)
	err := v.Validate(t.Context(), msg)
	want := `provet: validation errors:
 - ids[0]: must be a valid UUID
 - scores["a"]: must be at least 2 characters`
	if err == nil || err.Error() != want {
		t.Fatalf("got %q, want %q", err, want)
	}

	// The messages ToProto returns belong to the caller: changing them
	// affects neither later calls nor later validations.
	verr := err.(*provet.ValidationError)
	first := verr.ToProto()
	original := proto.Clone(first)
	for _, viol := range first.GetViolations() {
		viol.SetRuleId("changed")
		viol.SetMessage("changed")
		for _, el := range append(viol.GetField().GetElements(), viol.GetRule().GetElements()...) {
			el.SetFieldName("changed")
			el.SetFieldNumber(0)
			if el.HasFieldType() {
				el.SetFieldType(descriptorpb.FieldDescriptorProto_TYPE_GROUP)
			}
			if el.HasStringKey() {
				el.SetStringKey("changed")
			}
		}
	}
	if again := verr.ToProto(); !proto.Equal(again, original) {
		t.Errorf("ToProto after changes:\n got %v\nwant %v", again, original)
	}
	if later := v.Validate(t.Context(), msg).(*provet.ValidationError).ToProto(); !proto.Equal(later, original) {
		t.Errorf("later validation:\n got %v\nwant %v", later, original)
	}
	if got := (*provet.ValidationError)(nil).ToProto(); got == nil || len(got.GetViolations()) != 0 {
		t.Errorf("nil ToProto: got %v, want no violations", got)
	}
}

func TestConcurrent(t *testing.T) {
	cases := []struct{ msg, text string }{
		{"Strings", `name: "a"`},
		{"Numbers", `outside: 7`},
		{"Collections", `ids: "x" ids: "x"`},
		{"Custom", `start: 2 end: 1 label: "ABCDEF"`},
		{"Nested", `self { inner { name: "a" } }`},
		{"Reads", `tree { first {} }`},
		{"Predefined", `s: "aB"`},
	}
	want := make([][]string, len(cases))
	for i, c := range cases {
		want[i] = summary(t, newValidator(t).Validate(t.Context(), message(t, c.msg, c.text)))
	}

	// A fresh validator, so lazy compilation races with validation too.
	v := newValidator(t)
	var wg sync.WaitGroup
	errs := make(chan string, 32)
	for i := range 32 {
		c := cases[i%len(cases)]
		msg := message(t, c.msg, c.text)
		wg.Go(func() {
			for range 20 {
				got := strings.Join(summary(t, v.Validate(t.Context(), msg)), "\n")
				if got != strings.Join(want[i%len(cases)], "\n") {
					errs <- c.msg + ": " + got
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestPath(t *testing.T) {
	t.Parallel()
	md := message(t, "Collections", ``).ProtoReflect().Descriptor()
	ids, scores := md.Fields().ByName("ids"), md.Fields().ByName("scores")
	path := provet.Path{
		provet.FieldElement(ids).AtIndex(2),
		provet.FieldElement(scores).AtKey(protoreflect.ValueOfString("a").MapKey()),
		{Name: "x"},
	}
	if got, want := path.String(), `ids[2].scores["a"].x`; got != want {
		t.Errorf("String: got %q, want %q", got, want)
	}
	if i, ok := path[0].Index(); !ok || i != 2 {
		t.Errorf("Index: got %d, %v", i, ok)
	}
	if _, ok := path[0].Key(); ok {
		t.Error("Key of a list item: got ok")
	}
	if k, ok := path[1].Key(); !ok || k.String() != "a" {
		t.Errorf("Key: got %v, %v", k, ok)
	}
	pb := path.ToProto()
	if !proto.Equal(provet.PathFromProto(pb).ToProto(), pb) {
		t.Errorf("round trip: got %v, want %v", provet.PathFromProto(pb).ToProto(), pb)
	}
	el := pb.GetElements()[1]
	if el.GetKeyType() != descriptorpb.FieldDescriptorProto_TYPE_STRING || el.GetValueType() != descriptorpb.FieldDescriptorProto_TYPE_INT32 || el.GetStringKey() != "a" {
		t.Errorf("map entry element: got %v", el)
	}
	if provet.Path(nil).ToProto() != nil {
		t.Error("empty path: want a nil FieldPath")
	}

	own := provet.Violation{RuleID: "user.name_taken", Message: "is already taken", Field: provet.Path{{Name: "name"}}}
	want := &validate.Violation{}
	if err := prototext.Unmarshal([]byte(`field { elements { field_name: "name" } } rule_id: "user.name_taken" message: "is already taken"`), want); err != nil {
		t.Fatal(err)
	}
	if got := own.ToProto(); !proto.Equal(got, want) {
		t.Errorf("own violation: got %v, want %v", got, want)
	}
}

// TestViolationCopies checks that what violations hand out can't change
// the compiled rules.
func TestViolationCopies(t *testing.T) {
	v := newValidator(t)
	msg := message(t, "WellKnown", `mask { paths: "email" }`)
	first := v.Validate(t.Context(), msg).(*provet.ValidationError).Violations[0]
	first.RuleValue().List().Append(protoreflect.ValueOfString("email"))
	rules := first.Rules().ProtoReflect()
	rules.Clear(rules.Descriptor().Fields().ByName("in"))
	first.Rule[0].Name = "changed"

	again := v.Validate(t.Context(), msg).(*provet.ValidationError).Violations[0]
	if got := again.RuleValue().List().Len(); got != 1 {
		t.Errorf("rule value: got %d paths, want 1", got)
	}
	if got := again.Rules().ProtoReflect(); !got.Has(got.Descriptor().Fields().ByName("in")) {
		t.Error("rules: lost the in rule")
	}
	if got := again.Rule.String(); got != "field_mask.in" {
		t.Errorf("rule path: got %q", got)
	}

	// Bytes rule values are copies too, so changing them changes neither
	// the rule nor later violations.
	for _, msg := range []string{"Magic", "MagicPrefix"} {
		invalid := message(t, msg, `data: "zz"`)
		viol := v.Validate(t.Context(), invalid).(*provet.ValidationError).Violations[0]
		copy(viol.RuleValue().Bytes(), "zz")
		if err := v.Validate(t.Context(), message(t, msg, `data: "ab"`)); err != nil {
			t.Errorf("%s: valid after changing the rule value: %v", msg, err)
		}
		again := v.Validate(t.Context(), invalid).(*provet.ValidationError).Violations[0]
		if got := string(again.RuleValue().Bytes()); got != "ab" {
			t.Errorf("%s: rule value: got %q, want %q", msg, got, "ab")
		}
	}

	predefined := v.Validate(t.Context(), message(t, "Predefined", `s: "aB"`)).(*provet.ValidationError).Violations[0]
	if predefined.Rules() == nil || !predefined.RuleValue().Bool() {
		t.Errorf("predefined rule: got rules %v and value %v", predefined.Rules(), predefined.RuleValue())
	}
	custom := v.Validate(t.Context(), message(t, "Custom", `label: "ABC"`)).(*provet.ValidationError).Violations[0]
	if custom.Rules() != nil || custom.RuleValue().IsValid() {
		t.Errorf("custom rule: got rules %v and value %v", custom.Rules(), custom.RuleValue())
	}
}

// TestUnknownFieldRules validates a message whose field rules have a rule
// this version of the buf.validate types doesn't know, as a newer
// Protovalidate could add.
func TestUnknownFieldRules(t *testing.T) {
	const text = `name: "test/v1/future.proto" package: "test.v1.future" syntax: "proto3"
dependency: "buf/validate/validate.proto"
message_type { name: "Future" field { name: "name" number: 1 type: TYPE_STRING options { [buf.validate.field] { string { min_len: 2 } } } } }`
	fdp := &descriptorpb.FileDescriptorProto{}
	if err := prototext.Unmarshal([]byte(text), fdp); err != nil {
		t.Fatal(err)
	}
	opts := fdp.GetMessageType()[0].GetField()[0].GetOptions()
	rules := proto.GetExtension(opts, validate.E_Field).(*validate.FieldRules)
	rules.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 9999, protowire.VarintType), 1))
	proto.SetExtension(opts, validate.E_Field, rules)
	fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	msg := dynamicpb.NewMessage(fd.Messages().ByName("Future"))
	msg.Set(msg.Descriptor().Fields().ByName("name"), protoreflect.ValueOfString("a"))

	err = newValidator(t).Validate(t.Context(), msg)
	if _, ok := errors.AsType[*provet.CompilationError](err); !ok || !strings.Contains(err.Error(), "unknown rules in buf.validate.FieldRules") {
		t.Errorf("got %T %v, want a compilation error about unknown rules", err, err)
	}
	got := summary(t, newValidator(t, provet.WithAllowUnknownRules()).Validate(t.Context(), msg))
	if want := "string.min_len name string.min_len: must be at least 2 characters"; len(got) != 1 || got[0] != want {
		t.Errorf("allowed: got %q, want %q", got, want)
	}
}

func TestContext(t *testing.T) {
	t.Parallel()
	type key struct{}
	var calls []string
	v := newValidator(t, provet.WithFunction("isAllowed", func(args ...any) (any, error) {
		ctx := args[0].(context.Context)
		name := args[1].(string)
		calls = append(calls, name)
		if name == "stop" {
			ctx.Value(key{}).(context.CancelFunc)()
		}
		return name != "bad", nil
	}, new(func(context.Context, string) bool)))
	msg := message(t, "Calls", `names: ["ok", "bad", "stop", "never"]`)

	got := summary(t, v.Validate(t.Context(), message(t, "Calls", `names: ["ok", "bad"]`)))
	if want := "allowed names[1] [provet.v1.field].items.expr[0]: not allowed"; len(got) != 1 || got[0] != want {
		t.Errorf("got %q, want %q", got, want)
	}

	// The function cancels the context it receives; validation stops
	// before the next item.
	ctx, cancel := context.WithCancel(t.Context())
	ctx = context.WithValue(ctx, key{}, cancel)
	calls = nil
	if err := v.Validate(ctx, msg); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled during validation: got %v, want context.Canceled", err)
	}
	if want := []string{"ok", "bad", "stop"}; strings.Join(calls, ",") != strings.Join(want, ",") {
		t.Errorf("calls: got %q, want %q", calls, want)
	}

	if err := v.Validate(ctx, msg); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled before validation: got %v, want context.Canceled", err)
	}

	// The first rule cancels the context; the second doesn't run.
	ctx, cancel = context.WithCancel(t.Context())
	ctx = context.WithValue(ctx, key{}, cancel)
	calls = nil
	if err := v.Validate(ctx, message(t, "CallsTwice", `name: "stop"`)); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled between rules: got %v, want context.Canceled", err)
	}
	if want := []string{"stop"}; strings.Join(calls, ",") != strings.Join(want, ",") {
		t.Errorf("calls: got %q, want %q", calls, want)
	}
}

func TestSentinels(t *testing.T) {
	t.Parallel()
	v := newValidator(t)
	tests := []struct {
		name     string
		err      error
		sentinel error
	}{
		{"validation", v.Validate(t.Context(), message(t, "Strings", `name: "a"`)), provet.ErrValidation},
		{"compilation", v.Validate(t.Context(), message(t, "CelField", ``)), provet.ErrCompilation},
		{"runtime", v.Validate(t.Context(), message(t, "Overflow", `n: 4611686018427387904`)), provet.ErrRuntime},
	}
	sentinels := []error{provet.ErrValidation, provet.ErrCompilation, provet.ErrRuntime}
	for _, tt := range tests {
		for _, sentinel := range sentinels {
			if got, want := errors.Is(tt.err, sentinel), sentinel == tt.sentinel; got != want {
				t.Errorf("%s: errors.Is(%v, %v) = %v, want %v", tt.name, tt.err, sentinel, got, want)
			}
		}
	}
}

func TestPathEqual(t *testing.T) {
	t.Parallel()
	v := newValidator(t)
	verr := v.Validate(t.Context(), message(t, "Collections", `ids: "00000000-0000-0000-0000-000000000000" scores { key: "aa" value: -1 }`)).(*provet.ValidationError)
	got := verr.Violations[0].Field
	scores := provet.PathElement{Name: "scores"}
	byName := provet.Path{scores.AtKey(protoreflect.ValueOfString("aa").MapKey())}
	a, b := provet.PathElement{Name: "a"}, provet.PathElement{Name: "b"}
	tests := []struct {
		name string
		ok   bool
	}{
		{"violation equals names", got.Equal(byName) && byName.Equal(got)},
		{"subscripts differ", !got.Equal(provet.Path{scores}) && !got.Equal(provet.Path{scores.AtKey(protoreflect.ValueOfString("bb").MapKey())})},
		{"indexes differ", !provet.Path{a.AtIndex(1)}.Equal(provet.Path{a.AtIndex(2)})},
		{"key widths", provet.Path{a.AtKey(protoreflect.ValueOfInt32(5).MapKey())}.Equal(provet.Path{a.AtKey(protoreflect.ValueOfInt64(5).MapKey())})},
		{"from proto", provet.PathFromProto(got.ToProto()).Equal(got)},
		{"prefix", provet.Path{a, b}.HasPrefix(provet.Path{a}) && !provet.Path{a}.HasPrefix(provet.Path{a, b})},
		{"empty prefix", got.HasPrefix(nil) && got.HasPrefix(got)},
		{"prefix subscript", !provet.Path{a.AtIndex(1), b}.HasPrefix(provet.Path{a.AtIndex(2)})},
	}
	for _, tt := range tests {
		if !tt.ok {
			t.Errorf("%s: failed", tt.name)
		}
	}
}

func TestCheckedArithmetic(t *testing.T) {
	t.Parallel()
	v := newValidator(t)
	if err := v.Validate(t.Context(), message(t, "Arith", `add: -1 sub: 0 uadd: 1 usub: 0 umul: 3`)); err != nil {
		t.Errorf("in range: %v", err)
	}
	for _, tt := range []struct{ text, rule string }{
		{`add: 1`, "add"},
		{`sub: -2`, "sub"},
		{`uadd: 9223372036854775808`, "uadd"},
		{`usub: 1`, "usub"},
		{`umul: 4294967296`, "umul"},
	} {
		err := v.Validate(t.Context(), message(t, "Arith", tt.text))
		rerr, ok := errors.AsType[*provet.RuntimeError](err)
		if !ok || rerr.RuleID != tt.rule || !strings.Contains(rerr.Err.Error(), "overflow") {
			t.Errorf("%s: got %v, want an overflow in rule %s", tt.text, err, tt.rule)
		}
	}
}

func TestMapKeyOrder(t *testing.T) {
	t.Parallel()
	msg := message(t, "KeyOrder", `flags { key: true value: "a" } flags { key: false value: "a" }
		ints { key: 5 value: "a" } ints { key: -3 value: "a" } uints { key: 9 value: "a" } uints { key: 2 value: "a" }`)
	var got []string
	for _, viol := range newValidator(t).Validate(t.Context(), msg).(*provet.ValidationError).Violations {
		got = append(got, viol.Field.String())
	}
	if want := []string{"flags[false]", "flags[true]", "ints[-3]", "ints[5]", "uints[2]", "uints[9]"}; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestMapChecks checks maps, which are checked in key order only once
// something fails: results don't depend on the order of Map.Range, and
// functions of WithFunction run once per value.
func TestMapChecks(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	calls := map[string]int{}
	v := newValidator(t, provet.WithFunction("isAllowed", func(args ...any) (any, error) {
		mu.Lock()
		defer mu.Unlock()
		calls[args[0].(string)]++
		return !strings.HasPrefix(args[0].(string), "no"), nil
	}, new(func(string) bool)))
	nested := message(t, "MapChecks", `outer { key: "c" value { ints { key: 1 value: "ok" } } }
		outer { key: "b" value { ints { key: 5 value: "a" } ints { key: -3 value: "a" } ints { key: 0 value: "ok" } } }
		outer { key: "a" value { flags { key: true value: "a" } flags { key: false value: "ok" } } }
		outer { key: "d" value { uints { key: 7 value: "ok" } } }`)
	all := []string{`outer["a"].flags[true]`, `outer["b"].ints[-3]`, `outer["b"].ints[5]`}
	fields := func(err error) []string {
		var out []string
		for _, s := range summary(t, err) {
			out = append(out, strings.Fields(s)[1])
		}
		return out
	}
	// Map.Range of dynamic messages follows Go's map order, which varies.
	for range 50 {
		if got := fields(v.Validate(t.Context(), nested)); strings.Join(got, " ") != strings.Join(all, " ") {
			t.Fatalf("got %q, want %q", got, all)
		}
		if got := fields(v.Validate(t.Context(), nested, provet.WithFailFast())); strings.Join(got, " ") != all[0] {
			t.Fatalf("fail fast: got %q, want %q", got, all[:1])
		}
		if got := fields(v.Validate(t.Context(), nested, provet.WithMaxViolations(2))); strings.Join(got, " ") != strings.Join(all[:2], " ") {
			t.Fatalf("max violations: got %q, want %q", got, all[:2])
		}
		masked := v.Validate(t.Context(), nested, provet.WithFilter(provet.FieldMaskFilter("outer.ints")))
		if got := fields(masked); strings.Join(got, " ") != strings.Join(all[1:], " ") {
			t.Fatalf("field mask: got %q, want %q", got, all[1:])
		}
		err := v.Validate(t.Context(), message(t, "MapChecks", `nums { key: 3 value: 4611686018427387904 } nums { key: 1 value: 1 }
			nums { key: 2 value: 4611686018427387905 } nums { key: 0 value: -1 }`))
		if rerr, ok := errors.AsType[*provet.RuntimeError](err); !ok || rerr.Field.String() != "nums[2]" {
			t.Fatalf("runtime error: got %v, want one on nums[2]", err)
		}
	}

	msg := message(t, "MapChecks", `calls { key: "b" value: "no1" } calls { key: "a" value: "yes1" } calls { key: "c" value: "no2" }
		nested_calls { key: "y" value { names: ["yes2", "no3"] } } nested_calls { key: "x" value { names: ["no4"] } }`)
	want := []string{
		`allowed calls["b"] [provet.v1.field].values.expr[0]: not allowed`,
		`allowed calls["c"] [provet.v1.field].values.expr[0]: not allowed`,
		`allowed nested_calls["x"].names[0] [provet.v1.field].items.expr[0]: not allowed`,
		`allowed nested_calls["y"].names[1] [provet.v1.field].items.expr[0]: not allowed`,
	}
	if got := summary(t, v.Validate(t.Context(), msg)); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %q, want %q", got, want)
	}
	wantCalls := map[string]int{"yes1": 1, "yes2": 1, "no1": 1, "no2": 1, "no3": 1, "no4": 1}
	if !maps.Equal(calls, wantCalls) {
		t.Errorf("calls: got %v, want %v", calls, wantCalls)
	}
}

func TestPackageValidate(t *testing.T) {
	t.Parallel()
	msg := message(t, "Strings", `name: "a"`)
	if !errors.Is(provet.Validate(t.Context(), msg), provet.ErrValidation) {
		t.Error("package level Validate: want a validation error")
	}
	v := newValidator(t, provet.WithMessages(msg), provet.WithPrecompiledOnly())
	if !errors.Is(v.Validate(t.Context(), msg), provet.ErrValidation) {
		t.Error("WithMessages: want a validation error")
	}
}

func TestFieldMaskOneof(t *testing.T) {
	t.Parallel()
	v := newValidator(t)
	msg := message(t, "Presence", ``)
	got := summary(t, v.Validate(t.Context(), msg, provet.WithFilter(provet.FieldMaskFilter("b"))))
	if want := "required choice : exactly one field is required in oneof"; len(got) != 1 || got[0] != want {
		t.Errorf("mask naming a oneof member: got %q, want %q", got, want)
	}
	if err := v.Validate(t.Context(), msg, provet.WithFilter(provet.FieldMaskFilter("x"))); err != nil {
		t.Errorf("mask naming another field: got %v", err)
	}
	want := summary(t, v.Validate(t.Context(), msg))
	for _, mask := range [][]string{nil, {"*"}} {
		got := summary(t, v.Validate(t.Context(), msg, provet.WithFilter(provet.FieldMaskFilter(mask...))))
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("mask %q: got %q, want everything checked: %q", mask, got, want)
		}
	}
}

// TestFilterCollections filters inside list items and map entries, whose
// paths have subscripts.
func TestFilterCollections(t *testing.T) {
	t.Parallel()
	v := newValidator(t)
	msg := message(t, "Catalog", `users { email: "nope" age: 10 } users { email: "a@b.co" age: 200 }
		by_id { key: "x" value { email: "nope" age: 20 } } by_id { key: "y" value { email: "a@b.co" age: 5 } } note: "long"`)
	var seen []string
	record := provet.FilterFunc(func(path provet.Path, desc protoreflect.Descriptor) bool {
		seen = append(seen, path.String()+" "+string(desc.FullName()))
		return true
	})
	skip := provet.FilterFunc(func(path provet.Path, _ protoreflect.Descriptor) bool {
		if len(path) == 0 {
			return true
		}
		i, isIndex := path[0].Index()
		k, isKey := path[0].Key()
		return !(isIndex && i == 1) && !(isKey && k.String() == "x")
	})
	tests := []struct {
		name   string
		filter provet.Filter
		want   []string
	}{
		{"record", record, []string{
			"user.adult users[0] : adults only",
			"string.email users[0].email string.email: must be a valid email address",
			"int32.lte users[1].age int32.lte: must be less than or equal to 150",
			`string.email by_id["x"].email string.email: must be a valid email address`,
			`user.adult by_id["y"] : adults only`,
			"string.max_len note string.max_len: must be at most 1 characters",
		}},
		{"mask", provet.FieldMaskFilter("users.email", "by_id"), []string{
			"string.email users[0].email string.email: must be a valid email address",
			`string.email by_id["x"].email string.email: must be a valid email address`,
			`user.adult by_id["y"] : adults only`,
		}},
		{"func", skip, []string{
			"user.adult users[0] : adults only",
			"string.email users[0].email string.email: must be a valid email address",
			`user.adult by_id["y"] : adults only`,
			"string.max_len note string.max_len: must be at most 1 characters",
		}},
	}
	for _, tt := range tests {
		got := summary(t, v.Validate(t.Context(), msg, provet.WithFilter(tt.filter)))
		if strings.Join(got, "\n") != strings.Join(tt.want, "\n") {
			t.Errorf("%s: got %q\nwant %q", tt.name, got, tt.want)
		}
	}
	want := []string{
		"users test.v1.Catalog.users",
		"users[0] test.v1.User", "users[0].email test.v1.User.email", "users[0].age test.v1.User.age",
		"users[1] test.v1.User", "users[1].email test.v1.User.email", "users[1].age test.v1.User.age",
		"by_id test.v1.Catalog.by_id",
		`by_id["x"] test.v1.User`, `by_id["x"].email test.v1.User.email`, `by_id["x"].age test.v1.User.age`,
		`by_id["y"] test.v1.User`, `by_id["y"].email test.v1.User.email`, `by_id["y"].age test.v1.User.age`,
		"note test.v1.Catalog.note",
	}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Errorf("filter calls:\n got %q\nwant %q", seen, want)
	}
}

// TestCancelBetweenItems cancels the context while the first list item or
// map entry is checked: validation stops before the next one.
func TestCancelBetweenItems(t *testing.T) {
	t.Parallel()
	v := newValidator(t)
	for name, text := range map[string]string{
		"list": `list { seconds: 1 } list { seconds: 2 }`,
		"map":  `by_name { key: "a" value { seconds: 1 } } by_name { key: "b" value { seconds: 2 } }`,
	} {
		msg := message(t, "Deadlines", text)
		if err := v.Validate(t.Context(), msg); err != nil {
			t.Fatalf("%s: not cancelled: %v", name, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancelling := provet.WithNowFunc(func() time.Time {
			cancel()
			return now
		})
		if err := v.Validate(ctx, msg, cancelling); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: got %v, want context.Canceled", name, err)
		}
	}
}

// TestNilMessages validates nil and read-only empty messages.
func TestNilMessages(t *testing.T) {
	t.Parallel()
	v := newValidator(t)
	if err := v.Validate(t.Context(), nil); err != nil {
		t.Errorf("nil: got %v", err)
	}
	// Typed nils and invalid messages read as empty messages, as in
	// Protovalidate.
	want := summary(t, v.Validate(t.Context(), &examplepbv1.CreateUserRequest{}))
	if got := summary(t, v.Validate(t.Context(), (*examplepbv1.CreateUserRequest)(nil))); len(want) == 0 || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("typed nil: got %q, want %q", got, want)
	}
	empty := message(t, "Strings", ``)
	want = summary(t, v.Validate(t.Context(), empty))
	invalid := dynamicpb.NewMessageType(empty.ProtoReflect().Descriptor()).Zero().Interface()
	if got := summary(t, v.Validate(t.Context(), invalid)); len(want) == 0 || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("invalid dynamic message: got %q, want %q", got, want)
	}
}

// TestOneofRuleErrors validates a message whose oneof rules can't be read
// or have a rule this version of the buf.validate types doesn't know.
func TestOneofRuleErrors(t *testing.T) {
	t.Parallel()
	const text = `name: "test/v1/oneof.proto" package: "test.v1.oneof" syntax: "proto3"
dependency: "buf/validate/validate.proto"
message_type { name: "Choice" field { name: "a" number: 1 type: TYPE_STRING oneof_index: 0 } oneof_decl { name: "kind" } }`
	build := func(t *testing.T, opts *descriptorpb.OneofOptions) proto.Message {
		t.Helper()
		fdp := &descriptorpb.FileDescriptorProto{}
		if err := prototext.Unmarshal([]byte(text), fdp); err != nil {
			t.Fatal(err)
		}
		fdp.GetMessageType()[0].GetOneofDecl()[0].Options = opts
		fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
		if err != nil {
			t.Fatal(err)
		}
		return dynamicpb.NewMessage(fd.Messages().ByName("Choice"))
	}
	ext := protowire.Number(validate.E_Oneof.TypeDescriptor().Number())

	t.Run("malformed", func(t *testing.T) {
		t.Parallel()
		opts := &descriptorpb.OneofOptions{}
		truncated := protowire.AppendTag(nil, 1, protowire.VarintType)
		opts.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, ext, protowire.BytesType), truncated))
		err := newValidator(t).Validate(t.Context(), build(t, opts))
		cerr, ok := errors.AsType[*provet.CompilationError](err)
		if !ok || cerr.Descriptor.FullName() != "test.v1.oneof.Choice.kind" || !strings.Contains(err.Error(), "failed to read oneof rules") {
			t.Errorf("got %T %v, want a compilation error about the rules of the oneof", err, err)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		t.Parallel()
		rules := &validate.OneofRules{}
		rules.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
		opts := &descriptorpb.OneofOptions{}
		proto.SetExtension(opts, validate.E_Oneof, rules)
		msg := build(t, opts)
		err := newValidator(t).Validate(t.Context(), msg)
		if _, ok := errors.AsType[*provet.CompilationError](err); !ok || !strings.Contains(err.Error(), "unknown rules in buf.validate.OneofRules") {
			t.Errorf("got %T %v, want a compilation error about unknown rules", err, err)
		}
		if err := newValidator(t, provet.WithAllowUnknownRules()).Validate(t.Context(), msg); err != nil {
			t.Errorf("allowed: got %v", err)
		}
	})
}

// spoofFile declares messages named like well-known types, with other
// fields; the other files use them.
const (
	spoofFile = `name: "spoof/wkt.proto" package: "google.protobuf" syntax: "proto3"
message_type { name: "Duration" field { name: "seconds" number: 1 type: TYPE_STRING } field { name: "nanos" number: 2 type: TYPE_INT32 } }
message_type { name: "Timestamp" field { name: "seconds" number: 1 type: TYPE_INT64 } }
message_type { name: "Any" field { name: "url" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_BYTES } }
message_type { name: "FieldMask" field { name: "paths" number: 1 type: TYPE_STRING } }
message_type { name: "Int32Value" field { name: "value" number: 2 type: TYPE_INT32 } }
message_type { name: "Value" field { name: "string_value" number: 3 type: TYPE_STRING } }`
	spoofUseFile = `name: "spoof/use.proto" package: "spoof.v1" syntax: "proto3"
dependency: "buf/validate/validate.proto"
dependency: "provetpb/v1/provet.proto"
dependency: "spoof/wkt.proto"
message_type { name: "Wait" field { name: "d" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.Duration"
  options { [buf.validate.field] { duration { lt { seconds: 1 } } } } } }
message_type { name: "At" field { name: "t" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.Timestamp"
  options { [buf.validate.field] { timestamp { lt_now: true } } } } }
message_type { name: "Payload" field { name: "a" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.Any"
  options { [buf.validate.field] { any { in: ["x"] } } } } }
message_type { name: "Mask" field { name: "m" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.FieldMask"
  options { [buf.validate.field] { field_mask { in: ["x"] } } } } }
message_type { name: "Wrapped" field { name: "w" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.Int32Value"
  options { [buf.validate.field] { int32 { gt: 5 } } [provet.v1.field] { expression: "this > 1" } } } }
message_type { name: "Parent" options { [provet.v1.message] { expression: "this.d == nil || this.d > duration('1s')" } }
  field { name: "d" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.Duration" } }
message_type { name: "JSON" options { [provet.v1.message] { expression: "this.v != 'x'" } }
  field { name: "v" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.Value" } }
message_type { name: "Grandparent" options { [provet.v1.message] { expression: "this.p == nil || this.p.d != nil" } }
  field { name: "p" number: 1 type: TYPE_MESSAGE type_name: ".spoof.v1.Parent" } }
message_type { name: "Waits" field { name: "ds" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.Duration" label: LABEL_REPEATED
  options { [provet.v1.field] { expression: "len(this) < 5" } } } }`
	spoofExtFile = `name: "spoof/ext.proto" package: "spoof.v1" syntax: "proto2"
dependency: "buf/validate/validate.proto"
dependency: "provetpb/v1/provet.proto"
dependency: "spoof/wkt.proto"
extension { name: "max_wait" number: 51300 type: TYPE_MESSAGE type_name: ".google.protobuf.Duration" label: LABEL_OPTIONAL
  extendee: ".buf.validate.StringRules" options { [provet.v1.predefined] { expr { id: "string.max_wait" expression: "rule != nil" } } } }`
	spoofPredefinedFile = `name: "spoof/predefined.proto" package: "spoof.v1" syntax: "proto3"
dependency: "buf/validate/validate.proto"
dependency: "spoof/ext.proto"
message_type { name: "Predefined" field { name: "s" number: 1 type: TYPE_STRING
  options { [buf.validate.field] { string { [spoof.v1.max_wait] { seconds: "x" } } } } } }`
)

// TestWellKnownShapes validates messages that use types named like
// well-known types but with other fields: their rules don't compile, so
// they can't fail while validating.
func TestWellKnownShapes(t *testing.T) {
	t.Parallel()
	res := &schema{files: &protoregistry.Files{}, types: &protoregistry.Types{}}
	for _, text := range []string{spoofFile, spoofUseFile, spoofExtFile, spoofPredefinedFile} {
		fdp := &descriptorpb.FileDescriptorProto{}
		if err := (prototext.UnmarshalOptions{Resolver: res}).Unmarshal([]byte(text), fdp); err != nil {
			t.Fatal(err)
		}
		fd, err := protodesc.NewFile(fdp, res)
		if err != nil {
			t.Fatal(err)
		}
		if err := res.files.RegisterFile(fd); err != nil {
			t.Fatal(err)
		}
		for i := range fd.Extensions().Len() {
			if err := res.types.RegisterExtension(dynamicpb.NewExtensionType(fd.Extensions().Get(i))); err != nil {
				t.Fatal(err)
			}
		}
	}
	tests := []struct{ msg, text, spoof string }{
		{"Wait", `d { seconds: "x" }`, "Duration"},
		{"At", `t { seconds: 1 }`, "Timestamp"},
		// prototext reads Any by its usual fields, so this one is set below.
		{"Payload", ``, "Any"},
		{"Mask", `m { paths: "y" }`, "FieldMask"},
		{"Wrapped", `w { value: 1 }`, "Int32Value"},
		{"Parent", `d { seconds: "x" }`, "Duration"},
		{"JSON", `v { string_value: "x" }`, "Value"},
		{"Grandparent", `p { d { seconds: "x" } }`, "Duration"},
		{"Waits", `ds { seconds: "x" }`, "Duration"},
		{"Predefined", `s: "a"`, "Duration"},
	}
	for _, tt := range tests {
		t.Run(tt.msg, func(t *testing.T) {
			t.Parallel()
			d, err := res.files.FindDescriptorByName(protoreflect.FullName("spoof.v1." + tt.msg))
			if err != nil {
				t.Fatal(err)
			}
			md := d.(protoreflect.MessageDescriptor)
			want := "google.protobuf." + tt.spoof
			_, err = provet.New(provet.WithMessageDescriptors(md))
			if cerr, ok := err.(*provet.CompilationError); !ok || string(cerr.Descriptor.FullName()) != want {
				t.Errorf("New: got %v, want a compilation error about %s", err, want)
			}
			msg := dynamicpb.NewMessage(md)
			if err := (prototext.UnmarshalOptions{Resolver: res}).Unmarshal([]byte(tt.text), msg); err != nil {
				t.Fatal(err)
			}
			if tt.text == "" {
				msg.Mutable(md.Fields().Get(0))
			}
			err = newValidator(t).Validate(t.Context(), msg)
			if cerr, ok := errors.AsType[*provet.CompilationError](err); !ok || string(cerr.Descriptor.FullName()) != want {
				t.Errorf("Validate: got %v, want a compilation error about %s", err, want)
			}
		})
	}
}

// ruleCount numbers the files ruleResult builds.
var ruleCount atomic.Int64

// ruleResult validates text as a message of a type whose only rule is the
// message rule expression, over fields of every kind of presence.
func ruleResult(t *testing.T, expression, text string) error {
	t.Helper()
	return newValidator(t).Validate(t.Context(), ruleMessage(t, expression, text))
}

// ruleMessage returns text as a message of a type whose only rule is the
// message rule expression; see ruleResult.
func ruleMessage(t testing.TB, expression, text string) *dynamicpb.Message {
	t.Helper()
	s, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	n := ruleCount.Add(1)
	src := fmt.Sprintf(`name: "test/v1/rule%d.proto" package: "test.v1.rule%d" syntax: "proto3"
dependency: "provetpb/v1/provet.proto"
dependency: "test/v1/test.proto"
dependency: "google/protobuf/timestamp.proto"
dependency: "google/protobuf/duration.proto"
dependency: "google/protobuf/struct.proto"
message_type {
  name: "Shape"
  options { [provet.v1.message] { expr { id: "rule" message: "broken" expression: %s } } }
  field { name: "start" number: 1 type: TYPE_INT32 }
  field { name: "end" number: 2 type: TYPE_INT32 }
  field { name: "limit" number: 3 type: TYPE_INT32 proto3_optional: true oneof_index: 0 }
  field { name: "tree" number: 4 type: TYPE_MESSAGE type_name: ".test.v1.Tree" }
  field { name: "tags" number: 5 type: TYPE_STRING label: LABEL_REPEATED }
  field { name: "named" number: 6 type: TYPE_MESSAGE type_name: ".test.v1.rule%d.Shape.NamedEntry" label: LABEL_REPEATED }
  field { name: "at" number: 7 type: TYPE_MESSAGE type_name: ".google.protobuf.Timestamp" }
  field { name: "u64" number: 8 type: TYPE_UINT64 }
  field { name: "u32" number: 9 type: TYPE_UINT32 }
  field { name: "ou64" number: 10 type: TYPE_UINT64 proto3_optional: true oneof_index: 1 }
  field { name: "u64s" number: 11 type: TYPE_UINT64 label: LABEL_REPEATED }
  field { name: "um" number: 12 type: TYPE_MESSAGE type_name: ".test.v1.rule%d.Shape.UmEntry" label: LABEL_REPEATED }
  field { name: "vals" number: 13 type: TYPE_MESSAGE type_name: ".google.protobuf.Value" label: LABEL_REPEATED }
  field { name: "lv" number: 14 type: TYPE_MESSAGE type_name: ".google.protobuf.ListValue" }
  field { name: "leaves" number: 15 type: TYPE_MESSAGE type_name: ".test.v1.Leaf" label: LABEL_REPEATED }
  field { name: "ats" number: 16 type: TYPE_MESSAGE type_name: ".google.protobuf.Timestamp" label: LABEL_REPEATED }
  field { name: "waits" number: 17 type: TYPE_MESSAGE type_name: ".google.protobuf.Duration" label: LABEL_REPEATED }
  field { name: "statuses" number: 18 type: TYPE_ENUM type_name: ".test.v1.Status" label: LABEL_REPEATED }
  field { name: "v" number: 19 type: TYPE_MESSAGE type_name: ".google.protobuf.Value" }
  field { name: "st" number: 20 type: TYPE_MESSAGE type_name: ".google.protobuf.Struct" }
  field { name: "vm" number: 21 type: TYPE_MESSAGE type_name: ".test.v1.rule%d.Shape.VmEntry" label: LABEL_REPEATED }
  field { name: "kids" number: 22 type: TYPE_MESSAGE type_name: ".test.v1.rule%d.Shape.Kid" label: LABEL_REPEATED }
  field { name: "s" number: 23 type: TYPE_STRING }
  field { name: "f" number: 24 type: TYPE_DOUBLE }
  nested_type { name: "NamedEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.Leaf" } }
  nested_type { name: "UmEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_UINT64 } field { name: "value" number: 2 type: TYPE_STRING } }
  nested_type { name: "VmEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".google.protobuf.Value" } }
  nested_type { name: "Kid" field { name: "lv" number: 1 type: TYPE_MESSAGE type_name: ".google.protobuf.ListValue" } }
  oneof_decl { name: "_limit" }
  oneof_decl { name: "_ou64" }
}`, n, n, strconv.Quote(expression), n, n, n, n)
	fdp := &descriptorpb.FileDescriptorProto{}
	if err := (prototext.UnmarshalOptions{Resolver: s}).Unmarshal([]byte(src), fdp); err != nil {
		t.Fatal(err)
	}
	fd, err := protodesc.NewFile(fdp, s)
	if err != nil {
		t.Fatal(err)
	}
	msg := dynamicpb.NewMessage(fd.Messages().ByName("Shape"))
	if err := (prototext.UnmarshalOptions{Resolver: s}).Unmarshal([]byte(text), msg); err != nil {
		t.Fatal(err)
	}
	return msg
}

// fieldRuleMessage returns text as a message of a type whose only rule is
// the field rule expression on field: trees, a list of Tree, or named, a map
// of Tree values.
func fieldRuleMessage(t testing.TB, field, expression, text string) *dynamicpb.Message {
	t.Helper()
	s, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	rule := fmt.Sprintf(`options { [provet.v1.field] { expr { id: "rule" message: "broken" expression: %s } } }`, strconv.Quote(expression))
	opts := map[string]string{field: rule}
	n := ruleCount.Add(1)
	src := fmt.Sprintf(`name: "test/v1/field%d.proto" package: "test.v1.field%d" syntax: "proto3"
dependency: "provetpb/v1/provet.proto"
dependency: "test/v1/test.proto"
message_type {
  name: "Items"
  field { name: "trees" number: 1 type: TYPE_MESSAGE type_name: ".test.v1.Tree" label: LABEL_REPEATED %s }
  field { name: "named" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.field%d.Items.NamedEntry" label: LABEL_REPEATED %s }
  nested_type { name: "NamedEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".test.v1.Tree" } }
}`, n, n, opts["trees"], n, opts["named"])
	fdp := &descriptorpb.FileDescriptorProto{}
	if err := (prototext.UnmarshalOptions{Resolver: s}).Unmarshal([]byte(src), fdp); err != nil {
		t.Fatal(err)
	}
	fd, err := protodesc.NewFile(fdp, s)
	if err != nil {
		t.Fatal(err)
	}
	msg := dynamicpb.NewMessage(fd.Messages().ByName("Items"))
	if err := (prototext.UnmarshalOptions{Resolver: s}).Unmarshal([]byte(text), msg); err != nil {
		t.Fatal(err)
	}
	return msg
}

// TestGuards checks which uses of fields that can be unset compile, and
// that those that do run on unset and set fields.
func TestGuards(t *testing.T) {
	t.Parallel()
	valid := []string{
		"[this.start, this.end][0] <= 1",
		"({'a': this.start}.a ?? 0) >= 0",
		"len(this.tags[0:1]) <= 1",
		"let s = this.start; s >= 0",
		"if this.limit != nil { this.limit > 0 } else { true }",
		"-this.start <= 0 || true",
		"(this.limit ?? 0) >= 0",
		"this.tree?.leaves != nil || true",
		"!(this.tree == nil) && this.tree.title == 'x' || this.tree == nil",
		"this.tree == nil ? true : this.tree.title != ''",
		"this.tree == nil || all(this.tree.leaves, #.b >= 0)",
		"this.tree?.first?.b != 7",
		"all(keys(this.named), this.named[#].b >= 0)",
		"this.named['x'] != nil && this.named['x'].b > 0 || true",
		"(this.named['x']?.b ?? 0) >= 0",
		"len(this.tree?.leaves ?? []) >= 0",
		"this.at == nil || this.at.Year() > 2000",
		"find(this.tags, # == 'a') == 'a' || true",
		"all(this.vals, # == nil || # + 1 > 0)",
		"len(this.vals) == 0 || (this.vals[0] ?? 0) >= 0",
		"all(this.lv ?? [], # == nil || # != 1)",
		"sort([this.limit ?? 0, 1])[0] <= 1",
		"sum([this.limit ?? 0, 1]) > 0",
		"max([this.limit ?? 0, 1]) >= 1",
		"min(this.start, this.limit ?? 0) <= this.start",
		"mean([this.limit ?? 0]) >= 0 && median([this.start]) >= 0",
		"join([this.tree?.title ?? 'x', 'a']) != ''",
		"len(uniq([this.limit, 1])) > 0",
		"(max(map(this.leaves, len(#.a))) ?? 0) >= 0",
		"reduce([this.limit ?? 0, 2], #acc * 2) >= 0",
		"reduce([this.tree, this.tree], #acc ?? #)?.title != 'y'",
		"reduce(this.tags, #acc + #, '') != 'x'",
		"(reduce(this.leaves, (#acc ?? 0) + #.b, nil) ?? 0) >= 0",
		"all(1..3, # > 0)",
		"len(this.start > 0 ? this.tags : this.named) >= 0",
		"(this.start > 0 ? [this.tree] : [this.tree])[0]?.title != 'y'",
		"(this.start > 0 ? {'a': this.tree} : {'a': this.tree}).a?.title != 'y'",
		"len((this.start > 0 ? {'a': this.tags} : {'a': [this.tree]}).a ?? []) >= 0",
		"(this.ou64 ?? 0) <= 100 || this.ou64 == 5 || this.u64 > 0",
		"(this.ou64 ?? 0) - 1 >= -1 && -(this.ou64 ?? 0) <= 0 && (this.ou64 ?? this.u32) * 0 == 0",
		"sum([this.ou64 ?? 0, this.u32]) >= 0 && sum(this.u64s) >= 0 && sum(this.leaves, #.b) >= 0",
		"len(uniq([this.ou64 ?? 0, this.u32, 0, this.limit])) > 0 && len(sortBy(this.u64s, int(#))) >= 0",
		"all(values(this.named), #.b >= 0) && all(keys(this.vm), this.vm[#] == nil || this.vm[#] != 1)",
		"(this.v ?? 0) != 1 && all(this.v ?? [], # == nil || # != 1) && len((this.tree ?? {'title': ''}).title ?? '') >= 0",
		"this.lv != nil && len(this.lv) > 0 || this.lv == nil",
		"this.lv == nil || all(this.lv, # == nil || # != 1)",
		"all(this.kids, #.lv == nil || len(#.lv) > 0)",
	}
	full := `start: 1 limit: 2 tree { title: "x" first { a: "y" } leaves { b: 3 } } tags: "t" ` +
		`u64: 18446744073709551615 ou64: 9223372036854775808 vals { null_value: NULL_VALUE } vals { number_value: 2 } ` +
		`lv { values { null_value: NULL_VALUE } } leaves { a: "aa" b: 4 } named { key: "x" value { b: 1 } } ` +
		`v { list_value { values { null_value: NULL_VALUE } } } vm { key: "a" value { null_value: NULL_VALUE } } ` +
		`kids { lv { values { number_value: 1 } } } kids {}`
	for _, expression := range valid {
		for _, text := range []string{``, full} {
			if err := ruleResult(t, expression, text); err != nil && !errors.Is(err, provet.ErrValidation) {
				t.Errorf("%s on %q: %v", expression, text, err)
			}
		}
	}
	invalid := map[string]string{
		"let l = this.limit; l > 0":                                            "l can be unset",
		"this.tree.title != ''":                                                "this.tree can be unset",
		"this.tree != nil || this.tree.title == ''":                            "this.tree can be unset",
		"this.limit + 1 > 0":                                                   "this.limit can be unset",
		"this.tree?.first.a == ''":                                             "this.tree?.first can be unset",
		"(this.limit ?? nil) > 0":                                              "nil can only be compared",
		"this.named['x'].b > 0":                                                "can be unset (nil), so reading",
		"all(filter([this.tree], true), #.first == nil)":                       "# can be unset",
		"this.at?.Year() == 2026":                                              "calling Year on it fails, even with ?.",
		"$env.this.start > 0":                                                  "$env can't be used",
		"len(find(this.tags, # == 'a')) > 0":                                   "can be nil",
		"all(this.vals, # + 1 > 0)":                                            "# can be unset",
		"len(this.vals) == 0 || this.vals[0].x == nil":                         "this.vals[0] can be unset",
		"all(this.lv ?? [], # + 1 > 0)":                                        "# can be unset",
		"sort([this.limit, 1])[0] == 1":                                        "the items of [this.limit, 1] can be nil, which sort fails on",
		"sum([this.limit, 1]) > 0":                                             "which sum fails on",
		"max([this.limit, 1]) > 0":                                             "which max fails on",
		"min(this.start, [this.limit]) > 0":                                    "which min fails on",
		"mean([[this.limit]]) > 0":                                             "which mean fails on",
		"median([this.limit]) > 0":                                             "which median fails on",
		"join([this.tree?.title, 'a']) != ''":                                  "which join fails on",
		"count([true, nil]) > 0":                                               "which count fails on",
		"unique([this.limit, 1])":                                              "which unique fails on",
		"max(this.vals) > 0":                                                   "which max fails on",
		"sum(this.lv ?? []) > 0":                                               "which sum fails on",
		"reduce([this.limit, 2], #acc * 2) > 0":                                "#acc can be unset",
		"reduce([this.tree, this.tree], #acc).title == ''":                     "can be unset (nil), so reading title",
		"reduce(this.leaves, #acc + #.b, this.limit) > 0":                      "#acc can be unset",
		"max(map(this.leaves, len(#.a))) >= 0":                                 "can be nil",
		"min(this.u64s) > 0":                                                   "can be nil",
		"(this.start > 0 ? [this.limit] : [1])[0] + 1 > 0":                     "can be unset",
		"(this.start > 0 ? {'a': this.tree} : {'a': this.tree}).a.title != ''": "can be unset (nil), so reading title",
		"-this.u64 < 0":                                                        "negating it wraps around",
		"len(sortBy(this.u64s, #)) > 0":                                        "sortBy can't order unsigned keys",
		"len(sortBy(this.vals, # ?? 0)) > 0":                                   "sortBy can't order keys of unknown type",
		"len(uniq(this.leaves)) > 0":                                           "which uniq can't compare",
		"sum([this.limit, this.u64]) > 0":                                      "which sum fails on",
		"len((this.tree ?? {}).title) >= 0":                                    "(this.tree ?? {}).title can be unset",
		"all(this.v ?? [], # > 0)":                                             "# can be unset",
		"sum(this.v ?? [1]) > 0":                                               "which sum fails on",
		"all(fromJSON(this.s) ?? [], # > 0)":                                   "# can be unset",
		"this.tree == nil || (this.named['x'] ?? this.tree).b + 1 > 0":         "can be unset",
		"(this.named['x'] ?? {'title': 'q'}).b + 1 > 0":                        "can be unset",
		"all(keys(this.vm), this.vm[#] + 1 > 0)":                               "this.vm[#] can be unset",
		"this.st == nil || all(keys(this.st), this.st[#] + 1 > 0)":             "this.st[#] can be unset",
		"let m = {'a': nil}; all(keys(m), m[#] + 1 > 0)":                       "m[#] can be unset",
		"all(values(this.vm), # + 1 > 0)":                                      "# can be unset",
	}
	for expression, want := range invalid {
		err := ruleResult(t, expression, ``)
		cerr, ok := errors.AsType[*provet.CompilationError](err)
		if !ok || !strings.Contains(cerr.Err.Error(), want) {
			t.Errorf("%s: got %v, want a compilation error containing %q", expression, err, want)
		}
	}
}
