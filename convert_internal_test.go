// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/expr-lang/expr/checker/nature"
	"github.com/expr-lang/expr/types"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// kindsFile has a field of every kind, list and map, the well-known types
// provet converts, and recursion.
const kindsFile = `name: "kinds.proto" package: "kinds" syntax: "proto3"
dependency: "google/protobuf/any.proto"
dependency: "google/protobuf/duration.proto"
dependency: "google/protobuf/field_mask.proto"
dependency: "google/protobuf/struct.proto"
dependency: "google/protobuf/timestamp.proto"
dependency: "google/protobuf/wrappers.proto"
enum_type { name: "E" value { name: "E_ZERO" number: 0 } value { name: "E_ONE" number: 1 } }
message_type {
  name: "Kinds"
  field { name: "b" number: 1 type: TYPE_BOOL }
  field { name: "e" number: 2 type: TYPE_ENUM type_name: ".kinds.E" }
  field { name: "i32" number: 3 type: TYPE_INT32 }
  field { name: "si32" number: 4 type: TYPE_SINT32 }
  field { name: "sf32" number: 5 type: TYPE_SFIXED32 }
  field { name: "i64" number: 6 type: TYPE_INT64 }
  field { name: "si64" number: 7 type: TYPE_SINT64 }
  field { name: "sf64" number: 8 type: TYPE_SFIXED64 }
  field { name: "u32" number: 9 type: TYPE_UINT32 }
  field { name: "f32" number: 10 type: TYPE_FIXED32 }
  field { name: "u64" number: 11 type: TYPE_UINT64 }
  field { name: "f64" number: 12 type: TYPE_FIXED64 }
  field { name: "fl" number: 13 type: TYPE_FLOAT }
  field { name: "d" number: 14 type: TYPE_DOUBLE }
  field { name: "s" number: 15 type: TYPE_STRING }
  field { name: "by" number: 16 type: TYPE_BYTES }
  field { name: "o" number: 17 type: TYPE_INT32 proto3_optional: true oneof_index: 0 }
  field { name: "leaf" number: 18 type: TYPE_MESSAGE type_name: ".kinds.Leaf" }
  field { name: "self" number: 19 type: TYPE_MESSAGE type_name: ".kinds.Kinds" }
  field { name: "ts" number: 20 type: TYPE_MESSAGE type_name: ".google.protobuf.Timestamp" }
  field { name: "dur" number: 21 type: TYPE_MESSAGE type_name: ".google.protobuf.Duration" }
  field { name: "st" number: 22 type: TYPE_MESSAGE type_name: ".google.protobuf.Struct" }
  field { name: "v" number: 23 type: TYPE_MESSAGE type_name: ".google.protobuf.Value" }
  field { name: "lv" number: 24 type: TYPE_MESSAGE type_name: ".google.protobuf.ListValue" }
  field { name: "any" number: 25 type: TYPE_MESSAGE type_name: ".google.protobuf.Any" }
  field { name: "fm" number: 26 type: TYPE_MESSAGE type_name: ".google.protobuf.FieldMask" }
  field { name: "w_d" number: 27 type: TYPE_MESSAGE type_name: ".google.protobuf.DoubleValue" }
  field { name: "w_f" number: 28 type: TYPE_MESSAGE type_name: ".google.protobuf.FloatValue" }
  field { name: "w_i64" number: 29 type: TYPE_MESSAGE type_name: ".google.protobuf.Int64Value" }
  field { name: "w_u64" number: 30 type: TYPE_MESSAGE type_name: ".google.protobuf.UInt64Value" }
  field { name: "w_i32" number: 31 type: TYPE_MESSAGE type_name: ".google.protobuf.Int32Value" }
  field { name: "w_u32" number: 32 type: TYPE_MESSAGE type_name: ".google.protobuf.UInt32Value" }
  field { name: "w_b" number: 33 type: TYPE_MESSAGE type_name: ".google.protobuf.BoolValue" }
  field { name: "w_s" number: 34 type: TYPE_MESSAGE type_name: ".google.protobuf.StringValue" }
  field { name: "w_by" number: 35 type: TYPE_MESSAGE type_name: ".google.protobuf.BytesValue" }
  field { name: "l_i64" number: 40 type: TYPE_INT64 label: LABEL_REPEATED }
  field { name: "l_u32" number: 41 type: TYPE_UINT32 label: LABEL_REPEATED }
  field { name: "l_d" number: 42 type: TYPE_DOUBLE label: LABEL_REPEATED }
  field { name: "l_s" number: 43 type: TYPE_STRING label: LABEL_REPEATED }
  field { name: "l_by" number: 44 type: TYPE_BYTES label: LABEL_REPEATED }
  field { name: "l_e" number: 45 type: TYPE_ENUM type_name: ".kinds.E" label: LABEL_REPEATED }
  field { name: "l_leaf" number: 46 type: TYPE_MESSAGE type_name: ".kinds.Leaf" label: LABEL_REPEATED }
  field { name: "l_ts" number: 47 type: TYPE_MESSAGE type_name: ".google.protobuf.Timestamp" label: LABEL_REPEATED }
  field { name: "l_v" number: 48 type: TYPE_MESSAGE type_name: ".google.protobuf.Value" label: LABEL_REPEATED }
  field { name: "l_w" number: 49 type: TYPE_MESSAGE type_name: ".google.protobuf.UInt64Value" label: LABEL_REPEATED }
  field { name: "m_s" number: 50 type: TYPE_MESSAGE type_name: ".kinds.Kinds.MSEntry" label: LABEL_REPEATED }
  field { name: "m_b" number: 51 type: TYPE_MESSAGE type_name: ".kinds.Kinds.MBEntry" label: LABEL_REPEATED }
  field { name: "m_i32" number: 52 type: TYPE_MESSAGE type_name: ".kinds.Kinds.MI32Entry" label: LABEL_REPEATED }
  field { name: "m_si64" number: 53 type: TYPE_MESSAGE type_name: ".kinds.Kinds.MSi64Entry" label: LABEL_REPEATED }
  field { name: "m_u32" number: 54 type: TYPE_MESSAGE type_name: ".kinds.Kinds.MU32Entry" label: LABEL_REPEATED }
  field { name: "m_f64" number: 55 type: TYPE_MESSAGE type_name: ".kinds.Kinds.MF64Entry" label: LABEL_REPEATED }
  field { name: "m_leaf" number: 56 type: TYPE_MESSAGE type_name: ".kinds.Kinds.MLeafEntry" label: LABEL_REPEATED }
  field { name: "m_v" number: 57 type: TYPE_MESSAGE type_name: ".kinds.Kinds.MVEntry" label: LABEL_REPEATED }
  field { name: "m_dur" number: 58 type: TYPE_MESSAGE type_name: ".kinds.Kinds.MDurEntry" label: LABEL_REPEATED }
  field { name: "m_self" number: 59 type: TYPE_MESSAGE type_name: ".kinds.Kinds.MSelfEntry" label: LABEL_REPEATED }
  nested_type { name: "MSEntry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_BYTES } }
  nested_type { name: "MBEntry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_BOOL } field { name: "value" number: 2 type: TYPE_ENUM type_name: ".kinds.E" } }
  nested_type { name: "MI32Entry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_INT32 } field { name: "value" number: 2 type: TYPE_UINT64 } }
  nested_type { name: "MSi64Entry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_SINT64 } field { name: "value" number: 2 type: TYPE_FLOAT } }
  nested_type { name: "MU32Entry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_UINT32 } field { name: "value" number: 2 type: TYPE_STRING } }
  nested_type { name: "MF64Entry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_FIXED64 } field { name: "value" number: 2 type: TYPE_BOOL } }
  nested_type { name: "MLeafEntry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".kinds.Leaf" } }
  nested_type { name: "MVEntry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".google.protobuf.Value" } }
  nested_type { name: "MDurEntry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_INT64 } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".google.protobuf.Duration" } }
  nested_type { name: "MSelfEntry" options { map_entry: true } field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".kinds.Kinds" } }
  oneof_decl { name: "_o" }
}
message_type {
  name: "Leaf"
  field { name: "n" number: 1 type: TYPE_INT64 }
  field { name: "tags" number: 2 type: TYPE_STRING label: LABEL_REPEATED }
  field { name: "w" number: 3 type: TYPE_MESSAGE type_name: ".google.protobuf.StringValue" }
}`

// groupsFile has a proto2 group, which converts like a message.
const groupsFile = `name: "groups.proto" package: "kinds" syntax: "proto2"
message_type {
  name: "Groups"
  field { name: "g" number: 1 label: LABEL_OPTIONAL type: TYPE_GROUP type_name: ".kinds.Groups.G" }
  field { name: "gs" number: 2 label: LABEL_REPEATED type: TYPE_GROUP type_name: ".kinds.Groups.Gs" }
  nested_type { name: "G" field { name: "n" number: 3 label: LABEL_OPTIONAL type: TYPE_UINT32 } }
  nested_type { name: "Gs" field { name: "s" number: 4 label: LABEL_OPTIONAL type: TYPE_STRING } }
}`

func kindsMessages(t *testing.T) []protoreflect.MessageDescriptor {
	t.Helper()
	var out []protoreflect.MessageDescriptor
	for _, text := range []string{kindsFile, groupsFile} {
		fdp := &descriptorpb.FileDescriptorProto{}
		if err := prototext.Unmarshal([]byte(text), fdp); err != nil {
			t.Fatal(err)
		}
		fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fd.Messages().Get(0))
	}
	return out
}

// populate sets every field of msg, and of the messages in it down to
// depth; a oneof keeps the last of its fields.
func populate(msg protoreflect.Message, depth int) protoreflect.Message {
	for i := range msg.Descriptor().Fields().Len() {
		fd := msg.Descriptor().Fields().Get(i)
		switch {
		case fd.IsMap():
			if depth == 0 && fd.MapValue().Message() != nil {
				continue
			}
			m := msg.Mutable(fd).Map()
			m.Set(sample(fd.MapKey(), nil, 0).MapKey(), sample(fd.MapValue(), m.NewValue, depth))
		case fd.IsList():
			if depth == 0 && fd.Message() != nil {
				continue
			}
			l := msg.Mutable(fd).List()
			l.Append(sample(fd, l.NewElement, depth))
		case fd.Message() != nil:
			if depth > 0 {
				msg.Set(fd, sample(fd, func() protoreflect.Value { return msg.NewField(fd) }, depth))
			}
		default:
			msg.Set(fd, sample(fd, nil, depth))
		}
	}
	return msg
}

// sample returns a value of fd that isn't zero; newMessage makes messages.
func sample(fd protoreflect.FieldDescriptor, newMessage func() protoreflect.Value, depth int) protoreflect.Value {
	switch fd.Kind() {
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(true)
	case protoreflect.EnumKind:
		return protoreflect.ValueOfEnum(1)
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		return protoreflect.ValueOfInt32(-3)
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return protoreflect.ValueOfInt64(-3)
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		return protoreflect.ValueOfUint32(3)
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return protoreflect.ValueOfUint64(3)
	case protoreflect.FloatKind:
		return protoreflect.ValueOfFloat32(1.5)
	case protoreflect.DoubleKind:
		return protoreflect.ValueOfFloat64(1.5)
	case protoreflect.StringKind:
		return protoreflect.ValueOfString("s")
	case protoreflect.BytesKind:
		return protoreflect.ValueOfBytes([]byte("b"))
	}
	v := newMessage()
	populate(v.Message(), depth-1)
	return v
}

// TestConvertersMatchTypes checks that converters (convBuilder) make values
// of the types typeBuilder gives Expr's checker: for `this` as a message, a
// field, a list item or a map key or value, and for every kind of field.
// Converted messages must also have every field their type has, as all
// fields here are set; partial conversion is checked by
// TestFieldRulesConvertPartially.
func TestConvertersMatchTypes(t *testing.T) {
	convs, typs := newConvBuilder(), newTypeBuilder()
	for _, md := range kindsMessages(t) {
		msg := populate(dynamicpb.NewMessage(md), 3)
		check := func(t *testing.T, typ types.Type, v any) {
			t.Helper()
			if err := matchesType(typ.Nature(), v); err != nil {
				t.Error(err)
			}
		}
		t.Run(string(md.Name()), func(t *testing.T) {
			check(t, typs.messageType(md), convs.wholeMessage(md).convert(msg))
		})
		for i := range md.Fields().Len() {
			fd := md.Fields().Get(i)
			t.Run(string(md.Name())+"."+string(fd.Name()), func(t *testing.T) {
				val := msg.Get(fd)
				check(t, typs.fieldType(fd, false), convs.field(fd)(val))
				switch {
				case fd.IsMap():
					for k, v := range val.Map().Range {
						check(t, typs.fieldType(fd.MapKey(), true), convs.single(fd.MapKey())(k.Value()))
						check(t, typs.fieldType(fd.MapValue(), true), convs.single(fd.MapValue())(v))
					}
				case fd.IsList():
					for i := range val.List().Len() {
						check(t, typs.fieldType(fd, true), convs.single(fd)(val.List().Get(i)))
					}
				}
			})
		}
	}
}

// matchesType reports how v doesn't have the type n describes. Strict maps,
// the types of messages, must have exactly their fields.
func matchesType(n nature.Nature, v any) error {
	if n.Type == nil {
		return nil
	}
	if v == nil {
		switch n.Type.Kind() {
		case reflect.Interface, reflect.Map, reflect.Slice, reflect.Pointer:
			return nil
		}
		return fmt.Errorf("got nil, want %s", n.Type)
	}
	if got := reflect.TypeOf(v); !got.AssignableTo(n.Type) {
		return fmt.Errorf("got %s, want %s", got, n.Type)
	}
	switch v := v.(type) {
	case []any:
		if n.Ref == nil {
			return nil
		}
		for i, item := range v {
			if err := matchesType(*n.Ref, item); err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
		}
	case map[string]any:
		if !n.Strict || n.TypeData == nil {
			return nil
		}
		for _, name := range slices.Sorted(maps.Keys(n.Fields)) {
			if _, ok := v[name]; !ok {
				return fmt.Errorf("field %s is missing", name)
			}
		}
		for k, item := range v {
			field, ok := n.Fields[k]
			if !ok {
				return fmt.Errorf("field %s isn't in the type", k)
			}
			if err := matchesType(field, item); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		}
	}
	return nil
}
