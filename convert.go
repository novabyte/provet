// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"maps"
	"slices"
	"time"

	"github.com/expr-lang/expr/types"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Expressions see Protobuf values as plain Go values; see the package
// documentation. Converters, built once per field when rules compile, turn
// values into them, and types describe them to Expr's type checker. The two
// must agree.

// converter turns a value of a field into the Go value expressions see.
type converter func(protoreflect.Value) any

// convBuilder builds converters. Converters of whole messages are cached
// per message type, which also ends recursion.
type convBuilder struct {
	whole map[protoreflect.MessageDescriptor]*messageConv
}

func newConvBuilder() *convBuilder {
	return &convBuilder{whole: map[protoreflect.MessageDescriptor]*messageConv{}}
}

// messageConv converts a message to a map of some of its fields.
type messageConv struct {
	fields []fieldConv
}

// fieldConv converts one field of a message. Unset fields with presence are
// left out, so they read as nil.
type fieldConv struct {
	fd       protoreflect.FieldDescriptor
	key      string
	presence bool
	// conv converts the field's value; when nil, only presence is read and
	// the field converts to true.
	conv converter
}

func newFieldConv(fd protoreflect.FieldDescriptor, key string, conv converter) fieldConv {
	return fieldConv{fd: fd, key: key, presence: fd.HasPresence(), conv: conv}
}

func (m *messageConv) convert(msg protoreflect.Message) map[string]any {
	out := make(map[string]any, len(m.fields))
	for i := range m.fields {
		f := &m.fields[i]
		if v, ok := f.value(msg); ok {
			out[f.key] = v
		}
	}
	return out
}

// value converts the field of msg; it reports false if the field is unset.
func (f *fieldConv) value(msg protoreflect.Message) (any, bool) {
	if f.presence && !msg.Has(f.fd) {
		return nil, false
	}
	if f.conv == nil {
		return true, true
	}
	return f.conv(msg.Get(f.fd)), true
}

// field converts the whole value of fd: a list, a map or a single value.
func (b *convBuilder) field(fd protoreflect.FieldDescriptor) converter {
	switch {
	case fd.IsMap():
		return b.mapOf(fd)
	case fd.IsList():
		return listOf(b.single(fd))
	}
	return b.single(fd)
}

// single converts one value of fd: a scalar or a message, or one item of a
// list.
func (b *convBuilder) single(fd protoreflect.FieldDescriptor) converter {
	switch fd.Kind() {
	case protoreflect.BoolKind:
		return func(v protoreflect.Value) any { return v.Bool() }
	case protoreflect.EnumKind:
		return func(v protoreflect.Value) any { return int(v.Enum()) }
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind,
		protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return func(v protoreflect.Value) any { return int(v.Int()) }
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind, protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return func(v protoreflect.Value) any { return uint(v.Uint()) }
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		return func(v protoreflect.Value) any { return v.Float() }
	case protoreflect.StringKind:
		return func(v protoreflect.Value) any { return v.String() }
	case protoreflect.BytesKind:
		return func(v protoreflect.Value) any { return v.Bytes() }
	}
	return b.message(fd.Message())
}

func listOf(item converter) converter {
	return func(v protoreflect.Value) any {
		list := v.List()
		out := make([]any, list.Len())
		for i := range out {
			out[i] = item(list.Get(i))
		}
		return out
	}
}

// listOfNils converts a list whose items expressions never read, such as
// one only passed to len.
func listOfNils(v protoreflect.Value) any {
	return make([]any, v.List().Len())
}

// nilValue converts the values of a map that expressions never read, such
// as one only passed to len or keys.
func nilValue(protoreflect.Value) any {
	return nil
}

func (b *convBuilder) mapOf(fd protoreflect.FieldDescriptor) converter {
	return mapOf(fd, b.single(fd.MapValue()))
}

// mapOf converts maps of fd, converting their values with value.
func mapOf(fd protoreflect.FieldDescriptor, value converter) converter {
	switch fd.MapKey().Kind() {
	case protoreflect.StringKind:
		return func(v protoreflect.Value) any {
			m := v.Map()
			out := make(map[string]any, m.Len())
			for k, v := range m.Range {
				out[k.String()] = value(v)
			}
			return out
		}
	case protoreflect.BoolKind:
		return func(v protoreflect.Value) any {
			m := v.Map()
			out := make(map[bool]any, m.Len())
			for k, v := range m.Range {
				out[k.Bool()] = value(v)
			}
			return out
		}
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind, protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return func(v protoreflect.Value) any {
			m := v.Map()
			out := make(map[uint]any, m.Len())
			for k, v := range m.Range {
				out[uint(k.Uint())] = value(v)
			}
			return out
		}
	}
	return func(v protoreflect.Value) any {
		m := v.Map()
		out := make(map[int]any, m.Len())
		for k, v := range m.Range {
			out[int(k.Int())] = value(v)
		}
		return out
	}
}

// message converts messages of type md: well-known types to their Go
// counterparts, other messages to maps of all their fields.
func (b *convBuilder) message(md protoreflect.MessageDescriptor) converter {
	switch md.FullName() {
	case "google.protobuf.Timestamp":
		t := timeFieldsOf(md)
		return func(v protoreflect.Value) any { return t.timestamp(v).time() }
	case "google.protobuf.Duration":
		t := timeFieldsOf(md)
		return func(v protoreflect.Value) any { return t.duration(v) }
	case "google.protobuf.Struct", "google.protobuf.Value", "google.protobuf.ListValue":
		return func(v protoreflect.Value) any { return jsonValue(v.Message()) }
	}
	if wellKnown[md.FullName()].wrapper {
		inner := md.Fields().ByNumber(1)
		conv := b.single(inner)
		return func(v protoreflect.Value) any { return conv(v.Message().Get(inner)) }
	}
	mc := b.wholeMessage(md)
	return func(v protoreflect.Value) any { return mc.convert(v.Message()) }
}

// wholeMessage converts all the fields of messages of type md.
func (b *convBuilder) wholeMessage(md protoreflect.MessageDescriptor) *messageConv {
	if mc, ok := b.whole[md]; ok {
		return mc
	}
	mc := &messageConv{}
	b.whole[md] = mc
	fields := md.Fields()
	mc.fields = make([]fieldConv, fields.Len())
	for i := range fields.Len() {
		fd := fields.Get(i)
		mc.fields[i] = newFieldConv(fd, string(fd.Name()), b.field(fd))
	}
	return mc
}

// partial converts what r reads of the fields of md, with keys prefixed by
// prefix.
func (b *convBuilder) partial(md protoreflect.MessageDescriptor, r *read, prefix string) []fieldConv {
	out := make([]fieldConv, 0, len(r.fields))
	for _, name := range slices.Sorted(maps.Keys(r.fields)) {
		fd := md.Fields().ByName(protoreflect.Name(name))
		if fd == nil {
			continue
		}
		out = append(out, newFieldConv(fd, prefix+name, b.partialField(fd, r.fields[name])))
	}
	return out
}

// fieldReads converts what r reads of the values of fd, all of them when
// whole is set or r reads nothing of them.
func (b *convBuilder) fieldReads(fd protoreflect.FieldDescriptor, r *read, whole bool) converter {
	if !whole {
		if conv := b.partialField(fd, r); conv != nil {
			return conv
		}
	}
	return b.field(fd)
}

// partialField converts what r reads of the values of fd: of the items of
// lists and the values of maps of messages, and of the fields of messages.
// It returns nil when r only reads whether fd is set.
func (b *convBuilder) partialField(fd protoreflect.FieldDescriptor, r *read) converter {
	switch {
	case r.whole:
		return b.field(fd)
	case r.items != nil:
		var md protoreflect.MessageDescriptor
		switch {
		case fd.IsMap():
			md = structuredMessage(fd.MapValue(), false)
		case fd.IsList():
			md = structuredMessage(fd, true)
		}
		switch {
		case md == nil || r.items.whole:
			return b.field(fd)
		case len(r.items.fields) == 0 && fd.IsMap():
			return mapOf(fd, nilValue)
		case len(r.items.fields) == 0:
			return listOfNils
		}
		mc := &messageConv{fields: b.partial(md, r.items, "")}
		item := func(v protoreflect.Value) any { return mc.convert(v.Message()) }
		if fd.IsMap() {
			return mapOf(fd, item)
		}
		return listOf(item)
	case len(r.fields) > 0:
		if md := structuredMessage(fd, false); md != nil {
			mc := &messageConv{fields: b.partial(md, r, "")}
			return func(v protoreflect.Value) any { return mc.convert(v.Message()) }
		}
		return b.field(fd)
	}
	return nil
}

// jsonValue converts a Struct, Value or ListValue to JSON-like Go values.
func jsonValue(m protoreflect.Message) any {
	fields := m.Descriptor().Fields()
	switch m.Descriptor().FullName() {
	case "google.protobuf.Struct":
		entries := m.Get(fields.ByNumber(1)).Map()
		out := make(map[string]any, entries.Len())
		for k, v := range entries.Range {
			out[k.String()] = jsonValue(v.Message())
		}
		return out
	case "google.protobuf.ListValue":
		list := m.Get(fields.ByNumber(1)).List()
		out := make([]any, list.Len())
		for i := range out {
			out[i] = jsonValue(list.Get(i).Message())
		}
		return out
	}
	fd := m.WhichOneof(m.Descriptor().Oneofs().ByName("kind"))
	if fd == nil {
		return nil
	}
	switch fd.Name() {
	case "number_value":
		return m.Get(fd).Float()
	case "string_value":
		return m.Get(fd).String()
	case "bool_value":
		return m.Get(fd).Bool()
	case "struct_value", "list_value":
		return jsonValue(m.Get(fd).Message())
	}
	return nil
}

// typeBuilder returns the types converters produce, for Expr's type checker.
// Message types are strict maps of their fields, so reading a field that
// doesn't exist is a compilation error. Recursive message types are
// expanded from the type of `this` until a message repeats on the way, and
// the repeat gets an unchecked map. So that the types of `this` don't depend
// on what was compiled before, only the types of messages without recursion
// are shared between expansions. An expansion builds at most maxExpansions
// recursive message types, which bounds schemas with many messages
// referring to each other; the rest get unchecked maps too.
type typeBuilder struct {
	// plain holds the types of messages without recursion, with the number
	// of message types built to make them.
	plain map[protoreflect.MessageDescriptor]plainType
	// roots holds the types of the messages `this` was.
	roots map[protoreflect.MessageDescriptor]types.Type
	// onPath and budget belong to the expansion in progress.
	onPath map[protoreflect.MessageDescriptor]bool
	budget int
}

type plainType struct {
	t    types.Type
	cost int
}

const maxExpansions = 1000

func newTypeBuilder() *typeBuilder {
	return &typeBuilder{
		plain:  map[protoreflect.MessageDescriptor]plainType{},
		roots:  map[protoreflect.MessageDescriptor]types.Type{},
		onPath: map[protoreflect.MessageDescriptor]bool{},
	}
}

// messageType returns the type of a message `this`.
func (b *typeBuilder) messageType(md protoreflect.MessageDescriptor) types.Type {
	if t, ok := b.roots[md]; ok {
		return t
	}
	b.budget = maxExpansions
	t, _ := b.message(md)
	b.roots[md] = t
	return t
}

// fieldType returns the type of a field value `this`, of one item when item
// is set.
func (b *typeBuilder) fieldType(fd protoreflect.FieldDescriptor, item bool) types.Type {
	if md := structuredMessage(fd, item); md != nil {
		return b.messageType(md)
	}
	b.budget = maxExpansions
	t, _ := b.field(fd, item)
	return t
}

// message returns the type of md and whether it has recursion cut short.
func (b *typeBuilder) message(md protoreflect.MessageDescriptor) (types.Type, bool) {
	if p, ok := b.plain[md]; ok && p.cost <= b.budget {
		b.budget -= p.cost
		return p.t, false
	}
	if b.onPath[md] || b.budget <= 0 {
		return types.TypeOf(map[string]any{}), true
	}
	before := b.budget
	b.budget--
	b.onPath[md] = true
	fields := md.Fields()
	t := make(types.Map, fields.Len())
	cut := false
	for i := range fields.Len() {
		fd := fields.Get(i)
		ft, c := b.field(fd, false)
		t[string(fd.Name())] = ft
		cut = cut || c
	}
	delete(b.onPath, md)
	if !cut {
		b.plain[md] = plainType{t: t, cost: before - b.budget}
	}
	return t, cut
}

func (b *typeBuilder) field(fd protoreflect.FieldDescriptor, item bool) (types.Type, bool) {
	switch {
	case fd.IsMap():
		switch fd.MapKey().Kind() {
		case protoreflect.StringKind:
			return types.TypeOf(map[string]any{}), false
		case protoreflect.BoolKind:
			return types.TypeOf(map[bool]any{}), false
		case protoreflect.Uint32Kind, protoreflect.Fixed32Kind, protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
			return types.TypeOf(map[uint]any{}), false
		}
		return types.TypeOf(map[int]any{}), false
	case fd.IsList() && !item:
		t, cut := b.field(fd, true)
		return types.Array(t), cut
	}
	switch fd.Kind() {
	case protoreflect.BoolKind:
		return types.Bool, false
	case protoreflect.EnumKind, protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind,
		protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return types.Int, false
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind, protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return types.Uint, false
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		return types.TypeOf(0.0), false
	case protoreflect.StringKind:
		return types.String, false
	case protoreflect.BytesKind:
		return types.TypeOf([]byte{}), false
	}
	md := fd.Message()
	switch md.FullName() {
	case "google.protobuf.Timestamp":
		return types.TypeOf(time.Time{}), false
	case "google.protobuf.Duration":
		return types.TypeOf(time.Duration(0)), false
	case "google.protobuf.Struct":
		return types.TypeOf(map[string]any{}), false
	case "google.protobuf.ListValue":
		return types.TypeOf([]any{}), false
	case "google.protobuf.Value":
		return types.Any, false
	}
	if wellKnown[md.FullName()].wrapper {
		return b.field(md.Fields().ByNumber(1), false)
	}
	return b.message(md)
}
