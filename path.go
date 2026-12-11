// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"strconv"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

// Path locates a value within a message, such as `items[2].tags["a"]`, or a
// rule within the rules of a field, such as `string.min_len`. It is the Go
// form of buf.validate.FieldPath.
type Path []PathElement

// PathElement is one step of a Path: a field, optionally narrowed to one
// list item or map entry. Build elements with FieldElement, or as literals
// when no descriptor is at hand, for example to report a violation of your
// own: PathElement{Name: "username"}.
type PathElement struct {
	// Name is the field name, or "[full.name]" for an extension. In the
	// path of a oneof rule, it is the name of the oneof.
	Name string
	// Number is the field number; 0 for a oneof.
	Number protoreflect.FieldNumber
	// Kind is the kind of the field; 0 for a oneof.
	Kind protoreflect.Kind
	// KeyKind and ValueKind are the kinds of the keys and values of a map
	// field. ToProto only writes them for elements that select a map entry,
	// as Protovalidate does.
	KeyKind, ValueKind protoreflect.Kind

	// sub says whether key holds a list index, as an int64, or a map key.
	sub subscriptKind
	key protoreflect.MapKey
}

type subscriptKind uint8

const (
	noSubscript subscriptKind = iota
	indexSubscript
	keySubscript
)

// FieldElement returns the path element of fd.
func FieldElement(fd protoreflect.FieldDescriptor) PathElement {
	name := string(fd.Name())
	if fd.IsExtension() {
		name = "[" + string(fd.FullName()) + "]"
	}
	el := PathElement{Name: name, Number: fd.Number(), Kind: fd.Kind()}
	if fd.IsMap() {
		el.KeyKind, el.ValueKind = fd.MapKey().Kind(), fd.MapValue().Kind()
	}
	return el
}

// AtIndex returns e narrowed to list item i.
func (e PathElement) AtIndex(i int) PathElement {
	e.sub, e.key = indexSubscript, protoreflect.ValueOfInt64(int64(i)).MapKey()
	return e
}

// AtKey returns e narrowed to the map entry with key k.
func (e PathElement) AtKey(k protoreflect.MapKey) PathElement {
	e.sub, e.key = keySubscript, k
	return e
}

// Index returns the list item e selects, if it selects one.
func (e PathElement) Index() (int, bool) {
	if e.sub != indexSubscript {
		return 0, false
	}
	return int(e.key.Int()), true
}

// Key returns the key of the map entry e selects, if it selects one.
func (e PathElement) Key() (protoreflect.MapKey, bool) {
	if e.sub != keySubscript {
		return protoreflect.MapKey{}, false
	}
	return e.key, true
}

// Equal reports whether p and q locate the same value: the same field names
// and subscripts. Field numbers and kinds, which follow from the names, are
// not compared, so paths built from names alone, such as
// Path{{Name: "user"}, {Name: "email"}}, match those of violations. Map keys
// match by value, whatever the width of their integer type.
func (p Path) Equal(q Path) bool {
	return len(p) == len(q) && p.HasPrefix(q)
}

// HasPrefix reports whether p starts with prefix, comparing elements as
// Equal does. Every path has the empty prefix.
func (p Path) HasPrefix(prefix Path) bool {
	if len(prefix) > len(p) {
		return false
	}
	for i := range prefix {
		if !p[i].sameLocation(&prefix[i]) {
			return false
		}
	}
	return true
}

func (e *PathElement) sameLocation(o *PathElement) bool {
	if e.Name != o.Name || e.sub != o.sub {
		return false
	}
	switch e.sub {
	case indexSubscript:
		return e.key.Int() == o.key.Int()
	case keySubscript:
		return keyValue(e.key) == keyValue(o.key)
	}
	return true
}

// keyValue returns a map key as a comparable value: int64, uint64, bool or
// string.
func keyValue(k protoreflect.MapKey) any {
	switch v := k.Interface().(type) {
	case int32:
		return int64(v)
	case uint32:
		return uint64(v)
	default:
		return v
	}
}

// String renders p in the dotted form used in error messages, for example
// `items[2].tags["a"]`.
func (p Path) String() string {
	return string(p.appendTo(nil))
}

func (p Path) appendTo(b []byte) []byte {
	for i := range p {
		el := &p[i]
		if i > 0 {
			b = append(b, '.')
		}
		b = append(b, el.Name...)
		switch el.sub {
		case indexSubscript:
			b = append(strconv.AppendInt(append(b, '['), el.key.Int(), 10), ']')
		case keySubscript:
			b = append(appendKey(append(b, '['), el.key), ']')
		}
	}
	return b
}

func appendKey(b []byte, k protoreflect.MapKey) []byte {
	switch v := k.Interface().(type) {
	case bool:
		return strconv.AppendBool(b, v)
	case int32:
		return strconv.AppendInt(b, int64(v), 10)
	case int64:
		return strconv.AppendInt(b, v, 10)
	case uint32:
		return strconv.AppendUint(b, uint64(v), 10)
	case uint64:
		return strconv.AppendUint(b, v, 10)
	case string:
		return strconv.AppendQuote(b, v)
	}
	return b
}

// ToProto returns p as a buf.validate.FieldPath, or nil if p is empty. Each
// call builds a new message, which the caller owns.
func (p Path) ToProto() *validate.FieldPath {
	if len(p) == 0 {
		return nil
	}
	elements := make([]*validate.FieldPathElement, len(p))
	for i := range p {
		elements[i] = p[i].toProto()
	}
	return validate.FieldPath_builder{Elements: elements}.Build()
}

func (e *PathElement) toProto() *validate.FieldPathElement {
	b := validate.FieldPathElement_builder{FieldName: new(e.Name)}
	if e.Number != 0 {
		b.FieldNumber = new(int32(e.Number))
	}
	if e.Kind != 0 {
		b.FieldType = new(descriptorpb.FieldDescriptorProto_Type(e.Kind))
	}
	switch e.sub {
	case indexSubscript:
		b.Index = new(uint64(e.key.Int()))
	case keySubscript:
		if e.KeyKind != 0 {
			b.KeyType = new(descriptorpb.FieldDescriptorProto_Type(e.KeyKind))
		}
		if e.ValueKind != 0 {
			b.ValueType = new(descriptorpb.FieldDescriptorProto_Type(e.ValueKind))
		}
		switch v := e.key.Interface().(type) {
		case bool:
			b.BoolKey = new(v)
		case int32:
			b.IntKey = new(int64(v))
		case int64:
			b.IntKey = new(v)
		case uint32:
			b.UintKey = new(uint64(v))
		case uint64:
			b.UintKey = new(v)
		case string:
			b.StringKey = new(v)
		}
	}
	return b.Build()
}

// PathFromProto converts a buf.validate.FieldPath, such as one received in
// the error details of a failed request, to a Path.
func PathFromProto(fp *validate.FieldPath) Path {
	elements := fp.GetElements()
	if len(elements) == 0 {
		return nil
	}
	out := make(Path, len(elements))
	for i, el := range elements {
		e := PathElement{Name: el.GetFieldName(), Number: protoreflect.FieldNumber(el.GetFieldNumber())}
		// The type enums have no zero value, so unset ones read as doubles.
		if el.HasFieldType() {
			e.Kind = protoreflect.Kind(el.GetFieldType())
		}
		if el.HasKeyType() {
			e.KeyKind = protoreflect.Kind(el.GetKeyType())
		}
		if el.HasValueType() {
			e.ValueKind = protoreflect.Kind(el.GetValueType())
		}
		switch el.WhichSubscript() {
		case validate.FieldPathElement_Index_case:
			e = e.AtIndex(int(el.GetIndex()))
		case validate.FieldPathElement_BoolKey_case:
			e = e.AtKey(protoreflect.ValueOfBool(el.GetBoolKey()).MapKey())
		case validate.FieldPathElement_IntKey_case:
			e = e.AtKey(protoreflect.ValueOfInt64(el.GetIntKey()).MapKey())
		case validate.FieldPathElement_UintKey_case:
			e = e.AtKey(protoreflect.ValueOfUint64(el.GetUintKey()).MapKey())
		case validate.FieldPathElement_StringKey_case:
			e = e.AtKey(protoreflect.ValueOfString(el.GetStringKey()).MapKey())
		}
		out[i] = e
	}
	return out
}
