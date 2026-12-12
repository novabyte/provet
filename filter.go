// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"slices"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// Filter selects what a Validate call checks; see WithFilter.
type Filter interface {
	// ShouldValidate reports whether to check the rules of desc:
	//
	//   - a field, with path ending at the field; returning false also skips
	//     everything nested in it;
	//   - a message, for its message rules, with the path of the message;
	//   - a oneof, for its oneof rules, with the path of its message.
	//
	// The path is only valid during the call.
	ShouldValidate(path Path, desc protoreflect.Descriptor) bool
}

// FilterFunc adapts a function to a Filter.
type FilterFunc func(path Path, desc protoreflect.Descriptor) bool

// ShouldValidate implements Filter.
func (f FilterFunc) ShouldValidate(path Path, desc protoreflect.Descriptor) bool {
	return f(path, desc)
}

// FieldMaskFilter returns a Filter for partial updates, given the paths of a
// google.protobuf.FieldMask such as "user.address.city". It checks the
// fields the paths name, everything nested in them and the fields on the way
// to them. Message rules, (buf.validate.message).oneof included, only run
// for messages a path covers entirely, because the rest of a partially
// updated message isn't part of the request: those of the validated message
// itself don't run. The rules of a oneof, (buf.validate.oneof).required,
// run for those messages too, and also when a path names one of the
// oneof's fields.
//
// As in AIP-134, a mask with no paths, or with the path "*", updates the
// whole message: everything is checked then, as without a filter. Empty
// paths, such as the one strings.Split makes of an empty mask, are ignored,
// so a mask with only empty paths checks everything too.
func FieldMaskFilter(paths ...string) Filter {
	paths = slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return p == "" })
	if len(paths) == 0 || slices.Contains(paths, "*") {
		return everything{}
	}
	m := fieldMask{paths: make([][]string, len(paths))}
	for i, p := range paths {
		m.paths[i] = strings.Split(p, ".")
	}
	return m
}

// everything is a Filter that checks everything. Validate runs it as no
// filter at all.
type everything struct{}

func (everything) ShouldValidate(Path, protoreflect.Descriptor) bool { return true }

type fieldMask struct {
	paths [][]string
}

func (m fieldMask) ShouldValidate(path Path, desc protoreflect.Descriptor) bool {
	switch d := desc.(type) {
	case protoreflect.FieldDescriptor:
		return m.related(path)
	case protoreflect.OneofDescriptor:
		if m.covers(path) {
			return true
		}
		fields := d.Fields()
		for _, p := range m.paths {
			if len(p) > len(path) && namesMatch(p, path) && fields.ByName(protoreflect.Name(p[len(path)])) != nil {
				return true
			}
		}
		return false
	}
	return m.covers(path)
}

// covers reports whether a mask path names path or a message it is in.
func (m fieldMask) covers(path Path) bool {
	for _, p := range m.paths {
		if len(p) <= len(path) && namesMatch(p, path) {
			return true
		}
	}
	return false
}

// related reports whether path is covered or on the way to a mask path.
func (m fieldMask) related(path Path) bool {
	for _, p := range m.paths {
		if namesMatch(p, path) {
			return true
		}
	}
	return false
}

// namesMatch reports whether the field names of the shorter of p and path
// match the start of the longer one.
func namesMatch(p []string, path Path) bool {
	for i := range min(len(p), len(path)) {
		if p[i] != path[i].Name {
			return false
		}
	}
	return true
}
