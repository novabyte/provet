// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The sentinel errors match the errors Validate returns with errors.Is, for
// callers that only need their kind: errors.Is(err, provet.ErrValidation)
// holds for every *ValidationError. Use errors.AsType for their details.
var (
	ErrValidation  = errors.New("provet: validation failed")
	ErrCompilation = errors.New("provet: rules can't be compiled")
	ErrRuntime     = errors.New("provet: rule can't be evaluated")
)

// ValidationError is returned when a message breaks one or more of its rules.
type ValidationError struct {
	// Violations lists the broken rules, up to the limit set with
	// WithMaxViolations or WithFailFast.
	Violations []Violation
}

// Error implements error.
func (e *ValidationError) Error() string {
	if e == nil || len(e.Violations) == 0 {
		return ""
	}
	if len(e.Violations) == 1 {
		return "provet: validation error: " + e.Violations[0].String()
	}
	var b strings.Builder
	b.WriteString("provet: validation errors:")
	for i := range e.Violations {
		b.WriteString("\n - ")
		b.WriteString(e.Violations[i].String())
	}
	return b.String()
}

// Is reports whether target is ErrValidation.
func (e *ValidationError) Is(target error) bool {
	return target == ErrValidation
}

// ToProto returns the violations as a buf.validate.Violations message, the
// shape used for Connect and gRPC error details. Each call builds a new
// message, which the caller owns. A nil ValidationError has no violations.
func (e *ValidationError) ToProto() *validate.Violations {
	if e == nil {
		return validate.Violations_builder{}.Build()
	}
	out := make([]*validate.Violation, len(e.Violations))
	for i := range e.Violations {
		out[i] = e.Violations[i].ToProto()
	}
	return validate.Violations_builder{Violations: out}.Build()
}

// Violation describes one broken rule. Callers may change its fields, for
// example to translate Message, and may build violations of their own to
// report alongside those of Validate in the same shape:
//
//	provet.Violation{
//		RuleID:  "user.name_taken",
//		Message: "is already taken",
//		Field:   provet.Path{{Name: "name"}},
//	}
type Violation struct {
	// RuleID identifies the broken rule, for example "string.min_len". Match
	// on it rather than on Message.
	RuleID string
	// Message describes the violation for humans.
	Message string
	// Field is the path from the validated message to the value that broke
	// the rule. For message rules, it is the path to the message, which is
	// empty for the rules of the validated message itself.
	Field Path
	// Rule is the path to the broken rule within the rules of the field,
	// such as `string.min_len` or `[provet.v1.field].expr[0]`. It is empty
	// for message rules.
	Rule Path
	// ForKey is set when the violation is about a map key rather than its
	// value.
	ForKey bool
	// FieldValue is the value that broke the rule. It is invalid when there is
	// no single value, for example for a missing required field. It refers
	// to the validated message.
	FieldValue protoreflect.Value
	// FieldDescriptor is the field that broke the rule, if any.
	FieldDescriptor protoreflect.FieldDescriptor
	// RuleDescriptor is the rule field that was broken, if any.
	RuleDescriptor protoreflect.FieldDescriptor

	// ruleValue and rules are shared with the compiled rules; RuleValue and
	// Rules hand out copies of what callers could change.
	ruleValue protoreflect.Value
	rules     protoreflect.Message
}

// RuleValue returns the value of the broken standard or predefined rule, for
// example the 3 of `string.min_len = 3`. It is invalid for custom expression
// rules. Bytes, lists and messages are copies, which the caller owns.
func (v *Violation) RuleValue() protoreflect.Value {
	fd := v.RuleDescriptor
	switch {
	case v.rules == nil || fd == nil:
		return v.ruleValue
	case fd.IsList() || fd.IsMap() || fd.Message() != nil:
		return proto.Clone(v.rules.Interface()).ProtoReflect().Get(fd)
	case fd.Kind() == protoreflect.BytesKind && v.ruleValue.IsValid():
		return protoreflect.ValueOfBytes(bytes.Clone(v.ruleValue.Bytes()))
	}
	return v.ruleValue
}

// Rules returns a copy of the rules message the broken rule belongs to, for
// example the StringRules of the field, to read related rule values such as
// both bounds of a range. It is nil for custom expression rules.
func (v *Violation) Rules() proto.Message {
	if v.rules == nil {
		return nil
	}
	return proto.Clone(v.rules.Interface())
}

// ToProto returns the violation as a buf.validate.Violation message: field
// path, rule path, rule ID and message. Each call builds a new message, which
// the caller owns.
func (v *Violation) ToProto() *validate.Violation {
	b := validate.Violation_builder{
		Field:   v.Field.ToProto(),
		Rule:    v.Rule.ToProto(),
		RuleId:  new(v.RuleID),
		Message: new(v.Message),
	}
	if v.ForKey {
		b.ForKey = new(true)
	}
	return b.Build()
}

// String renders the violation as "field.path: message".
func (v Violation) String() string {
	var b []byte
	if len(v.Field) > 0 {
		b = append(v.Field.appendTo(b), ": "...)
	}
	switch {
	case v.Message != "":
		b = append(b, v.Message...)
	case v.RuleID != "":
		b = append(append(append(b, '['), v.RuleID...), ']')
	default:
		b = append(b, "[unknown]"...)
	}
	return string(b)
}

// CompilationError is returned when the rules of a message can't be built,
// for example a rule of the wrong type for its field or an expression that
// doesn't compile.
type CompilationError struct {
	// Descriptor is the message, field, oneof or predefined rule extension
	// whose rules failed to build.
	Descriptor protoreflect.Descriptor
	// RuleID identifies the custom rule that failed, if the failure is in
	// one.
	RuleID string
	// Err describes the failure.
	Err error
}

// Error implements error.
func (e *CompilationError) Error() string {
	if e == nil {
		return "provet: compilation error"
	}
	var b strings.Builder
	switch {
	case e.Descriptor != nil:
		b.WriteString("provet: compiling ")
		b.WriteString(string(e.Descriptor.FullName()))
		if e.RuleID != "" {
			b.WriteString(" rule ")
		}
	case e.RuleID != "":
		b.WriteString("provet: compiling rule ")
	default:
		b.WriteString("provet: compilation error")
	}
	if e.RuleID != "" {
		b.WriteString(strconv.Quote(e.RuleID))
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

// Unwrap returns Err.
func (e *CompilationError) Unwrap() error {
	return e.Err
}

// Is reports whether target is ErrCompilation.
func (e *CompilationError) Is(target error) bool {
	return target == ErrCompilation
}

// compileErr returns a CompilationError about desc.
func compileErr(desc protoreflect.Descriptor, ruleID string, format string, args ...any) *CompilationError {
	return &CompilationError{Descriptor: desc, RuleID: ruleID, Err: fmt.Errorf(format, args...)}
}

// RuntimeError is returned when a rule can't be evaluated, for example an
// expression that fails or returns neither a bool nor a string.
type RuntimeError struct {
	// RuleID identifies the rule that failed.
	RuleID string
	// Field is the path from the validated message to the value the rule
	// was checking. For message rules, it is the path to the message, which
	// is empty for the rules of the validated message itself.
	Field Path
	// Err describes the failure.
	Err error
}

// Error implements error.
func (e *RuntimeError) Error() string {
	if e == nil {
		return "provet: runtime error"
	}
	var b strings.Builder
	b.WriteString("provet: rule ")
	b.WriteString(strconv.Quote(e.RuleID))
	if len(e.Field) > 0 {
		b.WriteString(" on ")
		b.WriteString(e.Field.String())
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

// Unwrap returns Err.
func (e *RuntimeError) Unwrap() error {
	return e.Err
}

// Is reports whether target is ErrRuntime.
func (e *RuntimeError) Is(target error) bool {
	return target == ErrRuntime
}
