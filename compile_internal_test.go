// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"errors"
	"strings"
	"testing"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// futureFile declares FieldRules and UuidRules, standing in for types of a
// newer buf.validate schema that this version doesn't implement.
func futureFile(t *testing.T) protoreflect.FileDescriptor {
	t.Helper()
	fdp := &descriptorpb.FileDescriptorProto{}
	err := prototext.Unmarshal([]byte(`name: "future/v1/future.proto" package: "future.v1" syntax: "proto2"
dependency: "buf/validate/validate.proto"
message_type {
  name: "FieldRules"
  field { name: "uuid" number: 1 label: LABEL_OPTIONAL type: TYPE_MESSAGE type_name: ".future.v1.UuidRules" }
}
message_type {
  name: "UuidRules"
  field { name: "strict" number: 1 label: LABEL_OPTIONAL type: TYPE_BOOL }
  extension_range { start: 1000 end: 2000 }
}
message_type {
  name: "M"
  field { name: "s" number: 1 label: LABEL_OPTIONAL type: TYPE_STRING }
  field { name: "child" number: 2 label: LABEL_OPTIONAL type: TYPE_MESSAGE type_name: ".future.v1.M" }
}
message_type {
  name: "CelField"
  field { name: "n" number: 1 label: LABEL_OPTIONAL type: TYPE_STRING
    options { [buf.validate.field] { cel { id: "x" expression: "true" } } } }
}
message_type {
  name: "CelItems"
  field { name: "n" number: 1 label: LABEL_REPEATED type: TYPE_STRING
    options { [buf.validate.field] { repeated { items { cel { id: "x" expression: "true" } } } } } }
}
message_type {
  name: "CelMessage"
  options { [buf.validate.message] { cel { id: "x" expression: "true" } } }
  field { name: "n" number: 1 label: LABEL_OPTIONAL type: TYPE_STRING }
}
extension { name: "cel_rule" number: 1000 label: LABEL_OPTIONAL type: TYPE_BOOL extendee: ".future.v1.UuidRules"
  options { [buf.validate.predefined] { cel { id: "uuid.cel" expression: "true" } } } }
extension { name: "expr_rule" number: 1001 label: LABEL_OPTIONAL type: TYPE_BOOL extendee: ".future.v1.UuidRules"
  options { [provet.v1.predefined] { expr { id: "uuid.expr" expression: "!rule || this != ''" } } } }
extension { name: "cel_string" number: 51000 label: LABEL_OPTIONAL type: TYPE_BOOL extendee: ".buf.validate.StringRules"
  options { [buf.validate.predefined] { cel { id: "string.cel" expression: "true" } } } }
`), fdp)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

func testSession(allowUnknown bool) *session {
	cfg := defaultValidatorConfig()
	cfg.allowUnknown = allowUnknown
	return &session{v: newValidator(cfg), local: map[protoreflect.MessageDescriptor]*messagePlan{}}
}

func wantErr(t *testing.T, name string, err error, want string) {
	t.Helper()
	if _, ok := errors.AsType[*CompilationError](err); !ok || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: got %T %v, want a compilation error containing %q", name, err, err, want)
	}
}

// TestAllowUnknownRulesKnownFields checks that WithAllowUnknownRules skips
// set fields of rule messages that checkKnown's test rejects, as well as
// unknown fields.
func TestAllowUnknownRulesKnownFields(t *testing.T) {
	desc := futureFile(t).Messages().ByName("M")
	unknown := (&validate.OneofRules{}).ProtoReflect()
	unknown.SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
	for _, tt := range []struct {
		name  string
		rules protoreflect.Message
		want  string
	}{
		{"unsupported", (&validate.FieldRules{Required: new(true)}).ProtoReflect(), "unsupported rule buf.validate.FieldRules.required"},
		{"unknown", unknown, "unknown rules in buf.validate.OneofRules; see WithAllowUnknownRules"},
	} {
		wantErr(t, tt.name, testSession(false).checkKnown(tt.rules, desc, isRule("ignore")), tt.want)
		if err := testSession(true).checkKnown(tt.rules, desc, isRule("ignore")); err != nil {
			t.Errorf("%s, allowed: got %v", tt.name, err)
		}
	}
}

// TestAllowUnknownRulesUnconsumed checks that WithAllowUnknownRules skips
// set rules of a type rules message that weren't compiled, and only those.
// ruleCtx.compile has no case for OneofRules, so its required rule stands
// in for a rule this version doesn't implement.
func TestAllowUnknownRulesUnconsumed(t *testing.T) {
	fd := futureFile(t).Messages().ByName("M").Fields().ByName("s")
	ctx := func(rules protoreflect.ProtoMessage, allow bool) *ruleCtx {
		return &ruleCtx{fd: fd, field: fd, typeName: "string", msg: rules.ProtoReflect(), allowUnknown: allow}
	}
	unsupported := &validate.OneofRules{Required: new(true)}
	_, err := ctx(unsupported, false).compile()
	wantErr(t, "unsupported", err, "unsupported rule buf.validate.OneofRules.required")
	if out, err := ctx(unsupported, true).compile(); err != nil || len(out) != 0 {
		t.Errorf("unsupported, allowed: got %v, %v, want no rules", out, err)
	}
	if out, err := ctx(&validate.StringRules{MinLen: new(uint64(1))}, true).compile(); err != nil || len(out) != 1 {
		t.Errorf("supported, allowed: got %v, %v, want one rule", out, err)
	}
}

// TestAllowUnknownRulesType checks that WithAllowUnknownRules skips the
// rules of a FieldRules type this version doesn't implement, but not the
// predefined rules set on them, nor rule types it implements set on fields
// of the wrong kind.
func TestAllowUnknownRulesType(t *testing.T) {
	file := futureFile(t)
	md := file.Messages().ByName("M")
	str, child := valueSpec{fd: md.Fields().ByName("s")}, valueSpec{fd: md.Fields().ByName("child")}
	uuid := file.Messages().ByName("FieldRules").Fields().ByName("uuid")
	uuidRules := func(ext protoreflect.Name) protoreflect.Message {
		msg := dynamicpb.NewMessage(file.Messages().ByName("UuidRules"))
		msg.Set(msg.Descriptor().Fields().ByName("strict"), protoreflect.ValueOfBool(true))
		if ext != "" {
			xt := dynamicpb.NewExtensionType(file.Extensions().ByName(ext))
			msg.Set(xt.TypeDescriptor(), protoreflect.ValueOfBool(true))
		}
		return msg
	}

	for _, tt := range []struct {
		name string
		spec valueSpec
		want string
	}{
		{"scalar", str, `expected rule "buf.validate.FieldRules.string", got "future.v1.FieldRules.uuid"`},
		{"message", child, `mismatched message rules, "future.v1.FieldRules.uuid" is not a valid rule for this field`},
	} {
		_, err := testSession(false).standard(tt.spec, uuid, uuidRules(""))
		wantErr(t, tt.name, err, tt.want)
		if out, err := testSession(true).standard(tt.spec, uuid, uuidRules("")); err != nil || len(out) != 0 {
			t.Errorf("%s, allowed: got %v, %v, want no rules", tt.name, out, err)
		}
	}

	if out, err := testSession(true).standard(str, uuid, uuidRules("expr_rule")); err != nil || len(out) != 1 {
		t.Errorf("predefined, allowed: got %v, %v, want one rule", out, err)
	}
	_, err := testSession(true).standard(str, uuid, uuidRules("cel_rule"))
	wantErr(t, "predefined CEL, allowed", err, "CEL rules are not supported")

	int32Rules := fieldRulesDesc.Fields().ByName("int32")
	for _, allow := range []bool{false, true} {
		_, err := testSession(allow).standard(str, int32Rules, (&validate.Int32Rules{Const: new(int32(1))}).ProtoReflect())
		wantErr(t, "wrong kind", err, `expected rule "buf.validate.FieldRules.string", got "buf.validate.FieldRules.int32"`)
	}
}

// TestAllowUnknownRulesCEL checks that CEL rules fail to compile with
// WithAllowUnknownRules too.
func TestAllowUnknownRulesCEL(t *testing.T) {
	file := futureFile(t)
	for _, name := range []protoreflect.Name{"CelField", "CelItems", "CelMessage"} {
		_, err := New(WithAllowUnknownRules(), WithMessageDescriptors(file.Messages().ByName(name)))
		wantErr(t, string(name), err, "CEL rules are not supported")
	}
	rules := &validate.StringRules{}
	rules.ProtoReflect().Set(dynamicpb.NewExtensionType(file.Extensions().ByName("cel_string")).TypeDescriptor(), protoreflect.ValueOfBool(true))
	_, err := testSession(true).standard(valueSpec{fd: file.Messages().ByName("M").Fields().ByName("s")},
		fieldRulesDesc.Fields().ByName("string"), rules.ProtoReflect())
	wantErr(t, "predefined", err, "CEL rules are not supported")
}
