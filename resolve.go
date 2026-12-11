// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	provetpbv1 "github.com/novabyte/provet/provetpb/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// ruleExtensions resolves the buf.validate and provet.v1 option extensions
// when options were parsed without them, as happens with descriptors built
// at runtime.
var ruleExtensions = func() *protoregistry.Types {
	types := &protoregistry.Types{}
	for _, ext := range []protoreflect.ExtensionType{
		validate.E_Field, validate.E_Message, validate.E_Oneof, validate.E_Predefined,
		provetpbv1.E_Field, provetpbv1.E_Message, provetpbv1.E_Predefined,
	} {
		if err := types.RegisterExtension(ext); err != nil {
			panic(err)
		}
	}
	return types
}()

// ruleOption reads a rule extension from the options of desc and returns it
// as the generated type. Options of dynamic descriptors may hold the extension
// as a dynamic message or as unknown fields; both are converted.
func ruleOption[T proto.Message](desc protoreflect.Descriptor, ext protoreflect.ExtensionType) (T, error) {
	var zero T
	options := desc.Options()
	if options == nil {
		return zero, nil
	}
	refl := options.ProtoReflect()
	if !refl.IsValid() {
		return zero, nil
	}
	var found proto.Message
	if refl.Has(ext.TypeDescriptor()) {
		found = refl.Get(ext.TypeDescriptor()).Message().Interface()
	} else if unknown := refl.GetUnknown(); len(unknown) > 0 {
		reparsed := refl.Type().New().Interface()
		if err := (proto.UnmarshalOptions{Resolver: ruleExtensions}).Unmarshal(unknown, reparsed); err != nil {
			return zero, err
		}
		if reparsed.ProtoReflect().Has(ext.TypeDescriptor()) {
			found = reparsed.ProtoReflect().Get(ext.TypeDescriptor()).Message().Interface()
		}
	}
	if found == nil {
		return zero, nil
	}
	if typed, ok := found.(T); ok {
		return typed, nil
	}
	typed := zero.ProtoReflect().Type().New().Interface().(T)
	b, err := proto.Marshal(found)
	if err != nil {
		return zero, err
	}
	if err := proto.Unmarshal(b, typed); err != nil {
		return zero, err
	}
	return typed, nil
}

// reparseRules resolves extension rules (predefined rules) left as unknown
// fields with the configured resolver. The input is not modified.
func reparseRules(rules protoreflect.Message, resolver protoregistry.ExtensionTypeResolver) (protoreflect.Message, error) {
	unknown := rules.GetUnknown()
	if len(unknown) == 0 || resolver == nil {
		return rules, nil
	}
	clone := proto.Clone(rules.Interface()).ProtoReflect()
	clone.SetUnknown(nil)
	if err := (proto.UnmarshalOptions{Resolver: resolver, Merge: true}).Unmarshal(unknown, clone.Interface()); err != nil {
		return nil, err
	}
	return clone, nil
}
