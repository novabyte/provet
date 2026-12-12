// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	provetpbv1 "github.com/novabyte/provet/provetpb/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

// migrate moves the CEL rules in a descriptor set into provet.v1 options.
// files holds the set's descriptors, which tell the types of the fields
// rules read. Expressions keep their CEL syntax, save for what Expr can't
// parse (see celUintLiterals) and what depends on the descriptors (see
// celDefaults); celPatches translates the rest when provet compiles them.
func migrate(set *descriptorpb.FileDescriptorSet, files *protoregistry.Files) error {
	for _, file := range set.GetFile() {
		fd, err := files.FindFileByPath(file.GetName())
		if err != nil {
			return err
		}
		for i, msg := range file.GetMessageType() {
			migrateMessage(msg, fd.Messages().Get(i))
		}
		for i, ext := range file.GetExtension() {
			migratePredefined(ext, fd.Extensions().Get(i))
		}
	}
	return nil
}

func migrateMessage(msg *descriptorpb.DescriptorProto, md protoreflect.MessageDescriptor) {
	if opts := msg.GetOptions(); opts != nil && proto.HasExtension(opts, validate.E_Message) {
		rules := proto.GetExtension(opts, validate.E_Message).(*validate.MessageRules)
		if len(rules.GetCel()) > 0 || len(rules.GetCelExpression()) > 0 {
			this := celRoots{"this": celMessage(md)}
			proto.SetExtension(opts, provetpbv1.E_Message, &provetpbv1.MessageRules{Expr: exprRules(rules.GetCel(), this), Expression: expressions(rules.GetCelExpression())})
			rules.Cel, rules.CelExpression = nil, nil
			proto.SetExtension(opts, validate.E_Message, rules)
		}
	}
	for i, field := range msg.GetField() {
		if opts := field.GetOptions(); opts != nil && proto.HasExtension(opts, validate.E_Field) {
			rules := proto.GetExtension(opts, validate.E_Field).(*validate.FieldRules)
			fd := md.Fields().Get(i)
			if exprs := fieldRules(rules, fd, celRoots{"this": celField(fd, false, false)}); exprs != nil {
				proto.SetExtension(opts, provetpbv1.E_Field, exprs)
				proto.SetExtension(opts, validate.E_Field, rules)
			}
		}
	}
	for i, ext := range msg.GetExtension() {
		migratePredefined(ext, md.Extensions().Get(i))
	}
	for i, nested := range msg.GetNestedType() {
		migrateMessage(nested, md.Messages().Get(i))
	}
}

// fieldRules moves the CEL rules out of rules, including those of list items
// and map entries. this is the value of fd the rules apply to.
func fieldRules(rules *validate.FieldRules, fd protoreflect.FieldDescriptor, this celRoots) *provetpbv1.FieldRules {
	if rules == nil {
		return nil
	}
	var items, keys, values celRoots
	switch {
	case fd.IsList():
		items = celRoots{"this": celField(fd, true, false)}
	case fd.IsMap():
		keys = celRoots{"this": celField(fd.MapKey(), false, false)}
		values = celRoots{"this": celField(fd.MapValue(), false, false)}
	}
	out := &provetpbv1.FieldRules{
		Expr:       exprRules(rules.GetCel(), this),
		Expression: expressions(rules.GetCelExpression()),
		Items:      fieldRules(rules.GetRepeated().GetItems(), fd, items),
		Keys:       fieldRules(rules.GetMap().GetKeys(), fd, keys),
		Values:     fieldRules(rules.GetMap().GetValues(), fd, values),
	}
	rules.Cel, rules.CelExpression = nil, nil
	if out.Expr == nil && out.Expression == nil && out.Items == nil && out.Keys == nil && out.Values == nil {
		return nil
	}
	return out
}

func migratePredefined(ext *descriptorpb.FieldDescriptorProto, xd protoreflect.ExtensionDescriptor) {
	opts := ext.GetOptions()
	if opts == nil || !proto.HasExtension(opts, validate.E_Predefined) {
		return
	}
	rules := proto.GetExtension(opts, validate.E_Predefined).(*validate.PredefinedRules)
	if len(rules.GetCel()) == 0 {
		return
	}
	// The type of `this` depends on the field the rule is used on.
	roots := celRoots{"rule": celField(xd, false, false), "rules": celMessage(xd.ContainingMessage())}
	proto.SetExtension(opts, provetpbv1.E_Predefined, &provetpbv1.PredefinedRules{Expr: exprRules(rules.GetCel(), roots)})
	rules.Cel = nil
	proto.SetExtension(opts, validate.E_Predefined, rules)
}

func exprRules(in []*validate.Rule, roots celRoots) []*provetpbv1.Rule {
	out := make([]*provetpbv1.Rule, len(in))
	for i, r := range in {
		src := celDefaults(celUintLiterals(r.GetExpression()), roots)
		message := r.GetMessage()
		if message == "" && src != r.GetExpression() {
			// Otherwise provet's message for false would quote the
			// translated expression, not the rule's.
			message = fmt.Sprintf("%q returned false", r.GetExpression())
		}
		out[i] = &provetpbv1.Rule{Id: r.GetId(), Message: message, Expression: src}
	}
	return out
}

// expressions converts cel_expression rules, keeping nil for none. Their
// expressions are their IDs, so celDefaults leaves them alone.
func expressions(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	for i, e := range in {
		out[i] = celUintLiterals(e)
	}
	return out
}

// unmigratePaths rewrites the rule paths of migrated rules back to the CEL
// fields the suite expects.
func unmigratePaths(violations *validate.Violations) {
	fieldRules := (*validate.FieldRules)(nil).ProtoReflect().Descriptor().Fields()
	repeated := (*validate.RepeatedRules)(nil).ProtoReflect().Descriptor().Fields()
	maps := (*validate.MapRules)(nil).ProtoReflect().Descriptor().Fields()
	element := func(fd protoreflect.FieldDescriptor) *validate.FieldPathElement {
		return &validate.FieldPathElement{
			FieldNumber: new(int32(fd.Number())),
			FieldName:   new(string(fd.Name())),
			FieldType:   descriptorpb.FieldDescriptorProto_Type(fd.Kind()).Enum(),
		}
	}
	for _, v := range violations.GetViolations() {
		elements := v.GetRule().GetElements()
		if len(elements) == 0 || elements[0].GetFieldName() != "[provet.v1.field]" {
			continue
		}
		var path []*validate.FieldPathElement
		for _, el := range elements[1:] {
			switch el.GetFieldName() {
			case "items":
				path = append(path, element(fieldRules.ByName("repeated")), element(repeated.ByName("items")))
			case "keys":
				path = append(path, element(fieldRules.ByName("map")), element(maps.ByName("keys")))
			case "values":
				path = append(path, element(fieldRules.ByName("map")), element(maps.ByName("values")))
			case "expr", "expression":
				name := protoreflect.Name("cel")
				if el.GetFieldName() == "expression" {
					name = "cel_expression"
				}
				cel := element(fieldRules.ByName(name))
				cel.Subscript = el.Subscript
				path = append(path, cel)
			}
		}
		v.Rule.Elements = path
	}
}
