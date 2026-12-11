// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	provetpbv1 "github.com/novabyte/provet/provetpb/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

// migrate moves the CEL rules in a descriptor set into provet.v1 options.
// Expressions keep their CEL syntax, save for what Expr can't parse (see
// celUintLiterals); celPatches translates the rest when provet compiles
// them.
func migrate(set *descriptorpb.FileDescriptorSet) {
	for _, file := range set.GetFile() {
		for _, msg := range file.GetMessageType() {
			migrateMessage(msg)
		}
		for _, ext := range file.GetExtension() {
			migratePredefined(ext)
		}
	}
}

func migrateMessage(msg *descriptorpb.DescriptorProto) {
	if opts := msg.GetOptions(); opts != nil && proto.HasExtension(opts, validate.E_Message) {
		rules := proto.GetExtension(opts, validate.E_Message).(*validate.MessageRules)
		if len(rules.GetCel()) > 0 || len(rules.GetCelExpression()) > 0 {
			proto.SetExtension(opts, provetpbv1.E_Message, &provetpbv1.MessageRules{Expr: exprRules(rules.GetCel()), Expression: expressions(rules.GetCelExpression())})
			rules.Cel, rules.CelExpression = nil, nil
			proto.SetExtension(opts, validate.E_Message, rules)
		}
	}
	for _, field := range msg.GetField() {
		if opts := field.GetOptions(); opts != nil && proto.HasExtension(opts, validate.E_Field) {
			rules := proto.GetExtension(opts, validate.E_Field).(*validate.FieldRules)
			if exprs := fieldRules(rules); exprs != nil {
				proto.SetExtension(opts, provetpbv1.E_Field, exprs)
				proto.SetExtension(opts, validate.E_Field, rules)
			}
		}
	}
	for _, ext := range msg.GetExtension() {
		migratePredefined(ext)
	}
	for _, nested := range msg.GetNestedType() {
		migrateMessage(nested)
	}
}

// fieldRules moves the CEL rules out of rules, including those of list items
// and map entries.
func fieldRules(rules *validate.FieldRules) *provetpbv1.FieldRules {
	if rules == nil {
		return nil
	}
	out := &provetpbv1.FieldRules{
		Expr:       exprRules(rules.GetCel()),
		Expression: expressions(rules.GetCelExpression()),
		Items:      fieldRules(rules.GetRepeated().GetItems()),
		Keys:       fieldRules(rules.GetMap().GetKeys()),
		Values:     fieldRules(rules.GetMap().GetValues()),
	}
	rules.Cel, rules.CelExpression = nil, nil
	if out.Expr == nil && out.Expression == nil && out.Items == nil && out.Keys == nil && out.Values == nil {
		return nil
	}
	return out
}

func migratePredefined(ext *descriptorpb.FieldDescriptorProto) {
	opts := ext.GetOptions()
	if opts == nil || !proto.HasExtension(opts, validate.E_Predefined) {
		return
	}
	rules := proto.GetExtension(opts, validate.E_Predefined).(*validate.PredefinedRules)
	if len(rules.GetCel()) == 0 {
		return
	}
	proto.SetExtension(opts, provetpbv1.E_Predefined, &provetpbv1.PredefinedRules{Expr: exprRules(rules.GetCel())})
	rules.Cel = nil
	proto.SetExtension(opts, validate.E_Predefined, rules)
}

func exprRules(in []*validate.Rule) []*provetpbv1.Rule {
	out := make([]*provetpbv1.Rule, len(in))
	for i, r := range in {
		out[i] = &provetpbv1.Rule{Id: r.GetId(), Message: r.GetMessage(), Expression: celUintLiterals(r.GetExpression())}
	}
	return out
}

// expressions converts cel_expression rules, keeping nil for none.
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
