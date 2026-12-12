// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"slices"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// A plan is the compiled form of the rules of a message type: compile.go
// builds plans, eval.go runs them. A compilation keeps the plans it builds
// to itself until all of them are complete, then publishes them in the
// Validator's cache; published plans are immutable.

// messagePlan holds the compiled rules of one message type.
type messagePlan struct {
	desc   protoreflect.MessageDescriptor
	err    error
	rules  []messageCheck
	fields []*fieldPlan
	// active is false when neither the message nor anything nested in it has
	// rules, so Validate can skip it entirely.
	active bool
	// calls is set when the message's rules, or those of anything nested in
	// it, call functions of WithFunction.
	calls bool
}

func (p *messagePlan) callsFunctions() bool {
	return slices.ContainsFunc(p.rules, func(c messageCheck) bool { return callsFunctions(c.rule) }) ||
		slices.ContainsFunc(p.fields, func(f *fieldPlan) bool { return f.value.callsFunctions() })
}

// callsFunctions reports whether rule, a messageRule or valueRule, calls
// functions of WithFunction.
func callsFunctions(rule any) bool {
	switch r := rule.(type) {
	case *exprSet:
		return r.calls
	case *wrapped:
		return slices.ContainsFunc(r.rules, func(r valueRule) bool { return callsFunctions(r) })
	case *wellFormedTime:
		return slices.ContainsFunc(r.rules, func(r valueRule) bool { return callsFunctions(r) })
	}
	return false
}

// messageCheck is a message level rule and the descriptor filters see for
// it: the message, or the oneof of a oneof rule.
type messageCheck struct {
	desc protoreflect.Descriptor
	rule messageRule
}

type messageRule interface {
	checkMessage(st *state, msg protoreflect.Message)
}

// fieldPlan holds the compiled rules of one field.
type fieldPlan struct {
	fd        protoreflect.FieldDescriptor
	elem      PathElement
	required  *site
	skipUnset bool
	err       error
	value     valuePlan
}

func (f *fieldPlan) isActive() bool {
	return f.err != nil || f.required != nil || f.value.isActive()
}

type valueRule interface {
	check(st *state, val protoreflect.Value)
}

// valuePlan holds the rules for a value: a field, a list item or a map key
// or value.
type valuePlan struct {
	fd protoreflect.FieldDescriptor
	// elem is the path element of the field, which list items and map
	// entries narrow.
	elem  PathElement
	rules []valueRule
	// message validates a singular embedded message.
	message *messagePlan
	// items validates each element of a list.
	items *valuePlan
	// keys and values validate each entry of a map, in key order.
	keys, values *valuePlan
	compareKeys  func(a, b mapEntry) int
	// sortFirst sorts the entries of a map before checking them, rather
	// than only once something fails; see validateEntries.
	sortFirst bool
	// ignoreZero skips list items and map entries equal to zero.
	ignoreZero bool
	zero       protoreflect.Value
}

func (p *valuePlan) isActive() bool {
	return len(p.rules) > 0 ||
		(p.message != nil && p.message.active) ||
		(p.items != nil && p.items.isActive()) ||
		(p.keys != nil && p.keys.isActive()) ||
		(p.values != nil && p.values.isActive())
}

func (p *valuePlan) callsFunctions() bool {
	return slices.ContainsFunc(p.rules, func(r valueRule) bool { return callsFunctions(r) }) ||
		(p.message != nil && p.message.calls) ||
		(p.items != nil && p.items.callsFunctions()) ||
		(p.keys != nil && p.keys.callsFunctions()) ||
		(p.values != nil && p.values.callsFunctions())
}

func (p *valuePlan) prune() {
	if p.message != nil && !p.message.active {
		p.message = nil
	}
	if p.items != nil {
		if p.items.prune(); !p.items.isActive() {
			p.items = nil
		}
	}
	if p.keys != nil {
		p.keys.prune()
		p.values.prune()
		if !p.keys.isActive() && !p.values.isActive() {
			p.keys, p.values = nil, nil
		}
	}
}

// site identifies a compiled rule for the violations it reports.
type site struct {
	// id is the rule ID.
	id string
	// path is the rule path, from the field's rules.
	path Path
	// desc is the rule field, such as StringRules.min_len.
	desc protoreflect.FieldDescriptor
	// fd is the field the rule applies to.
	fd protoreflect.FieldDescriptor
	// rules is the rules message the rule belongs to.
	rules protoreflect.Message
}
