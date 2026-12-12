// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	provetpbv1 "github.com/novabyte/provet/provetpb/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

var (
	fieldRulesDesc  = (*validate.FieldRules)(nil).ProtoReflect().Descriptor()
	fieldRulesType  = fieldRulesDesc.Oneofs().ByName("type")
	requiredRule    = fieldRulesDesc.Fields().ByName("required")
	exprRulesDesc   = (*provetpbv1.FieldRules)(nil).ProtoReflect().Descriptor()
	exprField       = exprRulesDesc.Fields().ByName("expr")
	expressionField = exprRulesDesc.Fields().ByName("expression")
	fieldExprsPath  = Path{FieldElement(provetpbv1.E_Field.TypeDescriptor())}
	repeatedItems   = Path{
		FieldElement(fieldRulesDesc.Fields().ByName("repeated")),
		FieldElement((*validate.RepeatedRules)(nil).ProtoReflect().Descriptor().Fields().ByName("items")),
	}
	mapKeys = Path{
		FieldElement(fieldRulesDesc.Fields().ByName("map")),
		FieldElement((*validate.MapRules)(nil).ProtoReflect().Descriptor().Fields().ByName("keys")),
	}
	mapValues = Path{
		FieldElement(fieldRulesDesc.Fields().ByName("map")),
		FieldElement((*validate.MapRules)(nil).ProtoReflect().Descriptor().Fields().ByName("values")),
	}
)

// scalarRules names the FieldRules type each scalar kind takes.
var scalarRules = map[protoreflect.Kind]protoreflect.Name{
	protoreflect.FloatKind:    "float",
	protoreflect.DoubleKind:   "double",
	protoreflect.Int32Kind:    "int32",
	protoreflect.Int64Kind:    "int64",
	protoreflect.Uint32Kind:   "uint32",
	protoreflect.Uint64Kind:   "uint64",
	protoreflect.Sint32Kind:   "sint32",
	protoreflect.Sint64Kind:   "sint64",
	protoreflect.Fixed32Kind:  "fixed32",
	protoreflect.Fixed64Kind:  "fixed64",
	protoreflect.Sfixed32Kind: "sfixed32",
	protoreflect.Sfixed64Kind: "sfixed64",
	protoreflect.BoolKind:     "bool",
	protoreflect.StringKind:   "string",
	protoreflect.BytesKind:    "bytes",
	protoreflect.EnumKind:     "enum",
}

// wellKnownType describes a well-known type provet treats specially.
type wellKnownType struct {
	// rules names the FieldRules type its rules use, if any.
	rules protoreflect.Name
	// wrapper is set for types such as Int32Value, whose rules and
	// expressions apply to their value field.
	wrapper bool
	// converted is set for types expressions see as plain Go values rather
	// than as maps; see the package documentation.
	converted bool
}

var wellKnown = map[protoreflect.FullName]wellKnownType{
	"google.protobuf.Any":         {rules: "any"},
	"google.protobuf.FieldMask":   {rules: "field_mask"},
	"google.protobuf.Duration":    {rules: "duration", converted: true},
	"google.protobuf.Timestamp":   {rules: "timestamp", converted: true},
	"google.protobuf.Struct":      {converted: true},
	"google.protobuf.Value":       {converted: true},
	"google.protobuf.ListValue":   {converted: true},
	"google.protobuf.DoubleValue": {rules: "double", wrapper: true, converted: true},
	"google.protobuf.FloatValue":  {rules: "float", wrapper: true, converted: true},
	"google.protobuf.Int64Value":  {rules: "int64", wrapper: true, converted: true},
	"google.protobuf.UInt64Value": {rules: "uint64", wrapper: true, converted: true},
	"google.protobuf.Int32Value":  {rules: "int32", wrapper: true, converted: true},
	"google.protobuf.UInt32Value": {rules: "uint32", wrapper: true, converted: true},
	"google.protobuf.BoolValue":   {rules: "bool", wrapper: true, converted: true},
	"google.protobuf.StringValue": {rules: "string", wrapper: true, converted: true},
	"google.protobuf.BytesValue":  {rules: "bytes", wrapper: true, converted: true},
}

// implementedRules names the FieldRules types this version implements.
var implementedRules = func() map[protoreflect.Name]bool {
	out := map[protoreflect.Name]bool{"map": true, "repeated": true}
	for _, name := range scalarRules {
		out[name] = true
	}
	for _, wk := range wellKnown {
		if wk.rules != "" {
			out[wk.rules] = true
		}
	}
	return out
}()

// wellKnownDescs holds the generated descriptors of the well-known types in
// wellKnown, which wellKnownShape compares messages of the same names with.
var wellKnownDescs = func() map[protoreflect.FullName]protoreflect.MessageDescriptor {
	out := map[protoreflect.FullName]protoreflect.MessageDescriptor{}
	for _, file := range []protoreflect.FileDescriptor{
		anypb.File_google_protobuf_any_proto,
		durationpb.File_google_protobuf_duration_proto,
		fieldmaskpb.File_google_protobuf_field_mask_proto,
		structpb.File_google_protobuf_struct_proto,
		timestamppb.File_google_protobuf_timestamp_proto,
		wrapperspb.File_google_protobuf_wrappers_proto,
	} {
		for i := range file.Messages().Len() {
			md := file.Messages().Get(i)
			out[md.FullName()] = md
		}
	}
	return out
}()

// wellKnownShape returns an error if md is named like a well-known type but
// its fields differ, as the code that handles those types relies on them.
func wellKnownShape(md protoreflect.MessageDescriptor) error {
	want, ok := wellKnownDescs[md.FullName()]
	if !ok || md == want {
		return nil
	}
	got, fields := md.Fields(), want.Fields()
	for i := range fields.Len() {
		w := fields.Get(i)
		if f := got.ByNumber(w.Number()); f == nil || !sameField(f, w) {
			return compileErr(md, "", "doesn't have the fields of the well-known type: field %s = %d differs", w.Name(), w.Number())
		}
	}
	if got.Len() != fields.Len() {
		return compileErr(md, "", "doesn't have the fields of the well-known type: it has %d fields, not %d", got.Len(), fields.Len())
	}
	return nil
}

func sameField(f, w protoreflect.FieldDescriptor) bool {
	if f.Name() != w.Name() || f.Kind() != w.Kind() || f.Cardinality() != w.Cardinality() || f.IsMap() != w.IsMap() ||
		oneofName(f) != oneofName(w) {
		return false
	}
	switch {
	case f.IsMap():
		return sameField(f.MapKey(), w.MapKey()) && sameField(f.MapValue(), w.MapValue())
	case f.Message() != nil:
		return f.Message().FullName() == w.Message().FullName()
	case f.Enum() != nil:
		return f.Enum().FullName() == w.Enum().FullName()
	}
	return true
}

func oneofName(fd protoreflect.FieldDescriptor) protoreflect.Name {
	if od := fd.ContainingOneof(); od != nil && !od.IsSynthetic() {
		return od.Name()
	}
	return ""
}

// shapeErr returns the error of wellKnownShape for a message type root
// reaches through its fields, if any. Rules compiled for root, standard or
// custom, may read any of them. It records the message types it checks in
// v.shapes, so each is only visited once.
func (v *Validator) shapeErr(root protoreflect.MessageDescriptor) error {
	if err, ok := v.shapes[root]; ok {
		return err
	}
	seen := map[protoreflect.MessageDescriptor]bool{root: true}
	stack := []protoreflect.MessageDescriptor{root}
	for len(stack) > 0 {
		md := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		err := wellKnownShape(md)
		if err != nil {
			v.shapes[md], v.shapes[root] = err, err
			return err
		}
		fields := md.Fields()
		for i := range fields.Len() {
			next := fields.Get(i).Message()
			if next == nil || seen[next] {
				continue
			}
			if err, ok := v.shapes[next]; ok {
				if err != nil {
					v.shapes[root] = err
					return err
				}
				continue
			}
			seen[next] = true
			stack = append(stack, next)
		}
	}
	for md := range seen {
		v.shapes[md] = nil
	}
	return nil
}

// structuredMessage returns the message type of fd's values (of one item
// when item is set) if expressions see them as maps of their fields, and
// nil otherwise.
func structuredMessage(fd protoreflect.FieldDescriptor, item bool) protoreflect.MessageDescriptor {
	md := fd.Message()
	if md == nil || fd.IsMap() || fd.IsList() && !item || wellKnown[md.FullName()].converted {
		return nil
	}
	return md
}

func (v *Validator) load(desc protoreflect.MessageDescriptor) *messagePlan {
	if plan, ok := v.plans.Load(desc); ok {
		return plan.(*messagePlan)
	}
	if v.cfg.precompiledOnly {
		return &messagePlan{desc: desc, active: true, err: compileErr(desc, "", "rules weren't compiled by New; see WithPrecompiledOnly")}
	}
	_ = v.compile([]protoreflect.MessageDescriptor{desc})
	plan, _ := v.plans.Load(desc)
	return plan.(*messagePlan)
}

// compile compiles descs and the message types they reference in one
// session, and publishes them. It returns their compilation errors, which
// Validate otherwise only reports when it reaches a broken rule: nil, the
// one error, or several joined.
func (v *Validator) compile(descs []protoreflect.MessageDescriptor) error {
	if len(descs) == 0 {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	s := &session{v: v, local: map[protoreflect.MessageDescriptor]*messagePlan{}}
	for _, desc := range descs {
		s.message(desc)
	}
	errs := s.finish()
	for _, plan := range s.fresh {
		v.plans.Store(plan.desc, plan)
	}
	if len(errs) == 1 {
		return errs[0]
	}
	return errors.Join(errs...)
}

// session is one compilation: the plans it creates are only published once
// all of them, including recursive references, are complete.
type session struct {
	v *Validator
	// local holds the plans of this session, published or not.
	local map[protoreflect.MessageDescriptor]*messagePlan
	// fresh lists the new plans as they are completed, nested messages
	// before the messages that refer to them, except in cycles.
	fresh []*messagePlan
}

func (s *session) message(desc protoreflect.MessageDescriptor) *messagePlan {
	if plan, ok := s.local[desc]; ok {
		return plan
	}
	if plan, ok := s.v.plans.Load(desc); ok {
		return plan.(*messagePlan)
	}
	plan := &messagePlan{desc: desc}
	s.local[desc] = plan
	s.build(plan)
	s.fresh = append(s.fresh, plan)
	return plan
}

func (s *session) build(plan *messagePlan) {
	desc := plan.desc
	if err := s.v.shapeErr(desc); err != nil {
		plan.err = err
		return
	}
	msgRules, err := s.messageRules(plan)
	if err != nil {
		plan.err = err
		return
	}
	for i := range desc.Oneofs().Len() {
		od := desc.Oneofs().Get(i)
		rules, err := ruleOption[*validate.OneofRules](od, validate.E_Oneof)
		if err != nil {
			plan.err = compileErr(od, "", "failed to read oneof rules: %w", err)
			return
		}
		if err := s.checkKnown(rules.ProtoReflect(), od, isRule("required")); err != nil {
			plan.err = err
			return
		}
		if rules.GetRequired() {
			plan.rules = append(plan.rules, messageCheck{desc: od, rule: &oneofRequired{od: od, elem: PathElement{Name: string(od.Name())}}})
		}
	}
	for i := range desc.Fields().Len() {
		plan.fields = append(plan.fields, s.field(desc.Fields().Get(i), msgRules))
	}
}

// messageRules compiles the message level rules, expressions and oneofs,
// and returns the message's buf.validate rules.
func (s *session) messageRules(plan *messagePlan) (*validate.MessageRules, error) {
	desc := plan.desc
	rules, err := ruleOption[*validate.MessageRules](desc, validate.E_Message)
	if err != nil {
		return nil, compileErr(desc, "", "failed to read message rules: %w", err)
	}
	exprs, err := ruleOption[*provetpbv1.MessageRules](desc, provetpbv1.E_Message)
	if err != nil {
		return nil, compileErr(desc, "", "failed to read provet message rules: %w", err)
	}
	if err := s.checkKnown(rules.ProtoReflect(), desc, isRule("cel", "cel_expression", "oneof")); err != nil {
		return nil, err
	}
	if err := s.checkKnown(exprs.ProtoReflect(), desc, anyRule); err != nil {
		return nil, err
	}
	if len(rules.GetCel()) > 0 || len(rules.GetCelExpression()) > 0 {
		return nil, compileErr(desc, "", "CEL rules are not supported; write them in Expr with (provet.v1.message)")
	}
	if err := checkRuleIDs(desc, map[string]bool{}, exprs.GetExpr(), exprs.GetExpression()); err != nil {
		return nil, err
	}
	var list []exprRule
	for _, e := range exprs.GetExpression() {
		list = append(list, exprRule{rule: shorthandRule(e)})
	}
	for _, r := range exprs.GetExpr() {
		list = append(list, exprRule{rule: r})
	}
	if len(list) > 0 {
		set, err := s.v.exprs.messageSet(list, desc)
		if err != nil {
			return nil, err
		}
		plan.rules = append(plan.rules, messageCheck{desc: desc, rule: set})
	}
	for _, oneof := range rules.GetOneof() {
		if len(oneof.GetFields()) == 0 {
			return nil, compileErr(desc, "", "at least one field must be specified in oneof rule")
		}
		names := strings.Join(oneof.GetFields(), ", ")
		rule := &messageOneof{tooMany: "only one of " + names + " can be set"}
		if oneof.GetRequired() {
			rule.missing = "one of " + names + " must be set"
		}
		for _, name := range oneof.GetFields() {
			fd := desc.Fields().ByName(protoreflect.Name(name))
			if fd == nil {
				return nil, compileErr(desc, "", "field %s not found", name)
			}
			if slices.Contains(rule.fields, fd) {
				return nil, compileErr(desc, "", "duplicate %s in oneof rule", name)
			}
			rule.fields = append(rule.fields, fd)
		}
		plan.rules = append(plan.rules, messageCheck{desc: desc, rule: rule})
	}
	return rules, nil
}

// shorthandRule turns a shorthand expression into a rule named after it.
func shorthandRule(expression string) *provetpbv1.Rule {
	return &provetpbv1.Rule{Id: expression, Expression: expression}
}

// checkRuleIDs checks that custom rules have an expression and an ID not in
// seen, and adds their IDs to seen. Shorthand expressions are their own ID.
func checkRuleIDs(desc protoreflect.Descriptor, seen map[string]bool, rules []*provetpbv1.Rule, expressions []string) error {
	for _, r := range rules {
		id := r.GetId()
		switch {
		case id == "":
			return compileErr(desc, "", "rule with expression %q has no id", r.GetExpression())
		case r.GetExpression() == "":
			return compileErr(desc, id, "rule has no expression")
		case seen[id]:
			return compileErr(desc, id, "duplicate rule id")
		}
		seen[id] = true
	}
	for _, e := range expressions {
		switch {
		case e == "":
			return compileErr(desc, "", "empty expression")
		case seen[e]:
			return compileErr(desc, e, "duplicate rule id")
		}
		seen[e] = true
	}
	return nil
}

// checkFieldRuleIDs checks the rule IDs of a field, its items, keys and
// values together.
func checkFieldRuleIDs(fd protoreflect.FieldDescriptor, exprs *provetpbv1.FieldRules) error {
	seen := map[string]bool{}
	for _, r := range []*provetpbv1.FieldRules{exprs, exprs.GetItems(), exprs.GetKeys(), exprs.GetValues()} {
		if err := checkRuleIDs(fd, seen, r.GetExpr(), r.GetExpression()); err != nil {
			return err
		}
	}
	return nil
}

// isRule returns a test for the rules named, for checkKnown.
func isRule(names ...protoreflect.Name) func(protoreflect.FieldDescriptor) bool {
	return func(fd protoreflect.FieldDescriptor) bool {
		return !fd.IsExtension() && slices.Contains(names, fd.Name())
	}
}

func anyRule(fd protoreflect.FieldDescriptor) bool { return !fd.IsExtension() }

func isFieldRule(fd protoreflect.FieldDescriptor) bool {
	return !fd.IsExtension() && (fd.ContainingOneof() == fieldRulesType || isRule("required", "ignore", "cel", "cel_expression")(fd))
}

// checkKnown fails on rules this implementation doesn't know, so none is
// skipped silently: fields that known rejects and unknown fields, unless
// WithAllowUnknownRules is set.
func (s *session) checkKnown(rules protoreflect.Message, desc protoreflect.Descriptor, known func(protoreflect.FieldDescriptor) bool) error {
	if s.v.cfg.allowUnknown {
		return nil
	}
	var unsupported protoreflect.FieldDescriptor
	for fd := range rules.Range {
		if !known(fd) && (unsupported == nil || fd.Number() < unsupported.Number()) {
			unsupported = fd
		}
	}
	if unsupported != nil {
		return compileErr(desc, "", "unsupported rule %s", unsupported.FullName())
	}
	if len(rules.GetUnknown()) > 0 {
		return compileErr(desc, "", "unknown rules in %s; see WithAllowUnknownRules", rules.Descriptor().FullName())
	}
	return nil
}

func (s *session) field(fd protoreflect.FieldDescriptor, msgRules *validate.MessageRules) *fieldPlan {
	plan := &fieldPlan{fd: fd, elem: FieldElement(fd)}
	rules, err := ruleOption[*validate.FieldRules](fd, validate.E_Field)
	if err != nil {
		plan.err = compileErr(fd, "", "failed to read field rules: %w", err)
		return plan
	}
	exprs, err := ruleOption[*provetpbv1.FieldRules](fd, provetpbv1.E_Field)
	if err != nil {
		plan.err = compileErr(fd, "", "failed to read provet field rules: %w", err)
		return plan
	}
	if hasCEL(rules) {
		plan.err = compileErr(fd, "", "CEL rules are not supported; write them in Expr with (provet.v1.field)")
		return plan
	}
	if err := checkFieldRuleIDs(fd, exprs); err != nil {
		plan.err = err
		return plan
	}
	ignore := rules.GetIgnore()
	if (rules != nil || exprs != nil) && !rules.HasIgnore() && inMessageOneof(msgRules, fd) {
		ignore = validate.Ignore_IGNORE_IF_ZERO_VALUE
	}
	if ignore == validate.Ignore_IGNORE_ALWAYS {
		return plan
	}
	if rules.GetRequired() {
		plan.required = &site{id: "required", path: Path{FieldElement(requiredRule)}, desc: requiredRule, fd: fd, rules: rules.ProtoReflect()}
	}
	plan.skipUnset = fd.HasPresence() || ignore == validate.Ignore_IGNORE_IF_ZERO_VALUE
	plan.value, plan.err = s.value(valueSpec{fd: fd, rules: rules, exprs: exprs, exprPath: fieldExprsPath})
	return plan
}

// hasCEL reports whether rules, or the rules of list items or map entries in
// them, contain CEL expressions.
func hasCEL(rules *validate.FieldRules) bool {
	if rules == nil {
		return false
	}
	return len(rules.GetCel()) > 0 || len(rules.GetCelExpression()) > 0 ||
		hasCEL(rules.GetRepeated().GetItems()) || hasCEL(rules.GetMap().GetKeys()) || hasCEL(rules.GetMap().GetValues())
}

func inMessageOneof(rules *validate.MessageRules, fd protoreflect.FieldDescriptor) bool {
	for _, oneof := range rules.GetOneof() {
		if slices.Contains(oneof.GetFields(), string(fd.Name())) {
			return true
		}
	}
	return false
}

// valueSpec is a value to compile rules for: a field, or a list item or map
// key or value.
type valueSpec struct {
	fd protoreflect.FieldDescriptor
	// item is set for list items and map keys and values.
	item  bool
	rules *validate.FieldRules
	exprs *provetpbv1.FieldRules
	// rulePath and exprPath are the rule paths of rules' type rules, up to
	// the type, and of exprs.
	rulePath, exprPath Path
}

func (s *session) value(spec valueSpec) (valuePlan, error) {
	fd, rules, exprs := spec.fd, spec.rules, spec.exprs
	plan := valuePlan{fd: fd, elem: FieldElement(fd)}
	if err := s.checkKnown(rules.ProtoReflect(), fd, isFieldRule); err != nil {
		return plan, err
	}
	if err := s.checkKnown(exprs.ProtoReflect(), fd, anyRule); err != nil {
		return plan, err
	}
	if rules.GetIgnore() == validate.Ignore_IGNORE_ALWAYS {
		return plan, nil
	}
	if spec.item && rules.GetIgnore() == validate.Ignore_IGNORE_IF_ZERO_VALUE {
		plan.ignoreZero = true
		plan.zero = zeroValue(fd)
	}
	isList, isMap := fd.IsList() && !spec.item, fd.IsMap()
	if exprs.GetItems() != nil && !isList {
		return plan, compileErr(fd, "", "(provet.v1.field).items applies to the items of repeated fields, not to %s", describeValue(spec))
	}
	if (exprs.GetKeys() != nil || exprs.GetValues() != nil) && !isMap {
		return plan, compileErr(fd, "", "(provet.v1.field).keys and values apply to the entries of map fields, not to %s", describeValue(spec))
	}

	var strict *wellFormedTime
	if s.v.cfg.strictTime && !isList && !isMap && fd.Message() != nil {
		switch fd.Message().FullName() {
		case "google.protobuf.Timestamp":
			strict = newWellFormedTime(fd, false)
		case "google.protobuf.Duration":
			strict = newWellFormedTime(fd, true)
		}
	}

	var list []exprRule
	for i, e := range exprs.GetExpression() {
		list = append(list, exprRule{rule: shorthandRule(e), site: indexedSite(spec.exprPath, expressionField, i, fd)})
	}
	for i, r := range exprs.GetExpr() {
		list = append(list, exprRule{rule: r, site: indexedSite(spec.exprPath, exprField, i, fd)})
	}
	if len(list) > 0 {
		set, err := s.v.exprs.fieldSet(list, fd, spec.item, nil)
		if err != nil {
			return plan, err
		}
		plan.rules = append(plan.rules, set)
	}

	if fd.Message() != nil && !isMap && !isList {
		child := s.message(fd.Message())
		if child.err != nil {
			return plan, child.err
		}
		plan.message = child
	}

	if typ := rules.ProtoReflect().WhichOneof(fieldRulesType); typ != nil {
		std, err := s.standard(spec, typ, rules.ProtoReflect().Get(typ).Message())
		if err != nil {
			return plan, err
		}
		plan.rules = append(plan.rules, std...)
	}
	if strict != nil {
		strict.rules, plan.rules = plan.rules, []valueRule{strict}
	}

	switch {
	case isMap:
		keys, err := s.value(valueSpec{fd: fd.MapKey(), item: true, rules: rules.GetMap().GetKeys(), exprs: exprs.GetKeys(),
			rulePath: mapKeys, exprPath: nestedExprPath(spec.exprPath, "keys")})
		if err != nil {
			return plan, err
		}
		values, err := s.value(valueSpec{fd: fd.MapValue(), item: true, rules: rules.GetMap().GetValues(), exprs: exprs.GetValues(),
			rulePath: mapValues, exprPath: nestedExprPath(spec.exprPath, "values")})
		if err != nil {
			return plan, err
		}
		plan.keys, plan.values, plan.compareKeys = &keys, &values, keyComparer(fd.MapKey().Kind())
	case isList:
		items, err := s.value(valueSpec{fd: fd, item: true, rules: rules.GetRepeated().GetItems(), exprs: exprs.GetItems(),
			rulePath: repeatedItems, exprPath: nestedExprPath(spec.exprPath, "items")})
		if err != nil {
			return plan, err
		}
		plan.items = &items
	}
	return plan, nil
}

// describeValue names the value of spec for error messages, which also
// name its field.
func describeValue(spec valueSpec) string {
	switch {
	case !spec.item:
		return "this field"
	case spec.fd.IsList():
		return "its items"
	}
	return "map keys and values"
}

// nestedExprPath extends a provet.v1.FieldRules rule path into its items,
// keys or values.
func nestedExprPath(prefix Path, name protoreflect.Name) Path {
	return append(slices.Clip(prefix), FieldElement(exprRulesDesc.Fields().ByName(name)))
}

func indexedSite(prefix Path, rule protoreflect.FieldDescriptor, index int, fd protoreflect.FieldDescriptor) *site {
	return &site{path: append(slices.Clip(prefix), FieldElement(rule).AtIndex(index)), desc: rule, fd: fd}
}

func zeroValue(fd protoreflect.FieldDescriptor) protoreflect.Value {
	if fd.IsList() {
		return dynamicpb.NewMessage(fd.ContainingMessage()).Get(fd).List().NewElement()
	}
	if fd.Message() != nil {
		return protoreflect.Value{}
	}
	return fd.Default()
}

// keyComparer orders map entries by keys of the given kind.
func keyComparer(kind protoreflect.Kind) func(a, b mapEntry) int {
	switch kind {
	case protoreflect.BoolKind:
		return func(a, b mapEntry) int {
			x, y := a.key.Bool(), b.key.Bool()
			switch {
			case x == y:
				return 0
			case y:
				return -1
			}
			return 1
		}
	case protoreflect.StringKind:
		return func(a, b mapEntry) int { return strings.Compare(a.key.String(), b.key.String()) }
	case protoreflect.Uint32Kind, protoreflect.Uint64Kind, protoreflect.Fixed32Kind, protoreflect.Fixed64Kind:
		return func(a, b mapEntry) int { return cmp.Compare(a.key.Uint(), b.key.Uint()) }
	}
	return func(a, b mapEntry) int { return cmp.Compare(a.key.Int(), b.key.Int()) }
}

// standard compiles the type specific rules (string, int32, repeated, ...)
// in typeRules, the rules of type typ, and any predefined rule extensions
// set on them. With WithAllowUnknownRules, the rules of a type this version
// doesn't implement are skipped, but not the predefined rules set on them.
func (s *session) standard(spec valueSpec, typ protoreflect.FieldDescriptor, typeRules protoreflect.Message) ([]valueRule, error) {
	fd := spec.fd
	skip := s.v.cfg.allowUnknown && !implementedRules[typ.Name()]
	if !skip {
		if err := checkRuleType(spec, typ); err != nil {
			return nil, err
		}
	}

	valueFd := fd
	if fd.Message() != nil && wellKnown[fd.Message().FullName()].wrapper && !fd.IsMap() && (!fd.IsList() || spec.item) {
		valueFd = fd.Message().Fields().ByName("value")
	}
	msg, err := reparseRules(typeRules, s.v.cfg.resolver)
	if err != nil {
		return nil, compileErr(fd, "", "failed to parse %s rules: %w", typ.Name(), err)
	}
	if len(msg.GetUnknown()) > 0 && !s.v.cfg.allowUnknown {
		return nil, compileErr(fd, "", "unknown rules in %s; see WithAllowUnknownRules", msg.Descriptor().FullName())
	}
	c := &ruleCtx{
		fd:           valueFd,
		field:        fd,
		item:         spec.item && valueFd == fd,
		prefix:       append(slices.Clip(spec.rulePath), FieldElement(typ)),
		typeName:     string(typ.Name()),
		msg:          msg,
		allowUnknown: s.v.cfg.allowUnknown,
	}
	var out []valueRule
	if !skip {
		if out, err = c.compile(); err != nil {
			return nil, err
		}
	}
	predefined, err := s.predefined(c)
	if err != nil {
		return nil, err
	}
	out = append(out, predefined...)
	if valueFd != fd && len(out) > 0 {
		return []valueRule{&wrapped{inner: valueFd, rules: out}}, nil
	}
	return out, nil
}

// checkRuleType fails if rules of type typ don't apply to the values of
// spec.
func checkRuleType(spec valueSpec, typ protoreflect.FieldDescriptor) error {
	fd := spec.fd
	var expected protoreflect.Name
	switch {
	case fd.IsMap():
		expected = "map"
	case fd.IsList() && !spec.item:
		expected = "repeated"
	case fd.Message() != nil:
		if expected = wellKnown[fd.Message().FullName()].rules; expected == "" {
			return compileErr(fd, "", "mismatched message rules, %q is not a valid rule for this field", typ.FullName())
		}
	default:
		expected = scalarRules[fd.Kind()]
	}
	if typ.Name() != expected {
		return compileErr(fd, "", "expected rule %q, got %q", fieldRulesDesc.Fields().ByName(expected).FullName(), typ.FullName())
	}
	return nil
}

// predefined compiles the expressions of rule extensions set in c.msg.
func (s *session) predefined(c *ruleCtx) ([]valueRule, error) {
	var exts []protoreflect.FieldDescriptor
	for fd := range c.msg.Range {
		if fd.IsExtension() {
			exts = append(exts, fd)
		}
	}
	slices.SortFunc(exts, func(a, b protoreflect.FieldDescriptor) int { return cmp.Compare(a.Number(), b.Number()) })
	var out []valueRule
	for _, ext := range exts {
		cel, err := ruleOption[*validate.PredefinedRules](ext, validate.E_Predefined)
		if err != nil {
			return nil, compileErr(ext, "", "failed to read predefined rule options: %w", err)
		}
		if err = s.checkKnown(cel.ProtoReflect(), ext, isRule("cel")); err != nil {
			return nil, err
		}
		if len(cel.GetCel()) > 0 {
			return nil, compileErr(ext, "", "CEL rules are not supported; write them in Expr with (provet.v1.predefined)")
		}
		rules, err := ruleOption[*provetpbv1.PredefinedRules](ext, provetpbv1.E_Predefined)
		if err != nil {
			return nil, compileErr(ext, "", "failed to read provet predefined rule options: %w", err)
		}
		if err = s.checkKnown(rules.ProtoReflect(), ext, anyRule); err != nil {
			return nil, err
		}
		if len(rules.GetExpr()) == 0 {
			continue
		}
		if err = checkRuleIDs(ext, map[string]bool{}, rules.GetExpr(), nil); err != nil {
			return nil, err
		}
		if md := ext.Message(); md != nil {
			if err = s.v.shapeErr(md); err != nil {
				return nil, err
			}
		}
		at := &site{path: append(slices.Clip(c.prefix), FieldElement(ext)), desc: ext, fd: c.field, rules: c.msg}
		list := make([]exprRule, len(rules.GetExpr()))
		for i, r := range rules.GetExpr() {
			list[i] = exprRule{rule: r, site: at}
		}
		value := c.msg.Get(ext)
		bound := &boundRule{
			value:     value,
			rules:     s.v.exprs.convs.wholeMessage(c.msg.Descriptor()).convert(c.msg),
			rule:      s.v.exprs.convs.field(ext)(value),
			rulesDesc: c.msg.Descriptor(),
			ruleDesc:  ext,
		}
		set, err := s.v.exprs.fieldSet(list, c.fd, c.item, bound)
		if err != nil {
			return nil, err
		}
		out = append(out, set)
	}
	return out, nil
}

// finish decides which new plans have anything to check, then drops the
// fields and nested plans that don't, so validation never visits them, and
// marks the plans and maps whose rules call functions of WithFunction. It
// returns the distinct compilation errors of the new plans. Nested plans
// come first in s.fresh, so without cycles one pass settles them all.
func (s *session) finish() []error {
	for changed := true; changed; {
		changed = false
		for _, plan := range s.fresh {
			if plan.active {
				continue
			}
			if plan.err != nil || len(plan.rules) > 0 || slices.ContainsFunc(plan.fields, (*fieldPlan).isActive) {
				plan.active, changed = true, true
			}
		}
	}
	var errs []error
	add := func(err error) {
		if err != nil && !slices.Contains(errs, err) {
			errs = append(errs, err)
		}
	}
	for _, plan := range s.fresh {
		add(plan.err)
		plan.fields = slices.DeleteFunc(plan.fields, func(f *fieldPlan) bool { return !f.isActive() })
		for _, f := range plan.fields {
			add(f.err)
			f.value.prune()
		}
	}
	for changed := true; changed; {
		changed = false
		for _, plan := range s.fresh {
			if !plan.calls && plan.callsFunctions() {
				plan.calls, changed = true, true
			}
		}
	}
	for _, plan := range s.fresh {
		for _, f := range plan.fields {
			if p := &f.value; p.keys != nil {
				p.sortFirst = p.keys.callsFunctions() || p.values.callsFunctions()
			}
		}
	}
	return errs
}
