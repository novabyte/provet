// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/builtin"
	"github.com/expr-lang/expr/conf"
	"github.com/expr-lang/expr/parser/utils"
	"github.com/novabyte/provet/internal/exprhook"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// ValidatorOption configures a Validator; see New.
type ValidatorOption interface {
	applyToValidator(*validatorConfig)
}

// ValidateOption configures one Validate call.
type ValidateOption interface {
	applyToValidate(*callConfig)
}

// Option configures a Validator or one Validate call. Given to New, it sets
// the default of every Validate call; given to Validate, it overrides it.
type Option interface {
	ValidatorOption
	ValidateOption
}

// validatorConfig is what New collects from its options.
type validatorConfig struct {
	call            callConfig
	messages        []protoreflect.MessageDescriptor
	precompiledOnly bool
	resolver        protoregistry.ExtensionTypeResolver
	allowUnknown    bool
	strictTime      bool
	exprOpts        []expr.Option
	// functions are those of WithFunction, which New checks.
	functions     []function
	maxIterations int
}

// callConfig is the configuration of one Validate call.
type callConfig struct {
	// maxViolations stops validation once reached; 0 means no limit.
	maxViolations int
	nowFn         func() time.Time
	filter        Filter
}

func defaultValidatorConfig() validatorConfig {
	return validatorConfig{call: callConfig{nowFn: utcNow}, resolver: protoregistry.GlobalTypes}
}

// utcNow is the default clock. It reads time.Now in UTC, so that what
// expressions read of now, such as now.Hour(), doesn't depend on the time
// zone of the host.
func utcNow() time.Time {
	return time.Now().UTC()
}

type validatorOption func(*validatorConfig)

func (f validatorOption) applyToValidator(c *validatorConfig) { f(c) }

type validateOption func(*callConfig)

func (f validateOption) applyToValidate(c *callConfig) { f(c) }

type option func(*callConfig)

func (f option) applyToValidator(c *validatorConfig) { f(&c.call) }
func (f option) applyToValidate(c *callConfig)       { f(c) }

// WithFailFast stops validation at the first violation. It is
// WithMaxViolations(1).
func WithFailFast() Option {
	return WithMaxViolations(1)
}

// WithMaxViolations stops validation once n violations are found, bounding
// the work and the size of the error for messages that break many rules,
// such as long lists of invalid items. n <= 0 removes the limit, which is the
// default. The last of WithMaxViolations and WithFailFast wins.
func WithMaxViolations(n int) Option {
	return option(func(c *callConfig) { c.maxViolations = max(n, 0) })
}

// WithNowFunc sets the clock used by timestamp rules and the `now` variable
// of expressions. It is called at most once per Validate call. It defaults
// to time.Now in UTC, which a nil fn restores.
func WithNowFunc(fn func() time.Time) Option {
	if fn == nil {
		fn = utcNow
	}
	return option(func(c *callConfig) { c.nowFn = fn })
}

// WithFilter limits a Validate call to the fields, oneofs and messages f
// selects; see Filter and FieldMaskFilter.
func WithFilter(f Filter) ValidateOption {
	return validateOption(func(c *callConfig) { c.filter = f })
}

// WithMessages compiles the rules of the given messages, and of everything
// they reference, in New, so the first Validate call doesn't pay for it and
// rule errors surface early. Nil messages are skipped.
func WithMessages(msgs ...proto.Message) ValidatorOption {
	return validatorOption(func(c *validatorConfig) {
		for _, m := range msgs {
			if m != nil {
				c.messages = append(c.messages, m.ProtoReflect().Descriptor())
			}
		}
	})
}

// WithMessageDescriptors is WithMessages for descriptors.
func WithMessageDescriptors(descs ...protoreflect.MessageDescriptor) ValidatorOption {
	return validatorOption(func(c *validatorConfig) {
		for _, d := range descs {
			if d != nil {
				c.messages = append(c.messages, d)
			}
		}
	})
}

// WithServices compiles the rules of the request messages of every method of
// the given services in New, like WithMessageDescriptors.
func WithServices(services ...protoreflect.ServiceDescriptor) ValidatorOption {
	return validatorOption(func(c *validatorConfig) {
		for _, sd := range services {
			methods := sd.Methods()
			for i := range methods.Len() {
				c.messages = append(c.messages, methods.Get(i).Input())
			}
		}
	})
}

// WithPrecompiledOnly limits the Validator to the message types compiled in
// New (see WithMessages, WithMessageDescriptors and WithServices) and those
// they reference. Validating any other type returns a CompilationError
// instead of compiling its rules on first use.
func WithPrecompiledOnly() ValidatorOption {
	return validatorOption(func(c *validatorConfig) { c.precompiledOnly = true })
}

// WithExtensionTypeResolver resolves predefined rule extensions that were
// parsed as unknown fields. It defaults to protoregistry.GlobalTypes.
func WithExtensionTypeResolver(r protoregistry.ExtensionTypeResolver) ValidatorOption {
	return validatorOption(func(c *validatorConfig) { c.resolver = r })
}

// WithAllowUnknownRules ignores rules the Validator can't resolve instead of
// failing with a CompilationError: fields of rule options unknown to the
// buf.validate and provet.v1 types it was built with, predefined rule
// extensions missing from the extension type resolver, and standard rules
// this version doesn't implement, such as those of a newer buf.validate
// schema that another module of the build requires. Of a rule type it
// doesn't implement, such as a new kind of FieldRules, only the predefined
// rules set on it apply. Rules it implements still apply, rule types set on
// a field of the wrong kind still fail, and CEL rules always fail.
func WithAllowUnknownRules() ValidatorOption {
	return validatorOption(func(c *validatorConfig) { c.allowUnknown = true })
}

// WithStrictTime rejects Timestamp and Duration values that are out of range
// or not normalized (nanos out of range, or seconds and nanos of different
// signs), reporting them with the rule IDs "timestamp.valid" and
// "duration.valid". It applies to every Timestamp and Duration field,
// including those without rules. The other rules of such a field, standard
// or custom, only check values that pass. Without it, such values are
// normalized before rules check them, as Protovalidate does: Timestamps are
// carried over into seconds, and Durations are summed and clamped to the
// range of time.Duration.
func WithStrictTime() ValidatorOption {
	return validatorOption(func(c *validatorConfig) { c.strictTime = true })
}

// WithFunction makes fn available to custom rule expressions under name.
// Each signature is a typed nil function pointer, such as
// new(func(string) bool), that calls are type checked against; fn receives
// the arguments of one of them. A function whose signatures take a
// context.Context first is called with the context of the Validate call
// there, which expressions don't pass: isAllowed(this) calls a function
// declared as new(func(context.Context, string) bool).
//
// Results of a signature whose return type can hold nil (an interface such
// as any, a pointer, map, slice, function or channel) can be nil, so rules
// must handle them as they handle unset fields: compare them, give them a
// default with ??, or declare them with let and check them first, as in
// let r = lookup(this); r == nil || len(r) < 10. See the package
// documentation. Work the function does doesn't count towards
// WithMaxRuleIterations.
//
// New fails if fn is nil, if a signature isn't a typed nil function
// pointer whose function returns a value, or a value and an error, or if
// expressions can't call name: names that aren't identifiers, Expr keywords
// such as in and matches, names starting with $, the variables of rules,
// and the names of provet's and Expr's functions, which it would hide.
func WithFunction(name string, fn func(args ...any) (any, error), signatures ...any) ValidatorOption {
	return validatorOption(func(c *validatorConfig) {
		c.functions = append(c.functions, function{name: name, fn: fn, signatures: signatures})
		c.exprOpts = append(c.exprOpts, expr.Function(name, fn, signatures...))
	})
}

// WithMaxRuleIterations caps how many iterations one evaluation of a custom
// rule may run. Each run of a closure counts one: the predicates of all,
// any, filter, map, reduce and the other builtins that take one, nested ones
// included. Inside closures, builtins and operators that walk a list or map
// also count its length: in on a list, == and != on lists and maps, sum and
// count without a predicate, max, min, mean, median, sort, uniq, unique,
// join, concat, flatten, reverse, keys, values, toPairs, fromPairs, merge,
// toJSON and string. Lists and maps written in the expression don't count,
// nor does work done without walking, as in x in 1..10 or sum(1..n), work
// outside closures, which a rule does once, or that of functions of
// WithFunction. A rule that exceeds n fails with a RuntimeError, which
// bounds rules whose work grows faster than their input, such as nested
// predicates over a long list, or all(this.ids, # in this.ids). n <= 0
// removes the limit, which is the default.
func WithMaxRuleIterations(n int) ValidatorOption {
	return validatorOption(func(c *validatorConfig) { c.maxIterations = max(n, 0) })
}

// function is a function of WithFunction.
type function struct {
	name       string
	fn         func(args ...any) (any, error)
	signatures []any
}

// keywords are the words Expr parses as operators or literals rather than
// as names.
var keywords = map[string]bool{
	"in": true, "not": true, "and": true, "or": true, "matches": true, "contains": true,
	"startsWith": true, "endsWith": true, "let": true, "if": true, "else": true,
	"nil": true, "true": true, "false": true,
}

// providedFunctions are the names of the functions provet adds to Expr.
var providedFunctions = sync.OnceValue(func() map[string]bool {
	config := conf.CreateNew()
	for _, opt := range builtinFunctions() {
		opt(config)
	}
	names := map[string]bool{}
	for name := range config.Functions {
		names[name] = true
	}
	return names
})

// check reports why expressions can't call f, if they can't.
func (f *function) check() error {
	var reason string
	switch name := f.name; {
	case f.fn == nil:
		reason = "the function is nil"
	case strings.HasPrefix(name, "$"):
		reason = "names starting with $ are reserved for provet"
	case !utils.IsValidIdentifier(name):
		reason = "the name isn't an identifier"
	case keywords[name]:
		reason = "the name is a keyword of Expr"
	case name == "this" || name == "now" || name == "rules" || name == "rule":
		reason = "the name is a variable of custom rules"
	case providedFunctions()[name]:
		reason = "the name is a function provet provides"
	case isExprBuiltin(name):
		reason = "the name is a builtin function of Expr"
	}
	for i, sig := range f.signatures {
		if reason != "" {
			break
		}
		t := reflect.TypeOf(sig)
		if t != nil && t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		switch {
		case t == nil || t.Kind() != reflect.Func:
			reason = fmt.Sprintf("signature %d is %T, not a typed nil function pointer such as new(func(string) bool)", i, sig)
		case t.NumOut() == 0 || t.NumOut() > 2 || t.NumOut() == 2 && t.Out(1) != reflect.TypeFor[error]():
			reason = fmt.Sprintf("signature %d (%s) must return one value, or a value and an error", i, t)
		}
	}
	if reason == "" {
		return nil
	}
	return fmt.Errorf("provet: WithFunction %q: %s", f.name, reason)
}

func isExprBuiltin(name string) bool {
	_, ok := builtin.Index[name]
	return ok
}

// setUp checks the functions of WithFunction and gives the options of
// custom rules to v's compiler. New calls it before it compiles anything.
func (c *validatorConfig) setUp(v *Validator) error {
	for i := range c.functions {
		if err := c.functions[i].check(); err != nil {
			return err
		}
	}
	v.exprs.maxIterations = c.maxIterations
	return nil
}

func init() {
	exprhook.WithExprOptions = func(opts ...expr.Option) any {
		return validatorOption(func(c *validatorConfig) { c.exprOpts = append(c.exprOpts, opts...) })
	}
}
