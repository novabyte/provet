// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"context"
	"sync"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Validator checks messages against the rules declared in their schema. It
// compiles the rules of each message type once and caches them; reads of the
// cache take no locks, while compilations are serialized and publish their
// plans once complete. It is safe for concurrent use. Create one with New:
// the zero value isn't usable.
type Validator struct {
	cfg   validatorConfig
	exprs *exprCompiler
	// mu serializes compilations, and guards shapes.
	mu sync.Mutex
	// plans maps message descriptors to their published plans.
	plans sync.Map
	// shapes records, per message type, the error of a message type it
	// reaches that is named like a well-known type but doesn't have its
	// shape, or nil if there is none; see shapeErr.
	shapes map[protoreflect.MessageDescriptor]error
}

// New creates a Validator. It compiles the rules of the messages named by
// WithMessages, WithMessageDescriptors and WithServices, and of those they
// reference, and fails if any can't be built. It reports the first error of
// each message type and of each field whose rules can't be built: the
// *CompilationError if there is only one, otherwise the distinct ones joined
// with errors.Join.
func New(opts ...ValidatorOption) (*Validator, error) {
	cfg := defaultValidatorConfig()
	for _, opt := range opts {
		opt.applyToValidator(&cfg)
	}
	v := newValidator(cfg)
	if err := cfg.setUp(v); err != nil {
		return nil, err
	}
	if err := v.compile(cfg.messages); err != nil {
		return nil, err
	}
	return v, nil
}

func newValidator(cfg validatorConfig) *Validator {
	return &Validator{cfg: cfg, exprs: newExprCompiler(cfg.exprOpts), shapes: map[protoreflect.MessageDescriptor]error{}}
}

// Validate checks msg and everything nested in it. It returns nil, a
// *ValidationError listing the broken rules, a *CompilationError when the
// rules can't be built, or a *RuntimeError when a rule can't be evaluated.
// The options override those given to New for this call.
//
// Validation stops with ctx's error once ctx is done. It is checked between
// messages, list items and map entries, and custom rules, and every 128
// iterations of the predicates of custom rules; other work of a running
// rule finishes first. Custom functions whose first parameter is a
// context.Context receive ctx; see WithFunction.
func (v *Validator) Validate(ctx context.Context, msg proto.Message, opts ...ValidateOption) error {
	if msg == nil {
		return nil
	}
	refl := msg.ProtoReflect()
	plan := v.load(refl.Descriptor())
	if !plan.active {
		return nil
	}
	call := v.cfg.call
	if len(opts) > 0 {
		call = withOptions(call, opts)
	}
	st := newState(ctx, call)
	plan.validate(st, refl)
	err := st.finish()
	st.release()
	return err
}

// withOptions applies opts to a copy of c. It is a function of its own so
// that only calls with options allocate the copy.
func withOptions(c callConfig, opts []ValidateOption) callConfig {
	for _, opt := range opts {
		opt.applyToValidate(&c)
	}
	return c
}

var defaultValidator = sync.OnceValue(func() *Validator { return newValidator(defaultValidatorConfig()) })

// Validate checks msg with a shared Validator that has the default options;
// see Validator.Validate.
func Validate(ctx context.Context, msg proto.Message, opts ...ValidateOption) error {
	return defaultValidator().Validate(ctx, msg, opts...)
}
