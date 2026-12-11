// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// state is the scratch space of one Validate call. Violations are collected
// without field paths: as results bubble up, callers log their path element
// for the violations recorded below them, and finish builds the paths from
// the log. States are pooled with their buffers.
type state struct {
	callState
	buffers
}

// callState is the part of a state that is reset after each call.
type callState struct {
	violations []Violation
	err        error
	ctx        context.Context
	// done is ctx.Done(), nil when ctx can't be cancelled.
	done <-chan struct{}
	// runtime is the runtime error that stopped validation, if any. Its
	// field path is collected like a violation's, at runtimeAt.
	runtime   *RuntimeError
	runtimeAt int
	// maxViolations stops validation once reached; 0 means no limit.
	maxViolations int
	// filter, when set, selects what to check; path is then the path of the
	// value being checked.
	filter Filter
	nowFn  func() time.Time
	now    time.Time
	nowAny any
	hasNow bool
}

// buffers are the slices a state reuses between calls.
type buffers struct {
	// spare backs callState.violations; finish copies them out.
	spare []Violation
	path  Path
	// entries holds the entries of the maps being checked, as a stack.
	entries []mapEntry
	// fields logs the field path elements of violations; finish builds the
	// paths from it, using stack, runs and starts as scratch space.
	fields []fieldEntry
	stack  []int
	runs   []int
	starts []int
	// collectEntry and anyField are the yield functions of Map.Range and
	// Message.Range, made once per state so that ranging doesn't allocate.
	// anyField sets found.
	collectEntry func(protoreflect.MapKey, protoreflect.Value) bool
	anyField     func(protoreflect.FieldDescriptor, protoreflect.Value) bool
	found        bool
}

// fieldEntry is a path element of the violations from..to-1. seq orders
// entries of the same violations: later entries are outer elements.
type fieldEntry struct {
	from, to, seq int
	el            PathElement
}

// mapEntry is an entry of a map, for iterating maps in key order.
type mapEntry struct {
	key protoreflect.MapKey
	val protoreflect.Value
}

var statePool = sync.Pool{New: func() any {
	st := new(state)
	st.collectEntry = func(key protoreflect.MapKey, val protoreflect.Value) bool {
		st.entries = append(st.entries, mapEntry{key: key, val: val})
		return true
	}
	st.anyField = func(protoreflect.FieldDescriptor, protoreflect.Value) bool {
		st.found = true
		return false
	}
	return st
}}

func newState(ctx context.Context, c callConfig) *state {
	st := statePool.Get().(*state)
	st.violations = st.spare[:0]
	st.ctx, st.done = ctx, ctx.Done()
	st.maxViolations, st.nowFn, st.filter = c.maxViolations, c.nowFn, c.filter
	if _, ok := c.filter.(everything); ok {
		st.filter = nil
	}
	return st
}

// release returns st to the pool, keeping its buffers unless they grew past
// maxKept items, so one large message doesn't pin memory. Map entries and
// the path are cleared as they are popped; the violations and the field log
// are cleared here, as they can refer to the validated message.
func (st *state) release() {
	clear(st.violations)
	st.spare = reuse(st.violations)
	st.callState = callState{}
	clear(st.fields)
	st.fields, st.stack, st.runs, st.starts = reuse(st.fields), reuse(st.stack), reuse(st.runs), reuse(st.starts)
	st.entries = reuse(st.entries)
	statePool.Put(st)
}

const maxKept = 1024

func reuse[S ~[]E, E any](s S) S {
	if cap(s) > maxKept {
		return nil
	}
	return s[:0]
}

func (st *state) stop() bool {
	return st.err != nil || st.maxViolations > 0 && len(st.violations) >= st.maxViolations
}

// cancelled reports whether the context of the call is done, stopping
// validation with its error. It is checked between messages, list items and
// map entries, and custom rules.
func (st *state) cancelled() bool {
	if st.done == nil {
		return false
	}
	select {
	case <-st.done:
		st.fail(st.ctx.Err())
		return true
	default:
		return false
	}
}

// fail stops validation with a compilation error.
func (st *state) fail(err error) {
	if st.err == nil {
		st.err = err
	}
}

// failRuntime stops validation with a runtime error of the rule ruleID.
func (st *state) failRuntime(ruleID string, err error) {
	if st.err != nil {
		return
	}
	st.runtime = &RuntimeError{RuleID: ruleID, Err: err}
	st.err, st.runtimeAt = st.runtime, len(st.violations)
	st.violations = append(st.violations, Violation{})
}

func (st *state) currentTime() time.Time {
	if !st.hasNow {
		st.now, st.hasNow = st.nowFn(), true
	}
	return st.now
}

// nowValue returns the time of the call boxed once for expressions.
func (st *state) nowValue() any {
	if st.nowAny == nil {
		st.nowAny = st.currentTime()
	}
	return st.nowAny
}

// add records a violation of the rule at s.
func (st *state) add(s *site, msg string, val, ruleVal protoreflect.Value) {
	st.violations = append(st.violations, Violation{
		RuleID:          s.id,
		Message:         msg,
		Rule:            s.path,
		FieldValue:      val,
		FieldDescriptor: s.fd,
		RuleDescriptor:  s.desc,
		ruleValue:       ruleVal,
		rules:           s.rules,
	})
}

// appendField adds a path element to every violation recorded since from.
func (st *state) appendField(from int, el *PathElement) {
	if from < len(st.violations) {
		st.fields = append(st.fields, fieldEntry{from: from, to: len(st.violations), seq: len(st.fields), el: *el})
	}
}

func (st *state) push(el PathElement) {
	st.path = append(st.path, el)
}

func (st *state) pop() {
	st.path[len(st.path)-1] = PathElement{}
	st.path = st.path[:len(st.path)-1]
}

// finish turns the collected state into the Validate result.
func (st *state) finish() error {
	switch {
	case st.runtime != nil:
		st.paths()
		st.runtime.Field = st.violations[st.runtimeAt].Field
		return st.err
	case st.err != nil:
		return st.err
	case len(st.violations) == 0:
		return nil
	}
	st.paths()
	return &ValidationError{Violations: slices.Clone(st.violations)}
}

// paths builds the field paths of the violations from the log and copies
// their rule paths, shared with the compiled rules until now, all into one
// block the caller owns.
//
// The log's entries cover nested or disjoint ranges of violations, so after
// sorting them by start, outer entries first, a sweep over the violations
// that keeps a stack of the entries covering the current one has its path,
// outermost element first, on the stack.
func (st *state) paths() {
	slices.SortFunc(st.fields, func(a, b fieldEntry) int {
		return cmp.Or(cmp.Compare(a.from, b.from), cmp.Compare(b.to, a.to), cmp.Compare(b.seq, a.seq))
	})
	next, total := 0, 0
	for i := range st.violations {
		for len(st.stack) > 0 && st.fields[st.stack[len(st.stack)-1]].to <= i {
			st.stack = st.stack[:len(st.stack)-1]
		}
		for ; next < len(st.fields) && st.fields[next].from == i; next++ {
			st.stack = append(st.stack, next)
		}
		st.starts = append(st.starts, len(st.runs))
		st.runs = append(st.runs, st.stack...)
		total += len(st.stack) + len(st.violations[i].Rule)
	}
	block := make(Path, total)
	for i := range st.violations {
		v := &st.violations[i]
		end := len(st.runs)
		if i+1 < len(st.starts) {
			end = st.starts[i+1]
		}
		if run := st.runs[st.starts[i]:end]; len(run) > 0 {
			for k, entry := range run {
				block[k] = st.fields[entry].el
			}
			v.Field, block = block[:len(run):len(run)], block[len(run):]
		}
		if len(v.Rule) > 0 {
			k := copy(block, v.Rule)
			v.Rule, block = block[:k:k], block[k:]
		}
	}
}

func (p *messagePlan) validate(st *state, msg protoreflect.Message) {
	if p.err != nil {
		st.fail(p.err)
		return
	}
	if st.cancelled() {
		return
	}
	for i := range p.rules {
		r := &p.rules[i]
		if st.filter != nil && !st.filter.ShouldValidate(st.path, r.desc) {
			continue
		}
		if r.rule.checkMessage(st, msg); st.stop() {
			return
		}
	}
	for _, f := range p.fields {
		if st.filter == nil {
			f.validate(st, msg)
		} else {
			st.push(f.elem)
			if st.filter.ShouldValidate(st.path, f.fd) {
				f.validate(st, msg)
			}
			st.pop()
		}
		if st.stop() {
			return
		}
	}
}

func (f *fieldPlan) validate(st *state, msg protoreflect.Message) {
	if f.err != nil {
		st.fail(f.err)
		return
	}
	if (f.required != nil || f.skipUnset) && !msg.Has(f.fd) {
		if f.required != nil {
			st.add(f.required, "value is required", protoreflect.Value{}, protoreflect.ValueOfBool(true))
			st.appendField(len(st.violations)-1, &f.elem)
		}
		return
	}
	f.value.validate(st, msg.Get(f.fd), &f.elem)
}

func (p *valuePlan) isZero(st *state, val protoreflect.Value) bool {
	if p.fd.Message() != nil {
		m := val.Message()
		st.found = false
		m.Range(st.anyField)
		return !st.found && len(m.GetUnknown()) == 0
	}
	return val.Equal(p.zero)
}

// validate checks val. Violations of the value itself and of an embedded
// message get elem appended to their field path; list items and map entries
// get a narrowed copy of it instead.
func (p *valuePlan) validate(st *state, val protoreflect.Value, elem *PathElement) {
	if p.ignoreZero && p.isZero(st, val) {
		return
	}
	start := len(st.violations)
	for _, r := range p.rules {
		if r.check(st, val); st.stop() {
			break
		}
	}
	if elem != nil {
		st.appendField(start, elem)
	}
	if st.stop() {
		return
	}
	if p.items != nil {
		if p.validateItems(st, val.List()); st.stop() {
			return
		}
	}
	if p.keys != nil {
		if p.validateEntries(st, val.Map()); st.stop() {
			return
		}
	}
	if p.message != nil {
		start = len(st.violations)
		p.message.validate(st, val.Message())
		if elem != nil {
			st.appendField(start, elem)
		}
	}
}

func (p *valuePlan) validateItems(st *state, list protoreflect.List) {
	for i := range list.Len() {
		if st.cancelled() {
			break
		}
		if st.filter != nil {
			st.path[len(st.path)-1] = p.elem.AtIndex(i)
		}
		start := len(st.violations)
		p.items.validate(st, list.Get(i), nil)
		if len(st.violations) > start {
			el := p.elem.AtIndex(i)
			st.appendField(start, &el)
		}
		if st.stop() {
			break
		}
	}
	if st.filter != nil {
		st.path[len(st.path)-1] = p.elem
	}
}

// validateEntries checks the entries of m in key order, so violations come
// in a stable order and fail fast always reports the same one. The entries
// live on the state's stack while they are checked.
func (p *valuePlan) validateEntries(st *state, m protoreflect.Map) {
	start := len(st.entries)
	st.entries = slices.Grow(st.entries, m.Len())
	m.Range(st.collectEntry)
	entries := st.entries[start:]
	slices.SortFunc(entries, p.compareKeys)
	for i := range entries {
		if st.cancelled() {
			break
		}
		e := &entries[i]
		if st.filter != nil {
			st.path[len(st.path)-1] = p.elem.AtKey(e.key)
		}
		vstart := len(st.violations)
		p.keys.validate(st, e.key.Value(), nil)
		for j := vstart; j < len(st.violations); j++ {
			st.violations[j].ForKey = true
		}
		if !st.stop() {
			p.values.validate(st, e.val, nil)
		}
		if len(st.violations) > vstart {
			el := p.elem.AtKey(e.key)
			st.appendField(vstart, &el)
		}
		if st.stop() {
			break
		}
	}
	clear(st.entries[start:])
	st.entries = st.entries[:start]
	if st.filter != nil {
		st.path[len(st.path)-1] = p.elem
	}
}

// oneofRequired enforces (buf.validate.oneof).required.
type oneofRequired struct {
	od   protoreflect.OneofDescriptor
	elem PathElement
}

func (o *oneofRequired) checkMessage(st *state, msg protoreflect.Message) {
	if msg.WhichOneof(o.od) != nil {
		return
	}
	st.violations = append(st.violations, Violation{RuleID: "required", Message: "exactly one field is required in oneof"})
	st.appendField(len(st.violations)-1, &o.elem)
}

// messageOneof enforces a (buf.validate.message).oneof rule. missing is
// empty unless the rule is required.
type messageOneof struct {
	fields           []protoreflect.FieldDescriptor
	tooMany, missing string
}

func (o *messageOneof) checkMessage(st *state, msg protoreflect.Message) {
	count := 0
	for _, fd := range o.fields {
		if msg.Has(fd) {
			count++
		}
	}
	var text string
	switch {
	case count > 1:
		text = o.tooMany
	case count == 0 && o.missing != "":
		text = o.missing
	default:
		return
	}
	st.violations = append(st.violations, Violation{RuleID: "message.oneof", Message: text})
}

// wrapped applies rules to the value field of a wrapper message.
type wrapped struct {
	inner protoreflect.FieldDescriptor
	rules []valueRule
}

func (w *wrapped) check(st *state, val protoreflect.Value) {
	inner := val.Message().Get(w.inner)
	for _, r := range w.rules {
		if r.check(st, inner); st.stop() {
			return
		}
	}
}
