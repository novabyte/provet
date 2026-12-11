// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/checker"
	"github.com/expr-lang/expr/checker/nature"
	"github.com/expr-lang/expr/compiler"
	"github.com/expr-lang/expr/conf"
	"github.com/expr-lang/expr/file"
	"github.com/expr-lang/expr/optimizer"
	"github.com/expr-lang/expr/parser"
	"github.com/expr-lang/expr/types"
	"github.com/expr-lang/expr/vm"
	provetpbv1 "github.com/novabyte/provet/provetpb/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// contextType is the Expr type of context.Context, which types.TypeOf can't
// build from a value.
var contextType = reflectType{reflect.TypeFor[context.Context]()}

type reflectType struct {
	t reflect.Type
}

func (r reflectType) Nature() nature.Nature   { return nature.FromType(r.t) }
func (r reflectType) Equal(t types.Type) bool { return t == types.Any || t.String() == r.t.String() }
func (r reflectType) String() string          { return r.t.String() }

// exprCompiler compiles custom rule expressions with provet's functions and
// the user's Expr options. It is only used while a Validator compiles rules,
// which it serializes.
type exprCompiler struct {
	opts  []expr.Option
	types *typeBuilder
	convs *convBuilder
	// maxIterations caps the iterations of the closures of one evaluation
	// of a rule; 0 means no limit. See WithMaxRuleIterations.
	maxIterations int
}

func newExprCompiler(user []expr.Option) *exprCompiler {
	return &exprCompiler{opts: append(builtinFunctions(), user...), types: newTypeBuilder(), convs: newConvBuilder()}
}

// thisPrefix starts the names of the variables that hold the fields of a
// message `this`. Expressions can't name them, as identifiers have no dots.
const thisPrefix = "this."

// exprRule is a custom rule to compile, with the site its violations are
// reported at; message rules have none.
type exprRule struct {
	rule *provetpbv1.Rule
	site *site
}

// boundRule carries the variables of a predefined rule: `rule` is the value
// of the rule extension and `rules` the rules message it is set on.
type boundRule struct {
	value protoreflect.Value
	rules any
	rule  any
	// rulesDesc and ruleDesc are the rules message type and the rule
	// extension.
	rulesDesc protoreflect.MessageDescriptor
	ruleDesc  protoreflect.FieldDescriptor
}

type exprProgram struct {
	prog *vm.Program
	id   string
	site *site
	// falseMsg is the violation message when the expression returns false.
	falseMsg string
}

// exprSet evaluates the expressions that share a `this` value, converting it
// once for all of them.
type exprSet struct {
	fd protoreflect.FieldDescriptor
	// When `this` is a message read field by field (message is set), reads
	// converts what the expressions read of each field into the variable
	// "this.<field>", unless they use `this` as a whole, which whole
	// converts. Otherwise conv converts `this`.
	message bool
	reads   []fieldConv
	whole   *messageConv
	conv    converter
	bound   *boundRule
	usesNow bool
	usesCtx bool
	// usesTick is set when the expressions have closures, which count
	// their iterations; maxIterations is then their limit.
	usesTick      bool
	maxIterations int
	// programs run in order; violations they report have the rules message
	// of their site.
	programs []exprProgram
}

// fieldSet compiles the rules of a field value, of one item when item is
// set.
func (c *exprCompiler) fieldSet(rules []exprRule, fd protoreflect.FieldDescriptor, item bool, bound *boundRule) (*exprSet, error) {
	set := &exprSet{fd: fd, bound: bound}
	this := fieldShape(fd)
	if item {
		this = valueShape(fd)
	}
	if this.kind != messageKind {
		if item {
			set.conv = c.convs.single(fd)
		} else {
			set.conv = c.convs.field(fd)
		}
	}
	return c.compile(set, rules, c.types.fieldType(fd, item), this, fd)
}

// messageSet compiles the message rules of md.
func (c *exprCompiler) messageSet(rules []exprRule, md protoreflect.MessageDescriptor) (*exprSet, error) {
	return c.compile(&exprSet{}, rules, c.types.messageType(md), &shape{kind: messageKind, md: md}, md)
}

type parsed struct {
	tree    *parser.Tree
	config  *conf.Config
	patched bool
}

// compile compiles rules into set. this describes `this`; when it is a
// message, its fields are read one by one. desc is reported in compilation
// errors.
func (c *exprCompiler) compile(set *exprSet, rules []exprRule, thisType types.Type, this *shape, desc protoreflect.Descriptor) (_ *exprSet, err error) {
	var id string
	defer func() {
		if r := recover(); r != nil {
			err = compileErr(desc, id, "compiling the expression panicked: %v", r)
		}
	}()
	md := this.md
	env := types.Map{"this": thisType, "now": types.TypeOf(time.Time{}), ctxVar: contextType, tickVar: tickType}
	if set.bound != nil {
		env["rules"], env["rule"] = types.TypeOf(set.bound.rules), types.TypeOf(set.bound.rule)
	}
	fields, _ := thisType.(types.Map)
	if md != nil {
		for name, t := range fields {
			env[thisPrefix+name] = t
		}
	}

	var use exprUse
	trees := make([]parsed, len(rules))
	for i, r := range rules {
		id = r.rule.GetId()
		config := c.config(env)
		tree, err := parseCheck(r.rule.GetExpression(), config)
		if err != nil {
			return nil, compileErr(desc, id, "%w", err)
		}
		if t := tree.Node.Type(); t != nil && t.Kind() != reflect.Interface && t.Kind() != reflect.Bool && t.Kind() != reflect.String {
			return nil, compileErr(desc, id, "expression outputs %s, wanted either bool or string", t)
		}
		a := &analyzer{this: this, thisNil: this.kind == unknownKind, use: &use}
		if set.bound != nil {
			a.rules, a.rule = &shape{kind: messageKind, md: set.bound.rulesDesc}, fieldShape(set.bound.ruleDesc)
		}
		if err := a.visit(tree.Node, nil, useValue); err != nil {
			return nil, compileErr(desc, id, "%w", err)
		}
		for _, operand := range a.wraps {
			ast.Patch(operand, &ast.CallNode{Callee: &ast.IdentifierNode{Value: "$any"}, Arguments: []ast.Node{*operand}})
		}
		unsigned := &unsignedOps{cache: &config.NtCache}
		ast.Walk(&tree.Node, unsigned)
		ticks := &tickClosures{}
		ticks.patch(&tree.Node)
		set.usesTick = set.usesTick || ticks.found
		trees[i] = parsed{tree: tree, config: config, patched: len(a.wraps) > 0 || unsigned.changed || ticks.found}
	}

	// Unless `this` is used whole, the fields it reads become variables.
	flat := md != nil && !use.bare
	read := map[string]bool{}
	for name := range use.reads.fields {
		read[name] = fields[name] != nil
	}
	set.programs = make([]exprProgram, len(rules))
	for i, r := range rules {
		id = r.rule.GetId()
		tree, config := trees[i].tree, trees[i].config
		if flat {
			ast.Walk(&tree.Node, flattenThis{fields: read})
		}
		if flat || trees[i].patched {
			if _, err := checker.Check(tree, config); err != nil {
				return nil, compileErr(desc, id, "%w", err)
			}
		}
		prog, err := program(tree, config)
		if err != nil {
			return nil, compileErr(desc, id, "%w", err)
		}
		falseMsg := r.rule.GetMessage()
		if falseMsg == "" {
			falseMsg = fmt.Sprintf("%q returned false", r.rule.GetExpression())
		}
		set.programs[i] = exprProgram{prog: prog, id: id, site: r.site, falseMsg: falseMsg}
	}
	set.usesNow, set.usesCtx, set.maxIterations = use.now, use.ctx, c.maxIterations
	switch {
	case md == nil:
	case use.bare:
		set.message, set.whole = true, c.convs.wholeMessage(md)
	default:
		set.message, set.reads = true, c.convs.partial(md, &use.reads, thisPrefix)
	}
	return set, nil
}

// parseCheck parses and type checks src as checker.ParseCheck does, and
// rejects names starting with $ in between: they are reserved for the
// variables and functions provet's patches insert.
func parseCheck(src string, config *conf.Config) (*parser.Tree, error) {
	tree, err := parser.ParseWithConfig(src, config)
	if err != nil {
		return nil, err
	}
	names := &reservedNames{}
	ast.Walk(&tree.Node, names)
	if names.err != nil {
		return nil, names.err
	}
	if _, err := new(checker.Checker).PatchAndCheck(tree, config); err != nil {
		return nil, err
	}
	return tree, nil
}

// reservedNames finds the first name starting with $ an expression writes:
// a variable, function, let variable, pointer, or field or method read
// with a dot. Map keys can start with $, as in m['$ref'].
type reservedNames struct {
	err error
}

func (r *reservedNames) Visit(node *ast.Node) {
	if r.err != nil {
		return
	}
	var name string
	switch n := (*node).(type) {
	case *ast.IdentifierNode:
		name = n.Value
	case *ast.VariableDeclaratorNode:
		name = n.Name
	case *ast.PointerNode:
		name = n.Name
	case *ast.MemberNode:
		// The parser gives a property read with a dot the location of
		// the member node, and one read with brackets its own.
		if p, ok := n.Property.(*ast.StringNode); ok && p.Location() == n.Location() {
			name = p.Value
		}
	}
	switch {
	case name == "$env":
		r.err = errors.New("$env can't be used in rules; read `this`, `now` and the other variables directly")
	case strings.HasPrefix(name, "$"):
		r.err = fmt.Errorf("%s: names starting with $ are reserved for provet", name)
	}
}

// tickVar is the variable that holds the function closures call at each
// iteration, which counts them and stops the rule; see exprRunner.next.
// Programs read it once into tickLocal, which is faster to read than the
// environment.
const (
	tickVar   = "$tick"
	tickLocal = "$t"
)

var tickType = reflectType{reflect.TypeFor[func() bool]()}

// tickClosures makes the body of every closure call the function of
// tickVar first. The call is typed, so it runs without allocating.
type tickClosures struct {
	found bool
}

// patch patches the closures of the tree at root.
func (t *tickClosures) patch(root *ast.Node) {
	ast.Walk(root, t)
	if !t.found {
		return
	}
	tick := &ast.IdentifierNode{Value: tickVar}
	tick.SetType(tickType.t)
	let := &ast.VariableDeclaratorNode{Name: tickLocal, Value: tick, Expr: *root}
	let.SetNature(*(*root).Nature())
	ast.Patch(root, let)
}

func (t *tickClosures) Visit(node *ast.Node) {
	p, ok := (*node).(*ast.PredicateNode)
	if !ok {
		return
	}
	callee := &ast.IdentifierNode{Value: tickLocal}
	callee.SetType(tickType.t)
	tick := &ast.CallNode{Callee: callee}
	tick.SetType(boolType)
	body := &ast.SequenceNode{Nodes: []ast.Node{tick, p.Node}}
	body.SetNature(*p.Node.Nature())
	p.Node = body
	t.found = true
}

// config returns the Expr configuration of one expression. provet's
// environment and result types are set after the user's options, so those
// can't change them.
func (c *exprCompiler) config(env types.Map) *conf.Config {
	config := conf.CreateNew()
	config.WithEnv(env)
	for _, opt := range c.opts {
		opt(config)
	}
	config.WithEnv(env)
	config.Expect, config.ExpectAny = reflect.Invalid, false
	for name := range config.Disabled {
		delete(config.Builtins, name)
	}
	config.Check()
	return config
}

// program optimizes and compiles a checked tree, as expr.Compile does.
func program(tree *parser.Tree, config *conf.Config) (*vm.Program, error) {
	if config.Optimize {
		if err := optimizer.Optimize(&tree.Node, config); err != nil {
			if fileErr, ok := errors.AsType[*file.Error](err); ok {
				return nil, fileErr.Bind(tree.Source)
			}
			return nil, err
		}
	}
	return compiler.Compile(tree, config)
}

type exprRunner struct {
	vm  vm.VM
	env map[string]any
	// tick is the method value of next, made once per runner. ticks counts
	// the iterations of the program running, which stops past limit, or
	// when done is closed.
	tick  func() bool
	ticks int
	limit int
	done  <-chan struct{}
}

var runnerPool = sync.Pool{New: func() any {
	r := &exprRunner{env: make(map[string]any, 4)}
	r.tick = r.next
	return r
}}

// pollEvery is how many iterations of closures run between checks of the
// context. It is a power of two, so the check is a mask.
const pollEvery = 128

var (
	errIterations = errors.New("provet: too many iterations")
	errStopped    = errors.New("provet: context done")
)

// next counts an iteration of a closure. It panics to stop the program,
// which vm.Run turns into an error that wraps the panic value.
func (r *exprRunner) next() bool {
	r.ticks++
	if r.limit > 0 && r.ticks > r.limit {
		panic(errIterations)
	}
	if r.ticks&(pollEvery-1) == 0 && r.done != nil {
		select {
		case <-r.done:
			panic(errStopped)
		default:
		}
	}
	return true
}

func (s *exprSet) check(st *state, val protoreflect.Value) {
	if s.message {
		s.run(st, val, val.Message())
		return
	}
	s.run(st, val, nil)
}

func (s *exprSet) checkMessage(st *state, msg protoreflect.Message) {
	s.run(st, protoreflect.Value{}, msg)
}

// run evaluates the expressions with `this` set to msg for messages, or to
// val otherwise. val is the value reported in violations.
func (s *exprSet) run(st *state, val protoreflect.Value, msg protoreflect.Message) {
	if st.cancelled() {
		return
	}
	r := runnerPool.Get().(*exprRunner)
	env := r.env
	switch {
	case !s.message:
		env["this"] = s.conv(val)
	case s.whole != nil:
		env["this"] = s.whole.convert(msg)
	default:
		for i := range s.reads {
			f := &s.reads[i]
			if v, ok := f.value(msg); ok {
				env[f.key] = v
			}
		}
	}
	var ruleVal protoreflect.Value
	if s.bound != nil {
		env["rules"], env["rule"], ruleVal = s.bound.rules, s.bound.rule, s.bound.value
	}
	if s.usesNow {
		env["now"] = st.nowValue()
	}
	if s.usesCtx {
		env[ctxVar] = st.ctx
	}
	if s.usesTick {
		env[tickVar], r.limit, r.done = r.tick, s.maxIterations, st.done
	}
	for i := range s.programs {
		if s.runProgram(st, r, &s.programs[i], val, ruleVal) {
			break
		}
	}
	clear(env)
	r.done = nil
	runnerPool.Put(r)
}

// runProgram evaluates p, recording a violation if it fails, and reports
// whether validation stops.
func (s *exprSet) runProgram(st *state, r *exprRunner, p *exprProgram, val, ruleVal protoreflect.Value) bool {
	r.ticks = 0
	out, err := r.vm.Run(p.prog, r.env)
	if err != nil {
		switch {
		case !s.usesTick:
			st.failRuntime(p.id, err)
		case errors.Is(err, errStopped):
			st.fail(st.ctx.Err())
		case errors.Is(err, errIterations):
			st.failRuntime(p.id, fmt.Errorf("the rule exceeded %d iterations, the limit set with WithMaxRuleIterations", s.maxIterations))
		default:
			st.failRuntime(p.id, err)
		}
		return true
	}
	var text string
	switch out := out.(type) {
	case bool:
		if out {
			return false
		}
		text = p.falseMsg
	case string:
		if out == "" {
			return false
		}
		text = out
	default:
		st.failRuntime(p.id, fmt.Errorf("expression returned %T, wanted either bool or string", out))
		return true
	}
	v := Violation{RuleID: p.id, Message: text, FieldValue: val, FieldDescriptor: s.fd, ruleValue: ruleVal}
	if p.site != nil {
		v.Rule, v.RuleDescriptor, v.rules = p.site.path, p.site.desc, p.site.rules
	}
	st.violations = append(st.violations, v)
	return st.stop()
}
