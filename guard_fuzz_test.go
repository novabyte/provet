// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet_test

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/novabyte/provet"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	_ "google.golang.org/protobuf/types/known/durationpb"
	_ "google.golang.org/protobuf/types/known/structpb"
	_ "google.golang.org/protobuf/types/known/timestamppb"
	_ "google.golang.org/protobuf/types/known/wrapperspb"
)

// FuzzGuards checks that unset fields can't make a custom rule fail when it
// runs: a message rule generated from the input either fails to compile or
// runs on messages built from the rest of the input, with every field with
// presence set or unset, failing only for reasons unset fields don't cause:
// integer overflow, list indexes out of range and reduce over an empty list
// without an initial value.
func FuzzGuards(f *testing.F) {
	for _, seed := range guardSeeds {
		f.Add([]byte(seed))
	}
	clock := provet.WithNowFunc(func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) })
	f.Fuzz(func(t *testing.T, data []byte) {
		g := &guardGen{data: data}
		expression := g.rule()
		md, err := guardDescriptor(expression)
		if err != nil {
			t.Fatalf("schema for %s: %v", expression, err)
		}
		var v *provet.Validator
		guardRun(t, expression, nil, func() { v, err = provet.New(provet.WithMessageDescriptors(md), clock) })
		if err != nil {
			if _, ok := errors.AsType[*provet.CompilationError](err); !ok {
				t.Fatalf("expression: %s\ngot %T, want a CompilationError: %v", expression, err, err)
			}
			return
		}
		for _, msg := range guardMessages(md, g.data) {
			guardRun(t, expression, msg, func() { err = v.Validate(t.Context(), msg) })
			if err == nil {
				continue
			}
			if _, ok := errors.AsType[*provet.ValidationError](err); ok {
				continue
			}
			if rerr, ok := errors.AsType[*provet.RuntimeError](err); ok && allowedRuntimeError(rerr.Err) {
				continue
			}
			t.Fatalf("expression: %s\nmessage: %s\nerror: %v", expression, prototext.Format(msg), err)
		}
	})
}

// allowedRuntimeError reports whether err is one unset fields don't cause.
func allowedRuntimeError(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "overflow") || strings.Contains(msg, "index out of range") ||
		strings.Contains(msg, "reduce of empty array with no initial value")
}

// guardRun runs fn, reporting a panic with the expression and message.
func guardRun(t *testing.T, expression string, msg *dynamicpb.Message, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			text := "(compiling)"
			if msg != nil {
				text = prototext.Format(msg)
			}
			t.Fatalf("expression: %s\nmessage: %s\npanic: %v", expression, text, r)
		}
	}()
	fn()
}

var guardSeeds = []string{
	"",
	"3]\xb5\xcd\x82\xc2\xe6\x9f&\x98\xf2\x16\xa0,h.\x9f\x8aA\xb1K\x91i\xe5\xbe<V\xbc\x96\xe5\xfc\xf0&s\xb2\xc8-c\xbf\x08\xd3\xbdQ",
	"\xa3X\x99\x14\xd9g\x0c\x17\x96k\x06\xa0L6\xa7Sg\x80:\xa9\xf7\xfa\xf9f%\x18\xf0\xda\x9b\x84C",
	"BD5\x16\x1b\xaa\x97\xff\xa4*\x00[C\x94\x0c\x17\x11\xa4%\x95\xb6\x11J\x1b\x8b\xe6\x08\x9d\xa9W\xdff\xeb)r\xc5\x22\xa7t\x92\xf1\x85i",
	"\x00\xd4c\xc5\xea \xae\x96\x9d\x05^\xe3\x0a\xf5fV\x1b\x9c>\x05j\xd4\xc4\xac\xc3\x01\xe3E\x87\x1a\xf2\xe4Y\xb7f\x22\x8a\x9d\x0fq\x84",
	"\xa9\xe6\xf0W/\xd1\xce\xcf\xe2\x82\x1e\x99\xc8{\xb3\x8bZ\xc1\x83\x80\xd9\xe14\x93X\xa1]\xcb]\x97\xc4\xd43\x16-QM\xa1",
	"\xe8\xf2\x05\xd2\xb8\xd0\x88|\x87\xfe\x0b\x1c\xad\x91\x92+\xb6\x9b\xf6\x01j\x8f\xc5\x8b9J\xea\xcb\xdf\xb0\x85\xfc\xfd\xa3,\x9f\xf1<\xeb\x22o\x9a\xa9[",
	"~\xf2`N\x9e\x06\xfe\x91\xec\x16|\xf5-v\x80\x02\x95\xb4q;\xf2WbQ\x12\xc6\x80\xa2\x82\xb9Z\x10\x7f\xc0}&\x8a",
	"\x0d^<\xe15z?T\xcb\x81#\xf4\x94",
	"\x90\x80q\xee%\xcc\xf6\x16\x0d\x0d\x92\x87\x08n\x92\xc4T\x9d;\x96\x97Y\xc4\xe5\x16&\xf5\x04z\xf8\x02\x9c~l]\xcc\xe0",
	"1\x06#i\x9aZ`\xea!8v#\xfc",
	"\xc5\x8d\xef\xdc}X\xd0\xd8\xeb\xaf3\x1a\x17o0\x8ec0\xa1K\xf34YQ\xe9\x82\xef~\xea\xf9\xe2\x8f-Y\xb6g\xfd",
	"\xfd\x05*\xb4\x83Q\xf3\x0dF\x0f\xefw\xa6\xb5\xf1\xbb\xaa\xe3\xc2@??D\xbag\xc7\x8fw\xc5\xbb\xb6\x0e*\xe7>p\xab\xa4\xe6\xea^\xd3:F",
	"+\xbf\xe2_x\xce\xcd\x96T\xba%\xbc\x09T ",
	"kAH\xba\xee\x0a\xfe\xa6\x19$\xb2\xe7\x9f\xc6\x83o\xb2\x1b\xc3]\xfb\xc7\x8e9\xd8\x09\xb4",
	"F\xd0\x01r\x88s\xec#\xe9\xd8\x7f\xbf'\x8b\xc8#F\xfdK\xb6\xbd\xd5\xfe_L\xc8\xac\xb1u%<\xc38\x90x\xd5\xae\xd5G\x5c\xc29^d\xc8|",
	"$\xb4\xd5\xd4\xf2\xb2\x9f\xd2\xfez}\x22\xafE\x91\xa1\x86+\xa9\xf9\xd0K\xe4\x03C]L\x9f\xa0s\xa3\x07\x8e\x19M\x1b\x81\xef6a\xc0\xf3\xa0\x84C",
	"\xa2\x8b\x12\xc3\xefU\x5cS-\xae @\x93\xd4\xc9\x89\x8bd>\x19\xd6\xf8\x0f\x88d\x94z\xa1\xcd\xe4\xb1*\xe5\xec\xb8\x03\x1d\x99,\xcaS%\x14\xa1\xf7",
	"\xfa!/I\x08S\x94\xd9\x99\x8ea\x92g\xe7x\x97\x06E\xf3\xf2\x008E\x14\xc3\x07\xfbY\xe3\xb4gL7\xb1\x89\x96\xc7\x09t\xd5Z\x91",
	"\xef\xd0>? 7k\xd0\x1a\xeb\xb1\x84\xe1\x12\x03\xe7\x0c\x22\xb4Q\xe8r\x83|@\xe9\x9b\x197\xbf3\xf7S\xf4\xabrZ\xd2k:\x13\xfc\x1bS\xaa\xeek",
	"\x1f!\x81\x874\xef{y|\x0b\x19S22\xaf\xe7\xc3\xae\xa0+`!",
	"\xa3\x9dZB\x82\xb7\x1e\xca\xaa\xc0\x8b\xe6\xd2`\xb2h\xceB<Q\x9e\x08\xfa\x8a\x8f4\xe9\xe8W\xe3\x1a\x056+}\xca\x9d\xe4\x90\xb1\xbb\x9b\x11",
	"\x04\xae\xbc\xe1JU\xfa.N\xfb\xdbZ)a\xf8T4\xc1\xe4w\xd6o\x12I\x95-J\xfd\x83\x0dg\xa8\xf9\xa2\xac\x5c\xce\xc2\xa0\x5c\xbd\x82\xe2\xac\xda\xe3",
	"\x14`\x85oK\x81x~y\xe0e\xbc\x01\xb9w\xd7\x9dHt",
	"\xaaG\xec\xc4\xae1\x8ap\x0c/:\x990\xdb",
}

const guardSchema = `
name: "guard/v1/guard.proto" package: "guard.v1" syntax: "proto3"
dependency: "provetpb/v1/provet.proto"
dependency: "google/protobuf/duration.proto"
dependency: "google/protobuf/timestamp.proto"
dependency: "google/protobuf/wrappers.proto"
dependency: "google/protobuf/struct.proto"
message_type {
  name: "G"
  options { [provet.v1.message] { expr { id: "fuzz" expression: %s } } }
  field { name: "limit" number: 1 type: TYPE_INT32 proto3_optional: true oneof_index: 1 }
  field { name: "label" number: 2 type: TYPE_STRING proto3_optional: true oneof_index: 2 }
  field { name: "n" number: 3 type: TYPE_INT64 }
  field { name: "name" number: 4 type: TYPE_STRING }
  field { name: "e" number: 5 type: TYPE_MESSAGE type_name: ".guard.v1.Inner" }
  field { name: "f" number: 6 type: TYPE_MESSAGE type_name: ".guard.v1.Inner" }
  field { name: "items" number: 7 type: TYPE_MESSAGE type_name: ".guard.v1.Inner" label: LABEL_REPEATED }
  field { name: "w" number: 8 type: TYPE_MESSAGE type_name: ".google.protobuf.Int32Value" }
  field { name: "at" number: 9 type: TYPE_MESSAGE type_name: ".google.protobuf.Timestamp" }
  field { name: "d" number: 10 type: TYPE_MESSAGE type_name: ".google.protobuf.Duration" }
  field { name: "s1" number: 11 type: TYPE_STRING oneof_index: 0 }
  field { name: "m1" number: 12 type: TYPE_MESSAGE type_name: ".guard.v1.Inner" oneof_index: 0 }
  field { name: "by_name" number: 13 type: TYPE_MESSAGE type_name: ".guard.v1.G.ByNameEntry" label: LABEL_REPEATED }
  field { name: "u" number: 14 type: TYPE_UINT64 }
  field { name: "ou" number: 15 type: TYPE_UINT64 proto3_optional: true oneof_index: 3 }
  field { name: "us" number: 16 type: TYPE_UINT64 label: LABEL_REPEATED }
  field { name: "vals" number: 17 type: TYPE_MESSAGE type_name: ".google.protobuf.Value" label: LABEL_REPEATED }
  field { name: "lv" number: 18 type: TYPE_MESSAGE type_name: ".google.protobuf.ListValue" }
  nested_type { name: "ByNameEntry" options { map_entry: true }
    field { name: "key" number: 1 type: TYPE_STRING } field { name: "value" number: 2 type: TYPE_MESSAGE type_name: ".guard.v1.Inner" } }
  oneof_decl { name: "choice" }
  oneof_decl { name: "_limit" }
  oneof_decl { name: "_label" }
  oneof_decl { name: "_ou" }
}
message_type {
  name: "Inner"
  field { name: "a" number: 1 type: TYPE_INT32 proto3_optional: true oneof_index: 0 }
  field { name: "b" number: 2 type: TYPE_INT32 }
  field { name: "s" number: 3 type: TYPE_STRING }
  field { name: "next" number: 4 type: TYPE_MESSAGE type_name: ".guard.v1.Inner" }
  field { name: "kids" number: 5 type: TYPE_MESSAGE type_name: ".guard.v1.Inner" label: LABEL_REPEATED }
  oneof_decl { name: "_a" }
}
`

// guardDescriptor returns message G of a new file whose message rule is
// expression.
func guardDescriptor(expression string) (protoreflect.MessageDescriptor, error) {
	fdp := &descriptorpb.FileDescriptorProto{}
	if err := prototext.Unmarshal(fmt.Appendf(nil, guardSchema, strconv.Quote(expression)), fdp); err != nil {
		return nil, err
	}
	fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
	if err != nil {
		return nil, err
	}
	return fd.Messages().ByName("G"), nil
}

type guardKind int

const (
	guardInt guardKind = iota
	guardStr
	guardTime
	guardDur
	guardMsg
	guardList
)

type guardField struct {
	name     string
	kind     guardKind
	presence bool
}

var (
	guardOuter = []guardField{
		{"limit", guardInt, true}, {"label", guardStr, true}, {"n", guardInt, false}, {"name", guardStr, false},
		{"e", guardMsg, true}, {"f", guardMsg, true}, {"items", guardList, false}, {"w", guardInt, true},
		{"at", guardTime, true}, {"d", guardDur, true}, {"s1", guardStr, true}, {"m1", guardMsg, true},
	}
	guardInner = []guardField{
		{"a", guardInt, true}, {"b", guardInt, false}, {"s", guardStr, false}, {"next", guardMsg, true}, {"kids", guardList, false},
	}
	guardLiterals = map[guardKind][]string{
		guardInt:  {"0", "1", "2", "-1", "3", "7", "100", "4611686018427387904", "9223372036854775807"},
		guardStr:  {"''", "'a'", "'ab'", "'x'"},
		guardTime: {"now", "date('2020-01-01')"},
		guardDur:  {"duration('1s')", "duration('-1h')"},
	}
)

// guardRead is a chain of field reads, such as this.e?.next.a.
type guardRead struct {
	// text is the expression; key names the fields read, whatever the
	// operators, with # numbered by predicate depth.
	text, key string
	kind      guardKind
	fields    []guardField
	// scope is the predicate depth of the # the read starts from, 0 for
	// this.
	scope int
	// mayNil is set when the read can be nil.
	mayNil bool
	// prefixes are the reads of the objects on the way, written with "."
	// as they are not nil once the read isn't.
	prefixes []guardRead
}

// guardGen generates expressions from bytes; when they run out, it picks
// the first, simplest choice.
type guardGen struct {
	data  []byte
	scope int
	// guards are the reads known not to be nil, bases the items of lists
	// known to be there.
	guards []guardRead
	bases  []guardRead
	vars   []string
}

const guardMaxDepth = 4

func (g *guardGen) choose(n int) int {
	if len(g.data) == 0 {
		return 0
	}
	b := g.data[0]
	g.data = g.data[1:]
	return int(b) % n
}

func (g *guardGen) pick(options []string) string {
	return options[g.choose(len(options))]
}

func (g *guardGen) rule() string {
	switch g.choose(10) {
	case 1:
		v := g.intExpr(1)
		g.vars = append(g.vars, "v")
		return "let v = " + v + "; " + g.boolExpr(1)
	case 2:
		return g.boolExpr(0) + " ? '' : 'invalid'"
	case 3:
		return "this != nil && " + g.boolExpr(1)
	}
	return g.boolExpr(0)
}

func (g *guardGen) guarded(key string) bool {
	for _, r := range g.guards {
		if r.key == key {
			return true
		}
	}
	return false
}

func (g *guardGen) base(want guardKind) guardRead {
	this := guardRead{text: "this", key: "this", kind: guardMsg, fields: guardOuter}
	if want == guardTime || want == guardDur {
		return this
	}
	options := []guardRead{this}
	if g.scope > 0 {
		hash := "#" + strconv.Itoa(g.scope)
		options = append(options, guardRead{text: "#", key: hash, kind: guardMsg, fields: guardInner, scope: g.scope})
	}
	for _, r := range g.guards {
		if r.kind == guardMsg {
			options = append(options, r)
		}
	}
	for _, r := range g.bases {
		if r.scope == 0 || r.scope == g.scope {
			options = append(options, r)
		}
	}
	return options[g.choose(len(options))]
}

// read generates a read of a value of kind want. Reads through objects
// that can be nil mostly use ?., sometimes . which should be rejected.
func (g *guardGen) read(want guardKind) guardRead {
	r := g.base(want)
	dotted := r.text
	if r.text == "#" && g.choose(6) == 0 {
		r.text, dotted = "", ""
	}
	objNil, chain := false, false
	for step := 0; ; step++ {
		var cands []guardField
		for _, f := range r.fields {
			if f.kind == want || f.kind == guardMsg && step < 2 && want != guardTime && want != guardDur {
				cands = append(cands, f)
			}
		}
		f := cands[g.choose(len(cands))]
		sep := "."
		if objNil && g.choose(6) != 0 {
			sep, chain = "?.", true
		}
		r.text += sep + f.name
		dotted += "." + f.name
		r.key += "." + f.name
		r.kind, r.fields = f.kind, guardInner
		objNil = f.presence && !g.guarded(r.key)
		r.prefixes = append(r.prefixes, guardRead{text: dotted, key: r.key, kind: f.kind, fields: guardInner, scope: r.scope})
		if f.kind == want && (want != guardMsg || step >= 2 || g.choose(2) == 0) {
			break
		}
	}
	r.mayNil = chain || objNil
	return r
}

// value generates a value of kind want: a read given a default when it can
// be nil, or sometimes left as it is, which should be rejected.
func (g *guardGen) value(want guardKind) string {
	var known []string
	for _, r := range g.guards {
		if r.kind == want {
			known = append(known, r.text)
		}
	}
	if len(known) > 0 && g.choose(3) == 0 {
		return g.pick(known)
	}
	r := g.read(want)
	if !r.mayNil {
		return r.text
	}
	switch c := g.choose(12); {
	case c < 8:
		return "(" + r.text + " ?? " + g.pick(guardLiterals[want]) + ")"
	case c < 11:
		return r.text
	}
	return "(" + r.text + " ?? nil)"
}

func (g *guardGen) list(depth int) string {
	if depth < guardMaxDepth && g.choose(8) == 0 {
		c := g.list(depth + 1)
		return "filter(" + c + ", " + g.predicateBody(depth) + ")"
	}
	r := g.read(guardList)
	if r.mayNil && g.choose(4) != 0 {
		return "(" + r.text + " ?? [])"
	}
	return r.text
}

func (g *guardGen) predicateBody(depth int) string {
	g.scope++
	body := g.boolExpr(depth + 1)
	g.scope--
	if g.choose(8) == 0 {
		return "{" + body + "}"
	}
	return body
}

func (g *guardGen) predicate(depth int) string {
	c := g.list(depth)
	switch g.choose(7) {
	case 1:
		return "any(" + c + ", " + g.predicateBody(depth) + ")"
	case 2:
		return "none(" + c + ", " + g.predicateBody(depth) + ")"
	case 3:
		return "one(" + c + ", " + g.predicateBody(depth) + ")"
	case 4:
		return "count(" + c + ", " + g.predicateBody(depth) + ") > " + g.pick(guardLiterals[guardInt][:5])
	case 5:
		g.scope++
		sum := "sum(" + c + ", " + g.intExpr(depth+1) + ")"
		g.scope--
		return sum + " " + g.pick(guardCmp) + " " + g.pick(guardLiterals[guardInt])
	case 6:
		return "(findIndex(" + c + ", " + g.predicateBody(depth) + ") ?? -1) >= 0"
	}
	return "all(" + c + ", " + g.predicateBody(depth) + ")"
}

// guard generates a check that a read is not nil, with an expression that
// relies on it.
func (g *guardGen) guard(depth int) string {
	r := g.read(guardKind(g.choose(5)))
	other := g.boolExpr(depth + 1)
	n := len(g.guards)
	g.guards = append(g.guards, r.prefixes...)
	body := g.boolExpr(depth + 1)
	g.guards = g.guards[:n]
	switch g.choose(6) {
	case 1:
		return "(" + r.text + " == nil || " + body + ")"
	case 2:
		return "(" + r.text + " != nil ? " + body + " : " + other + ")"
	case 3:
		return "(" + r.text + " == nil ? " + other + " : " + body + ")"
	case 4:
		return "(!(" + r.text + " == nil) && " + body + ")"
	case 5:
		return "(nil != " + r.text + " and " + body + ")"
	}
	return "(" + r.text + " != nil && " + body + ")"
}

// indexed generates a check that a list has items, with an expression that
// reads its first one.
func (g *guardGen) indexed(depth int) string {
	r := g.read(guardList)
	l := r.text
	if r.mayNil {
		l = "(" + l + " ?? [])"
	}
	scope := 0
	if !strings.HasPrefix(l, "this") && !strings.HasPrefix(l, "(this") {
		scope = g.scope
	}
	other := g.boolExpr(depth + 1)
	n := len(g.bases)
	g.bases = append(g.bases, guardRead{text: l + "[0]", key: l + "[0]", kind: guardMsg, fields: guardInner, scope: scope})
	body := g.boolExpr(depth + 1)
	g.bases = g.bases[:n]
	switch g.choose(3) {
	case 1:
		return "(len(" + l + ") == 0 || " + body + ")"
	case 2:
		return "(len(" + l + ") > 0 ? " + body + " : " + other + ")"
	}
	return "(len(" + l + ") > 0 && " + body + ")"
}

// keyed generates a check that a map has a key, with an expression that
// reads its value.
func (g *guardGen) keyed(depth int) string {
	key := g.pick([]string{"'a'", "'b'"})
	other := g.boolExpr(depth + 1)
	value := "this.by_name[" + key + "]"
	if g.choose(4) == 0 {
		value = "this.by_name." + key[1:2]
	}
	n := len(g.bases)
	g.bases = append(g.bases, guardRead{text: value, key: value, kind: guardMsg, fields: guardInner})
	body := g.boolExpr(depth + 1)
	g.bases = g.bases[:n]
	if g.choose(2) == 0 {
		return "(" + key + " in this.by_name ? " + body + " : " + other + ")"
	}
	return "(" + key + " in this.by_name && " + body + ")"
}

var guardCmp = []string{"==", "!=", "<", "<=", ">", ">="}

func (g *guardGen) boolExpr(depth int) string {
	if depth >= guardMaxDepth {
		return g.boolAtom(depth)
	}
	switch g.choose(14) {
	case 3:
		return g.boolExpr(depth+1) + " && " + g.boolExpr(depth+1)
	case 4:
		return g.boolExpr(depth+1) + " || " + g.boolExpr(depth+1)
	case 5:
		return "!(" + g.boolExpr(depth+1) + ")"
	case 6:
		return "(" + g.boolExpr(depth+1) + " ? " + g.boolExpr(depth+1) + " : " + g.boolExpr(depth+1) + ")"
	case 7, 8, 9:
		return g.guard(depth)
	case 10, 11:
		return g.predicate(depth)
	case 12:
		if g.choose(3) == 2 {
			return g.keyed(depth)
		}
		return g.indexed(depth)
	}
	return g.boolAtom(depth)
}

func (g *guardGen) boolAtom(depth int) string {
	switch g.choose(12) {
	case 9:
		return g.uintCmp()
	case 10:
		return g.valuePredicate(depth)
	case 11:
		return g.aggregate(depth) + " " + g.pick(guardCmp) + " " + g.intExpr(depth)
	case 1:
		r := g.read(guardKind(g.choose(5)))
		if g.choose(2) == 0 {
			return r.text + " == nil"
		}
		return "nil != " + r.text
	case 2:
		return g.strExpr() + " " + g.pick([]string{"==", "!=", "startsWith", "endsWith", "contains"}) + " " + g.strExpr()
	case 3:
		kind := guardKind(g.choose(2))
		r := g.read(kind)
		other := g.pick(guardLiterals[kind])
		if g.choose(3) == 0 {
			other = g.read(kind).text
		}
		return r.text + " " + g.pick(guardCmp[:2]) + " " + other
	case 4:
		return g.value(guardTime) + " " + g.pick(guardCmp) + " " + g.pick(guardLiterals[guardTime])
	case 5:
		return g.value(guardDur) + " " + g.pick(guardCmp) + " " + g.pick(guardLiterals[guardDur])
	case 6:
		if g.choose(2) == 0 {
			return g.intExpr(depth) + " in [1, 2, 3]"
		}
		return g.strExpr() + " in ['a', 'ab']"
	case 7:
		return g.pick([]string{"true", "false"})
	}
	return g.intExpr(depth) + " " + g.pick(guardCmp) + " " + g.intExpr(depth)
}

// uintExpr generates an unsigned value, or a value of no static type that
// can hold one.
func (g *guardGen) uintExpr() string {
	switch g.choose(9) {
	case 1:
		return "(this.ou ?? 0)"
	case 2:
		return "this.ou"
	case 3:
		return "(first(this.us) ?? 0)"
	case 4:
		return "(max(this.us) ?? 1)"
	case 5:
		return "(len(this.us) > 0 ? this.us[0] : 0)"
	case 6:
		return "(this.ou ?? this.u)"
	case 7:
		return "min(this.u, " + g.pick(guardLiterals[guardInt]) + ")"
	}
	return "this.u"
}

// uintArith generates arithmetic on unsigned values, with ints and other
// unsigned values, and builtins over lists of them.
func (g *guardGen) uintArith() string {
	switch g.choose(8) {
	case 1:
		other := g.pick([]string{"1", "-1", "this.n", "this.u", "(this.ou ?? 0)", "9223372036854775807"})
		return "(" + g.uintExpr() + " " + g.pick([]string{"+", "-", "*"}) + " " + other + ")"
	case 2:
		return "(" + g.pick([]string{"0", "-1", "this.n"}) + " - " + g.uintExpr() + ")"
	case 3:
		return g.pick([]string{"-", "int"}) + "(" + g.uintExpr() + ")"
	case 4:
		return "sum(this.us" + g.pick([]string{"", ", #", ", # * 2", ", # + (this.ou ?? 0)", ", int(#)"}) + ")"
	case 5:
		return "sum([" + g.uintExpr() + ", " + g.pick(guardLiterals[guardInt]) + "])"
	case 6:
		return "len(uniq(" + g.pick([]string{"this.us", "this.vals", "(this.lv ?? [])", "[(this.ou ?? -1), this.u, 1]"}) + "))"
	case 7:
		return "(sortBy(this.us, " + g.pick([]string{"#", "int(#)", "# % 7", "this.ou ?? 0"}) + ")[0] ?? 0)"
	}
	return g.uintExpr() + " % " + g.pick([]string{"1", "2", "3", "7", "-7"})
}

// uintCmp generates a comparison of unsigned values with ints, and other
// unsigned values.
func (g *guardGen) uintCmp() string {
	switch g.choose(6) {
	case 1:
		return g.uintExpr() + " in this.us"
	case 2:
		return g.uintExpr() + " in [1, -1, 9223372036854775807]"
	case 3:
		return "this.ou " + g.pick(guardCmp[:2]) + " " + g.pick([]string{"nil", "0", "-1", "this.u"})
	case 4:
		return "(sort(this.us" + g.pick([]string{"", ", 'desc'"}) + ")[0] ?? 0) " + g.pick(guardCmp) + " " + g.uintExpr()
	}
	other := g.uintExpr()
	if g.choose(2) == 0 {
		other = g.pick([]string{"-1", "0", "1", "9223372036854775807"})
	}
	return g.uintExpr() + " " + g.pick(guardCmp) + " " + other
}

// valuePredicate generates a use of the items of a list of
// google.protobuf.Value, which can be null.
func (g *guardGen) valuePredicate(depth int) string {
	list := g.pick([]string{"this.vals", "(this.lv ?? [])", "this.lv"})
	item := g.pick([]string{"# == nil || # > 1", "(# ?? 0) > 1", "# > 1", "# != nil && # + 1 > 0"})
	switch g.choose(5) {
	case 1:
		return "len(" + list + ") > 0 && (" + list + "[0] ?? 0) " + g.pick(guardCmp) + " " + g.intExpr(depth+1)
	case 2:
		return "len(" + list + ") > 0 && " + list + "[0] > 0"
	case 3:
		return g.pick([]string{"max", "sum", "sort"}) + "(" + list + ") != nil"
	case 4:
		return "count(" + list + ", " + item + ") >= 0"
	}
	return g.pick([]string{"all", "any", "none"}) + "(" + list + ", " + item + ")"
}

// aggregate generates a builtin over a list literal, whose items can be
// nil, or a reduce.
func (g *guardGen) aggregate(depth int) string {
	items := func() string {
		n := 1 + g.choose(3)
		parts := make([]string, n)
		for i := range parts {
			parts[i] = g.intAtom(depth)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	switch g.choose(8) {
	case 1:
		return "(" + g.pick([]string{"max", "min"}) + "(" + items() + ") ?? 0)"
	case 2:
		return "int(" + g.pick([]string{"mean", "median"}) + "(" + items() + "))"
	case 3:
		return "(sort(" + items() + ")[0] ?? 0)"
	case 4:
		return "len(join([" + g.strExpr() + ", " + g.strExpr() + "]))"
	case 5:
		g.scope++
		body := g.pick([]string{"#acc + #.b", "#acc + (#.a ?? 0)", "#acc + #.a"})
		g.scope--
		return "reduce(" + g.list(depth) + ", " + body + ", 0)"
	case 6:
		return "(reduce(" + g.list(depth) + ", " + g.pick([]string{"#acc ?? #", "#acc"}) + ", nil)?.b ?? 0)"
	case 7:
		body := g.pick([]string{"#acc + #", "#acc * 2", "max(#acc, #)", "(#acc ?? 0) + (# ?? 0)"})
		list := "[" + g.value(guardInt) + ", " + g.intAtom(depth) + "]"
		if g.choose(2) == 0 {
			return "reduce(" + list + ", " + body + ", " + g.value(guardInt) + ")"
		}
		return "reduce(" + list + ", " + body + ")"
	}
	return "sum(" + items() + ")"
}

func (g *guardGen) strExpr() string {
	switch g.choose(7) {
	case 1, 2, 3:
		return g.value(guardStr)
	case 4:
		return "lower(" + g.value(guardStr) + ")"
	case 5:
		return "(" + g.value(guardStr) + " + " + g.pick(guardLiterals[guardStr]) + ")"
	}
	return g.pick(guardLiterals[guardStr])
}

func (g *guardGen) intExpr(depth int) string {
	if depth < guardMaxDepth {
		switch g.choose(12) {
		case 1:
			return "(" + g.intExpr(depth+1) + " + " + g.intExpr(depth+1) + ")"
		case 2:
			return "(" + g.intExpr(depth+1) + " * " + g.intExpr(depth+1) + ")"
		case 3:
			return "(" + g.intExpr(depth+1) + " - " + g.intExpr(depth+1) + ")"
		case 4:
			return "-(" + g.intExpr(depth+1) + ")"
		case 5:
			return "count(" + g.list(depth+1) + ", " + g.predicateBody(depth+1) + ")"
		}
	}
	return g.intAtom(depth)
}

func (g *guardGen) intAtom(depth int) string {
	switch g.choose(11) {
	case 9:
		if depth < guardMaxDepth {
			return g.aggregate(depth + 1)
		}
	case 10:
		return g.uintArith()
	case 1, 2, 3:
		return g.value(guardInt)
	case 4:
		if g.choose(2) == 0 {
			return "len(" + g.strExpr() + ")"
		}
		return "len(" + g.list(depth) + ")"
	case 5:
		return g.method(guardTime, "Year()", "Unix()")
	case 6:
		return g.method(guardDur, "Milliseconds()")
	case 7:
		if len(g.vars) > 0 {
			return g.pick(g.vars)
		}
	}
	return g.pick(guardLiterals[guardInt])
}

// method generates a call of a method of a time or duration.
func (g *guardGen) method(kind guardKind, methods ...string) string {
	r := g.read(kind)
	m := g.pick(methods)
	if !r.mayNil {
		return r.text + "." + m
	}
	switch g.choose(6) {
	case 1:
		return "(" + r.text + "?." + m + " ?? 0)"
	case 2:
		return r.text + "?." + m
	case 3:
		return r.text + "." + m
	}
	return "(" + r.text + " ?? " + g.pick(guardLiterals[kind]) + ")." + m
}

// guardBytes feeds message values; when they run out, fields are unset or
// zero and lists empty.
type guardBytes struct {
	data []byte
}

func (b *guardBytes) next() int {
	if len(b.data) == 0 {
		return 0
	}
	v := b.data[0]
	b.data = b.data[1:]
	return int(v)
}

var (
	guardUint64s = []uint64{0, 1, 7, math.MaxInt64, math.MaxInt64 + 1, math.MaxUint64}
	guardFloats  = []float64{0, 1, -1, 2.5, 100}
	guardInt32s  = []int64{0, 1, -1, 2, 3, 7, 100, -100, math.MaxInt32, math.MinInt32}
	guardInt64s  = []int64{0, 1, -1, 2, 3, 7, 1 << 62, math.MaxInt64, math.MinInt64, 1767225600}
	guardStrs    = []string{"", "a", "ab", "x", "xa", "A"}
)

// guardMessages returns messages of type md: with every field unset, with
// every field set, with lists of items with fields unset, and those built
// from data.
func guardMessages(md protoreflect.MessageDescriptor, data []byte) []*dynamicpb.Message {
	sources := []*guardBytes{{}, {data: []byte(strings.Repeat("\x01", 1024))}, {data: []byte(strings.Repeat("\x02", 1024))}}
	b := &guardBytes{data: data}
	for range 3 {
		if len(b.data) == 0 {
			break
		}
		sources = append(sources, b)
	}
	msgs := make([]*dynamicpb.Message, len(sources))
	for i, src := range sources {
		msgs[i] = dynamicpb.NewMessage(md)
		guardFill(msgs[i], src, 0)
	}
	return msgs
}

func guardFill(m protoreflect.Message, b *guardBytes, depth int) {
	fields := m.Descriptor().Fields()
	switch m.Descriptor().FullName() {
	case "google.protobuf.Value":
		// Expressions read Values as numbers, which they can compare and
		// add, or null.
		if b.next()%3 == 0 {
			m.Set(fields.ByName("null_value"), protoreflect.ValueOfEnum(0))
		} else {
			m.Set(fields.ByName("number_value"), protoreflect.ValueOfFloat64(guardFloats[b.next()%len(guardFloats)]))
		}
		return
	case "google.protobuf.ListValue":
		list := m.Mutable(fields.ByName("values")).List()
		for range b.next() % 3 {
			item := list.NewElement()
			guardFill(item.Message(), b, depth+1)
			list.Append(item)
		}
		return
	}
	for i := range fields.Len() {
		fd := fields.Get(i)
		inner := fd.Message() != nil && fd.Message().Name() == "Inner"
		switch {
		case fd.IsMap():
			entries := m.Mutable(fd).Map()
			for range b.next() % 3 {
				value := entries.NewValue()
				guardFill(value.Message(), b, depth+1)
				entries.Set(protoreflect.ValueOfString(guardStrs[1+b.next()%2]).MapKey(), value)
			}
		case fd.IsList():
			if depth >= 3 {
				continue
			}
			list := m.Mutable(fd).List()
			for range b.next() % 3 {
				if fd.Message() == nil {
					list.Append(protoreflect.ValueOfUint64(guardUint64s[b.next()%len(guardUint64s)]))
					continue
				}
				item := list.NewElement()
				guardFill(item.Message(), b, depth+1)
				list.Append(item)
			}
		case fd.HasPresence() && b.next()%2 == 0, inner && depth >= 3:
		case fd.Message() != nil:
			guardFill(m.Mutable(fd).Message(), b, depth+1)
		case fd.Kind() == protoreflect.Uint64Kind:
			m.Set(fd, protoreflect.ValueOfUint64(guardUint64s[b.next()%len(guardUint64s)]))
		case fd.Kind() == protoreflect.StringKind:
			m.Set(fd, protoreflect.ValueOfString(guardStrs[b.next()%len(guardStrs)]))
		case fd.Kind() == protoreflect.Int32Kind:
			m.Set(fd, protoreflect.ValueOfInt32(int32(guardInt32s[b.next()%len(guardInt32s)])))
		case fd.Kind() == protoreflect.Int64Kind:
			m.Set(fd, protoreflect.ValueOfInt64(guardInt64s[b.next()%len(guardInt64s)]))
		}
	}
}
