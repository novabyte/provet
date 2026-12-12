// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

// Package provet validates Protobuf messages against the rules
// declared with buf.validate options (Protovalidate), without CEL.
//
// It depends only on google.golang.org/protobuf, the generated buf.validate
// types and github.com/expr-lang/expr, which has no dependencies of its own.
// Provet is tested with Expr v1.18.1, the version its go.mod requires. A
// scheduled job also runs its tests and the conformance suite with the
// latest Expr release, since Provet runs Expr's compile steps itself and
// classifies its builtins, which a newer release can change.
//
//	v, err := provet.New(provet.WithServices(svc), provet.WithMaxViolations(100))
//	...
//	if err := v.Validate(ctx, msg); err != nil {
//		if verr, ok := errors.AsType[*provet.ValidationError](err); ok {
//			details := verr.ToProto() // buf.validate.Violations
//		}
//	}
//
// The package level Validate uses a shared Validator with the default
// options. New creates one with options (ValidatorOption), such as
// WithMessages or WithServices to compile rules up front, so a broken rule
// fails startup. New then reports the first error of each message type and
// of each field whose rules can't be built: the *CompilationError if there
// is only one, otherwise the distinct ones joined with errors.Join, which
// errors.AsType and errors.Is(err, ErrCompilation) still match. Options
// that are also an Option, such as WithFailFast, WithMaxViolations and
// WithNowFunc, can be given to New as defaults or to Validate for one call,
// which also takes WithFilter; FieldMaskFilter validates only what a
// partial update's field mask names.
//
// Validate takes the context of the call. It stops with the context's error
// once the context is done, checking between messages, list items and map
// entries, and custom rules, and every 128 iterations of custom rules. It
// passes the context to custom functions that take one; see WithFunction.
// WithMaxRuleIterations also caps how many iterations one evaluation of a
// custom rule may run: those of its predicates, and, inside predicates, the
// items of the lists and maps that builtins and operators walk.
//
// # Standard rules
//
// Every standard rule (string, bytes, numbers, enums, repeated, maps, Any,
// Duration, Timestamp, FieldMask, wrappers, required, ignore, oneofs) is
// implemented in Go. Violations carry the same rule IDs, field paths, rule
// paths and messages as Protovalidate. IPs and prefixes follow net/netip;
// URIs follow RFC 3986. Map entries are reported in key order, so violations
// come in a stable order and fail fast always reports the same one. This
// version implements the buf.validate schema at BSR commit 474a40234d2e, the
// version its go.mod requires.
//
// Rules it can't resolve are a compilation error, so none is skipped
// silently: unknown fields in the rules, predefined rule extensions missing
// from the extension type resolver (see WithExtensionTypeResolver), and
// standard rules this version doesn't implement, such as those of a newer
// buf.validate schema, including when another module of your build makes Go
// select newer buf.validate Go types. WithAllowUnknownRules skips them
// instead. CEL rules are a compilation error even then. Unlike
// Protovalidate, which fails when it validates a non-empty list,
// repeated.unique on message items is a compilation error.
//
// Timestamps and Durations are read as Protovalidate reads them: Timestamps
// with nanos out of range are normalized, and Durations are the sum of their
// seconds and nanos, clamped to the range of time.Duration. WithStrictTime
// reports such values, and those out of range, as violations instead, and
// doesn't check them against the other rules of their field.
//
// A message named like a well-known type (google.protobuf.Duration, Any,
// the wrappers, ...) must have that type's fields, as Provet reads them:
// otherwise every message type that refers to it, even through a field
// without rules, fails to compile.
//
// # Custom rules
//
// Custom rules are written in Expr (https://expr-lang.org), not CEL, and
// declared with the provet.v1 options from provetpb/v1/provet.proto (BSR
// module buf.build/provet/provet; Go types in package provetpbv1,
// github.com/novabyte/provet/provetpb/v1) in place of Protovalidate's CEL
// fields:
//
//	Protovalidate (CEL)                    Provet (Expr)
//	(buf.validate.field).cel               (provet.v1.field).expr
//	(buf.validate.field).cel_expression    (provet.v1.field).expression
//	….repeated.items.cel                   (provet.v1.field).items.expr
//	….map.keys.cel / ….map.values.cel      (provet.v1.field).keys.expr / .values.expr
//	(buf.validate.message).cel             (provet.v1.message).expr
//	(buf.validate.message).cel_expression  (provet.v1.message).expression
//	(buf.validate.predefined).cel          (provet.v1.predefined).expr
//
// For example:
//
//	import "buf/validate/validate.proto";
//	import "provetpb/v1/provet.proto";
//
//	string name = 1 [
//	    (buf.validate.field).string.max_len = 64,
//	    (provet.v1.field).expr = {
//	        id: "name.lowercase"
//	        message: "must be lowercase"
//	        expression: "this == lower(this)"
//	    }
//	];
//
// Rules that still use CEL fields are a compilation error, so none is
// skipped silently. Protovalidate tooling such as `buf lint` ignores the
// provet.v1 options, where it would reject Expr written in CEL fields. The
// options use provisional extension numbers, 51159 and 51160 from the
// private range, until registered ones replace them before v1.0.0. Don't
// generate Go code for provet.proto in your own builds (with buf's managed
// mode, disable go_package for buf.build/provet/provet): its types come
// from this module, and a second copy registers the same file and
// extensions, which protobuf-go rejects at init. Every rule needs an id,
// unique among the rules of its field (with those of its items, keys and
// values) or message, and items, keys and values only apply to repeated and
// map fields.
//
// Common CEL idioms in Expr:
//
//	CEL                          Expr
//	this.size() > 3              len(this) > 3
//	this.startsWith('a')         this startsWith 'a'
//	this.matches('^[a-z]+$')     this matches '^[a-z]+$'
//	has(this.end)                this.end != nil
//	this.e.a (e unset reads 0)   this.e?.a ?? 0
//	this.all(x, x > 0)           all(this, # > 0)
//	this.isEmail()               isEmail(this)
//	string(this) (bytes)         bytesToString(this)
//	uint(5)                      5
//	7 / 2 (integer division)     int(7 / 2), as / always divides as floats
//
// An expression returns a bool (false is a violation reported with the
// rule's message) or a string (non-empty is a violation with that message).
// Expressions are type checked when compiled: unknown functions, fields that
// don't exist (of `this` or of messages nested in it), operations on
// mismatched types and results whose type is known then and is neither bool
// nor string are compilation errors. In recursive message types, a message
// type that repeats on the way from `this` is an unchecked map[string]any,
// as are the messages beyond the first 1000 message types the type of
// `this` expands to: reading a field that doesn't exist from them isn't
// caught. Integer +, - and * on two ints or two uints fail with a
// RuntimeError when they overflow, as in CEL, rather than wrap around.
// Expressions whose analysis takes too much work, such as reduce calls
// nested many levels deep, are a compilation error too.
//
// Unsigned integers are numbers, also next to ints and values of unknown
// type: comparisons, %, in, .., indexes, slices, max, min and sort compare
// them as numbers, so 2^64-1 > 100 and 2^64-1 != -1. +, - and * on two
// uints give a uint and fail when it overflows; on a uint and an int they
// give the exact result as an int, and fail with a RuntimeError when an int
// can't hold it, so this.u64 + 0 fails for 2^64-1. sum adds as + does: a
// sum of uints is a uint, the sum of no items is 0, and overflows fail.
// int(x) fails for unsigned values above 2^63-1. Negating a value of
// unknown type that holds a uint gives an int or fails; negating an
// unsigned field is a compilation error. The bit functions read uints as
// numbers and fail on results an int can't hold, except bitshl, which drops
// the bits it shifts out of an int like Go's << and Expr's bitshl: it only
// fails on unsigned values above 2^63-1. sortBy can't order keys
// that can be unsigned (uints, or values of unknown type), which is a
// compilation error: sort by int(key) instead. uniq keeps the first of the
// items that are equal (==), in linear time; items that are lists, maps or
// messages are a compilation error. mean, median, and comparisons of a uint
// with a float go through float64, so like any float arithmetic they are
// exact only up to 2^53.
//
// Names starting with $ are reserved and can't be used. With the default
// clock, now is in UTC, and date(s) and date(s, layout) parse times in UTC.
// timezone, date with a time zone and the Local method are compilation
// errors, as their results depend on the host.
//
// # Unset fields
//
// Unlike CEL, which reads an unset field as its default value, Provet reads
// fields with presence (messages, wrappers, Timestamps, Durations, optional
// and oneof fields, and every singular field in proto2 and editions) as nil
// when they are unset. Such a field may be compared (`==` and `!=`; an
// unset field equals nil and nothing else), read through with ?. or given a
// default with ??. Any other use must follow a check that it is set, in the
// same expression:
//
//	this.e != nil && this.e.a > 0
//	this.e == nil || this.e.a > 0
//	this.limit != nil ? this.limit > 0 : true
//	all(this.items, #.e == nil || #.e.a > 0)
//
// Expressions that use such a field unguarded, such as this.e.a > 0 or
// this.limit > 0, are a compilation error, so a request that leaves a field
// unset can't make a rule fail when it runs. The same holds for other values
// that can be nil: map lookups, as the key can be missing (except m[#] in a
// predicate over keys(m), when the values of m can't be null, unlike those
// of a Struct or of a map of google.protobuf.Value), the items of
// google.protobuf.ListValue and Value, including those of repeated Value
// fields, the #acc of reduce, max and min of lists that can be empty, the
// builtins that return nil when they find nothing, such as find, first and
// findIndex, and the results of WithFunction functions whose return type
// can hold nil: interfaces such as any, pointers, maps, slices, functions
// and channels. The result of ?? has the shape of both of its sides:
// (this.e ?? {}).a can be nil, as {} has no field a, so it must be
// compared or checked first; write this.e?.a ?? 0 instead. Builtins that
// fail on nil items (sum and count without a predicate, sort, join, max,
// min, mean, median, fromPairs and unique) reject lists whose items can be
// nil. The check follows &&, ||, !, conditionals, variables declared with
// let and the # of predicates: to check the result of a function, declare
// it with let first. Methods, such as Year on a Timestamp, can't be called
// on a value that can be nil, even with ?.: check it first. $env can't be
// used.
//
// Rules can still fail with a RuntimeError when they run, for reasons other
// than unset fields: integer overflows, % by zero, indexes out of range,
// negative shift counts, bytesToString on invalid UTF-8, builtins such as
// date given input they can't parse, reduce over an empty list without an
// initial value, exceeding WithMaxRuleIterations, and errors returned by
// WithFunction functions. Values whose type is only known when the rule
// runs fail then where a known type would fail to compile: a result that is
// neither bool nor string, such as that of `this ?? true` on a
// google.protobuf.Value field, arguments of provet's functions of another
// type, such as isNan(this.v ?? 0.0) on a Value that holds a string, and
// unique or uniq over items they can't compare, such as
// google.protobuf.Value items that hold lists or structs.
//
// # Values
//
// Expressions see these variables:
//
//	this   the value being validated (the message for message rules)
//	now    the time of the Validate call, a time.Time (in UTC by default)
//	rules  for predefined rules: the rules message, such as StringRules
//	rule   for predefined rules: the value of the rule extension
//
// Values are converted to plain Go values: signed integers and enums to int,
// unsigned integers to uint, floats to float64, bytes to []byte, repeated
// fields to []any, maps to map[K]any, Timestamps to time.Time, Durations to
// time.Duration, wrappers to their value, Struct, Value and ListValue to
// JSON-like values, and other messages to map[string]any keyed by field name.
// Fields with presence are absent from that map, so they read as nil, when
// unset. Rules convert only what they read: a field only compared with nil
// is checked for presence, a nested message only gets the fields read from
// it, and the items of a list, or the values of a map, of messages only get
// the fields read from them: none when only len reads the list, or len,
// keys or in the map. Items and values are read by index or key, as in
// this.items[0].a, or by predicates that don't return them (all, any, none,
// one, count, sum, map, findIndex and findLastIndex), over the list or over
// values(m). This holds for the fields of `this` in message rules, and for
// `this` in rules on a list or map field. Using `this` as a whole, rather
// than through its fields, items or values, converts all of it.
// Custom rules need a 64-bit platform: where int is narrower than 64 bits,
// 64-bit integer fields would wrap when converted, so custom rules fail to
// compile with a CompilationError there. Standard rules don't depend on it.
//
// Besides Expr's builtins, expressions can call isEmail, isHostname, isIp,
// isIpPrefix, isUri, isUriRef, isHostAndPort, isNan, isInf and unique, with
// the arguments of their Protovalidate counterparts, and bytesToString, which
// converts UTF-8 bytes to a string like CEL's string(bytes) and fails on
// invalid UTF-8. isNan and isInf take a float, and the version of isIp and
// isIpPrefix and the sign of isInf an int: other kinds of numbers, such as
// an int field given to isNan or a uint version, are a compilation error,
// so convert them with float() or int(). Integer literals are taken as
// floats, as in isInf(1). unique takes a list of any type, such as that of
// split or .., and compares its items as CEL does: integers and floats as
// numbers, so [1, 1.0] isn't unique, NaN as equal to nothing, and bytes as
// never equal to strings. Its items must be strings, integers (enums
// included), unsigned integers, floats, bools or bytes: items of other types
// known when the rule compiles, such as Timestamps, Durations, messages,
// lists and maps, are a compilation error. WithFunction adds more, which
// can receive the context of the Validate call; New fails if one can't be
// called or would hide another function, a keyword or a variable.
//
// # Errors
//
// Validate returns a *ValidationError listing the violations, a
// *CompilationError naming the descriptor and rule that can't be built, a
// *RuntimeError naming the rule and field that failed, or the context's
// error. errors.Is matches them with ErrValidation, ErrCompilation and
// ErrRuntime; errors.AsType gives their details.
//
// These only change in a new major version from v1.0.0 on: the error types,
// their exported fields and methods, the sentinel errors, rule IDs, and the
// field and rule paths of violations. Before v1.0.0 they may change in a
// minor release, and CHANGELOG.md lists each change. The messages of
// standard rules follow Protovalidate's. The text of Error is meant for
// humans and may change in any release; match on the error type, sentinel or
// Violation.RuleID instead.
//
// A Violation has the field path and rule path as Paths, the rule ID and
// message, the field and rule descriptors, and the value that broke the
// rule. RuleValue and Rules return copies of the rule value and rules
// message, to word messages differently, for example to translate them.
// Callers may change violations and build their own, to report other
// failures in the same shape. ToProto converts violations to buf.validate
// messages for error details; each call returns new messages. The rule path
// of a custom field rule starts at its provet.v1 option, for example
// `[provet.v1.field].items.expr[0]`; predefined rules keep Protovalidate's
// path to the extension, such as `string.[acme.lowercase]`, and message
// rules have none.
//
// # Compilation
//
// Rules are compiled once per message type, on first use or in New, and
// cached without locks on the read path. Message types without rules,
// including those only nested in validated messages, are not visited. A
// Validator keeps the plan of every message type it has seen for its
// lifetime, keyed by descriptor: if you build descriptors at run time, for
// example from a schema registry, use a Validator per schema version rather
// than the package level Validate.
//
// Standard rules allocate nothing on valid scalar fields, Timestamps and
// Durations included, now-relative rules too. Repeated and map fields
// allocate only inside protoreflect, plus a set for repeated.unique over 16
// items and a buffer for maps over 1024 entries. Custom rules allocate the
// values they convert and what Expr allocates to run.
package provet
