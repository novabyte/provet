// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// check is one compiled standard rule. ok reports whether a value passes;
// the violation message is formatted once, at compile time.
type check[T any] struct {
	site    *site
	msg     string
	ruleVal protoreflect.Value
	ok      func(st *state, v T) bool
}

// checks applies the standard rules of one rules message to a value, which
// get converts once for all of them.
type checks[T any] struct {
	get  func(protoreflect.Value) T
	list []check[T]
}

func (r *checks[T]) check(st *state, val protoreflect.Value) {
	v := r.get(val)
	for i := range r.list {
		if ch := &r.list[i]; !ch.ok(st, v) {
			if st.add(ch.site, ch.msg, val, ch.ruleVal); st.stop() {
				return
			}
		}
	}
}

// add appends the rule name, reported with the rule ID "<type>.<name>".
func (r *checks[T]) add(c *ruleCtx, name protoreflect.Name, msg string, ruleVal protoreflect.Value, ok func(*state, T) bool) {
	r.addID(c, c.typeName+"."+string(name), name, msg, ruleVal, ok)
}

// addID appends the rule name, reported with the given rule ID.
func (r *checks[T]) addID(c *ruleCtx, id string, name protoreflect.Name, msg string, ruleVal protoreflect.Value, ok func(*state, T) bool) {
	r.list = append(r.list, check[T]{site: c.site(id, name), msg: msg, ruleVal: ruleVal, ok: ok})
}

func (r *checks[T]) orNil() valueRule {
	if len(r.list) == 0 {
		return nil
	}
	return r
}

// ruleCtx compiles one rules message, such as the StringRules of a field.
type ruleCtx struct {
	// fd is the field whose values the rules check: the value field of
	// wrappers, otherwise field.
	fd protoreflect.FieldDescriptor
	// field is the field the rules are declared on.
	field protoreflect.FieldDescriptor
	// item is set when the rules check one item of fd, a list.
	item bool
	// prefix is the rule path up to and including the rules type, such as
	// [repeated, items, string].
	prefix   Path
	typeName string
	msg      protoreflect.Message
	// used lists the rules compiled so far; any other rule that is set is
	// unsupported.
	used []protoreflect.Name
	// allowUnknown skips unsupported rules; see WithAllowUnknownRules.
	allowUnknown bool
}

func (c *ruleCtx) ruleField(name protoreflect.Name) protoreflect.FieldDescriptor {
	return c.msg.Descriptor().Fields().ByName(name)
}

// take reports whether the rule is set, marking it as handled.
func (c *ruleCtx) take(name protoreflect.Name) bool {
	if fd := c.ruleField(name); fd == nil || !c.msg.Has(fd) {
		return false
	}
	c.used = append(c.used, name)
	return true
}

// handled marks rules compiled elsewhere, such as the item rules of
// repeated fields, as handled.
func (c *ruleCtx) handled(names ...protoreflect.Name) {
	c.used = append(c.used, names...)
}

func (c *ruleCtx) get(name protoreflect.Name) protoreflect.Value {
	return c.msg.Get(c.ruleField(name))
}

// ruleList returns the elements of the repeated rule name of c, converted by
// get.
func ruleList[T any](c *ruleCtx, name protoreflect.Name, get func(protoreflect.Value) T) []T {
	l := c.get(name).List()
	out := make([]T, l.Len())
	for i := range out {
		out[i] = get(l.Get(i))
	}
	return out
}

func (c *ruleCtx) site(id string, name protoreflect.Name) *site {
	desc := c.ruleField(name)
	return &site{id: id, path: append(slices.Clip(c.prefix), FieldElement(desc)), desc: desc, fd: c.field, rules: c.msg}
}

func (c *ruleCtx) compile() ([]valueRule, error) {
	var rule valueRule
	var err error
	switch c.msg.Descriptor().Name() {
	case "FloatRules", "DoubleRules":
		rule = compileNumeric(c, protoreflect.Value.Float, formatFloat)
	case "Int32Rules", "Int64Rules", "SInt32Rules", "SInt64Rules", "SFixed32Rules", "SFixed64Rules":
		rule = compileNumeric(c, protoreflect.Value.Int, func(v int64) string { return strconv.FormatInt(v, 10) })
	case "UInt32Rules", "UInt64Rules", "Fixed32Rules", "Fixed64Rules":
		rule = compileNumeric(c, protoreflect.Value.Uint, func(v uint64) string { return strconv.FormatUint(v, 10) })
	case "BoolRules":
		rule = compileBool(c)
	case "StringRules":
		rule, err = compileString(c)
	case "BytesRules":
		rule, err = compileBytes(c)
	case "EnumRules":
		rule = compileEnum(c)
	case "RepeatedRules":
		rule, err = compileRepeated(c)
	case "MapRules":
		rule = compileMap(c)
	case "AnyRules":
		rule = compileAny(c)
	case "DurationRules":
		rule = compileDuration(c)
	case "TimestampRules":
		rule = compileTimestamp(c)
	case "FieldMaskRules":
		rule = compileFieldMask(c)
	}
	if err != nil {
		return nil, err
	}
	// Rules this implementation doesn't know must fail loudly, not be skipped,
	// unless WithAllowUnknownRules is set.
	for fd := range c.msg.Range {
		if !c.allowUnknown && !fd.IsExtension() && fd.Name() != "example" && !slices.Contains(c.used, fd.Name()) {
			return nil, compileErr(c.field, "", "unsupported rule %s", fd.FullName())
		}
	}
	if rule == nil {
		return nil, nil
	}
	return []valueRule{rule}, nil
}

// bound is one side of a range rule.
type bound byte

const (
	boundNone   bound = iota
	boundOpen         // gt or lt
	boundClosed       // gte or lte
)

// addRange compiles the gt/gte/lt/lte rules into one check with the rule IDs
// and messages of Protovalidate, such as "int32.gt_lt" and "must be greater
// than 1 and less than 5". A range whose lower bound is above its upper bound
// is exclusive: values between the bounds fail. cmp reports false for
// unordered values (NaN), which always fail.
func (r *checks[T]) addRange(c *ruleCtx, get func(protoreflect.Value) T, cmp func(a, b T) (int, bool), format func(T) string) {
	var lower, upper bound
	var loName, hiName protoreflect.Name
	switch {
	case c.take("gt"):
		lower, loName = boundOpen, "gt"
	case c.take("gte"):
		lower, loName = boundClosed, "gte"
	}
	switch {
	case c.take("lt"):
		upper, hiName = boundOpen, "lt"
	case c.take("lte"):
		upper, hiName = boundClosed, "lte"
	}
	if lower == boundNone && upper == boundNone {
		return
	}
	var lo, hi T
	var loMsg, hiMsg string
	if lower != boundNone {
		lo = get(c.get(loName))
		loMsg = "greater than " + format(lo)
		if lower == boundClosed {
			loMsg = "greater than or equal to " + format(lo)
		}
	}
	if upper != boundNone {
		hi = get(c.get(hiName))
		hiMsg = "less than " + format(hi)
		if upper == boundClosed {
			hiMsg = "less than or equal to " + format(hi)
		}
	}
	unordered := func(v T) bool {
		_, ok := cmp(v, v)
		return !ok
	}
	loOpen, hiOpen := lower == boundOpen, upper == boundOpen
	// aboveLo and belowHi report whether v satisfies each bound; both are
	// false for unordered values.
	aboveLo := func(v T) bool {
		order, ok := cmp(v, lo)
		return ok && (order > 0 || !loOpen && order == 0)
	}
	belowHi := func(v T) bool {
		order, ok := cmp(v, hi)
		return ok && (order < 0 || !hiOpen && order == 0)
	}

	name, id, msg := loName, string(loName), "must be "+loMsg
	var ok func(*state, T) bool
	switch {
	case lower == boundNone:
		name, id, msg = hiName, string(hiName), "must be "+hiMsg
		ok = func(_ *state, v T) bool { return belowHi(v) }
		if unordered(hi) {
			ok = func(_ *state, v T) bool { return !unordered(v) }
		}
	case upper == boundNone:
		ok = func(_ *state, v T) bool { return aboveLo(v) }
		if unordered(lo) {
			ok = func(_ *state, v T) bool { return !unordered(v) }
		}
	default:
		id += "_" + string(hiName)
		switch order, ordered := cmp(hi, lo); {
		case ordered && order >= 0:
			msg += " and " + hiMsg
			ok = func(_ *state, v T) bool { return aboveLo(v) && belowHi(v) }
		case ordered:
			id += "_exclusive"
			msg += " or " + hiMsg
			ok = func(_ *state, v T) bool { return !unordered(v) && (aboveLo(v) || belowHi(v)) }
		default:
			// Unordered bounds (NaN) never match, as in Protovalidate.
			return
		}
	}
	r.addID(c, c.typeName+"."+id, name, msg, c.get(name), ok)
}

// addConst adds the const rule shared by most rule types.
func addConst[T comparable](r *checks[T], c *ruleCtx, get func(protoreflect.Value) T, format func(T) string) {
	if c.take("const") {
		want := get(c.get("const"))
		r.add(c, "const", "must equal "+format(want), c.get("const"), func(_ *state, v T) bool { return v == want })
	}
}

// addInLists adds the in and not_in rules shared by most rule types.
func addInLists[T comparable](r *checks[T], c *ruleCtx, get func(protoreflect.Value) T, format func(T) string) {
	if c.take("in") {
		vals := ruleList(c, "in", get)
		in := inSet(vals)
		r.add(c, "in", "must be in list "+formatList(vals, format), c.get("in"), func(_ *state, v T) bool { return in(v) })
	}
	if c.take("not_in") {
		vals := ruleList(c, "not_in", get)
		in := inSet(vals)
		r.add(c, "not_in", "must not be in list "+formatList(vals, format), c.get("not_in"), func(_ *state, v T) bool { return !in(v) })
	}
}

// shortList is the length up to which membership tests scan a list instead
// of building a set.
const shortList = 16

// inSet returns a membership test for vals. Like ==, it never matches NaN.
func inSet[T comparable](vals []T) func(T) bool {
	if len(vals) <= shortList {
		return func(v T) bool { return slices.Contains(vals, v) }
	}
	set := make(map[T]struct{}, len(vals))
	for _, v := range vals {
		set[v] = struct{}{}
	}
	return func(v T) bool {
		_, ok := set[v]
		return ok
	}
}

// bytesInSet is inSet for byte slices.
func bytesInSet(vals [][]byte) func([]byte) bool {
	if len(vals) <= shortList {
		return func(v []byte) bool {
			return slices.ContainsFunc(vals, func(b []byte) bool { return bytes.Equal(b, v) })
		}
	}
	set := make(map[string]struct{}, len(vals))
	for _, v := range vals {
		set[string(v)] = struct{}{}
	}
	return func(v []byte) bool {
		_, ok := set[string(v)]
		return ok
	}
}

func formatList[T any](vals []T, format func(T) string) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = format(v)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func identity[T any](v T) T { return v }

func formatFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// compareNumbers orders two numbers; it reports false if either is NaN.
func compareNumbers[T int64 | uint64 | float64](a, b T) (int, bool) {
	switch {
	case a < b:
		return -1, true
	case a > b:
		return 1, true
	case a == b:
		return 0, true
	}
	return 0, false
}

func compileNumeric[T int64 | uint64 | float64](c *ruleCtx, get func(protoreflect.Value) T, format func(T) string) valueRule {
	r := &checks[T]{get: get}
	addConst(r, c, get, format)
	r.addRange(c, get, compareNumbers, format)
	addInLists(r, c, get, format)
	if c.take("finite") && c.get("finite").Bool() {
		r.add(c, "finite", "must be finite", protoreflect.ValueOfBool(true), func(_ *state, v T) bool {
			f := float64(v)
			return !math.IsNaN(f) && !math.IsInf(f, 0)
		})
	}
	return r.orNil()
}

func compileBool(c *ruleCtx) valueRule {
	r := &checks[bool]{get: protoreflect.Value.Bool}
	addConst(r, c, protoreflect.Value.Bool, strconv.FormatBool)
	return r.orNil()
}

func compileEnum(c *ruleCtx) valueRule {
	r := &checks[int64]{get: func(v protoreflect.Value) int64 { return int64(v.Enum()) }}
	format := func(v int64) string { return strconv.FormatInt(v, 10) }
	// Rule values are int32 fields, unlike the enum values they check.
	addConst(r, c, protoreflect.Value.Int, format)
	if c.take("defined_only") && c.get("defined_only").Bool() {
		values := c.fd.Enum().Values()
		r.add(c, "defined_only", "value must be one of the defined enum values", protoreflect.ValueOfBool(true),
			func(_ *state, v int64) bool { return values.ByNumber(protoreflect.EnumNumber(v)) != nil })
	}
	addInLists(r, c, protoreflect.Value.Int, format)
	return r.orNil()
}

// stringFormats are the well-known string formats: the check, the message
// for invalid values and, unless empty values are checked like any other,
// the message for empty values.
var stringFormats = map[protoreflect.Name]struct {
	ok         func(string) bool
	msg, empty string
}{
	"email":               {isEmail, "must be a valid email address", "value is empty, which is not a valid email address"},
	"hostname":            {isHostname, "must be a valid hostname", "value is empty, which is not a valid hostname"},
	"ip":                  {func(s string) bool { return isIP(s, 0) }, "must be a valid IP address", "value is empty, which is not a valid IP address"},
	"ipv4":                {func(s string) bool { return isIP(s, 4) }, "must be a valid IPv4 address", "value is empty, which is not a valid IPv4 address"},
	"ipv6":                {func(s string) bool { return isIP(s, 6) }, "must be a valid IPv6 address", "value is empty, which is not a valid IPv6 address"},
	"uri":                 {isURI, "must be a valid URI", "value is empty, which is not a valid URI"},
	"uri_ref":             {isURIRef, "must be a valid URI Reference", ""},
	"address":             {func(s string) bool { return isHostname(s) || isIP(s, 0) }, "must be a valid hostname, or ip address", "value is empty, which is not a valid hostname, or ip address"},
	"uuid":                {isUUID, "must be a valid UUID", "value is empty, which is not a valid UUID"},
	"tuuid":               {isTUUID, "must be a valid trimmed UUID", "value is empty, which is not a valid trimmed UUID"},
	"ip_with_prefixlen":   {func(s string) bool { return isIPPrefix(s, 0, false) }, "must be a valid IP prefix", "value is empty, which is not a valid IP prefix"},
	"ipv4_with_prefixlen": {func(s string) bool { return isIPPrefix(s, 4, false) }, "must be a valid IPv4 address with prefix length", "value is empty, which is not a valid IPv4 address with prefix length"},
	"ipv6_with_prefixlen": {func(s string) bool { return isIPPrefix(s, 6, false) }, "must be a valid IPv6 address with prefix length", "value is empty, which is not a valid IPv6 address with prefix length"},
	"ip_prefix":           {func(s string) bool { return isIPPrefix(s, 0, true) }, "must be a valid IP prefix", "value is empty, which is not a valid IP prefix"},
	"ipv4_prefix":         {func(s string) bool { return isIPPrefix(s, 4, true) }, "must be a valid IPv4 prefix", "value is empty, which is not a valid IPv4 prefix"},
	"ipv6_prefix":         {func(s string) bool { return isIPPrefix(s, 6, true) }, "must be a valid IPv6 prefix", "value is empty, which is not a valid IPv6 prefix"},
	"host_and_port":       {func(s string) bool { return isHostAndPort(s, true) }, "must be a valid host (hostname or IP address) and port pair", "value is empty, which is not a valid host and port pair"},
	"ulid":                {isULID, "must be a valid ULID", "value is empty, which is not a valid ULID"},
	"protobuf_fqn":        {func(s string) bool { return isProtobufFQN(s, false) }, "must be a valid fully-qualified Protobuf name", "value is empty, which is not a valid fully-qualified Protobuf name"},
	"protobuf_dot_fqn":    {func(s string) bool { return isProtobufFQN(s, true) }, "must be a valid fully-qualified Protobuf name with a leading dot", "value is empty, which is not a valid fully-qualified Protobuf name with a leading dot"},
}

// sizeRule is a length rule: ok compares the length of a value with the
// rule value want, and msg formats want into the violation message.
type sizeRule[T any] struct {
	name protoreflect.Name
	msg  string
	ok   func(v T, want uint64) bool
}

func addSizes[T any](r *checks[T], c *ruleCtx, rules ...sizeRule[T]) {
	for _, rule := range rules {
		if c.take(rule.name) {
			want, ok := c.get(rule.name).Uint(), rule.ok
			r.add(c, rule.name, fmt.Sprintf(rule.msg, want), c.get(rule.name), func(_ *state, v T) bool { return ok(v, want) })
		}
	}
}

// sized adapts a comparison of lengths to values measured by size.
func sized[T any](size func(T) int, cmp func(n, want uint64) bool) func(T, uint64) bool {
	return func(v T, want uint64) bool { return cmp(uint64(size(v)), want) }
}

func sizeEq(n, want uint64) bool { return n == want }
func sizeGe(n, want uint64) bool { return n >= want }
func sizeLe(n, want uint64) bool { return n <= want }

// The rune length rules only count runes when the byte length can't decide:
// a string of n bytes has between n/4 and n runes.

func runesEq(s string, want uint64) bool {
	n := uint64(len(s))
	return n >= want && n/4 <= want && uint64(utf8.RuneCountInString(s)) == want
}

func runesGe(s string, want uint64) bool {
	n := uint64(len(s))
	return n >= want && (n/4 >= want || uint64(utf8.RuneCountInString(s)) >= want)
}

func runesLe(s string, want uint64) bool {
	n := uint64(len(s))
	return n <= want || n/4 <= want && uint64(utf8.RuneCountInString(s)) <= want
}

func compileString(c *ruleCtx) (valueRule, error) {
	r := &checks[string]{get: protoreflect.Value.String}
	addConst(r, c, protoreflect.Value.String, func(s string) string { return "`" + s + "`" })
	strlen := func(s string) int { return len(s) }
	addSizes(r, c,
		sizeRule[string]{"len", "must be %d characters", runesEq},
		sizeRule[string]{"min_len", "must be at least %d characters", runesGe},
		sizeRule[string]{"max_len", "must be at most %d characters", runesLe},
		sizeRule[string]{"len_bytes", "must be %d bytes", sized(strlen, sizeEq)},
		sizeRule[string]{"min_bytes", "must be at least %d bytes", sized(strlen, sizeGe)},
		sizeRule[string]{"max_bytes", "must be at most %d bytes", sized(strlen, sizeLe)})
	if c.take("pattern") {
		pattern := c.get("pattern").String()
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, compileErr(c.field, "", "invalid string.pattern: %w", err)
		}
		r.add(c, "pattern", "does not match regex pattern `"+pattern+"`", c.get("pattern"), func(_ *state, v string) bool { return re.MatchString(v) })
	}
	for _, sub := range []struct {
		name protoreflect.Name
		msg  string
		ok   func(s, sub string) bool
	}{
		{"prefix", "does not have prefix `%s`", strings.HasPrefix},
		{"suffix", "does not have suffix `%s`", strings.HasSuffix},
		{"contains", "does not contain substring `%s`", strings.Contains},
		{"not_contains", "contains substring `%s`", func(s, sub string) bool { return !strings.Contains(s, sub) }},
	} {
		if c.take(sub.name) {
			want, ok := c.get(sub.name).String(), sub.ok
			r.add(c, sub.name, fmt.Sprintf(sub.msg, want), c.get(sub.name), func(_ *state, v string) bool { return ok(v, want) })
		}
	}
	addInLists(r, c, protoreflect.Value.String, identity)
	c.handled("strict")
	wk := c.msg.WhichOneof(c.msg.Descriptor().Oneofs().ByName("well_known"))
	if wk == nil {
		return r.orNil(), nil
	}
	if _, ok := stringFormats[wk.Name()]; ok || wk.Name() == "well_known_regex" {
		c.take(wk.Name())
	}
	if wk.Name() == "well_known_regex" {
		addHeaderRegex(r, c)
	} else if f, ok := stringFormats[wk.Name()]; ok && c.get(wk.Name()).Bool() {
		on := protoreflect.ValueOfBool(true)
		if f.empty != "" {
			r.addID(c, "string."+string(wk.Name())+"_empty", wk.Name(), f.empty, on, func(_ *state, v string) bool { return v != "" })
		}
		valid, skipEmpty := f.ok, f.empty != ""
		r.add(c, wk.Name(), f.msg, on, func(_ *state, v string) bool { return skipEmpty && v == "" || valid(v) })
	}
	return r.orNil(), nil
}

func addHeaderRegex(r *checks[string], c *ruleCtx) {
	strict := !c.msg.Has(c.ruleField("strict")) || c.get("strict").Bool()
	ruleVal := c.get("well_known_regex")
	switch validate.KnownRegex(ruleVal.Enum()) {
	case validate.KnownRegex_KNOWN_REGEX_HTTP_HEADER_NAME:
		r.addID(c, "string.well_known_regex.header_name_empty", "well_known_regex", "value is empty, which is not a valid HTTP header name", ruleVal,
			func(_ *state, v string) bool { return v != "" })
		r.addID(c, "string.well_known_regex.header_name", "well_known_regex", "must be a valid HTTP header name", ruleVal,
			func(_ *state, v string) bool { return v == "" || isHeaderName(v, strict) })
	case validate.KnownRegex_KNOWN_REGEX_HTTP_HEADER_VALUE:
		r.addID(c, "string.well_known_regex.header_value", "well_known_regex", "must be a valid HTTP header value", ruleVal,
			func(_ *state, v string) bool { return isHeaderValue(v, strict) })
	}
}

var errNotUTF8 = errors.New("value must be valid UTF-8")

// bytesFormats are the well-known bytes formats, checked by length.
var bytesFormats = map[protoreflect.Name]struct {
	sizes      []int
	msg, empty string
}{
	"ip":   {[]int{4, 16}, "must be a valid IP address", "value is empty, which is not a valid IP address"},
	"ipv4": {[]int{4}, "must be a valid IPv4 address", "value is empty, which is not a valid IPv4 address"},
	"ipv6": {[]int{16}, "must be a valid IPv6 address", "value is empty, which is not a valid IPv6 address"},
	"uuid": {[]int{16}, "must be a valid UUID", "value is empty, which is not a valid UUID"},
}

func compileBytes(c *ruleCtx) (valueRule, error) {
	r := &checks[[]byte]{get: protoreflect.Value.Bytes}
	if c.take("const") {
		want := c.get("const").Bytes()
		r.add(c, "const", fmt.Sprintf("must be %x", want), c.get("const"), func(_ *state, v []byte) bool { return bytes.Equal(v, want) })
	}
	size := func(v []byte) int { return len(v) }
	addSizes(r, c,
		sizeRule[[]byte]{"len", "must be %d bytes", sized(size, sizeEq)},
		sizeRule[[]byte]{"min_len", "must be at least %d bytes", sized(size, sizeGe)},
		sizeRule[[]byte]{"max_len", "must be at most %d bytes", sized(size, sizeLe)})
	if c.take("pattern") {
		pattern := c.get("pattern").String()
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, compileErr(c.field, "", "invalid bytes.pattern: %w", err)
		}
		r.add(c, "pattern", "must match regex pattern `"+pattern+"`", c.get("pattern"), func(st *state, v []byte) bool {
			if !utf8.Valid(v) {
				st.failRuntime("bytes.pattern", errNotUTF8)
				return true
			}
			return re.Match(v)
		})
	}
	for _, affix := range []struct {
		name protoreflect.Name
		msg  string
		ok   func(b, sub []byte) bool
	}{
		{"prefix", "does not have prefix %x", bytes.HasPrefix},
		{"suffix", "does not have suffix %x", bytes.HasSuffix},
		{"contains", "does not contain %x", bytes.Contains},
	} {
		if c.take(affix.name) {
			want, ok := c.get(affix.name).Bytes(), affix.ok
			r.add(c, affix.name, fmt.Sprintf(affix.msg, want), c.get(affix.name), func(_ *state, v []byte) bool { return ok(v, want) })
		}
	}
	raw := func(b []byte) string { return string(b) }
	if c.take("in") {
		vals := ruleList(c, "in", protoreflect.Value.Bytes)
		in := bytesInSet(vals)
		r.add(c, "in", "must be in list "+formatList(vals, raw), c.get("in"), func(_ *state, v []byte) bool { return in(v) })
	}
	if c.take("not_in") {
		vals := ruleList(c, "not_in", protoreflect.Value.Bytes)
		in := bytesInSet(vals)
		r.add(c, "not_in", "must not be in list "+formatList(vals, raw), c.get("not_in"), func(_ *state, v []byte) bool { return !in(v) })
	}
	if wk := c.msg.WhichOneof(c.msg.Descriptor().Oneofs().ByName("well_known")); wk != nil {
		f, ok := bytesFormats[wk.Name()]
		if ok {
			c.take(wk.Name())
		}
		if ok && c.get(wk.Name()).Bool() {
			on := protoreflect.ValueOfBool(true)
			r.addID(c, "bytes."+string(wk.Name())+"_empty", wk.Name(), f.empty, on, func(_ *state, v []byte) bool { return len(v) > 0 })
			r.add(c, wk.Name(), f.msg, on, func(_ *state, v []byte) bool { return len(v) == 0 || slices.Contains(f.sizes, len(v)) })
		}
	}
	return r.orNil(), nil
}

func compileRepeated(c *ruleCtx) (valueRule, error) {
	r := &checks[protoreflect.List]{get: protoreflect.Value.List}
	c.handled("items")
	addSizes(r, c,
		sizeRule[protoreflect.List]{"min_items", "must contain at least %d item(s)", sized(protoreflect.List.Len, sizeGe)},
		sizeRule[protoreflect.List]{"max_items", "must contain no more than %d item(s)", sized(protoreflect.List.Len, sizeLe)})
	if c.take("unique") && c.get("unique").Bool() {
		if c.fd.Message() != nil {
			return nil, compileErr(c.field, "", "repeated.unique only supports scalar and enum items")
		}
		unique := uniqueFunc(c.fd.Kind())
		r.add(c, "unique", "repeated value must contain unique items", protoreflect.ValueOfBool(true),
			func(_ *state, l protoreflect.List) bool { return unique(l) })
	}
	return r.orNil(), nil
}

func uniqueFunc(kind protoreflect.Kind) func(protoreflect.List) bool {
	switch kind {
	case protoreflect.BoolKind:
		return func(l protoreflect.List) bool { return isUnique(l, protoreflect.Value.Bool) }
	case protoreflect.EnumKind:
		return func(l protoreflect.List) bool { return isUnique(l, protoreflect.Value.Enum) }
	case protoreflect.StringKind:
		return func(l protoreflect.List) bool { return isUnique(l, protoreflect.Value.String) }
	case protoreflect.BytesKind:
		return isUniqueBytes
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		return func(l protoreflect.List) bool { return isUnique(l, protoreflect.Value.Float) }
	case protoreflect.Uint32Kind, protoreflect.Uint64Kind, protoreflect.Fixed32Kind, protoreflect.Fixed64Kind:
		return func(l protoreflect.List) bool { return isUnique(l, protoreflect.Value.Uint) }
	default:
		return func(l protoreflect.List) bool { return isUnique(l, protoreflect.Value.Int) }
	}
}

// isUnique reports whether a list has no repeated values. Short lists are
// compared pairwise, from a copy on the stack, so they don't allocate a set.
func isUnique[T comparable](l protoreflect.List, get func(protoreflect.Value) T) bool {
	n := l.Len()
	if n < 2 {
		return true
	}
	if n <= shortList {
		var buf [shortList]T
		vals := buf[:0]
		for i := range n {
			v := get(l.Get(i))
			if slices.Contains(vals, v) {
				return false
			}
			vals = append(vals, v)
		}
		return true
	}
	seen := make(map[T]struct{}, n)
	for i := range n {
		v := get(l.Get(i))
		if _, ok := seen[v]; ok {
			return false
		}
		seen[v] = struct{}{}
	}
	return true
}

// isUniqueBytes is isUnique for bytes.
func isUniqueBytes(l protoreflect.List) bool {
	n := l.Len()
	if n < 2 {
		return true
	}
	if n <= shortList {
		var buf [shortList][]byte
		vals := buf[:0]
		for i := range n {
			v := l.Get(i).Bytes()
			for _, seen := range vals {
				if bytes.Equal(seen, v) {
					return false
				}
			}
			vals = append(vals, v)
		}
		return true
	}
	seen := make(map[string]struct{}, n)
	for i := range n {
		v := l.Get(i).Bytes()
		if _, ok := seen[string(v)]; ok {
			return false
		}
		seen[string(v)] = struct{}{}
	}
	return true
}

func compileMap(c *ruleCtx) valueRule {
	r := &checks[protoreflect.Map]{get: protoreflect.Value.Map}
	c.handled("keys", "values")
	addSizes(r, c,
		sizeRule[protoreflect.Map]{"min_pairs", "map must be at least %d entries", sized(protoreflect.Map.Len, sizeGe)},
		sizeRule[protoreflect.Map]{"max_pairs", "map must be at most %d entries", sized(protoreflect.Map.Len, sizeLe)})
	return r.orNil()
}

func compileAny(c *ruleCtx) valueRule {
	typeURL := c.fd.Message().Fields().ByName("type_url")
	r := &checks[string]{get: func(v protoreflect.Value) string { return v.Message().Get(typeURL).String() }}
	if c.take("in") {
		in := inSet(ruleList(c, "in", protoreflect.Value.String))
		r.add(c, "in", "type URL must be in the allow list", c.get("in"), func(_ *state, v string) bool { return in(v) })
	}
	if c.take("not_in") {
		in := inSet(ruleList(c, "not_in", protoreflect.Value.String))
		r.add(c, "not_in", "type URL must not be in the block list", c.get("not_in"), func(_ *state, v string) bool { return !in(v) })
	}
	return r.orNil()
}

func compileDuration(c *ruleCtx) valueRule {
	r := &checks[time.Duration]{get: timeFieldsOf(c.fd.Message()).duration}
	addConst(r, c, durationOf, formatDuration)
	r.addRange(c, durationOf, compareDurations, formatDuration)
	addInLists(r, c, durationOf, formatDuration)
	return r.orNil()
}

func compileTimestamp(c *ruleCtx) valueRule {
	r := &checks[instant]{get: timeFieldsOf(c.fd.Message()).timestamp}
	addConst(r, c, timestampOf, formatTimestamp)
	r.addRange(c, timestampOf, compareInstants, formatTimestamp)
	if c.take("lt_now") && c.get("lt_now").Bool() {
		r.add(c, "lt_now", "must be less than now", c.get("lt_now"), func(st *state, v instant) bool {
			order, _ := compareInstants(v, instantOfTime(st.currentTime()))
			return order <= 0
		})
	}
	if c.take("gt_now") && c.get("gt_now").Bool() {
		r.add(c, "gt_now", "must be greater than now", c.get("gt_now"), func(st *state, v instant) bool {
			order, _ := compareInstants(v, instantOfTime(st.currentTime()))
			return order >= 0
		})
	}
	if c.take("within") {
		within := durationOf(c.get("within"))
		r.add(c, "within", "must be within "+formatDuration(within)+" of now", c.get("within"), func(st *state, v instant) bool {
			now := instantOfTime(st.currentTime())
			after, _ := compareInstants(v, now.add(-within))
			before, _ := compareInstants(v, now.add(within))
			return after >= 0 && before <= 0
		})
	}
	return r.orNil()
}

func compileFieldMask(c *ruleCtx) valueRule {
	paths := c.fd.Message().Fields().ByName("paths")
	r := &checks[protoreflect.List]{get: func(v protoreflect.Value) protoreflect.List { return v.Message().Get(paths).List() }}
	if c.take("const") {
		// The rule's FieldMask may use a different descriptor than the field.
		mask := c.get("const").Message()
		want := listStrings(mask.Get(mask.Descriptor().Fields().ByName("paths")).List())
		r.add(c, "const", "must equal paths "+formatList(want, identity), c.get("const"), func(_ *state, l protoreflect.List) bool {
			if l.Len() != len(want) {
				return false
			}
			for i, path := range want {
				if l.Get(i).String() != path {
					return false
				}
			}
			return true
		})
	}
	covered := func(list []string, path string) bool {
		for _, f := range list {
			if path == f || len(path) > len(f) && path[len(f)] == '.' && strings.HasPrefix(path, f) {
				return true
			}
		}
		return false
	}
	if c.take("in") {
		allowed := ruleList(c, "in", protoreflect.Value.String)
		r.add(c, "in", "must only contain paths in "+formatList(allowed, identity), c.get("in"), func(_ *state, l protoreflect.List) bool {
			for i := range l.Len() {
				if !covered(allowed, l.Get(i).String()) {
					return false
				}
			}
			return true
		})
	}
	if c.take("not_in") {
		blocked := ruleList(c, "not_in", protoreflect.Value.String)
		r.add(c, "not_in", "must not contain any paths in "+formatList(blocked, identity), c.get("not_in"), func(_ *state, l protoreflect.List) bool {
			for i := range l.Len() {
				if covered(blocked, l.Get(i).String()) {
					return false
				}
			}
			return true
		})
	}
	return r.orNil()
}

func listStrings(l protoreflect.List) []string {
	out := make([]string, l.Len())
	for i := range out {
		out[i] = l.Get(i).String()
	}
	return out
}
