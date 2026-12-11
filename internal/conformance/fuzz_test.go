// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"errors"
	"math"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	_ "buf.build/gen/go/bufbuild/protovalidate-testing/protocolbuffers/go/buf/validate/conformance/cases"
	_ "buf.build/gen/go/bufbuild/protovalidate-testing/protocolbuffers/go/buf/validate/conformance/cases/custom_rules"
	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"buf.build/go/protovalidate"
	"github.com/novabyte/provet"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// FuzzDifferential decodes fuzzed bytes into one of the conformance suite's
// message types and checks that provet returns the same result as Buf's
// protovalidate: no error, the same violations, or the same kind of error.
// Inputs provet can't compile rules for, those with CEL rules, are skipped,
// and types whose rules never compile in provet aren't fuzzed. Violations
// only one of them reports are ignored where the difference is known; see
// knownDifference.
//
// Run it with: go test -run '^$' -fuzz FuzzDifferential -fuzztime 120s
func FuzzDifferential(f *testing.F) {
	now := time.Unix(1_800_000_000, 0)
	ours, err := provet.New(provet.WithNowFunc(func() time.Time { return now }))
	if err != nil {
		f.Fatal(err)
	}
	theirs, err := protovalidate.New(protovalidate.WithNowFunc(func() *timestamppb.Timestamp { return timestamppb.New(now) }))
	if err != nil {
		f.Fatal(err)
	}
	var types []protoreflect.MessageType
	for mt := range protoregistry.GlobalTypes.RangeMessages {
		if !strings.HasPrefix(string(mt.Descriptor().FullName()), "buf.validate.conformance.cases.") {
			continue
		}
		if isType[*provet.CompilationError](ours.Validate(f.Context(), mt.New().Interface())) {
			continue
		}
		types = append(types, mt)
	}
	if len(types) == 0 {
		f.Fatal("no conformance case types registered")
	}
	slices.SortFunc(types, func(a, b protoreflect.MessageType) int {
		return cmp.Compare(a.Descriptor().FullName(), b.Descriptor().FullName())
	})
	for i, mt := range types {
		for _, seed := range seeds(mt.Descriptor(), 1) {
			f.Add(uint(i), seed)
		}
	}
	f.Fuzz(func(t *testing.T, idx uint, data []byte) {
		msg := types[idx%uint(len(types))].New().Interface()
		if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(data, msg); err != nil {
			t.Skip(err)
		}
		compareResults(t, msg, ours.Validate(t.Context(), msg), theirs.Validate(msg))
	})
}

// seedStrings are the values seeds gives string and bytes fields, chosen to
// pass or nearly pass the string formats.
var seedStrings = []string{
	"", "a", "abc", "\x00", "€",
	"foo@example.com", "example.com", "example.com:443", "[::1]:80",
	"127.0.0.1", "::1", "10.0.0.0/8", "2001:db8::/64",
	"https://user@example.com:8080/a/b?c=d#e", "./a?b#c",
	"550e8400-e29b-41d4-a716-446655440000", "01ARZ3NDEKTSV4RRFFQ69G5FAV",
	"foo.bar.Baz", "Content-Type",
	"\x7f\x00\x00\x01", "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
}

// seeds returns encodings of md: the empty message and, for each field,
// messages with only that field set to sample values. Message fields hold
// the seeds of their type, down to depth levels.
func seeds(md protoreflect.MessageDescriptor, depth int) [][]byte {
	out := [][]byte{nil}
	fields := md.Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		num := fd.Number()
		var sub [][]byte
		if fd.Message() != nil {
			sub = [][]byte{nil}
			if depth > 0 {
				sub = seeds(fd.Message(), depth-1)
			}
		}
		switch fd.Kind() {
		case protoreflect.Fixed32Kind, protoreflect.Sfixed32Kind, protoreflect.FloatKind:
			out = append(out, protowire.AppendFixed32(protowire.AppendTag(nil, num, protowire.Fixed32Type), 1))
		case protoreflect.Fixed64Kind, protoreflect.Sfixed64Kind, protoreflect.DoubleKind:
			out = append(out, protowire.AppendFixed64(protowire.AppendTag(nil, num, protowire.Fixed64Type), 1))
		case protoreflect.StringKind, protoreflect.BytesKind:
			for _, s := range seedStrings {
				out = append(out, protowire.AppendString(protowire.AppendTag(nil, num, protowire.BytesType), s))
			}
		case protoreflect.MessageKind:
			for _, b := range sub {
				out = append(out, protowire.AppendBytes(protowire.AppendTag(nil, num, protowire.BytesType), b))
			}
		case protoreflect.GroupKind:
			for _, b := range sub {
				b = append(protowire.AppendTag(nil, num, protowire.StartGroupType), b...)
				out = append(out, protowire.AppendTag(b, num, protowire.EndGroupType))
			}
		default:
			out = append(out, protowire.AppendVarint(protowire.AppendTag(nil, num, protowire.VarintType), 1))
		}
	}
	return out
}

// violation is a violation of either validator with the value that broke
// the rule.
type violation struct {
	proto *validate.Violation
	value protoreflect.Value
}

// compareResults fails t unless ours, the result of provet for msg, matches
// theirs, the result of protovalidate.
func compareResults(t *testing.T, msg proto.Message, ours, theirs error) {
	t.Helper()
	if isType[*provet.CompilationError](ours) {
		t.Skip(ours)
	}
	name := msg.ProtoReflect().Descriptor().FullName()
	got, gotOK := violations(ours)
	want, wantOK := violations(theirs)
	if !gotOK || !wantOK {
		if c := category(ours); c != category(theirs) || c == "unexpected error" {
			t.Errorf("%s: provet returned %s, protovalidate %s\ninput:\n%s\nprovet: %v\nprotovalidate: %v",
				name, c, category(theirs), render(msg), ours, theirs)
		}
		return
	}
	extra, missing := unmatched(got, want), unmatched(want, got)
	if len(extra) == 0 && len(missing) == 0 {
		return
	}
	if !slices.ContainsFunc(extra, func(v violation) bool { return !knownDifference(v, true) }) &&
		!slices.ContainsFunc(missing, func(v violation) bool { return !knownDifference(v, false) }) {
		t.Skip("known difference")
	}
	t.Errorf("%s: violations differ\ninput:\n%s\nprovet:\n%s\nprotovalidate:\n%s",
		name, render(msg), renderViolations(got), renderViolations(want))
}

// violations returns the violations of err, which is nil or a
// ValidationError of either validator, or false for any other error.
func violations(err error) ([]violation, bool) {
	var out []violation
	if ve, ok := errors.AsType[*provet.ValidationError](err); ok {
		for i := range ve.Violations {
			out = append(out, violation{ve.Violations[i].ToProto(), ve.Violations[i].FieldValue})
		}
	} else if ve, ok := errors.AsType[*protovalidate.ValidationError](err); ok {
		for _, v := range ve.Violations {
			out = append(out, violation{v.Proto, v.FieldValue})
		}
	} else if err != nil {
		return nil, false
	}
	return out, true
}

// unmatched returns the violations of a that b lacks, counting duplicates.
func unmatched(a, b []violation) []violation {
	left := slices.Clone(b)
	var out []violation
	for _, x := range a {
		i := slices.IndexFunc(left, func(y violation) bool { return proto.Equal(x.proto, y.proto) })
		if i < 0 {
			out = append(out, x)
			continue
		}
		left = slices.Delete(left, i, i+1)
	}
	return out
}

// knownDifference reports whether v, a violation reported by provet alone
// or by protovalidate alone, is a known difference: see knownURIDifference,
// ipv6TrailingColon, ipv4InIPv6WithZone and timestampOverflow.
func knownDifference(v violation, provetOnly bool) bool {
	s, _ := v.value.Interface().(string)
	switch v.proto.GetRuleId() {
	case "string.uri", "string.uri_ref":
		return knownURIDifference(s, provetOnly)
	case "string.ip_prefix", "string.ipv6_prefix", "string.ip_with_prefixlen", "string.ipv6_with_prefixlen":
		return provetOnly && ipv6TrailingColon(s)
	case "string.ip", "string.ipv6", "string.address", "string.host_and_port":
		if provetOnly {
			return ipv6TrailingColon(s)
		}
		return ipv4InIPv6WithZone(s)
	}
	return strings.HasPrefix(v.proto.GetRuleId(), "timestamp.") && timestampOverflow(v.value)
}

// knownURIDifference reports whether URI s is one where provet follows RFC
// 3986 and protovalidate doesn't. provet alone rejects a '#' in a fragment,
// as in a:##, and protovalidate alone rejects IPv6 literals ending in an
// IPv4 address, as in [::ffff:1.2.3.4], and IPvFuture literals with an
// uppercase V, as in [V1.x].
func knownURIDifference(s string, provetOnly bool) bool {
	if provetOnly {
		_, fragment, found := strings.Cut(s, "#")
		return found && strings.Contains(fragment, "#")
	}
	_, literal, opened := strings.Cut(s, "[")
	literal, _, closed := strings.Cut(literal, "]")
	if !opened || !closed {
		return false
	}
	if future, upper := strings.CutPrefix(literal, "V"); upper {
		const allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:"
		version, rest, dotted := strings.Cut(future, ".")
		return dotted && version != "" && rest != "" && strings.Trim(version, "0123456789ABCDEFabcdef") == "" && strings.Trim(rest, allowed) == ""
	}
	host, _, _ := strings.Cut(literal, "%25")
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is6() && strings.Contains(host, ".")
}

// ipv6TrailingColon reports whether s is, or is a bracketed host and port
// of, a valid IPv6 address with a zone ID or prefix but for a single colon
// ending the address, as in ::1:%eth0 or 1::2:/64. protovalidate accepts
// these as it only rejects a trailing colon at the end of the string.
func ipv6TrailingColon(s string) bool {
	host, _, _ := strings.Cut(strings.TrimPrefix(s, "["), "]")
	i := strings.IndexAny(host, "%/")
	if i < 1 || host[i-1] != ':' || strings.HasSuffix(host[:i], "::") {
		return false
	}
	fixed := host[:i-1] + host[i:]
	if host[i] == '/' {
		_, err := netip.ParsePrefix(fixed)
		return err == nil
	}
	_, err := netip.ParseAddr(fixed)
	return err == nil
}

// ipv4InIPv6WithZone reports whether s is, or is a bracketed host and port
// of, an IPv6 address ending in an IPv4 address with a zone ID, as in
// ::1.2.3.4%eth0. protovalidate rejects these as it stops parsing after the
// IPv4 address.
func ipv4InIPv6WithZone(s string) bool {
	host, _, _ := strings.Cut(strings.TrimPrefix(s, "["), "]")
	addr, zone, found := strings.Cut(host, "%")
	ip, err := netip.ParseAddr(host)
	return found && zone != "" && strings.Contains(addr, ".") && err == nil && ip.Is6()
}

// timestampOverflow reports whether val is a Timestamp too late for
// time.Time, past math.MaxInt64 - 62135596800 seconds once its nanos are
// carried over. protovalidate's comparisons of these wrap around.
func timestampOverflow(val protoreflect.Value) bool {
	m, _ := val.Interface().(protoreflect.Message)
	if m == nil {
		return false
	}
	ts, ok := m.Interface().(*timestamppb.Timestamp)
	if !ok {
		return false
	}
	carry := int64(ts.GetNanos()) / 1e9
	if ts.GetNanos()%1e9 < 0 {
		carry--
	}
	return ts.GetSeconds() > math.MaxInt64-62135596800-carry
}

func category(err error) string {
	switch {
	case err == nil:
		return "no error"
	case isType[*provet.ValidationError](err), isType[*protovalidate.ValidationError](err):
		return "a validation error"
	case isType[*provet.CompilationError](err), isType[*protovalidate.CompilationError](err):
		return "a compilation error"
	case isType[*provet.RuntimeError](err), isType[*protovalidate.RuntimeError](err):
		return "a runtime error"
	}
	return "unexpected error"
}

// renderViolations renders vs ordered by field path, rule ID and rule path,
// as protovalidate reports map entries in random order.
func renderViolations(vs []violation) string {
	if len(vs) == 0 {
		return "no violations"
	}
	key := func(v violation) string {
		return protovalidate.FieldPathString(v.proto.GetField()) + "\x00" + v.proto.GetRuleId() + "\x00" + protovalidate.FieldPathString(v.proto.GetRule())
	}
	sorted := slices.SortedStableFunc(slices.Values(vs), func(a, b violation) int {
		return cmp.Or(cmp.Compare(key(a), key(b)), cmp.Compare(a.proto.GetMessage(), b.proto.GetMessage()))
	})
	protos := make([]*validate.Violation, len(sorted))
	for i, v := range sorted {
		protos[i] = v.proto
	}
	return render(validate.Violations_builder{Violations: protos}.Build())
}

func render(m proto.Message) string {
	return prototext.MarshalOptions{Multiline: true}.Format(m)
}

func isType[T error](err error) bool {
	_, ok := errors.AsType[T](err)
	return ok
}
