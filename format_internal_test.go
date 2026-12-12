// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"strings"
	"testing"
)

// The expected results follow Protovalidate's, except where marked as
// provet's own: IP checks follow net/netip.

var (
	label63 = strings.Repeat("a", 63)
	label64 = strings.Repeat("a", 64)
	// name253 is a hostname of 253 characters, the most allowed.
	name253 = label63 + "." + label63 + "." + label63 + "." + strings.Repeat("a", 61)
)

var emailTests = []struct {
	s    string
	want bool
}{
	{"foo@example.com", true},
	{"a@b", true},
	{"first.last+tag@sub.example.co", true},
	{"!#$%&'*+/=?^_`{|}~-@example.com", true},
	{".foo..bar.@example.com", true},
	{"foo@0-a.example", true},
	{"FOO@EXAMPLE.COM", true},
	{"foo@" + label63 + ".com", true},
	{"", false},
	{"foo", false},
	{"@example.com", false},
	{"foo@", false},
	{"foo@@example.com", false},
	{"foo@bar@example.com", false},
	{"foo@example..com", false},
	{"foo@.example.com", false},
	{"foo@example.com.", false},
	{"foo@-example.com", false},
	{"foo@example-.com", false},
	{"foo@exa_mple.com", false},
	{"foo@" + label64 + ".com", false},
	{"foo@[127.0.0.1]", false},
	{`"foo"@example.com`, false},
	{"foo bar@example.com", false},
	{"foo(bar)@example.com", false},
	{"Foo <foo@example.com>", false},
	{"föo@example.com", false},
	{"foo@exämple.com", false},
	{" foo@example.com", false},
	{"foo@example.com ", false},
}

func TestEmail(t *testing.T) {
	for _, tt := range emailTests {
		if got := isEmail(tt.s); got != tt.want {
			t.Errorf("isEmail(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}

var hostnameTests = []struct {
	s    string
	want bool
}{
	{"example.com", true},
	{"example.com.", true},
	{"a", true},
	{"A-0.b-C.d", true},
	{"xn--bcher-kva.example", true},
	{"1a.com", true},
	{"0.example", true},
	{"example.123a", true},
	{"a--b.com", true},
	{label63 + ".com", true},
	{name253, true},
	{name253 + ".", true},
	{"", false},
	{".", false},
	{"..", false},
	{".example.com", false},
	{"example..com", false},
	{"example.com..", false},
	{"-example.com", false},
	{"example-.com", false},
	{"example.-com", false},
	{"exa_mple.com", false},
	{"exa mple.com", false},
	{"ex@mple.com", false},
	{"example.com/", false},
	{"bücher.example", false},
	{label64 + ".com", false},
	{name253 + "a", false},
	// The last label can't be all digits.
	{"example.123", false},
	{"127.0.0.1", false},
	{"1", false},
}

func TestHostname(t *testing.T) {
	for _, tt := range hostnameTests {
		if got := isHostname(tt.s); got != tt.want {
			t.Errorf("isHostname(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}

// ipTests lists whether s is an IP address of any version, an IPv4 and an
// IPv6 address.
var ipTests = []struct {
	s           string
	any, v4, v6 bool
}{
	{"127.0.0.1", true, true, false},
	{"0.0.0.0", true, true, false},
	{"255.255.255.255", true, true, false},
	{"::", true, false, true},
	{"::1", true, false, true},
	{"2001:db8::1", true, false, true},
	{"2001:DB8::ABCD", true, false, true},
	{"1:2:3:4:5:6:7:8", true, false, true},
	{"1:2:3:4:5:6:7::", true, false, true},
	{"::2:3:4:5:6:7:8", true, false, true},
	{"::ffff:1.2.3.4", true, false, true},
	{"1:2:3:4:5:6:1.2.3.4", true, false, true},
	{"fe80::1%eth0", true, false, true},
	{"fe80::1%25", true, false, true},
	{"", false, false, false},
	{"256.0.0.1", false, false, false},
	{"1.2.3", false, false, false},
	{"1.2.3.4.5", false, false, false},
	{"01.2.3.4", false, false, false},
	{"1.2.3.-4", false, false, false},
	{"0x7f.0.0.1", false, false, false},
	{"1.2.3.4%eth0", false, false, false},
	{"1.2.3.4/32", false, false, false},
	{" 1.2.3.4", false, false, false},
	{"1.2.3.4 ", false, false, false},
	{":::", false, false, false},
	{":1::", false, false, false},
	{"1::2::3", false, false, false},
	{"1:2:3:4:5:6:7", false, false, false},
	{"1:2:3:4:5:6:7:8:9", false, false, false},
	{"12345::", false, false, false},
	{"::g", false, false, false},
	{"::ffff:1.2.3.04", false, false, false},
	{"::1.2.3", false, false, false},
	{"fe80::1%", false, false, false},
	{"[::1]", false, false, false},
	{"::1/128", false, false, false},
	// provet's own: net/netip rejects a single colon ending the address
	// before a zone, which Protovalidate accepts.
	{"::1:%eth0", false, false, false},
	// provet's own: net/netip accepts a zone after an IPv4 address in an
	// IPv6 one, which Protovalidate rejects.
	{"::ffff:1.2.3.4%eth0", true, false, true},
}

func TestIP(t *testing.T) {
	for _, tt := range ipTests {
		for _, v := range []struct {
			version int
			want    bool
		}{{0, tt.any}, {4, tt.v4}, {6, tt.v6}, {5, false}} {
			if got := isIP(tt.s, v.version); got != v.want {
				t.Errorf("isIP(%q, %d) = %v, want %v", tt.s, v.version, got, v.want)
			}
		}
	}
}

// ipPrefixTests lists whether s is an IP address with prefix length of any
// version, of IPv4 and of IPv6, and whether its host bits are zero.
var ipPrefixTests = []struct {
	s           string
	any, v4, v6 bool
	masked      bool
}{
	{"10.0.0.0/8", true, true, false, true},
	{"10.0.0.1/8", true, true, false, false},
	{"0.0.0.0/0", true, true, false, true},
	{"1.2.3.4/32", true, true, false, true},
	{"1.2.3.5/31", true, true, false, false},
	{"::/0", true, false, true, true},
	{"::1/128", true, false, true, true},
	{"2001:db8::/32", true, false, true, true},
	{"2001:db8::1/32", true, false, true, false},
	{"::ffff:1.2.3.0/120", true, false, true, true},
	{"", false, false, false, false},
	{"10.0.0.0", false, false, false, false},
	{"10.0.0.0/", false, false, false, false},
	{"/8", false, false, false, false},
	{"10.0.0.0/33", false, false, false, false},
	{"10.0.0.0/-1", false, false, false, false},
	{"10.0.0.0/+8", false, false, false, false},
	{"10.0.0.0/08", false, false, false, false},
	{"10.0.0.0/8/8", false, false, false, false},
	{"10.0.0/8", false, false, false, false},
	{"::/129", false, false, false, false},
	{"fe80::%eth0/64", false, false, false, false},
	{"10.0.0.0 /8", false, false, false, false},
	// provet's own: net/netip rejects a single colon ending the address
	// before the prefix length, which Protovalidate accepts.
	{"1::2:/64", false, false, false, false},
}

func TestIPPrefix(t *testing.T) {
	for _, tt := range ipPrefixTests {
		for _, v := range []struct {
			version int
			want    bool
		}{{0, tt.any}, {4, tt.v4}, {6, tt.v6}, {5, false}} {
			if got := isIPPrefix(tt.s, v.version, false); got != v.want {
				t.Errorf("isIPPrefix(%q, %d, false) = %v, want %v", tt.s, v.version, got, v.want)
			}
			if got := isIPPrefix(tt.s, v.version, true); got != (v.want && tt.masked) {
				t.Errorf("isIPPrefix(%q, %d, true) = %v, want %v", tt.s, v.version, got, v.want && tt.masked)
			}
		}
	}
}

// hostAndPortTests lists whether s is a host and port, and a host and
// optional port.
var hostAndPortTests = []struct {
	s                  string
	required, optional bool
}{
	{"example.com:443", true, true},
	{"example.com.:443", true, true},
	{"localhost:0", true, true},
	{"127.0.0.1:65535", true, true},
	{"[::1]:80", true, true},
	{"[fe80::1%eth0]:80", true, true},
	{"example.com", false, true},
	{"127.0.0.1", false, true},
	{"[::1]", false, true},
	{"[fe80::1%eth0]", false, true},
	{"", false, false},
	{":80", false, false},
	{"example.com:", false, false},
	{"example.com:65536", false, false},
	{"example.com:080", false, false},
	{"example.com:+80", false, false},
	{"example.com:8a", false, false},
	{"example.com: 80", false, false},
	{"example.com:80:80", false, false},
	{"exa mple.com:80", false, false},
	{"-example.com:80", false, false},
	{"1.2.3:80", false, false},
	{"256.0.0.1:80", false, false},
	{"::1", false, false},
	{"::1:80", false, false},
	{"[::1]:", false, false},
	{"[::1]80", false, false},
	{"[::1", false, false},
	{"::1]", false, false},
	{"[]:80", false, false},
	{"[127.0.0.1]:80", false, false},
	{"[example.com]:80", false, false},
	{"[[::1]]:80", false, false},
}

func TestHostAndPort(t *testing.T) {
	for _, tt := range hostAndPortTests {
		if got := isHostAndPort(tt.s, true); got != tt.required {
			t.Errorf("isHostAndPort(%q, true) = %v, want %v", tt.s, got, tt.required)
		}
		if got := isHostAndPort(tt.s, false); got != tt.optional {
			t.Errorf("isHostAndPort(%q, false) = %v, want %v", tt.s, got, tt.optional)
		}
	}
}

var portTests = []struct {
	s    string
	want bool
}{
	{"0", true},
	{"1", true},
	{"80", true},
	{"65535", true},
	{"", false},
	{"00", false},
	{"080", false},
	{"65536", false},
	{"99999", false},
	{"123456", false},
	{"+80", false},
	{"-1", false},
	{"8a", false},
	{" 80", false},
	{"８０", false},
}

func TestPort(t *testing.T) {
	for _, tt := range portTests {
		if got := isPort(tt.s); got != tt.want {
			t.Errorf("isPort(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}

var uuidTests = []struct {
	s    string
	want bool
}{
	{"550e8400-e29b-41d4-a716-446655440000", true},
	{"550E8400-E29B-41D4-A716-446655440000", true},
	{"00000000-0000-0000-0000-000000000000", true},
	{"ffffffff-ffff-ffff-ffff-ffffffffffff", true},
	{"", false},
	{"550e8400e29b41d4a716446655440000", false},
	{"550e8400-e29b-41d4-a716-44665544000", false},
	{"550e8400-e29b-41d4-a716-4466554400000", false},
	{"550e8400-e29b-41d4-a716-44665544000g", false},
	{"550e8400e-29b-41d4-a716-446655440000", false},
	{"550e8400_e29b_41d4_a716_446655440000", false},
	{"{550e8400-e29b-41d4-a716-446655440000}", false},
	{"urn:uuid:550e8400-e29b-41d4-a716-446655440000", false},
}

func TestUUID(t *testing.T) {
	for _, tt := range uuidTests {
		if got := isUUID(tt.s); got != tt.want {
			t.Errorf("isUUID(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}

var tuuidTests = []struct {
	s    string
	want bool
}{
	{"550e8400e29b41d4a716446655440000", true},
	{"550E8400E29B41D4A716446655440000", true},
	{"00000000000000000000000000000000", true},
	{"", false},
	{"550e8400-e29b-41d4-a716-446655440000", false},
	{"550e8400e29b41d4a71644665544000", false},
	{"550e8400e29b41d4a7164466554400000", false},
	{"550e8400e29b41d4a71644665544000g", false},
	{"550e8400e29b41d4a71644665544000 ", false},
}

func TestTUUID(t *testing.T) {
	for _, tt := range tuuidTests {
		if got := isTUUID(tt.s); got != tt.want {
			t.Errorf("isTUUID(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}

var ulidTests = []struct {
	s    string
	want bool
}{
	{"01ARZ3NDEKTSV4RRFFQ69G5FAV", true},
	{"01arz3ndektsv4rrffq69g5fav", true},
	{"00000000000000000000000000", true},
	{"7ZZZZZZZZZZZZZZZZZZZZZZZZZ", true},
	{"", false},
	{"8ZZZZZZZZZZZZZZZZZZZZZZZZZ", false},
	{"Z1ARZ3NDEKTSV4RRFFQ69G5FAV", false},
	{"01ARZ3NDEKTSV4RRFFQ69G5FA", false},
	{"01ARZ3NDEKTSV4RRFFQ69G5FAVV", false},
	{"01ARZ3NDEKTSV4RRFFQ69G5FAI", false},
	{"01ARZ3NDEKTSV4RRFFQ69G5FAL", false},
	{"01ARZ3NDEKTSV4RRFFQ69G5FAO", false},
	{"01ARZ3NDEKTSV4RRFFQ69G5FAU", false},
	{"01ARZ3NDEKTSV4RRFFQ69G5FA-", false},
}

func TestULID(t *testing.T) {
	for _, tt := range ulidTests {
		if got := isULID(tt.s); got != tt.want {
			t.Errorf("isULID(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}

// protobufFQNTests lists whether s is a fully qualified Protobuf name,
// without and with a leading dot.
var protobufFQNTests = []struct {
	s        string
	fqn, dot bool
}{
	{"foo.v1.Bar", true, false},
	{"Bar", true, false},
	{"_foo._bar_1", true, false},
	{".foo.v1.Bar", false, true},
	{".Bar", false, true},
	{"", false, false},
	{".", false, false},
	{"..foo", false, false},
	{"foo.", false, false},
	{".foo.", false, false},
	{"foo..Bar", false, false},
	{"1foo", false, false},
	{"foo.1bar", false, false},
	{".1foo", false, false},
	{"foo-bar", false, false},
	{"foo bar", false, false},
	{"foo/Bar", false, false},
	{"föo", false, false},
}

func TestProtobufFQN(t *testing.T) {
	for _, tt := range protobufFQNTests {
		if got := isProtobufFQN(tt.s, false); got != tt.fqn {
			t.Errorf("isProtobufFQN(%q, false) = %v, want %v", tt.s, got, tt.fqn)
		}
		if got := isProtobufFQN(tt.s, true); got != tt.dot {
			t.Errorf("isProtobufFQN(%q, true) = %v, want %v", tt.s, got, tt.dot)
		}
	}
}

// headerNameTests lists whether s is an HTTP header name, strictly and
// loosely.
var headerNameTests = []struct {
	s             string
	strict, loose bool
}{
	{"Content-Type", true, true},
	{"x-custom_header.1", true, true},
	{"!#$%&'*+-.^_|~`", true, true},
	{":authority", true, true},
	{"", false, false},
	{":", false, true},
	{"::authority", false, true},
	{"a:b", false, true},
	{"Content Type", false, true},
	{"Contént", false, true},
	{"a,b", false, true},
	{"a/b", false, true},
	{"(a)", false, true},
	{`a"b`, false, true},
	{"a\tb", false, true},
	{"a\x7f", false, true},
	{"a\x00b", false, false},
	{"a\rb", false, false},
	{"a\nb", false, false},
}

func TestHeaderName(t *testing.T) {
	for _, tt := range headerNameTests {
		if got := isHeaderName(tt.s, true); got != tt.strict {
			t.Errorf("isHeaderName(%q, true) = %v, want %v", tt.s, got, tt.strict)
		}
		if got := isHeaderName(tt.s, false); got != tt.loose {
			t.Errorf("isHeaderName(%q, false) = %v, want %v", tt.s, got, tt.loose)
		}
	}
}

// headerValueTests lists whether s is an HTTP header value, strictly and
// loosely.
var headerValueTests = []struct {
	s             string
	strict, loose bool
}{
	{"", true, true},
	{"text/html; charset=utf-8", true, true},
	{" a\tb ", true, true},
	{"é€", true, true},
	{"\u0085", true, true},
	{"a\x01b", false, true},
	{"a\x1fb", false, true},
	{"a\x7fb", false, true},
	{"a\x00b", false, false},
	{"a\rb", false, false},
	{"a\nb", false, false},
	{"a\r\n b", false, false},
}

func TestHeaderValue(t *testing.T) {
	for _, tt := range headerValueTests {
		if got := isHeaderValue(tt.s, true); got != tt.strict {
			t.Errorf("isHeaderValue(%q, true) = %v, want %v", tt.s, got, tt.strict)
		}
		if got := isHeaderValue(tt.s, false); got != tt.loose {
			t.Errorf("isHeaderValue(%q, false) = %v, want %v", tt.s, got, tt.loose)
		}
	}
}
