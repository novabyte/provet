// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import "testing"

var uriTests = []struct {
	s        string
	uri, ref bool
}{
	// Scheme.
	{"https://example.com", true, true},
	{"a+b-c.d://example.com", true, true},
	{"A:", true, true},
	{"1a://example.com", false, false},
	{"-a://example.com", false, false},
	{"a_b://example.com", false, false},
	{"a%20b://example.com", false, false},
	{":", false, false},
	{"", false, true},

	// Userinfo.
	{"https://user:pass@example.com", true, true},
	{"https://:::@example.com", true, true},
	{"https://!$&'()*+,;=-._~@example.com", true, true},
	{"https://%c3x%96@example.com", true, true},
	{"https://@example.com", true, true},
	{"https://@@example.com", false, false},
	{"https://a@b@example.com", false, false},
	{"https://%2x@example.com", false, false},
	{"https://[@example.com", false, false},
	{"https://^@example.com", false, false},

	// Host: reg-name and IPv4address.
	{"https://", true, true},
	{"https://!$&'()*+,;=._~", true, true},
	{"https://foo%61%20%23", true, true},
	{"https://foo%c3%96", true, true},
	{"https://%f0%9f%98%80.example", true, true},
	{"https://foo%c3x%96", false, false},
	{"https://foo%c3", false, false},
	{"https://foo%ff", false, false},
	{"https://foo%c0%80", false, false},
	{"https://foo%", false, false},
	{"https://foo%2", false, false},
	{"https://foo%2x", false, false},
	{"https://exa mple.com", false, false},
	{"https://exa^mple.com", false, false},
	{"https://你好.com", false, false},
	{"https://127.0.0.1", true, true},
	{"https://256.0.0.01", true, true},

	// Host: IPv6address.
	{"https://[::]", true, true},
	{"https://[::1]", true, true},
	{"https://[1::]", true, true},
	{"https://[1:2:3:4:5:6:7:8]", true, true},
	{"https://[1:2:3:4:5:6:7::]", true, true},
	{"https://[::2:3:4:5:6:7:8]", true, true},
	{"https://[2001:DB8::abcd:1]", true, true},
	{"https://[::ffff:192.0.2.1]", true, true},
	{"https://[1:2:3:4:5:6:255.255.255.255]", true, true},
	{"https://[1:2:3:4:5:6:7]", false, false},
	{"https://[1:2:3:4:5:6:7:8:9]", false, false},
	{"https://[1:2:3:4::5:6:7:8]", false, false},
	{"https://[1::2::3]", false, false},
	{"https://[:::1]", false, false},
	{"https://[:1::]", false, false},
	{"https://[1:]", false, false},
	{"https://[12345::]", false, false},
	{"https://[::g]", false, false},
	{"https://[::ffff:192.0.2.01]", false, false},
	{"https://[::ffff:256.0.2.1]", false, false},
	{"https://[::ffff:1.2.3]", false, false},
	{"https://[::1.2.3.4:1]", false, false},
	{"https://[1:2:3:4:5:6:7:1.2.3.4]", false, false},
	{"https://[]", false, false},
	{"https://[::1", false, false},
	{"https://::1", false, false},
	{"https://[::1]x", false, false},

	// Host: IPv6addrz (RFC 6874).
	{"https://[fe80::1%25eth0]", true, true},
	{"https://[::1%25foo%61%20%23]", true, true},
	{"https://[::1%25foo%c3%96]", true, true},
	{"https://[::1%25foo%c3x%96]", false, false},
	{"https://[::1%25]", false, false},
	{"https://[::1%eth0]", false, false},
	{"https://[::1%25foo%]", false, false},
	{"https://[::1%25e:0]", false, false},
	{"https://[%25eth0]", false, false},

	// Host: IPvFuture.
	{"https://[v1.x]", true, true},
	{"https://[V1234aF.-!$&'()*+,;=._~:]", true, true},
	{"https://[v1x]", false, false},
	{"https://[v.x]", false, false},
	{"https://[v1.]", false, false},
	{"https://[vg.x]", false, false},
	{"https://[v1.%20]", false, false},
	{"https://[v1.x/y]", false, false},

	// Port.
	{"https://example.com:8080", true, true},
	{"https://example.com:99999", true, true},
	{"https://example.com:", true, true},
	{"https://:", true, true},
	{"https://[::1]:80", true, true},
	{"https://example.com:8a", false, false},
	{"https://example.com: 1", false, false},
	{"https://example.com:80:80", false, false},

	// Paths.
	{"https://example.com/a//b/", true, true},
	{"https:///@example.com", true, true},
	{"foo:/nz/%61:@!$&'()*+,;=", true, true},
	{"foo:/", true, true},
	{"foo:nz/a", true, true},
	{"foo:a:b", true, true},
	{"foo:%c3x%96", true, true},
	{"https://example.com/^", false, false},
	{"https://example.com/a b", false, false},
	{"https://example.com/%x", false, false},
	{"foo:/^", false, false},
	{"foo:^", false, false},
	{"foo:\x1f", false, false},
	{"foo:nz/\\", false, false},
	{"foo://[/path", false, false},

	// Query and fragment.
	{"https://example.com?a=b&c&&=1&==", true, true},
	{"https://example.com?:@/?", true, true},
	{"https://example.com?%c3x%96", true, true},
	{"https://example.com?#frag", true, true},
	{"https://example.com#/?:@", true, true},
	{"foo:?q#f", true, true},
	{"https://example.com?^", false, false},
	{"https://example.com?%2x", false, false},
	{"https://example.com?a[0]=1", false, false},
	{"https://example.com##", false, false},
	{"https://example.com#%", false, false},
	{"https://example.com#\x7f", false, false},
	{"https://example.com#a b", false, false},

	// Whitespace.
	{" ", false, false},
	{" https://example.com", false, false},
	{"https://example.com ", false, false},
	{"https://example.com\n", false, false},

	// Relative references.
	{"//example.com/foo", false, true},
	{"//user@[::1]:80/p?q#f", false, true},
	{"//", false, true},
	{"/", false, true},
	{"/:", false, true},
	{"/nz//a/", false, true},
	{"./foo:bar", false, true},
	{"*", false, true},
	{"%c3%96", false, true},
	{"?", false, true},
	{"#", false, true},
	{"?q#f", false, true},
	{".?#", false, true},
	{"1foo:bar", false, false},
	{"a%3a:b", false, false},
	{"//host/^", false, false},
	{"//[::1", false, false},
	{"//a@b@c", false, false},
	{"/^", false, false},
	{"/%x", false, false},
	{"./^", false, false},
	{"^", false, false},
	{"?^", false, false},
	{"#%", false, false},
	{"##", false, false},
}

func TestURI(t *testing.T) {
	for _, tt := range uriTests {
		if got := isURI(tt.s); got != tt.uri {
			t.Errorf("isURI(%q) = %v, want %v", tt.s, got, tt.uri)
		}
		if got := isURIRef(tt.s); got != tt.ref {
			t.Errorf("isURIRef(%q) = %v, want %v", tt.s, got, tt.ref)
		}
	}
}

func TestURIAllocs(t *testing.T) {
	allocs := testing.AllocsPerRun(10, func() {
		for _, tt := range uriTests {
			isURI(tt.s)
			isURIRef(tt.s)
		}
	})
	if allocs != 0 {
		t.Errorf("isURI and isURIRef allocate %v times, want 0", allocs)
	}
}

func BenchmarkURI(b *testing.B) {
	for _, bm := range []struct{ name, s string }{
		{"https", "https://example.com/foo/bar?baz=quux#frag"},
		{"userinfo_port", "https://user:pass@api.example.com:8443/v1/items/42"},
		{"ipv6_zone", "http://[fe80::1%25eth0]:8080/"},
		{"pct_host", "https://%c3%a9t%c3%a9.example/caf%C3%A9?q=%20"},
		{"urn", "urn:isbn:0451450523"},
	} {
		b.Run(bm.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				isURI(bm.s)
			}
		})
	}
	b.Run("ref_relative", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			isURIRef("../images/logo.png?v=2#top")
		}
	})
}
