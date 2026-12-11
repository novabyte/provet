// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"net"
	"net/netip"
	"strings"
)

// Format checks shared by the standard string rules and the functions
// available to expressions. IP checks lean on net/netip, so their edge cases
// follow Go's behaviour rather than the Protovalidate spec. URI checks follow
// RFC 3986 and live in uri.go.

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isAlnum(c byte) bool {
	return isDigit(c) || c|0x20 >= 'a' && c|0x20 <= 'z'
}

// isLabel reports whether s is a DNS label: 1-63 letters, digits and
// hyphens, starting and ending with a letter or digit.
func isLabel(s string) bool {
	if s == "" || len(s) > 63 || !isAlnum(s[0]) || !isAlnum(s[len(s)-1]) {
		return false
	}
	for i := range len(s) {
		if !isAlnum(s[i]) && s[i] != '-' {
			return false
		}
	}
	return true
}

// emailLocal marks the bytes allowed in the local part of an email address.
var emailLocal = func() (t [256]bool) {
	for _, c := range []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.!#$%&'*+/=?^_`{|}~-") {
		t[c] = true
	}
	return t
}()

// isEmail reports whether s is a valid email address as defined by the HTML
// living standard, which Protovalidate's `email` rule uses: a local part of
// letters, digits and !#$%&'*+/=?^_`{|}~.- then '@' and dot separated labels.
func isEmail(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" {
		return false
	}
	for i := range len(local) {
		if !emailLocal[local[i]] {
			return false
		}
	}
	for label := range strings.SplitSeq(domain, ".") {
		if !isLabel(label) {
			return false
		}
	}
	return true
}

// isHostname reports whether s is a DNS name: dot separated labels, at most
// 253 characters without the optional trailing dot, and a last label that is
// not all digits.
func isHostname(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if len(s) > 253 {
		return false
	}
	last := ""
	for label := range strings.SplitSeq(s, ".") {
		if !isLabel(label) {
			return false
		}
		last = label
	}
	return strings.ContainsFunc(last, func(r rune) bool { return r < '0' || r > '9' })
}

// isIP reports whether s is an IP address of the given version (0 for any).
func isIP(s string, version int) bool {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	switch version {
	case 0:
		return true
	case 4:
		return addr.Is4()
	case 6:
		return addr.Is6()
	}
	return false
}

// isIPPrefix reports whether s is an address with prefix length, like
// "10.0.0.0/8", of the given version (0 for any). With strict, the host bits
// must be zero.
func isIPPrefix(s string, version int, strict bool) bool {
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		return false
	}
	switch addr := prefix.Addr(); version {
	case 0:
	case 4:
		if !addr.Is4() {
			return false
		}
	case 6:
		if !addr.Is6() {
			return false
		}
	default:
		return false
	}
	return !strict || prefix.Masked() == prefix
}

// isHostAndPort reports whether s is a hostname, IPv4 address or bracketed
// IPv6 address followed by a port, which may be omitted unless portRequired.
func isHostAndPort(s string, portRequired bool) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		if portRequired || strings.Contains(s, ":") && !strings.HasPrefix(s, "[") {
			return false
		}
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			return isIP(s[1:len(s)-1], 6)
		}
		return isHostname(s) || isIP(s, 4)
	}
	if !isPort(port) {
		return false
	}
	if strings.HasPrefix(s, "[") {
		return isIP(host, 6)
	}
	return isHostname(host) || isIP(host, 4)
}

// isPort reports whether s is a decimal port in 0-65535 without a sign or
// leading zeros.
func isPort(s string) bool {
	if s == "" || len(s) > 5 || (len(s) > 1 && s[0] == '0') {
		return false
	}
	n := 0
	for i := range len(s) {
		if !isDigit(s[i]) {
			return false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n <= 65535
}

func isHex(c byte) bool {
	return isDigit(c) || c|0x20 >= 'a' && c|0x20 <= 'f'
}

// isUUID reports whether s is a hyphenated UUID of any version or variant.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range len(s) {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if !isHex(s[i]) {
				return false
			}
		}
	}
	return true
}

// isTUUID reports whether s is a UUID without hyphens.
func isTUUID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := range len(s) {
		if !isHex(s[i]) {
			return false
		}
	}
	return true
}

// isULID reports whether s is a ULID in Crockford base32.
func isULID(s string) bool {
	if len(s) != 26 || s[0] < '0' || s[0] > '7' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if c := s[i] | 0x20; !isAlnum(s[i]) || c == 'i' || c == 'l' || c == 'o' || c == 'u' {
			return false
		}
	}
	return true
}

// isProtobufFQN reports whether s is a fully qualified Protobuf name, like
// "foo.v1.Bar", with a leading dot when dot is set.
func isProtobufFQN(s string, dot bool) bool {
	if dot {
		var ok bool
		if s, ok = strings.CutPrefix(s, "."); !ok {
			return false
		}
	}
	for part := range strings.SplitSeq(s, ".") {
		if part == "" || isDigit(part[0]) {
			return false
		}
		for i := range len(part) {
			if !isAlnum(part[i]) && part[i] != '_' {
				return false
			}
		}
	}
	return true
}

// isHeaderName reports whether s is an HTTP header name (RFC 7230 token,
// optionally prefixed with ':' for HTTP/2 pseudo headers). Loose mode only
// rejects NUL, CR and LF.
func isHeaderName(s string, strict bool) bool {
	if s == "" {
		return false
	}
	if !strict {
		return !strings.ContainsAny(s, "\x00\r\n")
	}
	s = strings.TrimPrefix(s, ":")
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !isAlnum(s[i]) && strings.IndexByte("!#$%&'*+-.^_|~`", s[i]) < 0 {
			return false
		}
	}
	return true
}

// isHeaderValue reports whether s is an HTTP header value: no control
// characters other than horizontal tab. Loose mode only rejects NUL, CR and
// LF.
func isHeaderValue(s string, strict bool) bool {
	if !strict {
		return !strings.ContainsAny(s, "\x00\r\n")
	}
	for i := range len(s) {
		if c := s[i]; c < 0x20 && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}
