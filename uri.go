// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"strings"
	"unicode/utf8"
)

// Character classes of the RFC 3986 grammar, as bits in uriClass.
const (
	uriUnreserved uint8 = 1 << iota // ALPHA / DIGIT / "-" / "." / "_" / "~"
	uriSubDelims                    // "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="
	uriColon                        // ":"
	uriAt                           // "@"
	uriSlash                        // "/"
	uriQuestion                     // "?"
	uriSchemeChar                   // ALPHA / DIGIT / "+" / "-" / "."
	uriHexDigit                     // HEXDIG

	uriPchar        = uriUnreserved | uriSubDelims | uriColon | uriAt
	uriPathChar     = uriPchar | uriSlash
	uriQueryChar    = uriPchar | uriSlash | uriQuestion
	uriUserinfoChar = uriUnreserved | uriSubDelims | uriColon
	uriRegNameChar  = uriUnreserved | uriSubDelims
	uriFutureChar   = uriUnreserved | uriSubDelims | uriColon
)

// uriClass maps each byte to its character classes. Bytes outside ASCII
// belong to none.
var uriClass = func() (t [256]uint8) {
	set := func(chars string, class uint8) {
		for i := range len(chars) {
			t[chars[i]] |= class
		}
	}
	const alnum = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	set(alnum+"-._~", uriUnreserved)
	set("!$&'()*+,;=", uriSubDelims)
	set(":", uriColon)
	set("@", uriAt)
	set("/", uriSlash)
	set("?", uriQuestion)
	set(alnum+"+-.", uriSchemeChar)
	set("0123456789ABCDEFabcdef", uriHexDigit)
	return t
}()

// isURI reports whether s is a URI as defined by RFC 3986: a scheme, then a
// hierarchical part with an optional authority, then an optional query and
// fragment.
func isURI(s string) bool {
	n := uriSchemeLen(s)
	return n > 0 && uriRest(s[n+1:], false)
}

// isURIRef reports whether s is a URI reference as defined by RFC 3986: a
// URI or a relative reference.
func isURIRef(s string) bool {
	return isURI(s) || uriRest(s, true)
}

// uriSchemeLen returns the length of the scheme s starts with, followed by
// ':', or 0 if s does not start with one.
func uriSchemeLen(s string) int {
	if s == "" || s[0]|0x20 < 'a' || s[0]|0x20 > 'z' {
		return 0
	}
	for i := 1; i < len(s); i++ {
		if s[i] == ':' {
			return i
		}
		if uriClass[s[i]]&uriSchemeChar == 0 {
			return 0
		}
	}
	return 0
}

// uriRest reports whether s is a hier-part, or a relative-part if relative,
// followed by an optional query and fragment.
func uriRest(s string, relative bool) bool {
	s, fragment, _ := strings.Cut(s, "#")
	s, query, _ := strings.Cut(s, "?")
	if !uriChars(query, uriQueryChar) || !uriChars(fragment, uriQueryChar) {
		return false
	}
	// A path never starts with "//", so there is no fallback to a path when
	// the authority is invalid.
	if rest, ok := strings.CutPrefix(s, "//"); ok {
		authority, path := rest, ""
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			authority, path = rest[:i], rest[i:]
		}
		return uriAuthority(authority) && uriChars(path, uriPathChar)
	}
	// In a relative reference, a colon in the first segment would read as a
	// scheme (path-noscheme).
	if relative {
		if first, _, _ := strings.Cut(s, "/"); strings.Contains(first, ":") {
			return false
		}
	}
	return uriChars(s, uriPathChar)
}

// uriAuthority reports whether s is an authority: an optional userinfo and
// '@', a host, and an optional ':' and port of any number of digits.
func uriAuthority(s string) bool {
	if userinfo, rest, ok := strings.Cut(s, "@"); ok {
		if !uriChars(userinfo, uriUserinfoChar) {
			return false
		}
		s = rest
	}
	var port string
	if strings.HasPrefix(s, "[") {
		literal, after, ok := strings.Cut(s[1:], "]")
		if !ok || !uriIPLiteral(literal) {
			return false
		}
		if port, ok = strings.CutPrefix(after, ":"); !ok && after != "" {
			return false
		}
	} else {
		// IPv4address is a subset of reg-name, so a reg-name check covers it.
		var host string
		host, port, _ = strings.Cut(s, ":")
		if !uriChars(host, uriRegNameChar) || !uriUTF8(host) {
			return false
		}
	}
	for i := range len(port) {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	return true
}

// uriIPLiteral reports whether s, the text between the brackets of an
// IP-literal, is an IPv6 address, an IPv6 address with a zone ID as defined
// by RFC 6874, or an IPvFuture address.
func uriIPLiteral(s string) bool {
	if s != "" && s[0]|0x20 == 'v' {
		return uriIPvFuture(s)
	}
	addr, zone, ok := strings.Cut(s, "%")
	if !ok {
		return uriIPv6(s)
	}
	zone, ok = strings.CutPrefix(zone, "25")
	return ok && zone != "" && uriIPv6(addr) && uriChars(zone, uriUnreserved) && uriUTF8(zone)
}

// uriIPvFuture reports whether s is an IPvFuture address: 'v', hex digits,
// '.', then one or more unreserved, sub-delims or ':' characters.
func uriIPvFuture(s string) bool {
	dot := strings.IndexByte(s, '.')
	if dot < 2 || dot == len(s)-1 {
		return false
	}
	for i := 1; i < dot; i++ {
		if uriClass[s[i]]&uriHexDigit == 0 {
			return false
		}
	}
	for i := dot + 1; i < len(s); i++ {
		if uriClass[s[i]]&uriFutureChar == 0 {
			return false
		}
	}
	return true
}

// uriIPv6 reports whether s is an IPv6address: eight groups of 1-4 hex
// digits separated by ':', where "::" may stand in for one or more groups
// once and an IPv4address may stand in for the last two.
func uriIPv6(s string) bool {
	groups, elided := 0, false
	if strings.HasPrefix(s, "::") {
		s, elided = s[2:], true
	}
	for s != "" {
		n := 0
		for n < len(s) && uriClass[s[n]]&uriHexDigit != 0 {
			n++
		}
		if n < len(s) && s[n] == '.' {
			if !uriIPv4(s) {
				return false
			}
			groups += 2
			break
		}
		if n == 0 || n > 4 {
			return false
		}
		groups++
		if s = s[n:]; s == "" {
			break
		}
		if s[0] != ':' || len(s) == 1 {
			return false
		}
		if s = s[1:]; s[0] == ':' {
			if elided {
				return false
			}
			s, elided = s[1:], true
		}
	}
	if elided {
		return groups <= 7
	}
	return groups == 8
}

// uriIPv4 reports whether s is an IPv4address: four decimal octets of
// 0-255 without leading zeros, separated by '.'.
func uriIPv4(s string) bool {
	for octet := range 4 {
		if octet > 0 {
			if s == "" || s[0] != '.' {
				return false
			}
			s = s[1:]
		}
		n, v := 0, 0
		for n < len(s) && n < 3 && s[n] >= '0' && s[n] <= '9' {
			v = v*10 + int(s[n]-'0')
			n++
		}
		if n == 0 || n > 1 && s[0] == '0' || v > 255 {
			return false
		}
		s = s[n:]
	}
	return s == ""
}

// uriChars reports whether s consists of characters in the given classes
// and percent-encoded octets.
func uriChars(s string, class uint8) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '%' && i+2 < len(s) && uriClass[s[i+1]]&uriHexDigit != 0 && uriClass[s[i+2]]&uriHexDigit != 0:
			i += 2
		case uriClass[c]&class == 0:
			return false
		}
	}
	return true
}

// uriUTF8 reports whether s, a host whose percent-encoding is well formed,
// decodes to valid UTF-8, as RFC 3986 requires of percent-encoded hosts.
func uriUTF8(s string) bool {
	var buf [utf8.UTFMax]byte
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			if n > 0 {
				return false
			}
			continue
		}
		b := uriUnhex(s[i+1])<<4 | uriUnhex(s[i+2])
		i += 2
		if n == 0 && b < utf8.RuneSelf {
			continue
		}
		buf[n] = b
		n++
		if utf8.FullRune(buf[:n]) {
			if !utf8.Valid(buf[:n]) {
				return false
			}
			n = 0
		}
	}
	return n == 0
}

// uriUnhex returns the value of the hex digit c.
func uriUnhex(c byte) byte {
	if c <= '9' {
		return c - '0'
	}
	return (c | 0x20) - 'a' + 10
}
