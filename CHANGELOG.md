# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until v1.0.0, a minor release may change the API; each such change is listed under Changed or Removed and starts with **Breaking:**.

## [Unreleased]

### Fixed

- The README and package doc name the BSR module of the `provet.v1` options correctly, `buf.build/provet/provet`. Those of v0.9.0 name `buf.build/novabyte/provet`, which doesn't exist.

## [0.9.0] - 2026-12-11

The first preview release, v0.9.0. It requires Go 1.26 or later, and custom rules assume a 64-bit platform.

### Added

- Validates Protobuf messages against Protovalidate's standard `buf.validate` rules, implemented in Go without CEL. Violations carry the same rule IDs, field paths, rule paths and messages as Protovalidate. Provet implements the `buf.validate` schema at BSR commit `474a40234d2e`. Rules it can't resolve, such as those of a newer schema or predefined rules missing from the extension type resolver, are a compilation error unless `WithAllowUnknownRules` skips them. CEL rules are always a compilation error. Provet passes the Protovalidate v1.2.0 conformance suite, except for custom-rule cases that read unset fields or use `dyn()`. It also differs from Protovalidate in these known ways:
  - Custom rules use Expr, not CEL. An unset field with presence reads as `nil`, where CEL reads its default value, so a rule must check that such a field is set before using it: `this.e != nil && this.e.a > 0`.
  - CEL's `dyn()` has no Expr equivalent, and Expr checks field access when a rule compiles, where CEL checks it when the rule runs.
  - `repeated.unique` on message items is a compilation error. Protovalidate fails at run time, and only when the list isn't empty.
  - A message named like a well-known type, such as `google.protobuf.Duration`, must have that type's fields. Otherwise every message that refers to it fails to compile.
  - IP addresses and prefixes follow `net/netip`. Provet rejects an IPv6 address whose last group ends in a single colon before a zone ID or prefix, such as `::1:%eth0` or `1::2:/64`. It accepts an IPv6 address that ends in an IPv4 address and has a zone ID, such as `::1.2.3.4%eth0`.
  - URIs follow RFC 3986. Provet rejects a `#` inside a fragment, as in `a:##`. It accepts IPv6 literals that end in an IPv4 address, such as `[::ffff:1.2.3.4]`, and IPvFuture literals with an uppercase `V`, such as `[V1.x]`.
  - Timestamps too far in the future for Go's `time.Time` compare correctly; Protovalidate's comparisons of them wrap around.
- Custom rules are written in [Expr](https://expr-lang.org) and declared with the `provet.v1` options, published on the BSR as `buf.build/provet/provet`. Their extension numbers, 51159 and 51160, are provisional: registered numbers will replace them before v1.0.0.
- Rules are type checked when they compile. A rule that reads an unset field without checking for it first is rejected, so a message that leaves a field unset can't make a rule fail at run time.
- `New` compiles rules up front and reports the first error of each message type and of each field whose rules can't be built: the `*CompilationError` if there is only one, or the distinct ones joined with `errors.Join`.
- `FieldMaskFilter` validates only the fields an update mask names. A mask with no paths, or with the path `*`, validates everything, as in [AIP-134](https://google.aip.dev/134).
- Validation stops with the context's error once the context of the call is done, also inside the predicates of long-running custom rules. `WithMaxRuleIterations` caps how many predicate iterations one evaluation of a custom rule may run.
- Unsigned integers are numbers in custom rules, also next to ints: `this.u64 <= 100` is false for 2^64-1. `+`, `-` and `*` on a uint and an int give the exact result as an int and fail with a `RuntimeError` when it doesn't fit, as do `int()` above 2^63-1 and overflowing sums; a `sum` of uints is a uint. `sum` fails on overflow for ints too, rather than wrap. `sortBy` with keys that can be unsigned is a compilation error, and `uniq` runs in linear time and rejects items that are lists, maps or messages. The items of `unique` must be strings, integers, floats, bools or bytes: other items, such as Timestamps or messages, are a compilation error, or a `RuntimeError` when their type is only known at run time.
- `New` rejects `WithFunction` functions that can't be called or would hide another function, a keyword or a variable.
- Custom rules don't depend on the host's time zone: `now` is in UTC by default, `date` parses in UTC, and `timezone`, `date` with a time zone and the `Local` method are compilation errors. Names starting with `$` are reserved.

[Unreleased]: https://github.com/novabyte/provet/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/novabyte/provet/releases/tag/v0.9.0
