# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until v1.0.0, a minor release may change the API; each such change is listed under Changed or Removed and starts with **Breaking:**.

## [Unreleased]

### Added

- CI runs the tests on macOS and Windows, and nightly with the latest Expr release.

### Changed

- **Breaking:** `isNan` and `isInf` need float arguments, and the version of `isIp` and `isIpPrefix` and the sign of `isInf` need a signed int, checked when the rule compiles rather than failing or being ignored when it runs. Convert with `float()` or `int()`; integer literals such as `isInf(1)` still work.
- **Breaking:** Results of `WithFunction` functions whose return type can hold nil (interfaces, pointers, maps, slices, ...) must be handled like unset fields: compare them, use `??`, or bind them with `let` and check them first.
- **Breaking:** `unique` compares items as CEL does: numbers by value (`[1, 1.0]` isn't unique), bytes never equal to strings, and NaN equal to nothing.
- **Breaking:** Custom rules fail to compile where Go's `int` is narrower than 64 bits. Standard rules are unaffected.
- **Breaking:** `FieldMaskFilter` ignores empty paths, so `FieldMaskFilter("")` checks everything instead of nothing.
- **Breaking:** With `WithStrictTime`, a malformed Timestamp or Duration reports only `timestamp.valid` or `duration.valid`, not also its field's other rules.
- `unique` accepts lists of any type, such as `split(s, ',')` and `1..3`.
- `WithMaxRuleIterations` also counts the items that builtins and operators walk inside predicates, such as `# in this.ids`. A rule close to its limit may now exceed it.
- Rules too costly to analyze, such as deeply nested `reduce` calls, fail to compile instead of taking exponential time.
- Operators the rule analysis doesn't know, such as those of a newer Expr, are a compilation error, like unknown builtins.
- Predicates over `values(m)` of a map of messages don't need nil checks.
- Faster validation: maps are sorted by key only when an entry fails, with the same results; field rules on lists and maps of messages convert only the fields they read; and `repeated.unique` returns early on lists of fewer than two items.
- The conformance runner translates CEL's `has()`, default values and integer division, so only one custom-rule case, which uses `dyn()`, is still expected to fail.

### Fixed

- The README and package doc named the BSR module `buf.build/novabyte/provet`, which doesn't exist; it is `buf.build/provet/provet`.
- Some rules compiled but could fail at run time on unset or null values, such as `(this.e ?? {}).a > 0`, `m[#]` over `keys(m)` of a `Struct`, or `this.lv != nil && len(this.lv) > 0` on a `ListValue`. They now fail to compile, or run.
- Validation checks the context between the custom rules of a field or message, as documented.
- `Validate` panicked on `repeated` rules such as `min_items` of repeated wrapper fields like `repeated google.protobuf.Int32Value`. They now apply, and `repeated.unique` on them is a compilation error.
- `ToProto` on a nil `*ValidationError`, and nil messages given to `WithMessages` or `WithMessageDescriptors`, no longer panic.
- Docs: `bitshl` drops the bits it shifts out, like Go's `<<`, rather than failing; and for message rules, `Violation.Field` and `RuntimeError.Field` hold the path to the message, empty only for the validated message itself.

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
