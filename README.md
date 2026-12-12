Provet
===

Provet (pronounced "prove it") validates Protobuf messages in Go against the rules you declare with [Protovalidate](https://protovalidate.com)'s `buf.validate` options, without CEL.

Standard rules such as `min_len`, `email`, `required` and `unique` are implemented in Go and report the same rule IDs, field paths, rule paths and messages as Protovalidate. Custom rules are written in [Expr](https://expr-lang.org) instead of CEL, and declared with Provet's own `provet.v1` options. Provet compiles the rules of each message type once, the first time it sees the type or up front at startup, and reuses them for every call after.

Provet was created and is maintained by Chris Molozian ([@novabyte](https://github.com/novabyte)) and contributors.

## Features

* **Standard rules** - Every `buf.validate` rule for strings, bytes, numbers, enums, repeated fields, maps, Any, Durations, Timestamps, FieldMasks and wrappers, as well as `required`, `ignore` and oneof rules.
* **Custom rules** - Write rules in Expr for fields, list items, map keys and values, messages and predefined rules. Add your own functions too.
* **Type checked** - Rules are checked against your schema when they compile, a typo in a field name is a compilation error that `New` can report at startup.
* **Safe on unset fields** - A rule that reads an unset field without checking for it first is rejected, so leaving a field unset can't make a rule fail at run time.
* **Error details** - Violations convert to `buf.validate` messages to send as Connect or gRPC error details.
* **Partial updates** - Validate only the fields a `google.protobuf.FieldMask` names.
* **Cancellation** - Validation stops when the context is done, also inside the predicates of long-running custom rules.
* **Low overhead** - Compiled rules are cached without locks, and standard rules allocate nothing on valid scalar fields.

Have a look at the [package documentation](https://pkg.go.dev/github.com/novabyte/provet) for the full reference, and at [`example_test.go`](example_test.go) for runnable examples.

## Getting Started

Provet requires Go 1.26 or later.

1. Add Provet to your module.

   ```sh
   go get github.com/novabyte/provet
   ```

   Provet implements the `buf.validate` schema at BSR commit `474a40234d2e` (`buf.build/bufbuild/protovalidate`), checked with the Protovalidate v1.2.0 conformance suite. Custom rules need a 64-bit platform: on 32-bit ones, where 64-bit integer fields would wrap when converted for Expr, they fail to compile.

   __Note:__ The `provet.v1` options use provisional extension numbers (51159 and 51160, from the private range).

2. Add Protovalidate and Provet to the deps of your `buf.yaml`, then run `buf dep update`:

   ```yaml
   deps:
     - buf.build/bufbuild/protovalidate
     - buf.build/provet/provet
   ```

   Don't generate Go code for `provet.proto` itself. Its Go types come from this module (`provetpb/v1`), and a second copy registers the same file and extensions, which protobuf-go rejects at init. If you use buf's managed mode, disable `go_package` for both modules in `buf.gen.yaml`:

   ```yaml
   managed:
     enabled: true
     disable:
       - file_option: go_package
         module: buf.build/bufbuild/protovalidate
       - file_option: go_package
         module: buf.build/provet/provet
   ```

3. Declare rules in your schema. Standard rules use `buf.validate` as usual, and custom rules use the `provet.v1` options from [`provetpb/v1/provet.proto`](provetpb/v1/provet.proto):

   ```proto
   syntax = "proto3";

   package acme.user.v1;

   import "buf/validate/validate.proto";
   import "provetpb/v1/provet.proto";

   message CreateUserRequest {
       // A message rule: `this` is the request.
       option (provet.v1.message).expr = {
           id: "create_user.marketing_age"
           message: "marketing_opt_in requires an age of 16 or over"
           expression: "!this.marketing_opt_in || (this.age != nil && this.age >= 16)"
       };

       string name = 1 [
           (buf.validate.field).string = {
               min_len: 2
               max_len: 64
           },
           (provet.v1.field).expr = {
               id: "name.trimmed"
               message: "must not start or end with whitespace"
               expression: "this == trim(this)"
           }
       ];
       string email = 2 [(buf.validate.field).string.email = true];
       optional int32 age = 3 [(buf.validate.field).int32.gte = 0];
       bool marketing_opt_in = 4;
   }
   ```

4. Create a validator and validate your messages:

   ```go
   v, err := provet.New(provet.WithMessages(&userv1.CreateUserRequest{}))
   if err != nil {
       return err // a *provet.CompilationError, or several joined
   }

   err = v.Validate(ctx, &userv1.CreateUserRequest{Name: "A", Email: "ada@example.com"})
   if verr, ok := errors.AsType[*provet.ValidationError](err); ok {
       for _, viol := range verr.Violations {
           fmt.Println(viol.Field, viol.RuleID, viol.Message)
           // name string.min_len must be at least 2 characters
       }
   } else if err != nil {
       // A *provet.CompilationError or *provet.RuntimeError: the rules are
       // broken, not the message.
       return err
   }
   ```

You can also call `provet.Validate(ctx, msg)`, which validates with a shared Validator that has the default options. For servers, `provet.WithServices` compiles the request messages of every method of the given services.

## Usage

A `Validator` is safe for concurrent use. It compiles the rules of each message type the first time it validates one, or up front in `New`, and keeps them for its lifetime.

### Options

`New` takes options which change how rules compile and run:

* `WithMessages` and `WithServices` - Compile rules up front, so a broken rule fails startup instead of the first request that reaches it.
* `WithPrecompiledOnly` - Return a `CompilationError` for message types that weren't compiled up front, instead of compiling them on first use.
* `WithFunction` - Add your own functions to custom rules.
* `WithMaxRuleIterations` - Cap how many iterations one evaluation of a custom rule may run: those of its predicates, and the items of the lists and maps that builtins walk inside them.
* `WithStrictTime` - Report Timestamps and Durations that are out of range or not normalized as violations, instead of normalizing them and checking them against the field's other rules.
* `WithAllowUnknownRules` - Skip rules Provet can't resolve, such as those of a newer Protovalidate or predefined rules missing from the extension type resolver, instead of failing compilation. CEL rules always fail.

`WithMaxViolations`, `WithFailFast` and `WithNowFunc` work on `New` as defaults or on `Validate` for one call, and `Validate` also takes `WithFilter`. The package doc describes each option.

### Custom Rules

Each CEL field of Protovalidate has a `provet.v1` counterpart, so to port a rule you move it to the new option and rewrite its expression in Expr:

| Protovalidate (CEL) | Provet (Expr) |
|---------------------|---------------|
| `(buf.validate.field).cel` | `(provet.v1.field).expr` |
| `(buf.validate.field).cel_expression` | `(provet.v1.field).expression` |
| `(buf.validate.field).repeated.items.cel` | `(provet.v1.field).items.expr` |
| `(buf.validate.field).map.keys.cel` / `.map.values.cel` | `(provet.v1.field).keys.expr` / `.values.expr` |
| `(buf.validate.message).cel` | `(provet.v1.message).expr` |
| `(buf.validate.message).cel_expression` | `(provet.v1.message).expression` |
| `(buf.validate.predefined).cel` | `(provet.v1.predefined).expr` |

Rules that still use the CEL fields are a compilation error, so none is skipped silently. Every rule needs an `id`, unique among the rules of its field (including its items, keys and values) or message.

An expression returns a bool (false is a violation reported with the rule's message) or a string (non-empty is a violation with that message). It can read `this` (the value, or the message for message rules), `now` (a `time.Time`), and, in predefined rules, `rule` and `rules`. Besides Expr's builtins it can call `isEmail`, `isHostname`, `isIp`, `isIpPrefix`, `isUri`, `isUriRef`, `isHostAndPort`, `isNan`, `isInf`, `unique` and `bytesToString`.

You can add your own functions with `WithFunction`:

```go
reserved := map[string]bool{"admin": true}
v, err := provet.New(provet.WithFunction("isReserved",
    func(args ...any) (any, error) { return reserved[args[0].(string)], nil },
    new(func(string) bool),
))
```

Expressions are type checked against the message schema when they compile: unknown fields or functions and mismatched types are compilation errors. The package doc covers how Expr differs from CEL, including arithmetic, and has a table of common CEL idioms with their Expr equivalents.

### Unset Fields

Unlike CEL, Provet reads an unset field with presence as `nil`, and it rejects an expression that uses such a field before checking that it's set. Write `this.limit == nil || this.limit > 0`, not `this.limit > 0`. This way a message that leaves a field unset can't make a rule fail at run time.

### Errors

`Validate` returns nil when the message is valid, or one of these errors:

| Error | Sentinel (`errors.Is`) | Meaning |
|-------|------------------------|---------|
| `*ValidationError` | `ErrValidation` | The message breaks its rules; `Violations` lists them. |
| `*CompilationError` | `ErrCompilation` | A rule can't be built; names the descriptor, and the rule ID for custom rules. |
| `*RuntimeError` | `ErrRuntime` | A rule failed to evaluate; names the rule ID and field. |

It also returns the context's error once `ctx` is done.

Each `Violation` has the `RuleID`, the `Message`, the `Field` and `Rule` as `Path`s, the field and rule descriptors, and the value that broke the rule. Match on the `RuleID` rather than the `Message`, whose text may change.

For standard and predefined rules, `RuleValue()` and `Rules()` return copies of the broken rule's value and its rules message, for example to word messages differently. `ToProto()` on a violation or a `ValidationError` builds `buf.validate` messages for error details.

### Paths

A `Path` renders as `items[2].tags["a"]`. `Equal` and `HasPrefix` compare field names and subscripts only, so paths built from names match those of violations. You can use them to find the violations of a field, or to report your own failures in the same shape:

```go
if viol.Field.Equal(provet.Path{{Name: "email"}}) {
    // show viol.Message next to the email input
}

taken := provet.Violation{
    RuleID:  "user.name_taken",
    Message: "is already taken",
    Field:   provet.Path{{Name: "name"}},
}
```

`PathFromProto` turns a `buf.validate.FieldPath`, such as one from a failed request's error details, back into a `Path`. `FieldElement(fd)` with `AtIndex` and `AtKey` builds elements from descriptors.

### Partial Updates

Update requests often come with a `google.protobuf.FieldMask`, and the fields an update leaves empty shouldn't break their rules. `FieldMaskFilter` validates only what the mask names:

```go
filter := provet.FieldMaskFilter(req.GetUpdateMask().GetPaths()...)
err := v.Validate(ctx, req.GetUser(), provet.WithFilter(filter))
```

Mask paths are relative to the validated message, here the user. The filter checks the fields the paths name, everything nested in them and the fields on the way to them. Message rules only run for messages a path covers entirely, so those of the validated message itself don't run. A oneof's `required` rule also runs when a path names one of the oneof's fields.

An empty mask, or one with the path `*`, checks everything, including the validated message's own rules: [AIP-134](https://google.aip.dev/134) reads both as a full update. Empty paths are ignored, so a mask made by splitting an empty string checks everything too. `WithFilter` also takes your own `Filter` or `FilterFunc`.

### Connect and gRPC

Provet has no Connect or gRPC dependency, but an interceptor takes only a few lines. This Connect one rejects invalid requests with `InvalidArgument` and the violations as an error detail:

```go
func ValidateInterceptor(v *provet.Validator) connect.UnaryInterceptorFunc {
    return func(next connect.UnaryFunc) connect.UnaryFunc {
        return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
            msg, ok := req.Any().(proto.Message)
            if !ok {
                return next(ctx, req)
            }
            err := v.Validate(ctx, msg)
            if err == nil {
                return next(ctx, req)
            }
            if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
                return nil, ctxErr // Connect maps it to Canceled or DeadlineExceeded
            }
            verr, ok := errors.AsType[*provet.ValidationError](err)
            if !ok {
                // The rules are broken, not the request.
                return nil, connect.NewError(connect.CodeInternal, errors.New("request validation failed"))
            }
            connectErr := connect.NewError(connect.CodeInvalidArgument, err)
            if detail, err := connect.NewErrorDetail(verr.ToProto()); err == nil {
                connectErr.AddDetail(detail)
            }
            return nil, connectErr
        }
    }
}
```

Register it on handlers with `connect.WithInterceptors(ValidateInterceptor(v))`, and create `v` with `provet.WithServices` for the services it serves. Streaming handlers need the same check on every message they receive.

The gRPC equivalent is a unary server interceptor:

```go
func UnaryValidateInterceptor(v *provet.Validator) grpc.UnaryServerInterceptor {
    return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
        msg, ok := req.(proto.Message)
        if !ok {
            return handler(ctx, req)
        }
        err := v.Validate(ctx, msg)
        if err == nil {
            return handler(ctx, req)
        }
        if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
            return nil, status.FromContextError(ctxErr).Err()
        }
        verr, ok := errors.AsType[*provet.ValidationError](err)
        if !ok {
            // The rules are broken, not the request.
            return nil, status.Error(codes.Internal, "request validation failed")
        }
        st := status.New(codes.InvalidArgument, err.Error())
        if detailed, err := st.WithDetails(verr.ToProto()); err == nil {
            st = detailed
        }
        return nil, st.Err()
    }
}
```

Install it with `grpc.ChainUnaryInterceptor(UnaryValidateInterceptor(v))`. For streams, wrap the `grpc.ServerStream` in a stream interceptor and validate each message after `RecvMsg`.

### Why Expr?

Protovalidate writes its rules in CEL, and running CEL in Go means taking on cel-go and its dependencies. Provet implements the standard rules directly in Go instead, and runs custom rules with Expr, which has no dependencies of its own. That keeps Provet's `go.mod` down to protobuf-go, the generated `buf.validate` types, and Expr.

Custom rules written for Provet aren't portable: other Protovalidate implementations ignore the `provet.v1` options, and Protovalidate tooling such as `buf lint` doesn't check them. Expr also reads some things differently from CEL, such as unset fields and integer division, so rules ported from CEL need a careful look.

## Versioning

Provet's first releases are v0.9.x, so it can run in production before its API is frozen at v1.0.0. Until then, a minor release may change the API or the `provet.v1` options, as Go allows for v0 modules; [CHANGELOG.md](CHANGELOG.md) lists each breaking change.

## Contribute

Bug reports and pull requests are welcome on GitHub. If you'd like to add a feature, please open an issue first to discuss it.

The codebase requires Go 1.26 or later, [Task](https://taskfile.dev) and [Buf](https://buf.build). Run the tasks from the repository root:

```sh
task test         # run the tests of both modules
task conformance  # run the Protovalidate conformance suite
task lint         # buf lint and staticcheck
task fuzz         # fuzz each target for FUZZTIME (default 30s)
task coverage     # coverage of the tests and conformance suite combined
task generate     # regenerate the Go code of the protos (needs the BSR)
task vulncheck    # check both modules for known vulnerabilities
```

`internal/conformance` is maintained as a separate Go module, so the suite's dependencies (Buf's protovalidate, cel-go, the conformance tool) and the development tools (staticcheck, govulncheck) never reach Provet's `go.mod`.

### Special Thanks

A huge thank you to the team at Buf for Protovalidate and its conformance suite, which Provet is tested against, and to the authors of [Expr](https://expr-lang.org).

## License

This project is licensed under the [Apache License 2.0](LICENSE).
