// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

// Package exprhook gives provet's own tools, such as its conformance runner,
// what the public API doesn't: Expr compile options for custom rules.
package exprhook

import "github.com/expr-lang/expr"

// WithExprOptions returns a provet.ValidatorOption that adds opts to the
// Expr compile options of every custom rule, after provet's own and before
// provet sets the environment and accepted result types. provet sets it when
// it is initialized.
var WithExprOptions func(opts ...expr.Option) any
