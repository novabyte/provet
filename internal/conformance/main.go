// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

// Command conformance runs provet against Buf's Protovalidate conformance
// suite. The protovalidate-conformance tool starts it with a request of test
// cases on stdin and reads the results from stdout:
//
//	go build -o /tmp/provet-conformance . &&
//	go tool protovalidate-conformance --strict_message --strict_error \
//		--expected_failures=expected_failures.yaml /tmp/provet-conformance
//
// The suite writes custom rules in CEL fields, which provet rejects, so the
// executor first moves them into provet.v1 options (see cel.go) and
// translates the CEL the suite uses into Expr: method calls, macros such as
// all and exists, has(), reads of unset fields, which CEL reads as their
// defaults, integer division, uint literals, size, format and some
// conversions (see translate.go). Rule paths are mapped back to the CEL
// fields before the results are compared. What is left in
// expected_failures.yaml is CEL with no Expr equivalent (dyn).
//
// It is a separate module so provet's go.mod stays free of the test suite's
// dependencies.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"buf.build/gen/go/bufbuild/protovalidate-testing/protocolbuffers/go/buf/validate/conformance/harness"
	"github.com/novabyte/provet"
	"github.com/novabyte/provet/internal/exprhook"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("[provet-conformance] ")
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		log.Fatal(err)
	}
	req := &harness.TestConformanceRequest{}
	if err := proto.Unmarshal(data, req); err != nil {
		log.Fatal(err)
	}
	resp, err := run(req)
	if err != nil {
		log.Fatal(err)
	}
	out, err := proto.Marshal(resp)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := os.Stdout.Write(out); err != nil {
		log.Fatal(err)
	}
}

func run(req *harness.TestConformanceRequest) (*harness.TestConformanceResponse, error) {
	files, err := protodesc.NewFiles(req.GetFdset())
	if err != nil {
		return nil, fmt.Errorf("parse descriptors: %w", err)
	}
	if err := migrate(req.GetFdset(), files); err != nil {
		return nil, err
	}
	if files, err = protodesc.NewFiles(req.GetFdset()); err != nil {
		return nil, fmt.Errorf("parse migrated descriptors: %w", err)
	}
	types := &protoregistry.Types{}
	for file := range files.RangeFiles {
		for i := range file.Extensions().Len() {
			if err := types.RegisterExtension(dynamicpb.NewExtensionType(file.Extensions().Get(i))); err != nil {
				return nil, err
			}
		}
	}
	validator, err := provet.New(
		provet.WithExtensionTypeResolver(types),
		exprhook.WithExprOptions(celPatches()...).(provet.ValidatorOption),
	)
	if err != nil {
		return nil, err
	}
	resp := &harness.TestConformanceResponse{Results: map[string]*harness.TestResult{}}
	for name, tc := range req.GetCases() {
		resp.Results[name] = runCase(validator, files, tc)
	}
	return resp, nil
}

func runCase(validator *provet.Validator, files *protoregistry.Files, tc *anypb.Any) (result *harness.TestResult) {
	defer func() {
		if r := recover(); r != nil {
			result = unexpected("panic: %v", r)
		}
	}()
	name := tc.GetTypeUrl()[strings.LastIndexByte(tc.GetTypeUrl(), '/')+1:]
	desc, err := files.FindDescriptorByName(protoreflect.FullName(name))
	if err != nil {
		return unexpected("find descriptor: %v", err)
	}
	msg := dynamicpb.NewMessage(desc.(protoreflect.MessageDescriptor))
	if err := anypb.UnmarshalTo(tc, msg, proto.UnmarshalOptions{}); err != nil {
		return unexpected("unmarshal case: %v", err)
	}
	switch err := validator.Validate(context.Background(), msg).(type) {
	case nil:
		return &harness.TestResult{Result: &harness.TestResult_Success{Success: true}}
	case *provet.ValidationError:
		violations := err.ToProto()
		unmigratePaths(violations)
		return &harness.TestResult{Result: &harness.TestResult_ValidationError{ValidationError: violations}}
	case *provet.CompilationError:
		return &harness.TestResult{Result: &harness.TestResult_CompilationError{CompilationError: err.Error()}}
	case *provet.RuntimeError:
		return &harness.TestResult{Result: &harness.TestResult_RuntimeError{RuntimeError: err.Error()}}
	default:
		return unexpected("%v", err)
	}
}

func unexpected(format string, args ...any) *harness.TestResult {
	return &harness.TestResult{Result: &harness.TestResult_UnexpectedError{UnexpectedError: fmt.Sprintf(format, args...)}}
}
