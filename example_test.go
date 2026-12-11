// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet_test

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/novabyte/provet"
	examplepbv1 "github.com/novabyte/provet/internal/examplepb/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// The messages of these examples are declared in
// internal/examplepb/v1/example.proto.

// This example validates a CreateUserRequest, declared with these rules
// (other fields omitted):
//
//	message CreateUserRequest {
//	    option (provet.v1.message).expr = {
//	        id: "create_user.marketing_age"
//	        message: "marketing_opt_in requires an age of 16 or over"
//	        expression: "!this.marketing_opt_in || (this.age != nil && this.age >= 16)"
//	    };
//
//	    string name = 1 [
//	        (buf.validate.field).string = {min_len: 2, max_len: 64},
//	        (provet.v1.field).expr = {
//	            id: "name.trimmed"
//	            message: "must not start or end with whitespace"
//	            expression: "this == trim(this)"
//	        }
//	    ];
//	    string email = 2 [(buf.validate.field).string.email = true];
//	    optional int32 age = 3 [(buf.validate.field).int32.gte = 0];
//	    repeated string tags = 4 [
//	        (buf.validate.field).repeated = {unique: true, items: {string: {max_len: 16}}},
//	        (provet.v1.field).items.expr = {
//	            id: "tags.lowercase"
//	            message: "must be lowercase"
//	            expression: "this == lower(this)"
//	        }
//	    ];
//	    bool marketing_opt_in = 7;
//	}
func Example() {
	// Compile the rules up front, so a broken rule fails startup.
	v, err := provet.New(provet.WithMessages(&examplepbv1.CreateUserRequest{}))
	if err != nil {
		log.Fatal(err)
	}

	req := &examplepbv1.CreateUserRequest{
		Name:           " Ada",
		Email:          "ada.example.com",
		Tags:           []string{"admin", "Beta", "admin"},
		MarketingOptIn: true,
	}
	err = v.Validate(context.Background(), req)
	if verr, ok := errors.AsType[*provet.ValidationError](err); ok {
		for _, viol := range verr.Violations {
			fmt.Printf("%-26s %-8s %s\n", viol.RuleID, viol.Field, viol.Message)
		}
	}
	// Output:
	// create_user.marketing_age           marketing_opt_in requires an age of 16 or over
	// name.trimmed               name     must not start or end with whitespace
	// string.email               email    must be a valid email address
	// repeated.unique            tags     repeated value must contain unique items
	// tags.lowercase             tags[1]  must be lowercase
}

// This example validates the CreateUserRequest of the package example.
func ExampleValidator_Validate() {
	v, err := provet.New(provet.WithMessages(&examplepbv1.CreateUserRequest{}))
	if err != nil {
		log.Fatal(err)
	}

	req := &examplepbv1.CreateUserRequest{Name: "A", Email: "ada@"}
	err = v.Validate(context.Background(), req)
	if verr, ok := errors.AsType[*provet.ValidationError](err); ok {
		// The request is invalid. ToProto returns the violations as a
		// buf.validate.Violations message, for an error detail.
		details := verr.ToProto()
		fmt.Println(len(details.GetViolations()), "violations")
		for _, d := range details.GetViolations() {
			fmt.Println(provet.PathFromProto(d.GetField()), d.GetRuleId())
		}
	} else if err != nil {
		// A *CompilationError or *RuntimeError: the rules are broken, not
		// the request.
		log.Fatal(err)
	}
	// Output:
	// 2 violations
	// name string.min_len
	// email string.email
}

// This example validates the user of an UpdateUserRequest:
//
//	message User {
//	    string name = 1 [(buf.validate.field).string = {min_len: 2, max_len: 64}];
//	    string email = 2 [(buf.validate.field).string.email = true];
//	    Address address = 3;
//	}
//
//	message UpdateUserRequest {
//	    User user = 1 [(buf.validate.field).required = true];
//	    google.protobuf.FieldMask update_mask = 2;
//	}
func ExampleFieldMaskFilter() {
	// An update that only changes the name. The email is left empty, which
	// breaks its rule, but isn't part of the update.
	req := &examplepbv1.UpdateUserRequest{
		User:       &examplepbv1.User{Name: "A"},
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"name"}},
	}

	filter := provet.FieldMaskFilter(req.GetUpdateMask().GetPaths()...)
	err := provet.Validate(context.Background(), req.GetUser(), provet.WithFilter(filter))
	fmt.Println(err)

	// A mask with no paths, like one with "*", replaces the whole user, so
	// all of it is checked.
	filter = provet.FieldMaskFilter()
	err = provet.Validate(context.Background(), req.GetUser(), provet.WithFilter(filter))
	if verr, ok := errors.AsType[*provet.ValidationError](err); ok {
		for _, viol := range verr.Violations {
			fmt.Println(viol)
		}
	}
	// Output:
	// provet: validation error: name: must be at least 2 characters
	// name: must be at least 2 characters
	// email: value is empty, which is not a valid email address
}

// This example validates the CreateUserRequest of the package example.
func ExampleViolation() {
	req := &examplepbv1.CreateUserRequest{Name: "ada", Email: "ada@"}
	var violations []provet.Violation
	if err := provet.Validate(context.Background(), req); err != nil {
		verr, ok := errors.AsType[*provet.ValidationError](err)
		if !ok {
			log.Fatal(err)
		}
		violations = verr.Violations
	}

	// Report what the rules can't check, such as a name already in use, in
	// the same shape.
	taken := map[string]bool{"ada": true}
	if taken[req.GetName()] {
		violations = append(violations, provet.Violation{
			RuleID:  "user.name_taken",
			Message: "is already taken",
			Field:   provet.Path{{Name: "name"}},
		})
	}

	// Find the violations of a field, for example to show them next to a
	// form input.
	email := provet.Path{{Name: "email"}}
	for _, viol := range violations {
		if viol.Field.Equal(email) {
			fmt.Println("email address:", viol.Message)
		} else {
			fmt.Println(viol)
		}
	}
	// Output:
	// email address: must be a valid email address
	// name: is already taken
}

// This example validates a SetHandleRequest, whose rule calls a function
// the Validator must provide:
//
//	message SetHandleRequest {
//	    string handle = 1 [
//	        (buf.validate.field).string.pattern = "^[a-z][a-z0-9_]{2,15}$",
//	        (provet.v1.field).expr = {
//	            id: "handle.reserved"
//	            message: "is reserved"
//	            expression: "!isReserved(this)"
//	        }
//	    ];
//	}
func ExampleWithFunction() {
	reserved := map[string]bool{"admin": true, "support": true}
	v, err := provet.New(
		// SetHandleRequest's rule calls isReserved(this) on the handle.
		provet.WithFunction("isReserved", func(args ...any) (any, error) {
			return reserved[args[0].(string)], nil
		}, new(func(string) bool)),
		provet.WithMessages(&examplepbv1.SetHandleRequest{}),
	)
	if err != nil {
		log.Fatal(err)
	}

	for _, handle := range []string{"ada", "admin"} {
		err := v.Validate(context.Background(), &examplepbv1.SetHandleRequest{Handle: handle})
		fmt.Printf("%s: %v\n", handle, err)
	}
	// Output:
	// ada: <nil>
	// admin: provet: validation error: handle: is reserved
}

// This example validates the CreateUserRequest of the package example.
func ExampleWithMaxViolations() {
	// Report at most two violations per Validate call.
	v, err := provet.New(provet.WithMaxViolations(2))
	if err != nil {
		log.Fatal(err)
	}

	req := &examplepbv1.CreateUserRequest{
		Name:  "Ada",
		Email: "ada@example.com",
		Tags:  []string{"A", "B", "C", "D"},
	}
	err = v.Validate(context.Background(), req)
	if verr, ok := errors.AsType[*provet.ValidationError](err); ok {
		for _, viol := range verr.Violations {
			fmt.Println(viol)
		}
	}

	// Options given to Validate override those of New for one call.
	err = v.Validate(context.Background(), req, provet.WithFailFast())
	fmt.Println(err)
	// Output:
	// tags[0]: must be lowercase
	// tags[1]: must be lowercase
	// provet: validation error: tags[0]: must be lowercase
}
