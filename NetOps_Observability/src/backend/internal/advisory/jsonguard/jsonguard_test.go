// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package jsonguard

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestCheckShape(t *testing.T) {
	cases := []struct {
		name  string
		in    string
		depth int
		want  error
	}{
		{"flat object", `{"a":1}`, 1, nil},
		{"nested at limit", `{"a":[{"b":1}]}`, 3, nil},
		{"nested over limit", `{"a":[{"b":[1]}]}`, 3, ErrTooDeep},
		{"brackets inside string ignored", `{"a":"[[[[{{{{"}`, 1, nil},
		{"escaped quote inside string", `{"a":"x\"[[[["}`, 1, nil},
		{"escaped backslash then quote", `{"a":"x\\","b":[1]}`, 2, nil},
		{"unbalanced close", `{"a":1}}`, 4, ErrMalformed},
		{"unterminated", `{"a":[1`, 4, ErrMalformed},
		{"unterminated string", `{"a":"x`, 4, ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := CheckShape([]byte(c.in), 1<<20, c.depth)
			if c.want == nil && err != nil {
				t.Fatalf("unexpected error %v", err)
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestCheckShapeTooLarge(t *testing.T) {
	if err := CheckShape([]byte(`{"a":1}`), 3, 8); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestDeepDocumentRefusedBeforeDecode(t *testing.T) {
	// 100k nested arrays: the decoder never sees it.
	doc := strings.Repeat("[", 100000) + strings.Repeat("]", 100000)
	var v any
	if err := Decode([]byte(doc), 1<<20, 64, &v); !errors.Is(err, ErrTooDeep) {
		t.Fatalf("err = %v, want ErrTooDeep", err)
	}
}

func TestDecodeTypeMismatchIsError(t *testing.T) {
	var v struct {
		N int `json:"n"`
	}
	if err := Decode([]byte(`{"n":"x"}`), 1<<10, 4, &v); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

func TestReadBounded(t *testing.T) {
	if _, err := ReadBounded(bytes.NewReader(make([]byte, 11)), 10); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over-limit read err = %v, want ErrTooLarge", err)
	}
	got, err := ReadBounded(bytes.NewReader(make([]byte, 10)), 10)
	if err != nil || len(got) != 10 {
		t.Fatalf("at-limit read = %d bytes, %v", len(got), err)
	}
	if _, err := ReadBounded(bytes.NewReader(nil), 0); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("zero limit err = %v, want ErrTooLarge", err)
	}
}
