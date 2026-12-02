package api

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestReadBounded(t *testing.T) {
	// A body that fits exactly is returned whole.
	got, err := readBounded(http.StatusOK, -1, strings.NewReader("12345"), 5)
	if err != nil || string(got) != "12345" {
		t.Fatalf("readBounded(fits) = %q, %v", got, err)
	}

	// One byte more is refused, announced or not.
	_, err = readBounded(http.StatusOK, -1, strings.NewReader("123456"), 5)
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Errorf("readBounded(unannounced, too long) error = %v, want ErrResponseTooLarge", err)
	}
	// Announced: refused before the body is read.
	body := strings.NewReader("123456")
	if _, err := readBounded(http.StatusOK, 6, body, 5); !errors.Is(err, ErrResponseTooLarge) {
		t.Errorf("readBounded(announced, too long) error = %v, want ErrResponseTooLarge", err)
	}
	if rest, _ := io.ReadAll(body); len(rest) != 6 {
		t.Errorf("%d bytes left unread of an announced oversized body, want all 6", len(rest))
	}

	// The body of a refusal is cut to errorBodyMax, never an error: it only
	// feeds the message of the HTTPError.
	long := strings.NewReader(strings.Repeat("x", errorBodyMax+10))
	got, err = readBounded(http.StatusBadRequest, -1, long, 5)
	if err != nil || len(got) != errorBodyMax {
		t.Errorf("readBounded(refusal) = %d bytes, %v; want %d bytes, no error", len(got), err, errorBodyMax)
	}
}
