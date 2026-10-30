package domain_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

func TestParseIDAcceptsCanonicalUUID(t *testing.T) {
	t.Parallel()

	const raw = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	id, err := domain.ParseID(raw)
	if err != nil {
		t.Fatalf("ParseID(%q): %v", raw, err)
	}
	if id.String() != raw {
		t.Errorf("ParseID(%q).String() = %q, quer %q", raw, id.String(), raw)
	}
}

func TestParseIDRejectsNonCanonicalUUID(t *testing.T) {
	t.Parallel()

	invalid := []string{
		"",
		"acme",
		"0B6F3C2E-6D0A-4A39-9D43-6A1F0E3C8A01",
		"0b6f3c2e6d0a4a399d436a1f0e3c8a01",
		"{0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01}",
		"0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a0",
		"0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a0g",
	}
	for _, raw := range invalid {
		if _, err := domain.ParseID(raw); !errors.Is(err, domain.ErrInvalidID) {
			t.Errorf("ParseID(%q) = %v, quer ErrInvalidID", raw, err)
		}
	}
}
