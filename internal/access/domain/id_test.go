package domain_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

const (
	tenantA = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	billing = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
)

func TestParseIDsAcceptCanonicalUUID(t *testing.T) {
	t.Parallel()

	if id, err := domain.ParseTenantID(tenantA); err != nil || id.String() != tenantA {
		t.Errorf("ParseTenantID = %q, %v", id, err)
	}
	if id, err := domain.ParseAPIID(billing); err != nil || id.String() != billing {
		t.Errorf("ParseAPIID = %q, %v", id, err)
	}
}

func TestParseIDsRejectAnythingElse(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"", "acme", "7C1D9E44-2F5B-4C8E-B1A7-3E9D5F2A6B02"} {
		if _, err := domain.ParseTenantID(raw); !errors.Is(err, domain.ErrInvalidTenantID) {
			t.Errorf("ParseTenantID(%q) = %v, quer ErrInvalidTenantID", raw, err)
		}
		if _, err := domain.ParseAPIID(raw); !errors.Is(err, domain.ErrInvalidAPIID) {
			t.Errorf("ParseAPIID(%q) = %v, quer ErrInvalidAPIID", raw, err)
		}
	}
}
