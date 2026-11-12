package domain_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	tenantA  = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	keyOne   = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	keyTwo   = "5e2a7d10-93c4-4f8b-a6d2-1c0b9e8f7a63"
	keyThree = "c4a1f0e2-7b3d-4e59-8a6c-2d1f0b9e8c74"
)

func TestParseIDsAcceptCanonicalUUID(t *testing.T) {
	t.Parallel()

	if id, err := domain.ParseTenantID(tenantA); err != nil || id.String() != tenantA {
		t.Errorf("ParseTenantID = %q, %v", id, err)
	}
	if id, err := domain.ParseKeyID(keyOne); err != nil || id.String() != keyOne {
		t.Errorf("ParseKeyID = %q, %v", id, err)
	}
}

func TestParseIDsRejectAnythingElse(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"", "acme", "7C1D9E44-2F5B-4C8E-B1A7-3E9D5F2A6B02"} {
		if _, err := domain.ParseTenantID(raw); !errors.Is(err, domain.ErrInvalidTenantID) {
			t.Errorf("ParseTenantID(%q) = %v, quer ErrInvalidTenantID", raw, err)
		}
		if _, err := domain.ParseKeyID(raw); !errors.Is(err, domain.ErrInvalidKeyID) {
			t.Errorf("ParseKeyID(%q) = %v, quer ErrInvalidKeyID", raw, err)
		}
	}
}
