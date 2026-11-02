package domain_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

const (
	userID   = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	tenantID = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
)

// nonCanonicalUUIDs não são UUIDs na forma canônica, em minúsculas.
var nonCanonicalUUIDs = []string{
	"",
	"acme",
	"0B6F3C2E-6D0A-4A39-9D43-6A1F0E3C8A01",
	"0b6f3c2e6d0a4a399d436a1f0e3c8a01",
	"{0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01}",
	"0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a0",
	"0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a0g",
}

func TestParseUserIDAcceptsCanonicalUUID(t *testing.T) {
	t.Parallel()

	id, err := domain.ParseUserID(userID)
	if err != nil || id.String() != userID {
		t.Errorf("ParseUserID(%q) = %q, %v; quer o mesmo UUID", userID, id, err)
	}
}

func TestParseUserIDRejectsNonCanonicalUUID(t *testing.T) {
	t.Parallel()

	for _, raw := range nonCanonicalUUIDs {
		if _, err := domain.ParseUserID(raw); !errors.Is(err, domain.ErrInvalidUserID) {
			t.Errorf("ParseUserID(%q) = %v, quer ErrInvalidUserID", raw, err)
		}
	}
}

func TestParseTenantIDAcceptsCanonicalUUID(t *testing.T) {
	t.Parallel()

	id, err := domain.ParseTenantID(tenantID)
	if err != nil || id.String() != tenantID {
		t.Errorf("ParseTenantID(%q) = %q, %v; quer o mesmo UUID", tenantID, id, err)
	}
}

func TestParseTenantIDRejectsNonCanonicalUUID(t *testing.T) {
	t.Parallel()

	for _, raw := range nonCanonicalUUIDs {
		if _, err := domain.ParseTenantID(raw); !errors.Is(err, domain.ErrInvalidTenantID) {
			t.Errorf("ParseTenantID(%q) = %v, quer ErrInvalidTenantID", raw, err)
		}
	}
}
