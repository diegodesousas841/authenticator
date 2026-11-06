package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

const (
	clientID = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	tenantID = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
)

var nonCanonicalUUIDs = []string{
	"", "acme", "0B6F3C2E-6D0A-4A39-9D43-6A1F0E3C8A01", "0b6f3c2e6d0a4a399d436a1f0e3c8a01",
	"{0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01}", "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a0g",
}

func TestParseIDsAcceptCanonicalUUID(t *testing.T) {
	t.Parallel()

	if id, err := domain.ParseClientID(clientID); err != nil || id.String() != clientID {
		t.Errorf("ParseClientID = %q, %v; quer o mesmo UUID", id, err)
	}
	if id, err := domain.ParseTenantID(tenantID); err != nil || id.String() != tenantID {
		t.Errorf("ParseTenantID = %q, %v; quer o mesmo UUID", id, err)
	}
}

func TestParseIDsRejectNonCanonicalUUID(t *testing.T) {
	t.Parallel()

	for _, raw := range nonCanonicalUUIDs {
		if _, err := domain.ParseClientID(raw); !errors.Is(err, domain.ErrInvalidClientID) {
			t.Errorf("ParseClientID(%q) = %v, quer ErrInvalidClientID", raw, err)
		}
		if _, err := domain.ParseTenantID(raw); !errors.Is(err, domain.ErrInvalidTenantID) {
			t.Errorf("ParseTenantID(%q) = %v, quer ErrInvalidTenantID", raw, err)
		}
	}
}

func TestNewNameTrimsAndValidates(t *testing.T) {
	t.Parallel()

	if name, err := domain.NewName("  App da Acme  "); err != nil || name.String() != "App da Acme" {
		t.Errorf("NewName = %q, %v; quer App da Acme", name, err)
	}
	tests := []struct {
		raw  string
		want error
	}{
		{"", domain.ErrNameRequired},
		{"  ", domain.ErrNameRequired},
		{strings.Repeat("a", domain.MaxNameLength+1), domain.ErrNameTooLong},
		{"App\nAcme", domain.ErrInvalidName},
	}
	for _, tt := range tests {
		if _, err := domain.NewName(tt.raw); !errors.Is(err, tt.want) {
			t.Errorf("NewName(%.20q) = %v, quer %v", tt.raw, err, tt.want)
		}
	}
}

func TestParseClientType(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"confidential", "public"} {
		if got, err := domain.ParseClientType(raw); err != nil || string(got) != raw {
			t.Errorf("ParseClientType(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "Public", "private"} {
		if _, err := domain.ParseClientType(raw); !errors.Is(err, domain.ErrInvalidClientType) {
			t.Errorf("ParseClientType(%q) = %v, quer ErrInvalidClientType", raw, err)
		}
	}
}
