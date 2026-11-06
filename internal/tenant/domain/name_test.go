package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

func TestNewNameTrimsSpaces(t *testing.T) {
	t.Parallel()

	tests := []struct{ raw, want string }{
		{"Acme", "Acme"},
		{"  Acme Corp  ", "Acme Corp"},
		{"Ação & Cia.", "Ação & Cia."},
		{strings.Repeat("é", domain.MaxNameLength), strings.Repeat("é", domain.MaxNameLength)},
	}
	for _, tt := range tests {
		name, err := domain.NewName(tt.raw)
		if err != nil {
			t.Errorf("NewName(%q): %v", tt.raw, err)
			continue
		}
		if name.String() != tt.want {
			t.Errorf("NewName(%q).String() = %q, quer %q", tt.raw, name.String(), tt.want)
		}
	}
}

func TestNewNameRejectsInvalidName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw  string
		want error
	}{
		{"", domain.ErrNameRequired},
		{"   ", domain.ErrNameRequired},
		{strings.Repeat("a", domain.MaxNameLength+1), domain.ErrNameTooLong},
		{"Acme\nCorp", domain.ErrInvalidName},
		{"Acme\x00", domain.ErrInvalidName},
		{"\xff", domain.ErrInvalidName},
	}
	for _, tt := range tests {
		if _, err := domain.NewName(tt.raw); !errors.Is(err, tt.want) {
			t.Errorf("NewName(%.20q) = %v, quer %v", tt.raw, err, tt.want)
		}
	}
}
