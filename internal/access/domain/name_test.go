package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

func TestNewNameTrimsSpaces(t *testing.T) {
	t.Parallel()

	if name, err := domain.NewName("  Faturamento  "); err != nil || name.String() != "Faturamento" {
		t.Errorf("NewName = %q, %v; quer Faturamento", name, err)
	}
}

func TestNewNameRejectsInvalidName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw  string
		want error
	}{
		{"", domain.ErrNameRequired},
		{"  ", domain.ErrNameRequired},
		{strings.Repeat("a", domain.MaxNameLength+1), domain.ErrNameTooLong},
		{"Fatura\nmento", domain.ErrInvalidName},
		{"\xff", domain.ErrInvalidName},
	}
	for _, tt := range tests {
		if _, err := domain.NewName(tt.raw); !errors.Is(err, tt.want) {
			t.Errorf("NewName(%.20q) = %v, quer %v", tt.raw, err, tt.want)
		}
	}
}
