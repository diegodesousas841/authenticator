package domain_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// opaqueA e opaqueB são tokens opacos válidos: 32 bytes em base64url.
const (
	opaqueA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	opaqueB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
)

func mustOpaque(t *testing.T, raw string) domain.OpaqueToken {
	t.Helper()
	token, ok := domain.ParseOpaqueToken(raw)
	if !ok {
		t.Fatalf("ParseOpaqueToken(%q) recusou um token válido", raw)
	}
	return token
}

func TestParseOpaqueTokenAcceptsOnly256BitsInBase64URL(t *testing.T) {
	t.Parallel()

	if token := mustOpaque(t, opaqueA); token.Reveal() != opaqueA {
		t.Errorf("Reveal = %q", token.Reveal())
	}
	for _, raw := range []string{"", "curto", opaqueA + "A", opaqueA[:42] + "=", opaqueA[:42] + "+", strings.Repeat("A", 44)} {
		if _, ok := domain.ParseOpaqueToken(raw); ok {
			t.Errorf("ParseOpaqueToken(%q) aceitou um token malformado", raw)
		}
	}
}

func TestOpaqueTokenHashIsStableAndDistinct(t *testing.T) {
	t.Parallel()

	a, b := mustOpaque(t, opaqueA), mustOpaque(t, opaqueB)
	if a.Hash() != mustOpaque(t, opaqueA).Hash() {
		t.Error("o hash do mesmo token mudou")
	}
	if a.Hash() == b.Hash() || a.Hash().IsZero() {
		t.Error("tokens diferentes tiveram o mesmo hash, ou o hash saiu zerado")
	}
	restored, err := domain.ParseTokenHash(a.Hash().Bytes())
	if err != nil || restored != a.Hash() {
		t.Errorf("ParseTokenHash(Bytes) = %v, %v", restored, err)
	}
	if _, err := domain.ParseTokenHash([]byte("curto")); err == nil {
		t.Error("ParseTokenHash aceitou um hash que não tem 32 bytes")
	}
}

func TestOpaqueTokenNeverPrintsItself(t *testing.T) {
	t.Parallel()

	token := mustOpaque(t, opaqueA)
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, token); strings.Contains(got, opaqueA) {
			t.Errorf("%s mostrou o token: %s", format, got)
		}
	}
}
