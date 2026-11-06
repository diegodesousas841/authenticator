package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

func TestNewRedirectURIAcceptsAllowedForms(t *testing.T) {
	t.Parallel()

	valid := []string{
		"https://app.acme.com/callback",
		"https://app.acme.com:8443/cb?tenant=acme",
		// Loopback por IP literal, para apps nativos (RFC 8252).
		"http://127.0.0.1:8080/callback",
		"http://[::1]/callback",
		// Esquema privado em domínio reverso, para apps nativos.
		"com.acme.app:/oauth2redirect",
		"com.acme.app://callback",
	}
	for _, raw := range valid {
		uri, err := domain.NewRedirectURI(raw)
		if err != nil {
			t.Errorf("NewRedirectURI(%q): %v", raw, err)
			continue
		}
		// A comparação no /authorize é exata, então a URI fica como veio.
		if uri.String() != raw {
			t.Errorf("NewRedirectURI(%q).String() = %q", raw, uri.String())
		}
	}
}

func TestNewRedirectURIRejectsUnsafeForms(t *testing.T) {
	t.Parallel()

	invalid := map[string]string{
		"vazia":                  "",
		"relativa":               "app.acme.com/callback",
		"https sem host":         "https:///callback",
		"fragmento":              "https://app.acme.com/callback#token",
		"usuário na URI":         "https://ana@app.acme.com/callback",
		"curinga":                "https://*.acme.com/callback",
		"http fora do loopback":  "http://app.acme.com/callback",
		"localhost por nome":     "http://localhost:8080/callback",
		"javascript":             "javascript:alert(1)",
		"data":                   "data:text/html,oi",
		"file":                   "file:///etc/passwd",
		"esquema sem domínio":    "myapp:/callback",
		"espaço":                 "https://app.acme.com/call back",
		"longa demais":           "https://app.acme.com/" + strings.Repeat("a", domain.MaxRedirectURILength),
		"esquema privado vazio":  "com.acme.app:",
		"http sem host":          "http:/callback",
		"loopback não canônico":  "http://127.1/callback",
		"loopback com zona IPv6": "http://[::1%25eth0]/callback",
	}
	for name, raw := range invalid {
		if _, err := domain.NewRedirectURI(raw); !errors.Is(err, domain.ErrInvalidRedirectURI) {
			t.Errorf("%s: NewRedirectURI(%q) = %v, quer ErrInvalidRedirectURI", name, raw, err)
		}
	}
}

func TestNewRedirectURIsRejectsDuplicatesAndTooMany(t *testing.T) {
	t.Parallel()

	if uris, err := domain.NewRedirectURIs(nil); err != nil || len(uris) != 0 {
		t.Errorf("NewRedirectURIs(nil) = %v, %v; quer lista vazia", uris, err)
	}
	dup := []string{"https://app.acme.com/cb", "https://app.acme.com/cb"}
	if _, err := domain.NewRedirectURIs(dup); !errors.Is(err, domain.ErrDuplicateRedirectURI) {
		t.Errorf("NewRedirectURIs com repetição = %v, quer ErrDuplicateRedirectURI", err)
	}
	many := make([]string, domain.MaxRedirectURIs+1)
	for i := range many {
		many[i] = "https://app.acme.com/cb" + strings.Repeat("x", i)
	}
	if _, err := domain.NewRedirectURIs(many); !errors.Is(err, domain.ErrTooManyRedirectURIs) {
		t.Errorf("NewRedirectURIs com %d URIs = %v, quer ErrTooManyRedirectURIs", len(many), err)
	}
}
