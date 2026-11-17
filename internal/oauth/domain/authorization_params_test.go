package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// O par do apêndice B do RFC 7636.
const (
	rfcVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	rfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

func TestParseResponseTypeAcceptsOnlyCode(t *testing.T) {
	t.Parallel()

	if err := domain.ParseResponseType("code"); err != nil {
		t.Errorf("ParseResponseType(code) = %v", err)
	}
	tests := []struct {
		raw  string
		want error
	}{
		{"", domain.ErrInvalidRequest},
		{"token", domain.ErrUnsupportedResponseType},
		{"code id_token", domain.ErrUnsupportedResponseType},
	}
	for _, tt := range tests {
		if err := domain.ParseResponseType(tt.raw); !errors.Is(err, tt.want) {
			t.Errorf("ParseResponseType(%q) = %v, quer %v", tt.raw, err, tt.want)
		}
	}
}

func TestMatchRedirectURIComparesExactly(t *testing.T) {
	t.Parallel()

	registered := []string{"https://app.acme.com/callback", "com.acme.app:/callback", "http://127.0.0.1/cb", "http://[::1]:8080/cb"}
	for _, raw := range []string{
		"https://app.acme.com/callback",
		"com.acme.app:/callback",
		// O RFC 8252 (seção 7.3) manda aceitar qualquer porta no loopback.
		"http://127.0.0.1:51234/cb",
		"http://127.0.0.1/cb",
		"http://[::1]:9999/cb",
	} {
		uri, err := domain.MatchRedirectURI(registered, raw)
		if err != nil || uri.String() != raw {
			t.Errorf("MatchRedirectURI(%q) = %q, %v", raw, uri, err)
		}
	}
}

func TestMatchRedirectURIRejectsEverythingElse(t *testing.T) {
	t.Parallel()

	registered := []string{"https://app.acme.com/callback", "http://127.0.0.1/cb"}
	for _, raw := range []string{
		"",
		"https://app.acme.com/callback/",
		"https://app.acme.com/callback?x=1",
		"https://APP.acme.com/callback",
		"https://app.acme.com:443/callback",
		"https://evil.com/callback",
		"http://127.0.0.1:8080/outro",
		"http://localhost:8080/cb",
		"https://127.0.0.1:8080/cb",
	} {
		if _, err := domain.MatchRedirectURI(registered, raw); !errors.Is(err, domain.ErrInvalidRedirectURI) {
			t.Errorf("MatchRedirectURI(%q) = %v, quer ErrInvalidRedirectURI", raw, err)
		}
	}
	if _, err := domain.MatchRedirectURI(nil, "https://app.acme.com/callback"); !errors.Is(err, domain.ErrInvalidRedirectURI) {
		t.Errorf("MatchRedirectURI sem URIs registradas = %v, quer ErrInvalidRedirectURI", err)
	}
}

func TestCodeChallengeVerifiesTheRFC7636Pair(t *testing.T) {
	t.Parallel()

	challenge, err := domain.ParseCodeChallenge(rfcChallenge, "S256")
	if err != nil {
		t.Fatalf("ParseCodeChallenge = %v", err)
	}
	if challenge.String() != rfcChallenge {
		t.Errorf("String = %q", challenge)
	}
	if err := challenge.Verify(rfcVerifier); err != nil {
		t.Errorf("Verify com o verifier certo = %v", err)
	}
	for _, verifier := range []string{"", rfcVerifier + "x", strings.Repeat("a", 42), strings.Repeat("a", 129), rfcVerifier[:42] + "!"} {
		if err := challenge.Verify(verifier); !errors.Is(err, domain.ErrInvalidGrant) {
			t.Errorf("Verify(%q) = %v, quer ErrInvalidGrant", verifier, err)
		}
	}
}

func TestParseCodeChallengeRequiresS256(t *testing.T) {
	t.Parallel()

	tests := []struct{ challenge, method string }{
		{"", ""},
		{rfcChallenge, ""},
		{rfcChallenge, "plain"},
		{rfcChallenge, "s256"},
		{"", "S256"},
		{rfcChallenge[:42], "S256"},
		{rfcChallenge + "A", "S256"},
		{rfcChallenge[:42] + "=", "S256"},
	}
	for _, tt := range tests {
		if _, err := domain.ParseCodeChallenge(tt.challenge, tt.method); !errors.Is(err, domain.ErrInvalidRequest) {
			t.Errorf("ParseCodeChallenge(%q, %q) = %v, quer ErrInvalidRequest", tt.challenge, tt.method, err)
		}
	}
}

func TestParseStateKeepsTheClientValue(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"", "xyz", "a b~!"} {
		state, err := domain.ParseState(raw)
		if err != nil || state.String() != raw {
			t.Errorf("ParseState(%q) = %q, %v", raw, state, err)
		}
	}
	for _, raw := range []string{"a\nb", "é", strings.Repeat("a", domain.MaxStateLength+1)} {
		if _, err := domain.ParseState(raw); !errors.Is(err, domain.ErrInvalidRequest) {
			t.Errorf("ParseState(%q) = %v, quer ErrInvalidRequest", raw, err)
		}
	}
}
