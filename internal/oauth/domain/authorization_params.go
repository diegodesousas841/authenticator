package domain

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
)

// Códigos de erro do /authorize e do authorization_code. Os do RFC 6749 têm os
// valores dele.
const (
	// ErrUnsupportedResponseType indica um response_type diferente de code.
	ErrUnsupportedResponseType Error = "unsupported_response_type"
	// ErrInvalidRedirectURI indica um redirect_uri que não é um dos
	// registrados no client. Nunca vira redirecionamento: mandar o navegador a
	// uma URI não registrada é o que o RFC 6749 proíbe (seção 4.1.2.1).
	ErrInvalidRedirectURI Error = "invalid_redirect_uri"
	// ErrInvalidGrant indica um código inválido, vencido, já usado, de outro
	// client ou com um code_verifier que não confere.
	ErrInvalidGrant Error = "invalid_grant"
	// ErrAccessDenied indica que o usuário recusou o consentimento.
	ErrAccessDenied Error = "access_denied"
)

// responseTypeCode é o único response_type do perfil (veja ADR 0007).
const responseTypeCode = "code"

// ParseResponseType confere o response_type do /authorize. Devolve
// ErrInvalidRequest se ele falta e ErrUnsupportedResponseType se não é code.
func ParseResponseType(raw string) error {
	switch raw {
	case "":
		return fmt.Errorf("%w: response_type ausente", ErrInvalidRequest)
	case responseTypeCode:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedResponseType, raw)
	}
}

// RedirectURI é o redirect_uri do pedido, já conferido contra os do client.
type RedirectURI struct {
	value string
}

// MatchRedirectURI devolve requested se ele é um dos registered, que o
// contexto client já validou. A comparação é exata, menos a porta no loopback
// por http, que o RFC 8252 (seção 7.3) manda aceitar qualquer: um app nativo
// só sabe a porta na hora. Devolve ErrInvalidRedirectURI.
func MatchRedirectURI(registered []string, requested string) (RedirectURI, error) {
	if requested != "" && slices.Contains(registered, requested) {
		return RedirectURI{value: requested}, nil
	}
	if loopback, ok := withoutLoopbackPort(requested); ok {
		for _, uri := range registered {
			if other, ok := withoutLoopbackPort(uri); ok && other == loopback {
				return RedirectURI{value: requested}, nil
			}
		}
	}
	return RedirectURI{}, fmt.Errorf("%w: %q", ErrInvalidRedirectURI, requested)
}

// withoutLoopbackPort devolve raw sem a porta, se ele é http num IP de
// loopback literal.
func withoutLoopbackPort(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" {
		return "", false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || !addr.IsLoopback() || addr.Zone() != "" || addr.String() != u.Hostname() {
		return "", false
	}
	u.Host = u.Hostname()
	if addr.Is6() {
		u.Host = "[" + u.Host + "]"
	}
	return u.String(), true
}

func (u RedirectURI) String() string {
	return u.value
}

// codeChallengeMethodS256 é o único método de PKCE do perfil (veja ADR 0007).
const codeChallengeMethodS256 = "S256"

var (
	// challengePattern é o BASE64URL sem preenchimento de um SHA-256.
	challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	// verifierPattern é o code_verifier do RFC 7636 (seção 4.1).
	verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
)

// CodeChallenge é o code_challenge do PKCE, sempre S256.
type CodeChallenge struct {
	value string
}

// ParseCodeChallenge lê o code_challenge e o code_challenge_method. O PKCE é
// obrigatório para todo client, e só com S256. Devolve ErrInvalidRequest.
func ParseCodeChallenge(challenge, method string) (CodeChallenge, error) {
	if method != codeChallengeMethodS256 {
		return CodeChallenge{}, fmt.Errorf("%w: code_challenge_method precisa ser S256, veio %q", ErrInvalidRequest, method)
	}
	if !challengePattern.MatchString(challenge) {
		return CodeChallenge{}, fmt.Errorf("%w: code_challenge malformado", ErrInvalidRequest)
	}
	return CodeChallenge{value: challenge}, nil
}

// Verify confere o code_verifier contra o desafio, em tempo constante.
// Devolve ErrInvalidGrant.
func (c CodeChallenge) Verify(verifier string) error {
	if !verifierPattern.MatchString(verifier) {
		return fmt.Errorf("%w: code_verifier malformado", ErrInvalidGrant)
	}
	digest := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(digest[:])
	if subtle.ConstantTimeCompare([]byte(computed), []byte(c.value)) != 1 {
		return fmt.Errorf("%w: code_verifier não confere", ErrInvalidGrant)
	}
	return nil
}

func (c CodeChallenge) String() string {
	return c.value
}

// MaxStateLength limita o state, que volta inteiro ao client.
const MaxStateLength = 2048

// State é o valor opaco do client, devolvido junto do código ou do erro.
type State struct {
	value string
}

// ParseState aceita um state vazio ou de caracteres ASCII visíveis e espaço,
// o VSCHAR do RFC 6749. Devolve ErrInvalidRequest.
func ParseState(raw string) (State, error) {
	if len(raw) > MaxStateLength {
		return State{}, fmt.Errorf("%w: state com mais de %d caracteres", ErrInvalidRequest, MaxStateLength)
	}
	for _, c := range []byte(raw) {
		if c < ' ' || c > '~' {
			return State{}, fmt.Errorf("%w: state com caractere fora do VSCHAR", ErrInvalidRequest)
		}
	}
	return State{value: raw}, nil
}

func (s State) String() string {
	return s.value
}
