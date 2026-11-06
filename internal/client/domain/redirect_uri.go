package domain

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode"
)

const (
	// MaxRedirectURILength recusa URIs que nenhum navegador manda inteiras.
	MaxRedirectURILength = 2048
	// MaxRedirectURIs limita as URIs de um client.
	MaxRedirectURIs = 10
)

const (
	// ErrInvalidRedirectURI indica uma redirect URI fora das formas aceitas.
	ErrInvalidRedirectURI Error = "invalid_redirect_uri"
	// ErrTooManyRedirectURIs indica mais de MaxRedirectURIs URIs num client.
	ErrTooManyRedirectURIs Error = "too_many_redirect_uris"
	// ErrDuplicateRedirectURI indica uma URI repetida na lista.
	ErrDuplicateRedirectURI Error = "duplicate_redirect_uri"
)

// RedirectURI é para onde o authenticator devolve o usuário depois do login.
// Fica como foi cadastrada, porque o /authorize a compara de forma exata.
type RedirectURI struct {
	value string
}

// NewRedirectURI valida raw e o devolve como RedirectURI. As formas aceitas
// seguem o OAuth 2.1 e o RFC 8252 (apps nativos):
//   - https, com host;
//   - http só em IP de loopback literal, 127.0.0.1 ou [::1]; "localhost" pode
//     resolver para fora da máquina;
//   - esquema privado em domínio reverso, como com.acme.app:/callback, o que
//     também recusa javascript:, data: e file:.
//
// Fragmento, usuário e senha na URI e curingas são recusados.
func NewRedirectURI(raw string) (RedirectURI, error) {
	if !validRedirectURI(raw) {
		return RedirectURI{}, fmt.Errorf("%w: %q", ErrInvalidRedirectURI, raw)
	}
	return RedirectURI{value: raw}, nil
}

func validRedirectURI(raw string) bool {
	if raw == "" || len(raw) > MaxRedirectURILength || strings.ContainsAny(raw, "#*") ||
		strings.ContainsFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return u.Host != ""
	case "http":
		return isLoopbackIP(u.Hostname())
	default:
		return isPrivateUseScheme(u.Scheme) && (u.Host != "" || u.Path != "")
	}
}

// isLoopbackIP aceita só o IP de loopback na forma canônica e sem zona: um
// mesmo endereço não pode ter duas grafias numa comparação exata.
func isLoopbackIP(host string) bool {
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback() && addr.Zone() == "" && addr.String() == host
}

// isPrivateUseScheme exige o domínio reverso do RFC 8252, como com.acme.app.
func isPrivateUseScheme(scheme string) bool {
	return strings.Contains(scheme, ".") && !strings.HasPrefix(scheme, ".") && !strings.HasSuffix(scheme, ".")
}

func (u RedirectURI) String() string {
	return u.value
}

// RedirectURIs são as URIs de um client, sem repetição.
type RedirectURIs []RedirectURI

// NewRedirectURIs valida cada URI de raw e a lista toda: no máximo
// MaxRedirectURIs, sem repetição. Uma lista vazia é válida.
func NewRedirectURIs(raw []string) (RedirectURIs, error) {
	if len(raw) > MaxRedirectURIs {
		return nil, fmt.Errorf("%w: no máximo %d por client", ErrTooManyRedirectURIs, MaxRedirectURIs)
	}
	uris := make(RedirectURIs, 0, len(raw))
	for _, r := range raw {
		uri, err := NewRedirectURI(r)
		if err != nil {
			return nil, err
		}
		if slices.Contains(uris, uri) {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateRedirectURI, r)
		}
		uris = append(uris, uri)
	}
	return uris, nil
}

// Strings devolve as URIs na ordem cadastrada.
func (uris RedirectURIs) Strings() []string {
	out := make([]string, 0, len(uris))
	for _, uri := range uris {
		out = append(out, uri.value)
	}
	return out
}
