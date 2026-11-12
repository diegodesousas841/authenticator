package domain

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// tenantPathSegment é o trecho entre a base e o slug no issuer de cada tenant,
// https://<host>/t/<slug> (veja ADR 0007).
const tenantPathSegment = "/t/"

// IssuerBase é a URL pública do authenticator, sob a qual fica o issuer de
// cada tenant. Vem da configuração, nunca da requisição, para que o cabeçalho
// Host não decida o iss dos tokens.
type IssuerBase struct {
	value string
}

// ParseIssuerBase valida raw como base do issuer. O OIDC exige https e
// proíbe query e fragmento no issuer. O http só é aceito no loopback, para o
// ambiente de desenvolvimento.
func ParseIssuerBase(raw string) (IssuerBase, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return IssuerBase{}, fmt.Errorf("base do issuer inválida %q: %w", raw, err)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return IssuerBase{}, fmt.Errorf("base do issuer precisa ser uma URL absoluta sem usuário, query nem fragmento: %q", raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return IssuerBase{}, fmt.Errorf("base do issuer precisa usar https, ou http no loopback: %q", raw)
	}
	return IssuerBase{value: strings.TrimSuffix(u.String(), "/")}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// ForTenant devolve o issuer do tenant de slug. Quem garante que o slug é
// válido é o contexto tenant, que o resolveu.
func (b IssuerBase) ForTenant(slug string) Issuer {
	return Issuer{value: b.value + tenantPathSegment + slug}
}

// Issuer identifica um tenant como servidor de autorização: é o iss dos
// tokens e o prefixo de todos os endpoints dele.
type Issuer struct {
	value string
}

func (i Issuer) String() string {
	return i.value
}

// Endpoint devolve a URL de um endpoint do issuer, como /jwks.json.
func (i Issuer) Endpoint(path string) string {
	return i.value + path
}
