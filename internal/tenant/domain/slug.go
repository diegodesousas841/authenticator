// Package domain guarda as regras de um tenant: o slug que o identifica no
// issuer, o nome de exibição e o ciclo de vida (ativo ou desativado).
package domain

import (
	"fmt"
	"regexp"
)

const (
	// MinSlugLength evita slugs curtos demais para identificar um tenant.
	MinSlugLength = 3
	// MaxSlugLength é o limite de um rótulo DNS, para que o slug possa virar
	// subdomínio além de caminho do issuer.
	MaxSlugLength = 63
)

// slugPattern aceita letras minúsculas e dígitos, começando por letra, em
// blocos separados por um hífen: "acme-corp" vale, "1acme", "acme-" e "a--b"
// não.
var slugPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

const (
	// ErrSlugTooShort indica um slug com menos de MinSlugLength caracteres.
	ErrSlugTooShort Error = "slug_too_short"
	// ErrSlugTooLong indica um slug com mais de MaxSlugLength caracteres.
	ErrSlugTooLong Error = "slug_too_long"
	// ErrInvalidSlug indica um slug fora do padrão.
	ErrInvalidSlug Error = "invalid_slug"
)

// Slug identifica o tenant no issuer (/t/<slug>). É imutável: trocá-lo mudaria
// o issuer e invalidaria os tokens e clients do tenant.
type Slug struct {
	value string
}

// NewSlug valida raw e o devolve como Slug.
func NewSlug(raw string) (Slug, error) {
	switch {
	case len(raw) < MinSlugLength:
		return Slug{}, fmt.Errorf("%w: %q", ErrSlugTooShort, raw)
	case len(raw) > MaxSlugLength:
		return Slug{}, fmt.Errorf("%w: %q", ErrSlugTooLong, raw)
	case !slugPattern.MatchString(raw):
		return Slug{}, fmt.Errorf("%w: %q", ErrInvalidSlug, raw)
	}
	return Slug{value: raw}, nil
}

func (s Slug) String() string {
	return s.value
}
