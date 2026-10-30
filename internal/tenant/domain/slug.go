// Package domain guarda as regras de um tenant: o slug que o identifica no
// issuer, o nome de exibição e o ciclo de vida (ativo ou desativado).
package domain

import (
	"errors"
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

// ErrInvalidSlug indica um slug fora do padrão.
var ErrInvalidSlug = errors.New("slug de tenant inválido: use de 3 a 63 letras minúsculas, dígitos e hífens, começando por letra")

// Slug identifica o tenant no issuer (/t/<slug>). É imutável: trocá-lo mudaria
// o issuer e invalidaria os tokens e clients do tenant.
type Slug struct {
	value string
}

// NewSlug valida raw e o devolve como Slug.
func NewSlug(raw string) (Slug, error) {
	if len(raw) < MinSlugLength || len(raw) > MaxSlugLength || !slugPattern.MatchString(raw) {
		return Slug{}, fmt.Errorf("%w: %q", ErrInvalidSlug, raw)
	}
	return Slug{value: raw}, nil
}

func (s Slug) String() string {
	return s.value
}
