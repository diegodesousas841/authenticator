package domain

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxNameLength limita o nome de exibição, em caracteres.
const MaxNameLength = 100

const (
	// ErrNameRequired indica um nome vazio.
	ErrNameRequired Error = "name_required"
	// ErrNameTooLong indica um nome com mais de MaxNameLength caracteres.
	ErrNameTooLong Error = "name_too_long"
	// ErrInvalidName indica um nome com caracteres de controle ou UTF-8 inválido.
	ErrInvalidName Error = "invalid_name"
)

// Name é o nome de exibição do client, sem espaços nas pontas. Aparece na tela
// de consentimento.
type Name struct {
	value string
}

// NewName tira os espaços das pontas de raw, valida e o devolve como Name.
func NewName(raw string) (Name, error) {
	trimmed := strings.TrimSpace(raw)
	length := utf8.RuneCountInString(trimmed)
	switch {
	case length == 0:
		return Name{}, ErrNameRequired
	case length > MaxNameLength:
		return Name{}, fmt.Errorf("%w: %q", ErrNameTooLong, raw)
	case !utf8.ValidString(trimmed) || strings.ContainsFunc(trimmed, unicode.IsControl):
		return Name{}, fmt.Errorf("%w: %q", ErrInvalidName, raw)
	}
	return Name{value: trimmed}, nil
}

func (n Name) String() string {
	return n.value
}
