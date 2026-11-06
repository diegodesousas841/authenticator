package domain

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxNameLength limita o nome de exibição, em caracteres.
const MaxNameLength = 100

// ErrInvalidName indica um nome vazio, longo demais ou com caracteres de
// controle.
const ErrInvalidName Error = "invalid_name"

// Name é o nome de exibição do client, sem espaços nas pontas. Aparece na tela
// de consentimento.
type Name struct {
	value string
}

// NewName tira os espaços das pontas de raw, valida e o devolve como Name.
func NewName(raw string) (Name, error) {
	trimmed := strings.TrimSpace(raw)
	length := utf8.RuneCountInString(trimmed)
	if !utf8.ValidString(trimmed) || length == 0 || length > MaxNameLength || strings.ContainsFunc(trimmed, unicode.IsControl) {
		return Name{}, fmt.Errorf("%w: %q", ErrInvalidName, raw)
	}
	return Name{value: trimmed}, nil
}

func (n Name) String() string {
	return n.value
}
