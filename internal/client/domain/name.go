package domain

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxNameLength limita o nome de exibição, em caracteres.
const MaxNameLength = 100

// ErrInvalidName indica um nome vazio, longo demais ou com caracteres de
// controle.
var ErrInvalidName = errors.New("nome de client inválido: use de 1 a 100 caracteres, sem quebras de linha")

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
