package domain

import (
	"errors"
	"fmt"
	"regexp"
)

// idPattern aceita só a forma canônica de um UUID, em minúsculas, para que um
// mesmo tenant tenha uma única representação em URLs e no banco.
var idPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ErrInvalidID indica um ID fora da forma canônica de UUID.
var ErrInvalidID = errors.New("ID de tenant inválido: use um UUID em minúsculas")

// ID identifica o tenant. Quem gera o valor é a infraestrutura; o domínio só o
// valida.
type ID struct {
	value string
}

// ParseID valida raw e o devolve como ID.
func ParseID(raw string) (ID, error) {
	if !idPattern.MatchString(raw) {
		return ID{}, fmt.Errorf("%w: %q", ErrInvalidID, raw)
	}
	return ID{value: raw}, nil
}

func (id ID) String() string {
	return id.value
}
