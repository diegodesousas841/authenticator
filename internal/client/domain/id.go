// Package domain guarda as regras de um client OAuth: o tipo, os grants que ele
// pode usar e as redirect URIs para onde o authenticator devolve o usuário.
package domain

import (
	"errors"
	"fmt"
	"regexp"
)

// uuidPattern aceita só a forma canônica de um UUID, em minúsculas, para que
// um mesmo ID tenha uma única representação em URLs e no banco.
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var (
	// ErrInvalidClientID indica um client_id fora da forma canônica de UUID.
	ErrInvalidClientID = errors.New("ID de client inválido: use um UUID em minúsculas")
	// ErrInvalidTenantID indica um ID de tenant fora da forma canônica de UUID.
	ErrInvalidTenantID = errors.New("ID de tenant inválido: use um UUID em minúsculas")
)

// ClientID é o client_id do OAuth. Quem gera o valor é a infraestrutura; o
// domínio só o valida.
type ClientID struct {
	value string
}

// ParseClientID valida raw e o devolve como ClientID.
func ParseClientID(raw string) (ClientID, error) {
	if !uuidPattern.MatchString(raw) {
		return ClientID{}, fmt.Errorf("%w: %q", ErrInvalidClientID, raw)
	}
	return ClientID{value: raw}, nil
}

func (id ClientID) String() string {
	return id.value
}

// TenantID identifica o tenant dono do client. É o mesmo ID do contexto
// tenant, mas tipado aqui: um contexto não importa o domínio de outro.
type TenantID struct {
	value string
}

// ParseTenantID valida raw e o devolve como TenantID.
func ParseTenantID(raw string) (TenantID, error) {
	if !uuidPattern.MatchString(raw) {
		return TenantID{}, fmt.Errorf("%w: %q", ErrInvalidTenantID, raw)
	}
	return TenantID{value: raw}, nil
}

func (id TenantID) String() string {
	return id.value
}
