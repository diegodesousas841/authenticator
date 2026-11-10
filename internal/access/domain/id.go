// Package domain guarda as regras de permissão de um tenant, o RBAC da ADR
// 0006: as APIs que ele protege, as permissões de cada uma, os papéis e o
// cálculo das permissões efetivas de um token.
package domain

import (
	"fmt"
	"regexp"
)

// uuidPattern aceita só a forma canônica de um UUID, em minúsculas, para que
// um mesmo ID tenha uma única representação em URLs e no banco.
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

const (
	// ErrInvalidTenantID indica um ID de tenant fora da forma canônica de UUID.
	ErrInvalidTenantID Error = "invalid_tenant_id"
	// ErrInvalidAPIID indica um ID de API fora da forma canônica de UUID.
	ErrInvalidAPIID Error = "invalid_api_id"
)

// TenantID identifica o tenant dono das permissões. É o mesmo ID do contexto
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

// APIID identifica uma API do tenant. Quem gera o valor é a infraestrutura; o
// domínio só o valida.
type APIID struct {
	value string
}

// ParseAPIID valida raw e o devolve como APIID.
func ParseAPIID(raw string) (APIID, error) {
	if !uuidPattern.MatchString(raw) {
		return APIID{}, fmt.Errorf("%w: %q", ErrInvalidAPIID, raw)
	}
	return APIID{value: raw}, nil
}

func (id APIID) String() string {
	return id.value
}
