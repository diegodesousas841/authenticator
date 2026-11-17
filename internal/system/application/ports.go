// Package application guarda o bootstrap do tenant de sistema (veja ADR 0011)
// e as portas para os contextos que ele usa. Cada porta é implementada na
// infraestrutura chamando a aplicação de um contexto.
package application

import (
	"context"
	"errors"
)

// ErrAlreadyBootstrapped indica um slug que já é de um tenant: o bootstrap só
// roda uma vez.
var ErrAlreadyBootstrapped = errors.New("o tenant de sistema já existe")

// Permission é uma permissão de uma API, como os papéis e os clients a
// guardam.
type Permission struct {
	APIID string
	Name  string
}

// Subject é quem recebe um papel: um usuário ou um client.
type Subject struct {
	Type string
	ID   string
}

// Os tipos de Subject.
const (
	SubjectUser   = "user"
	SubjectClient = "client"
)

// TenantCreator cria tenants no contexto tenant.
type TenantCreator interface {
	// Create devolve o ID do tenant novo. Devolve ErrAlreadyBootstrapped se o
	// slug já é de um tenant.
	Create(ctx context.Context, slug, name string) (string, error)
}

// UserRegistrar cadastra usuários no contexto identity.
type UserRegistrar interface {
	// Register devolve o ID do usuário. O e-mail, o nome e a senha são
	// validados pelo identity.
	Register(ctx context.Context, tenantID, email, name, password string) (string, error)
}

// KeyCreator cria chaves de assinatura no contexto oauth.
type KeyCreator interface {
	// CreateFirst cria a primeira chave do tenant, que já assina.
	CreateFirst(ctx context.Context, tenantID string) error
}

// APICreator cria APIs no contexto access.
type APICreator interface {
	// Create devolve o ID da API de audience com as permissões dadas.
	Create(ctx context.Context, tenantID, audience, name string, permissions []string) (string, error)
}

// RoleCreator cria papéis no contexto access.
type RoleCreator interface {
	// Create devolve o ID do papel.
	Create(ctx context.Context, tenantID, name string, permissions []Permission) (string, error)
}

// ClientCredentials são o client novo e o segredo dele, que só aparece uma
// vez.
type ClientCredentials struct {
	ID     string
	Secret string
}

// ClientCreator cria clients no contexto client.
type ClientCreator interface {
	// CreateMachine cria um client confidential com client_credentials, que
	// recebe scopes por padrão, e devolve o segredo.
	CreateMachine(ctx context.Context, tenantID, name string, scopes []Permission) (ClientCredentials, error)
}

// RoleAssigner atribui papéis no contexto access.
type RoleAssigner interface {
	Assign(ctx context.Context, tenantID, roleID string, subject Subject) error
}
