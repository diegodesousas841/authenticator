package application

import (
	"context"
	"fmt"
)

// Os nomes do que o bootstrap cria no tenant de sistema.
const (
	tenantName = "Sistema"
	apiName    = "Administração"
	roleName   = "Administradores"
	clientName = "Automação"
)

// BootstrapInput é o tenant de sistema e o primeiro administrador. Audience e
// Permission são a API admin e a permissão que a abre, as mesmas que o cmd/api
// exige.
type BootstrapInput struct {
	Slug       string
	Audience   string
	Permission string
	Email      string
	Name       string
	Password   string
}

// String não mostra a senha.
func (in BootstrapInput) String() string {
	return fmt.Sprintf("{Slug:%s Audience:%s Permission:%s Email:%s Name:%s Password:[REDACTED]}",
		in.Slug, in.Audience, in.Permission, in.Email, in.Name)
}

// GoString cobre o %#v, que ignora String.
func (in BootstrapInput) GoString() string {
	return in.String()
}

// BootstrapOutput é o que nasceu. ClientSecret só aparece aqui.
type BootstrapOutput struct {
	TenantID     string
	UserID       string
	ClientID     string
	ClientSecret string
}

// BootstrapDeps são as portas do BootstrapSystem.
type BootstrapDeps struct {
	Tenants     TenantCreator
	Users       UserRegistrar
	Keys        KeyCreator
	APIs        APICreator
	Roles       RoleCreator
	Clients     ClientCreator
	Assignments RoleAssigner
}

// BootstrapSystem cria o tenant de sistema e o primeiro administrador (veja ADR
// 0011).
type BootstrapSystem struct {
	deps BootstrapDeps
}

// NewBootstrapSystem monta o caso de uso.
func NewBootstrapSystem(deps BootstrapDeps) *BootstrapSystem {
	return &BootstrapSystem{deps: deps}
}

// Execute cria, nesta ordem: o tenant, o usuário, a primeira chave, a API
// admin, o papel com a permissão dela, o client de automação e as atribuições
// do papel ao usuário e ao client. O usuário vem logo depois do tenant, para
// que um e-mail ou uma senha inválidos falhem antes do resto. Devolve
// ErrAlreadyBootstrapped se o slug já existe; uma falha depois do tenant o
// deixa pela metade.
func (uc *BootstrapSystem) Execute(ctx context.Context, in BootstrapInput) (BootstrapOutput, error) {
	tenantID, err := uc.deps.Tenants.Create(ctx, in.Slug, tenantName)
	if err != nil {
		return BootstrapOutput{}, fmt.Errorf("criando o tenant de sistema %q: %w", in.Slug, err)
	}
	userID, err := uc.deps.Users.Register(ctx, tenantID, in.Email, in.Name, in.Password)
	if err != nil {
		return BootstrapOutput{}, fmt.Errorf("cadastrando o primeiro administrador: %w", err)
	}
	if err := uc.deps.Keys.CreateFirst(ctx, tenantID); err != nil {
		return BootstrapOutput{}, fmt.Errorf("criando a primeira chave do tenant %s: %w", tenantID, err)
	}
	apiID, err := uc.deps.APIs.Create(ctx, tenantID, in.Audience, apiName, []string{in.Permission})
	if err != nil {
		return BootstrapOutput{}, fmt.Errorf("criando a API admin %s: %w", in.Audience, err)
	}
	admin := []Permission{{APIID: apiID, Name: in.Permission}}
	roleID, err := uc.deps.Roles.Create(ctx, tenantID, roleName, admin)
	if err != nil {
		return BootstrapOutput{}, fmt.Errorf("criando o papel %s: %w", roleName, err)
	}
	client, err := uc.deps.Clients.CreateMachine(ctx, tenantID, clientName, admin)
	if err != nil {
		return BootstrapOutput{}, fmt.Errorf("criando o client %s: %w", clientName, err)
	}
	for _, subject := range []Subject{{Type: SubjectUser, ID: userID}, {Type: SubjectClient, ID: client.ID}} {
		if err := uc.deps.Assignments.Assign(ctx, tenantID, roleID, subject); err != nil {
			return BootstrapOutput{}, fmt.Errorf("atribuindo o papel %s ao %s %s: %w", roleName, subject.Type, subject.ID, err)
		}
	}
	return BootstrapOutput{TenantID: tenantID, UserID: userID, ClientID: client.ID, ClientSecret: client.Secret}, nil
}
