// Package access cria a API admin, o papel dos administradores e as
// atribuições chamando a aplicação do contexto access.
package access

import (
	"context"
	"fmt"

	accessapp "github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/system/application"
)

// APICreation é o caso de uso de access que cria uma API.
type APICreation interface {
	Execute(ctx context.Context, in accessapp.CreateAPIInput) (accessapp.APIOutput, error)
}

// RoleCreation é o caso de uso de access que cria um papel.
type RoleCreation interface {
	Execute(ctx context.Context, in accessapp.CreateRoleInput) (accessapp.RoleOutput, error)
}

// Assignment é o caso de uso de access que atribui um papel.
type Assignment interface {
	Execute(ctx context.Context, in accessapp.AssignRoleInput) error
}

// APIs implementa application.APICreator.
type APIs struct {
	apis APICreation
}

// NewAPIs monta o APIs.
func NewAPIs(apis APICreation) APIs {
	return APIs{apis: apis}
}

// Create devolve o ID da API nova.
func (a APIs) Create(ctx context.Context, tenantID, audience, name string, permissions []string) (string, error) {
	out, err := a.apis.Execute(ctx, accessapp.CreateAPIInput{TenantID: tenantID, Audience: audience, Name: name, Permissions: permissions})
	if err != nil {
		return "", fmt.Errorf("criando a API %s no tenant %s: %w", audience, tenantID, err)
	}
	return out.ID, nil
}

// Roles implementa application.RoleCreator e application.RoleAssigner.
type Roles struct {
	roles       RoleCreation
	assignments Assignment
}

// NewRoles monta o Roles.
func NewRoles(roles RoleCreation, assignments Assignment) Roles {
	return Roles{roles: roles, assignments: assignments}
}

// Create devolve o ID do papel novo.
func (r Roles) Create(ctx context.Context, tenantID, name string, permissions []application.Permission) (string, error) {
	in := accessapp.CreateRoleInput{TenantID: tenantID, Name: name}
	for _, p := range permissions {
		in.Permissions = append(in.Permissions, accessapp.RolePermissionInput{APIID: p.APIID, Permission: p.Name})
	}
	out, err := r.roles.Execute(ctx, in)
	if err != nil {
		return "", fmt.Errorf("criando o papel %s no tenant %s: %w", name, tenantID, err)
	}
	return out.ID, nil
}

// Assign atribui o papel ao sujeito.
func (r Roles) Assign(ctx context.Context, tenantID, roleID string, subject application.Subject) error {
	err := r.assignments.Execute(ctx, accessapp.AssignRoleInput{TenantID: tenantID, RoleID: roleID, SubjectType: subject.Type, SubjectID: subject.ID})
	if err != nil {
		return fmt.Errorf("atribuindo o papel %s ao %s %s: %w", roleID, subject.Type, subject.ID, err)
	}
	return nil
}
