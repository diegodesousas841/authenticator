// Package access calcula as permissões dos tokens no contexto access, chamando
// a aplicação dele: um contexto não importa o outro direto, e só a
// infraestrutura conhece os dois lados.
package access

import (
	"context"
	"errors"
	"fmt"

	accessapp "github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// subjectClient é o tipo de sujeito de um token emitido a um client.
const subjectClient = "client"

// PermissionResolution é o caso de uso de access que calcula as permissões
// efetivas.
type PermissionResolution interface {
	Execute(ctx context.Context, in accessapp.ResolvePermissionsInput) (accessapp.ResolvePermissionsOutput, error)
}

// Resolver implementa application.PermissionResolver.
type Resolver struct {
	permissions PermissionResolution
}

// NewResolver monta o Resolver.
func NewResolver(permissions PermissionResolution) Resolver {
	return Resolver{permissions: permissions}
}

// ResolveForClient devolve as permissões efetivas do client como scope. Um
// audience que não é API do tenant vira domain.ErrInvalidTarget.
func (r Resolver) ResolveForClient(ctx context.Context, req application.ClientPermissionsRequest) (domain.Scope, error) {
	out, err := r.permissions.Execute(ctx, accessapp.ResolvePermissionsInput{
		TenantID:    req.TenantID.String(),
		Audience:    req.Audience.String(),
		SubjectType: subjectClient,
		SubjectID:   req.ClientID,
		Requested:   req.Requested.Tokens(),
		Defaults:    toPermissionInputs(req.Defaults),
	})
	switch {
	case errors.Is(err, accessapp.ErrAPINotFound):
		return domain.Scope{}, fmt.Errorf("%w: %w", domain.ErrInvalidTarget, err)
	case errors.Is(err, accessapp.ErrTenantNotFound):
		return domain.Scope{}, fmt.Errorf("%w: %w", application.ErrTenantNotFound, err)
	case err != nil:
		return domain.Scope{}, fmt.Errorf("calculando permissões do client %s: %w", req.ClientID, err)
	}
	scope, err := domain.NewScope(out.Permissions)
	if err != nil {
		return domain.Scope{}, fmt.Errorf("lendo as permissões do client %s: %w", req.ClientID, err)
	}
	return scope, nil
}

func toPermissionInputs(scopes []application.ClientScope) []accessapp.RolePermissionInput {
	var out []accessapp.RolePermissionInput
	for _, scope := range scopes {
		out = append(out, accessapp.RolePermissionInput{APIID: scope.APIID, Permission: scope.Permission})
	}
	return out
}
