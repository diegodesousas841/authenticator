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

// Tipos de sujeito de um token: o client em nome dele mesmo, ou um usuário.
const (
	subjectClient = "client"
	subjectUser   = "user"
)

// PermissionResolution é o caso de uso de access que calcula as permissões
// efetivas.
type PermissionResolution interface {
	Execute(ctx context.Context, in accessapp.ResolvePermissionsInput) (accessapp.ResolvePermissionsOutput, error)
}

// Resolver implementa application.PermissionResolver e
// application.UserPermissionResolver.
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
	return r.resolve(ctx, req.ClientID, accessapp.ResolvePermissionsInput{
		TenantID:    req.TenantID.String(),
		Audience:    req.Audience.String(),
		SubjectType: subjectClient,
		SubjectID:   req.ClientID,
		Requested:   req.Requested.Tokens(),
		Defaults:    toPermissionInputs(req.Defaults),
	})
}

// resolve pede as permissões do sujeito subject ao access e as devolve como
// scope.
func (r Resolver) resolve(ctx context.Context, subject string, in accessapp.ResolvePermissionsInput) (domain.Scope, error) {
	out, err := r.permissions.Execute(ctx, in)
	switch {
	case errors.Is(err, accessapp.ErrAPINotFound):
		return domain.Scope{}, fmt.Errorf("%w: %w", domain.ErrInvalidTarget, err)
	case errors.Is(err, accessapp.ErrTenantNotFound):
		return domain.Scope{}, fmt.Errorf("%w: %w", application.ErrTenantNotFound, err)
	case err != nil:
		return domain.Scope{}, fmt.Errorf("calculando permissões de %s: %w", subject, err)
	}
	scope, err := domain.NewScope(out.Permissions)
	if err != nil {
		return domain.Scope{}, fmt.Errorf("lendo as permissões de %s: %w", subject, err)
	}
	return scope, nil
}

// ResolveForUser devolve as permissões efetivas do usuário pelo client como
// scope. Um audience que não é API do tenant vira domain.ErrInvalidTarget.
func (r Resolver) ResolveForUser(ctx context.Context, req application.UserPermissionsRequest) (domain.Scope, error) {
	return r.resolve(ctx, req.UserID, accessapp.ResolvePermissionsInput{
		TenantID:    req.TenantID.String(),
		Audience:    req.Audience.String(),
		SubjectType: subjectUser,
		SubjectID:   req.UserID,
		Requested:   req.Requested.Tokens(),
		Defaults:    toPermissionInputs(req.Defaults),
		Allowed:     toPermissionInputs(req.Allowed),
	})
}

func toPermissionInputs(scopes []application.ClientScope) []accessapp.RolePermissionInput {
	var out []accessapp.RolePermissionInput
	for _, scope := range scopes {
		out = append(out, accessapp.RolePermissionInput{APIID: scope.APIID, Permission: scope.Permission})
	}
	return out
}
