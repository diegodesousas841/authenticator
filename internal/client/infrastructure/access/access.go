// Package access confere os scopes de um client no contexto access, chamando a
// aplicação dele: um contexto não importa o outro direto, e só a infraestrutura
// conhece os dois lados.
package access

import (
	"context"
	"errors"
	"fmt"

	accessapp "github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

// PermissionChecker é o caso de uso de access que confere permissões.
type PermissionChecker interface {
	Execute(ctx context.Context, in accessapp.CheckPermissionsInput) error
}

// Checker implementa application.ScopeChecker.
type Checker struct {
	permissions PermissionChecker
}

// NewChecker monta o Checker.
func NewChecker(permissions PermissionChecker) Checker {
	return Checker{permissions: permissions}
}

// Check devolve application.ErrUnknownScope se algum scope aponta para uma API
// ou permissão que não existe no tenant.
func (c Checker) Check(ctx context.Context, tenantID domain.TenantID, scopes domain.Scopes) error {
	permissions := make([]accessapp.RolePermissionInput, 0, len(scopes))
	for _, scope := range scopes {
		permissions = append(permissions, accessapp.RolePermissionInput{APIID: scope.APIID(), Permission: scope.Permission()})
	}
	err := c.permissions.Execute(ctx, accessapp.CheckPermissionsInput{TenantID: tenantID.String(), Permissions: permissions})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, accessapp.ErrAPINotFound), errors.Is(err, accessapp.ErrUnknownPermission):
		return fmt.Errorf("%w: %w", application.ErrUnknownScope, err)
	default:
		return fmt.Errorf("conferindo scopes: %w", err)
	}
}
