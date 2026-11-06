package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// ResolvePermissionsInput pede as permissões de um token para uma API. Defaults
// e Allowed vêm do client que pede o token: o padrão quando Requested vem
// vazio e, para um usuário, o limite do que o client pode usar.
type ResolvePermissionsInput struct {
	TenantID    string
	Audience    string
	SubjectType string
	SubjectID   string
	Requested   []string
	Defaults    []string
	Allowed     []string
}

// ResolvePermissionsOutput são as permissões efetivas, que vão no claim scope.
type ResolvePermissionsOutput struct {
	Permissions []string
}

// ResolvePermissions calcula as permissões efetivas de um token (veja ADR 0006).
type ResolvePermissions struct {
	apis  APIAudienceFinder
	roles SubjectRoles
}

// NewResolvePermissions monta o caso de uso.
func NewResolvePermissions(apis APIAudienceFinder, roles SubjectRoles) *ResolvePermissions {
	return &ResolvePermissions{apis: apis, roles: roles}
}

// Execute devolve as permissões efetivas na API do audience. Devolve
// ErrTenantNotFound, ErrAPINotFound, ErrSubjectNotFound ou os erros de
// validação do domínio, embrulhados.
func (uc *ResolvePermissions) Execute(ctx context.Context, in ResolvePermissionsInput) (ResolvePermissionsOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return ResolvePermissionsOutput{}, fmt.Errorf("calculando permissões: %w: %w", ErrTenantNotFound, err)
	}
	audience, err := domain.NewAudience(in.Audience)
	if err != nil {
		return ResolvePermissionsOutput{}, fmt.Errorf("calculando permissões: %w: %w", ErrAPINotFound, err)
	}
	subject, err := parseSubject(in.SubjectType, in.SubjectID)
	if err != nil {
		return ResolvePermissionsOutput{}, fmt.Errorf("calculando permissões: %w", err)
	}
	lists, err := parsePermissionLists(in.Requested, in.Defaults, in.Allowed)
	if err != nil {
		return ResolvePermissionsOutput{}, fmt.Errorf("calculando permissões: %w", err)
	}

	api, err := uc.apis.FindByAudience(ctx, tenantID, audience)
	if err != nil {
		return ResolvePermissionsOutput{}, fmt.Errorf("calculando permissões em %s: %w", audience, err)
	}
	roles, err := uc.roles.RolesOf(ctx, tenantID, subject)
	if err != nil {
		return ResolvePermissionsOutput{}, fmt.Errorf("calculando permissões de %s: %w", subject.ID, err)
	}

	held := domain.HeldPermissions(roles, api.ID)
	if subject.Type == domain.SubjectClient {
		return ResolvePermissionsOutput{Permissions: domain.EffectiveForClient(held, lists[0], lists[1]).Strings()}, nil
	}
	return ResolvePermissionsOutput{Permissions: domain.EffectiveForUser(held, lists[0], lists[1], lists[2]).Strings()}, nil
}

func parsePermissionLists(raw ...[]string) ([]domain.Permissions, error) {
	lists := make([]domain.Permissions, 0, len(raw))
	for _, list := range raw {
		permissions, err := domain.NewPermissions(list)
		if err != nil {
			return nil, err
		}
		lists = append(lists, permissions)
	}
	return lists, nil
}

// CheckPermissionsInput pede para conferir permissões de APIs do tenant.
type CheckPermissionsInput struct {
	TenantID    string
	Permissions []RolePermissionInput
}

// CheckPermissions confere se as APIs declaram as permissões. É o que o
// contexto client usa para validar os scopes de um client.
type CheckPermissions struct {
	apis APIFinder
}

// NewCheckPermissions monta o caso de uso.
func NewCheckPermissions(apis APIFinder) *CheckPermissions {
	return &CheckPermissions{apis: apis}
}

// Execute devolve nil se todas existem. Devolve ErrTenantNotFound,
// ErrAPINotFound, ErrUnknownPermission ou os erros de validação do domínio,
// embrulhados.
func (uc *CheckPermissions) Execute(ctx context.Context, in CheckPermissionsInput) error {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return fmt.Errorf("conferindo permissões: %w: %w", ErrTenantNotFound, err)
	}
	if _, err := parseRolePermissions(ctx, uc.apis, tenantID, in.Permissions); err != nil {
		return fmt.Errorf("conferindo permissões do tenant %s: %w", tenantID, err)
	}
	return nil
}
