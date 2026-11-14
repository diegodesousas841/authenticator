package application

import (
	"context"
	"fmt"
	"slices"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// ResolvePermissionsInput pede as permissões de um token para uma API. Defaults
// e Allowed são os scopes do client que pede o token, como ele os guarda: pares
// de API e permissão, de qualquer API do tenant. Só os da API do audience
// valem: o padrão quando Requested vem vazio e, para um usuário, o limite do
// que o client pode usar.
type ResolvePermissionsInput struct {
	TenantID    string
	Audience    string
	SubjectType string
	SubjectID   string
	Requested   []string
	Defaults    []RolePermissionInput
	Allowed     []RolePermissionInput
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
// validação do domínio, embrulhados. Um item pedido sem a forma de permissão
// não é erro: só não entra no token.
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
	requested, err := requestedPermissions(in.Requested)
	if err != nil {
		return ResolvePermissionsOutput{}, fmt.Errorf("calculando permissões: %w", err)
	}

	api, err := uc.apis.FindByAudience(ctx, tenantID, audience)
	if err != nil {
		return ResolvePermissionsOutput{}, fmt.Errorf("calculando permissões em %s: %w", audience, err)
	}
	defaults, err := permissionsInAPI(in.Defaults, api.ID)
	if err != nil {
		return ResolvePermissionsOutput{}, fmt.Errorf("calculando permissões: %w", err)
	}
	allowed, err := permissionsInAPI(in.Allowed, api.ID)
	if err != nil {
		return ResolvePermissionsOutput{}, fmt.Errorf("calculando permissões: %w", err)
	}
	roles, err := uc.roles.RolesOf(ctx, tenantID, subject)
	if err != nil {
		return ResolvePermissionsOutput{}, fmt.Errorf("calculando permissões de %s: %w", subject.ID, err)
	}

	held := domain.HeldPermissions(roles, api.ID)
	if subject.Type == domain.SubjectClient {
		return ResolvePermissionsOutput{Permissions: domain.EffectiveForClient(held, requested, defaults).Strings()}, nil
	}
	return ResolvePermissionsOutput{Permissions: domain.EffectiveForUser(held, requested, defaults, allowed).Strings()}, nil
}

// requestedPermissions devolve as permissões pedidas, cada uma uma vez. Um item
// sem a forma de permissão, como o openid do OIDC (veja ADR 0006), não é
// permissão de nenhuma API e fica de fora, como ficaria na interseção.
func requestedPermissions(raw []string) (domain.Permissions, error) {
	var names []string
	for _, name := range raw {
		if _, err := domain.NewPermission(name); err == nil && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return domain.NewPermissions(names)
}

// permissionsInAPI valida os scopes do client e devolve as permissões dos que
// são da API api. Os de outras APIs ficam de fora, mas também são validados.
func permissionsInAPI(scopes []RolePermissionInput, api domain.APIID) (domain.Permissions, error) {
	var names []string
	for _, scope := range scopes {
		apiID, err := domain.ParseAPIID(scope.APIID)
		if err != nil {
			return nil, err
		}
		if _, err := domain.NewPermission(scope.Permission); err != nil {
			return nil, err
		}
		if apiID == api {
			names = append(names, scope.Permission)
		}
	}
	return domain.NewPermissions(names)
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
