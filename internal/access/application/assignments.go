package application

import (
	"context"
	"errors"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// AssignRoleInput pede um papel para um usuário ou client.
type AssignRoleInput struct {
	TenantID    string
	RoleID      string
	SubjectType string
	SubjectID   string
}

// AssignRole dá um papel a um usuário ou client.
type AssignRole struct {
	assignments AssignmentWriter
	subjects    SubjectChecker
	clock       Clock
}

// NewAssignRole monta o caso de uso.
func NewAssignRole(assignments AssignmentWriter, subjects SubjectChecker, clock Clock) *AssignRole {
	return &AssignRole{assignments: assignments, subjects: subjects, clock: clock}
}

// Execute grava a atribuição. Repetir uma atribuição não muda nada. Devolve
// ErrTenantNotFound, ErrRoleNotFound, domain.ErrInvalidSubjectType ou
// ErrSubjectNotFound, embrulhados.
func (uc *AssignRole) Execute(ctx context.Context, in AssignRoleInput) error {
	tenantID, roleID, err := parseRoleRef(in.TenantID, in.RoleID)
	if err != nil {
		return fmt.Errorf("atribuindo papel: %w", err)
	}
	subject, err := parseSubject(in.SubjectType, in.SubjectID)
	if err != nil {
		return fmt.Errorf("atribuindo papel %s: %w", roleID, err)
	}
	exists, err := uc.subjects.Exists(ctx, tenantID, subject)
	if err != nil {
		return fmt.Errorf("atribuindo papel %s: %w", roleID, err)
	}
	if !exists {
		return fmt.Errorf("atribuindo papel %s a %s: %w", roleID, subject.ID, ErrSubjectNotFound)
	}

	assignment := domain.Assignment{TenantID: tenantID, RoleID: roleID, Subject: subject, CreatedAt: uc.clock.Now()}
	if err := uc.assignments.Assign(ctx, assignment); err != nil {
		return fmt.Errorf("atribuindo papel %s a %s: %w", roleID, subject.ID, err)
	}
	return nil
}

// UnassignRoleInput pede para tirar um papel de um usuário ou client.
type UnassignRoleInput struct {
	TenantID    string
	RoleID      string
	SubjectType string
	SubjectID   string
}

// UnassignRole tira um papel de um usuário ou client.
type UnassignRole struct {
	assignments AssignmentWriter
}

// NewUnassignRole monta o caso de uso.
func NewUnassignRole(assignments AssignmentWriter) *UnassignRole {
	return &UnassignRole{assignments: assignments}
}

// Execute apaga a atribuição, que vale até o próximo token (veja ADR 0006).
// Apagar uma que não existe não muda nada. Devolve ErrTenantNotFound,
// ErrRoleNotFound, domain.ErrInvalidSubjectType ou ErrSubjectNotFound,
// embrulhados.
func (uc *UnassignRole) Execute(ctx context.Context, in UnassignRoleInput) error {
	tenantID, roleID, err := parseRoleRef(in.TenantID, in.RoleID)
	if err != nil {
		return fmt.Errorf("tirando papel: %w", err)
	}
	subject, err := parseSubject(in.SubjectType, in.SubjectID)
	if err != nil {
		return fmt.Errorf("tirando papel %s: %w", roleID, err)
	}
	if err := uc.assignments.Unassign(ctx, tenantID, roleID, subject); err != nil {
		return fmt.Errorf("tirando papel %s de %s: %w", roleID, subject.ID, err)
	}
	return nil
}

// ListSubjectRolesInput pede os papéis de um usuário ou client.
type ListSubjectRolesInput struct {
	TenantID    string
	SubjectType string
	SubjectID   string
}

// ListSubjectRolesOutput são os papéis de um usuário ou client, em ordem de ID.
type ListSubjectRolesOutput struct {
	Roles []RoleOutput
}

// ListSubjectRoles lista os papéis de um usuário ou client.
type ListSubjectRoles struct {
	roles SubjectRoles
}

// NewListSubjectRoles monta o caso de uso.
func NewListSubjectRoles(roles SubjectRoles) *ListSubjectRoles {
	return &ListSubjectRoles{roles: roles}
}

// Execute devolve os papéis. Devolve ErrTenantNotFound,
// domain.ErrInvalidSubjectType ou ErrSubjectNotFound, embrulhados.
func (uc *ListSubjectRoles) Execute(ctx context.Context, in ListSubjectRolesInput) (ListSubjectRolesOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return ListSubjectRolesOutput{}, fmt.Errorf("listando papéis do sujeito: %w: %w", ErrTenantNotFound, err)
	}
	subject, err := parseSubject(in.SubjectType, in.SubjectID)
	if err != nil {
		return ListSubjectRolesOutput{}, fmt.Errorf("listando papéis do sujeito: %w", err)
	}
	roles, err := uc.roles.RolesOf(ctx, tenantID, subject)
	if err != nil {
		return ListSubjectRolesOutput{}, fmt.Errorf("listando papéis de %s: %w", subject.ID, err)
	}
	out := ListSubjectRolesOutput{Roles: make([]RoleOutput, 0, len(roles))}
	for _, role := range roles {
		out.Roles = append(out.Roles, toRoleOutput(role))
	}
	return out, nil
}

// parseSubject traduz um ID malformado no erro de não encontrado, porque ele
// nunca identificou ninguém.
func parseSubject(rawType, rawID string) (domain.Subject, error) {
	subject, err := domain.NewSubject(rawType, rawID)
	if errors.Is(err, domain.ErrInvalidSubjectID) {
		return domain.Subject{}, fmt.Errorf("%w: %w", ErrSubjectNotFound, err)
	}
	return subject, err
}
