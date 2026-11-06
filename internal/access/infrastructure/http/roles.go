package http

import (
	"net/http"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

// CreateRole atende POST /roles com {"name", "permissions"}: 201 com o papel.
func (h *Handlers) CreateRole(w http.ResponseWriter, r *http.Request) {
	var req roleRequest
	if err := httpserver.DecodeJSON(w, r, &req); err != nil {
		h.respond.Error(w, r, err)
		return
	}
	out, err := h.uc.CreateRole.Execute(r.Context(), application.CreateRoleInput{
		TenantID: r.PathValue("tenantID"), Name: req.Name, Permissions: req.permissions(),
	})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, http.StatusCreated, toRoleResponse(out))
}

// GetRole atende GET /roles/{id}: 200 com o papel.
func (h *Handlers) GetRole(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.GetRole.Execute(r.Context(), application.GetRoleInput{TenantID: r.PathValue("tenantID"), ID: r.PathValue("id")})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, http.StatusOK, toRoleResponse(out))
}

// ListRoles atende GET /roles?after=<id>&limit=: 200 com a página.
func (h *Handlers) ListRoles(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	limit, err := parseLimit(query)
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	out, err := h.uc.ListRoles.Execute(r.Context(), application.ListRolesInput{
		TenantID: r.PathValue("tenantID"), After: query.Get("after"), Limit: limit,
	})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, http.StatusOK, toRolesResponse(out.Roles, out.Next))
}

// UpdateRole atende PUT /roles/{id} com {"name", "permissions"}: 200 com o
// papel.
func (h *Handlers) UpdateRole(w http.ResponseWriter, r *http.Request) {
	var req roleRequest
	if err := httpserver.DecodeJSON(w, r, &req); err != nil {
		h.respond.Error(w, r, err)
		return
	}
	out, err := h.uc.UpdateRole.Execute(r.Context(), application.UpdateRoleInput{
		TenantID: r.PathValue("tenantID"), ID: r.PathValue("id"), Name: req.Name, Permissions: req.permissions(),
	})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, http.StatusOK, toRoleResponse(out))
}

// AssignRole atende PUT /roles/{id}/subjects/{subjectType}/{subjectID}: 204.
// Repetir a atribuição não muda nada.
func (h *Handlers) AssignRole(w http.ResponseWriter, r *http.Request) {
	err := h.uc.AssignRole.Execute(r.Context(), application.AssignRoleInput{
		TenantID: r.PathValue("tenantID"), RoleID: r.PathValue("id"),
		SubjectType: r.PathValue("subjectType"), SubjectID: r.PathValue("subjectID"),
	})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// UnassignRole atende DELETE /roles/{id}/subjects/{subjectType}/{subjectID}:
// 204. Apagar uma atribuição que não existe não muda nada.
func (h *Handlers) UnassignRole(w http.ResponseWriter, r *http.Request) {
	err := h.uc.UnassignRole.Execute(r.Context(), application.UnassignRoleInput{
		TenantID: r.PathValue("tenantID"), RoleID: r.PathValue("id"),
		SubjectType: r.PathValue("subjectType"), SubjectID: r.PathValue("subjectID"),
	})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SubjectRoles atende GET /subjects/{subjectType}/{subjectID}/roles: 200 com os
// papéis do usuário ou client.
func (h *Handlers) SubjectRoles(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.SubjectRoles.Execute(r.Context(), application.ListSubjectRolesInput{
		TenantID: r.PathValue("tenantID"), SubjectType: r.PathValue("subjectType"), SubjectID: r.PathValue("subjectID"),
	})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, http.StatusOK, toRolesResponse(out.Roles, ""))
}
