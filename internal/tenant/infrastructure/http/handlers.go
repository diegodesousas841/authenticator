package http

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
	"github.com/diegodesousas841/authenticator/internal/tenant/application"
)

// UseCase é um caso de uso da aplicação, visto pelo handler que o chama.
type UseCase[I, O any] interface {
	Execute(ctx context.Context, in I) (O, error)
}

// UseCases são os casos de uso que os handlers chamam.
type UseCases struct {
	Create  UseCase[application.CreateTenantInput, application.TenantOutput]
	Get     UseCase[application.GetTenantInput, application.TenantOutput]
	List    UseCase[application.ListTenantsInput, application.ListTenantsOutput]
	Rename  UseCase[application.RenameTenantInput, application.TenantOutput]
	Disable UseCase[application.ChangeTenantStatusInput, application.TenantOutput]
	Enable  UseCase[application.ChangeTenantStatusInput, application.TenantOutput]
}

// Handlers atende as rotas de Routes.
type Handlers struct {
	respond *httpserver.Responder
	uc      UseCases
}

// NewHandlers monta os handlers. logger registra os erros internos, que não
// vão para o cliente.
func NewHandlers(logger *slog.Logger, uc UseCases) *Handlers {
	return &Handlers{respond: httpserver.NewResponder(logger, "tenants", errorStatuses...), uc: uc}
}

// CreateTenant atende POST /: 201 com o tenant criado.
func (h *Handlers) CreateTenant(w http.ResponseWriter, r *http.Request) {
	var req createTenantRequest
	if err := httpserver.DecodeJSON(w, r, &req); err != nil {
		h.respond.Error(w, r, err)
		return
	}
	out, err := h.uc.Create.Execute(r.Context(), application.CreateTenantInput{Slug: req.Slug, Name: req.Name})
	h.writeTenant(w, r, http.StatusCreated, out, err)
}

// ListTenants atende GET /?after=<slug>&limit=: 200 com a página.
func (h *Handlers) ListTenants(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	in := application.ListTenantsInput{After: query.Get("after")}
	if values, ok := query["limit"]; ok {
		limit, err := strconv.ParseInt(values[0], 10, 32)
		if err != nil {
			h.respond.Error(w, r, errMalformedPagination)
			return
		}
		in.Limit = int(limit)
	}

	out, err := h.uc.List.Execute(r.Context(), in)
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	resp := listTenantsResponse{Tenants: make([]tenantResponse, 0, len(out.Tenants)), Next: out.Next}
	for _, tenant := range out.Tenants {
		resp.Tenants = append(resp.Tenants, toTenantResponse(tenant))
	}
	h.respond.JSON(w, r, http.StatusOK, resp)
}

// GetTenant atende GET /{id}: 200 com o tenant.
func (h *Handlers) GetTenant(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.Get.Execute(r.Context(), application.GetTenantInput{ID: r.PathValue("id")})
	h.writeTenant(w, r, http.StatusOK, out, err)
}

// RenameTenant atende PATCH /{id} com {"name": ...}: 200 com o tenant.
func (h *Handlers) RenameTenant(w http.ResponseWriter, r *http.Request) {
	var req renameTenantRequest
	if err := httpserver.DecodeJSON(w, r, &req); err != nil {
		h.respond.Error(w, r, err)
		return
	}
	out, err := h.uc.Rename.Execute(r.Context(), application.RenameTenantInput{ID: r.PathValue("id"), Name: req.Name})
	h.writeTenant(w, r, http.StatusOK, out, err)
}

// DisableTenant atende POST /{id}/disable: 200 com o tenant desativado.
func (h *Handlers) DisableTenant(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.Disable.Execute(r.Context(), application.ChangeTenantStatusInput{ID: r.PathValue("id")})
	h.writeTenant(w, r, http.StatusOK, out, err)
}

// EnableTenant atende POST /{id}/enable: 200 com o tenant ativo.
func (h *Handlers) EnableTenant(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.Enable.Execute(r.Context(), application.ChangeTenantStatusInput{ID: r.PathValue("id")})
	h.writeTenant(w, r, http.StatusOK, out, err)
}

// writeTenant responde o tenant com status, ou o erro do caso de uso.
func (h *Handlers) writeTenant(w http.ResponseWriter, r *http.Request, status int, out application.TenantOutput, err error) {
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, status, toTenantResponse(out))
}
