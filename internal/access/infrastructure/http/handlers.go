package http

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

var errMalformedPagination = fmt.Errorf("limit precisa ser inteiro: %w", application.ErrInvalidPagination)

// UseCase é um caso de uso da aplicação, visto pelo handler que o chama.
type UseCase[I, O any] interface {
	Execute(ctx context.Context, in I) (O, error)
}

// Command é um caso de uso sem saída, visto pelo handler que o chama.
type Command[I any] interface {
	Execute(ctx context.Context, in I) error
}

// UseCases são os casos de uso que os handlers chamam.
type UseCases struct {
	CreateAPI      UseCase[application.CreateAPIInput, application.APIOutput]
	GetAPI         UseCase[application.GetAPIInput, application.APIOutput]
	ListAPIs       UseCase[application.ListAPIsInput, application.ListAPIsOutput]
	AddPermissions UseCase[application.AddPermissionsInput, application.APIOutput]
	CreateRole     UseCase[application.CreateRoleInput, application.RoleOutput]
	GetRole        UseCase[application.GetRoleInput, application.RoleOutput]
	ListRoles      UseCase[application.ListRolesInput, application.ListRolesOutput]
	UpdateRole     UseCase[application.UpdateRoleInput, application.RoleOutput]
	AssignRole     Command[application.AssignRoleInput]
	UnassignRole   Command[application.UnassignRoleInput]
	SubjectRoles   UseCase[application.ListSubjectRolesInput, application.ListSubjectRolesOutput]
}

// Handlers atende as rotas de Routes.
type Handlers struct {
	respond *httpserver.Responder
	uc      UseCases
}

// NewHandlers monta os handlers. logger registra os erros internos, que não
// vão para o cliente.
func NewHandlers(logger *slog.Logger, uc UseCases) *Handlers {
	return &Handlers{respond: httpserver.NewResponder(logger, "access", errorStatuses...), uc: uc}
}

// CreateAPI atende POST /apis com {"audience", "name", "permissions"}: 201 com
// a API criada.
func (h *Handlers) CreateAPI(w http.ResponseWriter, r *http.Request) {
	var req createAPIRequest
	if err := httpserver.DecodeJSON(w, r, &req); err != nil {
		h.respond.Error(w, r, err)
		return
	}
	out, err := h.uc.CreateAPI.Execute(r.Context(), application.CreateAPIInput{
		TenantID: r.PathValue("tenantID"), Audience: req.Audience, Name: req.Name, Permissions: req.Permissions,
	})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, http.StatusCreated, toAPIResponse(out))
}

// GetAPI atende GET /apis/{id}: 200 com a API.
func (h *Handlers) GetAPI(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.GetAPI.Execute(r.Context(), application.GetAPIInput{TenantID: r.PathValue("tenantID"), ID: r.PathValue("id")})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, http.StatusOK, toAPIResponse(out))
}

// ListAPIs atende GET /apis?after=<id>&limit=: 200 com a página.
func (h *Handlers) ListAPIs(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	limit, err := parseLimit(query)
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	out, err := h.uc.ListAPIs.Execute(r.Context(), application.ListAPIsInput{
		TenantID: r.PathValue("tenantID"), After: query.Get("after"), Limit: limit,
	})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	page := listAPIsResponse{APIs: make([]apiResponse, 0, len(out.APIs)), Next: out.Next}
	for _, api := range out.APIs {
		page.APIs = append(page.APIs, toAPIResponse(api))
	}
	h.respond.JSON(w, r, http.StatusOK, page)
}

// AddPermissions atende POST /apis/{id}/permissions com {"permissions"}: 200
// com a API.
func (h *Handlers) AddPermissions(w http.ResponseWriter, r *http.Request) {
	var req addPermissionsRequest
	if err := httpserver.DecodeJSON(w, r, &req); err != nil {
		h.respond.Error(w, r, err)
		return
	}
	out, err := h.uc.AddPermissions.Execute(r.Context(), application.AddPermissionsInput{
		TenantID: r.PathValue("tenantID"), ID: r.PathValue("id"), Permissions: req.Permissions,
	})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, http.StatusOK, toAPIResponse(out))
}

// parseLimit lê o limit da query. Sem ele, devolve zero, o padrão.
func parseLimit(query url.Values) (int, error) {
	values, ok := query["limit"]
	if !ok {
		return 0, nil
	}
	limit, err := strconv.ParseInt(values[0], 10, 32)
	if err != nil {
		return 0, errMalformedPagination
	}
	return int(limit), nil
}
