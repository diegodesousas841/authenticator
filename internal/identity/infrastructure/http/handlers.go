package http

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

// UseCase é um caso de uso da aplicação, visto pelo handler que o chama.
type UseCase[I, O any] interface {
	Execute(ctx context.Context, in I) (O, error)
}

// UseCases são os casos de uso que os handlers chamam.
type UseCases struct {
	Register UseCase[application.RegisterUserInput, application.UserOutput]
	Get      UseCase[application.GetUserInput, application.UserOutput]
	List     UseCase[application.ListUsersInput, application.ListUsersOutput]
}

// Handlers atende as rotas de Routes.
type Handlers struct {
	respond *httpserver.Responder
	uc      UseCases
}

// NewHandlers monta os handlers. logger registra os erros internos, que não
// vão para o cliente.
func NewHandlers(logger *slog.Logger, uc UseCases) *Handlers {
	return &Handlers{respond: httpserver.NewResponder(logger, "users", errorStatuses...), uc: uc}
}

// RegisterUser atende POST / com {"email", "name", "password"}: 201 com o
// usuário, sem a senha.
func (h *Handlers) RegisterUser(w http.ResponseWriter, r *http.Request) {
	var req registerUserRequest
	if err := httpserver.DecodeJSON(w, r, &req); err != nil {
		h.respond.Error(w, r, err)
		return
	}
	out, err := h.uc.Register.Execute(r.Context(), application.RegisterUserInput{
		TenantID: r.PathValue("tenantID"), Email: req.Email, Name: req.Name, Password: req.Password,
	})
	h.writeUser(w, r, http.StatusCreated, out, err)
}

// ListUsers atende GET /?after=<id>&limit=: 200 com a página.
func (h *Handlers) ListUsers(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	in := application.ListUsersInput{TenantID: r.PathValue("tenantID"), After: query.Get("after")}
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
	resp := listUsersResponse{Users: make([]userResponse, 0, len(out.Users)), Next: out.Next}
	for _, user := range out.Users {
		resp.Users = append(resp.Users, toUserResponse(user))
	}
	h.respond.JSON(w, r, http.StatusOK, resp)
}

// GetUser atende GET /{id}: 200 com o usuário.
func (h *Handlers) GetUser(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.Get.Execute(r.Context(), application.GetUserInput{
		TenantID: r.PathValue("tenantID"), ID: r.PathValue("id"),
	})
	h.writeUser(w, r, http.StatusOK, out, err)
}

// writeUser responde o usuário com status, ou o erro do caso de uso.
func (h *Handlers) writeUser(w http.ResponseWriter, r *http.Request, status int, out application.UserOutput, err error) {
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, status, toUserResponse(out))
}
