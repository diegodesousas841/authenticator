package http

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

// UseCase é um caso de uso da aplicação, visto pelo handler que o chama.
type UseCase[I, O any] interface {
	Execute(ctx context.Context, in I) (O, error)
}

// UseCases são os casos de uso que os handlers chamam.
type UseCases struct {
	RotateKey UseCase[application.RotateKeyInput, application.KeyOutput]
	ListKeys  UseCase[application.ListKeysInput, []application.KeyOutput]
}

// Handlers atende as rotas de AdminRoutes.
type Handlers struct {
	respond *httpserver.Responder
	uc      UseCases
}

// NewHandlers monta os handlers. logger registra os erros internos, que não
// vão para o cliente.
func NewHandlers(logger *slog.Logger, uc UseCases) *Handlers {
	return &Handlers{respond: httpserver.NewResponder(logger, "oauth", errorStatuses...), uc: uc}
}

// RotateKey atende POST /, sem corpo: 201 com a chave nova, que só assina
// depois do prazo de ativação, a não ser que seja a primeira do tenant.
func (h *Handlers) RotateKey(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.RotateKey.Execute(r.Context(), application.RotateKeyInput{TenantID: r.PathValue("tenantID")})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, http.StatusCreated, toKeyResponse(out))
}

// ListKeys atende GET /: 200 com as chaves do tenant em ordem de ativação.
func (h *Handlers) ListKeys(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.ListKeys.Execute(r.Context(), application.ListKeysInput{TenantID: r.PathValue("tenantID")})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	keys := make([]keyResponse, 0, len(out))
	for _, key := range out {
		keys = append(keys, toKeyResponse(key))
	}
	h.respond.JSON(w, r, http.StatusOK, listKeysResponse{Keys: keys})
}
