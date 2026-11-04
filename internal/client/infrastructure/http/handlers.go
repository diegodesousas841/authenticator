package http

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/diegodesousas841/authenticator/internal/client/application"
)

// UseCase é um caso de uso da aplicação, visto pelo handler que o chama.
type UseCase[I, O any] interface {
	Execute(ctx context.Context, in I) (O, error)
}

// UseCases são os casos de uso que os handlers chamam.
type UseCases struct {
	Create UseCase[application.CreateClientInput, application.CreateClientOutput]
	Get    UseCase[application.GetClientInput, application.ClientOutput]
	List   UseCase[application.ListClientsInput, application.ListClientsOutput]
	Update UseCase[application.UpdateClientInput, application.ClientOutput]
	Rotate UseCase[application.RotateClientSecretInput, application.RotateClientSecretOutput]
}

// Handlers atende as rotas de Routes.
type Handlers struct {
	logger *slog.Logger
	uc     UseCases
}

// NewHandlers monta os handlers. logger registra os erros internos, que não
// vão para o cliente.
func NewHandlers(logger *slog.Logger, uc UseCases) *Handlers {
	return &Handlers{logger: logger, uc: uc}
}

// CreateClient atende POST / com {"name", "type", "grant_types",
// "redirect_uris"}: 201 com o client e, se ele é do tipo confidential, o
// client_secret, que não aparece em nenhuma outra resposta.
func (h *Handlers) CreateClient(w http.ResponseWriter, r *http.Request) {
	var req createClientRequest
	if err := decodeJSON(w, r, &req); err != nil {
		h.writeError(w, r, err)
		return
	}
	out, err := h.uc.Create.Execute(r.Context(), application.CreateClientInput{
		TenantID: r.PathValue("tenantID"), Name: req.Name, Type: req.Type,
		GrantTypes: req.GrantTypes, RedirectURIs: req.RedirectURIs,
	})
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	h.writeJSON(w, r, http.StatusCreated, withSecretResponse{clientResponse: toClientResponse(out.Client), Secret: out.Secret})
}

// ListClients atende GET /?after=<id>&limit=: 200 com a página.
func (h *Handlers) ListClients(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	in := application.ListClientsInput{TenantID: r.PathValue("tenantID"), After: query.Get("after")}
	if values, ok := query["limit"]; ok {
		limit, err := strconv.ParseInt(values[0], 10, 32)
		if err != nil {
			h.writeError(w, r, errMalformedPagination)
			return
		}
		in.Limit = int(limit)
	}

	out, err := h.uc.List.Execute(r.Context(), in)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	resp := listClientsResponse{Clients: make([]clientResponse, 0, len(out.Clients)), Next: out.Next}
	for _, client := range out.Clients {
		resp.Clients = append(resp.Clients, toClientResponse(client))
	}
	h.writeJSON(w, r, http.StatusOK, resp)
}

// GetClient atende GET /{id}: 200 com o client, sem segredo.
func (h *Handlers) GetClient(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.Get.Execute(r.Context(), application.GetClientInput{
		TenantID: r.PathValue("tenantID"), ID: r.PathValue("id"),
	})
	h.writeClient(w, r, http.StatusOK, out, err)
}

// UpdateClient atende PUT /{id} com {"name", "redirect_uris"}: 200 com o
// client. O corpo é o estado editável inteiro, então uma URI que fica de fora
// sai do client. Tipo e grants não mudam.
func (h *Handlers) UpdateClient(w http.ResponseWriter, r *http.Request) {
	var req updateClientRequest
	if err := decodeJSON(w, r, &req); err != nil {
		h.writeError(w, r, err)
		return
	}
	out, err := h.uc.Update.Execute(r.Context(), application.UpdateClientInput{
		TenantID: r.PathValue("tenantID"), ID: r.PathValue("id"), Name: req.Name, RedirectURIs: req.RedirectURIs,
	})
	h.writeClient(w, r, http.StatusOK, out, err)
}

// RotateClientSecret atende POST /{id}/secret, com corpo opcional
// {"grace_seconds"}: 200 com o client, o client_secret novo e, enquanto o
// anterior vale, previous_secret_expires_at. Sem grace_seconds, vale o
// período de graça padrão.
func (h *Handlers) RotateClientSecret(w http.ResponseWriter, r *http.Request) {
	var req rotateSecretRequest
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		h.writeError(w, r, err)
		return
	}
	grace, err := req.grace()
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	out, err := h.uc.Rotate.Execute(r.Context(), application.RotateClientSecretInput{
		TenantID: r.PathValue("tenantID"), ID: r.PathValue("id"), Grace: grace,
	})
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	h.writeJSON(w, r, http.StatusOK, rotateSecretResponse{
		withSecretResponse:      withSecretResponse{clientResponse: toClientResponse(out.Client), Secret: out.Secret},
		PreviousSecretExpiresAt: out.PreviousSecretExpiresAt,
	})
}

// writeClient responde o client com status, ou o erro do caso de uso.
func (h *Handlers) writeClient(w http.ResponseWriter, r *http.Request, status int, out application.ClientOutput, err error) {
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	h.writeJSON(w, r, status, toClientResponse(out))
}
