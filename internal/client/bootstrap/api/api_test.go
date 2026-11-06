package api_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/bootstrap/api"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
)

func TestModuleMountsClientsUnderTenant(t *testing.T) {
	t.Parallel()

	m := api.Module(app.Deps{Logger: slog.New(slog.DiscardHandler)}, nil)

	if m.Prefix != "/admin/tenants/{tenantID}/clients" {
		t.Errorf("Prefix = %q, quer /admin/tenants/{tenantID}/clients", m.Prefix)
	}
}

// O corpo inválido é rejeitado antes do caso de uso, então cada requisição
// confirma que a rota está ligada sem precisar do banco.
func TestModuleServesClientRoutes(t *testing.T) {
	t.Parallel()

	m := api.Module(app.Deps{Logger: slog.New(slog.DiscardHandler)}, nil)
	for _, req := range []struct{ method, target string }{
		{http.MethodPost, "/"},
		{http.MethodPut, "/0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8c01"},
		{http.MethodPost, "/0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8c01/secret"},
	} {
		rec := httptest.NewRecorder()
		m.Handler.ServeHTTP(rec, httptest.NewRequest(req.method, req.target, strings.NewReader("{")))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s com JSON inválido = %d, quer 400", req.method, req.target, rec.Code)
		}
	}
}
