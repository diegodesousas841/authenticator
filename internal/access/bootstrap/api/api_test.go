package api_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/bootstrap/api"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
)

func TestModuleMountsAccessUnderTenant(t *testing.T) {
	t.Parallel()

	m := api.Module(app.Deps{Logger: slog.New(slog.DiscardHandler)}, api.Subjects{})

	if m.Prefix != "/admin/tenants/{tenantID}/access" {
		t.Errorf("Prefix = %q, quer /admin/tenants/{tenantID}/access", m.Prefix)
	}
}

// O corpo inválido é rejeitado antes do caso de uso, então cada requisição
// confirma que a rota está ligada sem precisar do banco.
func TestModuleServesAccessRoutes(t *testing.T) {
	t.Parallel()

	m := api.Module(app.Deps{Logger: slog.New(slog.DiscardHandler)}, api.Subjects{})
	for _, req := range []struct{ method, target string }{
		{http.MethodPost, "/apis"},
		{http.MethodPost, "/apis/0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8c01/permissions"},
		{http.MethodPost, "/roles"},
		{http.MethodPut, "/roles/1c7e4d2a-8b3f-4e6a-9c2d-7f1a0b3e5d01"},
	} {
		rec := httptest.NewRecorder()
		m.Handler.ServeHTTP(rec, httptest.NewRequest(req.method, req.target, strings.NewReader("{")))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s com JSON inválido = %d, quer 400", req.method, req.target, rec.Code)
		}
	}
}
