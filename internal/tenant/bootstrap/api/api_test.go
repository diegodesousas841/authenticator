package api_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/tenant/bootstrap/api"
)

func TestModuleMountsTenantsUnderAdminPrefix(t *testing.T) {
	t.Parallel()

	m := api.Module(app.Deps{Logger: slog.New(slog.DiscardHandler)})

	if m.Prefix != "/admin/tenants" {
		t.Errorf("Prefix = %q, quer /admin/tenants", m.Prefix)
	}
}

// O corpo inválido é rejeitado antes do caso de uso, então a requisição
// confirma que as rotas de tenant estão ligadas sem precisar do banco.
func TestModuleServesTenantRoutes(t *testing.T) {
	t.Parallel()

	m := api.Module(app.Deps{Logger: slog.New(slog.DiscardHandler)})
	rec := httptest.NewRecorder()
	m.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{")))

	if rec.Code != http.StatusBadRequest {
		t.Errorf("POST / com JSON inválido = %d, quer 400", rec.Code)
	}
}
