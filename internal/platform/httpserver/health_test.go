package httpserver_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/httpserver"
)

func TestHealthRespondsOK(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	httpserver.Health(rec, httptest.NewRequest(http.MethodGet, "/healthz", http.NoBody))

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, quer 200", rec.Code)
	}
}
