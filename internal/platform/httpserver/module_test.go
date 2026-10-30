package httpserver_test

import (
	"net/http"
	"testing"

	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/httpserver"
)

func TestMountServesEachModuleUnderItsPrefix(t *testing.T) {
	t.Parallel()

	r := httpserver.NewRouter()
	httpserver.Mount(r,
		httpserver.Module{Prefix: "/pedidos", Handler: status(http.StatusTeapot)},
		httpserver.Module{Prefix: "/pagamentos", Handler: status(http.StatusAccepted)},
	)

	tests := map[string]int{
		"/pedidos/42":    http.StatusTeapot,
		"/pagamentos/7":  http.StatusAccepted,
		"/desconhecido/": http.StatusNotFound,
	}
	for path, want := range tests {
		if got := serve(r, http.MethodGet, path, nil).Code; got != want {
			t.Errorf("GET %s = %d, quer %d", path, got, want)
		}
	}
}

func status(code int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
	})
}
