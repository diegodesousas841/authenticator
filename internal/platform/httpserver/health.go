package httpserver

import "net/http"

// Health responde 200 enquanto o processo atende requisições. Serve para as
// sondas de liveness do orquestrador.
func Health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}
