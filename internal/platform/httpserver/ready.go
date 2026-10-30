package httpserver

import (
	"context"
	"net/http"
	"time"
)

// readyTimeout limita a verificação, para que uma dependência travada responda
// 503 antes de a sonda do orquestrador desistir.
const readyTimeout = 2 * time.Second

// Pinger é uma dependência que o processo precisa alcançar para atender, como
// o pool do banco.
type Pinger interface {
	Ping(ctx context.Context) error
}

// Ready responde 200 quando a dependência responde e 503 quando não. Serve
// para as sondas de readiness: ao contrário de Health (liveness), uma falha
// aqui tira o processo do balanceamento sem reiniciá-lo.
func Ready(p Pinger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
		defer cancel()
		if err := p.Ping(ctx); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}
