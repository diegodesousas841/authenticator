// Package app reúne os recursos compartilhados de um processo, que o cmd cria
// e entrega ao bootstrap de cada contexto (veja ADR 0004).
package app

import (
	"log/slog"

	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/postgres"
)

// Deps são os recursos que o processo abre uma vez e divide entre o bootstrap
// de cada contexto.
type Deps struct {
	Logger *slog.Logger
	DB     *postgres.Pool
}
