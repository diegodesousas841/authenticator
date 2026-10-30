// Package postgres abre o pool de conexões com o Postgres, usando o pgx (veja
// docs/adr/0002-driver-postgres.md). Cada contexto recebe o pool pronto nos
// adaptadores de internal/<contexto>/infrastructure/postgres.
package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// DefaultConnectTimeout é o prazo para o banco responder à primeira conexão.
const DefaultConnectTimeout = 5 * time.Second

// Pool é o pool de conexões do pgx. O alias deixa o cmd e o bootstrap
// nomearem o tipo sem importar o pgx, que fica confinado aos adaptadores.
type Pool = pgxpool.Pool

// Config configura o pool. Campos zerados usam os padrões. Ajustes do pool
// (pool_max_conns, pool_max_conn_lifetime, ...) vão como parâmetros na URL.
type Config struct {
	URL            string
	ConnectTimeout time.Duration
}

// Open cria o pool e confirma que o banco responde dentro do prazo, para que o
// processo falhe no início em vez de na primeira requisição.
func Open(ctx context.Context, cfg Config) (*Pool, error) {
	timeout := cfg.ConnectTimeout
	if timeout <= 0 {
		timeout = DefaultConnectTimeout
	}

	poolCfg, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("lendo a URL do postgres: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("criando o pool do postgres: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("conectando ao postgres: %w", err)
	}
	return pool, nil
}
