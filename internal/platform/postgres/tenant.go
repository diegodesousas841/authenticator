package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// tenantSetting é a variável que as políticas de Row-Level Security leem
// (veja docs/adr/0005-multitenancy-rls.md).
const tenantSetting = "app.tenant_id"

// ErrNoTenant indica que InTenant foi chamado sem tenant.
var ErrNoTenant = errors.New("tenant não informado")

// InTenant roda fn numa transação que só enxerga e só grava linhas do tenant,
// pelas políticas de Row-Level Security. O tenant vale apenas para a
// transação: a conexão volta ao pool sem ele, e uma consulta fora de InTenant
// não enxerga nenhuma linha. Um erro de fn desfaz a transação e é devolvido
// embrulhado. A conexão fica presa enquanto fn roda: hash de senha, assinatura
// e chamadas externas ficam fora de fn.
func InTenant(ctx context.Context, pool *Pool, tenantID string, fn func(pgx.Tx) error) error {
	if tenantID == "" {
		return ErrNoTenant
	}
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		// O true limita a variável à transação; um SET de sessão vazaria para
		// a próxima requisição que pegasse a mesma conexão.
		if _, err := tx.Exec(ctx, "SELECT set_config($1, $2, true)", tenantSetting, tenantID); err != nil {
			return fmt.Errorf("definindo o tenant da transação: %w", err)
		}
		return fn(tx)
	})
	if err != nil {
		return fmt.Errorf("transação do tenant %s: %w", tenantID, err)
	}
	return nil
}
