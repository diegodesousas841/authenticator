// Package migrations guarda as migrações SQL do banco, embutidas no binário do
// cmd/migrate. As convenções estão no README.md desta pasta.
package migrations

import "embed"

// FS contém os arquivos desta pasta. O padrão é * e não *.sql porque a
// diretiva de embed exige que ele case com algum arquivo, mesmo antes da
// primeira migração; o goose ignora os arquivos sem prefixo numérico (este e o
// README).
//
//go:embed *
var FS embed.FS
