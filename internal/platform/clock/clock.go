// Package clock dá a hora do sistema aos casos de uso, pela porta Clock que
// cada contexto declara.
package clock

import "time"

// System é o relógio do sistema.
type System struct{}

// Now devolve a hora atual em UTC, truncada a microssegundos: é a precisão do
// timestamptz do Postgres, e assim o que o caso de uso devolve é igual ao que
// fica gravado.
func (System) Now() time.Time {
	return time.Now().UTC().Truncate(time.Microsecond)
}
