package idgen_test

import (
	"testing"

	"github.com/diegodesousas841/authenticator/internal/tenant/infrastructure/idgen"
)

// Os IDs são UUIDv7: crescem na ordem de geração, o que mantém as inserções
// juntas no fim do índice da chave primária.
func TestNewIDGeneratesIncreasingIDs(t *testing.T) {
	t.Parallel()

	ids := idgen.IDs{}
	first, err := ids.NewID()
	if err != nil {
		t.Fatalf("NewID: %v", err)
	}
	second, err := ids.NewID()
	if err != nil {
		t.Fatalf("NewID: %v", err)
	}
	if first.String() >= second.String() {
		t.Errorf("NewID gerou %s e depois %s, quer IDs crescentes", first, second)
	}
}
