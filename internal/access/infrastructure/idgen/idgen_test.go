package idgen_test

import (
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/infrastructure/idgen"
)

// Os IDs são UUIDv7: crescem na ordem de geração, e a listagem por ID segue a
// ordem de criação.
func TestNewIDsGenerateIncreasingIDs(t *testing.T) {
	t.Parallel()

	ids := idgen.IDs{}
	firstAPI, err := ids.NewAPIID()
	if err != nil {
		t.Fatalf("NewAPIID: %v", err)
	}
	secondAPI, err := ids.NewAPIID()
	if err != nil {
		t.Fatalf("NewAPIID: %v", err)
	}
	if firstAPI.String() >= secondAPI.String() {
		t.Errorf("NewAPIID gerou %s e depois %s, quer IDs crescentes", firstAPI, secondAPI)
	}
	firstRole, err := ids.NewRoleID()
	if err != nil {
		t.Fatalf("NewRoleID: %v", err)
	}
	secondRole, err := ids.NewRoleID()
	if err != nil {
		t.Fatalf("NewRoleID: %v", err)
	}
	if firstRole.String() >= secondRole.String() {
		t.Errorf("NewRoleID gerou %s e depois %s, quer IDs crescentes", firstRole, secondRole)
	}
}
