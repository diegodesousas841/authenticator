package idgen_test

import (
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/idgen"
)

// Os IDs são UUIDv7: crescem na ordem de geração, como as chaves.
func TestNewKeyIDGeneratesIncreasingIDs(t *testing.T) {
	t.Parallel()

	ids := idgen.IDs{}
	first, err := ids.NewKeyID()
	if err != nil {
		t.Fatalf("NewKeyID: %v", err)
	}
	second, err := ids.NewKeyID()
	if err != nil {
		t.Fatalf("NewKeyID: %v", err)
	}
	if first.String() >= second.String() {
		t.Errorf("NewKeyID gerou %s e depois %s, quer IDs crescentes", first, second)
	}
}

func TestNewTokenIDGeneratesDistinctIDs(t *testing.T) {
	t.Parallel()

	ids := idgen.IDs{}
	first, err := ids.NewTokenID()
	if err != nil {
		t.Fatalf("NewTokenID: %v", err)
	}
	second, err := ids.NewTokenID()
	if err != nil {
		t.Fatalf("NewTokenID: %v", err)
	}
	if first == second {
		t.Errorf("NewTokenID repetiu o jti %s", first)
	}
}
