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

func TestNewRequestIDGeneratesDistinctIDs(t *testing.T) {
	t.Parallel()

	first, err := idgen.IDs{}.NewRequestID()
	if err != nil {
		t.Fatalf("NewRequestID: %v", err)
	}
	second, err := idgen.IDs{}.NewRequestID()
	if err != nil || first == second {
		t.Errorf("NewRequestID = %s e %s, %v; quer IDs distintos", first, second, err)
	}
}

func TestNewFamilyIDGeneratesDistinctIDs(t *testing.T) {
	t.Parallel()

	first, err := idgen.IDs{}.NewFamilyID()
	if err != nil {
		t.Fatalf("NewFamilyID: %v", err)
	}
	second, err := idgen.IDs{}.NewFamilyID()
	if err != nil || first == second {
		t.Errorf("NewFamilyID = %s e %s, %v; quer IDs distintos", first, second, err)
	}
}

func TestNewOpaqueTokenGeneratesDistinctTokens(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}
	for range 100 {
		token, err := idgen.Tokens{}.NewOpaqueToken()
		if err != nil {
			t.Fatalf("NewOpaqueToken: %v", err)
		}
		if seen[token.Reveal()] {
			t.Fatalf("NewOpaqueToken repetiu %s", token)
		}
		seen[token.Reveal()] = true
	}
}
