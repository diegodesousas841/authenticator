package architecture

import "testing"

// A raiz do repositório fica dois níveis acima deste pacote (internal/architecture).
const repositoryRoot = "../.."

func TestRepositoryRespectsLayers(t *testing.T) {
	t.Parallel()

	violations, err := scan(repositoryRoot)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, v := range violations {
		t.Error(v)
	}
}
