package architecture

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const testModule = "example.com/app"

func TestLocate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path string
		want location
	}{
		{"internal/pedido/domain", location{context: "pedido", layer: layerDomain}},
		{"internal/pedido/domain/valor", location{context: "pedido", layer: layerDomain}},
		{"internal/pedido/application", location{context: "pedido", layer: layerApplication}},
		{"internal/pedido/infrastructure/http", location{context: "pedido", layer: layerInfrastructure, tech: "http"}},
		{"internal/pedido/infrastructure/http/dto", location{context: "pedido", layer: layerInfrastructure, tech: "http"}},
		{"internal/pedido/infrastructure", location{context: "pedido", layer: layerInfrastructure}},
		{"internal/pedido/bootstrap/api", location{context: "pedido", layer: layerBootstrap, tech: "api"}},
		{"internal/pedido/bootstrap", location{context: "pedido", layer: layerBootstrap}},
		{"internal/platform/observability", location{layer: layerPlatform, tech: "observability"}},
		{"internal/platform", location{layer: layerPlatform}},
		{"cmd/app", location{layer: layerCmd, tech: "app"}},
		{"cmd", location{layer: layerCmd}},
		{"internal/pedido", location{}},
		{"internal/pedido/outra", location{}},
		{"internal/architecture", location{}},
		{"pkg/util", location{}},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()

			if got := locate(tt.path); got != tt.want {
				t.Errorf("locate(%q) = %+v, quer %+v", tt.path, got, tt.want)
			}
		})
	}
}

func TestViolation(t *testing.T) {
	t.Parallel()

	const (
		pedidoDomain    = testModule + "/internal/pedido/domain"
		pedidoApp       = testModule + "/internal/pedido/application"
		pedidoInfra     = testModule + "/internal/pedido/infrastructure/http"
		pagamentoDomain = testModule + "/internal/pagamento/domain"
		pagamentoApp    = testModule + "/internal/pagamento/application"
		pagamentoInfra  = testModule + "/internal/pagamento/infrastructure/grpc"
		pedidoBootstrap = testModule + "/internal/pedido/bootstrap/api"
		pagamentoBoot   = testModule + "/internal/pagamento/bootstrap/api"
		platform        = testModule + "/internal/platform/observability"
		cmd             = testModule + "/cmd/app"
		thirdParty      = "github.com/terceiro/lib"
		chi             = "github.com/go-chi/chi/v5"
		pgx             = "github.com/jackc/pgx/v5"
		goose           = "github.com/pressly/goose/v3"
		argon2          = "golang.org/x/crypto/argon2"
		jose            = "github.com/go-jose/go-jose/v4"
	)

	tests := []struct {
		name    string
		from    string
		imports string
		allowed bool
	}{
		{"domain usa stdlib", "internal/pedido/domain", "errors", true},
		{"domain não faz I/O de rede", "internal/pedido/domain", "net/http", false},
		{"domain não usa os", "internal/pedido/domain", "os", false},
		{"domain interpreta URL", "internal/pedido/domain", "net/url", true},
		{"domain interpreta IP", "internal/pedido/domain", "net/netip", true},
		{"domain não usa net/mail", "internal/pedido/domain", "net/mail", false},
		{"domain não usa net", "internal/pedido/domain", "net", false},
		{"domain usa subpacote do próprio domain", "internal/pedido/domain", pedidoDomain + "/valor", true},
		{"domain não usa terceiros", "internal/pedido/domain", thirdParty, false},
		{"domain não usa application", "internal/pedido/domain", pedidoApp, false},
		{"domain não usa infrastructure", "internal/pedido/domain", pedidoInfra, false},
		{"domain não usa outro contexto", "internal/pedido/domain", pagamentoDomain, false},
		{"domain não usa platform", "internal/pedido/domain", platform, false},

		{"application usa stdlib", "internal/pedido/application", "context", true},
		{"application não acessa banco", "internal/pedido/application", "database/sql", false},
		{"application interpreta URL", "internal/pedido/application", "net/url", true},
		{"application não usa syscall", "internal/pedido/application", "syscall", false},
		{"application usa domain do contexto", "internal/pedido/application", pedidoDomain, true},
		{"application não usa terceiros", "internal/pedido/application", thirdParty, false},
		{"application não usa infrastructure", "internal/pedido/application", pedidoInfra, false},
		{"application não usa platform", "internal/pedido/application", platform, false},
		{"application não usa outro contexto", "internal/pedido/application", pagamentoApp, false},

		{"infrastructure usa terceiros", "internal/pedido/infrastructure/http", thirdParty, true},
		{"infrastructure faz I/O", "internal/pedido/infrastructure/http", "net/http", true},
		{"infrastructure usa domain do contexto", "internal/pedido/infrastructure/http", pedidoDomain, true},
		{"infrastructure usa application do contexto", "internal/pedido/infrastructure/http", pedidoApp, true},
		{"infrastructure usa subpacote da própria tecnologia", "internal/pedido/infrastructure/http", testModule + "/internal/pedido/infrastructure/http/dto", true},
		{"infrastructure não usa outra tecnologia do contexto", "internal/pedido/infrastructure/http", testModule + "/internal/pedido/infrastructure/postgres", false},
		{"worker não usa http do contexto", "internal/pedido/infrastructure/worker", pedidoInfra, false},
		{"infrastructure usa platform", "internal/pedido/infrastructure/http", platform, true},
		{"infrastructure usa application de outro contexto", "internal/pedido/infrastructure/http", pagamentoApp, true},
		{"infrastructure não usa domain de outro contexto", "internal/pedido/infrastructure/http", pagamentoDomain, false},
		{"infrastructure não usa infrastructure de outro contexto", "internal/pedido/infrastructure/http", pagamentoInfra, false},
		{"infrastructure não usa cmd", "internal/pedido/infrastructure/http", cmd, false},

		{"platform usa terceiros", "internal/platform/observability", thirdParty, true},
		{"platform usa platform", "internal/platform/observability", testModule + "/internal/platform/config", true},
		{"platform não usa contexto", "internal/platform/observability", pedidoApp, false},

		{"bootstrap usa domain do contexto", "internal/pedido/bootstrap/api", pedidoDomain, true},
		{"bootstrap usa application do contexto", "internal/pedido/bootstrap/api", pedidoApp, true},
		{"bootstrap usa infrastructure do contexto", "internal/pedido/bootstrap/api", pedidoInfra, true},
		{"bootstrap usa várias tecnologias do contexto", "internal/pedido/bootstrap/api", testModule + "/internal/pedido/infrastructure/postgres", true},
		{"bootstrap usa platform", "internal/pedido/bootstrap/api", platform, true},
		{"bootstrap usa stdlib com I/O", "internal/pedido/bootstrap/api", "net/http", true},
		{"bootstrap usa terceiros", "internal/pedido/bootstrap/api", thirdParty, true},
		{"teste do bootstrap usa o próprio pacote", "internal/pedido/bootstrap/api", pedidoBootstrap, true},
		{"bootstrap não usa outro contexto", "internal/pedido/bootstrap/api", pagamentoApp, false},
		{"bootstrap não usa domain de outro contexto", "internal/pedido/bootstrap/api", pagamentoDomain, false},
		{"bootstrap não usa bootstrap de outro contexto", "internal/pedido/bootstrap/api", pagamentoBoot, false},
		{"bootstrap não usa bootstrap de outro entrypoint", "internal/pedido/bootstrap/worker", pedidoBootstrap, false},
		{"bootstrap não usa cmd", "internal/pedido/bootstrap/api", cmd, false},
		{"domain não usa bootstrap", "internal/pedido/domain", pedidoBootstrap, false},
		{"application não usa bootstrap", "internal/pedido/application", pedidoBootstrap, false},
		{"infrastructure não usa bootstrap", "internal/pedido/infrastructure/http", pedidoBootstrap, false},
		{"platform não usa bootstrap", "internal/platform/observability", pedidoBootstrap, false},

		{"cmd usa tudo", "cmd/app", pedidoInfra, true},
		{"cmd usa o bootstrap do próprio entrypoint", "cmd/api", pedidoBootstrap, true},
		{"cmd não usa o bootstrap de outro entrypoint", "cmd/worker", pedidoBootstrap, false},

		{"chi liberado na infrastructure http", "internal/pedido/infrastructure/http", chi, true},
		{"chi/middleware liberado na infrastructure http", "internal/pedido/infrastructure/http/rotas", chi + "/middleware", true},
		{"chi liberado no platform/httpserver", "internal/platform/httpserver", chi, true},
		{"chi liberado no cmd/api", "cmd/api", chi, true},
		{"chi proibido no worker", "internal/pedido/infrastructure/worker", chi, false},
		{"chi proibido em outro platform", "internal/platform/observability", chi + "/middleware", false},
		{"chi proibido no cmd/worker", "cmd/worker", chi, false},
		{"chi proibido no bootstrap", "internal/pedido/bootstrap/api", chi, false},
		{"chi proibido fora das camadas", "internal/architecture", chi, false},

		{"pgx liberado na infrastructure postgres", "internal/pedido/infrastructure/postgres", pgx, true},
		{"pgxpool liberado no platform/postgres", "internal/platform/postgres", pgx + "/pgxpool", true},
		{"pgx liberado em subpacote do platform/postgres", "internal/platform/postgres/postgrestest", pgx, true},
		{"pgx proibido na infrastructure http", "internal/pedido/infrastructure/http", pgx, false},
		{"pgx proibido em outro platform", "internal/platform/httpserver", pgx, false},
		{"pgx proibido no cmd/api", "cmd/api", pgx + "/pgxpool", false},
		{"pgx proibido no cmd/worker", "cmd/worker", pgx, false},
		{"pgx proibido no bootstrap", "internal/pedido/bootstrap/api", pgx + "/pgxpool", false},

		{"goose liberado no platform/postgres", "internal/platform/postgres/migrate", goose, true},
		{"goose/lock liberado no platform/postgres", "internal/platform/postgres/migrate", goose + "/lock", true},
		{"goose proibido na infrastructure postgres", "internal/pedido/infrastructure/postgres", goose, false},
		{"goose proibido no cmd/migrate", "cmd/migrate", goose, false},

		{"argon2 liberado na infrastructure argon2", "internal/pedido/infrastructure/argon2", argon2, true},
		{"argon2 proibido na infrastructure postgres", "internal/pedido/infrastructure/postgres", argon2, false},
		{"argon2 proibido no bootstrap", "internal/pedido/bootstrap/api", argon2, false},
		{"argon2 proibido no cmd/api", "cmd/api", argon2, false},
		{"argon2 proibido no platform", "internal/platform/observability", argon2, false},

		{"jose liberado na infrastructure jose", "internal/pedido/infrastructure/jose", jose, true},
		{"jose/jwt liberado na infrastructure jose", "internal/pedido/infrastructure/jose", jose + "/jwt", true},
		{"jose proibido na infrastructure http", "internal/pedido/infrastructure/http", jose, false},
		{"jose proibido no bootstrap", "internal/pedido/bootstrap/api", jose, false},
		{"jose proibido no cmd/api", "cmd/api", jose, false},
		{"jose proibido no platform", "internal/platform/observability", jose, false},
		{"pacote fora das camadas usa tudo", "internal/architecture", pedidoInfra, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rule := violation(locate(tt.from), tt.imports, testModule)
			if allowed := rule == ""; allowed != tt.allowed {
				t.Errorf("violation(%q, %q) = %q, permitido quer %v", tt.from, tt.imports, rule, tt.allowed)
			}
		})
	}
}

func TestScan(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeFile(t, root, "go.mod", "module "+testModule+"\n\ngo 1.27\n")
	writeFile(t, root, "internal/pedido/domain/pedido.go", "package domain\n\nimport \"errors\"\n\nvar _ = errors.New\n")
	writeFile(t, root, "internal/pedido/application/criar.go",
		"package application\n\nimport _ \""+testModule+"/internal/pedido/infrastructure/http\"\n")
	writeFile(t, root, "internal/pedido/application/criar_test.go",
		"package application_test\n\nimport _ \"github.com/terceiro/mock\"\n")
	writeFile(t, root, "internal/pedido/infrastructure/http/testdata/x.go",
		"package x\n\nimport _ \""+testModule+"/cmd/app\"\n")

	got, err := scan(root)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	want := []string{
		"internal/pedido/application/criar.go: importa " + testModule + "/internal/pedido/infrastructure/http (" + ruleApplication + ")",
		"internal/pedido/application/criar_test.go: importa github.com/terceiro/mock (" + ruleApplication + ")",
	}
	if !slices.Equal(got, want) {
		t.Errorf("scan() =\n%q\nquer\n%q", got, want)
	}
}

func TestScanWithoutGoMod(t *testing.T) {
	t.Parallel()

	if _, err := scan(t.TempDir()); err == nil {
		t.Error("scan sem go.mod deveria falhar")
	}
}

func writeFile(t *testing.T, root, name, content string) {
	t.Helper()

	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
