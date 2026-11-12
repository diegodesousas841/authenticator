// Package architecture verifica, nos testes, as regras de dependência entre
// camadas descritas na seção Arquitetura do AGENTS.md. Não é importado por
// nenhum outro pacote.
package architecture

import (
	"bufio"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

type layer int

const (
	layerNone layer = iota
	layerDomain
	layerApplication
	layerInfrastructure
	layerBootstrap
	layerPlatform
	layerCmd
)

// location diz a que camada (e, se for o caso, a que contexto) pertence um
// pacote do módulo. tech é a tecnologia em infrastructure/<tech>, o recurso em
// platform/<recurso> ou o entrypoint em bootstrap/<entrypoint> e
// cmd/<entrypoint>.
type location struct {
	context string
	layer   layer
	tech    string
}

const (
	ruleDomain         = "domain só importa a stdlib sem I/O e o próprio domain"
	ruleApplication    = "application só importa a stdlib sem I/O e o domain do mesmo contexto"
	ruleInfrastructure = "infrastructure não importa outra tecnologia, domain nem infrastructure de outro contexto, nem cmd"
	ruleBootstrap      = "bootstrap não importa outro contexto nem cmd"
	ruleBootstrapUse   = "bootstrap/<entrypoint> só é importado por cmd/<entrypoint>"
	rulePlatform       = "platform não importa nenhum contexto nem cmd"
)

// allowedThirdParty lista os prefixos de bibliotecas de terceiros liberados
// para domain e application. Cada exceção entra num PR próprio, justificada.
var allowedThirdParty []string

// ioStdlib lista os prefixos da stdlib que fazem I/O, proibidos em domain e
// application: quem fala com o mundo externo é a infrastructure, via portas.
var ioStdlib = []string{"database", "net", "os", "syscall"}

// parsingStdlib são pacotes sob ioStdlib que só interpretam texto, sem I/O, e
// por isso ficam liberados: o domínio de client precisa deles para validar
// redirect URIs.
var parsingStdlib = []string{"net/url", "net/netip"}

// restrictedThirdParty confina bibliotecas de terceiros aos únicos lugares que
// podem importá-las, para que um entrypoint não carregue a tecnologia de outro.
var restrictedThirdParty = map[string][]location{
	"github.com/go-chi/chi": {
		{layer: layerInfrastructure, tech: "http"},
		{layer: layerPlatform, tech: "httpserver"},
		{layer: layerCmd, tech: "api"},
	},
	"github.com/jackc/pgx": {
		{layer: layerInfrastructure, tech: "postgres"},
		{layer: layerPlatform, tech: "postgres"},
	},
	"github.com/pressly/goose": {
		{layer: layerPlatform, tech: "postgres"},
	},
	// Veja docs/adr/0007-perfil-oauth.md: o resto do código vê o hash de senha
	// só pelas portas PasswordHasher e PasswordVerifier.
	"golang.org/x/crypto/argon2": {
		{layer: layerInfrastructure, tech: "argon2"},
	},
	// Veja docs/adr/0007-perfil-oauth.md: o resto do código vê JWK e JWS só
	// pelas portas KeyGenerator e, a partir da emissão de tokens, Signer.
	"github.com/go-jose/go-jose": {
		{layer: layerInfrastructure, tech: "jose"},
	},
}

// locate classifica um pacote pelo caminho relativo à raiz do módulo, com "/"
// como separador.
func locate(pkg string) location {
	parts := strings.Split(pkg, "/")
	switch {
	case parts[0] == "cmd":
		return location{layer: layerCmd, tech: segment(parts, 1)}
	case parts[0] != "internal" || len(parts) < 2:
		return location{}
	case parts[1] == "platform":
		return location{layer: layerPlatform, tech: segment(parts, 2)}
	case len(parts) < 3:
		return location{}
	}

	layers := map[string]layer{
		"domain":         layerDomain,
		"application":    layerApplication,
		"infrastructure": layerInfrastructure,
		"bootstrap":      layerBootstrap,
	}
	l, ok := layers[parts[2]]
	if !ok {
		return location{}
	}
	loc := location{context: parts[1], layer: l}
	if l == layerInfrastructure || l == layerBootstrap {
		loc.tech = segment(parts, 3)
	}
	return loc
}

func segment(parts []string, i int) string {
	if i < len(parts) {
		return parts[i]
	}
	return ""
}

// violation devolve a regra que o import quebra, ou "" se ele é permitido.
func violation(from location, importPath, module string) string {
	if rule := restrictedViolation(from, importPath); rule != "" {
		return rule
	}
	rel, internal := strings.CutPrefix(importPath, module+"/")
	if internal && !mayUseBootstrap(from, locate(rel)) {
		return ruleBootstrapUse
	}
	if from.layer == layerNone || from.layer == layerCmd {
		return ""
	}

	switch {
	case internal:
		return internalViolation(from, locate(rel))
	case isStdlib(importPath):
		if hasPrefix(importPath, ioStdlib) && !hasPrefix(importPath, parsingStdlib) {
			return innerLayerRule(from.layer)
		}
		return ""
	case hasPrefix(importPath, allowedThirdParty):
		return ""
	default:
		return innerLayerRule(from.layer)
	}
}

func internalViolation(from, to location) string {
	sameContext := from.context == to.context
	switch from.layer {
	case layerDomain:
		if to.layer == layerDomain && sameContext {
			return ""
		}
		return ruleDomain
	case layerApplication:
		if (to.layer == layerDomain || to.layer == layerApplication) && sameContext {
			return ""
		}
		return ruleApplication
	case layerInfrastructure:
		otherTech := to.layer == layerInfrastructure && (!sameContext || to.tech != from.tech)
		if to.layer == layerCmd || otherTech || (!sameContext && to.layer == layerDomain) {
			return ruleInfrastructure
		}
		return ""
	case layerBootstrap:
		if to.layer == layerCmd || (to.context != "" && !sameContext) {
			return ruleBootstrap
		}
		return ""
	case layerPlatform:
		if to.context != "" || to.layer == layerCmd {
			return rulePlatform
		}
		return ""
	default:
		return ""
	}
}

// mayUseBootstrap diz se from pode importar to quando to é um bootstrap. Só o
// entrypoint de mesmo nome (e o próprio pacote, nos testes) o importa, para que
// um entrypoint não carregue a infraestrutura de entrada de outro.
func mayUseBootstrap(from, to location) bool {
	switch {
	case to.layer != layerBootstrap, from.layer == layerNone:
		return true
	case from.layer == layerCmd:
		return from.tech == to.tech
	case from.layer == layerBootstrap:
		return from.context == to.context && from.tech == to.tech
	default:
		return false
	}
}

// restrictedViolation devolve a regra quando o import é uma biblioteca
// confinada e from não é um dos lugares liberados para ela.
func restrictedViolation(from location, importPath string) string {
	for lib, allowed := range restrictedThirdParty {
		if !hasPrefix(importPath, []string{lib}) {
			continue
		}
		for _, loc := range allowed {
			if from.layer == loc.layer && from.tech == loc.tech {
				return ""
			}
		}
		return lib + " só pode ser importado em " + describe(allowed)
	}
	return ""
}

func describe(locs []location) string {
	names := map[layer]string{
		layerInfrastructure: "internal/*/infrastructure/",
		layerPlatform:       "internal/platform/",
		layerCmd:            "cmd/",
	}
	parts := make([]string, 0, len(locs))
	for _, loc := range locs {
		parts = append(parts, names[loc.layer]+loc.tech)
	}
	return strings.Join(parts, ", ")
}

// innerLayerRule devolve a regra das camadas internas (domain e application),
// as únicas proibidas de usar terceiros e I/O.
func innerLayerRule(l layer) string {
	switch l {
	case layerDomain:
		return ruleDomain
	case layerApplication:
		return ruleApplication
	default:
		return ""
	}
}

// hasPrefix diz se o pacote é um dos prefixos ou está dentro de um deles.
func hasPrefix(importPath string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if importPath == prefix || strings.HasPrefix(importPath, prefix+"/") {
			return true
		}
	}
	return false
}

// isStdlib segue a heurística do goimports: pacotes da stdlib não têm ponto
// no primeiro elemento do caminho.
func isStdlib(importPath string) bool {
	first, _, _ := strings.Cut(importPath, "/")
	return !strings.Contains(first, ".")
}

// scan percorre o módulo em root e devolve um item por import proibido, no
// formato "arquivo: importa pacote (regra)".
func scan(root string) ([]string, error) {
	module, err := modulePath(filepath.Join(root, "go.mod"))
	if err != nil {
		return nil, err
	}

	var violations []string
	walk := func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if file != root && skipDir(file, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(file) != ".go" {
			return nil
		}

		rel, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		found, err := fileViolations(file, rel, module)
		violations = append(violations, found...)
		return err
	}
	if err := filepath.WalkDir(root, walk); err != nil {
		return nil, fmt.Errorf("percorrendo %s: %w", root, err)
	}
	return violations, nil
}

// skipDir ignora diretórios ocultos, testdata, vendor e módulos aninhados
// (como tools/), que têm regras próprias.
func skipDir(dir, name string) bool {
	if strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor" {
		return true
	}
	_, err := os.Stat(filepath.Join(dir, "go.mod"))
	return err == nil
}

func fileViolations(file, rel, module string) ([]string, error) {
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
	if err != nil {
		return nil, fmt.Errorf("lendo imports de %s: %w", rel, err)
	}

	from := locate(path.Dir(rel))
	var violations []string
	for _, spec := range parsed.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, fmt.Errorf("import inválido em %s: %w", rel, err)
		}
		if rule := violation(from, importPath, module); rule != "" {
			violations = append(violations, fmt.Sprintf("%s: importa %s (%s)", rel, importPath, rule))
		}
	}
	return violations, nil
}

func modulePath(goMod string) (string, error) {
	f, err := os.Open(goMod) //nolint:gosec // caminho montado pelo próprio teste, não vem de entrada externa
	if err != nil {
		return "", fmt.Errorf("abrindo go.mod: %w", err)
	}
	defer func() { _ = f.Close() }()

	lines := bufio.NewScanner(f)
	for lines.Scan() {
		if module, ok := strings.CutPrefix(strings.TrimSpace(lines.Text()), "module "); ok {
			return strings.Trim(strings.TrimSpace(module), `"`), nil
		}
	}
	if err := lines.Err(); err != nil {
		return "", fmt.Errorf("lendo go.mod: %w", err)
	}
	return "", errors.New("go.mod sem diretiva module")
}
