package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	accessapp "github.com/diegodesousas841/authenticator/internal/access/application"
	accessidgen "github.com/diegodesousas841/authenticator/internal/access/infrastructure/idgen"
	accesspg "github.com/diegodesousas841/authenticator/internal/access/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/access/infrastructure/subjects"
	clientapp "github.com/diegodesousas841/authenticator/internal/client/application"
	clientaccess "github.com/diegodesousas841/authenticator/internal/client/infrastructure/access"
	clientidgen "github.com/diegodesousas841/authenticator/internal/client/infrastructure/idgen"
	clientpg "github.com/diegodesousas841/authenticator/internal/client/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/client/infrastructure/secret"
	identityapp "github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/infrastructure/argon2"
	identityidgen "github.com/diegodesousas841/authenticator/internal/identity/infrastructure/idgen"
	userpg "github.com/diegodesousas841/authenticator/internal/identity/infrastructure/postgres"
	oauthapp "github.com/diegodesousas841/authenticator/internal/oauth/application"
	oauthapi "github.com/diegodesousas841/authenticator/internal/oauth/bootstrap/api"
	oauthdomain "github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/aesgcm"
	oauthidgen "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/idgen"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/jose"
	oauthpg "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
	systemapp "github.com/diegodesousas841/authenticator/internal/system/application"
	systemaccess "github.com/diegodesousas841/authenticator/internal/system/infrastructure/access"
	systemclient "github.com/diegodesousas841/authenticator/internal/system/infrastructure/client"
	systemidentity "github.com/diegodesousas841/authenticator/internal/system/infrastructure/identity"
	systemoauth "github.com/diegodesousas841/authenticator/internal/system/infrastructure/oauth"
	systemtenant "github.com/diegodesousas841/authenticator/internal/system/infrastructure/tenant"
	tenantapp "github.com/diegodesousas841/authenticator/internal/tenant/application"
	tenantidgen "github.com/diegodesousas841/authenticator/internal/tenant/infrastructure/idgen"
	tenantpg "github.com/diegodesousas841/authenticator/internal/tenant/infrastructure/postgres"
)

// rootPassword é a senha falsa do primeiro administrador dos testes.
const rootPassword = "senha-longa-do-root" //nolint:gosec // G101: senha falsa, só do teste

// bootstrapSystem faz o bootstrap do cmd/admin no banco de pool e devolve o
// client de automação. O cmd/api não importa o bootstrap de outro entrypoint,
// então o teste compõe o mesmo caso de uso sobre a aplicação de cada contexto.
func bootstrapSystem(t *testing.T, pool *postgres.Pool) systemapp.BootstrapOutput {
	t.Helper()
	now := clock.System{}
	hasher, err := argon2.NewHasher(argon2.DefaultParams, 1)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := aesgcm.LoadSealer(testKeyEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := oauthdomain.NewRotationPolicy(oauthapi.DefaultActivationDelay, oauthapi.DefaultRetentionPeriod)
	if err != nil {
		t.Fatal(err)
	}
	apis := accesspg.NewAPIs(pool)
	roles := systemaccess.NewRoles(
		accessapp.NewCreateRole(accesspg.NewRoles(pool), apis, accessidgen.IDs{}, now),
		accessapp.NewAssignRole(accesspg.NewAssignments(pool), subjects.NewChecker(
			identityapp.NewGetUser(userpg.NewUsers(pool)), clientapp.NewGetClient(clientpg.NewClients(pool)),
		), now),
	)
	bootstrap := systemapp.NewBootstrapSystem(systemapp.BootstrapDeps{
		Tenants: systemtenant.NewCreator(tenantapp.NewCreateTenant(tenantpg.NewTenants(pool), tenantidgen.IDs{}, now)),
		Users:   systemidentity.NewRegistrar(identityapp.NewRegisterUser(userpg.NewUsers(pool), hasher, identityidgen.IDs{}, now)),
		Keys:    systemoauth.NewKeys(oauthapp.NewRotateKey(oauthpg.NewSigningKeys(pool), oauthidgen.IDs{}, jose.NewGenerator(), sealer, now, policy)),
		APIs:    systemaccess.NewAPIs(accessapp.NewCreateAPI(apis, accessidgen.IDs{}, now)),
		Roles:   roles,
		Clients: systemclient.NewCreator(clientapp.NewCreateClient(clientpg.NewClients(pool), clientidgen.IDs{}, secret.Generator{},
			secret.Hasher{}, clientaccess.NewChecker(accessapp.NewCheckPermissions(apis)), now)),
		Assignments: roles,
	})
	out, err := bootstrap.Execute(t.Context(), systemapp.BootstrapInput{
		Slug: oauthapp.DefaultAdminTenantSlug, Audience: oauthapp.DefaultAdminAudience, Permission: oauthapp.AdminPermission,
		Email: "root@acme.com", Name: "Root", Password: rootPassword,
	})
	if err != nil {
		t.Fatalf("bootstrap do tenant de sistema: %v", err)
	}
	return out
}

// clientToken pede um token de client_credentials ao issuer do slug, para a
// API do resource.
func (s *apiServer) clientToken(slug, clientID, secret, resource string) string {
	s.t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/t/"+slug+"/token",
		strings.NewReader(url.Values{"grant_type": {"client_credentials"}, "resource": {resource}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, r)
	return decode(s.t, rec, http.StatusOK)["access_token"].(string)
}

func (s *apiServer) adminAs(token, method, path string) *httptest.ResponseRecorder {
	s.t.Helper()
	r := httptest.NewRequest(method, path, http.NoBody)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, r)
	return rec
}

// A administração só abre com o token da API admin do tenant de sistema: sem
// token, ou com o de outro tenant, ela nem chega à rota.
func TestAdminAPIOpensOnlyWithTheSystemTenantToken(t *testing.T) {
	t.Parallel()

	server := newAPIServer(t)
	if rec := server.adminAs(server.adminToken, http.MethodGet, "/admin/tenants"); rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/tenants com o token de automação = %d %s", rec.Code, rec.Body)
	}
	clientID, secret := server.tenantWithClient()
	acme := server.clientToken("acme", clientID, secret, billingAudience)
	for name, token := range map[string]string{"sem token": "", "token de outro tenant": acme, "token malformado": "x"} {
		rec := server.adminAs(token, http.MethodGet, "/admin/tenants")
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid_token") ||
			rec.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
			t.Errorf("%s: GET /admin/tenants = %d %s", name, rec.Code, rec.Body)
		}
	}
}
