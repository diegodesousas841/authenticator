package http_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	oauthhttp "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/http"
)

const (
	issuer     = "https://auth.acme.com/t/acme"
	jwksPath   = "/t/acme/jwks.json"
	configPath = "/t/acme/.well-known/openid-configuration"
)

func TestJWKSRespondsThePublishedKeys(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.PublishedKeysInput
	uc.PublishedKeys = useCase[application.PublishedKeysInput, application.PublishedKeysOutput](
		func(_ context.Context, in application.PublishedKeysInput) (application.PublishedKeysOutput, error) {
			got = in
			return application.PublishedKeysOutput{Keys: [][]byte{[]byte(`{"kid":"um"}`), []byte(`{"kid": "dois"}`)}}, nil
		})

	rec := serveIssuer(uc, jwksPath)

	assertResponse(t, rec, http.StatusOK, `{"keys":[{"kid":"um"},{"kid":"dois"}]}`)
	if got.Slug != "acme" {
		t.Errorf("Slug = %q, quer acme", got.Slug)
	}
	if want := fmt.Sprintf("public, max-age=%d", int(oauthhttp.JWKSMaxAge.Seconds())); rec.Header().Get("Cache-Control") != want {
		t.Errorf("Cache-Control = %q, quer %q", rec.Header().Get("Cache-Control"), want)
	}
}

func TestJWKSOfATenantWithoutKeysIsAnEmptySet(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	uc.PublishedKeys = useCase[application.PublishedKeysInput, application.PublishedKeysOutput](
		func(context.Context, application.PublishedKeysInput) (application.PublishedKeysOutput, error) {
			return application.PublishedKeysOutput{}, nil
		})

	assertResponse(t, serveIssuer(uc, jwksPath), http.StatusOK, `{"keys":[]}`)
}

func TestDiscoveryAnnouncesTheIssuerAndItsEndpoints(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.ResolveIssuerInput
	uc.ResolveIssuer = useCase[application.ResolveIssuerInput, application.ResolveIssuerOutput](
		func(_ context.Context, in application.ResolveIssuerInput) (application.ResolveIssuerOutput, error) {
			got = in
			return application.ResolveIssuerOutput{Issuer: issuer}, nil
		})

	rec := serveIssuer(uc, configPath)

	assertResponse(t, rec, http.StatusOK, `{"issuer":"`+issuer+`","authorization_endpoint":"`+issuer+`/authorize",`+
		`"jwks_uri":"`+issuer+`/jwks.json","userinfo_endpoint":"`+issuer+`/userinfo","token_endpoint":"`+issuer+`/token","response_types_supported":["code"],`+
		`"grant_types_supported":["authorization_code","client_credentials","refresh_token"],`+
		`"token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","none"],`+
		`"revocation_endpoint":"`+issuer+`/revoke",`+
		`"revocation_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","none"],`+
		`"introspection_endpoint":"`+issuer+`/introspect",`+
		`"introspection_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post"],`+
		`"scopes_supported":["openid","profile","email"],"subject_types_supported":["public"],`+
		`"id_token_signing_alg_values_supported":["RS256"],`+
		`"claims_supported":["iss","sub","aud","exp","iat","auth_time","nonce","name","updated_at","email","email_verified"],`+
		`"code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true}`)
	if got.Slug != "acme" {
		t.Errorf("Slug = %q, quer acme", got.Slug)
	}
	if rec.Header().Get("Cache-Control") == "" {
		t.Error("o discovery não diz por quanto tempo pode ficar em cache")
	}
}

func TestIssuerRoutesMapErrorsToStatuses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err    error
		status int
		code   string
	}{
		{application.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found"},
		{errors.New("banco fora do ar"), http.StatusInternalServerError, "internal_error"},
	}
	for _, tt := range tests {
		uc := unexpectedUseCases(t)
		uc.PublishedKeys = useCase[application.PublishedKeysInput, application.PublishedKeysOutput](
			func(context.Context, application.PublishedKeysInput) (application.PublishedKeysOutput, error) {
				return application.PublishedKeysOutput{}, fmt.Errorf("contexto: %w", tt.err)
			})
		uc.ResolveIssuer = useCase[application.ResolveIssuerInput, application.ResolveIssuerOutput](
			func(context.Context, application.ResolveIssuerInput) (application.ResolveIssuerOutput, error) {
				return application.ResolveIssuerOutput{}, fmt.Errorf("contexto: %w", tt.err)
			})

		for _, path := range []string{jwksPath, configPath} {
			rec := serveIssuer(uc, path)
			assertResponse(t, rec, tt.status, `{"error":"`+tt.code+`"}`)
			if rec.Header().Get("Cache-Control") != "" {
				t.Errorf("%s: um erro saiu com Cache-Control %q", path, rec.Header().Get("Cache-Control"))
			}
		}
	}
}
