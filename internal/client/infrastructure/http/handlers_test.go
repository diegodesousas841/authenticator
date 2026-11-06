package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
	clienthttp "github.com/diegodesousas841/authenticator/internal/client/infrastructure/http"
)

const (
	tenantID = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	portalID = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8c01"
	// clientsPath é Prefix com o tenant preenchido.
	clientsPath = "/admin/tenants/" + tenantID + "/clients"
	// issued é o segredo que o caso de uso devolve na criação.
	issued = "segredo-gerado-1"
	// rotated é o segredo que o caso de uso devolve na rotação.
	rotated = "segredo-gerado-2"
)

var (
	createdAt = time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	portal    = application.ClientOutput{
		ID: portalID, TenantID: tenantID, Name: "Portal", Type: "confidential",
		GrantTypes:   []string{"authorization_code", "refresh_token"},
		RedirectURIs: []string{"https://portal.acme.com/callback"},
		CreatedAt:    createdAt, UpdatedAt: createdAt,
	}
)

// portalFields são os campos JSON do portal, sem as chaves de fora.
const portalFields = `"id":"` + portalID + `","tenant_id":"` + tenantID + `","name":"Portal","type":"confidential",` +
	`"grant_types":["authorization_code","refresh_token"],"redirect_uris":["https://portal.acme.com/callback"],` +
	`"created_at":"2026-11-02T12:00:00Z","updated_at":"2026-11-02T12:00:00Z"`

const portalJSON = `{` + portalFields + `}`

// O segredo sai uma única vez, na resposta da criação.
func TestCreateClientResponds201WithSecret(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.CreateClientInput
	uc.Create = useCase[application.CreateClientInput, application.CreateClientOutput](
		func(_ context.Context, in application.CreateClientInput) (application.CreateClientOutput, error) {
			got = in
			return application.CreateClientOutput{Client: portal, Secret: issued}, nil
		})

	rec := serve(uc, http.MethodPost, clientsPath, `{"name":"Portal","type":"confidential",`+
		`"grant_types":["authorization_code","refresh_token"],"redirect_uris":["https://portal.acme.com/callback"]}`)

	assertResponse(t, rec, http.StatusCreated, `{`+portalFields+`,"client_secret":"`+issued+`"}`)
	want := application.CreateClientInput{
		TenantID: tenantID, Name: "Portal", Type: "confidential",
		GrantTypes: portal.GrantTypes, RedirectURIs: portal.RedirectURIs,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}

// Um client do tipo public não tem segredo, e a resposta não traz o campo.
func TestCreatePublicClientRespondsWithoutSecret(t *testing.T) {
	t.Parallel()

	spa := portal
	spa.Type = "public"
	uc := unexpectedUseCases(t)
	uc.Create = useCase[application.CreateClientInput, application.CreateClientOutput](
		func(context.Context, application.CreateClientInput) (application.CreateClientOutput, error) {
			return application.CreateClientOutput{Client: spa}, nil
		})

	rec := serve(uc, http.MethodPost, clientsPath, `{"name":"Portal","type":"public","grant_types":["authorization_code"]}`)

	assertResponse(t, rec, http.StatusCreated, strings.Replace(portalJSON, `"confidential"`, `"public"`, 1))
}

func TestGetClientPassesTenantAndID(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.GetClientInput
	uc.Get = useCase[application.GetClientInput, application.ClientOutput](
		func(_ context.Context, in application.GetClientInput) (application.ClientOutput, error) {
			got = in
			return portal, nil
		})

	rec := serve(uc, http.MethodGet, clientsPath+"/"+portalID, "")

	assertResponse(t, rec, http.StatusOK, portalJSON)
	if got != (application.GetClientInput{TenantID: tenantID, ID: portalID}) {
		t.Errorf("caso de uso recebeu %+v", got)
	}
}

func TestListClientsRespondsPage(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.ListClientsInput
	uc.List = useCase[application.ListClientsInput, application.ListClientsOutput](
		func(_ context.Context, in application.ListClientsInput) (application.ListClientsOutput, error) {
			got = in
			if in.After == "" {
				return application.ListClientsOutput{Clients: []application.ClientOutput{portal}, Next: portalID}, nil
			}
			return application.ListClientsOutput{Clients: []application.ClientOutput{}}, nil
		})

	rec := serve(uc, http.MethodGet, clientsPath+"?limit=1", "")
	assertResponse(t, rec, http.StatusOK, `{"clients":[`+portalJSON+`],"next":"`+portalID+`"}`)
	if got != (application.ListClientsInput{TenantID: tenantID, Limit: 1}) {
		t.Errorf("caso de uso recebeu %+v, quer o tenant e Limit 1", got)
	}

	rec = serve(uc, http.MethodGet, clientsPath+"?after="+portalID, "")
	assertResponse(t, rec, http.StatusOK, `{"clients":[]}`)
	if got != (application.ListClientsInput{TenantID: tenantID, After: portalID}) {
		t.Errorf("caso de uso recebeu %+v, quer o tenant e After", got)
	}
}

func TestListClientsRejectsMalformedLimit(t *testing.T) {
	t.Parallel()

	for _, query := range []string{"limit=abc", "limit=1.5", "limit="} {
		rec := serve(unexpectedUseCases(t), http.MethodGet, clientsPath+"?"+query, "")
		if got := decodeError(t, rec, http.StatusBadRequest); got.Error != "invalid_pagination" {
			t.Errorf("query %q = %+v, quer invalid_pagination", query, got)
		}
	}
}

// PUT troca o estado editável inteiro: nome e redirect URIs.
func TestUpdateClientPassesNameAndURIs(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.UpdateClientInput
	uc.Update = useCase[application.UpdateClientInput, application.ClientOutput](
		func(_ context.Context, in application.UpdateClientInput) (application.ClientOutput, error) {
			got = in
			return portal, nil
		})

	rec := serve(uc, http.MethodPut, clientsPath+"/"+portalID,
		`{"name":"Portal","redirect_uris":["https://portal.acme.com/callback"]}`)

	assertResponse(t, rec, http.StatusOK, portalJSON)
	want := application.UpdateClientInput{TenantID: tenantID, ID: portalID, Name: "Portal", RedirectURIs: portal.RedirectURIs}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}

// O segredo novo sai uma única vez, com o prazo do anterior.
func TestRotateClientSecretRespondsNewSecret(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.RotateClientSecretInput
	uc.Rotate = useCase[application.RotateClientSecretInput, application.RotateClientSecretOutput](
		func(_ context.Context, in application.RotateClientSecretInput) (application.RotateClientSecretOutput, error) {
			got = in
			return application.RotateClientSecretOutput{
				Client: portal, Secret: rotated, PreviousSecretExpiresAt: createdAt.Add(time.Hour),
			}, nil
		})

	rec := serve(uc, http.MethodPost, clientsPath+"/"+portalID+"/secret", `{"grace_seconds":3600}`)

	assertResponse(t, rec, http.StatusOK, `{`+portalFields+`,"client_secret":"`+rotated+`",`+
		`"previous_secret_expires_at":"2026-11-02T13:00:00Z"}`)
	if got.TenantID != tenantID || got.ID != portalID || got.Grace == nil || *got.Grace != time.Hour {
		t.Errorf("caso de uso recebeu %+v, quer o tenant, o ID e Grace de 1h", got)
	}
}

// Sem corpo, a rotação usa o período de graça padrão. Sem segredo anterior
// valendo, a resposta não traz o prazo.
func TestRotateClientSecretWithoutBodyUsesDefaultGrace(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.RotateClientSecretInput
	uc.Rotate = useCase[application.RotateClientSecretInput, application.RotateClientSecretOutput](
		func(_ context.Context, in application.RotateClientSecretInput) (application.RotateClientSecretOutput, error) {
			got = in
			return application.RotateClientSecretOutput{Client: portal, Secret: rotated}, nil
		})

	rec := serve(uc, http.MethodPost, clientsPath+"/"+portalID+"/secret", "")

	assertResponse(t, rec, http.StatusOK, `{`+portalFields+`,"client_secret":"`+rotated+`"}`)
	if got.Grace != nil {
		t.Errorf("Grace = %s, quer nil para o padrão", *got.Grace)
	}
}

// grace_seconds fora de 0 a 7 dias nem chega ao caso de uso. 18446744074
// segundos, convertidos em Duration sem conferir, dariam a volta no int64 e
// virariam 0,29 s, um período válido.
func TestRotateClientSecretRejectsGraceOutOfRange(t *testing.T) {
	t.Parallel()

	for _, seconds := range []string{"-1", "604801", "18446744074"} {
		rec := serve(unexpectedUseCases(t), http.MethodPost, clientsPath+"/"+portalID+"/secret", `{"grace_seconds":`+seconds+`}`)
		if got := decodeError(t, rec, http.StatusBadRequest); got.Error != "invalid_secret_grace" {
			t.Errorf("grace_seconds %s = %+v, quer invalid_secret_grace", seconds, got)
		}
	}
}

func TestMalformedBodyResponds400(t *testing.T) {
	t.Parallel()

	for _, body := range []string{"{", `{"name":"Portal","extra":1}`, `{"name":"Portal"}{}`, `[]`, `{"grant_types":"authorization_code"}`} {
		for _, req := range []struct{ method, path string }{
			{http.MethodPost, clientsPath},
			{http.MethodPut, clientsPath + "/" + portalID},
			{http.MethodPost, clientsPath + "/" + portalID + "/secret"},
		} {
			rec := serve(unexpectedUseCases(t), req.method, req.path, body)
			if got := decodeError(t, rec, http.StatusBadRequest); got.Error != "invalid_json" {
				t.Errorf("%s %s com %q = %+v, quer invalid_json", req.method, req.path, body, got)
			}
		}
	}
}

func TestErrorsMapToStatusAndCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err    error
		status int
		code   string
	}{
		{domain.ErrInvalidName, http.StatusBadRequest, "invalid_name"},
		{domain.ErrInvalidClientType, http.StatusBadRequest, "invalid_client_type"},
		{domain.ErrInvalidGrantTypes, http.StatusBadRequest, "invalid_grant_types"},
		{domain.ErrInvalidRedirectURI, http.StatusBadRequest, "invalid_redirect_uri"},
		{domain.ErrInvalidSettings, http.StatusBadRequest, "invalid_client_settings"},
		{application.ErrInvalidPagination, http.StatusBadRequest, "invalid_pagination"},
		{domain.ErrInvalidSecretGrace, http.StatusBadRequest, "invalid_secret_grace"},
		{application.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found"},
		{application.ErrClientNotFound, http.StatusNotFound, "client_not_found"},
		{application.ErrClientConflict, http.StatusConflict, "client_conflict"},
		{domain.ErrPublicClientSecret, http.StatusConflict, "public_client"},
		// IDs malformados na URL nunca identificaram um tenant ou um client.
		{domain.ErrInvalidTenantID, http.StatusNotFound, "tenant_not_found"},
		{domain.ErrInvalidClientID, http.StatusNotFound, "client_not_found"},
		{errors.New("conexão recusada"), http.StatusInternalServerError, "internal_error"},
	}
	for _, tt := range tests {
		t.Run(tt.code+" "+tt.err.Error(), func(t *testing.T) {
			t.Parallel()

			uc := unexpectedUseCases(t)
			uc.Get = useCase[application.GetClientInput, application.ClientOutput](
				func(context.Context, application.GetClientInput) (application.ClientOutput, error) {
					return application.ClientOutput{}, fmt.Errorf("contexto: %w", tt.err)
				})

			body := decodeError(t, serve(uc, http.MethodGet, clientsPath+"/"+portalID, ""), tt.status)
			if body.Error != tt.code || body.Message == "" {
				t.Errorf("corpo = %+v, quer o código %s e uma mensagem", body, tt.code)
			}
			if tt.status == http.StatusInternalServerError && strings.Contains(body.Message, "conexão") {
				t.Errorf("mensagem = %q, não deveria expor o erro interno", body.Message)
			}
		})
	}
}

// useCase é um caso de uso feito de uma função.
type useCase[I, O any] func(context.Context, I) (O, error)

func (f useCase[I, O]) Execute(ctx context.Context, in I) (O, error) { return f(ctx, in) }

// unexpected falha o teste se o caso de uso for chamado.
func unexpected[I, O any](t *testing.T) useCase[I, O] {
	return func(_ context.Context, in I) (O, error) {
		t.Errorf("caso de uso chamado sem ser esperado, com %+v", in)
		var zero O
		return zero, nil
	}
}

func unexpectedUseCases(t *testing.T) clienthttp.UseCases {
	return clienthttp.UseCases{
		Create: unexpected[application.CreateClientInput, application.CreateClientOutput](t),
		Get:    unexpected[application.GetClientInput, application.ClientOutput](t),
		List:   unexpected[application.ListClientsInput, application.ListClientsOutput](t),
		Update: unexpected[application.UpdateClientInput, application.ClientOutput](t),
		Rotate: unexpected[application.RotateClientSecretInput, application.RotateClientSecretOutput](t),
	}
}

// serve monta as rotas em Prefix, como o cmd/api faz: é o ponto de montagem
// que traz o {tenantID}.
func serve(uc clienthttp.UseCases, method, target, body string) *httptest.ResponseRecorder {
	router := chi.NewRouter()
	router.Mount(clienthttp.Prefix, clienthttp.Routes(clienthttp.NewHandlers(slog.New(slog.DiscardHandler), uc)))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(method, target, strings.NewReader(body)))
	return rec
}

func assertResponse(t *testing.T, rec *httptest.ResponseRecorder, status int, body string) {
	t.Helper()

	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, quer application/json", got)
	}
	if rec.Code != status || strings.TrimSpace(rec.Body.String()) != body {
		t.Errorf("resposta = %d %s\nquer %d %s", rec.Code, rec.Body, status, body)
	}
}

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func decodeError(t *testing.T, rec *httptest.ResponseRecorder, status int) errorBody {
	t.Helper()

	if rec.Code != status {
		t.Errorf("status = %d, quer %d (corpo %s)", rec.Code, status, rec.Body)
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("corpo de erro não é JSON: %v: %s", err, rec.Body)
	}
	return body
}
