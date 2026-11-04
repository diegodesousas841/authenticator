package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/domain"
	identityhttp "github.com/diegodesousas841/authenticator/internal/identity/infrastructure/http"
)

const (
	tenantID = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	anaID    = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	// usersPath é Prefix com o tenant preenchido.
	usersPath = "/admin/tenants/" + tenantID + "/users"
)

var (
	createdAt = time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	ana       = application.UserOutput{
		ID: anaID, TenantID: tenantID, Email: "ana@acme.com", Name: "Ana", CreatedAt: createdAt, UpdatedAt: createdAt,
	}
)

const anaJSON = `{"id":"` + anaID + `","tenant_id":"` + tenantID + `","email":"ana@acme.com","name":"Ana",` +
	`"created_at":"2026-11-02T12:00:00Z","updated_at":"2026-11-02T12:00:00Z"}`

func TestRegisterUserResponds201WithoutPassword(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.RegisterUserInput
	uc.Register = useCase[application.RegisterUserInput, application.UserOutput](
		func(_ context.Context, in application.RegisterUserInput) (application.UserOutput, error) {
			got = in
			return ana, nil
		})

	rec := serve(uc, http.MethodPost, usersPath, `{"email":"ana@acme.com","name":"Ana","password":"correct horse battery staple"}`)

	assertResponse(t, rec, http.StatusCreated, anaJSON)
	want := application.RegisterUserInput{TenantID: tenantID, Email: "ana@acme.com", Name: "Ana", Password: "correct horse battery staple"}
	if got != want {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}

func TestGetUserPassesTenantAndID(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.GetUserInput
	uc.Get = useCase[application.GetUserInput, application.UserOutput](
		func(_ context.Context, in application.GetUserInput) (application.UserOutput, error) {
			got = in
			return ana, nil
		})

	rec := serve(uc, http.MethodGet, usersPath+"/"+anaID, "")

	assertResponse(t, rec, http.StatusOK, anaJSON)
	if got != (application.GetUserInput{TenantID: tenantID, ID: anaID}) {
		t.Errorf("caso de uso recebeu %+v", got)
	}
}

func TestListUsersRespondsPage(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.ListUsersInput
	uc.List = useCase[application.ListUsersInput, application.ListUsersOutput](
		func(_ context.Context, in application.ListUsersInput) (application.ListUsersOutput, error) {
			got = in
			if in.After == "" {
				return application.ListUsersOutput{Users: []application.UserOutput{ana}, Next: anaID}, nil
			}
			return application.ListUsersOutput{Users: []application.UserOutput{}}, nil
		})

	rec := serve(uc, http.MethodGet, usersPath+"?limit=1", "")
	assertResponse(t, rec, http.StatusOK, `{"users":[`+anaJSON+`],"next":"`+anaID+`"}`)
	if got != (application.ListUsersInput{TenantID: tenantID, Limit: 1}) {
		t.Errorf("caso de uso recebeu %+v, quer o tenant e Limit 1", got)
	}

	rec = serve(uc, http.MethodGet, usersPath+"?after="+anaID, "")
	assertResponse(t, rec, http.StatusOK, `{"users":[]}`)
	if got != (application.ListUsersInput{TenantID: tenantID, After: anaID}) {
		t.Errorf("caso de uso recebeu %+v, quer o tenant e After", got)
	}
}

func TestListUsersRejectsMalformedLimit(t *testing.T) {
	t.Parallel()

	for _, query := range []string{"limit=abc", "limit=1.5", "limit="} {
		rec := serve(unexpectedUseCases(t), http.MethodGet, usersPath+"?"+query, "")
		if got := decodeError(t, rec, http.StatusBadRequest); got.Error != "invalid_pagination" {
			t.Errorf("query %q = %+v, quer invalid_pagination", query, got)
		}
	}
}

func TestMalformedBodyResponds400(t *testing.T) {
	t.Parallel()

	for _, body := range []string{"{", `{"email":"ana@acme.com","extra":1}`, `{"email":"ana@acme.com"}{}`, `[]`} {
		rec := serve(unexpectedUseCases(t), http.MethodPost, usersPath, body)
		if got := decodeError(t, rec, http.StatusBadRequest); got.Error != "invalid_json" {
			t.Errorf("POST com %q = %+v, quer invalid_json", body, got)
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
		{domain.ErrInvalidEmail, http.StatusBadRequest, "invalid_email"},
		{domain.ErrInvalidName, http.StatusBadRequest, "invalid_name"},
		{domain.ErrInvalidPassword, http.StatusBadRequest, "invalid_password"},
		{application.ErrInvalidPagination, http.StatusBadRequest, "invalid_pagination"},
		{application.ErrEmailTaken, http.StatusConflict, "email_taken"},
		{application.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found"},
		{application.ErrUserNotFound, http.StatusNotFound, "user_not_found"},
		// IDs malformados na URL nunca identificaram um tenant ou um usuário.
		{domain.ErrInvalidTenantID, http.StatusNotFound, "tenant_not_found"},
		{domain.ErrInvalidUserID, http.StatusNotFound, "user_not_found"},
		{errors.New("conexão recusada"), http.StatusInternalServerError, "internal_error"},
	}
	for _, tt := range tests {
		t.Run(tt.code+" "+tt.err.Error(), func(t *testing.T) {
			t.Parallel()

			uc := unexpectedUseCases(t)
			uc.Get = useCase[application.GetUserInput, application.UserOutput](
				func(context.Context, application.GetUserInput) (application.UserOutput, error) {
					return application.UserOutput{}, fmt.Errorf("contexto: %w", tt.err)
				})

			body := decodeError(t, serve(uc, http.MethodGet, usersPath+"/"+anaID, ""), tt.status)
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

func unexpectedUseCases(t *testing.T) identityhttp.UseCases {
	return identityhttp.UseCases{
		Register: unexpected[application.RegisterUserInput, application.UserOutput](t),
		Get:      unexpected[application.GetUserInput, application.UserOutput](t),
		List:     unexpected[application.ListUsersInput, application.ListUsersOutput](t),
	}
}

// serve monta as rotas em Prefix, como o cmd/api faz: é o ponto de montagem
// que traz o {tenantID}.
func serve(uc identityhttp.UseCases, method, target, body string) *httptest.ResponseRecorder {
	router := chi.NewRouter()
	router.Mount(identityhttp.Prefix, identityhttp.Routes(identityhttp.NewHandlers(slog.New(slog.DiscardHandler), uc)))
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
