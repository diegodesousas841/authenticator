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

	"github.com/diegodesousas841/authenticator/internal/tenant/application"
	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
	tenanthttp "github.com/diegodesousas841/authenticator/internal/tenant/infrastructure/http"
)

const acmeID = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"

var (
	createdAt = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	acme      = application.TenantOutput{
		ID: acmeID, Slug: "acme", Name: "Acme", Status: "active", CreatedAt: createdAt, UpdatedAt: createdAt,
	}
)

const acmeJSON = `{"id":"` + acmeID + `","slug":"acme","name":"Acme","status":"active",` +
	`"created_at":"2026-10-30T12:00:00Z","updated_at":"2026-10-30T12:00:00Z"}`

func TestCreateTenantResponds201(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.CreateTenantInput
	uc.Create = useCase[application.CreateTenantInput, application.TenantOutput](
		func(_ context.Context, in application.CreateTenantInput) (application.TenantOutput, error) {
			got = in
			return acme, nil
		})

	rec := serve(uc, http.MethodPost, "/", `{"slug":"acme","name":"Acme"}`)

	assertResponse(t, rec, http.StatusCreated, acmeJSON)
	if got != (application.CreateTenantInput{Slug: "acme", Name: "Acme"}) {
		t.Errorf("caso de uso recebeu %+v", got)
	}
}

func TestTenantRoutesPassIDToUseCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		method, target, body string
		set                  func(*tenanthttp.UseCases, *string)
	}{
		{http.MethodGet, "/" + acmeID, "", func(uc *tenanthttp.UseCases, id *string) {
			uc.Get = returning(id, func(in application.GetTenantInput) string { return in.ID })
		}},
		{http.MethodPatch, "/" + acmeID, `{"name":"Acme"}`, func(uc *tenanthttp.UseCases, id *string) {
			uc.Rename = returning(id, func(in application.RenameTenantInput) string { return in.ID + " " + in.Name })
		}},
		{http.MethodPost, "/" + acmeID + "/disable", "", func(uc *tenanthttp.UseCases, id *string) {
			uc.Disable = returning(id, func(in application.ChangeTenantStatusInput) string { return in.ID })
		}},
		{http.MethodPost, "/" + acmeID + "/enable", "", func(uc *tenanthttp.UseCases, id *string) {
			uc.Enable = returning(id, func(in application.ChangeTenantStatusInput) string { return in.ID })
		}},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.target, func(t *testing.T) {
			t.Parallel()

			uc := unexpectedUseCases(t)
			var got string
			tt.set(&uc, &got)

			rec := serve(uc, tt.method, tt.target, tt.body)

			assertResponse(t, rec, http.StatusOK, acmeJSON)
			if !strings.HasPrefix(got, acmeID) || (tt.method == http.MethodPatch && got != acmeID+" Acme") {
				t.Errorf("caso de uso recebeu %q", got)
			}
		})
	}
}

func TestListTenantsRespondsPage(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.ListTenantsInput
	uc.List = useCase[application.ListTenantsInput, application.ListTenantsOutput](
		func(_ context.Context, in application.ListTenantsInput) (application.ListTenantsOutput, error) {
			got = in
			if in.After == "" {
				return application.ListTenantsOutput{Tenants: []application.TenantOutput{acme}, Next: "acme"}, nil
			}
			return application.ListTenantsOutput{Tenants: []application.TenantOutput{}}, nil
		})

	rec := serve(uc, http.MethodGet, "/?limit=1", "")
	assertResponse(t, rec, http.StatusOK, `{"tenants":[`+acmeJSON+`],"next":"acme"}`)
	if got != (application.ListTenantsInput{Limit: 1}) {
		t.Errorf("caso de uso recebeu %+v, quer Limit 1", got)
	}

	rec = serve(uc, http.MethodGet, "/?after=acme", "")
	assertResponse(t, rec, http.StatusOK, `{"tenants":[]}`)
	if got != (application.ListTenantsInput{After: "acme"}) {
		t.Errorf("caso de uso recebeu %+v, quer After acme", got)
	}
}

func TestListTenantsRejectsMalformedLimit(t *testing.T) {
	t.Parallel()

	for _, query := range []string{"limit=abc", "limit=1.5", "limit="} {
		rec := serve(unexpectedUseCases(t), http.MethodGet, "/?"+query, "")
		if got := decodeError(t, rec, http.StatusBadRequest); got.Error != "invalid_pagination" {
			t.Errorf("query %q = %+v, quer invalid_pagination", query, got)
		}
	}
}

func TestMalformedBodyResponds400(t *testing.T) {
	t.Parallel()

	for _, body := range []string{"{", `{"slug":"acme","extra":1}`, `{"slug":"acme"}{}`, `[]`} {
		for _, req := range []struct{ method, target string }{{http.MethodPost, "/"}, {http.MethodPatch, "/" + acmeID}} {
			rec := serve(unexpectedUseCases(t), req.method, req.target, body)
			if got := decodeError(t, rec, http.StatusBadRequest); got.Error != "invalid_json" {
				t.Errorf("%s %s com %q = %+v, quer invalid_json", req.method, req.target, body, got)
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
		{domain.ErrInvalidSlug, http.StatusBadRequest, "invalid_slug"},
		{domain.ErrInvalidName, http.StatusBadRequest, "invalid_name"},
		{application.ErrInvalidPagination, http.StatusBadRequest, "invalid_pagination"},
		{application.ErrSlugTaken, http.StatusConflict, "slug_taken"},
		{application.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found"},
		{application.ErrTenantConflict, http.StatusConflict, "tenant_conflict"},
		// Um ID malformado nunca identificou um tenant.
		{domain.ErrInvalidID, http.StatusNotFound, "tenant_not_found"},
		{errors.New("conexão recusada"), http.StatusInternalServerError, "internal_error"},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			t.Parallel()

			uc := unexpectedUseCases(t)
			uc.Get = useCase[application.GetTenantInput, application.TenantOutput](
				func(context.Context, application.GetTenantInput) (application.TenantOutput, error) {
					return application.TenantOutput{}, fmt.Errorf("contexto: %w", tt.err)
				})

			body := decodeError(t, serve(uc, http.MethodGet, "/"+acmeID, ""), tt.status)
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

func unexpectedUseCases(t *testing.T) tenanthttp.UseCases {
	return tenanthttp.UseCases{
		Create:  unexpected[application.CreateTenantInput, application.TenantOutput](t),
		Get:     unexpected[application.GetTenantInput, application.TenantOutput](t),
		List:    unexpected[application.ListTenantsInput, application.ListTenantsOutput](t),
		Rename:  unexpected[application.RenameTenantInput, application.TenantOutput](t),
		Disable: unexpected[application.ChangeTenantStatusInput, application.TenantOutput](t),
		Enable:  unexpected[application.ChangeTenantStatusInput, application.TenantOutput](t),
	}
}

// returning devolve acme e guarda em got o que key extrai da entrada.
func returning[I any](got *string, key func(I) string) useCase[I, application.TenantOutput] {
	return func(_ context.Context, in I) (application.TenantOutput, error) {
		*got = key(in)
		return acme, nil
	}
}

func serve(uc tenanthttp.UseCases, method, target, body string) *httptest.ResponseRecorder {
	handlers := tenanthttp.NewHandlers(slog.New(slog.DiscardHandler), uc)
	rec := httptest.NewRecorder()
	tenanthttp.Routes(handlers).ServeHTTP(rec, httptest.NewRequest(method, target, strings.NewReader(body)))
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
