package http_test

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/application"
)

const (
	billingAPI = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8aa1"
	scopeJSON  = `[{"api_id":"` + billingAPI + `","permission":"invoices:read"}]`
	scopesBody = `"allowed_scopes":` + scopeJSON + `,"default_scopes":` + scopeJSON
)

func scopedPortal() application.ClientOutput {
	scoped := portal
	scoped.AllowedScopes = []application.ScopeOutput{{APIID: billingAPI, Permission: "invoices:read"}}
	scoped.DefaultScopes = scoped.AllowedScopes
	return scoped
}

func scopedPortalJSON() string {
	return strings.Replace(portalJSON, `"allowed_scopes":[],"default_scopes":[]`, scopesBody, 1)
}

func TestCreateClientPassesScopes(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.CreateClientInput
	uc.Create = useCase[application.CreateClientInput, application.CreateClientOutput](
		func(_ context.Context, in application.CreateClientInput) (application.CreateClientOutput, error) {
			got = in
			return application.CreateClientOutput{Client: scopedPortal()}, nil
		})

	rec := serve(uc, http.MethodPost, clientsPath, `{"name":"Portal","type":"public","grant_types":["authorization_code"],`+scopesBody+`}`)

	assertResponse(t, rec, http.StatusCreated, scopedPortalJSON())
	want := []application.ScopeInput{{APIID: billingAPI, Permission: "invoices:read"}}
	if !reflect.DeepEqual(got.AllowedScopes, want) || !reflect.DeepEqual(got.DefaultScopes, want) {
		t.Errorf("caso de uso recebeu %+v, quer os scopes %+v", got, want)
	}
}

func TestUpdateClientPassesScopes(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.UpdateClientInput
	uc.Update = useCase[application.UpdateClientInput, application.ClientOutput](
		func(_ context.Context, in application.UpdateClientInput) (application.ClientOutput, error) {
			got = in
			return scopedPortal(), nil
		})

	rec := serve(uc, http.MethodPut, clientsPath+"/"+portalID, `{"name":"Portal","redirect_uris":[],`+scopesBody+`}`)

	assertResponse(t, rec, http.StatusOK, scopedPortalJSON())
	want := []application.ScopeInput{{APIID: billingAPI, Permission: "invoices:read"}}
	if !reflect.DeepEqual(got.AllowedScopes, want) || !reflect.DeepEqual(got.DefaultScopes, want) {
		t.Errorf("caso de uso recebeu %+v, quer os scopes %+v", got, want)
	}
}
