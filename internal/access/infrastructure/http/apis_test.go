package http_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
	accesshttp "github.com/diegodesousas841/authenticator/internal/access/infrastructure/http"
)

const (
	billingID   = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	billingJSON = `{"id":"` + billingID + `","tenant_id":"` + tenantID + `","audience":"https://billing.acme.com",` +
		`"name":"Faturamento","permissions":["invoices:read"],` +
		`"created_at":"2026-11-05T12:00:00Z","updated_at":"2026-11-05T12:00:00Z"}`
)

var (
	createdAt = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	billing   = application.APIOutput{
		ID: billingID, TenantID: tenantID, Audience: "https://billing.acme.com", Name: "Faturamento",
		Permissions: []string{"invoices:read"}, CreatedAt: createdAt, UpdatedAt: createdAt,
	}
)

func unexpectedUseCases(t *testing.T) accesshttp.UseCases {
	return accesshttp.UseCases{
		CreateAPI:      unexpected[application.CreateAPIInput, application.APIOutput](t),
		GetAPI:         unexpected[application.GetAPIInput, application.APIOutput](t),
		ListAPIs:       unexpected[application.ListAPIsInput, application.ListAPIsOutput](t),
		AddPermissions: unexpected[application.AddPermissionsInput, application.APIOutput](t),
		CreateRole:     unexpected[application.CreateRoleInput, application.RoleOutput](t),
		GetRole:        unexpected[application.GetRoleInput, application.RoleOutput](t),
		ListRoles:      unexpected[application.ListRolesInput, application.ListRolesOutput](t),
		UpdateRole:     unexpected[application.UpdateRoleInput, application.RoleOutput](t),
		AssignRole:     unexpectedCommand[application.AssignRoleInput](t),
		UnassignRole:   unexpectedCommand[application.UnassignRoleInput](t),
		SubjectRoles:   unexpected[application.ListSubjectRolesInput, application.ListSubjectRolesOutput](t),
	}
}

func TestCreateAPIResponds201(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.CreateAPIInput
	uc.CreateAPI = useCase[application.CreateAPIInput, application.APIOutput](
		func(_ context.Context, in application.CreateAPIInput) (application.APIOutput, error) {
			got = in
			return billing, nil
		})

	rec := serve(uc, http.MethodPost, accessPath+"/apis",
		`{"audience":"https://billing.acme.com","name":"Faturamento","permissions":["invoices:read"]}`)

	assertResponse(t, rec, http.StatusCreated, billingJSON)
	want := application.CreateAPIInput{
		TenantID: tenantID, Audience: "https://billing.acme.com", Name: "Faturamento", Permissions: []string{"invoices:read"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}

func TestGetAPIPassesTenantAndID(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.GetAPIInput
	uc.GetAPI = useCase[application.GetAPIInput, application.APIOutput](
		func(_ context.Context, in application.GetAPIInput) (application.APIOutput, error) {
			got = in
			return billing, nil
		})

	assertResponse(t, serve(uc, http.MethodGet, accessPath+"/apis/"+billingID, ""), http.StatusOK, billingJSON)
	if want := (application.GetAPIInput{TenantID: tenantID, ID: billingID}); got != want {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}

func TestListAPIsRespondsPage(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.ListAPIsInput
	uc.ListAPIs = useCase[application.ListAPIsInput, application.ListAPIsOutput](
		func(_ context.Context, in application.ListAPIsInput) (application.ListAPIsOutput, error) {
			got = in
			return application.ListAPIsOutput{APIs: []application.APIOutput{billing}, Next: billingID}, nil
		})

	rec := serve(uc, http.MethodGet, accessPath+"/apis?after="+billingID+"&limit=1", "")

	assertResponse(t, rec, http.StatusOK, `{"apis":[`+billingJSON+`],"next":"`+billingID+`"}`)
	if want := (application.ListAPIsInput{TenantID: tenantID, After: billingID, Limit: 1}); got != want {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}

func TestListAPIsRejectsMalformedLimit(t *testing.T) {
	t.Parallel()

	rec := serve(unexpectedUseCases(t), http.MethodGet, accessPath+"/apis?limit=x", "")
	assertResponse(t, rec, http.StatusBadRequest, `{"error":"invalid_pagination"}`)
}

func TestAddPermissionsRespondsTheAPI(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.AddPermissionsInput
	uc.AddPermissions = useCase[application.AddPermissionsInput, application.APIOutput](
		func(_ context.Context, in application.AddPermissionsInput) (application.APIOutput, error) {
			got = in
			return billing, nil
		})

	rec := serve(uc, http.MethodPost, accessPath+"/apis/"+billingID+"/permissions", `{"permissions":["invoices:read"]}`)

	assertResponse(t, rec, http.StatusOK, billingJSON)
	want := application.AddPermissionsInput{TenantID: tenantID, ID: billingID, Permissions: []string{"invoices:read"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}

func TestMalformedBodyNeverReachesTheUseCase(t *testing.T) {
	t.Parallel()

	for _, target := range []string{"/apis", "/apis/" + billingID + "/permissions"} {
		rec := serve(unexpectedUseCases(t), http.MethodPost, accessPath+target, "{")
		assertResponse(t, rec, http.StatusBadRequest, `{"error":"invalid_json"}`)
	}
}

func TestErrorsMapToStatusAndCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err    error
		status int
		code   string
	}{
		{domain.ErrInvalidAudience, http.StatusBadRequest, "invalid_audience"},
		{domain.ErrInvalidPermission, http.StatusBadRequest, "invalid_permission"},
		{application.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found"},
		{application.ErrAPINotFound, http.StatusNotFound, "api_not_found"},
		{application.ErrAudienceTaken, http.StatusConflict, "audience_taken"},
		{application.ErrAPIConflict, http.StatusConflict, "api_conflict"},
		{application.ErrRoleNotFound, http.StatusNotFound, "role_not_found"},
		{application.ErrRoleNameTaken, http.StatusConflict, "role_name_taken"},
		{application.ErrRoleConflict, http.StatusConflict, "role_conflict"},
		{application.ErrSubjectNotFound, http.StatusNotFound, "subject_not_found"},
		{application.ErrUnknownPermission, http.StatusBadRequest, "unknown_permission"},
		{domain.ErrPermissionTaken, http.StatusConflict, "permission_taken"},
		{errors.New("conexão recusada"), http.StatusInternalServerError, "internal_error"},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			t.Parallel()

			uc := unexpectedUseCases(t)
			uc.GetAPI = useCase[application.GetAPIInput, application.APIOutput](
				func(context.Context, application.GetAPIInput) (application.APIOutput, error) {
					return application.APIOutput{}, fmt.Errorf("contexto: %w", tt.err)
				})

			rec := serve(uc, http.MethodGet, accessPath+"/apis/"+billingID, "")
			assertResponse(t, rec, tt.status, fmt.Sprintf(`{"error":%q}`, tt.code))
		})
	}
}
