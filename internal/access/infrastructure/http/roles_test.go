package http_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/application"
)

const (
	supportID   = "1c7e4d2a-8b3f-4e6a-9c2d-7f1a0b3e5d01"
	anaID       = "5e2a9b1c-3d4f-4a6b-8c7d-9e0f1a2b3c01"
	roleBody    = `{"name":"Suporte","permissions":[{"api_id":"` + billingID + `","permission":"invoices:read"}]}`
	supportJSON = `{"id":"` + supportID + `","tenant_id":"` + tenantID + `","name":"Suporte",` +
		`"permissions":[{"api_id":"` + billingID + `","permission":"invoices:read"}],` +
		`"created_at":"2026-11-05T12:00:00Z","updated_at":"2026-11-05T12:00:00Z"}`
	subjectPath = accessPath + "/roles/" + supportID + "/subjects/user/" + anaID
)

var (
	support = application.RoleOutput{
		ID: supportID, TenantID: tenantID, Name: "Suporte",
		Permissions: []application.RolePermissionOutput{{APIID: billingID, Permission: "invoices:read"}},
		CreatedAt:   createdAt, UpdatedAt: createdAt,
	}
	readInvoices = []application.RolePermissionInput{{APIID: billingID, Permission: "invoices:read"}}
)

func TestCreateRoleResponds201(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.CreateRoleInput
	uc.CreateRole = useCase[application.CreateRoleInput, application.RoleOutput](
		func(_ context.Context, in application.CreateRoleInput) (application.RoleOutput, error) {
			got = in
			return support, nil
		})

	assertResponse(t, serve(uc, http.MethodPost, accessPath+"/roles", roleBody), http.StatusCreated, supportJSON)
	want := application.CreateRoleInput{TenantID: tenantID, Name: "Suporte", Permissions: readInvoices}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}

func TestGetRolePassesTenantAndID(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.GetRoleInput
	uc.GetRole = useCase[application.GetRoleInput, application.RoleOutput](
		func(_ context.Context, in application.GetRoleInput) (application.RoleOutput, error) {
			got = in
			return support, nil
		})

	assertResponse(t, serve(uc, http.MethodGet, accessPath+"/roles/"+supportID, ""), http.StatusOK, supportJSON)
	if want := (application.GetRoleInput{TenantID: tenantID, ID: supportID}); got != want {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}

func TestListRolesRespondsPage(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	uc.ListRoles = useCase[application.ListRolesInput, application.ListRolesOutput](
		func(context.Context, application.ListRolesInput) (application.ListRolesOutput, error) {
			return application.ListRolesOutput{Roles: []application.RoleOutput{support}}, nil
		})

	assertResponse(t, serve(uc, http.MethodGet, accessPath+"/roles", ""), http.StatusOK, `{"roles":[`+supportJSON+`]}`)
	rec := serve(unexpectedUseCases(t), http.MethodGet, accessPath+"/roles?limit=x", "")
	assertResponse(t, rec, http.StatusBadRequest, `{"error":"invalid_pagination"}`)
}

func TestUpdateRoleRespondsTheRole(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.UpdateRoleInput
	uc.UpdateRole = useCase[application.UpdateRoleInput, application.RoleOutput](
		func(_ context.Context, in application.UpdateRoleInput) (application.RoleOutput, error) {
			got = in
			return support, nil
		})

	assertResponse(t, serve(uc, http.MethodPut, accessPath+"/roles/"+supportID, roleBody), http.StatusOK, supportJSON)
	want := application.UpdateRoleInput{TenantID: tenantID, ID: supportID, Name: "Suporte", Permissions: readInvoices}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}

func TestMalformedRoleBodyNeverReachesTheUseCase(t *testing.T) {
	t.Parallel()

	for _, req := range []struct{ method, target string }{
		{http.MethodPost, "/roles"},
		{http.MethodPut, "/roles/" + supportID},
	} {
		rec := serve(unexpectedUseCases(t), req.method, accessPath+req.target, "{")
		assertResponse(t, rec, http.StatusBadRequest, `{"error":"invalid_json"}`)
	}
}

func TestAssignRoleResponds204(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.AssignRoleInput
	uc.AssignRole = command[application.AssignRoleInput](func(_ context.Context, in application.AssignRoleInput) error {
		got = in
		return nil
	})

	rec := serve(uc, http.MethodPut, subjectPath, "")
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Errorf("resposta = %d %s, quer 204 sem corpo", rec.Code, rec.Body)
	}
	want := application.AssignRoleInput{TenantID: tenantID, RoleID: supportID, SubjectType: "user", SubjectID: anaID}
	if got != want {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}

func TestAssignRoleRespondsError(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	uc.AssignRole = command[application.AssignRoleInput](func(context.Context, application.AssignRoleInput) error {
		return application.ErrSubjectNotFound
	})
	assertResponse(t, serve(uc, http.MethodPut, subjectPath, ""), http.StatusNotFound, `{"error":"subject_not_found"}`)
}

func TestUnassignRoleResponds204(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.UnassignRoleInput
	uc.UnassignRole = command[application.UnassignRoleInput](func(_ context.Context, in application.UnassignRoleInput) error {
		got = in
		return nil
	})

	if rec := serve(uc, http.MethodDelete, subjectPath, ""); rec.Code != http.StatusNoContent {
		t.Errorf("status = %d, quer 204", rec.Code)
	}
	want := application.UnassignRoleInput{TenantID: tenantID, RoleID: supportID, SubjectType: "user", SubjectID: anaID}
	if got != want {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}

func TestUnassignRoleRespondsError(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	uc.UnassignRole = command[application.UnassignRoleInput](func(context.Context, application.UnassignRoleInput) error {
		return errors.New("conexão recusada")
	})
	rec := serve(uc, http.MethodDelete, subjectPath, "")
	assertResponse(t, rec, http.StatusInternalServerError, `{"error":"internal_error"}`)
}

func TestSubjectRolesRespondsTheRoles(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.ListSubjectRolesInput
	uc.SubjectRoles = useCase[application.ListSubjectRolesInput, application.ListSubjectRolesOutput](
		func(_ context.Context, in application.ListSubjectRolesInput) (application.ListSubjectRolesOutput, error) {
			got = in
			return application.ListSubjectRolesOutput{Roles: []application.RoleOutput{support}}, nil
		})

	rec := serve(uc, http.MethodGet, accessPath+"/subjects/user/"+anaID+"/roles", "")

	assertResponse(t, rec, http.StatusOK, `{"roles":[`+supportJSON+`]}`)
	if want := (application.ListSubjectRolesInput{TenantID: tenantID, SubjectType: "user", SubjectID: anaID}); got != want {
		t.Errorf("caso de uso recebeu %+v, quer %+v", got, want)
	}
}
