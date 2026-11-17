package application

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// Parâmetros que o authenticator acrescenta às URLs do frontend e do client.
const (
	loginChallengeParam = "login_challenge"
	tenantParam         = "tenant"
	stateParam          = "state"
	errorParam          = "error"
	// issuerParam identifica quem respondeu, contra o mix-up de servidores
	// (RFC 9207).
	issuerParam = "iss"
)

// AuthorizeInput é o GET /authorize de um navegador.
type AuthorizeInput struct {
	Slug                string
	ResponseType        string
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Resources           []string
}

// AuthorizeOutput é para onde o navegador vai e os cookies a gravar antes.
type AuthorizeOutput struct {
	// RedirectTo é o frontend, ou o redirect_uri do client com o erro.
	RedirectTo string
	// Binding é o cookie do pedido, vazio quando não muda.
	Binding string
}

// AuthorizeDeps são as portas do Authorize.
type AuthorizeDeps struct {
	Tenants    TenantResolver
	Clients    ClientDirectory
	Requests   RequestSaver
	Tokens     OpaqueTokenGenerator
	IDs        RequestIDGenerator
	Clock      Clock
	IssuerBase domain.IssuerBase
	Frontend   FrontendURLs
}

// Authorize começa o authorization_code (veja ADR 0010).
type Authorize struct {
	flow authorization
}

// NewAuthorize monta o caso de uso.
func NewAuthorize(deps AuthorizeDeps) *Authorize {
	return &Authorize{flow: authorization{deps: deps}}
}

// Execute valida o pedido, grava-o e manda o navegador ao login do frontend. Um client desconhecido ou um redirect_uri que não confere
// devolvem ErrInvalidClient ou domain.ErrInvalidRedirectURI e nunca
// redirecionam. Os demais erros de negócio voltam ao client no RedirectTo.
// Devolve também ErrTenantNotFound, embrulhado.
func (uc *Authorize) Execute(ctx context.Context, in AuthorizeInput) (AuthorizeOutput, error) {
	tenant, err := uc.flow.deps.Tenants.Resolve(ctx, in.Slug)
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("autorizando no tenant %q: %w", in.Slug, err)
	}
	client, err := uc.flow.deps.Clients.Find(ctx, tenant.ID, in.ClientID)
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("autorizando no tenant %s: %w", tenant.ID, err)
	}
	redirect, err := domain.MatchRedirectURI(client.RedirectURIs, in.RedirectURI)
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("autorizando o client %s: %w", client.ID, err)
	}
	back := uc.flow.back(tenant, redirect, domain.State{})
	state, err := domain.ParseState(in.State)
	if err != nil {
		return back.fail(err)
	}
	back.state = state
	params, err := parseAuthorizationParams(in, client, redirect, state)
	if err != nil {
		return back.fail(err)
	}

	binding, err := uc.flow.deps.Tokens.NewOpaqueToken()
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("gerando o cookie do pedido: %w", err)
	}
	id, err := uc.flow.deps.IDs.NewRequestID()
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("gerando ID de pedido: %w", err)
	}
	now := uc.flow.deps.Clock.Now()
	req := domain.NewAuthorizationRequest(id, tenant.ID, params, binding.Hash(), now)
	out, err := uc.flow.advance(ctx, tenant, &req)
	if err != nil {
		return AuthorizeOutput{}, err
	}
	out.Binding = binding.Reveal()
	return out, nil
}

func parseAuthorizationParams(in AuthorizeInput, client ClientInfo, redirect domain.RedirectURI, state domain.State) (domain.AuthorizationParams, error) {
	if err := domain.RequireGrant(client.GrantTypes, domain.GrantAuthorizationCode); err != nil {
		return domain.AuthorizationParams{}, err
	}
	if err := domain.ParseResponseType(in.ResponseType); err != nil {
		return domain.AuthorizationParams{}, err
	}
	challenge, err := domain.ParseCodeChallenge(in.CodeChallenge, in.CodeChallengeMethod)
	if err != nil {
		return domain.AuthorizationParams{}, err
	}
	resource, err := domain.ParseResource(in.Resources)
	if err != nil {
		return domain.AuthorizationParams{}, err
	}
	scope, err := domain.ParseScope(in.Scope)
	if err != nil {
		return domain.AuthorizationParams{}, err
	}
	return domain.AuthorizationParams{
		ClientID: client.ID, RedirectURI: redirect, Scope: scope, Resource: resource, State: state, CodeChallenge: challenge,
	}, nil
}

// authorization são os passos do fluxo que o Authorize e a volta do
// navegador compartilham.
type authorization struct {
	deps AuthorizeDeps
}

// advance leva o pedido ao próximo passo: o login no frontend.
func (f authorization) advance(ctx context.Context, tenant Tenant, req *domain.AuthorizationRequest) (AuthorizeOutput, error) {
	challenge, err := f.deps.Tokens.NewOpaqueToken()
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("gerando o desafio do login: %w", err)
	}
	req.AwaitLogin(challenge.Hash())
	if err := f.deps.Requests.Create(ctx, *req); err != nil {
		return AuthorizeOutput{}, fmt.Errorf("gravando o pedido %s: %w", req.ID, err)
	}
	return AuthorizeOutput{RedirectTo: frontendURL(f.deps.Frontend.Login, loginChallengeParam, challenge, tenant.Slug)}, nil
}

func (f authorization) back(tenant Tenant, redirect domain.RedirectURI, state domain.State) clientRedirect {
	return clientRedirect{redirect: redirect, state: state, issuer: f.deps.IssuerBase.ForTenant(tenant.Slug)}
}

// clientRedirect monta a volta ao redirect_uri do client (RFC 6749, seção
// 4.1.2).
type clientRedirect struct {
	redirect domain.RedirectURI
	state    domain.State
	issuer   domain.Issuer
}

// fail devolve cause ao client, se for um erro de negócio. Os demais são do
// servidor e não saem dele.
func (c clientRedirect) fail(cause error) (AuthorizeOutput, error) {
	var business interface{ Code() string }
	if !errors.As(cause, &business) {
		return AuthorizeOutput{}, cause
	}
	return AuthorizeOutput{RedirectTo: c.url(url.Values{errorParam: {business.Code()}})}, nil
}

func (c clientRedirect) url(values url.Values) string {
	if state := c.state.String(); state != "" {
		values.Set(stateParam, state)
	}
	values.Set(issuerParam, c.issuer.String())
	// O redirect_uri foi validado pelo contexto client e conferido pelo
	// domínio: ele sempre é uma URL.
	u, _ := url.Parse(c.redirect.String())
	return withQuery(u, values)
}

func frontendURL(page *url.URL, param string, challenge domain.OpaqueToken, slug string) string {
	return withQuery(page, url.Values{param: {challenge.Reveal()}, tenantParam: {slug}})
}

// withQuery devolve base com values somados à query que ela já tem.
func withQuery(base *url.URL, values url.Values) string {
	u := *base
	query := u.Query()
	maps.Copy(query, values)
	u.RawQuery = query.Encode()
	return u.String()
}
