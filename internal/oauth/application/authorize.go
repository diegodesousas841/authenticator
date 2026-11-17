package application

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// Parâmetros que o authenticator acrescenta às URLs do frontend e do client.
const (
	loginChallengeParam   = "login_challenge"
	consentChallengeParam = "consent_challenge"
	tenantParam           = "tenant"
	codeParam             = "code"
	stateParam            = "state"
	errorParam            = "error"
	// issuerParam identifica quem respondeu, contra o mix-up de servidores
	// (RFC 9207).
	issuerParam = "iss"
)

// AuthorizeInput é o GET /authorize de um navegador. Session é o cookie de
// sessão, vazio se o navegador não tem.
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
	Nonce               string
	Session             string
}

// AuthorizeOutput é para onde o navegador vai e os cookies a gravar antes.
type AuthorizeOutput struct {
	// RedirectTo é o frontend, ou o redirect_uri do client com o código ou o
	// erro.
	RedirectTo string
	// Binding é o cookie do pedido, vazio quando não muda.
	Binding string
	// Session é o cookie de sessão, vazio quando não muda, e vale até
	// SessionExpiresAt.
	Session          string
	SessionExpiresAt time.Time
}

// AuthorizeDeps são as portas do Authorize.
type AuthorizeDeps struct {
	Tenants     TenantResolver
	Clients     ClientDirectory
	Permissions UserPermissionResolver
	Requests    RequestSaver
	Sessions    SessionFinder
	Consents    ConsentFinder
	Codes       CodeCreator
	Tokens      OpaqueTokenGenerator
	IDs         RequestIDGenerator
	Clock       Clock
	IssuerBase  domain.IssuerBase
	Frontend    FrontendURLs
}

// Authorize começa o authorization_code (veja ADR 0010).
type Authorize struct {
	flow authorization
}

// NewAuthorize monta o caso de uso.
func NewAuthorize(deps AuthorizeDeps) *Authorize {
	return &Authorize{flow: authorization{deps: deps}}
}

// Execute valida o pedido e decide o próximo passo: o login, o consentimento
// ou o código. Um client desconhecido ou um redirect_uri que não confere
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
	params, err := parseAuthorizationParams(in, client, redirect, state, uc.flow.deps.IssuerBase.ForTenant(tenant.Slug))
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
	if err := uc.flow.restoreSession(ctx, &req, in.Session, now); err != nil {
		return AuthorizeOutput{}, err
	}
	out, err := uc.flow.advance(ctx, tenant, client, &req, "", now)
	if err != nil {
		return AuthorizeOutput{}, err
	}
	out.Binding = binding.Reveal()
	return out, nil
}

// parseAuthorizationParams valida o pedido. Com openid, o resource pode faltar,
// e o token fica para o próprio issuer.
func parseAuthorizationParams(
	in AuthorizeInput, client ClientInfo, redirect domain.RedirectURI, state domain.State, issuer domain.Issuer,
) (domain.AuthorizationParams, error) {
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
	scope, err := domain.ParseScope(in.Scope)
	if err != nil {
		return domain.AuthorizationParams{}, err
	}
	resource, err := domain.ChooseResource(in.Resources, scope, issuer)
	if err != nil {
		return domain.AuthorizationParams{}, err
	}
	nonce, err := domain.ParseNonce(in.Nonce)
	if err != nil {
		return domain.AuthorizationParams{}, err
	}
	return domain.AuthorizationParams{
		ClientID: client.ID, RedirectURI: redirect, Scope: scope, Resource: resource, State: state, CodeChallenge: challenge, Nonce: nonce,
	}, nil
}

// authorization são os passos do fluxo que o Authorize e a volta do
// navegador compartilham.
type authorization struct {
	deps AuthorizeDeps
}

// restoreSession registra no pedido o usuário da sessão do cookie raw, se ela
// existe e ainda vale. Um cookie desconhecido só faz o navegador passar pelo
// login.
func (f authorization) restoreSession(ctx context.Context, req *domain.AuthorizationRequest, raw string, now time.Time) error {
	token, ok := domain.ParseOpaqueToken(raw)
	if !ok {
		return nil
	}
	session, err := f.deps.Sessions.Find(ctx, req.TenantID, token.Hash())
	switch {
	case errors.Is(err, ErrLoginSessionNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("lendo a sessão no tenant %s: %w", req.TenantID, err)
	}
	if session.ActiveAt(now) {
		req.Authenticate(session.UserID, session.AuthTime)
	}
	return nil
}

// advance leva o pedido ao próximo passo: o login sem usuário, o
// consentimento sem um que cubra as permissões, ou o código. expected é o
// passo gravado, vazio num pedido que ainda não foi gravado.
func (f authorization) advance(
	ctx context.Context, tenant Tenant, client ClientInfo, req *domain.AuthorizationRequest, expected domain.AuthorizationStage, now time.Time,
) (AuthorizeOutput, error) {
	if req.UserID == "" {
		challenge, err := f.deps.Tokens.NewOpaqueToken()
		if err != nil {
			return AuthorizeOutput{}, fmt.Errorf("gerando o desafio do login: %w", err)
		}
		req.AwaitLogin(challenge.Hash())
		if err := f.save(ctx, *req, expected); err != nil {
			return AuthorizeOutput{}, err
		}
		return AuthorizeOutput{RedirectTo: frontendURL(f.deps.Frontend.Login, loginChallengeParam, challenge, tenant.Slug)}, nil
	}

	back := f.back(tenant, req.Params.RedirectURI, req.Params.State)
	granted, err := f.grant(ctx, tenant, client, req)
	if err == nil && granted.IsEmpty() {
		err = fmt.Errorf("%w: nenhuma permissão de %s em %s", domain.ErrInvalidScope, req.UserID, req.Params.Resource)
	}
	if err != nil {
		return f.end(ctx, req, expected, back, err)
	}

	consent, err := f.deps.Consents.Find(ctx, req.TenantID, req.UserID, client.ID, req.Params.Resource)
	switch {
	case err == nil && consent.Covers(granted):
		req.Granted = granted
		return f.issueCode(ctx, req, expected, back, now)
	case err != nil && !errors.Is(err, ErrConsentNotFound):
		return AuthorizeOutput{}, fmt.Errorf("lendo o consentimento de %s: %w", req.UserID, err)
	}

	challenge, err := f.deps.Tokens.NewOpaqueToken()
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("gerando o desafio do consentimento: %w", err)
	}
	if err := req.AwaitConsent(granted, challenge.Hash()); err != nil {
		return AuthorizeOutput{}, fmt.Errorf("esperando o consentimento do pedido %s: %w", req.ID, err)
	}
	if err := f.save(ctx, *req, expected); err != nil {
		return AuthorizeOutput{}, err
	}
	return AuthorizeOutput{RedirectTo: frontendURL(f.deps.Frontend.Consent, consentChallengeParam, challenge, tenant.Slug)}, nil
}

// grant calcula o que o token leva: as permissões do usuário na API, se o
// token é de uma API, e os scopes do OIDC pedidos. Os scopes do OIDC não
// contam como pedido ao access, para que um login com openid ainda receba as
// permissões padrão do client.
func (f authorization) grant(ctx context.Context, tenant Tenant, client ClientInfo, req *domain.AuthorizationRequest) (domain.Scope, error) {
	identity := req.Params.Scope.Identity()
	if req.Params.Resource == f.deps.IssuerBase.ForTenant(tenant.Slug).AsResource() {
		return identity, nil
	}
	permissions, err := f.deps.Permissions.ResolveForUser(ctx, UserPermissionsRequest{
		TenantID: req.TenantID, Audience: req.Params.Resource, UserID: req.UserID, Requested: req.Params.Scope.Permissions(),
		Defaults: client.DefaultScopes, Allowed: client.AllowedScopes,
	})
	if err != nil {
		return domain.Scope{}, err
	}
	return permissions.Union(identity), nil
}

// issueCode termina o pedido com o código. O pedido é apagado antes de o
// código existir, para que duas voltas do navegador não emitam dois códigos.
func (f authorization) issueCode(
	ctx context.Context, req *domain.AuthorizationRequest, expected domain.AuthorizationStage, back clientRedirect, now time.Time,
) (AuthorizeOutput, error) {
	if err := f.complete(ctx, req, expected); err != nil {
		return AuthorizeOutput{}, err
	}
	token, err := f.deps.Tokens.NewOpaqueToken()
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("gerando o código: %w", err)
	}
	code, err := domain.IssueCode(*req, token.Hash(), now)
	if err != nil {
		return back.fail(err)
	}
	if err := f.deps.Codes.Create(ctx, code); err != nil {
		return AuthorizeOutput{}, fmt.Errorf("gravando o código do pedido %s: %w", req.ID, err)
	}
	return back.success(token), nil
}

// end termina o pedido com o erro cause, que volta ao client se for de
// negócio.
func (f authorization) end(
	ctx context.Context, req *domain.AuthorizationRequest, expected domain.AuthorizationStage, back clientRedirect, cause error,
) (AuthorizeOutput, error) {
	if err := f.complete(ctx, req, expected); err != nil {
		return AuthorizeOutput{}, err
	}
	return back.fail(cause)
}

func (f authorization) save(ctx context.Context, req domain.AuthorizationRequest, expected domain.AuthorizationStage) error {
	if expected == "" {
		if err := f.deps.Requests.Create(ctx, req); err != nil {
			return fmt.Errorf("gravando o pedido %s: %w", req.ID, err)
		}
		return nil
	}
	if err := f.deps.Requests.Update(ctx, req, expected); err != nil {
		return fmt.Errorf("atualizando o pedido %s: %w", req.ID, err)
	}
	return nil
}

// complete apaga o pedido gravado. Um pedido que nunca foi gravado não tem o
// que apagar.
func (f authorization) complete(ctx context.Context, req *domain.AuthorizationRequest, expected domain.AuthorizationStage) error {
	if expected == "" {
		return nil
	}
	if err := f.deps.Requests.Complete(ctx, req.TenantID, req.ID, expected); err != nil {
		return fmt.Errorf("terminando o pedido %s: %w", req.ID, err)
	}
	return nil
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

func (c clientRedirect) success(code domain.OpaqueToken) AuthorizeOutput {
	return AuthorizeOutput{RedirectTo: c.url(url.Values{codeParam: {code.Reveal()}})}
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
