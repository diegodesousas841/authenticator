package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// ErrInvalidCredentials indica e-mail ou senha errados, sem dizer qual.
const ErrInvalidCredentials domain.Error = "invalid_credentials" //nolint:gosec // G101: é o código público do erro, não uma credencial.

// UserAuthenticator confere e-mail e senha no contexto identity.
type UserAuthenticator interface {
	// Authenticate devolve o ID do usuário do tenant. Devolve
	// ErrInvalidCredentials para qualquer recusa.
	Authenticate(ctx context.Context, tenantID domain.TenantID, email, password string) (string, error)
}

// PendingRequests lê e grava os pedidos que esperam o frontend.
type PendingRequests interface {
	// FindByChallenge devolve o pedido cujo desafio tem o hash challenge.
	// Devolve domain.ErrAuthorizationRequestNotFound se não há.
	FindByChallenge(ctx context.Context, tenantID domain.TenantID, challenge domain.TokenHash) (domain.AuthorizationRequest, error)
	// Update grava req, desde que o gravado ainda esteja no passo expected,
	// como em RequestSaver.
	Update(ctx context.Context, req domain.AuthorizationRequest, expected domain.AuthorizationStage) error
}

// InteractionDeps são as portas dos casos de uso que o frontend chama.
type InteractionDeps struct {
	Tenants    TenantResolver
	Clients    ClientDirectory
	Requests   PendingRequests
	Users      UserAuthenticator
	Tokens     OpaqueTokenGenerator
	Clock      Clock
	IssuerBase domain.IssuerBase
}

// ChallengeInput pede o pedido de autorização do desafio do frontend.
type ChallengeInput struct {
	Slug      string
	Challenge string
}

// LoginRequestOutput é o que a página de login mostra.
type LoginRequestOutput struct {
	ClientID   string
	ClientName string
}

// ConsentRequestOutput é o que a página de consentimento mostra: as
// permissões efetivas que o client vai receber na API do Audience.
type ConsentRequestOutput struct {
	ClientID   string
	ClientName string
	Audience   string
	Scope      []string
}

// ResumeOutput é a volta do navegador ao authenticator: o frontend o navega a
// <Issuer>/authorize/resume com o Verifier.
type ResumeOutput struct {
	Issuer   string
	Verifier string
}

// AcceptLoginInput é o login no frontend. Formatado, não mostra a senha.
type AcceptLoginInput struct {
	Slug      string
	Challenge string
	Email     string
	Password  string
}

func (in AcceptLoginInput) String() string {
	return fmt.Sprintf("{Slug:%s Email:%s Password:%s}", in.Slug, in.Email, redacted)
}

// GoString cobre o %#v, que ignora String.
func (in AcceptLoginInput) GoString() string {
	return in.String()
}

// AnswerConsentInput é a resposta do usuário na página de consentimento.
type AnswerConsentInput struct {
	Slug      string
	Challenge string
	Accept    bool
}

// Interaction são os casos de uso que o frontend chama pela API JSON (veja
// ADR 0010). Eles nunca gravam cookies: só devolvem o verificador da volta do
// navegador.
type Interaction struct {
	deps InteractionDeps
}

// NewInteraction monta os casos de uso.
func NewInteraction(deps InteractionDeps) *Interaction {
	return &Interaction{deps: deps}
}

// LoginRequest devolve o pedido que espera o login. Devolve ErrTenantNotFound,
// domain.ErrAuthorizationRequestNotFound ou
// domain.ErrAuthorizationRequestExpired, embrulhados.
func (uc *Interaction) LoginRequest(ctx context.Context, in ChallengeInput) (LoginRequestOutput, error) {
	pending, err := uc.pending(ctx, in.Slug, in.Challenge, domain.StageLogin)
	if err != nil {
		return LoginRequestOutput{}, err
	}
	return LoginRequestOutput{ClientID: pending.client.ID, ClientName: pending.client.Name}, nil
}

// AcceptLogin confere e-mail e senha e registra o login no pedido. Devolve os
// erros de LoginRequest e ErrInvalidCredentials, embrulhados.
func (uc *Interaction) AcceptLogin(ctx context.Context, in AcceptLoginInput) (ResumeOutput, error) {
	pending, err := uc.pending(ctx, in.Slug, in.Challenge, domain.StageLogin)
	if err != nil {
		return ResumeOutput{}, err
	}
	userID, err := uc.deps.Users.Authenticate(ctx, pending.tenant.ID, in.Email, in.Password)
	if err != nil {
		return ResumeOutput{}, fmt.Errorf("autenticando o login do pedido %s: %w", pending.req.ID, err)
	}
	return uc.resume(ctx, pending, domain.StageLogin, func(req *domain.AuthorizationRequest, verifier domain.TokenHash) error {
		return req.AcceptLogin(pending.challenge, userID, verifier, uc.deps.Clock.Now())
	})
}

// ConsentRequest devolve o pedido que espera o consentimento. Devolve os
// erros de LoginRequest.
func (uc *Interaction) ConsentRequest(ctx context.Context, in ChallengeInput) (ConsentRequestOutput, error) {
	pending, err := uc.pending(ctx, in.Slug, in.Challenge, domain.StageConsent)
	if err != nil {
		return ConsentRequestOutput{}, err
	}
	return ConsentRequestOutput{
		ClientID: pending.client.ID, ClientName: pending.client.Name,
		Audience: pending.req.Params.Resource.String(), Scope: pending.req.Granted.Tokens(),
	}, nil
}

// AnswerConsent registra a resposta do usuário no pedido. Devolve os erros de
// LoginRequest.
func (uc *Interaction) AnswerConsent(ctx context.Context, in AnswerConsentInput) (ResumeOutput, error) {
	pending, err := uc.pending(ctx, in.Slug, in.Challenge, domain.StageConsent)
	if err != nil {
		return ResumeOutput{}, err
	}
	return uc.resume(ctx, pending, domain.StageConsent, func(req *domain.AuthorizationRequest, verifier domain.TokenHash) error {
		return req.AnswerConsent(pending.challenge, in.Accept, verifier, uc.deps.Clock.Now())
	})
}

// pendingRequest é o pedido do desafio, com o tenant e o client dele.
type pendingRequest struct {
	tenant    Tenant
	client    ClientInfo
	req       domain.AuthorizationRequest
	challenge domain.TokenHash
}

// pending lê o pedido que espera o frontend no passo stage com o desafio raw.
// Um desafio malformado nunca foi emitido, e dá no mesmo que um desconhecido.
func (uc *Interaction) pending(ctx context.Context, slug, raw string, stage domain.AuthorizationStage) (pendingRequest, error) {
	tenant, err := uc.deps.Tenants.Resolve(ctx, slug)
	if err != nil {
		return pendingRequest{}, fmt.Errorf("lendo o pedido no tenant %q: %w", slug, err)
	}
	token, ok := domain.ParseOpaqueToken(raw)
	if !ok {
		return pendingRequest{}, fmt.Errorf("lendo o pedido no tenant %s: %w", tenant.ID, domain.ErrAuthorizationRequestNotFound)
	}
	req, err := uc.deps.Requests.FindByChallenge(ctx, tenant.ID, token.Hash())
	if err != nil {
		return pendingRequest{}, fmt.Errorf("lendo o pedido no tenant %s: %w", tenant.ID, err)
	}
	if err := req.Awaiting(stage, token.Hash(), uc.deps.Clock.Now()); err != nil {
		return pendingRequest{}, fmt.Errorf("lendo o pedido %s: %w", req.ID, err)
	}
	client, err := uc.deps.Clients.Find(ctx, tenant.ID, req.Params.ClientID)
	if err != nil {
		return pendingRequest{}, fmt.Errorf("lendo o client do pedido %s: %w", req.ID, err)
	}
	return pendingRequest{tenant: tenant, client: client, req: req, challenge: token.Hash()}, nil
}

// resume aplica answer ao pedido com um verificador novo, grava e devolve a
// volta do navegador.
func (uc *Interaction) resume(
	ctx context.Context, pending pendingRequest, expected domain.AuthorizationStage,
	answer func(*domain.AuthorizationRequest, domain.TokenHash) error,
) (ResumeOutput, error) {
	verifier, err := uc.deps.Tokens.NewOpaqueToken()
	if err != nil {
		return ResumeOutput{}, fmt.Errorf("gerando o verificador do pedido %s: %w", pending.req.ID, err)
	}
	req := pending.req
	if err := answer(&req, verifier.Hash()); err != nil {
		return ResumeOutput{}, fmt.Errorf("registrando a resposta do pedido %s: %w", req.ID, err)
	}
	if err := uc.deps.Requests.Update(ctx, req, expected); err != nil {
		return ResumeOutput{}, fmt.Errorf("gravando o pedido %s: %w", req.ID, err)
	}
	return ResumeOutput{Issuer: uc.deps.IssuerBase.ForTenant(pending.tenant.Slug).String(), Verifier: verifier.Reveal()}, nil
}
