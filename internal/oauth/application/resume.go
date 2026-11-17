package application

import (
	"context"
	"errors"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// ResumableRequests lê os pedidos pela volta do navegador e os grava.
type ResumableRequests interface {
	RequestSaver
	// FindByVerifier devolve o pedido cujo verificador tem o hash verifier.
	// Devolve domain.ErrAuthorizationRequestNotFound se não há.
	FindByVerifier(ctx context.Context, tenantID domain.TenantID, verifier domain.TokenHash) (domain.AuthorizationRequest, error)
}

// SessionCreator grava sessões de login.
type SessionCreator interface {
	Create(ctx context.Context, session domain.LoginSession) error
}

// ConsentStore lê e grava consentimentos.
type ConsentStore interface {
	ConsentFinder
	// Save grava consent por cima do consentimento do mesmo usuário, client e
	// API, ou como um novo.
	Save(ctx context.Context, consent domain.Consent) error
}

// ResumeDeps são as portas do Resume. Requests e Consents substituem as de
// Authorize, que elas incluem.
type ResumeDeps struct {
	Authorize AuthorizeDeps
	Requests  ResumableRequests
	Sessions  SessionCreator
	Consents  ConsentStore
}

// ResumeInput é a volta do navegador com o verificador. Binding é o cookie do
// pedido, vazio se o navegador não o tem.
type ResumeInput struct {
	Slug     string
	Verifier string
	Binding  string
}

// Resume continua o pedido quando o navegador volta do frontend (veja ADR
// 0010).
type Resume struct {
	flow     authorization
	requests ResumableRequests
	sessions SessionCreator
	consents ConsentStore
}

// NewResume monta o caso de uso.
func NewResume(deps ResumeDeps) *Resume {
	flow := deps.Authorize
	flow.Requests, flow.Consents = deps.Requests, deps.Consents
	return &Resume{flow: authorization{deps: flow}, requests: deps.Requests, sessions: deps.Sessions, consents: deps.Consents}
}

// Execute confere o verificador e o cookie do pedido e segue: depois do login,
// grava a sessão e vai ao consentimento ou ao código; depois do
// consentimento, lembra a aprovação e emite o código, ou devolve
// access_denied ao client. Um verificador desconhecido, já usado ou sem o
// cookie de quem começou o pedido devolve
// domain.ErrAuthorizationRequestNotFound, e um pedido vencido,
// domain.ErrAuthorizationRequestExpired, sem redirecionar.
func (uc *Resume) Execute(ctx context.Context, in ResumeInput) (AuthorizeOutput, error) {
	tenant, err := uc.flow.deps.Tenants.Resolve(ctx, in.Slug)
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("continuando no tenant %q: %w", in.Slug, err)
	}
	verifier, ok := domain.ParseOpaqueToken(in.Verifier)
	if !ok {
		return AuthorizeOutput{}, fmt.Errorf("continuando no tenant %s: %w", tenant.ID, domain.ErrAuthorizationRequestNotFound)
	}
	req, err := uc.requests.FindByVerifier(ctx, tenant.ID, verifier.Hash())
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("continuando no tenant %s: %w", tenant.ID, err)
	}
	expected, now := req.Stage, uc.flow.deps.Clock.Now()
	stage, err := req.Resume(verifier.Hash(), bindingHash(in.Binding), now)
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("continuando o pedido %s: %w", req.ID, err)
	}
	client, err := uc.flow.deps.Clients.Find(ctx, tenant.ID, req.Params.ClientID)
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("lendo o client do pedido %s: %w", req.ID, err)
	}
	if stage == domain.StageLoginAccepted {
		return uc.afterLogin(ctx, tenant, client, &req, expected)
	}
	return uc.afterConsent(ctx, tenant, &req, expected)
}

// bindingHash é o hash do cookie do pedido, zero se ele falta ou está
// malformado: o zero nunca confere.
func bindingHash(raw string) domain.TokenHash {
	token, ok := domain.ParseOpaqueToken(raw)
	if !ok {
		return domain.TokenHash{}
	}
	return token.Hash()
}

// afterLogin grava a sessão do usuário que acabou de entrar e segue o pedido.
func (uc *Resume) afterLogin(
	ctx context.Context, tenant Tenant, client ClientInfo, req *domain.AuthorizationRequest, expected domain.AuthorizationStage,
) (AuthorizeOutput, error) {
	token, err := uc.flow.deps.Tokens.NewOpaqueToken()
	if err != nil {
		return AuthorizeOutput{}, fmt.Errorf("gerando o cookie de sessão: %w", err)
	}
	session := domain.NewLoginSession(token.Hash(), tenant.ID, req.UserID, req.AuthTime)
	if err := uc.sessions.Create(ctx, session); err != nil {
		return AuthorizeOutput{}, fmt.Errorf("gravando a sessão de %s: %w", req.UserID, err)
	}
	out, err := uc.flow.advance(ctx, tenant, client, req, expected, uc.flow.deps.Clock.Now())
	if err != nil {
		return AuthorizeOutput{}, err
	}
	out.Session, out.SessionExpiresAt = token.Reveal(), session.ExpiresAt
	return out, nil
}

// afterConsent termina o pedido com a resposta do usuário.
func (uc *Resume) afterConsent(ctx context.Context, tenant Tenant, req *domain.AuthorizationRequest, expected domain.AuthorizationStage) (AuthorizeOutput, error) {
	back := uc.flow.back(tenant, req.Params.RedirectURI, req.Params.State)
	if !req.Consented {
		return uc.flow.end(ctx, req, expected, back, fmt.Errorf("%w: %s recusou o client %s", domain.ErrAccessDenied, req.UserID, req.Params.ClientID))
	}
	now := uc.flow.deps.Clock.Now()
	consent, err := uc.consents.Find(ctx, req.TenantID, req.UserID, req.Params.ClientID, req.Params.Resource)
	switch {
	case errors.Is(err, ErrConsentNotFound):
		consent = domain.Consent{TenantID: req.TenantID, UserID: req.UserID, ClientID: req.Params.ClientID, Resource: req.Params.Resource}
	case err != nil:
		return AuthorizeOutput{}, fmt.Errorf("lendo o consentimento de %s: %w", req.UserID, err)
	}
	if err := uc.consents.Save(ctx, consent.Including(req.Granted, now)); err != nil {
		return AuthorizeOutput{}, fmt.Errorf("gravando o consentimento de %s: %w", req.UserID, err)
	}
	return uc.flow.issueCode(ctx, req, expected, back, now)
}
