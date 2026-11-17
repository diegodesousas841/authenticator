package http

import (
	"log/slog"
	"net/http"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

// adminGuardStatuses são os erros da conferência do token da administração.
var adminGuardStatuses = []httpserver.ErrorStatus{
	{Err: application.ErrInvalidToken, Status: http.StatusUnauthorized},
	{Err: application.ErrInsufficientScope, Status: http.StatusForbidden},
}

// AdminGuard devolve o middleware que exige, em toda rota que envolve, o
// access token da API admin (veja ADR 0011). Sem ele, a rota nem é chamada, e a
// resposta é o erro do RFC 6750 com o desafio Bearer.
func AdminGuard(logger *slog.Logger, uc UseCase[application.AdminAccessInput, application.AdminAccessOutput]) func(http.Handler) http.Handler {
	respond := httpserver.NewResponder(logger, "admin", adminGuardStatuses...)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := uc.Execute(r.Context(), application.AdminAccessInput{AccessToken: bearerToken(r)}); err != nil {
				setBearerChallenge(w, err, application.AdminPermission)
				respond.Error(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
