package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/Rajaryan1726/go-auth-system/internal/services"
)

type contextKey string

const (
	UserIDKey   contextKey = "user_id"
	UserRoleKey contextKey = "user_role"
)

type AuthMiddleware struct {
	tokenService *services.TokenService
}

func NewAuthMiddleware(
	tokenService *services.TokenService,
) *AuthMiddleware {
	return &AuthMiddleware{
		tokenService: tokenService,
	}
}

func (m *AuthMiddleware) Authenticate(
	next http.Handler,
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		authHeader := r.Header.Get("Authorization")

		if authHeader == "" {
			http.Error(w, "Authorization header missing", http.StatusUnauthorized)
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)

		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
			http.Error(w, "Invalid authorization header", http.StatusUnauthorized)
			return
		}

		accessToken := parts[1]

		claims, err := m.tokenService.ValidateToken(
			accessToken,
			services.AccessTokenType,
		)

		if err != nil {
			http.Error(w, "Invalid or expired access token", http.StatusUnauthorized)
			return
		}

		ctx := context.WithValue(
			r.Context(),
			UserIDKey,
			claims.UserID,
		)

		ctx = context.WithValue(
			ctx,
			UserRoleKey,
			claims.Role,
		)

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
