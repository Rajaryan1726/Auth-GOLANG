package routes

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/Rajaryan1726/go-auth-system/internal/handlers"
	"github.com/Rajaryan1726/go-auth-system/internal/middleware"
)

func RegisterRoutes(
	authHandler *handlers.AuthHandler,
	profileHandler *handlers.ProfileHandler,
	logoutHandler *handlers.LogoutHandler,
	authMiddleware *middleware.AuthMiddleware,
) *chi.Mux {

	router := chi.NewRouter()

	router.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Server is running"))
	})

	// Public authentication routes.
	router.Route("/api/v1/auth", func(r chi.Router) {
		r.Post("/register", authHandler.Register)
		r.Get("/verify-email", authHandler.VerifyEmail)
		r.Post("/login", authHandler.Login)
		r.Post("/logout", logoutHandler.Logout)
	})

	// Protected user routes.
	router.Route("/api/v1/users", func(r chi.Router) {
		r.Use(authMiddleware.Authenticate)

		r.Get("/profile", profileHandler.GetProfile)
	})

	return router
}
