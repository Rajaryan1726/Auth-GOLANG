package routes

import (
	"net/http"

	"github.com/Rajaryan1726/go-auth-system/internal/handlers"
	"github.com/go-chi/chi/v5"
)

func RegisterRoutes(authHandler *handlers.AuthHandler) *chi.Mux {
	router := chi.NewRouter()

	// Health check route
	router.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Server is running"))
	})

	// Authentication routes
	router.Route("/api/v1/auth", func(r chi.Router) {

		// User registration
		r.Post("/register", authHandler.Register)

		// Email verification
		r.Get("/verify-email", authHandler.VerifyEmail)

	})

	return router
}
