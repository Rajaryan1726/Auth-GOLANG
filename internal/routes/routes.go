package routes

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/Rajaryan1726/go-auth-system/internal/handlers"
)

func RegisterRoutes(authHandler *handlers.AuthHandler) *chi.Mux {

	router := chi.NewRouter()

	router.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Server is running"))
	})

	router.Route("/api/v1/auth", func(r chi.Router) {
		r.Post("/register", authHandler.Register)
	})

	return router
}
