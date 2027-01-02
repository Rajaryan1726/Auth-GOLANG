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
	changePasswordHandler *handlers.ChangePasswordHandler,
	passwordResetHandler *handlers.PasswordResetHandler,
	authMiddleware *middleware.AuthMiddleware,
) *chi.Mux {

	router := chi.NewRouter()

	// Health check route.
	router.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Server is running"))
	})

	// Authentication routes.
	router.Route("/api/v1/auth", func(r chi.Router) {

		// Public authentication routes.
		// Public authentication routes.
		r.Post("/register", authHandler.Register)
		r.Get("/verify-email", authHandler.VerifyEmail)
		r.Post("/resend-verification", authHandler.ResendVerification)
		r.Post("/login", authHandler.Login)

		// Public password reset routes.
		r.Post("/forgot-password", passwordResetHandler.ForgotPassword)
		r.Post("/reset-password", passwordResetHandler.ResetPassword)

		// Logout route.
		r.Post("/logout", logoutHandler.Logout)

		// Protected authentication routes.
		r.Group(func(r chi.Router) {
			r.Use(authMiddleware.Authenticate)

			r.Post("/change-password", changePasswordHandler.ChangePassword)
		})
	})

	// Protected user routes.
	router.Route("/api/v1/users", func(r chi.Router) {
		r.Use(authMiddleware.Authenticate)

		r.Get("/profile", profileHandler.GetProfile)
	})

	return router
}
