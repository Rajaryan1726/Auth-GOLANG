package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Rajaryan1726/go-auth-system/internal/services"
)

// PasswordResetHandler handles forgot-password and reset-password requests.
type PasswordResetHandler struct {
	authService *services.AuthService
}

// NewPasswordResetHandler creates a new password reset handler.
func NewPasswordResetHandler(
	authService *services.AuthService,
) *PasswordResetHandler {
	return &PasswordResetHandler{
		authService: authService,
	}
}

// ForgotPasswordRequest represents the forgot-password request body.
type ForgotPasswordRequest struct {
	Email string `json:"email"`
}

// ForgotPassword handles password reset requests.
func (h *PasswordResetHandler) ForgotPassword(
	w http.ResponseWriter,
	r *http.Request,
) {
	// Limit request body to 1 MB.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var req ForgotPasswordRequest

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"Invalid request body",
		)
		return
	}

	// Request password reset.
	err := h.authService.RequestPasswordReset(
		r.Context(),
		req.Email,
	)

	if err != nil {
		if errors.Is(err, services.ErrInvalidInput) {
			writeError(
				w,
				http.StatusBadRequest,
				"Please provide a valid email address",
			)
			return
		}

		writeError(
			w,
			http.StatusInternalServerError,
			"Failed to process password reset request",
		)
		return
	}

	// Always return a generic response to prevent email enumeration.
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": "If an account exists with this email, you will receive password reset instructions.",
	})
}

// ResetPasswordRequest represents the reset-password request body.
type ResetPasswordRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

// ResetPassword handles password reset using a valid reset token.
func (h *PasswordResetHandler) ResetPassword(
	w http.ResponseWriter,
	r *http.Request,
) {
	// Limit request body to 1 MB.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var req ResetPasswordRequest

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"Invalid request body",
		)
		return
	}

	// Validate required fields.
	if req.Token == "" || req.NewPassword == "" {
		writeError(
			w,
			http.StatusBadRequest,
			"Reset token and new password are required",
		)
		return
	}

	// Reset the password.
	err := h.authService.ResetPassword(
		r.Context(),
		req.Token,
		req.NewPassword,
	)

	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidInput):
			writeError(
				w,
				http.StatusBadRequest,
				"Password must be between 8 and 72 bytes",
			)

		case errors.Is(err, services.ErrInvalidPasswordResetToken):
			writeError(
				w,
				http.StatusBadRequest,
				"Invalid or expired password reset token",
			)

		default:
			writeError(
				w,
				http.StatusInternalServerError,
				"Password reset failed",
			)
		}
		return
	}

	// Password reset successful.
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": "Password reset successfully. Please log in with your new password.",
	})
}
