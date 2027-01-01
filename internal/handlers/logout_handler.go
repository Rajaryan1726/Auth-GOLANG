package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Rajaryan1726/go-auth-system/internal/services"
)

type LogoutHandler struct {
	authService *services.AuthService
}

func NewLogoutHandler(
	authService *services.AuthService,
) *LogoutHandler {
	return &LogoutHandler{
		authService: authService,
	}
}

type LogoutRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type LogoutResponse struct {
	Message string `json:"message"`
}

func (h *LogoutHandler) Logout(
	w http.ResponseWriter,
	r *http.Request,
) {
	var req LogoutRequest

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	err := h.authService.Logout(
		r.Context(),
		req.RefreshToken,
	)

	if err != nil {
		if errors.Is(err, services.ErrInvalidRefreshToken) {
			http.Error(w, "Invalid or already revoked refresh token", http.StatusUnauthorized)
			return
		}

		http.Error(w, "Logout failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(LogoutResponse{
		Message: "Logout successful",
	})
}
