package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Rajaryan1726/go-auth-system/internal/middleware"
	"github.com/Rajaryan1726/go-auth-system/internal/services"

	"go.mongodb.org/mongo-driver/v2/bson"
)

type ChangePasswordHandler struct {
	authService *services.AuthService
}

func NewChangePasswordHandler(
	authService *services.AuthService,
) *ChangePasswordHandler {
	return &ChangePasswordHandler{
		authService: authService,
	}
}

type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type ChangePasswordResponse struct {
	Message string `json:"message"`
}

func (h *ChangePasswordHandler) ChangePassword(
	w http.ResponseWriter,
	r *http.Request,
) {
	var req ChangePasswordRequest

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.CurrentPassword == "" || req.NewPassword == "" {
		http.Error(w, "Both passwords are required", http.StatusBadRequest)
		return
	}

	// Retrieve authenticated user ID from middleware.
	userIDValue := r.Context().Value(middleware.UserIDKey)

	userIDString, ok := userIDValue.(string)
	if !ok || userIDString == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	userID, err := bson.ObjectIDFromHex(userIDString)
	if err != nil {
		http.Error(w, "Invalid user ID", http.StatusUnauthorized)
		return
	}

	// Call AuthService.
	err = h.authService.ChangePassword(
		r.Context(),
		userID,
		req.CurrentPassword,
		req.NewPassword,
	)

	if err != nil {
		switch {
		case errors.Is(err, services.ErrIncorrectCurrentPassword):
			http.Error(w, "Current password is incorrect", http.StatusUnauthorized)

		case errors.Is(err, services.ErrInvalidInput):
			http.Error(w, "New password must be 8-72 bytes and different from current password", http.StatusBadRequest)

		default:
			http.Error(w, "Failed to change password", http.StatusInternalServerError)
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(ChangePasswordResponse{
		Message: "Password changed successfully",
	})
}
