package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Rajaryan1726/go-auth-system/internal/services"
)

func writeError(
	w http.ResponseWriter,
	status int,
	message string,
) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": message,
	})
}

type AuthHandler struct {
	authService *services.AuthService
}

func NewAuthHandler(authService *services.AuthService) *AuthHandler {
	return &AuthHandler{
		authService: authService,
	}
}

type RegisterRequest struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

type RegisterResponse struct {
	Message string   `json:"message"`
	User    UserData `json:"user"`
}

type UserData struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Email      string    `json:"email"`
	Role       string    `json:"role"`
	IsVerified bool      `json:"is_verified"`
	CreatedAt  time.Time `json:"created_at"`
}

func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {

	// Limit request body size
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	// Decode JSON request
	var req RegisterRequest

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	// Call service layer
	user, err := h.authService.Register(
		r.Context(),
		services.RegisterInput{
			Name:     req.Name,
			Email:    req.Email,
			Password: req.Password,
		},
	)

	if err != nil {

		if errors.Is(err, services.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, "Invalid registration details")

			return
		}

		if errors.Is(err, services.ErrEmailAlreadyExists) {
			writeError(w, http.StatusConflict, "Email already registered")

			return
		}

		writeError(w, http.StatusInternalServerError, "Internal server error")
		return
	}

	// Construct safe response
	response := RegisterResponse{
		Message: "User registered successfully",
		User: UserData{
			ID:         user.ID.Hex(),
			Name:       user.Name,
			Email:      user.Email,
			Role:       user.Role,
			IsVerified: user.IsVerified,
			CreatedAt:  user.CreatedAt,
		},
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)

	if err := json.NewEncoder(w).Encode(response); err != nil {
		// The response status may already have been sent.
		return
	}
}
