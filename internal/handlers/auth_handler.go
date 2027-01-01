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
type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type LoginResponse struct {
	Message string   `json:"message"`
	User    UserData `json:"user"`
}

func (h *AuthHandler) Register(
	w http.ResponseWriter,
	r *http.Request,
) {
	// Limit request body size to 1 MB
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	// Decode JSON request
	var req RegisterRequest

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
			writeError(
				w,
				http.StatusBadRequest,
				"Invalid registration details",
			)
			return
		}

		if errors.Is(err, services.ErrEmailAlreadyExists) {
			writeError(
				w,
				http.StatusConflict,
				"Email already registered",
			)
			return
		}

		writeError(
			w,
			http.StatusInternalServerError,
			"Internal server error",
		)
		return
	}

	// Construct safe response
	response := RegisterResponse{
		Message: "User registered successfully. Please verify your email.",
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

	_ = json.NewEncoder(w).Encode(response)
}

// VerifyEmail handles email verification requests.
func (h *AuthHandler) VerifyEmail(
	w http.ResponseWriter,
	r *http.Request,
) {
	// Extract token from URL query parameter
	token := r.URL.Query().Get("token")

	// Validate token
	if token == "" {
		writeError(
			w,
			http.StatusBadRequest,
			"Verification token is required",
		)
		return
	}

	// Verify email
	err := h.authService.VerifyEmail(r.Context(), token)
	if err != nil {
		if errors.Is(err, services.ErrInvalidVerificationToken) {
			writeError(
				w,
				http.StatusBadRequest,
				"Invalid or expired verification link",
			)
			return
		}

		writeError(
			w,
			http.StatusInternalServerError,
			"Email verification failed",
		)
		return
	}

	// Successful verification
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	_, _ = w.Write([]byte(`
		<!DOCTYPE html>
		<html>
		<head>
			<title>Email Verified</title>
		</head>
		<body style="font-family: Arial; text-align: center; padding: 50px;">
			<h1 style="color: green;">Email Verified Successfully!</h1>
			<p>Your email address has been verified.</p>
			<p>You can now use your account.</p>
		</body>
		</html>
	`))
}

// Login Hnadler

func (h *AuthHandler) Login(
	w http.ResponseWriter,
	r *http.Request,
) {
	// Limit request body to 1 MB
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	// Decode JSON request
	var req LoginRequest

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

	// Authenticate user
	user, err := h.authService.Login(
		r.Context(),
		services.LoginInput{
			Email:    req.Email,
			Password: req.Password,
		},
	)

	if err != nil {
		if errors.Is(err, services.ErrInvalidCredentials) {
			writeError(
				w,
				http.StatusUnauthorized,
				"Invalid email or password",
			)
			return
		}

		if errors.Is(err, services.ErrEmailNotVerified) {
			writeError(
				w,
				http.StatusForbidden,
				"Please verify your email before logging in",
			)
			return
		}

		writeError(
			w,
			http.StatusInternalServerError,
			"Internal server error",
		)
		return
	}

	// Construct safe response
	response := LoginResponse{
		Message: "Login successful",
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
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(response)
}
