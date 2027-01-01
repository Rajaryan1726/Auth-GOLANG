package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Rajaryan1726/go-auth-system/internal/middleware"
	"github.com/Rajaryan1726/go-auth-system/internal/repository"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

type ProfileHandler struct {
	userRepo *repository.UserRepository
}

func NewProfileHandler(
	userRepo *repository.UserRepository,
) *ProfileHandler {
	return &ProfileHandler{
		userRepo: userRepo,
	}
}

type ProfileResponse struct {
	Message string   `json:"message"`
	User    UserData `json:"user"`
}

func (h *ProfileHandler) GetProfile(
	w http.ResponseWriter,
	r *http.Request,
) {
	// Retrieve authenticated user ID from request context.
	userIDValue := r.Context().Value(middleware.UserIDKey)

	userIDString, ok := userIDValue.(string)
	if !ok || userIDString == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// Convert string ID into MongoDB ObjectID.
	userID, err := bson.ObjectIDFromHex(userIDString)
	if err != nil {
		http.Error(w, "Invalid user ID", http.StatusUnauthorized)
		return
	}

	// Retrieve user from MongoDB.
	user, err := h.userRepo.FindByID(r.Context(), userID)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			http.Error(w, "User not found", http.StatusNotFound)
			return
		}

		http.Error(w, "Failed to retrieve profile", http.StatusInternalServerError)
		return
	}

	response := ProfileResponse{
		Message: "Profile retrieved successfully",
		User: UserData{
			ID:         user.ID.Hex(),
			Name:       user.Name,
			Email:      user.Email,
			Role:       user.Role,
			IsVerified: user.IsVerified,
		},
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}
