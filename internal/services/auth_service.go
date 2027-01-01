package services

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"time"

	"github.com/Rajaryan1726/go-auth-system/internal/models"
	"github.com/Rajaryan1726/go-auth-system/internal/repository"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrEmailAlreadyExists = errors.New("email already registered")
	ErrInvalidInput       = errors.New("invalid registration input")
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrEmailNotVerified   = errors.New("email not verified")
)

type RegisterInput struct {
	Name     string
	Email    string
	Password string
}

type LoginInput struct {
	Email    string
	Password string
}

type AuthService struct {
	userRepo            *repository.UserRepository
	verificationService *VerificationService
}

func NewAuthService(
	userRepo *repository.UserRepository,
	verificationService *VerificationService,
) *AuthService {
	return &AuthService{
		userRepo:            userRepo,
		verificationService: verificationService,
	}
}

// Register creates a new user and sends a verification email.
func (s *AuthService) Register(
	ctx context.Context,
	input RegisterInput,
) (*models.User, error) {

	// Normalize input
	name := strings.TrimSpace(input.Name)
	email := strings.ToLower(strings.TrimSpace(input.Email))

	// Validate name
	if name == "" || len(name) > 100 {
		return nil, ErrInvalidInput
	}

	// Validate email
	parsedEmail, err := mail.ParseAddress(email)
	if err != nil || parsedEmail.Address != email {
		return nil, ErrInvalidInput
	}

	// Validate password
	if len(input.Password) < 8 || len(input.Password) > 72 {
		return nil, ErrInvalidInput
	}

	// Check whether email already exists
	existingUser, err := s.userRepo.FindByEmail(ctx, email)

	if err == nil && existingUser != nil {
		return nil, ErrEmailAlreadyExists
	}

	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		return nil, err
	}

	// Hash password using bcrypt
	hashedPassword, err := bcrypt.GenerateFromPassword(
		[]byte(input.Password),
		bcrypt.DefaultCost,
	)
	if err != nil {
		return nil, err
	}

	// Create user
	now := time.Now().UTC()

	user := &models.User{
		Name:         name,
		Email:        email,
		PasswordHash: string(hashedPassword),
		Role:         "user",
		IsVerified:   false,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	// Save user in MongoDB
	err = s.userRepo.CreateUser(ctx, user)
	if err != nil {
		return nil, err
	}

	// Send verification email
	err = s.verificationService.SendVerificationEmail(
		ctx,
		user.ID,
		user.Email,
	)
	if err != nil {
		return user, err
	}

	return user, nil
}

// VerifyEmail verifies the user's email using the verification token.
func (s *AuthService) VerifyEmail(
	ctx context.Context,
	token string,
) error {
	return s.verificationService.VerifyEmail(ctx, token)
}

// Login authenticates an existing user.
func (s *AuthService) Login(
	ctx context.Context,
	input LoginInput,
) (*models.User, error) {

	// Normalize email
	email := strings.ToLower(strings.TrimSpace(input.Email))

	// Validate input
	if email == "" || input.Password == "" {
		return nil, ErrInvalidCredentials
	}

	// Find user by email
	user, err := s.userRepo.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrInvalidCredentials
		}

		return nil, err
	}

	// Compare entered password with stored bcrypt hash
	err = bcrypt.CompareHashAndPassword(
		[]byte(user.PasswordHash),
		[]byte(input.Password),
	)

	if err != nil {
		return nil, ErrInvalidCredentials
	}

	// Check email verification status
	if !user.IsVerified {
		return nil, ErrEmailNotVerified
	}

	return user, nil
}
