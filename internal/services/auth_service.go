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

type LoginResult struct {
	User   *models.User
	Tokens *TokenPair
}

type AuthService struct {
	userRepo            *repository.UserRepository
	verificationService *VerificationService
	tokenService        *TokenService
	refreshTokenService *RefreshTokenService
}

func NewAuthService(
	userRepo *repository.UserRepository,
	verificationService *VerificationService,
	tokenService *TokenService,
	refreshTokenService *RefreshTokenService,
) *AuthService {
	return &AuthService{
		userRepo:            userRepo,
		verificationService: verificationService,
		tokenService:        tokenService,
		refreshTokenService: refreshTokenService,
	}
}

func (s *AuthService) Register(
	ctx context.Context,
	input RegisterInput,
) (*models.User, error) {
	name := strings.TrimSpace(input.Name)
	email := strings.ToLower(strings.TrimSpace(input.Email))

	if name == "" || len(name) > 100 {
		return nil, ErrInvalidInput
	}

	parsedEmail, err := mail.ParseAddress(email)
	if err != nil || parsedEmail.Address != email {
		return nil, ErrInvalidInput
	}

	if len(input.Password) < 8 || len(input.Password) > 72 {
		return nil, ErrInvalidInput
	}

	existingUser, err := s.userRepo.FindByEmail(ctx, email)
	if err == nil && existingUser != nil {
		return nil, ErrEmailAlreadyExists
	}

	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		return nil, err
	}

	hashedPassword, err := bcrypt.GenerateFromPassword(
		[]byte(input.Password),
		bcrypt.DefaultCost,
	)
	if err != nil {
		return nil, err
	}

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

	err = s.userRepo.CreateUser(ctx, user)
	if err != nil {
		return nil, err
	}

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

func (s *AuthService) VerifyEmail(
	ctx context.Context,
	token string,
) error {
	return s.verificationService.VerifyEmail(ctx, token)
}

func (s *AuthService) Login(
	ctx context.Context,
	input LoginInput,
) (*LoginResult, error) {
	email := strings.ToLower(strings.TrimSpace(input.Email))

	if email == "" || input.Password == "" {
		return nil, ErrInvalidCredentials
	}

	user, err := s.userRepo.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	err = bcrypt.CompareHashAndPassword(
		[]byte(user.PasswordHash),
		[]byte(input.Password),
	)
	if err != nil {
		return nil, ErrInvalidCredentials
	}

	if !user.IsVerified {
		return nil, ErrEmailNotVerified
	}

	// Generate access and refresh tokens.
	tokens, err := s.tokenService.GenerateTokenPair(user)
	if err != nil {
		return nil, err
	}

	// Store only the hash of the refresh token in MongoDB.
	err = s.refreshTokenService.StoreRefreshToken(
		ctx,
		user.ID,
		tokens.RefreshToken,
	)
	if err != nil {
		return nil, err
	}

	return &LoginResult{
		User:   user,
		Tokens: tokens,
	}, nil
}

func (s *AuthService) Logout(
	ctx context.Context,
	refreshToken string,
) error {
	if refreshToken == "" {
		return ErrInvalidRefreshToken
	}

	err := s.refreshTokenService.RevokeRefreshToken(
		ctx,
		refreshToken,
	)

	if err != nil {
		return err
	}

	return nil
}
