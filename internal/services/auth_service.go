package services

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"time"

	"github.com/Rajaryan1726/go-auth-system/internal/models"
	"github.com/Rajaryan1726/go-auth-system/internal/repository"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrEmailAlreadyExists       = errors.New("email already registered")
	ErrInvalidInput             = errors.New("invalid registration input")
	ErrInvalidCredentials       = errors.New("invalid email or password")
	ErrEmailNotVerified         = errors.New("email not verified")
	ErrIncorrectCurrentPassword = errors.New("incorrect current password")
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
	userRepo             *repository.UserRepository
	verificationService  *VerificationService
	tokenService         *TokenService
	refreshTokenService  *RefreshTokenService
	passwordResetService *PasswordResetService
}

func NewAuthService(
	userRepo *repository.UserRepository,
	verificationService *VerificationService,
	tokenService *TokenService,
	refreshTokenService *RefreshTokenService,
	passwordResetService *PasswordResetService,
) *AuthService {
	return &AuthService{
		userRepo:             userRepo,
		verificationService:  verificationService,
		tokenService:         tokenService,
		refreshTokenService:  refreshTokenService,
		passwordResetService: passwordResetService,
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

	tokens, err := s.tokenService.GenerateTokenPair(user)
	if err != nil {
		return nil, err
	}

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

	return s.refreshTokenService.RevokeRefreshToken(
		ctx,
		refreshToken,
	)
}

func (s *AuthService) ChangePassword(
	ctx context.Context,
	userID bson.ObjectID,
	currentPassword string,
	newPassword string,
) error {
	if len(newPassword) < 8 || len(newPassword) > 72 {
		return ErrInvalidInput
	}

	if currentPassword == newPassword {
		return ErrInvalidInput
	}

	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil {
		return err
	}

	err = bcrypt.CompareHashAndPassword(
		[]byte(user.PasswordHash),
		[]byte(currentPassword),
	)
	if err != nil {
		return ErrIncorrectCurrentPassword
	}

	hashedPassword, err := bcrypt.GenerateFromPassword(
		[]byte(newPassword),
		bcrypt.DefaultCost,
	)
	if err != nil {
		return err
	}

	return s.userRepo.UpdatePassword(
		ctx,
		userID,
		string(hashedPassword),
	)
}

// RequestPasswordReset requests a password reset email.
func (s *AuthService) RequestPasswordReset(
	ctx context.Context,
	email string,
) error {
	email = strings.ToLower(strings.TrimSpace(email))

	if email == "" {
		return ErrInvalidInput
	}

	parsedEmail, err := mail.ParseAddress(email)
	if err != nil || parsedEmail.Address != email {
		return ErrInvalidInput
	}

	return s.passwordResetService.RequestPasswordReset(ctx, email)
}

// ResetPassword resets the user's password using a valid reset token.
func (s *AuthService) ResetPassword(
	ctx context.Context,
	rawToken string,
	newPassword string,
) error {
	if len(newPassword) < 8 || len(newPassword) > 72 {
		return ErrInvalidInput
	}

	// Validate the reset token.
	resetToken, err := s.passwordResetService.ValidatePasswordResetToken(
		ctx,
		rawToken,
	)
	if err != nil {
		return ErrInvalidPasswordResetToken
	}

	// Hash the new password.
	hashedPassword, err := bcrypt.GenerateFromPassword(
		[]byte(newPassword),
		bcrypt.DefaultCost,
	)
	if err != nil {
		return err
	}

	// Update the password in MongoDB.
	err = s.userRepo.UpdatePassword(
		ctx,
		resetToken.UserID,
		string(hashedPassword),
	)
	if err != nil {
		return err
	}

	// Revoke all existing refresh tokens.
	err = s.refreshTokenService.RevokeAllUserRefreshTokens(
		ctx,
		resetToken.UserID,
	)
	if err != nil {
		return err
	}

	// Delete the used password reset token.
	err = s.passwordResetService.DeletePasswordResetToken(
		ctx,
		resetToken.UserID,
	)
	if err != nil {
		return err
	}

	return nil
}

// ResendVerificationEmail requests a new verification email.
func (s *AuthService) ResendVerificationEmail(
	ctx context.Context,
	email string,
) error {
	// Normalize email.
	email = strings.TrimSpace(strings.ToLower(email))

	// Validate email.
	if _, err := mail.ParseAddress(email); err != nil {
		return ErrInvalidInput
	}

	// Delegate to VerificationService.
	return s.verificationService.ResendVerificationEmail(
		ctx,
		email,
	)
}
