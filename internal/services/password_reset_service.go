package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/Rajaryan1726/go-auth-system/internal/models"
	"github.com/Rajaryan1726/go-auth-system/internal/repository"
	"go.mongodb.org/mongo-driver/v2/bson"
)

const PasswordResetTokenDuration = 30 * time.Minute

var (
	ErrInvalidPasswordResetToken = errors.New("invalid or expired password reset token")
)

type PasswordResetService struct {
	passwordResetRepo *repository.PasswordResetRepository
	userRepo          *repository.UserRepository
	emailService      *EmailService
}

func NewPasswordResetService(
	passwordResetRepo *repository.PasswordResetRepository,
	userRepo *repository.UserRepository,
	emailService *EmailService,
) *PasswordResetService {
	return &PasswordResetService{
		passwordResetRepo: passwordResetRepo,
		userRepo:          userRepo,
		emailService:      emailService,
	}
}

// GeneratePasswordResetToken generates a secure random token.
func GeneratePasswordResetToken() (string, string, error) {
	randomBytes := make([]byte, 32)

	_, err := rand.Read(randomBytes)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate reset token: %w", err)
	}

	rawToken := base64.RawURLEncoding.EncodeToString(randomBytes)

	hash := sha256.Sum256([]byte(rawToken))
	tokenHash := hex.EncodeToString(hash[:])

	return rawToken, tokenHash, nil
}

// RequestPasswordReset generates and emails a reset token.
func (s *PasswordResetService) RequestPasswordReset(
	ctx context.Context,
	email string,
) error {
	user, err := s.userRepo.FindByEmail(ctx, email)
	if err != nil {
		// Do not reveal whether an email exists.
		return nil
	}

	rawToken, tokenHash, err := GeneratePasswordResetToken()
	if err != nil {
		return err
	}

	now := time.Now().UTC()

	resetToken := &models.PasswordResetToken{
		UserID:    user.ID,
		TokenHash: tokenHash,
		ExpiresAt: now.Add(PasswordResetTokenDuration),
		CreatedAt: now,
	}

	err = s.passwordResetRepo.CreateOrReplace(ctx, resetToken)
	if err != nil {
		return err
	}

	err = s.emailService.SendPasswordResetEmail(user.Email, rawToken)
	if err != nil {
		_ = s.passwordResetRepo.DeleteByUserID(ctx, user.ID)
		return fmt.Errorf("failed to send password reset email: %w", err)
	}

	return nil
}

// ValidatePasswordResetToken validates a reset token.
func (s *PasswordResetService) ValidatePasswordResetToken(
	ctx context.Context,
	rawToken string,
) (*models.PasswordResetToken, error) {
	if rawToken == "" {
		return nil, ErrInvalidPasswordResetToken
	}

	hash := sha256.Sum256([]byte(rawToken))
	tokenHash := hex.EncodeToString(hash[:])

	resetToken, err := s.passwordResetRepo.FindByHash(ctx, tokenHash)
	if err != nil {
		return nil, ErrInvalidPasswordResetToken
	}

	if time.Now().UTC().After(resetToken.ExpiresAt) {
		_ = s.passwordResetRepo.DeleteByUserID(ctx, resetToken.UserID)
		return nil, ErrInvalidPasswordResetToken
	}

	return resetToken, nil
}

// DeletePasswordResetToken removes a used reset token.
func (s *PasswordResetService) DeletePasswordResetToken(
	ctx context.Context,
	userID bson.ObjectID,
) error {
	return s.passwordResetRepo.DeleteByUserID(ctx, userID)
}
