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

var ErrInvalidVerificationToken = errors.New("invalid or expired verification token")

type VerificationService struct {
	verificationRepo *repository.VerificationRepository
	userRepo         *repository.UserRepository
	emailService     *EmailService
}

func NewVerificationService(
	verificationRepo *repository.VerificationRepository,
	userRepo *repository.UserRepository,
	emailService *EmailService,
) *VerificationService {
	return &VerificationService{
		verificationRepo: verificationRepo,
		userRepo:         userRepo,
		emailService:     emailService,
	}
}

func GenerateVerificationToken() (string, string, error) {
	randomBytes := make([]byte, 32)

	_, err := rand.Read(randomBytes)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate verification token: %w", err)
	}

	plainToken := base64.RawURLEncoding.EncodeToString(randomBytes)

	hash := sha256.Sum256([]byte(plainToken))
	tokenHash := hex.EncodeToString(hash[:])

	return plainToken, tokenHash, nil
}

func (s *VerificationService) SendVerificationEmail(
	ctx context.Context,
	userID bson.ObjectID,
	email string,
) error {
	plainToken, tokenHash, err := GenerateVerificationToken()
	if err != nil {
		return err
	}

	now := time.Now().UTC()

	verificationToken := &models.VerificationToken{
		UserID:    userID,
		TokenHash: tokenHash,
		CreatedAt: now,
		ExpiresAt: now.Add(30 * time.Minute),
	}

	err = s.verificationRepo.CreateOrReplace(ctx, verificationToken)
	if err != nil {
		return err
	}

	err = s.emailService.SendVerificationEmail(email, plainToken)
	if err != nil {
		_ = s.verificationRepo.DeleteByUserID(ctx, userID)
		return fmt.Errorf("failed to send verification email: %w", err)
	}

	return nil
}

func (s *VerificationService) VerifyEmail(
	ctx context.Context,
	plainToken string,
) error {
	hash := sha256.Sum256([]byte(plainToken))
	tokenHash := hex.EncodeToString(hash[:])

	token, err := s.verificationRepo.FindByHash(ctx, tokenHash)
	if err != nil {
		return ErrInvalidVerificationToken
	}

	if time.Now().UTC().After(token.ExpiresAt) {
		_ = s.verificationRepo.DeleteByUserID(ctx, token.UserID)
		return ErrInvalidVerificationToken
	}

	err = s.userRepo.MarkVerified(ctx, token.UserID)
	if err != nil {
		return fmt.Errorf("failed to mark user as verified: %w", err)
	}

	err = s.verificationRepo.DeleteByUserID(ctx, token.UserID)
	if err != nil {
		return fmt.Errorf("failed to delete verification token: %w", err)
	}

	return nil
}
