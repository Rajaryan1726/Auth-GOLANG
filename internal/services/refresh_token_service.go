// RefreshTokenService provides methods to manage refresh tokens, including storing, validating, and revoking them.
package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/Rajaryan1726/go-auth-system/internal/models"
	"github.com/Rajaryan1726/go-auth-system/internal/repository"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

var ErrInvalidRefreshToken = errors.New("invalid or expired refresh token")

type RefreshTokenService struct {
	refreshTokenRepo *repository.RefreshTokenRepository
	tokenService     *TokenService
}

func NewRefreshTokenService(
	refreshTokenRepo *repository.RefreshTokenRepository,
	tokenService *TokenService,
) *RefreshTokenService {
	return &RefreshTokenService{
		refreshTokenRepo: refreshTokenRepo,
		tokenService:     tokenService,
	}
}

// hashRefreshToken generates a SHA-256 hash of the raw refresh token.
func hashRefreshToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

// StoreRefreshToken stores the hashed refresh token in MongoDB.
func (s *RefreshTokenService) StoreRefreshToken(
	ctx context.Context,
	userID bson.ObjectID,
	rawToken string,
) error {

	now := time.Now().UTC()

	refreshToken := &models.RefreshToken{
		UserID:    userID,
		TokenHash: hashRefreshToken(rawToken),
		CreatedAt: now,
		ExpiresAt: now.Add(RefreshTokenDuration),
	}

	err := s.refreshTokenRepo.Create(ctx, refreshToken)
	if err != nil {
		return fmt.Errorf("failed to store refresh token: %w", err)
	}

	return nil
}

// ValidateRefreshToken validates the JWT and checks MongoDB storage.
func (s *RefreshTokenService) ValidateRefreshToken(
	ctx context.Context,
	rawToken string,
) (*TokenClaims, error) {

	if rawToken == "" {
		return nil, ErrInvalidRefreshToken
	}

	// Validate JWT signature, expiration and token type.
	claims, err := s.tokenService.ValidateToken(
		rawToken,
		RefreshTokenType,
	)
	if err != nil {
		return nil, ErrInvalidRefreshToken
	}

	// Hash the raw token to find its database record.
	tokenHash := hashRefreshToken(rawToken)

	storedToken, err := s.refreshTokenRepo.FindByHash(
		ctx,
		tokenHash,
	)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrInvalidRefreshToken
		}

		return nil, fmt.Errorf("failed to retrieve refresh token: %w", err)
	}

	// Check database expiration independently of JWT expiration.
	if !time.Now().UTC().Before(storedToken.ExpiresAt) {
		return nil, ErrInvalidRefreshToken
	}

	// Ensure the JWT user ID matches the stored token owner.
	userID, err := bson.ObjectIDFromHex(claims.UserID)
	if err != nil || userID != storedToken.UserID {
		return nil, ErrInvalidRefreshToken
	}

	return claims, nil
}

// RevokeRefreshToken deletes a refresh token from MongoDB.
func (s *RefreshTokenService) RevokeRefreshToken(
	ctx context.Context,
	rawToken string,
) error {

	if rawToken == "" {
		return ErrInvalidRefreshToken
	}

	err := s.refreshTokenRepo.DeleteByHash(
		ctx,
		hashRefreshToken(rawToken),
	)

	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return ErrInvalidRefreshToken
		}

		return fmt.Errorf("failed to revoke refresh token: %w", err)
	}

	return nil
}

// RevokeAllUserRefreshTokens revokes every refresh token belonging to a user.
func (s *RefreshTokenService) RevokeAllUserRefreshTokens(
	ctx context.Context,
	userID bson.ObjectID,
) error {
	err := s.refreshTokenRepo.DeleteAllByUserID(ctx, userID)
	if err != nil {
		return fmt.Errorf("failed to revoke user's refresh tokens: %w", err)
	}

	return nil
}
