package services

import (
	"fmt"
	"time"

	"github.com/Rajaryan1726/go-auth-system/internal/config"
	"github.com/Rajaryan1726/go-auth-system/internal/models"

	"github.com/golang-jwt/jwt/v5"
)

const (
	AccessTokenDuration  = 15 * time.Minute
	RefreshTokenDuration = 7 * 24 * time.Hour
)

const (
	AccessTokenType  = "access"
	RefreshTokenType = "refresh"
)

// Custom JWT claims
type TokenClaims struct {
	UserID    string `json:"user_id"`
	Role      string `json:"role"`
	TokenType string `json:"token_type"`

	jwt.RegisteredClaims
}

// TokenPair contains both generated JWT tokens.
type TokenPair struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int64  `json:"expires_in"`
	RefreshExpiresIn int64  `json:"refresh_expires_in"`
}

type TokenService struct {
	accessSecret  string
	refreshSecret string
}

func NewTokenService(cfg *config.Config) *TokenService {
	return &TokenService{
		accessSecret:  cfg.JWTAccessSecret,
		refreshSecret: cfg.JWTRefreshSecret,
	}
}

// GenerateTokenPair generates access and refresh JWT tokens.
func (s *TokenService) GenerateTokenPair(
	user *models.User,
) (*TokenPair, error) {

	now := time.Now().UTC()

	// Generate access token
	accessClaims := TokenClaims{
		UserID:    user.ID.Hex(),
		Role:      user.Role,
		TokenType: AccessTokenType,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   user.ID.Hex(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(AccessTokenDuration)),
		},
	}

	accessToken, err := jwt.NewWithClaims(
		jwt.SigningMethodHS256,
		accessClaims,
	).SignedString([]byte(s.accessSecret))

	if err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}

	// Generate refresh token
	refreshClaims := TokenClaims{
		UserID:    user.ID.Hex(),
		Role:      user.Role,
		TokenType: RefreshTokenType,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   user.ID.Hex(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(RefreshTokenDuration)),
		},
	}

	refreshToken, err := jwt.NewWithClaims(
		jwt.SigningMethodHS256,
		refreshClaims,
	).SignedString([]byte(s.refreshSecret))

	if err != nil {
		return nil, fmt.Errorf("failed to generate refresh token: %w", err)
	}

	// Return both tokens
	return &TokenPair{
		AccessToken:      accessToken,
		RefreshToken:     refreshToken,
		TokenType:        "Bearer",
		ExpiresIn:        int64(AccessTokenDuration.Seconds()),
		RefreshExpiresIn: int64(RefreshTokenDuration.Seconds()),
	}, nil
}

// ValidateToken validates a JWT and returns its claims.
func (s *TokenService) ValidateToken(
	tokenString string,
	expectedTokenType string,
) (*TokenClaims, error) {

	// Select the appropriate secret
	var secret []byte

	switch expectedTokenType {
	case AccessTokenType:
		secret = []byte(s.accessSecret)

	case RefreshTokenType:
		secret = []byte(s.refreshSecret)

	default:
		return nil, fmt.Errorf("invalid token type")
	}

	// Parse and validate JWT
	token, err := jwt.ParseWithClaims(
		tokenString,
		&TokenClaims{},
		func(token *jwt.Token) (interface{}, error) {

			// Ensure the signing algorithm is HS256
			if token.Method != jwt.SigningMethodHS256 {
				return nil, fmt.Errorf("unexpected signing method")
			}

			return secret, nil
		},
	)

	if err != nil {
		return nil, fmt.Errorf("invalid or expired token: %w", err)
	}

	// Extract claims
	claims, ok := token.Claims.(*TokenClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid token claims")
	}

	// Ensure token type matches expected type
	if claims.TokenType != expectedTokenType {
		return nil, fmt.Errorf("incorrect token type")
	}

	return claims, nil
}
