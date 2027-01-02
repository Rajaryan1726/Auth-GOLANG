// RefreshTokenRepository handles the storage and retrieval of refresh tokens.
package repository

import (
	"context"
	"fmt"

	"github.com/Rajaryan1726/go-auth-system/internal/models"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type RefreshTokenRepository struct {
	collection *mongo.Collection
}

func NewRefreshTokenRepository(
	db *mongo.Database,
) *RefreshTokenRepository {
	return &RefreshTokenRepository{
		collection: db.Collection("refresh_tokens"),
	}
}

// Create stores a refresh token in MongoDB.
func (r *RefreshTokenRepository) Create(
	ctx context.Context,
	token *models.RefreshToken,
) error {
	if token.ID.IsZero() {
		token.ID = bson.NewObjectID()
	}

	_, err := r.collection.InsertOne(ctx, token)
	if err != nil {
		return fmt.Errorf("failed to store refresh token: %w", err)
	}

	return nil
}

// FindByHash finds a refresh token using its hash.
func (r *RefreshTokenRepository) FindByHash(
	ctx context.Context,
	tokenHash string,
) (*models.RefreshToken, error) {
	var token models.RefreshToken

	err := r.collection.FindOne(
		ctx,
		bson.M{"token_hash": tokenHash},
	).Decode(&token)

	if err != nil {
		return nil, err
	}

	return &token, nil
}

// DeleteByHash deletes a refresh token during logout or rotation.
func (r *RefreshTokenRepository) DeleteByHash(
	ctx context.Context,
	tokenHash string,
) error {
	result, err := r.collection.DeleteOne(
		ctx,
		bson.M{"token_hash": tokenHash},
	)
	if err != nil {
		return fmt.Errorf("failed to delete refresh token: %w", err)
	}

	if result.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}

	return nil
}

// EnsureIndexes creates indexes for refresh tokens.
func (r *RefreshTokenRepository) EnsureIndexes(
	ctx context.Context,
) error {
	indexes := []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "token_hash", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		{
			Keys: bson.D{{Key: "user_id", Value: 1}},
		},
		{
			Keys:    bson.D{{Key: "expires_at", Value: 1}},
			Options: options.Index().SetExpireAfterSeconds(0),
		},
	}

	_, err := r.collection.Indexes().CreateMany(ctx, indexes)
	if err != nil {
		return fmt.Errorf("failed to create refresh token indexes: %w", err)
	}

	return nil
}

// DeleteAllByUserID revokes all refresh tokens belonging to a user.
func (r *RefreshTokenRepository) DeleteAllByUserID(
	ctx context.Context,
	userID bson.ObjectID,
) error {
	_, err := r.collection.DeleteMany(
		ctx,
		bson.M{"user_id": userID},
	)

	if err != nil {
		return fmt.Errorf("failed to revoke all refresh tokens: %w", err)
	}

	return nil
}
