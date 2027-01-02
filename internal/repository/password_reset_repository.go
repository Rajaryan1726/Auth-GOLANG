package repository

import (
	"context"
	"fmt"

	"github.com/Rajaryan1726/go-auth-system/internal/models"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type PasswordResetRepository struct {
	collection *mongo.Collection
}

func NewPasswordResetRepository(db *mongo.Database) *PasswordResetRepository {
	return &PasswordResetRepository{
		collection: db.Collection("password_reset_tokens"),
	}
}

// CreateOrReplace creates a new reset token or replaces
// the existing token for the same user.
func (r *PasswordResetRepository) CreateOrReplace(
	ctx context.Context,
	token *models.PasswordResetToken,
) error {
	filter := bson.M{
		"user_id": token.UserID,
	}

	opts := options.Replace().SetUpsert(true)

	_, err := r.collection.ReplaceOne(ctx, filter, token, opts)
	if err != nil {
		return fmt.Errorf("failed to save password reset token: %w", err)
	}

	return nil
}

// FindByHash finds a password reset token using its hash.
func (r *PasswordResetRepository) FindByHash(
	ctx context.Context,
	tokenHash string,
) (*models.PasswordResetToken, error) {
	var token models.PasswordResetToken

	err := r.collection.FindOne(
		ctx,
		bson.M{"token_hash": tokenHash},
	).Decode(&token)

	if err != nil {
		return nil, err
	}

	return &token, nil
}

// DeleteByUserID deletes the reset token belonging to a user.
func (r *PasswordResetRepository) DeleteByUserID(
	ctx context.Context,
	userID bson.ObjectID,
) error {
	_, err := r.collection.DeleteOne(
		ctx,
		bson.M{"user_id": userID},
	)

	if err != nil {
		return fmt.Errorf("failed to delete password reset token: %w", err)
	}

	return nil
}

// EnsureIndexes creates indexes for password reset tokens.
func (r *PasswordResetRepository) EnsureIndexes(ctx context.Context) error {
	indexes := []mongo.IndexModel{
		{
			Keys: bson.D{
				{Key: "user_id", Value: 1},
			},
			Options: options.Index().SetUnique(true),
		},
		{
			Keys: bson.D{
				{Key: "token_hash", Value: 1},
			},
			Options: options.Index().SetUnique(true),
		},
		{
			Keys: bson.D{
				{Key: "expires_at", Value: 1},
			},
			Options: options.Index().SetExpireAfterSeconds(0),
		},
	}

	_, err := r.collection.Indexes().CreateMany(ctx, indexes)
	if err != nil {
		return fmt.Errorf("failed to create password reset indexes: %w", err)
	}

	return nil
}
