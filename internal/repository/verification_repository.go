package repository

import (
	"context"
	"fmt"

	"github.com/Rajaryan1726/go-auth-system/internal/models"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type VerificationRepository struct {
	collection *mongo.Collection
}

func NewVerificationRepository(db *mongo.Database) *VerificationRepository {
	return &VerificationRepository{
		collection: db.Collection("verification_tokens"),
	}
}

// CreateOrReplace replaces the existing verification token for a user.
// If no token exists, it creates a new document.
func (r *VerificationRepository) CreateOrReplace(
	ctx context.Context,
	token *models.VerificationToken,
) error {
	filter := bson.M{"user_id": token.UserID}

	opts := options.Replace().SetUpsert(true)

	_, err := r.collection.ReplaceOne(ctx, filter, token, opts)
	if err != nil {
		return fmt.Errorf("failed to save verification token: %w", err)
	}

	return nil
}

// FindByHash finds a verification token using its SHA-256 hash.
func (r *VerificationRepository) FindByHash(
	ctx context.Context,
	tokenHash string,
) (*models.VerificationToken, error) {
	var token models.VerificationToken

	err := r.collection.FindOne(
		ctx,
		bson.M{"token_hash": tokenHash},
	).Decode(&token)

	if err != nil {
		return nil, err
	}

	return &token, nil
}

// DeleteByUserID deletes the verification token belonging to a user.
func (r *VerificationRepository) DeleteByUserID(
	ctx context.Context,
	userID bson.ObjectID,
) error {
	_, err := r.collection.DeleteOne(
		ctx,
		bson.M{"user_id": userID},
	)

	if err != nil {
		return fmt.Errorf("failed to delete verification token: %w", err)
	}

	return nil
}

// EnsureIndexes creates indexes for verification token operations.
func (r *VerificationRepository) EnsureIndexes(ctx context.Context) error {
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
		return fmt.Errorf("failed to create verification token indexes: %w", err)
	}

	return nil
}
