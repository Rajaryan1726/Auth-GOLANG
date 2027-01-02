package repository

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/Rajaryan1726/go-auth-system/internal/models"
	"time"
)

type UserRepository struct {
	collection *mongo.Collection
}

func NewUserRepository(db *mongo.Database) *UserRepository {
	return &UserRepository{
		collection: db.Collection("users"),
	}
}

// CreateUser inserts a new user into MongoDB.
func (r *UserRepository) CreateUser(
	ctx context.Context,
	user *models.User,
) error {

	if user.ID.IsZero() {
		user.ID = bson.NewObjectID()
	}

	_, err := r.collection.InsertOne(ctx, user)

	if err != nil {
		return fmt.Errorf("failed to create user: %w", err)
	}

	return nil
}

// FindByEmail retrieves a user using their email address.
func (r *UserRepository) FindByEmail(
	ctx context.Context,
	email string,
) (*models.User, error) {

	var user models.User

	err := r.collection.FindOne(
		ctx,
		bson.M{"email": email},
	).Decode(&user)

	if err != nil {
		return nil, err
	}

	return &user, nil
}

// EnsureIndexes creates database indexes.
func (r *UserRepository) EnsureIndexes(
	ctx context.Context,
) error {

	index := mongo.IndexModel{
		Keys: bson.D{
			{Key: "email", Value: 1},
		},
		Options: options.Index().SetUnique(true),
	}

	_, err := r.collection.Indexes().CreateOne(ctx, index)

	if err != nil {
		return fmt.Errorf("failed to create user indexes: %w", err)
	}

	return nil
}

// For User Verification

func (r *UserRepository) MarkVerified(
	ctx context.Context,
	userID bson.ObjectID,
) error {
	result, err := r.collection.UpdateOne(
		ctx,
		bson.M{"_id": userID},
		bson.M{
			"$set": bson.M{
				"is_verified": true,
				"updated_at":  time.Now().UTC(),
			},
		},
	)

	if err != nil {
		return fmt.Errorf("failed to verify user: %w", err)
	}

	if result.MatchedCount == 0 {
		return fmt.Errorf("user not found")
	}

	return nil
}

// FindByID retrieves a user by their unique ID.

func (r *UserRepository) FindByID(
	ctx context.Context,
	userID bson.ObjectID,
) (*models.User, error) {

	var user models.User

	err := r.collection.FindOne(
		ctx,
		bson.M{"_id": userID},
	).Decode(&user)

	if err != nil {
		return nil, err
	}

	return &user, nil
}

// UpdatePassword updates the user's password hash.
func (r *UserRepository) UpdatePassword(
	ctx context.Context,
	userID bson.ObjectID,
	passwordHash string,
) error {

	result, err := r.collection.UpdateOne(
		ctx,
		bson.M{"_id": userID},
		bson.M{
			"$set": bson.M{
				"password_hash": passwordHash,
				"updated_at":    time.Now().UTC(),
			},
		},
	)

	if err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}

	if result.MatchedCount == 0 {
		return fmt.Errorf("user not found")
	}

	return nil
}
