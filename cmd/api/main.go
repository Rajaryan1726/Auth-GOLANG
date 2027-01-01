package main

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/Rajaryan1726/go-auth-system/internal/config"
	"github.com/Rajaryan1726/go-auth-system/internal/database"
	"github.com/Rajaryan1726/go-auth-system/internal/handlers"
	"github.com/Rajaryan1726/go-auth-system/internal/middleware"
	"github.com/Rajaryan1726/go-auth-system/internal/repository"
	"github.com/Rajaryan1726/go-auth-system/internal/routes"
	"github.com/Rajaryan1726/go-auth-system/internal/services"
)

func main() {
	// Load application configuration.
	cfg, err := config.LoadConfig()
	if err != nil {
		log.Fatal("Configuration error:", err)
	}

	log.Println("Application configuration loaded!")

	// Connect to MongoDB Atlas.
	client, err := database.ConnectMongoDB(cfg.MongoURI)
	if err != nil {
		log.Fatal(err)
	}

	defer func() {
		ctx, cancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cancel()

		if err := client.Disconnect(ctx); err != nil {
			log.Println("MongoDB disconnect error:", err)
		}
	}()

	db := client.Database(cfg.DBName)

	// Initialize repositories.
	userRepo := repository.NewUserRepository(db)
	verificationRepo := repository.NewVerificationRepository(db)
	refreshTokenRepo := repository.NewRefreshTokenRepository(db)

	// Initialize MongoDB indexes.
	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)

	if err := userRepo.EnsureIndexes(ctx); err != nil {
		cancel()
		log.Fatal("Failed to initialize user indexes:", err)
	}

	if err := verificationRepo.EnsureIndexes(ctx); err != nil {
		cancel()
		log.Fatal("Failed to initialize verification indexes:", err)
	}

	if err := refreshTokenRepo.EnsureIndexes(ctx); err != nil {
		cancel()
		log.Fatal("Failed to initialize refresh token indexes:", err)
	}

	cancel()

	log.Println("MongoDB indexes initialized successfully!")

	// Initialize services.
	emailService := services.NewEmailService(cfg)

	tokenService := services.NewTokenService(cfg)

	verificationService := services.NewVerificationService(
		verificationRepo,
		userRepo,
		emailService,
	)

	refreshTokenService := services.NewRefreshTokenService(
		refreshTokenRepo,
		tokenService,
	)

	authService := services.NewAuthService(
		userRepo,
		verificationService,
		tokenService,
		refreshTokenService,
	)

	// Initialize handlers.
	authHandler := handlers.NewAuthHandler(authService)

	profileHandler := handlers.NewProfileHandler(userRepo)

	// Initialize middleware.
	authMiddleware := middleware.NewAuthMiddleware(tokenService)

	logoutHandler := handlers.NewLogoutHandler(authService)

	// Initialize routes.
	router := routes.RegisterRoutes(
		authHandler,
		profileHandler,
		logoutHandler,
		authMiddleware,
	)
	// Start HTTP server.
	server := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Println("Server running on port:", cfg.Port)

	if err := server.ListenAndServe(); err != nil &&
		err != http.ErrServerClosed {
		log.Fatal("Server error:", err)
	}
}
