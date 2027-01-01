package main

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/Rajaryan1726/go-auth-system/internal/config"
	"github.com/Rajaryan1726/go-auth-system/internal/database"
	"github.com/Rajaryan1726/go-auth-system/internal/handlers"
	"github.com/Rajaryan1726/go-auth-system/internal/repository"
	"github.com/Rajaryan1726/go-auth-system/internal/routes"
	"github.com/Rajaryan1726/go-auth-system/internal/services"
)

func main() {

	// Load configuration
	cfg, err := config.LoadConfig()
	if err != nil {
		log.Fatal("Configuration error:", err)
	}

	log.Println("Application configuration loaded!")

	// Connect MongoDB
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

	// Select database
	db := client.Database(cfg.DBName)

	// Initialize repository
	userRepo := repository.NewUserRepository(db)

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)

	err = userRepo.EnsureIndexes(ctx)
	cancel()

	if err != nil {
		log.Fatal("Failed to initialize indexes:", err)
	}

	// Initialize service
	authService := services.NewAuthService(userRepo)

	// Initialize handler
	authHandler := handlers.NewAuthHandler(authService)

	// Initialize routes
	router := routes.RegisterRoutes(authHandler)

	// Start HTTP server
	server := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Println("User repository initialized!")
	log.Println("Server running on port:", cfg.Port)

	if err := server.ListenAndServe(); err != nil &&
		err != http.ErrServerClosed {
		log.Println("Server error:", err)
	}
}
