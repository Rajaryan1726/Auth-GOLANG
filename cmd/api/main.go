
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/Rajaryan1726/go-auth-system/internal/config"
	"github.com/Rajaryan1726/go-auth-system/internal/database"
)

func main() {

	// Load application configuration
	cfg, err := config.LoadConfig()
	if err != nil {
		log.Fatal("Configuration error:", err)
	}

	fmt.Println("Application configuration loaded!")

	// Connect to MongoDB
	client, err := database.ConnectMongoDB(cfg.MongoURI)
	if err != nil {
		log.Fatal(err)
	}

	// Disconnect when application exits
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

	fmt.Println("Database selected:", db.Name())
	fmt.Println("Authentication backend is running!")
}
