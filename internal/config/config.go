
package config

import (
	"fmt"
	"os"

	"github.com/joho/godotenv"
)

type Config struct {
	Port            string
	MongoURI        string
	DBName          string
	JWTAccessSecret string
	JWTRefreshSecret string
}

func LoadConfig() (*Config, error) {

	// Load environment variables
	_ = godotenv.Load()

	cfg := &Config{
		Port:             os.Getenv("PORT"),
		MongoURI:         os.Getenv("MONGODB_URI"),
		DBName:           os.Getenv("DB_NAME"),
		JWTAccessSecret:  os.Getenv("JWT_ACCESS_SECRET"),
		JWTRefreshSecret: os.Getenv("JWT_REFRESH_SECRET"),
	}

	if cfg.Port == "" {
		cfg.Port = "8080"
	}

	if cfg.MongoURI == "" ||
		cfg.DBName == "" ||
		cfg.JWTAccessSecret == "" ||
		cfg.JWTRefreshSecret == "" {
		return nil, fmt.Errorf("missing required environment variables")
	}

	return cfg, nil
}
