
package config

import (
	"fmt"
	"os"

	"github.com/joho/godotenv"
)

type Config struct {
	Port             string
	MongoURI         string
	DBName           string
	JWTAccessSecret  string
	JWTRefreshSecret string

	SMTPHost     string
	SMTPPort     string
	SMTPUsername string
	SMTPPassword string
	SMTPFromName string
	SMTPFromEmail string

	AppBaseURL string
}

func LoadConfig() (*Config, error) {
	_ = godotenv.Load()

	cfg := &Config{
		Port:             os.Getenv("PORT"),
		MongoURI:         os.Getenv("MONGODB_URI"),
		DBName:           os.Getenv("DB_NAME"),
		JWTAccessSecret:  os.Getenv("JWT_ACCESS_SECRET"),
		JWTRefreshSecret: os.Getenv("JWT_REFRESH_SECRET"),

		SMTPHost:      os.Getenv("SMTP_HOST"),
		SMTPPort:      os.Getenv("SMTP_PORT"),
		SMTPUsername:  os.Getenv("SMTP_USERNAME"),
		SMTPPassword:  os.Getenv("SMTP_PASSWORD"),
		SMTPFromName:  os.Getenv("SMTP_FROM_NAME"),
		SMTPFromEmail: os.Getenv("SMTP_FROM_EMAIL"),

		AppBaseURL: os.Getenv("APP_BASE_URL"),
	}

	if cfg.Port == "" {
		cfg.Port = "8080"
	}

	if cfg.AppBaseURL == "" {
		cfg.AppBaseURL = "http://localhost:8080"
	}

	if cfg.MongoURI == "" ||
		cfg.DBName == "" ||
		cfg.JWTAccessSecret == "" ||
		cfg.JWTRefreshSecret == "" ||
		cfg.SMTPHost == "" ||
		cfg.SMTPPort == "" ||
		cfg.SMTPUsername == "" ||
		cfg.SMTPPassword == "" ||
		cfg.SMTPFromName == "" ||
		cfg.SMTPFromEmail == "" {
		return nil, fmt.Errorf("missing required environment variables")
	}

	return cfg, nil
}
