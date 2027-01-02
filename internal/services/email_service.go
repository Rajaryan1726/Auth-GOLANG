package services

import (
	"fmt"
	"html"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"

	"github.com/Rajaryan1726/go-auth-system/internal/config"
)

type EmailService struct {
	host     string
	port     string
	username string
	password string

	fromName   string
	fromEmail  string
	appBaseURL string
}

func NewEmailService(cfg *config.Config) *EmailService {
	return &EmailService{
		host:       cfg.SMTPHost,
		port:       cfg.SMTPPort,
		username:   cfg.SMTPUsername,
		password:   cfg.SMTPPassword,
		fromName:   cfg.SMTPFromName,
		fromEmail:  cfg.SMTPFromEmail,
		appBaseURL: strings.TrimRight(cfg.AppBaseURL, "/"),
	}
}

// SendVerificationEmail sends an email verification link.
func (s *EmailService) SendVerificationEmail(
	toEmail string,
	token string,
) error {
	recipient, err := mail.ParseAddress(toEmail)
	if err != nil {
		return fmt.Errorf("invalid recipient email: %w", err)
	}

	sender := (&mail.Address{
		Name:    s.fromName,
		Address: s.fromEmail,
	}).String()

	verificationURL := s.appBaseURL +
		"/api/v1/auth/verify-email?token=" +
		url.QueryEscape(token)

	subject := "Verify Your Email Address"

	body := fmt.Sprintf(`
		<html>
		<body>
			<h2>Welcome to Go Auth System!</h2>
			<p>Thank you for registering.</p>
			<p>Please click the button below to verify your email address:</p>

			<a href="%s"
			   style="display:inline-block;padding:12px 20px;
			   background-color:#2563eb;color:white;
			   text-decoration:none;border-radius:5px;">
			   Verify Email
			</a>

			<p>If the button doesn't work, use this link:</p>
			<p>%s</p>

			<p>This verification link should only be used once.</p>
		</body>
		</html>
	`,
		html.EscapeString(verificationURL),
		html.EscapeString(verificationURL),
	)

	message := []byte(
		"From: " + sender + "\r\n" +
			"To: " + recipient.String() + "\r\n" +
			"Subject: " + subject + "\r\n" +
			"MIME-Version: 1.0\r\n" +
			"Content-Type: text/html; charset=UTF-8\r\n" +
			"\r\n" +
			body,
	)

	smtpAddress := net.JoinHostPort(s.host, s.port)

	auth := smtp.PlainAuth(
		"",
		s.username,
		s.password,
		s.host,
	)

	err = smtp.SendMail(
		smtpAddress,
		auth,
		s.fromEmail,
		[]string{recipient.Address},
		message,
	)

	if err != nil {
		return fmt.Errorf("failed to send verification email: %w", err)
	}

	return nil
}

// SendPasswordResetEmail sends a password reset link.
func (s *EmailService) SendPasswordResetEmail(
	toEmail string,
	token string,
) error {
	recipient, err := mail.ParseAddress(toEmail)
	if err != nil {
		return fmt.Errorf("invalid recipient email: %w", err)
	}

	sender := (&mail.Address{
		Name:    s.fromName,
		Address: s.fromEmail,
	}).String()

	resetURL := s.appBaseURL +
		"/api/v1/auth/reset-password?token=" +
		url.QueryEscape(token)

	subject := "Reset Your Password"

	body := fmt.Sprintf(`
		<html>
		<body>
			<h2>Password Reset Request</h2>

			<p>We received a request to reset your password.</p>

			<p>Click the button below to reset your password:</p>

			<a href="%s"
			   style="display:inline-block;padding:12px 20px;
			   background-color:#2563eb;color:white;
			   text-decoration:none;border-radius:5px;">
			   Reset Password
			</a>

			<p>If the button doesn't work, use this link:</p>

			<p>%s</p>

			<p>This link will expire in 30 minutes.</p>

			<p>If you did not request a password reset,
			   you can safely ignore this email.</p>
		</body>
		</html>
	`,
		html.EscapeString(resetURL),
		html.EscapeString(resetURL),
	)

	message := []byte(
		"From: " + sender + "\r\n" +
			"To: " + recipient.String() + "\r\n" +
			"Subject: " + subject + "\r\n" +
			"MIME-Version: 1.0\r\n" +
			"Content-Type: text/html; charset=UTF-8\r\n" +
			"\r\n" +
			body,
	)

	smtpAddress := net.JoinHostPort(s.host, s.port)

	auth := smtp.PlainAuth(
		"",
		s.username,
		s.password,
		s.host,
	)

	err = smtp.SendMail(
		smtpAddress,
		auth,
		s.fromEmail,
		[]string{recipient.Address},
		message,
	)

	if err != nil {
		return fmt.Errorf("failed to send password reset email: %w", err)
	}

	return nil
}
