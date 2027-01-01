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

func (s *EmailService) SendVerificationEmail(toEmail, token string) error {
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
