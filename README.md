# Go Authentication System

A secure, backend authentication system built using **Go (Golang), MongoDB Atlas, JWT, and SMTP**.

This project focuses on implementing authentication and authorization from scratch while following a clean, modular backend architecture.

The system provides user registration, email verification, JWT-based authentication, password management, and token revocation.

> **Project Status:** Under Development 🚧

---

## 🚀 Features

### 1. User Authentication

- User registration.
- Secure password hashing using bcrypt.
- User login with email and password.
- Email verification during registration.
- Resend verification email.
- Login restricted to verified users.

### 2. JWT Authentication

- JWT access token generation.
- JWT refresh token generation.
- Separate secrets for access and refresh tokens.
- Access token expiration: 15 minutes.
- Refresh token expiration: 7 days.
- Bearer token authentication.
- Protected API routes.
- Refresh token storage in MongoDB.
- Refresh token revocation during logout.

### 3. Password Management

- Change password for authenticated users.
- Forgot password functionality.
- Password reset through email.
- Secure password reset token generation.
- SHA-256 hashing of reset tokens before database storage.
- Password reset token expiration: 30 minutes.
- Revoke existing refresh tokens after password reset.

### 4. Email Verification

- Verification emails using Mailtrap SMTP.
- Cryptographically secure verification tokens.
- SHA-256 token hashing.
- Verification token expiration: 30 minutes.
- Resend verification email functionality.
- Automatic replacement of previous verification tokens.

### 5. Database Management

- MongoDB Atlas integration.
- Separate collections for users, verification tokens, refresh tokens, and password reset tokens.
- Unique indexes for important fields.
- TTL indexes for automatic expiration of temporary tokens.

---

## 🛠️ Tech Stack

| Technology | Purpose |
|---|---|
| Go (Golang) | Backend programming language |
| Chi | HTTP router |
| MongoDB Atlas | Database |
| MongoDB Go Driver v2 | Database connectivity |
| JWT | Authentication and authorization |
| bcrypt | Password hashing |
| SHA-256 | Secure token hashing |
| Mailtrap | Email testing and SMTP |
| Postman | API testing |
| dotenv | Environment configuration |

---

## 📁 Project Structure

```text
go-auth-system/
│
├── cmd/
│   └── api/
│       └── main.go
│
├── internal/
│   │
│   ├── config/
│   │   └── config.go
│   │
│   ├── database/
│   │   └── mongodb.go
│   │
│   ├── models/
│   │   ├── user.go
│   │   ├── verification_token.go
│   │   ├── refresh_token.go
│   │   └── password_reset_token.go
│   │
│   ├── repository/
│   │   ├── user_repository.go
│   │   ├── verification_repository.go
│   │   ├── refresh_token_repository.go
│   │   └── password_reset_repository.go
│   │
│   ├── services/
│   │   ├── auth_service.go
│   │   ├── email_service.go
│   │   ├── token_service.go
│   │   ├── verification_service.go
│   │   ├── refresh_token_service.go
│   │   └── password_reset_service.go
│   │
│   ├── handlers/
│   │   ├── auth_handler.go
│   │   ├── profile_handler.go
│   │   ├── logout_handler.go
│   │   ├── change_password_handler.go
│   │   └── password_reset_handler.go
│   │
│   ├── middleware/
│   │   └── auth_middleware.go
│   │
│   ├── routes/
│   │   └── routes.go
│   │
│   └── utils/
│
├── tests/
│
├── .env
├── .env.example
├── .gitignore
├── go.mod
├── go.sum
└── README.md
```

---

## ⚙️ Getting Started

### Prerequisites

Make sure you have installed:

- Go 1.22 or later.
- MongoDB Atlas account.
- Mailtrap account.
- Postman.
- Git.

### 1. Clone the Repository

```bash
git clone https://github.com/Rajaryan1726/go-auth-system.git
```

Navigate into the project:

```bash
cd go-auth-system
```

### 2. Install Dependencies

```bash
go mod tidy
```

### 3. Configure Environment Variables

Create a `.env` file in the root directory.

```env
# Application
PORT=8080
APP_BASE_URL=http://localhost:8080

# MongoDB
MONGO_URI=your_mongodb_atlas_connection_string
DB_NAME=go_auth_db

# JWT
JWT_ACCESS_SECRET=your_access_token_secret
JWT_REFRESH_SECRET=your_refresh_token_secret

# SMTP / Mailtrap
SMTP_HOST=your_smtp_host
SMTP_PORT=your_smtp_port
SMTP_USERNAME=your_smtp_username
SMTP_PASSWORD=your_smtp_password

SMTP_FROM_NAME=Go Authentication System
SMTP_FROM_EMAIL=your_verified_sender_email
```

**Important:**

- Replace all placeholder values with your actual credentials.
- Use different, strong secrets for access and refresh tokens.
- Never commit your `.env` file to GitHub.
- Keep `.env.example` free of real credentials.

### 4. Run the Application

```bash
go run cmd/api/main.go
```

Expected output:

```text
Application configuration loaded!
Successfully connected to MongoDB Atlas!
MongoDB indexes initialized successfully!
Server running on port: 8080
```

### 5. Health Check

Open:

```http
GET http://localhost:8080/health
```

Expected response:

```text
Server is running
```

---

## 📡 API Endpoints

Base URL:

```text
http://localhost:8080/api/v1
```

### Authentication Endpoints

| Method | Endpoint | Description | Authentication |
|---|---|---|---|
| POST | `/auth/register` | Register a new user | Public |
| GET | `/auth/verify-email` | Verify user email | Public |
| POST | `/auth/resend-verification` | Resend verification email | Public |
| POST | `/auth/login` | Authenticate user | Public |
| POST | `/auth/logout` | Logout and revoke refresh token | Public route |
| POST | `/auth/change-password` | Change existing password | Required |
| POST | `/auth/forgot-password` | Request password reset | Public |
| POST | `/auth/reset-password` | Reset password using token | Public |

### User Endpoints

| Method | Endpoint | Description | Authentication |
|---|---|---|---|
| GET | `/users/profile` | Retrieve authenticated user's profile | Required |

---

## 🧪 API Usage Examples

### 1. Register User

**Endpoint:**

```http
POST /api/v1/auth/register
```

**Request Body:**

```json
{
    "name": "Raj Aryan",
    "email": "raj@example.com",
    "password": "Password@123"
}
```

After registration, the user receives an email verification link.

### 2. Verify Email

**Endpoint:**

```http
GET /api/v1/auth/verify-email?token=YOUR_VERIFICATION_TOKEN
```

The verification token is extracted from the email.

### 3. Login

**Endpoint:**

```http
POST /api/v1/auth/login
```

**Request Body:**

```json
{
    "email": "raj@example.com",
    "password": "Password@123"
}
```

**Successful Response:**

```json
{
    "message": "Login successful",
    "access_token": "YOUR_ACCESS_TOKEN",
    "refresh_token": "YOUR_REFRESH_TOKEN",
    "token_type": "Bearer",
    "expires_in": 900,
    "refresh_expires_in": 604800,
    "user": {
        "id": "USER_ID",
        "name": "Raj Aryan",
        "email": "raj@example.com",
        "role": "user",
        "is_verified": true
    }
}
```

### 4. Access Protected Profile

**Endpoint:**

```http
GET /api/v1/users/profile
```

**Authorization Header:**

```http
Authorization: Bearer YOUR_ACCESS_TOKEN
```

### 5. Forgot Password

**Endpoint:**

```http
POST /api/v1/auth/forgot-password
```

**Request Body:**

```json
{
    "email": "raj@example.com"
}
```

A password reset email is sent if the account exists.

### 6. Reset Password

**Endpoint:**

```http
POST /api/v1/auth/reset-password
```

**Request Body:**

```json
{
    "token": "YOUR_PASSWORD_RESET_TOKEN",
    "new_password": "NewPassword@123"
}
```

After a successful reset, existing refresh tokens are revoked.

### 7. Resend Verification Email

**Endpoint:**

```http
POST /api/v1/auth/resend-verification
```

**Request Body:**

```json
{
    "email": "raj@example.com"
}
```

A new verification email is sent if the account exists and is not verified.

---

## 🔐 Authentication Architecture

The project follows a layered architecture.

```text
                 Client / Postman
                        |
                        v
                   HTTP Router
                     (Chi)
                        |
                        v
                    Handlers
                        |
                        v
                     Services
                        |
              +---------+---------+
              |                   |
              v                   v
          Repository          Email Service
              |
              v
          MongoDB Atlas
```

### Layer Responsibilities

**Handlers**
- Receive HTTP requests.
- Decode JSON request bodies.
- Call service methods.
- Return appropriate HTTP responses.

**Services**
- Implement business logic.
- Validate authentication operations.
- Generate and validate tokens.
- Handle password hashing.
- Coordinate email verification and password resets.

**Repositories**
- Handle MongoDB database operations.
- Store and retrieve users.
- Manage verification, refresh, and password reset tokens.

**Middleware**
- Extract Bearer access tokens.
- Validate JWT signatures and expiration.
- Protect authenticated endpoints.

---

## 🔑 Token Strategy

The project uses two types of JWT tokens.

| Property | Access Token | Refresh Token |
|---|---|---|
| Purpose | Access protected APIs | Maintain authentication sessions |
| Expiration | 15 minutes | 7 days |
| Secret | JWT_ACCESS_SECRET | JWT_REFRESH_SECRET |
| Algorithm | HS256 | HS256 |
| Storage | Client-side | MongoDB stores token hash |

Refresh tokens are hashed using SHA-256 before being stored in MongoDB.

This means the raw refresh token is not stored in the database.

---

## 🗄️ MongoDB Collections

The application currently uses four main collections.

| Collection | Purpose |
|---|---|
| `users` | Stores user account information |
| `verification_tokens` | Stores email verification token hashes |
| `refresh_tokens` | Stores refresh token hashes |
| `password_reset_tokens` | Stores password reset token hashes |

TTL indexes are configured for temporary token expiration.

---

## 🧪 Testing

API testing is performed using Postman.

The following scenarios have been tested:

- User registration.
- Password hashing.
- Email verification.
- Login with verified and unverified accounts.
- JWT access token authentication.
- Protected profile access.
- Logout.
- Change password.
- Forgot password.
- Reset password.
- Reusing an expired or consumed password reset token.
- Resending verification emails.

---

## 🚧 Upcoming Improvements

The project is still under development.

Planned improvements include:

- [ ] Rate limiting for authentication endpoints.
- [ ] Brute-force protection for login.
- [ ] Improved request validation.
- [ ] Stronger token lifecycle and single-use token handling.
- [ ] Automated unit tests.
- [ ] Integration tests.
- [ ] Swagger / OpenAPI documentation.
- [ ] Structured logging.
- [ ] Graceful HTTP server shutdown.
- [ ] Docker containerization.
- [ ] CI/CD pipeline.
- [ ] Cloud deployment.

---

## 🎯 Project Goals

The main objective of this project is to understand and implement backend authentication using Go while following proper software engineering practices.

The project focuses on:

- Understanding Go backend development.
- Building RESTful APIs.
- Implementing JWT authentication.
- Working with MongoDB.
- Understanding middleware.
- Designing layered backend architecture.
- Implementing secure password management.
- Handling email-based authentication workflows.

---

## 👨‍💻 Author

**Raj Aryan**

B.Tech Computer Science and Engineering

GitHub: [@Rajaryan1726](https://github.com/Rajaryan1726)

---

## 📄 License

This project is developed for educational and learning purposes.