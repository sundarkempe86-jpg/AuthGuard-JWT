# AuthGuard-JWT — Role-Based Authentication Service

A standalone educational REST authentication service with user registration, login, JWT protection and role-based access control.

**Assignment:** Arrowstack Full Stack Development — Portal Task 1  
**Prepared:** December 15, 2026, with AI assistance. This is not a claim of work completed during the original October–November internship period.

## Features

- New accounts receive the USER role
- Email/password login and signed JWT access tokens
- ADMIN-only user listing
- Authenticated `/me` endpoint
- Salted `scrypt` password hashing
- Login attempt limiting per IP address (in memory)
- Parameterized SQLite statements and basic input validation
- Small browser demo for registration, login, current user and admin request

## Technology

Node.js **22.13+**, built-in HTTP, crypto and SQLite APIs, HTML/CSS/JavaScript browser demo. No third-party runtime dependencies.

## Run locally (Windows PowerShell)

```powershell
git clone https://github.com/sundarkempe86-jpg/AuthGuard-JWT.git
cd AuthGuard-JWT

$env:JWT_SECRET = node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
$env:ADMIN_EMAIL = "admin@example.test"
$env:ADMIN_PASSWORD = "Choose-A-Strong-Unique-Password"
$env:PORT = "8080"

npm start
```

Open **http://127.0.0.1:8080**. The SQLite database `app.db` is created automatically. Keep the secret, demo passwords and database out of version control.

## REST API

| Method | Route | Function |
|---|---|---|
| GET | `/health` | Service health |
| POST | `/register` | Create a USER account |
| POST | `/login` | Return JWT and role |
| GET | `/me` | Authenticated user details |
| GET | `/admin/users` | ADMIN-only user list |

Registration requires a valid email and a password of 12–128 characters. Protected routes use `Authorization: Bearer <JWT>`. JWTs are signed using HS256 with a 15-minute expiration.

**Expected demonstration:** A normal USER requesting `/admin/users` receives **403 Forbidden**. This is correct authorization behavior, not an application failure.

## Run automated tests

```powershell
npm test
```

See `TEST_RESULTS.txt` for the recorded API test output. Browser/UI automation has not been completed.

## Demo steps

1. Register a new user.
2. Login and call `/me`.
3. Call `/admin/users` using that USER token to show the expected 403 response.
4. Login with the bootstrap admin account and call `/admin/users`.
5. Show invalid credentials and an altered JWT being rejected.

## Limitations

Local educational MVP, not a production-ready identity platform. No HTTPS termination, token refresh/revocation, distributed rate limiting, formal security audit or versioned schema migrations. SQLite is accessed using Node's experimental built-in API. The original Arrowstack PDF and portal list different project assignments; confirm acceptance.

## Attribution

Developed as a standalone educational project with AI assistance in December 2026.
