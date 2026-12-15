# AuthGuard-JWT

Arrowstack portal assignment 1 — Role-Based User Authentication & JWT Microservice.

Independent educational implementation using Node.js 22.13+, built-in HTTP, SQLite and crypto; no external packages. Standalone JSON REST service. Prepared December 15, 2026, with AI assistance. Not a claim of work completed during the original internship dates.

## Run (Windows PowerShell)
```powershell
$env:JWT_SECRET = node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
$env:ADMIN_EMAIL = "admin@example.test"
$env:ADMIN_PASSWORD = "Replace-With-Your-Own-Password"
node server.js
```
Server binds to localhost:8080. Database app.db is created automatically. Use a fresh database for first admin setup. Keep secrets out of Git. Use Postman or curl to call the endpoints below.

## API
- GET /health — health check
- POST /register — JSON email, password (12–128 characters); always USER
- POST /login — JSON email, password; returns JWT and role
- GET /me — Authorization: Bearer TOKEN
- GET /admin/users — admin only


## Architecture and validation
HTTP request → JSON validation → authentication and authorization → parameterized SQLite statements → JSON response. Passwords use salted scrypt; JWT uses HS256 with 15-minute expiry. Login has a simple per-IP in-memory limit. 

## Test
Run `npm test`. See TEST_RESULTS.txt for the actual local run. The automated test exercises HTTP endpoints, not browser interaction.

## Demo
Register a user, sign in, inspect /me, demonstrate a forbidden admin request, then sign in as admin and list users. Demonstrate invalid credentials and a modified JWT being rejected.

## Limitations
Local educational MVP, not production-ready. No HTTPS termination, refresh/revocation, distributed rate limiting, formal security review, or versioned migrations. SQLite API is experimental in Node 22. No frontend required for this API demo. The PDF specifies different projects; confirm acceptance before submission.
