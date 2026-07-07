# Secure Login System

A Flask web app implementing secure user registration and authentication.

## Features

- **Hashed passwords** — bcrypt (12 rounds) with per-password random salts. Plaintext passwords are never stored.
- **Input validation** — email format checking and password strength rules (10+ chars, upper/lowercase, digit, special character).
- **SQL injection protection** — all database access goes through SQLAlchemy's ORM, which parameterizes queries automatically; user input is never concatenated into raw SQL.
- **Session management** — HttpOnly + SameSite cookies, 30-minute session expiry, and a logout route that clears the session.
- **Account lockout** — after 5 failed login attempts, the account is locked for 15 minutes (basic brute-force protection).
- **Optional Two-Factor Authentication (2FA)** — TOTP-based (compatible with Google Authenticator, Authy, etc.), with QR code enrollment.

## Files

| File | Purpose |
|---|---|
| `app.py` | Main Flask application: routes, models, validation, hashing, 2FA logic. |
| `templates/` | HTML templates (register, login, dashboard, 2FA setup/verify). |
| `requirements.txt` | Python dependencies. |

## Setup

```bash
pip install -r requirements.txt
python app.py
```

Then visit **http://127.0.0.1:5000**. A local SQLite database (`users.db`) is created automatically on first run.

## Usage walkthrough

1. **Register** at `/register` with an email + a password meeting the strength requirements.
2. **Log in** at `/login`.
3. From the **dashboard**, click **Enable 2FA** to scan a QR code with an authenticator app and confirm with the 6-digit code.
4. Once 2FA is enabled, future logins will prompt for a 6-digit code at `/verify-2fa` after the password step.
5. **Log out** at any time via the dashboard button — this clears the session.

## Security notes / what to change for production

- Set a persistent `SECRET_KEY` via an environment variable (currently falls back to a randomly generated one, which invalidates sessions on restart).
- Enable `SESSION_COOKIE_SECURE = True` once served over HTTPS.
- Swap SQLite for a production database (Postgres/MySQL) — the SQLAlchemy ORM code doesn't need to change.
- Add rate-limiting by IP address (e.g. with Flask-Limiter) in addition to the existing per-account lockout, to slow down distributed brute-force attempts.
- Consider adding CSRF tokens (e.g. Flask-WTF) to all forms for defense-in-depth, since this demo relies on `SameSite=Lax` cookies as the primary CSRF mitigation.
- Add email verification on registration in a real deployment.

## How each requirement is met

| Requirement | Implementation |
|---|---|
| Hashed passwords (bcrypt/Argon2) | `bcrypt.hashpw` / `bcrypt.checkpw` in `app.py` |
| Input validation | `is_valid_email()` and `password_strength_errors()` |
| SQL injection protection | SQLAlchemy ORM (`User.query.filter_by(...)`, `db.session.add(...)`) — no raw/concatenated SQL anywhere |
| Session management + logout | Flask `session`, `login_required` decorator, `/logout` route |
| Optional 2FA | `pyotp` (TOTP) + `qrcode` for QR-based enrollment, `/setup-2fa`, `/verify-2fa`, `/disable-2fa` |
