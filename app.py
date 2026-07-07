"""
Secure Login System
--------------------
A Flask web app implementing:
  - User registration & login with bcrypt-hashed passwords
  - Input validation (email format, password strength)
  - Protection from SQL injection (SQLAlchemy ORM w/ parameterized queries)
  - Session management with logout
  - Optional Two-Factor Authentication (TOTP, e.g. Google Authenticator)

Run with:
    python app.py
Then visit http://127.0.0.1:5000
"""

import os
import re
import io
import base64
import secrets
from datetime import datetime, timedelta

import bcrypt
import pyotp
import qrcode
from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.exc import IntegrityError

# ---------------------------------------------------------------------------
# App configuration
# ---------------------------------------------------------------------------

app = Flask(__name__)

# In production, set SECRET_KEY via an environment variable -- never hardcode it.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///users.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# Session hardening
app.config["SESSION_COOKIE_HTTPONLY"] = True      # JS cannot read the cookie
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"     # CSRF mitigation
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
# app.config["SESSION_COOKIE_SECURE"] = True      # enable when serving over HTTPS

db = SQLAlchemy(app)

MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


# ---------------------------------------------------------------------------
# Database model
# ---------------------------------------------------------------------------

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    totp_secret = db.Column(db.String(32), nullable=True)      # set once 2FA is enabled
    totp_enabled = db.Column(db.Boolean, default=False)
    failed_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def is_valid_email(email):
    return bool(EMAIL_REGEX.match(email)) and len(email) <= 255


def password_strength_errors(password):
    """Returns a list of validation errors; empty list means the password is OK."""
    errors = []
    if len(password) < 10:
        errors.append("Password must be at least 10 characters long.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must include at least one lowercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password must include at least one digit.")
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        errors.append("Password must include at least one special character.")
    return errors


def hash_password(password: str) -> str:
    # bcrypt automatically generates and stores a random salt in the hash
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def login_required(view_func):
    """Simple decorator to protect routes that require an authenticated session."""
    from functools import wraps

    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapper


# ---------------------------------------------------------------------------
# Routes: registration
# ---------------------------------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        errors = []
        if not is_valid_email(email):
            errors.append("Please enter a valid email address.")
        if password != confirm:
            errors.append("Passwords do not match.")
        errors.extend(password_strength_errors(password))

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html", email=email)

        # SQLAlchemy ORM uses parameterized queries under the hood --
        # user input is never concatenated into raw SQL, preventing injection.
        new_user = User(email=email, password_hash=hash_password(password))
        try:
            db.session.add(new_user)
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("An account with that email already exists.", "error")
            return render_template("register.html", email=email)

        flash("Account created successfully! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html", email="")


# ---------------------------------------------------------------------------
# Routes: login (with account lockout + optional 2FA)
# ---------------------------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = User.query.filter_by(email=email).first()  # safe: parameterized query

        if user and user.locked_until and user.locked_until > datetime.utcnow():
            remaining = int((user.locked_until - datetime.utcnow()).total_seconds() // 60) + 1
            flash(f"Account temporarily locked. Try again in {remaining} minute(s).", "error")
            return render_template("login.html", email=email)

        if user and verify_password(password, user.password_hash):
            user.failed_attempts = 0
            user.locked_until = None
            db.session.commit()

            if user.totp_enabled:
                # Stash a pending login; require the TOTP code before granting a session
                session["pending_user_id"] = user.id
                return redirect(url_for("verify_2fa"))

            session.permanent = True
            session["user_id"] = user.id
            flash("Logged in successfully.", "success")
            return redirect(url_for("dashboard"))

        # Invalid credentials -- track failed attempts against the *found* user
        # (a real-world system should also rate-limit by IP to slow down
        # username enumeration).
        if user:
            user.failed_attempts = (user.failed_attempts or 0) + 1
            if user.failed_attempts >= MAX_LOGIN_ATTEMPTS:
                user.locked_until = datetime.utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
                flash(f"Too many failed attempts. Account locked for {LOCKOUT_MINUTES} minutes.", "error")
            db.session.commit()

        flash("Invalid email or password.", "error")
        return render_template("login.html", email=email)

    return render_template("login.html", email="")


@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    pending_id = session.get("pending_user_id")
    if not pending_id:
        return redirect(url_for("login"))

    user = db.session.get(User, pending_id)
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        totp = pyotp.TOTP(user.totp_secret)
        if totp.verify(code, valid_window=1):
            session.pop("pending_user_id", None)
            session.permanent = True
            session["user_id"] = user.id
            flash("Logged in successfully.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid or expired code. Please try again.", "error")

    return render_template("verify_2fa.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Routes: dashboard + optional 2FA setup
# ---------------------------------------------------------------------------

@app.route("/")
@login_required
def dashboard():
    user = db.session.get(User, session["user_id"])
    return render_template("dashboard.html", user=user)


@app.route("/setup-2fa", methods=["GET", "POST"])
@login_required
def setup_2fa():
    user = db.session.get(User, session["user_id"])

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        totp = pyotp.TOTP(session.get("temp_totp_secret", ""))
        if totp.verify(code, valid_window=1):
            user.totp_secret = session.pop("temp_totp_secret")
            user.totp_enabled = True
            db.session.commit()
            flash("Two-factor authentication enabled!", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid code. Please scan the QR code and try again.", "error")

    # Generate a new TOTP secret + QR code for the user to scan
    secret = session.get("temp_totp_secret") or pyotp.random_base32()
    session["temp_totp_secret"] = secret
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="SecureLoginDemo")

    qr = qrcode.make(uri)
    buf = io.BytesIO()
    qr.save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode("utf-8")

    return render_template("setup_2fa.html", qr_b64=qr_b64, secret=secret)


@app.route("/disable-2fa", methods=["POST"])
@login_required
def disable_2fa():
    user = db.session.get(User, session["user_id"])
    user.totp_enabled = False
    user.totp_secret = None
    db.session.commit()
    flash("Two-factor authentication disabled.", "success")
    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)
