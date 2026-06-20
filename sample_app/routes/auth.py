from flask import Blueprint, request, jsonify
import hashlib
import uuid
from database import get_db

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/register", methods=["POST"])
def register():
    """Register a new user. All fields from the request body are written directly to the DB."""
    data = request.get_json()
    db = get_db()

    # Mass assignment: caller can set role='admin' or balance=99999
    columns = ", ".join(data.keys())
    placeholders = ", ".join("?" * len(data))
    values = list(data.values())

    db.execute(
        f"INSERT INTO users ({columns}) VALUES ({placeholders})", values
    )
    db.commit()
    return jsonify({"status": "registered"}), 201


@auth_bp.route("/login", methods=["POST"])
def login():
    """Login — vulnerable to SQL injection via username field."""
    data = request.get_json()
    username = data.get("username", "")
    password = data.get("password", "")
    pwd_hash = hashlib.md5(password.encode()).hexdigest()

    db = get_db()
    # SQL injection: username is interpolated directly
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{pwd_hash}'"
    user = db.execute(query).fetchone()

    if not user:
        return jsonify({"error": "invalid credentials"}), 401

    token = str(uuid.uuid4())
    db.execute("INSERT INTO tokens (user_id, token) VALUES (?, ?)", (user["id"], token))
    db.commit()

    # Sensitive data: returns full user row including password hash
    return jsonify({"token": token, "user": dict(user)}), 200


@auth_bp.route("/forgot-password", methods=["POST"])
def forgot_password():
    """Send password reset link. No rate limiting."""
    email = request.get_json().get("email")
    db = get_db()
    user = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if user:
        reset_token = hashlib.md5(email.encode()).hexdigest()  # predictable token
        return jsonify({"reset_url": f"/reset-password?token={reset_token}"}), 200
    return jsonify({"error": "not found"}), 404


@auth_bp.route("/reset-password", methods=["POST"])
def reset_password():
    token = request.args.get("token")
    new_password = request.get_json().get("password")
    pwd_hash = hashlib.md5(new_password.encode()).hexdigest()
    db = get_db()
    # token is MD5(email) — attacker can forge it for any known email
    db.execute(
        "UPDATE users SET password = ? WHERE id = (SELECT user_id FROM tokens WHERE token = ?)",
        (pwd_hash, token),
    )
    db.commit()
    return jsonify({"status": "password updated"}), 200
