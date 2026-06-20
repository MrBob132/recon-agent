from flask import Blueprint, request, jsonify
from database import get_db

users_bp = Blueprint("users", __name__)


def get_current_user(request):
    """Resolve user from token header. Returns None if missing/invalid."""
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    if not token:
        return None
    db = get_db()
    row = db.execute(
        "SELECT u.* FROM users u JOIN tokens t ON t.user_id = u.id WHERE t.token = ?",
        (token,),
    ).fetchone()
    return dict(row) if row else None


@users_bp.route("/users", methods=["GET"])
def list_users():
    """List all users — no auth required, returns all fields including password hashes."""
    db = get_db()
    users = db.execute("SELECT * FROM users").fetchall()
    return jsonify([dict(u) for u in users]), 200


@users_bp.route("/users/<int:user_id>", methods=["GET"])
def get_user(user_id):
    """Get a user by ID — no auth, no ownership check (IDOR)."""
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(user)), 200


@users_bp.route("/users/<int:user_id>", methods=["PUT"])
def update_user(user_id):
    """
    Update a user profile — no ownership check (any authenticated user can update any user_id).
    Also susceptible to mass assignment: caller can change role or balance.
    """
    current = get_current_user(request)
    if not current:
        return jsonify({"error": "unauthorized"}), 401

    data = request.get_json()
    db = get_db()

    # Mass assignment + no ownership check
    set_clause = ", ".join(f"{k} = ?" for k in data)
    values = list(data.values()) + [user_id]
    db.execute(f"UPDATE users SET {set_clause} WHERE id = ?", values)
    db.commit()
    return jsonify({"status": "updated"}), 200


@users_bp.route("/users/<int:user_id>/posts", methods=["GET"])
def user_posts(user_id):
    """Return all posts for a user including private ones — no auth, no ownership check."""
    db = get_db()
    posts = db.execute(
        "SELECT * FROM posts WHERE user_id = ?", (user_id,)
    ).fetchall()
    return jsonify([dict(p) for p in posts]), 200


@users_bp.route("/users/<int:user_id>/transfer", methods=["POST"])
def transfer_balance(user_id):
    """Transfer balance from one user to another — no CSRF protection, no rate limiting."""
    current = get_current_user(request)
    if not current:
        return jsonify({"error": "unauthorized"}), 401

    data = request.get_json()
    amount = data.get("amount", 0)
    to_user = data.get("to_user_id")

    # No check that user_id == current["id"] — any authenticated user can drain any account
    db = get_db()
    db.execute("UPDATE users SET balance = balance - ? WHERE id = ?", (amount, user_id))
    db.execute("UPDATE users SET balance = balance + ? WHERE id = ?", (amount, to_user))
    db.commit()
    return jsonify({"status": "transferred"}), 200
