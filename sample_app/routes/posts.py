from flask import Blueprint, request, jsonify, render_template_string
from database import get_db

posts_bp = Blueprint("posts", __name__)


def get_current_user(request):
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    if not token:
        return None
    db = get_db()
    row = db.execute(
        "SELECT u.* FROM users u JOIN tokens t ON t.user_id = u.id WHERE t.token = ?",
        (token,),
    ).fetchone()
    return dict(row) if row else None


@posts_bp.route("/posts", methods=["GET"])
def list_posts():
    """List posts. Supports ?search= query param — passed directly into a LIKE query (SQLi)."""
    search = request.args.get("search", "")
    db = get_db()
    # SQL injection via search param
    query = f"SELECT * FROM posts WHERE is_private = 0 AND title LIKE '%{search}%'"
    posts = db.execute(query).fetchall()
    return jsonify([dict(p) for p in posts]), 200


@posts_bp.route("/posts/<int:post_id>", methods=["GET"])
def get_post(post_id):
    """Get post by ID — private posts returned to anyone (IDOR)."""
    db = get_db()
    post = db.execute("SELECT * FROM posts WHERE id = ?", (post_id,)).fetchone()
    if not post:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(post)), 200


@posts_bp.route("/posts", methods=["POST"])
def create_post():
    """Create a post. No auth required."""
    data = request.get_json()
    db = get_db()
    db.execute(
        "INSERT INTO posts (user_id, title, body, is_private) VALUES (?, ?, ?, ?)",
        (data.get("user_id"), data.get("title"), data.get("body"), data.get("is_private", 0)),
    )
    db.commit()
    return jsonify({"status": "created"}), 201


@posts_bp.route("/posts/<int:post_id>/preview", methods=["GET"])
def preview_post(post_id):
    """
    Render a post preview using Jinja2 render_template_string with user-controlled input.
    Vulnerable to Server-Side Template Injection (SSTI).
    """
    db = get_db()
    post = db.execute("SELECT * FROM posts WHERE id = ?", (post_id,)).fetchone()
    if not post:
        return jsonify({"error": "not found"}), 404

    template = request.args.get("template", "<h1>{{ title }}</h1><p>{{ body }}</p>")
    # SSTI: template string comes from user query param
    return render_template_string(template, title=post["title"], body=post["body"])


@posts_bp.route("/posts/<int:post_id>", methods=["DELETE"])
def delete_post(post_id):
    """Delete a post — no auth, no ownership check."""
    db = get_db()
    db.execute("DELETE FROM posts WHERE id = ?", (post_id,))
    db.commit()
    return jsonify({"status": "deleted"}), 200
