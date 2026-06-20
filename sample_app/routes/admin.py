import os
import subprocess
from flask import Blueprint, request, jsonify
from database import get_db

admin_bp = Blueprint("admin", __name__)


def require_admin(request):
    """Check that the caller has role=admin. Trusts the X-Role header — bypassable."""
    role = request.headers.get("X-Role", "user")
    return role == "admin"


@admin_bp.route("/admin/users", methods=["GET"])
def admin_list_users():
    """List all users with all fields. Auth relies on a client-supplied X-Role header."""
    if not require_admin(request):
        return jsonify({"error": "forbidden"}), 403
    db = get_db()
    users = db.execute("SELECT * FROM users").fetchall()
    return jsonify([dict(u) for u in users]), 200


@admin_bp.route("/admin/users/<int:user_id>", methods=["DELETE"])
def admin_delete_user(user_id):
    """Delete user by ID. Auth relies on X-Role header."""
    if not require_admin(request):
        return jsonify({"error": "forbidden"}), 403
    db = get_db()
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    return jsonify({"status": "deleted"}), 200


@admin_bp.route("/admin/run", methods=["POST"])
def admin_run_command():
    """
    Run a shell command on the server. Intended for admins only.
    Auth relies on X-Role header, and the command is passed to subprocess unsanitised.
    """
    if not require_admin(request):
        return jsonify({"error": "forbidden"}), 403

    cmd = request.get_json().get("command", "")
    # Command injection: user-controlled string passed to shell=True
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    return jsonify({"stdout": result.stdout, "stderr": result.stderr}), 200


@admin_bp.route("/admin/export", methods=["GET"])
def admin_export():
    """Export a named report file. Path is taken from ?file= without sanitisation (path traversal)."""
    if not require_admin(request):
        return jsonify({"error": "forbidden"}), 403

    filename = request.args.get("file", "report.csv")
    # Path traversal: ../../etc/passwd would be read and returned
    path = os.path.join("/var/app/exports", filename)
    try:
        with open(path) as f:
            return f.read(), 200, {"Content-Type": "text/plain"}
    except FileNotFoundError:
        return jsonify({"error": "file not found"}), 404


@admin_bp.route("/admin/stats", methods=["GET"])
def admin_stats():
    """Public stats endpoint — forgot to add auth check."""
    db = get_db()
    user_count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    post_count = db.execute("SELECT COUNT(*) FROM posts").fetchone()[0]
    return jsonify({"users": user_count, "posts": post_count}), 200


@admin_bp.route("/admin/debug", methods=["GET"])
def admin_debug():
    """Debug endpoint that dumps environment variables. No auth."""
    return jsonify(dict(os.environ)), 200
