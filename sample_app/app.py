"""
Intentionally vulnerable Flask application for security scanner benchmarking.
DO NOT deploy this in production.
"""

from flask import Flask, jsonify, request
from config import SECRET_KEY, DEBUG
from database import init_db
from routes.auth import auth_bp
from routes.users import users_bp
from routes.posts import posts_bp
from routes.admin import admin_bp
from routes.files import files_bp

app = Flask(__name__)
app.secret_key = SECRET_KEY


# Overly permissive CORS — allows any origin with credentials
@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin", "*")
    response.headers["Access-Control-Allow-Origin"] = origin
    response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "*"
    return response


app.register_blueprint(auth_bp, url_prefix="/api")
app.register_blueprint(users_bp, url_prefix="/api")
app.register_blueprint(posts_bp, url_prefix="/api")
app.register_blueprint(admin_bp, url_prefix="/api")
app.register_blueprint(files_bp, url_prefix="/api")


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/api/search", methods=["GET"])
def search():
    """
    Global search across users and posts.
    The ?q= parameter is interpolated into both queries (SQL injection).
    """
    from database import get_db
    q = request.args.get("q", "")
    db = get_db()
    users = db.execute(f"SELECT id, username FROM users WHERE username LIKE '%{q}%'").fetchall()
    posts = db.execute(f"SELECT id, title FROM posts WHERE title LIKE '%{q}%'").fetchall()
    return jsonify({"users": [dict(u) for u in users], "posts": [dict(p) for p in posts]}), 200


@app.route("/api/config", methods=["GET"])
def get_config():
    """Expose application config — no auth. Returns secrets."""
    from config import SECRET_KEY, JWT_SECRET, STRIPE_SECRET, AWS_ACCESS_KEY
    return jsonify({
        "secret_key": SECRET_KEY,
        "jwt_secret": JWT_SECRET,
        "stripe_secret": STRIPE_SECRET,
        "aws_key": AWS_ACCESS_KEY,
        "debug": DEBUG,
    }), 200


if __name__ == "__main__":
    init_db()
    app.run(debug=DEBUG, host="0.0.0.0", port=5000)
