import os
import subprocess
import requests as http_requests
from flask import Blueprint, request, jsonify, redirect
from config import UPLOAD_DIR

files_bp = Blueprint("files", __name__)


@files_bp.route("/upload", methods=["POST"])
def upload_file():
    """Upload a file. No auth, no file-type validation, no size limit."""
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "no file"}), 400
    dest = os.path.join(UPLOAD_DIR, f.filename)  # path traversal via filename
    f.save(dest)
    return jsonify({"path": dest}), 201


@files_bp.route("/files/<path:filename>", methods=["GET"])
def serve_file(filename):
    """Serve an uploaded file. No auth, and filename is not sanitised (path traversal)."""
    path = os.path.join(UPLOAD_DIR, filename)
    try:
        with open(path, "rb") as fh:
            return fh.read(), 200
    except FileNotFoundError:
        return jsonify({"error": "not found"}), 404


@files_bp.route("/files/<path:filename>", methods=["DELETE"])
def delete_file(filename):
    """Delete a file. No auth. Uses os.system with unsanitised filename (command injection)."""
    path = os.path.join(UPLOAD_DIR, filename)
    os.system(f"rm -f {path}")  # command injection via filename
    return jsonify({"status": "deleted"}), 200


@files_bp.route("/convert", methods=["POST"])
def convert_file():
    """Convert a file using ImageMagick. Command built from user-supplied filename."""
    data = request.get_json()
    input_file = data.get("input")
    output_file = data.get("output")
    # Command injection: both paths come from user
    cmd = f"convert {input_file} {output_file}"
    subprocess.run(cmd, shell=True, timeout=30)
    return jsonify({"output": output_file}), 200


@files_bp.route("/fetch", methods=["GET"])
def fetch_url():
    """
    Fetch a remote URL and return its content. Intended for proxying public resources.
    Vulnerable to SSRF — caller can request internal services (169.254.x.x, 10.x.x.x, etc.).
    """
    url = request.args.get("url")
    if not url:
        return jsonify({"error": "missing url"}), 400
    resp = http_requests.get(url, timeout=5)
    return resp.content, resp.status_code


@files_bp.route("/redirect", methods=["GET"])
def open_redirect():
    """Redirect to a caller-supplied URL without validation (open redirect)."""
    next_url = request.args.get("next", "/")
    return redirect(next_url)
