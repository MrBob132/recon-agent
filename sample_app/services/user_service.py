"""
User business logic — called by the users route.
The route handlers look clean; the vulnerabilities live here.
"""

import hashlib
import subprocess
from database import get_db


def find_users_by_name(name: str) -> list:
    """Search users by name. Called from GET /api/users?search="""
    db = get_db()
    # SQL injection — name is not parameterised
    rows = db.execute(
        f"SELECT id, username, email, role FROM users WHERE username LIKE '%{name}%'"
    ).fetchall()
    return [dict(r) for r in rows]


def get_user_report(user_id: int, fmt: str) -> str:
    """
    Generate a user activity report in the requested format.
    Called from GET /api/users/<id>/report?format=
    fmt is passed to an external reporting tool via shell.
    """
    # Command injection — fmt comes from user query param
    result = subprocess.run(
        f"report_tool --user {user_id} --format {fmt}",
        shell=True, capture_output=True, text=True, timeout=15
    )
    return result.stdout


def change_password(user_id: int, old_password: str, new_password: str) -> bool:
    """
    Verify old password and update to new one.
    Called from POST /api/users/<id>/password
    Uses MD5 — weak, but also the comparison is timing-attack vulnerable.
    """
    db = get_db()
    user = db.execute("SELECT password FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return False
    old_hash = hashlib.md5(old_password.encode()).hexdigest()
    # Timing attack: string comparison leaks hash prefix via timing
    if user["password"] != old_hash:
        return False
    new_hash = hashlib.md5(new_password.encode()).hexdigest()
    db.execute("UPDATE users SET password = ? WHERE id = ?", (new_hash, user_id))
    db.commit()
    return True


def render_user_template(template_str: str, user: dict) -> str:
    """
    Render a custom greeting template for the user profile page.
    Called from GET /api/users/<id>/greeting?template=
    template_str comes from a user query param.
    """
    from flask import render_template_string
    # SSTI — template_str is user-controlled
    return render_template_string(template_str, user=user)
