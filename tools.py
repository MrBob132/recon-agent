"""
File-system tools + structured reporting tools exposed to the Claude agent.
Each tool has a Python implementation and a JSON schema for the API.
"""

import json
import os
import re
import sqlite3
from pathlib import Path

import db as _db

# Directories that are never interesting for security scanning
_SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "vendor",
    ".idea", ".vscode", "dist", "build", ".mypy_cache", ".pytest_cache",
}

# Source-code extensions worth reading
_CODE_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rb", ".php",
    ".java", ".kt", ".cs", ".rs", ".c", ".cpp", ".h",
    ".yaml", ".yml", ".toml", ".json", ".env", ".conf", ".ini",
    ".html", ".jinja", ".jinja2", ".j2",
}


# ---------------------------------------------------------------------------
# Implementations
# ---------------------------------------------------------------------------

def list_files(path: str, extensions: list[str] | None = None) -> str:
    root = Path(path).resolve()
    if not root.exists():
        return f"ERROR: path does not exist: {path}"

    exts = {e.lower() if e.startswith(".") else f".{e.lower()}"
            for e in extensions} if extensions else _CODE_EXTS

    results = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() in exts:
                results.append(str(fpath.relative_to(root)))

    if not results:
        return "No matching files found."
    return "\n".join(sorted(results))


def read_file(path: str, max_lines: int = 8000) -> str:
    fpath = Path(path).resolve()
    if not fpath.exists():
        return f"ERROR: file not found: {path}"
    if not fpath.is_file():
        return f"ERROR: not a file: {path}"
    try:
        lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception as exc:
        return f"ERROR reading file: {exc}"

    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines.append(f"... [truncated at {max_lines} lines]")

    # Prefix each line with its number so the model can cite line numbers
    numbered = "\n".join(f"{i + 1:>5}: {line}" for i, line in enumerate(lines))
    return numbered


def grep_files(pattern: str, path: str, extensions: list[str] | None = None) -> str:
    root = Path(path).resolve()
    if not root.exists():
        return f"ERROR: path does not exist: {path}"

    exts = {e.lower() if e.startswith(".") else f".{e.lower()}"
            for e in extensions} if extensions else _CODE_EXTS

    try:
        regex = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        return f"ERROR: invalid regex pattern: {exc}"

    matches = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() not in exts:
                continue
            try:
                for i, line in enumerate(
                    fpath.read_text(encoding="utf-8", errors="replace").splitlines(), 1
                ):
                    if regex.search(line):
                        rel = str(fpath.relative_to(root))
                        matches.append(f"{rel}:{i}: {line.rstrip()}")
            except Exception:
                continue

    if not matches:
        return "No matches found."
    if len(matches) > 500:
        matches = matches[:500]
        matches.append("... [truncated at 500 matches]")
    return "\n".join(matches)


def report_endpoint(
    conn: sqlite3.Connection,
    scan_id: int,
    file_path: str,
    http_method: str,
    route_path: str,
    line_number: int | None = None,
    auth_required: bool | None = None,
    parameters: list | None = None,
) -> str:
    params_json = json.dumps(parameters) if parameters else None
    endpoint_id = _db.save_endpoint(
        conn, scan_id, file_path, http_method, route_path,
        line_number, auth_required, params_json,
    )
    return json.dumps({"endpoint_id": endpoint_id, "status": "saved"})


def report_risk(
    conn: sqlite3.Connection,
    scan_id: int,
    endpoint_id: int,
    title: str,
    description: str,
    severity: str,
    category: str,
) -> str:
    risk_id = _db.save_risk(conn, scan_id, endpoint_id, title, description, severity, category)
    return json.dumps({"risk_id": risk_id, "status": "saved"})


def finish(summary: str) -> str:
    return json.dumps({"status": "done", "summary": summary})


# ---------------------------------------------------------------------------
# JSON schemas for the Claude API
# ---------------------------------------------------------------------------

TOOL_SCHEMAS = [
    {
        "name": "list_files",
        "description": (
            "Recursively list source-code files under a directory path. "
            "Skips .git, node_modules, __pycache__, .venv, and similar noise directories. "
            "Returns newline-separated relative file paths."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Absolute or relative directory path to list.",
                },
                "extensions": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Optional list of file extensions to include (e.g. [\".py\", \".js\"]). "
                        "Defaults to all common source-code extensions."
                    ),
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "read_file",
        "description": (
            "Read the contents of a single file. "
            "Each line is prefixed with its line number. "
            "Files longer than 8 000 lines are truncated."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute or relative path to the file."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "grep_files",
        "description": (
            "Search for a regex pattern across all source-code files under a directory. "
            "Returns matching lines with their file path and line number. "
            "Useful for finding route definitions, auth decorators, etc."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Python-compatible regex pattern to search for.",
                },
                "path": {
                    "type": "string",
                    "description": "Directory to search within.",
                },
                "extensions": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of extensions to restrict the search.",
                },
            },
            "required": ["pattern", "path"],
        },
    },
    {
        "name": "report_endpoint",
        "description": (
            "Record a discovered HTTP endpoint into the database. "
            "Call this once per endpoint found. "
            "Returns the endpoint_id to use when reporting risks."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Source file where the endpoint is defined.",
                },
                "http_method": {
                    "type": "string",
                    "description": "HTTP method: GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD, or ANY.",
                },
                "route_path": {
                    "type": "string",
                    "description": "URL path of the endpoint, e.g. /api/users/:id",
                },
                "line_number": {
                    "type": "integer",
                    "description": "Line number where the endpoint is defined (if known).",
                },
                "auth_required": {
                    "type": "boolean",
                    "description": "True if authentication middleware is clearly applied, false if clearly absent, omit if unknown.",
                },
                "parameters": {
                    "type": "array",
                    "description": "List of parameters accepted by this endpoint.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string"},
                            "in": {
                                "type": "string",
                                "enum": ["path", "query", "body", "header", "cookie"],
                            },
                            "type": {"type": "string"},
                            "required": {"type": "boolean"},
                        },
                        "required": ["name", "in"],
                    },
                },
            },
            "required": ["file_path", "http_method", "route_path"],
        },
    },
    {
        "name": "report_risk",
        "description": (
            "Record a security risk associated with a specific endpoint. "
            "Call this after report_endpoint for every risk you identify."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "endpoint_id": {
                    "type": "integer",
                    "description": "The endpoint_id returned by report_endpoint.",
                },
                "title": {
                    "type": "string",
                    "description": "Short title for the risk, e.g. 'Missing Authentication'.",
                },
                "description": {
                    "type": "string",
                    "description": (
                        "Detailed explanation of the risk: what the problem is, "
                        "how it could be exploited, and what to investigate further."
                    ),
                },
                "severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    "description": "Risk severity level.",
                },
                "category": {
                    "type": "string",
                    "description": (
                        "Risk category, e.g. Missing Auth, Broken Auth, Injection, IDOR, "
                        "Sensitive Data Exposure, Mass Assignment, Open Redirect, Insecure CORS, "
                        "Rate Limiting, Command Injection, SSRF, XXE."
                    ),
                },
            },
            "required": ["endpoint_id", "title", "description", "severity", "category"],
        },
    },
    {
        "name": "finish",
        "description": (
            "Signal that the security review is complete. "
            "Call this exactly once when you have finished scanning the entire codebase."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "summary": {
                    "type": "string",
                    "description": "A brief summary of what was scanned and found.",
                },
            },
            "required": ["summary"],
        },
    },
]


# ---------------------------------------------------------------------------
# Dispatcher — maps tool name → Python function call
# ---------------------------------------------------------------------------

def dispatch(
    name: str,
    inputs: dict,
    conn: sqlite3.Connection,
    scan_id: int,
    codebase_path: str,
) -> str:
    """Call the right tool function and return a string result."""
    def _abs(p: str) -> str:
        """Resolve a path relative to the codebase root."""
        path = Path(p)
        if not path.is_absolute():
            path = Path(codebase_path) / path
        return str(path.resolve())

    match name:
        case "list_files":
            return list_files(_abs(inputs["path"]), inputs.get("extensions"))
        case "read_file":
            return read_file(_abs(inputs["path"]))
        case "grep_files":
            return grep_files(inputs["pattern"], _abs(inputs["path"]), inputs.get("extensions"))
        case "report_endpoint":
            return report_endpoint(
                conn, scan_id,
                inputs["file_path"],
                inputs["http_method"],
                inputs["route_path"],
                inputs.get("line_number"),
                inputs.get("auth_required"),
                inputs.get("parameters"),
            )
        case "report_risk":
            return report_risk(
                conn, scan_id,
                inputs["endpoint_id"],
                inputs["title"],
                inputs["description"],
                inputs["severity"],
                inputs["category"],
            )
        case "finish":
            return finish(inputs.get("summary", ""))
        case _:
            return json.dumps({"error": f"Unknown tool: {name}"})
