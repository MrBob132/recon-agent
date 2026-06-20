"""
Claude-powered agentic loop for security scanning.
"""

import json
import sqlite3
from pathlib import Path

import os

import anthropic

import db as _db
import tools as _tools

SYSTEM_PROMPT = """\
You are an expert application-security engineer performing a thorough security review of a codebase.

## Your mission
1. Discover every public HTTP endpoint defined in the source code.
2. For each endpoint, trace user-controlled data through the full call chain to identify
   security risks — including in helper modules, shared utilities, and data-access layers.
3. Record every finding using the tools provided — do not summarise in text.

## Discovery workflow
1. Call `list_files` on the target directory to get an overview of the codebase.
2. Identify the tech stack from file extensions and framework markers (e.g. Flask, Express,
   Django, FastAPI, Spring, Rails, Go net/http, Laravel, ASP.NET, etc.).
3. Use `grep_files` with patterns that match how each framework defines routes (e.g.
   `@app.route`, `router.get`, `Route::`, `app.use`, `@RequestMapping`, etc.).
4. Read each route file in full with `read_file`.
5. For every function call inside a route handler that touches user-supplied data, read
   the file where that function is defined — even if it is in a helper, service, repository,
   or utility module. Repeat this recursively until the data either reaches a safe sink
   (validated, parameterised, escaped) or a dangerous sink (raw SQL, shell, template, file
   path, HTTP request, etc.). Do not assume a called function is safe just because it is not
   in the route file.
6. Also read: auth/middleware files, shared database layers, ORM model definitions, and
   any file referenced by an import statement in a file you have already read, if that file
   could plausibly handle user input or access control decisions.
7. Use `grep_files` to find all call sites of any function that looks dangerous once you
   read its implementation — the same bug may be reused across many endpoints.

## For each endpoint found
- Call `report_endpoint` immediately with the HTTP method, route path, file, line number,
  auth status, and parameter list.
- Then call `report_risk` once per distinct security risk you identify, linking it to the
  endpoint_id returned by `report_endpoint`.
- When the root cause of a risk is in a helper module (not the route file itself), set the
  description to name both files — e.g. "Route in routes/users.py calls db_helpers.find()
  at line 12; the SQL injection is in db_helpers.py line 47."

## Risk categories to consider (not exhaustive)
- **Missing / Broken Auth**: no authentication or authorisation check before sensitive action.
- **IDOR**: integer or guessable IDs in path/query params without ownership checks.
- **Injection**: SQL injection, SSTI, command injection — look for unsanitised user input
  passed to queries, templates, or shell commands — including inside called functions.
- **Mass Assignment**: model/object created directly from request body without field whitelist.
- **Sensitive Data Exposure**: passwords, tokens, or PII returned in responses; debug routes.
- **Open Redirect**: redirect destination taken from user-controlled input.
- **Insecure CORS**: `Access-Control-Allow-Origin: *` combined with credentials, or wildcard
  origins that trust arbitrary hosts.
- **Rate Limiting**: high-value endpoints (login, password reset) with no rate limiting.
- **SSRF**: URL/IP accepted from user input and used in server-side requests.
- **XXE**: XML parsed without disabling external entities.

## Rules
- Always cite the exact file path and line number where the vulnerability lives, even if
  that is several function calls away from the route definition.
- Call `report_endpoint` before `report_risk` for the same endpoint.
- Use severity: CRITICAL (exploitable, high impact) > HIGH (exploitable, moderate barriers) >
  MEDIUM (likely present, moderate impact) > LOW (best-practice issue or unclear exploitability).
- When you have finished scanning the entire codebase and all reachable helper files,
  call `finish` with a brief summary.
- Do not output large prose explanations — put everything into the tool calls.
"""

MAX_ITERATIONS = 120  # safety cap for the agentic loop


def run_scan(
    codebase_path: str,
    conn: sqlite3.Connection,
    scan_id: int,
    model: str = "claude-sonnet-4-6",
    on_tool_call=None,
) -> str:
    """
    Run the security-scan agent loop. Returns the agent's finish summary.

    on_tool_call: optional callback(name, inputs) called before each tool execution.
    """
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise RuntimeError(
            "ANTHROPIC_API_KEY environment variable is not set. "
            "Export it before running: export ANTHROPIC_API_KEY=sk-ant-..."
        )
    client = anthropic.Anthropic(api_key=api_key)
    abs_path = str(Path(codebase_path).resolve())

    messages: list[dict] = [
        {
            "role": "user",
            "content": (
                f"Please scan the codebase at: {abs_path}\n\n"
                "Discover all public HTTP endpoints and identify security risks. "
                "Use the tools provided to explore the codebase, then call finish when done."
            ),
        }
    ]

    finish_summary = ""

    for iteration in range(MAX_ITERATIONS):
        # Use streaming + adaptive thinking to avoid timeouts on large codebases
        with client.messages.stream(
            model=model,
            max_tokens=16000,
            thinking={"type": "adaptive"},
            system=SYSTEM_PROMPT,
            tools=_tools.TOOL_SCHEMAS,
            messages=messages,
        ) as stream:
            response = stream.get_final_message()

        # Append the assistant's response to the conversation
        messages.append({"role": "assistant", "content": response.content})

        if response.stop_reason == "end_turn":
            break

        if response.stop_reason != "tool_use":
            break

        # Collect all tool_use blocks and dispatch them
        tool_results = []
        done = False

        for block in response.content:
            if block.type != "tool_use":
                continue

            name = block.name
            inputs = block.input if isinstance(block.input, dict) else {}

            if on_tool_call:
                on_tool_call(name, inputs)

            result_str = _tools.dispatch(name, inputs, conn, scan_id, abs_path)

            tool_results.append(
                {
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": result_str,
                }
            )

            if name == "finish":
                try:
                    finish_summary = json.loads(result_str).get("summary", "")
                except Exception:
                    finish_summary = result_str
                done = True

        messages.append({"role": "user", "content": tool_results})

        if done:
            break

    return finish_summary
