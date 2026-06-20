# How the Security Reviewer Agent Works — End to End

This document walks through every layer of the system from the moment you type
`python3 main.py --path sample_app --db findings.db` to the moment the results
land in SQLite and print to the terminal. It explains not just what happens but
why each design decision was made.

---

## The Big Picture

The agent is built on one core idea: **Claude is not called once to produce an
answer — it is called repeatedly in a loop, and each iteration can trigger
actions that change the world** (read files, write to a database). The loop
continues until Claude decides it is done and signals that decision by calling a
special `finish` tool.

This pattern is called an **agentic loop** or a **tool-use loop**. It is what
separates an AI agent from a simple prompt-response call. A single LLM call can
only reason about text it already has. An agent can go out and gather new
information, act on it, gather more, and act again — just like a human analyst
working at a terminal.

```
User runs CLI
      │
      ▼
main.py:  init DB, create scan record, call agent.run_scan()
      │
      ▼
agent.py: build initial message → send to Claude API (streaming)
      │
      ◄──────────────────────────────────────────────────────┐
      │                                                       │
      ▼                                                       │
Claude responds with one or more tool_use blocks              │
      │                                                       │
      ▼                                                       │
tools.py: execute each tool (read file / write DB)            │
      │                                                       │
      ▼                                                       │
Append tool results to conversation → send back to Claude ────┘
      │
      ▼  (when Claude calls finish)
main.py: mark scan completed, print Rich tables
```

---

## Step 1 — CLI Startup (`main.py`)

### What happens

When you run:

```bash
python3 main.py --path sample_app --db findings.db
```

`argparse` parses three arguments:

- `--path`: the directory to scan (required)
- `--db`: the SQLite file to write results into (default: `findings.db`)
- `--model`: which Claude model to use (default: `claude-opus-4-8`)

The path is immediately resolved to an absolute path using `Path.resolve()`.
This matters because Claude will later receive this path and use it in file
operations — relative paths would break if anything changed the working
directory.

### Database initialisation

`db.connect(args.db)` opens (or creates) the SQLite file and runs the schema:

```sql
CREATE TABLE IF NOT EXISTS scans     (id, target_path, model, status, created_at, finished_at)
CREATE TABLE IF NOT EXISTS endpoints (id, scan_id, file_path, line_number, http_method,
                                      route_path, auth_required, parameters)
CREATE TABLE IF NOT EXISTS risks     (id, scan_id, endpoint_id, title, description,
                                      severity, category)
```

The `IF NOT EXISTS` clause means you can run multiple scans against the same
database file and they accumulate — each scan gets its own `scan_id` and all
rows reference it.

`db.create_scan(conn, path, model)` inserts a row into `scans` with
`status='running'` and returns the new `scan_id`. Every endpoint and risk
discovered in this session will be tagged with that ID, so results from
different scans never mix.

### The progress callback

Before launching the agent, `main.py` defines a closure called `on_tool_call`.
This is a function that `agent.py` will call **before** executing each tool,
passing the tool name and its inputs. `main.py` uses this to print live progress
to the terminal — you can watch each file being read and each finding being
recorded as it happens, rather than waiting for everything to finish first.

This is a deliberate decoupling: `agent.py` knows nothing about Rich or terminal
output. It just calls the callback if one is provided. `main.py` decides what to
do with that information.

---

## Step 2 — The System Prompt and the Agent's Instructions (`agent.py`)

### Why the system prompt matters so much

A language model does not arrive with a built-in understanding of what it is
supposed to do in this conversation. The system prompt is the contract between
you and the model — it tells Claude what role to play, what tools it has, in
what order to use them, and what the expected outputs look like.

The system prompt in `agent.py` does several things:

**Establishes the role**

```
You are an expert application-security engineer performing a thorough
security review of a codebase.
```

This is not just flavour text. LLMs respond differently depending on the
professional framing they are given. Framing Claude as a security engineer
versus a general assistant changes which patterns it notices, which vocabulary
it uses, and how deeply it investigates ambiguous code.

**Defines a concrete workflow in order**

```
1. Call list_files on the target directory to get an overview.
2. Identify the tech stack from file extensions and framework markers.
3. Use grep_files with patterns that match how each framework defines routes.
4. Read the matching files in full with read_file.
5. Repeat with progressively broader searches.
```

This ordering is important. Claude could theoretically start by reading random
files, but that would be wasteful and might miss things. The workflow forces a
top-down discovery: first understand what is there, then search for the patterns
that matter, then read the details. This mirrors how a human security engineer
would approach an unfamiliar codebase.

**Names the exact risk categories to look for**

The prompt lists Missing Auth, IDOR, Injection (SQL, SSTI, command), Mass
Assignment, Sensitive Data Exposure, Open Redirect, Insecure CORS, Rate
Limiting, SSRF, and XXE. These categories act as a checklist. Without them,
Claude might find some risks but would have no systematic coverage — it would
be guided by whatever feels salient rather than by a complete threat model.

**Forces all output through tool calls**

```
Do not output large prose explanations — put everything into the tool calls.
```

This is critical. Without this instruction, Claude might produce long paragraphs
of analysis as text output. We want zero free-text findings — every discovery
must go through `report_endpoint` or `report_risk` so it lands in the database.
The tool schema is the output contract.

**Sets the severity model**

```
CRITICAL (exploitable, high impact) > HIGH (exploitable, moderate barriers) >
MEDIUM (likely present, moderate impact) > LOW (best-practice issue)
```

This calibrates Claude's judgement. Without it, "severity" would mean different
things in different responses.

---

## Step 3 — The Initial Message and First API Call

### Building the first message

The agent builds a single-item conversation:

```python
messages = [
    {
        "role": "user",
        "content": f"Please scan the codebase at: {abs_path}\n\n..."
    }
]
```

This is the only message Claude starts with. Everything else — file contents,
tool results, intermediate reasoning — accumulates as the conversation grows
with each loop iteration.

### Calling the Claude API with streaming

```python
with client.messages.stream(
    model="claude-opus-4-8",
    max_tokens=16000,
    thinking={"type": "adaptive"},
    system=SYSTEM_PROMPT,
    tools=_tools.TOOL_SCHEMAS,
    messages=messages,
) as stream:
    response = stream.get_final_message()
```

Three things here deserve explanation:

**Streaming instead of a regular call**

`.stream()` opens an HTTP connection and receives the response as a series of
small chunks rather than waiting for the entire response before returning.
`get_final_message()` reassembles those chunks into a single complete message.

The reason for streaming is timeout protection. A security scan can involve
reading dozens of files, and Claude may take many seconds or even minutes to
reason about a complex codebase. Standard HTTP clients have a fixed read
timeout. If Claude takes longer than that timeout to produce its full response,
the connection drops and you lose the work. Streaming keeps the connection alive
by continuously delivering chunks, even if Claude is thinking rather than
producing output — the connection never goes idle long enough to time out.

**Adaptive thinking**

`thinking={"type": "adaptive"}` tells Claude to use extended reasoning on
hard problems and skip it when the task is straightforward. In practice this
means Claude may spend time reasoning through a complex authentication flow
before deciding what to call `report_risk` with, but will not waste reasoning
budget on a simple `list_files` call. This improves both the quality of
security findings and the efficiency of the scan.

**Tool schemas passed on every call**

`tools=_tools.TOOL_SCHEMAS` sends the full JSON definition of all six tools
with every API call. Claude cannot remember tool definitions between API calls —
the schemas must be included every time. Each schema tells Claude the tool's
name, what it does, and what parameters it accepts (names, types, which are
required). Claude uses these definitions to decide when to call a tool and what
arguments to include.

---

## Step 4 — The Tool Schema Contract (`tools.py`)

The tool schemas are the interface between Claude's reasoning and our Python
code. They are plain JSON objects that follow the Anthropic tool-use format.

Here is the `grep_files` schema as an example:

```json
{
  "name": "grep_files",
  "description": "Search for a regex pattern across all source-code files under
                  a directory. Returns matching lines with their file path and
                  line number. Useful for finding route definitions, auth
                  decorators, etc.",
  "input_schema": {
    "type": "object",
    "properties": {
      "pattern": {
        "type": "string",
        "description": "Python-compatible regex pattern to search for."
      },
      "path": {
        "type": "string",
        "description": "Directory to search within."
      },
      "extensions": {
        "type": "array",
        "items": {"type": "string"},
        "description": "Optional list of extensions to restrict the search."
      }
    },
    "required": ["pattern", "path"]
  }
}
```

The descriptions inside the schema are not just documentation — they are
instructions to the model. Claude reads "Useful for finding route definitions,
auth decorators, etc." and understands that this is the right tool to use when
searching for Flask routes or Express middleware. The description directly shapes
when and how Claude chooses to use each tool.

The six tools serve two different purposes:

**Exploration tools** (read-only, touch the filesystem):
- `list_files` — get a directory listing, filtered to source code extensions
- `read_file` — read a single file's content with line numbers
- `grep_files` — regex search across many files at once

**Reporting tools** (write to the database, permanently):
- `report_endpoint` — record one discovered HTTP endpoint
- `report_risk` — record one security risk linked to an endpoint
- `finish` — signal the scan is complete

The reason for separating these two groups is control. Every time Claude calls a
reporting tool, something is immediately written to SQLite. There is no
post-processing step, no parsing of free-text output, no risk of a finding being
dropped because a JSON parse failed. The finding lands in the database at the
moment Claude decides it is a finding, not at the end of the scan.

---

## Step 5 — What Claude Does With the Tools (Exploration Phase)

Once Claude receives the initial message and the tool schemas, it begins
reasoning about how to proceed. The first thing it will almost always do is call
`list_files` on the target path.

### Why start with list_files

Claude has no prior knowledge of this codebase. It does not know if it is a
Flask app, a Spring Boot service, or a Ruby on Rails monolith. `list_files`
gives it a map of what is there. The response looks like:

```
app.py
config.py
database.py
routes/admin.py
routes/auth.py
routes/files.py
routes/posts.py
routes/users.py
```

From this list alone, Claude can already infer several things:
- The `.py` extensions and the `routes/` directory strongly suggest Python
- The structure with `app.py`, `config.py`, and a `routes/` package is the
  typical layout of a Flask application
- `config.py` is worth reading for hardcoded secrets
- `database.py` is worth reading to understand the data model

### grep_files for route discovery

Rather than reading every file blindly, Claude uses `grep_files` with patterns
that match how Flask defines routes:

```
@app.route
@auth_bp.route
@users_bp.route
router.get(
app.use(
```

The grep returns all matching lines with their file paths and line numbers.
Claude now knows exactly which files define routes and on which lines to look.
This is far more efficient than reading every file — for a large codebase, the
difference between reading everything and grepping first can be the difference
between 20 API calls and 200.

### read_file for deep analysis

After grepping, Claude calls `read_file` on each file that contains route
definitions. The file content is returned with line numbers prefixed to every
line:

```
    1: from flask import Blueprint, request, jsonify
    2: from database import get_db
   ...
   23: @auth_bp.route("/login", methods=["POST"])
   24: def login():
   25:     data = request.get_json()
   26:     username = data.get("username", "")
   27:     password = data.get("password", "")
   28:     pwd_hash = hashlib.md5(password.encode()).hexdigest()
   29:
   30:     db = get_db()
   31:     query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{pwd_hash}'"
   32:     user = db.execute(query).fetchone()
```

Line numbers let Claude cite exact locations when it calls `report_endpoint` and
`report_risk` — the `line_number` field in the endpoint record will say `23`
for the `/login` route.

With the full handler in view, Claude can reason about the complete flow: the
parameters are extracted from the JSON body, the password is hashed with MD5
(weak), the username is interpolated directly into the SQL string (SQL
injection), and there is no rate limiting.

---

## Step 6 — The API Response and stop_reason

When Claude has finished reasoning about its current context, it returns a
response. The response has two important parts: `stop_reason` and `content`.

### stop_reason

This field tells you why Claude stopped generating:

- `"tool_use"` — Claude wants to call one or more tools. The `content` array
  will contain `tool_use` blocks with the tool names and inputs.
- `"end_turn"` — Claude has finished and does not need to call any more tools.
  This can happen if Claude encounters an error condition or decides it is done
  without calling `finish`, which is a rare fallback.

The loop checks `stop_reason` first:

```python
if response.stop_reason == "end_turn":
    break
if response.stop_reason != "tool_use":
    break
```

If it is anything other than `"tool_use"`, we stop the loop. The only expected
happy-path stop_reason is `"tool_use"` on every iteration except the last, where
Claude calls `finish` and we break out of the loop ourselves.

### content blocks

A response can contain multiple content blocks in sequence. A typical response
during the exploration phase might look like:

```json
[
  {
    "type": "thinking",
    "thinking": "I can see this is a Flask app. I should grep for @app.route
                 and Blueprint route decorators to find all endpoints..."
  },
  {
    "type": "tool_use",
    "id": "toolu_01XYZ",
    "name": "grep_files",
    "input": {
      "pattern": "@(app|\\w+_bp)\\.route",
      "path": "/home/bob/recon-agent/sample_app"
    }
  }
]
```

The `thinking` block is Claude's internal reasoning (from adaptive thinking).
We do not need to act on it. The `tool_use` block is what we care about — it
tells us to call `grep_files` with those exact arguments.

---

## Step 7 — Tool Dispatch (`tools.py` dispatch function)

For each `tool_use` block in the response, the loop calls:

```python
result_str = _tools.dispatch(name, inputs, conn, scan_id, abs_path)
```

The `dispatch` function uses Python's `match` statement to route each call to
the right Python function:

```python
match name:
    case "list_files":
        return list_files(_abs(inputs["path"]), inputs.get("extensions"))
    case "read_file":
        return read_file(_abs(inputs["path"]))
    case "grep_files":
        return grep_files(inputs["pattern"], _abs(inputs["path"]), ...)
    case "report_endpoint":
        return report_endpoint(conn, scan_id, ...)
    case "report_risk":
        return report_risk(conn, scan_id, ...)
    case "finish":
        return finish(inputs.get("summary", ""))
```

Notice that `report_endpoint` and `report_risk` receive the database connection
`conn` and `scan_id`. These functions call `db.save_endpoint()` and
`db.save_risk()` and return the new row's ID as a JSON string. The exploration
tools (`list_files`, `read_file`, `grep_files`) never touch the database — they
only read the filesystem.

### Path resolution

Every path that Claude provides gets run through `_abs()`:

```python
def _abs(p: str) -> str:
    path = Path(p)
    if not path.is_absolute():
        path = Path(codebase_path) / path
    return str(path.resolve())
```

Claude might pass `"routes/auth.py"` (relative) or
`"/home/bob/recon-agent/sample_app/routes/auth.py"` (absolute). Both are
resolved to an absolute path rooted at the codebase directory. This prevents
Claude from accidentally (or intentionally) reading files outside the target
directory.

### Noise filtering in list_files and grep_files

Both functions skip directories that are never interesting for security
analysis:

```python
_SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "vendor",
    ".idea", ".vscode", "dist", "build", ...
}
```

Without this, a Node.js project's `node_modules/` directory might contain
hundreds of thousands of files. Claude would waste many calls reading library
code that it cannot change and that is not part of the target application.

Similarly, `read_file` caps output at 8000 lines and adds line numbers to
every line. The line numbers serve a purpose: they let Claude cite exact
locations when it reports findings. A risk report that says "SQL injection on
line 31 of routes/auth.py" is immediately actionable. One that says "somewhere
in the auth module" is not.

---

## Step 8 — Building the Tool Result and Looping

After dispatching all tool calls in the current response, the loop collects
results and appends two new messages to the conversation:

```python
# The assistant's tool_use blocks are already in messages from earlier
messages.append({"role": "assistant", "content": response.content})

# Now add the results
messages.append({
    "role": "user",
    "content": [
        {
            "type": "tool_result",
            "tool_use_id": "toolu_01XYZ",   # matches the tool_use block's id
            "content": "routes/auth.py:23: @auth_bp.route('/login', ...)"
        }
        # ... one entry per tool call
    ]
})
```

The `tool_use_id` field is what binds the result back to the specific tool call
that produced it. Claude can call multiple tools in a single response (it will
produce multiple `tool_use` blocks), and the results are matched back by ID
rather than by position. This matters when Claude calls `report_endpoint` for
five different endpoints in one response — each result goes back to the right
slot in Claude's mental model.

The entire conversation — system prompt, initial user message, every assistant
response, every tool result — is sent back to Claude on the next API call. This
is how Claude maintains context: it literally re-reads the entire history. The
context window on `claude-opus-4-8` is 1 million tokens, which is large enough
to hold an entire medium-sized codebase's contents, all the grep results, and
all the tool calls in a single conversation.

---

## Step 9 — The Reporting Phase (Writing to the Database)

At some point during its exploration, Claude will have read enough to start
reporting findings. It calls `report_endpoint` immediately after examining each
route handler:

```json
{
  "type": "tool_use",
  "name": "report_endpoint",
  "input": {
    "file_path": "routes/auth.py",
    "http_method": "POST",
    "route_path": "/api/login",
    "line_number": 23,
    "auth_required": false,
    "parameters": [
      {"name": "username", "in": "body", "type": "string", "required": true},
      {"name": "password", "in": "body", "type": "string", "required": true}
    ]
  }
}
```

The `dispatch` function calls `db.save_endpoint()`, which does:

```python
cur = conn.execute(
    "INSERT INTO endpoints (...) VALUES (...)",
    (scan_id, "routes/auth.py", 23, "POST", "/api/login", 0, '[{"name":"username"...}]')
)
conn.commit()
return cur.lastrowid   # e.g. 3
```

The `conn.commit()` after every insert is intentional. If the scan crashes
halfway through, every finding recorded up to that point is already saved.
There is no "batch at the end" step that could be lost.

The return value — the new `endpoint_id` — is serialised as JSON and sent back
to Claude as the tool result:

```json
{"endpoint_id": 3, "status": "saved"}
```

Claude receives this ID and uses it immediately to link risks to the endpoint:

```json
{
  "type": "tool_use",
  "name": "report_risk",
  "input": {
    "endpoint_id": 3,
    "title": "SQL Injection via username parameter",
    "description": "The username field is interpolated directly into the SQL
                    query string at line 31 of routes/auth.py. An attacker
                    can bypass authentication by supplying a payload like
                    ' OR '1'='1 or extract data via UNION-based injection.",
    "severity": "CRITICAL",
    "category": "Injection"
  }
}
```

Claude might call `report_risk` multiple times for the same endpoint — once for
SQL injection, once for the weak MD5 password hashing, once for missing rate
limiting. Each call gets its own row in the `risks` table.

### The endpoint_id linkage

The fact that `report_endpoint` returns an ID and `report_risk` requires that ID
is a deliberate design. It enforces a two-step process: you cannot report a risk
without first having an endpoint to link it to. This gives the database proper
relational structure — every risk can be traced back to the exact route handler
it came from, with the HTTP method, path, file, and line number.

When `get_risks()` is called at the end of the scan, it joins the two tables:

```sql
SELECT r.*, e.route_path, e.http_method
FROM risks r
LEFT JOIN endpoints e ON e.id = r.endpoint_id
WHERE r.scan_id = ?
ORDER BY CASE r.severity
    WHEN 'CRITICAL' THEN 1
    WHEN 'HIGH'     THEN 2
    WHEN 'MEDIUM'   THEN 3
    WHEN 'LOW'      THEN 4
    ELSE 5 END
```

The result is a flat list of risks with their associated endpoint paths — exactly
what you need for a security report, ordered from most severe to least.

---

## Step 10 — The finish Call and Loop Exit

When Claude has scanned every file and reported every finding it can identify,
it calls `finish`:

```json
{
  "type": "tool_use",
  "name": "finish",
  "input": {
    "summary": "Scanned 8 Python files across 5 modules. Found 22 endpoints and
                identified 31 security risks including 4 CRITICAL (SQLi, SSTI,
                command injection, secrets exposure), 9 HIGH, 11 MEDIUM, 7 LOW."
  }
}
```

The dispatch loop sees `name == "finish"` and sets `done = True`. After
collecting all tool results for this iteration (including the finish result), the
loop appends them to the conversation and then breaks:

```python
if done:
    break
```

The `finish_summary` string is returned from `run_scan()` back to `main.py`.

The `MAX_ITERATIONS = 120` cap at the top of the loop is a safety net. If
something goes wrong — Claude gets stuck in a repetitive pattern, or an
unexpected token limit is hit — the loop will stop after 120 round-trips rather
than running forever. In practice, a scan of a small-to-medium codebase
completes in 10–30 iterations.

---

## Step 11 — Teardown and Output (`main.py`)

Once `run_scan()` returns, `main.py` does three things:

**1. Marks the scan completed**

```python
db.finish_scan(conn, scan_id)
```

This updates the `scans` table:

```sql
UPDATE scans SET status='completed', finished_at=<now> WHERE id=?
```

If the scan raised an exception instead, `fail_scan()` sets `status='failed'`.
The status column lets you distinguish a clean scan from a partial one when
querying the database later.

**2. Queries and prints the endpoints table**

```python
endpoints = db.get_endpoints(conn, scan_id)
print_endpoints_table(endpoints)
```

The Rich table shows HTTP method, route path, auth required (green yes / red no
/ grey ?), source file, line number, and parameters. The parameters JSON stored
in the database is parsed and formatted as `page (query), user_id (body)` etc.

**3. Queries and prints the risks table**

```python
risks = db.get_risks(conn, scan_id)
print_risks_table(risks)
```

Risks are ordered CRITICAL → HIGH → MEDIUM → LOW by the SQL query. Each row
shows severity (colour-coded), category, title, the associated endpoint, and
the full description. The description is Claude's own analysis — it explains
what the problem is, how it could be exploited, and what to investigate.

---

## Why a Manual Loop Instead of the SDK's Tool Runner

The Anthropic Python SDK has a beta "tool runner" feature that handles the
loop automatically. We did not use it here, and the reason is control over
**when database writes happen**.

With the beta tool runner, the SDK internally executes tools and loops until
the model is done. There is no way to intercept each tool call and run arbitrary
code (like `conn.commit()`) at the right moment. You get the final answer, but
you cannot atomically persist each finding the instant Claude decides it is a
finding.

In our manual loop, every `report_endpoint` and `report_risk` call commits to
SQLite immediately. If the scan crashes on iteration 40 of 50, you have the
findings from iterations 1–39 fully saved. You can query them, act on them, and
re-run the scan later. With a fully automated SDK loop, a crash at iteration 40
might give you nothing.

The manual loop also lets us:
- Call the `on_tool_call` callback for live terminal output
- Detect the `finish` tool specifically and break out cleanly
- Apply the `MAX_ITERATIONS` safety cap
- Handle `KeyboardInterrupt` gracefully by marking the scan as failed

---

## The Full Call Sequence for sample_app

Here is what a scan of the benchmark `sample_app/` looks like as a sequence of
tool calls, in order:

```
list_files("sample_app/")
  → returns 8 .py files

grep_files("@app.route|@\w+_bp\.route", "sample_app/")
  → returns all route decorator lines across all files

read_file("sample_app/app.py")
  → Claude sees /health, /api/search, /api/config, and the CORS hook

read_file("sample_app/routes/auth.py")
  → Claude sees /register, /login, /forgot-password, /reset-password

read_file("sample_app/routes/users.py")
  → Claude sees /users (GET), /users/<id> (GET/PUT), /users/<id>/posts,
    /users/<id>/transfer

read_file("sample_app/routes/posts.py")
  → Claude sees /posts (GET/POST), /posts/<id> (GET/DELETE), /posts/<id>/preview

read_file("sample_app/routes/admin.py")
  → Claude sees /admin/users (GET/DELETE), /admin/run, /admin/export,
    /admin/stats, /admin/debug

read_file("sample_app/routes/files.py")
  → Claude sees /upload, /files/<path> (GET/DELETE), /convert, /fetch, /redirect

read_file("sample_app/config.py")
  → Claude sees hardcoded Stripe, AWS, JWT secrets

-- Reporting phase begins --

report_endpoint(POST /api/register, auth=false)          → endpoint_id=1
report_risk(1, "Mass Assignment", CRITICAL)
report_risk(1, "No Rate Limiting on Registration", LOW)

report_endpoint(POST /api/login, auth=false)             → endpoint_id=2
report_risk(2, "SQL Injection via username", CRITICAL)
report_risk(2, "Weak Password Hashing (MD5)", HIGH)
report_risk(2, "Sensitive Data Exposure (password hash in response)", HIGH)
report_risk(2, "No Rate Limiting on Login", MEDIUM)

report_endpoint(POST /api/forgot-password, auth=false)   → endpoint_id=3
report_risk(3, "Predictable Reset Token (MD5 of email)", HIGH)
report_risk(3, "No Rate Limiting on Password Reset", MEDIUM)

... (continues for all 22 endpoints)

report_endpoint(GET /api/config, auth=false)             → endpoint_id=22
report_risk(22, "Secrets Exposed via Unauthenticated Endpoint", CRITICAL)

finish("Scanned 8 files. Found 22 endpoints and 31 risks.")
```

Each `report_endpoint` and `report_risk` call writes to the database
immediately. By the time `finish` is called, all 22 endpoints and 31 risks are
already persisted and committed.

---

## Data Flow Summary

```
Filesystem                 Claude (LLM)               SQLite
──────────                 ────────────               ──────
sample_app/           ←── list_files()
  app.py              ←── read_file()
  routes/auth.py      ←── read_file()
  ...                          │
                               │ reasons about code
                               │
                           report_endpoint() ────────► endpoints table
                           report_risk()     ────────► risks table
                           report_risk()     ────────► risks table
                               │
                           [next file]
                               │
                           report_endpoint() ────────► endpoints table
                           ...
                               │
                           finish()
                                                            │
main.py ◄──────────────────────────────────── get_endpoints()
main.py ◄──────────────────────────────────── get_risks()
  │
  ▼
Rich terminal tables
```

---

## Key Design Decisions Summarised

| Decision | Why |
|---|---|
| Streaming API calls | Prevents HTTP timeouts on large codebases where Claude takes minutes to respond |
| Adaptive thinking | Claude reasons deeply on complex auth flows but skips overhead on simple file listings |
| Manual agentic loop | Allows immediate DB commits on every finding; enables progress callbacks; handles finish/interrupt cleanly |
| Tools as output channels | Findings go directly to SQLite — no free-text parsing, no dropped results, no post-processing |
| endpoint_id links risks to endpoints | Gives the DB proper relational structure; every risk is traceable to a specific file and line |
| commit() after every insert | Partial scans are not lost if the process crashes mid-way |
| _SKIP_DIRS filter | Prevents wasted tool calls on git history, dependency trees, and build artifacts |
| Line numbers in read_file output | Claude can cite exact locations, making findings immediately actionable |
| MAX_ITERATIONS cap | Prevents infinite loops if Claude gets stuck or if an API error causes unexpected behaviour |
| on_tool_call callback | Decouples live terminal output from the agent loop; agent.py has no dependency on Rich |
