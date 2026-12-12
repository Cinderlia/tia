# TIA

**Trace-based Injection Agent** — an agent framework that produces verifiable evidence for
web application data flows: whether a stored value actually reaches a sink and executes, and
whether a remote user can make the application itself write a value into the database.

TIA does not generate exploits and it does not scan for vulnerabilities. It answers two
falsifiable questions with a chain of evidence:

1. **Trigger** — starting from a read point, does the application itself read a value from the
   database and execute it?
2. **Injection** — starting from a legitimate entry point, does the application itself store a
   value in the database, and can that value be read back and executed?

Every conclusion is reported together with the evidence that supports it. TIA never modifies
the target application, never forges sessions, and never writes target columns directly.

## Requirements

- Python 3.11 or newer
- [uv](https://docs.astral.sh/uv/) for dependency management
- A target web application and a database account that has access only to the target database

## Install

```bash
cd impl
uv sync
```

## Usage

Start the shared capability server over MCP stdio:

```bash
uv run tia-server --profile trigger
```

Run an agent against a slice:

```bash
# Trigger: from a read point to a sink
uv run tia-agent trigger --slice path/to/slice.json --base-url http://127.0.0.1/app/

# Injection: from an entry point to a database write
uv run tia-agent inject --slice path/to/slice.json --base-url http://127.0.0.1/app/

# Main: schedule a queue of slices
uv run tia-agent main --slices path/to/slices.json --base-url http://127.0.0.1/app/
```

Render a Markdown report for a case:

```bash
uv run tia-report <case_id>
```

Database credentials and the target application root are passed through environment variables
(`TIA_DB_HOST`, `TIA_DB_PORT`, `TIA_DB_NAME`, `TIA_DB_USER`, `TIA_DB_PASSWORD`,
`TIA_APP_ROOT`, `TIA_STORE`). Never commit credentials.

## Second-order validation

A second-order round needs two halves of evidence: the application reads a value from the
database into an executed statement (trigger), and a remote user can make the application
write that value into the table the read side renders (injection). The `pipeline` command
drives both halves from one queue.

Produce the trigger proof first and keep it as JSON:

```bash
uv run tia-agent trigger \
  --slice path/to/read-slice.json \
  --base-url http://127.0.0.1/app/ \
  --result-out /tmp/trigger.json
```

Then pair the proven read with write-side slices and walk the injection queue. Write slices
live under a directory whose sub-directories are chains, each ending in its own
`taint-analysis-graphs.json`:

```bash
uv run tia-agent pipeline \
  --trigger-result /tmp/trigger.json \
  --write-slices path/to/write-slices \
  --mode second \
  --base-url http://127.0.0.1/app/ \
  --limit 5 \
  --run-id demo \
  --store /tmp/demo.db \
  --reports /tmp/demo-reports
```

`--mode` decides which slice kinds the queue consumes: `direct` (first-order only),
`second` (second-order only), `direct-first` / `second-first` (one kind leads), `hybrid`.
`--limit` caps the number of injection items, `--inject-workers` sets their concurrency.
Drop `--trigger-result` to have the pipeline run the trigger stage itself; pass `--slices`
for the raw trigger slices in that case.

Useful switches while debugging a queue:

```bash
# Stop after pairing and inspect the ranked queue.
uv run tia-agent pipeline ... --pair-only

# Seed the queue, then walk it later without pairing again.
uv run tia-agent pipeline ... --queue
```

## Configuration

Runtime settings live in `impl/config/local/`, which is git-ignored; only the two
templates in `impl/config/` are committed:

```bash
cp impl/config/app.example.yaml impl/config/local/app.yaml
cp impl/config/llm.example.yaml impl/config/local/llm.yaml
```

- `app.yaml` — target application root, database connection, store/report paths,
  Chrome binary, attempt budgets (`entry/verify/payload/write/direct`).
- `llm.yaml` — model endpoints. It ships with a local Qwen profile and a
  DeepSeek profile (`https://api.deepseek.com/v1`, model `deepseek-flash`) whose
  key is left empty; either fill `api_key`, or set `key_env: DEEPSEEK_API_KEY`.

Values are resolved as CLI argument > environment variable > `app.yaml` > built-in
default, so a run needs no `TIA_*` variables once the files are in place. Pick a
model per run with `--llm-profile deepseek`, and inspect the result with:

```bash
uv run tia-agent llm
```

Never commit `impl/config/local/` or any real key; the templates keep placeholders only.

## Development

```bash
uv run pytest -q
uv run ruff check src tests
uv run mypy src
```

## Scope

TIA does not provide a web UI, model fine-tuning, a payload generator, or integrations with
IDA or Burp. It never modifies the source code of the target application.

## Accounts

Login credentials are supplied by the operator in a YAML file that never enters
the repository; copy `impl/examples/accounts.example.yaml` to
`impl/var/accounts.yaml` and fill in one entry per account. Each entry carries a
`label`, the application `base_url`, an optional `login_url` (roles may log in on
different pages), `username`, `password` or `password_ref: env:NAME`, the `roles`
it covers and a short `description`.

```bash
uv run tia-agent accounts                # list labels, roles and descriptions
uv run tia-agent login --label site-user  # log in over HTTP, store the cookies
```

`session_bind` without arguments lists the login targets (label, login URL,
roles and description) so the model can choose the identity it needs; passing an
`account_label` binds that one. Passwords are only read at login and are never
written to tool output, evidence or reports. When a bound session expires, the
HTTP-based tools log the same account in again once and replay the request.

If HTTP login fails twice in a row for the same account — a JavaScript challenge,
a WAF, or client-side CSRF handling — the login is retried in Chrome, which is
also where `--browser` starts directly:

```bash
uv run tia-agent login --label site-user --browser
```

## Execution confirmation (optional)

Static verification inspects the returned page and judges whether the payload lands in an
executable context. TIA can additionally load that page in Chrome and record whether the
payload actually executed, which separates "looks executable" from "executed".

Use a browser you already have — just point TIA at it:

```bash
export TIA_CHROME=/usr/bin/google-chrome
```

Or let TIA download its pinned Chrome for Testing build into the project
(`impl/var/browsers/<version>/`, never a global install):

```bash
uv sync --extra browser
uv run tia-agent browser-install   # downloads the pinned version
uv run tia-agent browser-check     # shows which browser will be used
```

`TIA_CHROME` always wins when set. The browser runs headless by default;
`TIA_BROWSER_HEADED=1` opens a window when a display is available. Without a browser the
agents fall back to static judgment and the report says execution was not verified.
