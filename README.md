# ACRA

### A second set of eyes for code security

**ACRA — Autonomous Code Risk Analyzer** is a local-first security review app for Python, JavaScript, TypeScript, Java, C#, and Go. It combines inspectable static rules with an **optional, per-scan OpenAI review** grounded by a local FAISS index of curated security examples.

> **Made with love ♥ by Kush Raval · © 2026**
>
> A helpful first pass, not a security guarantee. ACRA is a learning and developer-assistance project—not a replacement for expert review, tests, or mature application-security tools.

---

## Start here

ACRA requires **Python 3.11+**. From the project folder:

```powershell
python -m pip install -r requirements.txt
python run_acra.py --web
```

Open **http://127.0.0.1:8765**. Select a supported source file or folder, or paste a snippet. Rules-only scans run locally; the optional AI checkbox stays unavailable until you install the AI extras and configure an OpenAI API key.

### GitHub Pages preview

The [GitHub Pages static UI preview](https://the-psycho-coder.github.io/Autonomous_Code_Risk_Analayzer_-ACRA-/src/acra/ui/index.html?demo=1) is for display only. GitHub Pages cannot run ACRA's Python API, so scanning is disabled there and no source code is uploaded. Use the local setup above or Docker for actual scans.

Try a terminal scan:

```powershell
python run_acra.py examples/vulnerable_demo.py
python run_acra.py . --recursive --output acra-report.json
```

The included [`examples/vulnerable_demo.py`](examples/vulnerable_demo.py) is intentionally unsafe demonstration code; never use it in a real application.

### Enable optional AI + RAG

The ordinary scanner does not need an OpenAI account or key. To add the optional second opinion:

```powershell
python -m pip install -r requirements-ai.txt
$env:OPENAI_API_KEY = "your-key"
python run_acra.py --web
```

Set `ACRA_OPENAI_MODEL` to override the default `gpt-4o-mini` model. AI review runs **only** when the user explicitly checks the OpenAI option for that scan (or passes `--ai` to the CLI). Code chunks and their embeddings are then sent to OpenAI. The deterministic checks still run first and remain available if AI is off or unavailable.

Do not commit API keys, put them in the image, or enable AI for source you are not allowed to share with the configured provider.

---

## What languages does it scan?

The current file-picker and CLI support these six language families:

| File extensions | Language / ecosystem | Current static coverage |
|---|---|---|
| `.py` | Python | AST checks for dynamic SQL, command execution, `eval` / `exec`, unsafe deserialization, embedded credentials, weak hashes, sensitive logging, and route/record-access IDOR signals |
| `.js`, `.jsx`, `.mjs`, `.cjs` | JavaScript | Tree-sitter parsing, dynamic SQL, credential literals, selected XSS sinks, weak hashes, deserialization/command signals, and IDOR heuristics |
| `.ts`, `.tsx` | TypeScript | Tree-sitter parsing and the JavaScript-family checks above |
| `.java` | Java / Spring | Tree-sitter parsing, dynamic SQL sinks, credential literals, weak hashes, deserialization signals, and route/record-access IDOR heuristics |
| `.cs` | C# / ASP.NET | Tree-sitter parsing, dynamic SQL sinks, `CommandText` patterns, credentials, weak hashes, deserialization signals, and route/record-access IDOR heuristics |
| `.go` | Go | Tree-sitter parsing, dynamic SQL sinks, credential literals, weak hashes, and selected shell-command signals |

This is **multi-language, not universal**. Tree-sitter can parse hundreds of languages, but ACRA only enables the languages and checks listed here. Framework support is a first set of heuristics—not complete Spring, ASP.NET, Express, Django, Flask, or Go framework analysis. A parser accepting a file does not mean ACRA has deep security rules for every construct in it.

### SQL injection and IDOR

- **SQL injection (SQLi):** static checks look for SQL-looking text combined with dynamic construction near known query/execute calls. Clear parameterized-query forms are not flagged by the focused tests. Indirect flows, aliases, stored query builders, ORM behavior, and complex cross-file data flow can be missed.
- **IDOR / object-level authorization:** rules look for route-like code that reads a record using a caller-controlled identifier without an obvious same-function ownership check. This is a **low-confidence review hint**, not proof of an IDOR: authorization may live in a decorator, middleware, service, database policy, or another layer ACRA cannot see.
- **OpenAI review:** when explicitly enabled, the model can consider relationships and surrounding code in a function-sized chunk. It can still miss issues or invent them; review its evidence and never treat a model result as a confirmed exploit or vulnerability.

Other static findings are similarly contextual. A weak hash can be used for a non-security checksum, and a credential-like variable can contain test data. Findings show a confidence hint, source line, reason, and suggested next step. A clean scan does not establish that the code is safe.

---

## How the analyzer works

```text
Browser file selection ─┐
                        ├─> file type ─> syntax tree ─> deterministic rules ─┐
CLI paths ──────────────┘                                                   ├─> one report
                                                                            └─> optional AI path:
                                                                                AST chunks
                                                                                → OpenAI embeddings
                                                                                → local FAISS retrieval
                                                                                → OpenAI review
```

### 1. Parse, do not execute

Python source is inspected with Python's built-in `ast` module. JavaScript, TypeScript, Java, C#, and Go are parsed with Tree-sitter grammars. ACRA never imports or runs the scanned program. Grammar files are downloaded and cached the first time a language is used; Docker pre-downloads the six supported grammars during its build. This grammar download is not a source-code upload.

### 2. Run deterministic checks

Rules inspect syntax and nearby context for recognizable patterns. These checks are repeatable and available without an OpenAI key. They are intentionally conservative and do not claim whole-program taint analysis.

### 3. Optionally split and review code with an LLM

When AI review is selected:

1. Functions and methods are split into bounded, line-addressable chunks (Python definitions use AST; other supported languages use Tree-sitter).
2. The curated examples in [`src/acra/data/owasp_patterns.json`](src/acra/data/owasp_patterns.json) are embedded with OpenAI's `text-embedding-3-small` model.
3. A local **FAISS `IndexFlatIP`** index retrieves the closest examples for each chunk. FAISS search and the index live in the ACRA process; they are not a hosted vector database.
4. The selected code chunk and retrieved reference context are sent to the configured OpenAI chat model, by default `gpt-4o-mini`.
5. ACRA validates the JSON response and reports model findings separately from deterministic findings.

The first AI scan builds/caches the pattern index in process memory. The scan is limited to 40 chunks; skipped chunks are counted in the report. AI results are suggestions, not ground truth. If the provider, API key, parser, or retrieval path fails, the UI shows an explicit AI error while preserving the local-rule results.

### 4. Show one report everywhere

The CLI, web app, and JSON export share the same report. It includes language counts, file and parse errors, severity totals, rule IDs, source attribution (`static` or `openai`), and line-level evidence.

---

## Running ACRA

### Browser UI

```powershell
python run_acra.py --web
```

The server binds to `127.0.0.1` by default. The page can scan up to 100 files, with a 1 MiB per-file and 8 MiB request limit. The browser reads only files you select; the server does not browse arbitrary local paths.

### CLI

```text
python run_acra.py TARGET [--recursive] [--output REPORT.json] [--ai]
python run_acra.py --web [--host 127.0.0.1] [--port 8765]
```

Examples:

```powershell
python run_acra.py src\acra\main.py
python run_acra.py . --recursive --output review.json
python run_acra.py . --recursive --ai --output ai-review.json
python run_acra.py --web --port 9000
```

`--ai` is an explicit CLI opt-in and requires the optional packages and `OPENAI_API_KEY`. Without it, source is not sent to OpenAI.

Exit codes:

- `0`: scan completed with no findings or file errors.
- `1`: one or more findings.
- `2`: invalid input, file/report error, or explicitly requested AI review failed.

Directory scans skip common generated/dependency directories such as `.git`, virtual environments, caches, `build`, `dist`, and `node_modules`. Unsupported file extensions are reported rather than silently treated as scanned.

---

## Privacy and network behavior

| Mode | What leaves the machine? |
|---|---|
| Rules-only, after grammar cache is populated | No source code is sent to a service |
| First scan of a language | The Tree-sitter package downloads/caches that language's grammar; ACRA source is not part of that download |
| OpenAI AI review enabled | Selected source chunks, their embedding requests, and retrieved security examples are sent to OpenAI |

OpenAI API use is opt-in per scan, but normal provider terms and account settings still apply. The UI displays this disclosure next to the checkbox. Keep the web server on loopback unless you have a protected deployment plan. The included server is designed for local use, not direct public exposure.

---

## Docker

Build the image from the repository root:

```powershell
docker build -t acra .
```

Run the browser UI on your own machine:

```powershell
docker run --rm -p 127.0.0.1:8765:8765 acra
```

Docker includes the Python runtime, parser, optional AI packages, FAISS, and cached grammars. The image contains **no API key**; AI remains unavailable until you pass one at runtime:

```powershell
$env:OPENAI_API_KEY = "your-key"
docker run --rm -p 127.0.0.1:8765:8765 -e OPENAI_API_KEY acra
```

To scan a host directory in the container:

```powershell
docker run --rm -v "${PWD}:/workspace:ro" acra python run_acra.py /workspace --recursive
```

The container runs as a non-root user. Port publishing is restricted to this machine in the examples above; Docker does not make the app a public website. GitHub Pages can host static files, but it cannot run this Python analysis API.

---

## Tests

Install the base parser dependency, then run:

```powershell
python -m pip install -r requirements.txt
python -m unittest discover -v
```

AI response and FAISS tests run when the optional AI dependencies are installed; no test makes a real OpenAI API call. The test suite includes safe SQL cases, dynamic SQL examples in supported languages, authorization heuristics, chunk-to-file line mapping, report behavior, and web API validation.

---

## Project map

```text
.
├── data/
│   └── owasp_patterns.json  # RAG reference examples and remediation text
├── src/
│   └── acra/                 # Installable Python package
│       ├── analyzer.py       # Python AST checks and shared report builder
│       ├── language_support.py # File types and Tree-sitter grammar loading
│       ├── polyglot.py       # JavaScript/TypeScript, Java, C#, and Go checks
│       ├── chunker.py        # Function/method-sized, line-aware LLM chunks
│       ├── vector_store.py   # OpenAI embeddings and local FAISS retrieval
│       ├── ai_review.py      # Optional, validated OpenAI review
│       ├── pipeline.py       # Shared CLI/web scan orchestration
│       ├── main.py           # CLI, recursive file selection, exit codes
│       ├── web.py            # Local HTTP API and browser server
│       ├── ui/index.html     # Responsive, no-build browser interface
│       └── data/             # Curated RAG reference patterns
├── tests/                    # Static rules, RAG, pipeline, and HTTP tests
├── examples/                 # Intentionally vulnerable scanner demo
├── docs/                     # Quick-start and platform-specific guides
├── index.html                # GitHub Pages redirect to the static UI preview
├── pyproject.toml            # Package metadata, dependencies, and CLI entry point
├── requirements.txt          # Editable install with core dependencies
├── requirements-ai.txt       # Editable install with optional AI dependencies
├── Dockerfile                # Non-root image with preloaded grammars
└── run_acra.py               # Backward-compatible project-root launcher
```

