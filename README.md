# groqsec

**groqsec** is a free-tier Groq-assisted security triage tool for
JavaScript/TypeScript source trees. The LLM only ever sees locally ranked,
token-budgeted code excerpts; findings are **leads to validate, not
confirmed vulnerabilities**.

## What is this tool for?

Security researchers who test a website through a bug-bounty program often end
up with hundreds of source files and no time to read them all. This tool helps
by pre-reading that code for you:

1. It picks the files most likely to contain security issues (things like
   login, payment, admin, or API code).
2. It cuts them into small snippets that fit a free AI API's limits.
3. It asks the AI to point out concrete, suspicious spots — for example a
   price that is only checked in the browser, or a page that trusts a
   user-supplied ID too much.
4. It writes every lead to a file with the exact code quoted, a reason, and a
   suggested manual test, so a human can verify it later.

Think of it as a junior analyst with great instincts who reads the most
promising pages first and leaves sticky notes. It is **not** a scanner that
hacks a website: it never contacts the target, it only reads files on your
disk, and every lead still needs human verification before you report it.

## How it works

```
source files ──► local ranking ──► chunking ──► Groq API (3 free models)
                                                       │
              groq_findings.jsonl ◄─────────────────────┘
              (findings + evidence + test ideas)
```

- **Ranking**: file names (auth, payment, admin…) and content (tokens, secrets,
  redirects, prices…) raise a file's priority. Only the top-ranked files are
  analyzed.
- **Chunking**: readable files are split at line boundaries with a small
  overlap; minified bundles (opt-in) are sampled evenly across the whole file,
  so the end of a big bundle is not ignored.
- **Pacing**: the script rotates three Groq models and enforces their free-tier
  limits (requests and tokens per minute/day), waits when a limit is busy, and
  honors `Retry-After` on 429 responses.
- **Caching**: each snippet is fingerprinted, so reruns skip work you already
  paid for.

## Setup

```bash
pip install openai tiktoken
export GROQ_API_KEY=gsk_...   # get one at https://console.groq.com/keys
```

> `tiktoken` downloads its vocabulary on first use, so the very first run
> needs internet access even in `--dry-run` mode.

## Quick start

Paths are **required** — pass one or more source files or directories.

```bash
# 1. Preview what would be analyzed; no API calls, no API key needed
python3 groq_js_analyze.py --dry-run path/to/source

# 2. Real run: up to 60 API calls, rotating the three free models
python3 groq_js_analyze.py path/to/source --max-requests 60

# 3. Also sample minified bundles (skip if you have readable source maps)
python3 groq_js_analyze.py path/to/source --include-minified --max-requests 60

# 4. Boil the raw output down to a readable, deduplicated shortlist
python3 compact_finding.py groq_findings.jsonl --format md > compact.md
```

Run from the same directory every time: file names in the cache key are
relative to your working directory, so switching directories invalidates the
cache.

## Usage guide

### Analyzer (`groq_js_analyze.py`)

| Option | Default | Meaning |
|---|---|---|
| `paths` (required) | — | Files or directories to analyze. `node_modules`, `dist`, `build`, `.next`, etc. are always skipped. |
| `--context` | built-in example | Short description of the target app; helps the AI reason about business logic. Describe *your* target here. |
| `--model` | 3 free models | Repeatable, e.g. `--model qwen/qwen3.8-27b`. |
| `--max-requests` | 60 | API calls allowed in this run. |
| `--max-input-tokens` | 2000 | Input budget per request. |
| `--max-output-tokens` | 900 | Output budget per request. |
| `--max-files` | 800 | How many of the top-ranked files to consider. |
| `--max-file-bytes` | 2,000,000 | Skip files larger than this. |
| `--max-chunks-per-file` | 4 | Cap per file, so one file can't eat the whole budget. |
| `--include-minified` | off | Analyze bundles with very long lines. |
| `--minified-max-windows` | 24 | Match windows sampled per minified bundle. |
| `--system-prompt` | built-in | Replace the reviewer prompt with literal text. |
| `--system-prompt-file` | built-in | Replace the reviewer prompt from a file (plain text, or a `SKILL.md` — YAML frontmatter between `---` markers is stripped automatically). |
| `--reasoning-effort` | low | For `openai/gpt-oss*` models only. |
| `--dry-run` | off | Print the plan and the first prompt, then exit. |
| `--out` / `--cache` / `--state` | script folder | Output file paths (see below). |

`--system-prompt` and `--system-prompt-file` are mutually exclusive. Because
the cache key includes the system prompt, swapping in a custom prompt starts a
fresh pass without touching the old cache file — and changing `--model` or
`--reasoning-effort` alone does **not** (it reuses cached results).

Example — run with a custom reviewer prompt:

```bash
python3 groq_js_analyze.py path/to/source \
  --system-prompt-file my_review_prompt.md --max-requests 60
```

### Compactor (`compact_finding.py`)

Turns the raw JSONL into a token-dense shortlist for review or for feeding a
downstream agent.

| Option | Default | Meaning |
|---|---|---|
| `input` (required) | — | A `groq_findings.jsonl` file. |
| `--format` | `jsonl` | `jsonl` or `md` (markdown grouped by file). |
| `--min-severity` / `--min-confidence` | `info` / `low` | Drop weaker findings. |
| `--max-evidence-chars` | 160 | Truncate quoted evidence (0 = keep all). |
| `--keep-why` | off | Keep the (large) reasoning field. |
| `--short-keys` | off | JSONL with 1–3 character keys, e.g. `f`, `sev`, `ev`. |
| `--limit` | 0 | Keep only the top N findings after sorting. |

```bash
# Only medium+ severity and confidence, markdown, max 200 chars of evidence
python3 compact_finding.py groq_findings.jsonl --format md \
  --min-severity medium --min-confidence medium --max-evidence-chars 200 > compact.md
```

### Output files

All three default to the folder containing the scripts.

- `groq_findings.jsonl` — one record per analyzed snippet: findings + model +
  line range.
- `groq_cache.json` — fingerprint → result map; reruns skip finished snippets.
- `groq_state.json` — per-model daily request/token usage (auto-resets daily).

Quick filter without the compactor:

```bash
jq -r 'select(.findings|length>0) |
  "\(.file):\(.line_start)-\(.line_end)",
  (.findings[] | "  [\(.severity)/\(.confidence)] \(.category): \(.title)\n    \(.evidence)\n    TEST: \(.test_idea)")' \
  groq_findings.jsonl
```

## Free-tier limits (as of Dec 2026)

Per organization, per model:
`openai/gpt-oss-120b`, `openai/gpt-oss-20b`, `qwen/qwen3.8-27b` — 10 RPM,
100 RPD, 8K TPM, 200K TPD. The script rotates models and enforces slightly
lower targets (9 RPM / 95 RPD / 7.8K TPM / 190K TPD) as a safety margin;
check your account's live limits at https://console.groq.com/settings/limits.

TPM is the usual bottleneck. At roughly 2,900 tokens per request (2K input +
900 output), the sliding windows settle near 5.8 requests/min across the three
models — about 10 minutes for a 60-call run — and the daily ceiling is roughly
195 calls. Budget about three default 60-call runs per day at full-size
prompts.

## Notes & responsible use

- **Authorization first**: only analyze target code if the bug-bounty program
  allows third-party/AI processing of it.
- **Never send secrets**: no cookies, session tokens, account data, or
  other-user PII in anything you paste or pass as context.
- **Verify before reporting**: every finding is a lead. Reproduce it with an
  authorized manual test before writing a report.
- Models and limits change; confirm them in the Groq docs before large runs.
- Minified bundles are sampled evenly across all regex matches (including the
  first and last); overlapping windows are merged, then split into
  request-sized pieces so a merged span is not truncated by the token budget.
- `--max-input-tokens + --max-output-tokens` must stay within the per-minute
  token budget (7,800); oversized chunks are skipped with a warning rather
  than waiting forever.

## Troubleshooting

- **Hangs on startup** — `tiktoken` is fetching its vocabulary; the first run
  needs internet access.
- **`GROQ_API_KEY is not set`** — export the key (see Setup) or get one at
  https://console.groq.com/keys.
- **`the following arguments are required: paths`** — pass at least one file or
  directory to analyze.
- **Reruns redo everything** — you ran from a different directory (relative
  file paths are part of the cache key) or changed the system prompt/context.
