<div align="center">

# 🕵️ groqsec

### Hundreds of JS files. No time. Free AI triage.

**Ranks your JavaScript/TypeScript source locally, sends only the juiciest snippets to Groq's free tier, and hands you leads to verify.**

![Python](https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Groq](https://img.shields.io/badge/Groq-Free_Tier-F55036?style=for-the-badge)
![Targets](https://img.shields.io/badge/Targets-JS_%2F_TS-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![Use](https://img.shields.io/badge/Use-Authorized_Only-success?style=for-the-badge)

[Quick start](#-quick-start) •
[How it works](#%EF%B8%8F-how-it-works) •
[Options](#%EF%B8%8F-options) •
[Limits](#-free-tier-limits) •
[Rules](#%EF%B8%8F-responsible-use)

</div>

---

## 🎯 Why groqsec?

You pull source maps from a bug-bounty target and get a mountain of code. **Which file do you read first?**

groqsec is your junior analyst: it reads the most promising files first and leaves sticky notes.

| | |
|---|---|
| 🧠 **Smart ranking** | Auth, payment, admin and API code goes to the front of the queue |
| 💸 **Free to run** | Rotates 3 Groq models and paces itself within free-tier limits |
| ♻️ **Cached** | Finished snippets are never paid for twice |
| 🧾 **Actionable** | Each lead has severity, evidence, reasoning and a manual test idea |
| 🔒 **Never touches the target** | Only reads files on your disk (snippets are sent to Groq) |

> [!WARNING]
> Findings are **leads, not confirmed vulnerabilities**. The AI can be wrong or misquote code. Verify everything before reporting.

## 🚀 Quick start

```bash
pip install openai tiktoken
export GROQ_API_KEY=gsk_...        # https://console.groq.com/keys

# 1. Preview the plan (no API key, no API calls)
python3 groqsec.py --dry-run path/to/source

# 2. Hunt
python3 groqsec.py path/to/source --max-requests 60 \
  --context "E-commerce app: Next.js + tRPC, coupons, B2B accounts"

# 3. Get a clean shortlist
python3 compact_finding.py groq_findings.jsonl --format md > compact.md
```

> [!TIP]
> `--context` is worth your time. Describing the target helps the model reason about business logic.

## ⚙️ How it works

```mermaid
flowchart LR
    A[📁 Source files] --> B[🧠 Local ranking]
    B --> C[✂️ Chunking]
    C --> D{💾 Cached?}
    D -- yes --> F[📝 groq_findings.jsonl]
    D -- no --> E[🤖 Groq: 3 models]
    E --> F
    F --> G[🗜️ Compactor]
    G --> H[📋 Shortlist]
```

1. **Rank**: file names and content (tokens, secrets, redirects, prices) raise priority.
2. **Chunk**: readable files split at line boundaries with overlap. Minified bundles (opt-in) are sampled across the whole file.
3. **Pace**: models rotate, per-minute and daily budgets are enforced, `429` responses are retried after a wait.
4. **Cache**: each snippet is fingerprinted, so reruns skip finished work.

## 🔎 What it hunts

`Broken access control / IDOR` · `Auth & session flaws` · `Open redirects` · `Payment & business logic` · `Leaked secrets` · `XSS / postMessage / SSRF / injection` · `Privacy leaks`

## 🎛️ Options

<details>
<summary><b>Analyzer: <code>groqsec.py</code></b></summary>

| Option | Default | Meaning |
|---|---|---|
| `paths` (required) | | Files or directories. `node_modules`, `dist`, `build`, `.next` etc. are skipped during directory walks |
| `--context` | built-in example | Short description of the target app |
| `--model` | 3 free models | Repeatable |
| `--max-requests` | 60 | API calls allowed per run |
| `--max-input-tokens` | 2000 | Input budget per request |
| `--max-output-tokens` | 900 | Output budget per request |
| `--max-files` | 800 | Top-ranked files to consider |
| `--max-file-bytes` | 2,000,000 | Skip larger files |
| `--max-chunks-per-file` | 4 | Stops one file eating the budget |
| `--include-minified` | off | Analyze bundles with very long lines |
| `--minified-max-windows` | 24 | Match windows sampled per bundle |
| `--system-prompt` | built-in | Replace the reviewer prompt with text |
| `--system-prompt-file` | built-in | Replace it from a file (plain text or `SKILL.md`; frontmatter is stripped) |
| `--reasoning-effort` | low | `openai/gpt-oss*` models only |
| `--dry-run` | off | Print the plan and first prompt, then exit |
| `--out` / `--cache` / `--state` | script folder | Output file paths |

`--system-prompt` and `--system-prompt-file` are mutually exclusive. A new prompt starts a fresh pass. Changing only `--model` or `--reasoning-effort` reuses cached results.

</details>

<details>
<summary><b>Compactor: <code>compact_finding.py</code></b></summary>

| Option | Default | Meaning |
|---|---|---|
| `input` (required) | | A `groq_findings.jsonl` file |
| `--format` | `jsonl` | `jsonl` or `md` |
| `--min-severity` | `info` | Drop weaker severities |
| `--min-confidence` | `low` | Drop weaker confidence |
| `--max-evidence-chars` | 160 | Truncate evidence (0 = keep all) |
| `--keep-why` | off | Keep the reasoning field |
| `--short-keys` | off | Compact JSONL keys (`f`, `sev`, `ev`) |
| `--limit` | 0 | Keep only the top N |

```bash
python3 compact_finding.py groq_findings.jsonl --format md \
  --min-severity medium --min-confidence medium > compact.md
```

</details>

<details>
<summary><b>Output files and a quick <code>jq</code> filter</b></summary>

| File | Contents |
|---|---|
| `groq_findings.jsonl` | One record per snippet: findings, model, line range |
| `groq_cache.json` | Fingerprint → result |
| `groq_state.json` | Daily usage per model |

```bash
jq -r 'select(.findings|length>0) |
  "\(.file):\(.line_start)-\(.line_end)",
  (.findings[] | "  [\(.severity)/\(.confidence)] \(.category): \(.title)\n    \(.evidence)\n    TEST: \(.test_idea)")' \
  groq_findings.jsonl
```

</details>

## 📊 Free-tier limits

As of Dec 2026, per organization, per model (`openai/gpt-oss-120b`, `openai/gpt-oss-20b`, `qwen/qwen3.8-27b`):

| | RPM | RPD | TPM | TPD |
|---|---|---|---|---|
| Groq limit | 10 | 100 | 8K | 200K |
| groqsec target | 9 | 95 | 7.8K | 190K |

A 60-call run takes about **10 minutes**, with a daily ceiling of roughly **195 calls** at full-size prompts. Check your [live limits](https://console.groq.com/settings/limits).

## 🩺 Troubleshooting

| Symptom | Fix |
|---|---|
| Hangs on startup | `tiktoken` is downloading its vocabulary; the first run needs internet |
| `GROQ_API_KEY is not set` | Export your key |
| `arguments are required: paths` | Pass at least one file or directory |
| Reruns redo everything | Run from the same directory and keep the same prompt and context |
| Chunk skipped with a warning | Input + output tokens must fit within 7,800 |

## 🛡️ Responsible use

- ✅ **Authorization first.** Analyze code only if the program allows third-party AI processing.
- 🚫 **Never send secrets.** No cookies, session tokens, account data or other users' PII.
- 🔬 **Verify before reporting.** Reproduce every lead with an authorized manual test.

---

<div align="center">

**Built for bug hunters who'd rather test than scroll.** ⭐ Star it if it saves you time.

</div>
