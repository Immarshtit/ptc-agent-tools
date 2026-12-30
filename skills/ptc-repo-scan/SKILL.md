---
name: ptc-repo-scan
description: Read when an orchestrator agent should save context and quota by using the local PTC tools (repo_ptc.py, oc_batch.py) to run multi-file AST/symbol inspection (<= 4 KB output) and parallel OpenCode Go streaming batches in a single turn.
---

# Local PTC orchestration (`repo_ptc.py` · `oc_batch.py`)

## Purpose
- Replace many `read_file` turns (5+ files, symbol lookups, repeated checks) with **one `repo_ptc.py` call (<= 4 KB JSON)**.
- When independent tasks go to several OpenCode Go models (`qwen4-max`, `glm-5.4`, `deepseek-v4.1-flash`, `glm-5.3-flash`, `minimax-m4`), run them in parallel with **one `oc_batch.py` call** and receive only a compact JSON summary.

## Never
- Never open, print, or send secret files: `.env*`, `auth.json`, `*credentials*`, `*token*.txt`, `*.pem`, `*.key`, `id_rsa*`, `oauth_creds.json`, or the value of `OPENCODE_API_KEY`. Add your project's own plain-text secret files to the denylist.
- Do not write to read-only model or media folders; do not kill `python` / `node` processes by name.
- Never put API keys, tokens, e-mail addresses, private IPs, or internal domains in outbound prompts.

## Tool 1 — repository AST / search / diff (`repo_ptc.py`, auto-clamped to <= 4 KB)
- Location: `<tools-dir>/repo_ptc.py` (blocks symlinks/junctions, root escape, and secret files)
- **AST outline of several files in one turn**:
  ```bash
  python <tools-dir>/repo_ptc.py --root <repo-root> outline <file1.py> <file2.py>
  ```
- **Read only one function / method body**:
  ```bash
  python <tools-dir>/repo_ptc.py --root <repo-root> symbol <file.py> <Class.method | func>
  ```
- **Regex search over non-secret files**:
  ```bash
  python <tools-dir>/repo_ptc.py --root <repo-root> search "<regex>" --glob "*.py" --max-matches 40
  ```
- **Change impact summary**:
  ```bash
  python <tools-dir>/repo_ptc.py --root <repo-root> diff --ref HEAD
  ```

## Tool 2 — OpenCode Go parallel streaming batch (`oc_batch.py`)
- Location: `<tools-dir>/oc_batch.py` (enforces `x-opencode-session`, validates `message_stop` / `finish_reason`, blocks outbound secrets / e-mails / private IPs, reads only allowed text extensions as context)
- **Dry-run first, then run in parallel**:
  ```bash
  python <tools-dir>/oc_batch.py <manifest.json> --allowed-root <repo-root> --dry-run
  python <tools-dir>/oc_batch.py <manifest.json> --allowed-root <repo-root> --workers 4
  ```
- Note: `allowed_root` inside the manifest is ignored — always pass `--allowed-root` on the command line. Results are written to the given paths; stdout shows only the compact JSON summary.

## When to use
- **1–3 small files** → plain parallel `read_file` calls are faster.
- **5+ files to understand / one symbol to extract / diff check** → prefer `repo_ptc.py`.
- **2+ independent drafts, audits, or docs to fan out to OpenCode Go** → one `oc_batch.py` call; raise `--workers` when your plan's remaining quota allows it.
- **Complex multi-agent pipelines** → combine with your agent platform's built-in workflow tool.
