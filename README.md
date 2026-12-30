# ptc-agent-tools

Lightweight, standard-library-only Python helpers for **Programmatic Tool Calling (PTC)** by AI coding agents.
Instead of letting an orchestrator agent spend many turns reading files one by one, these tools collapse
multi-file search, Python AST outlining, targeted symbol reads, git diff summaries, and parallel LLM batch
jobs into **one call with a bounded (<= 4 KB by default) JSON output**.

## Tools

### 1. `repo_ptc.py` — bounded repository inspector

- Secret/credential filename denylist (`.env*`, `auth.json`, `*credentials*`, `*token*.txt`, `*.pem`, `*.key`,
  `id_rsa*`, `.netrc`, `oauth_creds.json`, ...) — extend `SECRET_FILENAME_PATTERNS` for your project.
- Workspace-root confinement: blocks `..` traversal, alternate data streams, symlinks and Windows junctions/reparse points.
- Output is always clamped to `--max-bytes` UTF-8 bytes (default 4096).

```bash
python repo_ptc.py --root <repo-root> outline <file1.py> <file2.py>
python repo_ptc.py --root <repo-root> symbol <file.py> <Class.method | func>
python repo_ptc.py --root <repo-root> search "<regex>" --glob "*.py" --max-matches 40
python repo_ptc.py --root <repo-root> diff --ref HEAD
```

### 2. `oc_batch.py` — parallel streaming batch runner (OpenCode Go)

Runs N independent prompts concurrently against the OpenCode Go HTTPS endpoints
(Anthropic Messages API for `qwen4-max` / `minimax-m4`, OpenAI Chat Completions for
`glm-5.4` / `glm-5.3-flash` / `deepseek-v4.1-flash`).

- Sends the documented `x-opencode-session` header, stops on `message_stop` / `[DONE]`, and rejects truncated or errored streams.
- **Outbound secret guard**: refuses to send prompts containing API keys, GitHub tokens, AWS keys, private key blocks,
  e-mail addresses, private IPv4 addresses, or bearer tokens.
- Context files are read only from `--allowed-root` and only for text extensions; `allowed_root` inside a manifest is ignored.
- Full outputs are written atomically to disk; stdout gets only a compact JSON summary.
- The API key is read from the `OPENCODE_API_KEY` environment variable only.

```bash
python oc_batch.py manifest.json --allowed-root <repo-root> --dry-run
python oc_batch.py manifest.json --allowed-root <repo-root> --workers 4
```

Manifest example:

```json
{
  "jobs": [
    {
      "job_id": "review-1",
      "model": "glm-5.4",
      "session_id": "review-1",
      "output_path": "out/review-1.md",
      "prompt": "Review the following module for bugs.",
      "context_files": [{ "path": "src/module.py", "label": "module", "max_chars": 22000 }]
    }
  ]
}
```

### 3. `skills/ptc-repo-scan/SKILL.md`

An agent skill file (Markdown with YAML front matter) that tells an orchestrator agent when and how to use the two tools.

## Requirements

- Python 3.10+ (standard library only)
- `pytest` for the tests; `git` optional (one test is skipped without it)

## Tests

```bash
python -m pytest -v test_ptc_tools.py
```

All tests are offline (network calls are mocked).

## 한국어 요약

AI 코딩 에이전트가 여러 파일 탐색·AST 요약·심볼 읽기·git diff 요약·OpenCode Go 병렬 배치를 **한 번의 호출, 4 KB 이하 출력**으로 끝내게 하는 표준 라이브러리 전용 도구입니다. 비밀값 파일 이름 차단, 작업 루트 밖·심볼릭 링크 차단, 아웃바운드 프롬프트의 키·이메일·사설 IP 차단을 기본으로 합니다. 테스트: `python -m pytest -v test_ptc_tools.py`.

## License

MIT — see [LICENSE](LICENSE).
