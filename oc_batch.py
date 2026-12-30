"""Reusable parallel streaming OpenCode Go batch runner (PTC orchestrator helper).

Runs N independent OpenCode Go jobs concurrently over official HTTPS endpoints
(Anthropic Messages for qwen4-max/minimax-m4; OpenAI Chat Completions for
glm-5.4/glm-5.3-flash/deepseek-v4.1-flash), enforces documented x-opencode-session
headers, closes SSE cleanly on message_stop / [DONE], scrubs/blocks secret leaks
in outbound prompts, writes full outputs to disk, and prints ONLY a compact
JSON summary (<= 4 KB) to stdout so the parent orchestrator burns minimal tokens.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import tempfile
import time
from typing import Any
import urllib.error
import urllib.request

from repo_ptc import _ensure_safe_path, print_clamped

ANTHROPIC_MODELS = frozenset({"qwen4-max", "minimax-m4"})
OPENAI_MODELS = frozenset({"deepseek-v4.1-flash", "glm-5.4", "glm-5.3-flash"})
ANTHROPIC_URL = "https://opencode.ai/inference/go/anthropic/v1/messages"
OPENAI_URL = "https://opencode.ai/inference/go/openai/v1/chat/completions"
USER_AGENT = "ptc-agent-tools/1.0"
CONTEXT_TEXT_EXTENSIONS = frozenset({
    ".md", ".txt", ".py", ".json", ".yaml", ".yml", ".toml", ".csv",
    ".ini", ".cfg", ".xml", ".ps1", ".sh", ".js", ".ts", ".rs",
})

# Start only at the beginning of a local-part run to avoid rescanning its suffixes.
_EMAIL_LOCAL = r"[\w.!#$%&'*+/=?^`{|}~-]"

# Block accidental outbound exfiltration of keys/tokens/private IPs/emails.
# These are detection regexes only; they contain no real host or credential data.
OUTBOUND_SECRET_PATTERNS = (
    ("api_key_sk", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("github_pat", re.compile(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("email", re.compile(rf"(?<!{_EMAIL_LOCAL}){_EMAIL_LOCAL}+@(?:[\w-]+\.)+[\w-]+")),
    ("private_ipv4", re.compile(
        r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
        r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
        r"169\.254\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|"
        r"192\.168\.\d{1,3}\.\d{1,3}|127\.0\.0\.1)(?!\d|\.\d)"
    )),
    ("private_ipv6", re.compile(r"(?i)\b(?:(?:fc|fd)[0-9a-f]{2}:|fe[89ab][0-9a-f]:)")),
    ("bearer", re.compile(r"(?i)\bbearer[ \t]+[A-Za-z0-9._~+/=-]+")),
)


class OutboundSecretError(ValueError):
    """Raised when an outbound prompt contains a credential/secret pattern."""


@dataclass(frozen=True)
class BatchJob:
    job_id: str
    model: str
    session_id: str
    output_path: Path
    prompt: str
    max_tokens: int = 32768
    reasoning_effort: str | None = None
    timeout_sec: int = 240
    append: bool = False
    allowed_root: Path | None = None


def assert_no_outbound_secrets(text: str) -> None:
    for label, pat in OUTBOUND_SECRET_PATTERNS:
        if pat.search(text):
            raise OutboundSecretError(f"Blocked outbound prompt containing secret pattern: {label}")


def build_prompt_from_spec(spec: dict[str, Any], *, allowed_root: Path | None = None) -> str:
    """Assemble prompt text + optional read-only context file slices safely."""
    prompt = str(spec["prompt"])
    ctx_parts: list[str] = []
    for item in spec.get("context_files", []):
        p = _ensure_safe_path(allowed_root or Path.cwd(), item["path"])
        if p.suffix.lower() not in CONTEXT_TEXT_EXTENSIONS:
            raise PermissionError("Context file extension is not allowed")
        if not p.is_file():
            raise PermissionError("Context path must be a regular file")
        max_chars = int(item.get("max_chars", 22000))
        if max_chars < 0:
            raise ValueError("max_chars must be nonnegative")
        label = item.get("label", p.name)
        with p.open(encoding="utf-8-sig", errors="replace") as context:
            body = context.read(max_chars)
        ctx_parts.append(f"\n\n=== [{label}] ===\n{body}")
    full = prompt + "".join(ctx_parts)
    assert_no_outbound_secrets(full)
    return full


def _sse_payloads(lines: Any):
    for raw in lines:
        line = raw.decode("utf-8").strip() if isinstance(raw, bytes) else raw.strip()
        if line.startswith("event:") and line[6:].strip() == "error":
            raise ValueError("Provider sent an SSE error")
        if line.startswith("data:") and (payload := line[5:].strip()):
            yield payload


def _sse_event(payload: str) -> dict:
    event = json.loads(payload)
    if not isinstance(event, dict):
        raise ValueError("Invalid SSE event")
    if event.get("type") == "error" or "error" in event:
        raise ValueError("Provider sent an SSE error")
    return event


def parse_anthropic_sse(lines: Any) -> tuple[str, dict[str, Any]]:
    """Parse Anthropic Messages SSE stream, terminating immediately on message_stop."""
    chunks: list[str] = []
    usage: dict[str, Any] = {}
    for payload in _sse_payloads(lines):
        ev = _sse_event(payload)
        t = ev.get("type")
        if t == "content_block_delta" and ev.get("delta", {}).get("type") == "text_delta":
            chunks.append(ev["delta"]["text"])
        elif t == "message_delta":
            reason = (ev.get("delta") or {}).get("stop_reason")
            if reason in ("max_tokens", "model_context_window_exceeded", "refusal", "tool_use", "pause_turn"):
                raise ValueError("Provider stopped before producing a final response")
            usage.update(ev.get("usage") or {})
        elif t == "message_start" and ev.get("message", {}).get("usage"):
            usage.update(ev["message"]["usage"])
        elif t == "message_stop":
            return "".join(chunks).strip(), usage
    raise ValueError("SSE ended before message_stop")


def parse_openai_sse(lines: Any) -> tuple[str, dict[str, Any]]:
    """Parse OpenAI Chat Completions SSE stream, terminating on [DONE]."""
    chunks: list[str] = []
    usage: dict[str, Any] = {}
    finished: dict[int, bool] = {}
    for payload in _sse_payloads(lines):
        if payload == "[DONE]":
            if not finished or not all(finished.values()):
                raise ValueError("Provider sent [DONE] without finish_reason=stop")
            return "".join(chunks).strip(), usage
        ev = _sse_event(payload)
        if ev.get("usage"):
            usage = ev["usage"]
        for ch in ev.get("choices", []):
            reason = ch.get("finish_reason")
            if reason not in (None, "stop"):
                raise ValueError("Provider stopped before producing a final response")
            index = ch.get("index", 0)
            finished[index] = reason == "stop" or finished.get(index, False)
            delta = ch.get("delta") or {}
            text = delta.get("content")
            if text:
                chunks.append(text)
    raise ValueError("SSE ended before [DONE]")


def _iter_readline(resp: Any):
    while True:
        raw = resp.readline()
        if not raw:
            break
        yield raw


def _replace_output(job: BatchJob, text: str) -> int:
    target = job.output_path
    if job.allowed_root is not None:
        target = _ensure_safe_path(job.allowed_root, str(target), allow_missing=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    if job.append and target.exists():
        previous = target.read_text(encoding="utf-8-sig")
        text = previous.rstrip() + "\n\n" + text
    data = (text + "\n").encode("utf-8")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return len(data)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def run_single_job(job: BatchJob, api_key: str) -> dict[str, Any]:
    t0 = time.time()
    assert_no_outbound_secrets(job.prompt)

    if job.model in ANTHROPIC_MODELS:
        url = ANTHROPIC_URL
        payload: dict[str, Any] = {
            "model": job.model,
            "max_tokens": job.max_tokens,
            "stream": True,
            "messages": [{"role": "user", "content": job.prompt}],
        }
        headers = {
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "x-opencode-session": job.session_id,
            "User-Agent": USER_AGENT,
            "Connection": "close",
        }
        parser = parse_anthropic_sse
    elif job.model in OPENAI_MODELS:
        url = OPENAI_URL
        payload = {
            "model": job.model,
            "max_tokens": job.max_tokens,
            "stream": True,
            "stream_options": {"include_usage": True},
            "messages": [{"role": "user", "content": job.prompt}],
        }
        if job.reasoning_effort:
            payload["reasoning_effort"] = job.reasoning_effort
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            "x-opencode-session": job.session_id,
            "User-Agent": USER_AGENT,
            "Connection": "close",
        }
        parser = parse_openai_sse
    else:
        raise ValueError(f"Unsupported opencode-go model: {job.model}")

    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), method="POST", headers=headers
    )
    try:
        opener = urllib.request.build_opener(_NoRedirectHandler)
        with opener.open(req, timeout=job.timeout_sec) as resp:
            text, usage = parser(_iter_readline(resp))
        if not text:
            raise ValueError("Provider returned an empty response")
        written_bytes = _replace_output(job, text)
    except urllib.error.HTTPError as exc:
        return {
            "job_id": job.job_id,
            "model": job.model,
            "ok": False,
            "sec": round(time.time() - t0, 1),
            "error": f"HTTP {exc.code}",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "job_id": job.job_id,
            "model": job.model,
            "ok": False,
            "sec": round(time.time() - t0, 1),
            "error": f"{type(exc).__name__}: {exc}",
        }

    return {
        "job_id": job.job_id,
        "model": job.model,
        "ok": True,
        "sec": round(time.time() - t0, 1),
        "chars": len(text),
        "bytes": written_bytes,
        "output": str(job.output_path),
        "usage": usage,
    }


def load_manifest(path: Path, *, allowed_root: Path | None = None) -> list[BatchJob]:
    raw = json.loads(path.read_text(encoding="utf-8-sig"))
    if allowed_root is not None:
        allowed_root = Path(allowed_root).absolute()
    destinations = set()
    file_ids = set()
    for item in raw["jobs"]:
        if allowed_root is not None:
            output = _ensure_safe_path(allowed_root, item["output_path"], allow_missing=True)
            item["output_path"] = output
        else:
            output = Path(item["output_path"]).resolve()
        try:
            info = output.stat()
            file_id = (info.st_dev, info.st_ino) if info.st_ino else None
        except FileNotFoundError:
            file_id = None
        if output in destinations or file_id in file_ids:
            raise ValueError("Duplicate output_path in manifest")
        destinations.add(output)
        if file_id is not None:
            file_ids.add(file_id)
    jobs: list[BatchJob] = []
    for item in raw["jobs"]:
        jobs.append(
            BatchJob(
                job_id=item["job_id"],
                model=item["model"],
                session_id=item["session_id"],
                output_path=Path(item["output_path"]),
                allowed_root=allowed_root,
                prompt=build_prompt_from_spec(item, allowed_root=allowed_root),
                max_tokens=int(item.get("max_tokens", 32768)),
                reasoning_effort=item.get("reasoning_effort"),
                timeout_sec=int(item.get("timeout_sec", 240)),
                append=bool(item.get("append", False)),
            )
        )
    return jobs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Parallel OpenCode Go streaming batch runner")
    parser.add_argument("manifest", help="Path to JSON batch manifest")
    parser.add_argument("--allowed-root", type=Path, help="Restrict context and output files to this root")
    parser.add_argument("--workers", type=int, default=4, help="Max concurrent jobs")
    parser.add_argument("--dry-run", action="store_true", help="Validate manifest & secrets only")
    args = parser.parse_args(argv)

    jobs = load_manifest(Path(args.manifest), allowed_root=args.allowed_root)
    if args.dry_run:
        summary = [
            {"job_id": j.job_id, "model": j.model, "prompt_chars": len(j.prompt), "output": str(j.output_path)}
            for j in jobs
        ]
        print_clamped({"dry_run": True, "count": len(jobs), "jobs": summary})
        return 0

    api_key = os.environ.get("OPENCODE_API_KEY", "")
    if not api_key:
        print_clamped({"error": "OPENCODE_API_KEY not set in environment"})
        return 2

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, min(args.workers, len(jobs)))) as ex:
        futs = {ex.submit(run_single_job, j, api_key): j for j in jobs}
        for fut in as_completed(futs):
            results.append(fut.result())

    results.sort(key=lambda r: r["job_id"])
    ok_count = sum(1 for r in results if r.get("ok"))
    print_clamped({"ok": ok_count, "total": len(results), "results": results})
    return 0 if ok_count == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
