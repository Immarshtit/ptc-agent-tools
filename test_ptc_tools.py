"""Offline unit tests for lightweight local PTC tools (repo_ptc & oc_batch)."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
from types import SimpleNamespace
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import oc_batch
import repo_ptc


def test_repo_ptc_blocks_secret_paths_and_escape(tmp_path: Path) -> None:
    (tmp_path / "token.txt").write_text("dummy", encoding="utf-8")
    (tmp_path / "server.pem").write_text("dummy", encoding="utf-8")
    (tmp_path / "safe.py").write_text("def hello(x):\n    return x + 1\n", encoding="utf-8")

    assert repo_ptc.is_forbidden_secret_path(tmp_path / "token.txt") is True
    assert repo_ptc.is_forbidden_secret_path(tmp_path / "server.pem") is True
    for name in (".env", ".env.local", ".env-prod.json", ".env_local", "auth.json", "credentials.json", ".credentials.yaml",
                 "id_rsa", "id_rsa_backup.txt", "id_ed25519.pub", "bot-token.txt", "oauth_creds.json", ".netrc"):
        assert repo_ptc.is_forbidden_secret_path(tmp_path / name) is True, name
    for name in (".env.example", ".env.sample", ".env.template"):
        assert not repo_ptc.is_forbidden_secret_path(tmp_path / name)
    for name in (".envProd.json", "id_rsa2", ".env.example.local"):
        assert repo_ptc.is_forbidden_secret_path(tmp_path / name)
    assert repo_ptc.is_forbidden_secret_path(tmp_path / "safe.py") is False
    assert repo_ptc.is_forbidden_secret_path(tmp_path / "README.md") is False

    with pytest.raises(PermissionError):
        repo_ptc._ensure_safe_path(tmp_path, "token.txt")
    with pytest.raises(PermissionError):
        repo_ptc._ensure_safe_path(tmp_path, "../outside.txt")


def test_repo_ptc_outline_symbol_search_and_clamp(tmp_path: Path) -> None:
    sample = tmp_path / "mod.py"
    sample.write_text(
        "class Foo:\n"
        "    def bar(self, a, b=1):\n"
        "        return a + b\n\n"
        "def top_fn(x):\n"
        "    return x * 2\n",
        encoding="utf-8",
    )
    out = repo_ptc.outline_python_file(sample)
    assert out["total_lines"] == 6
    assert [s["name"] for s in out["symbols"]] == ["Foo", "top_fn"]
    assert out["symbols"][0]["methods"][0]["sig"] == "def bar(self, a, b)"

    sym = repo_ptc.read_python_symbol(sample, "Foo.bar")
    assert sym["lines"] == [2, 3]
    assert "return a + b" in sym["code"]

    srch = repo_ptc.search_workspace(tmp_path, r"return a \+ b")
    assert srch["match_count"] == 1
    assert srch["hits"][0]["line"] == 3

    big = {"items": ["x" * 200 for _ in range(50)]}
    clamped = repo_ptc.clamp_output(big, max_bytes=512)
    assert len(clamped.encode("utf-8")) <= 512
    assert json.loads(clamped)["truncated"] is True


def test_oc_batch_secret_guard_and_sse_parsers(tmp_path: Path) -> None:
    oc_batch.assert_no_outbound_secrets("Clean architectural prompt with no keys.")
    with pytest.raises(oc_batch.OutboundSecretError):
        oc_batch.assert_no_outbound_secrets("leak: sk-abcdefghijklmnopqrstuvwxyz12345")
    with pytest.raises(oc_batch.OutboundSecretError):
        oc_batch.assert_no_outbound_secrets("-----BEGIN RSA PRIVATE KEY-----")

    anth_stream = [
        b'event: message_start\n',
        b'data: {"type":"message_start","message":{"usage":{"input_tokens":10}}}\n',
        b'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Hello "}}\n',
        b'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"world"}}\n',
        b'data: {"type":"message_delta","usage":{"output_tokens":5}}\n',
        b'data: {"type":"message_stop"}\n',
        b'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"IGNORED_AFTER_STOP"}}\n',
    ]
    text, usage = oc_batch.parse_anthropic_sse(anth_stream)
    assert text == "Hello world"
    assert usage["input_tokens"] == 10 and usage["output_tokens"] == 5

    oai_stream = [
        b'data: {"choices":[{"delta":{"content":"Part 1 "},"finish_reason":null}]}\n',
        b'data: {"choices":[{"delta":{"content":"Part 2"}}]}\n',
        b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n',
        b'data: {"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":8}}\n',
        b'data: [DONE]\n',
        b'data: {"choices":[{"delta":{"content":"IGNORED"}}]}\n',
    ]
    text2, usage2 = oc_batch.parse_openai_sse(oai_stream)
    assert text2 == "Part 1 Part 2"
    assert usage2["completion_tokens"] == 8

    # Dry-run manifest check
    ctx_file = tmp_path / "ctx.md"
    ctx_file.write_text("safe context", encoding="utf-8")
    manifest = tmp_path / "m.json"
    manifest.write_text(
        json.dumps({
            "jobs": [{
                "job_id": "j1",
                "model": "qwen4-max",
                "session_id": "s1",
                "output_path": str(tmp_path / "out.md"),
                "prompt": "Review this",
                "context_files": [{"path": str(ctx_file), "label": "ctx"}],
            }]
        }),
        encoding="utf-8",
    )
    assert oc_batch.main([str(manifest), "--dry-run", "--allowed-root", str(tmp_path)]) == 0


def test_p0_01_search_blocks_junctions_and_cycles(tmp_path):
    root = tmp_path / "workspace"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (root / "safe.py").write_text("needle = 1", encoding="utf-8")
    (outside / "hidden.py").write_text("needle = 2", encoding="utf-8")
    folder_link, loop = root / "outside", root / "loop"
    if os.name == "nt":
        from _winapi import CreateJunction

        try:
            CreateJunction(str(outside), str(folder_link))
            CreateJunction(str(root), str(loop))
        except OSError as exc:
            pytest.skip(f"Filesystem junction unavailable: {exc}")
    else:
        folder_link.symlink_to(outside, target_is_directory=True)
        loop.symlink_to(root, target_is_directory=True)
    hits = repo_ptc.search_workspace(root, "needle")["hits"]
    assert [hit["file"] for hit in hits] == ["safe.py"]
    assert not repo_ptc.search_workspace(folder_link, "needle")["hits"]
    job = oc_batch.BatchJob("j", "glm-5.4", "s", folder_link / "new.md", "check", allowed_root=root)
    with pytest.raises(PermissionError):
        oc_batch._replace_output(job, "blocked")
    assert not (outside / "new.md").exists()
    with pytest.raises(PermissionError):
        oc_batch.build_prompt_from_spec(
            {"prompt": "check", "context_files": [{"path": str(folder_link / "hidden.py")}]},
            allowed_root=root,
        )


@pytest.mark.parametrize("link_kind", ["symlink", "reparse"])
def test_p0_01_search_blocks_file_reparse_point_before_read(tmp_path, monkeypatch, link_kind):
    apparent_file = tmp_path / "stub.py"
    apparent_file.write_text("needle", encoding="utf-8")
    lstat = Path.lstat

    def reparse_lstat(path):
        info = lstat(path)
        if path == apparent_file:
            mode = stat.S_IFLNK if link_kind == "symlink" else info.st_mode
            attributes = stat.FILE_ATTRIBUTE_REPARSE_POINT if link_kind == "reparse" else 0
            return SimpleNamespace(st_mode=mode, st_file_attributes=attributes)
        return info

    monkeypatch.setattr(Path, "lstat", reparse_lstat)
    assert repo_ptc.search_workspace(tmp_path, "needle")["files_scanned"] == 0


def test_p0_02_context_is_bounded_to_root_and_denylist(tmp_path, monkeypatch):
    approved = tmp_path / "root"
    approved.mkdir()
    (approved / "notes.md").write_text("context", encoding="utf-8-sig")
    (approved / ".env").write_text("fixture", encoding="utf-8")
    (tmp_path / "other.md").write_text("fixture", encoding="utf-8")
    monkeypatch.chdir(approved)
    spec = {"prompt": "safe", "context_files": [{"path": "notes.md"}]}
    assert oc_batch.build_prompt_from_spec(spec).endswith("\ncontext")
    for path in (".env", "../other.md", str(tmp_path / "other.md")):
        spec["context_files"][0]["path"] = path
        with pytest.raises(PermissionError):
            oc_batch.build_prompt_from_spec(spec)


def test_p0_02_manifest_cannot_override_trusted_root_or_read_disallowed_extensions(tmp_path, monkeypatch):
    approved = tmp_path / "approved"
    approved.mkdir()
    (approved / "notes.MD").write_text("approved context", encoding="utf-8")
    (approved / "sample.bin").write_bytes(b"\x00\xff")
    (approved / "sample.dat").write_text("plain text", encoding="utf-8")
    (tmp_path / "outside.md").write_text("outside context", encoding="utf-8")
    monkeypatch.chdir(approved)
    manifest = tmp_path / "batch.json"

    def write_manifest(context, specified_root):
        manifest.write_text(json.dumps({"allowed_root": str(specified_root), "jobs": [{
            "job_id": "j1", "model": "glm-5.4", "session_id": "s1", "prompt": "check",
            "output_path": "output.md", "context_files": [{"path": str(context)}],
        }]}), encoding="utf-8")

    write_manifest(tmp_path / "outside.md", tmp_path)
    with pytest.raises(PermissionError, match="escapes"):
        oc_batch.load_manifest(manifest)
    with pytest.raises(PermissionError, match="escapes"):
        oc_batch.main([str(manifest), "--dry-run", "--allowed-root", str(approved)])
    write_manifest("notes.MD", tmp_path / "missing")
    assert oc_batch.load_manifest(manifest, allowed_root=approved)[0].prompt.endswith("approved context")

    open_file = Path.open

    def reject_context_read(path, *args, **kwargs):
        assert path.suffix not in {".bin", ".dat"}
        return open_file(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", reject_context_read)
    for context in ("sample.bin", "sample.dat"):
        write_manifest(context, approved)
        with pytest.raises(PermissionError, match="extension"):
            oc_batch.load_manifest(manifest, allowed_root=approved)


def test_manifest_output_root(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    manifest = tmp_path / "jobs.json"

    def load(output):
        job = dict(job_id="j", model="glm-5.4", session_id="s", prompt="check", output_path=str(output))
        manifest.write_text(json.dumps({"jobs": [job]}), encoding="utf-8")
        return oc_batch.load_manifest(manifest, allowed_root=root)[0]

    for path in ("../out.md", tmp_path / "out.md", "new/.envProd.json"):
        with pytest.raises(PermissionError):
            load(path)
    job = load("new/out.md")
    assert job.output_path == root / "new" / "out.md"
    oc_batch._replace_output(job, "done")
    assert job.output_path.read_bytes() == b"done\n"


def test_no_redirects():
    opener = oc_batch.urllib.request.build_opener(oc_batch._NoRedirectHandler)
    handler = next(h for h in opener.handlers if isinstance(h, oc_batch.urllib.request.HTTPRedirectHandler))
    assert handler.redirect_request(None, None, 302, "", {}, "https://example.org") is None


# Synthetic test fixtures only: documentation-style dummy values (RFC 1918 ranges,
# loopback, example.com). None of them refers to a real host, user, or credential.
@pytest.mark.parametrize("value", [
    "user@example.com", "10.0.0.1", "172.16.1.2", "172.31.1.2",
    "ghs_" + "x" * 36, "169.254.169.254", "100.64.0.1", "100.127.255.255",
    "fc00::1", "fd12::2", "[FE80::1]", "febf::2",
    "192.168.1.10", "127.0.0.1", "Bearer dummy-token",
])
def test_p0_02_new_outbound_patterns(value):
    with pytest.raises(oc_batch.OutboundSecretError):
        oc_batch.assert_no_outbound_secrets(f"fixture {value}")
    oc_batch.assert_no_outbound_secrets("172.32.0.1")


def test_new_02_email_scan_of_long_local_part_is_linear():
    run = "x" * 44_000
    started = time.perf_counter()
    oc_batch.assert_no_outbound_secrets(run)
    assert time.perf_counter() - started < 0.050
    with pytest.raises(oc_batch.OutboundSecretError, match="email"):
        oc_batch.assert_no_outbound_secrets(run + "+tag@example.com")


@pytest.mark.parametrize("model,stream", [
    ("qwen4-max", b'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"partial"}}\n'),
    ("qwen4-max", b'data: {"type":"error"}\ndata: {"type":"message_stop"}\n'),
    ("qwen4-max", b'data: [DONE]\n'),
    ("qwen4-max", b'data: {"type":"message_delta","delta":{"stop_reason":"max_tokens"}}\n'
     b'data: {"type":"message_stop"}\n'),
    ("glm-5.4", b'data: {"choices":[{"delta":{"content":"partial"}}]}\n'),
    ("glm-5.4", b'data: {"error":{"message":"fixture"}}\ndata: [DONE]\n'),
    ("glm-5.4", b'event: error\ndata: [DONE]\n'),
    ("glm-5.4", b'data: [DONE]\n'),
    ("glm-5.4", b'data: {"choices":[{"delta":{"content":"truncated"},"finish_reason":"length"}]}\n'
     b'data: [DONE]\n'),
    ("glm-5.4", b'data: {"choices":[{"index":0,"delta":{"content":"complete"},"finish_reason":"stop"},'
     b'{"index":1,"delta":{"content":"partial"},"finish_reason":null}]}\ndata: [DONE]\n'),
])
def test_p0_03_failed_or_empty_stream_preserves_existing_output(tmp_path, monkeypatch, model, stream):
    output = tmp_path / "out.md"
    output.write_bytes(b"original")
    monkeypatch.setattr(oc_batch.urllib.request.OpenerDirector, "open", lambda *a, **kw: io.BytesIO(stream))
    job = oc_batch.BatchJob("job", model, "session", output, "safe")
    assert not oc_batch.run_single_job(job, "fixture")["ok"]
    assert output.read_bytes() == b"original"
    assert list(tmp_path.iterdir()) == [output]


@pytest.mark.parametrize("reason", ["error", "content_filter", "length", "unknown", "", None])
@pytest.mark.parametrize("existing", [False, True])
def test_p0_03_openai_done_without_success_does_not_publish(tmp_path, monkeypatch, reason, existing):
    output = tmp_path / "out.md"
    if existing:
        output.write_bytes(b"original")
    event = {"choices": [{"delta": {}, "finish_reason": reason}]}
    response = (b'data: {"choices":[{"delta":{"content":"partial"},"finish_reason":null}]}\n'
                + f"data: {json.dumps(event)}\ndata: [DONE]\n".encode())
    monkeypatch.setattr(oc_batch.urllib.request.OpenerDirector, "open", lambda *a, **kw: io.BytesIO(response))
    job = oc_batch.BatchJob("job", "glm-5.4", "session", output, "safe")
    assert not oc_batch.run_single_job(job, "fixture")["ok"]
    if existing:
        assert output.read_bytes() == b"original"
    else:
        assert not output.exists()


def test_p0_03_successful_append_uses_atomic_replace(tmp_path, monkeypatch):
    output = tmp_path / "out.md"
    output.write_bytes(b"original")
    response = b'data: {"choices":[{"delta":{"content":"complete"},"finish_reason":"stop"}]}\ndata: [DONE]\n'
    monkeypatch.setattr(oc_batch.urllib.request.OpenerDirector, "open", lambda *a, **kw: io.BytesIO(response))
    job = oc_batch.BatchJob("job", "glm-5.4", "session", output, "safe", append=True)
    replace = Path.replace

    def inspect(temp, target):
        assert temp != target
        assert target.read_bytes() == b"original"
        assert temp.read_bytes() == b"original\n\ncomplete\n"
        return replace(temp, target)

    monkeypatch.setattr(Path, "replace", inspect)
    assert oc_batch.run_single_job(job, "fixture")["ok"]
    assert output.read_bytes() == b"original\n\ncomplete\n"


def test_p0_03_duplicate_manifest_outputs_are_rejected_before_context_read(tmp_path):
    manifest = tmp_path / "batch.json"
    first = {"output_path": str(tmp_path / "out.md")}
    second = {"output_path": str(tmp_path / "missing" / ".." / "out.md")}
    manifest.write_text(json.dumps({"jobs": [first, second]}), encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate output_path"):
        oc_batch.load_manifest(manifest)


@pytest.mark.parametrize("budget", [0, 1, 2, 32, 128, 512, 4096])
def test_p1_01_clamp_accounts_for_escapes_and_multibyte_text(budget):
    result = repo_ptc.clamp_output({"value": '"\\\n한🙂' * 2000}, budget)
    assert len(result.encode("utf-8")) <= budget
    if budget:
        json.loads(result)


@pytest.mark.parametrize("dry_run", [False, True])
def test_p1_01_batch_stdout_is_bounded(tmp_path, capsys, monkeypatch, dry_run):
    jobs = [oc_batch.BatchJob(f'{i}"\\한' * 100, "glm-5.4", "session",
                             tmp_path / f"out-{i}", "safe") for i in range(80)]
    monkeypatch.setattr(oc_batch, "load_manifest", lambda _, *, allowed_root: jobs)
    monkeypatch.setattr(oc_batch, "run_single_job", lambda job, key: {"job_id": job.job_id, "ok": True})
    monkeypatch.setenv("OPENCODE_API_KEY", "fixture")
    assert oc_batch.main(["unused"] + (["--dry-run"] if dry_run else [])) == 0
    output = capsys.readouterr().out
    assert len(output.encode("utf-8")) <= 4096
    assert json.loads(output)["truncated"] is True


def test_p1_02_bom_python_and_manifest(tmp_path):
    script = tmp_path / "mod.py"
    script.write_text("def f():\n    return 1\n", encoding="utf-8-sig")
    assert repo_ptc.outline_python_file(script)["symbols"][0]["name"] == "f"
    assert repo_ptc.read_python_symbol(script, "f")["code"].startswith("1: def f")
    assert repo_ptc.search_workspace(tmp_path, "^def")["match_count"] == 1
    manifest = tmp_path / "batch.json"
    manifest.write_text('{"jobs":[]}', encoding="utf-8-sig")
    assert oc_batch.load_manifest(manifest) == []


def test_p1_03_git_rejects_option_and_propagates_failure(monkeypatch):
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        if args[3] == "rev-parse":
            return SimpleNamespace(returncode=0, stdout="deadbeef\n")
        return SimpleNamespace(returncode=7, stdout="")

    monkeypatch.setattr(repo_ptc.subprocess, "run", run)
    with pytest.raises(SystemExit) as exc:
        repo_ptc.main(["diff", "--ref=--output=fixture"])
    assert exc.value.code == 2
    assert not calls
    assert repo_ptc.main(["diff", "--ref", "HEAD"]) == 7
    assert calls[0][3:] == ["rev-parse", "--verify", "--end-of-options", "HEAD^{tree}"]
    assert calls[1][3:] == ["diff", "--numstat", "deadbeef", "--"]


def test_p1_03_real_git_uses_ref_as_revision(tmp_path, monkeypatch):
    git = shutil.which("git")
    if git is None:
        pytest.skip("Git executable unavailable")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

    def git_run(*args):
        return subprocess.run([git, "-C", str(tmp_path), *args], check=True,
                              capture_output=True, text=True, timeout=15).stdout.strip()

    git_run("init", "--template=")
    tracked = tmp_path / "tracked.txt"
    tracked.write_bytes(b"first\n")
    git_run("add", "--", tracked.name)
    baseline = git_run("write-tree")
    git_run("update-ref", "refs/tags/baseline", baseline)
    tracked.write_bytes(b"first\nsecond\n")
    result = repo_ptc.git_diff_summary(tmp_path, "baseline")
    assert result["rc"] == 0
    assert result["files"] == [{"added": "1", "deleted": "0", "file": "tracked.txt"}]
    assert repo_ptc.git_diff_summary(tmp_path, "unknown-ref")["rc"] != 0
