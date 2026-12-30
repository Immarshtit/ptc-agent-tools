# Security Policy

## Reporting a vulnerability

Please report security issues **privately** through GitHub's "Report a vulnerability" (Security Advisories) on this
repository. Do not open a public issue for security problems, and never include real API keys, tokens, or personal data
in a report — use placeholders. We aim to acknowledge reports within 7 days.

## Supported versions

Only the latest commit on the default branch is supported.

## Security boundaries

- **Local only.** `repo_ptc.py` reads only inside `--root`; it refuses `..` traversal, alternate data streams, symlinks and Windows junctions/reparse points, and secret-looking file names (`.env*`, `auth.json`, `*credentials*`, `*token*.txt`, `*.pem`, `*.key`, `id_rsa*`, …).
- **Outbound secret guard.** `oc_batch.py` refuses to send prompts that contain API keys, GitHub/AWS tokens, private key blocks, e-mail addresses, private IPv4 addresses, or bearer tokens. Pattern matching can miss secrets of other shapes — do not put secret files in `context_files`.
- The OpenCode API key is read only from the `OPENCODE_API_KEY` environment variable and is never written to disk or stdout.
- Output is bounded (default 4 KB) so tool results cannot flood an agent's context.

## Out of scope

- Secrets that you commit to your own fork or configuration.
- Behaviour of third-party CLIs and services this project calls (report those to their vendors).
