# Changelog

## 0.1.0 (2026-12-17)

First release.

- Claude Code plugin with a `PreToolUse` hook that checks `git clone`, `gh repo clone`, `git submodule add`, `npx degit` and `npx tiged` targets before they run, and denies the command on a BLOCK verdict.
- Portable Agent Skill for Codex, Antigravity, Gemini CLI and other tools.
- CLI: `check` (remote GitHub repo, no clone), `scan` (local folder), `--json`, exit codes.
- Rules for repo reputation, install-time traps, AI agent traps (prompt injection, hidden Unicode, project hooks, MCP configs), payloads, bait and OSV malicious packages.
