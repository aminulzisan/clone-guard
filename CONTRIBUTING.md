# Contributing

Thanks for helping make AI coding agents safer.

## Ground rules

- **Never add real malware, live malicious URLs or working payloads** to this repo, including in tests and issues. Build test fixtures at runtime from harmless, defanged pieces (see `test/clone-guard.test.mjs`). Use documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `example.com`.
- Keep the scanner **zero-dependency** and runnable on Node.js 18+.
- Every new rule needs a test that it fires, and a check that it does not fire on large real repos. Before opening a PR, run the scanner against a handful of popular repositories in the ecosystem your rule targets and include the results.
- Prefer CAUTION over BLOCK unless the pattern has almost no legitimate use.
- Findings must be written in plain language a non-security person understands.

## Development

```bash
node --test
node skills/clone-guard/scripts/clone-guard.mjs check owner/repo
node skills/clone-guard/scripts/clone-guard.mjs scan .
```

## Reporting false positives

Open an issue with the "False positive" template. Include the repo, the finding text and why it is legitimate.
