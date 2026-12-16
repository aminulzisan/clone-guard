# Security policy

## Reporting a vulnerability in clone-guard

If you find a way to make clone-guard run code from a scanned repository, leak a token, or be bypassed in a way that matters, please report it privately through GitHub's **Report a vulnerability** button (Security tab), not in a public issue.

## Reporting a malicious repository

clone-guard does not keep a list of bad repositories. Report malicious repositories to GitHub at https://github.com/contact/report-abuse, and malicious packages to the registry (npm, PyPI) and to https://github.com/ossf/malicious-packages so they reach the OSV database that clone-guard uses.

## Missed detections

If clone-guard missed something it should catch, open an issue describing the **technique** with a defanged example. Do not link to live malware.
