# Security Policy

## Supported Versions

Only the latest commit on `main` is supported.

## Practices

- Local configs, keys, caches, and reports use mode `0700` directories and `0600` files under XDG paths.
- Extension loading rejects world-writable and untrusted-owner paths.
- Encrypted assets use `scrypt`, AES-256-CTR via anonymous `fd:` pipes, and `HMAC-SHA256`.
- Archive extraction blocks absolute and `..` paths.

## Reporting

Report vulnerabilities privately via GitHub Security Advisories.

<!-- File-Version: 0.1.0-alpha.2+20261211 -->
