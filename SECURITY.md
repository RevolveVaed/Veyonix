# Security Policy

## Reporting a Vulnerability

Veyonix is a multi-tenant endpoint security and management platform. If you discover a security vulnerability—especially involving tenant isolation, authentication, device identity, cryptography, or remote command execution—please report it responsibly rather than opening a public issue.

- **Contact:** security@veyonix.com
- **Include:** A clear description of the issue, affected component(s), reproduction steps or proof-of-concept, and any suggested remediation.

## Security Expectations for Contributors

- Maintain strict multi-tenant isolation across API authorization, RBAC, and database access.
- Fail closed on authentication, enrollment, provisioning, and command authorization failures when critical dependencies are unavailable.
- Never store plaintext secrets, private keys, or hardcoded production credentials in source control or endpoint disk storage.
- Keep dependencies pinned and audited across both `pnpm-lock.yaml` and `apps/agent/Cargo.lock`.
