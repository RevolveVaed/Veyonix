# Contributing to Veyonix

Thank you for contributing to Veyonix. Please follow the engineering standards below to keep the codebase secure, reproducible, and maintainable.

## Development Workflow

1. **Package Manager:** Always use `pnpm@9` (`pnpm-lock.yaml` is the authoritative Node lockfile). Do not commit `package-lock.json` or `yarn.lock`.
2. **Commit Messages:** Commits are validated via Husky and Commitlint using [Conventional Commits](https://www.conventionalcommits.org/) (e.g., `feat(backend): ...`, `fix(agent): ...`, `chore(ci): ...`).
3. **Database Changes:** Never modify production or shared schemas ad hoc. Use additive Prisma migrations stored under `apps/backend/prisma/migrations/` and verify them against a clean PostgreSQL 17 test database.
4. **Testing & Safety:**
   - Run `pnpm typecheck`, `pnpm lint`, `pnpm --filter=@veyonix/backend test`, and `cargo test --workspace` before opening a PR.
   - Integration and E2E tests must only run against a dedicated disposable database whose name ends in `_test` (e.g., `veyonix_test`).
5. **Security:**
   - Never commit `.env` files, production credentials, private keys, or hardcoded device identities.
   - Every protected control-plane route must enforce authentication, tenant/organization scoping, and RBAC permissions.
