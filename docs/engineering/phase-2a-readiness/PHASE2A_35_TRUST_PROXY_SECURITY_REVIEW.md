# PHASE 2A — 35: Trust Proxy & Reverse Proxy Security Review

**Target Reviewed:** `resolveTrustProxy()` in `apps/backend/src/app.ts:24-40`, `apps/backend/src/config/index.ts:34`, `apps/backend/src/bootstrap/plugins.ts:62`, `apps/backend/src/modules/identity/presentation/controllers/AuthController.ts:38`, `apps/backend/.env.example:35-38`.

---

## 1. Deployment Topology Inspection (`VERIFIED`)

Inspection of `docker-compose.yml`, `infra/docker/*`, `apps/backend/Dockerfile`, and `.github/workflows/ci.yml` confirms:

- **No production reverse proxy (Nginx, Caddy, Traefik, AWS ALB, Cloudflare, or Kubernetes Ingress) is defined in this repository yet.**
- Therefore, **the exact production reverse-proxy hop/CIDR topology is NOT known from the repository and REQUIRES deployment-specific confirmation before production rollout.**

---

## 2. Security Analysis of `resolveTrustProxy()` (`VERIFIED`)

Fastify `5.12.8` removed numeric hop-count `trustProxy: 1` (fail-closed fix for peer-spoofing). Our final hardened `resolveTrustProxy()` enforces:

| Environment / `TRUST_PROXY` Value                               | Effective Fastify 5 Value            | Behavior & Security Guarantee                                                                                                                                                                                                                                             |
| :-------------------------------------------------------------- | :----------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `NODE_ENV=development` or `test` (`TRUST_PROXY` unset)          | `false`                              | Ignores all `X-Forwarded-For` / `X-Forwarded-Proto` / `X-Forwarded-Host` headers. Direct socket peer IP is always used (`Phase1Security` anti-spoofing test verified).                                                                                                    |
| `NODE_ENV=production` (`TRUST_PROXY` unset)                     | `'loopback, linklocal, uniquelocal'` | Trusts ONLY RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), and ULA (`fc00::/7`) immediate peers. Public internet clients CANNOT spoof `X-Forwarded-For` or `X-Forwarded-Proto`. |
| Explicit CIDR list (e.g. `TRUST_PROXY="127.0.0.1,10.0.1.0/24"`) | `'127.0.0.1,10.0.1.0/24'`            | Recommended production setting — narrows trust strictly to the exact ingress/LB subnet.                                                                                                                                                                                   |
| `TRUST_PROXY="false"`                                           | `false`                              | Safe fail-closed option if backend is directly exposed or on an untrusted corporate LAN without a reverse proxy.                                                                                                                                                          |
| `TRUST_PROXY="true"` _(Hardening added in final audit)_         | **THROWS startup error**             | Refuses wildcard `0.0.0.0/0` trust so operators cannot accidentally enable global `X-Forwarded-For` spoofing (`Phase2APlatformHardening.test.ts` verified).                                                                                                               |
| `TRUST_PROXY="1"` _(Hardening added in final audit)_            | **THROWS startup error**             | Refuses legacy Fastify 4 numeric hop-count so misconfiguration fails fast at boot instead of silently misbehaving (`Phase2APlatformHardening.test.ts` verified).                                                                                                          |

---

## 3. Specific Threat Vector Evaluation

1. **Direct Internet Exposure:** Safe against spoofing — public client IPs are not in `loopback`/`linklocal`/`uniquelocal`, so Fastify ignores client-supplied `X-Forwarded-For` and `X-Forwarded-Proto`.
2. **Corporate LAN / Shared VPC Direct Access (IMPORTANT CAVEAT — `MEDIUM`):** If Veyonix is deployed on-premises or in a shared VPC where **untrusted endpoints (e.g., managed Windows laptops in `10.0.0.0/8` or `192.168.0.0/16`) connect directly to the API port without a reverse proxy stripping/overwriting `X-Forwarded-For`**, the default `'loopback, linklocal, uniquelocal'` WOULD trust those internal clients' `X-Forwarded-For` header, enabling **rate-limit bypass and log IP spoofing**.
   - **Mandatory Deployment Requirement:** Operators MUST either (a) ensure all client traffic enters through a dedicated reverse proxy that strips/replaces `X-Forwarded-For` and set `TRUST_PROXY` to that proxy's exact IP/CIDR, OR (b) set `TRUST_PROXY=false` if no reverse proxy sits in front of the backend.
3. **Secure Cookie Flag (`AuthController.ts:38`):** `COOKIE_OPTIONS.secure` is bound directly to `env.NODE_ENV === 'production'`, **NOT** `request.protocol`. Therefore, spoofed `X-Forwarded-Proto: http` headers **CANNOT** downgrade `Set-Cookie: Secure` in production.
4. **Rate Limiting (`plugins.ts:62`) & Audit/Request Logging (`AuthController.ts:50`, `app.ts:79`):** Both consume `request.ip` (which uses `@fastify/proxy-addr@5` honoring `trustProxy`). Properly configured `TRUST_PROXY` ensures accurate client IPs in both Redis rate-limit keys (`veyonix:rl:{ip}`) and audit/access logs.
