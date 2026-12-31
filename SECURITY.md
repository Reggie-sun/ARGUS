# Security Policy

ARGUS ingests untrusted web content continuously and integrates with LLM APIs and notification channels. Security boundaries are treated as first-class invariants.

## Built-In Security Controls

1. **SSRF & DNS-Rebinding Protection (`argus/security.py`, `argus/delivery.py`)**
   - Untrusted and internet-facing HTTP(S) fetches — including collectors, webpage diff watcher, Hunter discovery, external webhooks, remote `ntfy`, and LLM API calls — pass through `SafeAsyncTransport`.
   - `SafeAsyncTransport` blocks non-HTTP(S) schemes, embedded URL credentials, localhost/internal suffixes, RFC1918/loopback/link-local/cloud-metadata/CGNAT/ULA/multicast IPs, and IPv4-mapped IPv6 bypasses (`::ffff:127.0.0.1`), and enforces unconditional socket IP pinning with preserved `Host` header and TLS SNI (`trust_env=False`), per-hop redirect validation with cross-origin auth/cookie stripping, and streaming byte caps (5 MiB for feeds/pages, 2 MiB for LLM responses).
   - In TUN fake-IP environments (`198.18.0.0/15`), authoritative A+AAAA records are verified fail-closed over TLS DNS-over-HTTPS before allowing outbound connections.
   - **Trusted notification channel exceptions**:
     - Self-hosted local `ntfy` (`127.0.0.1`, `localhost`, or Docker Compose service hostname `ntfy`) uses a dedicated `httpx.AsyncClient(trust_env=False, follow_redirects=False)` so loopback/container push delivery works without opening public SSRF paths.
     - Optional `Apprise` notification URLs (loaded strictly from operator-controlled `0600` `data/secrets/apprise.urls`) are validated against an explicit scheme allowlist (`ALLOWED_APPRISE_SCHEMES`) and checked with public-IP SSRF validation. `json(s)`/`ntfy(s)`/`gotify(s)` are sent through `SafeAsyncTransport`. The remaining schemes are sent by the `apprise` library without redirects: vendor services at fixed addresses, `bark`, whose host is validated before each send, and `mailto(s)`, whose SMTP host is validated. Apprise resolves a `bark` host again when it sends, so a DNS-rebinding window remains for bark servers whose DNS an attacker controls. SMTP without verified TLS connects to the validated IP. SMTP with verified TLS connects by name, so a rebound name can still receive a connection attempt, but no login or message.

2. **Prompt Injection Isolation & Epistemic Grounding (`argus/llm.py`)**
   - All scraped content is treated as untrusted input, stripped of control characters and boundary tags, XML-escaped, and isolated inside `<untrusted_source_data>` blocks.
   - Stage-1 structured intelligence extraction runs strictly **tool-free**, requires `finish_reason == "stop"`, rejects malformed/partial JSON, and deterministically validates every `FactClaim.source_ids` citation (demoting ungrounded claims or unverified URLs to `inferences`).

3. **Credential Hygiene & Provider Binding (`argus/config.py`, `argus/security.py`)**
   - API keys, ntfy credentials, Apprise URLs, and webhook URLs are read strictly from `0600` secret files or process environment variables and are never serialized to `argus.config.json`, SQLite, or logs.
   - The `ntfy` token is bound to the origin (scheme, host, port) it was entered for and is withheld from any other address until the operator enters it again.
   - Process startup disables core dumps (`RLIMIT_CORE=0`), and error logs scrub tokens/keys/URL credentials via regex redaction.
   - Provider-bound credential resolution prevents cross-provider key leakage: `OPENAI_API_KEY` is only sent when the effective target origin is `https://api.openai.com:443` or strictly matches `OPENAI_BASE_URL`'s canonical origin; legacy `AURELIS_API_KEY` / `ARGUS_AURELIS_KEY_FILE` are similarly bound to `aurelisapi.com` / `AURELIS_BASE_URL`; and an explicit missing key file fails closed instead of silently falling back to another provider's credentials.
   - LLM base URLs are restricted to HTTPS on port 443 with no query string, fragment, credentials, or dot-traversal segments, normalized via IDNA and verified against RFC-compliant public hostnames.

4. **Strict Separation of Public Showcase vs. Private Operator Mode (`argus/store.py`, `argus/public_web.py`, `deploy/`)**
   - Public Showcase (`serve-public`) runs as a dedicated unprivileged read-only process (`argus-pub`) that mounts no admin/write/LLM/mobile routes, reads a freshly constructed **public-only scrubbed** `DELETE`-mode SQLite snapshot (`Store.export_public_snapshot()`, containing only approved non-muted public items with `content=""`, allowlisted metadata/analysis, sanitized public briefings, active non-muted dynamic sources, built-in lenses, and empty private/operational tables), and applies recursive field allowlisting to every public DTO.
   - Operator Admin (`serve`) binds to loopback (`127.0.0.1`) by default; binding to a non-loopback host (including Docker `0.0.0.0`) requires `ARGUS_API_TOKEN` and enforces Bearer token or rate-limited `HttpOnly; SameSite=Strict` operator session cookie authentication.

## Operational Guidance

- Never expose the operator admin port (`18520`) directly to the public internet without a private VPN (Tailscale / SSH tunnel).
- Store all secrets under `data/secrets/` with `chmod 700 data/secrets` and `chmod 600 data/secrets/*`.
- Never commit `.env`, `data/`, `*.key`, or your local `argus.config.json` (ignored by `.gitignore`).
- ARGUS does not bypass logins, CAPTCHAs, paywalls, or platform access controls; configure official OAuth credentials where required (e.g., Reddit).

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities in public issues.
Instead, use GitHub **Private Vulnerability Reporting** (Security Advisories) on this repository with:
- Affected component/file and version or commit SHA
- Minimal reproduction steps or proof-of-concept
- Expected vs. actual security boundary behavior

We aim to acknowledge reports within 72 hours and ship a verified regression test with every fix.
