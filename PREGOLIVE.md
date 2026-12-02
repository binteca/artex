# PREGOLIVE — artex

Internal autonomous AI penetration testing workspace (`Binteca/Security/artex`, `chmjdev/artex`, GitLab `binteca/security/artex`), deployed as a native Go 1.26 systemd service (`artex.service`) on `lab01` (`127.0.0.1:3203`, `https://artex.int`, alias `https://artex.binteca.int`; WireGuard SSL-only, never gated per Rule #68), backed by `lab01` native PostgreSQL 15 (`artex` DB on `127.0.0.1:5432`) and Zeus gateway (`http://127.0.0.1:3188/v1`, `zeus/profile/artex-pentest`).

Accepted for production release on **2026-12-02** after verifying every item below against live `https://artex.int` and `lab01`.

## Standards, Build & Code Quality
- [x] `jcds.config` declares `driver: "native"`, `suite: "binteca"`, `ports.dev/prod: 3203`, `domains.prod: "artex.int"`, `prod_aliases: ["artex.binteca.int"]`, `jcds_env_file: true`, no `access_gate` (Rule #68), and loopback defaults (`127.0.0.1:3203` / `127.0.0.1:8788`).
- [x] Root `Dockerfile` removed so execution driver declaration (`native`) has no contradiction (`STANDARDS.md §3`).
- [x] `.env.example` uses `ARTEX_*` prefixed variables only; `agent/provider.go` supports `ARTEX_ANTHROPIC_API_KEY` and `ARTEX_OPENAI_API_KEY` (preserving upstream `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` fallback); `server/env_scrub.go` scrubs `ARTEX_ZEUS_API_KEY`, `ARTEX_ANTHROPIC_API_KEY`, and `ARTEX_OPENAI_API_KEY` alongside existing startup secrets before spawning child shells.
- [x] `extension/popup.html` and the embedded Next.js UI both declare `<meta name="viewport" content="width=device-width, initial-scale=1">` (verified live on `https://artex.int/` and `https://artex.int/login/`).
- [x] `go test -count=1 ./...` passed across all 22 Go test packages (`agent`, `archivestore`, `chatbridge`, `cmd/artex`, `config`, `db`, `egress`, `enrich`, `evidence`, `ghidra`, `guard`, `hardening`, `intercept`, `knowledge`, `llmpool`, `llmrec`, `mcphttp`, `notify`, `report`, `server`, `sidequestion`, `traffic`, `traffic/hookvm`, `traffic/rewrite`).
- [x] `jcds standards ~/Projects/Binteca/Security/artex` conforms cleanly (`0` FAILs, `0` WARNs).

## Verified CI Build & `lab01` Production Deployment (2026-12-02)
- [x] **GitLab CI (`binteca/security/artex`, runner #3 `lab01-kvm`):** Pipeline `#10723` on `main` (`7ab29da803463d441cc8a2c7efc319ff9d4c1dac`) passed 3/3:
  - `build:frontend` (`#64934`, `53.5s`, `success`)
  - `build:linux` (`#64935`, `14.8s`, `success`) — Linux `amd64` binary SHA-256 `652ec73655e77ff77dc7c5ebbdf0557a62be40e6ae2fc57b5aecccee18879476` (`53,592,190` bytes)
  - `smoke:zeus` (`#64936`, `22.6s`, `success`) — 6/6 streaming + non-streaming Zeus model checks passed (`zeus/profile/artex-pentest`, `experientiallabs/deepseek-v4.1-flash-uncensored`, `orcarouter/orca/orcacyber-zero-1.5`), `health_status: 200`, `unauthenticated_api_status: 401`, `scan_started: false`, `passed: true`.
- [x] **JCDS binary staging & deploy:** Staged and activated on `lab01` via `jcds remote prepare-release lab01 artex --stage-file ... artex.next --sha256 652ec73655e77ff77dc7c5ebbdf0557a62be40e6ae2fc57b5aecccee18879476` + `--activate-file artex.next artex` and deployed via `jcds remote deploy lab01 ~/Projects/Binteca/Security/artex prod`. Verified `/opt/artex/artex` SHA-256 matches CI byte-for-byte.

## Live `lab01` Perimeter, Auth, DB, Zeus & UI Acceptance (2026-12-02)
- [x] **DNS & Rule #68 perimeter:** `artex.int` and `artex.binteca.int` resolve via `chinstrap` Unbound (`172.29.82.1`) to `172.29.82.117`; `/etc/apache2/sites-available/artex-prod.conf` has `0` `<VirtualHost *:80>`, `1` `<VirtualHost *:443>`, zero gate/Basic-Auth directives, and zero entries in `/etc/jcds/gate.json`.
- [x] **Strict TLS & redirects (`binteca-internal-root-ca.crt`, no `-k`):**
  - `GET https://artex.int/api/health` -> `200 {"ok":true}`
  - `GET https://artex.int/api/ready` -> `200 {"ready":true}`
  - `GET https://artex.binteca.int/api/health` -> `301 -> https://artex.int/api/health`
  - `GET http://artex.int/api/health` -> `301 -> https://artex.int/api/health`
  - Anonymous `GET https://artex.int/api/models` -> `401 {"error":"Unauthorized"}`
- [x] **Systemd & JCDS env delivery (Rules #5, #12, #31):** `jcds remote service-check lab01 artex prod` confirms `artex.service` active/running, enabled on boot, listening strictly on `127.0.0.1:3203` and `127.0.0.1:8788`, with `/etc/jcds/env/artex-prod.env` (`root:jcds 0640`, 17 keys delivered).
- [x] **Database health:** `lab01` native PostgreSQL 15 (`127.0.0.1:5432`, `/home/prodsvc/.local/ancops-pgdata`) serves `artex` database (`12 MB`, `69` public tables); `GET /api/ready` -> `200 {"ready":true}`.
- [x] **Authenticated API & Zeus LLM:**
  - `POST https://artex.int/api/auth/login` (`ARTEX` with vaulted `apps/artex-lab01-admin`) -> `200`
  - Authenticated `GET https://artex.int/api/health` -> `200` (`version: "binteca-7ab29da8"`, `go_version: "go1.26.11"`)
  - `GET https://artex.int/api/llm` -> `200` (`zeus/profile/artex-pentest`, `http://127.0.0.1:3188/v1`, `configured: true`, `key_set: true`)
  - `POST https://artex.int/api/llm/models` -> `200` (`ok: true`, `58` live Zeus models returned)
  - `POST https://artex.int/api/llm/test` -> `200 {"ok":true,"model":"zeus/profile/artex-pentest","reply":"OK","latency_ms":5389}`
- [x] **Rule #37 UI polish (`1440x900` & `375x812`, strict CA TLS, `ignoreHTTPSErrors: false`):**
  - Playwright measured 10/10 views (`/login`, `/function/tasks/`, `/dashboard/`, `/function/llm-records/`, `/system/llm/` at both `1440x900` and `375x812`): `docOverflowPx: 0`, `offenders: []`, `clipped: []`, `wrappedLabels: []`, `viewportMeta: "width=device-width, initial-scale=1"`, `0` console errors, `0` page errors.
  - Visually inspected all post-fix screenshots in `~/Harness/agent-out/artex-release-2026-12-02/verify/`: `artex-login-{1440x900,375x812}.png`, `artex-tasks-{1440x900,375x812}.png`, `artex-overview-{1440x900,375x812}.png`, `artex-llm-records-{1440x900,375x812}.png`, `artex-system-llm-{1440x900,375x812}.png`.
- [x] **Backup & integrity drill (non-destructive, 2026-12-02):** Executed `/opt/artex/scripts/backup.sh --with-data` on `lab01` into an ephemeral temp directory (cleaned up on exit):
  - `artex-db-20261202T150537Z.sql.gz`: `69,509` bytes, `gzip -t` pass, `69` `CREATE TABLE` statements, SHA-256 `7507b4001044b602d917a5103b447fd4aed565f4687f12997534e8da370e4a71`.
  - `artex-data-20261202T150537Z.tar.gz`: `6,824` bytes, `tar -tzf` pass, `11` entries, SHA-256 `aac397f7e67b0919ffdfbdb5a388632aa5641c45030e6939ca9c1a3f3e9f53ee`.
  - `/etc/jcds/env/artex-prod.env` is covered nightly (`19:00 UTC`) by `jcds-lab-native-backup.service` (`dir-jcds-etc-env.tar.gz`) and encrypted/pulled off-host to Cerebellum at `19:15 UTC` by `chinstrap`'s `jcds-lab-native-vault.service`.

## Honest Caveats / Follow-Up (Not Claimed Completed)
- **Automated recurring PG + data off-host schedule:** Enrolling `lab01`'s user-owned PostgreSQL 15 cluster (`/home/prodsvc/.local/ancops-pgdata`, shared by `artex`, `zeus`, `osintcore`, `pltfmid`, `openbot`) and `/opt/artex/data` into a recurring off-host backup timer + scheduled cold-restore drill remains an estate-level `lab01` follow-up.
- **Non-root agent isolation posture:** `artex.service` runs under `User=prodsvc` with `-exec-uid -1` (non-root systemd supervision on `lab01`, as documented in `docs/BINTECA.md`), so the UI displays Artex's `"Agent isolation is degraded"` banner. Startup secrets (`ARTEX_PG_DSN`, `ARTEX_PG_PASSWORD`, `ARTEX_SECRET_KEY`, `ARTEX_ZEUS_API_KEY`, `ARTEX_ANTHROPIC_API_KEY`, `ARTEX_OPENAI_API_KEY`) are scrubbed from process env before child processes spawn.
- **Release gate cutover:** Setting `"released": true` in this commit triggers a final GitLab CI build + `jcds remote deploy` on `lab01` to clear `jcds-monitor`'s `release:artex:prod` WARN.
