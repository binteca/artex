# PREGOLIVE — artex

Internal autonomous AI penetration testing workspace (`Binteca/Security/artex`, `chmjdev/artex`, GitLab `binteca/security/artex`), deployed as a native Go 1.26 systemd service (`artex.service`) on `lab01` (`127.0.0.1:3203`, `https://artex.int`, alias `https://artex.binteca.int`; WireGuard SSL-only, never gated per Rule #68), backed by `lab01` native PostgreSQL 15 (`artex` DB on `127.0.0.1:5432`) and Zeus gateway (`http://127.0.0.1:3188/v1`, `zeus/profile/artex-pentest`).

Configuration alone is never evidence of release. Keep `"released": false` in `jcds.config` until every live check below is verified against the deployed production build.

## Standards, Build & Code Quality
- [x] `jcds.config` declares `driver: "native"`, `suite: "binteca"`, `ports.dev/prod: 3203`, `domains.prod: "artex.int"`, `prod_aliases: ["artex.binteca.int"]`, `jcds_env_file: true`, no `access_gate` (Rule #68), and loopback defaults (`127.0.0.1:3203` / `127.0.0.1:8788`).
- [x] Root `Dockerfile` removed so execution driver declaration (`native`) has no contradiction (`STANDARDS.md §3`).
- [x] `.env.example` uses `ARTEX_*` prefixed variables only; `agent/provider.go` supports `ARTEX_ANTHROPIC_API_KEY` and `ARTEX_OPENAI_API_KEY` (preserving upstream `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` fallback); `server/env_scrub.go` scrubs `ARTEX_ZEUS_API_KEY`, `ARTEX_ANTHROPIC_API_KEY`, and `ARTEX_OPENAI_API_KEY` alongside existing startup secrets before spawning child shells.
- [x] `extension/popup.html` and the embedded Next.js UI both declare `<meta name="viewport" content="width=device-width, initial-scale=1">` (verified live on `https://artex.int/` and `https://artex.int/login/`).
- [x] `go test -count=1 ./...` passes across all 22 Go test packages (including `agent`, `config`, `ghidra`, `cmd/artex`, `server`, `traffic`).
- [x] `jcds standards ~/Projects/Binteca/Security/artex` passes with 0 FAILs and 0 WARNs.

## Live `lab01` Perimeter, Auth, DB & Zeus Acceptance
- [x] **DNS & Rule #68 perimeter:** `artex.int` and `artex.binteca.int` resolve via `chinstrap` Unbound (`172.29.82.1`) to `172.29.82.117`; `/etc/apache2/sites-available/artex-prod.conf` has `0` `<VirtualHost *:80>`, `1` `<VirtualHost *:443>`, zero gate/Basic-Auth directives, and zero entries in `/etc/jcds/gate.json`.
- [x] **Strict TLS & redirects:** `https://artex.int/api/health` -> `200 {"ok":true}`, `https://artex.binteca.int/api/health` -> `301 -> https://artex.int/api/health`, `http://artex.int/api/health` -> `301 -> https://artex.int/api/health`, anonymous `https://artex.int/api/models` -> `401 {"error":"Unauthorized"}` (all verified with `binteca-internal-root-ca.crt`, no `-k`).
- [x] **Systemd & JCDS env delivery (Rules #5, #12, #31):** `jcds remote service-check lab01 artex prod` confirms `artex.service` active/running, enabled on boot, listening strictly on `127.0.0.1:3203` and `127.0.0.1:8788`, with `/etc/jcds/env/artex-prod.env` (`root:jcds 0640`).
- [x] **Database health:** `lab01` native PostgreSQL 15 (`127.0.0.1:5432`, `/home/prodsvc/.local/ancops-pgdata`) serves `artex` database (`12 MB`, `69` public tables); `GET /api/ready` -> `200 {"ready":true}`.
- [x] **Authenticated API & Zeus LLM:** `POST /api/auth/login` (`ARTEX` with vaulted `apps/artex-lab01-admin`) -> `200`; `GET /api/llm` -> `200` (`zeus/profile/artex-pentest`, `http://127.0.0.1:3188/v1`, `key_set: true`); `POST /api/llm/test` -> `200 {"ok":true,"model":"zeus/profile/artex-pentest","reply":"OK"}`.
- [ ] **Post-polish CI build, `lab01` deploy & re-verification:** GitLab CI pipeline on `lab01` runner 3 passes (`build:frontend`, `build:linux`, `smoke:zeus`), freshly built Linux `amd64` binary staged via `jcds remote prepare-release` and deployed via `jcds remote deploy lab01 ~/Projects/Binteca/Security/artex prod --latest`.
- [ ] **Authenticated `POST /api/llm/models` via Zeus** verified returning live model list on the deployed build.
- [ ] **Rule #37 UI polish (`1440x900` & `375x812`)** re-verified with Playwright (strict CA TLS, `ignoreHTTPSErrors: false`) and visually inspected after deploying the mobile header, Overview table, and LLM recording empty-state fixes.
- [ ] **Backup & integrity drill:** verify `scripts/backup.sh --with-data` non-destructively on `lab01` (`pg_dump` + `gzip -t` + data tar verification, temporary output cleaned up). Note: `/etc/jcds/env/artex-prod.env` is already covered nightly (`19:00 UTC`) by `jcds-lab-native-backup.service` and vaulted off-host by `chinstrap`'s `jcds-lab-native-vault.service` (`19:15 UTC`); enrolling `lab01`'s user-owned PostgreSQL 15 cluster (`ancops-pgdata`: `artex`, `zeus`, `osintcore`, `pltfmid`, `openbot`) in an automated recurring off-host schedule remains an estate-level `lab01` follow-up.
- [ ] **`jcds-monitor` clean:** `0` FAIL rows and `0` `release:artex:prod` WARN on `lab01` after setting `"released": true` and redeploying.

## Known Operational Notes
- `artex.service` runs natively under `User=prodsvc` with `-exec-uid -1` (non-root systemd supervision on `lab01`, as documented in `docs/BINTECA.md`). Consequently, Artex displays its honest `"Agent isolation is degraded"` banner in the UI because tool shells inherit `prodsvc` rather than a separate root-spawned UID. Startup secrets (`ARTEX_PG_DSN`, `ARTEX_PG_PASSWORD`, `ARTEX_SECRET_KEY`, `ARTEX_ZEUS_API_KEY`, `ARTEX_ANTHROPIC_API_KEY`, `ARTEX_OPENAI_API_KEY`) are scrubbed from process env before child processes spawn.
