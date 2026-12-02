# Artex — Status

## Current Status
- **Service**: `artex` (autonomous AI penetration testing workspace — backend, agents, MITM traffic proxy, tools, embedded Next.js web UI)
- **Repositories**: GitHub `https://github.com/chmjdev/artex` (`origin/main`, source only per Rule #53) · GitLab `https://gitlab.binteca.io/binteca/security/artex` (`gitlab/main`, CI runner #3 `lab01-kvm`)
- **Suite**: `binteca` (`Binteca/Security/artex`)
- **Stages**: `dev` (local loopback `3203`), `prod` (`lab01` native systemd service `artex.service`, loopback `127.0.0.1:3203`, MITM proxy `127.0.0.1:8788`, `https://artex.int`, alias `https://artex.binteca.int`, WireGuard SSL-only, never gated per Rule #68; no UAT per Rule #55)
- **Driver / Runtime**: Native Go 1.26 (`driver: "native"`, embedded static Next.js 16 export in `server/webui/dist`)
- **LLM Gateway**: Zeus (`http://127.0.0.1:3188/v1`, profile `artex-pentest`, model `zeus/profile/artex-pentest`, virtual key vaulted at `apps/artex-prod-zeus-api-key`; `58` models discovered via `POST /api/llm/models`, live `POST /api/llm/test` verified `200 OK`)
- **Datastore**: `lab01` native PostgreSQL 15 (`127.0.0.1:5432`, `/home/prodsvc/.local/ancops-pgdata`, database `artex`, `12 MB`, `69` public tables) + persistent data directory `/opt/artex/data` and JWT/encryption keys `/opt/artex/keys` (`0700`)
- **Admin Credential**: `ARTEX` administrator password stored in JCDS Vault (`apps/artex-lab01-admin`)
- **Release Gate**: **Released (`"released": true` in `jcds.config`, 2026-12-02)** after full pre-go-live verification recorded in `PREGOLIVE.md`

## Done (Verified 2026-12-02)
- Onboarded and deployed native `artex.service` on `lab01` (`/opt/artex`, `/etc/jcds/env/artex-prod.env`, SSL-only Apache vhost on `artex.int` + `artex.binteca.int` 301 alias, Binteca Internal Root CA SAN coverage, `0` `:80` per-site vhosts, `0` gates).
- Achieved full `jcds standards` conformance (`0` FAILs, `0` WARNs): removed unused root `Dockerfile`, standardized `.env.example` on `ARTEX_*` variables, added prefixed key support in `agent/provider.go` and `ARTEX_ZEUS_API_KEY` / `ARTEX_ANTHROPIC_API_KEY` / `ARTEX_OPENAI_API_KEY` scrubbing in `server/env_scrub.go`, added viewport meta to `extension/popup.html`, and added `PREGOLIVE.md`, `status.md`, and `plan.md`.
- Added route-scoped global key fallback to `POST /api/llm/models` (matching `POST /api/llm/test` credential isolation) and verified `58` live Zeus models returned over `https://artex.int/api/llm/models`.
- Applied and verified Rule #37 mobile/desktop UI polish (`1440x900` & `375x812`, strict CA TLS, `docOverflowPx: 0`, `0` offenders/clipped/wrapped labels, `0` console/page errors across `/login`, `/function/tasks/`, `/dashboard/`, `/function/llm-records/`, `/system/llm/`).
- Upgraded `scripts/backup.sh` for native bare-metal `pg_dump` via `/etc/jcds/env/artex-prod.env` + `--with-data` archiving and verified a non-destructive drill on `lab01` (`69` tables dumped, `gzip -t` + `tar -tzf` pass).
- Verified GitLab CI pipeline `#10723` (`7ab29da803`, `build:frontend` `#64934`, `build:linux` `#64935`, `smoke:zeus` `#64936` — 6/6 Zeus model checks passed), staged binary SHA-256 `652ec73655e77ff77dc7c5ebbdf0557a62be40e6ae2fc57b5aecccee18879476`, and deployed via JCDS.

## Outstanding / Follow-Up
- Enroll `lab01`'s user-owned PostgreSQL 15 cluster (`ancops-pgdata`, shared by `artex`, `zeus`, `osintcore`, `pltfmid`, `openbot`) and `/opt/artex/data` into an automated nightly off-host backup schedule + cold-restore drill (currently `/etc/jcds/env/artex-prod.env` is backed up nightly at `19:00 UTC` via `jcds-lab-native-backup.service` and vaulted off-host by `chinstrap` at `19:15 UTC`, and manual/scripted `scripts/backup.sh --with-data` is verified).
- Optional hardening: evaluate a dedicated unprivileged Linux executor UID (`-exec-uid`) to clear the degraded-isolation UI banner while preserving non-root systemd supervision.

## History
- **2026-12-02**: Completed pre-go-live acceptance on `lab01` / `https://artex.int` (CI `#10723`, live Zeus `POST /api/llm/test` + `58`-model `POST /api/llm/models`, Rule #37 Playwright audit across 5 routes × 2 widths, non-destructive `scripts/backup.sh --with-data` drill, `jcds standards` 0 FAIL/0 WARN) and set `"released": true`.
- **2026-12-02 (`7ab29da`)**: Resolved JCDS standards warnings, hardened `ARTEX_ZEUS_API_KEY` env scrubbing, added route-scoped global key fallback to `POST /api/llm/models`, fixed Rule #37 mobile UI issues, and upgraded `scripts/backup.sh` for native `pg_dump`.
- **2026-12-02 (`9d8044a`)**: Onboarded native `artex` production service on `lab01` (`https://artex.int`, port `3203`).
- **2026-11-30 (`cc98fef`)**: Merged upstream `BaaRai/ARTEX` `main` (`16d3a3f`) into Binteca `main`.
- **2026-11-22**: Initialized `Binteca/Security/artex` (`chmjdev/artex`, GitLab `binteca/security/artex`) as an independent internal security workspace.
