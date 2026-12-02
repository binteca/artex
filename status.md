# Artex — Status

## Current Status
- **Service**: `artex` (autonomous AI penetration testing workspace — backend, agents, MITM traffic proxy, tools, embedded Next.js web UI)
- **Repositories**: GitHub `https://github.com/chmjdev/artex` (`origin/main`, source only per Rule #53) · GitLab `https://gitlab.binteca.io/binteca/security/artex` (`gitlab/main`, CI runner #3 `lab01-kvm`)
- **Suite**: `binteca` (`Binteca/Security/artex`)
- **Stages**: `dev` (local loopback `3203`), `prod` (`lab01` native systemd service `artex.service`, loopback `127.0.0.1:3203`, MITM proxy `127.0.0.1:8788`, `https://artex.int`, alias `https://artex.binteca.int`, WireGuard SSL-only, never gated per Rule #68; no UAT per Rule #55)
- **Driver / Runtime**: Native Go 1.26 (`driver: "native"`, embedded static Next.js 16 export in `server/webui/dist`)
- **LLM Gateway**: Zeus (`http://127.0.0.1:3188/v1`, profile `artex-pentest`, model `zeus/profile/artex-pentest`, virtual key vaulted at `apps/artex-prod-zeus-api-key`)
- **Datastore**: `lab01` native PostgreSQL 15 (`127.0.0.1:5432`, `/home/prodsvc/.local/ancops-pgdata`, database `artex`, `12 MB`, `69` public tables) + persistent data directory `/opt/artex/data` and JWT/encryption keys `/opt/artex/keys` (`0700`)
- **Admin Credential**: `ARTEX` administrator password stored in JCDS Vault (`apps/artex-lab01-admin`)
- **Release Gate**: Pre-go-live polish & final verification in progress (`"released": false` until live re-verification completes)

## Done
- Onboarded native `lab01` production deployment (`jcds.config`, `start.sh`, `docs/BINTECA.md`, `/etc/jcds/env/artex-prod.env`, SSL-only Apache vhost on `artex.int` + `artex.binteca.int` 301 alias, Binteca Internal Root CA SAN coverage).
- Resolved `jcds standards` warnings: removed unused root `Dockerfile` (`execution-driver`), migrated `.env.example` to `ARTEX_*` variables with prefixed key support + `server/env_scrub.go` coverage (`env-prefix`), added viewport meta to `extension/popup.html` (`mobile-viewport`), and authored `PREGOLIVE.md`, `status.md`, and `plan.md`.
- Added route-scoped global key fallback to `POST /api/llm/models` (matching `POST /api/llm/test` SSRF/credential isolation guarantees) so env-configured Zeus model discovery works out of the box.
- Applied Rule #37 mobile polish fixes (`375x812`): prevented top-navbar version string wrapping on narrow viewports, wrapped the Overview Tasks table in a horizontal scroll container with non-wrapping headers, and made the LLM Recording empty state and filter toolbar responsive without right-edge clipping.
- Updated `scripts/backup.sh` to support native `pg_dump` via `/etc/jcds/env/artex-prod.env` (`ARTEX_PG_DSN`) and `--with-data` archiving of `${ARTEX_DATA_DIR}`.
- Verified live `https://artex.int` Rule #68 perimeter, strict CA TLS, `artex.service` health, `artex` PostgreSQL DB, authenticated login, and live `POST /api/llm/test` via Zeus (`zeus/profile/artex-pentest`).

## Outstanding
- Push polish & standards commit to `origin/main` and `gitlab/main`, confirm green GitLab CI (`build:frontend`, `build:linux`, `smoke:zeus`), stage and deploy the rebuilt binary on `lab01` via JCDS.
- Re-verify live `POST /api/llm/models`, Playwright Rule #37 screenshots (`1440x900` and `375x812`), and non-destructive `scripts/backup.sh` drill on `lab01`.
- Flip `"released": true` once all acceptance gates pass and confirm `jcds-monitor` shows `0` FAIL and `0` `release:artex:prod` WARN.
- Estate-level follow-up: enroll `lab01`'s user-owned PostgreSQL 15 cluster (`ancops-pgdata`, shared by `artex`, `zeus`, `osintcore`, `pltfmid`, `openbot`) and `/opt/artex/data` into an automated recurring off-host backup timer (currently `/etc/jcds/env/artex-prod.env` is covered nightly via `jcds-lab-native-backup.service` + `chinstrap` `jcds-lab-native-vault.service`).

## History
- **2026-12-02**: Completed standards cleanup, Zeus env secret scrubbing, `POST /api/llm/models` env-key support, Rule #37 mobile UI polish, native `scripts/backup.sh` support, and initial live `lab01` + Zeus acceptance verification.
- **2026-12-02 (`9d8044a`)**: Onboarded native `artex` production service on `lab01` (`https://artex.int`, port `3203`).
- **2026-11-30 (`cc98fef`)**: Merged upstream `BaaRai/ARTEX` `main` (`16d3a3f`) into Binteca `main`.
- **2026-11-22**: Initialized `Binteca/Security/artex` (`chmjdev/artex`, GitLab `binteca/security/artex`) as an independent internal security workspace.
