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

## Done (Verified 2026-12-07)
- Merged upstream `BaaRai/ARTEX` `main` (`b84e6695e1f28c69d6a23b1c80b7c6139680734a`, 572 commits ahead of `16d3a3f5`) into Binteca `main` at `2a953b248a1e555b1e56fa56b0781e19c91fd895`, preserving all Binteca customizations (deleted root `Dockerfile`, native `start.sh` / `scripts/backup.sh` / `jcds.config` with `ARTEX_ALLOW_UNISOLATED=1`, `ARTEX_*` `.env.example`, Zeus primary routing + `X-Zeus-Profile` in `agent/provider.go`, `OpenVerify` in `agent/worker.go`, `estate-audit`, route-scoped `pgListModels`, `server/env_scrub.go`, Rule #37 dashboard/mobile polish, and `wordlists/` packaging).
- GitLab CI (`binteca/security/artex`, runner `#3` `lab01-kvm`): pipeline `#11001` (`main@2a953b248a`) passed `build:frontend` (`#66362`) and `build:linux` (`#66363`, binary SHA-256 `59e1f8104e0f99a864c0dfb01668a439dd654804c09323538043981ed2ffcd7b`, `55,468,158` bytes).
- Staged via JCDS (`jcds remote prepare-release`) and deployed via `jcds remote deploy lab01 ~/Projects/Binteca/Security/artex prod --latest`.
- Verified live `lab01` & `https://artex.int` over WireGuard with strict Binteca Internal Root CA: `/opt/artex/artex` SHA-256 matches CI byte-for-byte, `GET /api/health` -> `200 {"ok":true}`, `GET /api/ready` -> `200 {"ready":true}` (PostgreSQL migrations `0022`–`0029` applied), `artex.binteca.int` -> `301`, anonymous `/api/models` -> `401`, authenticated `GET /api/health` -> `version: "binteca-2a953b24"`, `POST /api/llm/models` -> `59` live Zeus models, `POST /api/llm/test` (`zeus/profile/artex-pentest`) -> `200 {"ok":true,"reply":"OK","latency_ms":654}`, and `jcds-monitor` on `lab01` (`127.0.0.1:7071`) reports `0` `FAIL` rows (`local:artex:prod` `OK`, `supervise:artex:prod` `OK`).

## Done (Verified 2026-12-02)
- Onboarded and deployed native `artex.service` on `lab01` (`/opt/artex`, `/etc/jcds/env/artex-prod.env`, SSL-only Apache vhost on `artex.int` + `artex.binteca.int` 301 alias, Binteca Internal Root CA SAN coverage, `0` `:80` per-site vhosts, `0` gates).
- Achieved full `jcds standards` conformance (`0` FAILs, `0` WARNs): removed unused root `Dockerfile`, standardized `.env.example` on `ARTEX_*` variables, added prefixed key support in `agent/provider.go` and `ARTEX_ZEUS_API_KEY` / `ARTEX_ANTHROPIC_API_KEY` / `ARTEX_OPENAI_API_KEY` scrubbing in `server/env_scrub.go`, added viewport meta to `extension/popup.html`, and added `PREGOLIVE.md`, `status.md`, and `plan.md`.
- Added route-scoped global key fallback to `POST /api/llm/models` (matching `POST /api/llm/test` credential isolation) and verified `58` live Zeus models returned over `https://artex.int/api/llm/models`.
- Applied and verified Rule #37 mobile/desktop UI polish (`1440x900` & `375x812`, strict CA TLS, `docOverflowPx: 0`, `0` offenders/clipped/wrapped labels, `0` console/page errors across `/login`, `/function/tasks/`, `/dashboard/`, `/function/llm-records/`, `/system/llm/`).
- Upgraded `scripts/backup.sh` for native bare-metal `pg_dump` via `/etc/jcds/env/artex-prod.env` + `--with-data` archiving and verified a non-destructive drill on `lab01` (`69` tables dumped, `gzip -t` + `tar -tzf` pass).
- Verified GitLab CI pipeline `#10723` (`7ab29da803`, `build:frontend` `#64934`, `build:linux` `#64935`, `smoke:zeus` `#64936` — 6/6 Zeus model checks passed), staged binary SHA-256 `652ec73655e77ff77dc7c5ebbdf0557a62be40e6ae2fc57b5aecccee18879476`, and deployed via JCDS.

## Outstanding / Follow-Up
- **External Smoke Follow-Up (2026-12-07):** GitLab CI job `smoke:zeus` (`#66364` in pipeline `#11001`) passed startup, PostgreSQL migrations, `/api/health` `200`, anonymous `/api/llm` `401`, `zeus/profile/artex-pentest` (`OK`), and `orcarouter/orca/orcacyber-zero-1.5` (`OK`), but failed on `experientiallabs/deepseek-v4.1-flash-uncensored` with external upstream HTTP `429` (`insufficient_credits: -0.01 credits` on Experiential Labs). After topping up `https://platform.experientiallabs.ai/credits`, retry via `cd ~/Projects/JolaCorp/jcds && ./jcds gitlab retry binteca/security/artex 66364 --yes`.
- Enroll `lab01`'s user-owned PostgreSQL 15 cluster (`ancops-pgdata`, shared by `artex`, `zeus`, `osintcore`, `pltfmid`, `openbot`) and `/opt/artex/data` into an automated nightly off-host backup schedule + cold-restore drill (currently `/etc/jcds/env/artex-prod.env` is backed up nightly at `19:00 UTC` via `jcds-lab-native-backup.service` and vaulted off-host by `chinstrap` at `19:15 UTC`, and manual/scripted `scripts/backup.sh --with-data` is verified).
- Optional hardening: evaluate a dedicated unprivileged Linux executor UID (`-exec-uid`) to clear the degraded-isolation UI banner while preserving non-root systemd supervision.

## History
- **2026-12-07 (`2a953b24`)**: Merged upstream `BaaRai/ARTEX` `main` (`b84e6695`) into Binteca `main`, built in GitLab CI (`#11001` `build:frontend` `#66362` & `build:linux` `#66363`), deployed to `lab01` via JCDS, and verified live `https://artex.int` (`binteca-2a953b24`, DB migrations `0022`–`0029`, Zeus `59` models & `POST /api/llm/test` `200 OK`, `jcds-monitor` `0` `FAIL`). `smoke:zeus` (`#66364`) awaits Experiential Labs credit top-up (`-0.01 credits`).
- **2026-12-02**: Completed pre-go-live acceptance on `lab01` / `https://artex.int` (CI `#10723`, live Zeus `POST /api/llm/test` + `58`-model `POST /api/llm/models`, Rule #37 Playwright audit across 5 routes × 2 widths, non-destructive `scripts/backup.sh --with-data` drill, `jcds standards` 0 FAIL/0 WARN) and set `"released": true`.
- **2026-12-02 (`7ab29da`)**: Resolved JCDS standards warnings, hardened `ARTEX_ZEUS_API_KEY` env scrubbing, added route-scoped global key fallback to `POST /api/llm/models`, fixed Rule #37 mobile UI issues, and upgraded `scripts/backup.sh` for native `pg_dump`.
- **2026-12-02 (`9d8044a`)**: Onboarded native `artex` production service on `lab01` (`https://artex.int`, port `3203`).
- **2026-11-30 (`cc98fef`)**: Merged upstream `BaaRai/ARTEX` `main` (`16d3a3f`) into Binteca `main`.
- **2026-11-22**: Initialized `Binteca/Security/artex` (`chmjdev/artex`, GitLab `binteca/security/artex`) as an independent internal security workspace.
