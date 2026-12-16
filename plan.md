# Artex — Plan

## Architecture & Operational Direction
- Operate `artex` as a native Go 1.26 systemd service on `lab01` (`artex.service`, `127.0.0.1:3203`, MITM proxy `127.0.0.1:8788`), reachable strictly over estate WireGuard TLS at `https://artex.int` (alias `https://artex.binteca.int`, Rule #68: SSL-only on `:443`, never gated, Binteca Internal Root CA).
- Route all LLM inference through the internal Zeus super gateway (`http://127.0.0.1:3188/v1`, profile `artex-pentest`, `zeus/profile/artex-pentest`) using Artex's vaulted scoped virtual key (`apps/artex-prod-zeus-api-key`) with zero free-tier models (Rule #58).
- Keep all Linux/web builds strictly on GitLab CI (`binteca/security/artex`, `lab01` runner #3 `kvm`, Go 1.26.11) and deploy verified artifacts strictly through JCDS (`jcds remote prepare-release` + `jcds remote deploy`).
- Pair cleanly with the companion native client suite in `Binteca/Security/artex-ui` (macOS Workbench, Android APK built on Arch VM runner #7, iOS TestFlight).

## Go-Live & Post-Release Milestones
1. **Go-Live Acceptance (Completed 2026-12-02)**: Achieved `jcds standards` conformance (`0` FAIL, `0` WARN), verified Rule #37 desktop/mobile UI polish, live Zeus `POST /api/llm/test` + `POST /api/llm/models`, non-destructive native `scripts/backup.sh --with-data` drill, and cut over to `"released": true` on `lab01`.
2. **Recurring `lab01` PostgreSQL + Data Backup Enrollment (Completed 2026-12-16)**: Enrolled `artex` (`artex.dump`, `artex-traffic-index.sqlite`, `dir-artex-data.tar.gz`, and separate key-custody archive `dir-artex-keys.tar.gz`) into `lab01`'s nightly `jcds-lab-native-backup` (`19:00 UTC`) -> `chinstrap` (`19:15 UTC`) -> Cerebellum `age`-encrypted off-host backup pipeline (`jcds` `750fb993`, CI `#11296` / `#67982`), verified off-host Cerebellum receipt (`20261216T233959Z`), and executed a non-destructive cold-restore drill directly from Cerebellum (`80/80` tables, `306/306` rows, exact parity). Remaining databases in `ancops-pgdata` (`ancops_db`, `openbot`, `osintcore`, `pltfmid`, `zeus`) remain an estate-level `lab01` follow-up.
3. **Dedicated Executor Isolation (Completed 2026-12-16)**: Enabled fail-closed executor isolation on both Linux `lab01` (`lifecycle.supervisor.privileged_start: true`, `-exec-uid 10001 -exec-gid 10001`, `/run/artex-tmp`, `scram-sha-256` PostgreSQL auth for `artex`) and non-root macOS (`macOS Seatbelt MAC` for Bash/custom tools/MCP/shared browser + Seatbelt-sandboxed file-tool helper + Darwin `KERN_PROCARGS2` environment sealing), clearing the degraded-isolation UI banner with passing startup isolation self-tests.
4. **Upstream Sync Discipline**: Periodically review and merge `upstream` (`BaaRai/ARTEX`) improvements while preserving Binteca's native `lab01` driver, Zeus gateway integration, `ARTEX_*` env scrubbing, and Rule #37/#68 compliance.

## Update Triggers
- Any change to `jcds.config`, `start.sh`, `docs/BINTECA.md`, Zeus model profile routing, or `lab01` PostgreSQL/backup posture updates `status.md`, `plan.md`, and `PREGOLIVE.md` in the same commit.
