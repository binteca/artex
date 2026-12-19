# Binteca Security workspace

This independent fork lives at `Binteca/Security/artex` for internal estate
penetration testing and further customization. Its source remote is
`https://github.com/chmjdev/artex`; its private build project is
`https://git.binteca.io/binteca/security/artex`.

## Build

`.gitlab-ci.yml` builds the static web interface and embeds it in the
Linux amd64 executable using the upstream `build.sh`. Jobs select the native
lab01 runner, ID 3 and tag `kvm`, with Go 1.26.11. The build job produces a
tar archive, binary/archive SHA-256 checksums and a source/job receipt under
`dist/`. No GitHub Actions or GitHub release is used.

## Production deployment (`lab01`, Rule #68)

Artex runs as a native Go systemd service (`artex.service`) on `lab01`
(`/opt/artex`), registered in JCDS on port `3203` and served exclusively over
estate WireGuard TLS (`https://artex.int`, alias `https://artex.binteca.int`,
SSL-only on port 443, never gated per Rule #68, signed by `Binteca Internal Root CA`):

- **Binary delivery (no host builds):** stage the verified GitLab CI Linux
  `amd64` binary onto `lab01` via `jcds remote prepare-release lab01 artex --stage-file <artex> artex.next --sha256 <sha256>`
  and `--activate-file artex.next artex`, then deploy through JCDS:
  `./jcds remote deploy lab01 ~/Projects/Binteca/Security/artex prod --latest`.
- **Loopback & executor isolation (Rule #5):** `start.sh prod` binds the HTTP API
  strictly to `127.0.0.1:3203`, runs the server-side MITM traffic proxy on
  `127.0.0.1:8788`, trusts local Apache `X-Forwarded-*` from `127.0.0.1/32`, runs
  with `ARTEX_SANDBOX=off` (no per-task Docker `artex-runner` on bare-metal
  `lab01`), and
  starts via `lifecycle.supervisor.privileged_start: true` so `artex` runs with
  kernel executor isolation (`-exec-uid 10001 -exec-gid 10001`, fail-closed
  without `ARTEX_ALLOW_UNISOLATED`, locks `/opt/artex` and all root-executed/parsed
  files (`start.sh`, `artex`, `jcds.config`, optional `config.json`, helper scripts,
  `skills/`, `wordlists/`, `scripts/`, `data/traffic/_ca/*`, private data subtrees,
  `keys/*`, `/var/tmp/artex-tmp`, and `/var/lib/artex/artex`) to `root:root` via
  `O_NOFOLLOW` + `fstat` + `fchown`/`fchmod` before reading config on every
  `artex.service` start with root-owned PID tracking under
  `/var/lib/artex/.artex.pid`, dedicated sticky `TMPDIR=/var/tmp/artex-tmp`,
  executor-traversable `/var/lib/artex` bind-mounting `/opt/artex/{data,skills}`
  so `/opt` stays `2750 jcds:jcds`, and `scram-sha-256` PostgreSQL
  authentication across all loopback TCP connections). Agent shells, custom tools,
  MCP stdio servers, and file tools (`setfsuid`/`setfsgid` + `os.Root`) run as
  `10001:10001` and cannot read `/opt/artex/keys`, config, private
  traffic/transcript stores, other `/opt/*` services, or open a passwordless DB
  session as `artex` or any superuser role. On non-root macOS hosts, `artex`
  automatically enforces deny-default-write XNU Seatbelt MAC isolation
  (blocking writes outside workspaces/temp, blocking reads across the parent
  app support directory and user credential stores, denying cross-sandbox
  process signals/inspection, blocking LaunchServices/launchd/AppleEvents
  escapes, running a Seatbelt-sandboxed file-tool helper, and sealing
  `KERN_PROCARGS2`).
- **Persistent state & secrets (Rule #31):** runtime environment is delivered to
  `/etc/jcds/env/artex-prod.env` from the `artex:prod` JCDS secret-store bucket.
  Persistent data lives in `/opt/artex/data`, skills in `/opt/artex/skills`,
  JWT/encryption keys in `/opt/artex/keys` (`0700`), and PostgreSQL storage in
  the dedicated `artex` database on `lab01`'s native PostgreSQL 15 instance
  (`127.0.0.1:5432`).
- **Admin credential:** `ARTEX` administrator password is stored in JCDS Vault
  at `apps/artex-lab01-admin`.

## Zeus model smoke run

`ci/zeus-smoke.py` starts the actual compiled application on loopback with a
disposable PostgreSQL cluster on its own Unix socket. Authentication and
runtime keys belong only to this fixture and are removed when it ends.
The test verifies startup, anonymous protected-API rejection, and real
`POST /api/llm/test` responses through the Zeus super gateway on lab01
(`http://127.0.0.1:3188/v1`, canonical name `zeus.int`).

The selected models are:

- `experientiallabs/deepseek-v4.1-flash-uncensored`
- `experientiallabs/deepseek-v4.1-flash`
- `orcarouter/orca/orcacyber-zero-1.5`

Each model is tested in streaming and non-streaming mode. Artex uses the
OpenAI-compatible adapter with its own model-scoped Zeus virtual key, vaulted
as `apps/artex-prod-zeus-api-key` and delivered only to the `artex-smoke` CI
environment. Zeus keeps its upstream provider credentials. The test refuses
missing model IDs. Results are published as `dist/model-smoke.json`; private server
logs, fixture credentials and the database are excluded from artifacts.

This smoke run starts no assessment tasks and contacts no scan targets. A
passing connection test establishes API compatibility, not assessment quality.
Daybreak is not configured.
