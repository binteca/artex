#!/usr/bin/env python3
"""Run the built application with a disposable DB and real Zeus completions.

No tasks or scans are started. No production account or database is modified.
The temporary setup password, JWT and server log are never published.
"""
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
ZEUS = os.environ.get("ARTEX_ZEUS_BASE_URL", os.environ.get("ARTEX_SMOKE_ZEUS_URL", "http://127.0.0.1:3188/v1")).rstrip("/")
PROFILE = os.environ.get("ARTEX_ZEUS_PROFILE", "artex-pentest").strip() or "artex-pentest"
MODELS = [
    f"zeus/profile/{PROFILE}",
    "experientiallabs/deepseek-v4.1-flash-uncensored",
    "orcarouter/orca/orcacyber-zero-1.5",
]
report = {"source": os.environ.get("CI_COMMIT_SHA"), "gateway": "zeus.int", "profile": PROFILE, "models": [], "scan_started": False}
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def http(url, body=None, token=None, extra_headers=None):
    headers = {"Content-Type": "application/json", "X-Zeus-Profile": PROFILE}
    if token:
        headers["Authorization"] = "Bearer " + token
    if extra_headers:
        headers.update(extra_headers)
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with opener.open(req, timeout=45) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, {}

def command(args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs)

def postgres_tools():
    candidates = sorted(Path("/usr/lib/postgresql").glob("*/bin"), reverse=True)
    tools = ("initdb", "pg_ctl", "createdb")
    installed = next((path for path in candidates if all((path / tool).is_file() for tool in tools)), None)
    if installed:
        return installed
    # Unpack Debian's authenticated native packages into this project's cache.
    # This runs without root and neither installs a package nor creates a host
    # service. The server listens only on the disposable fixture's Unix socket.
    cache = ROOT / ".cache/postgres-fixture"
    cache.mkdir(parents=True, exist_ok=True)
    prefix = cache / "root"
    bindir = prefix / "usr/lib/postgresql/15/bin"
    if not all((bindir / tool).is_file() for tool in tools):
        command(["apt-get", "download", "postgresql-15", "postgresql-client-15", "libllvm14", "libz3-4", "libicu72", "libxml2", "libxslt1.1"], cwd=cache)
        prefix.mkdir(exist_ok=True)
        for package in cache.glob("*.deb"):
            command(["dpkg-deb", "-x", str(package), str(prefix)])
    os.environ["LD_LIBRARY_PATH"] = str(prefix / "usr/lib/x86_64-linux-gnu") + ":" + str(prefix / "lib/x86_64-linux-gnu")
    if not all((bindir / tool).is_file() for tool in tools):
        raise RuntimeError("Private PostgreSQL fixture extraction failed")
    print("PostgreSQL fixture tools: project-private Debian packages", flush=True)
    return bindir

def main():
    report["phase"] = "credential_delivery"
    api_key = os.environ.get("ARTEX_ZEUS_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Artex's own scoped Zeus credential is not delivered")
    bindir = postgres_tools()
    report["phase"] = "gateway_catalog"
    status, catalog = http(ZEUS + "/models")
    if status != 200:
        raise RuntimeError("Zeus model catalog unavailable")
    listed = {item.get("id") for item in catalog.get("data", [])}
    if any(model not in listed for model in MODELS):
        raise RuntimeError("A requested model is absent from Zeus; no model substitution permitted")
    runtime = ROOT / ".runtime"
    runtime.mkdir(exist_ok=True)
    # Keep the Unix socket path short; the project worktree can already be long.
    with tempfile.TemporaryDirectory(prefix="s", dir=runtime) as folder:
        work = Path(folder)
        work.chmod(0o700)
        pgdata, pgsocket = work / "pg", work / "s"
        pgsocket.mkdir(mode=0o700)
        report["phase"] = "postgres_fixture"
        command([str(bindir / "initdb"), "-D", str(pgdata), "-U", "artex_fixture", "--auth-local=trust", "--auth-host=reject", "--no-locale", "--encoding=UTF8"])
        pg_started = False
        app = None
        try:
            command([str(bindir / "pg_ctl"), "-D", str(pgdata), "-l", str(work / "postgres.log"), "-o", "-h '' -k " + str(pgsocket), "-w", "start"])
            pg_started = True
            command([str(bindir / "createdb"), "-h", str(pgsocket), "-U", "artex_fixture", "artex_smoke"])
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            base = "http://127.0.0.1:" + str(port)
            env = {
                "PATH": os.environ["PATH"],
                "HOME": str(work),
                "ARTEX_PG_DSN": "postgresql:///artex_smoke?" + urllib.parse.urlencode({"host": str(pgsocket), "user": "artex_fixture", "sslmode": "disable"}),
                "ARTEX_JWT_KEY_DIR": str(work / "keys"),
                "ARTEX_SKILL_DIR": str(ROOT / "skills"),
                "ARTEX_UPDATE_CHECK": "0",
                "ARTEX_ALLOW_UNISOLATED": "1",
                "ARTEX_LLM_PRIVATE_ENDPOINTS": "127.0.0.1:3188,zeus.int:443",
            }
            log = work / "artex.log"
            with log.open("wb") as output:
                app = subprocess.Popen([str(ROOT / "dist/artex-linux-amd64/artex"), "-addr", "127.0.0.1:" + str(port), "-proxy", "", "-data", str(work / "data")], cwd=ROOT, env=env, stdout=output, stderr=output)
            setup = None
            report["phase"] = "application_readiness"
            for _ in range(120):
                if app.poll() is not None:
                    text = log.read_text(errors="replace")
                    text = re.sub(r"[a-fA-F0-9]{32,}", "[redacted]", text)
                    report["startup_diagnostic"] = text[-3000:]
                    raise RuntimeError("Artex exited before startup")
                found = re.search(r"Setup token for the /setup page:\s*([a-f0-9]{32})", log.read_text(errors="replace"))
                if found:
                    setup = found.group(1)
                    try:
                        health_status, _ = http(base + "/api/health")
                        if health_status == 200:
                            break
                    except urllib.error.URLError:
                        pass
                time.sleep(0.5)
            else:
                raise RuntimeError("Artex did not finish initializing its disposable fixture")
            report["phase"] = "fixture_authentication"
            status, auth = http(base + "/api/auth/init", {"password": secrets.token_urlsafe(32), "setup_token": setup})
            if status != 200 or not auth.get("token"):
                raise RuntimeError("Disposable fixture setup failed")
            token = auth["token"]
            status, _ = http(base + "/api/health")
            report["health_status"] = status
            if status != 200:
                raise RuntimeError("Application health check failed")
            status, _ = http(base + "/api/llm")
            report["unauthenticated_api_status"] = status
            if status != 401:
                raise RuntimeError("Protected API unexpectedly accepted an anonymous request")
            report["phase"] = "model_tests"
            for model in MODELS:
                for streaming in (True, False):
                    # Use Artex's own scoped Zeus key. Upstream provider keys
                    # stay at Zeus and are never delivered to this application.
                    status, result = http(base + "/api/llm/test", {"provider": "zeus", "model": model, "base_url": ZEUS, "api_key": api_key, "streaming": streaming}, token)
                    row = {"model": model, "streaming": streaming, "http_status": status, "ok": result.get("ok") is True, "latency_ms": result.get("latency_ms"), "reply": result.get("reply", "")}
                    if not row["ok"]:
                        message = str(result.get("error", "Artex connection test failed"))
                        message = message.replace(api_key, "[redacted]")
                        message = re.sub(r"Bearer\s+\S+|zeus_sk_[A-Za-z0-9_-]+", "[redacted]", message)
                        row["error"] = message[:500]
                    report["models"].append(row)
                    print(json.dumps(row), flush=True)
        finally:
            if app is not None and app.poll() is None:
                app.terminate()
                try:
                    app.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    app.kill()
                    app.wait()
            if pg_started:
                command([str(bindir / "pg_ctl"), "-D", str(pgdata), "-m", "fast", "-w", "stop"])
    report["phase"] = "complete"
    return all(row["ok"] for row in report["models"]) and len(report["models"]) == 6

passed = False
try:
    passed = main()
except Exception as error:
    report["failure"] = type(error).__name__ + ": " + str(error)
    print(report["failure"], flush=True)
finally:
    report["passed"] = passed
    (ROOT / "dist").mkdir(exist_ok=True)
    (ROOT / "dist/model-smoke.json").write_text(json.dumps(report, indent=2) + "\n")
raise SystemExit(0 if passed else 1)
