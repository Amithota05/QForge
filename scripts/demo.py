"""Isolated black-box acceptance run. Uses a temporary vault and loopback only."""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("--binary", type=Path, default=ROOT / "bin" / ("qforge.exe" if os.name == "nt" else "qforge"))
parser.add_argument("--interop", action="store_true", help="also run Java 25 and OpenSSL 3.5+ (requires Bash)")
args = parser.parse_args()
binary = str(args.binary.resolve())
env = {k: v for k, v in os.environ.items() if not k.startswith("QFORGE_")}


def command(*parts, should_pass=True):
    result = subprocess.run([binary, *parts], env=env, cwd=work, capture_output=True, text=True, timeout=30)
    if (result.returncode == 0) != should_pass:
        raise RuntimeError(f"unexpected result for {parts[0]}: {result.stderr}")
    return result.stdout


def role(name):
    env["QFORGE_TOKEN_FILE"] = str(work / ".qforge" / "tokens" / "atelier" / name)


def exercise():
    artifact = work / "relay.txt"
    shutil.copyfile(ROOT / "examples" / "relay.txt", artifact)
    original = artifact.read_bytes()
    target = ["-project", "relay"]
    release = target + ["-version", "v1.0"]
    approval = release + ["-file", "relay.txt", "-epoch", "1"]
    live = release + ["-file", "relay.txt", "-bundle", "build.qfs"]
    offline = live + ["-org", "atelier", "-trust", "epoch1.qft"]
    role("admin")
    command("create", *target)
    command("trust", *target, "-epoch", "1", "-out", "epoch1.qft")
    role("developer")
    command("request", *approval)
    command("approve", *approval, should_pass=False)
    print("PASS  developer cannot approve")
    role("approver")
    command("approve", *approval)
    role("auditor")
    command("fetch", *release, "-out", "build.qfs")
    command("check", *live)
    command("verify", *offline)
    print("PASS  dual signing, live and offline verification")
    if args.interop:
        subprocess.run(["java", str(ROOT / "interop" / "Verify.java"), "relay.txt", "build.qfs",
                        "epoch1.qft", "atelier", "relay", "v1.0"], cwd=work, check=True)
        subprocess.run(["bash", str(ROOT / "interop" / "openssl.sh"), "build.qfs", "epoch1.qft"],
                       cwd=work, check=True)
        print("PASS  Java and OpenSSL interoperability")
    artifact.write_bytes(bytes([original[0] ^ 1]) + original[1:])
    command("verify", *offline, should_pass=False)
    command("check", *live, should_pass=False)
    print("PASS  changed artifact rejected")
    artifact.write_bytes(original)
    role("admin")
    command("rotate", *target, "-epoch", "1")
    command("check", *live)
    command("revoke", *target, "-epoch", "1")
    command("check", *live, should_pass=False)
    command("verify", *offline)
    print("PASS  retired key verifies, revoked key fails live, offline pin remains static")
    if len(json.loads(command("cbom"))["components"]) != 7:
        raise RuntimeError("unexpected CBOM")
    events = json.loads(command("audit"))["events"]
    if sum(event["action"] == "check-failed" for event in events) != 2:
        raise RuntimeError("missing verification failure records")
    print(f"PASS  public inventory and {len(events)} audit events")


with tempfile.TemporaryDirectory(prefix="qforge-demo-") as directory:
    work = Path(directory)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    env["QFORGE_URL"] = "http://" + address
    command("init")
    server = subprocess.Popen([binary, "serve", "-listen", address], env=env, cwd=work)
    try:
        local = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for _ in range(100):
            if server.poll() is not None:
                raise RuntimeError("service exited")
            try:
                with local.open(env["QFORGE_URL"] + "/healthz", timeout=1) as response:
                    if response.status == 200:
                        break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("health check timeout")
        exercise()
    finally:
        server.terminate()
        server.wait(timeout=10)
