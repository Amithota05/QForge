# QForge 1.0.1

**Dual-sign software releases with Ed25519 and ML-DSA-65. Verify them independently of the signing service.**

[Quick start](#quick-start) · [Architecture and protocol](docs/ARCHITECTURE.md) · [CLI and API](docs/USAGE.md) · [Security](SECURITY.md) · [Test report](docs/TESTING.md) · [Measurements](docs/benchmark.csv)

QForge is a local, single-writer reference implementation for teams rehearsing a post-quantum migration. The browser and CLI hash the artifact locally. A developer proposes a release, a separate approver compares a trusted build, and the service signs a small manifest. The public verification bundle travels with the artifact. The trusted public keys travel separately.

![QForge dashboard with local example projects](docs/screenshots/dashboard.png)

## Upgrading from 1.0.0 on Windows

1. Stop the server with Ctrl+C. Back up your private `.qforge` folder securely before updating.
2. Extract the new ZIP separately. For the smallest update, replace only `bin/qforge.exe` in your original QForge folder with the new executable. The console is embedded. Copy the updated `bin/SHA256SUMS` and Linux binary too if you keep both platforms together. To update the source, merge the new QForge folder contents into the original root, keeping `.qforge` and `.git` intact.
3. In your **original folder**, run `.\bin\qforge.exe help` to confirm 1.0.1. Restart `Start-QForge.cmd`, refresh the browser, and sign in with the existing admin credential. Do not run `init` again.

### Creating projects

Enter a name like `Relay LLM Gateway`. Check the preview, then choose **Create project**. The registered ID will be `relay-llm-gateway`. Names starting with a digit get a `p-` prefix. IDs are limited to 40 characters. When another name produces an existing ID, choose **Open existing project** to see its keys, or pick a distinct name. Project registration requires the admin role. Use the developer role for signing requests.

## Quick start

The release ZIP includes prebuilt, **unsigned** Windows x64 and Linux x64 executables. No administrator rights, cloud account, Docker, Maven or database are required. Run in a private local folder. The repository excludes generated binaries and local secrets. If you cloned the source, build first.

### Windows 10 or 11, PowerShell

Extract the ZIP completely. Open the extracted QForge folder in VS Code. Run the following in the terminal or double-click `Start-QForge.cmd`.

```powershell
.\Start-QForge.cmd
```

The launcher initializes the workspace once and starts the service on [127.0.0.1:8787](http://127.0.0.1:8787). Keep the terminal open. Stop with Ctrl+C. If your security policy blocks unsigned programs, review and compile the source locally. Do not turn off OS security controls.

For manual startup, use the following commands. Skip `init` if the launcher has already created the workspace.

```powershell
.\bin\qforge.exe init
.\bin\qforge.exe serve
```

### Linux x64

```bash
chmod +x bin/qforge
sha256sum -c bin/SHA256SUMS
./bin/qforge init
./bin/qforge serve
```

The checksum file detects accidental changes. An independent trusted copy of the checksum is required to establish provenance. On Windows, compare `Get-FileHash .\bin\qforge.exe -Algorithm SHA256` with `bin\SHA256SUMS`.

### Build from source

Use Go 1.27.5 or a later compatible version. The embedded UI requires no Node build. All runtime code uses the Go standard library.

```bash
go version
go test ./...
go vet ./...
go build -buildvcs=false -trimpath -o bin/ ./cmd/qforge
```

This produces `bin/qforge.exe` on Windows and `bin/qforge` on Linux or macOS. For the release ZIP I used `CGO_ENABLED=0` and also passed `-ldflags="-s -w"`. See [build and test notes](docs/TESTING.md).

## Sign your first release in the browser

1. Open [the console](http://127.0.0.1:8787). Click **Choose token file** and select `.qforge/tokens/atelier/admin`. The file has no extension. Select **Continue**.
2. Choose **New project**. Name it `relay`, keep **Dual** and create the project. In **Keys & policies**, save the epoch 1 trust file. In a real workflow, distribute that file using a separate, authenticated channel.
3. Choose **Switch credential**. Open `developer` from the same directory. Select **Request signing**, pick `relay`, enter `v1.0.0` and select `examples/relay.txt` or a local JAR.
4. Switch to `approver`. Under **Releases**, select **Review**. Choose the same sample file and approve. For a meaningful approval, use an independently obtained build from a trusted source.
5. Download **Bundle**. Switch to `auditor` and choose **Verify a release**. Supply the expected project, version, original file and downloaded `.qfs` bundle.
6. Change a character in a copy of the sample while preserving its filename. Repeat verification. Expect failure. See **Audit log** for the result.

Use a fresh version for every new request. An approval, rejection, rotation or policy change never frees a previously reserved version. The browser limits artifacts to 64 MiB. The CLI streams larger files.

**Keep `.qforge` private.** The quick start puts all four credentials and the master key on one machine for demonstration. Anyone with that folder controls the workspace. Separate credentials and master material before sharing a service. Do not publish that directory, back it up to a public location or use real release secrets here.

## Run an isolated demonstration

With Python 3.10+ installed, run the following from the extracted directory. The demo starts its own temporary service, checks a changed file, exercises key rotation and revocation, then removes its own workspace. It leaves the dashboard workspace alone.

```powershell
python scripts/demo.py
```

To verify both signatures with Java 25 and OpenSSL 3.5+ as well, use `python3 scripts/demo.py --interop` on Linux with Bash and those tools on PATH.

## What is included

| Area | Implementation |
|---|---|
| Signing | Dual by default, with explicit classical-only and PQC-only migration policies |
| Review | Developer requests, separate approver credential, independent file comparison, one decision per version |
| Verification | Online registry and revocation checks, offline CLI with separately pinned public keys, Java and OpenSSL examples |
| Identity | Four generated role credentials per organization, token rotation, isolated organization vaults |
| Storage | AES-256-GCM encrypted local snapshots, per-organization keys derived via HKDF, writer lock |
| Key lifecycle | Rotation, retirement, revocation, pending request invalidation and generation checks |
| Operations | Audit export, CycloneDX 1.6 cryptographic inventory, Prometheus endpoint, Grafana dashboard JSON |
| Integration | GitHub CI, composite offline verification action, Dockerfile and Compose, benchmarks |

## Where to look in the code

| File | Responsibility |
|---|---|
| [sign.go](internal/forge/sign.go) | Manifest encoding, dual signature generation and independent verification |
| [service.go](internal/forge/service.go) | Role rules, state transitions and release policy |
| [vault.go](internal/forge/vault.go) | Snapshot storage, credentials and audit integrity |
| [server.go](internal/forge/server.go) | HTTP boundary, limits, embedded assets and metrics |
| [cbom.go](internal/forge/cbom.go) | Public key and algorithm inventory |
| [cmd/qforge](cmd/qforge) | CLI, local HTTP client, benchmarks and process lifecycle |
| [interop](interop) | Independent implementations for verification |
| [scripts/demo.py](scripts/demo.py) | Full release lifecycle in a temporary workspace |

## Scope

This version favors a single reproducible installation. The service and CLI are written in Go. Java is a separate verifier. The frontend uses browser APIs and static assets. There is no PostgreSQL, Redis, Keycloak, object store or external KMS dependency. The service signs metadata supplied by authorized parties. It cannot establish whether the original build was safe, reproducible or produced from a particular source commit.

The implementation is intended for education, evaluation and portfolio demonstrations. It has no independent security audit, FIPS validation, HSM integration, high availability, trusted timestamping or rollback-proof external log. Read [SECURITY.md](SECURITY.md) before considering deployment.
