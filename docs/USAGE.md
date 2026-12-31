# Operator guide

## PowerShell walkthrough

Start the service as described in [the quick start](../README.md). Open a second PowerShell terminal in the project root. Use a fresh project name and export paths for each run.

```powershell
$q = ".\bin\qforge.exe"
$tokens = ".\.qforge\tokens\atelier"
$env:QFORGE_TOKEN_FILE = "$tokens\admin"
& $q create -project cli-demo -policy dual
& $q trust -project cli-demo -epoch 1 -out trusted.qft
Get-FileHash .\trusted.qft -Algorithm SHA256

$env:QFORGE_TOKEN_FILE = "$tokens\developer"
& $q request -project cli-demo -version v1 -epoch 1 -file examples/relay.txt

$env:QFORGE_TOKEN_FILE = "$tokens\approver"
& $q approve -project cli-demo -version v1 -epoch 1 -file examples/relay.txt

$env:QFORGE_TOKEN_FILE = "$tokens\auditor"
& $q fetch -project cli-demo -version v1 -out release.qfs
& $q check -project cli-demo -version v1 -file examples/relay.txt -bundle release.qfs
& $q verify -org atelier -project cli-demo -version v1 -file examples/relay.txt -bundle release.qfs -trust trusted.qft
& $q audit
& $q cbom
```

For real review, the approver must obtain the comparison build independently. Check `$LASTEXITCODE` after each external command in PowerShell automation. Exports refuse to overwrite existing paths.

### Project IDs

Only `create` accepts an unprocessed project name. For example, `& $q create -project "Relay LLM Gateway"` returns the ID `relay-llm-gateway`. Subsequent API and CLI commands require that exact ID. Signing and verification continue to compare existing IDs and versions exactly.

The UI and API accept English letters, digits, spaces, dots, underscores and hyphens for new names up to 120 characters. The preview shows the final lowercase ID. IDs longer than 40 characters must be shortened. A duplicate ID returns HTTP 409 `project_exists`. A reused release version returns 409 `version_reserved`. Neither conflict changes existing data.

### Rotation exercise

```powershell
$env:QFORGE_TOKEN_FILE = "$tokens\admin"
& $q rotate -project cli-demo -epoch 1
& $q check -project cli-demo -version v1 -file examples/relay.txt -bundle release.qfs
& $q revoke -project cli-demo -epoch 1
& $q check -project cli-demo -version v1 -file examples/relay.txt -bundle release.qfs
```

The first check succeeds under the retired public keys. The second fails after revocation. Offline verification with an old trust file remains possible. Remove revoked pins from all consumers. A policy change rotates keys and invalidates pending requests. Use `policy -project cli-demo -epoch 2 -policy pqc` if the consumer explicitly allows PQC-only signing. The CLI defaults to dual for requests, approvals and checks.

## Configuration and credentials

- `QFORGE_HOME` sets the CLI workspace. Default is `.qforge` in the working directory. The Windows launcher always uses the directory beside itself.
- `QFORGE_TOKEN_FILE` overrides `QFORGE_TOKEN`. Keep credentials out of command history, screenshots and untrusted CI jobs.
- `QFORGE_URL` defaults to `http://127.0.0.1:8787`. Use a numeric loopback URL or HTTPS origin without a path, credentials, query or trailing slash. Redirects are refused.
- With the service stopped, `add-org -org second` provisions another organization. A role token selects the tenant.
- With the service stopped, `rotate-token -org atelier -role developer` invalidates the old token and prints the new token **once**. Secure the output in a private store. Replace the obsolete token file yourself. On Windows PowerShell 5, use ASCII without a BOM. If interrupted, generate another replacement.
- Initialize before setting `QFORGE_MASTER_FILE`. Move the 32-byte master into protected storage and set this variable to the new path. Use the CLI directly for a custom setup. Moving the file does not re-encrypt data.

## HTTP API

All API routes are relative to `/api/v1/`. Send `Authorization: Bearer <role token>`. POST requires exactly `application/json` and at most 16 KiB. All members listed are required. The `file` object holds `name`, `size` in bytes and `sha512` in lowercase hex. `bundle` is the exact multi-line string.

| Method | Route | Role | Input or result |
|---|---|---|---|
| GET | state | Any | Scoped public metadata, last 50 events and counters |
| GET | audit | Any | Anchor and up to 2,000 retained events |
| GET | cbom | Any | CycloneDX 1.6 algorithm and public key inventory |
| GET | metrics | Any | Prometheus text |
| POST | create | Admin | project, policy |
| POST | rotate or revoke | Admin | project, epoch |
| POST | policy | Admin | project, epoch, policy |
| POST | request | Developer | project, version, epoch, policy, file |
| POST | approve | Approver | project, version, epoch, policy, file |
| POST | reject | Approver | project, version |
| POST | fetch | Any | project, version |
| POST | trust | Any | project, epoch |
| POST | check | Any | project, version, policy, file, bundle |

Public `GET /healthz` reports liveness. Use authenticated `state` to check storage. Expect 400 for malformed input, 401 for credentials, 403 for role or origin denial, 404 for unknown resources, 409 for conflicts, 413 for oversized requests, 415 for unsupported media, 422 for verification failure, 429 for throttling and 503 for service or storage failures. A lost response to a write has an uncertain outcome. Inspect current state before retrying.

## Docker Compose

Initialize with the native executable. Stop other writers. Run `docker compose up --build`. Compose binds host loopback and mounts the vault plus master. The token directory stays on the host. The container is non-root with a read-only root filesystem. On Linux, set `QFORGE_UID` and `QFORGE_GID` to your numeric IDs if they differ from 1000. The vault must be writable and the master readable. Validate Docker Desktop file sharing and locking locally.

## Metrics

The [Prometheus configuration](../monitoring/prometheus.yml) assumes a same-host Prometheus installation. Adjust the credential path to a protected copy of the auditor token. That token grants read access to organizational metadata too. Add Prometheus as a Grafana data source, import [the dashboard](../monitoring/dashboard.json) and choose that data source. No monitoring stack starts automatically.

## GitHub

The [composite action](../action.yml) checks dual signatures on Linux with Go 1.27.5+. Pin the action to a reviewed commit when using another repository. This local example assumes a trusted checkout of QForge and Go setup. Set the protected variable `QFORGE_TRUST_SHA256` to the lowercase SHA-256 of a separately approved trust file.

```yaml
- name: Verify release
  uses: ./
  with:
    artifact: dist/relay.jar
    bundle: dist/relay.qfs
    trust: trusted/relay.qft
    trust-sha256: ${{ vars.QFORGE_TRUST_SHA256 }}
    org: atelier
    project: relay
    version: v1.0.0
```

Keep the expected version, action code and pin under protected control. Deploy only the verified immutable bytes. Revocation requires a pin update or separate online check. The action never needs signing credentials.

Before publishing, confirm `git status --short` excludes `.qforge/` and `bin/`. Publish the contents of this directory as the repository root. The CI file runs on push and pull requests. No remote is configured.
