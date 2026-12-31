# Validation report · QForge 1.0.1

Tested with local synthetic builds and disposable keys. These are correctness checks of this repository. They provide no guarantee that all defects have been found.

## Project creation regression

In 1.0.0, the browser returned a generic validation error for `QForge`, `Relay LLM Gateway` and `Project_1`. The conflict message for an existing project referred to a version or key. The updated form previews the ID and offers a link to the existing project. The API also handles a duplicate submission from a stale tab. Four simultaneous submissions of equivalent project names produced one project in the Go test.

The browser regression starts with a new temporary workspace. It covers desktop and mobile creation, validation recovery, duplicate IDs in two tabs, request selection, invalid versions, repeated versions, independent approval, downloads, live verification, audit updates and policy changes. To run, install Playwright for Python and its Chromium browser, then use `python scripts/browser_smoke.py`. Set `CHROMIUM_PATH` for a custom browser executable. The installed application has no Playwright dependency.

The Linux upgrade test signed a release with 1.0.0, stopped the old server, opened the same workspace with 1.0.1, created another project and verified the previous release using the original auditor credential. No migration was needed.

## Executed

| Check | Observed result |
|---|---|
| Go 1.27.5 on Linux x86-64 | Both packages passed. 17 top-level tests plus subtests and fuzz seeds. Statement coverage was 81.0% in the forge package and 55.3% in the CLI package. |
| Static analysis and Go race detector | `go vet ./...` and `go test -race -count=1 ./...` passed. |
| Concurrent review | 24 concurrent approval attempts produced one successful approval and one approval event. |
| Role checks | Unauthorized approval, mismatched metadata, duplicate versions, stale requests and incorrect tenants were rejected. |
| Input validation | Duplicate and extra JSON fields, null and oversized values, wrong media type, cross-origin requests and malformed names were rejected. |
| Signatures | Tested all three policies, modified signature slots, changed manifest fields, missing signatures, swapped keys, noncanonical line endings and trailing data. |
| Storage and recovery | Confirmed second-writer exclusion, restart persistence, token replacement, damaged vault and incorrect master rejection, and refusal to acknowledge unavailable storage. |
| Parser exercise | During 1.0.0 validation, `FuzzPacketParsing` ran for 15 seconds with three workers. Go reported 146,955 executions without a failure. Execution counts vary by machine. |
| Cross-implementation checks | Go emitted the dual bundle. OpenJDK 25.0.2 verified the artifact and both signatures. OpenSSL 3.5.10 independently verified both signature slots. |
| Browser | Chromium exercised role login, review, rejection of an incorrect local file, approval, bundle download and live verification. Reviewed layouts at 1360×850 and 390×844. Screenshots show 1.0.0 with local demonstration data. |
| Inventory | During 1.0.0 validation, a generated inventory passed JSON Schema validation against the CycloneDX 1.6 schema. |
| Action | During 1.0.0 validation, the unchanged composite action's shell step was exercised locally on Linux. It accepted the expected pin and failed with a mismatched pin. Workflow and configuration YAML parsed successfully. |
| Distribution | Linux amd64 binary executed. Windows amd64 binary cross-compiled and checked as PE32+. SHA-256 hashes are included in the release ZIP. |

### Remaining validation

Windows execution, the Windows batch launcher, macOS, Docker Compose, hosted GitHub runners, a running Prometheus/Grafana installation, extended load, power loss, third-party penetration testing and an independent protocol review were outside the executed checks. The Docker and monitoring files are integration examples. The demo uses freshly generated keys, never a real release key.

## Repeat locally

From the repository root on Linux with Go 1.27.5+, a C toolchain for the race detector, Python 3.10+, Java 25+ and OpenSSL 3.5+ installed, run the following.

```bash
go vet ./...
go test -count=1 -cover ./...
go test -race -count=1 ./...
go test -run '^$' -fuzz=FuzzPacketParsing -fuzztime=15s -parallel=3 ./internal/forge
go build -buildvcs=false -trimpath -o bin/qforge ./cmd/qforge
python3 scripts/demo.py --interop
./bin/qforge bench -n 200
```

For Windows, use the native executable or build with `go build -trimpath -o bin/qforge.exe ./cmd/qforge`. Use `python scripts/demo.py` to exercise the local CLI and service without requiring a Java installation.

## Benchmark interpretation

[Measured CSV](benchmark.csv) records a single run with the Go 1.27.5 standard library on a virtualized Linux x86-64 host reporting an AMD EPYC 9V74. Five warm-up operations precede 200 measured operations for each algorithm. One worker signs and verifies a 256-byte payload. Times are microseconds. Percentiles use nearest rank. Key generation is a single observation, and ECDSA signature size reflects the last sample. RSA and ECDSA measurements include SHA-256 hashing. The service uses Ed25519 and ML-DSA-65. Other algorithms are benchmark comparisons only.

| Algorithm | Signature bytes | Median sign, μs | Median verify, μs |
|---|---:|---:|---:|
| Ed25519 | 64 | 21.85 | 49.44 |
| ML-DSA-65 | 3,309 | 539.09 | 177.35 |

A dual signature therefore adds 3,373 raw signature bytes before Base64 and manifest overhead in this format. This benchmark excludes approval latency, file hashing, persistence and transport. Do not estimate service throughput or make security-strength claims from these numbers.

## Verify manually

```bash
java interop/Verify.java examples/relay.txt release.qfs trusted.qft atelier cli-demo v1
bash interop/openssl.sh release.qfs trusted.qft
```

These commands assume the matching files created in [the walkthrough](USAGE.md). Java validates the expected context and artifact for the dual policy. The OpenSSL script checks signature math only. Run the full verifier before making any release decision.
