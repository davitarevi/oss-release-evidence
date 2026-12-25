# OSS Release Evidence

A dependency-free Python toolkit for open-source maintainers and AI workflow developers, joining release artifact integrity with durable, evidence-backed checkpoint and recovery. Build a canonical SHA-256 manifest for a release; capture, verify, transfer, and resume explicit JSON workflow state using the RunLedger subsystem.

## Why it exists

Release integrity checks often rely on manually maintained checksum lists, which do not reliably catch missing or unexpected artifacts. This tool compares the **entire file set**, flags changed bytes, and provides a JSON report for CI and release reviews. It runs locally without credentials, network requests, or cloud services.

## Quick start

Requires Python 3.10 or newer. From a checkout:

```sh
python -m release_evidence create dist release-manifest.json
python -m release_evidence verify dist release-manifest.json
python -m release_evidence verify dist release-manifest.json --json
```

Or install locally using `pip install .` and use the `release-evidence` command.
The manifest must live outside the artifact directory. Verification returns exit code 0 for a match, 1 for a discrepancy, and 2 for invalid input or I/O errors. Paths are relative to the release directory, and the manifest has no timestamps or host-specific paths.

## RunLedger: checkpoint and recovery for AI workflows

An ephemeral agent can save task-boundary JSON state to an append-only SQLite history, detect stale writes, retry operations idempotently, restore historical state without deleting evidence, and migrate to a new environment via a deterministic recovery ZIP capsule. The receiving runtime checks the entire capsule and an independently retained head digest before importing.

```sh
runledger --db agent.sqlite commit run-1 --expected 0 --operation checkpoint-1 --state state.json
runledger --db agent.sqlite seal run-1 --output recovery.zip
runledger --db restored.sqlite recover --capsule recovery.zip --expected-head YOUR_TRUSTED_HEAD_SHA256
runledger --db restored.sqlite latest run-1
```

See [RunLedger integration guide](RUNLEDGER.md) for the Python API, operational limits, and a runnable recovery example. JSON state is caller-supplied, never executable; the tool is not a distributed persistence system or a secrets vault.

## ZIP releases and existing inventory formats

Inspect a ZIP without extracting or executing any member:

```sh
python -m release_evidence create-zip release.zip archive-manifest.json
python -m release_evidence verify-zip release.zip archive-manifest.json --json
python -m release_evidence audit-inventory release.zip existing-manifest.json --prefix Release --windows-paths --json
```

The full ZIP inventory hashes regular-file members by canonical path, rejects unsafe entries and file/directory collisions, and limits declared total uncompressed size (default 2 GiB, configurable with `--max-bytes`). The inventory adapter accepts conventional JSON containing either a `files` or an `artifacts` array, each with a `path`, `size` or `bytes`, and `sha256`. The optional prefix maps relative inventory paths to archive paths; Windows separators are normalized only with an explicit flag.

`audit-inventory` verifies only the listed entries. A successful result does not establish that all file contents were listed. Use the full ZIP manifest for exact file-set verification.

## Security and scope

The manifest is an integrity inventory, not a signature, provenance attestation, vulnerability scan, or proof that an artifact is safe. Distribute the expected manifest over an authenticated channel, such as a signed release. See [SECURITY.md](SECURITY.md) for the threat model. Use a stable directory during generation and verification; this is not a sandbox for hostile concurrent writers.

## Maintaining the project

Version 0.3.1 separates pathname and open-handle file metadata checks to support modern Windows Python without false mutation reports. Manifest and ZIP path checks also reject reserved Windows names, directory aliases and normalization collisions.

Run tests with `python -m unittest discover -s tests -v`. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidance and [ROADMAP.md](ROADMAP.md) for planned work. This is an early release; adoption and effectiveness have not yet been established.

MIT licensed.
