# OSS Release Evidence

A small, dependency-free Python CLI for open-source maintainers who want a repeatable record of exactly which release artifacts they shipped. It produces a canonical JSON manifest with SHA-256 hashes and byte counts, then compares a release directory against an independently trusted copy of that manifest.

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

## Security and scope

The manifest is an integrity inventory, not a signature, provenance attestation, vulnerability scan, or proof that an artifact is safe. Distribute the expected manifest over an authenticated channel, such as a signed release. See [SECURITY.md](SECURITY.md) for the threat model. Use a stable directory during generation and verification; this is not a sandbox for hostile concurrent writers.

## Maintaining the project

Run tests with `python -m unittest discover -s tests -v`. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidance and [ROADMAP.md](ROADMAP.md) for planned work. This is an early release; adoption and effectiveness have not yet been established.

MIT licensed.
