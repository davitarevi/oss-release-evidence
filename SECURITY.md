# Security policy

## Supported versions
The 0.3.x series is the current supported release.

## Reporting
Please use GitHub's private vulnerability reporting feature if enabled. If that feature is not yet enabled, open a public issue with a non-sensitive request for a private contact channel; do not publish exploit details or secrets.

## Threat model
The expected manifest must be authenticated independently. Hashes detect byte and file-set changes relative to the trusted manifest, not malicious software, compromised release infrastructure, or substitution of both manifest and artifacts. Symlinks, Windows reparse points, non-regular files, and ambiguous portable paths are refused. Pathname and handle metadata are independently checked; this detects ordinary concurrent changes but does not provide an adversarial filesystem snapshot. The tool is designed for stable, locally controlled artifact directories; concurrent filesystem manipulation, filesystem ACLs, signatures, archival content, and publisher identity are outside scope. ZIP support hashes archive members without extracting or executing them; it rejects symlinks, unsafe paths, duplicate entries, and oversized declared inventories. It does not recurse into nested archives, authenticate publisher identity, or guarantee a malicious archive cannot exhaust CPU or memory. Inventory import verifies only listed members.

## RunLedger
Checkpoint state and capsules contain plaintext JSON. Do not store credentials or sensitive data, keep the independent head digest authenticated, and use local controlled filesystems. SQL transactions and hash chains do not provide distributed consensus, trusted hardware, remote exactly-once effects, encryption, or secure deletion. See [RUNLEDGER.md](RUNLEDGER.md) for scope and operational limits.
