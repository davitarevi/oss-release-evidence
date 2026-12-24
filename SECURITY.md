# Security policy

## Supported versions
The 0.1.x series is the current supported release.

## Reporting
Please use GitHub's private vulnerability reporting feature if enabled. If that feature is not yet enabled, open a public issue with a non-sensitive request for a private contact channel; do not publish exploit details or secrets.

## Threat model
The expected manifest must be authenticated independently. Hashes detect byte and file-set changes relative to the trusted manifest, not malicious software, compromised release infrastructure, or substitution of both manifest and artifacts. Symlinks and non-regular files are refused. The tool is designed for stable, locally controlled artifact directories; concurrent filesystem manipulation, filesystem ACLs, signatures, archival content, and publisher identity are outside scope. It does not extract archives or execute artifacts.
