# Release checklist

Steps that must be done by hand before every saiife release, in addition to
the tagged release workflow.

## Android attestation revocation snapshot

The machine refuses an app touch key whose attestation chain has a revoked
certificate, using a snapshot of Google's status list built into the binary
(`crates/wire/data/attestation-revoked.txt`). A snapshot older than 90 days
attests nothing: every new app key then pairs without user verification.

1. Run `scripts/refresh-attestation-status.sh`.
2. Review the diff. Serials should only be added. If many disappear, stop
   and find out why before you commit.
3. Commit the new snapshot with the release.

Cadence: refresh at every release, and at least every 60 days even without
one. A release must not ship a snapshot older than 30 days, so that installed
copies keep at least 60 days before it goes stale.
`scripts/refresh-attestation-status.sh --check` exits 1 when the snapshot is
not current.
