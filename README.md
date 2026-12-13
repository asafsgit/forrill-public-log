# Forrill public checkpoint 1

This synthetic test uses a fictional agency and a one-pixel test asset.
The operator and witness test keys were generated together. Sigstore independently
timestamped the exact snapshot bytes. This does not prove a real endorsement,
continuous monitoring, or independent custody of the two test keys.

## Verify independently

Clone this repository. With Node 22 and OpenSSL 3 installed, run
`node verify.mjs` to verify the single-leaf genesis, both signatures, and
the RFC 3161 receipt. Check the TSA root against the timestampAuthorities
entry in [Sigstore trust metadata](https://github.com/sigstore/root-signing/blob/main/targets/trusted_root.json).
For the separate GitHub workflow attestation use

```sh
gh attestation verify v1/snapshot.json --repo asafsgit/forrill-public-log --signer-workflow asafsgit/forrill-public-log/.github/workflows/witness.yml --deny-self-hosted-runners
```

Use immutable commit URLs for evidence. The public key files are test fixtures.
Never use these keys as a production identity or trust anchor.

## Public receipt

The first [Rekor entry](https://rekor.sigstore.dev/api/v1/log/entries?logIndex=4381905483)
is preserved in genesis.sigstore.jsonl. Add --bundle genesis.sigstore.jsonl to
the command above to verify that copy. For fully disconnected use obtain the
[trusted root separately](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline).
The external TSA timestamps bytes. The public transparency log records the
workflow attestation. Neither authority checks publisher identity or consent.

## Additional streams

Use logs/NETWORK/trust.json and numbered directories 000001, 000002 and so on,
each containing snapshot.json and snapshot.tsr. Use a separate lowercase
network name for each pair of independently pinned operator and witness keys.
The streams workflow checks Ed25519 signatures, Merkle roots, prefix continuity,
and Sigstore timestamps before attesting newly added snapshots. Check the
streams.yml workflow identity when verifying these attestations. Signatures
from two keys alone do not establish two independent operators.

Only submit released digests. Git pushes are public before CI checks run.
A failed workflow is not a verified release. Pin reviewed commits and monitor
for alternate histories. Repository administrators control workflow code and
can change Git history. Keep external copies of prior receipts and trust pins.
