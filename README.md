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
