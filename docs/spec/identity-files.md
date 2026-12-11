# MESHWARDEN Identity Files

Normative layout of the key and certificate files that `mw-ca` writes and `mw-agent`
reads. Maintainer decision D1, 2026-12-09. Scope: the PoC demo binaries. Certificate
semantics stay in ADR-017; this file only fixes how the bytes sit on disk.

---

## Files

| File | Contents | Written by | Read by |
|---|---|---|---|
| `node.key` | Raw 32-byte Ed25519 secret seed. No header, no encoding, no trailing newline. | `mw-agent` key generation, or `mw-ca` for a node it provisions | `mw-agent` |
| `node.cert` | The node certificate's `certificate_wire_bytes` exactly (ADR-017 §*Certificate representations*). At most `MAX_CERTIFICATE_WIRE_BYTES` (2 048) bytes. | `mw-ca issue` | `mw-agent` |
| `ca.key` | Raw 32-byte Ed25519 secret seed of the CA. Same rules as `node.key`. | `mw-ca init` | `mw-ca` |
| `ca.pub` | Raw 32-byte Ed25519 public key of the CA. This is the trust anchor a node passes as `issuer_public_key` (ADR-017 INV-3). | `mw-ca init` | `mw-agent` |

## Rules

1. **Exact lengths.** A loader rejects `node.key`, `ca.key`, or `ca.pub` whose length is not
   exactly 32 bytes, with a typed error. The bytes go through the validating constructors in
   `mw-crypto` (`ed25519::Keypair::from_seed` for seeds, `ed25519::PublicKey::from_bytes`
   for `ca.pub`); no second length or point check is written. `node.cert` is
   decoded with `NodeCertificate::from_wire_bytes`, which already enforces the bound and
   canonical encoding.
2. **Secret file permissions.** `node.key` and `ca.key` are created with mode `0600`. A
   loader refuses to read a secret file that is readable or writable by group or others,
   with a typed error naming the path. On platforms without Unix modes, this rule is a
   documented gap, not a silent pass.
3. **No overwrite.** Writers create files exclusively and fail if the file already exists.
   Replacing a key is a manual, deliberate act.
4. **Secret handling.** Seeds are read into `mw-crypto`'s zeroizing types (`SecretSeed`, and
   the signing key inside `Keypair`) and are
   never logged, printed, or included in an error message.
5. **Public files.** `node.cert` and `ca.pub` carry no secret and have no permission rule
   beyond the platform default.
6. **Consistency check.** `mw-agent` refuses to start if the public key derived from
   `node.key` does not match `node.cert`'s subject key, or if `node.cert` does not verify
   against `ca.pub` at the current time.

## Out of scope

Encrypted key files, hardware-backed keys (`tpm` feature), key rotation, and certificate
renewal. Each needs its own decision before it appears here.
