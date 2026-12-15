# RomPilot Offline Signing Key Ceremony

> **Mandatory Security Rule (`docs/next/01_STABILIZE.md`):**
> - Generate production signing keys **strictly on an offline machine controlled by the repository owner**—**never** on a GitHub Actions runner and **never** on an AI coding agent's machine.
> - **Registry keys** (`rompilot.registry.v1`) and **Release/Auto-Update keys** (`rompilot.update.v1`) **MUST be completely separate keypairs**.
> - Private signing keys must **never** be committed to Git, stored in `.env`, or uploaded as agent context. Only the **64-character lowercase hex Ed25519 public verifying keys** and public `key_id` identifiers are compiled into the app.

---

## 1. Prerequisites (Owner Offline Workstation)

Run this ceremony on a clean, offline Linux/macOS/Windows machine disconnected from Wi-Fi/Ethernet while keys are unencrypted:

- `openssl` (`>= 3.0`, supports raw Ed25519 key generation) **or** `python3` with `cryptography` / PyNaCl, OR an offline `age` / `gpg` tool for encrypted backup.
- Encrypted removable backup media (e.g., hardware-encrypted USB or LUKS volume) + offline passphrase manager.

---

## 2. Generate Separate Ed25519 Keypairs

Create an encrypted temporary RAM directory (`tmpfs` / `/dev/shm/rompilot-ceremony`) so raw private keys never hit unencrypted disk:

```bash
umask 077
mkdir -p /dev/shm/rompilot-ceremony
cd /dev/shm/rompilot-ceremony

# 1. Generate the Device Registry signing keypair (separate from release updates!)
openssl genpkey -algorithm Ed25519 -out registry-prod-v1.pem
openssl pkey -in registry-prod-v1.pem -pubout -outform DER | tail -c 32 | xxd -p -c 32 > registry-prod-v1.pubhex

# 2. Generate the Release / Auto-Update signing keypair (distinct private & public key!)
openssl genpkey -algorithm Ed25519 -out release-prod-v1.pem
openssl pkey -in release-prod-v1.pem -pubout -outform DER | tail -c 32 | xxd -p -c 32 > release-prod-v1.pubhex

# Sanity check: public hex files MUST be 64 lowercase hex chars AND distinct!
cat registry-prod-v1.pubhex
cat release-prod-v1.pubhex
cmp -s registry-prod-v1.pubhex release-prod-v1.pubhex && echo "ERROR: keys must differ!"
```

Verify both public keys are 32 canonical non-small-order Ed25519 bytes and test round-trip signing/verification locally before leaving the ceremony.

---

## 3. Encrypted Offline Backup

Encrypt both private `.pem` files into redundant offline storage (two independent media recommended) and shred `/dev/shm/rompilot-ceremony`:

```bash
tar -cf rompilot-prod-keys.tar registry-prod-v1.pem release-prod-v1.pem
age -p -o rompilot-prod-keys.tar.age rompilot-prod-keys.tar
# Or with GPG AES-256:
# gpg --symmetric --cipher-algo AES256 -o rompilot-prod-keys.tar.gpg rompilot-prod-keys.tar

# Copy ONLY rompilot-prod-keys.tar.age to offline backup media, keep *.pubhex for the repo,
# then wipe unencrypted copies:
shred -u registry-prod-v1.pem release-prod-v1.pem rompilot-prod-keys.tar
```

Record the key IDs, public verifying hex strings, generation date, and storage custody in an offline log.

---

## 4. Compile Public Keys Into RomPilot

On your workstation repository checkout, update [`crates/registry/src/pinned_keys.rs`](../../crates/registry/src/pinned_keys.rs) with **only** the public IDs and 64-hex public verifying keys:

```rust
pub const PRODUCTION_REGISTRY_PINNED_KEYS: &[(&str, &str)] = &[
    ("rompilot-registry-prod-v1", "<64-hex-public-verifying-key>"),
];

pub const PRODUCTION_UPDATE_PINNED_KEYS: &[(&str, &str)] = &[
    ("rompilot-release-prod-v1", "<64-hex-public-verifying-key>"),
];
```

Verify that:
1. Release builds (`cargo build --release -p rompilot-desktop`) accept bundles/updates **exclusively** signed by those pinned keys.
2. Any bundle signed by an arbitrary unknown key fails closed (`UntrustedKey` / `UnknownDevice`).

---

## 5. Key Rotation & Emergency Revocation

If a private key is ever suspected compromised or retired on schedule:
1. Add the compromised/retired `key_id` to `PRODUCTION_REGISTRY_REVOKED_KEY_IDS` or `PRODUCTION_UPDATE_REVOKED_KEY_IDS` in [`crates/registry/src/pinned_keys.rs`](../../crates/registry/src/pinned_keys.rs) **immediately**.
2. Generate a new keypair offline (`-v2`) using Section 2 and raise `min_bundle_version` / `min_manifest_version` monotonically.
3. Ship an emergency signed release pinning the new key and revoking the old `key_id`.
