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

On your workstation repository checkout, print the formatted pinned tuple directly from your offline `.pem` using the isolated [`crates/signer`](../../crates/signer/Cargo.toml) CLI (`rompilot-signer`, never shipped in desktop release binaries) and update [`crates/registry/src/pinned_keys.rs`](../../crates/registry/src/pinned_keys.rs) with **only** public IDs and 64-hex verifying keys:

```bash
cargo run --offline -p signer -- pubkey \
  --key-file /dev/shm/rompilot-ceremony/registry-prod-v1.pem \
  --key-id rompilot-registry-prod-v1 \
  --rust-snippet
```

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

## 5. Sign & Verify Offline With `rompilot-signer`

Keep all private `.pem`/raw key files strictly offline (`chmod 600`, inside `/dev/shm` RAM tmpfs). `rompilot-signer` validates payloads before signing and refuses symlinks or unpinned verification failures:

```bash
# Sign & verify a device recipe bundle (rompilot.registry.v1)
cargo run --offline -p signer -- sign-registry \
  --key-file /dev/shm/rompilot-ceremony/registry-prod-v1.pem \
  --key-id rompilot-registry-prod-v1 \
  --issued-at 2026-12-16T00:00:00Z \
  --bundle-version 1 \
  --recipes recipes.json \
  --out registry.json
cargo run --offline -p signer -- verify \
  --kind registry \
  --input registry.json \
  --pubkey-file registry-prod-v1.pubhex

# Sign & verify a release auto-update manifest (rompilot.update.v1)
cargo run --offline -p signer -- sign-update \
  --key-file /dev/shm/rompilot-ceremony/release-prod-v1.pem \
  --key-id rompilot-release-prod-v1 \
  --issued-at 2026-12-16T00:00:00Z \
  --app-version 0.1.0 \
  --channel stable \
  --payload update-payload.json \
  --out update.json
cargo run --offline -p signer -- verify \
  --kind update \
  --input update.json \
  --pubkey-file release-prod-v1.pubhex \
  --current-app-version 0.0.1

# Telegram Path B maintainer opt-in: sign rompilot.json after submitting your public key
# (key_id + pubhex + @channel_handle only) via PR to PRODUCTION_PUBLISHER_PINNED_KEYS
cargo run --offline -p signer -- sign-publisher \
  --key-file /dev/shm/rompilot-ceremony/maintainer-k1.pem \
  --key-id maintainer-k1 \
  --publisher-id alice \
  --channel-handle @alice_rom \
  --issued-at 2026-12-16T00:00:00Z \
  --expires-at 2026-12-30T00:00:00Z \
  --payload publisher-payload.json \
  --out rompilot.json
cargo run --offline -p signer -- verify \
  --kind publisher \
  --input rompilot.json \
  --pubkey-file maintainer-k1.pubhex \
  --expected-codename bluejay
```

---

## 6. Key Rotation & Emergency Revocation

If a private key is ever suspected compromised or retired on schedule:
1. Add the compromised/retired `key_id` to `PRODUCTION_REGISTRY_REVOKED_KEY_IDS` or `PRODUCTION_UPDATE_REVOKED_KEY_IDS` in [`crates/registry/src/pinned_keys.rs`](../../crates/registry/src/pinned_keys.rs) **immediately**.
2. Generate a new keypair offline (`-v2`) using Section 2 and raise `min_bundle_version` / `min_manifest_version` monotonically.
3. Ship an emergency signed release pinning the new key and revoking the old `key_id`.
