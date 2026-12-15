#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use registry::DeviceRecipe;
use signer::{
    format_pinned_key_rust_snippet, parse_update_channel, sign_publisher_manifest,
    sign_registry_bundle, sign_update_manifest, verify_signed_artifact, ArtifactKind,
    LoadedSigningKey, SignerError, VerifyOptions,
};
use sources::{PublisherPayload, DEFAULT_SOURCE_DOWNLOAD_HOSTS, DEFAULT_SOURCE_DOWNLOAD_SUFFIXES};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use vault::{open_regular_non_symlink_bounded, UpdatePayload, DEFAULT_ALLOWED_UPDATE_HOSTS};

const MAX_INPUT_JSON_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PUBKEY_FILE_BYTES: u64 = 1024;

const USAGE: &str = "\
rompilot-signer — Offline Ed25519 signing & verification CLI (isolated from desktop app)

USAGE:
  rompilot-signer pubkey --key-file <PATH|-> [--key-id <ID> --rust-snippet]

  rompilot-signer sign-registry \\
    --key-file <PATH|-> --key-id <ID> --issued-at <RFC3339_UTC> \\
    --recipes <JSON_PATH|-> [--bundle-version <N>=1] [--expires-at <RFC3339_UTC>] [--out <PATH>]

  rompilot-signer sign-update \\
    --key-file <PATH|-> --key-id <ID> --issued-at <RFC3339_UTC> \\
    --app-version <SEMVER> --channel <stable|beta> --payload <JSON_PATH|-> \\
    [--manifest-version <N>=1] [--expires-at <RFC3339_UTC>] [--allowed-host <HOST>]... [--out <PATH>]

  rompilot-signer sign-publisher \\
    --key-file <PATH|-> --key-id <ID> --publisher-id <ID> --channel-handle <@HANDLE> \\
    --issued-at <RFC3339_UTC> --expires-at <RFC3339_UTC> --payload <JSON_PATH|-> \\
    [--manifest-version <N>=1] [--allowed-host <HOST>]... [--allowed-suffix <SUFFIX>]... [--out <PATH>]

  rompilot-signer verify \\
    --kind <registry|update|publisher> --input <JSON_PATH|-> \\
    (--pubkey-hex <64_HEX> | --pubkey-file <PATH>) \\
    [--now <RFC3339_UTC>] [--current-app-version <SEMVER>=0.0.0] [--allow-prerelease] \\
    [--expected-codename <NAME>] [--allowed-host <HOST>]... [--allowed-suffix <SUFFIX>]...

KEY FORMATS (--key-file):
  PKCS#8 PEM ('-----BEGIN PRIVATE KEY-----' from openssl genpkey -algorithm Ed25519),
  PKCS#8 DER, 64-char hex seed, or raw 32-byte seed. Never pass private keys on CLI flags.";

struct ParsedArgs {
    singles: BTreeMap<String, String>,
    multis: BTreeMap<String, Vec<String>>,
    flags: Vec<String>,
}

fn parse_flags(
    args: &[String],
    bool_flags: &[&str],
    multi_flags: &[&str],
) -> Result<ParsedArgs, SignerError> {
    let mut singles = BTreeMap::new();
    let mut multis: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut flags = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let key = args[i].as_str();
        if key == "--help" || key == "-h" {
            return Err(SignerError::Usage(USAGE.to_string()));
        }
        if !key.starts_with("--") {
            return Err(SignerError::Usage(format!(
                "unexpected positional argument '{key}'\n\n{USAGE}"
            )));
        }
        if bool_flags.contains(&key) {
            if !flags.iter().any(|f| f == key) {
                flags.push(key.to_string());
            }
            i += 1;
            continue;
        }
        let val = args
            .get(i + 1)
            .ok_or_else(|| SignerError::Usage(format!("missing value for option '{key}'")))?;
        if multi_flags.contains(&key) {
            multis.entry(key.to_string()).or_default().push(val.clone());
        } else if singles.insert(key.to_string(), val.clone()).is_some() {
            return Err(SignerError::Usage(format!(
                "option '{key}' may only be specified once"
            )));
        }
        i += 2;
    }

    Ok(ParsedArgs {
        singles,
        multis,
        flags,
    })
}

fn required_opt<'a>(parsed: &'a ParsedArgs, name: &str) -> Result<&'a str, SignerError> {
    parsed
        .singles
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| SignerError::Usage(format!("missing required option '{name}'")))
}

fn load_key_arg(key_file: &str) -> Result<LoadedSigningKey, SignerError> {
    if key_file == "-" {
        let mut stdin = io::stdin();
        return LoadedSigningKey::from_reader(&mut stdin);
    }
    let (key, warnings) = LoadedSigningKey::from_key_file(Path::new(key_file))?;
    for warn in warnings {
        eprintln!("WARNING: {warn}");
    }
    Ok(key)
}

fn read_text_input(spec: &str, max_bytes: u64) -> Result<String, SignerError> {
    let mut raw = Vec::new();
    if spec == "-" {
        let mut stdin = io::stdin().take(max_bytes + 1);
        stdin
            .read_to_end(&mut raw)
            .map_err(|err| SignerError::Io(format!("failed reading stdin: {err}")))?;
    } else {
        let (file, _) = open_regular_non_symlink_bounded(Path::new(spec), Some(max_bytes))
            .map_err(|err| SignerError::Io(format!("refusing input '{spec}': {err}")))?;
        let mut limited = file.take(max_bytes + 1);
        limited
            .read_to_end(&mut raw)
            .map_err(|err| SignerError::Io(format!("failed reading '{spec}': {err}")))?;
    }
    if (raw.len() as u64) > max_bytes {
        return Err(SignerError::Io(format!(
            "input exceeds {} bytes limit",
            max_bytes
        )));
    }
    String::from_utf8(raw).map_err(|err| SignerError::Io(format!("input is not UTF-8: {err}")))
}

fn load_key_and_json_input<T: serde::de::DeserializeOwned>(
    key_file: &str,
    json_path: &str,
) -> Result<(LoadedSigningKey, T), SignerError> {
    if key_file == "-" && json_path == "-" {
        return Err(SignerError::Usage(
            "cannot read both --key-file and JSON input from stdin ('-')".to_string(),
        ));
    }
    let key = load_key_arg(key_file)?;
    let raw_json = read_text_input(json_path, MAX_INPUT_JSON_BYTES)?;
    let parsed: T = serde_json::from_str(&raw_json)?;
    Ok((key, parsed))
}

fn write_output(out_path: Option<&str>, content: &str) -> Result<(), SignerError> {
    match out_path {
        None => {
            println!("{content}");
            Ok(())
        }
        Some(path_str) => {
            let path = Path::new(path_str);
            if let Ok(meta) = fs::symlink_metadata(path) {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(SignerError::Io(format!(
                        "refusing to overwrite symlink or non-regular output '{}'",
                        path.display()
                    )));
                }
            }
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent).map_err(|err| {
                    SignerError::Io(format!(
                        "failed creating output parent '{}': {err}",
                        parent.display()
                    ))
                })?;
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)
                .map_err(|err| {
                    SignerError::Io(format!("failed opening output '{path_str}': {err}"))
                })?;
            file.write_all(content.as_bytes())
                .and_then(|_| file.write_all(b"\n"))
                .and_then(|_| file.flush())
                .map_err(|err| {
                    SignerError::Io(format!("failed writing output '{path_str}': {err}"))
                })?;
            Ok(())
        }
    }
}

fn parse_u64_arg(raw: &str, name: &str) -> Result<u64, SignerError> {
    raw.trim()
        .parse::<u64>()
        .map_err(|err| SignerError::Usage(format!("invalid {name} '{raw}': {err}")))
}

fn run(raw_args: Vec<String>) -> Result<(), SignerError> {
    let subcmd = raw_args
        .first()
        .map(String::as_str)
        .ok_or_else(|| SignerError::Usage(USAGE.to_string()))?;
    if subcmd == "--help" || subcmd == "-h" || subcmd == "help" {
        println!("{USAGE}");
        return Ok(());
    }
    let rest = &raw_args[1..];

    match subcmd {
        "pubkey" => {
            let parsed = parse_flags(rest, &["--rust-snippet"], &[])?;
            let key_file = required_opt(&parsed, "--key-file")?;
            let key = load_key_arg(key_file)?;
            let pub_hex = key.verifying_key_hex()?;
            if parsed.flags.iter().any(|f| f == "--rust-snippet") {
                let key_id = required_opt(&parsed, "--key-id")?;
                let snippet = format_pinned_key_rust_snippet(key_id, &pub_hex)?;
                println!("{snippet}");
            } else {
                println!("{pub_hex}");
            }
            Ok(())
        }
        "sign-registry" => {
            let parsed = parse_flags(rest, &[], &[])?;
            let key_file = required_opt(&parsed, "--key-file")?;
            let key_id = required_opt(&parsed, "--key-id")?;
            let issued_at = required_opt(&parsed, "--issued-at")?;
            let recipes_path = required_opt(&parsed, "--recipes")?;
            let bundle_version = match parsed.singles.get("--bundle-version") {
                Some(raw) => parse_u64_arg(raw, "--bundle-version")?,
                None => 1,
            };
            let expires_at = parsed.singles.get("--expires-at").map(String::as_str);
            let out_path = parsed.singles.get("--out").map(String::as_str);

            let (key, recipes): (LoadedSigningKey, Vec<DeviceRecipe>) =
                load_key_and_json_input(key_file, recipes_path)?;
            let bundle = sign_registry_bundle(
                key_id,
                issued_at,
                bundle_version,
                expires_at,
                &recipes,
                &key,
            )?;
            let pretty = bundle.to_pretty_json()?;
            write_output(out_path, &pretty)
        }
        "sign-update" => {
            let parsed = parse_flags(rest, &[], &["--allowed-host"])?;
            let key_file = required_opt(&parsed, "--key-file")?;
            let key_id = required_opt(&parsed, "--key-id")?;
            let issued_at = required_opt(&parsed, "--issued-at")?;
            let app_version = required_opt(&parsed, "--app-version")?;
            let channel = parse_update_channel(required_opt(&parsed, "--channel")?)?;
            let payload_path = required_opt(&parsed, "--payload")?;
            let manifest_version = match parsed.singles.get("--manifest-version") {
                Some(raw) => parse_u64_arg(raw, "--manifest-version")?,
                None => 1,
            };
            let expires_at = parsed.singles.get("--expires-at").map(String::as_str);
            let out_path = parsed.singles.get("--out").map(String::as_str);
            let allowed_hosts: Vec<&str> = match parsed.multis.get("--allowed-host") {
                Some(list) if !list.is_empty() => list.iter().map(String::as_str).collect(),
                _ => DEFAULT_ALLOWED_UPDATE_HOSTS.to_vec(),
            };

            let (key, payload): (LoadedSigningKey, UpdatePayload) =
                load_key_and_json_input(key_file, payload_path)?;
            let manifest = sign_update_manifest(
                key_id,
                issued_at,
                expires_at,
                manifest_version,
                channel,
                app_version,
                &payload,
                &allowed_hosts,
                &key,
            )?;
            let pretty = manifest.to_pretty_json()?;
            write_output(out_path, &pretty)
        }
        "sign-publisher" => {
            let parsed = parse_flags(rest, &[], &["--allowed-host", "--allowed-suffix"])?;
            let key_file = required_opt(&parsed, "--key-file")?;
            let key_id = required_opt(&parsed, "--key-id")?;
            let publisher_id = required_opt(&parsed, "--publisher-id")?;
            let channel_handle = required_opt(&parsed, "--channel-handle")?;
            let issued_at = required_opt(&parsed, "--issued-at")?;
            let expires_at = required_opt(&parsed, "--expires-at")?;
            let payload_path = required_opt(&parsed, "--payload")?;
            let manifest_version = match parsed.singles.get("--manifest-version") {
                Some(raw) => parse_u64_arg(raw, "--manifest-version")?,
                None => 1,
            };
            let out_path = parsed.singles.get("--out").map(String::as_str);
            let allowed_hosts: Vec<&str> = match parsed.multis.get("--allowed-host") {
                Some(list) if !list.is_empty() => list.iter().map(String::as_str).collect(),
                _ => DEFAULT_SOURCE_DOWNLOAD_HOSTS.to_vec(),
            };
            let allowed_suffixes: Vec<&str> = match parsed.multis.get("--allowed-suffix") {
                Some(list) if !list.is_empty() => list.iter().map(String::as_str).collect(),
                _ => DEFAULT_SOURCE_DOWNLOAD_SUFFIXES.to_vec(),
            };

            let (key, payload): (LoadedSigningKey, PublisherPayload) =
                load_key_and_json_input(key_file, payload_path)?;
            let manifest = sign_publisher_manifest(
                key_id,
                publisher_id,
                channel_handle,
                manifest_version,
                issued_at,
                expires_at,
                &payload,
                &allowed_hosts,
                &allowed_suffixes,
                &key,
            )?;
            let pretty = serde_json::to_string_pretty(&manifest)?;
            write_output(out_path, &pretty)
        }
        "verify" => {
            let parsed = parse_flags(
                rest,
                &["--allow-prerelease"],
                &["--allowed-host", "--allowed-suffix"],
            )?;
            let kind = ArtifactKind::parse(required_opt(&parsed, "--kind")?)?;
            let input_path = required_opt(&parsed, "--input")?;
            let pubkey_hex_owned = match (
                parsed.singles.get("--pubkey-hex"),
                parsed.singles.get("--pubkey-file"),
            ) {
                (Some(_), Some(_)) => {
                    return Err(SignerError::Usage(
                        "pass only one of --pubkey-hex or --pubkey-file".to_string(),
                    ));
                }
                (Some(hex), None) => hex.clone(),
                (None, Some(path)) => {
                    if path == "-" && input_path == "-" {
                        return Err(SignerError::Usage(
                            "cannot read both --pubkey-file and --input from stdin ('-')"
                                .to_string(),
                        ));
                    }
                    read_text_input(path, MAX_PUBKEY_FILE_BYTES)?
                }
                (None, None) => {
                    return Err(SignerError::Usage(
                        "missing public key: pass --pubkey-hex or --pubkey-file".to_string(),
                    ));
                }
            };
            let raw_json = read_text_input(input_path, MAX_INPUT_JSON_BYTES)?;
            let allowed_hosts: Vec<&str> = parsed
                .multis
                .get("--allowed-host")
                .map(|v| v.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let allowed_suffixes: Vec<&str> = parsed
                .multis
                .get("--allowed-suffix")
                .map(|v| v.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let summary = verify_signed_artifact(
                kind,
                &raw_json,
                &VerifyOptions {
                    pubkey_hex: pubkey_hex_owned.trim(),
                    now_utc: parsed.singles.get("--now").map(String::as_str),
                    current_app_version: parsed
                        .singles
                        .get("--current-app-version")
                        .map(String::as_str),
                    allow_prerelease: parsed.flags.iter().any(|f| f == "--allow-prerelease"),
                    expected_codename: parsed
                        .singles
                        .get("--expected-codename")
                        .map(String::as_str),
                    allowed_hosts: &allowed_hosts,
                    allowed_suffixes: &allowed_suffixes,
                },
            )?;
            let out_json = serde_json::to_string_pretty(&summary)?;
            println!("{out_json}");
            Ok(())
        }
        other => Err(SignerError::Usage(format!(
            "unknown subcommand '{other}'\n\n{USAGE}"
        ))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use registry::{
        BootloaderUnlockMethod, DeviceFamily, HardwareAttestation, RecipeActionKind, RomEntry,
        UnlockPolicy, VariantConstraints,
    };
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    use vault::{UpdateArtifactEntry, UpdatePlatform};

    fn test_seed(tag: u8) -> [u8; 32] {
        let mut seed = [0u8; 32];
        for (idx, slot) in seed.iter_mut().enumerate() {
            *slot = tag.wrapping_add((idx as u8).wrapping_mul(13));
        }
        seed
    }

    fn pkcs8_pem_from_seed(seed: [u8; 32]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&seed);
        let mut b64 = String::new();
        for chunk in der.chunks(3) {
            let b0 = chunk[0] as usize;
            let b1 = *chunk.get(1).unwrap_or(&0) as usize;
            let b2 = *chunk.get(2).unwrap_or(&0) as usize;
            let triple = (b0 << 16) | (b1 << 8) | b2;
            b64.push(TABLE[(triple >> 18) & 0x3f] as char);
            b64.push(TABLE[(triple >> 12) & 0x3f] as char);
            b64.push(if chunk.len() > 1 {
                TABLE[(triple >> 6) & 0x3f] as char
            } else {
                '='
            });
            b64.push(if chunk.len() > 2 {
                TABLE[triple & 0x3f] as char
            } else {
                '='
            });
        }
        format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n")
    }

    fn hex_lower(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock valid")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rompilot-signer-cli-{label}-{nanos}"));
        fs::create_dir_all(&dir).expect("temp dir creates");
        dir
    }

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn cli_signs_and_verifies_registry_update_and_publisher_files() {
        let dir = make_temp_dir("roundtrip");
        let seed = test_seed(0x91);
        let pub_hex = hex_lower(&SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let key_path = dir.join("key.pem");
        let pub_path = dir.join("key.pubhex");
        fs::write(&key_path, pkcs8_pem_from_seed(seed)).expect("writes pem");
        fs::write(&pub_path, format!("{pub_hex}\n")).expect("writes pubhex");

        // pubkey
        run(vec![
            s("pubkey"),
            s("--key-file"),
            key_path.display().to_string(),
            s("--key-id"),
            s("rompilot-prod-v1"),
            s("--rust-snippet"),
        ])
        .expect("pubkey subcommand succeeds");

        // sign-registry + verify
        let recipes_path = dir.join("recipes.json");
        let reg_out = dir.join("registry.json");
        let recipes = vec![DeviceRecipe {
            format_version: Some(registry::STABLE_REGISTRY_FORMAT_VERSION.to_string()),
            codename: s("bluejay"),
            models: vec![s("Pixel 6a")],
            skus: vec![s("GX7AS")],
            roms: vec![RomEntry {
                project: s("LineageOS"),
                version: s("24.0"),
                sha256: "a".repeat(64),
                min_anti_rollback: Some(1),
                archive_filename: Some(s("lineage.zip")),
                archive_bytes: Some(2048),
                boot_partitions: Vec::new(),
            }],
            actions: vec![RecipeActionKind::VerifyBoot],
            unlock_policy: UnlockPolicy::Allowed,
            stock_restore: None,
            family: DeviceFamily::Pixel,
            unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
            variant_constraints: VariantConstraints::default(),
            hardware_attestation: HardwareAttestation::default(),
        }];
        fs::write(
            &recipes_path,
            serde_json::to_string_pretty(&recipes).expect("serializes"),
        )
        .expect("writes recipes");
        run(vec![
            s("sign-registry"),
            s("--key-file"),
            key_path.display().to_string(),
            s("--key-id"),
            s("rompilot-registry-prod-v1"),
            s("--issued-at"),
            s("2026-12-16T00:00:00Z"),
            s("--bundle-version"),
            s("4"),
            s("--recipes"),
            recipes_path.display().to_string(),
            s("--out"),
            reg_out.display().to_string(),
        ])
        .expect("sign-registry succeeds");
        run(vec![
            s("verify"),
            s("--kind"),
            s("registry"),
            s("--input"),
            reg_out.display().to_string(),
            s("--pubkey-file"),
            pub_path.display().to_string(),
        ])
        .expect("verify registry succeeds");

        // sign-update + verify
        let upd_payload_path = dir.join("update-payload.json");
        let upd_out = dir.join("update.json");
        let upd_payload = UpdatePayload {
            release_notes_url: None,
            summary: s("Test CLI update"),
            artifacts: vec![UpdateArtifactEntry {
                platform: UpdatePlatform::Linux,
                filename: s("RomPilot.deb"),
                url: s("https://github.com/virtual-atharvv/RomPilot/releases/download/v0.1.0/RomPilot.deb"),
                sha256: "b".repeat(64),
                bytes: 100_000,
            }],
        };
        fs::write(
            &upd_payload_path,
            serde_json::to_string_pretty(&upd_payload).expect("serializes"),
        )
        .expect("writes update payload");
        run(vec![
            s("sign-update"),
            s("--key-file"),
            key_path.display().to_string(),
            s("--key-id"),
            s("rompilot-release-prod-v1"),
            s("--issued-at"),
            s("2026-12-16T00:00:00Z"),
            s("--app-version"),
            s("0.1.0"),
            s("--channel"),
            s("stable"),
            s("--payload"),
            upd_payload_path.display().to_string(),
            s("--out"),
            upd_out.display().to_string(),
        ])
        .expect("sign-update succeeds");
        run(vec![
            s("verify"),
            s("--kind"),
            s("update"),
            s("--input"),
            upd_out.display().to_string(),
            s("--pubkey-file"),
            pub_path.display().to_string(),
            s("--current-app-version"),
            s("0.0.1"),
        ])
        .expect("verify update succeeds");

        // sign-publisher + verify
        let pub_payload_path = dir.join("publisher-payload.json");
        let pub_out = dir.join("rompilot.json");
        let pub_payload = PublisherPayload {
            codename: s("bluejay"),
            project: s("CustomROM"),
            version: s("2.0"),
            android: Some(s("16")),
            download_url: s(
                "https://sourceforge.net/projects/crdroid/files/bluejay/rom.zip/download",
            ),
            sha256: "c".repeat(64),
            bytes: 4096,
            published_at: s("2026-12-16T00:00:00Z"),
            maintainer_claim: Some(s("Clean flash verified on author device")),
        };
        fs::write(
            &pub_payload_path,
            serde_json::to_string_pretty(&pub_payload).expect("serializes"),
        )
        .expect("writes pub payload");
        run(vec![
            s("sign-publisher"),
            s("--key-file"),
            key_path.display().to_string(),
            s("--key-id"),
            s("alice-k1"),
            s("--publisher-id"),
            s("alice"),
            s("--channel-handle"),
            s("@alice_bluejay"),
            s("--issued-at"),
            s("2026-12-16T00:00:00Z"),
            s("--expires-at"),
            s("2026-12-30T00:00:00Z"),
            s("--payload"),
            pub_payload_path.display().to_string(),
            s("--out"),
            pub_out.display().to_string(),
        ])
        .expect("sign-publisher succeeds");
        run(vec![
            s("verify"),
            s("--kind"),
            s("publisher"),
            s("--input"),
            pub_out.display().to_string(),
            s("--pubkey-hex"),
            pub_hex,
            s("--now"),
            s("2026-12-16T01:00:00Z"),
            s("--expected-codename"),
            s("bluejay"),
        ])
        .expect("verify publisher succeeds");

        // Stdin collision and unknown subcommand must fail cleanly.
        assert!(run(vec![
            s("sign-registry"),
            s("--key-file"),
            s("-"),
            s("--key-id"),
            s("k1"),
            s("--issued-at"),
            s("2026-12-16T00:00:00Z"),
            s("--recipes"),
            s("-"),
        ])
        .is_err());
        assert!(run(vec![s("unknown-cmd")]).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
