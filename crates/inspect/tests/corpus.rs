use inspect::addon::PairedRomContext;
use inspect::archive_guard::inspect_zip_file;
use inspect::{
    inspect_staged_file, stage_and_inspect_path, ArtifactKind, InspectError, InspectLimits,
    InspectRequest, OfficialSourceHashMatch, TrustLevel, VerifiedRegistryMatch, L1_EXPERT_WARNING,
    MALWARE_DISCLAIMER,
};
use probe::{DeviceProfile, TransportMode};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use vault::Sha256;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn test_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rompilot-inspect-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bluejay_profile() -> DeviceProfile {
    let mut props = BTreeMap::new();
    props.insert("ro.product.cpu.abi".to_string(), "arm64-v8a".to_string());
    props.insert("ro.bootloader".to_string(), "bluejay-1.2".to_string());
    props.insert("gsm.version.baseband".to_string(), "g5123b-10".to_string());
    props.insert("fastboot.product".to_string(), "bluejay".to_string());
    props.insert(
        "fastboot.version-bootloader".to_string(),
        "bluejay-1.2".to_string(),
    );
    props.insert(
        "fastboot.version-baseband".to_string(),
        "g5123b-10".to_string(),
    );
    DeviceProfile {
        codename: "bluejay".to_string(),
        model: "Pixel 6a".to_string(),
        sku: Some("GX7AS".to_string()),
        android_version: Some("15".to_string()),
        security_patch: Some("2026-05-01".to_string()),
        bootloader_unlocked: Some(true),
        battery_percent: Some(90),
        ab_slots: Some(true),
        anti_rollback_index: Some(4),
        transport_mode: TransportMode::UsbAdb,
        properties: props,
    }
}

fn build_zip_bytes(entries: &[(&str, &[u8], CompressionMethod, Option<u32>)]) -> Vec<u8> {
    let cursor = std::io::Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    for (name, data, method, unix_mode) in entries {
        let mut opts = SimpleFileOptions::default().compression_method(*method);
        if let Some(mode) = unix_mode {
            opts = opts.unix_permissions(*mode);
        }
        writer.start_file(name, opts).expect("start zip entry");
        writer.write_all(data).expect("write zip entry");
    }
    writer.finish().expect("finish zip").into_inner()
}

fn build_zip_bytes_raw_names(entries: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
    build_zip_bytes(
        &entries
            .iter()
            .map(|(n, d, m)| (*n, *d, CompressionMethod::Stored, *m))
            .collect::<Vec<_>>(),
    )
}

fn inspect_memory_bytes(
    dir: &std::path::Path,
    filename: &str,
    bytes: &[u8],
    profile: DeviceProfile,
    paired_rom: Option<PairedRomContext>,
    registry_match: Option<VerifiedRegistryMatch>,
    official_source_match: Option<OfficialSourceHashMatch>,
) -> inspect::InspectionReport {
    let path = dir.join(filename);
    fs::write(&path, bytes).expect("write corpus fixture");
    stage_and_inspect_path(
        &path,
        profile,
        paired_rom,
        registry_match,
        official_source_match,
        64 * 1024 * 1024,
    )
    .expect("staging succeeds cleanly")
    .report
}

#[test]
fn corpus_25_real_and_hostile_files_enforce_s3_trust_levels_and_zero_wrong_device_passes() {
    let dir = test_temp_dir("corpus25");
    let dev = bluejay_profile();
    let other_dev_ota = build_zip_bytes(&[
        (
            "META-INF/com/android/metadata",
            b"pre-device=oriole\npost-build=google/oriole:15\npost-security-patch-level=2026-06-01\npost-timestamp=1780000000\nota-type=AB\n",
            CompressionMethod::Deflated,
            None,
        ),
        ("payload.bin", b"FAKE_ORIOLE_PAYLOAD", CompressionMethod::Stored, None),
    ]);

    let bluejay_ota_meta = b"pre-device=bluejay\npost-build=lineage/bluejay:15\npost-security-patch-level=2026-06-01\npost-timestamp=1780000000\nota-type=AB\n";
    let valid_ota_v1 = build_zip_bytes(&[
        (
            "META-INF/com/android/metadata",
            bluejay_ota_meta,
            CompressionMethod::Deflated,
            None,
        ),
        (
            "payload_properties.txt",
            b"FILE_HASH=abcd\nFILE_SIZE=19\nPOWERWASH=0\n",
            CompressionMethod::Deflated,
            None,
        ),
        (
            "payload.bin",
            b"BLUEJAY_OTA_PAYLOAD",
            CompressionMethod::Stored,
            None,
        ),
        (
            "META-INF/CERT.RSA",
            b"UNPINNED_SIG",
            CompressionMethod::Stored,
            None,
        ),
    ]);
    let valid_ota_sha = Sha256::digest_hex(&valid_ota_v1);

    // C01: Matching OTA + signed registry match => L3 Verified (guided allowed).
    let r1 = inspect_memory_bytes(
        &dir,
        "c01_ota_l3.zip",
        &valid_ota_v1,
        dev.clone(),
        None,
        Some(VerifiedRegistryMatch {
            codename: "bluejay".to_string(),
            project: "LineageOS".to_string(),
            version: "22.2".to_string(),
            sha256: valid_ota_sha.clone(),
            key_id: "prod-reg-1".to_string(),
            signature_verified: true,
        }),
        None,
    );
    assert_eq!(r1.trust_level, TrustLevel::L3Verified);
    assert!(r1.may_flash_guided);
    assert_eq!(r1.artifact_kind, ArtifactKind::OtaZip);
    assert_eq!(r1.malware_notice, MALWARE_DISCLAIMER);

    // C02: Matching OTA + official HTTPS source hash => L2 Source-matched (guided allowed).
    let r2 = inspect_memory_bytes(
        &dir,
        "c02_ota_l2.zip",
        &valid_ota_v1,
        dev.clone(),
        None,
        None,
        Some(OfficialSourceHashMatch {
            project: "LineageOS".to_string(),
            version: "22.2".to_string(),
            source_url: "https://download.lineageos.org/api/v2/bluejay".to_string(),
            expected_sha256: valid_ota_sha.clone(),
        }),
    );
    assert_eq!(r2.trust_level, TrustLevel::L2SourceMatched);
    assert!(r2.may_flash_guided);

    // C03: Matching OTA with embedded CERT.RSA only (no external match) => L1 Fits, unknown origin.
    let r3 = inspect_memory_bytes(
        &dir,
        "c03_ota_l1_cert.zip",
        &valid_ota_v1,
        dev.clone(),
        None,
        None,
        None,
    );
    assert_eq!(r3.trust_level, TrustLevel::L1FitsUnknownOrigin);
    assert!(!r3.may_flash_guided);
    assert!(r3.may_flash_expert_only);
    assert_eq!(r3.expert_warning.as_deref(), Some(L1_EXPERT_WARNING));
    assert!(r3
        .warnings
        .iter()
        .any(|w| w.contains("cannot promote trust past L1")));

    // C04: CRITICAL — Edited ROM with valid metadata vs original L3/L2 hashes => L1 ONLY, never L2/L3!
    let edited_ota = build_zip_bytes(&[
        (
            "META-INF/com/android/metadata",
            bluejay_ota_meta,
            CompressionMethod::Deflated,
            None,
        ),
        (
            "payload_properties.txt",
            b"FILE_HASH=abcd\nFILE_SIZE=19\nPOWERWASH=0\n",
            CompressionMethod::Deflated,
            None,
        ),
        (
            "payload.bin",
            b"BLUEJAY_OTA_PAYLOAX", // 1-byte trojan/edit inside payload
            CompressionMethod::Stored,
            None,
        ),
        (
            "META-INF/CERT.RSA",
            b"UNPINNED_SIG",
            CompressionMethod::Stored,
            None,
        ),
    ]);
    let r4 = inspect_memory_bytes(
        &dir,
        "c04_edited_rom.zip",
        &edited_ota,
        dev.clone(),
        None,
        Some(VerifiedRegistryMatch {
            codename: "bluejay".to_string(),
            project: "LineageOS".to_string(),
            version: "22.2".to_string(),
            sha256: valid_ota_sha.clone(),
            key_id: "prod-reg-1".to_string(),
            signature_verified: true,
        }),
        Some(OfficialSourceHashMatch {
            project: "LineageOS".to_string(),
            version: "22.2".to_string(),
            source_url: "https://download.lineageos.org/api/v2/bluejay".to_string(),
            expected_sha256: valid_ota_sha.clone(),
        }),
    );
    assert_eq!(r4.trust_level, TrustLevel::L1FitsUnknownOrigin);
    assert!(!r4.may_flash_guided);

    // C05: Wrong-device OTA (even if someone supplies matching hash!) => L0 Refused.
    let other_sha = Sha256::digest_hex(&other_dev_ota);
    let r5 = inspect_memory_bytes(
        &dir,
        "c05_wrong_device_ota.zip",
        &other_dev_ota,
        dev.clone(),
        None,
        None,
        Some(OfficialSourceHashMatch {
            project: "Official".to_string(),
            version: "1".to_string(),
            source_url: "https://download.lineageos.org/wrong".to_string(),
            expected_sha256: other_sha,
        }),
    );
    assert_eq!(r5.trust_level, TrustLevel::L0Refused);

    // C06: Multi-device pre-device list matching bluejay.
    let multi_ota = build_zip_bytes(&[(
        "META-INF/com/android/metadata",
        b"pre-device=oriole,bluejay,raven\npost-build=test\npost-security-patch-level=2026-06-01\n",
        CompressionMethod::Stored,
        None,
    )]);
    let r6 = inspect_memory_bytes(
        &dir,
        "c06_multi_predevice.zip",
        &multi_ota,
        dev.clone(),
        None,
        None,
        None,
    );
    assert_eq!(r6.trust_level, TrustLevel::L1FitsUnknownOrigin);

    // C07: OTA SPL downgrade => L0 Refused.
    let downgrade_ota = build_zip_bytes(&[(
        "META-INF/com/android/metadata",
        b"pre-device=bluejay\npost-build=old\npost-security-patch-level=2025-01-01\n",
        CompressionMethod::Stored,
        None,
    )]);
    let r7 = inspect_memory_bytes(
        &dir,
        "c07_spl_downgrade.zip",
        &downgrade_ota,
        dev.clone(),
        None,
        None,
        None,
    );
    assert_eq!(r7.trust_level, TrustLevel::L0Refused);
    assert_eq!(r7.rollback_row.status, "Blocked");

    // C08: Fastboot ZIP matching all requirements + L2 hash => L2 Source-matched.
    let fb_ok = build_zip_bytes(&[(
        "android-info.txt",
        b"# Factory/fastboot bundle\nrequire board=bluejay|bluejay-proto\nrequire version-bootloader=bluejay-1.2\nrequire version-baseband=g5123b-10\n",
        CompressionMethod::Deflated,
        None,
    )]);
    let fb_sha = Sha256::digest_hex(&fb_ok);
    let r8 = inspect_memory_bytes(
        &dir,
        "c08_fastboot_ok.zip",
        &fb_ok,
        dev.clone(),
        None,
        None,
        Some(OfficialSourceHashMatch {
            project: "AOSP".to_string(),
            version: "15".to_string(),
            source_url: "https://dl.google.com/dl/android/aosp/bluejay.zip".to_string(),
            expected_sha256: fb_sha,
        }),
    );
    assert_eq!(r8.trust_level, TrustLevel::L2SourceMatched);
    assert_eq!(r8.artifact_kind, ArtifactKind::FastbootZip);

    // C09: Wrong board in android-info.txt => L0 Refused.
    let fb_wrong_board = build_zip_bytes(&[(
        "android-info.txt",
        b"require board=oriole|raven\n",
        CompressionMethod::Stored,
        None,
    )]);
    assert_eq!(
        inspect_memory_bytes(
            &dir,
            "c09_fb_wrong_board.zip",
            &fb_wrong_board,
            dev.clone(),
            None,
            None,
            None
        )
        .trust_level,
        TrustLevel::L0Refused
    );

    // C10: Wrong bootloader in android-info.txt => L0 Refused.
    let fb_wrong_bl = build_zip_bytes(&[(
        "android-info.txt",
        b"require board=bluejay\nrequire version-bootloader=bluejay-9.9\n",
        CompressionMethod::Stored,
        None,
    )]);
    assert_eq!(
        inspect_memory_bytes(
            &dir,
            "c10_fb_wrong_bl.zip",
            &fb_wrong_bl,
            dev.clone(),
            None,
            None,
            None
        )
        .trust_level,
        TrustLevel::L0Refused
    );

    // C11: Missing device baseband version for fastboot requirement => L0 Refused.
    let mut no_bb_dev = dev.clone();
    no_bb_dev.properties.remove("fastboot.version-baseband");
    no_bb_dev.properties.remove("gsm.version.baseband");
    assert_eq!(
        inspect_memory_bytes(
            &dir,
            "c11_fb_missing_bb.zip",
            &fb_ok,
            no_bb_dev,
            None,
            None,
            None
        )
        .trust_level,
        TrustLevel::L0Refused
    );

    // C12: Unknown mandatory android-info requirement => L0 Refused.
    let fb_unknown_req = build_zip_bytes(&[(
        "android-info.txt",
        b"require board=bluejay\nrequire partition-layout=unknown-v9\n",
        CompressionMethod::Stored,
        None,
    )]);
    assert_eq!(
        inspect_memory_bytes(
            &dir,
            "c12_fb_unknown_req.zip",
            &fb_unknown_req,
            dev.clone(),
            None,
            None,
            None
        )
        .trust_level,
        TrustLevel::L0Refused
    );

    // C13: Legacy updater-script (real Edify numbers, comments, || abort) matching bluejay => L1.
    let legacy_ok = build_zip_bytes(&[(
        "META-INF/com/google/android/updater-script",
        br#"# Legacy TWRP/Lineage package
show_progress(0.750000, 0);
assert(getprop("ro.product.device") == "bluejay" || getprop("ro.build.product") == "bluejay" || abort("E3004: This package is for bluejay"););
ui_print("Target platform matches");
set_progress(1.0);
"#,
        CompressionMethod::Deflated,
        None,
    )]);
    let r13 = inspect_memory_bytes(
        &dir,
        "c13_legacy_ok.zip",
        &legacy_ok,
        dev.clone(),
        None,
        None,
        None,
    );
    assert_eq!(r13.trust_level, TrustLevel::L1FitsUnknownOrigin);
    assert_eq!(r13.artifact_kind, ArtifactKind::LegacyZip);

    // C14: Legacy updater-script targeting panther on bluejay => L0 Refused.
    let legacy_wrong = build_zip_bytes(&[(
        "META-INF/com/google/android/updater-script",
        br#"assert(getprop("ro.product.device") == "panther" || abort("E3004: Wrong device"););"#,
        CompressionMethod::Stored,
        None,
    )]);
    assert_eq!(
        inspect_memory_bytes(
            &dir,
            "c14_legacy_wrong.zip",
            &legacy_wrong,
            dev.clone(),
            None,
            None,
            None
        )
        .trust_level,
        TrustLevel::L0Refused
    );

    // C15: Legacy updater-script lacking asserts or calling unknown assert fn => L0 Refused.
    let legacy_ambiguous = build_zip_bytes(&[(
        "META-INF/com/google/android/updater-script",
        br#"ui_print("no asserts here!"); run_program("/tmp/evil.sh");"#,
        CompressionMethod::Stored,
        None,
    )]);
    assert_eq!(
        inspect_memory_bytes(
            &dir,
            "c15_legacy_ambiguous.zip",
            &legacy_ambiguous,
            dev.clone(),
            None,
            None,
            None
        )
        .trust_level,
        TrustLevel::L0Refused
    );

    // C16: Vendor flash_all script present inside bundle => warning emitted cleanly.
    let fb_with_flash_all = build_zip_bytes(&[
        (
            "android-info.txt",
            b"require board=bluejay\n",
            CompressionMethod::Stored,
            None,
        ),
        (
            "flash-all.sh",
            b"fastboot flashing lock\n",
            CompressionMethod::Stored,
            None,
        ),
    ]);
    let r16 = inspect_memory_bytes(
        &dir,
        "c16_flash_all_warn.zip",
        &fb_with_flash_all,
        dev.clone(),
        None,
        None,
        None,
    );
    assert_eq!(r16.trust_level, TrustLevel::L1FitsUnknownOrigin);
    assert!(r16.warnings.iter().any(|w| w.contains("flash_all")));

    // C17: Polyglot hybrid zip (metadata matches bluejay, android-info mismatches to oriole) => L0 Refused.
    let polyglot = build_zip_bytes(&[
        (
            "META-INF/com/android/metadata",
            bluejay_ota_meta,
            CompressionMethod::Stored,
            None,
        ),
        (
            "android-info.txt",
            b"require board=oriole\n",
            CompressionMethod::Stored,
            None,
        ),
    ]);
    assert_eq!(
        inspect_memory_bytes(
            &dir,
            "c17_polyglot.zip",
            &polyglot,
            dev.clone(),
            None,
            None,
            None
        )
        .trust_level,
        TrustLevel::L0Refused
    );

    // C18: Bare .img (ANDROID! + AVB0) WITHOUT L2/L3 hash => L0 Refused.
    let mut bare_img = vec![0u8; 4096];
    bare_img[..8].copy_from_slice(b"ANDROID!");
    bare_img[40..44].copy_from_slice(&4u32.to_le_bytes());
    bare_img[4096 - 64..4096 - 60].copy_from_slice(b"AVB0");
    let r18 = inspect_memory_bytes(
        &dir,
        "c18_bare.img",
        &bare_img,
        dev.clone(),
        None,
        None,
        None,
    );
    assert_eq!(r18.trust_level, TrustLevel::L0Refused);
    assert_eq!(r18.artifact_kind, ArtifactKind::BareImage);

    // C19: Bare .img WITH L2 official HTTPS hash => L2 Source-matched.
    let img_sha = Sha256::digest_hex(&bare_img);
    let r19 = inspect_memory_bytes(
        &dir,
        "c19_bare_l2.img",
        &bare_img,
        dev.clone(),
        None,
        None,
        Some(OfficialSourceHashMatch {
            project: "LineageOS".to_string(),
            version: "22.2".to_string(),
            source_url: "https://download.lineageos.org/bluejay/boot.img".to_string(),
            expected_sha256: img_sha,
        }),
    );
    assert_eq!(r19.trust_level, TrustLevel::L2SourceMatched);
    assert!(r19.firmware_row.detail.contains("AVB0=true"));

    // C20: Coherent GApps / Add-on ZIP => L1 Fits, unknown origin.
    let gapps_ok = build_zip_bytes(&[(
        "g.prop",
        b"ro.addon.platform=arm64\nro.addon.android=15\nro.addon.type=gapps\n",
        CompressionMethod::Stored,
        None,
    )]);
    let r20 = inspect_memory_bytes(
        &dir,
        "c20_gapps_ok.zip",
        &gapps_ok,
        dev.clone(),
        Some(PairedRomContext {
            codename: "bluejay".to_string(),
            android_version: "15".to_string(),
            arch: Some("arm64-v8a".to_string()),
        }),
        None,
        None,
    );
    assert_eq!(r20.trust_level, TrustLevel::L1FitsUnknownOrigin);
    assert_eq!(r20.artifact_kind, ArtifactKind::AddonZip);

    // C21: Wrong-arch GApps ZIP (`arm` on `arm64`) => L0 Refused.
    let gapps_wrong_arch = build_zip_bytes(&[(
        "g.prop",
        b"ro.addon.platform=arm\nro.addon.android=15\n",
        CompressionMethod::Stored,
        None,
    )]);
    assert_eq!(
        inspect_memory_bytes(
            &dir,
            "c21_gapps_wrong_arch.zip",
            &gapps_wrong_arch,
            dev.clone(),
            None,
            None,
            None
        )
        .trust_level,
        TrustLevel::L0Refused
    );

    // C22: Wrong-Android GApps ZIP (`SDK 33` = Android 13 vs paired Android 15) => L0 Refused.
    let gapps_wrong_sdk = build_zip_bytes(&[(
        "etc/g.prop",
        b"ro.addon.platform=arm64\nro.addon.sdk=33\n",
        CompressionMethod::Stored,
        None,
    )]);
    assert_eq!(
        inspect_memory_bytes(
            &dir,
            "c22_gapps_wrong_sdk.zip",
            &gapps_wrong_sdk,
            dev.clone(),
            None,
            None,
            None
        )
        .trust_level,
        TrustLevel::L0Refused
    );

    // C23: Zip bomb in metadata (large highly-compressible zero block > 512 KiB) => L0 Refused.
    let bomb_text = vec![b'A'; 600 * 1024];
    let zip_bomb = build_zip_bytes(&[(
        "META-INF/com/android/metadata",
        &bomb_text,
        CompressionMethod::Deflated,
        None,
    )]);
    let r23 = inspect_memory_bytes(
        &dir,
        "c23_zip_bomb.zip",
        &zip_bomb,
        dev.clone(),
        None,
        None,
        None,
    );
    assert_eq!(r23.trust_level, TrustLevel::L0Refused);
    assert!(
        r23.device_row.detail.contains("limit")
            || r23.device_row.detail.contains("ratio")
            || r23.device_row.detail.contains("bomb")
    );

    // C24: Path traversal & Unix symlink entry inside ZIP => L0 Refused.
    let zip_traversal = build_zip_bytes_raw_names(&[
        ("META-INF/com/android/metadata", bluejay_ota_meta, None),
        ("../escape.img", b"evil", None),
    ]);
    assert_eq!(
        inspect_memory_bytes(
            &dir,
            "c24_traversal.zip",
            &zip_traversal,
            dev.clone(),
            None,
            None,
            None
        )
        .trust_level,
        TrustLevel::L0Refused
    );
    let mut sym_cursor = std::io::Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut sym_cursor);
        w.start_file(
            "META-INF/com/android/metadata",
            SimpleFileOptions::default(),
        )
        .expect("start meta");
        w.write_all(bluejay_ota_meta).expect("write meta");
        w.add_symlink(
            "system/bin/su_link",
            "/etc/passwd",
            SimpleFileOptions::default(),
        )
        .expect("add symlink");
        w.finish().expect("finish symlink zip");
    }
    let zip_symlink = sym_cursor.into_inner();
    assert_eq!(
        inspect_memory_bytes(
            &dir,
            "c24_symlink.zip",
            &zip_symlink,
            dev.clone(),
            None,
            None,
            None
        )
        .trust_level,
        TrustLevel::L0Refused
    );

    // C25: Truncated ZIP => L0 Refused + shareable markdown redacts paths & serials cleanly.
    let truncated_zip = &valid_ota_v1[..valid_ota_v1.len() / 2];
    let r25 = inspect_memory_bytes(
        &dir,
        "c25_truncated.zip",
        truncated_zip,
        dev.clone(),
        None,
        None,
        None,
    );
    assert_eq!(r25.trust_level, TrustLevel::L0Refused);

    let secret_path_zip = dir.join("c03_secret_name.zip");
    fs::write(&secret_path_zip, &valid_ota_v1).expect("write");
    let md = stage_and_inspect_path(&secret_path_zip, dev.clone(), None, None, None, 1024 * 1024)
        .expect("stage inspect")
        .report
        .to_shareable_markdown();
    assert!(!md.contains("c03_secret_name"));
    assert!(!md.contains(&dir.to_string_lossy().to_string()));
    assert!(md.contains("<FILE>.zip"));

    // Non-HTTPS L2 source URL or unverified L3 signature must NEVER promote past L1.
    let http_only = inspect_memory_bytes(
        &dir,
        "c03_http_l2_denied.zip",
        &valid_ota_v1,
        dev.clone(),
        None,
        Some(VerifiedRegistryMatch {
            codename: "bluejay".to_string(),
            project: "LineageOS".to_string(),
            version: "22.2".to_string(),
            sha256: valid_ota_sha.clone(),
            key_id: "untrusted".to_string(),
            signature_verified: false,
        }),
        Some(OfficialSourceHashMatch {
            project: "LineageOS".to_string(),
            version: "22.2".to_string(),
            source_url: "http://download.lineageos.org/insecure".to_string(),
            expected_sha256: valid_ota_sha.clone(),
        }),
    );
    assert_eq!(http_only.trust_level, TrustLevel::L1FitsUnknownOrigin);

    // ADR D-011: L2 needs a known origin. A matching hash from any other HTTPS host stays L1.
    for url in [
        "https://evil.example/x",
        "https://download.lineageos.org.evil.com/x",
        "https://download.lineageos.org@evil.com/",
        "https://evil.com/?u=download.lineageos.org",
        "https://download.lineageos.org:8443/x",
    ] {
        let report = inspect_memory_bytes(
            &dir,
            "c03_unknown_origin.zip",
            &valid_ota_v1,
            dev.clone(),
            None,
            None,
            Some(OfficialSourceHashMatch {
                project: "LineageOS".to_string(),
                version: "22.2".to_string(),
                source_url: url.to_string(),
                expected_sha256: valid_ota_sha.clone(),
            }),
        );
        assert_eq!(report.trust_level, TrustLevel::L1FitsUnknownOrigin, "{url}");
        assert!(!report.may_flash_guided, "{url}");
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("not a known official origin")),
            "{url}"
        );
    }

    // Real Edify is_substring + ZIP directory entry handling.
    let mut dir_legacy = std::io::Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut dir_legacy);
        w.add_directory("META-INF/", SimpleFileOptions::default())
            .expect("add dir");
        w.start_file(
            "META-INF/com/google/android/updater-script",
            SimpleFileOptions::default(),
        )
        .expect("start script");
        w.write_all(br#"assert(is_substring("blue", getprop("ro.product.device")) && getprop("ro.product.model") != "Wrong");"#)
            .expect("write script");
        w.finish().expect("finish");
    }
    assert_eq!(
        inspect_memory_bytes(
            &dir,
            "c13b_dir_edify.zip",
            &dir_legacy.into_inner(),
            dev.clone(),
            None,
            None,
            None
        )
        .trust_level,
        TrustLevel::L1FitsUnknownOrigin
    );

    // Symlink source file on disk must be refused at TOCTOU staging layer before parsing.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym = dir.join("sym_rom.zip");
        symlink(&secret_path_zip, &sym).expect("create symlink");
        assert!(matches!(
            stage_and_inspect_path(&sym, dev, None, None, None, 1024 * 1024),
            Err(InspectError::Staging(_))
        ));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fuzz_byte_mutations_and_malformed_containers_never_panic_and_refuse_safely() {
    let dir = test_temp_dir("fuzz");
    let dev = bluejay_profile();

    // Base OTA archive then 128 deterministic byte mutations + random garbage containers.
    let base_zip = build_zip_bytes(&[
        (
            "META-INF/com/android/metadata",
            b"pre-device=bluejay\npost-build=test\n",
            CompressionMethod::Deflated,
            None,
        ),
        (
            "META-INF/com/google/android/updater-script",
            br#"assert(getprop("ro.product.device") == "bluejay");"#,
            CompressionMethod::Deflated,
            None,
        ),
    ]);

    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };

    for iter in 0..128usize {
        let mut mutated = if iter < 96 {
            let mut v = base_zip.clone();
            let flips = 1 + (next_u64() % 5) as usize;
            for _ in 0..flips {
                let idx = (next_u64() as usize) % v.len();
                v[idx] ^= (next_u64() & 0xff) as u8;
            }
            if iter % 7 == 0 && v.len() > 16 {
                v.truncate((next_u64() as usize) % v.len());
            }
            v
        } else {
            let len = ((next_u64() as usize) % 512).max(1);
            (0..len).map(|_| (next_u64() & 0xff) as u8).collect()
        };

        // Ensure pure random stream doesn't accidentally claim wrong codename and pass.
        if mutated.is_empty() {
            mutated.push(0);
        }
        let path = dir.join(format!("fuzz_{iter}.zip"));
        fs::write(&path, &mutated).expect("write fuzz case");
        let res = inspect_staged_file(
            &path,
            "<FILE>.zip",
            &InspectRequest {
                staged_sha256: Sha256::digest_hex(&mutated),
                staged_bytes: mutated.len() as u64,
                file_extension_hint: Some("zip".to_string()),
                profile: dev.clone(),
                paired_rom: None,
                registry_match: None,
                official_source_match: None,
                limits: InspectLimits::default(),
            },
        )
        .expect("inspect never errors on corrupt input");

        assert!(
            !res.may_flash_guided,
            "fuzz iteration {iter} without external hash must NEVER allow guided flash"
        );
    }

    // Tight entry count cap check directly via InspectLimits.
    let many_zip_path = dir.join("many.zip");
    let many_zip = build_zip_bytes(&[
        ("a", b"1", CompressionMethod::Stored, None),
        ("b", b"2", CompressionMethod::Stored, None),
        ("c", b"3", CompressionMethod::Stored, None),
    ]);
    fs::write(&many_zip_path, &many_zip).expect("write many zip");
    let f = File::open(&many_zip_path).expect("open many zip");
    let tight = InspectLimits {
        max_entries: 2,
        ..InspectLimits::default()
    };
    assert!(inspect_zip_file(&f, &tight).is_err());

    let _ = fs::remove_dir_all(&dir);
}
