//! Read-only header inspection for bare `.img` files (Android boot, AVB0, sparse).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BareImageHeaderInfo {
    pub detected_format: String,
    pub has_avb_footer: bool,
}

const ANDROID_BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
const AVB_MAGIC: &[u8; 4] = b"AVB0";
const SPARSE_MAGIC_LE: [u8; 4] = [0x3a, 0xff, 0x26, 0xed]; // 0xed26ff3a LE

/// Reads only the leading header and optional AVB footer of a bare `.img` file.
pub fn inspect_bare_image_header(file: &mut File, total_bytes: u64) -> BareImageHeaderInfo {
    let mut header = [0u8; 4096];
    let _ = file.seek(SeekFrom::Start(0));
    let n = file.read(&mut header).unwrap_or(0);
    let head = &header[..n];

    let detected_format = if head.len() >= 8 && &head[..8] == ANDROID_BOOT_MAGIC {
        let header_version = if head.len() >= 44 {
            u32::from_le_bytes([head[40], head[41], head[42], head[43]])
        } else {
            0
        };
        format!("Android boot/vendor_boot image (ANDROID! header v{header_version})")
    } else if head.len() >= 4 && &head[..4] == AVB_MAGIC {
        "AVB vbmeta image (AVB0 magic)".to_string()
    } else if head.len() >= 4 && head[..4] == SPARSE_MAGIC_LE {
        "Android sparse image (0xED26FF3A)".to_string()
    } else {
        "Unrecognized raw binary image (no ANDROID!/AVB0/sparse magic)".to_string()
    };

    let mut has_avb_footer = head.len() >= 4 && &head[..4] == AVB_MAGIC;
    if !has_avb_footer && total_bytes >= 64 {
        let mut footer = [0u8; 64];
        if file.seek(SeekFrom::Start(total_bytes - 64)).is_ok()
            && file.read_exact(&mut footer).is_ok()
            && &footer[..4] == AVB_MAGIC
        {
            has_avb_footer = true;
        }
    }

    BareImageHeaderInfo {
        detected_format,
        has_avb_footer,
    }
}
