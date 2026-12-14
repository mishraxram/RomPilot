use crate::ProbeError;
use std::fmt::Write as _;

const QUIET_ZONE: usize = 4;
const FORMAT_MASK: u16 = 0x5412;
const FORMAT_POLY: u16 = 0x537;

#[derive(Clone, Copy)]
struct VersionSpec {
    version: usize,
    size: usize,
    total_data_codewords: usize,
    blocks: usize,
    data_per_block: usize,
    ec_per_block: usize,
    max_byte_payload: usize,
    remainder_bits: usize,
}

const VERSION_SPECS: [VersionSpec; 6] = [
    VersionSpec {
        version: 1,
        size: 21,
        total_data_codewords: 16,
        blocks: 1,
        data_per_block: 16,
        ec_per_block: 10,
        max_byte_payload: 14,
        remainder_bits: 0,
    },
    VersionSpec {
        version: 2,
        size: 25,
        total_data_codewords: 28,
        blocks: 1,
        data_per_block: 28,
        ec_per_block: 16,
        max_byte_payload: 26,
        remainder_bits: 7,
    },
    VersionSpec {
        version: 3,
        size: 29,
        total_data_codewords: 44,
        blocks: 1,
        data_per_block: 44,
        ec_per_block: 26,
        max_byte_payload: 42,
        remainder_bits: 7,
    },
    VersionSpec {
        version: 4,
        size: 33,
        total_data_codewords: 64,
        blocks: 2,
        data_per_block: 32,
        ec_per_block: 18,
        max_byte_payload: 62,
        remainder_bits: 7,
    },
    VersionSpec {
        version: 5,
        size: 37,
        total_data_codewords: 86,
        blocks: 2,
        data_per_block: 43,
        ec_per_block: 24,
        max_byte_payload: 84,
        remainder_bits: 7,
    },
    VersionSpec {
        version: 6,
        size: 41,
        total_data_codewords: 108,
        blocks: 4,
        data_per_block: 27,
        ec_per_block: 16,
        max_byte_payload: 106,
        remainder_bits: 7,
    },
];

/// Encodes `payload` as an ISO/IEC 18004 QR Code (Byte mode, Level M ECC, Versions 1..=6)
/// and returns a standalone SVG document.
pub fn render_qr_svg(payload: &str) -> Result<String, ProbeError> {
    let matrix = encode_qr_matrix(payload.as_bytes())?;
    Ok(matrix_to_svg(&matrix))
}

fn encode_qr_matrix(bytes: &[u8]) -> Result<Vec<Vec<bool>>, ProbeError> {
    if bytes.is_empty() {
        return Err(ProbeError::UnparsableOutput(
            "QR payload must not be empty".to_string(),
        ));
    }

    let spec = VERSION_SPECS
        .iter()
        .find(|s| bytes.len() <= s.max_byte_payload)
        .copied()
        .ok_or_else(|| {
            ProbeError::UnparsableOutput(format!(
                "QR payload length {} exceeds 106-byte Version 6-M capacity",
                bytes.len()
            ))
        })?;

    let data_codewords = encode_byte_mode_codewords(bytes, spec.total_data_codewords);
    let final_bits = build_interleaved_bitstream(&data_codewords, spec);

    let (base_modules, is_function) = build_function_matrix(spec);
    let placed = place_data_bits(&base_modules, &is_function, &final_bits);

    let mut best_mask = 0u8;
    let mut best_penalty = u32::MAX;
    let mut best_matrix = Vec::new();

    for mask_id in 0..8u8 {
        let mut candidate = apply_mask(&placed, &is_function, mask_id);
        write_format_bits(&mut candidate, mask_id);
        let penalty = compute_penalty(&candidate);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_mask = mask_id;
            best_matrix = candidate;
        }
    }
    let _ = best_mask;

    Ok(best_matrix)
}

fn encode_byte_mode_codewords(bytes: &[u8], total_data_codewords: usize) -> Vec<u8> {
    let mut bits = Vec::with_capacity(total_data_codewords * 8);
    // Byte mode indicator: 0100
    push_bits(&mut bits, 0b0100, 4);
    // 8-bit character count indicator for Versions 1..=9
    push_bits(&mut bits, bytes.len() as u16, 8);
    for &b in bytes {
        push_bits(&mut bits, u16::from(b), 8);
    }

    let capacity_bits = total_data_codewords * 8;
    let terminator_len = 4.min(capacity_bits.saturating_sub(bits.len()));
    bits.resize(bits.len() + terminator_len, false);
    let pad_to_byte = (8 - (bits.len() % 8)) % 8;
    bits.resize(bits.len() + pad_to_byte, false);

    let mut codewords = Vec::with_capacity(total_data_codewords);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        codewords.push(byte);
    }

    let pad_bytes = [0xECu8, 0x11u8];
    let mut pad_idx = 0usize;
    while codewords.len() < total_data_codewords {
        codewords.push(pad_bytes[pad_idx % 2]);
        pad_idx += 1;
    }

    codewords
}

fn push_bits(out: &mut Vec<bool>, value: u16, width: usize) {
    for shift in (0..width).rev() {
        out.push(((value >> shift) & 1) != 0);
    }
}

fn build_gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut val = 1u16;
    for (i, slot) in exp.iter_mut().enumerate().take(255) {
        *slot = val as u8;
        log[val as usize] = i as u8;
        val <<= 1;
        if val & 0x100 != 0 {
            val ^= 0x11d;
        }
    }
    for i in 255..512 {
        exp[i] = exp[i - 255];
    }
    (exp, log)
}

fn gf_mul(a: u8, b: u8, exp: &[u8; 512], log: &[u8; 256]) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        exp[usize::from(log[usize::from(a)]) + usize::from(log[usize::from(b)])]
    }
}

fn rs_generator_poly(ec_len: usize, exp: &[u8; 512], log: &[u8; 256]) -> Vec<u8> {
    let mut poly = vec![1u8];
    for i in 0..ec_len {
        let mut next = vec![0u8; poly.len() + 1];
        for (j, &coef) in poly.iter().enumerate() {
            next[j] ^= coef;
            next[j + 1] ^= gf_mul(coef, exp[i], exp, log);
        }
        poly = next;
    }
    poly
}

fn rs_compute_ec(data: &[u8], ec_len: usize, exp: &[u8; 512], log: &[u8; 256]) -> Vec<u8> {
    let gen = rs_generator_poly(ec_len, exp, log);
    let mut work = Vec::with_capacity(data.len() + ec_len);
    work.extend_from_slice(data);
    work.resize(data.len() + ec_len, 0);

    for i in 0..data.len() {
        let factor = work[i];
        if factor != 0 {
            for (j, &g) in gen.iter().enumerate() {
                work[i + j] ^= gf_mul(g, factor, exp, log);
            }
        }
    }

    work[data.len()..].to_vec()
}

fn build_interleaved_bitstream(data_codewords: &[u8], spec: VersionSpec) -> Vec<bool> {
    let (exp, log) = build_gf_tables();
    let mut data_blocks = Vec::with_capacity(spec.blocks);
    let mut ec_blocks = Vec::with_capacity(spec.blocks);

    for block_idx in 0..spec.blocks {
        let start = block_idx * spec.data_per_block;
        let end = start + spec.data_per_block;
        let block = &data_codewords[start..end];
        let ec = rs_compute_ec(block, spec.ec_per_block, &exp, &log);
        data_blocks.push(block.to_vec());
        ec_blocks.push(ec);
    }

    let mut interleaved =
        Vec::with_capacity(spec.total_data_codewords + spec.blocks * spec.ec_per_block);
    for i in 0..spec.data_per_block {
        for block in &data_blocks {
            interleaved.push(block[i]);
        }
    }
    for i in 0..spec.ec_per_block {
        for ec in &ec_blocks {
            interleaved.push(ec[i]);
        }
    }

    let mut bits = Vec::with_capacity(interleaved.len() * 8 + spec.remainder_bits);
    for byte in interleaved {
        push_bits(&mut bits, u16::from(byte), 8);
    }
    bits.resize(bits.len() + spec.remainder_bits, false);
    bits
}

fn build_function_matrix(spec: VersionSpec) -> (Vec<Vec<bool>>, Vec<Vec<bool>>) {
    let size = spec.size;
    let mut modules = vec![vec![false; size]; size];
    let mut is_function = vec![vec![false; size]; size];

    place_finder(&mut modules, &mut is_function, 0, 0);
    place_finder(&mut modules, &mut is_function, 0, size - 7);
    place_finder(&mut modules, &mut is_function, size - 7, 0);

    if spec.version >= 2 {
        place_alignment(&mut modules, &mut is_function, size - 7, size - 7);
    }

    for i in 8..(size - 8) {
        let dark = i % 2 == 0;
        modules[6][i] = dark;
        is_function[6][i] = true;
        modules[i][6] = dark;
        is_function[i][6] = true;
    }

    // Dark module required at (4 * version + 9, 8)
    let dark_row = 4 * spec.version + 9;
    modules[dark_row][8] = true;
    is_function[dark_row][8] = true;

    // Reserve format information coordinates so data placement skips them.
    for i in 0..=8 {
        if i != 6 {
            is_function[8][i] = true;
            is_function[i][8] = true;
        }
    }
    for cell in &mut is_function[8][(size - 8)..size] {
        *cell = true;
    }
    for row in &mut is_function[(size - 7)..size] {
        row[8] = true;
    }

    (modules, is_function)
}

fn place_finder(modules: &mut [Vec<bool>], is_function: &mut [Vec<bool>], top: usize, left: usize) {
    let size = modules.len();
    for dr in -1isize..=7 {
        for dc in -1isize..=7 {
            let r = top as isize + dr;
            let c = left as isize + dc;
            if r < 0 || c < 0 || r >= size as isize || c >= size as isize {
                continue;
            }
            let rr = r as usize;
            let cc = c as usize;
            let in_outer_ring = (dr == 0 || dr == 6) && (0..=6).contains(&dc)
                || (dc == 0 || dc == 6) && (0..=6).contains(&dr);
            let in_center = (2..=4).contains(&dr) && (2..=4).contains(&dc);
            modules[rr][cc] = in_outer_ring || in_center;
            is_function[rr][cc] = true;
        }
    }
}

fn place_alignment(
    modules: &mut [Vec<bool>],
    is_function: &mut [Vec<bool>],
    center_r: usize,
    center_c: usize,
) {
    for dr in -2isize..=2 {
        for dc in -2isize..=2 {
            let rr = (center_r as isize + dr) as usize;
            let cc = (center_c as isize + dc) as usize;
            let dist = dr.abs().max(dc.abs());
            modules[rr][cc] = dist == 2 || dist == 0;
            is_function[rr][cc] = true;
        }
    }
}

fn place_data_bits(base: &[Vec<bool>], is_function: &[Vec<bool>], bits: &[bool]) -> Vec<Vec<bool>> {
    let size = base.len();
    let mut modules = base.to_vec();
    let mut bit_idx = 0usize;
    let mut upward = true;
    let mut right_col = (size - 1) as isize;

    while right_col > 0 {
        if right_col == 6 {
            right_col -= 1;
        }
        for step in 0..size {
            let row = if upward { size - 1 - step } else { step };
            for offset in 0..=1isize {
                let col = (right_col - offset) as usize;
                if !is_function[row][col] {
                    if let Some(&bit) = bits.get(bit_idx) {
                        modules[row][col] = bit;
                    }
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        right_col -= 2;
    }

    modules
}

fn mask_condition(mask_id: u8, r: usize, c: usize) -> bool {
    match mask_id {
        0 => (r + c).is_multiple_of(2),
        1 => r.is_multiple_of(2),
        2 => c.is_multiple_of(3),
        3 => (r + c).is_multiple_of(3),
        4 => (r / 2 + c / 3).is_multiple_of(2),
        5 => (r * c) % 2 + (r * c) % 3 == 0,
        6 => ((r * c) % 2 + (r * c) % 3).is_multiple_of(2),
        7 => ((r + c) % 2 + (r * c) % 3).is_multiple_of(2),
        _ => false,
    }
}

fn apply_mask(placed: &[Vec<bool>], is_function: &[Vec<bool>], mask_id: u8) -> Vec<Vec<bool>> {
    let size = placed.len();
    let mut out = placed.to_vec();
    for r in 0..size {
        for c in 0..size {
            if !is_function[r][c] && mask_condition(mask_id, r, c) {
                out[r][c] = !out[r][c];
            }
        }
    }
    out
}

fn format_info_bits(mask_id: u8) -> u16 {
    // Error correction level M has 2-bit indicator 0b00.
    let data = u16::from(mask_id & 0b111);
    let mut rem = data << 10;
    for shift in (10..=14).rev() {
        if (rem >> shift) & 1 != 0 {
            rem ^= FORMAT_POLY << (shift - 10);
        }
    }
    ((data << 10) | rem) ^ FORMAT_MASK
}

fn write_format_bits(modules: &mut [Vec<bool>], mask_id: u8) {
    let size = modules.len();
    let bits = format_info_bits(mask_id);

    let bit = |idx: usize| -> bool { ((bits >> idx) & 1) != 0 };

    // Copy 1: around top-left finder
    for (i, slot) in modules[8].iter_mut().enumerate().take(6) {
        *slot = bit(14 - i);
    }
    modules[8][7] = bit(8);
    modules[8][8] = bit(7);
    modules[7][8] = bit(6);
    for i in 0..6 {
        modules[5 - i][8] = bit(5 - i);
    }

    // Copy 2: bottom-left vertical & top-right horizontal
    for i in 0..7 {
        modules[size - 1 - i][8] = bit(14 - i);
    }
    for i in 0..8 {
        modules[8][size - 8 + i] = bit(7 - i);
    }
}

fn compute_penalty(modules: &[Vec<bool>]) -> u32 {
    let size = modules.len();
    let mut penalty = 0u32;

    // Rule 1: adjacent modules in row/column in same color (5 -> +3, each extra -> +1)
    for row in modules.iter().take(size) {
        penalty += line_run_penalty(row.iter().copied());
    }
    for c in 0..size {
        penalty += line_run_penalty(modules.iter().map(|row| row[c]));
    }

    // Rule 2: 2x2 blocks of same color (+3 each)
    for r in 0..(size - 1) {
        for c in 0..(size - 1) {
            let color = modules[r][c];
            if modules[r][c + 1] == color
                && modules[r + 1][c] == color
                && modules[r + 1][c + 1] == color
            {
                penalty += 3;
            }
        }
    }

    // Rule 3: 1:1:3:1:1 finder-like pattern with 4 light modules on either side (+40 each)
    for row in modules.iter().take(size) {
        penalty += finder_like_penalty(row.iter().copied());
    }
    for c in 0..size {
        penalty += finder_like_penalty(modules.iter().map(|row| row[c]));
    }

    // Rule 4: balance of dark modules
    let total = (size * size) as u32;
    let dark = modules
        .iter()
        .flat_map(|row| row.iter())
        .filter(|&&m| m)
        .count() as u32;
    let pct = (dark * 100) / total;
    let prev5 = (pct / 5) * 5;
    let next5 = prev5 + 5;
    let diff = prev5.abs_diff(50).min(next5.abs_diff(50));
    penalty += (diff / 5) * 10;

    penalty
}

fn line_run_penalty<I: Iterator<Item = bool>>(iter: I) -> u32 {
    let mut penalty = 0u32;
    let mut prev: Option<bool> = None;
    let mut run = 0u32;

    for cell in iter {
        if prev == Some(cell) {
            run += 1;
        } else {
            if run >= 5 {
                penalty += 3 + (run - 5);
            }
            prev = Some(cell);
            run = 1;
        }
    }
    if run >= 5 {
        penalty += 3 + (run - 5);
    }
    penalty
}

fn finder_like_penalty<I: Iterator<Item = bool>>(iter: I) -> u32 {
    const PAT_A: [bool; 11] = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    const PAT_B: [bool; 11] = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];

    let line: Vec<bool> = iter.collect();
    if line.len() < 11 {
        return 0;
    }
    let mut penalty = 0u32;
    for win in line.windows(11) {
        if win == PAT_A || win == PAT_B {
            penalty += 40;
        }
    }
    penalty
}

fn matrix_to_svg(modules: &[Vec<bool>]) -> String {
    let size = modules.len();
    let total = size + QUIET_ZONE * 2;
    let mut path_data = String::new();

    for (r, row) in modules.iter().enumerate() {
        let mut c = 0usize;
        while c < size {
            if row[c] {
                let start = c;
                while c < size && row[c] {
                    c += 1;
                }
                let run = c - start;
                let _ = write!(
                    path_data,
                    "M{} {}h{}v1h-{}z",
                    start + QUIET_ZONE,
                    r + QUIET_ZONE,
                    run,
                    run
                );
            } else {
                c += 1;
            }
        }
    }

    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {total} {total}\" \
         width=\"256\" height=\"256\" shape-rendering=\"crispEdges\">\
         <rect width=\"{total}\" height=\"{total}\" fill=\"#ffffff\"/>\
         <path d=\"{path_data}\" fill=\"#000000\"/></svg>"
    )
}

#[cfg(test)]
mod tests {
    use super::{
        build_function_matrix, build_gf_tables, encode_qr_matrix, format_info_bits, gf_mul,
        mask_condition, render_qr_svg, FORMAT_MASK, FORMAT_POLY, VERSION_SPECS,
    };
    use crate::ProbeError;

    fn read_format_copies(matrix: &[Vec<bool>]) -> (u16, u16) {
        let size = matrix.len();
        let mut copy1 = 0u16;
        for &cell in matrix[8].iter().take(6) {
            copy1 = (copy1 << 1) | u16::from(cell);
        }
        copy1 = (copy1 << 1) | u16::from(matrix[8][7]);
        copy1 = (copy1 << 1) | u16::from(matrix[8][8]);
        copy1 = (copy1 << 1) | u16::from(matrix[7][8]);
        for i in (0..6).rev() {
            copy1 = (copy1 << 1) | u16::from(matrix[i][8]);
        }

        let mut copy2 = 0u16;
        for i in 0..7 {
            copy2 = (copy2 << 1) | u16::from(matrix[size - 1 - i][8]);
        }
        for i in 0..8 {
            copy2 = (copy2 << 1) | u16::from(matrix[8][size - 8 + i]);
        }
        (copy1, copy2)
    }

    fn bch_syndrome(formatted: u16) -> u16 {
        let mut rem = formatted ^ FORMAT_MASK;
        for shift in (10..=14).rev() {
            if (rem >> shift) & 1 != 0 {
                rem ^= FORMAT_POLY << (shift - 10);
            }
        }
        rem
    }

    fn extract_unmasked_bits(matrix: &[Vec<bool>], version_idx: usize) -> Vec<bool> {
        let spec = VERSION_SPECS[version_idx];
        let (_, is_function) = build_function_matrix(spec);
        let (copy1, _) = read_format_copies(matrix);
        let unmasked_fmt = copy1 ^ FORMAT_MASK;
        let mask_id = ((unmasked_fmt >> 10) & 0b111) as u8;

        let size = spec.size;
        let mut bits = Vec::new();
        let mut upward = true;
        let mut right_col = (size - 1) as isize;
        while right_col > 0 {
            if right_col == 6 {
                right_col -= 1;
            }
            for step in 0..size {
                let row = if upward { size - 1 - step } else { step };
                for offset in 0..=1isize {
                    let col = (right_col - offset) as usize;
                    if !is_function[row][col] {
                        let mut bit = matrix[row][col];
                        if mask_condition(mask_id, row, col) {
                            bit = !bit;
                        }
                        bits.push(bit);
                    }
                }
            }
            upward = !upward;
            right_col -= 2;
        }
        bits
    }

    #[test]
    fn renders_valid_svg_and_rejects_empty_or_oversized_payloads() {
        assert!(matches!(
            render_qr_svg(""),
            Err(ProbeError::UnparsableOutput(_))
        ));
        let oversized = "x".repeat(107);
        assert!(matches!(
            render_qr_svg(&oversized),
            Err(ProbeError::UnparsableOutput(_))
        ));

        let max_payload = "a".repeat(106);
        let max_svg = render_qr_svg(&max_payload).expect("106-byte v6-M payload should encode");
        assert!(max_svg.contains("viewBox=\"0 0 49 49\""));

        let svg = render_qr_svg("WIFI:T:ADB;S:rompilot-123456;P:654321;;")
            .expect("ADB QR payload should encode");
        assert!(svg.starts_with("<svg "));
        assert!(svg.contains("viewBox=\"0 0 37 37\""));
        assert!(svg.contains("<rect "));
        assert!(svg.contains("<path d=\""));
        assert!(svg.ends_with("</svg>"));
    }

    #[test]
    fn encodes_adb_qr_vector_with_valid_patterns_format_bch_and_rs_syndromes() {
        let payload = "WIFI:T:ADB;S:rompilot-123456;P:654321;;";
        let matrix = encode_qr_matrix(payload.as_bytes()).expect("payload encodes in v3-M");
        assert_eq!(matrix.len(), 29);

        // Verify 7x7 finder corners and dark module at (4*3+9, 8) = (21, 8)
        for &(top, left) in &[(0usize, 0usize), (0, 22), (22, 0)] {
            assert!(matrix[top][left]);
            assert!(matrix[top + 3][left + 3]);
            assert!(!matrix[top + 1][left + 1]);
        }
        assert!(matrix[21][8]);

        // Verify timing patterns on row 6 and col 6
        for i in 8..21 {
            assert_eq!(matrix[6][i], i % 2 == 0);
            assert_eq!(matrix[i][6], i % 2 == 0);
        }

        // Verify format info copies match and pass BCH syndrome check
        let (copy1, copy2) = read_format_copies(&matrix);
        assert_eq!(copy1, copy2);
        assert_eq!(bch_syndrome(copy1), 0);
        let mask_id = (((copy1 ^ FORMAT_MASK) >> 10) & 0b111) as u8;
        assert_eq!(copy1, format_info_bits(mask_id));

        // Extract bitstream, verify RS syndrome == 0, and round-trip decode payload
        let bits = extract_unmasked_bits(&matrix, 2);
        let mut codewords = Vec::new();
        for chunk in bits.as_chunks::<8>().0 {
            let mut b = 0u8;
            for &bit in chunk {
                b = (b << 1) | u8::from(bit);
            }
            codewords.push(b);
        }
        assert_eq!(codewords.len(), 70);

        let (exp, log) = build_gf_tables();
        for root_idx in 0..26usize {
            let root = exp[root_idx];
            let mut acc = 0u8;
            for &coef in &codewords {
                acc = gf_mul(acc, root, &exp, &log) ^ coef;
            }
            assert_eq!(acc, 0, "Reed-Solomon syndrome non-zero at alpha^{root_idx}");
        }

        // Byte mode header (4 bits 0100) + 8-bit length (40)
        let mode = (codewords[0] >> 4) & 0x0f;
        let count = ((codewords[0] & 0x0f) << 4) | ((codewords[1] >> 4) & 0x0f);
        assert_eq!(mode, 0b0100);
        assert_eq!(usize::from(count), payload.len());

        let mut decoded = Vec::with_capacity(usize::from(count));
        for idx in 0..usize::from(count) {
            let byte = ((codewords[1 + idx] & 0x0f) << 4) | ((codewords[2 + idx] >> 4) & 0x0f);
            decoded.push(byte);
        }
        assert_eq!(decoded, payload.as_bytes());
    }
}
