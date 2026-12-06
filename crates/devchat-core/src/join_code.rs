use rand::RngCore;

/// 32-character unambiguous alphabet matching frontend `JOIN_CODE_ALPHABET`
/// (5 bits per char => 12 chars = 60 bits). Excludes 0, 1, I, O.
pub const JOIN_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

pub fn generate_join_code() -> String {
    let mut rng = rand::rngs::OsRng;
    let mut raw = [0u8; 12];
    rng.fill_bytes(&mut raw);

    let mut out = String::with_capacity(14);
    for (idx, byte) in raw.iter().enumerate() {
        if idx > 0 && idx % 4 == 0 {
            out.push('-');
        }
        // Mask with 0x1f (0..31) over 32-char alphabet for zero modulo bias.
        let ch = JOIN_ALPHABET[(*byte & 0x1f) as usize] as char;
        out.push(ch);
    }
    out
}

pub fn normalize_join_code(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn format_join_code(canonical: &str) -> String {
    let norm = normalize_join_code(canonical);
    let mut formatted = String::with_capacity(14);
    for (i, ch) in norm.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            formatted.push('-');
        }
        formatted.push(ch);
    }
    formatted
}

pub fn is_valid_join_code(input: &str) -> bool {
    let norm = normalize_join_code(input);
    norm.len() == 12 && norm.bytes().all(|b| JOIN_ALPHABET.contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_12_char_grouped_codes() {
        assert_eq!(JOIN_ALPHABET.len(), 32);
        for _ in 0..32 {
            let code = generate_join_code();
            assert_eq!(code.len(), 14);
            assert!(is_valid_join_code(&code));
            assert_eq!(format_join_code(&normalize_join_code(&code)), code);
        }
    }

    #[test]
    fn validates_and_normalizes_cross_language_test_vectors() {
        // Valid vectors shared verbatim with TypeScript (including 'L' and legacy subset)
        let valid_vectors = [
            ("7K2P-9QXM-4TDA", "7K2P9QXM4TDA", "7K2P-9QXM-4TDA"),
            ("abcd-efgh-jklm", "ABCDEFGHJKLM", "ABCD-EFGH-JKLM"),
            (" 2345 6789 lmnP ", "23456789LMNP", "2345-6789-LMNP"),
            ("qrSt-uVwX-yZ23", "QRSTUVWXYZ23", "QRST-UVWX-YZ23"),
        ];
        for (input, expected_canonical, expected_grouped) in valid_vectors {
            assert!(is_valid_join_code(input), "expected valid: {input}");
            let norm = normalize_join_code(input);
            assert_eq!(norm, expected_canonical);
            assert_eq!(format_join_code(&norm), expected_grouped);
        }

        // Invalid vectors shared verbatim with TypeScript
        let invalid_vectors = [
            "",
            "7K2P-9QXM-4TD",       // too short (11)
            "7K2P-9QXM-4TDAA",     // too long (13)
            "0BCD-EFGH-JKLM",      // '0' excluded
            "1BCD-EFGH-JKLM",      // '1' excluded
            "IBCD-EFGH-JKLM",      // 'I' excluded
            "OBCD-EFGH-JKLM",      // 'O' excluded
            "7K2P-9QXM-4TD!",      // symbol
        ];
        for input in invalid_vectors {
            assert!(!is_valid_join_code(input), "expected invalid: {input}");
        }
    }
}
