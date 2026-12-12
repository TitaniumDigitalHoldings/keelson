//! Hex and base64 for keys, hashes and signatures: decoding for the metadata
//! the core verifies, and base64 encoding for the version manifests a vehicle
//! signs (DECISIONS D30).

/// Decodes hex in either case. Returns `None` on odd length or a non-hex character.
pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let pairs = text.as_bytes().chunks_exact(2);
    if !pairs.remainder().is_empty() {
        return None;
    }
    pairs
        .map(|pair| match *pair {
            [high, low] => nibble(high)?.checked_mul(16)?.checked_add(nibble(low)?),
            _ => None,
        })
        .collect()
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => c.checked_sub(b'0'),
        b'a'..=b'f' => c.checked_sub(b'a')?.checked_add(10),
        b'A'..=b'F' => c.checked_sub(b'A')?.checked_add(10),
        _ => None,
    }
}

/// Decodes padded standard base64 (RFC 4648 section 4), the form aktualizr
/// writes signatures in. Returns `None` on any malformed input.
pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let groups = text.as_bytes().chunks_exact(4);
    if !groups.remainder().is_empty() {
        return None;
    }
    let count = groups.len();
    let mut out = Vec::with_capacity(count.checked_mul(3)?);
    for (index, group) in groups.enumerate() {
        let &[a, b, c, d] = group else {
            return None;
        };
        let last = index.checked_add(1)? == count;
        if a == b'=' || b == b'=' {
            return None;
        }
        let kept = match (c, d) {
            (b'=', b'=') if last => 1,
            (_, b'=') if last => 2,
            (b'=', _) | (_, b'=') => return None,
            _ => 3,
        };
        let mut word: u32 = 0;
        for symbol in [a, b, c, d] {
            let value = if symbol == b'=' { 0 } else { sextet(symbol)? };
            word = word.checked_mul(64)?.checked_add(u32::from(value))?;
        }
        // Padding must leave the unused low bits zero, so each byte string
        // has exactly one encoding.
        let unused_bits = match kept {
            1 => word & 0xffff,
            2 => word & 0xff,
            _ => 0,
        };
        if unused_bits != 0 {
            return None;
        }
        let [_, first, second, third] = word.to_be_bytes();
        out.extend([first, second, third].into_iter().take(kept));
    }
    Some(out)
}

fn sextet(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => c.checked_sub(b'A'),
        b'a'..=b'z' => c.checked_sub(b'a')?.checked_add(26),
        b'0'..=b'9' => c.checked_sub(b'0')?.checked_add(52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `bytes` as padded standard base64 (RFC 4648 section 4), the form
/// aktualizr signs version manifests in; [`decode_base64`] reverses it.
pub fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let byte = |index: usize| chunk.get(index).copied().unwrap_or(0);
        let word = u32::from_be_bytes([0, byte(0), byte(1), byte(2)]);
        // A chunk of n bytes fills n + 1 symbols; padding fills the rest.
        let symbols = chunk.len().saturating_add(1);
        for (index, shift) in [18_u32, 12, 6, 0].into_iter().enumerate() {
            let symbol = word
                .checked_shr(shift)
                .and_then(|bits| usize::try_from(bits & 63).ok())
                .and_then(|sextet| BASE64_ALPHABET.get(sextet));
            match symbol {
                Some(&symbol) if index < symbols => out.push(char::from(symbol)),
                _ => out.push('='),
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{decode_base64, decode_hex, encode_base64};

    #[test]
    fn base64_encodes_rfc4648_vectors_and_round_trips() {
        // RFC 4648 section 10.
        for (decoded, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode_base64(decoded.as_bytes()), encoded);
        }
        let bytes: Vec<u8> = (0..=255).collect();
        for length in 0..bytes.len() {
            let slice = &bytes[..length];
            assert_eq!(decode_base64(&encode_base64(slice)).as_deref(), Some(slice));
        }
    }

    #[test]
    fn hex_decodes_both_cases() {
        assert_eq!(decode_hex("00ff7Fa0"), Some(vec![0x00, 0xff, 0x7f, 0xa0]));
        assert_eq!(decode_hex(""), Some(vec![]));
    }

    #[test]
    fn hex_rejects_bad_input() {
        assert_eq!(decode_hex("abc"), None);
        assert_eq!(decode_hex("0g"), None);
        assert_eq!(decode_hex("0x00"), None);
        assert_eq!(decode_hex(" 00"), None);
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        // RFC 4648 section 10.
        for (encoded, decoded) in [
            ("", ""),
            ("Zg==", "f"),
            ("Zm8=", "fo"),
            ("Zm9v", "foo"),
            ("Zm9vYg==", "foob"),
            ("Zm9vYmE=", "fooba"),
            ("Zm9vYmFy", "foobar"),
        ] {
            assert_eq!(
                decode_base64(encoded),
                Some(decoded.as_bytes().to_vec()),
                "{encoded}"
            );
        }
        assert_eq!(decode_base64("+/+/"), Some(vec![0xfb, 0xff, 0xbf]));
    }

    #[test]
    fn base64_rejects_bad_input() {
        for bad in [
            "Zg",
            "Zg=",
            "Z===",
            "Zg==Zg==",
            "Zm8=Zm9v",
            "Zm9v YmFy",
            "Zm9-",
            "=Zg=",
            "Z=g=",
            "Zh==",
            "Zm9=",
        ] {
            assert_eq!(decode_base64(bad), None, "{bad}");
        }
    }
}
