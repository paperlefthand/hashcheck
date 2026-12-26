//! Parsing of expected hash values given on the command line.
//!
//! Three forms are accepted, tried in this order after trimming surrounding
//! whitespace and invisible characters (BOM, zero-width spaces and joiners,
//! word joiner) that often come along when copying from a web page:
//!
//! 1. Prefixed hex, `<algo>:<hex>` (for example `sha256:ba78…` or
//!    `SHA-256: ba78…`). The algorithm name is anything
//!    [`Algorithm::from_name`] accepts, and whitespace around the colon is
//!    ignored.
//! 2. Subresource Integrity, `sha256-<base64>`, `sha384-<base64>` or
//!    `sha512-<base64>`. The base64 must be either correctly padded or not
//!    padded at all. The algorithm name is case-insensitive.
//! 3. Bare hex. The algorithm is inferred from the number of digits unless
//!    one is forced.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

use crate::algo::{Algorithm, UnknownAlgorithm};
use crate::digest::to_hex;

/// Algorithms allowed in the SRI form (the set defined by W3C SRI).
const SRI_ALGORITHMS: [Algorithm; 3] = [Algorithm::Sha256, Algorithm::Sha384, Algorithm::Sha512];

/// Invisible characters trimmed from both ends, in addition to whitespace:
/// BOM, zero width space / non-joiner / joiner, and word joiner.
const INVISIBLE: [char; 5] = ['\u{FEFF}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}'];

/// An expected digest: the algorithm and the raw digest bytes.
///
/// The length of `bytes` always equals `algo.digest_len()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedDigest {
    algo: Algorithm,
    bytes: Vec<u8>,
}

impl ExpectedDigest {
    /// Parses an expected hash.
    ///
    /// `forced` is the algorithm given with `--algo`, if any. For bare hex it
    /// selects the algorithm (the length must match); for the prefixed and
    /// SRI forms it must agree with the algorithm named in the hash.
    pub fn parse(input: &str, forced: Option<Algorithm>) -> Result<Self, ParseError> {
        let s = input.trim_matches(|c: char| c.is_whitespace() || INVISIBLE.contains(&c));
        if s.is_empty() {
            return Err(ParseError::Empty);
        }

        let (algo, bytes) = if let Some((name, hex)) = s.split_once(':') {
            let (name, hex) = (name.trim_end(), hex.trim_start());
            // An empty or hex-only "name" is not an algorithm prefix but
            // something like a colon-separated fingerprint (`ba:78:16:…`).
            if is_hex(name) {
                return Err(ParseError::NotAHash);
            }
            let algo: Algorithm = name.parse()?;
            check_conflict(forced, algo)?;
            (algo, decode_hex_for(algo, hex)?)
        } else if let Some((algo, b64)) = split_sri(s) {
            check_conflict(forced, algo)?;
            (algo, decode_sri(algo, b64)?)
        } else {
            if !is_hex(s) {
                return Err(ParseError::NotAHash);
            }
            let algo = match forced {
                Some(algo) => algo,
                None => Algorithm::from_hex_len(s.len())
                    .ok_or(ParseError::UnsupportedHexLength { len: s.len() })?,
            };
            (algo, decode_hex_for(algo, s)?)
        };

        debug_assert_eq!(bytes.len(), algo.digest_len());
        Ok(ExpectedDigest { algo, bytes })
    }

    /// The algorithm of this digest.
    pub fn algo(&self) -> Algorithm {
        self.algo
    }

    /// The raw digest bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The digest as lowercase hex.
    pub fn to_hex(&self) -> String {
        to_hex(&self.bytes)
    }

    /// Whether `actual` equals this digest.
    pub fn matches(&self, actual: &[u8]) -> bool {
        self.bytes == actual
    }
}

/// Error returned when an expected hash cannot be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// The hash is empty or only whitespace.
    #[error("hash is empty")]
    Empty,

    /// The string is not hex, `<algo>:<hex>`, or SRI.
    #[error(
        "not a valid hash (expected hex digits, `<algo>:<hex>`, or `sha256-`/`sha384-`/`sha512-<base64>`)"
    )]
    NotAHash,

    /// The algorithm name in `<algo>:<hex>` is not supported.
    #[error(transparent)]
    UnknownAlgorithm(#[from] UnknownAlgorithm),

    /// A hex digest contains a character that is not a hex digit.
    #[error("invalid hex digit {found:?} in {algo} hash")]
    InvalidHexDigit { algo: Algorithm, found: char },

    /// A hex digest has the wrong number of digits for its algorithm.
    #[error("{algo} hash must have {expected} hex digits, got {actual}")]
    HexLengthMismatch {
        algo: Algorithm,
        expected: usize,
        actual: usize,
    },

    /// A bare hex digest has a length that matches no algorithm.
    #[error(
        "unsupported hash length: {len} hex digits (supported: {})",
        supported_hex_lengths()
    )]
    UnsupportedHexLength { len: usize },

    /// The base64 part of an SRI hash is invalid.
    #[error("invalid base64 in {algo} SRI hash")]
    InvalidBase64 { algo: Algorithm },

    /// The base64 part of an SRI hash decodes to the wrong number of bytes.
    #[error("{algo} SRI hash must decode to {expected} bytes, got {actual}")]
    SriLengthMismatch {
        algo: Algorithm,
        expected: usize,
        actual: usize,
    },

    /// `--algo` disagrees with the algorithm named in the hash.
    #[error("algorithm {forced} was requested, but the hash is {found}")]
    AlgorithmConflict { forced: Algorithm, found: Algorithm },
}

fn supported_hex_lengths() -> String {
    let lengths: Vec<_> = Algorithm::AUTO_DETECTED
        .iter()
        .map(|algo| format!("{} ({algo})", algo.hex_len()))
        .collect();
    lengths.join(", ")
}

fn check_conflict(forced: Option<Algorithm>, found: Algorithm) -> Result<(), ParseError> {
    match forced {
        Some(forced) if forced != found => Err(ParseError::AlgorithmConflict { forced, found }),
        _ => Ok(()),
    }
}

/// Splits `sha256-<b64>` (case-insensitive algorithm) into its parts.
fn split_sri(s: &str) -> Option<(Algorithm, &str)> {
    let (name, b64) = s.split_once('-')?;
    SRI_ALGORITHMS
        .into_iter()
        .find(|algo| algo.name().eq_ignore_ascii_case(name))
        .map(|algo| (algo, b64))
}

fn decode_sri(algo: Algorithm, b64: &str) -> Result<Vec<u8>, ParseError> {
    // Padding is optional, but if present it must be exactly right.
    let engine = if b64.ends_with('=') {
        &STANDARD
    } else {
        &STANDARD_NO_PAD
    };
    let bytes = engine
        .decode(b64)
        .map_err(|_| ParseError::InvalidBase64 { algo })?;
    if bytes.len() != algo.digest_len() {
        return Err(ParseError::SriLengthMismatch {
            algo,
            expected: algo.digest_len(),
            actual: bytes.len(),
        });
    }
    Ok(bytes)
}

fn is_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Decodes `hex` as a digest of `algo`, checking digits and length.
fn decode_hex_for(algo: Algorithm, hex: &str) -> Result<Vec<u8>, ParseError> {
    if let Some(found) = hex.chars().find(|c| !c.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHexDigit { algo, found });
    }
    if hex.len() != algo.hex_len() {
        return Err(ParseError::HexLengthMismatch {
            algo,
            expected: algo.hex_len(),
            actual: hex.len(),
        });
    }
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    Ok(pairs
        .iter()
        .map(|&[hi, lo]| (hex_value(hi) << 4) | hex_value(lo))
        .collect())
}

/// Value of an ASCII hex digit. The caller has already validated `b`.
fn hex_value(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => unreachable!("validated hex digit"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Algorithm::*;

    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const ABC_SHA512: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
    const ABC_SRI_SHA256: &str = "sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";
    const ABC_SRI_SHA512: &str = "sha512-3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==";

    fn parse(s: &str) -> Result<ExpectedDigest, ParseError> {
        ExpectedDigest::parse(s, None)
    }

    fn parse_ok(s: &str, forced: Option<Algorithm>) -> (Algorithm, String) {
        let d = ExpectedDigest::parse(s, forced).unwrap_or_else(|e| panic!("{s:?}: {e}"));
        (d.algo(), d.to_hex())
    }

    // --- bare hex ---

    #[test]
    fn bare_hex_detects_algorithm_by_length() {
        let cases = [
            (Md5, "900150983cd24fb0d6963f7d28e17f72"),
            (Sha1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                Sha224,
                "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
            ),
            (Sha256, ABC_SHA256),
            (
                Sha384,
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            ),
            (Sha512, ABC_SHA512),
        ];
        for (algo, hex) in cases {
            assert_eq!(parse_ok(hex, None), (algo, hex.to_owned()));
        }
    }

    #[test]
    fn bare_hex_is_case_insensitive_and_normalized_to_lowercase() {
        let upper = ABC_SHA256.to_ascii_uppercase();
        assert_eq!(parse_ok(&upper, None), (Sha256, ABC_SHA256.to_owned()));
        let d = parse(&upper).unwrap();
        assert_eq!(d.bytes()[..4], [0xba, 0x78, 0x16, 0xbf]);
    }

    #[test]
    fn surrounding_whitespace_is_trimmed() {
        for s in [
            format!("  {ABC_SHA256}  "),
            format!("\t{ABC_SHA256}\n"),
            format!(" sha256:{ABC_SHA256}\r\n"),
            format!("\n{ABC_SRI_SHA256} "),
        ] {
            assert_eq!(parse_ok(&s, None).0, Sha256, "{s:?}");
        }
    }

    #[test]
    fn surrounding_invisible_characters_are_trimmed() {
        for c in INVISIBLE {
            for s in [
                format!("{c}{ABC_SHA256}"),
                format!("{ABC_SHA256}{c}"),
                format!(" {c}\t{ABC_SHA256}\n{c} "),
                format!("{c}{ABC_SRI_SHA256}{c}"),
            ] {
                assert_eq!(parse_ok(&s, None), (Sha256, ABC_SHA256.to_owned()), "{s:?}");
            }
        }
    }

    #[test]
    fn invisible_characters_inside_are_rejected() {
        let s = format!("{}\u{200B}{}", &ABC_SHA256[..32], &ABC_SHA256[32..]);
        assert_eq!(parse(&s).unwrap_err(), ParseError::NotAHash);
        let s = format!("sha256:\u{200B}{ABC_SHA256}");
        assert_eq!(
            parse(&s).unwrap_err(),
            ParseError::InvalidHexDigit {
                algo: Sha256,
                found: '\u{200B}'
            }
        );
        assert_eq!(parse("\u{FEFF}\u{200B}").unwrap_err(), ParseError::Empty);
    }

    #[test]
    fn bare_hex_never_infers_sha512_truncated() {
        assert_eq!(parse_ok(&"a".repeat(56), None).0, Sha224);
        assert_eq!(parse_ok(&"a".repeat(64), None).0, Sha256);
    }

    #[test]
    fn bare_hex_with_unsupported_length_lists_supported_lengths() {
        let err = parse(&"a".repeat(63)).unwrap_err();
        assert_eq!(err, ParseError::UnsupportedHexLength { len: 63 });
        assert_eq!(
            err.to_string(),
            "unsupported hash length: 63 hex digits (supported: 32 (md5), 40 (sha1), 56 (sha224), 64 (sha256), 96 (sha384), 128 (sha512))"
        );
        assert_eq!(
            parse("abc").unwrap_err(),
            ParseError::UnsupportedHexLength { len: 3 }
        );
    }

    #[test]
    fn non_hex_strings_are_rejected() {
        for s in ["file.txt", "0x1234", "ghij", "ba78 16bf", "-", "abc.iso"] {
            assert_eq!(parse(s).unwrap_err(), ParseError::NotAHash, "{s:?}");
        }
    }

    #[test]
    fn empty_input_is_rejected() {
        assert_eq!(parse("").unwrap_err(), ParseError::Empty);
        assert_eq!(parse(" \t\n").unwrap_err(), ParseError::Empty);
    }

    // --- prefixed ---

    #[test]
    fn prefixed_hex() {
        assert_eq!(
            parse_ok(&format!("sha256:{ABC_SHA256}"), None),
            (Sha256, ABC_SHA256.to_owned())
        );
        assert_eq!(
            parse_ok("md5:900150983CD24FB0D6963F7D28E17F72", None),
            (Md5, "900150983cd24fb0d6963f7d28e17f72".to_owned())
        );
    }

    #[test]
    fn prefix_name_ignores_case_and_hyphen() {
        for prefix in ["sha256", "SHA256", "Sha256", "SHA-256", "sha-256"] {
            assert_eq!(parse_ok(&format!("{prefix}:{ABC_SHA256}"), None).0, Sha256);
        }
    }

    #[test]
    fn prefix_selects_sha512_truncated() {
        let h256 = "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23";
        let h224 = "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa";
        for prefix in ["sha512-256", "SHA512-256", "sha512/256", "SHA-512/256"] {
            assert_eq!(
                parse_ok(&format!("{prefix}:{h256}"), None),
                (Sha512_256, h256.to_owned())
            );
        }
        for prefix in ["sha512-224", "sha512/224"] {
            assert_eq!(
                parse_ok(&format!("{prefix}:{h224}"), None),
                (Sha512_224, h224.to_owned())
            );
        }
    }

    #[test]
    fn prefixed_hex_length_must_match_algorithm() {
        assert_eq!(
            parse(&format!("sha512:{ABC_SHA256}")).unwrap_err(),
            ParseError::HexLengthMismatch {
                algo: Sha512,
                expected: 128,
                actual: 64
            }
        );
        assert_eq!(
            parse("sha256:").unwrap_err(),
            ParseError::HexLengthMismatch {
                algo: Sha256,
                expected: 64,
                actual: 0
            }
        );
    }

    #[test]
    fn prefix_allows_whitespace_around_colon() {
        for s in [
            format!("SHA256: {ABC_SHA256}"),
            format!("sha256 :{ABC_SHA256}"),
            format!("sha256 \t:  {ABC_SHA256}"),
        ] {
            assert_eq!(parse_ok(&s, None), (Sha256, ABC_SHA256.to_owned()), "{s:?}");
        }
    }

    #[test]
    fn prefixed_hex_rejects_non_hex_digits() {
        // Whitespace is only ignored around the colon, not inside the digest.
        let s = format!("sha256:{} {}", &ABC_SHA256[..32], &ABC_SHA256[32..]);
        assert_eq!(
            parse(&s).unwrap_err(),
            ParseError::InvalidHexDigit {
                algo: Sha256,
                found: ' '
            }
        );
        assert_eq!(
            parse(&format!("sha256:{}", ABC_SRI_SHA256)).unwrap_err(),
            ParseError::InvalidHexDigit {
                algo: Sha256,
                found: 's'
            }
        );
    }

    #[test]
    fn prefixed_unknown_algorithm() {
        let err = parse(&format!("sha3-256:{ABC_SHA256}")).unwrap_err();
        assert_eq!(
            err,
            ParseError::UnknownAlgorithm(UnknownAlgorithm {
                name: "sha3-256".to_owned()
            })
        );
    }

    #[test]
    fn colon_without_algorithm_name_is_not_a_hash() {
        let fingerprint = ABC_SHA256
            .as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        for s in [
            fingerprint.as_str(),
            &format!(":{ABC_SHA256}"),
            "C:\\file.iso",
        ] {
            assert_eq!(parse(s).unwrap_err(), ParseError::NotAHash, "{s:?}");
        }
    }

    // --- SRI ---

    #[test]
    fn sri_with_padding() {
        assert_eq!(
            parse_ok(ABC_SRI_SHA256, None),
            (Sha256, ABC_SHA256.to_owned())
        );
        assert_eq!(
            parse_ok(ABC_SRI_SHA512, None),
            (Sha512, ABC_SHA512.to_owned())
        );
    }

    #[test]
    fn sri_without_padding() {
        let s = ABC_SRI_SHA256.trim_end_matches('=');
        assert_eq!(parse_ok(s, None), (Sha256, ABC_SHA256.to_owned()));
        let s = ABC_SRI_SHA512.trim_end_matches('=');
        assert_eq!(parse_ok(s, None), (Sha512, ABC_SHA512.to_owned()));
    }

    #[test]
    fn sri_rejects_incorrect_padding() {
        // SHA-512 needs two padding characters; SHA-256 needs one.
        let one_pad = ABC_SRI_SHA512.strip_suffix('=').unwrap();
        let extra_pad = format!("{ABC_SRI_SHA256}=");
        let inner_pad = ABC_SRI_SHA256.replacen('B', "=", 1);
        for s in [one_pad, &extra_pad, &inner_pad] {
            assert!(
                matches!(parse(s).unwrap_err(), ParseError::InvalidBase64 { .. }),
                "{s:?}"
            );
        }
    }

    #[test]
    fn sri_sha384() {
        // base64 of SHA-384("abc")
        let s = "sha384-ywB1P0WjXou1oD1pmsZQBycsMqsO3tFjGotgWkP/W+2AhgcroefMI1i67KE0yCWn";
        assert_eq!(
            parse_ok(s, None),
            (
                Sha384,
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7".to_owned()
            )
        );
    }

    #[test]
    fn sri_algorithm_name_is_case_insensitive() {
        let s = ABC_SRI_SHA256.replacen("sha256", "SHA256", 1);
        assert_eq!(parse_ok(&s, None), (Sha256, ABC_SHA256.to_owned()));
    }

    #[test]
    fn sri_only_allows_w3c_algorithms() {
        // md5 / sha1 / sha224 / sha512-256 are not SRI algorithms.
        for s in [
            "md5-kAFQmDzST7DWlj99KOF/cg==",
            "sha1-qZk+NkcGgWq6PiVxeFDCbJzQ2J0=",
            "sha224-Iwl9IjQF2CKGQqR3vaJVsyqtvOS9oLP342ydpw==",
        ] {
            assert_eq!(parse(s).unwrap_err(), ParseError::NotAHash, "{s:?}");
        }
    }

    #[test]
    fn sri_rejects_url_safe_and_garbage_base64() {
        // URL-safe alphabet ('-', '_') is not standard base64.
        let url_safe = ABC_SRI_SHA256.replace('+', "-").replace('/', "_");
        assert_eq!(
            parse(&url_safe).unwrap_err(),
            ParseError::InvalidBase64 { algo: Sha256 }
        );
        assert_eq!(
            parse("sha256-!!!!").unwrap_err(),
            ParseError::InvalidBase64 { algo: Sha256 }
        );
        assert_eq!(
            parse("sha256-").unwrap_err(),
            ParseError::SriLengthMismatch {
                algo: Sha256,
                expected: 32,
                actual: 0
            }
        );
    }

    #[test]
    fn sri_decoded_length_must_match_algorithm() {
        // A SHA-256 digest labelled as sha512.
        let s = ABC_SRI_SHA256.replacen("sha256", "sha512", 1);
        assert_eq!(
            parse(&s).unwrap_err(),
            ParseError::SriLengthMismatch {
                algo: Sha512,
                expected: 64,
                actual: 32
            }
        );
    }

    // --- --algo ---

    #[test]
    fn forced_algorithm_applies_to_bare_hex() {
        let h = "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23";
        assert_eq!(parse_ok(h, Some(Sha512_256)), (Sha512_256, h.to_owned()));
        assert_eq!(parse_ok(h, Some(Sha256)), (Sha256, h.to_owned()));
        let h = "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa";
        assert_eq!(parse_ok(h, Some(Sha512_224)), (Sha512_224, h.to_owned()));
    }

    #[test]
    fn forced_algorithm_length_mismatch() {
        assert_eq!(
            ExpectedDigest::parse(ABC_SHA256, Some(Sha512)).unwrap_err(),
            ParseError::HexLengthMismatch {
                algo: Sha512,
                expected: 128,
                actual: 64
            }
        );
        // Lengths that match no algorithm are reported against the forced one.
        assert_eq!(
            ExpectedDigest::parse("abc", Some(Md5)).unwrap_err(),
            ParseError::HexLengthMismatch {
                algo: Md5,
                expected: 32,
                actual: 3
            }
        );
    }

    #[test]
    fn forced_algorithm_must_agree_with_prefix() {
        let s = format!("sha256:{ABC_SHA256}");
        assert_eq!(parse_ok(&s, Some(Sha256)).0, Sha256);
        let err = ExpectedDigest::parse(&s, Some(Sha512_256)).unwrap_err();
        assert_eq!(
            err,
            ParseError::AlgorithmConflict {
                forced: Sha512_256,
                found: Sha256
            }
        );
        assert_eq!(
            err.to_string(),
            "algorithm sha512-256 was requested, but the hash is sha256"
        );
    }

    #[test]
    fn forced_algorithm_must_agree_with_sri() {
        assert_eq!(parse_ok(ABC_SRI_SHA256, Some(Sha256)).0, Sha256);
        assert_eq!(
            ExpectedDigest::parse(ABC_SRI_SHA256, Some(Sha384)).unwrap_err(),
            ParseError::AlgorithmConflict {
                forced: Sha384,
                found: Sha256
            }
        );
    }

    #[test]
    fn matches_compares_bytes() {
        let d = parse(ABC_SHA256).unwrap();
        let mut actual = d.bytes().to_vec();
        assert!(d.matches(&actual));
        actual[31] ^= 1;
        assert!(!d.matches(&actual));
        assert!(!d.matches(&actual[..31]));
    }
}
