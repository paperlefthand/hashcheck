//! Supported hash algorithms.

use std::fmt;
use std::str::FromStr;

/// A supported hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Algorithm {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,
}

impl Algorithm {
    /// Every supported algorithm, in the order shown to users.
    pub const ALL: &'static [Algorithm] = &[
        Algorithm::Md5,
        Algorithm::Sha1,
        Algorithm::Sha224,
        Algorithm::Sha256,
        Algorithm::Sha384,
        Algorithm::Sha512,
        Algorithm::Sha512_224,
        Algorithm::Sha512_256,
    ];

    /// Algorithms that can be inferred from the length of a bare hex digest,
    /// in ascending order of length. SHA-512/224 and SHA-512/256 are never
    /// inferred: their lengths collide with SHA-224 and SHA-256.
    pub const AUTO_DETECTED: &'static [Algorithm] = &[
        Algorithm::Md5,
        Algorithm::Sha1,
        Algorithm::Sha224,
        Algorithm::Sha256,
        Algorithm::Sha384,
        Algorithm::Sha512,
    ];

    /// Canonical lowercase name, as accepted by `--algo` and shown in output
    /// (for example `sha256` or `sha512-256`).
    pub const fn name(self) -> &'static str {
        match self {
            Algorithm::Md5 => "md5",
            Algorithm::Sha1 => "sha1",
            Algorithm::Sha224 => "sha224",
            Algorithm::Sha256 => "sha256",
            Algorithm::Sha384 => "sha384",
            Algorithm::Sha512 => "sha512",
            Algorithm::Sha512_224 => "sha512-224",
            Algorithm::Sha512_256 => "sha512-256",
        }
    }

    /// Conventional display name used in prose (for example `SHA-256`).
    pub const fn display_name(self) -> &'static str {
        match self {
            Algorithm::Md5 => "MD5",
            Algorithm::Sha1 => "SHA-1",
            Algorithm::Sha224 => "SHA-224",
            Algorithm::Sha256 => "SHA-256",
            Algorithm::Sha384 => "SHA-384",
            Algorithm::Sha512 => "SHA-512",
            Algorithm::Sha512_224 => "SHA-512/224",
            Algorithm::Sha512_256 => "SHA-512/256",
        }
    }

    /// Digest length in bytes.
    pub const fn digest_len(self) -> usize {
        match self {
            Algorithm::Md5 => 16,
            Algorithm::Sha1 => 20,
            Algorithm::Sha224 | Algorithm::Sha512_224 => 28,
            Algorithm::Sha256 | Algorithm::Sha512_256 => 32,
            Algorithm::Sha384 => 48,
            Algorithm::Sha512 => 64,
        }
    }

    /// Digest length in hex digits.
    pub const fn hex_len(self) -> usize {
        self.digest_len() * 2
    }

    /// Whether the algorithm is not collision-resistant (MD5 and SHA-1).
    pub const fn is_weak(self) -> bool {
        matches!(self, Algorithm::Md5 | Algorithm::Sha1)
    }

    /// Infers the algorithm from the number of hex digits of a bare digest.
    pub fn from_hex_len(len: usize) -> Option<Algorithm> {
        Self::AUTO_DETECTED
            .iter()
            .copied()
            .find(|algo| algo.hex_len() == len)
    }

    /// Looks up an algorithm by name, ignoring ASCII case.
    ///
    /// Accepts the canonical names, `sha512/224` / `sha512/256`, and the
    /// spellings with a hyphen after `sha` (`SHA-1`, `SHA-256`, `SHA-512/256`).
    pub fn from_name(name: &str) -> Option<Algorithm> {
        let lower = name.to_ascii_lowercase();
        let name = match lower.strip_prefix("sha-") {
            Some(rest) => format!("sha{rest}"),
            None => lower,
        };
        let name = match name.as_str() {
            "sha512/224" => "sha512-224",
            "sha512/256" => "sha512-256",
            name => name,
        };
        Self::ALL.iter().copied().find(|algo| algo.name() == name)
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Error returned when parsing an unknown algorithm name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown algorithm {name:?} (supported: {})", supported_names())]
pub struct UnknownAlgorithm {
    /// The name that was not recognized.
    pub name: String,
}

impl FromStr for Algorithm {
    type Err = UnknownAlgorithm;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Algorithm::from_name(s).ok_or_else(|| UnknownAlgorithm { name: s.to_owned() })
    }
}

/// Comma-separated list of canonical algorithm names.
pub(crate) fn supported_names() -> String {
    let names: Vec<_> = Algorithm::ALL.iter().map(|algo| algo.name()).collect();
    names.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_lengths() {
        let expected = [
            (Algorithm::Md5, 32),
            (Algorithm::Sha1, 40),
            (Algorithm::Sha224, 56),
            (Algorithm::Sha256, 64),
            (Algorithm::Sha384, 96),
            (Algorithm::Sha512, 128),
            (Algorithm::Sha512_224, 56),
            (Algorithm::Sha512_256, 64),
        ];
        for (algo, len) in expected {
            assert_eq!(algo.hex_len(), len, "{algo}");
        }
    }

    #[test]
    fn auto_detection_by_hex_length() {
        assert_eq!(Algorithm::from_hex_len(32), Some(Algorithm::Md5));
        assert_eq!(Algorithm::from_hex_len(40), Some(Algorithm::Sha1));
        assert_eq!(Algorithm::from_hex_len(56), Some(Algorithm::Sha224));
        assert_eq!(Algorithm::from_hex_len(64), Some(Algorithm::Sha256));
        assert_eq!(Algorithm::from_hex_len(96), Some(Algorithm::Sha384));
        assert_eq!(Algorithm::from_hex_len(128), Some(Algorithm::Sha512));
        for len in [0, 1, 31, 33, 63, 65, 127, 129, 256] {
            assert_eq!(Algorithm::from_hex_len(len), None, "{len}");
        }
    }

    #[test]
    fn names_round_trip() {
        for &algo in Algorithm::ALL {
            assert_eq!(algo.name().parse::<Algorithm>(), Ok(algo));
            assert_eq!(algo.to_string(), algo.name());
        }
    }

    #[test]
    fn names_ignore_case_and_accept_slash() {
        assert_eq!(Algorithm::from_name("SHA256"), Some(Algorithm::Sha256));
        assert_eq!(Algorithm::from_name("Md5"), Some(Algorithm::Md5));
        assert_eq!(
            Algorithm::from_name("SHA512-256"),
            Some(Algorithm::Sha512_256)
        );
        assert_eq!(
            Algorithm::from_name("sha512/224"),
            Some(Algorithm::Sha512_224)
        );
        assert_eq!(
            Algorithm::from_name("SHA512/256"),
            Some(Algorithm::Sha512_256)
        );
    }

    #[test]
    fn names_accept_a_hyphen_after_sha() {
        for &algo in Algorithm::ALL {
            // The display names are the usual spellings: SHA-256, SHA-512/256.
            assert_eq!(Algorithm::from_name(algo.display_name()), Some(algo));
        }
        assert_eq!(Algorithm::from_name("sha-1"), Some(Algorithm::Sha1));
        assert_eq!(
            Algorithm::from_name("Sha-512-256"),
            Some(Algorithm::Sha512_256)
        );
    }

    #[test]
    fn rejects_other_spellings() {
        for name in [
            "",
            "sha",
            "sha-",
            "sha--256",
            "sha-sha256",
            "sha_256",
            "sha 256",
            "md-5",
            "sha-3",
            "sha-3-256",
            "sha3-256",
            "blake3",
            "sha512-384",
        ] {
            assert_eq!(Algorithm::from_name(name), None, "{name}");
        }
        let err = "sha3".parse::<Algorithm>().unwrap_err();
        assert_eq!(
            err.to_string(),
            "unknown algorithm \"sha3\" (supported: md5, sha1, sha224, sha256, sha384, sha512, sha512-224, sha512-256)"
        );
        // Control characters copied along with the name are escaped.
        let err = "sha\u{1b}[31m".parse::<Algorithm>().unwrap_err();
        assert!(
            err.to_string()
                .starts_with("unknown algorithm \"sha\\u{1b}[31m\"")
        );
    }

    #[test]
    fn weak_algorithms() {
        let weak: Vec<_> = Algorithm::ALL
            .iter()
            .copied()
            .filter(|a| a.is_weak())
            .collect();
        assert_eq!(weak, [Algorithm::Md5, Algorithm::Sha1]);
    }
}
