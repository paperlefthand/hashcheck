//! Computing digests from a reader.

use std::io::{self, Read};

use sha2::Digest;

use crate::algo::Algorithm;

/// Size of the read buffer used when hashing.
const BUF_SIZE: usize = 64 * 1024;

/// Hashes everything `reader` yields with the hash function `D`.
pub(crate) fn hash_reader<D: Digest>(mut reader: impl Read) -> io::Result<Vec<u8>> {
    let mut hasher = D::new();
    let mut buf = vec![0u8; BUF_SIZE];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(hasher.finalize().to_vec())
}

/// Hashes everything `reader` yields with `algo`.
pub fn compute(algo: Algorithm, reader: impl Read) -> io::Result<Vec<u8>> {
    match algo {
        Algorithm::Md5 => hash_reader::<md5::Md5>(reader),
        Algorithm::Sha1 => hash_reader::<sha1::Sha1>(reader),
        Algorithm::Sha224 => hash_reader::<sha2::Sha224>(reader),
        Algorithm::Sha256 => hash_reader::<sha2::Sha256>(reader),
        Algorithm::Sha384 => hash_reader::<sha2::Sha384>(reader),
        Algorithm::Sha512 => hash_reader::<sha2::Sha512>(reader),
        Algorithm::Sha512_224 => hash_reader::<sha2::Sha512_224>(reader),
        Algorithm::Sha512_256 => hash_reader::<sha2::Sha512_256>(reader),
    }
}

/// Formats bytes as lowercase hex.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use Algorithm::*;

    /// Test vectors for the input `abc`.
    const ABC: [(Algorithm, &str); 8] = [
        (Md5, "900150983cd24fb0d6963f7d28e17f72"),
        (Sha1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (
            Sha224,
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
        ),
        (
            Sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            Sha384,
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            Sha512,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            Sha512_224,
            "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",
        ),
        (
            Sha512_256,
            "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
        ),
    ];

    #[test]
    fn abc_vectors() {
        for (algo, hex) in ABC {
            let actual = compute(algo, &b"abc"[..]).unwrap();
            assert_eq!(to_hex(&actual), hex, "{algo}");
            assert_eq!(actual.len(), algo.digest_len(), "{algo}");
        }
    }

    #[test]
    fn empty_sha256() {
        let actual = compute(Sha256, io::empty()).unwrap();
        assert_eq!(
            to_hex(&actual),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn every_algorithm_matches_its_parsed_vector() {
        use crate::expected::ExpectedDigest;
        for (algo, hex) in ABC {
            let expected = ExpectedDigest::parse(&format!("{algo}:{hex}"), None).unwrap();
            let actual = compute(algo, &b"abc"[..]).unwrap();
            assert!(expected.matches(&actual), "{algo}");
        }
    }

    /// A reader that returns data in small chunks and injects `Interrupted`.
    struct Choppy<'a> {
        data: &'a [u8],
        interrupt_next: bool,
    }

    impl Read for Choppy<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.interrupt_next = !self.interrupt_next;
            if self.interrupt_next {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = self.data.len().min(buf.len()).min(7);
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn input_larger_than_buffer_with_short_reads_and_interrupts() {
        let data: Vec<u8> = (0..BUF_SIZE * 2 + 123).map(|i| (i % 251) as u8).collect();
        for &algo in Algorithm::ALL {
            let whole = compute(algo, &data[..]).unwrap();
            let choppy = compute(
                algo,
                Choppy {
                    data: &data,
                    interrupt_next: false,
                },
            )
            .unwrap();
            assert_eq!(whole, choppy, "{algo}");
        }
    }

    #[test]
    fn read_errors_are_propagated() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("boom"))
            }
        }
        let err = compute(Sha256, Failing).unwrap_err();
        assert_eq!(err.to_string(), "boom");
    }

    #[test]
    fn hex_formatting() {
        assert_eq!(to_hex(&[]), "");
        assert_eq!(to_hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }
}
