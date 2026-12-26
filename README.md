# hashcheck

[日本語](README.ja.md)

Verify a downloaded file against a hash copied from a web page.

```text
$ hashcheck ubuntu-24.04.iso <hash copied from the download page>
OK      ubuntu-24.04.iso (sha256)
```

Paste the file name and the hash in that order. hashcheck works out the
algorithm, hashes the file, and tells you whether they match.

## Why

`sha256sum -c` and its relatives read checksum *lines* (`HASH  FILE`), so a
hash copied from a download page has to be turned into such a line first, and
you have to pick the right `*sum` command for it. hashcheck takes the file and
the hash directly:

- The algorithm is detected from the hash: MD5, SHA-1, SHA-224, SHA-256,
  SHA-384 and SHA-512 by length, others by prefix.
- Hashes are accepted as bare hex, as `sha256:<hex>`, and in the
  [Subresource Integrity](https://www.w3.org/TR/SRI/) form used by HTML and
  npm (`sha256-<base64>`).
- Case, surrounding whitespace, and invisible characters that come along
  when copying (such as zero-width spaces) are ignored.
- Several files can be checked at once, and the exit status tells scripts
  whether everything matched.

## Install

With Cargo:

```sh
cargo install hashcheck
```

With the installer scripts from the latest release:

```sh
# Linux and macOS
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/paperlefthand/hashcheck/releases/latest/download/hashcheck-installer.sh | sh
```

```powershell
# Windows
powershell -ExecutionPolicy Bypass -c "irm https://github.com/paperlefthand/hashcheck/releases/latest/download/hashcheck-installer.ps1 | iex"
```

Or download an archive for your platform from
[GitHub Releases](https://github.com/paperlefthand/hashcheck/releases).
Binaries are built for x86_64 and aarch64 Linux (glibc and static musl),
x86_64 and aarch64 macOS, and x86_64 Windows.

The only command installed is `hashcheck`. For a shorter name, add an alias to
your shell's startup file:

```sh
alias hc=hashcheck
```

### Verifying the release

Each archive comes with a `.sha256` file and a
[GitHub artifact attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations).
To check that an archive was built by this repository's release workflow:

```sh
gh attestation verify hashcheck-x86_64-unknown-linux-gnu.tar.xz --repo paperlefthand/hashcheck
```

The installer scripts do not have a build attestation. Releases are
[immutable](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases),
so you can check that a downloaded script is the one published in the latest
release:

```sh
gh release verify-asset hashcheck-installer.sh --repo paperlefthand/hashcheck
```

## Usage

```text
hashcheck [OPTIONS] <FILE> <HASH> [<FILE> <HASH>...]

Options:
  -a, --algo <ALGO>  Algorithm for bare hex hashes [default: detected from the length]
                     md5, sha1, sha224, sha256, sha384, sha512, sha512-224, sha512-256
  -q, --quiet        Print only mismatches, warnings and errors
      --no-warn      Do not warn that MD5 and SHA-1 are not collision-resistant
  -h, --help         Print help (see more with '--help')
  -V, --version      Print version
```

The examples below use a file containing `abc`:

```console
$ printf abc > abc.txt
$ hashcheck abc.txt ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
OK      abc.txt (sha256)
```

A mismatch shows both hashes:

```console
$ hashcheck abc.txt e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
FAILED  abc.txt (sha256)
  expected: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  actual:   ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
$ echo $?
1
```

### Hash formats

| Form | Example |
|---|---|
| Bare hex | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| `<algo>:<hex>` | `sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| SRI | `sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=` |

```console
$ hashcheck abc.txt 'SHA-256: BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
OK      abc.txt (sha256)
$ hashcheck abc.txt sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=
OK      abc.txt (sha256)
```

Algorithm names can be written as web pages usually do, such as `SHA-256` or
`SHA-512/256`. Case is ignored.

Bare hex is matched to an algorithm by its number of digits:

| Digits | Algorithm |
|---|---|
| 32 | MD5 |
| 40 | SHA-1 |
| 56 | SHA-224 |
| 64 | SHA-256 |
| 96 | SHA-384 |
| 128 | SHA-512 |

Hashes of unsupported algorithms can have these lengths too. A SHA3-256 hash,
for example, also has 64 digits, as does a BLAKE3 hash of the default length.
hashcheck cannot tell such a bare hash from SHA-256, so it reports `FAILED`
even for an intact file. If a file fails unexpectedly, check which algorithm
the page names.

SHA-512/224 and SHA-512/256 have the same lengths as SHA-224 and SHA-256, so
they are used only when you ask for them, with `-a` or a prefix:

```console
$ hashcheck -a sha512-256 abc.txt 53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23
OK      abc.txt (sha512-256)
$ hashcheck abc.txt sha512-256:53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23
OK      abc.txt (sha512-256)
```

The SRI form supports `sha256`, `sha384` and `sha512`, the algorithms that
Subresource Integrity defines. Its base64 may be padded or unpadded.

### Several files

Give more FILE HASH pairs. Every pair is checked, even after a mismatch:

```console
$ printf '' > empty.txt
$ hashcheck abc.txt ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad empty.txt e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
OK      abc.txt (sha256)
OK      empty.txt (sha256)
```

`-q` prints only the problems:

```console
$ hashcheck -q abc.txt ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad empty.txt e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

### Standard input

Use `-` as FILE to read standard input, for example to check a download as it
arrives:

```console
$ printf abc | hashcheck - ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
OK      - (sha256)
```

### MD5 and SHA-1

MD5 and SHA-1 hashes are still checked, but they can only detect accidental
corruption, not deliberate tampering, so hashcheck warns about them.
`--no-warn` turns the warning off.

```console
$ hashcheck abc.txt 900150983cd24fb0d6963f7d28e17f72
warning: MD5 is not collision-resistant; it detects corruption but not tampering
OK      abc.txt (md5)
$ hashcheck --no-warn abc.txt 900150983cd24fb0d6963f7d28e17f72
OK      abc.txt (md5)
```

### Arguments in the wrong order

The order is always FILE, then HASH. If they look swapped, hashcheck says so
instead of guessing:

```console
$ hashcheck ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad abc.txt
error: arguments look reversed. did you mean: hashcheck abc.txt ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad?
```

### Output and exit status

Results go to standard output; warnings and errors go to standard error.
Colors are used only on a terminal, and `NO_COLOR` turns them off. Control
characters in file names, such as newlines, are shown as escapes (`\n`).

| Exit status | Meaning |
|---|---|
| 0 | Every file matched. |
| 1 | At least one file did not match. |
| 2 | The arguments were invalid, or a file could not be read. |

If any HASH cannot be parsed, hashcheck reports every invalid one and exits
with 2 without reading any file.

## Not supported

SHA-3, BLAKE2/BLAKE3 and non-cryptographic checksums such as CRC are not
supported, and neither are `SHA256SUMS`-style checksum files or signature
verification (GPG, minisign). Some of these may come in later versions.

## Minimum supported Rust version

The minimum supported Rust version (MSRV) is 1.88. It may be raised when a
dependency requires a newer Rust. A raise comes with a new minor version
(for example 0.1.x → 0.2.0) and is noted in the [changelog](CHANGELOG.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <https://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
