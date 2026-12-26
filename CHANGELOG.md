# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-26

### Added

- `hashcheck <FILE> <HASH> [<FILE> <HASH>...]` verifies files against hashes
  copied from a web page.
- MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224 and
  SHA-512/256.
- Hashes as bare hex (algorithm detected from the length), `<algo>:<hex>`,
  or Subresource Integrity (`sha256-`, `sha384-` and `sha512-<base64>`).
  Algorithm names can also be written as `SHA-256` or `SHA-512/256`.
  Case, surrounding whitespace and invisible characters are ignored.
- `-a`/`--algo` to choose the algorithm for bare hex, needed for
  SHA-512/224 and SHA-512/256.
- `-` as FILE reads standard input.
- `-q`/`--quiet` prints only mismatches, warnings and errors.
- A warning for MD5 and SHA-1, which `--no-warn` turns off.
- A hint when FILE and HASH look swapped.
- Control characters in file names are escaped in the output.
- Exit status 0 when every file matches, 1 on a mismatch, and 2 on invalid
  arguments or a file that cannot be read.
- Prebuilt binaries for Linux, macOS and Windows on GitHub Releases, with
  shell and PowerShell installers. The archives have artifact attestations.

[Unreleased]: https://github.com/paperlefthand/hashcheck/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/paperlefthand/hashcheck/releases/tag/v0.1.0
