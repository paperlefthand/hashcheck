#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use anstyle::{AnsiColor, Style};
use clap::builder::{PossibleValue, PossibleValuesParser, TypedValueParser};
use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};
use hashcheck::{Algorithm, ExpectedDigest, compute, to_hex};

const OK: Style = AnsiColor::Green.on_default().bold();
const FAILED: Style = AnsiColor::Red.on_default().bold();
const WARNING: Style = AnsiColor::Yellow.on_default().bold();
const ERROR: Style = AnsiColor::Red.on_default().bold();

/// Exit code: every file matched.
const EXIT_OK: u8 = 0;
/// Exit code: at least one file did not match, and nothing else went wrong.
const EXIT_MISMATCH: u8 = 1;
/// Exit code: an argument error, or an I/O error on any file.
const EXIT_ERROR: u8 = 2;

const AFTER_LONG_HELP: &str = "\
HASH formats:
  Bare hex       ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
                 The algorithm is detected from the number of digits:
                 32 md5, 40 sha1, 56 sha224, 64 sha256, 96 sha384, 128 sha512.
                 A hash of another algorithm with the same length, such as
                 SHA3-256, is taken for one of these and reported as FAILED.
  <ALGO>:<hex>   sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
                 (or with the name as web pages write it, such as \"SHA-256: \")
  SRI            sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=
                 (sha256, sha384 and sha512, as in HTML integrity attributes)
  Case and surrounding whitespace are ignored.

Examples:
  hashcheck ubuntu.iso 8a5b...c2d1
  hashcheck -q a.tar.gz sha256:1f2e...9a0b b.tar.gz sha512-q3Jk...Zw==
  curl -sSL https://example.com/tool.tar.gz | hashcheck - 8a5b...c2d1
  hashcheck -a sha512-256 data.bin 5304...af23

Exit status:
  0  every file matched
  1  at least one file did not match
  2  invalid arguments, or a file could not be read";

/// Verify files against hashes copied from a web page.
///
/// Checks each FILE against the HASH that follows it. HASH can be bare hex,
/// <ALGO>:<hex>, or an SRI value such as sha256-<base64>, so a hash copied
/// from a download page can be pasted as is.
#[derive(Parser)]
#[command(
    version,
    override_usage = "hashcheck [OPTIONS] <FILE> <HASH> [<FILE> <HASH>...]",
    after_long_help = AFTER_LONG_HELP
)]
struct Cli {
    /// Algorithm for bare hex hashes [default: detected from the length]
    ///
    /// Needed only for sha512-224 and sha512-256, whose lengths match sha224
    /// and sha256. With <ALGO>:<hex> or SRI hashes, it must name the same
    /// algorithm as the hash.
    #[arg(short, long, value_name = "ALGO", value_parser = AlgoParser)]
    algo: Option<Algorithm>,

    /// Print only mismatches, warnings and errors
    #[arg(short, long)]
    quiet: bool,

    /// Do not warn that MD5 and SHA-1 are not collision-resistant
    #[arg(long)]
    no_warn: bool,

    /// A file to check (`-` for standard input), then its expected hash; repeat for more files
    #[arg(value_name = "FILE HASH", required = true, num_args = 1..)]
    args: Vec<OsString>,
}

/// Parses `--algo` with [`Algorithm::from_name`], so that it accepts the same
/// names as the `<algo>:<hex>` form. Only the canonical names are listed in
/// the help and in errors.
#[derive(Clone)]
struct AlgoParser;

impl AlgoParser {
    fn canonical_names() -> PossibleValuesParser {
        PossibleValuesParser::new(Algorithm::ALL.iter().map(|algo| algo.name()))
    }
}

impl TypedValueParser for AlgoParser {
    type Value = Algorithm;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &OsStr,
    ) -> Result<Algorithm, clap::Error> {
        if let Some(algo) = value.to_str().and_then(Algorithm::from_name) {
            return Ok(algo);
        }
        // Not a known name: let clap build its usual "invalid value" error.
        Self::canonical_names()
            .map(|name| Algorithm::from_name(&name).expect("canonical names are valid"))
            .parse_ref(cmd, arg, value)
    }

    fn possible_values(&self) -> Option<Box<dyn Iterator<Item = PossibleValue> + '_>> {
        Some(Box::new(
            Algorithm::ALL
                .iter()
                .map(|algo| PossibleValue::new(algo.name())),
        ))
    }
}

/// One FILE HASH pair from the command line.
struct Pair {
    file: OsString,
    hash: OsString,
}

impl Pair {
    /// The path as shown to the user. Control characters are escaped so that
    /// a file name cannot add lines or terminal sequences to the output.
    fn display_path(&self) -> String {
        escape_control(&self.file.to_string_lossy())
    }

    fn is_stdin(&self) -> bool {
        self.file == "-"
    }

    /// Whether the pair looks like `HASH FILE` instead of `FILE HASH`.
    fn looks_reversed(&self) -> bool {
        let Some(first) = self.file.to_str() else {
            return false;
        };
        ExpectedDigest::parse(first, None).is_ok()
            && !Path::new(&self.file).exists()
            && Path::new(&self.hash).is_file()
    }
}

fn main() -> ExitCode {
    let mut cli = Cli::parse();
    let pairs = match split_pairs(std::mem::take(&mut cli.args)) {
        Ok(pairs) => pairs,
        Err(err) => err.exit(),
    };

    if pairs.iter().any(Pair::looks_reversed) {
        let hint = corrected_command(&cli, &pairs);
        error(format_args!(
            "arguments look reversed. did you mean: {hint}?"
        ));
        return ExitCode::from(EXIT_ERROR);
    }

    let Some(expected) = parse_hashes(&pairs, cli.algo) else {
        return ExitCode::from(EXIT_ERROR);
    };

    if !cli.no_warn {
        warn_weak(&expected);
    }

    let mut code = EXIT_OK;
    let mut stdout = anstream::stdout().lock();
    for (pair, expected) in pairs.iter().zip(&expected) {
        let path = pair.display_path();
        let actual = match hash_file(pair, expected.algo()) {
            Ok(actual) => actual,
            Err(err) => {
                error(format_args!("{path}: {}", describe_io_error(&err)));
                code = EXIT_ERROR;
                continue;
            }
        };
        let written = if expected.matches(&actual) {
            if cli.quiet {
                Ok(())
            } else {
                writeln!(stdout, "{OK}OK{OK:#}      {path} ({})", expected.algo())
            }
        } else {
            code = code.max(EXIT_MISMATCH);
            writeln!(
                stdout,
                "{FAILED}FAILED{FAILED:#}  {path} ({})\n  expected: {}\n  actual:   {}",
                expected.algo(),
                expected.to_hex(),
                to_hex(&actual),
            )
        };
        if let Err(err) = written {
            // A closed pipe (for example `| head`) is not worth a message.
            if err.kind() != io::ErrorKind::BrokenPipe {
                error(format_args!("cannot write to stdout: {err}"));
            }
            return ExitCode::from(EXIT_ERROR);
        }
    }
    ExitCode::from(code)
}

/// Splits the positional arguments into pairs, rejecting an odd count and
/// more than one `-`.
fn split_pairs(args: Vec<OsString>) -> Result<Vec<Pair>, clap::Error> {
    if !args.len().is_multiple_of(2) {
        return Err(Cli::command().error(
            ErrorKind::WrongNumberOfValues,
            format!(
                "expected FILE HASH pairs, but got an odd number of arguments ({})",
                args.len()
            ),
        ));
    }
    let mut iter = args.into_iter();
    let mut pairs = Vec::new();
    while let (Some(file), Some(hash)) = (iter.next(), iter.next()) {
        pairs.push(Pair { file, hash });
    }
    if pairs.iter().filter(|p| p.is_stdin()).count() > 1 {
        return Err(Cli::command().error(
            ErrorKind::ArgumentConflict,
            "`-` (standard input) can be used as FILE only once",
        ));
    }
    Ok(pairs)
}

/// Parses every HASH before any file is read. Prints every error and
/// returns `None` if any HASH is invalid.
fn parse_hashes(pairs: &[Pair], algo: Option<Algorithm>) -> Option<Vec<ExpectedDigest>> {
    let mut expected = Vec::with_capacity(pairs.len());
    let mut ok = true;
    for pair in pairs {
        match ExpectedDigest::parse(&pair.hash.to_string_lossy(), algo) {
            Ok(digest) => expected.push(digest),
            Err(err) => {
                let err = match err {
                    // The library does not know about the --algo flag.
                    hashcheck::ParseError::AlgorithmConflict { forced, found } => {
                        format!("--algo {forced} conflicts with the {found} hash")
                    }
                    err => err.to_string(),
                };
                error(format_args!(
                    "{}: invalid hash {:?}: {err}",
                    pair.display_path(),
                    pair.hash.to_string_lossy()
                ));
                ok = false;
            }
        }
    }
    ok.then_some(expected)
}

/// Prints one warning per weak algorithm, in order of first use.
fn warn_weak(expected: &[ExpectedDigest]) {
    let mut warned: Vec<Algorithm> = Vec::new();
    for algo in expected.iter().map(ExpectedDigest::algo) {
        if algo.is_weak() && !warned.contains(&algo) {
            warned.push(algo);
            anstream::eprintln!(
                "{WARNING}warning:{WARNING:#} {} is not collision-resistant; it detects corruption but not tampering",
                algo.display_name()
            );
        }
    }
}

fn hash_file(pair: &Pair, algo: Algorithm) -> io::Result<Vec<u8>> {
    if pair.is_stdin() {
        compute(algo, io::stdin().lock())
    } else {
        compute(algo, File::open(&pair.file)?)
    }
}

fn error(message: std::fmt::Arguments<'_>) {
    anstream::eprintln!("{ERROR}error:{ERROR:#} {message}");
}

/// The I/O error message without the trailing ` (os error N)`.
fn describe_io_error(err: &io::Error) -> String {
    let message = err.to_string();
    match message.rfind(" (os error ") {
        Some(i) if message.ends_with(')') => message[..i].to_owned(),
        _ => message,
    }
}

/// The command line with reversed pairs swapped, for the hint.
fn corrected_command(cli: &Cli, pairs: &[Pair]) -> String {
    let mut words = vec!["hashcheck".to_owned()];
    if let Some(algo) = cli.algo {
        words.push("-a".to_owned());
        words.push(algo.name().to_owned());
    }
    if cli.quiet {
        words.push("-q".to_owned());
    }
    if cli.no_warn {
        words.push("--no-warn".to_owned());
    }
    for pair in pairs {
        let (file, hash) = if pair.looks_reversed() {
            (&pair.hash, &pair.file)
        } else {
            (&pair.file, &pair.hash)
        };
        words.push(shell_quote(file));
        words.push(shell_quote(hash));
    }
    words.join(" ")
}

/// Replaces control characters with escapes such as `\n` and `\u{1b}`.
fn escape_control(s: &str) -> String {
    let mut escaped = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            escaped.extend(c.escape_default());
        } else {
            escaped.push(c);
        }
    }
    escaped
}

/// Quotes an argument for a shell when it contains special characters:
/// `'...'`, or `$'...'` with escapes if there are control characters.
fn shell_quote(arg: &OsStr) -> String {
    let arg = arg.to_string_lossy();
    if arg.contains(char::is_control) {
        let mut quoted = String::from("$'");
        for c in arg.chars() {
            match c {
                '\\' | '\'' => quoted.extend(['\\', c]),
                c if c.is_control() => {
                    for b in c.encode_utf8(&mut [0; 4]).bytes() {
                        // Three octal digits, so a following digit is not
                        // taken as part of the escape.
                        quoted.push_str(&format!("\\{b:03o}"));
                    }
                }
                c => quoted.push(c),
            }
        }
        quoted.push('\'');
        return quoted;
    }
    let plain = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:+=@%,".contains(c));
    if plain {
        arg.into_owned()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn shell_quoting() {
        assert_eq!(shell_quote(OsStr::new("a.iso")), "a.iso");
        assert_eq!(shell_quote(OsStr::new("sha256:ab")), "sha256:ab");
        assert_eq!(shell_quote(OsStr::new("my file")), "'my file'");
        assert_eq!(shell_quote(OsStr::new("it's")), r"'it'\''s'");
        assert_eq!(shell_quote(OsStr::new("")), "''");
        assert_eq!(
            shell_quote(OsStr::new("a\n1\u{1b}'\\\u{85}é")),
            r"$'a\0121\033\'\\\302\205é'"
        );
    }

    #[test]
    fn control_characters_are_escaped() {
        assert_eq!(
            escape_control("a\nb\r\t\u{1b}[32m\u{85}\u{7f}"),
            r"a\nb\r\t\u{1b}[32m\u{85}\u{7f}"
        );
        assert_eq!(escape_control(r"C:\new 日本語 é"), r"C:\new 日本語 é");
    }

    #[test]
    fn io_error_description_drops_os_error_code() {
        let err = io::Error::from_raw_os_error(2);
        let described = describe_io_error(&err);
        assert!(!described.contains("os error"), "{described}");
        assert!(!described.is_empty());
        assert_eq!(describe_io_error(&io::Error::other("boom")), "boom");
    }
}
