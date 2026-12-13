#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use anstyle::{AnsiColor, Style};
use checkhash::{Algorithm, ExpectedDigest, compute, to_hex};
use clap::builder::{PossibleValue, PossibleValuesParser, TypedValueParser};
use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};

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

/// Verify files against expected hashes copied from a web page.
#[derive(Parser)]
#[command(
    version,
    override_usage = "checkhash [OPTIONS] <FILE> <HASH> [<FILE> <HASH>...]"
)]
struct Cli {
    /// Hash algorithm for bare hex hashes [default: detected from the length]
    #[arg(short, long, value_name = "ALGO", ignore_case = true, value_parser = algo_parser())]
    algo: Option<Algorithm>,

    /// Do not print OK lines (mismatches, warnings and errors are still printed)
    #[arg(short, long)]
    quiet: bool,

    /// Do not warn about MD5 and SHA-1
    #[arg(long)]
    no_warn: bool,

    /// Pairs of a file to check (`-` for standard input) and its expected hash
    #[arg(value_name = "FILE HASH", required = true, num_args = 1..)]
    args: Vec<OsString>,
}

/// Accepts the canonical algorithm names, ignoring case, plus hidden
/// `sha512/224` and `sha512/256` aliases.
fn algo_parser() -> impl TypedValueParser<Value = Algorithm> {
    let values = Algorithm::ALL.map(|algo| {
        let value = PossibleValue::new(algo.name());
        match algo {
            Algorithm::Sha512_224 => value.alias("sha512/224"),
            Algorithm::Sha512_256 => value.alias("sha512/256"),
            _ => value,
        }
    });
    PossibleValuesParser::new(values)
        .map(|name| Algorithm::from_name(&name).expect("possible values are valid algorithm names"))
}

/// One FILE HASH pair from the command line.
struct Pair {
    file: OsString,
    hash: OsString,
}

impl Pair {
    fn display_path(&self) -> String {
        self.file.to_string_lossy().into_owned()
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
                    checkhash::ParseError::AlgorithmConflict { forced, found } => {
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
    let mut words = vec!["checkhash".to_owned()];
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

/// Quotes an argument for a POSIX shell when it contains special characters.
fn shell_quote(arg: &OsStr) -> String {
    let arg = arg.to_string_lossy();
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
