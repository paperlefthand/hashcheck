//! Integration tests for the `hashcheck` binary.

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use predicates::prelude::*;
use predicates::str::contains;
use tempfile::TempDir;

const ABC_MD5: &str = "900150983cd24fb0d6963f7d28e17f72";
const ABC_SHA1: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";
const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const ABC_SHA512: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
const ABC_SHA512_256: &str = "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23";
const ABC_SRI_SHA256: &str = "sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";
const ABC_SRI_SHA512: &str = "sha512-3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==";
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// A temporary directory with `abc.txt` ("abc") and `empty.txt` ("").
fn fixture() -> TempDir {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("abc.txt"), "abc").unwrap();
    fs::write(dir.path().join("empty.txt"), "").unwrap();
    dir
}

/// The binary, run inside `dir` with color settings cleared.
fn hashcheck(dir: &Path) -> Command {
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("hashcheck"));
    cmd.current_dir(dir)
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR")
        .env_remove("CLICOLOR_FORCE");
    cmd
}

// --- exit codes ---

#[test]
fn match_exits_0() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["abc.txt", ABC_SHA256])
        .assert()
        .code(0)
        .stdout("OK      abc.txt (sha256)\n")
        .stderr("");
}

#[test]
fn mismatch_exits_1() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["empty.txt", ABC_SHA256])
        .assert()
        .code(1)
        .stdout(format!(
            "FAILED  empty.txt (sha256)\n  expected: {ABC_SHA256}\n  actual:   {EMPTY_SHA256}\n"
        ))
        .stderr("");
}

#[test]
fn missing_file_exits_2() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["missing.txt", ABC_SHA256])
        .assert()
        .code(2)
        .stdout("")
        .stderr(contains("error: missing.txt: ").and(contains("os error").not()));
}

#[test]
fn directory_exits_2() {
    let dir = fixture();
    fs::create_dir(dir.path().join("sub")).unwrap();
    hashcheck(dir.path())
        .args(["sub", ABC_SHA256])
        .assert()
        .code(2)
        .stdout("")
        .stderr(contains("error: sub: "));
}

// --- HASH forms ---

#[test]
fn accepted_hash_forms() {
    let dir = fixture();
    let forms = [
        ABC_SHA256.to_ascii_uppercase(),
        format!("  {ABC_SHA256}\t\n"),
        format!("sha256:{ABC_SHA256}"),
        format!("SHA256:{ABC_SHA256}"),
        format!("SHA256: {ABC_SHA256}"),
        format!("SHA-256: {ABC_SHA256}"),
        format!("\u{FEFF}{ABC_SHA256}\u{200B}"),
        ABC_SRI_SHA256.to_owned(),
        ABC_SRI_SHA256.trim_end_matches('=').to_owned(),
    ];
    for hash in forms {
        hashcheck(dir.path())
            .args(["abc.txt", &hash])
            .assert()
            .code(0)
            .stdout("OK      abc.txt (sha256)\n");
    }
    for hash in [
        ABC_SHA512,
        ABC_SRI_SHA512,
        ABC_SRI_SHA512.trim_end_matches('='),
    ] {
        hashcheck(dir.path())
            .args(["abc.txt", hash])
            .assert()
            .code(0)
            .stdout("OK      abc.txt (sha512)\n");
    }
}

#[test]
fn sri_expected_is_shown_as_hex() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["empty.txt", ABC_SRI_SHA256])
        .assert()
        .code(1)
        .stdout(contains(format!("  expected: {ABC_SHA256}\n")));
}

#[test]
fn invalid_hash_exits_2() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["abc.txt", "zz"])
        .assert()
        .code(2)
        .stdout("")
        .stderr(contains(
            "error: abc.txt: invalid hash \"zz\": not a valid hash",
        ));
    hashcheck(dir.path())
        .args(["abc.txt", &ABC_SHA256[1..]])
        .assert()
        .code(2)
        .stderr(contains("unsupported hash length: 63 hex digits"));
}

// --- --algo ---

#[test]
fn algo_length_mismatch_exits_2() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["-a", "sha512", "abc.txt", ABC_SHA256])
        .assert()
        .code(2)
        .stdout("")
        .stderr(contains("sha512 hash must have 128 hex digits, got 64"));
}

#[test]
fn algo_conflicting_with_prefix_exits_2() {
    let dir = fixture();
    hashcheck(dir.path())
        .args([
            "-a",
            "sha512-256",
            "abc.txt",
            &format!("sha256:{ABC_SHA256}"),
        ])
        .assert()
        .code(2)
        .stdout("")
        .stderr(contains("--algo sha512-256 conflicts with the sha256 hash"));
    hashcheck(dir.path())
        .args(["--algo", "sha384", "abc.txt", ABC_SRI_SHA256])
        .assert()
        .code(2)
        .stderr(contains("--algo sha384 conflicts with the sha256 hash"));
}

#[test]
fn algo_agreeing_with_prefix_is_fine() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["-a", "sha256", "abc.txt", &format!("sha256:{ABC_SHA256}")])
        .assert()
        .code(0);
}

#[test]
fn sha512_256_is_used_only_when_requested() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["-a", "sha512-256", "abc.txt", ABC_SHA512_256])
        .assert()
        .code(0)
        .stdout("OK      abc.txt (sha512-256)\n");
    hashcheck(dir.path())
        .args(["abc.txt", ABC_SHA512_256])
        .assert()
        .code(1)
        .stdout(contains("FAILED  abc.txt (sha256)"));
    hashcheck(dir.path())
        .args(["abc.txt", &format!("sha512/256:{ABC_SHA512_256}")])
        .assert()
        .code(0)
        .stdout("OK      abc.txt (sha512-256)\n");
}

#[test]
fn algo_value_accepts_the_same_names_as_the_prefix() {
    let dir = fixture();
    for algo in ["SHA512-256", "sha512/256", "Sha512/256", "SHA-512/256"] {
        hashcheck(dir.path())
            .args(["-a", algo, "abc.txt", ABC_SHA512_256])
            .assert()
            .code(0);
    }
}

#[test]
fn unknown_algo_value_exits_2() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["-a", "sha3", "abc.txt", ABC_SHA256])
        .assert()
        .code(2)
        .stdout("")
        .stderr(contains("invalid value 'sha3'").and(contains(
            "[possible values: md5, sha1, sha224, sha256, sha384, sha512, sha512-224, sha512-256]",
        )));
}

// --- multiple pairs ---

#[test]
fn mixed_results_are_all_reported_then_exit_2() {
    let dir = fixture();
    hashcheck(dir.path())
        .args([
            "abc.txt",
            ABC_SHA256,
            "empty.txt",
            ABC_SHA256,
            "missing.txt",
            ABC_SHA256,
            "abc.txt",
            ABC_SRI_SHA512,
        ])
        .assert()
        .code(2)
        .stdout(format!(
            "OK      abc.txt (sha256)\n\
             FAILED  empty.txt (sha256)\n  expected: {ABC_SHA256}\n  actual:   {EMPTY_SHA256}\n\
             OK      abc.txt (sha512)\n"
        ))
        .stderr(contains("error: missing.txt: "));
}

#[test]
fn match_and_mismatch_exit_1() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["empty.txt", ABC_SHA256, "abc.txt", ABC_SHA256])
        .assert()
        .code(1)
        .stdout(contains("FAILED  empty.txt").and(contains("OK      abc.txt")));
}

#[test]
fn all_matching_pairs_exit_0() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["abc.txt", ABC_SHA256, "empty.txt", EMPTY_SHA256])
        .assert()
        .code(0)
        .stdout("OK      abc.txt (sha256)\nOK      empty.txt (sha256)\n");
}

#[test]
fn invalid_hash_stops_before_reading_any_file() {
    let dir = fixture();
    hashcheck(dir.path())
        .args([
            "abc.txt",
            ABC_SHA256,
            "missing.txt",
            "zz",
            "empty.txt",
            &format!("sha3:{ABC_SHA256}"),
        ])
        .assert()
        .code(2)
        .stdout("")
        .stderr(
            contains("error: missing.txt: invalid hash \"zz\"")
                .and(contains("error: empty.txt: invalid hash"))
                .and(contains("unknown algorithm \"sha3\""))
                // missing.txt was never opened.
                .and(contains("No such file").not()),
        );
}

// --- argument errors ---

#[test]
fn odd_number_of_arguments_exits_2() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["abc.txt", ABC_SHA256, "empty.txt"])
        .assert()
        .code(2)
        .stdout("")
        .stderr(contains("odd number of arguments (3)"));
}

#[test]
fn no_arguments_exits_2() {
    let dir = fixture();
    hashcheck(dir.path()).assert().code(2).stdout("");
}

#[test]
fn stdin_twice_exits_2() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["-", ABC_SHA256, "-", ABC_SHA256])
        .write_stdin("abc")
        .assert()
        .code(2)
        .stdout("")
        .stderr(contains("only once"));
}

// --- reversed arguments ---

#[test]
fn reversed_arguments_exit_2_with_hint() {
    let dir = fixture();
    hashcheck(dir.path())
        .args([ABC_SHA256, "abc.txt"])
        .assert()
        .code(2)
        .stdout("")
        .stderr(format!(
            "error: arguments look reversed. did you mean: hashcheck abc.txt {ABC_SHA256}?\n"
        ));
}

#[test]
fn reversed_second_pair_is_detected_and_only_it_is_swapped() {
    let dir = fixture();
    hashcheck(dir.path())
        .args([
            "-a",
            "SHA256",
            "abc.txt",
            ABC_SHA256,
            ABC_SRI_SHA256,
            "empty.txt",
        ])
        .assert()
        .code(2)
        .stdout("")
        .stderr(contains(format!(
            "did you mean: hashcheck -a sha256 abc.txt {ABC_SHA256} empty.txt {ABC_SRI_SHA256}?"
        )));
}

#[test]
fn reversed_hint_quotes_arguments_for_the_shell() {
    let dir = fixture();
    fs::write(dir.path().join("my file.txt"), "abc").unwrap();
    hashcheck(dir.path())
        .args([ABC_SHA256, "my file.txt"])
        .assert()
        .code(2)
        .stderr(contains(format!(
            "did you mean: hashcheck 'my file.txt' {ABC_SHA256}?"
        )));
}

#[test]
fn not_reversed_when_the_hash_like_file_exists() {
    let dir = fixture();
    fs::write(dir.path().join(ABC_SHA256), "abc").unwrap();
    hashcheck(dir.path())
        .args([ABC_SHA256, "abc.txt"])
        .assert()
        .code(2)
        .stderr(contains("invalid hash \"abc.txt\"").and(contains("did you mean").not()));
}

// --- weak hash warnings ---

#[test]
fn md5_warning_is_printed_once() {
    let dir = fixture();
    let assert = hashcheck(dir.path())
        .args(["abc.txt", ABC_MD5, "abc.txt", &format!("md5:{ABC_MD5}")])
        .assert()
        .code(0);
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert_eq!(
        stderr,
        "warning: MD5 is not collision-resistant; it detects corruption but not tampering\n"
    );
}

#[test]
fn each_weak_algorithm_warns_once() {
    let dir = fixture();
    let assert = hashcheck(dir.path())
        .args([
            "abc.txt", ABC_SHA1, "abc.txt", ABC_MD5, "abc.txt", ABC_SHA1, "abc.txt", ABC_SHA256,
        ])
        .assert()
        .code(0);
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert_eq!(
        stderr,
        "warning: SHA-1 is not collision-resistant; it detects corruption but not tampering\n\
         warning: MD5 is not collision-resistant; it detects corruption but not tampering\n"
    );
}

#[test]
fn no_warn_suppresses_weak_hash_warnings() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["--no-warn", "abc.txt", ABC_MD5, "abc.txt", ABC_SHA1])
        .assert()
        .code(0)
        .stderr("");
}

// --- output ---

#[test]
fn quiet_hides_ok_lines_only() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["-q", "abc.txt", ABC_SHA256, "empty.txt", ABC_SHA256])
        .assert()
        .code(1)
        .stdout(format!(
            "FAILED  empty.txt (sha256)\n  expected: {ABC_SHA256}\n  actual:   {EMPTY_SHA256}\n"
        ));
    hashcheck(dir.path())
        .args(["--quiet", "abc.txt", ABC_MD5])
        .assert()
        .code(0)
        .stdout("")
        .stderr(contains("warning: MD5"));
}

#[test]
fn stdin_is_read_for_dash() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["-", ABC_SHA256])
        .write_stdin("abc")
        .assert()
        .code(0)
        .stdout("OK      - (sha256)\n");
    hashcheck(dir.path())
        .args(["abc.txt", ABC_SHA256, "-", EMPTY_SHA256])
        .write_stdin("")
        .assert()
        .code(0);
}

#[test]
fn no_color_when_not_a_terminal() {
    let dir = fixture();
    hashcheck(dir.path())
        .args(["abc.txt", ABC_SHA256, "empty.txt", ABC_MD5])
        .assert()
        .code(1)
        .stdout(contains("\x1b[").not())
        .stderr(contains("\x1b[").not());
}

#[test]
fn no_color_overrides_forced_color() {
    let dir = fixture();
    hashcheck(dir.path())
        .env("CLICOLOR_FORCE", "1")
        .args(["abc.txt", ABC_SHA256])
        .assert()
        .code(0)
        .stdout(contains("\x1b["));
    hashcheck(dir.path())
        .env("CLICOLOR_FORCE", "1")
        .env("NO_COLOR", "1")
        .args(["abc.txt", ABC_SHA256])
        .assert()
        .code(0)
        .stdout("OK      abc.txt (sha256)\n");
}

#[test]
fn version_flag() {
    let dir = fixture();
    hashcheck(dir.path())
        .arg("--version")
        .assert()
        .code(0)
        .stdout(format!("hashcheck {}\n", env!("CARGO_PKG_VERSION")));
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_path_is_displayed_lossily() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = fixture();
    let name = OsStr::from_bytes(b"caf\xe9.txt");
    fs::write(dir.path().join(name), "abc").unwrap();
    hashcheck(dir.path())
        .arg(name)
        .arg(ABC_SHA256)
        .assert()
        .code(0)
        .stdout("OK      caf\u{FFFD}.txt (sha256)\n");
}

/// A file name must not be able to fake an `OK` line or color the output.
#[cfg(unix)]
#[test]
fn control_characters_in_paths_are_escaped() {
    let dir = fixture();
    let name = "a\n\u{1b}[32mOK\u{1b}[0m      b.iso";
    let shown = r"a\n\u{1b}[32mOK\u{1b}[0m      b.iso";
    fs::write(dir.path().join(name), "abc").unwrap();
    hashcheck(dir.path())
        .args([name, ABC_SHA256, name, EMPTY_SHA256])
        .assert()
        .code(1)
        .stdout(format!(
            "OK      {shown} (sha256)\n\
             FAILED  {shown} (sha256)\n  expected: {EMPTY_SHA256}\n  actual:   {ABC_SHA256}\n"
        ));
    hashcheck(dir.path())
        .args(["no\nfile", ABC_SHA256])
        .assert()
        .code(2)
        .stderr(contains(r"error: no\nfile: "));
    hashcheck(dir.path())
        .args([name, "zz"])
        .assert()
        .code(2)
        .stderr(contains(format!("error: {shown}: invalid hash")));
    hashcheck(dir.path())
        .args([ABC_SHA256, name])
        .assert()
        .code(2)
        .stderr(contains(format!(
            r"did you mean: hashcheck $'a\012\033[32mOK\033[0m      b.iso' {ABC_SHA256}?"
        )));
}

// --- cross-check with coreutils ---

/// Compares against coreutils `*sum` on pseudo-random files of sizes around
/// block and buffer boundaries.
#[cfg(target_os = "linux")]
#[test]
fn agrees_with_coreutils() {
    let dir = TempDir::new().unwrap();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        // xorshift64
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let sizes = [
        0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 1000, 65_535, 65_536, 65_537, 200_003,
    ];
    let mut files = Vec::new();
    for (i, size) in sizes.into_iter().enumerate() {
        let data: Vec<u8> = (0..size).map(|_| next() as u8).collect();
        let name = format!("random-{i}.bin");
        fs::write(dir.path().join(&name), data).unwrap();
        files.push(name);
    }

    let tools = [
        ("md5sum", "md5"),
        ("sha1sum", "sha1"),
        ("sha224sum", "sha224"),
        ("sha256sum", "sha256"),
        ("sha384sum", "sha384"),
        ("sha512sum", "sha512"),
    ];
    let mut args = vec!["--no-warn".to_owned()];
    let mut expected_stdout = String::new();
    for (tool, algo) in tools {
        let output = std::process::Command::new(tool)
            .current_dir(dir.path())
            .args(&files)
            .output()
            .unwrap_or_else(|e| panic!("running {tool}: {e}"));
        assert!(output.status.success(), "{tool} failed");
        let stdout = String::from_utf8(output.stdout).unwrap();
        for (line, file) in stdout.lines().zip(&files) {
            let (hash, name) = line.split_once("  ").unwrap();
            assert_eq!(name, file);
            args.push(file.clone());
            args.push(hash.to_owned());
            expected_stdout.push_str(&format!("OK      {file} ({algo})\n"));
        }
    }

    hashcheck(dir.path())
        .args(&args)
        .assert()
        .code(0)
        .stdout(expected_stdout);
}
