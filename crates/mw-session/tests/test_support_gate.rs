//! Structural check that `AuthOutcome::new_unverified_for_tests` is invisible
//! without the `test-support` feature (task T10, Slice 5a).
//!
//! ADR-017 INV-5 (Rev 7): any test-only `AuthOutcome` constructor exists only
//! behind a `test-support` cargo feature that no shipping binary enables.
//! Testing obligations, Negative row "Driver build without `test-support`
//! exposes no `AuthOutcome` test constructor (Rev 7) | structural".
//!
//! Method: out-of-process compile-fail check. This integration test is itself
//! built WITH `test-support` (mw-session's self dev-dependency), so a `#[cfg]`
//! here cannot observe the featureless build. Instead the test writes a
//! throwaway consumer crate under `CARGO_TARGET_TMPDIR` that names the
//! constructor, and runs `cargo check --offline` on it twice with a private
//! target dir:
//!
//! - featureless dependency: must fail with E0599 naming
//!   `new_unverified_for_tests`;
//! - control, identical except `features = ["test-support"]`: must compile.
//!
//! The control proves the consumer source, manifest, and offline resolution
//! are sound, so the only cause of the first failure is the missing feature.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CONSUMER_MAIN: &str = r#"fn main() {
    // Names the test constructor without calling it, so the consumer needs no
    // dependency other than mw-session.
    let _ctor = mw_session::machine::AuthOutcome::new_unverified_for_tests;
}
"#;

fn toml_path(p: &Path) -> String {
    // TOML basic string: escape backslashes and quotes.
    p.display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

fn write_consumer(dir: &Path, features: &str) {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    fs::create_dir_all(dir.join("src")).expect("create consumer dir");
    let manifest = format!(
        r#"[package]
name = "mw-session-feature-gate-consumer"
version = "0.0.0"
edition = "2024"
publish = false

# Empty table: keep this crate out of the MESHWARDEN workspace it sits under.
[workspace]

[dependencies]
mw-session = {{ path = "{path}"{features} }}
"#,
        path = toml_path(manifest_dir),
        features = features,
    );
    fs::write(dir.join("Cargo.toml"), manifest).expect("write consumer manifest");
    fs::write(dir.join("src").join("main.rs"), CONSUMER_MAIN).expect("write consumer main");
    // Seed the lock with the workspace's resolved versions so `--offline`
    // resolves to crates already in the local registry cache.
    let workspace_lock = manifest_dir.join("..").join("..").join("Cargo.lock");
    fs::copy(&workspace_lock, dir.join("Cargo.lock")).expect("seed Cargo.lock from workspace");
}

fn cargo_check(dir: &Path, target_dir: &Path) -> Output {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into());
    Command::new(cargo)
        .arg("check")
        .arg("--offline")
        .arg("--quiet")
        .arg("--manifest-path")
        .arg(dir.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", target_dir)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .expect("spawn cargo")
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("mw-session-test-support-gate")
}

// ADR-017 INV-5 (Rev 7); Testing obligations Negative row "Driver build without test-support exposes no AuthOutcome test constructor | structural".
#[test]
fn build_without_test_support_cannot_name_auth_outcome_test_constructor() {
    let root = root();
    let target_dir = root.join("target");

    // Control first: identical consumer with the feature compiles. This also
    // proves the offline resolution works, so the attack failure below is
    // about the feature and nothing else.
    let with_feature = root.join("with-feature");
    write_consumer(&with_feature, r#", features = ["test-support"]"#);
    let ok = cargo_check(&with_feature, &target_dir);
    assert!(
        ok.status.success(),
        "control: consumer WITH test-support must compile; stderr:\n{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Obligation: the same consumer without the feature fails to compile, and
    // fails because the constructor name does not exist.
    let without_feature = root.join("without-feature");
    write_consumer(&without_feature, "");
    let bad = cargo_check(&without_feature, &target_dir);
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        !bad.status.success(),
        "consumer WITHOUT test-support compiled; the test constructor is reachable outside tests"
    );
    assert!(
        stderr.contains("error[E0599]"),
        "expected E0599 (no associated item), stderr:\n{stderr}"
    );
    // rustc's E0599 prose varies across versions ("no function or associated
    // item named" vs "no associated function or constant named"), so match
    // the stable parts: the item name and the type it is missing from.
    assert!(
        stderr.contains("`new_unverified_for_tests`") && stderr.contains("`AuthOutcome`"),
        "expected the failure to name `new_unverified_for_tests` on `AuthOutcome`, stderr:\n{stderr}"
    );
    // Exactly one error: nothing else in the consumer is broken.
    assert_eq!(
        stderr.matches("error[").count(),
        1,
        "expected exactly one compile error, stderr:\n{stderr}"
    );
}
