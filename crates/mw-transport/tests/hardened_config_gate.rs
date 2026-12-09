//! Structural rejection of non-hardened TLS configurations (task T11,
//! Slice 5b).
//!
//! ADR-017 §Testing obligations, Negative row "Resumption or 0-RTT enabled |
//! configuration rejected"; §Resumption and 0-RTT ("Both disabled for the
//! PoC, enforced in rustls configuration"); INV-1 and Negative row "TLS 1.2
//! offered | refused before authentication".
//!
//! `connect`/`accept` take only `HardenedClientConfig`/`HardenedServerConfig`,
//! which only `client_config()`/`server_config()` can build. That makes the
//! rejection a compile-time property, so it is checked out of process: the
//! test writes throwaway consumer crates under `CARGO_TARGET_TMPDIR` and runs
//! `cargo check --offline` on each with a shared private target dir
//! (harness copied from `crates/mw-session/tests/test_support_gate.rs`).
//!
//! - control: calls `connect(client_config(), ..)` and
//!   `accept(server_config(..)?, ..)`; must compile;
//! - `connect` with an `Arc<rustls::ClientConfig>`: must fail with E0308;
//! - `accept` with an `Arc<rustls::ServerConfig>`: must fail with E0308;
//! - `HardenedClientConfig(Arc::new(raw))` and
//!   `HardenedServerConfig(Arc::new(raw))`: must fail with E0423 ("cannot
//!   initialize a tuple struct which contains private fields"), which is
//!   what rustc emits for this case (not E0603).
//!
//! Each attack differs from the control only in the config expression, and
//! must produce exactly one error. The control proves the consumer manifest,
//! offline resolution, and surrounding code are sound, so a broken harness
//! cannot pass vacuously.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Shared prelude: the surrounding code every consumer uses. Only the
/// config expressions passed to connect/accept differ between consumers.
const PRELUDE: &str = r#"#![allow(dead_code, unused_must_use, unused_imports, unused_variables)]
use std::sync::Arc;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

fn main() {}
"#;

const CONTROL: &str = r#"
fn drive_client() {
    let (io, _peer) = tokio::io::duplex(64);
    let name = ServerName::try_from("localhost").unwrap();
    let _fut = mw_transport::connect(mw_transport::client_config(), name, io);
}

fn drive_server(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> mw_transport::Result<()> {
    let (io, _peer) = tokio::io::duplex(64);
    let _fut = mw_transport::accept(mw_transport::server_config(cert, key)?, io);
    Ok(())
}
"#;

const RAW_CLIENT_TO_CONNECT: &str = r#"
fn drive_client(raw: Arc<rustls::ClientConfig>) {
    let (io, _peer) = tokio::io::duplex(64);
    let name = ServerName::try_from("localhost").unwrap();
    let _fut = mw_transport::connect(raw, name, io);
}
"#;

const RAW_SERVER_TO_ACCEPT: &str = r#"
fn drive_server(raw: Arc<rustls::ServerConfig>) -> mw_transport::Result<()> {
    let (io, _peer) = tokio::io::duplex(64);
    let _fut = mw_transport::accept(raw, io);
    Ok(())
}
"#;

const WRAP_RAW_CLIENT: &str = r#"
fn wrap(raw: rustls::ClientConfig) -> mw_transport::HardenedClientConfig {
    mw_transport::HardenedClientConfig(Arc::new(raw))
}
"#;

const WRAP_RAW_SERVER: &str = r#"
fn wrap(raw: rustls::ServerConfig) -> mw_transport::HardenedServerConfig {
    mw_transport::HardenedServerConfig(Arc::new(raw))
}
"#;

fn toml_path(p: &Path) -> String {
    // TOML basic string: escape backslashes and quotes.
    p.display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

fn write_consumer(dir: &Path, body: &str) {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    fs::create_dir_all(dir.join("src")).expect("create consumer dir");
    // rustls and tokio use the workspace's exact feature sets so the seeded
    // lock resolves offline with no new crates.
    let manifest = format!(
        r#"[package]
name = "mw-transport-hardened-config-consumer"
version = "0.0.0"
edition = "2024"
publish = false

# Empty table: keep this crate out of the MESHWARDEN workspace it sits under.
[workspace]

[dependencies]
mw-transport = {{ path = "{path}" }}
rustls = {{ version = "0.23", default-features = false, features = ["std"] }}
tokio = {{ version = "1", features = ["rt-multi-thread", "macros", "net", "time", "sync", "io-util"] }}
"#,
        path = toml_path(manifest_dir),
    );
    fs::write(dir.join("Cargo.toml"), manifest).expect("write consumer manifest");
    fs::write(dir.join("src").join("main.rs"), format!("{PRELUDE}{body}"))
        .expect("write consumer main");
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
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("mw-transport-hardened-config-gate")
}

/// Checks `body` as a consumer named `name`; returns (success, stderr).
fn check(name: &str, body: &str) -> (bool, String) {
    let root = root();
    let dir = root.join(name);
    write_consumer(&dir, body);
    let out = cargo_check(&dir, &root.join("target"));
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `name` is per test: the two tests run in parallel and must not rewrite
/// each other's consumer files mid-check.
fn assert_control_compiles(name: &str) {
    let (ok, stderr) = check(name, CONTROL);
    assert!(
        ok,
        "control: consumer passing client_config()/server_config() must compile; stderr:\n{stderr}"
    );
}

fn assert_single_error(stderr: &str) {
    assert_eq!(
        stderr.matches("error[").count(),
        1,
        "expected exactly one compile error, stderr:\n{stderr}"
    );
}

// One #[test] runs every case in sequence: the cases share a cargo target dir,
// and running them in parallel test threads would only contend on its lock.

// ADR-017 §Testing obligations Negative row "Resumption or 0-RTT enabled | configuration rejected"; §Resumption and 0-RTT; INV-1.
#[test]
fn connect_and_accept_reject_any_config_not_built_by_mw_transport() {
    // Control first, so every failure below is attributable to the config
    // expression alone.
    assert_control_compiles("control-connect-accept");

    // connect(Arc<rustls::ClientConfig>, ..) does not type-check.
    let (ok, stderr) = check("raw-client-to-connect", RAW_CLIENT_TO_CONNECT);
    assert!(
        !ok,
        "connect accepted a raw Arc<rustls::ClientConfig>; resumption/0-RTT/TLS 1.2 configs are not rejected"
    );
    assert!(
        stderr.contains("error[E0308]"),
        "expected E0308 (mismatched types), stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("HardenedClientConfig") && stderr.contains("Arc<"),
        "expected the mismatch to be HardenedClientConfig vs Arc<ClientConfig>, stderr:\n{stderr}"
    );
    assert_single_error(&stderr);

    // accept(Arc<rustls::ServerConfig>, ..) does not type-check.
    let (ok, stderr) = check("raw-server-to-accept", RAW_SERVER_TO_ACCEPT);
    assert!(
        !ok,
        "accept accepted a raw Arc<rustls::ServerConfig>; resumption/0-RTT/TLS 1.2 configs are not rejected"
    );
    assert!(
        stderr.contains("error[E0308]"),
        "expected E0308 (mismatched types), stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("HardenedServerConfig") && stderr.contains("Arc<"),
        "expected the mismatch to be HardenedServerConfig vs Arc<ServerConfig>, stderr:\n{stderr}"
    );
    assert_single_error(&stderr);
}

// ADR-017 §Testing obligations Negative row "Resumption or 0-RTT enabled | configuration rejected" (the hardened newtypes cannot launder a raw config).
#[test]
fn hardened_config_newtypes_cannot_be_built_from_a_raw_rustls_config() {
    assert_control_compiles("control-newtypes");

    for (name, body, ty) in [
        ("wrap-raw-client", WRAP_RAW_CLIENT, "HardenedClientConfig"),
        ("wrap-raw-server", WRAP_RAW_SERVER, "HardenedServerConfig"),
    ] {
        let (ok, stderr) = check(name, body);
        assert!(
            !ok,
            "{ty}(Arc::new(raw)) compiled outside mw-transport; a raw config can reach connect/accept"
        );
        assert!(
            stderr.contains("error[E0423]")
                && stderr
                    .contains("cannot initialize a tuple struct which contains private fields"),
            "{ty}: expected E0423 (tuple struct with private fields), stderr:\n{stderr}"
        );
        assert!(
            // rustc quotes the offending call `mw_transport::{ty}(..)` and
            // labels the field in channel.rs as "private field".
            stderr.contains(&format!("mw_transport::{ty}(")) && stderr.contains("private field"),
            "{ty}: expected the error to quote `mw_transport::{ty}(` and point at its private field, stderr:\n{stderr}"
        );
        assert_single_error(&stderr);
    }
}
