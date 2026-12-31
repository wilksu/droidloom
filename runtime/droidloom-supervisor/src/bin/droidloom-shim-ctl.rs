//! Thin, unprivileged `/usr/bin/droidloomctl` launcher installed by
//! `droidloom-host-shim`.
//!
//! Executes as the calling ordinary desktop user (never setuid, never root).
//! Forwards all commands to `$XDG_DATA_HOME/droidloom/client/current/bin/droidloomctl`,
//! and provides a built-in `bootstrap <droidloom-client.tar.zst>` helper so the
//! initial user-space client can be unpacked and activated with one command
//! right after installing the host shim RPM.

#![forbid(unsafe_code)]

use std::env;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use droidloom_supervisor::runtime_manager::{import_archive, user_runtime_dir};

fn client_binary(root: &Path) -> PathBuf {
    root.join("client/current/bin/droidloomctl")
}

fn check_owner(binary: &Path) -> Result<(), String> {
    let meta = binary
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", binary.display()))?;
    let own_uid = std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(0);
    if meta.uid() != own_uid && meta.uid() != 0 {
        return Err(format!(
            "refusing to execute {} owned by foreign UID {}",
            binary.display(),
            meta.uid()
        ));
    }
    if meta.mode() & 0o002 != 0 {
        return Err(format!(
            "refusing to execute world-writable {}",
            binary.display()
        ));
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let root = user_runtime_dir()?;
    let args: Vec<String> = env::args().skip(1).collect();

    if args.first().map(String::as_str) == Some("bootstrap") {
        let Some(archive) = args.get(1) else {
            return Err(
                "usage: droidloomctl bootstrap <path-to-droidloom-client.tar.zst>".into(),
            );
        };
        import_archive(&root, Path::new(archive))?;
        println!(
            "Client installed. Next: `droidloomctl runtime pull [--gapps|--microg] [--with-gui]` (or `droidloomctl runtime import <archives...>`) and `droidloomctl start`."
        );
        return Ok(());
    }

    let target = client_binary(&root);
    if target.is_file() {
        check_owner(&target)?;
        let err = Command::new(&target).args(&args).exec();
        return Err(format!("failed to exec {}: {err}", target.display()));
    }

    // Allow `droidloomctl runtime import <client.tar.zst ...>` directly before client exists!
    if args.first().map(String::as_str) == Some("runtime")
        && args.get(1).map(String::as_str) == Some("import")
        && args.len() > 2
    {
        for archive in &args[2..] {
            import_archive(&root, Path::new(archive))?;
        }
        return Ok(());
    }

    Err(format!(
        "Droidloom user-space client is not installed in {} yet.\n\
         Install it without sudo:\n  \
         droidloomctl bootstrap ./droidloom-client-<version>-x86_64.tar.zst",
        target.display()
    ))
}

fn main() {
    if let Err(error) = run() {
        eprintln!("droidloomctl: {error}");
        std::process::exit(1);
    }
}
