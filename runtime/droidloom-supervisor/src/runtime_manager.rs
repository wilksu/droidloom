//! Unprivileged user-space runtime manager for `~/.local/share/droidloom`.
//!
//! Manages side-by-side versions and `current` symlinks for:
//! - `client`: Wayland presenter, audio/GPU/devices brokers, catalog, CLI & user units;
//! - `base`: Android 17 immutable base partitions (`system.img`, `product.img`, `system_ext.img`);
//! - `overlay`: Droidloom Android overlay (`vendor.raw.img` + `runtime/` + `storage/vold`);
//! - `teto`: standalone ARM64-to-x86_64 translator override;
//! - `addons`: optional `droidloom-gapps` or `droidloom-microg` derived partitions.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const UPSTREAM_REPO: &str = "denialwm/droidloom";

/// Managed slots below `~/.local/share/droidloom`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum RuntimeSlot {
    /// Host Wayland/audio/GPU/devices client binaries and systemd user units.
    Client,
    /// Android 17 base partition images (`system`, `product`, `system_ext`).
    Base,
    /// Droidloom Android overlay (`vendor.raw.img` and framework/HAL overrides).
    Overlay,
    /// Standalone Teto ARM64 translator override.
    Teto,
    /// Optional Google apps (`gapps`) or `microg` add-on images.
    #[value(alias = "addons")]
    Addon,
}

impl RuntimeSlot {
    /// Directory name below `~/.local/share/droidloom`.
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Base => "base",
            Self::Overlay => "overlay",
            Self::Teto => "teto",
            Self::Addon => "addons",
        }
    }

    const fn optional(self) -> bool {
        matches!(self, Self::Teto | Self::Addon)
    }
}

/// CLI actions under `droidloomctl runtime`.
#[derive(Clone, Debug, Subcommand)]
pub enum RuntimeCommand {
    /// Show installed and active versions in `~/.local/share/droidloom`.
    Status,
    /// Import one or more local `.tar.zst` or `.pkg.tar.zst` archives into
    /// `~/.local/share/droidloom` and activate them.
    Import {
        /// Paths to `droidloom-client`, `droidloom-base`, `droidloom-image`,
        /// `droidloom-gapps`, `droidloom-microg`, `teto`, or `droidloom-gui` archives.
        #[arg(required = true)]
        archives: Vec<PathBuf>,
    },
    /// Download and activate universal Android images and optional add-ons from
    /// GitHub Releases directly into `~/.local/share/droidloom`.
    Pull {
        /// Droidloom release (`version-release`), defaulting to the installed version.
        #[arg(long)]
        release: Option<String>,
        /// Upstream GitHub `owner/repo` publishing the `packages` release.
        #[arg(long, default_value = UPSTREAM_REPO)]
        repo: String,
        /// Also download and activate Google apps (`droidloom-gapps`).
        #[arg(long, conflicts_with_all = ["microg", "no_addon"])]
        gapps: bool,
        /// Also download and activate microG (`droidloom-microg`).
        #[arg(long, conflicts_with_all = ["gapps", "no_addon"])]
        microg: bool,
        /// Clear any active add-on so new storage boots bare AOSP.
        #[arg(long, conflicts_with_all = ["gapps", "microg"])]
        no_addon: bool,
        /// Also download and activate the standalone `teto` translator archive.
        #[arg(long)]
        with_teto: bool,
        /// Also download and install `droidloom-gui` into the user client directory.
        #[arg(long)]
        with_gui: bool,
    },
    /// Switch the active version of a slot (`client`, `base`, `overlay`, `teto`, `addon`),
    /// or pass `none` for `teto`/`addon` to disable an optional slot.
    Use {
        /// Runtime slot to switch.
        slot: RuntimeSlot,
        /// Installed version directory name, or `none` for `teto`/`addon`.
        version: String,
    },
}

#[derive(Debug, Serialize)]
struct SlotStatus {
    active: Option<String>,
    installed: Vec<String>,
}

#[derive(Debug, Serialize)]
struct FullStatus {
    runtime_dir: PathBuf,
    host_shim_installed: bool,
    slots: BTreeMap<String, SlotStatus>,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ArchiveKind {
    Client,
    Base,
    Overlay,
    Gapps,
    Microg,
    Teto,
    Gui,
}

fn xdg_dir(var: &str, fallback_rel: &str) -> Result<PathBuf, String> {
    if let Some(val) = env::var_os(var) {
        let path = PathBuf::from(val);
        if path.is_absolute() {
            return Ok(path);
        }
    }
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| "HOME environment variable is not set to an absolute path".to_owned())?;
    Ok(home.join(fallback_rel))
}

/// Resolve the user's external runtime directory (`$XDG_DATA_HOME/droidloom`).
pub fn user_runtime_dir() -> Result<PathBuf, String> {
    Ok(xdg_dir("XDG_DATA_HOME", ".local/share")?.join("droidloom"))
}

/// Execute a `droidloomctl runtime` subcommand.
pub fn execute(command: &RuntimeCommand, json: bool) -> Result<(), String> {
    let root = user_runtime_dir()?;
    match command {
        RuntimeCommand::Status => show_status(&root, json),
        RuntimeCommand::Import { archives } => {
            for archive in archives {
                import_archive(&root, archive)?;
            }
            Ok(())
        }
        RuntimeCommand::Pull {
            release,
            repo,
            gapps,
            microg,
            no_addon,
            with_teto,
            with_gui,
        } => pull_upstream(
            &root,
            release.as_deref(),
            repo,
            *gapps,
            *microg,
            *no_addon,
            *with_teto,
            *with_gui,
        ),
        RuntimeCommand::Use { slot, version } => switch_slot(&root, *slot, version),
    }
}

fn slot_status(root: &Path, slot: RuntimeSlot) -> SlotStatus {
    let dir = root.join(slot.dir_name());
    let active = fs::read_link(dir.join("current"))
        .ok()
        .and_then(|target| target.file_name().map(|n| n.to_string_lossy().into_owned()));
    let mut installed = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "current" || name.starts_with('.') {
                continue;
            }
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                installed.push(name);
            }
        }
    }
    installed.sort();
    SlotStatus { active, installed }
}

fn show_status(root: &Path, json: bool) -> Result<(), String> {
    let mut slots = BTreeMap::new();
    for slot in [
        RuntimeSlot::Client,
        RuntimeSlot::Base,
        RuntimeSlot::Overlay,
        RuntimeSlot::Teto,
        RuntimeSlot::Addon,
    ] {
        slots.insert(slot.dir_name().to_owned(), slot_status(root, slot));
    }
    let status = FullStatus {
        runtime_dir: root.to_path_buf(),
        host_shim_installed: Path::new("/usr/lib/droidloom/droidloom-package-helper").is_file(),
        slots,
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!("External runtime root: {}", status.runtime_dir.display());
    println!(
        "System host shim:      {}",
        if status.host_shim_installed {
            "installed"
        } else {
            "not found (/usr/lib/droidloom/droidloom-package-helper missing)"
        }
    );
    for (name, info) in &status.slots {
        let active = info.active.as_deref().unwrap_or("(none)");
        let list = if info.installed.is_empty() {
            String::new()
        } else {
            format!(" [installed: {}]", info.installed.join(", "))
        };
        println!("  {name:<8} active: {active}{list}");
    }
    Ok(())
}

fn atomic_symlink(target: &str, link_path: &Path) -> Result<(), String> {
    if let Some(parent) = link_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let tmp = link_path.with_extension(format!("tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    symlink(target, &tmp).map_err(|e| format!("cannot create symlink {}: {e}", tmp.display()))?;
    fs::rename(&tmp, link_path)
        .map_err(|e| format!("cannot update symlink {}: {e}", link_path.display()))
}

fn atomic_abs_symlink(target: &Path, link_path: &Path) -> Result<(), String> {
    if let Some(parent) = link_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let tmp = link_path.with_extension(format!("tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    symlink(target, &tmp).map_err(|e| format!("cannot create symlink {}: {e}", tmp.display()))?;
    fs::rename(&tmp, link_path)
        .map_err(|e| format!("cannot update symlink {}: {e}", link_path.display()))
}

/// Normalize permissions recursively so no extracted file or directory carries
/// group/world write bits (`go-w`), satisfying `droidloom-supervisor` checks.
fn sanitize_permissions(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    let current = meta.mode() & 0o7777;
    let cleaned = if meta.is_dir() {
        (current | 0o755) & !0o022
    } else if current & 0o111 != 0 {
        0o755
    } else {
        0o644
    };
    fs::set_permissions(path, fs::Permissions::from_mode(cleaned))
        .map_err(|e| format!("cannot set permissions on {}: {e}", path.display()))?;
    if meta.is_dir() {
        for entry in fs::read_dir(path)
            .map_err(|e| format!("cannot read directory {}: {e}", path.display()))?
        {
            let entry = entry.map_err(|e| e.to_string())?;
            sanitize_permissions(&entry.path())?;
        }
    }
    Ok(())
}

fn list_tar_zst(archive: &Path) -> Result<Vec<String>, String> {
    let output = Command::new("tar")
        .args(["--zstd", "-tf"])
        .arg(archive)
        .output()
        .map_err(|e| format!("failed to run `tar --zstd` on {}: {e}", archive.display()))?;
    if !output.status.success() {
        return Err(format!(
            "`tar --zstd -tf {}` failed: {}",
            archive.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|l| l.trim_start_matches("./").to_owned())
        .collect())
}

fn read_tar_member_text(archive: &Path, member: &str) -> Option<String> {
    for candidate in [member.to_owned(), format!("./{member}")] {
        let output = Command::new("tar")
            .args(["--zstd", "-xOf"])
            .arg(archive)
            .arg(&candidate)
            .output()
            .ok()?;
        if output.status.success() {
            return String::from_utf8(output.stdout).ok();
        }
    }
    None
}

fn parse_pkginfo_value(pkginfo: &str, key: &str) -> Option<String> {
    pkginfo
        .lines()
        .filter_map(|line| line.split_once(" = "))
        .find_map(|(k, v)| (k.trim() == key).then(|| v.trim().to_owned()))
}

fn parse_pkginfo_base_dep(pkginfo: &str) -> Option<String> {
    pkginfo
        .lines()
        .filter_map(|line| line.split_once(" = "))
        .filter(|(k, _)| k.trim() == "depend")
        .find_map(|(_, v)| v.trim().strip_prefix("droidloom-base=").map(str::to_owned))
}

fn classify_archive(archive: &Path, entries: &[String]) -> Result<(ArchiveKind, String), String> {
    if entries.iter().any(|e| e == "client-manifest.json") {
        let text = read_tar_member_text(archive, "client-manifest.json")
            .ok_or_else(|| "cannot read client-manifest.json from archive".to_owned())?;
        let val: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("invalid client-manifest.json: {e}"))?;
        let version = val["version"]
            .as_str()
            .ok_or_else(|| "client-manifest.json has no version".to_owned())?
            .to_owned();
        return Ok((ArchiveKind::Client, version));
    }
    if entries.iter().any(|e| e == ".PKGINFO")
        && let Some(info) = read_tar_member_text(archive, ".PKGINFO")
    {
        let pkgname = parse_pkginfo_value(&info, "pkgname").unwrap_or_default();
        let pkgver = parse_pkginfo_value(&info, "pkgver").unwrap_or_else(|| "unknown".into());
        match pkgname.as_str() {
            "droidloom-base" => return Ok((ArchiveKind::Base, pkgver)),
            "droidloom-image" => return Ok((ArchiveKind::Overlay, pkgver)),
            "droidloom-gapps" => return Ok((ArchiveKind::Gapps, format!("gapps-{pkgver}"))),
            "droidloom-microg" => return Ok((ArchiveKind::Microg, format!("microg-{pkgver}"))),
            "droidloom-gui" => return Ok((ArchiveKind::Gui, pkgver)),
            _ => {}
        }
    }
    if let Some(teto_entry) = entries
        .iter()
        .find(|e| *e == "teto.json" || e.ends_with("/teto.json"))
    {
        let version = if let Some(text) = read_tar_member_text(archive, teto_entry)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
            && let Some(commit) = val["commit"].as_str()
        {
            commit.chars().take(12).collect()
        } else {
            archive
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("teto")
                .trim_end_matches(".tar.zst")
                .to_owned()
        };
        return Ok((ArchiveKind::Teto, version));
    }
    if entries
        .iter()
        .any(|e| e.ends_with("images/system.img") && !e.contains("addons/"))
    {
        return Ok((ArchiveKind::Base, stem_version(archive)));
    }
    if entries
        .iter()
        .any(|e| e.ends_with("vendor.raw.img"))
    {
        return Ok((ArchiveKind::Overlay, stem_version(archive)));
    }
    if entries
        .iter()
        .any(|e| e.contains("addons/gapps/manifest.json"))
    {
        return Ok((ArchiveKind::Gapps, format!("gapps-{}", stem_version(archive))));
    }
    if entries
        .iter()
        .any(|e| e.contains("addons/microg/manifest.json"))
    {
        return Ok((ArchiveKind::Microg, format!("microg-{}", stem_version(archive))));
    }
    if entries.iter().any(|e| e.ends_with("usr/bin/droidloom-gui")) {
        return Ok((ArchiveKind::Gui, stem_version(archive)));
    }
    Err(format!(
        "unrecognized Droidloom archive layout in {}",
        archive.display()
    ))
}

fn stem_version(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("imported");
    name.trim_end_matches(".pkg.tar.zst")
        .trim_end_matches(".tar.zst")
        .trim_end_matches("-x86_64")
        .trim_end_matches("-aarch64")
        .to_owned()
}

fn safe_version_label(label: &str) -> Result<(), String> {
    if label.is_empty()
        || label == "current"
        || label == "."
        || label == ".."
        || label.contains('/')
        || label.contains('\0')
    {
        return Err(format!("invalid runtime version label: {label:?}"));
    }
    Ok(())
}

fn extract_tar_zst(archive: &Path, destination: &Path) -> Result<(), String> {
    fs::create_dir_all(destination)
        .map_err(|e| format!("cannot create {}: {e}", destination.display()))?;
    let mut cmd = Command::new("tar");
    cmd.args([
        "--zstd",
        "--no-same-owner",
        "--no-same-permissions",
        "--exclude=.PKGINFO",
        "--exclude=.BUILDINFO",
        "--exclude=.MTREE",
        "-xf",
    ])
    .arg(archive)
    .arg("-C")
    .arg(destination);
    let output = cmd
        .output()
        .map_err(|e| format!("failed to execute tar: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "extracting {} failed: {}",
            archive.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    sanitize_permissions(destination)
}

/// Install user-level systemd units, CLI symlinks and desktop entries from the
/// active `client/current` directory.
pub fn activate_client_integration(root: &Path) -> Result<(), String> {
    let data_home = xdg_dir("XDG_DATA_HOME", ".local/share")?;
    let config_home = xdg_dir("XDG_CONFIG_HOME", ".config")?;
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".to_owned())?;

    let current_client = root.join("client/current");
    let units_src = current_client.join("systemd/user");
    let units_dst = data_home.join("systemd/user");
    if units_src.is_dir() {
        fs::create_dir_all(&units_dst)
            .map_err(|e| format!("cannot create {}: {e}", units_dst.display()))?;
        for entry in fs::read_dir(&units_src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            atomic_abs_symlink(&entry.path(), &units_dst.join(name))?;
        }
    }

    let local_bin = home.join(".local/bin");
    fs::create_dir_all(&local_bin)
        .map_err(|e| format!("cannot create {}: {e}", local_bin.display()))?;
    for tool in ["droidloomctl", "droidloom-doctor", "droidloom-gui"] {
        let target = current_client.join("bin").join(tool);
        if target.is_file() {
            atomic_abs_symlink(&target, &local_bin.join(tool))?;
        }
    }

    let env_d = config_home.join("environment.d");
    fs::create_dir_all(&env_d).map_err(|e| format!("cannot create {}: {e}", env_d.display()))?;
    fs::write(
        env_d.join("60-droidloom-client.conf"),
        "PATH=$HOME/.local/bin:$PATH\n",
    )
    .map_err(|e| format!("cannot write environment.d config: {e}"))?;

    let apps_src = current_client.join("share/applications");
    let apps_dst = data_home.join("applications");
    if apps_src.is_dir() {
        fs::create_dir_all(&apps_dst).map_err(|e| e.to_string())?;
        for entry in fs::read_dir(&apps_src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            if entry.path().is_file() {
                let dst = apps_dst.join(entry.file_name());
                if entry.file_name() == "org.droidloom.Droidloom.desktop" {
                    let text = fs::read_to_string(entry.path()).map_err(|e| e.to_string())?;
                    let gui_exec = local_bin.join("droidloom-gui");
                    let rewritten = text.replace(
                        "Exec=droidloom-gui\n",
                        &format!("Exec={}\n", gui_exec.display()),
                    );
                    fs::write(&dst, rewritten).map_err(|e| e.to_string())?;
                } else {
                    fs::copy(entry.path(), &dst).map_err(|e| e.to_string())?;
                }
            }
        }
    }
    let kio_src = current_client.join("share/kio/servicemenus");
    if kio_src.is_dir() {
        let kio_dst = data_home.join("kio/servicemenus");
        fs::create_dir_all(&kio_dst).map_err(|e| e.to_string())?;
        for entry in fs::read_dir(&kio_src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            if entry.path().is_file() {
                let dst = kio_dst.join(entry.file_name());
                fs::copy(entry.path(), &dst).map_err(|e| e.to_string())?;
                fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))
                    .map_err(|e| e.to_string())?;
            }
        }
    }
    let dir_src = current_client.join("share/desktop-directories/droidloom.directory");
    if dir_src.is_file() {
        let dir_dst = data_home.join("desktop-directories");
        fs::create_dir_all(&dir_dst).map_err(|e| e.to_string())?;
        fs::copy(&dir_src, dir_dst.join("droidloom.directory")).map_err(|e| e.to_string())?;
    }

    // Best-effort refresh of XDG desktop MIME database and KDE Plasma service menu cache
    // so right-click "Install in Android" appears immediately in Dolphin / GNOME Files.
    if apps_dst.is_dir() {
        let _ = Command::new("update-desktop-database")
            .arg(&apps_dst)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    let _ = Command::new("kbuildsycoca6")
        .arg("--noincremental")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();

    // Best-effort user systemd reload when inside an active user session.
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    Ok(())
}

/// Import a single local archive into `root` and mark it active (`current`).
pub fn import_archive(root: &Path, archive: &Path) -> Result<(), String> {
    if !archive.is_file() {
        return Err(format!("archive does not exist: {}", archive.display()));
    }
    let entries = list_tar_zst(archive)?;
    let (kind, version) = classify_archive(archive, &entries)?;
    safe_version_label(&version)?;

    if kind == ArchiveKind::Gui {
        return install_gui_archive(root, archive, &version);
    }

    let slot = match kind {
        ArchiveKind::Client => RuntimeSlot::Client,
        ArchiveKind::Base => RuntimeSlot::Base,
        ArchiveKind::Overlay => RuntimeSlot::Overlay,
        ArchiveKind::Teto => RuntimeSlot::Teto,
        ArchiveKind::Gapps | ArchiveKind::Microg => RuntimeSlot::Addon,
        ArchiveKind::Gui => unreachable!(),
    };

    let slot_dir = root.join(slot.dir_name());
    fs::create_dir_all(&slot_dir)
        .map_err(|e| format!("cannot create {}: {e}", slot_dir.display()))?;
    sanitize_permissions(root)?;
    sanitize_permissions(&slot_dir)?;

    let staging = tempfile::Builder::new()
        .prefix(&format!(".import-{version}-"))
        .tempdir_in(&slot_dir)
        .map_err(|e| format!("cannot create staging folder in {}: {e}", slot_dir.display()))?;
    let unpacked = staging.path().join("tree");
    extract_tar_zst(archive, &unpacked)?;

    let final_dir = slot_dir.join(&version);
    if final_dir.exists() {
        fs::remove_dir_all(&final_dir)
            .map_err(|e| format!("cannot replace {}: {e}", final_dir.display()))?;
    }
    fs::rename(&unpacked, &final_dir)
        .map_err(|e| format!("cannot publish {}: {e}", final_dir.display()))?;

    atomic_symlink(&version, &slot_dir.join("current"))?;
    if slot == RuntimeSlot::Client {
        activate_client_integration(root)?;
    }
    println!(
        "Imported and activated {} -> {}/{version}",
        archive.file_name().unwrap_or_default().to_string_lossy(),
        slot.dir_name()
    );
    Ok(())
}

fn install_gui_archive(root: &Path, archive: &Path, version: &str) -> Result<(), String> {
    let client_current = root.join("client/current");
    if !client_current.is_dir() {
        return Err(
            "install `droidloom-client` before importing `droidloom-gui`".to_owned(),
        );
    }
    let temp = tempfile::tempdir().map_err(|e| e.to_string())?;
    extract_tar_zst(archive, temp.path())?;
    let gui_bin = temp.path().join("usr/bin/droidloom-gui");
    if !gui_bin.is_file() {
        return Err("droidloom-gui archive has no usr/bin/droidloom-gui".into());
    }
    let dst_bin = client_current.join("bin/droidloom-gui");
    fs::copy(&gui_bin, &dst_bin).map_err(|e| e.to_string())?;
    fs::set_permissions(&dst_bin, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;

    let data_home = xdg_dir("XDG_DATA_HOME", ".local/share")?;
    for rel in ["applications", "icons"] {
        let src = temp.path().join("usr/share").join(rel);
        if src.is_dir() {
            copy_dir_all(&src, &data_home.join(rel))?;
        }
    }
    activate_client_integration(root)?;
    println!("Imported droidloom-gui {version} into active user client");
    Ok(())
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let target = dst.join(entry.file_name());
        if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            copy_dir_all(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn switch_slot(root: &Path, slot: RuntimeSlot, version: &str) -> Result<(), String> {
    let slot_dir = root.join(slot.dir_name());
    let link = slot_dir.join("current");
    if version == "none" {
        if !slot.optional() {
            return Err(format!(
                "`{}` is required and cannot be set to `none`",
                slot.dir_name()
            ));
        }
        match fs::remove_file(&link) {
            Ok(()) => println!("Disabled optional slot `{}`.", slot.dir_name()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("Optional slot `{}` is already disabled.", slot.dir_name());
            }
            Err(e) => return Err(format!("cannot remove {}: {e}", link.display())),
        }
        return Ok(());
    }
    safe_version_label(version)?;
    let target = slot_dir.join(version);
    if !target.is_dir() {
        return Err(format!(
            "version `{version}` is not installed under {}",
            slot_dir.display()
        ));
    }
    atomic_symlink(version, &link)?;
    if slot == RuntimeSlot::Client {
        activate_client_integration(root)?;
    }
    println!(
        "Switched `{}` -> `{version}`. Run `droidloomctl restart` (or `systemctl --user restart droidloom.service`) to apply.",
        slot.dir_name()
    );
    Ok(())
}

fn installed_release_default() -> Result<String, String> {
    for candidate in [
        user_runtime_dir()
            .ok()
            .map(|r| r.join("client/current/share/package.json")),
        Some(PathBuf::from("/usr/share/droidloom/package.json")),
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(bytes) = fs::read(&candidate)
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
            && let (Some(ver), Some(rel)) = (val["version"].as_str(), val["release"].as_u64())
        {
            return Ok(format!("{ver}-{rel}"));
        }
    }
    Err("cannot determine installed Droidloom release; pass `--release <version-release>`".into())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn curl_download(url: &str, dst: &Path, expected_digest: Option<&str>) -> Result<(), String> {
    println!("Downloading {url} ...");
    let status = Command::new("curl")
        .args(["--fail", "--location", "--retry", "3", "--output"])
        .arg(dst)
        .arg(url)
        .status()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !status.success() {
        return Err(format!("download failed ({status}): {url}"));
    }
    if let Some(expected) = expected_digest.and_then(|d| d.strip_prefix("sha256:")) {
        let actual = sha256_file(dst)?;
        if actual != expected {
            let _ = fs::remove_file(dst);
            return Err(format!(
                "SHA-256 mismatch for {}: expected {expected}, got {actual}",
                dst.display()
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn pull_upstream(
    root: &Path,
    explicit_release: Option<&str>,
    repo: &str,
    gapps: bool,
    microg: bool,
    no_addon: bool,
    with_teto: bool,
    with_gui: bool,
) -> Result<(), String> {
    let arch = droidloom_contracts::TARGET_ARCHITECTURE.as_str();
    let release_ver = match explicit_release {
        Some(r) => r.to_owned(),
        None => installed_release_default()?,
    };
    let api_url = format!("https://api.github.com/repos/{repo}/releases/tags/packages");
    let output = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "-H",
            "Accept: application/vnd.github+json",
            &api_url,
        ])
        .output()
        .map_err(|e| format!("failed to query GitHub release metadata: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cannot fetch release metadata from {api_url}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let release: GithubRelease = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("invalid GitHub release JSON: {e}"))?;

    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let downloads = tempfile::Builder::new()
        .prefix(".pull-")
        .tempdir_in(root)
        .map_err(|e| e.to_string())?;

    // 1. Download & inspect `droidloom-image-<release>-<arch>.pkg.tar.zst` first
    // so we discover the exact `droidloom-base=<base_ver>` dependency it requires.
    let image_name = format!("droidloom-image-{release_ver}-{arch}.pkg.tar.zst");
    let image_asset = release
        .assets
        .iter()
        .find(|a| a.name == image_name)
        .ok_or_else(|| format!("release {repo}@packages has no asset {image_name}"))?;
    let image_file = downloads.path().join(&image_asset.name);
    curl_download(
        &image_asset.browser_download_url,
        &image_file,
        image_asset.digest.as_deref(),
    )?;
    let pkginfo = read_tar_member_text(&image_file, ".PKGINFO")
        .ok_or_else(|| format!("{image_name} contains no .PKGINFO"))?;
    let base_ver = parse_pkginfo_base_dep(&pkginfo).unwrap_or_else(|| release_ver.clone());

    // 2. Download `droidloom-base-<base_ver>-<arch>.pkg.tar.zst` if not already installed.
    let base_target = root.join("base").join(&base_ver);
    if base_target.join("usr/lib/droidloom/images/images/system.img").is_file()
        || base_target.join("images/system.img").is_file()
    {
        println!("Base {base_ver} is already installed locally; activating it without re-downloading.");
        atomic_symlink(&base_ver, &root.join("base/current"))?;
    } else {
        let base_name = format!("droidloom-base-{base_ver}-{arch}.pkg.tar.zst");
        let base_asset = release
            .assets
            .iter()
            .find(|a| a.name == base_name)
            .ok_or_else(|| format!("release {repo}@packages has no asset {base_name}"))?;
        let base_file = downloads.path().join(&base_asset.name);
        curl_download(
            &base_asset.browser_download_url,
            &base_file,
            base_asset.digest.as_deref(),
        )?;
        import_archive(root, &base_file)?;
    }

    // 3. Import the downloaded overlay (`droidloom-image`).
    import_archive(root, &image_file)?;

    // 4. Optional service add-on (`gapps` or `microg`), bound to `base_ver`'s pkgrel.
    let base_rel = base_ver
        .rsplit_once('-')
        .map_or(base_ver.as_str(), |(_, rel)| rel);
    if no_addon {
        switch_slot(root, RuntimeSlot::Addon, "none")?;
    } else if gapps || microg {
        let prefix = if gapps {
            "droidloom-gapps-"
        } else {
            "droidloom-microg-"
        };
        let suffix = format!("-{base_rel}-{arch}.pkg.tar.zst");
        let addon_asset = release
            .assets
            .iter()
            .find(|a| a.name.starts_with(prefix) && a.name.ends_with(&suffix))
            .ok_or_else(|| {
                format!("release {repo}@packages has no `{prefix}*{suffix}` matching base {base_ver}")
            })?;
        let addon_file = downloads.path().join(&addon_asset.name);
        curl_download(
            &addon_asset.browser_download_url,
            &addon_file,
            addon_asset.digest.as_deref(),
        )?;
        import_archive(root, &addon_file)?;
    }

    // 5. Optional standalone Teto archive (x86_64 only).
    if with_teto && arch == "x86_64" {
        let mut teto_assets: Vec<&GithubAsset> = release
            .assets
            .iter()
            .filter(|a| a.name.starts_with("teto-") && a.name.ends_with("-x86_64.tar.zst"))
            .collect();
        if let Some(teto_asset) = teto_assets.pop() {
            let teto_file = downloads.path().join(&teto_asset.name);
            curl_download(
                &teto_asset.browser_download_url,
                &teto_file,
                teto_asset.digest.as_deref(),
            )?;
            import_archive(root, &teto_file)?;
        }
    }

    // 6. Optional GUI window (`droidloom-gui`).
    if with_gui {
        let gui_name = format!("droidloom-gui-{release_ver}-{arch}.pkg.tar.zst");
        if let Some(gui_asset) = release.assets.iter().find(|a| a.name == gui_name) {
            let gui_file = downloads.path().join(&gui_asset.name);
            curl_download(
                &gui_asset.browser_download_url,
                &gui_file,
                gui_asset.digest.as_deref(),
            )?;
            import_archive(root, &gui_file)?;
        } else {
            eprintln!("Note: {gui_name} was not found in {repo}@packages; skipping GUI.");
        }
    }

    println!("External runtime is ready in {}. Start Droidloom with: droidloomctl start", root.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tar_zst(source_dir: &Path, archive: &Path) {
        let status = Command::new("tar")
            .args(["--zstd", "-cf"])
            .arg(archive)
            .arg("-C")
            .arg(source_dir)
            .arg(".")
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn imports_and_switches_base_overlay_teto_and_addons_cleanly() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("runtime");
        let work = temp.path().join("build");

        // 1. Base archive
        let base_src = work.join("base");
        fs::create_dir_all(base_src.join("usr/lib/droidloom/images/images")).unwrap();
        fs::write(
            base_src.join(".PKGINFO"),
            "pkgname = droidloom-base\npkgver = 0.1.0-75\n",
        )
        .unwrap();
        for name in ["system.img", "product.img", "system_ext.img"] {
            fs::write(
                base_src.join("usr/lib/droidloom/images/images").join(name),
                b"erofs",
            )
            .unwrap();
        }
        let base_archive = temp.path().join("droidloom-base.pkg.tar.zst");
        make_tar_zst(&base_src, &base_archive);
        import_archive(&root, &base_archive).unwrap();
        assert_eq!(
            slot_status(&root, RuntimeSlot::Base).active.as_deref(),
            Some("0.1.0-75")
        );

        // 2. Overlay archive
        let overlay_src = work.join("overlay");
        fs::create_dir_all(overlay_src.join("usr/lib/droidloom/images/images")).unwrap();
        fs::create_dir_all(overlay_src.join("usr/lib/droidloom/runtime/bin")).unwrap();
        fs::write(
            overlay_src.join(".PKGINFO"),
            "pkgname = droidloom-image\npkgver = 0.1.0-75\ndepend = droidloom-base=0.1.0-75\n",
        )
        .unwrap();
        fs::write(
            overlay_src.join("usr/lib/droidloom/images/images/vendor.raw.img"),
            b"ext4",
        )
        .unwrap();
        let overlay_archive = temp.path().join("droidloom-image.pkg.tar.zst");
        make_tar_zst(&overlay_src, &overlay_archive);
        import_archive(&root, &overlay_archive).unwrap();
        assert_eq!(
            slot_status(&root, RuntimeSlot::Overlay).active.as_deref(),
            Some("0.1.0-75")
        );

        // 3. Teto archive + disable/enable switch
        let teto_src = work.join("teto");
        fs::create_dir_all(teto_src.join("system/lib64")).unwrap();
        fs::write(
            teto_src.join("teto.json"),
            r#"{"commit":"18e25b04619a0000000000000000000000000000","target":"x86_64"}"#,
        )
        .unwrap();
        fs::write(
            teto_src.join("system/lib64/libberberis_arm64.so"),
            b"berberis",
        )
        .unwrap();
        let teto_archive = temp.path().join("teto.tar.zst");
        make_tar_zst(&teto_src, &teto_archive);
        import_archive(&root, &teto_archive).unwrap();
        assert_eq!(
            slot_status(&root, RuntimeSlot::Teto).active.as_deref(),
            Some("18e25b04619a")
        );

        switch_slot(&root, RuntimeSlot::Teto, "none").unwrap();
        assert_eq!(slot_status(&root, RuntimeSlot::Teto).active, None);
        switch_slot(&root, RuntimeSlot::Teto, "18e25b04619a").unwrap();
        assert_eq!(
            slot_status(&root, RuntimeSlot::Teto).active.as_deref(),
            Some("18e25b04619a")
        );
        // Required slot cannot be disabled
        assert!(switch_slot(&root, RuntimeSlot::Base, "none").is_err());
    }
}
