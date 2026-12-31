//! Dynamic resolution of user-owned external Android images, overlays, Teto
//! translator builds and GApps/microG add-ons below `~/.local/share/droidloom`.
//!
//! Security boundary:
//! - External runtime resolution is permitted **only** when `CellSpec::isolated_root`
//!   is `true`, so Android `init` and all cell processes execute inside an
//!   unprivileged user namespace (`1_900_000_000+`) and never as host `root`.
//! - Host `root` (`droidloomd` / `droidloom-supervisor`) only mounts resolved
//!   files and directories read-only with `nosuid` and `nodev`; it never
//!   executes or `dlopen`s any binary from the user's directory as host `root`.
//! - Every resolved file and ancestor (after canonicalizing top-level selector
//!   links and Bazzite/ostree `/home -> /var/home`) must be owned by `0` or
//!   `CellSpec::host_uid`, never world-writable, and never group-writable
//!   outside the owner's primary group.

use std::ffi::CStr;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::{AndroidFileOverride, CellSpec};

const PACKAGE_PREFIX: &str = "/usr/lib/droidloom";
const BASE_IMAGES: [&str; 3] = ["system.img", "product.img", "system_ext.img"];

/// Account home directory and primary group ID for `uid`.
pub fn host_account(uid: u32) -> Option<(PathBuf, u32)> {
    let mut buffer = vec![0u8; 16 * 1024];
    // SAFETY: zeroed passwd struct is valid input for getpwuid_r.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    // SAFETY: pointers and buffer stay valid for the duration of getpwuid_r.
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &mut entry,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut found,
        )
    };
    if status != 0 || found.is_null() || entry.pw_dir.is_null() {
        return None;
    }
    // SAFETY: getpwuid_r succeeded with a non-null NUL-terminated pw_dir.
    let home = unsafe { CStr::from_ptr(entry.pw_dir) }.to_str().ok()?;
    let home = PathBuf::from(home);
    (home.is_absolute() && home != Path::new("/")).then_some((home, entry.pw_gid))
}

/// Default external runtime root for `uid` (`~/.local/share/droidloom`).
pub fn default_root_for_uid(uid: u32) -> Result<(PathBuf, u32), String> {
    let (home, gid) = host_account(uid)
        .ok_or_else(|| format!("cannot resolve home directory for host UID {uid}"))?;
    Ok((home.join(".local/share/droidloom"), gid))
}

/// Verify that `canonical_path` and all of its ancestors are free of symlinks,
/// owned by `0` or `host_uid`, never world-writable, and never group-writable
/// except by `host_uid`'s own primary group (`host_gid`, for Fedora/Bazzite UPG).
pub fn check_trusted_ancestors(
    canonical_path: &Path,
    host_uid: u32,
    host_gid: Option<u32>,
) -> Result<(), String> {
    if !canonical_path.is_absolute() {
        return Err(format!(
            "external runtime path must be absolute: {}",
            canonical_path.display()
        ));
    }
    for ancestor in canonical_path.ancestors() {
        let meta = fs::symlink_metadata(ancestor)
            .map_err(|e| format!("cannot stat {}: {e}", ancestor.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "unexpected symlink in canonicalized runtime path: {}",
                ancestor.display()
            ));
        }
        let uid = meta.uid();
        let mode = meta.mode();
        if mode & 0o002 != 0 {
            return Err(format!(
                "refusing world-writable runtime path: {}",
                ancestor.display()
            ));
        }
        if uid == 0 {
            if mode & 0o020 != 0 {
                return Err(format!(
                    "refusing group-writable root directory in runtime path: {}",
                    ancestor.display()
                ));
            }
        } else if uid == host_uid {
            if mode & 0o020 != 0 && host_gid.is_none_or(|gid| meta.gid() != gid) {
                return Err(format!(
                    "refusing group-writable path {} owned by non-primary group {}",
                    ancestor.display(),
                    meta.gid()
                ));
            }
        } else {
            return Err(format!(
                "runtime path {} is owned by UID {uid} (expected 0 or {host_uid})",
                ancestor.display()
            ));
        }
    }
    Ok(())
}

/// Check an input file that may sit either under root-owned `/usr` or, when
/// `spec.external_runtime && spec.isolated_root`, under the cell owner's tree.
pub(crate) fn check_spec_trusted_file(path: &Path, spec: &CellSpec) -> Result<(), String> {
    if spec.external_runtime {
        if !spec.isolated_root {
            return Err("external_runtime requires isolated_root to be true".into());
        }
        let host_gid = host_account(spec.host_uid).map(|(_, gid)| gid);
        let canonical = fs::canonicalize(path)
            .map_err(|e| format!("cannot resolve {}: {e}", path.display()))?;
        check_trusted_ancestors(&canonical, spec.host_uid, host_gid)?;
        if !fs::metadata(&canonical)
            .map_err(|e| format!("cannot stat {}: {e}", canonical.display()))?
            .is_file()
        {
            return Err(format!("{} must be a regular file", canonical.display()));
        }
        return Ok(());
    }
    for entry in path.ancestors() {
        let meta =
            fs::symlink_metadata(entry).map_err(|e| format!("cannot stat {}: {e}", entry.display()))?;
        if meta.file_type().is_symlink() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(format!(
                "add-on path must be root-owned, without writable ancestors or symlinks: {}",
                entry.display()
            ));
        }
    }
    if !fs::metadata(path)
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?
        .is_file()
    {
        return Err("add-on input must be a regular file".into());
    }
    Ok(())
}

fn canonical_inside_root(
    root: &Path,
    candidate: &Path,
    host_uid: u32,
    host_gid: Option<u32>,
) -> Result<PathBuf, String> {
    let resolved = fs::canonicalize(candidate)
        .map_err(|e| format!("cannot resolve {}: {e}", candidate.display()))?;
    if !resolved.starts_with(root) {
        return Err(format!(
            "external runtime path {} escapes runtime root {}",
            candidate.display(),
            root.display()
        ));
    }
    check_trusted_ancestors(&resolved, host_uid, host_gid)?;
    Ok(resolved)
}

fn resolve_slot(
    root: &Path,
    slot: &str,
    required: bool,
    host_uid: u32,
    host_gid: Option<u32>,
) -> Result<Option<PathBuf>, String> {
    let current = root.join(slot).join("current");
    match fs::symlink_metadata(&current) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if required {
                return Err(format!(
                    "missing external runtime `{slot}` at {}; run `droidloomctl runtime pull` or `droidloomctl runtime import <archive>` first",
                    current.display()
                ));
            }
            return Ok(None);
        }
        Err(e) => return Err(format!("cannot inspect {}: {e}", current.display())),
    }
    let resolved = canonical_inside_root(root, &current, host_uid, host_gid)?;
    if !resolved.is_dir() {
        return Err(format!(
            "external runtime slot {} must resolve to a directory",
            current.display()
        ));
    }
    Ok(Some(resolved))
}

fn locate_base_image_dir(
    root: &Path,
    slot_dir: &Path,
    host_uid: u32,
    host_gid: Option<u32>,
) -> Result<PathBuf, String> {
    for candidate in [
        slot_dir.to_path_buf(),
        slot_dir.join("usr/lib/droidloom/images"),
    ] {
        if candidate.join("images/system.img").is_file() {
            let base_dir = canonical_inside_root(root, &candidate, host_uid, host_gid)?;
            for name in BASE_IMAGES {
                let img = canonical_inside_root(
                    root,
                    &base_dir.join("images").join(name),
                    host_uid,
                    host_gid,
                )?;
                if !img.is_file() {
                    return Err(format!("missing base image {}", img.display()));
                }
            }
            return Ok(base_dir);
        }
    }
    Err(format!(
        "external base directory {} does not contain images/{{system,product,system_ext}}.img",
        slot_dir.display()
    ))
}

fn locate_overlay_lib_dir(slot_dir: &Path) -> Result<PathBuf, String> {
    for candidate in [
        slot_dir.to_path_buf(),
        slot_dir.join("usr/lib/droidloom"),
    ] {
        if candidate.join("runtime").is_dir() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "external overlay directory {} does not contain a `runtime/` tree",
        slot_dir.display()
    ))
}

fn locate_vendor_image(
    root: &Path,
    overlay_lib: &Path,
    host_uid: u32,
    host_gid: Option<u32>,
) -> Result<PathBuf, String> {
    for relative in ["images/images/vendor.raw.img", "images/vendor.raw.img", "vendor.raw.img"] {
        let candidate = overlay_lib.join(relative);
        if candidate.is_file() {
            return canonical_inside_root(root, &candidate, host_uid, host_gid);
        }
    }
    Err(format!(
        "external overlay directory {} does not contain vendor.raw.img",
        overlay_lib.display()
    ))
}

fn map_overlay_path(
    root: &Path,
    overlay_lib: &Path,
    original: &Path,
    host_uid: u32,
    host_gid: Option<u32>,
) -> Result<PathBuf, String> {
    let candidate = if let Ok(rest) = original.strip_prefix("/usr/lib/droidloom/current") {
        overlay_lib.join("runtime").join(rest)
    } else if let Ok(rest) = original.strip_prefix(PACKAGE_PREFIX) {
        overlay_lib.join(rest)
    } else {
        original.to_path_buf()
    };
    canonical_inside_root(root, &candidate, host_uid, host_gid)
}

fn locate_teto_root(slot_dir: &Path) -> Result<PathBuf, String> {
    if slot_dir.join("system/lib64").is_dir() {
        return Ok(slot_dir.to_path_buf());
    }
    let entries = fs::read_dir(slot_dir)
        .map_err(|e| format!("cannot read Teto directory {}: {e}", slot_dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && path.join("system/lib64").is_dir() {
            return Ok(path);
        }
    }
    Err(format!(
        "external Teto directory {} does not contain system/lib64",
        slot_dir.display()
    ))
}

fn collect_teto_overrides(
    root: &Path,
    slot_dir: &Path,
    host_uid: u32,
    host_gid: Option<u32>,
) -> Result<Vec<AndroidFileOverride>, String> {
    let teto_root = locate_teto_root(slot_dir)?;
    let metadata_file = teto_root.join("teto.json");
    if metadata_file.is_file() {
        let checked = canonical_inside_root(root, &metadata_file, host_uid, host_gid)?;
        let meta: serde_json::Value = serde_json::from_slice(
            &fs::read(&checked)
                .map_err(|e| format!("cannot read {}: {e}", checked.display()))?,
        )
        .map_err(|e| format!("invalid JSON in {}: {e}", checked.display()))?;
        if let Some(target) = meta.get("target").and_then(serde_json::Value::as_str)
            && target != droidloom_contracts::TARGET_ARCHITECTURE.as_str()
        {
            return Err(format!(
                "external Teto archive targets {target}, but this runtime is {}",
                droidloom_contracts::TARGET_ARCHITECTURE.as_str()
            ));
        }
    }

    let mut overrides = Vec::new();
    let lib64 = teto_root.join("system/lib64");
    let mut libs: Vec<PathBuf> = fs::read_dir(&lib64)
        .map_err(|e| format!("cannot read {}: {e}", lib64.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.starts_with("libberberis_") && name.ends_with(".so"))
        })
        .collect();
    libs.sort();
    if libs.is_empty() {
        return Err(format!(
            "external Teto directory {} contains no libberberis_*.so libraries",
            lib64.display()
        ));
    }
    for lib in libs {
        let file_name = lib
            .file_name()
            .ok_or_else(|| "invalid Teto library filename".to_owned())?;
        let source = canonical_inside_root(root, &lib, host_uid, host_gid)?;
        overrides.push(AndroidFileOverride {
            source,
            target: Path::new("/system/lib64").join(file_name),
            only_with: None,
        });
    }
    for (relative, target) in [
        ("system/lib64/arm64", "/system/lib64/arm64"),
        ("system/bin/arm64", "/system/bin/arm64"),
        ("system/etc/ld.config.arm64.txt", "/system/etc/ld.config.arm64.txt"),
    ] {
        let candidate = teto_root.join(relative);
        if candidate.exists() {
            let source = canonical_inside_root(root, &candidate, host_uid, host_gid)?;
            overrides.push(AndroidFileOverride {
                source,
                target: PathBuf::from(target),
                only_with: None,
            });
        }
    }
    Ok(overrides)
}

fn locate_addon_dir(
    root: &Path,
    slot_dir: &Path,
    host_uid: u32,
    host_gid: Option<u32>,
) -> Result<PathBuf, String> {
    for candidate in [
        slot_dir.to_path_buf(),
        slot_dir.join("usr/lib/droidloom/addons/gapps"),
        slot_dir.join("usr/lib/droidloom/addons/microg"),
    ] {
        if candidate.join("manifest.json").is_file() {
            let addon = canonical_inside_root(root, &candidate, host_uid, host_gid)?;
            let _ = canonical_inside_root(root, &addon.join("manifest.json"), host_uid, host_gid)?;
            return Ok(addon);
        }
    }
    Err(format!(
        "external add-on directory {} does not contain manifest.json",
        slot_dir.display()
    ))
}

fn fresh_storage(data_dir: &Path) -> bool {
    fs::read_dir(data_dir.join("data")).map_or(true, |mut entries| entries.next().is_none())
}

/// Resolve an external-runtime `CellSpec` into concrete, canonicalized host
/// paths for the cell owner's active `base`, `overlay`, optional `teto` and
/// optional `addons` (`gapps` / `microg`).
///
/// Calling this function on an unmodified non-external `CellSpec` returns a
/// clone unchanged. Calling it repeatedly on an already-resolved external
/// `CellSpec` is idempotent.
pub fn resolve(spec: &CellSpec) -> Result<CellSpec, String> {
    spec.validate().map_err(|e| e.to_string())?;
    if !spec.external_runtime {
        return Ok(spec.clone());
    }
    if !spec.isolated_root {
        return Err("external_runtime requires isolated_root to be true".into());
    }

    let (default_root, detected_gid) = match host_account(spec.host_uid) {
        Some((home, gid)) => (Some(home.join(".local/share/droidloom")), Some(gid)),
        None => (None, None),
    };
    let raw_root = match (&spec.external_runtime_dir, default_root) {
        (Some(explicit), _) => explicit.clone(),
        (None, Some(default_path)) => default_path,
        (None, None) => {
            return Err(format!(
                "cannot resolve home directory for host UID {}; set external_runtime_dir explicitly",
                spec.host_uid
            ));
        }
    };

    let root = fs::canonicalize(&raw_root).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!(
                "external runtime directory {} is not set up yet; run `droidloomctl runtime pull` or `droidloomctl runtime import <archive>` first",
                raw_root.display()
            )
        } else {
            format!("cannot resolve external runtime directory {}: {e}", raw_root.display())
        }
    })?;
    check_trusted_ancestors(&root, spec.host_uid, detected_gid)?;

    let base_slot = resolve_slot(&root, "base", true, spec.host_uid, detected_gid)?
        .expect("required slot returned None");
    let overlay_slot = resolve_slot(&root, "overlay", true, spec.host_uid, detected_gid)?
        .expect("required slot returned None");
    let teto_slot = resolve_slot(&root, "teto", false, spec.host_uid, detected_gid)?;
    let addon_slot = resolve_slot(&root, "addons", false, spec.host_uid, detected_gid)?;

    let mut resolved = spec.clone();
    resolved.external_runtime_dir = Some(root.clone());
    resolved.image_dir = locate_base_image_dir(&root, &base_slot, spec.host_uid, detected_gid)?;

    let overlay_lib = locate_overlay_lib_dir(&overlay_slot)?;
    resolved.vendor_image =
        locate_vendor_image(&root, &overlay_lib, spec.host_uid, detected_gid)?;
    if let Some(init) = &spec.android_init {
        resolved.android_init = Some(map_overlay_path(
            &root,
            &overlay_lib,
            init,
            spec.host_uid,
            detected_gid,
        )?);
    }

    let mut mapped_overrides = Vec::with_capacity(spec.android_file_overrides.len());
    for entry in &spec.android_file_overrides {
        if entry.only_with == Some(crate::Choice::HostContacts) && !spec.host_contacts {
            // Skip ContactsProvider when disabled so an absent optional file
            // does not block boot; keep it mapped if it exists on disk.
            if let Ok(mapped) =
                map_overlay_path(&root, &overlay_lib, &entry.source, spec.host_uid, detected_gid)
            {
                mapped_overrides.push(AndroidFileOverride {
                    source: mapped,
                    target: entry.target.clone(),
                    only_with: entry.only_with,
                });
            }
            continue;
        }
        mapped_overrides.push(AndroidFileOverride {
            source: map_overlay_path(
                &root,
                &overlay_lib,
                &entry.source,
                spec.host_uid,
                detected_gid,
            )?,
            target: entry.target.clone(),
            only_with: entry.only_with,
        });
    }

    if let Some(teto_dir) = teto_slot {
        for teto_override in collect_teto_overrides(&root, &teto_dir, spec.host_uid, detected_gid)?
        {
            if let Some(existing) = mapped_overrides
                .iter_mut()
                .find(|item| item.target == teto_override.target)
            {
                *existing = teto_override;
            } else {
                mapped_overrides.push(teto_override);
            }
        }
    }
    resolved.android_file_overrides = mapped_overrides;

    let mut mapped_dirs = Vec::with_capacity(spec.android_runtime_directories.len());
    for directory in &spec.android_runtime_directories {
        mapped_dirs.push(crate::AndroidRuntimeDirectory {
            source: map_overlay_path(
                &root,
                &overlay_lib,
                &directory.source,
                spec.host_uid,
                detected_gid,
            )?,
            target: directory.target.clone(),
        });
    }
    resolved.android_runtime_directories = mapped_dirs;

    let is_fresh = fresh_storage(&resolved.data_dir);
    let recorded = crate::gapps::storage_variant(&resolved.data_dir);
    match addon_slot {
        Some(slot_dir) => {
            let addon_dir = locate_addon_dir(&root, &slot_dir, spec.host_uid, detected_gid)?;
            let selected = crate::gapps::variant_of_dir(&addon_dir);
            if is_fresh || recorded == Some(selected) {
                resolved.gapps_dir = Some(addon_dir);
            } else if let Some(previous) = recorded {
                return Err(format!(
                    "Android storage at {} started with {}, but external runtime selects {}. Run `droidloomctl reset-data` to start over with {}, or switch add-on back",
                    resolved.data_dir.display(),
                    previous.label(),
                    selected.label(),
                    selected.label(),
                ));
            } else {
                eprintln!(
                    "droidloom-supervisor: {} is active in external runtime, but Android already initialized {} without it; run `droidloomctl reset-data` to enable {}",
                    selected.label(),
                    resolved.data_dir.display(),
                    selected.label()
                );
                resolved.gapps_dir = None;
            }
        }
        None => {
            if let Some(previous) = recorded {
                return Err(format!(
                    "Android storage at {} started with {}, which is not active in {}/addons/current. Activate {} or run `droidloomctl reset-data` to start without it",
                    resolved.data_dir.display(),
                    previous.label(),
                    root.display(),
                    previous.package_name(),
                ));
            }
            resolved.gapps_dir = None;
        }
    }

    resolved.validate().map_err(|e| e.to_string())?;
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IdRange;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn sample_spec(uid: u32, root: &Path, data_dir: &Path) -> CellSpec {
        CellSpec {
            host_uid: uid,
            subordinate_uids: IdRange {
                start: 100_000,
                count: 100_000,
            },
            subordinate_gids: IdRange {
                start: 100_000,
                count: 100_000,
            },
            image_dir: "/usr/lib/droidloom/images".into(),
            gapps_dir: None,
            vendor_image: "/usr/lib/droidloom/images/images/vendor.raw.img".into(),
            android_init: Some("/usr/lib/droidloom/current/bin/droidloom-android-init".into()),
            android_file_overrides: vec![
                AndroidFileOverride {
                    source: "/usr/lib/droidloom/current/lib64/libgui.so".into(),
                    target: "/system/lib64/libgui.so".into(),
                    only_with: None,
                },
                AndroidFileOverride {
                    source: "/usr/lib/droidloom/storage/vold".into(),
                    target: "/system/bin/vold".into(),
                    only_with: None,
                },
            ],
            android_runtime_directories: vec![crate::AndroidRuntimeDirectory {
                source: "/usr/lib/droidloom/current/ime".into(),
                target: "/droidloom/ime".into(),
            }],
            shared_storage_directories: Vec::new(),
            share_user_folders: false,
            isolated_root: true,
            external_runtime: true,
            external_runtime_dir: Some(root.to_path_buf()),
            host_contacts: false,
            data_dir: data_dir.to_path_buf(),
            runtime_dir: "/run/droidloom/cells/u1000".into(),
            gpu: crate::host_gpu::GpuChoice::Auto,
            render_node: "/dev/dri/renderD128".into(),
            graphics_backend: crate::GraphicsBackend::Drm,
            denial_socket: "/run/user/1000/droidloom/native-bridge.sock".into(),
        }
    }

    #[test]
    fn resolves_external_base_overlay_and_teto_across_bazzite_style_home_symlink() {
        // SAFETY: getuid/getgid have no preconditions.
        let uid = unsafe { libc::getuid() };
        let base_tmp = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/ext-rt-test");
        fs::create_dir_all(&base_tmp).unwrap();
        let base_tmp = base_tmp.canonicalize().unwrap();
        fs::set_permissions(&base_tmp, fs::Permissions::from_mode(0o755)).unwrap();
        let temp = tempfile::tempdir_in(&base_tmp).unwrap();
        // Simulate Bazzite `/home -> var/home` symlink layout!
        let var_home = temp.path().join("var/home/user");
        fs::create_dir_all(&var_home).unwrap();
        symlink("var/home", temp.path().join("home")).unwrap();
        let symlinked_runtime = temp.path().join("home/user/.local/share/droidloom");
        let real_runtime = var_home.join(".local/share/droidloom");
        fs::create_dir_all(&real_runtime).unwrap();

        // Populate base
        let base_v1 = real_runtime.join("base/0.1.0-75/images");
        fs::create_dir_all(&base_v1).unwrap();
        for img in BASE_IMAGES {
            fs::write(base_v1.join(img), b"erofs").unwrap();
        }
        symlink("0.1.0-75", real_runtime.join("base/current")).unwrap();

        // Populate overlay (raw upstream package layout `usr/lib/droidloom/...`)
        let overlay_v1 = real_runtime.join("overlay/0.1.0-75/usr/lib/droidloom");
        fs::create_dir_all(overlay_v1.join("images/images")).unwrap();
        fs::create_dir_all(overlay_v1.join("runtime/bin")).unwrap();
        fs::create_dir_all(overlay_v1.join("runtime/lib64")).unwrap();
        fs::create_dir_all(overlay_v1.join("runtime/ime")).unwrap();
        fs::create_dir_all(overlay_v1.join("storage")).unwrap();
        fs::write(overlay_v1.join("images/images/vendor.raw.img"), b"ext4").unwrap();
        fs::write(overlay_v1.join("runtime/bin/droidloom-android-init"), b"init").unwrap();
        fs::write(overlay_v1.join("runtime/lib64/libgui.so"), b"libgui").unwrap();
        fs::write(overlay_v1.join("storage/vold"), b"vold").unwrap();
        symlink("0.1.0-75", real_runtime.join("overlay/current")).unwrap();

        // Populate external Teto archive layout
        let teto_v1 = real_runtime.join("teto/18e25b04619a/teto-top");
        fs::create_dir_all(teto_v1.join("system/lib64/arm64")).unwrap();
        fs::create_dir_all(teto_v1.join("system/bin/arm64")).unwrap();
        fs::create_dir_all(teto_v1.join("system/etc")).unwrap();
        fs::write(
            teto_v1.join("system/lib64/libberberis_arm64.so"),
            b"berberis",
        )
        .unwrap();
        fs::write(teto_v1.join("system/lib64/arm64/libc.so"), b"bionic").unwrap();
        fs::write(teto_v1.join("system/bin/arm64/linker64"), b"linker").unwrap();
        fs::write(teto_v1.join("system/etc/ld.config.arm64.txt"), b"cfg").unwrap();
        symlink("18e25b04619a", real_runtime.join("teto/current")).unwrap();

        let data_dir = temp.path().join("data");
        fs::create_dir_all(data_dir.join("data")).unwrap();

        let spec = sample_spec(uid, &symlinked_runtime, &data_dir);
        let resolved = resolve(&spec).unwrap();

        // Canonicalized past `home -> var/home` so no ancestor is a symlink
        assert!(resolved.image_dir.starts_with(&var_home));
        assert!(resolved.vendor_image.ends_with("vendor.raw.img"));
        assert!(
            resolved
                .android_init
                .as_ref()
                .unwrap()
                .ends_with("runtime/bin/droidloom-android-init")
        );
        assert!(
            resolved
                .android_file_overrides
                .iter()
                .any(|o| o.target == Path::new("/system/lib64/libberberis_arm64.so"))
        );
        assert!(
            resolved
                .android_file_overrides
                .iter()
                .any(|o| o.target == Path::new("/system/lib64/arm64"))
        );

        // Idempotency check
        assert_eq!(resolve(&resolved).unwrap(), resolved);
    }

    #[test]
    fn refuses_external_runtime_without_isolated_root_or_world_writable_dir() {
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        let mut spec = sample_spec(uid, temp.path(), &data_dir);
        spec.isolated_root = false;
        assert!(
            resolve(&spec)
                .unwrap_err()
                .contains("external_runtime requires isolated_root")
        );

        spec.isolated_root = true;
        let world_writable = temp.path().join("unsafe-rt");
        fs::create_dir_all(&world_writable).unwrap();
        fs::set_permissions(&world_writable, fs::Permissions::from_mode(0o777)).unwrap();
        spec.external_runtime_dir = Some(world_writable);
        assert!(
            resolve(&spec)
                .unwrap_err()
                .contains("world-writable")
        );
    }
}
