//! Split Bazzite / immutable-OS packaging:
//! 1. `droidloom-host-shim-<ver>-<rel>.fedora.x86_64.rpm` (< 5 MB, RPM v4 for
//!    `rpm-ostree`): privileged cell daemon (`droidloomd` + `droidloom-supervisor`),
//!    package setup helper, SELinux CIL module, Polkit policies, udev and
//!    `modules-load.d` rules, and the unprivileged `/usr/bin/droidloomctl`
//!    forwarding launcher.
//! 2. `droidloom-client-<ver>-<rel>-x86_64.tar.zst`: unprivileged user-space
//!    Wayland presenter, audio/GPU/devices brokers, application catalog, full
//!    `droidloomctl` CLI, and `systemd --user` units running from
//!    `~/.local/share/droidloom/client/current/`.

use super::{Architecture, Result, Version, base::sha256, compiler_cpus, repository, require_user, run};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

const GLIBC_MAX_MINOR: u32 = 39;
const HELPER_PATH: &str = "/usr/lib/droidloom/droidloom-package-helper";

const RPM_REQUIRES: &str = "glibc >= 2.39, libgcc_s.so.1()(64bit), libgbm.so.1()(64bit), \
libdrm.so.2()(64bit), libwayland-client.so.0()(64bit), libxkbcommon.so.0()(64bit), \
libpipewire-0.3.so.0()(64bit), libvulkan.so.1()(64bit), pipewire, systemd, polkit, \
/usr/bin/pkexec, util-linux, e2fsprogs, iproute, nftables, (iptables-nft or iptables), \
android-tools, kmod, tar, zstd";
const RPM_RECOMMENDS: &str = "wireplumber, mesa-vulkan-drivers";
const RPM_SUGGESTS: &str = "iptables-nft";

const HOST_CRATES: [&str; 8] = [
    "droidloom-supervisor",
    "droidloom-package-support",
    "droidloom-wayland",
    "droidloom-applications",
    "droidloom-audio",
    "droidloom-gpu-server",
    "droidloom-devices",
    "droidloom-doctor",
];

const CLIENT_BINARIES: [&str; 7] = [
    "droidloomctl",
    "droidloom-wayland",
    "droidloom-applications",
    "droidloom-audio",
    "droidloom-gpu-server",
    "droidloom-devices",
    "droidloom-doctor",
];

const USER_UNIT_FILES: [&str; 8] = [
    "droidloom-applications.service",
    "droidloom-audio.service",
    "droidloom-audio.socket",
    "droidloom-devices.service",
    "droidloom-devices.socket",
    "droidloom-gpu.service",
    "droidloom-gpu.socket",
    "droidloom-recovery.service",
];

/// Rewrite `/usr/bin/droidloom*` and `/usr/lib/environment.d/60-droidloom.conf`
/// in a `systemd --user` unit to point at `%h/.local/share/droidloom/client/current/`,
/// while preserving `/usr/bin/systemctl` and all other host paths.
pub(crate) fn rewrite_user_unit(unit_text: &str) -> String {
    unit_text
        .replace(
            "/usr/bin/droidloom",
            "%h/.local/share/droidloom/client/current/bin/droidloom",
        )
        .replace(
            "/usr/lib/environment.d/60-droidloom.conf",
            "%h/.local/share/droidloom/client/current/share/environment.d/60-droidloom.conf",
        )
}

/// Produce the external-runtime `cell-template.json` packaged inside
/// `droidloom-host-shim`.
pub(crate) fn external_cell_template(mut template: Value) -> Value {
    template["image_dir"] = json!("/usr/lib/droidloom/images");
    template["vendor_image"] = json!("/usr/lib/droidloom/images/images/vendor.raw.img");
    template["isolated_root"] = json!(true);
    template["external_runtime"] = json!(true);
    if let Some(obj) = template.as_object_mut() {
        for key in [
            "host_uid",
            "render_node",
            "data_dir",
            "runtime_dir",
            "denial_socket",
            "gapps_dir",
        ] {
            obj.remove(key);
        }
    }
    template["shared_storage_directories"] = json!([]);
    template
}

fn newest_glibc(symbols: &str) -> u32 {
    symbols
        .split("GLIBC_2.")
        .skip(1)
        .filter_map(|rest| {
            let digits = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            rest[..digits].parse().ok()
        })
        .max()
        .unwrap_or(0)
}

fn check_binary_glibc(binary: &Path) -> Result<()> {
    let output = Command::new("objdump").arg("-T").arg(binary).output()?;
    if !output.status.success() {
        return Err(format!("cannot inspect dynamic symbols of {}", binary.display()).into());
    }
    let needed = newest_glibc(&String::from_utf8_lossy(&output.stdout));
    if needed > GLIBC_MAX_MINOR {
        return Err(format!(
            "{} requires GLIBC_2.{needed} (maximum allowed is 2.{GLIBC_MAX_MINOR})",
            binary.display()
        )
        .into());
    }
    Ok(())
}

fn install_file(src: &Path, dst: &Path, mode: u32) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(src, dst)?;
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn write_file(dst: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(dst, bytes)?;
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
    Ok(())
}

const SPLIT_REVISION: u32 = 1;

fn shim_rpm_spec(version: &Version, split_rel: &str, staged_root: &Path) -> String {
    let stop = format!("[ ! -x {HELPER_PATH} ] || {HELPER_PATH} before-upgrade\n");
    let configure = format!("[ ! -x {HELPER_PATH} ] || {HELPER_PATH} after-install\n");
    format!(
        "Name: droidloom-host-shim\n\
         Version: {ver}\n\
         Release: {rel}\n\
         Summary: Thin privileged system shim for Droidloom external user-space runtime\n\
         License: GPL-3.0-or-later\n\
         URL: https://github.com/wilksu/droidloom\n\
         AutoReqProv: no\n\
         Conflicts: droidloom-runtime\n\
         Requires: {RPM_REQUIRES}\n\
         Recommends: {RPM_RECOMMENDS}\n\
         Suggests: {RPM_SUGGESTS}\n\n\
         %description\n\
         Thin system-layer base (SELinux module, udev/polkit/modules-load rules, and\n\
         isolated-root cell daemon) allowing Droidloom's Wayland client, Teto ARM64\n\
         translator, and Android 17 images to live and hot-update inside\n\
         ~/.local/share/droidloom without rpm-ostree reboots.\n\n\
         %install\n\
         mkdir -p %{{buildroot}}\n\
         cp -a '{root}/.' %{{buildroot}}/\n\
         cd %{{buildroot}}\n\
         find . -mindepth 1 \\( ! -type d -o -path '*/droidloom*' \\) -printf '%%y %%P\\n' \
         | sed -e 's|^d |%%dir /|' -e 's|^[^%%] /*|/|' -e 's|^/etc/|%%config(noreplace) /etc/|' \
         >%{{_topdir}}/files\n\n\
         %files -f %{{_topdir}}/files\n\
         %defattr(-,root,root,-)\n\n\
         %pre\n\
         {stop}\n\
         %preun\n\
         [ \"$1\" -ne 0 ] || {HELPER_PATH} before-remove\n\n\
         %postun\n\
         if [ \"$1\" -eq 0 ] && command -v semodule >/dev/null; then\n\
           semodule -X 200 -r droidloom >/dev/null 2>&1 || :\n\
         fi\n\n\
         %posttrans\n\
         if command -v semodule >/dev/null; then\n\
           semodule -X 200 -i /usr/share/selinux/packages/droidloom.cil || :\n\
         fi\n\
         {configure}",
        ver = version.version,
        rel = split_rel,
        root = staged_root.display(),
    )
}

/// Compile all host Rust binaries and produce:
/// - `droidloom-host-shim-<ver>-<rel>.fedora.x86_64.rpm`
/// - `droidloom-client-<ver>-<rel>-x86_64.tar.zst`
/// - `SHA256SUMS`
pub fn build(
    explicit_source: Option<PathBuf>,
    explicit_jobs: Option<usize>,
    output: &Path,
) -> Result<()> {
    require_user()?;
    let repo = repository(explicit_source)?;
    let cpus = compiler_cpus()?;
    let jobs = explicit_jobs.unwrap_or(cpus.len()).clamp(1, cpus.len());
    let version = Version::read(&repo, Architecture::X86_64)?;
    let split_rel = format!("{}.{SPLIT_REVISION}", version.release);

    fs::create_dir_all(output)?;
    let output = output.canonicalize()?;

    let mut cargo = Command::new("cargo");
    cargo
        .current_dir(&repo)
        .args(["build", "--locked", "--release", "--jobs"])
        .arg(jobs.to_string());
    for pkg in HOST_CRATES {
        cargo.arg("-p").arg(pkg);
    }
    run(&mut cargo)?;

    let target_release = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.join("target"))
        .join("release");

    // Verify GLIBC symbol floor on every produced binary.
    for bin in [
        "droidloomd",
        "droidloom-supervisor",
        "droidloom-shim-ctl",
        "droidloom-package-helper",
    ]
    .into_iter()
    .chain(CLIENT_BINARIES)
    {
        check_binary_glibc(&target_release.join(bin))?;
    }

    let pkg_identity = json!({
        "version": version.version,
        "release": version.release,
        "split_release": split_rel,
        "architecture": version.architecture,
        "split_runtime": true,
    });

    let work = tempfile::Builder::new().prefix("split-build-").tempdir()?;

    // 1. Stage & build `droidloom-host-shim-<ver>-<rel>.fedora.x86_64.rpm`
    let shim_root = work.path().join("shim-root");
    install_file(
        &target_release.join("droidloomd"),
        &shim_root.join("usr/bin/droidloomd"),
        0o755,
    )?;
    install_file(
        &target_release.join("droidloom-supervisor"),
        &shim_root.join("usr/bin/droidloom-supervisor"),
        0o755,
    )?;
    install_file(
        &target_release.join("droidloom-shim-ctl"),
        &shim_root.join("usr/bin/droidloomctl"),
        0o755,
    )?;
    install_file(
        &target_release.join("droidloom-package-helper"),
        &shim_root.join("usr/lib/droidloom/droidloom-package-helper"),
        0o755,
    )?;
    install_file(
        &repo.join("packaging/systemd/system/droidloomd.service"),
        &shim_root.join("usr/lib/systemd/system/droidloomd.service"),
        0o644,
    )?;
    install_file(
        &repo.join("packaging/arch/70-droidloom.rules"),
        &shim_root.join("usr/lib/udev/rules.d/70-droidloom.rules"),
        0o644,
    )?;
    install_file(
        &repo.join("packaging/modules-load.d/droidloom.conf"),
        &shim_root.join("usr/lib/modules-load.d/droidloom.conf"),
        0o644,
    )?;
    install_file(
        &repo.join("packaging/arch/org.droidloom.setup.policy"),
        &shim_root.join("usr/share/polkit-1/actions/org.droidloom.setup.policy"),
        0o644,
    )?;
    install_file(
        &repo.join("packaging/org.droidloom.confirm-credential.policy"),
        &shim_root.join("usr/share/polkit-1/actions/org.droidloom.confirm-credential.policy"),
        0o644,
    )?;
    install_file(
        &repo.join("packaging/fedora/droidloom.cil"),
        &shim_root.join("usr/share/selinux/packages/droidloom.cil"),
        0o644,
    )?;
    install_file(
        &repo.join("LICENSE"),
        &shim_root.join("usr/share/licenses/droidloom-host-shim/LICENSE"),
        0o644,
    )?;
    install_file(
        &repo.join("THIRD_PARTY.md"),
        &shim_root.join("usr/share/licenses/droidloom-host-shim/THIRD_PARTY.md"),
        0o644,
    )?;

    let raw_template: Value = serde_json::from_slice(&fs::read(
        repo.join("packaging/cell-spec-x86_64-u1000.json"),
    )?)?;
    write_file(
        &shim_root.join("usr/share/droidloom/cell-template.json"),
        &serde_json::to_vec_pretty(&external_cell_template(raw_template))?,
        0o644,
    )?;
    write_file(
        &shim_root.join("usr/share/droidloom/package.json"),
        &serde_json::to_vec_pretty(&pkg_identity)?,
        0o644,
    )?;

    let rpm_top = work.path().join("rpmbuild");
    fs::create_dir_all(&rpm_top)?;
    let spec_file = rpm_top.join("droidloom-host-shim.spec");
    fs::write(&spec_file, shim_rpm_spec(&version, &split_rel, &shim_root))?;

    let rpm_name = format!(
        "droidloom-host-shim-{}-{}.fedora.x86_64.rpm",
        version.version, split_rel
    );
    let define = |k: &str, v: &str| ["--define".to_owned(), format!("{k} {v}")];
    run(Command::new("rpmbuild")
        .env("SOURCE_DATE_EPOCH", "1767225600")
        .args(["-bb", "--target", "x86_64"])
        .args(define("_topdir", &rpm_top.display().to_string()))
        .args(define("_tmppath", &rpm_top.display().to_string()))
        .args(define("__os_install_post", "%{nil}"))
        .args(define("debug_package", "%{nil}"))
        .args(define("_build_id_links", "none"))
        .args(define("_binary_payload", "w9T0.zstdio"))
        // rpm-ostree (Bazzite / Silverblue) requires RPM v4 format!
        .args(define("_rpmformat", "4"))
        .args(define("use_source_date_epoch_as_buildtime", "1"))
        .args(define("_rpmdir", &output.display().to_string()))
        .args(define("_rpmfilename", &rpm_name))
        .arg(&spec_file))?;

    // 2. Stage & archive `droidloom-client-<ver>-<rel>-x86_64.tar.zst`
    let client_root = work.path().join("client-root");
    fs::create_dir_all(&client_root)?;
    for bin in CLIENT_BINARIES {
        install_file(
            &target_release.join(bin),
            &client_root.join("bin").join(bin),
            0o755,
        )?;
    }

    let main_unit = fs::read_to_string(repo.join("packaging/arch/droidloom.service"))?;
    write_file(
        &client_root.join("systemd/user/droidloom.service"),
        rewrite_user_unit(&main_unit).as_bytes(),
        0o644,
    )?;
    for unit_name in USER_UNIT_FILES {
        let content = fs::read_to_string(repo.join("packaging/systemd/user").join(unit_name))?;
        write_file(
            &client_root.join("systemd/user").join(unit_name),
            rewrite_user_unit(&content).as_bytes(),
            0o644,
        )?;
    }

    if let Ok(gui_bin) = std::env::var("DROIDLOOM_SPLIT_GUI_BIN") {
        let gui_path = PathBuf::from(&gui_bin);
        if !gui_path.is_file() {
            return Err(format!("DROIDLOOM_SPLIT_GUI_BIN does not exist: {gui_bin}").into());
        }
        install_file(&gui_path, &client_root.join("bin/droidloom-gui"), 0o755)?;
        install_file(
            &repo.join("gui/org.droidloom.Droidloom.desktop"),
            &client_root.join("share/applications/org.droidloom.Droidloom.desktop"),
            0o644,
        )?;
    }

    install_file(
        &repo.join("packaging/environment.d/60-droidloom.conf"),
        &client_root.join("share/environment.d/60-droidloom.conf"),
        0o644,
    )?;
    let install_apk_desktop = fs::read_to_string(repo.join("packaging/arch/droidloom-install-apk.desktop"))?
        .replace(
            "Name=Install in Android\n",
            "Name=Install in Android\nName[zh_CN]=安装到 Android (Droidloom)\n",
        )
        .replace(
            "TryExec=droidloomctl\n",
            "TryExec=/usr/bin/droidloomctl\n",
        )
        .replace(
            "Exec=droidloomctl install --notify %f\n",
            "Exec=/usr/bin/droidloomctl install --notify %f\n",
        );
    write_file(
        &client_root.join("share/applications/droidloom-install-apk.desktop"),
        install_apk_desktop.as_bytes(),
        0o644,
    )?;
    let kde_servicemenu = "\
[Desktop Entry]
Type=Service
MimeType=application/vnd.android.package-archive;
Actions=installInAndroid
X-KDE-Priority=TopLevel

[Desktop Action installInAndroid]
Name=Install in Android (Droidloom)
Name[zh_CN]=安装到 Android (Droidloom)
Icon=application-vnd.android.package-archive
Exec=/usr/bin/droidloomctl install --notify %f
";
    write_file(
        &client_root.join("share/kio/servicemenus/droidloom-install-apk.desktop"),
        kde_servicemenu.as_bytes(),
        0o755,
    )?;
    install_file(
        &repo.join("packaging/arch/droidloom.directory"),
        &client_root.join("share/desktop-directories/droidloom.directory"),
        0o644,
    )?;
    install_file(
        &repo.join("packaging/arch/droidloom.menu"),
        &client_root.join("share/menus/applications-merged/droidloom.menu"),
        0o644,
    )?;
    install_file(
        &repo.join("LICENSE"),
        &client_root.join("share/licenses/LICENSE"),
        0o644,
    )?;
    install_file(
        &repo.join("THIRD_PARTY.md"),
        &client_root.join("share/licenses/THIRD_PARTY.md"),
        0o644,
    )?;
    write_file(
        &client_root.join("share/package.json"),
        &serde_json::to_vec_pretty(&pkg_identity)?,
        0o644,
    )?;
    let rel_str = format!("{}-{split_rel}", version.version);
    write_file(
        &client_root.join("client-manifest.json"),
        &serde_json::to_vec_pretty(&json!({
            "name": "droidloom-client",
            "version": rel_str,
            "architecture": version.architecture,
        }))?,
        0o644,
    )?;

    let client_name = format!(
        "droidloom-client-{}-{split_rel}-x86_64.tar.zst",
        version.version
    );
    let client_archive = output.join(&client_name);
    run(Command::new("tar")
        .args([
            "--sort=name",
            "--mtime=@1767225600",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "--mode=u+rwX,go+rX,go-w",
            "--format=gnu",
            "--use-compress-program=zstd -19 --no-progress",
            "-cf",
        ])
        .arg(&client_archive)
        .arg("-C")
        .arg(&client_root)
        .arg("."))?;

    let rpm_path = output.join(&rpm_name);
    let sums = format!(
        "{}  {rpm_name}\n{}  {client_name}\n",
        sha256(&rpm_path)?,
        sha256(&client_archive)?
    );
    fs::write(output.join("SHA256SUMS"), &sums)?;
    println!("Split Bazzite artifacts ready in {}:\n{sums}", output.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_unit_rewriter_redirects_droidloom_binaries_and_keeps_systemctl() {
        let original = "EnvironmentFile=-/usr/lib/environment.d/60-droidloom.conf\n\
                        ExecStartPre=/usr/bin/systemctl start droidloomd.service\n\
                        ExecStartPre=+/usr/bin/droidloom-gpu-server --prepare-devices\n\
                        ExecStart=/usr/bin/droidloom-wayland\n\
                        ExecStartPost=/usr/bin/droidloomctl start --cell\n";
        let rewritten = rewrite_user_unit(original);
        assert!(rewritten.contains("ExecStartPre=/usr/bin/systemctl start droidloomd.service\n"));
        assert!(rewritten.contains(
            "ExecStartPre=+%h/.local/share/droidloom/client/current/bin/droidloom-gpu-server --prepare-devices\n"
        ));
        assert!(rewritten.contains(
            "ExecStart=%h/.local/share/droidloom/client/current/bin/droidloom-wayland\n"
        ));
        assert!(rewritten.contains(
            "ExecStartPost=%h/.local/share/droidloom/client/current/bin/droidloomctl start --cell\n"
        ));
        assert!(rewritten.contains(
            "%h/.local/share/droidloom/client/current/share/environment.d/60-droidloom.conf"
        ));
    }

    #[test]
    fn external_template_enables_external_runtime_and_isolated_root() {
        let raw: Value = serde_json::from_str(include_str!(
            "../../../packaging/cell-spec-x86_64-u1000.json"
        ))
        .unwrap();
        let template = external_cell_template(raw);
        assert_eq!(template["external_runtime"], json!(true));
        assert_eq!(template["isolated_root"], json!(true));
        assert!(template.get("host_uid").is_none());
        assert!(template.get("gapps_dir").is_none());
    }
}
