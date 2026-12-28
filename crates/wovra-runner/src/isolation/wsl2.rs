//! Whether a Runner inside WSL2 may offer `WorkspaceSandbox` (ADR-002 §3.1). Off unless the
//! owner turned it on for one named distribution, and then only if everything checked here holds.

use std::{
    fs,
    path::{Component, Path, PathBuf},
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wsl2QualificationConfig {
    /// Off by default.
    pub explicitly_enabled: bool,
    /// The distribution that was accepted. Without a name nothing qualifies.
    pub distro_name: Option<String>,
    /// Where attempts will run. Must be on the distribution's own ext4.
    pub work_dir: Option<PathBuf>,
}

/// What the host says about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wsl2HostFacts {
    pub kernel_release: String,
    pub distro_name: Option<String>,
    pub effective_uid: Option<u32>,
    /// `/proc/self/mountinfo`.
    pub mountinfo: String,
}

impl Wsl2HostFacts {
    pub fn read() -> Self {
        let text = |p: &str| fs::read_to_string(p).unwrap_or_default();
        Self {
            kernel_release: text("/proc/sys/kernel/osrelease").trim().to_owned(),
            distro_name: std::env::var("WSL_DISTRO_NAME").ok().filter(|s| !s.is_empty()),
            effective_uid: text("/proc/self/status")
                .lines()
                .find_map(|l| l.strip_prefix("Uid:")?.split_whitespace().nth(1)?.parse().ok()),
            mountinfo: text("/proc/self/mountinfo"),
        }
    }

    /// WSL of either version. Containers on a WSL kernel count too.
    pub fn is_wsl(&self) -> bool {
        self.kernel_release.to_ascii_lowercase().contains("microsoft")
    }

    fn is_wsl2(&self) -> bool {
        // WSL1 reports 4.4.0-<build>-Microsoft, WSL2 <version>-microsoft-standard-WSL2.
        self.is_wsl() && self.kernel_release.to_ascii_lowercase().contains("wsl2")
    }

    fn filesystem_of(&self, path: &Path) -> Option<String> {
        let mut best: Option<(usize, String)> = None;
        for line in self.mountinfo.lines() {
            let Some((mount, fs)) = line.split_once(" - ") else { continue };
            let Some(point) = mount.split(' ').nth(4) else { continue };
            let point = unescape_mount(point);
            let Some(kind) = fs.split(' ').next() else { continue };
            // Of several mounts at one place, the last one is visible.
            if path.starts_with(&point) && best.as_ref().is_none_or(|(len, _)| point.len() >= *len) {
                best = Some((point.len(), kind.to_owned()));
            }
        }
        best.map(|(_, kind)| kind)
    }

    /// Refuses a directory that is not on the distribution's own ext4. `path` has to be
    /// canonical: a link from the home directory to `/mnt/c` is exactly what this is about.
    pub fn check_work_dir(&self, path: &Path) -> Result<(), String> {
        let plain = path.is_absolute()
            && path.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
        if !plain {
            return Err(format!("{} is not a canonical absolute path", path.display()));
        }
        if path.starts_with("/mnt") {
            return Err(format!(
                "{} is a Windows drive (DrvFS); use the WSL ext4 filesystem",
                path.display()
            ));
        }
        // Drives can be mounted elsewhere, see `automount.root` in wsl.conf.
        match self.filesystem_of(path).as_deref() {
            Some("ext4") => Ok(()),
            other => Err(format!("{} is on {}, not on ext4", path.display(), other.unwrap_or("unknown"))),
        }
    }
}

fn unescape_mount(s: &str) -> String {
    [("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")]
        .iter()
        .fold(s.to_owned(), |s, (from, to)| s.replace(from, to))
}

/// Checks everything that has to hold inside WSL2 and returns the first thing that does not.
/// `live_probe` runs the production `bwrap` sandbox and is only called when the rest is fine.
pub fn qualify_wsl2(
    cfg: &Wsl2QualificationConfig,
    host: &Wsl2HostFacts,
    live_probe: impl FnOnce(&Path) -> bool,
) -> Result<(), String> {
    if !cfg.explicitly_enabled {
        return Err("WSL2 sandbox is off by default and was not enabled".into());
    }
    if !host.is_wsl2() {
        return Err(format!("kernel {:?} is not WSL2", host.kernel_release));
    }
    let named = cfg.distro_name.as_deref().filter(|n| !n.is_empty());
    let Some(wanted) = named else {
        return Err("no accepted distribution is named".into());
    };
    if host.distro_name.as_deref() != Some(wanted) {
        return Err(format!("distribution is {:?}, accepted was {wanted:?}", host.distro_name));
    }
    match host.effective_uid {
        Some(0) => return Err("the runner must not run as root".into()),
        None => return Err("cannot tell which user the runner runs as".into()),
        Some(_) => {}
    }
    let work_dir = cfg.work_dir.as_deref().ok_or("no work directory is given")?;
    // Before canonicalizing, which would fail with less helpful words where /mnt is absent.
    if work_dir.starts_with("/mnt") {
        host.check_work_dir(work_dir)?;
    }
    let work_dir =
        fs::canonicalize(work_dir).map_err(|e| format!("work directory {}: {e}", work_dir.display()))?;
    host.check_work_dir(&work_dir)?;
    if !live_probe(&work_dir) {
        return Err("live bwrap probe (--unshare-net --unshare-pid --die-with-parent) failed".into());
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// `ext4` is the mount of everything, as in a real distribution.
    fn host() -> Wsl2HostFacts {
        Wsl2HostFacts {
            kernel_release: "6.6.87.2-microsoft-standard-WSL2".into(),
            distro_name: Some("Ubuntu-24.04".into()),
            effective_uid: Some(1000),
            mountinfo: "70 60 8:32 / / rw,relatime - ext4 /dev/sdc rw\n\
                        90 70 0:60 / /mnt/c rw,noatime - 9p C:\\134 rw\n\
                        91 70 0:61 / /win\\040d rw,noatime - 9p D:\\134 rw\n\
                        92 70 0:62 / /ram rw - tmpfs tmpfs rw\n"
                .into(),
        }
    }

    #[test]
    fn everything_has_to_hold_and_the_probe_comes_last() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Wsl2QualificationConfig {
            explicitly_enabled: true,
            distro_name: Some("Ubuntu-24.04".into()),
            work_dir: Some(dir.path().to_owned()),
        };
        let refused = |cfg: &Wsl2QualificationConfig, host: &Wsl2HostFacts| {
            let probed = Cell::new(false);
            let e = qualify_wsl2(cfg, host, |_| {
                probed.set(true);
                true
            })
            .unwrap_err();
            assert!(!probed.get(), "{e}");
            e
        };
        assert_eq!(qualify_wsl2(&cfg, &host(), |_| true), Ok(()));
        assert!(qualify_wsl2(&cfg, &host(), |_| false).unwrap_err().contains("live bwrap probe"));

        assert!(refused(&Wsl2QualificationConfig::default(), &host()).contains("off by default"));
        let off = Wsl2QualificationConfig { explicitly_enabled: false, ..cfg.clone() };
        assert!(refused(&off, &host()).contains("off by default"));
        let unnamed = Wsl2QualificationConfig { distro_name: None, ..cfg.clone() };
        assert!(refused(&unnamed, &host()).contains("distribution"));
        let other = Wsl2QualificationConfig { distro_name: Some("Debian".into()), ..cfg.clone() };
        assert!(refused(&other, &host()).contains("Debian"));
        let no_dir = Wsl2QualificationConfig { work_dir: None, ..cfg.clone() };
        assert!(refused(&no_dir, &host()).contains("work directory"));
        let drive = Wsl2QualificationConfig { work_dir: Some("/mnt/c/work".into()), ..cfg.clone() };
        assert!(refused(&drive, &host()).contains("DrvFS"));

        for release in ["4.4.0-22621-Microsoft", "6.8.0-45-generic", ""] {
            let h = Wsl2HostFacts { kernel_release: release.into(), ..host() };
            assert!(refused(&cfg, &h).contains("not WSL2"));
        }
        assert!(refused(&cfg, &Wsl2HostFacts { effective_uid: Some(0), ..host() }).contains("root"));
        assert!(refused(&cfg, &Wsl2HostFacts { effective_uid: None, ..host() }).contains("user"));
        assert!(refused(&cfg, &Wsl2HostFacts { mountinfo: String::new(), ..host() }).contains("ext4"));
    }

    #[test]
    fn only_the_own_ext4_is_accepted() {
        let h = host();
        assert_eq!(h.check_work_dir(Path::new("/home/me/work")), Ok(()));
        assert_eq!(h.check_work_dir(Path::new("/mntx/work")), Ok(()));
        for bad in ["/mnt", "/mnt/c/x", "/mnt/wsl/x", "/win d/x", "/ram/x", "/home/../mnt/c", "work"] {
            assert!(h.check_work_dir(Path::new(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_link_to_a_drive_is_seen_through() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir(root.join("drive")).unwrap();
        std::os::unix::fs::symlink(root.join("drive"), root.join("work")).unwrap();
        let mut h = host();
        h.mountinfo += &format!("99 70 0:70 / {}/drive rw - 9p E: rw\n", root.display());
        let cfg = Wsl2QualificationConfig {
            explicitly_enabled: true,
            distro_name: h.distro_name.clone(),
            work_dir: Some(root.join("work")),
        };
        assert!(qualify_wsl2(&cfg, &h, |_| true).unwrap_err().contains("9p"));
    }
}
