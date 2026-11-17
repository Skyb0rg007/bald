//! A directory whose filesystem reports whole-second timestamps, mounted
//! without root through `scripts/coarse-time-mount.py` (FUSE). A rewrite at
//! the same size within one second keeps every time it reports, as on HFS+,
//! FAT or ext4 with 128-byte inodes.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub struct CoarseMount {
    child: Child,
    mountpoint: PathBuf,
    _dirs: tempfile::TempDir,
}

impl CoarseMount {
    /// Mount one, or None (and say why) where FUSE, `uv` or the script's
    /// dependency are unavailable.
    pub fn new() -> Option<Self> {
        Self::with_options(&[])
    }

    /// Mount one with the script's `options`: `--tick 0` reports nanosecond
    /// times, a plain FUSE mount; `--readdir-delay S` holds a forked link's
    /// teardown open after it releases the build.
    pub fn with_options(options: &[&str]) -> Option<Self> {
        if !cfg!(target_os = "linux") || !Path::new("/dev/fuse").exists() {
            eprintln!("skipping: no FUSE device");
            return None;
        }
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/coarse-time-mount.py").canonicalize().ok()?;
        let dirs = tempfile::tempdir().ok()?;
        let (source, mountpoint) = (dirs.path().join("source"), dirs.path().join("mount"));
        std::fs::create_dir(&source).ok()?;
        std::fs::create_dir(&mountpoint).ok()?;
        // /proc reports the kernel path, resolving a symlinked TMPDIR.
        let mountpoint = mountpoint.canonicalize().ok()?;
        // The uv the repository's uv.toml requires.
        let child = Command::new("uvx")
            .args(["uv@0.12.8", "run", "--quiet", "--managed-python", "--script"])
            .arg(script)
            .args([&source, &mountpoint])
            .args(options)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let Ok(child) = child else {
            eprintln!("skipping: uv is unavailable");
            return None;
        };
        let mut mount = Self { child, mountpoint, _dirs: dirs };
        let deadline = Instant::now() + Duration::from_secs(120);
        while !mount.mounted() {
            if Instant::now() > deadline || mount.child.try_wait().ok().flatten().is_some() {
                eprintln!("skipping: the coarse-time FUSE mount did not come up");
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Some(mount)
    }

    fn mounted(&self) -> bool {
        // The proc mount table escapes these four bytes, and may otherwise
        // contain native non-UTF8 path bytes. Compare its exact representation.
        let mut target = Vec::new();
        for &byte in self.mountpoint.as_os_str().as_encoded_bytes() {
            match byte {
                b' ' => target.extend_from_slice(b"\\040"),
                b'\t' => target.extend_from_slice(b"\\011"),
                b'\n' => target.extend_from_slice(b"\\012"),
                b'\\' => target.extend_from_slice(b"\\134"),
                _ => target.push(byte),
            }
        }
        std::fs::read("/proc/self/mounts").is_ok_and(|mounts| {
            mounts
                .split(|&byte| byte == b'\n')
                .any(|line| line.split(|&byte| byte == b' ').nth(1) == Some(target.as_slice()))
        })
    }

    pub fn path(&self) -> &Path {
        &self.mountpoint
    }

    /// Sleep until just past the next whole second, so that what follows
    /// shares one timestamp tick.
    pub fn start_of_second() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let into = Duration::from_nanos(u64::from(now.subsec_nanos()));
        std::thread::sleep(Duration::from_millis(1010).saturating_sub(into));
    }
}

impl Drop for CoarseMount {
    fn drop(&mut self) {
        // The kernel releases the files a test closed asynchronously: retry
        // while it reports the mount busy, then detach it lazily.
        let unmount = |flags: &str| {
            Command::new("fusermount3")
                .args([flags, "-q"])
                .arg(&self.mountpoint)
                .status()
                .is_ok_and(|status| status.success())
        };
        for _ in 0..50 {
            if !self.mounted() || unmount("-u") {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if self.mounted() {
            unmount("-uz");
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
