//! Helpers shared by this binary's modules.
// Most of this binary's modules run only on Linux; elsewhere their
// helpers here go unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use bald_test_support_base::bald_bfd_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

pub(crate) struct Dir(pub(crate) PathBuf);

impl Dir {
    pub(crate) fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub(crate) fn write(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).unwrap();
    }

    pub(crate) fn assemble(&self, name: &str, source: &str) {
        self.write(&format!("{name}.s"), source);
        let status = Command::new("as")
            .current_dir(&self.0)
            .args([&format!("{name}.s"), "-o", &format!("{name}.o")])
            .status()
            .unwrap();
        assert!(status.success());
    }

    pub(crate) fn bald(&self, args: &[&str]) -> Output {
        Command::new(bald_bfd_executable()).current_dir(&self.0).env("BALD_CACHE", "0").args(args).output().unwrap()
    }

    pub(crate) fn link(&self, personality: &str, args: &[&str]) {
        let out = self.bald(&[&["-flavor", bald_test_support_drivers::elf_flavor(personality)][..], args].concat());
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    pub(crate) fn readelf(&self, args: &[&str]) -> String {
        let out = Command::new("readelf").current_dir(&self.0).args(args).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
