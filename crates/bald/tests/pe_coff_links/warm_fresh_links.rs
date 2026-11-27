//! Links by bald (under its lld-link, MinGW and GNU PE frontends) and the
//! reference lld-link in one scratch directory, and warm incremental links
//! checked against fresh ones.

use bald_test_support_host_tools::asm_links::{AsmLinks, warm_and_fresh};
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::has;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub(crate) struct Twins {
    pub(crate) links: AsmLinks,
    /// Variables every link runs with.
    pub(crate) env: Vec<(&'static str, PathBuf)>,
}

impl Twins {
    /// A scratch directory when clang, `tools` and the reference lld-link
    /// exist, or `None` after a `skipping:` line.
    pub(crate) fn new(tools: &[&str]) -> Option<Self> {
        for tool in ["clang"].iter().chain(tools) {
            if !has(tool) {
                eprintln!("skipping: {tool} missing");
                return None;
            }
        }
        if !reference_lld_path(Flavor::LldLink).is_file() {
            eprintln!("skipping: reference lld-link missing");
            return None;
        }
        Some(Twins { links: AsmLinks::new(), env: Vec::new() })
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.links.path(name)
    }

    /// Assemble `source` for `<arch>-windows-msvc` into `<name>.o`.
    pub(crate) fn obj(&self, name: &str, source: &str, arch: &str) -> String {
        self.links.obj_for(name, &format!("{arch}-windows-msvc"), &[], source)
    }

    /// bald under the frontend `name` selects (`lld-link`, `ld.lld`, `bald`).
    pub(crate) fn bald(&self, name: &str) -> PathBuf {
        self.links.bald(name)
    }

    pub(crate) fn lld_link(&self) -> PathBuf {
        reference_lld_path(Flavor::LldLink)
    }

    /// `linker <args>` writing `output`; bald runs with `--no-fork
    /// --threads=1`, and when `warm` with `--stats`, an incremental request
    /// and the directory's cache.
    pub(crate) fn link(&self, linker: &Path, args: &[&str], output: &str, warm: bool) -> Output {
        let lld_link = linker.file_stem().is_some_and(|stem| stem == "lld-link");
        let mut command = Command::new(linker);
        command.current_dir(self.path("")).env("BALD_CACHE", "0").envs(self.env.iter().cloned());
        if linker.starts_with(self.path("")) {
            command.args(["--no-fork", "--threads=1"]);
        }
        if warm {
            command.env("BALD_CACHE", self.path("cache"));
            command.args(["--stats", if lld_link { "/incremental" } else { "--incremental" }]);
        }
        command.args(args);
        if lld_link {
            command.arg(format!("/out:{output}"));
        } else {
            command.args(["-o", output]);
        }
        command.output().unwrap()
    }

    pub(crate) fn link_ok(&self, linker: &Path, args: &[&str], output: &str) {
        let result = self.link(linker, args, output, false);
        assert!(result.status.success(), "{} {args:?}: {}", linker.display(), String::from_utf8_lossy(&result.stderr));
    }

    /// A warm link of bald `linker` into `out` and a fresh incremental one
    /// into `fresh/out`, with any `/pdb:` file moved into `fresh`, as
    /// [`warm_and_fresh`] checks them. The warm link's stderr.
    pub(crate) fn compare(&self, linker: &Path, args: &[&str], success: bool) -> String {
        let lld_link = linker.file_stem().is_some_and(|stem| stem == "lld-link");
        let incremental = if lld_link { "/incremental" } else { "--incremental" };
        let fresh_args = fresh(args, &self.path("fresh"));
        let fresh_args: Vec<&str> = fresh_args.iter().map(String::as_str).chain([incremental]).collect();
        warm_and_fresh(&self.path("out"), &self.path("fresh/out"), success, args, |warm| {
            if warm { self.link(linker, args, "out", true) } else { self.link(linker, &fresh_args, "fresh/out", false) }
        })
    }
}

/// `args` with a `/pdb:` file moved into `fresh`.
fn fresh(args: &[&str], fresh: &Path) -> Vec<String> {
    args.iter()
        .map(|arg| match arg.strip_prefix("/pdb:") {
            Some(pdb) => format!("/pdb:{}", fresh.join(Path::new(pdb).file_name().unwrap()).display()),
            None => (*arg).to_owned(),
        })
        .collect()
}
