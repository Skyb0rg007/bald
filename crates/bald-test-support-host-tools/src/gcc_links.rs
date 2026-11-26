//! C inputs built with GCC, and programs GCC links through a linker picked
//! with `-B` and `-fuse-ld`, in one scratch directory that is also the
//! programs' library path.

use bald_test_support_base::bald_as;
use bald_test_support_base::fs::make_file_link;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct GccLinks {
    dir: tempfile::TempDir,
}

impl Default for GccLinks {
    fn default() -> Self {
        Self::new()
    }
}

impl GccLinks {
    pub fn new() -> Self {
        Self { dir: tempfile::tempdir().unwrap() }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).unwrap();
    }

    /// Run `program` in the directory, without a bald cache and with the
    /// directory on the library path; it must succeed. Its stdout.
    pub fn run(&self, program: impl AsRef<OsStr>, args: &[&str]) -> Vec<u8> {
        let program = program.as_ref();
        let output = Command::new(program)
            .args(args)
            .current_dir(self.dir.path())
            .env("BALD_CACHE", "0")
            .env("LD_LIBRARY_PATH", self.dir.path())
            .output()
            .unwrap_or_else(|error| panic!("cannot run {}: {error}", program.display()));
        assert!(
            output.status.success(),
            "{} {args:?}:\n{}",
            program.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    /// `gcc -c -O1 -fPIC <flags>` of `source` into `<name>.o`.
    pub fn obj(&self, name: &str, source: &str, flags: &[&str]) -> String {
        self.write(&format!("{name}.c"), source);
        let object = format!("{name}.o");
        self.run("gcc", &[&["-c", "-O1", "-fPIC"], flags, &[&format!("{name}.c"), "-o", &object]].concat());
        object
    }

    pub fn archive(&self, name: &str, objects: &[&str]) -> String {
        self.run("ar", &[&["rcs", name], objects].concat());
        name.to_owned()
    }

    /// `./<name>.so`, built by `gcc -shared` from `source`.
    pub fn dso(&self, name: &str, source: &str) -> String {
        let object = self.obj(name, source, &[]);
        self.run("gcc", &["-shared", &object, "-o", &format!("{name}.so")]);
        format!("./{name}.so")
    }

    /// A subdirectory `dir` holding `tool`: a link to `target`, or bald
    /// under that name when `target` is `None`.
    pub fn linker_dir(&self, dir: &str, tool: &str, target: Option<&Path>) -> PathBuf {
        let folder = self.path(dir);
        if !folder.exists() {
            std::fs::create_dir(&folder).unwrap();
            match target {
                Some(target) => make_file_link(target, folder.join(tool)).unwrap(),
                None => {
                    bald_as(&folder, tool);
                }
            }
        }
        folder
    }

    /// `gcc -B<folder>/ -fuse-ld=<fuse> <args> -o <output>`.
    pub fn link(&self, folder: &Path, fuse: &str, args: &[&str], output: &str) {
        let prefix = format!("-B{}/", folder.display());
        self.run("gcc", &[&[prefix.as_str(), &format!("-fuse-ld={fuse}")], args, &["-o", output]].concat());
    }
}
