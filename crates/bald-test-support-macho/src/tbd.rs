use std::path::{Path, PathBuf};

pub const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";

/// A TAPI v4 text stub: `install` exporting `symbols` to [`TARGETS`] unless
/// [`Tbd::targets`] says otherwise.
#[derive(Clone)]
pub struct Tbd<'a> {
    targets: &'a str,
    install: &'a str,
    head: String,
    symbols: &'a str,
    tail: String,
}

impl<'a> Tbd<'a> {
    pub fn new(install: &'a str, symbols: &'a str) -> Self {
        Tbd { targets: TARGETS, install, head: String::new(), symbols, tail: String::new() }
    }

    /// The TAPI targets, a bracketed list.
    pub fn targets(self, targets: &'a str) -> Self {
        Tbd { targets, ..self }
    }

    pub fn version(mut self, version: &str) -> Self {
        self.head += &format!("current-version: {version}\n");
        self
    }

    /// Top-level `lines` ahead of `exports:`.
    pub fn head(mut self, lines: &str) -> Self {
        self.head += lines;
        self
    }

    pub fn weak(mut self, symbols: &str) -> Self {
        self.tail += &format!("    weak-symbols: [ {symbols} ]\n");
        self
    }

    /// Export-block `lines` after the symbols.
    pub fn tail(mut self, lines: &str) -> Self {
        self.tail += lines;
        self
    }

    pub fn text(&self) -> String {
        let Tbd { targets, install, head, symbols, tail } = self;
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '{install}'\n{head}\
             exports:\n  - targets: {targets}\n    symbols: [ {symbols} ]\n{tail}...\n"
        )
    }

    /// Write the stub to `path`, creating its directory, and return `path`.
    pub fn write(&self, path: impl AsRef<Path>) -> PathBuf {
        let path = path.as_ref();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, self.text()).unwrap();
        path.to_path_buf()
    }
}

/// A stand-in SDK root: each `(file, stub)` written to `root/usr/lib/file`.
pub fn stub_sdk(root: PathBuf, stubs: &[(&str, Tbd)]) -> PathBuf {
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    for (file, stub) in stubs {
        stub.write(root.join("usr/lib").join(file));
    }
    root
}
