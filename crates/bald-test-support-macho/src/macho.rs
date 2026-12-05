use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::output_ok;
use bald_test_support_base::elf_tools::available;
use bald_test_support_base::fs::make_file_link;

/// The target triple these tests compile for unless they say otherwise.
pub const ARM64: &str = "arm64-apple-macos11";

/// An ordinary macOS link declares its platform explicitly, as ld64 requires.
pub fn link_command() -> Command {
    let mut command = Command::new(bald_executable());
    command.args(["-arch", "arm64", "-platform_version", "macos", "11", "11"]);
    command
}

pub fn llvm_tool(name: &str) -> Command {
    if cfg!(target_os = "macos") {
        let mut command = Command::new("xcrun");
        command.arg(name);
        command
    } else {
        // Ubuntu puts unversioned LLVM tools on PATH only with its `llvm` package, else beside Clang's.
        let found =
            |name: &str| std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(name)).find(|p| p.is_file());
        let beside = || found("clang")?.canonicalize().ok()?.parent().map(|bin| bin.join(name)).filter(|p| p.is_file());
        Command::new(found(name).or_else(beside).map_or_else(|| name.into(), std::path::PathBuf::into_os_string))
    }
}

pub fn have_arm64_clang() -> bool {
    // The `-` is the input (empty stdin); it must appear exactly once, or
    // clang refuses `-o` with multiple inputs and every Mach-O test skips.
    let clang = Command::new("clang")
        .args(["-target", ARM64, "-x", "c", "-c", "-", "-o", "/dev/null"])
        .stdin(std::process::Stdio::null())
        .output();
    matches!(clang, Ok(o) if o.status.success())
}

pub fn have_tools() -> bool {
    have_arm64_clang()
        && ["llvm-objdump", "llvm-nm", "llvm-dwarfdump"]
            .iter()
            .all(|tool| llvm_tool(tool).arg("--version").output().is_ok_and(|output| output.status.success()))
}

pub fn have_clangxx() -> bool {
    available("clang++")
}

/// Panic with `what` and the child's stderr unless it exited successfully.
pub fn assert_success(out: &Output, what: &str) {
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
}

pub fn file_headers(path: &Path) -> String {
    if let Ok(output) = llvm_tool("llvm-readobj").args(["--file-headers"]).arg(path).output()
        && output.status.success()
    {
        return String::from_utf8_lossy(&output.stdout).into_owned();
    }
    let output = llvm_tool("llvm-objdump").args(["--macho", "--private-header"]).arg(path).output().unwrap();
    assert_success(&output, "cannot read Mach-O header");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub struct Md {
    pub dir: tempfile::TempDir,
}

impl Default for Md {
    fn default() -> Self {
        Self::new()
    }
}

impl Md {
    pub fn new() -> Self {
        Md { dir: tempfile::tempdir().unwrap() }
    }
    pub fn path(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }
    /// Compile C (or assembly) to an arm64 Mach-O object.
    pub fn cc(&self, name: &str, src: &str) -> PathBuf {
        self.cc_for(ARM64, name, src)
    }
    pub fn cc_for(&self, target: &str, name: &str, src: &str) -> PathBuf {
        self.compile(&["clang", "-target", target], name, src, &["-O0"])
    }
    /// Compile for arm64 with `flags` instead of the default `-O0`.
    pub fn cc_with(&self, name: &str, src: &str, flags: &[&str]) -> PathBuf {
        self.compile(&["clang", "-target", ARM64], name, src, flags)
    }
    pub fn cxx_with(&self, name: &str, src: &str, flags: &[&str]) -> PathBuf {
        self.compile(&["clang++", "-target", ARM64], name, src, flags)
    }
    /// Write `src` to `name` and run `compiler flags -c name -o <name>.o`.
    ///
    /// `name` must carry a source extension: clang treats anything else as a
    /// linker input, writes nothing and still exits 0.
    pub fn compile(&self, compiler: &[&str], name: &str, src: &str, flags: &[&str]) -> PathBuf {
        assert!(
            Path::new(name).extension().is_some_and(|e| ["c", "cpp", "S", "s", "m"].iter().any(|x| e == *x)),
            "compile({name:?}): source name needs a source extension",
        );
        let s = self.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new(compiler[0])
            .args(&compiler[1..])
            .args(flags)
            .arg("-c")
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert_success(&out, compiler[0]);
        assert!(
            o.exists(),
            "{} exited 0 but wrote no {}: {}",
            compiler[0],
            o.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        o
    }
    /// Build a program with the host clang, as a test harness around a link.
    pub fn host_exe(&self, name: &str, src: &str, flags: &[&str]) -> PathBuf {
        let s = self.path(name);
        std::fs::write(&s, src).unwrap();
        let exe = s.with_extension("");
        let mut compiler = Command::new(if cfg!(target_os = "macos") { "xcrun" } else { "clang" });
        if cfg!(target_os = "macos") {
            compiler.arg("clang");
        }
        let out = compiler.args(flags).arg(&s).arg("-o").arg(&exe).output().unwrap();
        assert_success(&out, "clang");
        exe
    }
    /// `ar rcs name members...`.
    pub fn archive(&self, name: &str, members: &[&Path]) -> PathBuf {
        let path = self.path(name);
        output_ok(Command::new("ar").arg("rcs").arg(&path).args(members), "ar");
        path
    }
    pub fn link(&self, objs: &[&Path], extra: &[&str]) -> (PathBuf, Output) {
        self.link_to("out.exe", objs, extra)
    }
    /// Link a named output (e.g. a .dylib) with extra flags.
    pub fn link_to(&self, out_name: &str, objs: &[&Path], extra: &[&str]) -> (PathBuf, Output) {
        let out_path = self.path(out_name);
        let mut command = Command::new(bald_executable());
        if !extra.contains(&"-arch") {
            let x86 = objs
                .iter()
                .find_map(|path| {
                    let bytes = std::fs::read(path).ok()?;
                    (bytes.get(..4)? == [0xcf, 0xfa, 0xed, 0xfe]).then(|| bytes.get(4..8) == Some(&[7, 0, 0, 1]))
                })
                .unwrap_or(false);
            command.args(["-arch", if x86 { "x86_64" } else { "arm64" }]);
        }
        if !extra.iter().any(|arg| *arg == "-platform_version" || arg.ends_with("_version_min")) {
            command.args(["-platform_version", "macos", "11", "11"]);
        }
        let out = command.arg("-o").arg(&out_path).args(extra).args(objs).output().unwrap();
        (out_path, out)
    }
    /// [`Md::link`], asserting that it succeeds.
    pub fn link_ok(&self, objs: &[&Path], extra: &[&str]) -> PathBuf {
        self.link_to_ok("out.exe", objs, extra)
    }
    /// [`Md::link_to`], asserting that it succeeds.
    pub fn link_to_ok(&self, out_name: &str, objs: &[&Path], extra: &[&str]) -> PathBuf {
        let (path, out) = self.link_to(out_name, objs, extra);
        assert_success(&out, &format!("bald -o {out_name} {extra:?}"));
        path
    }
    /// A directory holding `ld` and `ld.lld` links to bald, for `clang -B`.
    pub fn linker_stage(&self, name: &str) -> PathBuf {
        let stage = self.path(name);
        std::fs::create_dir_all(&stage).unwrap();
        for n in ["ld", "ld.lld"] {
            let link = stage.join(n);
            let _ = std::fs::remove_file(&link);
            make_file_link(bald_executable(), &link).unwrap();
        }
        stage
    }
    /// A dylib installed as `/usr/lib/<name>`.
    pub fn dylib_ok(&self, name: &str, objs: &[&Path]) -> PathBuf {
        let install = format!("/usr/lib/{name}");
        self.link_to_ok(name, objs, &["-dylib", "-install_name", &install])
    }
}

pub fn can_execute_macho() -> bool {
    cfg!(all(target_os = "macos", target_arch = "aarch64")) && have_arm64_clang()
}

/// The SDK holding libSystem.tbd — anything that calls into libc needs it.
pub fn sdk_path() -> Option<String> {
    let o = Command::new("xcrun").args(["--show-sdk-path"]).output().ok()?;
    let p = String::from_utf8_lossy(&o.stdout).trim().to_string();
    (o.status.success() && !p.is_empty()).then_some(p)
}

/// An SDK found through `xcrun`, with the flags that link against libSystem.
pub struct Sdk {
    pub path: String,
    lib_dir: String,
    /// The stand-in's directory, removed with it.
    _stand_in: Option<tempfile::TempDir>,
}

impl Sdk {
    /// The SDK, if there is one; says nothing when there is not.
    pub fn probe() -> Option<Sdk> {
        sdk_path().map(|path| Sdk { lib_dir: format!("{path}/usr/lib"), path, _stand_in: None })
    }
    /// The SDK, or a skip notice.
    pub fn find() -> Option<Sdk> {
        let sdk = Sdk::probe();
        if sdk.is_none() {
            eprintln!("skipping: no SDK");
        }
        sdk
    }
    /// `<sdk>/usr/lib`.
    pub fn lib_dir(&self) -> &str {
        &self.lib_dir
    }
    /// `-lSystem -L <sdk>/usr/lib`.
    pub fn libs(&self) -> [&str; 3] {
        ["-lSystem", "-L", &self.lib_dir]
    }
    /// `flags` followed by [`Sdk::libs`].
    pub fn with<'a>(&'a self, flags: &[&'a str]) -> Vec<&'a str> {
        flags.iter().copied().chain(self.libs()).collect()
    }
}

/// What the stand-in libSystem exports: the C runtime these tests' sources
/// declare (they cannot include headers without an SDK).
const STAND_IN_SYSTEM: &[&str] = &[
    "_printf",
    "_puts",
    "_putchar",
    "_malloc",
    "_free",
    "_memcpy",
    "_memset",
    "_strlen",
    "_strcmp",
    "_exit",
    "_abort",
    "_atexit",
    "_write",
    "_dlopen",
    "_dlsym",
    "___stack_chk_fail",
    "___stack_chk_guard",
    "___cxa_atexit",
    "__tlv_bootstrap",
    "dyld_stub_binder",
];

impl Sdk {
    /// A stand-in SDK in a temporary directory it owns:
    /// `usr/lib/libSystem.tbd` (and `libSystem.B.tbd`, its install name's
    /// stem) exporting the C runtime symbols tests declare. Enough to link
    /// arm64 and x86_64 programs on any host; nothing here runs them.
    pub fn stand_in() -> Sdk {
        Sdk::stand_in_for(&["arm64-macos", "x86_64-macos"])
    }

    /// [`Sdk::stand_in`] whose libSystem stub lists these TAPI `targets`,
    /// for links to other platforms.
    pub fn stand_in_for(targets: &[&str]) -> Sdk {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let lib = root.join("usr/lib");
        std::fs::create_dir_all(&lib).unwrap();
        let symbols = STAND_IN_SYSTEM.join(", ");
        let targets = targets.join(", ");
        let tbd = format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {targets} ]\n\
             install-name: '/usr/lib/libSystem.B.dylib'\ncurrent-version: 1319\n\
             exports:\n  - targets: [ {targets} ]\n    \
             symbols: [ {symbols} ]\n...\n"
        );
        for name in ["libSystem.tbd", "libSystem.B.tbd"] {
            std::fs::write(lib.join(name), &tbd).unwrap();
        }
        let path = root.to_str().unwrap().to_owned();
        Sdk { lib_dir: format!("{path}/usr/lib"), path, _stand_in: Some(dir) }
    }

    /// The installed SDK, or else [`Sdk::stand_in`]: for tests that only
    /// link, so they run on hosts without Xcode too.
    pub fn or_stand_in() -> Sdk {
        Sdk::probe().unwrap_or_else(Sdk::stand_in)
    }
}

/// The SDK when this host can also run the result; a skip notice otherwise.
pub fn native_sdk() -> Option<Sdk> {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return None;
    }
    Sdk::find()
}

pub fn run(exe: &Path) -> Output {
    Command::new(exe).output().unwrap_or_else(|e| panic!("cannot run {}: {e}", exe.display()))
}

pub fn exit_code(exe: &Path) -> Option<i32> {
    run(exe).status.code()
}

/// Fixups as text, whichever encoding the image uses.
///
/// `llvm-objdump --bind`/`--rebase` read only the classic opcode streams, so
/// chained fixups need `dyld_info` or `--chained-fixups`.
pub fn fixups_text(exe: &Path) -> String {
    if let Ok(o) = Command::new("dyld_info").args(["-fixups"]).arg(exe).output()
        && o.status.success()
    {
        return String::from_utf8_lossy(&o.stdout).to_string();
    }
    let mut t = String::new();
    for flag in ["--chained-fixups", "--dyld-info", "--bind", "--rebase"] {
        t.push_str(&objdump(&["--macho", flag], exe));
    }
    t
}

/// Exported symbols as text, whichever encoding the image uses.
pub fn exports_text(exe: &Path) -> String {
    objdump(&["--macho", "--exports-trie"], exe)
}

/// The reference `ld64.lld`: the pinned toolchain's LLD.
pub fn ld64() -> PathBuf {
    reference_lld_path(Flavor::Ld64Lld)
}

/// `llvm-objdump args path`, stdout as text.
pub fn objdump(args: &[&str], path: &Path) -> String {
    let out = llvm_tool("llvm-objdump").args(args).arg(path).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Disassembly with raw operands, so a resolved branch shows its address
/// rather than a symbol name.
pub fn objdump_d(exe: &Path) -> String {
    objdump(&["--macho", "-d", "--no-symbolic-operands"], exe)
}

/// `llvm-nm args path`, stdout as text.
pub fn nm_with(args: &[&str], path: &Path) -> String {
    let out = llvm_tool("llvm-nm").args(args).arg(path).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn nm(exe: &Path) -> String {
    nm_with(&[], exe)
}

/// Address of a symbol from `llvm-nm` output.
pub fn sym_addr(exe: &Path, name: &str) -> u64 {
    for line in nm(exe).lines() {
        let mut it = line.split_whitespace();
        let addr = it.next().unwrap_or("");
        let _ty = it.next();
        if it.next() == Some(name) {
            return u64::from_str_radix(addr, 16).unwrap();
        }
    }
    panic!("symbol {name} not found in\n{}", nm(exe));
}

/// Does `nm` list a symbol whose line ends with `suffix` (e.g. `" _main"`)?
pub fn nm_has(exe: &Path, suffix: &str) -> bool {
    nm(exe).lines().any(|l| l.trim_end().ends_with(suffix))
}

/// Build a `.a` from named (source, body) pairs using the host `ar`, which on
/// macOS writes the BSD format: a `__.SYMDEF` armap and `#1/<len>` long names.
pub fn make_archive(t: &Md, archive: &str, members: &[(&str, &str)]) -> PathBuf {
    let objs: Vec<PathBuf> = members.iter().map(|(n, src)| t.cc(n, src)).collect();
    let refs: Vec<&Path> = objs.iter().map(PathBuf::as_path).collect();
    t.archive(archive, &refs)
}

pub fn incremental_import_command(chained: bool, install: &str) -> Command {
    let version = if chained { "13" } else { "11" };
    let mut command = Command::new(bald_executable());
    command.args([
        "--incremental",
        "--no-fork",
        "--stats",
        "-arch",
        "arm64",
        "-dylib",
        "-install_name",
        install,
        "-platform_version",
        "macos",
        version,
        version,
    ]);
    command
}
