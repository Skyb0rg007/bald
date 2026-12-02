//! Assembled x86-64 ELF inputs linked by bald and its reference linkers in
//! one scratch directory.

use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::{elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Debug;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// A scratch directory holding `entry.o`, which defines `_start` and a
/// `.data` symbol `datum`. Links write `out` there.
pub struct AsmLinks {
    dir: tempfile::TempDir,
    env: RefCell<BTreeMap<String, String>>,
}

impl Default for AsmLinks {
    fn default() -> Self {
        Self::new()
    }
}

impl AsmLinks {
    pub fn new() -> Self {
        let links = Self { dir: tempfile::tempdir().unwrap(), env: RefCell::default() };
        links.obj(
            "entry",
            ".text\n.globl _start\n_start: ret\n.data\n.globl datum\ndatum: .quad 1\n.section .note.GNU-stack,\"\",@progbits\n",
        );
        links
    }

    /// A fixture on an x86-64 Linux ELF host with `tools` (and GNU ld 2.44
    /// when `gnu`), or `None` after a `skipping:` line.
    pub fn ready(tools: &[&str], gnu: bool) -> Option<Self> {
        if !elf_x86_64_host() {
            eprintln!("skipping: needs an x86-64 Linux ELF host");
            return None;
        }
        if gnu && !crate::gnu_ld().is_file() {
            eprintln!("skipping: GNU ld 2.44 is not available");
            return None;
        }
        crate::have(tools).then(Self::new)
    }

    /// GNU ld 2.44 and Bald as `ld.bfd`, then LLD and Bald as `ld.lld`.
    pub fn pairs(&self) -> [[PathBuf; 2]; 2] {
        [[crate::gnu_ld(), self.bald("ld.bfd")], [reference_lld_path(Flavor::LdLld), self.bald("ld.lld")]]
    }

    /// LLD as `flavor` and bald under that driver.
    pub fn lld_pair(&self, flavor: Flavor) -> [PathBuf; 2] {
        [reference_lld_path(flavor), self.bald(flavor.name())]
    }

    /// Run later commands with `name` set to `value`.
    pub fn set_env(&self, name: &str, value: &str) {
        self.env.borrow_mut().insert(name.to_owned(), value.to_owned());
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// bald under the driver `name` selects (`bald`, `ld.lld`).
    pub fn bald(&self, name: &str) -> PathBuf {
        bald_as(self.dir.path(), name)
    }

    pub fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).unwrap();
    }

    /// Assemble `source` into `<name>.o` with clang, returning that name.
    pub fn obj(&self, name: &str, source: &str) -> String {
        self.obj_for(name, "x86_64-linux-gnu", &[], source)
    }

    /// Assemble `source` for `target` with clang `flags` into `<name>.o`.
    pub fn obj_for(&self, name: &str, target: &str, flags: &[&str], source: &str) -> String {
        self.write(&format!("{name}.s"), source);
        let object = format!("{name}.o");
        output_ok(
            Command::new("clang").current_dir(self.dir.path()).arg(format!("--target={target}")).args(flags).args([
                "-c",
                &format!("{name}.s"),
                "-o",
                &object,
            ]),
            "clang",
        );
        object
    }

    /// Compile `file` (holding `text`) with `compiler -c <flags>` into
    /// `<file>.o`, returning that name.
    pub fn compile(&self, compiler: &str, file: &str, flags: &[&str], text: &str) -> String {
        self.write(file, text);
        let object = format!("{file}.o");
        self.tool(compiler, &[&["-c"], flags, &[file, "-o", &object]].concat());
        object
    }

    /// The stdout of `program <args>` run in the directory, which must succeed.
    pub fn tool(&self, program: impl AsRef<OsStr>, args: &[&str]) -> String {
        let program = program.as_ref();
        let what = format!("{} {args:?}", program.display());
        let output = output_ok(Command::new(program).current_dir(self.dir.path()).args(args), &what);
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// `linker <args>` in the directory with `BALD_CACHE=cache`, failing the
    /// test after `limit`; bald runs with `--no-fork --threads=1`. No run may
    /// panic or overflow its stack.
    pub fn run_within(&self, linker: &Path, args: &[&str], cache: &OsStr, limit: Duration) -> Output {
        let mut command = Command::new(linker);
        if self.is_bald(linker) {
            command.args(["--no-fork", "--threads=1"]);
        }
        command.current_dir(self.dir.path()).env("BALD_CACHE", cache).envs(self.env.borrow().iter()).args(args);
        let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let deadline = Instant::now() + limit;
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("{} {args:?} ran longer than {limit:?}", linker.display());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("panicked") && !stderr.contains("stack overflow"), "{args:?}:\n{stderr}");
        output
    }

    pub fn archive(&self, name: &str, objects: &[&str]) -> String {
        let archive = format!("{name}.a");
        output_ok(Command::new("ar").current_dir(self.dir.path()).args(["rcs", &archive]).args(objects), "ar");
        archive
    }

    /// Assemble `source` and link it with GNU ld `gnu` into `<name>.so`
    /// (soname `<name>.so`).
    pub fn dso(&self, gnu: &Path, name: &str, source: &str) -> String {
        let object = self.obj(name, source);
        let library = format!("{name}.so");
        output_ok(
            Command::new(gnu)
                .current_dir(self.dir.path())
                .args(["-shared", "-o", &library, "-soname", &library, &object]),
            "ld -shared",
        );
        library
    }

    /// `program <args>` in the directory with `BALD_CACHE=0`; bald runs with
    /// `--no-fork` except as `wasm-ld`, which has no such option.
    pub fn run(&self, program: &Path, args: &[&str]) -> Output {
        self.run_cached(program, args, "0")
    }

    /// [`AsmLinks::run`] with `BALD_CACHE=cache`.
    pub fn run_cached(&self, program: &Path, args: &[&str], cache: impl AsRef<OsStr>) -> Output {
        let mut command = Command::new(program);
        if self.is_bald(program) && program.file_stem() != Some(OsStr::new("wasm-ld")) {
            command.arg("--no-fork");
        }
        command
            .current_dir(self.dir.path())
            .env("BALD_CACHE", cache.as_ref())
            .envs(self.env.borrow().iter())
            .args(args);
        command.output().unwrap_or_else(|error| panic!("cannot run {}: {error}", program.display()))
    }

    /// [`AsmLinks::run`], which must succeed.
    pub fn run_ok(&self, program: &Path, args: &[&str]) -> Output {
        let output = self.run(program, args);
        assert!(
            output.status.success(),
            "{} {args:?}:\n{}",
            program.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    /// `linker -o out <args>`, run in the directory; bald runs with `--no-fork`.
    pub fn link(&self, linker: &Path, args: &[&str]) -> Output {
        self.link_to(linker, "out", args, false)
    }

    /// `linker -o <output> <args>` (`/out:<output>` as lld-link), with the
    /// warm cache `cache` when `warm`; bald runs with `--no-fork` except as
    /// `wasm-ld`.
    pub fn link_to(&self, linker: &Path, output: &str, args: &[&str], warm: bool) -> Output {
        let mut command = Command::new(linker);
        let explicit;
        let args = if self.is_bald(linker) {
            explicit = bald_test_support_lld::take_elf_flavor(&mut command, args);
            explicit.as_slice()
        } else {
            args
        };
        if self.is_bald(linker) && linker.file_stem() != Some(OsStr::new("wasm-ld")) {
            command.arg("--no-fork");
        }
        let cache = if warm { self.path("cache").into_os_string() } else { "0".into() };
        let output =
            if Self::lld_link(linker) { vec![format!("/out:{output}")] } else { vec!["-o".into(), output.into()] };
        command.current_dir(self.dir.path()).env("BALD_CACHE", cache).envs(self.env.borrow().iter());
        command.args(output).args(args);
        command.output().unwrap_or_else(|error| panic!("cannot run {}: {error}", linker.display()))
    }

    fn lld_link(linker: &Path) -> bool {
        linker.file_stem().is_some_and(|stem| stem == "lld-link")
    }

    pub fn link_to_ok(&self, linker: &Path, output: &str, args: &[&str], warm: bool) -> Vec<u8> {
        let result = self.link_to(linker, output, args, warm);
        assert!(result.status.success(), "{} {args:?}:\n{}", linker.display(), String::from_utf8_lossy(&result.stderr));
        std::fs::read(self.path(output)).unwrap()
    }

    /// GNU ld 2.44, LLD, and bald under each of their drivers.
    pub fn gnu_lld_and_bald(&self) -> [PathBuf; 4] {
        [crate::gnu_ld(), reference_lld_path(Flavor::LdLld), self.bald("ld.bfd"), self.bald("ld.lld")]
    }

    fn is_bald(&self, linker: &Path) -> bool {
        linker.starts_with(self.dir.path())
    }

    /// Link into `output`; a bald link must also match its retained twin.
    pub fn checked(&self, linker: &Path, output: &str, args: &[&str]) {
        if self.is_bald(linker) {
            self.retained_ok(linker, output, args);
        } else {
            self.link_to_ok(linker, output, args, false);
        }
    }

    /// The exit status of running `program` in the directory.
    pub fn exit_code(&self, program: &str) -> Option<i32> {
        Command::new(self.path(program)).current_dir(self.dir.path()).output().unwrap().status.code()
    }

    /// Link bald `linker` into `output` with the warm cache and `--stats`,
    /// then again without a cache, and require the same bytes.
    pub fn retained_ok(&self, linker: &Path, output: &str, args: &[&str]) {
        let warm = self.link_to_ok(linker, output, &[args, &["--stats"]].concat(), true);
        assert!(warm == self.link_to_ok(linker, output, args, false), "{args:?}: retained output differs from fresh");
    }

    /// Link bald `linker` incrementally (`/incremental` as lld-link) into
    /// `out` with the warm cache and `--stats`, and into `fresh/out` (the same
    /// name, which a Mach-O signature records) without one, as
    /// [`warm_and_fresh`] checks them. The warm link's stderr.
    pub fn incremental_pair(&self, linker: &Path, args: &[&str], success: bool) -> String {
        let args = [args, &[if Self::lld_link(linker) { "/incremental" } else { "--incremental" }]].concat();
        let warm_args = [&args[..], &["--stats"]].concat();
        warm_and_fresh(&self.path("out"), &self.path("fresh/out"), success, &args, |warm| {
            if warm {
                self.link_to(linker, "out", &warm_args, true)
            } else {
                self.link_to(linker, "fresh/out", &args, false)
            }
        })
    }

    /// Link `args` with `reference` into `ref`, then three times with bald
    /// `candidate` into `out` (no cache, then a cold and a warm `cache`):
    /// each succeeds exactly when the reference does, and on success
    /// `decode` of `out` and `ref` agree. On failure `out` is left as it
    /// was; GNU may remove an output after failure, depending on how early
    /// the error is found, so a GNU driver may also remove it.
    /// Whether the reference linked.
    pub fn frontend_pair<T: PartialEq + Debug>(
        &self,
        candidate: &Path,
        reference: &Path,
        args: &[&str],
        decode: impl Fn(&Path) -> T,
    ) -> bool {
        let name = candidate.file_stem().unwrap().to_string_lossy();
        let lld_link = name == "lld-link";
        let output = |file: &str| if lld_link { vec![format!("/out:{file}")] } else { vec!["-o".into(), file.into()] };
        let run = |linker: &Path, bald: &[&str], file: &str, cache: &OsStr| {
            let mut command = Command::new(linker);
            command.current_dir(self.dir.path()).env("BALD_CACHE", cache).args(bald).args(args).args(output(file));
            command.output().unwrap_or_else(|error| panic!("cannot run {}: {error}", linker.display()))
        };
        let linked = run(reference, &[], "ref", "0".as_ref()).status.success();
        let bald: &[&str] = if lld_link { &[] } else { &["--no-fork", "--threads=1"] };
        let cache = self.path("cache").into_os_string();
        for cache in ["0".as_ref(), cache.as_os_str(), cache.as_os_str()] {
            let previous = std::fs::read(self.path("out")).ok();
            let result = run(candidate, bald, "out", cache);
            let why = format!("{name} {args:?}: {}", String::from_utf8_lossy(&result.stderr));
            assert_eq!(result.status.success(), linked, "{why}");
            let after = std::fs::read(self.path("out")).ok();
            if linked {
                assert_eq!(decode(&self.path("out")), decode(&self.path("ref")), "{why}");
            } else if after.is_some() || !matches!(&*name, "ld" | "ld.bfd" | "bald" | "x86_64-w64-mingw32-ld") {
                assert!(after == previous, "{why}: a failed link changed out");
            }
        }
        linked
    }

    pub fn link_ok(&self, linker: &Path, args: &[&str]) {
        let output = self.link(linker, args);
        assert!(output.status.success(), "{} {args:?}:\n{}", linker.display(), String::from_utf8_lossy(&output.stderr));
    }

    /// The link fails, naming `symbol`.
    pub fn link_fails(&self, linker: &Path, args: &[&str], symbol: &str) {
        let output = self.link(linker, args);
        assert!(!output.status.success(), "{} {args:?} succeeded", linker.display());
        assert!(String::from_utf8_lossy(&output.stderr).contains(symbol), "{}", linker.display());
    }

    /// Link `args` with each of `linkers` and require the same `observe` of
    /// each output.
    pub fn agree<T: PartialEq + Debug>(&self, linkers: &[PathBuf], args: &[&str], observe: impl Fn(&Self) -> T) {
        let observed: Vec<T> = linkers
            .iter()
            .map(|linker| {
                self.link_ok(linker, args);
                observe(self)
            })
            .collect();
        assert!(observed.windows(2).all(|pair| pair[0] == pair[1]), "{linkers:?} {args:?}: {observed:?}");
    }

    pub fn readelf(&self, flags: &str) -> String {
        readelf_stdout(&[flags], &self.path("out"))
    }

    /// The last `readelf -sW` row of `out` naming `name`, split into fields.
    pub fn symbol(&self, name: &str) -> Vec<String> {
        let row = self
            .readelf("-sW")
            .lines()
            .rfind(|line| line.split_whitespace().last() == Some(name))
            .map(|line| line.split_whitespace().map(str::to_owned).collect::<Vec<_>>());
        row.unwrap_or_else(|| panic!("no symbol {name}"))
    }

    /// Each symbol's value in `out`'s `readelf -sW`, the last row per name.
    pub fn symbols(&self) -> BTreeMap<String, u64> {
        self.readelf("-sW")
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let row = fields.len() == 8 && fields[0].ends_with(':') && fields[2].parse::<u64>().is_ok();
                row.then(|| Some((fields[7].to_owned(), u64::from_str_radix(fields[1], 16).ok()?)))?
            })
            .collect()
    }

    /// Section `name` of `out`, as `llvm-objcopy --dump-section` writes it.
    pub fn dump(&self, name: &str) -> Vec<u8> {
        self.tool("llvm-objcopy", &["--dump-section", &format!("{name}=section.bin"), "out", "inspected.o"]);
        std::fs::read(self.path("section.bin")).unwrap()
    }

    pub fn symbol_value(&self, name: &str) -> u64 {
        u64::from_str_radix(&self.symbol(name)[1], 16).unwrap()
    }

    pub fn symbol_size(&self, name: &str) -> u64 {
        self.symbol(name)[2].parse().unwrap()
    }

    /// Whether `out`'s `readelf -sW` has a name starting `name`.
    pub fn has_symbol(&self, name: &str) -> bool {
        self.readelf("-sW").contains(&format!(" {name}"))
    }

    /// Whether `out`'s dynamic section names `library`.
    pub fn needs(&self, library: &str) -> bool {
        self.readelf("-dW").contains(library)
    }
}

/// A warm link writing `out`, then a fresh one writing `fresh`, each run by
/// `link(warm)` and succeeding exactly when `success`: on success with the
/// same bytes, on failure leaving an earlier `out` as it was. `what` names
/// the links in failures. The warm link's stderr.
pub fn warm_and_fresh(
    out: &Path,
    fresh: &Path,
    success: bool,
    what: impl Debug,
    mut link: impl FnMut(bool) -> Output,
) -> String {
    std::fs::create_dir_all(fresh.parent().unwrap()).unwrap();
    let before = std::fs::read(out).ok();
    let [warm, cold] = [true, false].map(&mut link);
    for (output, kind) in [(&warm, "warm"), (&cold, "fresh")] {
        let log = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), success, "{kind} {what:?}:\n{log}");
    }
    let after = std::fs::read(out).ok();
    if success {
        let same = after.is_some() && after == std::fs::read(fresh).ok();
        assert!(same, "{what:?}: warm output differs from fresh");
    } else if before.is_some() && after.is_some() {
        assert!(after == before, "{what:?}: a failed warm link changed out");
    }
    String::from_utf8_lossy(&warm.stderr).into_owned()
}
