use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::elf_tools::available;
use crate::fs::make_file_link;

/// Find a GNU cross compiler and one of the matching QEMU user emulators.
pub fn gnu_and_qemu(
    gcc: &'static str,
    qemu_candidates: &[&'static str],
) -> Option<(&'static str, &'static str)> {
    let qemu = qemu_candidates
        .iter()
        .copied()
        .find(|candidate| available(candidate))?;
    available(gcc).then_some((gcc, qemu))
}

pub fn gcc_file(gcc: &str, name: &str) -> PathBuf {
    let output = Command::new(gcc)
        .arg(format!("-print-file-name={name}"))
        .output()
        .unwrap();
    PathBuf::from(String::from_utf8_lossy(&output.stdout).trim())
}

/// Link `obj` with bald against `gcc`'s glibc into `exe`: statically, or as a
/// PIE loaded by `interp`.
pub fn link_glibc(gcc: &str, obj: &Path, exe: &Path, interp: Option<&str>) {
    let libgcc = Command::new(gcc)
        .arg("-print-libgcc-file-name")
        .output()
        .unwrap();
    let libgcc = PathBuf::from(String::from_utf8_lossy(&libgcc.stdout).trim());
    let libc = gcc_file(gcc, "libc.a");
    let mut link = Command::new(crate::bald_executable());
    link.arg("--no-fork");
    let sysroot = Command::new(gcc).arg("--print-sysroot").output().unwrap();
    let sysroot = String::from_utf8_lossy(&sysroot.stdout);
    if !sysroot.trim().is_empty() {
        link.arg(format!("--sysroot={}", sysroot.trim()));
    }
    let (crt1, begin, end, libs) = match interp {
        None => {
            link.arg("-static");
            let libs = ["--start-group", "-lgcc", "-lgcc_eh", "-lc", "--end-group"];
            ("crt1.o", "crtbeginT.o", "crtend.o", libs)
        }
        Some(interp) => {
            link.args(["-pie", "-dynamic-linker", interp]);
            let libs = ["-lgcc", "--as-needed", "-lgcc_s", "--no-as-needed", "-lc"];
            ("Scrt1.o", "crtbeginS.o", "crtendS.o", libs)
        }
    };
    link.arg("-o").arg(exe);
    link.args([crt1, "crti.o", begin].map(|crt| gcc_file(gcc, crt)));
    link.arg(obj);
    for dir in [&libgcc, &libc] {
        link.arg(format!("-L{}", dir.parent().unwrap().display()));
    }
    link.args(libs)
        .args([end, "crtn.o"].map(|crt| gcc_file(gcc, crt)));
    crate::elf_core::output_ok(&mut link, "bald glibc link");
}

/// Run `exe` under `qemu` (against `gcc`'s sysroot when `dynamic`); it must
/// succeed and print a line starting with `want`.
pub fn run_glibc(gcc: &str, qemu: &str, exe: &Path, dynamic: bool, want: &str) {
    let mut run = Command::new(qemu);
    if dynamic {
        let libc = gcc_file(gcc, "libc.a");
        run.arg("-L").arg(libc.parent().unwrap().parent().unwrap());
    }
    let run = crate::elf_core::output_ok(run.arg(exe), "the glibc program");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.starts_with(want), "unexpected output: {stdout:?}");
}

/// The reference mold binary, when it exists (`BALD_MOLD` overrides the path).
pub fn mold() -> Option<PathBuf> {
    let mold = std::env::var_os("BALD_MOLD")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/dev/shm/bald-mold-attribution-build/release/mold"));
    mold.exists().then_some(mold)
}

/// The linker a cross compiler driver runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ld {
    Bald,
    Gnu,
    Mold,
}

/// A scratch directory where a GNU cross toolchain's compiler driver links
/// with bald (or GNU ld, or mold) and qemu-user runs the result against the
/// sysroot's glibc. File names are relative to the directory.
pub struct Cross {
    pub dir: tempfile::TempDir,
    /// The toolchain prefix, such as `arm-linux-gnueabihf-`.
    pub prefix: &'static str,
    pub sysroot: &'static str,
    pub qemu: &'static str,
    /// Environment for every compiler driver run.
    pub env: Vec<(&'static str, String)>,
    /// Arguments after every compiler driver run's own.
    pub trailing_args: &'static [&'static str],
}

impl Cross {
    /// The harness for `<prefix>gcc` (and `<prefix>g++` when `cxx`), one of
    /// `qemus`, and a sysroot with a static glibc; `None`, after printing
    /// `skip`, when the host lacks any of them.
    pub fn glibc(
        prefix: &'static str,
        qemus: &[&'static str],
        sysroot: &'static str,
        cxx: bool,
        skip: &str,
    ) -> Option<Cross> {
        let qemu = qemus.iter().copied().find(|qemu| available(qemu));
        let usable = available(&format!("{prefix}gcc"))
            && (!cxx || available(&format!("{prefix}g++")))
            && Path::new(sysroot).join("lib/libc.a").exists();
        match qemu.filter(|_| usable) {
            Some(qemu) => Some(Cross::new(prefix, sysroot, qemu)),
            None => {
                eprintln!("{skip}");
                None
            }
        }
    }

    pub fn new(prefix: &'static str, sysroot: &'static str, qemu: &'static str) -> Cross {
        let dir = tempfile::tempdir().expect("tempdir");
        let bdir = dir.path().join("bdir");
        std::fs::create_dir_all(&bdir).unwrap();
        make_file_link(crate::bald_executable(), bdir.join("ld")).unwrap();
        Cross {
            dir,
            prefix,
            sysroot,
            qemu,
            env: Vec::new(),
            trailing_args: &[],
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    /// A directory whose `ld` is mold, when the reference binary exists.
    pub fn mold_dir(&self) -> Option<PathBuf> {
        let mold = mold()?;
        let dir = self.path("molddir");
        if !dir.exists() {
            std::fs::create_dir_all(&dir).unwrap();
            make_file_link(&mold, dir.join("ld")).unwrap();
        }
        Some(dir)
    }

    /// Run the `<prefix><driver>` compiler driver (`gcc` or `g++`) in the
    /// directory, linking with `ld`.
    pub fn driver(&self, driver: &str, ld: Ld, args: &[&str]) -> Output {
        let mut cmd = Command::new(format!("{}{driver}", self.prefix));
        match ld {
            Ld::Bald => {
                cmd.arg(format!("-B{}", self.path("bdir").display()));
            }
            Ld::Mold => {
                cmd.arg(format!("-B{}", self.mold_dir().unwrap().display()));
            }
            Ld::Gnu => {}
        }
        cmd.current_dir(self.dir.path())
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .args(args)
            .args(self.trailing_args)
            .output()
            .expect("run the cross compiler")
    }

    pub fn ok(&self, driver: &str, ld: Ld, args: &[&str]) {
        let out = self.driver(driver, ld, args);
        assert!(
            out.status.success(),
            "{driver} ({ld:?}) {args:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Compile or link C with bald as the driver's `ld`.
    pub fn cc(&self, args: &[&str]) {
        self.ok("gcc", Ld::Bald, args);
    }

    /// The same with GNU ld: the comparison baseline.
    pub fn gnu(&self, args: &[&str]) {
        self.ok("gcc", Ld::Gnu, args);
    }

    /// Compile or link C++ with bald as the driver's `ld`.
    pub fn cxx(&self, args: &[&str]) {
        self.ok("g++", Ld::Bald, args);
    }

    /// A C link bald must refuse; its diagnostics.
    pub fn fails(&self, args: &[&str]) -> String {
        let out = self.driver("gcc", Ld::Bald, args);
        assert!(!out.status.success(), "{args:?} unexpectedly linked");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    /// Run bald itself in the directory.
    pub fn bald(&self, args: &[&str]) -> Output {
        Command::new(crate::bald_executable())
            .current_dir(self.dir.path())
            .args(args)
            .output()
            .expect("run bald")
    }

    pub fn bald_ok(&self, args: &[&str]) {
        let out = self.bald(args);
        assert!(
            out.status.success(),
            "bald {args:?}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Run the toolchain's `<prefix><tool>` in the directory, requiring
    /// success.
    pub fn tool(&self, tool: &str, args: &[&str]) -> Output {
        let out = Command::new(format!("{}{tool}", self.prefix))
            .current_dir(self.dir.path())
            .args(args)
            .output()
            .unwrap_or_else(|error| panic!("run {tool}: {error}"));
        assert!(
            out.status.success(),
            "{tool} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    /// A binutils tool's view of `name`, which must come with no complaint.
    pub fn view(&self, tool: &str, args: &[&str], name: &str) -> String {
        let out = self.tool(tool, &[args, &[name]].concat());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.trim().is_empty(), "{tool} {args:?} {name}: {stderr}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    pub fn readelf(&self, args: &[&str], name: &str) -> String {
        self.view("readelf", &[args, &["-W"]].concat(), name)
    }

    /// The ELF header's `Flags:` line.
    pub fn header_flags(&self, name: &str) -> String {
        self.readelf(&["-h"], name)
            .lines()
            .find(|line| line.contains("Flags:"))
            .unwrap_or_default()
            .to_string()
    }

    /// Dynamic relocations of the `kind` family (such as `R_SH_`) as sorted
    /// `type symbol` strings: what the loader will do, without addresses.
    pub fn dynamic_relocations(&self, name: &str, kind: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .readelf(&["-r"], name)
            .lines()
            .filter(|line| line.contains(kind))
            .map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                format!("{} {}", fields[2], fields.get(4).unwrap_or(&""))
            })
            .collect();
        out.sort();
        out
    }

    /// A section's (address, size).
    pub fn section(&self, name: &str, section: &str) -> Option<(u64, u64)> {
        self.readelf(&["-S"], name).lines().find_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?.split_once(']')?.1;
            let fields: Vec<&str> = rest.split_whitespace().collect();
            (*fields.first()? == section).then_some(())?;
            Some((
                u64::from_str_radix(fields.get(2)?, 16).ok()?,
                u64::from_str_radix(fields.get(4)?, 16).ok()?,
            ))
        })
    }

    pub fn section_size(&self, name: &str, section: &str) -> u64 {
        self.section(name, section)
            .unwrap_or_else(|| panic!("no {section} in {name}"))
            .1
    }

    pub fn symbol(&self, name: &str, symbol: &str) -> Option<u64> {
        self.readelf(&["-s"], name).lines().find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.last() == Some(&symbol))
                .then(|| u64::from_str_radix(fields.get(1)?, 16).ok())
                .flatten()
        })
    }

    pub fn dynamic_tag(&self, name: &str, tag: &str) -> Option<u64> {
        self.readelf(&["-d"], name).lines().find_map(|line| {
            let rest = line.split_once(&format!("({tag})"))?.1;
            let value = rest.split_whitespace().next()?;
            u64::from_str_radix(value.trim_start_matches("0x"), 16).ok()
        })
    }

    /// Run `exe` under qemu with the libraries in `libs` and `env` set in
    /// the guest: its stdout then stderr, and its exit status.
    pub fn run_in(&self, exe: &str, libs: &str, env: &[(&str, &str)]) -> (String, Option<i32>) {
        let mut set = format!("LD_LIBRARY_PATH={}", self.path(libs).display());
        for (key, value) in env {
            set.push_str(&format!(",{key}={value}"));
        }
        let out = Command::new(self.qemu)
            .env("QEMU_LD_PREFIX", self.sysroot)
            .env("QEMU_SET_ENV", set)
            .arg(self.path(exe))
            .output()
            .expect("run under qemu");
        (
            String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr),
            out.status.code(),
        )
    }

    pub fn run(&self, exe: &str, env: &[(&str, &str)]) -> (String, Option<i32>) {
        self.run_in(exe, ".", env)
    }

    /// Run `exe` with the libraries in `libs`; it must print `want` and exit 0.
    pub fn expect_in(&self, exe: &str, libs: &str, want: &str) {
        let (out, code) = self.run_in(exe, libs, &[]);
        assert_eq!(out, want, "{exe} with {libs} printed the wrong thing");
        assert_eq!(code, Some(0), "{exe} exited {code:?}");
    }

    pub fn expect(&self, exe: &str, want: &str) {
        self.expect_in(exe, ".", want);
    }
}

pub fn compile_object(compiler: &str, source: &Path, object: &Path, flags: &[&str]) {
    crate::elf_core::output_ok(
        Command::new(compiler)
            .args(flags)
            .arg("-c")
            .arg(source)
            .arg("-o")
            .arg(object),
        "cross compile",
    );
}

pub const EXECUTABLE_MODES: &[(&str, &[&str])] = &[
    ("static", &["-static"]),
    ("dynamic", &["-no-pie"]),
    ("pie", &["-fPIE", "-pie"]),
    ("lazy", &["-Wl,-z,lazy"]),
    ("now", &["-fPIE", "-pie", "-Wl,-z,now"]),
];
pub const DSO_MODES: &[(&str, &[&str])] = &[
    ("nopie", &["-no-pie"]),
    ("lazy", &["-no-pie", "-Wl,-z,lazy"]),
    ("pie", &["-fPIE", "-pie"]),
    ("pie-lazy", &["-fPIE", "-pie", "-Wl,-z,lazy"]),
];
