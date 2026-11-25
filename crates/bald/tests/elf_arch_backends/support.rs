//! Helpers shared by this binary's modules.

use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::available;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

pub(crate) fn assemble(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

pub(crate) fn bald_as(t: &TestDir, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    bald_test_support_base::bald_as(&dir, name)
}

/// The big-endian ELFv1 cross compiler (Ubuntu ships it only versioned).
pub(crate) fn elfv1_gcc() -> Option<&'static str> {
    ["powerpc64-linux-gnu-gcc", "powerpc64-linux-gnu-gcc-13"].into_iter().find(|gcc| available(gcc))
}

/// `objdump -d` of one function: its instructions' raw bytes, one string
/// (space-separated hex) per instruction.
pub(crate) fn function_bytes(image: &Path, function: &str) -> Vec<String> {
    let dump = tool("objdump", &["-d", "-w"], image);
    let header = format!("<{function}>:");
    let mut inside = false;
    let mut bytes = Vec::new();
    for line in dump.lines() {
        if line.ends_with(&header) {
            inside = true;
            continue;
        }
        if inside {
            let mut fields = line.split('\t');
            let (Some(addr), Some(raw)) = (fields.next(), fields.next()) else { break };
            if !addr.trim().trim_end_matches(':').bytes().all(|b| b.is_ascii_hexdigit()) {
                break;
            }
            bytes.push(raw.trim().to_owned());
        }
    }
    bytes
}

pub(crate) fn link(dir: &Path, flavor: &str, args: &[&str]) -> Output {
    Command::new(bald_test_support_base::bald_as(dir, flavor))
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(args)
        .output()
        .unwrap()
}

pub(crate) fn linked(dir: &Path, flavor: &str, args: &[&str]) {
    let out = link(dir, flavor, args);
    assert!(out.status.success(), "bald as {flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// The `llc` that ships with the Rust toolchain (LLVM 23), if it has the
/// LoongArch backend.
pub(crate) fn llc() -> Option<PathBuf> {
    let sysroot = Command::new("rustc").args(["--print", "sysroot"]).output().ok()?;
    let host = Command::new("rustc").args(["--print", "host-tuple"]).output().ok()?;
    let sysroot = String::from_utf8_lossy(&sysroot.stdout).trim().to_owned();
    let host = String::from_utf8_lossy(&host.stdout).trim().to_owned();
    let llc = Path::new(&sysroot).join("lib/rustlib").join(host).join("bin/llc");
    let version = Command::new(&llc).arg("--version").output().ok()?;
    String::from_utf8_lossy(&version.stdout).contains("loongarch32").then_some(llc)
}

pub(crate) fn output(command: &mut Command) -> Output {
    command.env("BALD_CACHE", "0").output().expect("spawn")
}

/// A GCC that emits 32-bit PowerPC secure-PLT code: Debian/Ubuntu's
/// `powerpc-linux-gnu-gcc`, or the biarch powerpc64 compiler with `-m32`.
pub(crate) fn ppc32_gcc() -> Option<(&'static str, &'static [&'static str])> {
    if available("powerpc-linux-gnu-gcc") {
        return Some(("powerpc-linux-gnu-gcc", &[]));
    }
    ["powerpc64-linux-gnu-gcc", "powerpc64-linux-gnu-gcc-13"]
        .into_iter()
        .find(|gcc| available(gcc))
        .map(|gcc| (gcc, &["-m32"][..]))
}

pub(crate) fn run(command: &mut Command, context: &str) -> Output {
    let output = command.env("BALD_CACHE", "0").output().expect("spawn tool");
    assert!(output.status.success(), "{context}: {}", String::from_utf8_lossy(&output.stderr));
    output
}

/// Put an LA32 executable's loadable segments in an ELF64 container that
/// qemu-loongarch64 loads at the same addresses (LA32 code is LA64 code
/// below 2 GiB), and run it.
pub(crate) fn run_la32(image: &Path) -> Option<i32> {
    let data = std::fs::read(image).expect("read LA32 image");
    let u16_at = |o: usize| u16::from_le_bytes(data[o..o + 2].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
    let (entry, phoff, phnum) = (u32_at(24), u32_at(28) as usize, u16_at(44) as usize);
    let loads: Vec<[u32; 8]> = (0..phnum)
        .map(|i| std::array::from_fn(|k| u32_at(phoff + i * 32 + k * 4)))
        .filter(|p: &[u32; 8]| p[0] == 1)
        .collect();
    const DELTA: u64 = 0x1_0000;
    let mut out = vec![0u8; DELTA as usize];
    let mut put = |at: usize, bytes: &[u8]| out[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, &[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    put(16, &2u16.to_le_bytes());
    put(18, &258u16.to_le_bytes());
    put(20, &1u32.to_le_bytes());
    put(24, &u64::from(entry).to_le_bytes());
    put(32, &64u64.to_le_bytes());
    put(48, &0x43u32.to_le_bytes());
    put(52, &64u16.to_le_bytes());
    put(54, &56u16.to_le_bytes());
    put(56, &(loads.len() as u16).to_le_bytes());
    put(58, &64u16.to_le_bytes());
    for (i, p) in loads.iter().enumerate() {
        let at = 64 + i * 56;
        put(at, &1u32.to_le_bytes());
        put(at + 4, &p[6].to_le_bytes());
        let fields = [u64::from(p[1]) + DELTA, p[2].into(), p[2].into(), p[4].into(), p[5].into(), 0x1_0000];
        for (k, v) in fields.into_iter().enumerate() {
            put(at + 8 + k * 8, &v.to_le_bytes());
        }
    }
    out.extend_from_slice(&data);
    let wrapped = image.with_extension("la64");
    std::fs::write(&wrapped, out).expect("write wrapper");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapped, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    Command::new("qemu-loongarch64-static").arg(&wrapped).status().ok()?.code()
}

pub(crate) fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(
        out.status.success(),
        "{what} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

pub(crate) fn symbol(dir: &Path, image: &str, name: &str) -> u64 {
    let output = run(Command::new("nm").current_dir(dir).arg(image), "nm");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() == 3 && fields[2] == name).then(|| u64::from_str_radix(fields[0], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("{name} missing from {image}"))
}

pub(crate) fn tool(name: &str, args: &[&str], image: &Path) -> String {
    let out = Command::new(name).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

pub(crate) fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

pub(crate) fn works(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).output().is_ok_and(|out| out.status.success())
}

pub(crate) fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).expect("write input");
    path
}

pub(crate) struct Case {
    _tmp: tempfile::TempDir,
    pub(crate) dir: PathBuf,
}

impl Case {
    pub(crate) fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Assemble `source` for `triple` with LLVM MC into `name`.o.
    pub(crate) fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        std::fs::write(self.path(&format!("{name}.s")), source).unwrap();
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    pub(crate) fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.path(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    pub(crate) fn link(&self, flavor: &str, args: &[&str]) {
        let out = self.run(flavor, args);
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    pub(crate) fn readelf(&self, args: &[&str], image: &str) -> String {
        let out = Command::new("llvm-readelf").args(args).arg(self.path(image)).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
}

/// `<compiler> -c` of `source`, written as `name` in `dir`.
pub(crate) fn compile(dir: &Path, compiler: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    run_ok(Command::new(compiler).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj), compiler);
    obj
}

pub(crate) fn bald_ok(dir: &Path, personality: &str, args: &[&str]) -> Output {
    run_ok(
        Command::new(bald_test_support_base::bald_as(dir, personality))
            .env("BALD_CACHE", "0")
            .current_dir(dir)
            .args(args),
        &format!("bald ({personality}) {args:?}"),
    )
}

/// `(start, end)` of every FDE in `file`, from `readelf --debug-dump=frames`.
pub(crate) fn fde_ranges(file: &Path) -> Vec<(u64, u64)> {
    let readelf = bald_test_support_base::elf_tools::readelf();
    let out = run_ok(Command::new(readelf).arg("--debug-dump=frames").arg(file), readelf);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains(" FDE "))
        .filter_map(|line| {
            let range = line.split("pc=").nth(1)?.trim();
            let (start, end) = range.split_once("..")?;
            Some((u64::from_str_radix(start, 16).ok()?, u64::from_str_radix(end, 16).ok()?))
        })
        .collect()
}

/// `(function, bl target label)` for every `bl` inside a `<call_*>` function
/// of `objdump -d`.
pub(crate) fn call_labels(objdump: &str, file: &Path) -> Vec<(String, String)> {
    let out = run_ok(Command::new(objdump).arg("-d").arg(file), objdump);
    let mut function = String::new();
    let mut calls = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(name) = line.split_once(" <").and_then(|(_, rest)| rest.strip_suffix(">:")) {
            function = name.to_string();
        } else if line.contains("\tbl ") && function.starts_with("call_") {
            let label = line.rsplit('<').next().unwrap_or_default().trim_end_matches('>');
            calls.push((function.clone(), label.to_string()));
        }
    }
    calls
}

pub(crate) fn clang_assemble(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    let out = Command::new("clang")
        .arg(format!("--target={triple}"))
        .arg("-c")
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .expect("run clang");
    assert!(out.status.success(), "clang failed: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

pub(crate) fn bald(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(bald_test_support_base::bald_as(dir, personality))
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run bald")
}
