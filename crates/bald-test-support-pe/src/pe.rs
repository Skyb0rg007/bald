use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use bald_test_support_base::elf_core::output_ok;
use bald_test_support_base::elf_tools::available;

/// Run a PE image directly on Windows, or through Wine on other hosts.
pub fn pe_command(image: &Path) -> Option<Command> {
    #[cfg(windows)]
    {
        Some(Command::new(image))
    }
    #[cfg(not(windows))]
    {
        if !Command::new("wine").arg("--version").output().is_ok_and(|output| output.status.success()) {
            return None;
        }
        let mut command = Command::new("wine");
        command.arg(image).env("WINEDEBUG", "-all").env_remove("TMPDIR");
        Some(command)
    }
}

/// Captured process execution with a portable deadline. The polling is test
/// harness only; production linker timing is unaffected.
pub fn output_with_timeout(command: &mut Command, timeout: Duration) -> (Output, bool) {
    let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            return (child.wait_with_output().unwrap(), false);
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            return (child.wait_with_output().unwrap(), true);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// clang can emit COFF for the MSVC target, and the LLVM binutils understand
/// PE — both are required.
pub fn tools() -> bool {
    // `-` (stdin) must be the only input, or clang refuses `-o` with multiple
    // inputs. stdin is closed so the compiler reads EOF instead of blocking
    // on the terminal. Tests probe in parallel, so each writes its own
    // temporary output rather than racing on a shared path.
    let Ok(probe_dir) = tempfile::tempdir() else {
        return false;
    };
    let clang_coff = Command::new("clang")
        .args(["--target=x86_64-pc-windows-msvc", "-c", "-x", "c", "-", "-o"])
        .arg(probe_dir.path().join("probe.obj"))
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success());
    clang_coff && available("llvm-readobj")
}

/// Whether `program --version` can be launched at all (its status is ignored).
pub fn has(program: &str) -> bool {
    Command::new(program).arg("--version").output().is_ok()
}

/// The x86-64 MinGW GNU ld the PE suites compare with: `BALD_REFERENCE_MINGW_LD`,
/// else the GNU ld 2.44 build `scripts/build-gnu-ld.sh` installs, else the
/// host's `x86_64-w64-mingw32-ld` (on Ubuntu 24.04 a 2.42 snapshot, whose
/// export ordering differs). `None` when none of them runs.
pub fn reference_mingw_ld() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("BALD_REFERENCE_MINGW_LD") {
        let path = PathBuf::from(path);
        assert!(has(&path.to_string_lossy()), "BALD_REFERENCE_MINGW_LD={} does not run", path.display());
        return Some(path);
    }
    let pinned = Path::new("/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld");
    if pinned.is_file() {
        return Some(pinned.to_owned());
    }
    has("x86_64-w64-mingw32-ld").then(|| PathBuf::from("x86_64-w64-mingw32-ld"))
}

/// The GNU binutils `tool` (`nm`, `objdump`, ...) of the `arch` mingw-w64
/// toolchain. Cross toolchains install it prefixed; MSYS2 ships only the
/// unprefixed binary, which the toolchain's gcc locates.
pub fn mingw_tool(arch: &str, tool: &str) -> String {
    let prefixed = format!("{arch}-w64-mingw32-{tool}");
    if has(&prefixed) {
        return prefixed;
    }
    Command::new(format!("{arch}-w64-mingw32-gcc"))
        .arg(format!("-print-prog-name={tool}"))
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|path| Path::new(path).is_absolute() && Path::new(path).is_file())
        .unwrap_or(prefixed)
}

/// An assembler for `triple`, ready for `-o OUT IN`: llvm-mc where it is
/// installed, else clang's integrated assembler (the same MC layer), as the
/// Windows LLVM installer ships no llvm-mc.
pub fn assembler(triple: &str) -> Command {
    static LLVM_MC: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *LLVM_MC.get_or_init(|| has("llvm-mc")) {
        let mut command = Command::new("llvm-mc");
        command.args(["-triple", triple, "-filetype=obj"]);
        command
    } else {
        let mut command = Command::new("clang");
        command.arg(format!("--target={triple}")).args([
            "-fintegrated-as",
            "-mno-incremental-linker-compatible",
            "-c",
            "-x",
            "assembler",
        ]);
        command
    }
}

/// Run a command that must succeed and return its stdout.
pub fn run(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Run a command that must fail and return its stderr.
pub fn run_err(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(!output.status.success(), "{command:?} unexpectedly succeeded");
    stderr(&output)
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Panic with the captured stderr unless `output` succeeded.
pub fn assert_ok(output: &Output) {
    assert!(output.status.success(), "{}", stderr(output));
}

/// `llvm-readobj <args> <path>`, which must succeed.
pub fn readobj(args: &[&str], path: &Path) -> String {
    run(Command::new("llvm-readobj").args(args).arg(path))
}

/// `bald --no-fork -e <entry> -o <out>`, ready for inputs and flags.
pub fn bald(entry: &str, out: &Path) -> Command {
    let mut command = Command::new(crate::bald_executable());
    command.args(["--no-fork", "-e", entry, "-o"]).arg(out);
    command
}

/// A freestanding MSVC invocation with an explicit lld-link personality.
pub fn bald_msvc(entry: &str, out: &Path) -> Command {
    let mut command = Command::new(crate::bald_executable());
    command
        .args(["-flavor", "link", "--no-fork"])
        .arg(format!("/entry:{entry}"))
        .args(["/subsystem:console", "/nodefaultlib"])
        .arg(format!("/out:{}", out.display()));
    command
}

/// Bald run under the name `lld-link` (a link in `dir`), as MSVC-style
/// build systems invoke it, ready for flags.
pub fn bald_as_lld_link(dir: &Path) -> Command {
    let link = dir.join(format!("lld-link{}", std::env::consts::EXE_SUFFIX));
    if !link.exists() {
        // Threads of one test may race to make it: one link is enough.
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(crate::bald_executable(), &link);
        #[cfg(not(unix))]
        let made = std::fs::copy(crate::bald_executable(), &link).map(drop);
        if let Err(error) = made
            && error.kind() != std::io::ErrorKind::AlreadyExists
        {
            panic!("cannot link {}: {error}", link.display());
        }
    }
    let mut command = Command::new(link);
    command.arg("--no-fork");
    command
}

/// A freestanding console invocation of the reference `lld-link`, ready for inputs and flags.
pub fn lld_link(entry: &str, out: &Path) -> Command {
    let mut command = reference_lld(Flavor::LldLink);
    command
        .arg(format!("/entry:{entry}"))
        .args(["/subsystem:console", "/nodefaultlib"])
        .arg(format!("/out:{}", out.display()));
    command
}

/// Whether `needle` occurs anywhere in `haystack`.
pub fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// Whether the file at `path` contains the little-endian bytes of `marker`.
pub fn file_has_u64(path: &Path, marker: u64) -> bool {
    contains_bytes(&std::fs::read(path).unwrap(), &marker.to_le_bytes())
}

/// When a PE runner exists (Windows or Wine), run `image` and assert that it
/// exits with 42.
pub fn assert_runs_42(image: &Path) {
    if let Some(mut command) = pe_command(image) {
        assert_eq!(command.status().unwrap().code(), Some(42));
    }
}

/// On Windows hosts only, run `image` natively and assert its exit status.
pub fn assert_windows_exit(image: &Path, expected: i32) {
    if cfg!(windows) {
        assert_eq!(Command::new(image).status().unwrap().code(), Some(expected));
    }
}

/// When a PE runner exists, run `image` in the 64-bit Wine prefix `prefix`
/// and assert its exit status.
pub fn assert_exit_in_prefix(image: &Path, prefix: &Path, expected: i32) {
    let Some(mut command) = pe_command(image) else {
        return;
    };
    let output = command.env("WINEPREFIX", prefix).env("WINEARCH", "win64").output().unwrap();
    assert_eq!(output.status.code(), Some(expected), "{}: {}", image.display(), stderr(&output));
}

/// Parse a `0x`-prefixed (or bare) hexadecimal field.
pub fn hex(value: &str) -> u64 {
    u64::from_str_radix(value.trim().trim_start_matches("0x"), 16).unwrap()
}

pub struct P {
    pub dir: tempfile::TempDir,
}
impl Default for P {
    fn default() -> Self {
        Self::new()
    }
}
impl P {
    pub fn new() -> Self {
        P { dir: tempfile::tempdir().unwrap() }
    }
    pub fn path(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }
    pub fn assemble(&self, name: &str, triple: &str, source: &str) -> PathBuf {
        let path = self.path(&format!("{name}.s"));
        std::fs::write(&path, source).unwrap();
        let object = self.path(&format!("{name}.obj"));
        run(assembler(triple).arg("-o").arg(&object).arg(&path));
        object
    }
    pub fn cc(&self, name: &str, src: &str) -> PathBuf {
        self.cc_target("x86_64-pc-windows-msvc", name, src)
    }
    pub fn cc_arm64(&self, name: &str, src: &str) -> PathBuf {
        self.cc_target("aarch64-pc-windows-msvc", name, src)
    }
    pub fn cc_target(&self, target: &str, name: &str, src: &str) -> PathBuf {
        self.cc_flags(target, name, src, &[])
    }
    /// `cc_target` with extra clang flags (e.g. -fcommon, which is what makes
    /// a tentative definition a COFF common symbol rather than a .bss one).
    pub fn cc_flags(&self, target: &str, name: &str, src: &str, extra: &[&str]) -> PathBuf {
        let s = self.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("obj");
        output_ok(
            Command::new("clang")
                .args([&format!("--target={target}"), "-O1", "-c"])
                .args(extra)
                .arg(&s)
                .arg("-o")
                .arg(&o),
            "clang",
        );
        o
    }
    pub fn link_bald(&self, out: &str, entry: &str, objs: &[&Path]) -> PathBuf {
        let exe = self.path(out);
        output_ok(bald(entry, &exe).args(objs), "bald");
        exe
    }
    /// `link_bald`'s lld-link counterpart, for reference images.
    pub fn link_lld(&self, out: &str, entry: &str, inputs: &[&Path]) -> PathBuf {
        let exe = self.path(out);
        output_ok(lld_link(entry, &exe).args(inputs), "lld-link");
        exe
    }
    /// An MSVC-style static library built by llvm-lib.
    pub fn llvm_lib(&self, name: &str, members: &[&Path]) -> PathBuf {
        let lib = self.path(name);
        output_ok(Command::new("llvm-lib").arg(format!("/out:{}", lib.display())).args(members), "llvm-lib");
        lib
    }
    /// A GNU-style archive; LLVM can otherwise infer COFF from its members.
    pub fn llvm_ar(&self, name: &str, members: &[&Path]) -> PathBuf {
        let lib = self.path(name);
        output_ok(Command::new("llvm-ar").args(["--format=gnu", "rcs"]).arg(&lib).args(members), "llvm-ar");
        lib
    }
    /// Synthesize an import library from a .def with llvm-dlltool.
    pub fn import_lib(&self, dll: &str, exports: &[&str]) -> Option<PathBuf> {
        if !has("llvm-dlltool") {
            return None;
        }
        let def = self.path(&format!("{dll}.def"));
        std::fs::write(&def, format!("LIBRARY {dll}.dll\nEXPORTS\n{}\n", exports.join("\n"))).unwrap();
        let lib = self.path(&format!("{dll}.lib"));
        output_ok(
            Command::new("llvm-dlltool").args(["-m", "i386:x86-64", "-d"]).arg(&def).arg("-l").arg(&lib),
            "llvm-dlltool",
        );
        Some(lib)
    }
}

/// One field of `llvm-readobj --file-headers`, e.g. "AddressOfEntryPoint".
pub fn header_field(exe: &Path, key: &str) -> String {
    let out = Command::new("llvm-readobj").arg("--file-headers").arg(exe).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find(|l| l.trim_start().starts_with(&format!("{key}:")))
        .map(|l| l.split(':').nth(1).unwrap().trim().to_string())
        .unwrap_or_default()
}

pub fn pdb_stream(bytes: &[u8], wanted: usize) -> Vec<u8> {
    let block = le_u32(bytes, 32);
    let directory = pdb_directory(bytes);
    let dir32 = |at: usize| le_u32(&directory, at);
    let streams = dir32(0);
    assert!(wanted < streams);
    let sizes: Vec<usize> = (0..streams).map(|i| dir32(4 + i * 4)).collect();
    let mut cursor = 4 + streams * 4;
    let mut result = Vec::new();
    for (stream, &size) in sizes.iter().enumerate() {
        let blocks = size.div_ceil(block);
        if stream == wanted {
            result.reserve(size);
            for i in 0..blocks {
                let source = dir32(cursor + i * 4) * block;
                let take = (size - result.len()).min(block);
                result.extend_from_slice(&bytes[source..source + take]);
            }
            return result;
        }
        cursor += blocks * 4;
    }
    unreachable!()
}

/// Every stream of a PDB, with what lld-link's `* Linker *` module records
/// of the invocation (its `S_ENVBLOCK`: directory, program, PDB path and
/// command line, and the DBI's EC name table naming the PDB) left out, so
/// links to different files can be compared.
pub fn pdb_streams_without_invocation(bytes: &[u8]) -> Vec<Vec<u8>> {
    let count = le_u32(&pdb_directory(bytes), 0);
    let mut streams: Vec<Vec<u8>> = (0..count).map(|i| pdb_stream(bytes, i)).collect();
    let mut dbi = streams[3].clone();
    let sizes: Vec<usize> = [24, 28, 32, 36, 40, 52].into_iter().map(|at| le_u32(&dbi, at)).collect();
    // The last module record.
    let (mut at, mut last) = (64, None);
    while at < 64 + sizes[0] {
        let name = at + 64;
        let name_end = name + dbi[name..].iter().position(|&b| b == 0).unwrap();
        let object_end = name_end + 1 + dbi[name_end + 1..].iter().position(|&b| b == 0).unwrap();
        last = Some((at, dbi[name..name_end].to_vec()));
        at = (object_end + 1 + 3) & !3;
    }
    let Some((record, name)) = last else {
        return streams;
    };
    if name != b"* Linker *" {
        return streams;
    }
    let stream = usize::from(u16::from_le_bytes([dbi[record + 34], dbi[record + 35]]));
    let mut symbols = Vec::new();
    let module = &streams[stream];
    let size = le_u32(&dbi, record + 36);
    let mut at = 4;
    while at < size {
        let len = usize::from(u16::from_le_bytes([module[at], module[at + 1]])) + 2;
        let kind = u16::from_le_bytes([module[at + 2], module[at + 3]]);
        if kind == 0x113d {
            at += len;
            continue;
        }
        symbols.extend_from_slice(&module[at..at + len]);
        at += len;
    }
    symbols.extend_from_slice(&module[size..]);
    streams[stream] = symbols;
    dbi[record + 36..record + 40].fill(0);
    let ec = 64 + sizes[..5].iter().sum::<usize>();
    dbi.drain(ec..ec + sizes[5]);
    dbi[52..56].fill(0);
    streams[3] = dbi;
    streams
}

fn pdb_directory(bytes: &[u8]) -> Vec<u8> {
    let block = le_u32(bytes, 32);
    let directory_size = le_u32(bytes, 44);
    let block_map = le_u32(bytes, 52);
    let mut directory = Vec::with_capacity(directory_size);
    for i in 0..directory_size.div_ceil(block) {
        let directory_block = le_u32(bytes, block_map * block + i * 4);
        let take = (directory_size - directory.len()).min(block);
        directory.extend_from_slice(&bytes[directory_block * block..directory_block * block + take]);
    }
    directory
}

/// The little-endian value at a virtual address, mapped through the section
/// that contains it (llvm-readobj --sections gives RVA/offset/size).
pub fn read_at_rva(exe: &Path, rva: u64, n: usize) -> Vec<u8> {
    let out = Command::new("llvm-readobj").args(["--sections"]).arg(exe).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    // Parse whole `Section { … }` blocks: llvm-readobj prints VirtualAddress
    // several fields before PointerToRawData, so a line-by-line scan could
    // pair one section's address with the previous section's file offset.
    for block in text.split("Section {").skip(1) {
        let field = |key: &str| -> Option<u64> {
            block.lines().map(str::trim).find_map(|l| {
                let value = l.strip_prefix(key)?.trim();
                value.strip_prefix("0x").map_or_else(|| value.parse().ok(), |hex| u64::from_str_radix(hex, 16).ok())
            })
        };
        let (Some(va), Some(off), Some(size)) =
            (field("VirtualAddress:"), field("PointerToRawData:"), field("VirtualSize:"))
        else {
            continue;
        };
        if rva >= va && rva + n as u64 <= va + size {
            let mut bytes = vec![0; n];
            let raw = field("RawDataSize:").expect("section raw size");
            let delta = rva - va;
            if off != 0 && delta < raw {
                let file = std::fs::read(exe).unwrap();
                let backed = n.min((raw - delta) as usize);
                let fo = (off + delta) as usize;
                bytes[..backed].copy_from_slice(&file[fo..fo + backed]);
            }
            return bytes;
        }
    }
    panic!("rva {rva:#x} not found in any section of {}", exe.display());
}

/// The little-endian u32 at `bytes[at..]`.
pub fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn le_u32(bytes: &[u8], at: usize) -> usize {
    read_u32(bytes, at) as usize
}

/// The file offset of the section header named `wanted`.
fn section_header(file: &[u8], wanted: &[u8]) -> Option<usize> {
    let le_u16 = |at: usize| u16::from_le_bytes(file[at..at + 2].try_into().unwrap()) as usize;
    let coff = le_u32(file, 0x3c) + 4;
    let headers = coff + 20 + le_u16(coff + 16);
    (0..le_u16(coff + 2)).map(|index| headers + index * 40).find(|&header| {
        let name = &file[header..header + 8];
        &name[..name.iter().position(|&byte| byte == 0).unwrap_or(8)] == wanted
    })
}

/// RVA and raw initialized bytes of one generated PE section.
pub fn pe_section(exe: &Path, wanted: &[u8]) -> (u64, Vec<u8>) {
    let file = std::fs::read(exe).unwrap();
    let Some(header) = section_header(&file, wanted) else {
        panic!("section {} not found in {}", String::from_utf8_lossy(wanted), exe.display());
    };
    let virtual_size = le_u32(&file, header + 8);
    let rva = le_u32(&file, header + 12) as u64;
    let raw_size = le_u32(&file, header + 16);
    let raw = le_u32(&file, header + 20);
    let size = virtual_size.min(raw_size);
    (rva, file[raw..raw + size].to_vec())
}

/// The section's RVA and the first 8-byte aligned value in it that lies in
/// `range` (an absolute pointer into the image).
pub fn first_pointer_in(exe: &Path, wanted: &[u8], range: std::ops::Range<u64>) -> (u64, u64) {
    let (rva, bytes) = pe_section(exe, wanted);
    let pointer = bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .find(|value| range.contains(value))
        .unwrap_or_else(|| panic!("no image pointer in {}", exe.display()));
    (rva, pointer)
}

pub fn pe_section_bytes(exe: &Path, wanted: &[u8]) -> Vec<u8> {
    pe_section(exe, wanted).1
}

pub fn pe_has_section(exe: &Path, wanted: &[u8]) -> bool {
    section_header(&std::fs::read(exe).unwrap(), wanted).is_some()
}

pub fn pe_data_directory(exe: &Path, index: usize) -> (u32, u32) {
    let file = std::fs::read(exe).unwrap();
    let optional = le_u32(&file, 0x3c) + 4 + 20;
    assert_eq!(&file[optional..optional + 2], &0x20bu16.to_le_bytes());
    assert!(index < le_u32(&file, optional + 108));
    let at = optional + 112 + index * 8;
    (read_u32(&file, at), read_u32(&file, at + 4))
}

pub fn coff_relocation_offset(object: &Path, kind: &str, symbol: &str) -> usize {
    let output = Command::new("llvm-readobj").arg("--relocations").arg(object).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text
        .lines()
        .find(|line| line.contains(kind) && line.contains(symbol))
        .unwrap_or_else(|| panic!("no {kind} relocation against {symbol}:\n{text}"));
    usize::from_str_radix(line.split_whitespace().next().unwrap().trim_start_matches("0x"), 16).unwrap()
}

pub fn arm64_veneer_target(text_rva: u64, text: &[u8], veneer: usize) -> u64 {
    let adrp = u32::from_le_bytes(text[veneer..veneer + 4].try_into().unwrap());
    let encoded = (((adrp >> 29) & 0x3) | ((adrp >> 3) & 0x1f_fffc)) as i64;
    let page_delta = (encoded << 43) >> 43;
    let page = (((text_rva + veneer as u64) as i64 >> 12) + page_delta) << 12;
    let add = u32::from_le_bytes(text[veneer + 4..veneer + 8].try_into().unwrap());
    (page as u64) + u64::from((add >> 10) & 0xfff)
}

/// Execute an import-free ARM64 PE payload under qemu by mapping every raw PE
/// section at ImageBase+RVA in a tiny ELF carrier. The instructions and data
/// are the exact bytes bald emitted; only the Windows image loader is replaced.
pub fn run_arm64_pe_payload(t: &P, exe: &Path, resolve_first_import: bool) -> Option<i32> {
    for tool in ["qemu-aarch64-static", "aarch64-linux-gnu-as", "aarch64-linux-gnu-ld", "aarch64-linux-gnu-objcopy"] {
        if !has(tool) {
            return None;
        }
    }
    let image = std::fs::read(exe).unwrap();
    let pe = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
    let coff = pe + 4;
    let nsec = u16::from_le_bytes(image[coff + 2..coff + 4].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(image[coff + 16..coff + 18].try_into().unwrap()) as usize;
    let opt = coff + 20;
    let entry_rva = u32::from_le_bytes(image[opt + 16..opt + 20].try_into().unwrap()) as u64;
    let image_base = u64::from_le_bytes(image[opt + 24..opt + 32].try_into().unwrap());
    let iat_rva = u32::from_le_bytes(image[opt + 112 + 12 * 8..opt + 116 + 12 * 8].try_into().unwrap()) as u64;

    let wrapper = t.path("arm64_payload_start.s");
    let loader = if resolve_first_import {
        assert_ne!(iat_rva, 0, "requested an IAT patch for an image with no IAT");
        format!(" ldr x16, ={:#x}\n adr x17, imported_exit\n str x17, [x16]\n", image_base + iat_rva)
    } else {
        String::new()
    };
    std::fs::write(
        &wrapper,
        format!(
            ".text\n.globl _start\n_start:\n{} ldr x16, ={:#x}\n blr x16\n mov x8, #93\n svc #0\nimported_exit:\n mov x8, #93\n svc #0\n",
            loader,
            image_base + entry_rva
        ),
    )
    .unwrap();
    let wrapper_obj = t.path("arm64_payload_start.o");
    output_ok(Command::new("aarch64-linux-gnu-as").arg(&wrapper).arg("-o").arg(&wrapper_obj), "aarch64 as");

    let sh = opt + opt_size;
    let mut script = String::from("ENTRY(_start)\nSECTIONS {\n . = 0x10000; .boot : { *(.text) }\n");
    let mut payload_objects = Vec::new();
    for i in 0..nsec {
        let at = sh + i * 40;
        let rva = u32::from_le_bytes(image[at + 12..at + 16].try_into().unwrap()) as u64;
        let raw_size = u32::from_le_bytes(image[at + 16..at + 20].try_into().unwrap()) as usize;
        let raw = u32::from_le_bytes(image[at + 20..at + 24].try_into().unwrap()) as usize;
        let characteristics = u32::from_le_bytes(image[at + 36..at + 40].try_into().unwrap());
        if raw_size == 0 {
            continue;
        }
        let bin = t.path(&format!("arm64_payload_{i}.bin"));
        let obj = t.path(&format!("arm64_payload_{i}.o"));
        std::fs::write(&bin, &image[raw..raw + raw_size]).unwrap();
        let section = format!(".pe{i}");
        // Windows' loader can write a read-only IAT while resolving imports.
        // Give the carrier's patching code the same temporary access.
        let patch_iat = resolve_first_import && (rva..rva + raw_size as u64).contains(&iat_rva);
        let flags = if characteristics & 0x2000_0000 != 0 && patch_iat {
            "alloc,load,code,contents"
        } else if characteristics & 0x2000_0000 != 0 {
            "alloc,load,readonly,code,contents"
        } else if characteristics & 0x8000_0000 != 0 || patch_iat {
            "alloc,load,data,contents"
        } else {
            "alloc,load,readonly,data,contents"
        };
        output_ok(
            Command::new("aarch64-linux-gnu-objcopy")
                .args(["-I", "binary", "-O", "elf64-littleaarch64", "-B", "aarch64"])
                .arg(&bin)
                .arg(&obj)
                .arg("--rename-section")
                .arg(format!(".data={section},{flags}")),
            "aarch64 objcopy",
        );
        script.push_str(&format!(" . = {:#x}; {section} : {{ *({section}) }}\n", image_base + rva));
        payload_objects.push(obj);
    }
    script.push_str("}\n");
    let script_path = t.path("arm64_payload.ld");
    std::fs::write(&script_path, script).unwrap();
    let carrier = t.path("arm64_payload.elf");
    output_ok(
        Command::new("aarch64-linux-gnu-ld")
            .arg("-T")
            .arg(&script_path)
            .arg(&wrapper_obj)
            .args(&payload_objects)
            .arg("-o")
            .arg(&carrier),
        "aarch64 ld",
    );
    let status = Command::new("qemu-aarch64-static").arg(&carrier).status().unwrap();
    Some(status.code().unwrap_or(139))
}

/// Execute a self-contained Windows ARM64 payload on an Apple Silicon host.
/// The fixture must align sections to the host's 16 KiB pages and use no OS APIs.
/// Windows loader services and unwind dispatch are not emulated.
pub fn run_arm64_pe_payload_on_macos(t: &P, exe: &Path) -> Option<i32> {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        return None;
    }
    let bytes = std::fs::read(exe).unwrap();
    let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
    let u32_at = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let pe = u32_at(0x3c);
    let opt = pe + 24;
    let base = u64::from_le_bytes(bytes[opt + 24..opt + 32].try_into().unwrap());
    let size = u32_at(opt + 56);
    let mut image = vec![0u8; size];
    let headers = u32_at(opt + 60);
    image[..headers].copy_from_slice(&bytes[..headers]);
    let mut protect = String::new();
    for i in 0..u16_at(pe + 6) {
        let at = opt + u16_at(pe + 20) + i * 40;
        let rva = u32_at(at + 12);
        assert_eq!(rva % 16384, 0, "native PE payload needs --section-alignment=16384");
        let raw = u32_at(at + 20);
        let len = u32_at(at + 16);
        image[rva..rva + len].copy_from_slice(&bytes[raw..raw + len]);
        if u32_at(at + 36) & 0x20000000 != 0 {
            assert_eq!(u32_at(at + 36) & 0x80000000, 0, "native payload needs separate code and writable data");
            let length = (u32_at(at + 8).max(len) + 16383) & !16383;
            protect.push_str(&format!("assert(mprotect(p+{rva},{length},PROT_READ|PROT_EXEC)==0);\n"));
        }
    }
    let payload = t.path("native-arm64-payload.bin");
    std::fs::write(&payload, image).unwrap();
    let source = t.path("native-arm64-loader.c");
    std::fs::write(
        &source,
        format!(
            r#"
#include <assert.h>
#include <stdio.h>
#include <sys/mman.h>
int main(int argc,char **argv) {{
    assert(argc==2);
    char *p=mmap((void*){base}ULL,{size},PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
    assert(p==(void*){base}ULL);
    FILE *f=fopen(argv[1],"rb");assert(f);
    assert(fread(p,1,{size},f)=={size});fclose(f);
    __builtin___clear_cache(p,p+{size});
    {protect}
    return ((int(*)(void))(p+{entry}))();
}}
"#,
            entry = u32_at(opt + 16)
        ),
    )
    .unwrap();
    let loader = t.path("native-arm64-loader");
    let output = Command::new("/usr/bin/clang").arg(&source).arg("-o").arg(&loader).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let output = Command::new(loader).arg(payload).output().unwrap();
    Some(output.status.code().unwrap_or_else(|| panic!("native PE payload failed: {output:?}")))
}

pub fn export_rva(image: &Path, name: &str) -> u64 {
    readobj(&["--coff-exports"], image)
        .split("Export {")
        .skip(1)
        .find(|block| block.lines().any(|line| line.trim() == format!("Name: {name}")))
        .unwrap()
        .lines()
        .find_map(|line| line.trim().strip_prefix("RVA: 0x"))
        .map(|rva| u64::from_str_radix(rva, 16).unwrap())
        .unwrap()
}

/// `gcc`'s own link line for `args` in `dir`, with bald as the linker.
pub fn gcc_bald_command(gcc: &str, dir: &Path, args: &[&str]) -> Command {
    let out = Command::new(gcc).current_dir(dir).arg("-###").args(args).output().unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    let line = text.lines().find(|l| l.contains("collect2")).expect("gcc -### shows the link line");
    let words: Vec<&str> = line
        .split_whitespace()
        .map(|w| w.trim_matches('"'))
        .filter(|w| !w.starts_with("-plugin") && !w.ends_with("liblto_plugin.so"))
        .collect();
    let mut command = Command::new(bald_test_support_base::bald_executable());
    command.current_dir(dir).args(&words[1..]);
    command
}
