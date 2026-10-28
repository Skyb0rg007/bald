//! Target defaults and informational output for GNU-style ELF drivers.
use bald_elf_types::Arch;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

#[derive(Default)]
pub struct Information {
    pub print_output_format: bool,
    pub output_format: Option<String>,
    pub no_standard_libraries: bool,
}

pub fn host() -> Arch {
    if cfg!(target_arch = "aarch64") {
        Arch::Aarch64
    } else if cfg!(target_arch = "riscv64") {
        Arch::Riscv64
    } else if cfg!(target_arch = "x86") {
        Arch::X86
    } else {
        Arch::X86_64
    }
}

/// Configured cross drivers select a default before explicit -m options.
pub fn program_emulation(program: Option<&OsStr>) -> Option<String> {
    let path = Path::new(program?);
    let name = path.file_name()?.to_str()?;
    let name = name.strip_suffix(".exe").unwrap_or(name);
    let triple = name
        .strip_suffix("-ld.lld")
        .or_else(|| name.strip_suffix("-ld.bfd"))
        .or_else(|| name.strip_suffix("-ld"))
        .or_else(|| {
            if !matches!(name, "ld" | "ld.bfd" | "ld.lld" | "ld.gold" | "ld.mold") {
                return None;
            }
            let bin = path.parent()?;
            (bin.file_name()? == "bin").then_some(())?;
            bin.parent()?.file_name()?.to_str()
        })?;
    let arch = triple.split('-').next()?;
    let emulation = match arch {
        "x86_64" | "amd64" => "elf_x86_64",
        "i386" | "i486" | "i586" | "i686" => "elf_i386",
        "aarch64" | "arm64" => "aarch64linux",
        "aarch64_be" => "aarch64linuxb",
        "arm" | "armv7" | "armv7a" | "thumbv7" if triple.contains("-none-") => "armelf",
        "armeb" if triple.contains("-none-") => "armelfb",
        "arm" | "armv7" | "armv7a" | "thumbv7" => "armelf_linux_eabi",
        "armeb" => "armelfb_linux_eabi",
        "riscv64" => "elf64lriscv",
        "riscv32" => "elf32lriscv",
        "loongarch64" => "elf64loongarch",
        "loongarch32" => "elf32loongarch",
        "powerpc64le" | "ppc64le" => "elf64lppc",
        "powerpc64" | "ppc64" => "elf64ppc",
        "powerpc" | "ppc" => "elf32ppclinux",
        "s390x" => "elf64_s390",
        "sparc64" => "elf64_sparc",
        "m68k" => "m68kelf",
        "sh4" => "shlelf_linux",
        "sh4eb" => "shelf_linux",
        _ => return None,
    };
    Some(
        if triple.split('-').any(|part| part.starts_with("freebsd")) {
            format!("{emulation}_fbsd")
        } else {
            emulation.to_owned()
        },
    )
}

pub fn search_paths(arch: Arch, sysroot: &str) -> Vec<String> {
    let (triple, suffixes): (&str, &[&str]) = match arch {
        Arch::X86_64 => ("x86_64-linux-gnu", &["64"]),
        Arch::X86 => ("i386-linux-gnu", &["32"]),
        Arch::Aarch64 => ("aarch64-linux-gnu", &[]),
        Arch::Aarch64Be => ("aarch64_be-linux-gnu", &[]),
        Arch::Arm => ("arm-linux-gnueabihf", &[]),
        Arch::ArmBe => ("armeb-linux-gnueabihf", &[]),
        Arch::Riscv64 => ("riscv64-linux-gnu", &["64/lp64d", "64"]),
        Arch::Riscv64Be => ("riscv64be-linux-gnu", &["64/lp64d", "64"]),
        Arch::Riscv32 => ("riscv32-linux-gnu", &["32/ilp32d", "32"]),
        Arch::Riscv32Be => ("riscv32be-linux-gnu", &["32/ilp32d", "32"]),
        Arch::LoongArch64 => ("loongarch64-linux-gnu", &["64"]),
        Arch::LoongArch32 => ("loongarch32-linux-gnu", &[]),
        Arch::Ppc64 => ("powerpc64le-linux-gnu", &["64"]),
        Arch::Ppc64V1 | Arch::Ppc64Be => ("powerpc64-linux-gnu", &["64"]),
        Arch::Ppc32 => ("powerpc-linux-gnu", &["32"]),
        Arch::S390x => ("s390x-linux-gnu", &["64"]),
        Arch::Sparc64 => ("sparc64-linux-gnu", &["64"]),
        Arch::M68k => ("m68k-linux-gnu", &[]),
        Arch::Sh4 => ("sh4-linux-gnu", &[]),
        Arch::Sh4Be => ("sh4eb-linux-gnu", &[]),
    };
    let mut dirs: Vec<String> = ["/usr/local/lib/", "/lib/", "/usr/lib/"]
        .iter()
        .map(|prefix| format!("{prefix}{triple}"))
        .collect();
    for prefix in ["/usr/local/lib", "/lib", "/usr/lib"] {
        dirs.extend(suffixes.iter().map(|suffix| format!("{prefix}{suffix}")));
    }
    dirs.extend(["/usr/local/lib", "/lib", "/usr/lib"].map(String::from));
    dirs.extend((suffixes.iter()).map(|suffix| format!("/usr/{triple}/lib{suffix}")));
    dirs.push(format!("/usr/{triple}/lib"));
    dirs.into_iter()
        .map(|dir| format!("{sysroot}{dir}"))
        .collect()
}

pub fn search_dirs(arch: Arch) -> Vec<PathBuf> {
    search_paths(arch, "=")
        .into_iter()
        .map(PathBuf::from)
        .collect()
}

pub fn version(lld: bool) -> String {
    if lld {
        format!(
            "bald LLD 23.1.1 compatible (bald-{}) (compatible with GNU linkers)\n",
            env!("CARGO_PKG_VERSION")
        )
    } else {
        format!(
            "GNU ld (bald-{}; GNU Binutils compatible) 2.44\n",
            env!("CARGO_PKG_VERSION")
        )
    }
}

/// Replace only the first percent, preserving native paths on every platform.
pub fn map_path(path: &Path, output: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_encoded_bytes();
    let Some(at) = bytes.iter().position(|&b| b == b'%') else {
        return path.to_path_buf();
    };
    // ASCII is a self-synchronizing boundary in OsStr's encoding; concatenating
    // complete encoded OsStr values at this boundary preserves its invariants.
    let mut name = unsafe { OsStr::from_encoded_bytes_unchecked(&bytes[..at]) }.to_os_string();
    name.push(output.as_os_str());
    if at + 1 == bytes.len() {
        name.push(".map");
    } else {
        name.push(unsafe { OsStr::from_encoded_bytes_unchecked(&bytes[at + 1..]) });
    }
    name.into()
}

pub fn verbose(format: &str, base: u64, dirs: &[PathBuf]) -> String {
    let mut text = version(false);
    text.push_str(
        "using internal linker script:\n==================================================\n",
    );
    text.push_str(&format!("OUTPUT_FORMAT(\"{format}\")\nENTRY(_start)\n"));
    for dir in dirs {
        text.push_str(&format!("SEARCH_DIR(\"{}\");\n", dir.display()));
    }
    text.push_str(&include_str!("default.ld").replace("@BASE@", &format!("{base:#x}")));
    text.push_str("\n==================================================\n");
    text
}

/// An implicit emulation follows an explicit byte-order selection.
pub fn implicit_byte_order(arch: Arch, big: Option<bool>) -> Arch {
    big.and_then(|big| Arch::from_ident(arch.e_machine(), arch.is_32bit(), big))
        .unwrap_or(arch)
}
