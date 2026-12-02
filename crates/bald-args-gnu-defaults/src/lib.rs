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
    let triple = bald_args_spelling::program::target(program)?;
    let arch = triple.split('-').next()?;
    let emulation = match arch {
        "x86_64" | "amd64" => "elf_x86_64",
        "i386" | "i486" | "i586" | "i686" => "elf_i386",
        "aarch64" | "arm64" if triple.contains("-none-") => "aarch64elf",
        "aarch64_be" if triple.contains("-none-") => "aarch64elfb",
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
    Some(if triple.split('-').any(|part| part.starts_with("freebsd")) {
        format!("{emulation}_fbsd")
    } else {
        emulation.to_owned()
    })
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
    let mut dirs: Vec<String> =
        ["/usr/local/lib/", "/lib/", "/usr/lib/"].iter().map(|prefix| format!("{prefix}{triple}")).collect();
    if arch == Arch::X86_64 {
        dirs.push("/usr/lib/x86_64-linux-gnu64".to_owned());
    } else if arch == Arch::X86 {
        dirs.push("/usr/lib/x86_64-linux-gnu32".to_owned());
    }
    for prefix in ["/usr/local/lib", "/lib", "/usr/lib"] {
        dirs.extend(suffixes.iter().map(|suffix| format!("{prefix}{suffix}")));
    }
    if arch == Arch::X86 {
        dirs.push("/usr/lib/x86_64-linux-gnu".to_owned());
    }
    dirs.extend(["/usr/local/lib", "/lib", "/usr/lib"].map(String::from));
    dirs.extend((suffixes.iter()).map(|suffix| format!("/usr/{triple}/lib{suffix}")));
    if arch == Arch::X86 {
        dirs.push("/usr/x86_64-linux-gnu/lib32".to_owned());
    }
    dirs.push(format!("/usr/{triple}/lib"));
    dirs.into_iter().map(|dir| format!("{sysroot}{dir}")).collect()
}

pub fn search_dirs(arch: Arch) -> Vec<PathBuf> {
    search_paths(arch, "=").into_iter().map(PathBuf::from).collect()
}

pub fn version(lld: bool) -> String {
    if lld {
        lld_version(true)
    } else {
        let version = bald_args_spelling::program::cli_version(env!("CARGO_PKG_VERSION"));
        format!("GNU ld (bald-{version}; GNU Binutils compatible) 2.44\n")
    }
}

pub fn lld_version(gnu_compatible: bool) -> String {
    let version = bald_args_spelling::program::cli_version(env!("CARGO_PKG_VERSION"));
    let gnu = if gnu_compatible { " (compatible with GNU linkers)" } else { "" };
    format!("bald LLD 23.1.1 compatible (bald-{version}){gnu}\n")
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

/// `--verbose`'s default script for `arch`, whose output format is `format`.
pub fn verbose_with_bind_now(format: &str, arch: Arch, base: u64, dirs: &[PathBuf], bind_now: bool) -> String {
    let mut text = version(false);
    text.push_str("using internal linker script:\n==================================================\n");
    text.push_str(&format!("OUTPUT_FORMAT(\"{format}\")\nENTRY(_start)\n"));
    for dir in dirs {
        text.push_str(&format!("SEARCH_DIR(\"{}\");\n", dir.display()));
    }
    let mut script = include_str!("default.ld").replace("@BASE@", &format!("{base:#x}"));
    let ppc64 = arch.is_ppc64();
    if arch.is_arm() {
        // ARM's lazy PLT slots share .got with ordinary GOT entries. The
        // lazy table follows RELRO; immediate binding keeps it protected.
        // The generic script instead has a separate .got.plt output.
        let got = "  .got : { *(.got.plt .igot.plt .got .igot) }";
        script = script
            .replace("  .got : { *(.got .igot) }", if bind_now { got } else { "" })
            .replace("  .got.plt : { *(.got.plt .igot.plt) }", if bind_now { "" } else { got });
    } else {
        if bind_now {
            script = script
                .replace("*(.got .igot)", "*(.got.plt .igot.plt .got .igot)")
                .replace("  .got.plt : { *(.got.plt .igot.plt) }", "");
        } else if !ppc64 && arch != Arch::Sparc64 {
            let word = arch.word_size();
            let reserved = if arch.is_riscv() || arch.is_loongarch() { 2 } else { 3 };
            let header = word * reserved;
            script = script.replace(
                "DATA_SEGMENT_RELRO_END(0, .)",
                &format!("DATA_SEGMENT_RELRO_END(SIZEOF(.got.plt) >= {header} ? {header} : 0, .)"),
            );
        }
        if ppc64 {
            // PPC64's .plt is writable slot storage, unlike its .glink and
            // our canonical .iplt code. Eager slots precede the RELRO end.
            script = script.replace("  .plt : { *(.plt .iplt) }", "  .iplt : { *(.iplt) }");
            let plt = "  .plt : { *(.plt) }\n";
            if bind_now {
                script =
                    script.replace("  .dynamic : { *(.dynamic) }\n", &format!("  .dynamic : {{ *(.dynamic) }}\n{plt}"));
            } else {
                script = script.replace("  .data :", &format!("{plt}  .data :"));
            }
            script = script.replace(".got .igot)", ".got .igot .toc)");
        }
    }
    text.push_str(&script);
    text.push_str("\n==================================================\n");
    text
}

/// An implicit emulation follows an explicit byte-order selection.
pub fn implicit_byte_order(arch: Arch, big: Option<bool>) -> Arch {
    big.and_then(|big| Arch::from_ident(arch.e_machine(), arch.is_32bit(), big)).unwrap_or(arch)
}
