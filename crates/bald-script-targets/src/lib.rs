//! Complete script target identities; no substring-based machine recognition.
use bald_elf_types::Arch;

/// Per-link settings used only when GNU searches a format-bearing input script.
#[derive(Default)]
pub struct InputFormatPolicy(
    std::sync::OnceLock<(Option<String>, Option<bool>)>,
    std::sync::OnceLock<Box<[(usize, bool)]>>,
);
impl InputFormatPolicy {
    pub fn configure_modes(&self, modes: &[(usize, bool)]) {
        if !modes.is_empty() {
            let _ = self.1.set(modes.into());
        }
    }
    pub fn modes(&self) -> &[(usize, bool)] {
        self.1.get().map_or(&[], |modes| modes)
    }
    pub fn configure(&self, format: Option<&str>, big_endian: Option<bool>) {
        let _ = self.0.set((format.map(str::to_owned), big_endian));
    }
    pub fn get(&self) -> (Option<&str>, Option<bool>) {
        self.0
            .get()
            .map_or((None, None), |(format, big)| (format.as_deref(), *big))
    }
}

/// Canonical BFD spelling used by GNU's searched input-script compatibility test.
pub fn canonical_format(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "elf64-x86-64",
        Arch::X86 => "elf32-i386",
        Arch::Aarch64 => "elf64-littleaarch64",
        Arch::Aarch64Be => "elf64-bigaarch64",
        Arch::Arm => "elf32-littlearm",
        Arch::ArmBe => "elf32-bigarm",
        Arch::Riscv64 => "elf64-littleriscv",
        Arch::Riscv64Be => "elf64-bigriscv",
        Arch::Riscv32 => "elf32-littleriscv",
        Arch::Riscv32Be => "elf32-bigriscv",
        Arch::LoongArch64 => "elf64-loongarch",
        Arch::LoongArch32 => "elf32-loongarch",
        Arch::Ppc64 => "elf64-powerpcle",
        Arch::Ppc64V1 | Arch::Ppc64Be => "elf64-powerpc",
        Arch::Ppc32 => "elf32-powerpc",
        Arch::S390x => "elf64-s390",
        Arch::Sparc64 => "elf64-sparc",
        Arch::M68k => "elf32-m68k",
        Arch::Sh4 => "elf32-shl",
        Arch::Sh4Be => "elf32-shbig-linux",
    }
}

/// Three-name OUTPUT_FORMAT uses the default unless -EB/-EL was supplied.
/// Input endianness alone does not select an alternate.
pub fn select_format(want: &str, big_endian: Option<bool>) -> &str {
    let mut names = want.split(',');
    match (names.next(), names.next(), names.next()) {
        (Some(default), Some(big), Some(little)) => match big_endian {
            Some(true) => big,
            Some(false) => little,
            None => default,
        },
        _ => want,
    }
}

/// Generic GNU BFD targets have no processor identity, even with native inputs.
/// Keep `arch` unchanged for relocation handling and affect only the ELF header.
pub fn output_machine(
    format: Option<&str>,
    big_endian: Option<bool>,
    arch: Arch,
    lld: bool,
) -> u16 {
    if !lld
        && format.is_some_and(|name| {
            matches!(
                select_format(name, big_endian),
                "elf32-little" | "elf32-big" | "elf64-little" | "elf64-big"
            )
        })
    {
        0
    } else {
        arch.e_machine()
    }
}

pub fn format_arch(name: &str) -> Option<Arch> {
    Some(match name {
        "elf64-x86-64" | "elf64-x86-64-freebsd" => Arch::X86_64,
        "elf32-i386" | "elf32-i386-freebsd" => Arch::X86,
        "elf64-littleaarch64" => Arch::Aarch64,
        "elf64-bigaarch64" => Arch::Aarch64Be,
        "elf32-littlearm" => Arch::Arm,
        "elf32-bigarm" => Arch::ArmBe,
        "elf64-littleriscv" => Arch::Riscv64,
        "elf64-bigriscv" => Arch::Riscv64Be,
        "elf32-littleriscv" => Arch::Riscv32,
        "elf32-bigriscv" => Arch::Riscv32Be,
        "elf64-loongarch" => Arch::LoongArch64,
        "elf32-loongarch" => Arch::LoongArch32,
        "elf64-powerpcle" => Arch::Ppc64,
        "elf64-powerpc" => Arch::Ppc64V1,
        "elf32-powerpc" => Arch::Ppc32,
        "elf64-s390" => Arch::S390x,
        "elf64-sparc" => Arch::Sparc64,
        "elf32-m68k" => Arch::M68k,
        "elf32-shl" | "elf32-sh-linux" => Arch::Sh4,
        "elf32-sh" | "elf32-shbig-linux" => Arch::Sh4Be,
        _ => return None,
    })
}

/// SH's Linux and generic target spellings share the same input identity.
/// Other identities (including FreeBSD and generic machine-less ELF) stay
/// distinct even when they map to the same relocation architecture.
pub fn input_formats_equivalent(left: &str, right: &str) -> bool {
    left == right
        || matches!(
            (format_arch(left), format_arch(right)),
            (Some(Arch::Sh4), Some(Arch::Sh4)) | (Some(Arch::Sh4Be), Some(Arch::Sh4Be))
        )
}

pub fn format_matches(name: &str, arch: Arch, lld: bool) -> Option<bool> {
    if name == "default" && !lld {
        return Some(true);
    }
    let name = if lld {
        name.strip_suffix("-freebsd").unwrap_or(name)
    } else {
        name
    };
    let name = if lld && name == "elf64-aarch64" {
        "elf64-littleaarch64"
    } else {
        name
    };
    if let Some(want) = format_arch(name) {
        return Some(want == arch || want == Arch::Ppc64V1 && arch == Arch::Ppc64Be);
    }
    if !lld {
        let (elf32, big) = match name {
            "elf64-little" => (false, false),
            "elf64-big" => (false, true),
            "elf32-little" => (true, false),
            "elf32-big" => (true, true),
            _ => return None,
        };
        return Some(arch.is_32bit() == elf32 && arch.big_endian() == big);
    }
    None
}

pub fn architecture(name: &str) -> Option<&'static str> {
    Some(match name {
        "" | "i386" | "i386:intel" | "iamcu" => "i386",
        "i386:x86-64" | "i386:x86-64:intel" => "x86-64",
        "i386:x64-32" | "i386:x64-32:intel" => "x64-32",
        "aarch64" | "aarch64:armv8-r" => "aarch64",
        "arm" | "armv4" | "armv4t" | "armv5" | "armv5t" | "armv5te" | "armv6" | "armv6k"
        | "armv6t2" | "armv7" | "armv7-a" | "armv7-r" | "armv7-m" | "armv7e-m" | "armv8-a" => "arm",
        "riscv" | "riscv:rv64" | "riscv:rv32" => "riscv",
        "loongarch" | "loongarch:64" => "loongarch64",
        "loongarch:32" => "loongarch32",
        "powerpc:common64" | "powerpc:common64le" => "ppc64",
        "powerpc" | "powerpc:common" => "ppc32",
        "s390:64-bit" => "s390x",
        "sparc:v9" | "sparc:v9a" | "sparc:v9b" => "sparc64",
        "m68k" | "m68k:68000" | "m68k:68020" => "m68k",
        "sh" | "sh4" | "sh4a" => "sh",
        _ => return None,
    })
}

pub fn architecture_matches(name: &str, arch: Arch) -> bool {
    architecture(name)
        == Some(match arch {
            Arch::X86_64 => "x86-64",
            Arch::X86 => "i386",
            Arch::Aarch64 | Arch::Aarch64Be => "aarch64",
            Arch::Arm | Arch::ArmBe => "arm",
            Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => "riscv",
            Arch::LoongArch64 => "loongarch64",
            Arch::LoongArch32 => "loongarch32",
            Arch::Ppc64 | Arch::Ppc64V1 | Arch::Ppc64Be => "ppc64",
            Arch::Ppc32 => "ppc32",
            Arch::S390x => "s390x",
            Arch::Sparc64 => "sparc64",
            Arch::M68k => "m68k",
            Arch::Sh4 | Arch::Sh4Be => "sh",
        })
}

#[cfg(test)]
mod tests {
    use super::{architecture, architecture_matches, format_matches};
    use bald_elf_types::Arch;
    #[test]
    fn complete_names_and_class_endian_aliases() {
        for name in [
            "fake-x86-64",
            "elf64-x86-64-junk",
            "i386:x86-64",
            "typo-x86_64",
        ] {
            assert_eq!(format_matches(name, Arch::X86_64, true), None);
        }
        assert_eq!(
            format_matches("elf64-x86-64", Arch::X86_64, true),
            Some(true)
        );
        assert_eq!(
            format_matches("elf32-i386", Arch::X86_64, true),
            Some(false)
        );
        assert_eq!(
            format_matches("elf64-little", Arch::X86_64, false),
            Some(true)
        );
        assert_eq!(format_matches("elf64-little", Arch::X86_64, true), None);
        assert_eq!(
            format_matches("elf64-big", Arch::Aarch64Be, false),
            Some(true)
        );
        assert!(architecture_matches("i386:x86-64:intel", Arch::X86_64));
        assert!(!architecture_matches("i386", Arch::X86_64));
        assert_eq!(architecture("i386:x86-64-bogus"), None);
    }
}
