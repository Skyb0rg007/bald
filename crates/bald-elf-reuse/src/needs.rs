//! Which synthetic address environments a relocation expression can observe.
use bald_elf_types::Arch;
#[derive(Clone, Copy, Default)]
pub struct Needs {
    pub got: bool,
    pub tls: bool,
}
impl Needs {
    #[expect(clippy::wildcard_enum_match_arm)]
    pub fn include(&mut self, arch: Arch, kind: u32) {
        // The ABI's ordinary S+A and S+A-P encodings do not observe GOT/TLS.
        // Unclassified forms retain both proofs, including future encodings.
        let ordinary = match arch {
            Arch::X86_64 => matches!(kind, 0..=2 | 4 | 10..=15 | 24 | 32 | 33),
            Arch::Aarch64 | Arch::Aarch64Be => matches!(kind, 0 | 257..=293 | 299),
            Arch::X86 => matches!(kind, 0..=2 | 20..=23),
            Arch::Arm | Arch::ArmBe => {
                matches!(kind, 0..=3 | 5 | 8 | 10 | 27..=30 | 38 | 40 | 42..=51)
            }
            Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be => {
                matches!(kind, 0..=2 | 16..=19 | 23..=28 | 33..=40 | 44..=46 | 51 | 57)
            }
            Arch::Ppc32 => matches!(kind, 0..=13 | 23..=26 | 33..=36),
            Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1 => {
                matches!(kind, 0..=9 | 24..=26 | 38..=44)
            }
            Arch::Sparc64 => matches!(kind & 0xff, 0..=12 | 16..=18 | 23 | 32),
            Arch::M68k => kind <= 6,
            Arch::S390x => matches!(kind, 0..=5 | 16..=20 | 22 | 23 | 64),
            Arch::LoongArch64 | Arch::LoongArch32 => {
                matches!(kind, 0..=2 | 64..=74 | 99 | 100 | 103 | 109 | 110)
            }
            Arch::Sh4 | Arch::Sh4Be => kind <= 2,
        };
        if ordinary {
            return;
        }
        self.got = true;
        self.tls |= match arch {
            Arch::X86_64 => !matches!(kind, 3 | 9 | 25..=31 | 41..=43 | 46 | 49),
            Arch::Aarch64 | Arch::Aarch64Be => kind >= 512,
            _ => true,
        };
    }
}
