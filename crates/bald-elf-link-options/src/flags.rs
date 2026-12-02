use anyhow::{Result, bail};

pub fn ppc32(inputs: impl Iterator<Item = u32>) -> Result<u32> {
    const RELOC: u32 = 0x10000;
    const LIB: u32 = 0x8000;
    const EMB: u32 = 0x8000_0000;
    let mut flags = None;
    for next in inputs {
        let Some(old) = flags else {
            flags = Some(next);
            continue;
        };
        if (next & RELOC != 0 && old & (RELOC | LIB) == 0) || (old & RELOC != 0 && next & (RELOC | LIB) == 0) {
            bail!("cannot mix -mrelocatable PowerPC objects with modules compiled normally");
        }
        if (next ^ old) & !(RELOC | LIB | EMB) != 0 {
            bail!("PowerPC objects use different e_flags fields");
        }
        let mut merged = old | (next & EMB);
        if next & LIB == 0 {
            merged &= !LIB;
        }
        if merged & LIB == 0 && next & (RELOC | LIB) != 0 && old & (RELOC | LIB) != 0 {
            merged |= RELOC;
        }
        flags = Some(merged);
    }
    Ok(flags.unwrap_or(0))
}

pub fn ppc64<'a>(inputs: impl Iterator<Item = (&'a str, u32)>, expected: u32, lld: bool, big: bool) -> Result<u32> {
    const GNU_ELFV1: &str = " in LLD mode; start with --flavor ld.bfd or run as ld.bfd for an ELFv1 link";
    let mut output = if lld { expected } else { 0 };
    for (name, flags) in inputs {
        if flags > 2 {
            bail!("{name}: unrecognized ppc64 e_flags: {flags}");
        }
        if flags != 0 {
            if output != 0 && flags != output {
                let hint = if lld && flags == 1 && big { GNU_ELFV1 } else { "" };
                bail!("{name}: ppc64 ELFv{flags} ABI is incompatible with ELFv{output}{hint}");
            }
            output = flags;
        }
    }
    Ok(output)
}

/// GNU's x86 keywords are ignored outside their emulations, after inference.
pub fn cet(mut cet: bald_args_elf::CetOptions, arch: bald_elf_types::Arch, lld: bool) -> bald_args_elf::CetOptions {
    use bald_elf_types::Arch;
    if !lld && !matches!(arch, Arch::X86 | Arch::X86_64) {
        cet = bald_args_elf::CetOptions {
            force_bti: cet.force_bti,
            pac_plt: cet.pac_plt,
            bti_report: cet.bti_report,
            pauth_report: cet.pauth_report,
            gcs: cet.gcs,
            gcs_report: cet.gcs_report,
            gcs_report_dynamic: cet.gcs_report_dynamic,
            ..Default::default()
        };
    } else if !lld && arch == Arch::X86 {
        cet.rewrite_endbr = false;
        cet.lam_u48 = false;
        cet.lam_u57 = false;
        cet.lam_u48_report = bald_args_elf::CetReport::None;
        cet.lam_u57_report = bald_args_elf::CetReport::None;
    }
    cet
}
