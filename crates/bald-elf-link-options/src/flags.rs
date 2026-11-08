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

pub fn ppc64<'a>(inputs: impl Iterator<Item = (&'a str, u32)>, expected: u32, lld: bool) -> Result<u32> {
    let mut output = if lld { expected } else { 0 };
    for (name, flags) in inputs {
        if flags > 2 {
            bail!("{name}: unrecognized ppc64 e_flags: {flags}");
        }
        if flags != 0 {
            if output != 0 && flags != output {
                bail!("{name}: ppc64 ELFv{flags} ABI is incompatible with ELFv{output}");
            }
            output = flags;
        }
    }
    Ok(output)
}
