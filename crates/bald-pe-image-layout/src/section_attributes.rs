//! Memory attributes requested by /SECTION, including compiler .drectve data.
use anyhow::{Context, Result, bail, ensure};
use bald_coff::CoffObject;
use bald_pe_write_plan::OutSec;

const PERMISSIONS: u32 = 0xfe00_0000;

fn parse(value: &[u8]) -> Result<(&[u8], u32)> {
    let comma = value
        .iter()
        .position(|&c| c == b',')
        .context("/SECTION requires name,attributes")?;
    let (name, attributes) = (&value[..comma], &value[comma + 1..]);
    ensure!(
        !name.is_empty() && !attributes.is_empty(),
        "/SECTION requires nonempty name and attributes"
    );
    let mut permissions = 0;
    for c in attributes {
        permissions |= match c.to_ascii_uppercase() {
            b'D' => 0x0200_0000,
            b'E' => 0x2000_0000,
            b'K' => 0x0400_0000,
            b'P' => 0x0800_0000,
            b'R' => 0x4000_0000,
            b'S' => 0x1000_0000,
            b'W' => 0x8000_0000,
            _ => bail!("unsupported /SECTION attribute `{}`", char::from(*c)),
        };
    }
    Ok((name, permissions))
}

pub fn apply(objects: &[CoffObject<'_>], sections: &mut [OutSec]) -> Result<()> {
    for object in objects {
        for (option, value) in object.directives() {
            if !option.eq_ignore_ascii_case(b"section") {
                continue;
            }
            let (name, permissions) = parse(value.context("/SECTION requires a value")?)
                .with_context(|| format!("{}: invalid section directive", object.name))?;
            // lld-link merges `.bss` (commons included) into `.data`, so
            // `.data`'s attributes reach it; Bald keeps `.bss` apart.
            let bss = name == b".data";
            for section in (sections.iter_mut())
                .filter(|section| section.name == name || bss && section.name == b".bss")
            {
                section.chars = (section.chars & !PERMISSIONS) | permissions;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_all_memory_attributes_and_rejects_malformed_values() {
        assert_eq!(parse(b"prot,r").unwrap(), (b"prot".as_slice(), 0x4000_0000));
        assert_eq!(parse(b".custom,DEKPRSW").unwrap().1, PERMISSIONS);
        for value in [
            b"prot".as_slice(),
            b",R",
            b"prot,",
            b"prot,RX",
            b"prot,R,align=16",
        ] {
            assert!(parse(value).is_err());
        }
    }
}
