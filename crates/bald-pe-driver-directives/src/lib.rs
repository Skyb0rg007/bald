//! Feed command-line directives through the same extraction/resolution path as COFF .drectve.
use anyhow::{Result, ensure};

/// Do not silently discard behavior-changing compiler directives. Report all
/// unsupported kinds together so a large application does not require one
/// expensive replay per previously ignored switch.
pub fn validate(objects: &[bald_coff::CoffObject<'_>]) -> Result<()> {
    let mut unsupported = std::collections::BTreeMap::new();
    for object in objects {
        for (name, _) in object.directives() {
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_slice(),
                b"include"
                    | b"export"
                    | b"alternatename"
                    | b"defaultlib"
                    | b"nodefaultlib"
                    | b"failifmismatch"
                    | b"manifestdependency"
                    | b"section"
                    | b"merge"
                    | b"disallowlib"
            ) {
                continue;
            }
            // Compiler annotations accepted as no-ops by LLD for full links.
            if matches!(
                lower.as_slice(),
                b"editandcontinue" | b"guardsym" | b"throwingnew" | b"inferasanlibs"
            ) {
                continue;
            }
            unsupported.entry(lower).or_insert(&object.name);
        }
    }
    ensure!(
        unsupported.is_empty(),
        "unsupported COFF directives: {}",
        unsupported
            .iter()
            .map(|(name, object)| format!("/{} in {object}", String::from_utf8_lossy(name)))
            .collect::<Vec<_>>()
            .join("; ")
    );
    Ok(())
}

pub fn object(machine: u16, directives: &[String]) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    for directive in directives {
        ensure!(
            !directive.as_bytes().contains(&0) && !directive.contains('"'),
            "invalid quote or NUL in PE directive"
        );
        // COFF directive tokenization retains spaces inside double quotes.
        let (key, value) = directive
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("directive requires a value"))?;
        data.extend_from_slice(key.as_bytes());
        data.extend_from_slice(b":\"");
        data.extend_from_slice(value.as_bytes());
        data.extend_from_slice(b"\" ");
    }
    let size = u32::try_from(data.len())?;
    let mut out = vec![0; 60];
    out[0..2].copy_from_slice(&machine.to_le_bytes());
    out[2..4].copy_from_slice(&1u16.to_le_bytes());
    out[8..12].copy_from_slice(&(60 + size).to_le_bytes());
    out[20..28].copy_from_slice(b".drectve");
    out[36..40].copy_from_slice(&size.to_le_bytes());
    out[40..44].copy_from_slice(&60u32.to_le_bytes());
    out[56..60].copy_from_slice(&0x0010_0a00u32.to_le_bytes());
    out.extend_from_slice(&data);
    out.extend_from_slice(&4u32.to_le_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn command_line_directives_round_trip_through_coff() {
        let bytes = object(
            0x8664,
            &[
                "/include:root".into(),
                "/alternatename:old=new".into(),
                "/defaultlib:C:\\Program Files\\a.lib".into(),
            ],
        )
        .unwrap();
        let parsed = bald_coff::CoffObject::parse("<command line>", &bytes).unwrap();
        assert_eq!(
            parsed.directive_values(b"include").collect::<Vec<_>>(),
            [b"root"]
        );
        assert_eq!(
            parsed.directive_values(b"defaultlib").collect::<Vec<_>>(),
            [b"C:\\Program Files\\a.lib"]
        );
    }
}
