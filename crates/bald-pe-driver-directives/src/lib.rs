//! Feed command-line directives through the same extraction/resolution path as COFF .drectve.
use anyhow::{Context, Result, ensure};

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
                    // MinGW auto-export exclusions, as emitted by rustc.
                    | b"exclude-symbols"
                    // GNU common-symbol alignment, applied when commons are laid out.
                    | b"aligncomm"
                    // Compiler annotations accepted as no-ops by LLD for full links.
                    | b"editandcontinue"
                    | b"guardsym"
                    | b"throwingnew"
                    | b"inferasanlibs"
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

/// Add `-exclude-symbols:a,b` directive names to the auto-export exclusions,
/// as LLD does for MinGW objects.
pub fn excluded_symbols(objects: &[bald_coff::CoffObject<'_>], symbols: &mut Vec<String>) {
    for object in objects {
        for value in object.directive_values(b"exclude-symbols") {
            symbols.extend(
                value
                    .split(|&byte| byte == b',')
                    .filter(|name| !name.is_empty())
                    .map(|name| String::from_utf8_lossy(name).into_owned()),
            );
        }
    }
}

pub fn object(machine: u16, directives: &[String]) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    for directive in directives {
        ensure!(
            !directive.as_bytes().contains(&0) && !directive.contains('"'),
            "invalid quote or NUL in PE directive"
        );
        // COFF directive tokenization retains spaces inside double quotes.
        // Backslashes before the closing quote would escape it, so a value's
        // trailing run is doubled, as Windows command-line quoting does.
        let (key, value) = directive
            .split_once(':')
            .context("directive requires a value")?;
        let trailing = value.len() - value.trim_end_matches('\\').len();
        data.extend_from_slice(key.as_bytes());
        data.extend_from_slice(b":\"");
        data.extend_from_slice(value.as_bytes());
        data.extend(std::iter::repeat_n(b'\\', trailing));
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
                "/defaultlib:dir\\".into(),
                "/include:after".into(),
            ],
        )
        .unwrap();
        let parsed = bald_coff::CoffObject::parse("<command line>", &bytes).unwrap();
        assert_eq!(
            parsed.directive_values(b"include").collect::<Vec<_>>(),
            [b"root".as_slice(), b"after"]
        );
        assert_eq!(
            parsed.directive_values(b"defaultlib").collect::<Vec<_>>(),
            [b"C:\\Program Files\\a.lib".as_slice(), b"dir\\"]
        );
    }

    #[test]
    fn exclude_symbols_directives_extend_auto_export_exclusions() {
        let bytes = object(0x8664, &["-exclude-symbols:a,b".into()]).unwrap();
        let parsed = bald_coff::CoffObject::parse("rust.o", &bytes).unwrap();
        let objects = [parsed];
        validate(&objects).unwrap();
        let mut symbols = vec!["cli".to_owned()];
        excluded_symbols(&objects, &mut symbols);
        assert_eq!(symbols, ["cli", "a", "b"]);
    }
}
