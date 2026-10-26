//! GNU's exact-name registrations for literal section file selectors.

use bald_args_common::{Input, InputKind};
use bald_script_types::{Script, ScriptInput};
use std::collections::BTreeSet;

/// Literal selectors register inputs independently of the paths INPUT will
/// eventually open. Keep those raw names distinct: `a.o` and `./a.o` can
/// deliberately contribute the same object's bytes twice.
pub fn prepare(script: &mut Script, argv: &[Input<'_>]) -> anyhow::Result<Vec<bool>> {
    let named: BTreeSet<Vec<u8>> = script
        .sections
        .as_ref()
        .map(|sections| sections.named_files_bytes())
        .unwrap_or_default()
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect();
    if named.is_empty() {
        return Ok(Vec::new());
    }
    let mut existing: BTreeSet<&[u8]> = script
        .inputs
        .iter()
        .map(|entry| entry.path.as_os_str().as_encoded_bytes())
        .collect();
    existing.extend(argv.iter().filter_map(|input| match &input.kind {
        InputKind::File(path) => Some(path.as_bytes()),
        InputKind::NativeFile(path) => Some(path.as_os_str().as_encoded_bytes()),
        _ => None,
    }));
    let missing: Vec<_> = script
        .sections
        .as_ref()
        .into_iter()
        .flat_map(|sections| sections.named_files_bytes())
        .filter(|name| existing.insert(name))
        .map(|name| bald_script_text::native_path(name).map_err(anyhow::Error::msg))
        .collect::<anyhow::Result<_>>()?;
    let mut registered = vec![false; script.inputs.len()];
    for path in missing {
        script.inputs.push(ScriptInput {
            path,
            as_needed: false,
            group: 0,
            binary: false,
        });
        registered.push(true);
    }
    Ok(registered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_supply_distinct_inputs_and_repeated_specs_share_registration() {
        let mut script = crate::parse(
            b"INPUT(a.o b.o) SECTIONS { .x : { ./a.o(.tag) a.o(.tag) ./a.o(.other) } }",
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(prepare(&mut script, &[]).unwrap(), [false, false, true]);
        let names: Vec<_> = script.inputs.iter().map(|entry| &entry.path).collect();
        assert_eq!(names, ["a.o", "b.o", "./a.o"].map(std::path::Path::new));
    }

    #[test]
    fn native_literals_do_not_alias_replacement_characters() {
        let mut script = crate::parse(
            b"INPUT(\"a-\xff.o\") SECTIONS { .x : { \"a-\xef\xbf\xbd.o\"(.tag) } }",
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(prepare(&mut script, &[]).unwrap(), [false, true]);
        assert_eq!(script.inputs.len(), 2);
    }
}
