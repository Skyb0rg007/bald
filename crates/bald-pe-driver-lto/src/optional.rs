//! Optional roots become strong preservation roots only after IR selection.
use anyhow::Result;
use rustc_hash::FxHashSet;
use std::collections::BTreeSet;

#[derive(Default)]
pub(crate) struct Includes {
    selected: BTreeSet<String>,
}
impl Includes {
    pub(crate) fn activate(
        &mut self,
        requested: &[Vec<u8>],
        definitions: &FxHashSet<&[u8]>,
        visible: &mut BTreeSet<String>,
    ) -> Result<()> {
        for name in requested {
            if definitions.contains(name.as_slice()) {
                let name = std::str::from_utf8(name)?.to_owned();
                visible.insert(name.clone());
                self.selected.insert(name);
            }
        }
        Ok(())
    }

    pub(crate) fn object(&self, machine: u16) -> Result<Option<Vec<u8>>> {
        if self.selected.is_empty() {
            return Ok(None);
        }
        // Extraction retires satisfied optional requests after codegen. Keep
        // their definitions alive through final section GC and later codegen.
        let directives: Vec<_> = self
            .selected
            .iter()
            .map(|name| bald_coff_directive_option::DirectiveOption::Include.spell_str(name))
            .collect();
        bald_pe_driver_directives::object(machine, &directives).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_roots_survive_codegen_restart_without_hardening_missing_names() {
        let mut includes = Includes::default();
        let mut visible = BTreeSet::new();
        let requests = [b"plugin".to_vec(), b"missing".to_vec()];
        let definitions = FxHashSet::from_iter([b"plugin".as_slice()]);
        includes.activate(&requests, &definitions, &mut visible).unwrap();
        assert!(visible.contains("plugin"));
        assert!(!visible.contains("missing"));

        // The extraction cache removes the satisfied request on restart.
        includes.activate(&[], &FxHashSet::default(), &mut visible).unwrap();
        let bytes = includes.object(0x8664).unwrap().unwrap();
        let object = bald_coff::CoffObject::parse("optional.obj", &bytes).unwrap();
        assert_eq!(
            object.directive_values(bald_coff_directive_option::DirectiveOption::Include).collect::<Vec<_>>(),
            [b"plugin".as_slice()]
        );
    }

    #[test]
    fn optional_roots_preserve_symbol_spelling_and_absent_roots_emit_nothing() {
        let mut includes = Includes::default();
        let mut visible = BTreeSet::new();
        let requests = [b"space and \"quote\\".to_vec()];
        includes.activate(&requests, &FxHashSet::default(), &mut visible).unwrap();
        assert!(visible.is_empty());
        assert!(includes.object(0x8664).unwrap().is_none());
        let definitions = FxHashSet::from_iter([requests[0].as_slice()]);
        includes.activate(&requests, &definitions, &mut visible).unwrap();
        let bytes = includes.object(0x8664).unwrap().unwrap();
        let object = bald_coff::CoffObject::parse("optional.obj", &bytes).unwrap();
        assert_eq!(
            object.directive_values(bald_coff_directive_option::DirectiveOption::Include).collect::<Vec<_>>(),
            [requests[0].as_slice()]
        );
    }
}
