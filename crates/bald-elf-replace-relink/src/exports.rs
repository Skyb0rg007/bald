//! A link that exports by policy (`--export-dynamic`, a dynamic list): the
//! names a patch's objects newly define that the image would export.
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_symtab::Hidden;
use bald_elf_types::{STB_LOCAL, STT_FUNC};
use std::sync::Arc;

enum Names {
    All,
    Listed(bald_version_script::DynamicList),
}

/// The names `changed` defines that `script` makes local.
pub fn scripted(
    script: Option<&Arc<bald_version_script::VersionScript>>,
    changed: &[Changed<'_>],
) -> rustc_hash::FxHashSet<Vec<u8>> {
    let Some(script) = script else {
        return rustc_hash::FxHashSet::default();
    };
    let defined = |c: &Changed<'_>| -> Vec<Vec<u8>> {
        (c.object.symbols.iter().enumerate())
            .filter(|(_, s)| s.binding() != STB_LOCAL && s.in_section())
            .map(|(i, _)| c.object.symbol_name(i))
            .filter(|name| script.classify(name).is_none())
            .map(<[u8]>::to_vec)
            .collect()
    };
    changed.iter().flat_map(defined).collect()
}

pub struct Policy {
    names: Names,
    /// The link's version script: a name it makes local is not exported.
    script: Option<Arc<bald_version_script::VersionScript>>,
    /// Whether a patch may add them: not where a version script or
    /// `--exclude-libs` hides names again.
    pub grows: bool,
}

impl Policy {
    pub fn of(elf: &bald_args_elf::ElfArgs, script: Option<Arc<bald_version_script::VersionScript>>) -> Option<Self> {
        // A shared library exports every default-visibility definition.
        let shared = elf.output_kind == bald_args_elf::OutputKind::Shared;
        let names = if elf.linking.export_dynamic || shared {
            Names::All
        } else {
            Names::Listed(elf.dynamic.dynamic_list.clone()?)
        };
        // A script without named versions only says which names stay
        // global, and every export is of the base version.
        let plain = script.as_ref().is_none_or(|script| {
            (elf.linking.export_dynamic || shared) && elf.dynamic.dynamic_list.is_none() && !script.has_named_version()
        });
        let grows = plain && elf.dynamic.exclude_libs.is_empty();
        Some(Self { names, script, grows })
    }

    /// How the image's link writes `changed`'s hidden global definitions in
    /// `.symtab`, and those among them it makes local one by one: GNU links
    /// leave them global unless they export dynamically, and then make
    /// local the ones a dynamic list asks for.
    pub fn hidden(policy: Option<&Self>, lld: bool, dynamic: bool, changed: &[Changed<'_>]) -> (Hidden, Vec<Vec<u8>>) {
        match policy.map(|policy| &policy.names).filter(|_| dynamic && !lld) {
            _ if lld => (Hidden::Local, Vec::new()),
            Some(Names::All) => (Hidden::LocalDefault, Vec::new()),
            Some(Names::Listed(list)) => {
                let hidden = |c: &Changed<'_>| -> Vec<Vec<u8>> {
                    (c.object.symbols.iter().enumerate())
                        .filter(|(_, s)| s.binding() != STB_LOCAL && s.in_section() && matches!(s.visibility(), 1 | 2))
                        .map(|(i, s)| (c.object.symbol_name(i), s.kind() != STT_FUNC))
                        .filter(|&(name, data)| list.matches(name, data))
                        .map(|(name, _)| name.to_vec())
                        .collect()
                };
                (Hidden::Global, changed.iter().flat_map(hidden).collect())
            }
            None => (Hidden::Global, Vec::new()),
        }
    }

    /// Whether the policy exports a default-visibility definition of `name`.
    pub fn exports(&self, name: &[u8], data: bool) -> bool {
        if self.script.as_ref().is_some_and(|script| script.classify(name).is_none()) {
            return false;
        }
        match &self.names {
            Names::All => true,
            Names::Listed(list) => list.matches(name, data),
        }
    }

    /// The definitions `changed` adds that a full link would export.
    pub fn added(&self, image: &Image<'_>, changed: &[Changed<'_>]) -> Result<Vec<Vec<u8>>, String> {
        let added = |c: &Changed<'_>| -> Vec<(Vec<u8>, bool)> {
            (c.object.symbols.iter().enumerate())
                .filter(|(_, s)| s.binding() != STB_LOCAL && s.in_section() && matches!(s.visibility(), 0 | 3))
                .map(|(i, s)| (c.object.symbol_name(i).to_vec(), s.kind() != STT_FUNC))
                .collect()
        };
        let defined: Vec<(Vec<u8>, bool)> = changed.iter().flat_map(added).collect();
        let known = image.globals(&defined.iter().map(|(name, _)| name.as_slice()).collect());
        let new = defined.into_iter().filter(|(name, data)| !known.contains_key(name) && self.exports(name, *data));
        let new: Vec<Vec<u8>> = new.map(|(name, _)| name).collect();
        // A name the image holds as a local was hidden by another object's
        // view of it, which a full link would merge into this one's.
        let hidden = image.symtab.filter(|_| !new.is_empty()).and_then(|table| {
            let locals = image.elf.symbols(table)?.into_iter().filter(|symbol| symbol.binding() == STB_LOCAL);
            locals.filter_map(|symbol| image.elf.symbol_name(table, symbol)).find(|name| new.iter().any(|n| n == name))
        });
        if let Some(name) = hidden {
            return Err(format!("the image would export {}", String::from_utf8_lossy(name)));
        }
        match new.first().filter(|_| !self.grows) {
            Some(name) => Err(format!("the image would export {}", String::from_utf8_lossy(name))),
            None => Ok(new),
        }
    }
}
