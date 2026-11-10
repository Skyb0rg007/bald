//! A link that exports by policy (`--export-dynamic`, a dynamic list): the
//! names a patch's objects newly define that the image would export.
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_types::{STB_LOCAL, STT_FUNC};

enum Names {
    All,
    Listed(bald_version_script::DynamicList),
}

pub struct Policy {
    names: Names,
    /// Whether a patch may add them: not where a version script or
    /// `--exclude-libs` hides names again.
    pub grows: bool,
}

impl Policy {
    pub fn of(elf: &bald_args_elf::ElfArgs) -> Option<Self> {
        let names =
            if elf.linking.export_dynamic { Names::All } else { Names::Listed(elf.dynamic.dynamic_list.clone()?) };
        let grows = elf.dynamic.version_script.is_none() && elf.dynamic.exclude_libs.is_empty();
        Some(Self { names, grows })
    }

    /// Whether the policy exports a default-visibility definition of `name`.
    pub fn exports(&self, name: &[u8], data: bool) -> bool {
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
        match new.first().filter(|_| !self.grows) {
            Some(name) => Err(format!("the image would export {}", String::from_utf8_lossy(name))),
            None => Ok(new),
        }
    }
}
