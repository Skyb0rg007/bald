//! A link that exports by policy (`--export-dynamic`, a dynamic list) keeps
//! its dynamic symbol table through a patch while that policy names nothing
//! new: names the image already defines stay exported or not, as they were.
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_types::{STB_LOCAL, STT_FUNC};

pub enum Policy {
    All,
    Listed(bald_version_script::DynamicList),
}

impl Policy {
    pub fn of(elf: &bald_args_elf::ElfArgs) -> Option<Self> {
        if elf.linking.export_dynamic {
            return Some(Self::All);
        }
        elf.dynamic.dynamic_list.clone().map(Self::Listed)
    }

    /// Whether the policy exports a default-visibility definition of `name`.
    pub fn exports(&self, name: &[u8], data: bool) -> bool {
        match self {
            Self::All => true,
            Self::Listed(list) => list.matches(name, data),
        }
    }

    /// Fail when a full link would export a definition `changed` adds.
    pub fn unchanged(&self, image: &Image<'_>, changed: &[Changed<'_>]) -> Result<(), String> {
        let added = |c: &Changed<'_>| -> Vec<(Vec<u8>, bool)> {
            (c.object.symbols.iter().enumerate())
                .filter(|(_, s)| s.binding() != STB_LOCAL && s.in_section() && matches!(s.visibility(), 0 | 3))
                .map(|(i, s)| (c.object.symbol_name(i).to_vec(), s.kind() != STT_FUNC))
                .collect()
        };
        let defined: Vec<(Vec<u8>, bool)> = changed.iter().flat_map(added).collect();
        let known = image.globals(&defined.iter().map(|(name, _)| name.as_slice()).collect());
        match defined.iter().find(|(name, data)| !known.contains_key(name) && self.exports(name, *data)) {
            Some((name, _)) => Err(format!("the image would export {}", String::from_utf8_lossy(name))),
            None => Ok(()),
        }
    }
}
