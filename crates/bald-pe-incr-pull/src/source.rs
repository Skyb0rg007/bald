//! Retained external-member bytes and exact prior source provenance.
use bald_pe_incr_state::state::State;
use std::cell::{LazyCell, RefCell};
use std::collections::BTreeSet;
/// New external sources stay alive until every prepared contribution is emitted.
pub struct Inputs {
    storage: LazyCell<bald_input_storage::LinkStorage>,
    notes: RefCell<Vec<bald_input_cache_manifest::Note>>,
}
impl Default for Inputs {
    fn default() -> Self {
        Self { storage: LazyCell::new(bald_input_storage::LinkStorage::new), notes: RefCell::default() }
    }
}
impl Inputs {
    pub(crate) fn read(&self, path: &str) -> Result<&[u8], String> {
        let source =
            bald_input_cache_manifest::read(path).ok_or_else(|| format!("{path} changed or could not be read"))?;
        self.notes.borrow_mut().push(source.note.clone());
        Ok(self.storage.retain(source).bytes())
    }
    pub fn take_notes(&self) -> Vec<bald_input_cache_manifest::Note> {
        self.notes.take()
    }
}

/// The exact disk path encoded by a selected thin member, never its loose
/// compiler-unit alias. Longest matching archive prefixes win.
pub fn thin_path<'a>(state: &State<'_>, name: &'a str) -> Option<&'a str> {
    state
        .indexes
        .iter()
        .filter_map(|(archive, _, index)| {
            if bald_pe_incr_archive::selection::is_thin(index) != Some(true) {
                return None;
            }
            let member = name.strip_prefix(archive)?.strip_prefix('(')?.strip_suffix(')')?;
            Some((archive.len(), member))
        })
        .max_by_key(|(length, _)| *length)
        .map(|(_, member)| member)
}
impl Inputs {
    /// A loose unit may also be selected through a thin archive. Removing its
    /// direct occurrence must still read/prove that retained external source.
    #[inline(always)]
    pub fn complete<'a>(
        &'a self,
        state: &State<'_>,
        found: &mut Vec<(usize, &'a [u8])>,
        removed: &[String],
        paths: &[String],
    ) -> Result<(), String> {
        if removed.is_empty() {
            return Ok(());
        }
        self.complete_present(state, found, removed, paths)
    }
    #[inline(never)]
    fn complete_present<'a>(
        &'a self,
        state: &State<'_>,
        found: &mut Vec<(usize, &'a [u8])>,
        removed: &[String],
        paths: &[String],
    ) -> Result<(), String> {
        let removed: BTreeSet<_> = removed.iter().map(String::as_str).collect();
        found.retain(|(oi, _)| !removed.contains(state.objects[*oi].name.as_str()));
        let paths: BTreeSet<_> = paths.iter().map(String::as_str).collect();
        for (oi, owner) in state.objects.iter().enumerate() {
            let Some(path) = thin_path(state, &owner.name) else {
                continue;
            };
            if !paths.contains(path) {
                continue;
            }
            let bytes = self.read(path)?;
            if let Some((_, old)) = found.iter_mut().find(|(index, _)| *index == oi) {
                *old = bytes;
            } else {
                found.push((oi, bytes));
            }
        }
        Ok(())
    }
}

/// Generated owners retain the output-derived names used by PE codegen.
pub fn has_lto(state: &State<'_>) -> bool {
    state.objects.iter().any(|object| generated_lto_name(&object.name))
}
fn generated_lto_name(name: &str) -> bool {
    if name.starts_with("<lto:") {
        return true;
    }
    // GNU wraps generated owners; lld-link and MinGW LLD keep bare paths.
    let name = name.strip_prefix('<').and_then(|name| name.strip_suffix('>')).unwrap_or(name);
    name.rsplit_once(".lto.").is_some_and(|(_, suffix)| {
        suffix == "obj"
            || suffix
                .strip_suffix(".obj")
                .is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

/// An unselected native external body is covered by the unchanged archive
/// index. Bitcode has no retained native owner even when selected: its edits
/// must rerun code generation, including importing ThinLTO modules.
pub fn external_paths(state: &State<'_>, paths: &[&str]) -> bool {
    if paths.is_empty() {
        return true;
    }
    // New native bytes do not prove this was a native source last time.
    // Selected IR contributes through generated objects, losing its old owner.
    if has_lto(state) {
        return false;
    }
    let mut missing: BTreeSet<_> = paths.iter().copied().collect();
    let thin: BTreeSet<_> = state
        .indexes
        .iter()
        .filter(|(_, _, index)| bald_pe_incr_archive::selection::is_thin(index) == Some(true))
        .map(|(name, _, _)| name.as_str())
        .collect();
    for (path, expected) in &state.archives {
        if !thin.contains(path.as_str()) {
            continue;
        }
        let Some(source) = bald_input_cache_manifest::read(path) else {
            return false;
        };
        let Ok(archive) = bald_coff_archive::Archive::parse(source.bytes()) else {
            return false;
        };
        if bald_pe_incr_archive::digest(&archive) != Some(*expected) {
            return false;
        }
        let parent = std::path::Path::new(path).parent().unwrap_or_else(|| std::path::Path::new("."));
        for (_, member) in &archive.members {
            if let bald_coff_archive::Member::Thin(name) = member {
                let path = parent.join(name);
                if let Some(path) = path.to_str() {
                    missing.remove(path);
                }
            }
        }
        if missing.is_empty() {
            return true;
        }
    }
    false
}

/// Keep the archive identity and resolve thin paths exactly as cold extraction.
/// Returning the external path too lets a new pull read that same source once.
pub(crate) fn location(
    archive: &str,
    member: &bald_coff_archive::Member<'_>,
    stored: &str,
) -> (String, Option<std::path::PathBuf>) {
    let external = match member {
        bald_coff_archive::Member::Thin(name) => {
            Some(std::path::Path::new(archive).parent().unwrap_or_else(|| std::path::Path::new(".")).join(name))
        }
        bald_coff_archive::Member::Coff(_) | bald_coff_archive::Member::Import(_) | bald_coff_archive::Member::Meta => {
            None
        }
    };
    let name = match &external {
        Some(path) => format!("{archive}({})", bald_coff_archive::path_identity(path)),
        None => format!("{archive}({stored})"),
    };
    (name, external)
}

#[cfg(test)]
mod tests {
    use super::{generated_lto_name, location};
    use bald_coff_archive::Member;
    use std::path::PathBuf;

    #[test]
    fn selected_thin_identity_uses_the_external_path_not_the_stored_unit_alias() {
        let (name, external) = location(
            "/build/lib(.a",
            &Member::Thin(std::path::Path::new("../src/provider).o")),
            "provider.cgu.123.rcgu.o",
        );
        // Joined as the host joins paths: `/build\\../src` on Windows.
        let joined = std::path::Path::new("/build").join("../src/provider).o");
        assert_eq!(name, format!("/build/lib(.a({})", bald_coff_archive::path_identity(&joined)));
        assert_eq!(external, Some(joined));
        let (regular, external) = location("/build/lib(.a", &Member::Coff(&[]), "provider.cgu.123.rcgu.o");
        assert_eq!(regular, "/build/lib(.a(provider.cgu.123.rcgu.o)");
        assert!(external.is_none());
    }

    #[test]
    fn an_external_source_does_not_erase_its_selecting_archive() {
        let (one, path) = location("one.a", &Member::Thin(std::path::Path::new("/objects/shared.o")), "shared.o");
        let (two, same) = location("two.a", &Member::Thin(std::path::Path::new("/objects/shared.o")), "shared.o");
        assert_eq!(one, "one.a(/objects/shared.o)");
        assert_eq!(two, "two.a(/objects/shared.o)");
        assert_ne!(one, two);
        assert_eq!(path, same);
        assert_eq!(path, Some(PathBuf::from("/objects/shared.o")));
        assert_eq!(location("lib.a", &Member::Thin(std::path::Path::new("unit.o")), "ignored.o").0, "lib.a(unit.o)");
    }
    #[test]
    fn generated_lto_owners_cover_gnu_and_lld_naming() {
        for name in [
            "<lto:0>",
            "<out.exe.lto.obj>",
            "<out.exe.lto.12.obj>",
            "/build/out.exe.lto.obj",
            "C:\\build\\out.exe.lto.12.obj",
        ] {
            assert!(generated_lto_name(name), "{name}");
        }
        for name in ["input.obj", "input.lto.bc", "out.exe.lto..obj", "out.exe.lto.x.obj", "lib.a(input.obj)"] {
            assert!(!generated_lto_name(name), "{name}");
        }
    }
}
