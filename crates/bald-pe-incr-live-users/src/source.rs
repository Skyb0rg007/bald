//! Read only an affected user's input. Archives are mapped once and their
//! headers locate members without parsing indexes or hashing unrelated bodies.
use bald_pe_incr_state::state::State;
use std::collections::BTreeMap;

#[derive(Clone)]
pub struct Input {
    pub name: String,
    digest: [u8; 16],
    archive: Option<String>,
}
impl Input {
    pub fn recorded(state: &State, owner: u32) -> Option<Self> {
        let object = state.objects.get(owner as usize)?;
        let archive = state
            .archives
            .iter()
            .filter(|(path, _)| {
                object.name.strip_prefix(path.as_str()).is_some_and(|tail| tail.starts_with('(') && tail.ends_with(')'))
            })
            .max_by_key(|(path, _)| path.len())
            .map(|(path, _)| path.clone());
        Some(Self { name: object.name.clone(), digest: object.digest, archive })
    }
}

#[derive(Default)]
pub struct Sources {
    maps: BTreeMap<String, memmap2::Mmap>,
    directories: BTreeMap<String, BTreeMap<String, Option<Entry>>>,
}
impl Sources {
    fn mapped(&mut self, path: &str) -> Result<&[u8], String> {
        if !self.maps.contains_key(path) {
            let file = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
            // SAFETY: read-only input mapping. No file writes occur while the
            // candidate is prepared, and the selected member is digest-proved.
            let map = unsafe { memmap2::Mmap::map(&file) }.map_err(|e| format!("{path}: {e}"))?;
            self.maps.insert(path.into(), map);
        }
        Ok(self.maps.get(path).unwrap())
    }

    pub fn load<D: AsRef<[u8]>>(
        &mut self,
        input: &Input,
        changed: &BTreeMap<String, D>,
        resolve: &dyn Fn(&str) -> String,
    ) -> Result<Vec<u8>, String> {
        let bytes = if let Some(bytes) = changed.get(&input.name) {
            bytes.as_ref().to_vec()
        } else if let Some(archive) = &input.archive {
            let actual = resolve(archive);
            let name = input.name.get(archive.len() + 1..input.name.len() - 1).ok_or("invalid recorded member name")?;
            if !self.directories.contains_key(&actual) {
                let bytes = match changed.get(archive) {
                    Some(bytes) => bytes.as_ref(),
                    None => self.mapped(&actual)?,
                };
                let directory = directory(bytes).ok_or("the affected archive has malformed member headers")?;
                self.directories.insert(actual.clone(), directory);
            }
            let entry = self
                .directories
                .get(&actual)
                .and_then(|d| d.get(name))
                .and_then(Option::as_ref)
                .cloned()
                .ok_or("the affected archive user cannot be located uniquely")?;
            match entry {
                Entry::Body { at, len } => {
                    let bytes = match changed.get(archive) {
                        Some(bytes) => bytes.as_ref(),
                        None => self.mapped(&actual)?,
                    };
                    bald_ar::member_body(bytes, at, len)
                        .ok_or("the affected archive member is outside its file")?
                        .to_vec()
                }
                Entry::Thin(path) => {
                    let path =
                        std::path::Path::new(&actual).parent().unwrap_or_else(|| std::path::Path::new(".")).join(path);
                    std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?
                }
            }
        } else {
            self.mapped(&resolve(&input.name))?.to_vec()
        };
        if bald_pe_write_plan::coff_bytes_digest(&bytes) != Some(input.digest) {
            return Err(format!("{}: an affected unchanged user's contents changed", input.name));
        }
        Ok(bytes)
    }
}

#[derive(Clone)]
enum Entry {
    Body { at: usize, len: usize },
    Thin(String),
}
fn directory(data: &[u8]) -> Option<BTreeMap<String, Option<Entry>>> {
    let thin = data.starts_with(bald_ar::THIN_MAGIC);
    if !thin && !data.starts_with(bald_ar::ARCHIVE_MAGIC) {
        return None;
    }
    let mut at = bald_ar::ARCHIVE_MAGIC.len();
    let mut names = &[][..];
    let mut directory = BTreeMap::new();
    while at < data.len() {
        let header = bald_ar::Header::at(data, at).ok()?;
        let name = std::str::from_utf8(header.name_field()).ok()?.trim_end();
        let meta = matches!(name, "/" | "/SYM64/" | "" | "/<ECSYMBOLS>/");
        let external = thin && !meta && name != "//";
        let size = bald_ar::decimal_field(header.size_field())?;
        let body = bald_ar::member_body(data, header.body_start(), if external { 0 } else { size })?;
        if name == "//" {
            names = body;
        } else if !meta {
            let name = if let Some(offset) = name.strip_prefix('/') {
                let offset: usize = offset.trim_end_matches('/').trim().parse().ok()?;
                let entry = names.get(offset..)?;
                let end = bald_ar::long_name_end(entry, 0)?;
                std::str::from_utf8(&entry[..end]).ok()?
            } else {
                name.trim_end_matches('/')
            };
            let stable =
                if external { std::borrow::Cow::Borrowed(name) } else { bald_input_name::stable_input_name(name) };
            let entry =
                if external { Entry::Thin(name.into()) } else { Entry::Body { at: header.body_start(), len: size } };
            directory.entry(stable.into_owned()).and_modify(|e| *e = None).or_insert(Some(entry));
        }
        at = bald_ar::next_member(header.body_start(), if external { 0 } else { size })?;
        if at > data.len() {
            return None;
        }
    }
    Some(directory)
}

#[cfg(test)]
mod tests;

/// Request only proved current users not already in this transaction.
pub fn request(state: &State, binding: u128) -> Option<Vec<Input>> {
    let users = crate::users(state, binding)?;
    if users.rooted && !state.root_covered(binding) {
        return None;
    }
    // This producer contains only weak aliases. The pseudo-relocation ledger
    // owns their binding updates; there is no disk-backed consumer to replay.
    let generated = state.pseudo.is_some()
        && users
            .objects
            .iter()
            .any(|&oi| bald_coff_types::SyntheticObject::AutoImport.is(&state.objects[oi as usize].name));
    let inputs = users
        .objects
        .into_iter()
        .filter(|&oi| !generated || !bald_coff_types::SyntheticObject::AutoImport.is(&state.objects[oi as usize].name))
        .filter(|oi| !state.in_patch.contains(&(*oi as usize)))
        .map(|oi| Input::recorded(state, oi))
        .collect::<Option<Vec<_>>>()?;
    (generated || !inputs.is_empty()).then_some(inputs)
}
