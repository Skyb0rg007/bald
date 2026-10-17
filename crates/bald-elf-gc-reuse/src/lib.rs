//! Retain GC closure by section graph, symbol metadata and root policy.
use bald_input_cache_state::{CacheRead, args_identity};
use bald_input_types::{FileId, FileRef, SectionId};
use bald_layout_merge_types::MergeRoot;
use bald_relink_reuse::{Key, Session};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
#[derive(Serialize, Deserialize)]
struct Record {
    fingerprint: [u8; 16],
    discarded: Vec<Option<Vec<bool>>>,
    roots: Option<Vec<[u32; 4]>>,
}
pub struct Retained {
    fingerprint: [u8; 16],
    bytes: Arc<[u8]>,
    pub discarded: Vec<Option<Vec<bool>>>,
    pub roots: Option<Vec<MergeRoot>>,
}
pub struct Plan {
    session: Arc<Session>,
    key: [u8; 16],
}
impl Plan {
    pub fn session(&self) -> &Session {
        &self.session
    }
    pub fn open(
        cache: CacheRead<'_>,
        files: &[FileRef<'_>],
        discarded: &[Option<Vec<bool>>],
    ) -> Option<Self> {
        let session = Session::open_derived(cache, "elf-gc")?;
        let mut key = Key::default();
        key.bytes(b"elf-gc-closure-v2");
        key.word(args_identity(cache)?.args_hash());
        let mut recorded = cache.recorded_inputs();
        recorded.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.data.cmp(b.data)));
        key.word(recorded.len() as u64);
        for input in recorded {
            key.bytes(input.path.as_bytes());
            // Object bodies and archive members are proved by the selected
            // objects below. DSOs and policy files retain their complete proof.
            let relocatable = input.data.starts_with(b"\x7fELF")
                && matches!(input.data.get(16..18), Some([1, 0] | [0, 1]));
            if !relocatable
                && !input.data.starts_with(b"!<arch>\n")
                && !input.data.starts_with(b"!<thin>\n")
            {
                key.bytes(input.data);
            }
        }
        key.word(files.len() as u64);
        for (file, mask) in files.iter().zip(discarded) {
            key.bytes(file.name.as_bytes());
            key.word(file.origin.extraction_order() as u64);
            key.word(file.e_machine as u64);
            key.word(file.e_flags as u64);
            key.word(u64::from(file.elf32));
            key.word(u64::from(file.big_endian));
            key.bytes(bytemuck::cast_slice(file.symbols));
            key.bytes(file.strtab);
            key.bytes(bytemuck::cast_slice(file.sections));
            key.bytes(&serde_json::to_vec(mask).ok()?);
            for symbol in 0..file.symbols.len() {
                key.optional(file.sym_real_section(symbol).map(|id| id.index() as u64));
            }
            for (index, section) in file.sections.iter().enumerate() {
                key.bytes(file.section_name(section));
                key.bytes(bytemuck::cast_slice(file.relas_for(index).ok()?));
                let name = file.section_name(section);
                if name == b".eh_frame" || name.starts_with(b".eh_frame.") {
                    key.bytes(file.section_bytes(index).ok()?);
                }
            }
        }
        Some(Self {
            session,
            key: key.finish(),
        })
    }
    pub fn load(&self, files: &[FileRef<'_>]) -> Option<Retained> {
        let bytes = self.session.probe_plan("gc", self.key)?;
        let record: Record = serde_json::from_slice(&bytes).ok()?;
        if record.discarded.len() != files.len()
            || record.discarded.iter().zip(files).any(|(mask, file)| {
                mask.as_ref()
                    .is_some_and(|mask| mask.len() != file.sections.len())
            })
        {
            return None;
        }
        let roots = record
            .roots
            .map(|roots| {
                roots
                    .into_iter()
                    .map(|[file, source, target, offset]| {
                        let object = files.get(file as usize)?;
                        if source as usize >= object.sections.len()
                            || target as usize >= object.sections.len()
                        {
                            return None;
                        }
                        Some(MergeRoot {
                            file: FileId::from_u32(file),
                            source_section: SectionId::from_u32(source),
                            target_section: SectionId::from_u32(target),
                            offset,
                        })
                    })
                    .collect::<Option<Vec<_>>>()
            })
            .transpose_option()?;
        Some(Retained {
            fingerprint: record.fingerprint,
            bytes,
            discarded: record.discarded,
            roots,
        })
    }
    pub fn compatible(
        &self,
        retained: &Retained,
        resolution: &bald_resolve_types::Resolution<'_>,
    ) -> bool {
        if retained.fingerprint != fingerprint(resolution) {
            return false;
        }
        self.session
            .accept_plan("gc", self.key, retained.bytes.clone());
        true
    }
    pub fn finish(
        &self,
        discarded: &[Option<Vec<bool>>],
        roots: Option<&[MergeRoot]>,
        resolution: &bald_resolve_types::Resolution<'_>,
        stats: bool,
    ) {
        let record = Record {
            fingerprint: fingerprint(resolution),
            discarded: discarded.to_vec(),
            roots: roots.map(|roots| {
                roots
                    .iter()
                    .map(|root| {
                        [
                            root.file.get(),
                            root.source_section.get(),
                            root.target_section.get(),
                            root.offset,
                        ]
                    })
                    .collect()
            }),
        };
        if let Ok(bytes) = serde_json::to_vec(&record) {
            self.session.record(self.key, &bytes);
        }
        self.session.save();
        if stats {
            self.session.report_plans();
        }
    }
}
trait TransposeOption<T> {
    fn transpose_option(self) -> Option<Option<T>>;
}
impl<T> TransposeOption<T> for Option<Option<T>> {
    fn transpose_option(self) -> Option<Option<T>> {
        match self {
            None => Some(None),
            Some(value) => value.map(Some),
        }
    }
}

/// Hash final roots/definitions, independently of the random name-table keys.
fn fingerprint(resolution: &bald_resolve_types::Resolution<'_>) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"gc-finished-resolution-v1");
    key.word(resolution.globals.len() as u64);
    key.word(u64::from(resolution.has_common));
    for global in &resolution.globals {
        key.bytes(global.name);
        key.bytes(format!("{:?}", global.def).as_bytes());
        key.optional(global.value.get());
        key.word(global.visibility as u64);
        key.word(global.rank as u64);
    }
    key.word(resolution.file_globals.len() as u64);
    for globals in &resolution.file_globals {
        key.bytes(bytemuck::cast_slice(globals));
    }
    key.bytes(bytemuck::cast_slice(&resolution.start_stop_defined));
    for (name, section) in &resolution.start_stop_renamed {
        key.bytes(name);
        key.bytes(section);
    }
    for global in &resolution.dso_name_globals {
        key.optional(global.map(|id| id.index() as u64));
    }
    key.finish()
}
