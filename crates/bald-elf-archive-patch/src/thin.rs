//! A thin member keeps the identity of its separately read source file.
use bald_input_cache_state::CacheRecorder;
use bald_input_name::NoteTime;
use bald_input_storage::LinkStorage;
use rustc_hash::FxHashMap;

#[derive(Clone, Copy)]
pub struct Identity<'a> {
    pub path: &'a str,
    pub size: u64,
    pub time: NoteTime,
}

pub fn sources<'a>(
    cache: CacheRecorder<'a>,
    storage: &'a LinkStorage,
) -> FxHashMap<(usize, usize), Identity<'a>> {
    cache.read().with_recorded_inputs(|notes| {
        if !notes
            .iter()
            .any(|note| note.data.starts_with(bald_ar::THIN_MAGIC))
        {
            return FxHashMap::default();
        }
        notes
            .iter()
            .filter(|note| note.data.starts_with(b"\x7fELF"))
            .map(|note| {
                let path = storage.retain(note.path.clone()).as_str();
                (
                    (note.data.as_ptr() as usize, note.data.len()),
                    Identity {
                        path,
                        size: note.size,
                        time: NoteTime {
                            stamp: if note.racy {
                                !note.time.stamp
                            } else {
                                note.time.stamp
                            },
                            ..note.time
                        },
                    },
                )
            })
            .collect()
    })
}
