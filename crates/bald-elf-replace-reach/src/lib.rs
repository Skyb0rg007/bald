//! What first reached each section a collecting link kept, kept beside
//! the cache for the re-placing patch.
//!
//! A link that collects unused sections keeps one for a chain of
//! references from a root. A patch takes an unchanged object's section for
//! kept, and for a use of what it refers to, only while that holds: an
//! edit can take a link of the chain away, and two sections that refer to
//! each other keep neither. The collection notes what first marked each
//! section, so one chain from a root to each is on record: while no object
//! on it changes, the section is kept as it was.

use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"BALDRECH";
/// A chain noted as held; one more, as not.
const HELD: u8 = 1;
/// A section the collection did not keep, or kept for a reason it did not
/// note.
pub const UNKNOWN: u32 = 0;
/// A section the link keeps whatever refers to it.
pub const ROOT: u32 = 1;
/// Added to the index of the section that first marked one.
pub const SECTION: u32 = 2;
/// Set with the index of a file that keeps a section by itself.
pub const FILE: u32 = 1 << 31;

/// Whether the object of an owner changes.
type Changed<'a> = &'a dyn Fn(u32) -> bool;
/// Whether a section (by its object's owner and index) is kept all the same.
type Rescued<'a> = &'a dyn Fn(u32, usize) -> bool;

fn path(cache: &Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".elf-reach")
}

/// Leave the record of the link that records `generation` beside `cache`:
/// each file's first `.symtab` entry of its local symbols (`u32::MAX` for
/// a file that has none), which tells it to a patch, the index of each
/// file's first section among `parents` (and their count), and what first
/// marked each section.
pub fn write(cache: &Path, generation: [u8; 16], owners: &[u32], base: &[u32], parents: &[u32]) {
    use std::io::Write as _;
    let path = path(cache);
    let mut head = Vec::with_capacity(32 + (owners.len() + base.len()) * 4);
    head.extend_from_slice(MAGIC);
    head.extend_from_slice(&generation);
    head.extend_from_slice(&(owners.len() as u64).to_le_bytes());
    for word in owners.iter().chain(base) {
        head.extend_from_slice(&word.to_le_bytes());
    }
    // A large link has millions of sections: their words are written as
    // they are in memory, which is how a little-endian host has them.
    let temporary = bald_input_cache_io::side_file(&path, ".tmp");
    let written = || {
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(&head)?;
        file.write_all(bytemuck::cast_slice(parents))?;
        std::fs::rename(&temporary, &path)
    };
    if base.len() != owners.len() + 1 || cfg!(target_endian = "big") || written().is_err() {
        let _ = std::fs::remove_file(&path);
    }
}

/// One full link's record, mapped: a large link has millions of sections,
/// of which a patch asks about a few.
pub struct Reach {
    map: memmap2::Mmap,
    files: usize,
    /// The first file of each owner: a patch asks of thousands of sections.
    by_owner: std::collections::HashMap<u32, usize>,
}

impl Reach {
    /// The record of the full link whose cache has `generation`, if it
    /// left one.
    pub fn read(cache: &Path, generation: &[u8; 16]) -> Option<Self> {
        let file = std::fs::File::open(path(cache)).ok()?;
        // SAFETY: a link replaces the record by renaming a new file over
        // it, so the bytes mapped here stay those of the file opened.
        let map = unsafe { memmap2::Mmap::map(&file) }.ok()?;
        let files = usize::try_from(u64::from_le_bytes(map.get(24..32)?.try_into().ok()?)).ok()?;
        let sound = map.get(..8)? == MAGIC && map.get(8..24)? == generation && map.len() % 4 == 0;
        let mut reach = (sound && map.len() >= 32 + (files * 2 + 1) * 4).then_some(Self {
            map,
            files,
            by_owner: std::collections::HashMap::new(),
        })?;
        for file in (0..files).rev() {
            let owner = reach.owner(file)?;
            reach.by_owner.insert(owner, file);
        }
        Some(reach)
    }

    fn word(&self, index: usize) -> Option<u32> {
        let at = 32 + index.checked_mul(4)?;
        Some(u32::from_le_bytes(self.map.get(at..at + 4)?.try_into().ok()?))
    }

    fn owner(&self, file: usize) -> Option<u32> {
        self.word(file).filter(|_| file < self.files)
    }

    fn base(&self, file: usize) -> Option<u32> {
        self.word(self.files + file).filter(|_| file <= self.files)
    }

    fn parent(&self, section: u32) -> Option<u32> {
        self.word(self.files * 2 + 1 + section as usize)
    }

    /// The file whose sections start at or before `section`, the last of
    /// those.
    fn file_of(&self, section: u32) -> Option<usize> {
        let (mut low, mut high) = (0, self.files);
        while low < high {
            let middle = (low + high) / 2;
            if self.base(middle + 1)? <= section { low = middle + 1 } else { high = middle }
        }
        (low < self.files).then_some(low)
    }

    /// Whether the chain on record for section `section` of the object
    /// whose local symbols start at `.symtab` entry `owner` reaches a root
    /// through no object `changed` holds of (by that entry too), the
    /// section's own aside.
    pub fn holds(&self, owner: u32, section: usize, changed: &dyn Fn(u32) -> bool) -> bool {
        self.walk(owner, section, (changed, None), None)
    }

    #[cfg(test)]
    /// [`Self::holds`], asked of many sections for the same `changed`:
    /// `noted` keeps what each section on a chain came to, and a chain that
    /// meets one already asked of stops there. An edit asks of thousands
    /// of sections whose chains are long and mostly shared.
    fn holds_noting(&self, owner: u32, section: usize, changed: &dyn Fn(u32) -> bool, noted: &mut Vec<u8>) -> bool {
        self.holds_rescued(owner, section, (changed, &|_, _| false), noted)
    }

    /// [`Self::holds_noting`], with a chain that comes to an object that
    /// changes, or to a section kept for a reason not on record, held all
    /// the same where `rescued` holds of the section it came to there (by
    /// its object's owner and its index in it): what the changed objects
    /// refer to now keeps it.
    pub fn holds_rescued(
        &self,
        owner: u32,
        section: usize,
        (changed, rescued): (Changed<'_>, Rescued<'_>),
        noted: &mut Vec<u8>,
    ) -> bool {
        if noted.is_empty() {
            noted.resize(self.map.len() / 4, 0);
        }
        self.walk(owner, section, (changed, Some(rescued)), Some(noted))
    }

    /// The owner of the object that has section `at`, and its index in it.
    fn place(&self, at: u32) -> Option<(u32, usize)> {
        let file = self.file_of(at)?;
        Some((self.owner(file)?, (at - self.base(file)?) as usize))
    }

    fn walk(
        &self,
        owner: u32,
        section: usize,
        (changed, rescued): (Changed<'_>, Option<Rescued<'_>>),
        mut noted: Option<&mut Vec<u8>>,
    ) -> bool {
        let file = self.by_owner.get(&owner).copied().filter(|_| owner != u32::MAX);
        let start = file.and_then(|file| {
            let (first, next) = (self.base(file)?, self.base(file + 1)?);
            u32::try_from(section).ok().map(|within| first + within).filter(|&at| at < next)
        });
        // A section the record does not have, as one kept for a reason not
        // on record.
        let Some(mut at) = start else {
            return owner != u32::MAX && rescued.is_some_and(|rescued| rescued(owner, section));
        };
        let unchanged = |file: usize| self.owner(file).is_some_and(|owner| owner != u32::MAX && !changed(owner));
        let mut chain = Vec::new();
        let mut held = false;
        // Each step is to a section marked earlier: a chain ends.
        for _ in 0..=self.map.len() / 4 {
            if let Some(&known) = noted.as_ref().and_then(|noted| noted.get(at as usize)).filter(|&&known| known != 0) {
                held = known == HELD;
                break;
            }
            chain.push(at);
            let rescue =
                || rescued.zip(self.place(at)).is_some_and(|(rescued, (owner, section))| rescued(owner, section));
            match self.parent(at) {
                Some(ROOT) => held = true,
                Some(file) if file & FILE != 0 => held = unchanged((file & !FILE) as usize) || rescue(),
                Some(parent) if parent >= SECTION && self.file_of(parent - SECTION).is_some_and(unchanged) => {
                    at = parent - SECTION;
                    continue;
                }
                // Kept for a reason not on record, or through an object that
                // changes: what the changed objects refer to now may hold it.
                Some(_) | None => held = rescue(),
            }
            break;
        }
        for at in chain {
            if let Some(known) = noted.as_mut().and_then(|noted| noted.get_mut(at as usize)) {
                *known = if held { HELD } else { HELD + 1 };
            }
        }
        held
    }
}

#[cfg(test)]
mod tests {
    use super::{FILE, ROOT, Reach, SECTION, UNKNOWN, write};

    #[test]
    fn chains_hold_while_no_object_on_them_changes() {
        let directory = tempfile::tempdir().unwrap();
        let cache = directory.path().join("out.bald-cache");
        assert!(Reach::read(&cache, &[1; 16]).is_none());
        // Three files of two sections each: the first's are roots, the
        // second's hang off them, and the third's two keep each other.
        let parents = [ROOT, UNKNOWN, SECTION, SECTION + 2, SECTION + 5, SECTION + 4, FILE | 1];
        write(&cache, [1; 16], &[1, 9, 20, u32::MAX], &[0, 2, 4, 6, 7], &parents);
        let reach = Reach::read(&cache, &[1; 16]).unwrap();
        assert!(Reach::read(&cache, &[2; 16]).is_none());
        let none = |_: u32| false;
        assert!(reach.holds(1, 0, &none) && !reach.holds(1, 1, &none) && !reach.holds(1, 2, &none));
        assert!(reach.holds(9, 0, &none) && reach.holds(9, 1, &none));
        assert!(!reach.holds(9, 1, &|owner| owner == 1) && reach.holds(9, 0, &|owner| owner == 9));
        assert!(!reach.holds(20, 0, &none) && !reach.holds(20, 1, &none));
        assert!(!reach.holds(u32::MAX, 0, &none) && !reach.holds(7, 0, &none));
        // Asked of every section with what the others came to kept, in
        // either order, a chain comes to what it does asked alone.
        for changed in [None, Some(1), Some(9), Some(20)] {
            let changed = |owner: u32| Some(owner) == changed;
            for backwards in [false, true] {
                let mut noted = Vec::new();
                let mut asked: Vec<(u32, usize)> = [1, 9, 20].into_iter().flat_map(|o| [(o, 0), (o, 1)]).collect();
                if backwards {
                    asked.reverse();
                }
                for (owner, section) in asked {
                    let alone = reach.holds(owner, section, &changed);
                    assert_eq!(reach.holds_noting(owner, section, &changed, &mut noted), alone, "{owner} {section}");
                }
            }
        }
    }
}
