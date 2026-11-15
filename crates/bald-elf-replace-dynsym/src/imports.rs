//! The imports a re-placing patch adds: names its objects newly use that a
//! shared library of the link defines.

use bald_elf_replace_elf::{Symbol, string, u16_at, u32_at};
use bald_elf_replace_image::Image;
use bald_elf_types::{DT_NEEDED, SHN_UNDEF, STB_GLOBAL, STB_WEAK, STT_FUNC, STT_GNU_IFUNC};

pub struct NewImport {
    pub name: Vec<u8>,
    /// The default version its libraries define it with.
    pub version: Option<Vec<u8>>,
    /// Every reference to it is weak.
    pub weak: bool,
    /// Its symbol type in the library.
    pub kind: u8,
    /// The names (`DT_SONAME`) of the libraries that define it: none for
    /// a weak reference nothing defines, which the loader may yet bind.
    pub libraries: Vec<Vec<u8>>,
}

/// The `.dynsym` index a new import has until the table is rebuilt: past
/// the image's entries, in the order of the imports.
pub fn provisional(image: &Image<'_>) -> u32 {
    image.dynsym.map_or(0, |table| (image.elf.sections[table].size / 24) as u32)
}

/// One version a library must define: its name's hash and place in
/// `.dynstr`, and the index symbols of that version carry.
struct Version {
    hash: u32,
    flags: u16,
    index: u16,
    name: u32,
    text: Vec<u8>,
}

/// A library the image requires versions of: where `.dynstr` names it.
struct Library {
    name: u32,
    text: Vec<u8>,
    versions: Vec<Version>,
}

/// `.gnu.version_r`: for each library (by its name in `.dynstr`), the
/// versions the image requires of it.
#[derive(Default)]
pub(crate) struct Requirements {
    libraries: Vec<Library>,
    /// The next unused version index.
    next: u16,
    pub(crate) changed: bool,
    /// The versions no symbol of the image has: a link requires them of
    /// itself (`GLIBC_ABI_DT_RELR`, of a loader that reads packed
    /// relocations), and they stay as it made them.
    bare: rustc_hash::FxHashSet<u16>,
}

/// The SysV hash a version requirement carries.
fn elf_hash(name: &[u8]) -> u32 {
    name.iter().fold(0u32, |hash, &byte| {
        let hash = (hash << 4).wrapping_add(u32::from(byte));
        (hash ^ ((hash & 0xf000_0000) >> 24)) & 0x0fff_ffff
    })
}

impl Requirements {
    pub(crate) fn read(image: &Image<'_>) -> Option<Self> {
        let mut read = Self { next: 2, ..Self::default() };
        let Some(table) = image.elf.find(b".gnu.version_r") else {
            return Some(read);
        };
        let bytes = image.elf.bytes(table)?;
        let names = image.elf.bytes(image.elf.sections[table].link as usize)?;
        let mut at = 0;
        while at < bytes.len() {
            let mut versions = Vec::new();
            let mut aux = at.checked_add(u32_at(bytes, at + 8)? as usize)?;
            for _ in 0..u16_at(bytes, at + 2)? {
                let index = u16_at(bytes, aux + 6)?;
                read.next = read.next.max((index & 0x7fff).checked_add(1)?);
                let (hash, flags, name) = (u32_at(bytes, aux)?, u16_at(bytes, aux + 4)?, u32_at(bytes, aux + 8)?);
                versions.push(Version { hash, flags, index, name, text: string(names, name)?.to_vec() });
                aux = aux.checked_add(u32_at(bytes, aux + 12)? as usize)?;
            }
            let name = u32_at(bytes, at + 4)?;
            read.libraries.push(Library { name, text: string(names, name)?.to_vec(), versions });
            match u32_at(bytes, at + 12)? as usize {
                0 => break,
                next => at = at.checked_add(next)?,
            }
        }
        // An executable that defines versions numbers them in the same space.
        image.elf.find(b".gnu.version_d").is_none().then_some(read)
    }

    /// The index for `version` of one of `libraries` (each with where
    /// `.dynstr` names it): the one the image has, or a new one whose name
    /// goes to `appended`, which follows the `names` bytes `.dynstr` has.
    fn require(
        &mut self,
        names: usize,
        libraries: &[(&[u8], u32)],
        version: &[u8],
        appended: &mut Vec<u8>,
    ) -> Option<u16> {
        let loads = |library: &Library| libraries.iter().any(|&(name, _)| name == library.text);
        let have = self.libraries.iter().position(loads);
        if let Some(found) = have.and_then(|at| self.libraries[at].versions.iter().find(|have| have.text == version)) {
            return Some(found.index & 0x7fff);
        }
        let index = self.next;
        self.next = index.checked_add(1).filter(|&next| next < 0x8000)?;
        let name = u32::try_from(names + appended.len()).ok()?;
        appended.extend_from_slice(version);
        appended.push(0);
        let version = Version { hash: elf_hash(version), flags: 0, index, name, text: version.to_vec() };
        match have {
            Some(at) => self.libraries[at].versions.push(version),
            None => {
                let &(text, name) = libraries.first()?;
                self.libraries.push(Library { name, text: text.to_vec(), versions: vec![version] });
            }
        }
        self.changed = true;
        Some(index)
    }

    /// Drop the versions no symbol has (`used` holds each one's index),
    /// and the libraries left with none.
    pub(crate) fn keep(&mut self, used: &rustc_hash::FxHashSet<u16>) {
        let before: usize = self.libraries.iter().map(|library| library.versions.len()).sum();
        let bare = &self.bare;
        for library in &mut self.libraries {
            let stays = |index: u16| used.contains(&index) || bare.contains(&index);
            library.versions.retain(|version| stays(version.index & 0x7fff));
        }
        self.libraries.retain(|library| !library.versions.is_empty());
        self.changed |= before != self.libraries.iter().map(|library| library.versions.len()).sum::<usize>();
    }

    /// The image's symbols have the versions `had`: the others it
    /// requires are the link's own.
    pub(crate) fn had(&mut self, had: &rustc_hash::FxHashSet<u16>) {
        let indices = self.libraries.iter().flat_map(|library| &library.versions).map(|version| version.index & 0x7fff);
        self.bare = indices.filter(|index| !had.contains(index)).collect();
    }

    /// Mark each version weak that no import in `strong` has, as LLD
    /// does: the loader then only warns where a library lacks it.
    pub(crate) fn weaken(&mut self, strong: &rustc_hash::FxHashSet<u16>) {
        let bare = &self.bare;
        let versions = self.libraries.iter_mut().flat_map(|library| &mut library.versions);
        for version in versions.filter(|version| !bare.contains(&(version.index & 0x7fff))) {
            let flags = if strong.contains(&(version.index & 0x7fff)) { version.flags & !2 } else { version.flags | 2 };
            self.changed |= flags != version.flags;
            version.flags = flags;
        }
    }

    /// The section, and how many libraries it names.
    pub(crate) fn encode(&self) -> (Vec<u8>, u32) {
        let mut bytes = Vec::new();
        for (n, Library { name, versions, .. }) in self.libraries.iter().enumerate() {
            let next = if n + 1 == self.libraries.len() { 0 } else { 16 + 16 * versions.len() as u32 };
            bytes.extend_from_slice(&1u16.to_le_bytes());
            bytes.extend_from_slice(&(versions.len() as u16).to_le_bytes());
            for word in [*name, 16, next] {
                bytes.extend_from_slice(&word.to_le_bytes());
            }
            for (k, version) in versions.iter().enumerate() {
                bytes.extend_from_slice(&version.hash.to_le_bytes());
                bytes.extend_from_slice(&version.flags.to_le_bytes());
                bytes.extend_from_slice(&version.index.to_le_bytes());
                bytes.extend_from_slice(&version.name.to_le_bytes());
                bytes.extend_from_slice(&(if k + 1 == versions.len() { 0u32 } else { 16 }).to_le_bytes());
            }
        }
        (bytes, self.libraries.len() as u32)
    }
}

/// Each import's entry and version index, its name appended to `appended`,
/// which follows the `names` the image's `.dynstr` has. A version the image
/// does not require yet is added to `requirements`.
pub(crate) fn entries(
    image: &Image<'_>,
    names: &[u8],
    imports: &[NewImport],
    requirements: &mut Requirements,
    appended: &mut Vec<u8>,
) -> Result<Vec<(Symbol, u16)>, String> {
    let lossy = |name: &[u8]| String::from_utf8_lossy(name).into_owned();
    let dynamic = image.dynamic.as_ref().filter(|_| !imports.is_empty());
    // Each library the image loads: its name, and where `.dynstr` has it.
    let needed: Vec<(&[u8], u32)> = (dynamic.iter().flat_map(|dynamic| &dynamic.entries))
        .filter(|(_, entry)| entry.tag == DT_NEEDED as u64)
        .filter_map(|(_, entry)| {
            let at = u32::try_from(entry.value).ok()?;
            Some((string(names, at)?, at))
        })
        .collect();
    let mut entries = Vec::with_capacity(imports.len());
    for import in imports {
        // A library the link found no use for is not loaded: the image
        // would have to need it.
        let loaded: Vec<(&[u8], u32)> = (needed.iter().copied())
            .filter(|(library, _)| import.libraries.iter().any(|defines| defines == library))
            .collect();
        // A weak reference to a name no library defines waits for one.
        if loaded.is_empty() && !(import.weak && import.libraries.is_empty()) {
            return Err(format!("{} is in a library the image does not load", lossy(&import.name)));
        }
        let version = match &import.version {
            Some(version) => requirements
                .require(names.len(), &loaded, version, appended)
                .ok_or_else(|| format!("{} needs a symbol version the image cannot require", lossy(&import.name)))?,
            None => 1,
        };
        let name = u32::try_from(names.len() + appended.len()).map_err(|_| ".dynstr is too large")?;
        appended.extend_from_slice(&import.name);
        appended.push(0);
        let binding = if import.weak { STB_WEAK } else { STB_GLOBAL };
        let kind = if import.kind == STT_GNU_IFUNC { STT_FUNC } else { import.kind };
        let symbol = Symbol { name, info: (binding << 4) | kind, shndx: u32::from(SHN_UNDEF), ..Symbol::default() };
        entries.push((symbol, version));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_version_joins_its_librarys_requirements() {
        assert_eq!(elf_hash(b"GLIBC_2.2.5"), 0x0969_1a75);
        // "\0libc.so.6\0GLIBC_2.2.5\0libm.so.6\0": 33 bytes of names.
        let have =
            Version { hash: elf_hash(b"GLIBC_2.2.5"), flags: 0, index: 2, name: 11, text: b"GLIBC_2.2.5".to_vec() };
        let libc = Library { name: 1, text: b"libc.so.6".to_vec(), versions: vec![have] };
        let mut requirements =
            Requirements { libraries: vec![libc], next: 3, changed: false, bare: Default::default() };
        let (libc, libm) = ([(b"libc.so.6".as_slice(), 1)], [(b"libm.so.6".as_slice(), 23)]);
        let mut appended = Vec::new();
        assert_eq!(requirements.require(33, &libc, b"GLIBC_2.2.5", &mut appended), Some(2));
        assert!(!requirements.changed && appended.is_empty());
        assert_eq!(requirements.require(33, &libc, b"GLIBC_2.4", &mut appended), Some(3));
        assert_eq!(requirements.require(33, &libc, b"GLIBC_2.4", &mut appended), Some(3));
        assert_eq!(requirements.require(33, &libm, b"GLIBC_2.2.5", &mut appended), Some(4));
        assert_eq!(requirements.require(33, &libm, b"GLIBC_2.2.5", &mut appended), Some(4));
        assert_eq!(appended, b"GLIBC_2.4\0GLIBC_2.2.5\0");
        let (bytes, libraries) = requirements.encode();
        assert_eq!((bytes.len(), libraries), (16 + 32 + 16 + 16, 2));
        // libc: two versions, then libm 48 bytes on with one.
        assert_eq!(bytes[..16], [1, 0, 2, 0, 1, 0, 0, 0, 16, 0, 0, 0, 48, 0, 0, 0]);
        assert_eq!(bytes[48..64], [1, 0, 1, 0, 23, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(bytes[38..40], [3, 0]);
        assert_eq!(bytes[44..48], [0; 4]);
    }
}
