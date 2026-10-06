//! The re-placing patch's state, recorded by a full incremental link and
//! rewritten by each patch: `<cache>.pe-incr`.
use bald_cache_codec::{Cursor, write_blob as blob, write_usize as put};

const MAGIC: &[u8; 8] = b"BPEINCR3";

/// A 128-bit hash of a symbol name: names are not stored, only looked up.
pub fn name_key(name: &[u8]) -> u128 {
    twox_hash::XxHash3_128::oneshot_with_seed(0x5045_494e, name)
}

/// How a name resolves, as the full link resolved it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolved {
    /// A definition at `rva`, in output section `out`.
    Defined { rva: u64, out: u32 },
    /// An absolute value.
    Absolute(u64),
    /// An address outside any input section: an import slot or thunk, or a
    /// linker-made table.
    Address(u64),
}

pub struct OutputState {
    pub name: Vec<u8>,
    pub chars: u32,
    pub rva: u64,
    pub file_off: u64,
    pub size: u64,
    /// The tail reserve, as offsets in the section: [start, end).
    pub reserve: (u64, u64),
    /// The next free offset in the reserve.
    pub cursor: u64,
}

/// One placed input section of a hot object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionState {
    /// The section's name and its COMDAT key or ordinal, stable across edits.
    pub key: Vec<u8>,
    pub out: u32,
    pub off: u64,
    pub len: u64,
    pub capacity: u64,
}

/// An external definition other objects may reference, so it keeps its address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pinned {
    pub name: Vec<u8>,
    pub rva: u64,
    /// Whether a moved definition may leave a jump at `rva`, and how many
    /// bytes it has there (0 for data).
    pub thunk_room: u64,
}

pub struct ObjectState {
    pub name: String,
    pub digest: [u8; 16],
    /// Only for hot objects: a patch may lay these out again.
    pub detail: Option<ObjectDetail>,
}

pub struct ObjectDetail {
    pub sections: Vec<SectionState>,
    pub pinned: Vec<Pinned>,
    /// The PDB type-merge state of its module (`bald_pdb_incremental`),
    /// empty without a PDB.
    pub pdb_state: Vec<u8>,
}

pub struct State {
    pub machine: u16,
    pub image_base: u64,
    pub image_hash: [u8; 16],
    pub outputs: Vec<OutputState>,
    /// Sorted by key: the full link's names, which patches leave alone.
    pub names: Vec<(u128, Resolved)>,
    /// Sorted by key: names patches have defined since.
    pub added: Vec<(u128, Resolved)>,
    pub archives: Vec<(String, [u8; 16])>,
    /// For archives holding hot members: their imports-and-bitcode digest
    /// and symbol index (`crate::archive::selection`).
    pub indexes: Vec<bald_pe_write_plan::ArchiveIndex>,
    /// Names a patch may bind to new imports (`crate::archive::importable`).
    pub importable: bald_pe_write_plan::Importable,
    pub objects: Vec<ObjectState>,
    /// The `.pdata` output section and the bytes of records it holds.
    pub pdata: Option<(u32, u64)>,
    /// Where `tail` starts in the encoded state (set by `decode`).
    pub rest_at: usize,
}

fn put_names(out: &mut Vec<u8>, names: &[(u128, Resolved)]) {
    put(out, names.len());
    for &(key, resolved) in names {
        out.extend_from_slice(&key.to_le_bytes());
        let (kind, value, section) = match resolved {
            Resolved::Defined { rva, out } => (0u64, rva, u64::from(out)),
            Resolved::Absolute(value) => (1, value, 0),
            Resolved::Address(rva) => (2, rva, 0),
        };
        out.extend_from_slice(&(kind | section << 8).to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn read_names(c: &mut Cursor<'_>) -> Option<Vec<(u128, Resolved)>> {
    let count = c.count(32)?;
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let key = u128::from_le_bytes(c.array::<16>()?);
        let tag = u64::from_le_bytes(c.array::<8>()?);
        let value = u64::from_le_bytes(c.array::<8>()?);
        names.push((
            key,
            match tag & 0xff {
                0 => Resolved::Defined {
                    rva: value,
                    out: u32::try_from(tag >> 8).ok()?,
                },
                1 => Resolved::Absolute(value),
                2 => Resolved::Address(value),
                _ => return None,
            },
        ));
    }
    Some(names)
}

fn put_importable(out: &mut Vec<u8>, importable: &bald_pe_write_plan::Importable) {
    put(out, importable.specs.len());
    for spec in &importable.specs {
        blob(out, spec.dll.as_bytes());
        put(out, usize::from(spec.name.is_some()));
        blob(out, spec.name.as_deref().unwrap_or("").as_bytes());
        put(out, usize::from(spec.hint));
    }
    put(out, importable.names.len());
    for &(key, spec) in &importable.names {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&spec.to_le_bytes());
    }
}

fn read_importable(c: &mut Cursor<'_>) -> Option<bald_pe_write_plan::Importable> {
    let mut importable = bald_pe_write_plan::Importable::default();
    for _ in 0..c.count(4)? {
        let dll = std::str::from_utf8(c.blob()?).ok()?.to_owned();
        let named = c.flag()?;
        let name = std::str::from_utf8(c.blob()?).ok()?.to_owned();
        let hint = u16::try_from(c.num()?).ok()?;
        importable.specs.push(bald_pe_write_plan::ImportSpec {
            dll,
            name: named.then_some(name),
            hint,
        });
    }
    for _ in 0..c.count(20)? {
        let key = u128::from_le_bytes(c.array::<16>()?);
        let spec = u32::from_le_bytes(c.array::<4>()?);
        if (spec >> 1) as usize >= importable.specs.len() {
            return None;
        }
        importable.names.push((key, spec));
    }
    Some(importable)
}

impl State {
    pub fn resolve(&self, name: &[u8]) -> Option<Resolved> {
        let key = name_key(name);
        [&self.added, &self.names].into_iter().find_map(|names| {
            names
                .binary_search_by_key(&key, |entry| entry.0)
                .ok()
                .map(|at| names[at].1)
        })
    }

    /// Record a name a patch defines.
    pub fn add(&mut self, key: u128, resolved: Resolved) {
        let at = self.added.partition_point(|entry| entry.0 < key);
        self.added.insert(at, (key, resolved));
    }

    /// The whole state, as a full link records it.
    pub fn encode(&self) -> Vec<u8> {
        let mut fixed = Vec::new();
        put_names(&mut fixed, &self.names);
        put_importable(&mut fixed, &self.importable);
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(fixed.len() as u64).to_le_bytes());
        out.extend_from_slice(&fixed);
        out.extend_from_slice(&self.encode_rest());
        out
    }

    /// What a patch rewrites, and where it starts in the encoded state: all
    /// but the full link's name table and importable names, which patches
    /// do not change.
    pub fn tail(&self) -> (usize, Vec<u8>) {
        (self.rest_at, self.encode_rest())
    }

    fn encode_rest(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, usize::from(self.machine));
        put(&mut out, self.image_base as usize);
        out.extend_from_slice(&self.image_hash);
        put(&mut out, self.outputs.len());
        for o in &self.outputs {
            blob(&mut out, &o.name);
            for n in [
                o.chars as u64,
                o.rva,
                o.file_off,
                o.size,
                o.reserve.0,
                o.reserve.1,
                o.cursor,
            ] {
                put(&mut out, n as usize);
            }
        }
        put_names(&mut out, &self.added);
        put(&mut out, self.archives.len());
        for (path, digest) in &self.archives {
            blob(&mut out, path.as_bytes());
            out.extend_from_slice(digest);
        }
        put(&mut out, self.indexes.len());
        for (path, rest, index) in &self.indexes {
            blob(&mut out, path.as_bytes());
            out.extend_from_slice(rest);
            put(&mut out, index.len());
            for &(name, member) in index {
                out.extend_from_slice(&name.to_le_bytes());
                out.extend_from_slice(&member.to_le_bytes());
            }
        }
        put(&mut out, self.objects.len());
        for object in &self.objects {
            blob(&mut out, object.name.as_bytes());
            out.extend_from_slice(&object.digest);
            let Some(detail) = &object.detail else {
                put(&mut out, 0);
                continue;
            };
            put(&mut out, 1);
            put(&mut out, detail.sections.len());
            for s in &detail.sections {
                blob(&mut out, &s.key);
                for n in [u64::from(s.out), s.off, s.len, s.capacity] {
                    put(&mut out, n as usize);
                }
            }
            put(&mut out, detail.pinned.len());
            for p in &detail.pinned {
                blob(&mut out, &p.name);
                put(&mut out, p.rva as usize);
                put(&mut out, p.thunk_room as usize);
            }
            blob(&mut out, &detail.pdb_state);
        }
        match self.pdata {
            Some((out_index, used)) => {
                put(&mut out, 1);
                put(&mut out, out_index as usize);
                put(&mut out, used as usize);
            }
            None => put(&mut out, 0),
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<State> {
        let body = bytes.strip_prefix(MAGIC)?;
        let len = usize::try_from(u64::from_le_bytes(body.get(..8)?.try_into().ok()?)).ok()?;
        let mut fixed = Cursor::new(body.get(8..8usize.checked_add(len)?)?);
        let names = read_names(&mut fixed)?;
        let importable = read_importable(&mut fixed)?;
        if !fixed.is_done() {
            return None;
        }
        let rest_at = MAGIC.len() + 8 + len;
        let mut c = Cursor::new(&bytes[rest_at..]);
        let num = |c: &mut Cursor<'_>| c.num().map(|n| n as u64);
        let machine = u16::try_from(c.num()?).ok()?;
        let image_base = num(&mut c)?;
        let image_hash = c.array::<16>()?;
        let count = c.count(64)?;
        let mut outputs = Vec::with_capacity(count);
        for _ in 0..count {
            let name = c.blob()?.to_vec();
            let mut v = [0u64; 7];
            for slot in &mut v {
                *slot = num(&mut c)?;
            }
            outputs.push(OutputState {
                name,
                chars: u32::try_from(v[0]).ok()?,
                rva: v[1],
                file_off: v[2],
                size: v[3],
                reserve: (v[4], v[5]),
                cursor: v[6],
            });
        }
        let added = read_names(&mut c)?;
        let count = c.count(24)?;
        let mut archives = Vec::with_capacity(count);
        for _ in 0..count {
            let path = std::str::from_utf8(c.blob()?).ok()?.to_owned();
            archives.push((path, c.array::<16>()?));
        }
        let count = c.count(24)?;
        let mut indexes = Vec::with_capacity(count);
        for _ in 0..count {
            let path = std::str::from_utf8(c.blob()?).ok()?.to_owned();
            let rest = c.array::<16>()?;
            let n = c.count(24)?;
            let mut index = Vec::with_capacity(n);
            for _ in 0..n {
                index.push((
                    u128::from_le_bytes(c.array::<16>()?),
                    u64::from_le_bytes(c.array::<8>()?),
                ));
            }
            indexes.push((path, rest, index));
        }
        let count = c.count(32)?;
        let mut objects = Vec::with_capacity(count);
        for _ in 0..count {
            let name = std::str::from_utf8(c.blob()?).ok()?.to_owned();
            let digest = c.array::<16>()?;
            let detail = if c.flag()? {
                let n = c.count(40)?;
                let mut sections = Vec::with_capacity(n);
                for _ in 0..n {
                    let key = c.blob()?.to_vec();
                    sections.push(SectionState {
                        key,
                        out: u32::try_from(c.num()?).ok()?,
                        off: num(&mut c)?,
                        len: num(&mut c)?,
                        capacity: num(&mut c)?,
                    });
                }
                let n = c.count(24)?;
                let mut pinned = Vec::with_capacity(n);
                for _ in 0..n {
                    pinned.push(Pinned {
                        name: c.blob()?.to_vec(),
                        rva: num(&mut c)?,
                        thunk_room: num(&mut c)?,
                    });
                }
                let pdb_state = c.blob()?.to_vec();
                Some(ObjectDetail {
                    sections,
                    pinned,
                    pdb_state,
                })
            } else {
                None
            };
            objects.push(ObjectState {
                name,
                digest,
                detail,
            });
        }
        let pdata = if c.flag()? {
            Some((u32::try_from(c.num()?).ok()?, num(&mut c)?))
        } else {
            None
        };
        c.is_done().then_some(State {
            machine,
            image_base,
            image_hash,
            outputs,
            names,
            added,
            archives,
            indexes,
            importable,
            objects,
            pdata,
            rest_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trips() {
        let state = State {
            machine: 0x8664,
            image_base: 0x1_4000_0000,
            image_hash: [7; 16],
            outputs: vec![OutputState {
                name: b".text".to_vec(),
                chars: 0x6000_0020,
                rva: 0x1000,
                file_off: 0x400,
                size: 0x3000,
                reserve: (0x2000, 0x3000),
                cursor: 0x2010,
            }],
            names: vec![
                (
                    1,
                    Resolved::Defined {
                        rva: 0x1010,
                        out: 0,
                    },
                ),
                (2, Resolved::Absolute(5)),
                (3, Resolved::Address(0x5000)),
            ],
            archives: vec![("a.lib".into(), [1; 16])],
            indexes: vec![("a.lib".into(), [4; 16], vec![(5, 6), (7, 8)])],
            importable: bald_pe_write_plan::Importable {
                specs: vec![bald_pe_write_plan::ImportSpec {
                    dll: "k.dll".into(),
                    name: Some("F".into()),
                    hint: 3,
                }],
                names: vec![(9, 1)],
            },
            objects: vec![
                ObjectState {
                    name: "a.lib(m.obj)".into(),
                    digest: [2; 16],
                    detail: Some(ObjectDetail {
                        sections: vec![SectionState {
                            key: b".text\0#0".to_vec(),
                            out: 0,
                            off: 0x10,
                            len: 5,
                            capacity: 64,
                        }],
                        pinned: vec![Pinned {
                            name: b"f".to_vec(),
                            rva: 0x1010,
                            thunk_room: 64,
                        }],
                        pdb_state: vec![9; 3],
                    }),
                },
                ObjectState {
                    name: "b.obj".into(),
                    digest: [3; 16],
                    detail: None,
                },
            ],
            pdata: Some((0, 24)),
            added: Vec::new(),
            rest_at: 0,
        };
        let encoded = state.encode();
        let mut decoded = State::decode(&encoded).unwrap();
        assert_eq!(decoded.encode(), encoded);
        assert_eq!(decoded.resolve(b"missing"), None,);
        // A patch's tail, spliced over the old one, decodes to its state.
        decoded.add(name_key(b"new"), Resolved::Address(0x40));
        decoded.outputs[0].cursor += 8;
        let (at, tail) = decoded.tail();
        let mut spliced = encoded[..at].to_vec();
        spliced.extend_from_slice(&tail);
        let again = State::decode(&spliced).unwrap();
        assert_eq!(again.resolve(b"new"), Some(Resolved::Address(0x40)));
        assert_eq!(again.outputs[0].cursor, decoded.outputs[0].cursor);
        assert_eq!(again.encode(), decoded.encode());
    }
}
