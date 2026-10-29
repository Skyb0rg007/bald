use bald_dynamic::{DsoRef, DsoRefKind, SharedObject};
use bald_input_storage::LinkStorage;
use bald_input_types::DsoId;

pub struct Fixture {
    pub names: Vec<Vec<u8>>,
    pub references: Vec<Vec<(DsoRefKind, Vec<u8>)>>,
    pub retained: Vec<DsoId>,
    pub identities: Vec<DsoId>,
    pub expected: Option<Vec<DsoId>>,
}

impl Fixture {
    pub fn synthetic(count: usize, shape: &str) -> Self {
        let mut names: Vec<_> = (0..count)
            .map(|i| format!("lib_{i:04x}.so").into_bytes())
            .collect();
        if shape == "dups" {
            for i in count / 2..count {
                names[i] = names[i - count / 2].clone();
            }
        }
        let mut references = vec![Vec::new(); count];
        for (i, rows) in references.iter_mut().enumerate() {
            let mut needed = |target: usize| rows.push((DsoRefKind::Needed, names[target].clone()));
            match shape {
                "chain" | "aliases" | "missing" | "dups" => {
                    if i + 1 < count {
                        needed(i + 1);
                    }
                }
                "cycle" => needed((i + 1) % count),
                "fanout" if i == 0 => {
                    for target in 1..count {
                        needed(target);
                    }
                }
                "early" if i == 0 => {
                    for _ in 0..count {
                        needed(0);
                    }
                }
                "late" if i == 0 => needed(count - 1),
                "diamonds" => {
                    for target in i + 1..(i + 3).min(count) {
                        needed(target);
                    }
                }
                "repeated" => {
                    if i + 1 < count {
                        for _ in 0..16 {
                            needed(i + 1);
                        }
                    }
                }
                "fanin" => {
                    if i == 0 {
                        for target in 1..count {
                            needed(target);
                        }
                    }
                    if i + 1 < count {
                        for _ in 0..8 {
                            needed(count - 1);
                        }
                    }
                }
                _ => {}
            }
            if shape == "missing" {
                rows.push((DsoRefKind::Needed, b"missing.so".to_vec()));
            }
            if shape == "ignored" {
                for _ in 0..8 {
                    rows.push((DsoRefKind::Strong, names[i].clone()));
                    rows.push((DsoRefKind::Weak, names[i].clone()));
                }
            }
        }
        let ids: Vec<_> = (0..count).map(DsoId::from_usize_unchecked).collect();
        let retained = match shape {
            "roots" | "ignored" => ids.clone(),
            "duplicate-roots" => ids.iter().rev().flat_map(|&id| [id, id]).collect(),
            "unretained" => Vec::new(),
            "aliases" if count > 1 => vec![ids[1], ids[0]],
            _ => ids.first().copied().into_iter().collect(),
        };
        let identities = if shape == "aliases" {
            (0..count)
                .map(|i| DsoId::from_usize_unchecked(i / 2))
                .collect()
        } else {
            ids
        };
        Self {
            names,
            references,
            retained,
            identities,
            expected: None,
        }
    }

    pub fn replay(bytes: &[u8]) -> Self {
        struct Reader<'a>(&'a [u8]);
        impl Reader<'_> {
            fn word(&mut self) -> usize {
                let (word, rest) = self.0.split_at(4);
                self.0 = rest;
                u32::from_le_bytes(word.try_into().unwrap()) as usize
            }
            fn blob(&mut self) -> Vec<u8> {
                let length = self.word();
                let (blob, rest) = self.0.split_at(length);
                self.0 = rest;
                blob.to_vec()
            }
            fn ids(&mut self) -> Vec<DsoId> {
                (0..self.word())
                    .map(|_| DsoId::from_usize_unchecked(self.word()))
                    .collect()
            }
        }
        assert_eq!(&bytes[..4], b"DLQ1");
        let mut input = Reader(&bytes[4..]);
        let count = input.word();
        let mut names = Vec::new();
        let mut references = Vec::new();
        for _ in 0..count {
            names.push(input.blob());
            references.push(
                (0..input.word())
                    .map(|_| {
                        let needed = input.word() == 0;
                        (
                            if needed {
                                DsoRefKind::Needed
                            } else {
                                DsoRefKind::Strong
                            },
                            input.blob(),
                        )
                    })
                    .collect(),
            );
        }
        let retained = input.ids();
        let identities = input.ids();
        let expected = Some(input.ids());
        assert!(input.0.is_empty());
        Self {
            names,
            references,
            retained,
            identities,
            expected,
        }
    }

    pub fn dsos<'a>(&'a self, storage: &'a LinkStorage, header: &'a [u8]) -> Vec<SharedObject<'a>> {
        self.names
            .iter()
            .zip(&self.references)
            .map(|(name, references)| {
                let mut dso =
                    SharedObject::parse(storage, "fixture.so".into(), "fixture.so", header, false)
                        .unwrap();
                dso.soname.clone_from(name);
                dso.refs = references
                    .iter()
                    .map(|(kind, name)| DsoRef {
                        symbol_index: 0,
                        variant_cc: false,
                        name,
                        kind: *kind,
                        sym_type: 0,
                        versioned: false,
                    })
                    .collect();
                dso
            })
            .collect()
    }
}

#[repr(align(8))]
pub struct Header(pub [u8; 64]);
impl Header {
    pub fn new() -> Self {
        let mut bytes = [0; 64];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        Self(bytes)
    }
}
