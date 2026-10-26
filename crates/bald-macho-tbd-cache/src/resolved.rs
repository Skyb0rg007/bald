//! Final closed-stub rows; callers prove no external lookup was required.
use bald_cache_codec::{Cursor, write_blob, write_usize};
use bald_input_load::InputContext;
use bald_macho_dylib::MachoDylib;
use std::path::PathBuf;

pub struct Rows {
    pub dylibs: Vec<MachoDylib>,
    pub implicit_parents: Vec<usize>,
    pub redirected_inputs: Vec<usize>,
}

pub struct Ticket {
    path: PathBuf,
    key: [u8; 32],
    identity: u64,
}

impl Ticket {
    pub fn new(context: &InputContext<'_>, request: &[u8]) -> Option<Self> {
        let cache = context.cache_read().cache_path()?;
        let identity = bald_input_cache_format::exe_identity();
        if identity == 0 {
            return None;
        }
        let key = bald_sha256::sha256(request);
        let mut path = super::path(cache, &key).into_os_string();
        path.push(".resolved");
        Some(Self {
            path: path.into(),
            key,
            identity,
        })
    }

    pub fn load(&self, inputs: usize) -> Option<Rows> {
        let bytes = bald_output_retain::side::read_bounded(&self.path, super::MAX)?;
        decode(&bytes, self.identity, &self.key, inputs)
    }

    pub fn store(self, context: &InputContext<'_>, rows: &Rows) {
        let bytes = encode(rows, self.identity, &self.key);
        if bytes.len() <= super::MAX {
            context.defer(move |_| {
                let _ = bald_atomic_write::replace(&self.path, &bytes);
            });
        }
    }
}

fn encode(rows: &Rows, identity: u64, key: &[u8; 32]) -> Vec<u8> {
    let mut payload = Vec::new();
    write_usize(&mut payload, rows.dylibs.len());
    for dylib in &rows.dylibs {
        write_blob(&mut payload, &super::wire::encode(dylib, identity, key));
    }
    for indices in [&rows.implicit_parents, &rows.redirected_inputs] {
        write_usize(&mut payload, indices.len());
        for &index in indices {
            write_usize(&mut payload, index);
        }
    }
    let mut bytes = Vec::from(*b"BTBDRES1");
    bytes.extend_from_slice(&bald_sha256::sha256(&payload));
    bytes.extend_from_slice(&payload);
    bytes
}

fn decode(bytes: &[u8], identity: u64, key: &[u8; 32], inputs: usize) -> Option<Rows> {
    let mut header = Cursor::new(bytes);
    if header.take(8)? != b"BTBDRES1" {
        return None;
    }
    let hash = header.take(32)?;
    let payload = header.remaining();
    if hash != bald_sha256::sha256(payload) {
        return None;
    }
    let mut reader = Cursor::new(payload);
    let dylibs = reader.list(8, |r| super::wire::decode(r.blob()?, identity, key))?;
    let mut indices = || {
        reader.list(8, |r| {
            let i = r.num()?;
            (i < inputs).then_some(i)
        })
    };
    let implicit_parents = indices()?;
    let redirected_inputs = indices()?;
    if dylibs.len() != inputs.checked_add(implicit_parents.len())?
        || reader.remaining_len() != 0
        || dylibs
            .iter()
            .any(|d| !d.reexported.is_empty() || !d.inlined.is_empty())
    {
        return None;
    }
    Some(Rows {
        dylibs,
        implicit_parents,
        redirected_inputs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_rows_reject_corruption_identity_keys_and_parent_mismatches() {
        let rows = Rows {
            dylibs: vec![
                MachoDylib {
                    install_name: "/outer".into(),
                    exports: vec![b"_weak".to_vec(), b"_tls".to_vec()],
                    own_exports: 2,
                    weak_exports: vec![b"_weak".to_vec()],
                    thread_local_exports: vec![b"_tls".to_vec()],
                    ..MachoDylib::default()
                },
                MachoDylib {
                    install_name: "/inner".into(),
                    ..MachoDylib::default()
                },
            ],
            implicit_parents: vec![0],
            redirected_inputs: vec![0],
        };
        let bytes = encode(&rows, 17, &[3; 32]);
        let parsed = decode(&bytes, 17, &[3; 32], 1).unwrap();
        assert_eq!(encode(&parsed, 17, &[3; 32]), bytes);
        assert_eq!(parsed.dylibs[0].weak_exports, rows.dylibs[0].weak_exports);
        assert_eq!(
            parsed.dylibs[0].thread_local_exports,
            rows.dylibs[0].thread_local_exports
        );
        for end in 0..bytes.len() {
            assert!(decode(&bytes[..end], 17, &[3; 32], 1).is_none());
        }
        for index in [0, 8, 40, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[index] ^= 1;
            assert!(decode(&bad, 17, &[3; 32], 1).is_none());
        }
        for (identity, key, inputs) in [
            (0, [3; 32], 1),
            (18, [3; 32], 1),
            (17, [4; 32], 1),
            (17, [3; 32], 2),
        ] {
            assert!(decode(&bytes, identity, &key, inputs).is_none());
        }
        let mut bad = rows;
        bad.implicit_parents[0] = 1;
        assert!(decode(&encode(&bad, 17, &[3; 32]), 17, &[3; 32], 1).is_none());
        bad.implicit_parents[0] = 0;
        bad.dylibs[0].reexported.push("/external".into());
        assert!(decode(&encode(&bad, 17, &[3; 32]), 17, &[3; 32], 1).is_none());
    }
}
