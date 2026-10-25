//! Collision-safe interning; fixture/reservation setup and drops are untimed.
use bald_name_table::{NameEntry, hash_bytes, intern};
use hashbrown::HashTable;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

struct Entry {
    hash: u64,
    id: usize,
}
impl NameEntry<Vec<&[u8]>> for Entry {
    type Id = usize;
    fn name<'a>(&'a self, storage: &'a Vec<&[u8]>) -> &'a [u8] {
        storage[self.id]
    }
    fn hash(&self, _: &Vec<&[u8]>) -> u64 {
        self.hash
    }
    fn id(&self) -> usize {
        self.id
    }
}
fn add<'a>(
    table: &mut HashTable<Entry>,
    storage: &mut Vec<&'a [u8]>,
    name: &'a [u8],
    hash: u64,
) -> usize {
    intern(table, storage, hash, name, |values, bytes, id| {
        values.push(bytes);
        Some(Entry { hash, id })
    })
    .unwrap()
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let fields: Vec<_> = args[1].split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let shape = fields[1];
    let width: usize = fields[2].parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let names: Vec<_> = (0..count)
        .map(|i| {
            let n = if shape == "repeated" { i % 32 } else { i };
            let mut name = vec![b'a' + (n % 26) as u8; width];
            name.extend_from_slice(&n.to_le_bytes());
            name
        })
        .collect();
    let hashes: Vec<_> = names
        .iter()
        .map(|name| {
            if shape == "collisions" {
                7
            } else {
                hash_bytes(name)
            }
        })
        .collect();
    let mut elapsed = Duration::ZERO;
    let mut identity = None;
    for _ in 0..iterations {
        let mut table = if shape == "grow" {
            HashTable::new()
        } else {
            HashTable::with_capacity(count)
        };
        let mut storage = Vec::with_capacity(count);
        if matches!(shape, "hits" | "full") {
            for (name, &hash) in names.iter().zip(&hashes) {
                add(&mut table, &mut storage, name, hash);
            }
        }
        let start = Instant::now();
        let mut fingerprint = 0u64;
        for (name, &hash) in names.iter().zip(&hashes) {
            let id = add(black_box(&mut table), &mut storage, black_box(name), hash);
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(id as u64);
        }
        elapsed += start.elapsed();
        let row = (table.len(), fingerprint);
        assert!(identity.is_none_or(|old| old == row));
        identity = Some(row);
        black_box((table, storage));
    }
    let (unique, fingerprint) = identity.unwrap();
    println!(
        "{{\"ns\":{},\"unique\":{unique},\"fingerprint\":{fingerprint}}}",
        elapsed.as_nanos()
    );
}
