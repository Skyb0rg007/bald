//! Optional weak elections authenticated by current owners and committed roots.
#![forbid(unsafe_code)]
mod facts;
pub mod native;
pub mod record;
pub mod warnings;
use bald_cache_codec::{Cursor, write_blob};
use bald_relink_reuse::Session;
use bald_relink_state_map::Tree;
type Id = [u8; 16];
struct Roots {
    groups: Id,
    owners: Id,
    active: Id,
    strength: Id,
    count: usize,
    users: Id,
    user_owners: Id,
    placements: Id,
}
impl Roots {
    fn open(session: &Session, root: Id) -> Option<Self> {
        let tree = Tree::new(session, root)?;
        if tree.get(5)??.as_ref() != b"PWEAKFCT" {
            return None;
        }
        let get = |key| tree.get(key)??.as_ref().try_into().ok();
        let bytes = tree.get(4)??;
        let mut c = Cursor::new(&bytes);
        let count = c.num()?;
        if !c.is_done() {
            return None;
        }
        Some(Self {
            groups: get(0)?,
            owners: get(1)?,
            active: get(2)?,
            strength: get(3)?,
            count,
            users: get(6)?,
            user_owners: get(7)?,
            placements: get(8)?,
        })
    }
}
struct GroupInfo {
    root: Id,
    strong: bool,
    name: Vec<u8>,
}
impl GroupInfo {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = self.root.to_vec();
        bytes.push(u8::from(self.strong));
        write_blob(&mut bytes, &self.name);
        bytes
    }
    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut c = Cursor::new(bytes);
        let root = c.array::<16>()?;
        let strong = match c.take(1)?[0] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let name = c.blob()?.to_vec();
        if !c.is_done() {
            return None;
        }
        Some(Self { root, strong, name })
    }
}
