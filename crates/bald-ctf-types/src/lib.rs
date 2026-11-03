//! Owned, endian-independent CTF data. Wire readers validate before constructing graphs.
#![forbid(unsafe_code)]

pub const CHILD_BIT: u32 = 0x8000_0000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Endian {
    #[default]
    Little,
    Big,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TypeId(pub u32);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Member {
    pub name: Vec<u8>,
    pub ty: TypeId,
    pub offset: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Enumerator {
    pub name: Vec<u8>,
    pub value: i32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Unknown,
    Integer { size: u64, encoding: u32 },
    Float { size: u64, encoding: u32 },
    Pointer(TypeId),
    Array { element: TypeId, index: TypeId, count: u32 },
    Function { returns: TypeId, args: Vec<TypeId>, variadic: bool },
    Struct { size: u64, members: Vec<Member> },
    Union { size: u64, members: Vec<Member> },
    Enum { size: u64, values: Vec<Enumerator> },
    Forward { kind: u8 },
    Typedef(TypeId),
    Volatile(TypeId),
    Const(TypeId),
    Restrict(TypeId),
    Slice { size: u64, base: TypeId, offset: u16, bits: u16 },
}

impl Kind {
    pub fn code(&self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Integer { .. } => 1,
            Self::Float { .. } => 2,
            Self::Pointer(_) => 3,
            Self::Array { .. } => 4,
            Self::Function { .. } => 5,
            Self::Struct { .. } => 6,
            Self::Union { .. } => 7,
            Self::Enum { .. } => 8,
            Self::Forward { .. } => 9,
            Self::Typedef(_) => 10,
            Self::Volatile(_) => 11,
            Self::Const(_) => 12,
            Self::Restrict(_) => 13,
            Self::Slice { .. } => 14,
        }
    }
    pub fn map_refs(&mut self, mut f: impl FnMut(TypeId) -> TypeId) {
        match self {
            Self::Pointer(id) | Self::Typedef(id) | Self::Volatile(id) | Self::Const(id) | Self::Restrict(id) => {
                *id = f(*id)
            }
            Self::Array { element, index, .. } => {
                *element = f(*element);
                *index = f(*index);
            }
            Self::Function { returns, args, .. } => {
                *returns = f(*returns);
                for arg in args {
                    *arg = f(*arg);
                }
            }
            Self::Struct { members, .. } | Self::Union { members, .. } => {
                for member in members {
                    member.ty = f(member.ty);
                }
            }
            Self::Slice { base, .. } => *base = f(*base),
            Self::Unknown | Self::Integer { .. } | Self::Float { .. } | Self::Enum { .. } | Self::Forward { .. } => {}
        }
    }
    pub fn for_each_ref(&self, mut f: impl FnMut(TypeId)) {
        match self {
            Self::Pointer(id) | Self::Typedef(id) | Self::Volatile(id) | Self::Const(id) | Self::Restrict(id) => f(*id),
            Self::Array { element, index, .. } => {
                f(*element);
                f(*index);
            }
            Self::Function { returns, args, .. } => {
                f(*returns);
                for &arg in args {
                    f(arg);
                }
            }
            Self::Struct { members, .. } | Self::Union { members, .. } => {
                for member in members {
                    f(member.ty);
                }
            }
            Self::Slice { base, .. } => f(*base),
            Self::Unknown | Self::Integer { .. } | Self::Float { .. } | Self::Enum { .. } | Self::Forward { .. } => {}
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Type {
    pub name: Vec<u8>,
    pub root: bool,
    pub kind: Kind,
}

impl Type {
    /// Local shape for exact graph partitioning. Reference zero remains void;
    /// all other references become one. Root visibility is merged separately.
    pub fn shape(&self) -> Self {
        let mut shape = self.clone();
        shape.root = false;
        shape.kind.map_refs(|id| TypeId(u32::from(id.0 != 0)));
        shape
    }
    pub fn tag(&self) -> Option<(u8, &[u8])> {
        if self.name.is_empty() {
            return None;
        }
        match self.kind {
            Kind::Struct { .. } => Some((6, &self.name)),
            Kind::Union { .. } => Some((7, &self.name)),
            Kind::Enum { .. } => Some((8, &self.name)),
            Kind::Forward { kind } => Some((kind, &self.name)),
            Kind::Unknown
            | Kind::Integer { .. }
            | Kind::Float { .. }
            | Kind::Pointer(_)
            | Kind::Array { .. }
            | Kind::Function { .. }
            | Kind::Typedef(_)
            | Kind::Volatile(_)
            | Kind::Const(_)
            | Kind::Restrict(_)
            | Kind::Slice { .. } => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub name: Vec<u8>,
    pub ty: TypeId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label {
    pub name: Vec<u8>,
    pub last_type: TypeId,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dictionary {
    pub endian: Endian,
    pub parent: Option<Vec<u8>>,
    pub parent_label: Vec<u8>,
    pub cu_name: Vec<u8>,
    pub types: Vec<Type>,
    pub objects: Vec<Binding>,
    pub functions: Vec<Binding>,
    pub variables: Vec<Binding>,
    pub labels: Vec<Label>,
}

impl Dictionary {
    pub fn local_id(&self, index: usize) -> TypeId {
        TypeId((index as u32 + 1) | if self.parent.is_some() { CHILD_BIT } else { 0 })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Archive member name; raw dictionaries use .ctf.
    pub name: Vec<u8>,
    pub dictionary: Dictionary,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Container {
    /// CTF archive data model: 0 unspecified, 1 ILP32, 2 LP64.
    pub model: u64,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_types: usize,
    pub max_references: usize,
    pub max_strings: usize,
    pub max_dictionaries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 256 * 1024 * 1024,
            max_types: 1_000_000,
            max_references: 8_000_000,
            max_strings: 128 * 1024 * 1024,
            max_dictionaries: 65_536,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    Object,
    Function,
    Other,
}

#[derive(Clone, Copy, Debug)]
pub struct Symbol<'a> {
    pub name: &'a [u8],
    pub kind: SymbolKind,
    pub defined: bool,
    pub value: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ReadContext<'a> {
    pub strings: Option<&'a [u8]>,
    pub symbols: &'a [Symbol<'a>],
    pub dynamic_strings: Option<&'a [u8]>,
    pub dynamic_symbols: &'a [Symbol<'a>],
}

/// A fully resolved graph uses 1-based global references; zero is void.
#[derive(Clone, Debug, Default)]
pub struct Graph {
    pub types: Vec<Type>,
}

#[derive(Clone, Debug, Default)]
pub struct Partition {
    /// Node index -> class index. Nodes are zero-based here, not TypeIds.
    pub class_of: Vec<usize>,
    /// Classes sorted by first input node; members retain input order.
    pub classes: Vec<Vec<usize>>,
}
