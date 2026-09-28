//! Shared global/element instruction decoding and element operand rewriting.
//! This checks encodings and references needed by linking, not operand stacks.
#![forbid(unsafe_code)]
mod decode;
pub mod global;
mod instruction;
use anyhow::{Context, Result, ensure};
use bald_wasm_binary::binary::{Reader, uint};

struct Reference {
    start: usize,
    end: usize,
    kind: u8, // linking symbol kinds: function=0, global=2; type=6
    index: u32,
    signed: bool,
}

#[derive(Default)]
struct Decoded {
    // Binding changes recorded indices; emission copies the immutable literals.
    bytes: Vec<u8>,
    references: Vec<Reference>,
}

enum Body {
    Function(u32),
    Decoded(Box<Decoded>),
}

pub struct Expression {
    body: Body,
    pub symbols: Vec<(u8, u32)>,
}

impl Expression {
    fn function_symbol(&self) -> Option<u32> {
        match self.body {
            Body::Function(index) => Some(index),
            Body::Decoded(_) => None,
        }
    }

    pub fn function(index: u32) -> Self {
        Self {
            body: Body::Function(index),
            symbols: Vec::new(),
        }
    }

    pub fn read(reader: &mut Reader<'_>, passive: bool) -> Result<Self> {
        if reader.bytes.get(reader.pos) == Some(&0xd2) {
            let mut probe = Reader {
                bytes: reader.bytes,
                pos: reader.pos + 1,
            };
            let index = probe.u32()?;
            if probe.bytes.get(probe.pos) == Some(&0x0b) {
                reader.pos = probe.pos + 1;
                return Ok(Self::function(index));
            }
        }
        Ok(Self {
            body: Body::Decoded(Box::new(decode::read(reader, passive)?)),
            symbols: Vec::new(),
        })
    }

    pub fn validate_indices(&self, types: usize, functions: usize, globals: usize) -> Result<()> {
        let decoded = match &self.body {
            Body::Function(index) => {
                ensure!(
                    (*index as usize) < functions,
                    "invalid element function index"
                );
                return Ok(());
            }
            Body::Decoded(decoded) => decoded,
        };
        for reference in &decoded.references {
            let index = reference.index as usize;
            match reference.kind {
                6 => ensure!(index < types, "invalid element type index"),
                kind => ensure!(
                    index < if kind == 0 { functions } else { globals },
                    "invalid element {} index",
                    if kind == 0 { "function" } else { "global" }
                ),
            }
        }
        Ok(())
    }

    pub fn bind(
        &mut self,
        symbols: &hashbrown::HashMap<(u8, u32), u32>,
        type_count: usize,
    ) -> Result<()> {
        let decoded = match &mut self.body {
            Body::Function(index) => {
                let bound = *symbols
                    .get(&(0, *index))
                    .context("passive element reference has no linking symbol")?;
                *index = bound;
                self.symbols = vec![(0, bound)];
                return Ok(());
            }
            Body::Decoded(decoded) => decoded,
        };
        // Resolve everything before mutating, preserving the expression on error.
        let mut bound = Vec::new();
        for reference in &decoded.references {
            if reference.kind == 6 {
                ensure!(
                    (reference.index as usize) < type_count,
                    "invalid element type index"
                );
            } else {
                let index = *symbols
                    .get(&(reference.kind, reference.index))
                    .context("passive element reference has no linking symbol")?;
                bound.push((reference.kind, index));
            }
        }
        let mut indices = bound.iter();
        for reference in &mut decoded.references {
            if reference.kind != 6 {
                reference.index = indices.next().expect("resolved above").1;
            }
        }
        self.symbols = bound;
        Ok(())
    }

    fn write(
        &self,
        out: &mut Vec<u8>,
        types: &[u32],
        symbol: &mut impl FnMut(u32) -> Result<u32>,
    ) -> Result<()> {
        let decoded = match &self.body {
            Body::Function(index) => {
                out.push(0xd2);
                uint(out, symbol(*index)?);
                out.push(0x0b);
                return Ok(());
            }
            Body::Decoded(decoded) => decoded,
        };
        let mut copied = 0;
        for reference in &decoded.references {
            out.extend_from_slice(&decoded.bytes[copied..reference.start]);
            let index = if reference.kind == 6 {
                *types
                    .get(reference.index as usize)
                    .context("invalid element type index")?
            } else {
                symbol(reference.index)?
            };
            if reference.signed {
                bald_binary_write::write_sleb128(out, i64::from(index));
            } else {
                uint(out, index);
            }
            copied = reference.end;
        }
        out.extend_from_slice(&decoded.bytes[copied..]);
        Ok(())
    }
}

pub struct Element {
    pub ty: u32,
    pub values: Vec<Expression>,
}

impl Element {
    pub fn write(
        &self,
        out: &mut Vec<u8>,
        types: &[u32],
        mut symbol: impl FnMut(u32) -> Result<u32>,
    ) -> Result<()> {
        // Keep the compact LLVM-readable function-index encoding. Inspect the
        // recorded operands instead of reparsing each expression or allocating
        // an intermediate vector of all function indices.
        if self.ty == 0x70
            && self
                .values
                .iter()
                .all(|value| value.function_symbol().is_some())
        {
            out.extend([1, 0]);
            uint(out, self.values.len().try_into()?);
            for value in &self.values {
                uint(
                    out,
                    symbol(value.function_symbol().expect("checked above"))?,
                );
            }
            return Ok(());
        }
        out.push(5);
        bald_wasm_value_types::write_value(
            out,
            bald_wasm_value_types::remap_value(self.ty, types)?,
        );
        uint(out, self.values.len().try_into()?);
        for value in &self.values {
            value.write(out, types, &mut symbol)?;
        }
        Ok(())
    }
}
