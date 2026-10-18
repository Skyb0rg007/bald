//! Previous element-expression pipeline, kept as a differential oracle.
// Application-owned passive elements are distinct from LLVM pointer metadata.
pub mod differential;
pub mod global;

use anyhow::{Context, Result, ensure};
use bald_wasm_binary::binary::{Reader, uint};
use wasm_encoder::{
    Encode,
    reencode::{Error, Reencode},
};

pub struct Expression {
    // Function/global operands become symbol indices after bind(). Type operands
    // remain object-local until output. This survives wrapping and typed stubs.
    bytes: Vec<u8>,
    pub symbols: Vec<(u8, u32)>,
}

struct Remap<T, S> {
    types: T,
    symbols: S,
}
impl<T, S> Reencode for Remap<T, S>
where
    T: FnMut(u32) -> Result<u32>,
    S: FnMut(u8, u32) -> Result<u32>,
{
    type Error = anyhow::Error;
    fn type_index(&mut self, index: u32) -> Result<u32, Error<Self::Error>> {
        (self.types)(index).map_err(Error::UserError)
    }
    fn function_index(&mut self, index: u32) -> Result<u32, Error<Self::Error>> {
        (self.symbols)(0, index).map_err(Error::UserError)
    }
    fn global_index(&mut self, index: u32) -> Result<u32, Error<Self::Error>> {
        (self.symbols)(2, index).map_err(Error::UserError)
    }
}

impl Expression {
    fn function_symbol(&self) -> Option<u32> {
        let mut reader = Reader::new(&self.bytes);
        if reader.byte().ok()? != 0xd2 {
            return None;
        }
        let symbol = reader.u32().ok()?;
        (reader.byte().ok()? == 0x0b && reader.done()).then_some(symbol)
    }

    pub fn read(reader: &mut Reader<'_>, passive: bool) -> Result<Self> {
        let mut parser = wasmparser::BinaryReader::new(&reader.bytes[reader.pos..], 0);
        let expression: wasmparser::ConstExpr<'_> = parser.read()?;
        let mut ops = expression.get_operators_reader();
        while !ops.eof() {
            use wasmparser::Operator::{
                AnyConvertExtern, ArrayNew, ArrayNewDefault, ArrayNewFixed, End, ExternConvertAny,
                F32Const, F64Const, GlobalGet, I32Add, I32Const, I32Mul, I32Sub, I64Add, I64Const,
                I64Mul, I64Sub, RefFunc, RefI31, RefNull, StructNew, StructNewDefault, V128Const,
            };
            let op = ops.read()?;
            ensure!(
                passive || matches!(op, End | RefNull { .. } | RefFunc { .. }),
                "extended active/declarative element initializers are unsupported"
            );
            ensure!(
                matches!(
                    op,
                    End | I32Const { .. }
                        | I64Const { .. }
                        | F32Const { .. }
                        | F64Const { .. }
                        | V128Const { .. }
                        | GlobalGet { .. }
                        | RefNull { .. }
                        | RefFunc { .. }
                        | StructNew { .. }
                        | StructNewDefault { .. }
                        | ArrayNew { .. }
                        | ArrayNewDefault { .. }
                        | ArrayNewFixed { .. }
                        | RefI31
                        | AnyConvertExtern
                        | ExternConvertAny
                        | I32Add
                        | I32Sub
                        | I32Mul
                        | I64Add
                        | I64Sub
                        | I64Mul
                ),
                "unsupported element constant instruction"
            );
            if let RefNull { hty } = op {
                let mut ty = vec![0x63];
                wasm_encoder::reencode::RoundtripReencoder
                    .heap_type(hty)?
                    .encode(&mut ty);
                bald_wasm_value_types::read_value(&mut Reader::new(&ty))?;
            }
        }
        Ok(Self {
            bytes: reader.take(parser.original_position() as usize)?.to_vec(),
            symbols: vec![],
        })
    }
    pub fn validate_indices(&self, types: usize, functions: usize, globals: usize) -> Result<()> {
        self.remap(
            |index| {
                ensure!((index as usize) < types, "invalid element type index");
                Ok(index)
            },
            |kind, index| {
                ensure!(
                    (index as usize) < if kind == 0 { functions } else { globals },
                    "invalid element {} index",
                    if kind == 0 { "function" } else { "global" }
                );
                Ok(index)
            },
        )?;
        Ok(())
    }
    fn remap(
        &self,
        types: impl FnMut(u32) -> Result<u32>,
        symbols: impl FnMut(u8, u32) -> Result<u32>,
    ) -> Result<Vec<u8>> {
        let expression = wasmparser::ConstExpr::new(wasmparser::BinaryReader::new(&self.bytes, 0));
        let mut bytes = Vec::new();
        Remap { types, symbols }
            .const_expr(expression)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .encode(&mut bytes);
        Ok(bytes)
    }
    pub fn bind(
        &mut self,
        symbols: &hashbrown::HashMap<(u8, u32), u32>,
        type_count: usize,
    ) -> Result<()> {
        let mut refs = Vec::new();
        self.bytes = self.remap(
            |index| {
                ensure!((index as usize) < type_count, "invalid element type index");
                Ok(index)
            },
            |kind, index| {
                let si = *symbols
                    .get(&(kind, index))
                    .context("passive element reference has no linking symbol")?;
                refs.push((kind, si));
                Ok(si)
            },
        )?;
        self.symbols = refs;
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
        // Plain function lists have a smaller, equivalent encoding and are
        // readable by LLVM tools that cannot parse element init expressions.
        if self.ty == 0x70
            && let Some(functions) = self
                .values
                .iter()
                .map(Expression::function_symbol)
                .collect::<Option<Vec<_>>>()
        {
            out.extend([1, 0]); // passive function indices, elemkind funcref
            uint(out, functions.len().try_into()?);
            for si in functions {
                uint(out, symbol(si)?);
            }
            return Ok(());
        }
        out.push(5); // passive, expression initializers with an explicit reftype
        bald_wasm_value_types::write_value(
            out,
            bald_wasm_value_types::remap_value(self.ty, types)?,
        );
        uint(out, self.values.len() as u32);
        for value in &self.values {
            out.extend(value.remap(
                |index| {
                    types
                        .get(index as usize)
                        .copied()
                        .context("invalid element type index")
                },
                |_, si| symbol(si),
            )?);
        }
        Ok(())
    }
}
