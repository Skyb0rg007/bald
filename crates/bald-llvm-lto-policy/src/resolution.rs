//! Match caller resolutions to LLVM's exact symbol order before compilation.
use super::native::File;
use anyhow::{Result, ensure};
use bald_lto_request::decode::{DecodedModule, Symbols};

pub fn ordered(modules: &[DecodedModule<'_>], files: &[File<'_>]) -> Result<Vec<Vec<u8>>> {
    ensure!(
        modules.len() == files.len(),
        "LTO resolution module count mismatch"
    );
    modules
        .iter()
        .zip(files)
        .map(|(module, file)| {
            if let Symbols::Ordered(bits) = &module.symbols {
                ensure!(
                    bits.len() == file.symbols.len(),
                    "LTO resolution count does not match module symbols"
                );
            }
            file.symbols
                .iter()
                .enumerate()
                .map(|(i, symbol)| {
                    let bits = match &module.symbols {
                        Symbols::Ordered(bits) => bits[i],
                        Symbols::Named(names) => *names
                            .get(symbol.name.as_ref())
                            .or_else(|| symbol.name.starts_with(b"__bald_discarded_").then_some(&0))
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "missing resolution for {}",
                                    String::from_utf8_lossy(&symbol.name)
                                )
                            })?,
                    };
                    // Undefined symbols must never be marked prevailing.
                    Ok(if symbol.flags & 1 != 0 {
                        bits & !1
                    } else {
                        bits
                    })
                })
                .collect()
        })
        .collect()
}
