//! GNU text groups are file-local chunks, placed before the existing scatter.
use anyhow::Result;
use bald_layout_bin_script::ContribRank;
use bald_script_sections::{Command, InputSpecId, Sections};

/// INSERT augmentation keeps GNU's built-in text description unless replaced.
pub const DEFERRED: u8 = 1 << 5;
pub fn assignment_layout(script: Option<&Sections>) -> bool {
    script.is_some_and(|script| {
        script.insert().is_some()
            && script.regions().is_empty()
            && script.phdrs().is_empty()
            && script.commands().iter().all(|command| match command {
                Command::Output(output) => output.name.as_bytes() != b".text",
                Command::Assign(_) | Command::Assert(..) | Command::Discard(_) => true,
            })
    })
}

#[inline]
pub fn rank(builtin: bool, lld: bool, name: &[u8]) -> Result<ContribRank> {
    // Script ranks and GNU implicit groups never coexist: a script supplies
    // its own order, and each rank is only a file-local chunk key here.
    if builtin && !lld {
        let group = bald_layout_default_names::text_group(name);
        if group < 5 {
            return ContribRank::named(InputSpecId::from_u32(u32::from(group)));
        }
    }
    Ok(ContribRank::ORPHAN)
}
