use bald_elf_types::{SHF_EXECINSTR, SHF_TLS, SHF_WRITE};
use bald_layout_merge_types::OutputSection;
use bald_layout_script_state::PassInputs;
use bald_script_sections::{Command, SecCommand};
use rustc_hash::FxHashMap;
/// Empty-body ownership by command and predecessor, prepared in linear time.
pub(super) struct BodyOwners {
    commands: Vec<u8>,
    kinds: Vec<u8>,
    following: Vec<[Option<usize>; 4]>,
    first: [Option<usize>; 4],
}
fn kind(flags: u64) -> u8 {
    u8::from(flags & SHF_WRITE != 0) | (u8::from(flags & SHF_EXECINSTR != 0) << 1)
}
impl BodyOwners {
    pub(super) fn prepare(inputs: &PassInputs<'_>, outputs: &[OutputSection]) -> Option<Self> {
        let script = inputs.layout.sections;
        let observed = |command: &Command| {
            matches!(command,
            Command::Output(output) if output.body.iter().any(|c| matches!(c,
                SecCommand::Assign(a) if !a.is_dot() && !inputs.unused_provide(a))))
        };
        if !script.commands().iter().any(&observed) {
            return None;
        }
        let mut empty: Vec<_> = script.commands().iter().map(observed).collect();
        for id in inputs.layout.order {
            if let Some(command) = outputs[id.index()].script_index() {
                empty[command] = false;
            }
        }
        if !empty.into_iter().any(|needed| needed) {
            return None;
        }
        let kinds: Vec<_> = outputs.iter().map(|o| kind(o.flags)).collect();
        let mut primary = FxHashMap::default();
        for (index, output) in outputs
            .iter()
            .enumerate()
            .filter(|(_, o)| o.script_name_primary)
        {
            primary.entry(output.name.as_ref()).or_insert(kinds[index]);
        }
        let commands = script
            .commands()
            .iter()
            .map(|command| match command {
                Command::Output(output) => {
                    primary.get(output.name.as_bytes()).copied().unwrap_or(0)
                }
                Command::Assign(_) | Command::Discard(_) | Command::Assert(..) => 0,
            })
            .collect();
        let mut following = vec![[None; 4]; outputs.len()];
        let mut first = [None; 4];
        for id in inputs.layout.order.iter().rev() {
            let index = id.index();
            following[index] = first;
            if outputs[index].size != 0 && outputs[index].flags & SHF_TLS == 0 {
                first[usize::from(kinds[index])] = Some(index);
            }
        }
        Some(Self {
            commands,
            kinds,
            following,
            first,
        })
    }
    pub(super) fn owner(&self, command: usize, previous: Option<usize>) -> Option<usize> {
        let kind = usize::from(self.commands[command]);
        if previous.is_some_and(|index| usize::from(self.kinds[index]) == kind) {
            return previous;
        }
        previous
            .map_or(self.first[kind], |index| self.following[index][kind])
            .or(previous)
    }
}
