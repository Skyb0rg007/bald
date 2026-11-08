//! Names declared by command-line assignments, independent of script position.
use rustc_hash::FxHashSet;

#[derive(Clone, Debug, Default)]
pub struct Definitions(Option<Box<FxHashSet<Vec<u8>>>>, Option<Box<[usize]>>, Option<Box<FxHashSet<usize>>>);

impl Definitions {
    pub fn command(&mut self, index: usize) {
        self.2.get_or_insert_with(Default::default).insert(index);
    }
    pub fn commands(&mut self, range: std::ops::Range<usize>) {
        self.2.get_or_insert_with(Default::default).extend(range);
    }
    /// GNU's outer statement list precedes appended SECTIONS programs.
    pub fn move_commands_first<T>(&mut self, commands: &mut Vec<T>) {
        let Some(indices) = &mut self.2 else { return };
        let count = indices.len();
        if (0..count).all(|index| indices.contains(&index)) {
            return;
        }
        let mut leading = Vec::with_capacity(commands.len());
        let mut trailing = Vec::new();
        for (index, command) in commands.drain(..).enumerate() {
            if indices.contains(&index) {
                leading.push(command);
            } else {
                trailing.push(command);
            }
        }
        leading.append(&mut trailing);
        *commands = leading;
        indices.clear();
        indices.extend(0..count);
    }
    pub fn is_command(&self, index: usize) -> bool {
        self.2.as_ref().is_some_and(|s| s.contains(&index))
    }
    pub fn insert(&mut self, name: &[u8]) {
        self.0.get_or_insert_with(Default::default).insert(name.to_vec());
    }

    pub fn set_positions(&mut self, positions: Vec<usize>) {
        self.1 = Some(positions.into_boxed_slice());
    }

    /// Carry source coordinates and CLI markers through layout permutations.
    pub fn reorder(&mut self, order: &[usize]) {
        if let Some(positions) = &mut self.1 {
            *positions = order.iter().map(|&index| positions[index]).collect();
        }
        if let Some(commands) = &mut self.2 {
            **commands =
                order.iter().enumerate().filter_map(|(at, old)| commands.contains(old).then_some(at)).collect();
        }
    }

    pub fn positions(&self) -> Option<&[usize]> {
        self.1.as_deref()
    }

    /// Preserve declarations when independently parsed scripts are appended.
    pub fn append(&mut self, other: Self) {
        if let Some(names) = other.0 {
            self.0.get_or_insert_with(Default::default).extend(*names);
        }
    }

    /// LLD declares all CLI names before evaluating script expressions.
    #[inline]
    pub fn contains(&self, lld: bool, name: &[u8]) -> bool {
        lld && self.0.as_ref().is_some_and(|names| names.contains(name))
    }
}
