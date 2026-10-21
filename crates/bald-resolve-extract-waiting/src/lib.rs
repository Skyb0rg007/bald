//! A stable queue for bounded input-file priorities.
//!
//! Deferred references arrive in increasing queue-position order. A FIFO per
//! input therefore preserves the same (input, position) order as a heap.
//! Hierarchical nonempty bitmaps find the next input without scanning gaps.

const NONE: usize = usize::MAX;

pub mod scan;

struct Node {
    position: usize,
    next: usize,
}

pub struct Waiting {
    ends: Vec<(usize, usize)>,
    levels: Vec<Vec<u64>>,
    nodes: Vec<Node>,
    free: usize,
    minimum: Option<usize>,
    len: usize,
}

impl Waiting {
    pub fn new(inputs: usize) -> Self {
        let mut levels = Vec::new();
        let mut words = inputs.div_ceil(64);
        while words != 0 {
            levels.push(vec![0; words]);
            if words == 1 {
                break;
            }
            words = words.div_ceil(64);
        }
        Self {
            ends: vec![(NONE, NONE); inputs],
            levels,
            nodes: Vec::new(),
            free: NONE,
            minimum: None,
            len: 0,
        }
    }

    #[inline]
    pub fn push(&mut self, (input, position): (usize, usize)) {
        let (head, tail) = self.ends[input];
        let node = Node {
            position,
            next: NONE,
        };
        let index = if self.free == NONE {
            self.nodes.push(node);
            self.nodes.len() - 1
        } else {
            let index = self.free;
            self.free = self.nodes[index].next;
            self.nodes[index] = node;
            index
        };
        if head == NONE {
            self.ends[input] = (index, index);
            let mut bit = input;
            for level in &mut self.levels {
                let word = bit / 64;
                let before = level[word];
                level[word] |= 1 << (bit % 64);
                if before != 0 {
                    break;
                }
                bit = word;
            }
        } else {
            debug_assert!(self.nodes[tail].position < position);
            self.nodes[tail].next = index;
            self.ends[input].1 = index;
        }
        self.minimum = match self.minimum {
            Some(first) => Some(first.min(input)),
            None if self.len == 0 => Some(input),
            None => None,
        };
        self.len += 1;
    }

    #[inline]
    pub fn peek(&mut self) -> Option<(usize, usize)> {
        if self.len == 0 {
            return None;
        }
        let input = *self.minimum.get_or_insert_with(|| {
            let mut word = 0;
            for level in self.levels.iter().rev() {
                word = word * 64 + level[word].trailing_zeros() as usize;
            }
            word
        });
        Some((input, self.nodes[self.ends[input].0].position))
    }

    #[inline]
    pub fn pop(&mut self) -> Option<(usize, usize)> {
        let result @ (input, _) = self.peek()?;
        let index = self.ends[input].0;
        let next = self.nodes[index].next;
        self.ends[input].0 = next;
        if next == NONE {
            self.ends[input].1 = NONE;
            let mut bit = input;
            for level in &mut self.levels {
                let word = bit / 64;
                level[word] &= !(1 << (bit % 64));
                if level[word] != 0 {
                    break;
                }
                bit = word;
            }
            self.minimum = None;
        }
        // Recycle nodes: storage tracks peak pending references, rather than
        // retaining a node for every reference ever queued by this drain.
        self.nodes[index].next = self.free;
        self.free = index;
        self.len -= 1;
        Some(result)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod scan_tests;

pub mod initial;
