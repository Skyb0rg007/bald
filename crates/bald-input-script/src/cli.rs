//! Numeric CLI prefixes stay in their existing storage until ordering is needed.
use crate::{CliScriptEvent, CliScriptOrder};

#[inline]
pub fn push(
    slot: &mut Option<Box<CliScriptOrder>>,
    position: usize,
    text: &str,
    (numbers, numeric): (usize, bool),
) {
    if numeric && position == 0 && slot.is_none() {
        return;
    }
    if slot.is_none() {
        start(slot, numbers);
    }
    let event = if numeric {
        CliScriptEvent::Absolute(numbers)
    } else {
        CliScriptEvent::Defsym(text.to_owned())
    };
    slot.as_mut().unwrap().events.push((position, event));
}

#[cold]
pub fn start(slot: &mut Option<Box<CliScriptOrder>>, numbers: usize) {
    if slot.is_none() {
        let mut order = Box::<CliScriptOrder>::default();
        order.events.reserve(numbers + 1);
        order
            .events
            .extend((0..numbers).map(|index| (0, CliScriptEvent::Absolute(index))));
        *slot = Some(order);
    }
}
