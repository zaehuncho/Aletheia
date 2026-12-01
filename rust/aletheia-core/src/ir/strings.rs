//! Recover strings observed at Win64 call sites through bounded integer IR.

use super::{
    evaluate::{CallVisit, EvalError, Machine},
    *,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::pe::{self, PeInfo};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

const MAX_STEPS: u32 = 2_048;
const STACK_BYTES: usize = 4_096;
const STACK_BASES: [u64; 3] = [0x1000_0000_0000, 0x3fff_1800_0000, 0x7000_1000_0000];
const STACK_ENTRY: u64 = 0x808;
const MAX_STRING_UNITS: u64 = 256;
const MIN_STRING_CHARS: usize = 4;
const PAGE_BYTES: u64 = 4_096;
const MAX_PAGES: usize = 32;
const ARGUMENTS: [Gpr; 4] = [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<Source>,
    pub steps: u32,
    pub strings: Vec<RecoveredString>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_calls: Vec<CallObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
}

impl Report {
    pub(crate) fn skipped(reason: impl Into<String>) -> Self {
        Self {
            call: None,
            steps: 0,
            strings: Vec::new(),
            additional_calls: Vec::new(),
            stopped: None,
            skipped: Some(reason.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallObservation {
    pub call: Source,
    pub function_va: u64,
    pub steps: u32,
    pub strings: Vec<RecoveredString>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredString {
    pub text: String,
    pub encoding: Encoding,
    pub argument: u8,
    pub offset_from_entry_rsp: i64,
    pub byte_len: u16,
    pub writes: Vec<Source>,
    /// Function entry for each contributing write outside the selected function.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub helper_writes: BTreeMap<u64, u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Ascii,
    Utf16Le,
}

pub(crate) fn recover(
    function: &Function,
    helpers: &[&Function],
    bytes: &[u8],
    pe: &PeInfo,
    cancel: Cancellation<'_>,
) -> Result<Report, Cancelled> {
    cancel.check()?;
    if function.seh.is_some() || function.cxx_eh.is_some() {
        return Ok(Report::skipped(
            "Exception edges are outside the string model.",
        ));
    }
    let Some(image_end) = pe.image_base.checked_add(u64::from(pe.size_of_image)) else {
        return Ok(Report::skipped(
            "The PE image range exceeds the modeled address space.",
        ));
    };
    let mut bases = STACK_BASES
        .into_iter()
        .filter(|&base| base >= image_end || base + STACK_BYTES as u64 <= pe.image_base);
    let (Some(first), Some(second)) = (bases.next(), bases.next()) else {
        return Ok(Report::skipped(
            "Could not place two model stacks outside the image.",
        ));
    };
    let instructions = std::iter::once(function)
        .chain(helpers.iter().copied())
        .flat_map(|function| &function.instructions);
    let seeds = readonly_pages(instructions, bytes, pe, cancel)?;
    let helper_writers = helpers
        .iter()
        .flat_map(|helper| {
            helper
                .instructions
                .iter()
                .map(|i| (i.source.va, helper.entry_va))
        })
        .collect();
    let program = Program {
        function,
        helpers,
        seeds,
        helper_writers,
    };
    let result = program.observe(first, cancel).and_then(|primary| {
        let confirmation = program.observe(second, cancel)?;
        Ok((primary, confirmation))
    });
    cancel.check()?;
    Ok(match result {
        Ok((primary, confirmation)) if primary == confirmation => primary,
        Ok((mut primary, confirmation))
            if primary.call.is_some()
                && primary.call == confirmation.call
                && primary.steps == confirmation.steps
                && primary.strings == confirmation.strings =>
        {
            let shared = primary
                .additional_calls
                .iter()
                .zip(&confirmation.additional_calls)
                .take_while(|(a, b)| a == b)
                .count();
            primary.additional_calls.truncate(shared);
            primary.stopped =
                Some("The two stack placements diverged after the confirmed call visits.".into());
            primary
        }
        Ok(_) => Report::skipped("The results differed between model stack placements."),
        Err(error) => Report::skipped(error.to_string()),
    })
}

struct Program<'a> {
    function: &'a Function,
    helpers: &'a [&'a Function],
    seeds: Vec<(u64, &'a [u8])>,
    helper_writers: BTreeMap<u64, u64>,
}

impl Program<'_> {
    fn observe(&self, stack: u64, cancel: Cancellation<'_>) -> Result<Report, EvalError> {
        let entry_rsp = stack + STACK_ENTRY;
        let mut machine = Machine::strict();
        machine.map_stack(stack, STACK_BYTES, entry_rsp, u64::MAX)?;
        for &(va, bytes) in &self.seeds {
            machine.map_memory(va, bytes.to_vec(), false)?;
        }
        let mut visits = Vec::new();
        let execution = machine.run_to_calls(
            self.function,
            self.helpers.iter().copied(),
            MAX_STEPS,
            &mut |visit, machine| visits.push(self.observe_call(visit, machine, stack..entry_rsp)),
            cancel,
        );
        if visits.is_empty() {
            return Ok(Report {
                call: None,
                strings: Vec::new(),
                steps: execution?.0.steps,
                additional_calls: Vec::new(),
                stopped: None,
                skipped: None,
            });
        }
        let mut visits = visits.into_iter();
        let first = visits.next().expect("a call was observed");
        Ok(Report {
            call: Some(first.call),
            steps: first.steps,
            strings: first.strings,
            additional_calls: visits.collect(),
            stopped: match execution {
                Ok((_, Some(source))) => Some(format!(
                    "Stopped before unmodeled call at {:#x}.",
                    source.va
                )),
                Ok((_, None)) => None,
                Err(error) => Some(error.to_string()),
            },
            skipped: None,
        })
    }

    fn observe_call(
        &self,
        visit: CallVisit,
        machine: &Machine,
        stack: Range<u64>,
    ) -> CallObservation {
        let mut strings = Vec::new();
        let entry_rsp = stack.end;
        if let Ok(rsp) = machine.known_register(Gpr::Rsp)
            && (stack.start..=entry_rsp).contains(&rsp)
        {
            for (index, register) in ARGUMENTS.into_iter().enumerate() {
                if let Ok(start) = machine.known_register(register)
                    && (rsp..entry_rsp).contains(&start)
                    && let Some(mut string) =
                        find_string(machine, start..entry_rsp, entry_rsp, index as u8 + 1)
                {
                    string
                        .helper_writes
                        .extend(string.writes.iter().filter_map(|source| {
                            Some((source.va, *self.helper_writers.get(&source.va)?))
                        }));
                    strings.push(string);
                }
            }
        }
        CallObservation {
            call: visit.source,
            function_va: visit.caller,
            steps: visit.steps,
            strings,
        }
    }
}

fn find_string(
    machine: &Machine,
    span: Range<u64>,
    entry_rsp: u64,
    argument: u8,
) -> Option<RecoveredString> {
    let (text, encoding, byte_len, writes) = read_string(machine, span.clone(), Encoding::Ascii)
        .or_else(|| {
            if span.start.is_multiple_of(2) {
                read_string(machine, span.clone(), Encoding::Utf16Le)
            } else {
                None
            }
        })?;
    Some(RecoveredString {
        text,
        encoding,
        argument,
        offset_from_entry_rsp: -((entry_rsp - span.start) as i64),
        byte_len,
        writes,
        helper_writes: BTreeMap::new(),
    })
}

fn read_string(
    machine: &Machine,
    span: Range<u64>,
    encoding: Encoding,
) -> Option<(String, Encoding, u16, Vec<Source>)> {
    let unit = match encoding {
        Encoding::Ascii => 1,
        Encoding::Utf16Le => 2,
    };
    let mut units = Vec::new();
    let mut writes = BTreeSet::new();
    for i in 0..=MAX_STRING_UNITS {
        let address = span.start + i * unit;
        if address + unit > span.end {
            return None;
        }
        let mut value = 0;
        for byte in 0..unit {
            let (bits, source) = machine.written_byte(address + byte)?;
            value |= u16::from(bits) << (8 * byte);
            writes.insert((source.va, source.rva, source.byte_len));
        }
        if value == 0 {
            let text = String::from_utf16(&units).ok()?;
            if text.chars().count() < MIN_STRING_CHARS || text.chars().any(char::is_control) {
                return None;
            }
            let sources = writes
                .into_iter()
                .map(|(va, rva, byte_len)| Source { va, rva, byte_len })
                .collect();
            return Some((text, encoding, (i * unit) as u16, sources));
        }
        if encoding == Encoding::Ascii && !(0x20..=0x7e).contains(&value) {
            return None;
        }
        units.push(value);
    }
    None
}

fn readonly_pages<'a, 'code>(
    instructions: impl IntoIterator<Item = &'code Instruction>,
    bytes: &'a [u8],
    pe: &PeInfo,
    cancel: Cancellation<'_>,
) -> Result<Vec<(u64, &'a [u8])>, Cancelled> {
    let Some(loader_slots) = pe::loader_owned_pointer_range(bytes, pe) else {
        return Ok(Vec::new());
    };
    let mut pages = BTreeSet::new();
    for instruction in instructions {
        cancel.check()?;
        for address in referenced_data(&instruction.operation)
            .into_iter()
            .flatten()
        {
            let Some(rva) = address
                .checked_sub(pe.image_base)
                .and_then(|rva| u32::try_from(rva).ok())
            else {
                continue;
            };
            let mut containing = pe
                .sections
                .iter()
                .enumerate()
                .filter(|(_, section)| section.contains_rva(rva));
            let Some((index, section)) = containing.next() else {
                continue;
            };
            if containing.next().is_some()
                || section.raw_ptr == 0
                || !section.readable
                || section.writable
            {
                continue;
            }
            let page = u64::from(rva) / PAGE_BYTES;
            for page in [page, page + 1] {
                pages.insert((index, page));
                if pages.len() == MAX_PAGES {
                    break;
                }
            }
            if pages.len() == MAX_PAGES {
                break;
            }
        }
        if pages.len() == MAX_PAGES {
            break;
        }
    }

    let mut spans: Vec<(usize, Range<u64>)> = Vec::new();
    for (index, page) in pages {
        let section = &pe.sections[index];
        let section_start = u64::from(section.vaddr);
        let raw_end = section_start + u64::from(section.raw_size);
        let valid_end = if section.vsize == 0 {
            raw_end
        } else {
            raw_end.min(section_start + u64::from(section.vsize))
        };
        let start = section_start.max(page * PAGE_BYTES);
        let end = valid_end.min((page + 1) * PAGE_BYTES);
        if start >= end
            || (!loader_slots.is_empty() && loader_slots.start < end && start < loader_slots.end)
            || pe.sections.iter().enumerate().any(|(other, section)| {
                other != index
                    && u64::from(section.vaddr) < end
                    && start
                        < u64::from(section.vaddr) + u64::from(section.raw_size.max(section.vsize))
            })
        {
            continue;
        }
        if let Some((previous_index, previous)) = spans.last_mut()
            && *previous_index == index
            && previous.end == start
        {
            previous.end = end;
        } else {
            spans.push((index, start..end));
        }
    }
    Ok(spans
        .into_iter()
        .filter_map(|(index, range)| {
            let section = &pe.sections[index];
            let offset =
                (range.start - u64::from(section.vaddr)).checked_add(u64::from(section.raw_ptr))?;
            let end = offset.checked_add(range.end - range.start)?;
            Some((
                pe.image_base.checked_add(range.start)?,
                bytes.get(usize::try_from(offset).ok()?..usize::try_from(end).ok()?)?,
            ))
        })
        .collect())
}

fn referenced_data(operation: &Operation) -> [Option<u64>; 2] {
    let static_address = |address: Address| {
        (address.base.is_none() && address.index.is_none()).then_some(match address.width {
            AddressWidth::W32 => address.displacement & Width::W32.mask(),
            AddressWidth::W64 => address.displacement,
        })
    };
    let location = |location| match location {
        Location::Memory { address, .. } => static_address(address),
        _ => None,
    };
    let value = |value| match value {
        Value::Immediate {
            width: Width::W64,
            bits,
        } => Some(bits),
        Value::Read { location: operand } => location(operand),
        _ => None,
    };
    match *operation {
        Operation::Address { address, .. } => [static_address(address), None],
        Operation::Move { source, .. } => [value(source), None],
        Operation::Update {
            source,
            destination,
            ..
        } => [value(source), location(destination)],
        Operation::Compare { left, right, .. } | Operation::Multiply { left, right, .. } => {
            [value(left), value(right)]
        }
        Operation::SignedDivide { divisor } | Operation::UnsignedDivide { divisor } => {
            [location(divisor), None]
        }
        Operation::WideMultiply { factor, .. } => [location(factor), None],
        Operation::ConditionalMove { source, .. } => [location(source), None],
        Operation::Jump {
            target: Target::Indirect { location: operand },
        } => [location(operand), None],
        _ => [None; 2],
    }
}
