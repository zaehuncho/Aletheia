//! Validated MSVC x64 C++ exception metadata and potential exception edges.

use super::seh::{Boundary, HandlerImport, boundary, decode_code, readonly_data};
use super::{PeInfo, rva_range, unwind};
use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};

mod compressed;

const MAX_STATES: usize = 256;
const MAX_TRIES: usize = 128;
const MAX_HANDLERS: usize = 256;
const MAX_IPS: usize = 1024;
const MAX_EDGES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    FrameHandler3,
    FrameHandler4,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Table {
    pub format: Format,
    pub unwind_rva: u32,
    pub handler_rva: u32,
    pub import: HandlerImport,
    pub info_rva: u32,
    pub unwind_map: Vec<UnwindStep>,
    pub try_blocks: Vec<TryBlock>,
    pub ip_states: Vec<IpState>,
    pub regions: Vec<Region>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwindStep {
    pub record_rva: u32,
    pub next_state: i32,
    pub action_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<CleanupObject>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupObject {
    pub frame_offset: u32,
    pub indirect: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TryBlock {
    pub record_rva: u32,
    pub low_state: u32,
    pub high_state: u32,
    pub catch_high_state: u32,
    pub handlers: Vec<Catch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catch {
    pub record_rva: u32,
    pub target_rva: u32,
    pub adjectives: u32,
    pub type_descriptor_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub continuation_rvas: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpState {
    pub record_rva: u32,
    pub ip_rva: u32,
    pub state: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Region {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub state_record_rva: u32,
    pub state: u32,
    pub edges: Vec<Edge>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub role: EdgeKind,
    pub target_rva: u32,
    pub target_record_rva: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Catch,
    Cleanup,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("MSVC C++ exception data at RVA {0:#x} is invalid or unsupported: {1}.")]
    Invalid(u32, &'static str),
}

#[derive(Default)]
struct Maps {
    unwind: Vec<UnwindStep>,
    tries: Vec<TryBlock>,
    ips: Vec<IpState>,
    catch_funclet: bool,
}

pub(crate) fn recover(
    raw: &[u8],
    pe: &PeInfo,
    info: &unwind::Info,
    import: HandlerImport,
    format: Format,
    instructions: &[Instruction],
    cancel: Cancellation<'_>,
) -> Result<Table, Error> {
    cancel.check()?;
    let pointer_rva = info.handler_data_rva.unwrap_or_default();
    let image = Image {
        raw,
        pe,
        instructions,
    };
    let mut pointer = image.cursor(pointer_rva)?;
    let info_rva = pointer.image_rva()?;
    let mut cursor = image.cursor(info_rva)?;
    let maps = match format {
        Format::FrameHandler3 => fixed_maps(&image, &mut cursor, cancel)?,
        Format::FrameHandler4 => {
            compressed::maps(&image, &mut cursor, info.range.start_rva, cancel)?
        }
    };
    let regions = validate(&image, &maps, info, info_rva, format, cancel)?;
    Ok(Table {
        format,
        unwind_rva: info.unwind_rva,
        handler_rva: info.handler_rva.unwrap_or_default(),
        import,
        info_rva,
        unwind_map: maps.unwind,
        try_blocks: maps.tries,
        ip_states: maps.ips,
        regions,
    })
}

struct Image<'a> {
    raw: &'a [u8],
    pe: &'a PeInfo,
    instructions: &'a [Instruction],
}

impl<'a> Image<'a> {
    fn cursor(&self, rva: u32) -> Result<Cursor<'a>, Error> {
        let (start, end) = readonly_data(self.raw, self.pe, rva).ok_or(Error::Invalid(
            rva,
            "metadata lacks unique read-only file backing",
        ))?;
        Ok(Cursor {
            remaining: &self.raw[start..end],
            rva,
        })
    }

    fn fixed_cursor(&self, rva: u32) -> Result<Cursor<'a>, Error> {
        if !rva.is_multiple_of(4) {
            return Err(Error::Invalid(rva, "unaligned fixed-width metadata"));
        }
        self.cursor(rva)
    }

    fn target(&self, rva: u32) -> bool {
        boundary(self.pe, self.instructions, rva).is_some()
            && decode_code(self.raw, self.pe, rva).is_some()
    }

    fn type_descriptor(&self, rva: u32) -> bool {
        let mut sections = self
            .pe
            .sections
            .iter()
            .filter(|section| section.contains_rva(rva));
        if !rva.is_multiple_of(8)
            || !sections
                .next()
                .is_some_and(|section| section.readable && !section.executable)
            || sections.next().is_some()
        {
            return false;
        }
        let Some((offset, end)) = rva_range(
            &self.pe.sections,
            self.pe.size_of_headers,
            rva,
            18,
            self.raw.len(),
        ) else {
            return false;
        };
        let name = &self.raw[offset + 16..end.min(offset + 272)];
        name.first() == Some(&b'.')
            && name
                .iter()
                .position(|&byte| byte == 0)
                .is_some_and(|len| len >= 2 && name[..len].iter().all(u8::is_ascii_graphic))
    }
}

struct Cursor<'a> {
    remaining: &'a [u8],
    rva: u32,
}

impl Cursor<'_> {
    fn read<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let error = Error::Invalid(self.rva, "truncated record");
        let (head, rest) = self.remaining.split_first_chunk::<N>().ok_or(error)?;
        self.rva = self
            .rva
            .checked_add(N as u32)
            .ok_or(Error::Invalid(self.rva, "RVA overflow"))?;
        self.remaining = rest;
        Ok(*head)
    }

    fn word(&mut self) -> Result<u32, Error> {
        self.read().map(u32::from_le_bytes)
    }

    fn image_rva(&mut self) -> Result<u32, Error> {
        let field = self.rva;
        let value = self.word()?;
        if value > i32::MAX as u32 {
            return Err(Error::Invalid(field, "negative image displacement"));
        }
        Ok(value)
    }
}

fn checked_count(count: u32, max: usize, rva: u32) -> Result<usize, Error> {
    let count = count as usize;
    if count > max {
        return Err(Error::Invalid(
            rva,
            "record count exceeds the analysis limit",
        ));
    }
    Ok(count)
}

fn fixed_maps(
    image: &Image<'_>,
    cursor: &mut Cursor<'_>,
    cancel: Cancellation<'_>,
) -> Result<Maps, Error> {
    let info = cursor.rva;
    if !info.is_multiple_of(4) {
        return Err(Error::Invalid(info, "unaligned FuncInfo"));
    }
    if cursor.word()? & 0x1fff_ffff != 0x1993_0522 {
        return Err(Error::Invalid(info, "unrecognized FuncInfo magic"));
    }
    let states = checked_count(cursor.word()?, MAX_STATES, info)?;
    let unwind_rva = cursor.image_rva()?;
    let tries = checked_count(cursor.word()?, MAX_TRIES, info)?;
    let try_rva = cursor.image_rva()?;
    let ips = checked_count(cursor.word()?, MAX_IPS, info)?;
    let ip_rva = cursor.image_rva()?;
    let _unwind_help = cursor.word()?;
    if cursor.word()? != 0 {
        return Err(Error::Invalid(info, "dynamic exception specifications"));
    }
    let _flags = cursor.word()?;
    let mut maps = Maps::default();
    if states != 0 {
        let mut map = image.fixed_cursor(unwind_rva)?;
        for _ in 0..states {
            cancel.check()?;
            let record_rva = map.rva;
            let next_state = map.word()? as i32;
            let action_rva = map.image_rva()?;
            maps.unwind.push(UnwindStep {
                record_rva,
                next_state,
                action_rva: nonzero(action_rva),
                object: None,
            });
        }
    }
    if tries != 0 {
        let mut try_map = image.fixed_cursor(try_rva)?;
        let mut remaining = MAX_HANDLERS;
        for _ in 0..tries {
            cancel.check()?;
            let record_rva = try_map.rva;
            let low_state = try_map.word()?;
            let high_state = try_map.word()?;
            let catch_high_state = try_map.word()?;
            let count = checked_count(try_map.word()?, remaining, record_rva)?;
            remaining -= count;
            let mut catch_map = image.fixed_cursor(try_map.image_rva()?)?;
            let mut handlers = Vec::with_capacity(count);
            for _ in 0..count {
                cancel.check()?;
                let record_rva = catch_map.rva;
                let adjectives = catch_map.word()?;
                let type_descriptor_rva = nonzero(catch_map.image_rva()?);
                let _catch_object = catch_map.word()?;
                let target_rva = catch_map.image_rva()?;
                let _parent_frame = catch_map.word()?;
                handlers.push(Catch {
                    record_rva,
                    target_rva,
                    adjectives,
                    type_descriptor_rva,
                    continuation_rvas: Vec::new(),
                });
            }
            maps.tries.push(TryBlock {
                record_rva,
                low_state,
                high_state,
                catch_high_state,
                handlers,
            });
        }
    }
    if ips != 0 {
        let mut map = image.fixed_cursor(ip_rva)?;
        for _ in 0..ips {
            cancel.check()?;
            maps.ips.push(IpState {
                record_rva: map.rva,
                ip_rva: map.image_rva()?,
                state: map.word()? as i32,
            });
        }
    }
    Ok(maps)
}

fn nonzero(rva: u32) -> Option<u32> {
    (rva != 0).then_some(rva)
}

fn validate(
    image: &Image<'_>,
    maps: &Maps,
    info: &unwind::Info,
    info_rva: u32,
    format: Format,
    cancel: Cancellation<'_>,
) -> Result<Vec<Region>, Error> {
    for (state, step) in maps.unwind.iter().enumerate() {
        cancel.check()?;
        if step.next_state < -1
            || step.next_state >= state as i32
            || step
                .action_rva
                .is_some_and(|rva| info.handler_flags & 2 == 0 || !image.target(rva))
        {
            return Err(Error::Invalid(
                step.record_rva,
                "invalid unwind state or cleanup target",
            ));
        }
    }
    let mut catch_funclet = maps.catch_funclet;
    for block in &maps.tries {
        cancel.check()?;
        if info.handler_flags & 1 == 0
            || block.low_state > block.high_state
            || block.high_state >= block.catch_high_state
            || block.catch_high_state as usize >= maps.unwind.len()
            || block.handlers.is_empty()
        {
            return Err(Error::Invalid(
                block.record_rva,
                "invalid try state range or catch count",
            ));
        }
        for catch in &block.handlers {
            cancel.check()?;
            if !image.target(catch.target_rva)
                || catch
                    .type_descriptor_rva
                    .is_some_and(|rva| !image.type_descriptor(rva))
                || catch
                    .continuation_rvas
                    .iter()
                    .any(|&rva| !image.target(rva))
            {
                return Err(Error::Invalid(
                    catch.record_rva,
                    "invalid catch target, type, or continuation",
                ));
            }
            catch_funclet |= catch.target_rva == info.range.start_rva;
        }
    }
    let mut previous = None;
    for state in &maps.ips {
        cancel.check()?;
        if previous.is_some_and(|prior| state.ip_rva <= prior)
            || state.state < -1
            || state.state >= maps.unwind.len() as i32
            || (format == Format::FrameHandler4 && state.ip_rva > info.range.end_rva)
            || (state.ip_rva != info.range.end_rva && !image.target(state.ip_rva))
        {
            return Err(Error::Invalid(
                state.record_rva,
                "unsorted IP or out-of-range state",
            ));
        }
        previous = Some(state.ip_rva);
    }
    if catch_funclet {
        return Ok(Vec::new());
    }
    let mut regions = Vec::new();
    let mut remaining_edges = MAX_EDGES;
    for (index, state) in maps.ips.iter().enumerate() {
        cancel.check()?;
        let range = &info.range;
        let end = maps
            .ips
            .get(index + 1)
            .map_or(range.end_rva, |next| next.ip_rva)
            .min(range.end_rva);
        let begin = state.ip_rva;
        if begin < range.start_rva || begin >= end || state.state < 0 {
            continue;
        }
        let begin_boundary = boundary(image.pe, image.instructions, begin);
        let end_boundary = boundary(image.pe, image.instructions, end);
        if begin_boundary.is_none() || end_boundary.is_none() {
            return Err(Error::Invalid(
                state.record_rva,
                "IP range splits a decoded instruction",
            ));
        }
        if begin_boundary != Some(Boundary::Start)
            || (end != range.end_rva && end_boundary == Some(Boundary::Unseen))
        {
            continue;
        }
        let edges = edges(maps, state.state as u32);
        remaining_edges = remaining_edges
            .checked_sub(edges.len())
            .ok_or(Error::Invalid(info_rva, "exception edge limit exceeded"))?;
        if !edges.is_empty() {
            regions.push(Region {
                begin_rva: begin,
                end_rva: end,
                state_record_rva: state.record_rva,
                state: state.state as u32,
                edges,
            });
        }
    }
    Ok(regions)
}

fn edges(maps: &Maps, state: u32) -> Vec<Edge> {
    let mut result = Vec::new();
    for block in &maps.tries {
        if (block.low_state..=block.high_state).contains(&state) {
            result.extend(block.handlers.iter().map(|catch| Edge {
                role: EdgeKind::Catch,
                target_rva: catch.target_rva,
                target_record_rva: catch.record_rva,
            }));
        }
    }
    let mut current = state as i32;
    while current >= 0 {
        let step = &maps.unwind[current as usize];
        if let Some(target_rva) = step.action_rva {
            result.push(Edge {
                role: EdgeKind::Cleanup,
                target_rva,
                target_record_rva: step.record_rva,
            });
        }
        current = step.next_state;
    }
    result
}
