use super::tables::Tables;
use super::{
    Cancellation, Cancelled, IlBody, IlExceptionClause, IlExceptionKind, Image, Region, Span,
};
use crate::pe::{u16_le, u32_le};

pub(super) const MAX_CLAUSES: usize = 4096;
const MAX_SECTIONS: usize = 32;
const HEADER_SIZE: usize = 4;

pub(super) fn read(
    image: &Image<'_>,
    tables: &Tables<'_>,
    il: &mut IlBody,
    remaining: &mut usize,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let Some(code) = il.code else {
        return Ok(false);
    };
    let Some(code_rva) = code.rva else {
        return Ok(false);
    };
    let mut end = code_rva.checked_add(il.code_size);
    let mut complete = true;
    for _ in 0..MAX_SECTIONS {
        cancel.check()?;
        let Some(rva) = end.and_then(|end| end.checked_next_multiple_of(4)) else {
            return Ok(false);
        };
        let Some((header, _)) = image.read(rva, HEADER_SIZE) else {
            return Ok(false);
        };
        let kind = header[0];
        let fat = kind & 0x40 != 0;
        let size = if fat {
            (u32_le(header, 0) >> 8) as usize
        } else {
            usize::from(header[1])
        };
        let Some(payload_size) = size.checked_sub(HEADER_SIZE) else {
            return Ok(false);
        };
        let Some((data, span)) = image.read(rva, size) else {
            return Ok(false);
        };
        if code.file_offset.checked_add((rva - code_rva) as usize) != Some(span.file_offset) {
            return Ok(false);
        }
        let width = if fat { 24 } else { 12 };
        if kind & 0x3f == 1 && payload_size.is_multiple_of(width) {
            let region = Region { data, span };
            for offset in (HEADER_SIZE..size).step_by(width) {
                cancel.check()?;
                if *remaining == 0 {
                    return Ok(false);
                }
                *remaining -= 1;
                if let Some(row) = region
                    .part(offset, width)
                    .and_then(|row| clause(row, fat, code, tables))
                {
                    il.exception_clauses.push(row);
                } else {
                    complete = false;
                }
            }
        } else {
            complete = false;
        }
        if kind & 0x80 == 0 {
            return Ok(complete);
        }
        end = rva.checked_add(size as u32);
    }
    Ok(false)
}

fn clause(
    row: Region<'_>,
    fat: bool,
    code: Span,
    tables: &Tables<'_>,
) -> Option<IlExceptionClause> {
    let data = row.data;
    let [
        flags,
        try_offset,
        try_length,
        handler_offset,
        handler_length,
        extra,
    ] = if fat {
        [0, 4, 8, 12, 16, 20].map(|offset| u32_le(data, offset))
    } else {
        [
            u32::from(u16_le(data, 0)),
            u32::from(u16_le(data, 2)),
            u32::from(data[4]),
            u32::from(u16_le(data, 5)),
            u32::from(data[7]),
            u32_le(data, 8),
        ]
    };
    let kind = match flags {
        0 => {
            let table = (extra >> 24) as usize;
            if !matches!(table, 1 | 2 | 27) {
                return None;
            }
            let type_source = tables.row(table, (extra & 0x00ff_ffff) as usize)?.span;
            IlExceptionKind::Catch {
                type_token: extra,
                type_source,
            }
        }
        1 => IlExceptionKind::Filter {
            filter: code_range(code, extra, handler_offset.checked_sub(extra)?)?,
        },
        2 => IlExceptionKind::Finally,
        4 => IlExceptionKind::Fault,
        _ => return None,
    };
    Some(IlExceptionClause {
        source: row.span,
        try_block: code_range(code, try_offset, try_length)?,
        handler: code_range(code, handler_offset, handler_length)?,
        kind,
    })
}

fn code_range(code: Span, start: u32, length: u32) -> Option<Span> {
    if length == 0 || start.checked_add(length)? as usize > code.size {
        return None;
    }
    Some(Span {
        rva: Some(code.rva?.checked_add(start)?),
        file_offset: code.file_offset.checked_add(start as usize)?,
        size: length as usize,
    })
}
