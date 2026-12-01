use super::*;
use std::collections::BTreeSet;

pub(super) fn maps(
    image: &Image<'_>,
    cursor: &mut Cursor<'_>,
    function_start: u32,
    cancel: Cancellation<'_>,
) -> Result<Maps, Error> {
    let info_rva = cursor.rva;
    let [header] = cursor.read()?;
    if header & 0x80 != 0 {
        return Err(Error::Invalid(info_rva, "reserved FuncInfo4 header bit"));
    }
    if header & 4 != 0 {
        cursor.compressed()?;
    }
    let unwind = if header & 8 != 0 {
        unwind_map(image.cursor(cursor.image_rva()?)?, cancel)?
    } else {
        Vec::new()
    };
    let tries = if header & 16 != 0 {
        try_map(
            image,
            image.cursor(cursor.image_rva()?)?,
            function_start,
            cancel,
        )?
    } else {
        Vec::new()
    };
    let ip_rva = cursor.image_rva()?;
    let ip_rva = if header & 2 != 0 {
        segment_map(image, image.cursor(ip_rva)?, function_start, cancel)?
    } else {
        nonzero(ip_rva)
    };
    let ips = if let Some(ip_rva) = ip_rva {
        ip_map(image.cursor(ip_rva)?, function_start, cancel)?
    } else {
        Vec::new()
    };
    let catch_funclet = header & 1 != 0;
    if catch_funclet {
        cursor.compressed()?;
    }
    Ok(Maps {
        unwind,
        tries,
        ips,
        catch_funclet,
    })
}

fn unwind_map(mut cursor: Cursor<'_>, cancel: Cancellation<'_>) -> Result<Vec<UnwindStep>, Error> {
    let count = cursor.count(MAX_STATES)?;
    let first = cursor.rva;
    let mut steps: Vec<UnwindStep> = Vec::with_capacity(count);
    for _ in 0..count {
        cancel.check()?;
        let record_rva = cursor.rva;
        let packed = cursor.compressed()?;
        let previous = record_rva
            .checked_sub(packed >> 2)
            .ok_or(Error::Invalid(record_rva, "unwind offset underflow"))?;
        let next_state = if previous == first - 1 {
            -1
        } else {
            steps
                .binary_search_by_key(&previous, |step| step.record_rva)
                .map_err(|_| {
                    Error::Invalid(record_rva, "unwind offset does not reach a prior record")
                })? as i32
        };
        let kind = packed & 3;
        let action_rva = if kind == 0 {
            None
        } else {
            Some(cursor.image_rva()?)
        };
        let object = if matches!(kind, 1 | 2) {
            Some(CleanupObject {
                frame_offset: cursor.compressed()?,
                indirect: kind == 2,
            })
        } else {
            None
        };
        steps.push(UnwindStep {
            record_rva,
            next_state,
            action_rva,
            object,
        });
    }
    Ok(steps)
}

fn try_map(
    image: &Image<'_>,
    mut cursor: Cursor<'_>,
    function_start: u32,
    cancel: Cancellation<'_>,
) -> Result<Vec<TryBlock>, Error> {
    let count = cursor.count(MAX_TRIES)?;
    let mut remaining = MAX_HANDLERS;
    let mut tries = Vec::with_capacity(count);
    for _ in 0..count {
        cancel.check()?;
        let record_rva = cursor.rva;
        let low_state = cursor.compressed()?;
        let high_state = cursor.compressed()?;
        let catch_high_state = cursor.compressed()?;
        let mut map = image.cursor(cursor.image_rva()?)?;
        let count = map.count(remaining)?;
        remaining -= count;
        let mut handlers = Vec::with_capacity(count);
        for _ in 0..count {
            cancel.check()?;
            handlers.push(catch(&mut map, function_start)?);
        }
        tries.push(TryBlock {
            record_rva,
            low_state,
            high_state,
            catch_high_state,
            handlers,
        });
    }
    Ok(tries)
}

fn catch(cursor: &mut Cursor<'_>, function_start: u32) -> Result<Catch, Error> {
    let record_rva = cursor.rva;
    let [header] = cursor.read()?;
    let continuation_count = (header >> 4) & 3;
    if continuation_count == 3 || header & 0xc0 != 0 {
        return Err(Error::Invalid(record_rva, "reserved handler header bits"));
    }
    let adjectives = if header & 1 != 0 {
        cursor.compressed()?
    } else {
        0
    };
    let type_descriptor_rva = if header & 2 != 0 {
        Some(cursor.image_rva()?)
    } else {
        None
    };
    if header & 4 != 0 {
        cursor.compressed()?;
    }
    let target_rva = cursor.image_rva()?;
    let mut continuation_rvas = Vec::with_capacity(usize::from(continuation_count));
    for _ in 0..continuation_count {
        let rva = if header & 8 != 0 {
            cursor.image_rva()?
        } else {
            function_start
                .checked_add(cursor.compressed()?)
                .ok_or(Error::Invalid(record_rva, "continuation RVA overflow"))?
        };
        continuation_rvas.push(rva);
    }
    Ok(Catch {
        record_rva,
        target_rva,
        adjectives,
        type_descriptor_rva,
        continuation_rvas,
    })
}

fn segment_map(
    image: &Image<'_>,
    mut cursor: Cursor<'_>,
    function_start: u32,
    cancel: Cancellation<'_>,
) -> Result<Option<u32>, Error> {
    let count = cursor.count(MAX_IPS)?;
    let mut seen = BTreeSet::new();
    let mut selected = None;
    for _ in 0..count {
        cancel.check()?;
        let record = cursor.rva;
        let start = cursor.image_rva()?;
        let map = cursor.image_rva()?;
        if !seen.insert(start) || !image.target(start) {
            return Err(Error::Invalid(
                record,
                "invalid or duplicate separated function range",
            ));
        }
        if start == function_start {
            selected = nonzero(map);
        }
    }
    Ok(selected)
}

fn ip_map(
    mut cursor: Cursor<'_>,
    function_start: u32,
    cancel: Cancellation<'_>,
) -> Result<Vec<IpState>, Error> {
    let count = cursor.count(MAX_IPS)?;
    let mut ip_states = Vec::with_capacity(count);
    let mut ip_rva = function_start;
    for _ in 0..count {
        cancel.check()?;
        let record_rva = cursor.rva;
        ip_rva = ip_rva
            .checked_add(cursor.compressed()?)
            .ok_or(Error::Invalid(record_rva, "IP RVA overflow"))?;
        let state = i32::try_from(cursor.compressed()?)
            .map_err(|_| Error::Invalid(record_rva, "state overflow"))?
            - 1;
        ip_states.push(IpState {
            record_rva,
            ip_rva,
            state,
        });
    }
    Ok(ip_states)
}

impl Cursor<'_> {
    fn count(&mut self, limit: usize) -> Result<usize, Error> {
        checked_count(self.compressed()?, limit, self.rva)
    }

    fn compressed(&mut self) -> Result<u32, Error> {
        let [first] = self.read()?;
        let size = first.trailing_ones() + 1;
        if size >= 5 {
            return self.word();
        }
        let mut value = u32::from(first);
        for index in 1..size {
            let [byte] = self.read()?;
            value |= u32::from(byte) << (8 * index);
        }
        Ok(value >> size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_each_compressed_integer_width_and_rejects_truncation() {
        for (bytes, expected) in [
            (&[0x04][..], 2),
            (&[0x15, 0x0a][..], 0x285),
            (&[0x03, 0x00, 0x02][..], 0x4000),
            (&[0x07, 0x00, 0x00, 0x02][..], 0x20_0000),
            (&[0x0f, 0x78, 0x56, 0x34, 0x12][..], 0x1234_5678),
        ] {
            let mut cursor = Cursor {
                remaining: bytes,
                rva: 0x1000,
            };
            assert_eq!(cursor.compressed().unwrap(), expected);
            assert_eq!(cursor.rva, 0x1000 + bytes.len() as u32);
            let mut truncated = Cursor {
                remaining: &bytes[..bytes.len() - 1],
                rva: 0x1000,
            };
            assert!(truncated.compressed().is_err());
        }
    }
}
