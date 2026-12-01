// Minimal PE with an executable section and no imports or runtime code.
pub fn pe(code: &[u8]) -> Vec<u8> {
    let raw_size = code.len().max(1).next_multiple_of(0x200);
    let mut raw = vec![0u8; 0x400 + raw_size];
    raw[..2].copy_from_slice(b"MZ");
    raw[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    raw[0x80..0x84].copy_from_slice(b"PE\0\0");
    raw[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    raw[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    raw[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    raw[0x96..0x98].copy_from_slice(&2u16.to_le_bytes());
    let opt = 0x98;
    raw[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
    raw[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    raw[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    raw[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    raw[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    raw[opt + 56..opt + 60]
        .copy_from_slice(&(0x1000 + raw_size.next_multiple_of(0x1000) as u32).to_le_bytes());
    raw[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    raw[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let section = opt + 240;
    raw[section..section + 5].copy_from_slice(b".text");
    raw[section + 8..section + 12].copy_from_slice(&(raw_size as u32).to_le_bytes());
    raw[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    raw[section + 16..section + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
    raw[section + 20..section + 24].copy_from_slice(&0x400u32.to_le_bytes());
    raw[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    raw[0x400..0x400 + code.len()].copy_from_slice(code);
    raw
}
