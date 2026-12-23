const MZ_MAGIC: u16 = 0x5A4D;
const PE_SIGNATURE: u32 = 0x0000_4550;
const PE32_MAGIC: u16 = 0x010B;
const PE_HEADER_OFFSET_PTR: usize = 0x3C;
const FILE_HEADER_SIZE: usize = 20;
const SECTION_HEADER_SIZE: usize = 40;
const EXPORT_DIR_OFFSET_PE32: usize = 96;

#[derive(Clone, Copy)]
struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

impl Section {
    fn rva_to_offset(self, rva: u32) -> Option<usize> {
        let span = self.virtual_size.max(self.raw_size);
        let rel = rva.checked_sub(self.virtual_address)?;
        if rel >= span || rel >= self.raw_size {
            return None;
        }
        self.raw_offset.checked_add(rel).map(|v| v as usize)
    }
}

fn read_u16_le(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_cstr(data: &[u8], offset: usize) -> Option<&str> {
    let tail = data.get(offset..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&tail[..nul]).ok()
}

fn rva_to_offset(sections: &[Section], rva: u32) -> Option<usize> {
    sections.iter().find_map(|s| s.rva_to_offset(rva))
}

/// Returns the RVA of a named, non-forwarded export in a PE32 image.
pub fn find_export_rva(data: &[u8], target: &str) -> Option<u32> {
    if read_u16_le(data, 0)? != MZ_MAGIC {
        return None;
    }
    let pe_off = read_u32_le(data, PE_HEADER_OFFSET_PTR)? as usize;
    if read_u32_le(data, pe_off)? != PE_SIGNATURE {
        return None;
    }
    let file_hdr = pe_off.checked_add(4)?;
    let num_sections = read_u16_le(data, file_hdr.checked_add(2)?)? as usize;
    let opt_hdr_size = read_u16_le(data, file_hdr.checked_add(16)?)? as usize;

    let opt_hdr = file_hdr.checked_add(FILE_HEADER_SIZE)?;
    if read_u16_le(data, opt_hdr)? != PE32_MAGIC {
        return None;
    }
    let exp_dir_off = opt_hdr.checked_add(EXPORT_DIR_OFFSET_PE32)?;
    let export_rva = read_u32_le(data, exp_dir_off)?;
    let export_size = read_u32_le(data, exp_dir_off.checked_add(4)?)?;
    if export_rva == 0 || export_size == 0 {
        return None;
    }

    let sec_table = opt_hdr.checked_add(opt_hdr_size)?;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s = sec_table.checked_add(i.checked_mul(SECTION_HEADER_SIZE)?)?;
        sections.push(Section {
            virtual_size: read_u32_le(data, s.checked_add(8)?)?,
            virtual_address: read_u32_le(data, s.checked_add(12)?)?,
            raw_size: read_u32_le(data, s.checked_add(16)?)?,
            raw_offset: read_u32_le(data, s.checked_add(20)?)?,
        });
    }

    let exp_off = rva_to_offset(&sections, export_rva)?;
    let num_funcs = read_u32_le(data, exp_off.checked_add(20)?)? as usize;
    let num_names = read_u32_le(data, exp_off.checked_add(24)?)? as usize;
    let funcs_rva = read_u32_le(data, exp_off.checked_add(28)?)?;
    let names_rva = read_u32_le(data, exp_off.checked_add(32)?)?;
    let ordinals_rva = read_u32_le(data, exp_off.checked_add(36)?)?;

    let funcs_off = rva_to_offset(&sections, funcs_rva)?;
    let names_off = rva_to_offset(&sections, names_rva)?;
    let ordinals_off = rva_to_offset(&sections, ordinals_rva)?;
    let export_end = export_rva.checked_add(export_size)?;

    for i in 0..num_names {
        let name_rva = read_u32_le(data, names_off.checked_add(i.checked_mul(4)?)?)?;
        let name_off = rva_to_offset(&sections, name_rva)?;
        if read_cstr(data, name_off) == Some(target) {
            let ord = read_u16_le(data, ordinals_off.checked_add(i.checked_mul(2)?)?)? as usize;
            if ord >= num_funcs {
                return None;
            }
            let fn_rva = read_u32_le(data, funcs_off.checked_add(ord.checked_mul(4)?)?)?;
            if fn_rva == 0 || (fn_rva >= export_rva && fn_rva < export_end) {
                return None;
            }
            return Some(fn_rva);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_pe32_with_export(name: &str, fn_rva: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 0x600];
        buf[0..2].copy_from_slice(&MZ_MAGIC.to_le_bytes());
        let pe_off = 0x80usize;
        buf[PE_HEADER_OFFSET_PTR..PE_HEADER_OFFSET_PTR + 4]
            .copy_from_slice(&(pe_off as u32).to_le_bytes());
        buf[pe_off..pe_off + 4].copy_from_slice(&PE_SIGNATURE.to_le_bytes());

        let file_hdr = pe_off + 4;
        buf[file_hdr + 2..file_hdr + 4].copy_from_slice(&1u16.to_le_bytes());
        let opt_size = 0xE0u16;
        buf[file_hdr + 16..file_hdr + 18].copy_from_slice(&opt_size.to_le_bytes());

        let opt_hdr = file_hdr + FILE_HEADER_SIZE;
        buf[opt_hdr..opt_hdr + 2].copy_from_slice(&PE32_MAGIC.to_le_bytes());
        let exp_rva = 0x2000u32;
        let exp_size = 0x100u32;
        buf[opt_hdr + EXPORT_DIR_OFFSET_PE32..opt_hdr + EXPORT_DIR_OFFSET_PE32 + 4]
            .copy_from_slice(&exp_rva.to_le_bytes());
        buf[opt_hdr + EXPORT_DIR_OFFSET_PE32 + 4..opt_hdr + EXPORT_DIR_OFFSET_PE32 + 8]
            .copy_from_slice(&exp_size.to_le_bytes());

        let sec = opt_hdr + opt_size as usize;
        buf[sec + 8..sec + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&0x400u32.to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());

        let exp_off = 0x200usize;
        buf[exp_off + 20..exp_off + 24].copy_from_slice(&1u32.to_le_bytes());
        buf[exp_off + 24..exp_off + 28].copy_from_slice(&1u32.to_le_bytes());
        buf[exp_off + 28..exp_off + 32].copy_from_slice(&0x2040u32.to_le_bytes());
        buf[exp_off + 32..exp_off + 36].copy_from_slice(&0x2044u32.to_le_bytes());
        buf[exp_off + 36..exp_off + 40].copy_from_slice(&0x2048u32.to_le_bytes());

        buf[0x240..0x244].copy_from_slice(&fn_rva.to_le_bytes());
        buf[0x244..0x248].copy_from_slice(&0x2050u32.to_le_bytes());
        buf[0x248..0x24A].copy_from_slice(&0u16.to_le_bytes());
        let name_bytes = name.as_bytes();
        buf[0x250..0x250 + name_bytes.len()].copy_from_slice(name_bytes);
        buf
    }

    #[test]
    fn finds_valid_export_and_ignores_missing_or_forwarded() {
        let pe = build_minimal_pe32_with_export("Load", 0x1234);
        assert_eq!(find_export_rva(&pe, "Load"), Some(0x1234));
        assert_eq!(find_export_rva(&pe, "Missing"), None);

        let forwarded = build_minimal_pe32_with_export("Load", 0x2060);
        assert_eq!(find_export_rva(&forwarded, "Load"), None);
    }

    #[test]
    fn rejects_invalid_images() {
        assert_eq!(find_export_rva(b"", "Load"), None);
        assert_eq!(find_export_rva(b"not a pe file", "Load"), None);
    }
}
