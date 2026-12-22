//! Release-binary architecture, PE metadata, and embedded-logo verification.

use std::fs;
use std::path::Path;

/// Verifies a compiled release binary's 64-bit architecture, Windows PE metadata, and embedded logo bytes.
pub fn verify_release_binary(
    executable: &Path,
    target: &str,
    logo_path: &Path,
) -> Result<(), String> {
    let bytes = fs::read(executable)
        .map_err(|e| format!("Failed reading executable '{}': {e}", executable.display()))?;
    let logo_bytes = fs::read(logo_path)
        .map_err(|e| format!("Failed reading logo '{}': {e}", logo_path.display()))?;
    if logo_bytes.is_empty() {
        return Err(format!("Logo file '{}' is empty.", logo_path.display()));
    }

    match target {
        "windows-x64" => verify_pe64(&bytes, 0x8664, target)?,
        "windows-arm64" => verify_pe64(&bytes, 0xAA64, target)?,
        "linux-x64" => verify_elf64(&bytes, 0x003E, target)?,
        "linux-arm64" => verify_elf64(&bytes, 0x00B7, target)?,
        _ => {
            return Err(format!(
                "Unsupported target '{target}'. Expected one of: windows-x64, windows-arm64, linux-x64, linux-arm64."
            ));
        }
    }

    if !contains_subslice(&bytes, &logo_bytes) {
        return Err(format!(
            "Executable '{}' does not embed exact logo bytes from '{}'.",
            executable.display(),
            logo_path.display()
        ));
    }

    Ok(())
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

// Windows resources have a fixed type/name/language directory tree. Read only numeric IDs.
fn resource_entries(bytes: &[u8], at: usize, directories: bool) -> Option<Vec<(u32, usize)>> {
    let named = usize::from(read_u16_le(bytes, at + 12)?);
    let count = usize::from(read_u16_le(bytes, at + 14)?);
    let mut entries = Vec::new();
    for index in named..named + count {
        let entry = at + 16 + 8 * index;
        let name = read_u32_le(bytes, entry)?;
        let offset = read_u32_le(bytes, entry + 4)?;
        if name & 0x8000_0000 != 0 || (offset & 0x8000_0000 != 0) != directories {
            return None;
        }
        entries.push((name, (offset & 0x7fff_ffff) as usize));
    }
    Some(entries)
}

fn resource_data(bytes: &[u8], rva: u32, kind: u32) -> Option<Vec<(u32, &[u8])>> {
    let (_, directory) = resource_entries(bytes, 0, true)?
        .into_iter()
        .find(|(id, _)| *id == kind)?;
    let mut resources = Vec::new();
    for (id, language_directory) in resource_entries(bytes, directory, true)? {
        for (_, data_entry) in resource_entries(bytes, language_directory, false)? {
            let offset = read_u32_le(bytes, data_entry)?.checked_sub(rva)? as usize;
            let size = read_u32_le(bytes, data_entry + 4)? as usize;
            resources.push((id, bytes.get(offset..offset + size)?));
        }
    }
    Some(resources)
}

fn valid_icon_group(group: &[u8], images: &[(u32, &[u8])]) -> bool {
    if read_u16_le(group, 0) != Some(0) || read_u16_le(group, 2) != Some(1) {
        return false;
    }
    let count = usize::from(read_u16_le(group, 4).unwrap_or(0));
    count != 0
        && group.len() == 6 + 14 * count
        && (0..count).all(|index| {
            let entry = 6 + 14 * index;
            let size = read_u32_le(group, entry + 8).unwrap_or(0) as usize;
            let id = u32::from(read_u16_le(group, entry + 12).unwrap_or(0));
            images.iter().any(|(image_id, image)| {
                *image_id == id
                    && image.len() == size
                    && (image.starts_with(b"\x89PNG\r\n\x1a\n")
                        || read_u32_le(image, 0).is_some_and(|size| {
                            matches!(size, 12 | 40 | 108 | 124) && image.len() > size as usize
                        }))
            })
        })
}

struct VersionBlock<'a> {
    length: usize,
    key: String,
    value: &'a [u8],
    children: &'a [u8],
}

fn version_block(bytes: &[u8]) -> Option<VersionBlock<'_>> {
    let length = usize::from(read_u16_le(bytes, 0)?);
    let block = bytes.get(..length)?;
    let value_length = usize::from(read_u16_le(block, 2)?);
    let is_text = read_u16_le(block, 4)? == 1;
    let mut key = Vec::new();
    let mut cursor = 6;
    loop {
        let unit = read_u16_le(block, cursor)?;
        cursor += 2;
        if unit == 0 {
            break;
        }
        key.push(unit);
    }
    let start = cursor.next_multiple_of(4);
    let end = start + value_length * if is_text { 2 } else { 1 };
    Some(VersionBlock {
        length,
        key: String::from_utf16(&key).ok()?,
        value: block.get(start..end)?,
        children: block.get(end.next_multiple_of(4)..).unwrap_or_default(),
    })
}

fn version_child<'a>(mut bytes: &'a [u8], name: &str) -> Option<(&'a [u8], &'a [u8])> {
    while !bytes.is_empty() {
        let block = version_block(bytes)?;
        if block.key == name {
            return Some((block.value, block.children));
        }
        bytes = bytes.get(block.length.next_multiple_of(4)..)?;
    }
    None
}

fn valid_product_metadata(resource: &[u8]) -> Option<()> {
    let VersionBlock {
        key: root,
        value: fixed,
        children,
        ..
    } = version_block(resource)?;
    let major = env!("CARGO_PKG_VERSION_MAJOR").parse::<u32>().ok()?;
    let minor = env!("CARGO_PKG_VERSION_MINOR").parse::<u32>().ok()?;
    let patch = env!("CARGO_PKG_VERSION_PATCH").parse::<u32>().ok()?;
    if root != "VS_VERSION_INFO"
        || fixed.len() < 52
        || read_u32_le(fixed, 0)? != 0xfeef_04bd
        || read_u32_le(fixed, 16)? != (major << 16 | minor)
        || read_u32_le(fixed, 20)? != patch << 16
    {
        return None;
    }
    let (_, tables) = version_child(children, "StringFileInfo")?;
    let fields = version_block(tables)?.children;
    let (name, _) = version_child(fields, "ProductName")?;
    let (version, _) = version_child(fields, "ProductVersion")?;
    let expected: Vec<u8> = "Numera Hook Maker\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let expected_version: Vec<u8> = concat!(env!("CARGO_PKG_VERSION"), "\0")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    (name == expected && version == expected_version).then_some(())
}

fn verify_windows_resources(
    bytes: &[u8],
    pe_offset: usize,
    section_table: usize,
    num_sections: usize,
) -> Option<()> {
    let optional = pe_offset + 24;
    if section_table < optional + 136 || read_u32_le(bytes, optional + 108)? < 3 {
        return None;
    }
    let resource_rva = read_u32_le(bytes, optional + 128)?;
    let resource_size = read_u32_le(bytes, optional + 132)? as usize;
    if resource_rva == 0 || resource_size == 0 {
        return None;
    }
    for index in 0..num_sections {
        let section = section_table + index * 40;
        let virtual_address = read_u32_le(bytes, section + 12)?;
        let raw_size = read_u32_le(bytes, section + 16)? as usize;
        let raw_start = read_u32_le(bytes, section + 20)? as usize;
        if let Some(offset) = resource_rva.checked_sub(virtual_address) {
            let offset = offset as usize;
            if offset + resource_size <= raw_size {
                let resources =
                    bytes.get(raw_start + offset..raw_start + offset + resource_size)?;
                let images = resource_data(resources, resource_rva, 3)?;
                let groups = resource_data(resources, resource_rva, 14)?;
                let versions = resource_data(resources, resource_rva, 16)?;
                return (groups
                    .iter()
                    .any(|(_, group)| valid_icon_group(group, &images))
                    && versions
                        .iter()
                        .any(|(_, version)| valid_product_metadata(version).is_some()))
                .then_some(());
            }
        }
    }
    None
}

fn verify_pe64(bytes: &[u8], expected_machine: u16, target: &str) -> Result<(), String> {
    if bytes.len() < 0x40 || bytes[0..2] != *b"MZ" {
        return Err(format!(
            "Expected Windows PE executable for target {target}."
        ));
    }
    let pe_offset =
        read_u32_le(bytes, 0x3C).ok_or_else(|| "Truncated PE header offset.".to_owned())? as usize;
    if bytes.get(pe_offset..pe_offset + 4) != Some(b"PE\0\0") {
        return Err("Invalid PE signature (missing PE\\0\\0).".to_owned());
    }
    let machine = read_u16_le(bytes, pe_offset + 4)
        .ok_or_else(|| "Truncated COFF machine field.".to_owned())?;
    if machine != expected_machine {
        return Err(format!(
            "PE architecture mismatch for {target}: expected 0x{expected_machine:04X}, got 0x{machine:04X}."
        ));
    }
    let num_sections = read_u16_le(bytes, pe_offset + 6)
        .ok_or_else(|| "Truncated COFF section count.".to_owned())? as usize;
    let opt_size = read_u16_le(bytes, pe_offset + 20)
        .ok_or_else(|| "Truncated PE optional header size.".to_owned())?
        as usize;
    let opt_magic = read_u16_le(bytes, pe_offset + 24)
        .ok_or_else(|| "Truncated PE optional header magic.".to_owned())?;
    if opt_magic != 0x020B {
        return Err(format!(
            "Expected 64-bit PE32+ executable (magic 0x020B), got 0x{opt_magic:04X}."
        ));
    }
    let section_table = pe_offset + 24 + opt_size;
    verify_windows_resources(bytes, pe_offset, section_table, num_sections).ok_or_else(|| {
        "Windows PE executable is missing a valid icon group, image, or workspace product version metadata.".to_owned()
    })?;
    Ok(())
}

fn verify_elf64(bytes: &[u8], expected_machine: u16, target: &str) -> Result<(), String> {
    if bytes.len() < 20 || bytes[0..4] != [0x7F, b'E', b'L', b'F'] {
        return Err(format!(
            "Expected Linux ELF executable for target {target}."
        ));
    }
    if bytes[4] != 2 {
        return Err(format!(
            "Expected 64-bit ELF64 executable (EI_CLASS=2), got EI_CLASS={}.",
            bytes[4]
        ));
    }
    if bytes[5] != 1 {
        return Err(format!(
            "Expected little-endian ELF executable (EI_DATA=1), got EI_DATA={}.",
            bytes[5]
        ));
    }
    let machine =
        read_u16_le(bytes, 18).ok_or_else(|| "Truncated ELF e_machine field.".to_owned())?;
    if machine != expected_machine {
        return Err(format!(
            "ELF architecture mismatch for {target}: expected 0x{expected_machine:04X}, got 0x{machine:04X}."
        ));
    }
    Ok(())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut pos = 0;
    while pos <= limit {
        if let Some(rel) = haystack[pos..=limit].iter().position(|&b| b == first) {
            let idx = pos + rel;
            if &haystack[idx..idx + needle.len()] == needle {
                return true;
            }
            pos = idx + 1;
        } else {
            break;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn verifies_live_binary_and_rejects_32_bit_headers() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let logo = manifest_dir.join("../../assets/logo.png");
        assert!(logo.is_file());

        // Reject 32-bit PE header.
        let mut pe32 = vec![0u8; 256];
        pe32[0..2].copy_from_slice(b"MZ");
        pe32[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe32[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe32[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe32[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe32[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes());
        pe32[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes());
        assert!(verify_pe64(&pe32, 0x8664, "windows-x64").is_err());

        // A section name and unrelated UTF-16 product text do not establish resources.
        let mut pe64 = vec![0u8; 512];
        pe64[0..2].copy_from_slice(b"MZ");
        pe64[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe64[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe64[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe64[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe64[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        pe64[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
        let sec = 0x80 + 24 + 0xF0;
        pe64[sec..sec + 5].copy_from_slice(b".rsrc");
        let utf16_name: Vec<u8> = "Numera Hook Maker"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        pe64.extend_from_slice(&utf16_name);
        let logo_bytes = fs::read(&logo).expect("read logo");
        pe64.extend_from_slice(&logo_bytes);

        let dir = tempfile::tempdir().expect("tempdir");
        let fake_exe = dir.path().join("nhm.exe");
        fs::write(&fake_exe, &pe64).expect("write fake exe");
        assert!(verify_release_binary(&fake_exe, "windows-x64", &logo).is_err());
        assert!(verify_release_binary(&fake_exe, "windows-arm64", &logo).is_err());

        // Accept valid ELF64 headers for x64 and arm64 with embedded logo bytes.
        let mut elf_x64 = vec![0u8; 64];
        elf_x64[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        elf_x64[4] = 2;
        elf_x64[5] = 1;
        elf_x64[18..20].copy_from_slice(&0x003Eu16.to_le_bytes());
        elf_x64.extend_from_slice(&logo_bytes);
        let fake_elf = dir.path().join("nhm");
        fs::write(&fake_elf, &elf_x64).expect("write fake elf");
        assert!(verify_release_binary(&fake_elf, "linux-x64", &logo).is_ok());
        assert!(verify_release_binary(&fake_elf, "linux-arm64", &logo).is_err());

        // Reject non-ELF, 32-bit ELF, big-endian ELF.
        let mut not_elf = vec![0u8; 64];
        not_elf.extend_from_slice(&logo_bytes);
        let bad_elf = dir.path().join("bad-elf");
        fs::write(&bad_elf, &not_elf).expect("write bad elf");
        assert!(verify_release_binary(&bad_elf, "linux-x64", &logo).is_err());

        let mut elf32 = elf_x64.clone();
        elf32[4] = 1;
        fs::write(&bad_elf, &elf32).expect("write elf32");
        assert!(verify_release_binary(&bad_elf, "linux-x64", &logo).is_err());

        let mut elf_be = elf_x64;
        elf_be[5] = 2;
        fs::write(&bad_elf, &elf_be).expect("write elf_be");
        assert!(verify_release_binary(&bad_elf, "linux-x64", &logo).is_err());
    }

    fn put16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn utf16(value: &str) -> Vec<u8> {
        value.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn make_block(key: &str, value: &[u8], text: bool, children: &[u8]) -> Vec<u8> {
        let mut block = vec![0; 6];
        put16(
            &mut block,
            2,
            (value.len() / if text { 2 } else { 1 }) as u16,
        );
        put16(&mut block, 4, u16::from(text));
        block.extend(utf16(key));
        block.extend([0, 0]);
        block.resize(block.len().next_multiple_of(4), 0);
        block.extend(value);
        block.resize(block.len().next_multiple_of(4), 0);
        block.extend(children);
        let len = block.len() as u16;
        put16(&mut block, 0, len);
        block
    }

    fn windows_resource_fixture(product: &str, wrong_version: bool) -> Vec<u8> {
        let mut fixed = vec![0; 52];
        put32(&mut fixed, 0, 0xfeef_04bd);
        let major = env!("CARGO_PKG_VERSION_MAJOR").parse::<u32>().unwrap();
        let minor = env!("CARGO_PKG_VERSION_MINOR").parse::<u32>().unwrap();
        let patch = env!("CARGO_PKG_VERSION_PATCH").parse::<u32>().unwrap();
        put32(&mut fixed, 16, major << 16 | minor);
        put32(&mut fixed, 20, (patch + u32::from(wrong_version)) << 16);
        let mut fields = make_block("ProductName", &utf16(product), true, &[]);
        fields.extend(make_block(
            "ProductVersion",
            &utf16(concat!(env!("CARGO_PKG_VERSION"), "\0")),
            true,
            &[],
        ));
        let strings = make_block("040904b0", &[], true, &fields);
        let info = make_block("StringFileInfo", &[], true, &strings);
        let version = make_block("VS_VERSION_INFO", &fixed, false, &info);

        let image = include_bytes!("../../../assets/logo.png");
        let mut group = vec![0; 20];
        put16(&mut group, 2, 1);
        put16(&mut group, 4, 1);
        put32(&mut group, 14, image.len() as u32);
        put16(&mut group, 18, 1);
        let mut resources = vec![0; 240];
        put16(&mut resources, 14, 3);
        for (index, (kind, payload)) in [(3, image.as_slice()), (14, &group), (16, &version)]
            .into_iter()
            .enumerate()
        {
            let directory = 48 + index * 24;
            let language = 120 + index * 24;
            let data = 192 + index * 16;
            put32(&mut resources, 16 + index * 8, kind);
            put32(
                &mut resources,
                20 + index * 8,
                0x8000_0000 | directory as u32,
            );
            put16(&mut resources, directory + 14, 1);
            put32(&mut resources, directory + 16, 1);
            put32(
                &mut resources,
                directory + 20,
                0x8000_0000 | language as u32,
            );
            put16(&mut resources, language + 14, 1);
            put32(&mut resources, language + 16, 1033);
            put32(&mut resources, language + 20, data as u32);
            let payload_rva = 0x1000 + resources.len() as u32;
            put32(&mut resources, data, payload_rva);
            put32(&mut resources, data + 4, payload.len() as u32);
            resources.extend(payload);
        }

        let pe = 128;
        let section = pe + 24 + 240;
        let mut fixture = vec![0; 512];
        fixture[..2].copy_from_slice(b"MZ");
        put32(&mut fixture, 0x3c, pe as u32);
        fixture[pe..pe + 4].copy_from_slice(b"PE\0\0");
        put16(&mut fixture, pe + 4, 0x8664);
        put16(&mut fixture, pe + 6, 1);
        put16(&mut fixture, pe + 20, 240);
        put16(&mut fixture, pe + 24, 0x20b);
        put32(&mut fixture, pe + 24 + 108, 16);
        put32(&mut fixture, pe + 24 + 128, 0x1000);
        put32(&mut fixture, pe + 24 + 132, resources.len() as u32);
        fixture[section..section + 5].copy_from_slice(b".rsrc");
        put32(&mut fixture, section + 12, 0x1000);
        put32(&mut fixture, section + 16, resources.len() as u32);
        put32(&mut fixture, section + 20, 512);
        fixture.extend(resources);
        fixture
    }

    #[test]
    fn regression_windows_resources() {
        let valid = windows_resource_fixture("Numera Hook Maker\0", false);
        assert!(verify_pe64(&valid, 0x8664, "windows-x64").is_ok());

        let wrong_version = windows_resource_fixture("Numera Hook Maker\0", true);
        assert!(verify_pe64(&wrong_version, 0x8664, "windows-x64").is_err());
        let mut unrelated = windows_resource_fixture("Another Product\0", false);
        unrelated.extend(utf16("Numera Hook Maker"));
        assert!(verify_pe64(&unrelated, 0x8664, "windows-x64").is_err());
        let mut missing_icon = valid;
        put32(&mut missing_icon, 512 + 16, 4);
        assert!(verify_pe64(&missing_icon, 0x8664, "windows-x64").is_err());

        if cfg!(target_os = "windows") {
            let executable = fs::read(std::env::current_exe().unwrap()).unwrap();
            let (machine, target) = if cfg!(target_arch = "aarch64") {
                (0xaa64, "windows-arm64")
            } else {
                (0x8664, "windows-x64")
            };
            // The real PE built by the platform compiler must carry the same resources.
            assert!(verify_pe64(&executable, machine, target).is_ok());
        }
    }
}
