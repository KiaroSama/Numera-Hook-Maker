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
    let mut has_rsrc = false;
    for i in 0..num_sections {
        let base = section_table + i * 40;
        let Some(name) = bytes.get(base..base + 8) else {
            break;
        };
        if name.starts_with(b".rsrc") {
            has_rsrc = true;
            break;
        }
    }
    if !has_rsrc {
        return Err("Windows PE executable is missing a .rsrc resource section (embedded icon/version info).".to_owned());
    }
    let utf16_product: Vec<u8> = "Numera Hook Maker"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    if !contains_subslice(bytes, &utf16_product) {
        return Err("Windows PE resource metadata is missing 'Numera Hook Maker'.".to_owned());
    }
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

        // Build synthetic valid PE64 + .rsrc + UTF-16LE metadata + logo bytes.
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
        assert!(verify_release_binary(&fake_exe, "windows-x64", &logo).is_ok());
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
}
