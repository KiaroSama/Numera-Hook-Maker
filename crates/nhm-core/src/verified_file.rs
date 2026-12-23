//! Bounded reads from single-link regular files.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::path::Path;

fn regular(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.is_file() && meta.file_attributes() & 0x400 == 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_file()
    }
}

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "Unverified regular file identity")
}

#[cfg(windows)]
fn identity(file: &File) -> io::Result<(u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the live file owns the handle and info is writable for the duration of the call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.nNumberOfLinks != 1
        || info.dwFileAttributes & 0x400 != 0
        || (info.nFileIndexHigh == 0 && info.nFileIndexLow == 0)
    {
        return Err(invalid());
    }
    Ok((
        u64::from(info.dwVolumeSerialNumber),
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    ))
}

#[cfg(unix)]
fn metadata_identity(meta: &Metadata) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    if !regular(meta) || meta.nlink() != 1 || meta.ino() == 0 {
        return Err(invalid());
    }
    Ok((meta.dev(), meta.ino()))
}

pub fn open_regular(path: &Path) -> io::Result<File> {
    let before = fs::symlink_metadata(path)?;
    if !regular(&before) {
        return Err(invalid());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Linux O_NONBLOCK | O_NOFOLLOW avoids following a replacement link or waiting on a FIFO.
        options.custom_flags(0x800 | 0x20000);
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Safe O_NONBLOCK|O_NOFOLLOW open is only supported on Linux.",
        ));
    }
    #[cfg(unix)]
    let expected = metadata_identity(&before)?;
    let file = options.open(path)?;
    let opened = file.metadata()?;
    if !regular(&opened) {
        return Err(invalid());
    }
    #[cfg(unix)]
    if metadata_identity(&opened)? != expected
        || metadata_identity(&fs::symlink_metadata(path)?)? != expected
    {
        return Err(invalid());
    }
    #[cfg(windows)]
    if identity(&file)? != identity(&options.open(path)?)? {
        return Err(invalid());
    }
    #[cfg(not(any(unix, windows)))]
    return Err(invalid());
    Ok(file)
}

pub fn is_regular_single_link(path: &Path) -> bool {
    open_regular(path).is_ok()
}

pub fn read_regular_single_link(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let mut file = open_regular(path)?;
    let before = file.metadata()?;
    if before.len() > max_bytes {
        return Err(invalid());
    }
    let mut data = Vec::new();
    (&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut data)?;
    let after = file.metadata()?;
    if data.len() as u64 != before.len()
        || after.len() != before.len()
        || before.modified()? != after.modified()?
    {
        return Err(invalid());
    }
    let current = open_regular(path)?;
    #[cfg(unix)]
    if metadata_identity(&after)? != metadata_identity(&current.metadata()?)? {
        return Err(invalid());
    }
    #[cfg(windows)]
    if identity(&file)? != identity(&current)? {
        return Err(invalid());
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_hard_links_and_over_limit_files() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        fs::write(&a, "abcd").unwrap();
        assert_eq!(read_regular_single_link(&a, 4).unwrap(), b"abcd");
        assert!(read_regular_single_link(&a, 3).is_err());
        fs::hard_link(&a, dir.path().join("b")).unwrap();
        assert!(!is_regular_single_link(&a));
        assert!(!is_regular_single_link(dir.path()));
    }
}
