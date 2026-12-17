//! Exact-root repository owner approval (`hooks/_repositorytrust.ps1`).
//!
//! Repository files and global Git configuration are never written.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};

use chrono::{SecondsFormat, Utc};
use fs2::FileExt;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const APPROVAL_MAX_BYTES: u64 = 16_384;
#[cfg(windows)]
const WINDOWS_EPOCH_DOTNET_TICKS: u64 = 504_911_232_000_000_000;
#[cfg(not(windows))]
const UNIX_EPOCH_DOTNET_TICKS: u64 = 621_355_968_000_000_000;

/// Verified physical repository identity and owning user identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RepositoryApprovalIdentity {
    pub root: String,
    pub git_directory: String,
    pub identity: String,
    pub owner: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredApprovalRecord {
    schema: u64,
    root: String,
    git_directory: String,
    repository_identity: String,
    owner_identity: String,
    approved_utc: String,
}

/// Computes the lowercase 64-char hex SHA-256 hash of UTF-8 `text`.
pub fn get_repository_identity_hash(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes the 10-char lowercase hex SHA-256 prefix matching `Get-ShortHash`.
pub(crate) fn short_hash(text: &str) -> String {
    let full = get_repository_identity_hash(text);
    full.chars().take(10).collect()
}

/// Returns the current OS user identity without spawning subprocesses.
///
/// On Windows, returns the current process token user SID string (`S-1-5-...`),
/// matching `[Security.Principal.WindowsIdentity]::GetCurrent().User.Value`.
/// On Unix, returns the effective/real UID from `/proc/self` metadata or user env.
pub fn get_repository_owner_identity() -> Result<String, String> {
    #[cfg(windows)]
    {
        windows_current_user_sid()
    }
    #[cfg(not(windows))]
    {
        unix_current_user_identity()
    }
}

#[cfg(windows)]
fn windows_current_user_sid() -> Result<String, String> {
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    #[repr(C)]
    struct TokenUserHeader {
        sid: *mut c_void,
        _attributes: u32,
    }

    // SAFETY: `advapi32.dll` provides the standard Win32 token/SID APIs with `system` ABI.
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: HANDLE,
            desired_access: u32,
            token_handle: *mut HANDLE,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: HANDLE,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    }

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned Win32 token handle opened by `OpenProcessToken`.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalAllocGuard(*mut u16);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertSidToStringSidW` and freed via `LocalFree`.
                unsafe {
                    LocalFree(self.0.cast());
                }
            }
        }
    }

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle; `token` is a valid out-pointer.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 || token.is_null() {
        return Err("Unable to open current process token for owner identity.".to_string());
    }
    let _token_guard = HandleGuard(token);

    let mut required_len: u32 = 0;
    // SAFETY: Querying required buffer length with a null buffer and 0 length is standard Win32 usage.
    unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            std::ptr::null_mut(),
            0,
            &mut required_len,
        );
    }
    if required_len < std::mem::size_of::<TokenUserHeader>() as u32 {
        return Err("Unable to query current user token buffer size.".to_string());
    }

    let mut buffer = vec![0u8; required_len as usize];
    // SAFETY: `buffer` is allocated with `required_len` bytes, matching `TokenInformationLength`.
    let got_info = unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buffer.as_mut_ptr().cast(),
            required_len,
            &mut required_len,
        )
    };
    if got_info == 0 {
        return Err("Unable to read current user token information.".to_string());
    }

    // SAFETY: `buffer` holds a valid `TOKEN_USER` structure populated by `GetTokenInformation`.
    let sid_ptr =
        unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<TokenUserHeader>()).sid };
    if sid_ptr.is_null() {
        return Err("Current user token contained a null SID.".to_string());
    }

    let mut sid_wstr: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid_ptr` points inside `buffer` to a valid Win32 SID; `sid_wstr` receives a LocalAlloc string.
    let converted = unsafe { ConvertSidToStringSidW(sid_ptr, &mut sid_wstr) };
    if converted == 0 || sid_wstr.is_null() {
        return Err("Unable to format current user SID.".to_string());
    }
    let _sid_guard = LocalAllocGuard(sid_wstr);

    // SAFETY: `ConvertSidToStringSidW` guarantees a NUL-terminated UTF-16 string on success.
    let mut len = 0usize;
    unsafe {
        while *sid_wstr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(sid_wstr, len);
        Ok(String::from_utf16_lossy(slice))
    }
}

#[cfg(not(windows))]
fn unix_current_user_identity() -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = fs::metadata("/proc/self") {
        return Ok(meta.uid().to_string());
    }
    if let Ok(user) = std::env::var("USER")
        && !user.trim().is_empty()
    {
        return Ok(user);
    }
    if let Ok(user) = std::env::var("LOGNAME")
        && !user.trim().is_empty()
    {
        return Ok(user);
    }
    Err("Unable to resolve current Unix user identity.".to_string())
}

/// Lexically normalizes `path` without resolving symlinks or junctions.
pub(crate) fn normalize_lexical_path(path: &str) -> Result<String, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("Path cannot be empty.".to_string());
    }
    let expanded = expand_env_vars(trimmed);
    #[cfg(windows)]
    let candidate_str = expanded.replace('/', "\\");
    #[cfg(not(windows))]
    let candidate_str = expanded;

    let candidate = Path::new(&candidate_str);
    let base = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| format!("Failed to read current directory: {e}"))?;
        if candidate.has_root() {
            // Preserve the drive prefix when given a rooted path without a drive letter (e.g. `\foo`).
            if let Some(Component::Prefix(prefix)) = cwd.components().next() {
                let mut prefixed = PathBuf::from(prefix.as_os_str());
                prefixed.push(candidate);
                prefixed
            } else {
                cwd.join(candidate)
            }
        } else {
            cwd.join(candidate)
        }
    };

    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in base.components() {
        match comp {
            Component::Prefix(_) => {
                stack.clear();
                stack.push(comp);
            }
            Component::RootDir => {
                stack.push(comp);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(last) = stack.last()
                    && matches!(last, Component::Normal(_))
                {
                    stack.pop();
                }
            }
            Component::Normal(_) => {
                stack.push(comp);
            }
        }
    }

    let mut normalized = PathBuf::new();
    for comp in stack {
        normalized.push(comp.as_os_str());
    }

    let text = normalized.to_string_lossy().into_owned();
    Ok(trim_non_root_separators(&text))
}

fn trim_non_root_separators(path: &str) -> String {
    #[cfg(windows)]
    {
        let bytes = path.as_bytes();
        if bytes.len() == 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/') {
            return path.to_string();
        }
        path.trim_end_matches(['\\', '/']).to_string()
    }
    #[cfg(not(windows))]
    {
        if path == "/" {
            return "/".to_string();
        }
        path.trim_end_matches('/').to_string()
    }
}

pub(crate) fn expand_env_vars(input: &str) -> String {
    #[cfg(windows)]
    {
        let mut out = String::with_capacity(input.len());
        let chars: Vec<char> = input.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '%'
                && let Some(end_rel) = chars[i + 1..].iter().position(|&c| c == '%')
            {
                let name: String = chars[i + 1..i + 1 + end_rel].iter().collect();
                if !name.is_empty()
                    && let Ok(val) = std::env::var(&name)
                {
                    out.push_str(&val);
                    i += end_rel + 2;
                    continue;
                }
            }
            out.push(chars[i]);
            i += 1;
        }
        out
    }
    #[cfg(not(windows))]
    {
        input.to_string()
    }
}

pub(crate) fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || meta.file_type().is_symlink()
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn creation_time_dotnet_ticks(meta: &fs::Metadata) -> u64 {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.creation_time()
            .saturating_add(WINDOWS_EPOCH_DOTNET_TICKS)
    }
    #[cfg(not(windows))]
    {
        if let Ok(created) = meta.created()
            && let Ok(dur) = created.duration_since(std::time::UNIX_EPOCH)
        {
            let ticks = (dur.as_nanos() / 100) as u64;
            return UNIX_EPOCH_DOTNET_TICKS.saturating_add(ticks);
        }
        UNIX_EPOCH_DOTNET_TICKS
    }
}

/// Validates that `path` is an existing directory with no reparse points or symlinks
/// anywhere along its ancestor chain, returning its normalized physical root.
pub fn get_repository_physical_root(path: &str) -> Result<String, String> {
    if path.trim().is_empty() || path.contains('*') || path.contains('?') {
        return Err("Repository root must be an existing exact directory.".to_string());
    }
    let full = normalize_lexical_path(path)?;
    if full.contains('*') || full.contains('?') {
        return Err("Repository root must be an existing exact directory.".to_string());
    }

    let full_meta = match fs::metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            return Err(format!("Permission denied accessing repository root: {e}"));
        }
        Err(_) => {
            return Err("Repository root must be an existing exact directory.".to_string());
        }
    };
    if !full_meta.is_dir() {
        return Err("Repository root must be an existing exact directory.".to_string());
    }

    // Unresolved or changed links cannot inherit an approval for a lexical alias.
    let mut probe = Some(PathBuf::from(&full));
    while let Some(current) = probe {
        let meta = fs::symlink_metadata(&current).map_err(|e| {
            if e.kind() == ErrorKind::PermissionDenied {
                format!("Permission denied inspecting repository path: {e}")
            } else {
                "Repository root must be an existing exact directory.".to_string()
            }
        })?;
        if is_reparse_or_symlink(&meta) {
            return Err(
                "Repository root contains a reparse point; select its verified physical root explicitly."
                    .to_string(),
            );
        }
        probe = current.parent().map(Path::to_path_buf);
    }

    Ok(full)
}

/// Computes the physical identity of the exact repository root (`root/.git` must exist).
pub fn get_repository_approval_identity(root: &str) -> Result<RepositoryApprovalIdentity, String> {
    let physical = get_repository_physical_root(root)?;
    let marker = Path::new(&physical).join(".git");
    let marker_meta = fs::symlink_metadata(&marker).map_err(|_| {
        "Approval requires the exact repository root, not a parent or nested folder.".to_string()
    })?;
    if is_reparse_or_symlink(&marker_meta) {
        return Err("Repository metadata cannot be a reparse point.".to_string());
    }

    let mut git_dir_raw = marker.to_string_lossy().into_owned();
    if marker_meta.is_file() {
        let text = read_utf8_strict(&marker, APPROVAL_MAX_BYTES)
            .map_err(|_| "Repository worktree metadata is invalid.".to_string())?;
        let re = Regex::new(r"^gitdir: ([^\r\n]+)\s*$").map_err(|e| format!("Regex error: {e}"))?;
        let Some(caps) = re.captures(&text) else {
            return Err("Repository worktree metadata is invalid.".to_string());
        };
        let target = &caps[1];
        let target_path = Path::new(target);
        if target_path.is_absolute() {
            git_dir_raw = target.to_string();
        } else {
            git_dir_raw = Path::new(&physical)
                .join(target)
                .to_string_lossy()
                .into_owned();
        }
    } else if !marker_meta.is_dir() {
        return Err(
            "Approval requires the exact repository root, not a parent or nested folder."
                .to_string(),
        );
    }

    let git_dir = get_repository_physical_root(&git_dir_raw)?;
    let physical_meta = fs::symlink_metadata(&physical)
        .map_err(|e| format!("Unable to read repository root metadata: {e}"))?;
    let git_dir_meta = fs::symlink_metadata(&git_dir)
        .map_err(|e| format!("Unable to read git directory metadata: {e}"))?;

    let id_input = format!(
        "{}|{}|{}|{}|{}",
        physical.to_lowercase(),
        git_dir.to_lowercase(),
        creation_time_dotnet_ticks(&physical_meta),
        creation_time_dotnet_ticks(&git_dir_meta),
        creation_time_dotnet_ticks(&marker_meta)
    );
    let identity = get_repository_identity_hash(&id_input);
    let owner = get_repository_owner_identity()?;

    Ok(RepositoryApprovalIdentity {
        root: physical,
        git_directory: git_dir,
        identity,
        owner,
    })
}

/// Resolves the per-root approval JSON file path under `HOOKMAKER_STATE_DIR` or local app data.
pub fn get_repository_approval_path(root: &str) -> Result<PathBuf, String> {
    let state_dir = match std::env::var("HOOKMAKER_STATE_DIR") {
        Ok(val) if !val.trim().is_empty() => PathBuf::from(val),
        _ => default_state_root()?.join("HookMaker").join("state"),
    };
    let hash = get_repository_identity_hash(&root.to_lowercase());
    Ok(state_dir
        .join("repository-approvals")
        .join(format!("{hash}.json")))
}

fn default_state_root() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return Ok(PathBuf::from(local));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME")
        && !xdg.trim().is_empty()
    {
        return Ok(PathBuf::from(xdg));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return Ok(PathBuf::from(home).join(".local").join("state"));
    }
    Err("Unable to determine state directory for repository approvals.".to_string())
}

/// Verifies whether `identity` has a valid persisted owner approval file on disk.
pub fn test_repository_root_approval(identity: &RepositoryApprovalIdentity) -> bool {
    let Ok(path) = get_repository_approval_path(&identity.root) else {
        return false;
    };
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    if is_reparse_or_symlink(&meta) || !meta.is_file() || meta.len() > APPROVAL_MAX_BYTES {
        return false;
    }
    let Ok(raw) = read_utf8_strict(&path, APPROVAL_MAX_BYTES) else {
        return false;
    };
    let Ok(doc) = serde_json::from_str::<StoredApprovalRecord>(&raw) else {
        return false;
    };
    doc.schema == 1
        && doc.root == identity.root
        && doc.git_directory == identity.git_directory
        && doc.repository_identity == identity.identity
        && doc.owner_identity == identity.owner
}

/// JSON-value adapter matching `hooks/_repositorytrust.ps1` `Test-RepositoryRootApproval`.
pub fn test_repository_root_approval_json(
    identity: Option<&serde_json::Value>,
) -> Result<bool, String> {
    let Some(val) = identity else {
        return Err("The property 'Root' cannot be found on this object.".to_string());
    };
    let Some(obj) = val.as_object() else {
        return Err("The property 'Root' cannot be found on this object.".to_string());
    };
    let Some(root_val) = obj.get("Root").and_then(serde_json::Value::as_str) else {
        return Err("The property 'Root' cannot be found on this object.".to_string());
    };
    let parsed = RepositoryApprovalIdentity {
        root: root_val.to_string(),
        git_directory: obj
            .get("GitDirectory")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
        identity: obj
            .get("Identity")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
        owner: obj
            .get("Owner")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
    };
    Ok(test_repository_root_approval(&parsed))
}

/// Approves or revokes exact-root repository ownership in the local state store.
pub fn set_repository_root_approval(
    project_root: &str,
    approve: bool,
    revoke: bool,
    owner_confirmed: bool,
) -> Result<(), String> {
    if approve == revoke {
        return Err("Choose exactly one approval or revocation action.".to_string());
    }
    if approve && !owner_confirmed {
        return Err(
            "Explicit repository owner approval is required; project selection alone is not approval."
                .to_string(),
        );
    }

    let identity = get_repository_approval_identity(project_root)?;
    let path = get_repository_approval_path(&identity.root)?;
    let dir = path
        .parent()
        .ok_or_else(|| "Approval path has no parent directory.".to_string())?;
    fs::create_dir_all(dir)
        .map_err(|e| format!("Failed to create repository approval directory: {e}"))?;
    let dir_str = dir.to_string_lossy();
    let _ = get_repository_physical_root(&dir_str)?;

    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    for target in [&path, &lock_path] {
        if let Ok(meta) = fs::symlink_metadata(target)
            && is_reparse_or_symlink(&meta)
        {
            return Err("Approval state cannot be a reparse point.".to_string());
        }
    }

    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("Failed to open approval lock file: {e}"))?;
    lock_file
        .lock_exclusive()
        .map_err(|e| format!("Failed to acquire approval lock: {e}"))?;

    let tmp_path = PathBuf::from(format!(
        "{}.{}.tmp",
        path.display(),
        Uuid::new_v4().simple()
    ));
    struct TmpCleanup<'a>(&'a Path);
    impl Drop for TmpCleanup<'_> {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0);
        }
    }
    let _tmp_cleanup = TmpCleanup(&tmp_path);

    let outcome = (|| -> Result<(), String> {
        if revoke {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Failed to remove approval file: {e}")),
            }
            return Ok(());
        }

        let record = StoredApprovalRecord {
            schema: 1,
            root: identity.root.clone(),
            git_directory: identity.git_directory.clone(),
            repository_identity: identity.identity.clone(),
            owner_identity: identity.owner.clone(),
            approved_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true),
        };
        let json = serde_json::to_string_pretty(&record)
            .map_err(|e| format!("Failed to serialize approval record: {e}"))?;

        {
            let mut f = File::create(&tmp_path)
                .map_err(|e| format!("Failed to create temporary approval file: {e}"))?;
            f.write_all(json.as_bytes())
                .map_err(|e| format!("Failed to write temporary approval file: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("Failed to flush temporary approval file: {e}"))?;
        }

        fs::rename(&tmp_path, &path)
            .map_err(|e| format!("Failed to publish repository approval file: {e}"))?;

        if !test_repository_root_approval(&identity) {
            return Err("Repository approval publication could not be verified.".to_string());
        }
        Ok(())
    })();

    let _ = lock_file.unlock();
    outcome
}

fn read_utf8_strict(path: &Path, max_bytes: u64) -> io::Result<String> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "File exceeds size cap",
        ));
    }
    let text = std::str::from_utf8(&buf).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
    Ok(text.trim_start_matches('\u{FEFF}').to_string())
}
