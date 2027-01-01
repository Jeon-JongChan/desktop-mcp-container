//! Host-user-only profile and lifecycle metadata. Never mount this store or
//! expose its contents through MCP. Same-OS-user/admin processes are trusted.
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const PROFILE_ID: &str = "default";
pub const MAX_WORKSPACES: usize = 8;
const MAX_JSON: u64 = 128 * 1024;
type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Ro,
    Rw,
}

// 기존 profile.json과의 하위 호환을 위해 active 필드의 기본값을 true로 반환합니다.
fn default_active() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Workspace {
    pub id: String,
    pub alias: String,
    pub path: PathBuf,
    pub mode: Mode,
    pub identity: String,
    #[serde(default = "default_active")]
    pub active: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    pub schema_version: u32,
    pub revision: u64,
    pub enabled: bool,
    pub workspaces: Vec<Workspace>,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            schema_version: 2,
            revision: 0,
            enabled: false,
            workspaces: vec![],
        }
    }
}
pub fn new_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "OS random source unavailable".to_string())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub fn valid_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn valid_alias(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.as_bytes()[0].is_ascii_lowercase()
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !matches!(s, "root" | "admin" | "default" | "all" | "workspace")
}
pub fn validate(p: &Profile) -> Result<()> {
    if p.schema_version != 2
        || p.workspaces.len() > MAX_WORKSPACES
        || (p.enabled && !p.workspaces.iter().any(|w| w.active))
    {
        return Err(
            "unsupported profile schema, too many workspaces or enabled empty profile".into(),
        );
    }
    let (mut ids, mut aliases, mut paths, mut identities) = (
        HashSet::new(),
        HashSet::new(),
        HashSet::new(),
        HashSet::new(),
    );
    for w in &p.workspaces {
        if !valid_id(&w.id)
            || !valid_alias(&w.alias)
            || w.identity.is_empty()
            || w.identity.len() > 256
            || !w.identity.bytes().all(|b| b.is_ascii_graphic())
            || !w.path.is_absolute()
            || w.path
                .to_str()
                .is_none_or(|s| s.len() > 4095 || s.chars().any(char::is_control))
            || !ids.insert(&w.id)
            || !aliases.insert(&w.alias)
            || !paths.insert(&w.path)
            || !identities.insert(&w.identity)
        {
            return Err(
                "invalid or duplicate workspace ID, alias, path or physical identity".into(),
            );
        }
    }
    Ok(())
}
fn local_base() -> Result<PathBuf> {
    #[cfg(windows)]
    let parent = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or("LOCALAPPDATA is missing")?;
    #[cfg(target_os = "macos")]
    let parent = std::env::home_dir()
        .ok_or("home directory is unavailable")?
        .join("Library/Application Support");
    #[cfg(not(any(windows, target_os = "macos")))]
    let parent = std::env::home_dir()
        .ok_or("home directory is unavailable")?
        .join(".local/share");
    if !parent.is_absolute() {
        return Err("application data directory must be absolute".into());
    }
    Ok(parent)
}
fn reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}
fn check_dir(path: &Path) -> Result<()> {
    let m =
        fs::symlink_metadata(path).map_err(|e| format!("cannot inspect profile directory: {e}"))?;
    if !m.is_dir() || reparse(&m) {
        return Err("profile directory is not a real directory".into());
    }
    #[cfg(windows)]
    windows_private::check_directory(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
            return Err("profile directory must be owned by current user with mode 0700".into());
        }
    }
    Ok(())
}
pub fn storage_dir() -> Result<PathBuf> {
    let parent = local_base()?;
    fs::create_dir_all(&parent)
        .map_err(|e| format!("cannot open application data directory: {e}"))?;
    let parent = fs::canonicalize(&parent)
        .map_err(|e| format!("cannot resolve application data directory: {e}"))?;
    #[cfg(windows)]
    windows_private::check_parent_directory(&parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::metadata(&parent)
            .map_err(|e| format!("cannot inspect profile storage parent: {e}"))?;
        if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
            return Err("application-data parent must be controlled by current user and not group/other writable".into());
        }
    }
    let base = parent.join("desktop-workspace-mcp");
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    match builder.create(&base) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(format!("cannot create private profile directory: {e}")),
    }
    // Windows에서는 %LOCALAPPDATA%의 상속 ACE(예: 서드파티 읽기 전용 그룹)를
    // 차단하고 현재 사용자·SYSTEM·Administrators 전용 보호 DACL을 적용합니다.
    #[cfg(windows)]
    windows_private::restrict_directory(&base)?;
    check_dir(&base)?;
    Ok(base)
}
pub fn profile_path() -> Result<PathBuf> {
    Ok(storage_dir()?.join("profile.json"))
}
fn verify_location(path: &Path) -> Result<()> {
    if path.parent() != Some(storage_dir()?.as_path()) || path.file_name().is_none() {
        return Err(
            "profile metadata must be directly inside the private application store".into(),
        );
    }
    Ok(())
}
fn private_options() -> OpenOptions {
    let mut op = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        op.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        op.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    op
}
fn check_file(file: &File) -> Result<()> {
    let m = file
        .metadata()
        .map_err(|e| format!("cannot inspect private metadata: {e}"))?;
    if !m.is_file() || reparse(&m) {
        return Err("profile metadata must be an ordinary file".into());
    }
    #[cfg(windows)]
    windows_private::check_handle(file, false)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 || m.nlink() != 1 {
            return Err(
                "private metadata must be owned by current user, mode 0600, and single-linked"
                    .into(),
            );
        }
    }
    Ok(())
}
fn open_read(path: &Path) -> Result<Option<File>> {
    let mut op = private_options();
    op.read(true);
    match op.open(path) {
        Ok(file) => {
            check_file(&file)?;
            Ok(Some(file))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read private metadata: {e}")),
    }
}
fn decode<T: DeserializeOwned>(file: File) -> Result<T> {
    if file.metadata().map_err(|e| e.to_string())?.len() > MAX_JSON {
        return Err("profile metadata exceeds its size limit".into());
    }
    let mut data = Vec::new();
    file.take(MAX_JSON + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() as u64 > MAX_JSON {
        return Err("profile metadata exceeds its size limit".into());
    }
    serde_json::from_slice(&data).map_err(|_| "invalid profile metadata JSON/schema".into())
}
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    verify_location(path)?;
    decode(open_read(path)?.ok_or("private metadata is missing")?)
}
fn atomic_write_in(path: &Path, value: &impl Serialize) -> Result<()> {
    if let Some(file) = open_read(path)? {
        drop(file);
    }
    let data = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    if data.len() as u64 > MAX_JSON {
        return Err("serialized profile exceeds size limit".into());
    }
    let parent = path.parent().ok_or("metadata path has no parent")?;
    let stage = parent.join(format!(".stage-{}", new_id()?));
    let mut op = private_options();
    op.read(true).write(true).create_new(true);
    let mut f = op
        .open(&stage)
        .map_err(|e| format!("cannot stage private metadata: {e}"))?;
    let outcome = (|| {
        check_file(&f)?;
        f.write_all(&data).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        drop(f);
        fs::rename(&stage, path).map_err(|e| format!("cannot publish metadata: {e}"))?;
        #[cfg(unix)]
        {
            File::open(parent)
                .and_then(|f| f.sync_all())
                .map_err(|e| format!("cannot sync metadata directory: {e}"))?;
        }
        Ok(())
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&stage);
    }
    outcome
}
pub fn atomic_write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    verify_location(path)?;
    atomic_write_in(path, value)
}
pub fn load() -> Result<Profile> {
    let path = profile_path()?;
    let p = match open_read(&path)? {
        Some(f) => decode(f)?,
        None => Profile::default(),
    };
    validate(&p)?;
    Ok(p)
}
pub fn save(p: &Profile) -> Result<()> {
    validate(p)?;
    atomic_write_json(&profile_path()?, p)
}
fn lock_file(name: &str, block: bool) -> Result<File> {
    let path = storage_dir()?.join(name);
    let mut op = private_options();
    op.read(true).write(true).create(true).truncate(false);
    let f = op
        .open(path)
        .map_err(|e| format!("cannot open lifecycle lock: {e}"))?;
    check_file(&f)?;
    if block {
        f.lock()
            .map_err(|e| format!("cannot obtain lifecycle lock: {e}"))?;
    } else {
        f.try_lock()
            .map_err(|_| "another MCP session is using this profile".to_string())?;
    }
    Ok(f)
}
pub fn gate() -> Result<File> {
    lock_file("gate.lock", true)
}
pub fn session_lock() -> Result<File> {
    lock_file("session.lock", false)
}
pub fn manager_lock() -> Result<File> {
    lock_file("manager.lock", false)
        .map_err(|_| "another desktop manager is open or its private lock is unavailable".into())
}
/// True only while another open file description holds the native manager
/// lease. Lack of a manager is never authorization to start a profile.
pub fn manager_is_live() -> Result<bool> {
    let path = storage_dir()?.join("manager.lock");
    let mut op = private_options();
    op.read(true).write(true).create(true).truncate(false);
    let file = op
        .open(path)
        .map_err(|e| format!("cannot inspect manager lease: {e}"))?;
    check_file(&file)?;
    match file.try_lock() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(e) => Err(format!("cannot verify manager lease: {e}")),
    }
}
pub fn owner_id() -> Result<String> {
    let _owner_lock = lock_file("owner.lock", true)?;
    let path = storage_dir()?.join("owner.json");
    if let Some(f) = open_read(&path)? {
        let id: String = decode(f)?;
        if !valid_id(&id) {
            return Err("invalid container owner metadata".into());
        }
        return Ok(id);
    }
    let id = new_id()?;
    atomic_write_json(&path, &id)?;
    Ok(id)
}

#[cfg(windows)]
mod windows_private {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;

    type Handle = *mut c_void;
    type Sid = *mut c_void;
    #[repr(C)]
    struct Acl {
        revision: u8,
        padding: u8,
        size: u16,
        count: u16,
        padding2: u16,
    }
    #[repr(C)]
    struct StandardInfo {
        allocation: i64,
        end: i64,
        links: u32,
        delete_pending: u8,
        directory: u8,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
        fn GetDriveTypeW(root: *const u16) -> u32;
        fn GetVolumePathNameW(path: *const u16, volume: *mut u16, volume_len: u32) -> i32;
        fn GetVolumeInformationByHandleW(
            handle: Handle,
            label: *mut u16,
            label_len: u32,
            serial: *mut u32,
            max_component: *mut u32,
            flags: *mut u32,
            fs_name: *mut u16,
            fs_len: u32,
        ) -> i32;
        fn GetFileInformationByHandleEx(
            handle: Handle,
            class: i32,
            info: *mut c_void,
            len: u32,
        ) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            info: *mut c_void,
            len: u32,
            needed: *mut u32,
        ) -> i32;
        fn GetSecurityInfo(
            handle: Handle,
            object_type: u32,
            security_info: u32,
            owner: *mut Sid,
            group: *mut Sid,
            dacl: *mut *mut Acl,
            sacl: *mut *mut Acl,
            descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetAce(acl: *mut Acl, index: u32, ace: *mut *mut c_void) -> i32;
        fn IsValidAcl(acl: *mut Acl) -> i32;
        fn IsValidSid(sid: Sid) -> i32;
        fn EqualSid(a: Sid, b: Sid) -> i32;
        fn CreateWellKnownSid(kind: u32, domain: Sid, sid: Sid, len: *mut u32) -> i32;
        fn ConvertSidToStringSidW(sid: Sid, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_sd: *const u16,
            revision: u32,
            sd: *mut *mut c_void,
            sd_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            sd: *mut c_void,
            present: *mut i32,
            dacl: *mut *mut Acl,
            defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: Handle,
            object_type: u32,
            security_info: u32,
            owner: Sid,
            group: Sid,
            dacl: *mut Acl,
            sacl: *mut Acl,
        ) -> u32;
    }
    struct Token(Handle);
    impl Drop for Token {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    struct Sd(*mut c_void);
    impl Drop for Sd {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
    // The SDK structures are returned by Windows and live as long as their
    // aligned storage. Deny null/unknown ACLs and unknown allow-ACE types.
    // 프로세스 토큰의 SID 정보(class 1: TokenUser, class 4: TokenOwner)를 조회합니다.
    fn token_sid(class: u32) -> Result<(Vec<usize>, Sid)> {
        let mut token = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) } == 0 {
            return Err("cannot verify current Windows user token".into());
        }
        let token = Token(token);
        let mut size = 0u32;
        unsafe {
            GetTokenInformation(token.0, class, null_mut(), 0, &mut size);
        }
        if !(16..=65536).contains(&size) {
            return Err("invalid Windows token information".into());
        }
        let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        if unsafe {
            GetTokenInformation(token.0, class, buffer.as_mut_ptr().cast(), size, &mut size)
        } == 0
        {
            return Err("cannot inspect Windows user SID".into());
        }
        let sid = buffer[0] as Sid; // TOKEN_USER / TOKEN_OWNER 첫 필드가 PSID
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return Err("invalid Windows user SID".into());
        }
        Ok((buffer, sid))
    }
    fn current_sid() -> Result<(Vec<usize>, Sid)> {
        token_sid(1)
    }
    fn known_sid(kind: u32) -> Result<Vec<usize>> {
        let mut buffer = vec![0usize; 16];
        let mut n = (buffer.len() * std::mem::size_of::<usize>()) as u32;
        if unsafe { CreateWellKnownSid(kind, null_mut(), buffer.as_mut_ptr().cast(), &mut n) } == 0
        {
            return Err("cannot establish Windows system/admin SID".into());
        }
        Ok(buffer)
    }
    fn local_ntfs(path: &Path) -> Result<()> {
        let s = path
            .to_str()
            .ok_or("non-Unicode Windows app storage path")?;
        let s = s.strip_prefix(r"\\?\").unwrap_or(s);
        let b = s.as_bytes();
        if b.len() < 3
            || !b[0].is_ascii_alphabetic()
            || b[1] != b':'
            || !matches!(b[2], b'\\' | b'/')
        {
            return Err(
                "private storage must be on local fixed NTFS, not a redirected network location"
                    .into(),
            );
        }
        let native: Vec<u16> = s.encode_utf16().chain(Some(0)).collect();
        let mut root = vec![0u16; 32768];
        if unsafe { GetVolumePathNameW(native.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0
            || unsafe { GetDriveTypeW(root.as_ptr()) } != 3
        {
            return Err("private storage must use a fixed local Windows volume".into());
        }
        Ok(())
    }
    // 부모 앱 데이터 디렉터리(%LOCALAPPDATA%)가 로컬 NTFS이며 외부 쓰기 권한이 없는지 확인합니다.
    pub(super) fn check_parent_directory(path: &Path) -> Result<()> {
        local_ntfs(path)?;
        let file = OpenOptions::new()
            .access_mode(0x00020080)
            .custom_flags(0x0200_0000 | 0x0020_0000)
            .open(path)
            .map_err(|_| "cannot inspect Windows parent directory security descriptor")?;
        check_handle_inner(&file, true, true)
    }
    // desktop-workspace-mcp 전용 비공개 디렉터리에 상속 차단 보호 DACL을 적용합니다.
    pub(super) fn restrict_directory(path: &Path) -> Result<()> {
        local_ntfs(path)?;
        let (_user_buf, user) = current_sid()?;
        let mut sid_ptr: *mut u16 = null_mut();
        if unsafe { ConvertSidToStringSidW(user, &mut sid_ptr) } == 0 || sid_ptr.is_null() {
            return Err("cannot format current Windows user SID".into());
        }
        let _sid_guard = Sd(sid_ptr.cast());
        let mut len = 0usize;
        while unsafe { *sid_ptr.add(len) } != 0 {
            len += 1;
        }
        let user_sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_ptr, len) });
        // D:P로 상위 상속을 차단하고 SYSTEM·Administrators·현재 사용자에게만 전체 권한을 부여합니다.
        let sddl: Vec<u16> = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user_sid})")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut sd = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, null_mut())
        } == 0
            || sd.is_null()
        {
            return Err("cannot construct private Windows security descriptor".into());
        }
        let _sd_guard = Sd(sd);
        let mut present = 0i32;
        let mut dacl = null_mut();
        let mut defaulted = 0i32;
        if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } == 0
            || present == 0
            || dacl.is_null()
        {
            return Err("cannot extract private Windows DACL".into());
        }
        // WRITE_DAC(0x40000) | READ_CONTROL(0x20000) | FILE_READ_ATTRIBUTES(0x80)
        let file = OpenOptions::new()
            .access_mode(0x0006_0080)
            .custom_flags(0x0200_0000 | 0x0020_0000)
            .open(path)
            .map_err(|_| "cannot open private profile directory to restrict ACL")?;
        // DACL_SECURITY_INFORMATION(4) | PROTECTED_DACL_SECURITY_INFORMATION(0x8000_0000)
        let rc = unsafe {
            SetSecurityInfo(
                file.as_raw_handle(),
                1,
                4 | 0x8000_0000,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if rc != 0 {
            return Err(format!("cannot apply private Windows DACL (error {rc})"));
        }
        Ok(())
    }
    pub(super) fn check_directory(path: &Path) -> Result<()> {
        local_ntfs(path)?;
        let file = OpenOptions::new()
            .access_mode(0x00020080)
            .custom_flags(0x0200_0000 | 0x0020_0000)
            .open(path)
            .map_err(|_| "cannot inspect Windows private directory security descriptor")?;
        check_handle_inner(&file, true, false)
    }
    pub(super) fn check_handle(file: &File, directory: bool) -> Result<()> {
        check_handle_inner(file, directory, false)
    }
    // 핸들의 NTFS 여부, 소유자 및 DACL을 검증합니다. parent_only일 때는 타 주체의 쓰기 권한만 차단합니다.
    fn check_handle_inner(file: &File, directory: bool, parent_only: bool) -> Result<()> {
        let handle = file.as_raw_handle();
        let mut name = [0u16; 32];
        if unsafe {
            GetVolumeInformationByHandleW(
                handle,
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            )
        } == 0
            || String::from_utf16_lossy(
                &name[..name.iter().position(|&c| c == 0).unwrap_or(name.len())],
            ) != "NTFS"
        {
            return Err("actual private metadata volume must be NTFS".into());
        }
        let mut st = std::mem::MaybeUninit::<StandardInfo>::uninit();
        if unsafe {
            GetFileInformationByHandleEx(
                handle,
                1,
                st.as_mut_ptr().cast(),
                std::mem::size_of::<StandardInfo>() as u32,
            )
        } == 0
        {
            return Err("cannot inspect private NTFS metadata".into());
        }
        let st = unsafe { st.assume_init() };
        if (st.directory != 0) != directory
            || st.delete_pending != 0
            || (!directory && st.links != 1)
        {
            return Err("ambiguous or multi-linked profile metadata".into());
        }
        let (_user_buf, user) = current_sid()?;
        // 관리자 권한(elevated) 프로세스에서는 새 디렉터리·파일 소유자가 TokenOwner(BUILTIN\Administrators)로 설정됩니다.
        let (_owner_buf, default_owner) = token_sid(4)?;
        let mut system = known_sid(22)?; // WinLocalSystemSid
        let mut admins = known_sid(26)?; // WinBuiltinAdministratorsSid
        let mut owner = null_mut();
        let mut acl = null_mut();
        let mut descriptor = null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                1,
                1 | 4,
                &mut owner,
                null_mut(),
                &mut acl,
                null_mut(),
                &mut descriptor,
            )
        };
        let _descriptor = Sd(descriptor);
        let valid_owner = !owner.is_null()
            && (unsafe { EqualSid(owner, user) } != 0
                || unsafe { EqualSid(owner, default_owner) } != 0);
        if rc != 0
            || !valid_owner
            || acl.is_null()
            || unsafe { IsValidAcl(acl) } == 0
        {
            return Err("private profile directory/files need current-user ownership and a restrictive Windows DACL".into());
        }
        let count = unsafe { (*acl).count };
        if count > 256 {
            return Err("Windows profile ACL is too complex".into());
        }
        let mut has_user = false;
        for n in 0..count {
            let mut ace = null_mut();
            if unsafe { GetAce(acl, n as u32, &mut ace) } == 0 || ace.is_null() {
                return Err("cannot inspect Windows profile ACL entry".into());
            }
            let ptr = ace.cast::<u8>();
            let t = unsafe { *ptr };
            // Disallow unknown/object/callback allow entries; simple deny ACEs
            // do not grant access. Restrict every ordinary allow ACE, inherited
            // or explicit, even if the inherited flags would make it inactive.
            if t == 1 {
                continue;
            }
            if t != 0 {
                return Err("unsupported Windows profile ACL entry type".into());
            }
            let len = unsafe { u16::from_le_bytes([*ptr.add(2), *ptr.add(3)]) };
            if len < 16 || 16 + 4 * unsafe { *ptr.add(9) } as u16 > len {
                return Err("invalid Windows profile ACL entry or SID length".into());
            }
            let sid = unsafe { ptr.add(8).cast::<c_void>() };
            if unsafe { IsValidSid(sid) } == 0 {
                return Err("invalid Windows profile ACL SID".into());
            }
            let ours = unsafe { EqualSid(sid, user) } != 0;
            if !ours
                && unsafe { EqualSid(sid, system.as_mut_ptr().cast()) } == 0
                && unsafe { EqualSid(sid, admins.as_mut_ptr().cast()) } == 0
            {
                if parent_only {
                    // 부모 디렉터리(%LOCALAPPDATA%)는 타 주체의 읽기 전용 상속 ACE는 허용하되
                    // 쓰기·삭제·권한변경 마스크가 있으면 거부합니다.
                    let mask = unsafe {
                        u32::from_le_bytes([*ptr.add(4), *ptr.add(5), *ptr.add(6), *ptr.add(7)])
                    };
                    const WRITE_OR_MODIFY: u32 = 0x500D_0116;
                    if mask & WRITE_OR_MODIFY != 0 {
                        return Err("application-data parent grants write access to another Windows principal".into());
                    }
                } else {
                    return Err("private profile storage grants access to another Windows principal; use an unshared local user profile".into());
                }
            }
            has_user |= ours;
        }
        if !has_user {
            return Err("private profile ACL must explicitly include current user".into());
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn item(alias: &str) -> Workspace {
        Workspace {
            id: new_id().unwrap(),
            alias: alias.into(),
            path: if cfg!(windows) {
                PathBuf::from(r"C:\McpData\a")
            } else {
                PathBuf::from("/tmp/mcp-data/a")
            },
            mode: Mode::Rw,
            identity: "native:123".into(),
            active: true,
        }
    }
    #[test]
    fn rejects_missing_modes_and_unknown_fields() {
        assert!(serde_json::from_str::<Workspace>(
            r#"{"id":"123","alias":"a","path":"/tmp/x","identity":"x"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<Profile>(
            r#"{"schemaVersion":2,"revision":0,"enabled":false,"workspaces":[],"oops":1}"#
        )
        .is_err());
    }
    #[test]
    fn stable_ids_alias_and_duplication_policy() {
        let w = item("project-one");
        let mut p = Profile {
            workspaces: vec![w.clone()],
            ..Profile::default()
        };
        assert!(validate(&p).is_ok());
        p.workspaces.push(w);
        assert!(validate(&p).is_err());
        assert!(!valid_alias("root"));
        assert!(!valid_alias("a:rw"));
        assert!(!valid_id("bad"));
        assert_ne!(new_id().unwrap(), new_id().unwrap());
        assert!(validate(&Profile {
            enabled: true,
            ..Profile::default()
        })
        .is_err());
    }
    #[cfg(unix)]
    #[test]
    fn atomic_private_metadata_and_nofollow() {
        use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("wmcp-meta-{}", new_id().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let real = dir.join("profile");
        let value = Profile::default();
        atomic_write_in(&real, &value).unwrap();
        let a: Profile = decode(open_read(&real).unwrap().unwrap()).unwrap();
        assert_eq!(value, a);
        let newer = Profile {
            revision: 22,
            ..value
        };
        atomic_write_in(&real, &newer).unwrap();
        assert_eq!(
            decode::<Profile>(open_read(&real).unwrap().unwrap()).unwrap(),
            newer
        );
        assert_eq!(
            fs::metadata(&real).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let link = dir.join("link");
        symlink(&real, &link).unwrap();
        assert!(atomic_write_in(&link, &newer).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
