//! 호스트 측 폴더 경로·NTFS·내부 정션·프로필 무결성 검증 모듈입니다.
#![allow(dead_code)]
use crate::host::profile_store::{self as profile, Mode, Profile};
use std::env;
use std::ffi::OsString;
use std::fs;
#[cfg(target_os = "linux")]
use std::io::Read;
use std::path::{Component, Path, PathBuf};

pub(crate) const USAGE: &str = "Usage: desktop-workspace-mcp --profile-id default\n       desktop-workspace-mcp --workspace <absolute-directory> [--write]\n\
     Managed mode requires a locally approved, enabled profile and allows one client. Legacy mode is read-only unless --write is explicit.\n\
     Requires Windows WSL2 (existing WSL2 distro or automatic embedded minimal WSL2 sandbox).";
type Result<T> = std::result::Result<T, String>;

#[derive(Debug, PartialEq)]
pub(crate) struct Opts {
    pub(crate) directory: PathBuf,
    pub(crate) write: bool,
}

pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Option<Opts>> {
    let mut it = args.into_iter().peekable();
    if it.peek().is_some_and(|arg| arg == "--help" || arg == "-h") {
        it.next();
        return if it.next().is_none() {
            Ok(None)
        } else {
            Err(USAGE.into())
        };
    }
    let mut directory = None;
    let mut write = false;
    while let Some(arg) = it.next() {
        if arg == "--workspace" && directory.is_none() {
            let value = it.next().ok_or(USAGE)?;
            if value.to_str().is_some_and(|s| s.starts_with("--")) {
                return Err(USAGE.into());
            }
            directory = Some(PathBuf::from(value));
        } else if arg == "--write" && !write {
            write = true;
        } else {
            return Err(USAGE.into());
        }
    }
    Ok(Some(Opts {
        directory: directory.ok_or(USAGE)?,
        write,
    }))
}

fn text_path(p: &Path) -> Result<&str> {
    p.to_str()
        .ok_or_else(|| "the folder path must be valid Unicode".into())
}

// Docker --mount is CSV, not a shell string. Reject delimiters and ambiguity
// instead of escaping platform paths through multiple option parsers.
fn check_spelling(raw: &str, windows: bool) -> Result<()> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw.chars().any(|c| c.is_control() || c == ',' || c == '"')
    {
        return Err(
            "folder name contains a control character, comma, quote or outer whitespace".into(),
        );
    }
    if windows {
        let bytes = raw.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || !matches!(bytes[2], b'/' | b'\\')
        {
            return Err("choose a native, absolute drive-letter path (no UNC, device paths or relative paths)".into());
        }
        for component in raw[3..].split(['/', '\\']).filter(|s| !s.is_empty()) {
            let base = component
                .split('.')
                .next()
                .unwrap_or("")
                .to_ascii_uppercase();
            let reserved = matches!(
                base.as_str(),
                "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
            ) || ["COM", "LPT"].iter().any(|p| {
                base.strip_prefix(p).is_some_and(|n| {
                    matches!(
                        n,
                        "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "쨔" | "짼" | "쨀"
                    )
                })
            });
            if component.ends_with(['.', ' '])
                || component.contains([':', '<', '>', '|', '?', '*'])
                || reserved
            {
                return Err("ambiguous, reserved or device-like Windows folder name".into());
            }
        }
    } else if !raw.starts_with('/') || raw.starts_with("//") || raw.contains('\\') {
        return Err("choose an absolute local POSIX directory without backslashes".into());
    }
    if raw
        .split(|c| c == '/' || windows && c == '\\')
        .any(|part| part == "." || part == "..")
    {
        return Err("use the physical absolute path without '.' or '..'".into());
    }
    Ok(())
}

fn is_reparse_or_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Includes junctions and cloud placeholders, not just ordinary symlinks.
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

// Windows canonicalize returns \\?\C:\... . Accept that form ONLY from the
// OS (never from the CLI), and convert to a normal drive path for Docker.
fn physical(path: &Path) -> Result<PathBuf> {
    let p = fs::canonicalize(path).map_err(|e| format!("cannot resolve directory: {e}"))?;
    #[cfg(windows)]
    {
        let s = text_path(&p)?;
        let s = s
            .strip_prefix(r"\\?\")
            .ok_or("cannot establish a native local drive path")?;
        check_spelling(s, true)?;
        Ok(PathBuf::from(s))
    }
    #[cfg(not(windows))]
    {
        Ok(p)
    }
}

fn directory_chain(p: &Path) -> Result<()> {
    // Check the original spelling before canonicalization so that an
    // intervening symlink/junction cannot silently select a different folder.
    for a in p.ancestors().collect::<Vec<_>>().into_iter().rev() {
        // An absolute Windows prefix with no root (C:) is not a directory path.
        if !a.has_root() {
            continue;
        }
        let m =
            fs::symlink_metadata(a).map_err(|e| format!("cannot inspect selected path: {e}"))?;
        if !m.is_dir() || is_reparse_or_link(&m) {
            return Err("workspace and its ancestors must be real directories (no symlinks or reparse points); use the physical path".into());
        }
    }
    Ok(())
}

fn names(path: &Path) -> Result<Vec<String>> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(
                n.to_str()
                    .map(str::to_lowercase)
                    .ok_or_else(|| "path is not Unicode".to_string()),
            ),
            _ => None,
        })
        .collect()
}

// Guardrails against accidentally granting very broad or credential-bearing
// paths. These are not secret discovery: everything in a chosen project IS
// within scope. Place only intended files in the dedicated workspace.
fn check_policy(path: &Path, home: &Path) -> Result<()> {
    let n = names(path)?;
    if n.is_empty() {
        return Err("a filesystem or drive root is not a workspace".into());
    }

    #[cfg(any(windows, target_os = "macos"))]
    let is_home_ancestor = PathBuf::from(text_path(home)?.to_lowercase())
        .starts_with(PathBuf::from(text_path(path)?.to_lowercase()));
    #[cfg(not(any(windows, target_os = "macos")))]
    let is_home_ancestor = home.starts_with(path);
    if is_home_ancestor {
        return Err("the whole home directory or its parent is not a workspace".into());
    }

    let first = n[0].as_str();
    let second = n.get(1).map(String::as_str).unwrap_or("");
    let sensitive = n.iter().any(|c| {
        matches!(
            c.as_str(),
            ".ssh"
                | ".gnupg"
                | ".aws"
                | ".azure"
                | ".kube"
                | ".docker"
                | ".config"
                | ".password-store"
                | ".git"
                | ".local"
                | ".cargo"
                | ".rustup"
                | ".codex"
                | ".kubernetes"
                | "appdata"
                | "keychains"
        )
    });
    if sensitive {
        return Err(
            "refusing a credential, config or repository-internal directory as workspace".into(),
        );
    }

    if cfg!(windows) {
        if matches!(
            first,
            "windows"
                | "program files"
                | "program files (x86)"
                | "programdata"
                | "system volume information"
                | "$recycle.bin"
                | "recovery"
                | "documents and settings"
        ) || (first == "users"
            && (n.len() <= 2
                || matches!(second, "public" | "default" | "default user" | "all users")))
        {
            return Err("refusing a Windows system or whole user-profile directory".into());
        }
    } else if matches!(
        first,
        "bin"
            | "sbin"
            | "boot"
            | "dev"
            | "etc"
            | "proc"
            | "sys"
            | "run"
            | "usr"
            | "var"
            | "lib"
            | "lib32"
            | "lib64"
            | "root"
            | "system"
            | "library"
            | "applications"
            | "nix"
            | "snap"
    ) || (first == "private" && (second != "tmp" || n.len() <= 2))
        || (matches!(first, "home" | "users" | "mnt" | "media" | "volumes") && n.len() <= 2)
        || (matches!(first, "tmp" | "opt" | "srv" | "lost+found") && n.len() == 1)
        || (first == "users" && n.get(2).is_some_and(|s| s == "library"))
    {
        return Err("refusing a system, whole home, temporary or mount-parent directory; choose a dedicated project directory".into());
    }
    Ok(())
}

pub(crate) fn hold_directory(path: &Path) -> Result<fs::File> {
    let mut op = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        op.read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        op.access_mode(0x80)
            .share_mode(1 | 2) // FILE_READ_ATTRIBUTES, no FILE_SHARE_DELETE
            .custom_flags(0x0200_0000 | 0x0020_0000); // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
    }
    op.open(path)
        .map_err(|e| format!("cannot hold the selected directory: {e}"))
}
pub(crate) fn same_directory(original: &fs::File, now: &fs::File) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (a, b) = (
            original.metadata().map_err(|e| e.to_string())?,
            now.metadata().map_err(|e| e.to_string())?,
        );
        Ok(a.dev() == b.dev() && a.ino() == b.ino())
    }
    #[cfg(windows)]
    {
        Ok(win::file_id(original)? == win::file_id(now)?)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err("unsupported host".into())
    }
}
pub(crate) fn workspace(path: &Path, home: &Path) -> Result<PathBuf> {
    check_spelling(text_path(path)?, cfg!(windows))?;
    if !path.is_absolute() {
        return Err("workspace must be absolute".into());
    }
    directory_chain(path)?;
    let p = physical(path)?;
    check_spelling(text_path(&p)?, cfg!(windows))?;
    check_policy(&p, home)?;
    Ok(p)
}

#[cfg(target_os = "linux")]
pub(crate) fn check_native_fs(p: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    // The Linux launcher intentionally doesn't handle Windows drive aliases;
    // NTFS reparse/hardlink checks must happen on native Windows.
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map_err(|_| "cannot verify the Linux host kernel")?;
    if release.to_ascii_lowercase().contains("microsoft") {
        return Err("inside WSL, launch the native Windows desktop-workspace-mcp.exe with a local drive-letter folder instead".into());
    }
    let path = CString::new(p.as_os_str().as_bytes()).map_err(|_| "invalid workspace path")?;
    let mut st = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: path is a NUL-terminated C string; on success statfs initializes st.
    if unsafe { libc::statfs(path.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err("cannot verify workspace filesystem type".into());
    }
    let ty = unsafe { st.assume_init() }.f_type as u32;
    // ext2/3/4, XFS, Btrfs, tmpfs, overlayfs, ZFS, F2FS. No networkfs,
    // arbitrary FUSE, drvfs or unknown filesystems with weaker link semantics.
    if !matches!(
        ty,
        0xef53 | 0x58465342 | 0x9123683e | 0x01021994 | 0x794c7630 | 0x2fc12fc1 | 0xf2f52010
    ) {
        return Err("unsupported filesystem: choose a dedicated directory on a supported local Linux filesystem".into());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn check_native_fs(p: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(p.as_os_str().as_bytes()).map_err(|_| "invalid workspace path")?;
    let mut st = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: path is NUL-terminated; statfs initializes st on success.
    if unsafe { libc::statfs(path.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err("cannot verify workspace filesystem type".into());
    }
    let st = unsafe { st.assume_init() };
    let name = st.f_fstypename.map(|c| c as u8);
    let ty = name.split(|c| *c == 0).next().unwrap_or_default();
    if st.f_flags & libc::MNT_LOCAL as u32 == 0 || !matches!(ty, b"apfs" | b"hfs") {
        return Err("choose a dedicated directory on a local APFS or HFS+ volume".into());
    }
    Ok(())
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDriveTypeW(root: *const u16) -> u32;
        fn GetVolumeInformationW(
            root: *const u16,
            label: *mut u16,
            label_len: u32,
            serial: *mut u32,
            max_component: *mut u32,
            flags: *mut u32,
            fs_name: *mut u16,
            fs_len: u32,
        ) -> i32;
        fn GetFileInformationByHandleEx(
            handle: *mut c_void,
            class: i32,
            info: *mut c_void,
            len: u32,
        ) -> i32;
    }

    pub(super) fn file_id(file: &fs::File) -> Result<(u64, [u8; 16])> {
        #[repr(C)]
        struct FileId {
            volume: u64,
            id: [u8; 16],
        }
        let mut out = std::mem::MaybeUninit::<FileId>::uninit();
        // SAFETY: FILE_ID_INFO (class 18) has a u64 serial and a 16-byte ID.
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                18,
                out.as_mut_ptr().cast(),
                std::mem::size_of::<FileId>() as u32,
            )
        } == 0
        {
            return Err("cannot verify the selected NTFS directory identity".into());
        }
        let out = unsafe { out.assume_init() };
        Ok((out.volume, out.id))
    }
    pub(super) fn local_ntfs(path: &Path) -> Result<()> {
        let raw = text_path(path)?;
        check_spelling(raw, true)?;
        let root: Vec<u16> = format!("{}:\\", &raw[..1])
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut fsname = [0u16; 32];
        // SAFETY: root has a terminating NUL; only fsname is a non-null output.
        let fixed = unsafe { GetDriveTypeW(root.as_ptr()) } == 3;
        let ok = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fsname.as_mut_ptr(),
                fsname.len() as u32,
            )
        };
        let n = fsname.iter().position(|c| *c == 0).unwrap_or(fsname.len());
        if !fixed || ok == 0 || String::from_utf16_lossy(&fsname[..n]) != "NTFS" {
            return Err("choose a dedicated folder on a fixed local NTFS drive (not a mapped drive or share)".into());
        }
        Ok(())
    }

    // The VM's synthetic st_nlink may not report external hard links reliably.
    // Query the native file handle without reading content or following reparse points.
    pub(super) fn one_file_link(path: &Path) -> Result<bool> {
        #[repr(C)]
        struct FileStandardInfo {
            allocation_size: i64,
            end_of_file: i64,
            links: u32,
            delete_pending: u8,
            directory: u8,
        }
        let file = fs::OpenOptions::new()
            .access_mode(0x80) // FILE_READ_ATTRIBUTES
            .custom_flags(0x0020_0000) // FILE_FLAG_OPEN_REPARSE_POINT
            .open(path)
            .map_err(|e| format!("cannot inspect NTFS file attributes: {e}"))?;
        let mut st = std::mem::MaybeUninit::<FileStandardInfo>::uninit();
        // SAFETY: a live file handle, FileStandardInfo class 1, correctly sized C layout.
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                1,
                st.as_mut_ptr().cast(),
                std::mem::size_of::<FileStandardInfo>() as u32,
            )
        } == 0
        {
            return Err("cannot verify NTFS file link count".into());
        }
        let st = unsafe { st.assume_init() };
        Ok(st.links == 1
            && st.directory == 0
            && st.delete_pending == 0
            && !is_reparse_or_link(&file.metadata().map_err(|e| e.to_string())?))
    }
}

#[cfg(windows)]
pub(crate) fn check_native_fs(p: &Path) -> Result<()> {
    win::local_ntfs(p)
}
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn check_native_fs(_: &Path) -> Result<()> {
    Err("unsupported native host platform".into())
}

// Run on every host. An in-tree socket, hard link, nested mount or special
// file should not even be presented to the container. On Desktop the VM may
// synthesize metadata, so these checks are native, not just container-side.
// The user must not let untrusted processes change the tree during a session.
#[cfg(target_os = "linux")]
fn no_nested_mount(root: &Path) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    // st_dev alone cannot identify a Linux bind mount of the same filesystem.
    let mut buf = Vec::new();
    fs::File::open("/proc/self/mountinfo")
        .and_then(|f| f.take(4 * 1024 * 1024 + 1).read_to_end(&mut buf))
        .map_err(|_| "cannot inspect host mount boundaries")?;
    if buf.len() > 4 * 1024 * 1024 || buf.is_empty() {
        return Err("cannot verify host mount table".into());
    }
    for line in buf.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let encoded = line
            .split(|&b| b == b' ')
            .nth(4)
            .ok_or("invalid Linux mount table")?;
        let mut name = Vec::with_capacity(encoded.len());
        let mut i = 0;
        while i < encoded.len() {
            if encoded[i] != b'\\' {
                name.push(encoded[i]);
                i += 1;
                continue;
            }
            let oct = encoded
                .get(i + 1..i + 4)
                .ok_or("invalid octal escape in mount table")?;
            if !(b'0'..=b'3').contains(&oct[0])
                || !oct[1..].iter().all(|b| (b'0'..=b'7').contains(b))
            {
                return Err("invalid octal escape in mount table".into());
            }
            name.push(((oct[0] - b'0') << 6) | ((oct[1] - b'0') << 3) | (oct[2] - b'0'));
            i += 4;
        }
        let m = Path::new(OsStr::from_bytes(&name));
        if m.starts_with(root) {
            return Err("Linux workspace is a mount root or contains a host mount; choose a smaller dedicated folder".into());
        }
    }
    Ok(())
}

pub(crate) fn scan_workspace_tree(root: &Path) -> Result<()> {
    scan_workspace_tree_count(root, &mut 0)
}
fn scan_workspace_tree_count(root: &Path, count: &mut usize) -> Result<()> {
    scan_roots(root, count, &[])
}
// 留곹겕/?뺤뀡???ㅼ젣 臾쇰━ ??곸씠 ?좏깮???뚰겕?ㅽ럹?댁뒪 猷⑦듃 ?대????덈뒗吏 ?먮퀎?⑸땲??
// ?몃?瑜?媛由ы궎嫄곕굹 源⑥쭊 留곹겕쨌?댁꽍 遺덇? 由ы뙆???ъ씤?몃뒗 false瑜?諛섑솚??李⑤떒?⑸땲??
fn is_internal_link(root: &Path, link_path: &Path) -> bool {
    let Ok(canon_root) = fs::canonicalize(root) else {
        return false;
    };
    let Ok(canon_target) = fs::canonicalize(link_path) else {
        return false;
    };
    canon_target.starts_with(&canon_root)
}

fn scan_roots(root: &Path, count: &mut usize, other_roots: &[String]) -> Result<()> {
    #[cfg(target_os = "linux")]
    no_nested_mount(root)?;
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    #[cfg(unix)]
    let dev = fs::metadata(root).map_err(|e| e.to_string())?.dev();
    let read_dir =
        |dir: &Path| fs::read_dir(dir).map_err(|e| format!("cannot inspect entire workspace: {e}"));
    // One directory stream per level, rather than buffering a potentially
    // huge list of full paths on the host. Drop streams immediately on unwind.
    let mut stack = vec![read_dir(root)?];
    while let Some(top) = stack.last_mut() {
        let Some(entry) = top.next() else {
            stack.pop();
            continue;
        };
        let path = entry.map_err(|e| e.to_string())?.path();
        *count += 1;
        if *count > 50_000 {
            return Err(
                "the selected folders together exceed 50000 entries; choose smaller dedicated folders".into(),
            );
        }
        let m = fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot inspect workspace entry: {e}"))?;
        if is_reparse_or_link(&m) {
            if is_internal_link(root, &path) {
                // ?꾨줈?앺듃 ?대?瑜?媛由ы궎???뺤뀡/?щ낵由?쭅?щ뒗 ?덉슜?섎릺, 以묐났 移댁슫?몄?
                // ?쒗솚 ?먯깋??留됯린 ?꾪빐 留곹겕 ?대?濡??ш? 吏꾩엯?섏? ?딆뒿?덈떎.
                continue;
            }
            return Err("workspace contains an external or broken symlink, junction or reparse point".into());
        }
        #[cfg(unix)]
        if m.dev() != dev {
            return Err("workspace contains another mounted filesystem".into());
        }
        if m.is_dir() {
            if !other_roots.is_empty() {
                #[cfg(unix)]
                let ident = unix_id(&m);
                #[cfg(not(unix))]
                let ident = directory_id(&hold_directory(&path)?)?;
                if other_roots.contains(&ident) {
                    return Err("registered directory trees physically overlap".into());
                }
            }
            if stack.len() >= 65 {
                return Err(
                    "workspace exceeds 64 levels; choose a smaller dedicated folder".into(),
                );
            }
            stack.push(read_dir(&path)?);
            continue;
        }
        if !m.is_file() {
            return Err("workspace contains a non-regular file".into());
        }
    }
    Ok(())
}

fn path_at_or_under(path: &Path, root: &Path) -> bool {
    #[cfg(any(windows, target_os = "macos"))]
    {
        // Fail closed on case-insensitive volumes. File IDs also cover aliases.
        PathBuf::from(path.to_string_lossy().to_lowercase())
            .starts_with(PathBuf::from(root.to_string_lossy().to_lowercase()))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        path.starts_with(root)
    }
}
#[cfg(unix)]
fn unix_id(m: &fs::Metadata) -> String {
    use std::os::unix::fs::MetadataExt;
    format!("unix:{:016x}:{:016x}", m.dev(), m.ino())
}
fn directory_id(f: &fs::File) -> Result<String> {
    let m = f.metadata().map_err(|e| e.to_string())?;
    if !m.is_dir() || is_reparse_or_link(&m) {
        return Err("selected object is not a physical directory".into());
    }
    #[cfg(unix)]
    {
        Ok(unix_id(&m))
    }
    #[cfg(windows)]
    {
        use std::fmt::Write;
        let (volume, id) = win::file_id(f)?;
        let mut s = format!("ntfs:{volume:016x}:");
        for b in id {
            let _ = write!(s, "{b:02x}");
        }
        Ok(s)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err("unsupported host".into())
    }
}
fn ancestor_ids(path: &Path) -> Result<Vec<String>> {
    path.ancestors()
        .filter(|p| p.has_root())
        .map(|p| directory_id(&hold_directory(p)?))
        .collect()
}
pub(crate) fn home_directory() -> Result<PathBuf> {
    physical(&env::home_dir().ok_or("cannot establish your home directory")?)
}
fn outside_program_and_store(path: &Path, own_id: &str, home: &Path, storage: &Path) -> Result<()> {
    // Explicit checks in both directions, including aliases of existing paths.
    // No need to resolve non-existent candidates to prove a positive identity.
    let protected = vec![
        storage.to_owned(),
        env::current_exe().map_err(|e| e.to_string())?,
        home.join(".docker"),
        home.join(".config"),
    ];
    let _ = home;
    let chain = ancestor_ids(path)?;
    for candidate in protected {
        if path_at_or_under(&candidate, path) || path_at_or_under(path, &candidate) {
            return Err("workspace overlaps application, configuration or runtime files".into());
        }
        match fs::metadata(&candidate) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("cannot check a protected location: {e}")),
            Ok(m) => {
                let p = physical(&candidate)?;
                let dir = if m.is_dir() {
                    p.as_path()
                } else {
                    p.parent().ok_or("invalid protected path")?
                };
                if ancestor_ids(dir)?.iter().any(|id| id == own_id)
                    || (m.is_dir() && chain.contains(&directory_id(&hold_directory(dir)?)?))
                {
                    return Err(
                        "workspace physically overlaps application or configuration files".into(),
                    );
                }
            }
        }
    }
    Ok(())
}

pub fn verify_folder(path: &Path) -> Result<(PathBuf, String)> {
    let home = home_directory()?;
    let path = workspace(path, &home)?;
    check_native_fs(&path)?;
    let identity = directory_id(&hold_directory(&path)?)?;
    outside_program_and_store(&path, &identity, &home, &profile::storage_dir()?)?;
    Ok((path, identity))
}
pub(crate) struct RootGrant {
    pub(crate) id: String,
    pub(crate) alias: String,
    pub(crate) path: PathBuf,
    pub(crate) write: bool,
    pub(crate) identity: String,
    pub(crate) held: fs::File,
}
impl RootGrant {
    pub(crate) fn server_arg(&self) -> String {
        format!(
            "{}:{}:{}",
            self.id,
            if self.write { "rw" } else { "ro" },
            self.alias
        )
    }
}
fn check_separate(roots: &[RootGrant]) -> Result<()> {
    let chains = roots
        .iter()
        .map(|r| ancestor_ids(&r.path))
        .collect::<Result<Vec<_>>>()?;
    for (i, a) in roots.iter().enumerate() {
        for (j, b) in roots.iter().enumerate() {
            if i != j && (path_at_or_under(&a.path, &b.path) || chains[i].contains(&b.identity)) {
                return Err(
                    "duplicate or overlapping selected folders; choose disjoint roots".into(),
                );
            }
        }
    }
    Ok(())
}
pub(crate) fn prepare_roots(p: &Profile) -> Result<Vec<RootGrant>> {
    profile::validate(p)?;
    if p.workspaces.len() > 8 {
        return Err("at most eight roots may be shared".into());
    }
    let mut roots = Vec::with_capacity(p.workspaces.len());
    for ws in &p.workspaces {
        // 비활성화된 폴더는 목록에는 유지하되 샌드박스 마운트 대상에서 완전히 제외합니다.
        if !ws.active {
            continue;
        }
        let (path, ident) = verify_folder(&ws.path)?;
        let held = hold_directory(&path)?;
        if ident != ws.identity || directory_id(&held)? != ws.identity || path != ws.path {
            return Err(
                "an approved directory was replaced or moved; remove it and select it again".into(),
            );
        }
        roots.push(RootGrant {
            id: ws.id.clone(),
            alias: ws.alias.clone(),
            path,
            identity: ident,
            held,
            write: matches!(ws.mode, Mode::Rw),
        });
    }
    check_separate(&roots)?;
    let ids = roots.iter().map(|r| r.identity.clone()).collect::<Vec<_>>();
    let mut count = 0;
    for r in &roots {
        scan_roots(&r.path, &mut count, &ids)?;
    }
    recheck_roots(&roots)?;
    Ok(roots)
}
fn recheck_roots(roots: &[RootGrant]) -> Result<()> {
    let home = home_directory()?;
    for r in roots {
        if workspace(&r.path, &home)? != r.path
            || !same_directory(&r.held, &hold_directory(&r.path)?)?
        {
            return Err("workspace changed during preflight".into());
        }
    }
    Ok(())
}
/// Validates saved/native identities, protected paths, disjoint roots, and one
/// aggregate bounded metadata scan. Never opens a regular file for its content.
pub fn verify_profile(p: &Profile) -> Result<()> {
    prepare_roots(p).map(drop)
}

// ---------- Container creation, independent inspection, then stdio attachment ----------
