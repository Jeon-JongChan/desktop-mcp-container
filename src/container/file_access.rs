//! Linux filesystem boundary for a *private, operator-selected* workspace.
//!
//! User paths are never host paths. All lookups start from an open directory
//! descriptor, prohibit symlinks/magic links, and cannot cross a mount point.
//! Files are inspected with O_PATH before a trusted procfs fd reference reopens
//! the same regular inode for I/O. There is no fallback for path confinement.
//!
//! A host administrator, a filesystem that conceals links/identity, or a second
//! untrusted writer with control of this tree is outside the boundary. There is
//! no Linux atomic “rename only if this exact inode is still here” operation.
//! Keep host processes from moving directories, mounting, or linking/swapping
//! entries during use. Creates request mode 0600. Replace preserves observed
//! ordinary rwx bits and requires unchanged uid/gid and no visible xattrs/ACL;
//! host-only ACLs cannot be inspected by a Linux guest. Use a dedicated folder
//! with uniform inherited host permissions. Published replacements use atomic
//! rename, not crash-durable transactions. On shares without rename flags,
//! replace rechecks the existing target then uses plain relative rename (not
//! an atomic existence check against a simultaneous host unlink). Create uses
//! an exclusive hardlink publish or, if unsupported, a fresh O_EXCL file; the
//! last method can briefly expose partial new bytes. A killed writer can leave
//! a hidden staging file. An OS permission denial never enables a fallback.

use std::ffi::{CStr, CString};
use std::fs::{File, Metadata};
use std::io::{self, Read, Write};
use std::mem::{size_of, MaybeUninit};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

const MAX_BYTES: usize = 64 * 1024;
const MAX_RANGE_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_HASH_FILE_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_MANIFEST_ENTRIES: usize = 5000;
pub const MAX_BATCH_OPS: usize = 500;
const MAX_GITIGNORE_BYTES: usize = 32 * 1024;
const MAX_ENTRIES: usize = 256;
const MAX_TREE_ENTRIES: usize = 1000;
const MAX_TREE_DEPTH: usize = 12;
const MAX_SEARCH_MATCHES: usize = 100;
const MAX_SEARCH_FILES: usize = 800;
const MAX_ARCHIVE_FILES: usize = 500;
const MAX_ARCHIVE_RAW_BYTES: usize = 8 * 1024 * 1024;
const MAX_ARCHIVE_GZ_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ARCHIVE_INLINE_GZ_BYTES: usize = 2 * 1024 * 1024;
const MAX_PATH: usize = 4095;
const MAX_NAME: usize = 255;
const NO_XDEV: u64 = 0x01;
const NO_MAGICLINKS: u64 = 0x02;
const NO_SYMLINKS: u64 = 0x04;
const BENEATH: u64 = 0x08;
const SCOPED: u64 = BENEATH | NO_XDEV | NO_MAGICLINKS | NO_SYMLINKS;
const PIN: libc::c_int = libc::O_PATH | libc::O_NOFOLLOW;
const PIN_DIR: libc::c_int = PIN | libc::O_DIRECTORY;
const PROC_SUPER_MAGIC: libc::c_long = 0x9fa0;
const V9FS_MAGIC: libc::c_long = 0x0102_1997;

pub struct FileAccess {
    root: File,
    proc_fds: File,
    writable: bool,
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn context(op: &str, error: io::Error) -> String {
    format!("{op}: {error}")
}

fn open2(dir: RawFd, path: &CStr, flags: libc::c_int, mode: u64, resolve: u64) -> io::Result<File> {
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode,
        resolve,
    };
    // SAFETY: both pointers are live for this call; open_how is Linux's v0 ABI.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir,
            path.as_ptr(),
            &how,
            size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: a successful openat2 returned a new, owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd as RawFd) })
    }
}

fn scoped(dir: RawFd, path: &CStr, flags: libc::c_int) -> io::Result<File> {
    open2(dir, path, flags, 0, SCOPED)
}

fn metadata(file: &File) -> Result<Metadata, String> {
    file.metadata()
        .map_err(|e| context("cannot inspect entry", e))
}

fn identity(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}
fn unchanged(a: &Metadata, b: &Metadata) -> bool {
    identity(a, b)
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

fn regular(m: &Metadata) -> Result<(), String> {
    if !m.is_file() {
        return Err("not an ordinary file (links and special files are not allowed)".into());
    }
    if m.nlink() != 1 {
        return Err("hard-linked or unlinked files are not allowed".into());
    }
    Ok(())
}

fn replaceable(m: &Metadata) -> Result<(), String> {
    regular(m)?;
    if m.mode() & 0o7000 != 0 {
        return Err("refusing to replace a special-mode file".into());
    }
    if m.mode() & 0o222 == 0 {
        return Err("refusing to replace a read-only file".into());
    }
    Ok(())
}

// A rename creates a new inode, so silently dropping or widening a file's
// visible ACL, security label or other xattr would be surprising. Linux guests
// cannot see every host-native ACL; unsupported xattrs mean exactly that, not
// a guarantee that no macOS/NTFS metadata exists.
fn simple_attributes(file: &File) -> Result<(), String> {
    // Size query only: no extended-attribute values are read.
    let acl = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"system.posix_acl_access".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if acl >= 0 {
        return Err("cannot safely replace a file with an extended access ACL".into());
    }
    let e = io::Error::last_os_error();
    if !matches!(e.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) {
        return Err(context("cannot verify file ACL", e));
    }
    let attrs = unsafe { libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0) };
    if attrs > 0 {
        return Err("cannot safely replace a file with extended attributes".into());
    }
    if attrs < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EOPNOTSUPP) {
            return Err(context("cannot verify file attributes", e));
        }
    }
    Ok(())
}

// 지정한 파일 디스크립터가 WSL2 9p(drvfs) 파일시스템 위에 있는지 판별합니다.
fn is_v9fs(file: &File) -> bool {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs는 성공 시 stat을 초기화합니다.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return false;
    }
    unsafe { stat.assume_init() }.f_type as libc::c_long == V9FS_MAGIC
}

// Windows Docker Desktop WSL2의 9p(drvfs) 마운트에서 호스트 기존 파일은
// 기본 가상 소유자(0:0)로 보이고 컨테이너 프로세스(65532:65532)가 생성한
// 스테이징 파일은 프로세스 소유자로 표시되므로, 9p 마운트의 해당 조건에 한해
// 소유자 불일치를 허용합니다. 일반 Linux 파일시스템의 소유자 보호는 유지합니다.
fn is_drvfs_default_owner(stage: &File, stage_meta: &Metadata, source: &Metadata) -> bool {
    if source.uid() != 0 || source.gid() != 0 {
        return false;
    }
    // SAFETY: geteuid/getegid는 부작용 없는 단순 조회 시스템 콜입니다.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    stage_meta.uid() == euid && stage_meta.gid() == egid && is_v9fs(stage)
}

// 스테이징 파일의 소유자·권한·확장 속성을 원본 파일 기준으로 검증·보존합니다.
fn preserve_access(stage: &File, source: &Metadata) -> Result<(), String> {
    let m = metadata(stage)?;
    if (m.uid() != source.uid() || m.gid() != source.gid())
        && !is_drvfs_default_owner(stage, &m, source)
    {
        return Err("cannot safely preserve the original owner/group".into());
    }
    simple_attributes(stage)?;
    let wanted = source.mode() & 0o777;
    if m.mode() & 0o7777 != wanted {
        // SAFETY: operate only on our freshly created, pinned staging fd.
        let rc = unsafe { libc::fchmod(stage.as_raw_fd(), wanted as libc::mode_t) };
        let error = if rc != 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        if metadata(stage)?.mode() & 0o7777 != wanted {
            return Err(error
                .map(|e| context("cannot preserve original file mode", e))
                .unwrap_or_else(|| "filesystem cannot preserve the original file mode".into()));
        }
    }
    simple_attributes(stage)?;
    Ok(())
}

/// 워크스페이스 내부 경로 컴포넌트로 안전한 일반 파일/폴더명인지 검증합니다.
/// `.agents`, `.tools`, `.gitignore` 등 일반 점(`.`) 경로는 허용하되,
/// 상위 탐색(`.`/`..`), 내부 임시 스테이징 파일, `.mcp-trash`, `.mcp-lock`, Windows 예약어는 차단합니다.
fn portable_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_NAME
        || name == "."
        || name == ".."
        || name == ".mcp-trash"
        || name == ".mcp-lock"
        || name.starts_with(".workspace-mcp-stage-")
        || name.ends_with(['.', ' '])
        || name.chars().any(|c| {
            c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
        || name
            .as_bytes()
            .windows(2)
            .any(|p| p[0] == b'~' && p[1].is_ascii_digit())
    {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$" | "CONIN$" | "CONOUT$"
    ) {
        return false;
    }
    let port = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    !port.is_some_and(|n| {
        matches!(
            n,
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )
    })
}

fn relative(path: &str, list_root: bool) -> Result<CString, String> {
    if list_root && (path.is_empty() || path == ".") {
        return Ok(c".".into());
    }
    if path.len() > MAX_PATH || !path.split('/').all(portable_name) {
        return Err("invalid workspace path: use ordinary relative components separated by /, not '.', '..', reserved or internal names".into());
    }
    CString::new(path).map_err(|_| "invalid workspace path".into())
}

// Reopen only a numeric fd generated here. No caller bytes can reach /proc.
fn reopen(proc_fds: &File, pin: &File, access: libc::c_int) -> Result<File, String> {
    let fd_name = CString::new(pin.as_raw_fd().to_string()).expect("decimal fd is NUL-free");
    let flags = access | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY;
    // SAFETY: proc_fds is a pinned, verified procfs directory and pin stays live.
    let fd = unsafe { libc::openat(proc_fds.as_raw_fd(), fd_name.as_ptr(), flags) };
    if fd < 0 {
        return Err(context(
            "cannot access pinned entry",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: openat returned a new descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    if !identity(&metadata(pin)?, &metadata(&file)?) {
        return Err("pinned entry identity mismatch".into());
    }
    Ok(file)
}

fn named(dir: RawFd, name: &CStr, expected: &Metadata) -> Result<bool, String> {
    match scoped(dir, name, PIN) {
        Ok(f) => Ok(identity(&metadata(&f)?, expected)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(context("cannot recheck entry", e)),
    }
}

impl FileAccess {
    pub fn open(root: &Path, writable: bool) -> Result<Self, String> {
        if root.as_os_str().is_empty()
            || root == Path::new("/")
            || root.components().any(|c| c == Component::ParentDir)
        {
            return Err(
                "select a dedicated workspace directory, not a filesystem root or parent traversal"
                    .into(),
            );
        }
        let root_path =
            CString::new(root.as_os_str().as_bytes()).map_err(|_| "invalid configured root")?;
        // An intentional mount can be the workspace root. Crossings are forbidden
        // *below* it. The operator-supplied root itself cannot use a symlink.
        let root = open2(
            libc::AT_FDCWD,
            &root_path,
            PIN_DIR,
            0,
            NO_MAGICLINKS | NO_SYMLINKS,
        )
        .map_err(|e| {
            context(
                "cannot pin workspace (Linux openat2 and a real directory are required)",
                e,
            )
        })?;
        let system_root = open2(
            libc::AT_FDCWD,
            c"/",
            PIN_DIR,
            0,
            NO_MAGICLINKS | NO_SYMLINKS,
        )
        .map_err(|e| context("cannot verify configured root", e))?;
        if identity(&metadata(&root)?, &metadata(&system_root)?) {
            return Err("the filesystem root is not a workspace".into());
        }
        scoped(root.as_raw_fd(), c".", PIN_DIR)
            .map_err(|e| context("strict openat2 confinement unavailable", e))?;
        let proc_path =
            CString::new(format!("/proc/{}/fd", std::process::id())).expect("numeric pid");
        let proc_fds = open2(
            libc::AT_FDCWD,
            &proc_path,
            PIN_DIR,
            0,
            NO_MAGICLINKS | NO_SYMLINKS,
        )
        .map_err(|e| context("cannot pin the process's procfs descriptor directory", e))?;
        let mut stat = MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: fstatfs initializes stat on success.
        if unsafe { libc::fstatfs(proc_fds.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(context("cannot verify procfs", io::Error::last_os_error()));
        }
        if unsafe { stat.assume_init() }.f_type as libc::c_long != PROC_SUPER_MAGIC {
            return Err("trusted procfs is required".into());
        }
        // Verify the pinned procfs table corresponds to this process's own fds.
        reopen(&proc_fds, &root, libc::O_PATH | libc::O_DIRECTORY)?;
        Ok(Self {
            root,
            proc_fds,
            writable,
        })
    }

    /// Sorted immediate names; never recurse or follow. Oversized directories
    /// fail as a whole, including when hidden entries account for the excess.
    pub fn list(&self, path: &str) -> Result<Vec<String>, String> {
        let rel = relative(path, true)?;
        let dir = scoped(
            self.root.as_raw_fd(),
            &rel,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
        .map_err(|e| context("cannot list directory", e))?;
        let mut entries = DirStream::new(dir).map_err(|e| context("cannot read directory", e))?;
        let mut total = 0;
        let mut names = Vec::new();
        while let Some(bytes) = entries
            .next()
            .map_err(|e| context("directory read failed", e))?
        {
            if bytes == b"." || bytes == b".." {
                continue;
            }
            total += 1;
            if total > MAX_ENTRIES {
                return Err("directory exceeds scan limit (256 entries)".into());
            }
            let Ok(name) = std::str::from_utf8(&bytes) else {
                continue;
            };
            if !portable_name(name) {
                continue;
            }
            let entry = CString::new(name).expect("portable name is NUL-free");
            let item = match scoped(entries.fd(), &entry, PIN) {
                Ok(f) => f,
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EXDEV | libc::ELOOP | libc::ENOENT | libc::ESTALE)
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(context("cannot safely inspect directory entry", e)),
            };
            let m = metadata(&item)?;
            if m.is_dir() || regular(&m).is_ok() {
                names.push(name.to_owned());
            }
        }
        names.sort_unstable();
        Ok(names)
    }

    pub fn read(&self, path: &str) -> Result<String, String> {
        let rel = relative(path, false)?;
        let pin = scoped(self.root.as_raw_fd(), &rel, PIN)
            .map_err(|e| context("cannot locate file", e))?;
        let (text, after) = self.read_pinned(&pin)?;
        if !named(self.root.as_raw_fd(), &rel, &after)? {
            return Err("file changed while reading".into());
        }
        Ok(text)
    }

    /// 1-기반 줄 범위(`start_line..=end_line`)를 지정해 최대 2 MiB UTF-8 파일의 필요한 구간만 읽습니다.
    /// 범위를 지정하지 않으면 기존 `read()`(64 KiB 제한)와 동일하게 동작합니다.
    pub fn read_range(
        &self,
        path: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> Result<String, String> {
        if start_line.is_none() && end_line.is_none() {
            return self.read(path);
        }
        let start = start_line.unwrap_or(1);
        if start == 0 {
            return Err("'start_line' must be >= 1".into());
        }
        if let Some(end) = end_line {
            if end < start {
                return Err("'end_line' must be >= 'start_line'".into());
            }
        }
        let rel = relative(path, false)?;
        let pin = scoped(self.root.as_raw_fd(), &rel, PIN)
            .map_err(|e| context("cannot locate file", e))?;
        let (text, after) = self.read_pinned_bounded(&pin, MAX_RANGE_FILE_BYTES)?;
        if !named(self.root.as_raw_fd(), &rel, &after)? {
            return Err("file changed while reading".into());
        }
        let lines: Vec<&str> = text.lines().collect();
        let total = lines.len();
        if start > total {
            return Ok(format!("(file has {total} lines; requested start_line {start})"));
        }
        let end = end_line.unwrap_or(total).min(total);
        let mut out = String::new();
        for (idx, line) in lines[start - 1..end].iter().enumerate() {
            let chunk = format!("{}: {}\n", start + idx, line);
            if out.len() + chunk.len() > MAX_BYTES {
                out.push_str(&format!(
                    "... (truncated at {MAX_BYTES} bytes; total {total} lines)\n"
                ));
                break;
            }
            out.push_str(&chunk);
        }
        Ok(out)
    }

    fn read_pinned(&self, pin: &File) -> Result<(String, Metadata), String> {
        self.read_pinned_bounded(pin, MAX_BYTES)
    }

    /// 지정된 최대 바이트(`limit`) 이내의 UTF-8 일반 파일을 race-safe하게 읽습니다.
    fn read_pinned_bounded(
        &self,
        pin: &File,
        limit: usize,
    ) -> Result<(String, Metadata), String> {
        let m = metadata(pin)?;
        regular(&m)?;
        if m.len() > limit as u64 {
            return Err(format!("file exceeds {limit}-byte limit"));
        }
        let file = reopen(&self.proc_fds, pin, libc::O_RDONLY)?;
        let before = metadata(&file)?;
        regular(&before)?;
        if before.len() > limit as u64 {
            return Err(format!("file exceeds {limit}-byte limit"));
        }
        let mut bytes = Vec::new();
        (&file)
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| context("cannot read file", e))?;
        if bytes.len() > limit {
            return Err(format!("file exceeds {limit}-byte limit"));
        }
        let after = metadata(&file)?;
        regular(&after)?;
        if !unchanged(&before, &after) || bytes.len() as u64 != after.len() {
            return Err("file changed while reading".into());
        }
        if bytes.contains(&0) {
            return Err("not a text file (NUL byte)".into());
        }
        let text = String::from_utf8(bytes).map_err(|_| "file is not UTF-8 text".to_owned())?;
        Ok((text, after))
    }

    pub fn write(&self, path: &str, content: &str, replace: bool) -> Result<(), String> {
        self.write_bounded(path, content, replace, MAX_BYTES)
    }

    /// 최대 2 MiB 바이너리 바이트를 안전하게 스테이징·원자적 교체로 저장합니다(`workspace_upload` inline용).
    pub fn write_binary(&self, path: &str, bytes: &[u8], replace: bool) -> Result<(), String> {
        if bytes.len() > MAX_ARCHIVE_INLINE_GZ_BYTES {
            return Err(format!(
                "binary payload exceeds {MAX_ARCHIVE_INLINE_GZ_BYTES}-byte inline limit; use delivery='url' for up to 1 GiB"
            ));
        }
        self.publish_binary(path, &mut io::Cursor::new(bytes), replace)
    }

    /// 인라인 입력과 롤백 백업을 동일한 경로 검증과 스테이징 절차로 저장합니다.
    fn publish_binary(
        &self,
        path: &str,
        source: &mut (impl Read + io::Seek),
        replace: bool,
    ) -> Result<(), String> {
        if !self.writable {
            return Err("workspace is read-only".into());
        }
        relative(path, false)?;
        let (parent_path, leaf) = path.rsplit_once('/').unwrap_or((".", path));
        let parent_rel = CString::new(parent_path).expect("validated path");
        let leaf = CString::new(leaf).expect("validated path");
        let parent = scoped(self.root.as_raw_fd(), &parent_rel, PIN_DIR)
            .map_err(|e| context("cannot open parent directory", e))?;
        let pfd = parent.as_raw_fd();
        let mut old = match scoped(pfd, &leaf, PIN) {
            Ok(_) if !replace => {
                return Err("create requires a new filename; entry already exists".into())
            }
            Ok(pin) => {
                let m = metadata(&pin)?;
                replaceable(&m)?;
                let permission = reopen(&self.proc_fds, &pin, libc::O_WRONLY)?;
                replaceable(&metadata(&permission)?)?;
                simple_attributes(&permission)?;
                Some((pin, m, permission))
            }
            Err(e) if !replace && e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(context("cannot locate existing target", e)),
        };

        let mut stage = Stage::new(&parent)?;
        regular(&metadata(&stage.file)?)?;
        io::copy(source, &mut stage.file)
            .map_err(|e| context("cannot write staging file", e))?;
        if let Some((_, m, _)) = &old {
            preserve_access(&stage.file, m)?;
        }
        stage
            .file
            .sync_data()
            .map_err(|e| context("cannot flush staging file", e))?;
        let ready = metadata(&stage.file)?;
        regular(&ready)?;
        let flags = if replace {
            libc::RENAME_EXCHANGE
        } else {
            libc::RENAME_NOREPLACE
        };
        if let Err(e) = rename2(pfd, &stage.name, &leaf, flags) {
            if !unsupported(&e) {
                return Err(context("atomic binary commit refused", e));
            }
            if let Some((_, _, permission)) = old.take() {
                let stage_name = stage.name.clone();
                if is_v9fs(&stage.file) {
                    stage.armed = false;
                    drop(stage);
                    drop(permission);
                    let rc = unsafe { libc::renameat(pfd, stage_name.as_ptr(), pfd, leaf.as_ptr()) };
                    if rc != 0 {
                        let err = io::Error::last_os_error();
                        let _ = unsafe { libc::unlinkat(pfd, stage_name.as_ptr(), 0) };
                        return Err(context("compatible binary replacement refused", err));
                    }
                    return Ok(());
                }
                let rc = unsafe { libc::renameat(pfd, stage_name.as_ptr(), pfd, leaf.as_ptr()) };
                if rc != 0 {
                    return Err(context(
                        "compatible binary replacement refused",
                        io::Error::last_os_error(),
                    ));
                }
                stage.armed = false;
                return Ok(());
            }
            // create 폴백: O_EXCL로 새 파일 생성 후 바이너리 기록
            source.rewind().map_err(|e| context("cannot rewind binary input", e))?;
            let mut fresh = open2(pfd, &leaf, NEW_FLAGS, 0o600, SCOPED)
                .map_err(|e| context("exclusive binary creation refused", e))?;
            io::copy(source, &mut fresh)
                .map_err(|e| context("binary write failed", e))?;
            fresh
                .sync_data()
                .map_err(|e| context("binary flush failed", e))?;
            return Ok(());
        }
        stage.armed = false;
        if let Some((_, prior, _)) = old {
            let _ = stage.unlink_if_same(&prior);
        }
        Ok(())
    }

    /// 기존 UTF-8 파일(최대 2 MiB)에서 정확히 1회 일치하는 `old_text`를 `new_text`로 부분 치환합니다.
    /// 내부 커밋은 `write_bounded`의 원자적 스테이징·교체 경로를 그대로 재사용합니다.
    pub fn patch(&self, path: &str, old_text: &str, new_text: &str) -> Result<String, String> {
        if !self.writable {
            return Err("workspace is read-only".into());
        }
        if old_text.is_empty() {
            return Err("'old_text' must not be empty".into());
        }
        if old_text.len() > MAX_BYTES || new_text.len() > MAX_BYTES {
            return Err(format!("patch text exceeds {MAX_BYTES}-byte limit"));
        }
        if old_text.contains('\0') || new_text.contains('\0') {
            return Err("text content must not contain NUL".into());
        }
        let rel = relative(path, false)?;
        let pin = scoped(self.root.as_raw_fd(), &rel, PIN)
            .map_err(|e| context("cannot locate target file", e))?;
        let (original, _) = self.read_pinned_bounded(&pin, MAX_RANGE_FILE_BYTES)?;
        let count = original.matches(old_text).count();
        if count == 0 {
            return Err("old_text not found in file".into());
        }
        if count > 1 {
            return Err(format!(
                "old_text matched {count} times; provide more surrounding context so it matches once"
            ));
        }
        let updated = original.replacen(old_text, new_text, 1);
        if updated.len() > MAX_RANGE_FILE_BYTES {
            return Err(format!(
                "patched file exceeds {MAX_RANGE_FILE_BYTES}-byte limit"
            ));
        }
        self.write_bounded(path, &updated, true, MAX_RANGE_FILE_BYTES)?;
        Ok(format!(
            "File patched ({} -> {} bytes).",
            original.len(),
            updated.len()
        ))
    }

    /// 워크스페이스 내부에 새 하위 디렉터리(중간 경로 포함)를 `openat2(SCOPED)` 경계 안에서 생성합니다.
    pub fn mkdir(&self, path: &str) -> Result<(), String> {
        if !self.writable {
            return Err("workspace is read-only".into());
        }
        relative(path, false)?;
        let mut current = scoped(self.root.as_raw_fd(), c".", PIN_DIR)
            .map_err(|e| context("cannot pin workspace root", e))?;
        for part in path.split('/') {
            let c_part = CString::new(part).expect("validated path");
            // SAFETY: current는 고정된 디렉터리 fd이며 c_part는 검증된 단일 컴포넌트입니다.
            let rc = unsafe { libc::mkdirat(current.as_raw_fd(), c_part.as_ptr(), 0o700) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::AlreadyExists {
                    return Err(context("cannot create directory", err));
                }
            }
            // 생성 직후 심볼릭 링크/일반 파일이 아닌 실제 디렉터리인지 SCOPED+PIN_DIR로 재고정합니다.
            current = scoped(current.as_raw_fd(), &c_part, PIN_DIR)
                .map_err(|e| context("cannot verify created directory", e))?;
        }
        Ok(())
    }

    fn write_bounded(
        &self,
        path: &str,
        content: &str,
        replace: bool,
        max_bytes: usize,
    ) -> Result<(), String> {
        if !self.writable {
            return Err("workspace is read-only".into());
        }
        relative(path, false)?;
        if content.len() > max_bytes {
            return Err(format!("content exceeds {max_bytes}-byte limit"));
        }
        if content.as_bytes().contains(&0) {
            return Err("text content must not contain NUL".into());
        }
        let (parent_path, leaf) = path.rsplit_once('/').unwrap_or((".", path));
        let parent_rel = CString::new(parent_path).expect("validated path");
        let leaf = CString::new(leaf).expect("validated path");
        let parent = scoped(self.root.as_raw_fd(), &parent_rel, PIN_DIR)
            .map_err(|e| context("cannot open parent directory", e))?;
        let pfd = parent.as_raw_fd();
        let mut old = match scoped(pfd, &leaf, PIN) {
            Ok(_) if !replace => {
                return Err("create requires a new filename; entry already exists".into())
            }
            Ok(pin) => {
                replaceable(&metadata(&pin)?)?;
                // Refuse to destroy a binary, an oversized file, or a file we
                // cannot read to verify it is ordinary bounded UTF-8 text.
                let (_, m) = self.read_pinned_bounded(&pin, max_bytes)?;
                // Check kernel write permissions to the exact target. Never
                // truncate it, including in the event another hardlink exists.
                let permission = reopen(&self.proc_fds, &pin, libc::O_WRONLY)?;
                replaceable(&metadata(&permission)?)?;
                simple_attributes(&permission)?;
                Some((pin, m, permission))
            }
            Err(e) if !replace && e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(context("cannot locate existing target", e)),
        };

        let mut stage = Stage::new(&parent)?;
        regular(&metadata(&stage.file)?)?;
        stage
            .file
            .write_all(content.as_bytes())
            .map_err(|e| context("cannot write staging file", e))?;
        if let Some((_, m, _)) = &old {
            preserve_access(&stage.file, m)?;
        }
        stage
            .file
            .sync_data()
            .map_err(|e| context("cannot flush staging file", e))?;
        let ready = metadata(&stage.file)?;
        regular(&ready)?;
        let validate = || -> Result<(), String> {
            regular(&metadata(&stage.file)?)?;
            if ready.len() != content.len() as u64
                || !named(pfd, &stage.name, &ready)?
                || !named(self.root.as_raw_fd(), &parent_rel, &metadata(&parent)?)?
            {
                return Err("workspace changed during write preparation".into());
            }
            if let Some((pin, initial, permission)) = &old {
                simple_attributes(permission)?;
                let current = metadata(pin)?;
                replaceable(&current)?;
                if !unchanged(initial, &current) || !named(pfd, &leaf, initial)? {
                    return Err("target changed during write preparation".into());
                }
            }
            Ok(())
        };
        validate()?;
        // NOREPLACE cannot clobber; EXCHANGE requires an existing target and
        // never turns replace into create if another process removed it.
        let flags = if replace {
            libc::RENAME_EXCHANGE
        } else {
            libc::RENAME_NOREPLACE
        };
        if let Err(e) = rename2(pfd, &stage.name, &leaf, flags) {
            // The names are different validated siblings, so EINVAL for these
            // fixed flags indicates the filesystem/driver does not accept
            // them. Permission, IO, read-only, conflict, mount and type errors
            // never select the compatibility code.
            if !unsupported(&e) {
                return Err(context("atomic commit refused", e));
            }
            validate()?;
            if let Some((pin, _, permission)) = old.take() {
                // Still stage+rename: never modify an existing inode in place.
                // POSIX rename cannot promise the target *still* exists across
                // a concurrent host unlink. Such a second writer is unsupported.
                let v9fs = is_v9fs(&stage.file);
                if v9fs {
                    // Windows WSL2 9p(drvfs)는 스테이징/대상 파일 핸들이 열린 채
                    // renameat을 수행하면 커밋 직후 대상 조회가 ENOENT를 반환하므로,
                    // 사전 검증 완료 후 renameat 직전에 두 핸들을 닫습니다.
                    let stage_name = stage.name.clone();
                    stage.armed = false;
                    drop(stage);
                    drop(permission);
                    let rc = unsafe { libc::renameat(pfd, stage_name.as_ptr(), pfd, leaf.as_ptr()) };
                    if rc != 0 {
                        let err = io::Error::last_os_error();
                        // 실패 시 남겨진 스테이징 파일을 정리합니다.
                        let _ = unsafe { libc::unlinkat(pfd, stage_name.as_ptr(), 0) };
                        return Err(context("compatible replacement refused", err));
                    }
                    if !named(pfd, &leaf, &ready)? {
                        return Err("replacement published but host identity changed; inspect the workspace before retrying".into());
                    }
                    return Ok(());
                }
                let rc = unsafe { libc::renameat(pfd, stage.name.as_ptr(), pfd, leaf.as_ptr()) };
                if rc != 0 {
                    return Err(context(
                        "compatible replacement refused",
                        io::Error::last_os_error(),
                    ));
                }
                stage.armed = false;
                if !named(pfd, &leaf, &ready)? || metadata(&pin)?.nlink() != 0 {
                    return Err("replacement published but host identity changed; inspect the workspace before retrying".into());
                }
                return Ok(());
            }
            return self.compatible_create(&mut stage, &leaf, content, &ready);
        }
        stage.armed = false; // After publication the old staging pathname is no longer ours.
        if !named(pfd, &leaf, &ready)? {
            return Err(
                "destination changed during commit; inspect the workspace before retrying".into(),
            );
        }
        if let Some((pin, prior, permission)) = old {
            let displaced = scoped(pfd, &stage.name, PIN)
                .map_err(|e| context("replacement published; cannot inspect displaced entry", e))?;
            let occupant = metadata(&displaced)?;
            if !identity(&occupant, &prior)
                || replaceable(&metadata(&pin)?).is_err()
                || occupant.mode() != prior.mode()
                || occupant.uid() != prior.uid()
                || occupant.gid() != prior.gid()
                || occupant.len() != prior.len()
                || occupant.mtime() != prior.mtime()
                || occupant.mtime_nsec() != prior.mtime_nsec()
                || simple_attributes(&permission).is_err()
            {
                // A host writer changed the target inside the last syscall
                // window. Only try to restore if both names still match; never
                // unlink an unrelated displaced file. Hostile races cannot be
                // made atomic with this check (see module assumptions).
                if named(pfd, &stage.name, &occupant)?
                    && named(pfd, &leaf, &ready)?
                    && rename2(pfd, &stage.name, &leaf, libc::RENAME_EXCHANGE).is_ok()
                {
                    stage.armed = true;
                }
                return Err("concurrent host modification during commit; inspect the workspace before retrying".into());
            }
            // Internal, generated staging name only. A caller cannot request unlink.
            stage.unlink_if_same(&prior).map_err(|e| {
                format!("replacement published; old staging entry was not cleaned: {e}")
            })?;
        }
        Ok(())
    }
    fn compatible_create(
        &self,
        stage: &mut Stage<'_>,
        leaf: &CStr,
        content: &str,
        ready: &Metadata,
    ) -> Result<(), String> {
        let dir = stage.parent.as_raw_fd();
        // Publish the complete pinned inode with an exclusive hardlink when
        // available; like O_EXCL, linkat fails on *any* existing destination.
        match link_pinned(&self.proc_fds, &stage.file, dir, leaf) {
            Ok(()) => {
                if !named(dir, leaf, ready)?
                    || !named(dir, &stage.name, ready)?
                    || metadata(&stage.file)?.nlink() != 2
                {
                    return Err("new file published but identity changed; inspect the workspace before retrying".into());
                }
                stage.unlink_if_same(ready).map_err(|e| {
                    format!("new file published but staging link was not cleaned: {e}")
                })?;
                stage.armed = false;
                regular(&metadata(&stage.file)?)?;
                return Ok(());
            }
            Err(e) if unsupported(&e) => (),
            Err(e) => return Err(context("exclusive file publication refused", e)),
        }
        // For a share supporting neither rename flags nor hardlinks, only a
        // just-created O_EXCL inode is ever opened for writing. The complete
        // bounded payload is already in memory. On an I/O failure we *do not*
        // remove a public pathname that could by then belong to another file.
        let mut fresh = open2(dir, leaf, NEW_FLAGS, 0o600, SCOPED)
            .map_err(|e| context("exclusive file creation refused", e))?;
        let mut fill = || -> Result<(), String> {
            let start = metadata(&fresh)?;
            regular(&start)?;
            if !named(dir, leaf, &start)? {
                return Err("new entry changed".into());
            }
            fresh
                .write_all(content.as_bytes())
                .map_err(|e| context("write failed", e))?;
            fresh.sync_data().map_err(|e| context("flush failed", e))?;
            let end = metadata(&fresh)?;
            regular(&end)?;
            if end.len() != content.len() as u64 || !named(dir, leaf, &end)? {
                return Err("new entry changed".into());
            }
            Ok(())
        };
        // No delete-by-user-name API, even as housekeeping on this branch.
        fill().map_err(|e| format!("a new file may be incomplete; inspect it before retrying: {e}"))
    }

    /// 같은 워크스페이스 내부에서 일반 파일을 다른 경로로 원자적 이동(이름 변경)합니다.
    /// 대상 경로에 파일이 이미 존재하면 덮어쓰지 않고 거부합니다.
    pub fn move_file(&self, from: &str, to: &str) -> Result<(), String> {
        if !self.writable {
            return Err("workspace is read-only".into());
        }
        relative(from, false)?;
        relative(to, false)?;
        if from == to {
            return Err("source and destination paths must differ".into());
        }
        let (src_parent_path, src_leaf_str) = from.rsplit_once('/').unwrap_or((".", from));
        let (dst_parent_path, dst_leaf_str) = to.rsplit_once('/').unwrap_or((".", to));
        let src_parent_rel = CString::new(src_parent_path).expect("validated path");
        let dst_parent_rel = CString::new(dst_parent_path).expect("validated path");
        let src_leaf = CString::new(src_leaf_str).expect("validated path");
        let dst_leaf = CString::new(dst_leaf_str).expect("validated path");

        let src_parent = scoped(self.root.as_raw_fd(), &src_parent_rel, PIN_DIR)
            .map_err(|e| context("cannot open source parent directory", e))?;
        let dst_parent = scoped(self.root.as_raw_fd(), &dst_parent_rel, PIN_DIR)
            .map_err(|e| context("cannot open destination parent directory", e))?;

        self.rename_exclusive(
            &src_parent,
            &src_parent_rel,
            &src_leaf,
            &dst_parent,
            Some(&dst_parent_rel),
            &dst_leaf,
        )
    }

    /// 영구 삭제 대신 워크스페이스 내부 `.mcp-trash` 폴더로 일반 파일을 안전하게 격리 이동합니다.
    /// 반환값은 `.mcp-trash/<생성된 파일명>` 형식의 워크스페이스 상대 경로입니다.
    pub fn trash(&self, path: &str) -> Result<String, String> {
        if !self.writable {
            return Err("workspace is read-only".into());
        }
        relative(path, false)?;
        let (src_parent_path, src_leaf_str) = path.rsplit_once('/').unwrap_or((".", path));
        let src_parent_rel = CString::new(src_parent_path).expect("validated path");
        let src_leaf = CString::new(src_leaf_str).expect("validated path");
        let src_parent = scoped(self.root.as_raw_fd(), &src_parent_rel, PIN_DIR)
            .map_err(|e| context("cannot open source parent directory", e))?;

        let trash_dir = self.open_or_create_trash_dir()?;
        let base = trash_base_name(path);
        for attempt in 0..8u32 {
            let name = build_trash_entry_name(&base, attempt);
            let dst_leaf = CString::new(name.as_str()).expect("sanitized trash name");
            match self.rename_exclusive(
                &src_parent,
                &src_parent_rel,
                &src_leaf,
                &trash_dir,
                None,
                &dst_leaf,
            ) {
                Ok(()) => return Ok(format!(".mcp-trash/{name}")),
                Err(e) if e.contains("destination already exists") && attempt < 7 => continue,
                Err(e) => return Err(e),
            }
        }
        Err("could not allocate a unique name in .mcp-trash".into())
    }

    /// 워크스페이스 루트 직속 `.mcp-trash` 디렉터리를 생성하거나 안전하게 고정(pin)합니다.
    /// 심볼릭 링크·마운트 교차를 차단하기 위해 `SCOPED` + `PIN_DIR`로 검증합니다.
    fn open_or_create_trash_dir(&self) -> Result<File, String> {
        // SAFETY: root는 고정된 디렉터리 fd이며 상수 리터럴은 NUL 종료 문자열입니다.
        let rc = unsafe { libc::mkdirat(self.root.as_raw_fd(), c".mcp-trash".as_ptr(), 0o700) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::AlreadyExists {
                return Err(context("cannot create .mcp-trash directory", err));
            }
        }
        scoped(self.root.as_raw_fd(), c".mcp-trash", PIN_DIR)
            .map_err(|e| context("cannot open .mcp-trash directory safely", e))
    }

    /// 일반 파일 하나를 대상 위치로 덮어쓰기 없이 이동합니다.
    /// Linux `renameat2(RENAME_NOREPLACE)`를 우선 사용하고, 미지원(WSL2 9p 등) 시
    /// 대상 부재·원본 불변성을 재검증한 뒤 `renameat`으로 폴백합니다.
    fn rename_exclusive(
        &self,
        src_parent: &File,
        src_parent_rel: &CStr,
        src_leaf: &CStr,
        dst_parent: &File,
        dst_parent_rel: Option<&CStr>,
        dst_leaf: &CStr,
    ) -> Result<(), String> {
        let src_pfd = src_parent.as_raw_fd();
        let dst_pfd = dst_parent.as_raw_fd();

        // 원본을 pin하고 일반 파일·쓰기 가능·단순 속성 여부를 검증합니다.
        let src_pin =
            scoped(src_pfd, src_leaf, PIN).map_err(|e| context("cannot locate source file", e))?;
        let initial = metadata(&src_pin)?;
        replaceable(&initial)?;
        let permission = reopen(&self.proc_fds, &src_pin, libc::O_WRONLY)?;
        replaceable(&metadata(&permission)?)?;
        simple_attributes(&permission)?;

        // 대상이 이미 존재하면 덮어쓰지 않고 즉시 거부합니다.
        match scoped(dst_pfd, dst_leaf, PIN) {
            Ok(_) => return Err("destination already exists".into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(context("cannot inspect destination", e)),
        }

        let validate = || -> Result<(), String> {
            let current = metadata(&src_pin)?;
            replaceable(&current)?;
            simple_attributes(&permission)?;
            if !unchanged(&initial, &current)
                || !named(src_pfd, src_leaf, &initial)?
                || !named(self.root.as_raw_fd(), src_parent_rel, &metadata(src_parent)?)?
            {
                return Err("source changed during move preparation".into());
            }
            if let Some(rel) = dst_parent_rel {
                if !named(self.root.as_raw_fd(), rel, &metadata(dst_parent)?)? {
                    return Err("destination directory changed during move preparation".into());
                }
            }
            match scoped(dst_pfd, dst_leaf, PIN) {
                Ok(_) => Err("destination already exists".into()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(context("cannot recheck destination", e)),
            }
        };

        validate()?;
        if let Err(e) = rename2_at(src_pfd, src_leaf, dst_pfd, dst_leaf, libc::RENAME_NOREPLACE) {
            if e.kind() == io::ErrorKind::AlreadyExists {
                return Err("destination already exists".into());
            }
            if !unsupported(&e) {
                return Err(context("atomic move refused", e));
            }
            validate()?;
            // WSL2 9p(drvfs)에서는 원본 파일의 O_PATH/O_WRONLY 핸들이 열린 채
            // renameat 호출 시 NTFS 공유 잠금으로 이동 직후 조회가 ENOENT를 반환하므로
            // 사전 검증 완료 직후 두 핸들을 모두 닫고 renameat을 수행합니다.
            if is_v9fs(&src_pin) {
                drop(permission);
                drop(src_pin);
            }
            // SAFETY: 두 부모 디렉터리 fd와 CStr 경로가 모두 유효합니다.
            let rc = unsafe { libc::renameat(src_pfd, src_leaf.as_ptr(), dst_pfd, dst_leaf.as_ptr()) };
            if rc != 0 {
                return Err(context("compatible move refused", io::Error::last_os_error()));
            }
        }
        if !named(dst_pfd, dst_leaf, &initial)? {
            return Err("file moved but destination identity changed; inspect the workspace".into());
        }
        Ok(())
    }

    /// 워크스페이스(또는 하위 경로)의 재귀적 파일·폴더 트리를 크기와 함께 반환합니다.
    /// `include_ignored`가 `false`이면 대용량 빌드/캐시 폴더와 루트 `.gitignore` 항목을 생략합니다.
    pub fn tree(&self, path: &str, max_depth: usize, include_ignored: bool) -> Result<String, String> {
        let rel = relative(path, true)?;
        let depth_limit = max_depth.clamp(1, MAX_TREE_DEPTH);
        let root_dir = scoped(
            self.root.as_raw_fd(),
            &rel,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
        .map_err(|e| context("cannot open directory for tree", e))?;
        let ignore = if include_ignored {
            GitIgnore::default()
        } else {
            self.load_gitignore()
        };
        let mut lines = Vec::new();
        let mut truncated = false;
        self.walk_tree(
            &root_dir,
            "",
            0,
            depth_limit,
            include_ignored,
            &ignore,
            &mut lines,
            &mut truncated,
        )?;
        if truncated {
            lines.push(format!("... (truncated at {MAX_TREE_ENTRIES} entries)"));
        }
        Ok(lines.join("\n"))
    }

    /// `openat2(SCOPED)` 기반으로 디렉터리를 안전하게 재귀 순회하며 트리 항목을 수집합니다.
    #[allow(clippy::too_many_arguments)]
    fn walk_tree(
        &self,
        dir: &File,
        prefix: &str,
        depth: usize,
        max_depth: usize,
        include_ignored: bool,
        ignore: &GitIgnore,
        lines: &mut Vec<String>,
        truncated: &mut bool,
    ) -> Result<(), String> {
        let names = read_sorted_portable_names(dir)?;
        for name in names {
            if lines.len() >= MAX_TREE_ENTRIES {
                *truncated = true;
                return Ok(());
            }
            let c_name = CString::new(name.as_str()).expect("portable name");
            let item = match scoped(dir.as_raw_fd(), &c_name, PIN) {
                Ok(f) => f,
                Err(_) => continue,
            };
            let Ok(m) = metadata(&item) else { continue };
            let rel_entry = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if m.is_dir() {
                let skipped = is_always_protected_dir(&name)
                    || (!include_ignored
                        && (is_default_ignored_dir(&name)
                            || ignore.is_ignored(&rel_entry, &name, true)));
                if skipped {
                    lines.push(format!("{rel_entry}/ (skipped)"));
                    continue;
                }
                lines.push(format!("{rel_entry}/"));
                if depth + 1 < max_depth {
                    if let Ok(sub) = scoped(
                        dir.as_raw_fd(),
                        &c_name,
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                    ) {
                        self.walk_tree(
                            &sub,
                            &rel_entry,
                            depth + 1,
                            max_depth,
                            include_ignored,
                            ignore,
                            lines,
                            truncated,
                        )?;
                    }
                }
            } else if regular(&m).is_ok() {
                if !include_ignored && ignore.is_ignored(&rel_entry, &name, false) {
                    continue;
                }
                lines.push(format!("{rel_entry} ({} B)", m.len()));
            }
        }
        Ok(())
    }

    /// 워크스페이스 전체(또는 하위 경로)의 UTF-8 텍스트 파일에서 대소문자 무시 부분 문자열을 검색합니다.
    pub fn search(&self, query: &str, path: &str) -> Result<String, String> {
        if query.is_empty() || query.len() > 256 {
            return Err("query must be 1..=256 bytes".into());
        }
        let rel = relative(path, true)?;
        let root_dir = scoped(
            self.root.as_raw_fd(),
            &rel,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
        .map_err(|e| context("cannot open directory for search", e))?;
        let ignore = self.load_gitignore();
        let needle = query.to_ascii_lowercase();
        let mut matches = Vec::new();
        let mut scanned_files = 0usize;
        let mut truncated = false;
        self.walk_search(
            &root_dir,
            "",
            0,
            &needle,
            &ignore,
            &mut matches,
            &mut scanned_files,
            &mut truncated,
        )?;
        if matches.is_empty() {
            return Ok(format!("No matches for '{query}' (scanned {scanned_files} files)."));
        }
        if truncated {
            matches.push(format!(
                "... (truncated at {} matches / {} files)",
                MAX_SEARCH_MATCHES, MAX_SEARCH_FILES
            ));
        }
        Ok(matches.join("\n"))
    }

    /// 검색 대상 텍스트 파일을 재귀 순회하며 매칭된 줄을 수집합니다.
    #[allow(clippy::too_many_arguments)]
    fn walk_search(
        &self,
        dir: &File,
        prefix: &str,
        depth: usize,
        needle_lower: &str,
        ignore: &GitIgnore,
        matches: &mut Vec<String>,
        scanned_files: &mut usize,
        truncated: &mut bool,
    ) -> Result<(), String> {
        if depth > MAX_TREE_DEPTH {
            return Ok(());
        }
        let names = read_sorted_portable_names(dir)?;
        for name in names {
            if matches.len() >= MAX_SEARCH_MATCHES || *scanned_files >= MAX_SEARCH_FILES {
                *truncated = true;
                return Ok(());
            }
            let c_name = CString::new(name.as_str()).expect("portable name");
            let item = match scoped(dir.as_raw_fd(), &c_name, PIN) {
                Ok(f) => f,
                Err(_) => continue,
            };
            let Ok(m) = metadata(&item) else { continue };
            let rel_entry = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if m.is_dir() {
                if is_default_ignored_dir(&name) || ignore.is_ignored(&rel_entry, &name, true) {
                    continue;
                }
                if let Ok(sub) = scoped(
                    dir.as_raw_fd(),
                    &c_name,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                ) {
                    self.walk_search(
                        &sub,
                        &rel_entry,
                        depth + 1,
                        needle_lower,
                        ignore,
                        matches,
                        scanned_files,
                        truncated,
                    )?;
                }
            } else if regular(&m).is_ok() && m.len() <= MAX_BYTES as u64 {
                if ignore.is_ignored(&rel_entry, &name, false) {
                    continue;
                }
                *scanned_files += 1;
                if let Ok((text, _)) = self.read_pinned(&item) {
                    for (idx, line) in text.lines().enumerate() {
                        if line.to_ascii_lowercase().contains(needle_lower) {
                            let snippet: String = line.trim().chars().take(160).collect();
                            matches.push(format!("{rel_entry}:{}: {snippet}", idx + 1));
                            if matches.len() >= MAX_SEARCH_MATCHES {
                                *truncated = true;
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// 워크스페이스(또는 하위 경로)의 일반 파일들을 POSIX ustar `.tar.gz`로 압축해 반환합니다.
    /// 반환값은 `(gz_bytes, file_count, total_raw_bytes)`입니다.
    pub fn archive_tar_gz(&self, path: &str, include_ignored: bool) -> Result<(Vec<u8>, usize, usize), String> {
        let rel = relative(path, true)?;
        let root_dir = scoped(
            self.root.as_raw_fd(),
            &rel,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
        .map_err(|e| context("cannot open directory for archive", e))?;
        let ignore = if include_ignored {
            GitIgnore::default()
        } else {
            self.load_gitignore()
        };
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut file_count = 0usize;
        let mut total_raw = 0usize;
        self.walk_archive(
            &root_dir,
            "",
            0,
            include_ignored,
            &ignore,
            &mut encoder,
            &mut file_count,
            &mut total_raw,
        )?;
        // POSIX tar 종료 블록(512바이트 0패딩 2개)을 기록합니다.
        encoder
            .write_all(&[0u8; 1024])
            .map_err(|e| context("cannot finalize tar archive", e))?;
        let gz = encoder
            .finish()
            .map_err(|e| context("cannot finish gzip stream", e))?;
        if gz.len() > MAX_ARCHIVE_GZ_BYTES {
            return Err(format!(
                "compressed archive ({} bytes) exceeds {} bytes limit; narrow 'path' to a smaller subdirectory",
                gz.len(),
                MAX_ARCHIVE_GZ_BYTES
            ));
        }
        Ok((gz, file_count, total_raw))
    }

    /// 압축 대상 일반 파일을 `openat2(SCOPED)`로 안전하게 순회하며 tar 엔트리를 기록합니다.
    #[allow(clippy::too_many_arguments)]
    fn walk_archive(
        &self,
        dir: &File,
        prefix: &str,
        depth: usize,
        include_ignored: bool,
        ignore: &GitIgnore,
        out: &mut impl Write,
        file_count: &mut usize,
        total_raw: &mut usize,
    ) -> Result<(), String> {
        if depth > MAX_TREE_DEPTH {
            return Ok(());
        }
        let names = read_sorted_portable_names(dir)?;
        for name in names {
            let c_name = CString::new(name.as_str()).expect("portable name");
            let item = match scoped(dir.as_raw_fd(), &c_name, PIN) {
                Ok(f) => f,
                Err(_) => continue,
            };
            let Ok(m) = metadata(&item) else { continue };
            let rel_entry = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if m.is_dir() {
                if is_always_protected_dir(&name)
                    || (!include_ignored
                        && (is_default_ignored_dir(&name)
                            || ignore.is_ignored(&rel_entry, &name, true)))
                {
                    continue;
                }
                if let Ok(sub) = scoped(
                    dir.as_raw_fd(),
                    &c_name,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                ) {
                    self.walk_archive(
                        &sub,
                        &rel_entry,
                        depth + 1,
                        include_ignored,
                        ignore,
                        out,
                        file_count,
                        total_raw,
                    )?;
                }
            } else if regular(&m).is_ok() {
                if !include_ignored && ignore.is_ignored(&rel_entry, &name, false) {
                    continue;
                }
                let len = m.len() as usize;
                if *file_count >= MAX_ARCHIVE_FILES || *total_raw + len > MAX_ARCHIVE_RAW_BYTES {
                    return Err(format!(
                        "archive budget exceeded (max {MAX_ARCHIVE_FILES} files or {MAX_ARCHIVE_RAW_BYTES} raw bytes); narrow 'path' to a subdirectory"
                    ));
                }
                let file = reopen(&self.proc_fds, &item, libc::O_RDONLY)?;
                let mut data = Vec::with_capacity(len.min(64 * 1024));
                (&file)
                    .take((MAX_ARCHIVE_RAW_BYTES - *total_raw + 1) as u64)
                    .read_to_end(&mut data)
                    .map_err(|e| context("cannot read file for archive", e))?;
                if *total_raw + data.len() > MAX_ARCHIVE_RAW_BYTES {
                    return Err("archive raw size limit exceeded".into());
                }
                write_ustar_entry(out, &rel_entry, &data, m.mode() & 0o777)?;
                *file_count += 1;
                *total_raw += data.len();
            }
        }
        Ok(())
    }

    /// 워크스페이스 루트의 `.gitignore`를 읽어 필터 규칙을 구성합니다(없거나 읽기 실패 시 빈 규칙).
    /// shortcut: 루트 `.gitignore`만 지원하며 하위 폴더별 `.gitignore`가 필요할 때 확장합니다.
    fn load_gitignore(&self) -> GitIgnore {
        let Ok(pin) = scoped(self.root.as_raw_fd(), c".gitignore", PIN) else {
            return GitIgnore::default();
        };
        match self.read_pinned_bounded(&pin, MAX_GITIGNORE_BYTES) {
            Ok((text, _)) => GitIgnore::parse(&text),
            Err(_) => GitIgnore::default(),
        }
    }

    /// 단일 일반 파일의 SHA-256 16진수 해시를 스트리밍으로 계산합니다(파일이 없으면 `Ok(None)`).
    pub fn sha256_of_path(&self, path: &str) -> Result<Option<String>, String> {
        let rel = relative(path, false)?;
        let pin = match scoped(self.root.as_raw_fd(), &rel, PIN) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(context("cannot inspect file for hash", e)),
        };
        let (sha, _, _) = self.hash_pinned(&pin)?;
        Ok(Some(sha))
    }

    /// 조건부 쓰기(`expected_sha256`)를 검증합니다. 빈 문자열 `""`은 "파일이 아직 없어야 함"을 의미합니다.
    pub fn check_expected_sha256(&self, path: &str, expected: Option<&str>) -> Result<(), String> {
        let Some(exp) = expected else {
            return Ok(());
        };
        let actual = self.sha256_of_path(path)?;
        if exp.is_empty() {
            if actual.is_some() {
                return Err(format!("conflict on '{path}': expected missing file, but file already exists"));
            }
            return Ok(());
        }
        let exp_norm = exp.trim().to_ascii_lowercase();
        match actual {
            Some(ref cur) if cur == &exp_norm => Ok(()),
            Some(cur) => Err(format!(
                "conflict on '{path}': expected_sha256={exp_norm}, actual={cur}"
            )),
            None => Err(format!(
                "conflict on '{path}': expected_sha256={exp_norm}, actual=missing"
            )),
        }
    }

    /// 고정된 일반 파일 디스크립터에서 64 KiB 스트리밍으로 `(sha256_hex, size, mtime_ms)`를 계산합니다.
    fn hash_pinned(&self, pin: &File) -> Result<(String, u64, u64), String> {
        use sha2::{Digest, Sha256};
        let m = metadata(pin)?;
        regular(&m)?;
        if m.len() > MAX_HASH_FILE_BYTES {
            return Err(format!("file exceeds {MAX_HASH_FILE_BYTES}-byte hash limit"));
        }
        let mut f = reopen(&self.proc_fds, pin, libc::O_RDONLY)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = f.read(&mut buf).map_err(|e| context("cannot hash file", e))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total += n as u64;
            if total > MAX_HASH_FILE_BYTES {
                return Err(format!("file exceeds {MAX_HASH_FILE_BYTES}-byte hash limit"));
            }
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let mtime_ms = (m.mtime().max(0) as u64) * 1000 + (m.mtime_nsec().max(0) as u64) / 1_000_000;
        Ok((hex, total, mtime_ms))
    }

    /// 개별/선별 `paths` 또는 디렉터리 전체의 `{ path, kind, size, mtimeMs, sha256 }` 매니페스트를 반환합니다.
    pub fn hash_manifest(
        &self,
        path: &str,
        paths: Option<&[String]>,
        include_ignored: bool,
    ) -> Result<serde_json::Value, String> {
        let mut items = Vec::new();
        let mut truncated = false;
        if let Some(list) = paths {
            if list.len() > MAX_MANIFEST_ENTRIES {
                return Err(format!("paths exceeds max {MAX_MANIFEST_ENTRIES} entries"));
            }
            for p in list {
                let rel = relative(p, false)?;
                match scoped(self.root.as_raw_fd(), &rel, PIN) {
                    Ok(pin) => {
                        let m = metadata(&pin)?;
                        if m.is_dir() {
                            items.push(serde_json::json!({
                                "path": p,
                                "kind": "dir",
                                "size": 0,
                                "mtimeMs": (m.mtime().max(0) as u64) * 1000,
                                "sha256": null
                            }));
                        } else if regular(&m).is_ok() {
                            let (sha, size, mtime_ms) = self.hash_pinned(&pin)?;
                            items.push(serde_json::json!({
                                "path": p,
                                "kind": "file",
                                "size": size,
                                "mtimeMs": mtime_ms,
                                "sha256": sha
                            }));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        items.push(serde_json::json!({
                            "path": p,
                            "kind": "missing",
                            "size": 0,
                            "mtimeMs": 0,
                            "sha256": null
                        }));
                    }
                    Err(e) => return Err(context("cannot stat path", e)),
                }
            }
        } else {
            let rel = relative(path, true)?;
            let root_dir = scoped(
                self.root.as_raw_fd(),
                &rel,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
            .map_err(|e| context("cannot open directory for manifest", e))?;
            let ignore = if include_ignored {
                GitIgnore::default()
            } else {
                self.load_gitignore()
            };
            let prefix = if path.is_empty() || path == "." {
                ""
            } else {
                path.trim_end_matches('/')
            };
            self.walk_manifest(
                &root_dir,
                prefix,
                0,
                include_ignored,
                &ignore,
                &mut items,
                &mut truncated,
            )?;
        }
        // 정렬된 (path, kind, sha256) 목록으로 결정적 트리 해시(treeSha256)를 계산합니다.
        let mut digest_rows: Vec<(String, String, String)> = items
            .iter()
            .map(|it| {
                (
                    it["path"].as_str().unwrap_or("").to_owned(),
                    it["kind"].as_str().unwrap_or("").to_owned(),
                    it["sha256"].as_str().unwrap_or("").to_owned(),
                )
            })
            .collect();
        digest_rows.sort();
        use sha2::Digest as _;
        let mut tree_hasher = sha2::Sha256::new();
        for (p, k, s) in &digest_rows {
            tree_hasher.update(p.as_bytes());
            tree_hasher.update(b"\0");
            tree_hasher.update(k.as_bytes());
            tree_hasher.update(b"\0");
            tree_hasher.update(s.as_bytes());
            tree_hasher.update(b"\n");
        }
        let tree_sha = {
            let mut hex = String::with_capacity(64);
            for b in tree_hasher.finalize() {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            hex
        };
        Ok(serde_json::json!({
            "count": items.len(),
            "truncated": truncated,
            "treeSha256": tree_sha,
            "entries": items
        }))
    }

    /// 디렉터리를 재귀 순회하며 일반 파일들의 SHA-256 매니페스트를 수집합니다.
    #[allow(clippy::too_many_arguments)]
    fn walk_manifest(
        &self,
        dir: &File,
        prefix: &str,
        depth: usize,
        include_ignored: bool,
        ignore: &GitIgnore,
        items: &mut Vec<serde_json::Value>,
        truncated: &mut bool,
    ) -> Result<(), String> {
        if depth > MAX_TREE_DEPTH {
            return Ok(());
        }
        let names = read_sorted_portable_names(dir)?;
        for name in names {
            if items.len() >= MAX_MANIFEST_ENTRIES {
                *truncated = true;
                return Ok(());
            }
            let c_name = CString::new(name.as_str()).expect("portable name");
            let item = match scoped(dir.as_raw_fd(), &c_name, PIN) {
                Ok(f) => f,
                Err(_) => continue,
            };
            let Ok(m) = metadata(&item) else { continue };
            let rel_entry = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if m.is_dir() {
                if is_always_protected_dir(&name)
                    || (!include_ignored
                        && (is_default_ignored_dir(&name)
                            || ignore.is_ignored(&rel_entry, &name, true)))
                {
                    continue;
                }
                if let Ok(sub) = scoped(
                    dir.as_raw_fd(),
                    &c_name,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                ) {
                    self.walk_manifest(
                        &sub,
                        &rel_entry,
                        depth + 1,
                        include_ignored,
                        ignore,
                        items,
                        truncated,
                    )?;
                }
            } else if regular(&m).is_ok() {
                if !include_ignored && ignore.is_ignored(&rel_entry, &name, false) {
                    continue;
                }
                if let Ok((sha, size, mtime_ms)) = self.hash_pinned(&item) {
                    items.push(serde_json::json!({
                        "path": rel_entry,
                        "kind": "file",
                        "size": size,
                        "mtimeMs": mtime_ms,
                        "sha256": sha
                    }));
                }
            }
        }
        Ok(())
    }

    /// 지정된 선별 `paths` 목록(또는 `None`이면 디렉터리 전체)을 POSIX ustar `.tar.gz`로 압축합니다.
    pub fn archive_tar_gz_filtered(
        &self,
        path: &str,
        paths: Option<&[String]>,
        include_ignored: bool,
    ) -> Result<(Vec<u8>, usize, usize), String> {
        let Some(list) = paths else {
            return self.archive_tar_gz(path, include_ignored);
        };
        if list.len() > MAX_ARCHIVE_FILES {
            return Err(format!("paths exceeds max {MAX_ARCHIVE_FILES} files"));
        }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut file_count = 0usize;
        let mut total_raw = 0usize;
        for rel_str in list {
            let rel = relative(rel_str, false)?;
            let item = scoped(self.root.as_raw_fd(), &rel, PIN)
                .map_err(|e| context("cannot locate archive entry", e))?;
            let m = metadata(&item)?;
            regular(&m)?;
            let len = m.len() as usize;
            if total_raw + len > MAX_ARCHIVE_RAW_BYTES {
                return Err(format!(
                    "archive budget exceeded (max {MAX_ARCHIVE_RAW_BYTES} raw bytes)"
                ));
            }
            let file = reopen(&self.proc_fds, &item, libc::O_RDONLY)?;
            let mut data = Vec::with_capacity(len.min(64 * 1024));
            (&file)
                .take((MAX_ARCHIVE_RAW_BYTES - total_raw + 1) as u64)
                .read_to_end(&mut data)
                .map_err(|e| context("cannot read file for archive", e))?;
            write_ustar_entry(&mut encoder, rel_str, &data, m.mode() & 0o777)?;
            file_count += 1;
            total_raw += data.len();
        }
        encoder
            .write_all(&[0u8; 1024])
            .map_err(|e| context("cannot finalize tar archive", e))?;
        let gz = encoder
            .finish()
            .map_err(|e| context("cannot finish gzip stream", e))?;
        if gz.len() > MAX_ARCHIVE_GZ_BYTES {
            return Err(format!(
                "compressed archive ({} bytes) exceeds {} bytes limit",
                gz.len(),
                MAX_ARCHIVE_GZ_BYTES
            ));
        }
        Ok((gz, file_count, total_raw))
    }

    /// 다중 파일 작업(`mkdir`/`write`/`patch`/`move`/`trash`)을 사전 검증·백업·실패 자동 롤백과 함께 일괄 적용합니다.
    pub fn apply_batch(
        &self,
        ops: &[BatchOp],
        dry_run: bool,
    ) -> Result<serde_json::Value, String> {
        if !self.writable {
            return Err("workspace is read-only".into());
        }
        if ops.is_empty() || ops.len() > MAX_BATCH_OPS {
            return Err(format!("operations must contain 1..={MAX_BATCH_OPS} items"));
        }
        // 1단계: 모든 경로 형식과 expected_sha256 사전 조건을 검사해 충돌 목록을 수집합니다.
        let mut conflicts = Vec::new();
        for (idx, op) in ops.iter().enumerate() {
            let check = match op {
                BatchOp::Mkdir { path } => relative(path, false).map(|_| ()),
                BatchOp::Write {
                    path,
                    expected_sha256,
                    ..
                } => relative(path, false)
                    .map(|_| ())
                    .and_then(|_| self.check_expected_sha256(path, expected_sha256.as_deref())),
                BatchOp::Patch {
                    path,
                    expected_sha256,
                    ..
                } => relative(path, false)
                    .map(|_| ())
                    .and_then(|_| self.check_expected_sha256(path, expected_sha256.as_deref())),
                BatchOp::Move {
                    from,
                    to,
                    expected_sha256,
                } => relative(from, false)
                    .and_then(|_| relative(to, false))
                    .map(|_| ())
                    .and_then(|_| self.check_expected_sha256(from, expected_sha256.as_deref())),
                BatchOp::Trash {
                    path,
                    expected_sha256,
                } => relative(path, false)
                    .map(|_| ())
                    .and_then(|_| self.check_expected_sha256(path, expected_sha256.as_deref())),
            };
            if let Err(reason) = check {
                conflicts.push(serde_json::json!({ "index": idx, "reason": reason }));
            }
        }
        if dry_run || !conflicts.is_empty() {
            return Ok(serde_json::json!({
                "dryRun": dry_run,
                "ok": conflicts.is_empty(),
                "applied": 0,
                "batchId": null,
                "conflicts": conflicts
            }));
        }

        // 2단계: `.mcp-trash/batch-<id>/` 백업 디렉터리를 생성하고 각 작업을 백업 후 순차 실행합니다.
        let batch_id = build_batch_id();
        let trash_dir = self.open_or_create_trash_dir()?;
        let c_batch = CString::new(batch_id.as_str()).expect("batch id");
        let rc = unsafe { libc::mkdirat(trash_dir.as_raw_fd(), c_batch.as_ptr(), 0o700) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::AlreadyExists {
                return Err(context("cannot create batch backup dir", err));
            }
        }
        let batch_dir = scoped(trash_dir.as_raw_fd(), &c_batch, PIN_DIR)
            .map_err(|e| context("cannot pin batch backup dir", e))?;

        let mut undo_log: Vec<UndoEntry> = Vec::with_capacity(ops.len());
        let mut results = Vec::with_capacity(ops.len());

        for (idx, op) in ops.iter().enumerate() {
            let step_res: Result<String, String> = (|| match op {
                BatchOp::Mkdir { path } => {
                    self.mkdir(path)?;
                    Ok(format!("mkdir:{path}"))
                }
                BatchOp::Write {
                    path,
                    content,
                    replace,
                    ..
                } => {
                    let existed = self.sha256_of_path(path)?.is_some();
                    let backup_name = if existed {
                        Some(self.backup_file_into(&batch_dir, path, idx)?)
                    } else {
                        None
                    };
                    self.write(path, content, *replace)?;
                    undo_log.push(UndoEntry {
                        kind: if existed { "restore" } else { "remove_new" }.into(),
                        path: path.clone(),
                        from: None,
                        backup_file: backup_name,
                    });
                    Ok(format!("write:{path}"))
                }
                BatchOp::Patch {
                    path,
                    old_text,
                    new_text,
                    ..
                } => {
                    let backup_name = self.backup_file_into(&batch_dir, path, idx)?;
                    self.patch(path, old_text, new_text)?;
                    undo_log.push(UndoEntry {
                        kind: "restore".into(),
                        path: path.clone(),
                        from: None,
                        backup_file: Some(backup_name),
                    });
                    Ok(format!("patch:{path}"))
                }
                BatchOp::Move { from, to, .. } => {
                    self.move_file(from, to)?;
                    undo_log.push(UndoEntry {
                        kind: "unmove".into(),
                        path: to.clone(),
                        from: Some(from.clone()),
                        backup_file: None,
                    });
                    Ok(format!("move:{from}->{to}"))
                }
                BatchOp::Trash { path, .. } => {
                    let backup_name = self.backup_file_into(&batch_dir, path, idx)?;
                    let _ = self.trash(path)?;
                    undo_log.push(UndoEntry {
                        kind: "restore".into(),
                        path: path.clone(),
                        from: None,
                        backup_file: Some(backup_name),
                    });
                    Ok(format!("trash:{path}"))
                }
            })();

            match step_res {
                Ok(summary) => results.push(summary),
                Err(err) => {
                    // 3단계: 중간 실패 시 이미 반영된 작업을 역순으로 즉시 원복합니다.
                    let rollback_errs = self.unwind_entries(&batch_dir, &undo_log);
                    return Err(if rollback_errs.is_empty() {
                        format!("batch failed at op #{idx} ({err}); all prior changes rolled back safely")
                    } else {
                        format!(
                            "batch failed at op #{idx} ({err}); rollback warnings: {}",
                            rollback_errs.join("; ")
                        )
                    });
                }
            }
        }

        // 수동 롤백(`workspace_rollback`)을 위해 manifest.json을 저장합니다.
        let manifest = serde_json::json!({
            "batchId": batch_id,
            "entries": undo_log
        });
        if let Ok(text) = serde_json::to_string_pretty(&manifest) {
            let _ = write_file_in_dir(&batch_dir, c"manifest.json", text.as_bytes());
        }

        Ok(serde_json::json!({
            "dryRun": false,
            "ok": true,
            "batchId": batch_id,
            "applied": results.len(),
            "conflicts": [],
            "results": results
        }))
    }

    /// 기존 파일 1개를 `batch_dir/<idx>.bak`으로 복사해 롤백 백업을 만듭니다.
    fn backup_file_into(&self, batch_dir: &File, path: &str, idx: usize) -> Result<String, String> {
        let rel = relative(path, false)?;
        let pin = scoped(self.root.as_raw_fd(), &rel, PIN)
            .map_err(|e| context("cannot pin file for backup", e))?;
        let mut src = reopen(&self.proc_fds, &pin, libc::O_RDONLY)?;
        let backup_name = format!("{idx}.bak");
        let c_name = CString::new(backup_name.as_str()).expect("backup name");
        let mut dst = open2(batch_dir.as_raw_fd(), &c_name, NEW_FLAGS, 0o600, SCOPED)
            .map_err(|e| context("cannot create backup file", e))?;
        io::copy(&mut src, &mut dst).map_err(|e| context("cannot copy backup file", e))?;
        let _ = dst.sync_data();
        Ok(backup_name)
    }

    /// 기록된 `UndoEntry` 목록을 역순으로 되돌립니다(자동·수동 롤백 공용).
    fn unwind_entries(&self, batch_dir: &File, entries: &[UndoEntry]) -> Vec<String> {
        let mut errors = Vec::new();
        for entry in entries.iter().rev() {
            let res: Result<(), String> = match entry.kind.as_str() {
                "remove_new" => self.remove_created_file(&entry.path),
                "unmove" => {
                    if let Some(ref orig) = entry.from {
                        self.move_file(&entry.path, orig)
                    } else {
                        Ok(())
                    }
                }
                "restore" => {
                    if let Some(ref bak) = entry.backup_file {
                        self.restore_backup_file(batch_dir, bak, &entry.path)
                    } else {
                        Ok(())
                    }
                }
                _ => Ok(()),
            };
            if let Err(e) = res {
                errors.push(format!("{}: {e}", entry.path));
            }
        }
        errors
    }

    /// 배치 롤백 시 새로 생성됐던 일반 파일만 안전하게 제거합니다.
    fn remove_created_file(&self, path: &str) -> Result<(), String> {
        let rel = relative(path, false)?;
        let (parent_path, leaf) = path.rsplit_once('/').unwrap_or((".", path));
        let parent_rel = CString::new(parent_path).expect("validated path");
        let c_leaf = CString::new(leaf).expect("validated path");
        let parent = scoped(self.root.as_raw_fd(), &parent_rel, PIN_DIR)
            .map_err(|e| context("cannot open parent for rollback", e))?;
        let pin = match scoped(self.root.as_raw_fd(), &rel, PIN) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(context("cannot verify rollback file", e)),
        };
        regular(&metadata(&pin)?)?;
        drop(pin);
        let rc = unsafe { libc::unlinkat(parent.as_raw_fd(), c_leaf.as_ptr(), 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(context("cannot remove file during rollback", err));
            }
        }
        Ok(())
    }

    /// `batch_dir/<bak>` 백업 파일의 바이트를 원래 위치 `path`로 복원합니다.
    fn restore_backup_file(&self, batch_dir: &File, bak: &str, path: &str) -> Result<(), String> {
        let c_bak = CString::new(bak).map_err(|_| "invalid backup filename")?;
        let pin = scoped(batch_dir.as_raw_fd(), &c_bak, PIN)
            .map_err(|e| context("cannot locate backup file", e))?;
        regular(&metadata(&pin)?)?;
        let mut src = reopen(&self.proc_fds, &pin, libc::O_RDONLY)?;
        let exists = self.sha256_of_path(path)?.is_some();
        if let Some((parent, _)) = path.rsplit_once('/') {
            let _ = self.mkdir(parent);
        }
        // 백업은 인라인 전송 한도와 무관하므로 메모리에 모두 올리지 않고 복원합니다.
        self.publish_binary(path, &mut src, exists)
    }

    /// 저장된 `batch_id`의 백업 매니페스트를 읽어 해당 일괄 적용 전체를 직전 상태로 수동 복원합니다.
    pub fn rollback(&self, batch_id: &str) -> Result<serde_json::Value, String> {
        if !self.writable {
            return Err("workspace is read-only".into());
        }
        if !batch_id.starts_with("batch-")
            || batch_id.len() > 64
            || !batch_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("invalid batch_id".into());
        }
        let trash_dir = self.open_or_create_trash_dir()?;
        let c_batch = CString::new(batch_id).expect("validated batch_id");
        let batch_dir = scoped(trash_dir.as_raw_fd(), &c_batch, PIN_DIR)
            .map_err(|e| context("batch backup not found", e))?;
        let m_pin = scoped(batch_dir.as_raw_fd(), c"manifest.json", PIN)
            .map_err(|e| context("batch manifest.json not found", e))?;
        let (text, _) = self.read_pinned_bounded(&m_pin, MAX_RANGE_FILE_BYTES)?;
        let parsed: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("invalid manifest.json: {e}"))?;
        let entries: Vec<UndoEntry> = serde_json::from_value(
            parsed
                .get("entries")
                .cloned()
                .unwrap_or_else(|| serde_json::Value::Array(Vec::new())),
        )
        .map_err(|e| format!("invalid manifest entries: {e}"))?;
        let errors = self.unwind_entries(&batch_dir, &entries);
        Ok(serde_json::json!({
            "batchId": batch_id,
            "ok": errors.is_empty(),
            "reverted": entries.len(),
            "errors": errors
        }))
    }

    /// 워크스페이스 루트 `.mcp-lock` 파일 기반의 협력적 작업 잠금을 조회·획득·해제합니다(P2).
    pub fn lock_op(
        &self,
        action: &str,
        owner: &str,
        ttl_secs: u64,
    ) -> Result<serde_json::Value, String> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let current: Option<serde_json::Value> = match scoped(self.root.as_raw_fd(), c".mcp-lock", PIN) {
            Ok(pin) => self
                .read_pinned_bounded(&pin, 4096)
                .ok()
                .and_then(|(s, _)| serde_json::from_str::<serde_json::Value>(&s).ok())
                .filter(|v| v.get("expiresMs").and_then(|x| x.as_u64()).unwrap_or(0) > now_ms),
            Err(_) => None,
        };
        match action {
            "status" => Ok(serde_json::json!({
                "locked": current.is_some(),
                "lock": current
            })),
            "acquire" => {
                if !self.writable {
                    return Err("workspace is read-only".into());
                }
                if let Some(ref cur) = current {
                    let cur_owner = cur.get("owner").and_then(|v| v.as_str()).unwrap_or("");
                    if cur_owner != owner {
                        return Err(format!("workspace is locked by '{cur_owner}'"));
                    }
                }
                let ttl = ttl_secs.clamp(10, 3600);
                let lock_obj = serde_json::json!({
                    "owner": owner,
                    "acquiredMs": now_ms,
                    "expiresMs": now_ms + ttl * 1000
                });
                let data = serde_json::to_string(&lock_obj).map_err(|e| e.to_string())?;
                let _ = unsafe { libc::unlinkat(self.root.as_raw_fd(), c".mcp-lock".as_ptr(), 0) };
                write_file_in_dir(&self.root, c".mcp-lock", data.as_bytes())?;
                Ok(serde_json::json!({ "locked": true, "lock": lock_obj }))
            }
            "release" => {
                if !self.writable {
                    return Err("workspace is read-only".into());
                }
                if let Some(ref cur) = current {
                    let cur_owner = cur.get("owner").and_then(|v| v.as_str()).unwrap_or("");
                    if !owner.is_empty() && cur_owner != owner {
                        return Err(format!("lock is owned by '{cur_owner}', not '{owner}'"));
                    }
                }
                let _ = unsafe { libc::unlinkat(self.root.as_raw_fd(), c".mcp-lock".as_ptr(), 0) };
                Ok(serde_json::json!({ "locked": false }))
            }
            _ => Err("action must be 'status', 'acquire', or 'release'".into()),
        }
    }

    /// `.mcp-trash/` 내 최근 롤백 가능한 배치 ID(`batch-*`) 목록을 최신순으로 반환합니다.
    pub fn recent_batches(&self, limit: usize) -> Vec<String> {
        let Ok(trash) = scoped(
            self.root.as_raw_fd(),
            c".mcp-trash",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        ) else {
            return Vec::new();
        };
        let Ok(mut entries) = DirStream::new(trash) else {
            return Vec::new();
        };
        let mut batches = Vec::new();
        while let Ok(Some(bytes)) = entries.next() {
            if let Ok(name) = std::str::from_utf8(&bytes) {
                if name.starts_with("batch-") {
                    batches.push(name.to_owned());
                }
            }
        }
        batches.sort();
        batches.reverse();
        batches.truncate(limit);
        batches
    }
}

/// `workspace_apply_batch`의 단일 작업 명세입니다.
#[derive(Clone, Debug)]
pub enum BatchOp {
    Mkdir {
        path: String,
    },
    Write {
        path: String,
        content: String,
        replace: bool,
        expected_sha256: Option<String>,
    },
    Patch {
        path: String,
        old_text: String,
        new_text: String,
        expected_sha256: Option<String>,
    },
    Move {
        from: String,
        to: String,
        expected_sha256: Option<String>,
    },
    Trash {
        path: String,
        expected_sha256: Option<String>,
    },
}

/// 롤백 매니페스트(`manifest.json`)에 저장되는 단일 역작업 레코드입니다.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct UndoEntry {
    kind: String,
    path: String,
    from: Option<String>,
    backup_file: Option<String>,
}

/// 고유한 배치 ID(`batch-<secs>-<seq>`)를 생성합니다.
fn build_batch_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("batch-{secs}-{}", SEQ.fetch_add(1, Ordering::Relaxed))
}

/// 지정한 디렉터리 fd에 내부 메타데이터 파일(`manifest.json`, `.mcp-lock`)을 기록합니다.
fn write_file_in_dir(dir: &File, name: &CStr, bytes: &[u8]) -> Result<(), String> {
    let mut f = open2(dir.as_raw_fd(), name, NEW_FLAGS, 0o600, SCOPED)
        .map_err(|e| context("cannot create internal metadata file", e))?;
    f.write_all(bytes)
        .map_err(|e| context("cannot write internal metadata file", e))?;
    let _ = f.sync_data();
    Ok(())
}

/// 루트 `.gitignore`의 주요 패턴(주석·부정·디렉터리 전용·루트 고정·`*` 와일드카드)을 평가합니다.
#[derive(Default)]
struct GitIgnore {
    rules: Vec<GitIgnoreRule>,
}
struct GitIgnoreRule {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    pattern: String,
}
impl GitIgnore {
    fn parse(text: &str) -> Self {
        let mut rules = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (negated, rest) = match line.strip_prefix('!') {
                Some(r) => (true, r),
                None => (false, line),
            };
            let (dir_only, rest) = match rest.strip_suffix('/') {
                Some(r) => (true, r),
                None => (false, rest),
            };
            let (anchored, rest) = match rest.strip_prefix('/') {
                Some(r) => (true, r),
                None => (rest.contains('/'), rest),
            };
            if rest.is_empty() {
                continue;
            }
            rules.push(GitIgnoreRule {
                negated,
                dir_only,
                anchored,
                pattern: rest.to_owned(),
            });
        }
        Self { rules }
    }

    fn is_ignored(&self, rel_path: &str, name: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        for rule in &self.rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let target = if rule.anchored { rel_path } else { name };
            if glob_match(&rule.pattern, target) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

/// `*` 및 `?` 와일드카드를 지원하는 경량 글롭 매처입니다.
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// `include_ignored=true`일 때도 항상 건너뛰는 내부/버전관리 보호 디렉터리입니다.
fn is_always_protected_dir(name: &str) -> bool {
    matches!(name, ".git" | ".mcp-trash")
}

/// 트리·검색·압축 시 기본적으로 건너뛸 대용량 빌드/캐시/버전관리 디렉터리인지 판별합니다.
fn is_default_ignored_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "target"
            | ".tools"
            | "dist"
            | "build"
            | "__pycache__"
            | ".venv"
            | ".mcp-trash"
    )
}

/// 열린 디렉터리에서 안전한 이름만 정렬해 읽어옵니다(최대 `MAX_ENTRIES` 제한).
fn read_sorted_portable_names(dir: &File) -> Result<Vec<String>, String> {
    let dup = scoped(
        dir.as_raw_fd(),
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )
    .map_err(|e| context("cannot inspect directory", e))?;
    let mut entries = DirStream::new(dup).map_err(|e| context("cannot read directory", e))?;
    let mut names = Vec::new();
    let mut total = 0usize;
    while let Some(bytes) = entries
        .next()
        .map_err(|e| context("directory read failed", e))?
    {
        if bytes == b"." || bytes == b".." {
            continue;
        }
        total += 1;
        if total > MAX_ENTRIES * 4 {
            break;
        }
        if let Ok(name) = std::str::from_utf8(&bytes) {
            if portable_name(name) {
                names.push(name.to_owned());
            }
        }
    }
    names.sort_unstable();
    Ok(names)
}

/// 단일 파일을 POSIX ustar 512바이트 헤더 + 본문 + 512바이트 패딩 형식으로 기록합니다.
fn write_ustar_entry(out: &mut impl Write, rel_path: &str, data: &[u8], mode: u32) -> Result<(), String> {
    let (prefix, name) = split_ustar_path(rel_path)?;
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    let mode_str = format!("{:07o}\0", if mode == 0 { 0o644 } else { mode });
    header[100..108].copy_from_slice(mode_str.as_bytes());
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_str = format!("{:011o}\0", data.len());
    header[124..136].copy_from_slice(size_str.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0'; // regular file
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    if !prefix.is_empty() {
        header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }
    let checksum: u32 = header.iter().map(|&b| b as u32).sum();
    let chk_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(chk_str.as_bytes());

    out.write_all(&header)
        .map_err(|e| context("cannot write tar header", e))?;
    out.write_all(data)
        .map_err(|e| context("cannot write tar body", e))?;
    let pad = (512 - (data.len() % 512)) % 512;
    if pad > 0 {
        out.write_all(&vec![0u8; pad])
            .map_err(|e| context("cannot write tar padding", e))?;
    }
    Ok(())
}

/// POSIX ustar 경로 길이 제한(name 100B, prefix 155B)에 맞게 경로를 분할합니다.
fn split_ustar_path(path: &str) -> Result<(&str, &str), String> {
    if path.len() <= 100 {
        return Ok(("", path));
    }
    if let Some((prefix, name)) = path.rsplit_once('/') {
        if prefix.len() <= 155 && name.len() <= 100 {
            return Ok((prefix, name));
        }
    }
    Err(format!("path too long for tar header: {path}"))
}

const NEW_FLAGS: libc::c_int = libc::O_WRONLY
    | libc::O_CREAT
    | libc::O_EXCL
    | libc::O_NOFOLLOW
    | libc::O_NONBLOCK
    | libc::O_NOCTTY;
fn unsupported(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL)
    )
}

// Fault injection is only compiled in unit tests; there is no feature,
// argument, environment variable or protocol setting that selects this path.
#[cfg(test)]
thread_local! {
    static TEST_PUBLISH_ERRNO: std::cell::Cell<(i32, i32)> = const { std::cell::Cell::new((0, 0)) };
}

fn link_pinned(proc_fds: &File, stage: &File, dir: RawFd, leaf: &CStr) -> io::Result<()> {
    #[cfg(test)]
    if let n @ 1.. = TEST_PUBLISH_ERRNO.with(|v| v.get().1) {
        return Err(io::Error::from_raw_os_error(n));
    }
    let number = CString::new(stage.as_raw_fd().to_string()).expect("numeric file descriptor");
    // Only follow this trusted procfs reference to our own pinned stage.
    let rc = unsafe {
        libc::linkat(
            proc_fds.as_raw_fd(),
            number.as_ptr(),
            dir,
            leaf.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// 단일 디렉터리 내부에서 `renameat2` 시스템 콜을 호출합니다.
fn rename2(dir: RawFd, source: &CStr, target: &CStr, flags: libc::c_uint) -> io::Result<()> {
    rename2_at(dir, source, dir, target, flags)
}

/// 두 디렉터리 디스크립터 사이에서 `renameat2` 시스템 콜을 호출합니다.
fn rename2_at(
    src_dir: RawFd,
    source: &CStr,
    dst_dir: RawFd,
    target: &CStr,
    flags: libc::c_uint,
) -> io::Result<()> {
    #[cfg(test)]
    if let n @ 1.. = TEST_PUBLISH_ERRNO.with(|v| v.get().0) {
        return Err(io::Error::from_raw_os_error(n));
    }
    // SAFETY: both NUL-terminated names and their parent fds are live for this call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            src_dir,
            source.as_ptr(),
            dst_dir,
            target.as_ptr(),
            flags,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// 휴지통 파일명에 넣을 안전한 원본 경로 표기를 만듭니다(`/` -> `__`, 최대 160바이트).
fn trash_base_name(path: &str) -> String {
    let flat = path.replace('/', "__");
    if flat.len() <= 160 {
        return flat;
    }
    // UTF-8 문자 경계를 지키면서 뒤쪽 파일명 위주로 보존합니다.
    let mut start = flat.len() - 160;
    while !flat.is_char_boundary(start) {
        start += 1;
    }
    flat[start..].to_string()
}

/// 타임스탬프·시도 번호·원본 경로 표기를 조합해 충돌 없는 `.mcp-trash` 파일명을 생성합니다.
fn build_trash_entry_name(base: &str, attempt: u32) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    if attempt == 0 {
        format!("{secs}-{seq}-{base}")
    } else {
        format!("{secs}-{seq}-{attempt}-{base}")
    }
}

struct Stage<'a> {
    parent: &'a File,
    name: CString,
    file: File,
    armed: bool,
}
impl<'a> Stage<'a> {
    fn new(parent: &'a File) -> Result<Self, String> {
        for _ in 0..8 {
            let mut bytes = [0u8; 16];
            let mut filled = 0;
            while filled < bytes.len() {
                // SAFETY: bytes[filled..] is writable for the requested size.
                let n = unsafe {
                    libc::getrandom(bytes[filled..].as_mut_ptr().cast(), bytes.len() - filled, 0)
                };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(context("cannot obtain a private staging name", e));
                }
                if n == 0 {
                    return Err("cannot obtain a private staging name".into());
                }
                filled += n as usize;
            }
            let name = CString::new(format!(
                ".workspace-mcp-stage-{:032x}",
                u128::from_ne_bytes(bytes)
            ))
            .expect("hex is NUL-free");
            match open2(parent.as_raw_fd(), &name, NEW_FLAGS, 0o600, SCOPED) {
                Ok(file) => {
                    return Ok(Self {
                        parent,
                        name,
                        file,
                        armed: true,
                    })
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(context("cannot create staging file", e)),
            }
        }
        Err("cannot allocate an unused staging name".into())
    }
    fn unlink_if_same(&self, expected: &Metadata) -> Result<(), String> {
        if !named(self.parent.as_raw_fd(), &self.name, expected)? {
            return Err("staging entry changed".into());
        }
        // SAFETY: only the generated private leaf is accepted, never a path
        // supplied by the client; flags=0 cannot remove a directory.
        if unsafe { libc::unlinkat(self.parent.as_raw_fd(), self.name.as_ptr(), 0) } != 0 {
            return Err(context(
                "cannot remove internal staging entry",
                io::Error::last_os_error(),
            ));
        }
        Ok(())
    }
}
impl Drop for Stage<'_> {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(m) = self.file.metadata() {
                let _ = self.unlink_if_same(&m);
            }
        }
    }
}

struct DirStream(*mut libc::DIR);
impl DirStream {
    fn new(dir: File) -> io::Result<Self> {
        let fd = dir.into_raw_fd();
        // SAFETY: fdopendir takes ownership only on success.
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let e = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            Err(e)
        } else {
            Ok(Self(stream))
        }
    }
    fn fd(&self) -> RawFd {
        unsafe { libc::dirfd(self.0) }
    }
    fn next(&mut self) -> io::Result<Option<Vec<u8>>> {
        // SAFETY: this object owns a live DIR, accessed exclusively. readdir's
        // NUL-terminated d_name is copied before the next call. errno
        // distinguishes a normal end of stream from an iteration error.
        unsafe {
            *libc::__errno_location() = 0;
            let entry = libc::readdir(self.0);
            if entry.is_null() {
                let e = io::Error::last_os_error();
                return if e.raw_os_error() == Some(0) {
                    Ok(None)
                } else {
                    Err(e)
                };
            }
            let ptr = std::ptr::addr_of!((*entry).d_name).cast::<libc::c_char>();
            Ok(Some(CStr::from_ptr(ptr).to_bytes().to_vec()))
        }
    }
}
impl Drop for DirStream {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::OsString,
        fs,
        os::unix::ffi::OsStringExt,
        os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Temp {
        base: PathBuf,
        root: PathBuf,
    }
    impl Temp {
        fn new() -> Self {
            loop {
                let base = std::env::temp_dir().join(format!(
                    "workspace-mcp-fs-test-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::DirBuilder::new().mode(0o700).create(&base) {
                    Ok(()) => {
                        let root = base.join("workspace");
                        fs::create_dir(&root).unwrap();
                        return Self { base, root };
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("cannot create test workspace: {e}"),
                }
            }
        }
        fn ops(&self, write: bool) -> FileAccess {
            FileAccess::open(&self.root, write).unwrap()
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn root_is_pinned_and_never_acquired_through_a_symlink() {
        let t = Temp::new();
        fs::create_dir(t.root.join("sub")).unwrap();
        let link = t.base.join("indirect");
        symlink(&t.root, &link).unwrap();
        assert!(FileAccess::open(&link, false).is_err());
        assert!(FileAccess::open(&link.join("sub"), false).is_err());
        assert!(FileAccess::open(Path::new("/"), false).is_err());

        fs::write(t.root.join("which"), "original").unwrap();
        let op = t.ops(false);
        fs::rename(&t.root, t.base.join("pinned")).unwrap();
        fs::create_dir(&t.root).unwrap();
        fs::write(t.root.join("which"), "replacement directory").unwrap();
        assert_eq!(op.read("which").unwrap(), "original");
    }

    #[test]
    fn create_read_list_and_strict_replace_round_trip() {
        let t = Temp::new();
        fs::create_dir(t.root.join("측정 폴더")).unwrap();
        let op = t.ops(true);
        let p = "측정 폴더/메모 1.txt";
        op.write(p, "처음\n", false).unwrap();
        assert_eq!(op.read(p).unwrap(), "처음\n");
        assert_eq!(op.list("").unwrap(), ["측정 폴더"]);
        assert_eq!(op.list(".").unwrap(), ["측정 폴더"]);
        assert_eq!(op.list("측정 폴더").unwrap(), ["메모 1.txt"]);
        assert!(op.write(p, "duplicate", false).is_err());
        assert!(op.write("missing", "no upsert", true).is_err());
        assert!(!t.root.join("missing").exists());
        assert!(op
            .write("does-not-exist/file", "no parent creation", false)
            .is_err());
        assert!(!t.root.join("does-not-exist").exists());
        let local = t.root.join(p);
        fs::set_permissions(&local, fs::Permissions::from_mode(0o750)).unwrap();
        let pinned_old = File::open(&local).unwrap();
        let before = pinned_old.metadata().unwrap();
        op.write(p, "갱신\n", true).unwrap();
        assert_eq!(op.read(p).unwrap(), "갱신\n");
        let after = fs::metadata(&local).unwrap();
        assert!(!identity(&before, &after)); // staged, never truncated in place
        assert_eq!(after.mode() & 0o7777, 0o750);
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        assert_eq!(fs::read_dir(t.root.join("측정 폴더")).unwrap().count(), 1);
    }

    #[test]
    fn readonly_denies_both_write_modes() {
        let t = Temp::new();
        fs::write(t.root.join("keep"), "unchanged").unwrap();
        let op = t.ops(false);
        assert_eq!(op.read("keep").unwrap(), "unchanged");
        assert!(op.write("new", "no", false).is_err());
        assert!(op.write("keep", "no", true).is_err());
        assert_eq!(
            fs::read_to_string(t.root.join("keep")).unwrap(),
            "unchanged"
        );
        assert!(!t.root.join("new").exists());
    }

    #[test]
    fn paths_are_portable_relative_and_hidden_components_are_inaccessible() {
        let t = Temp::new();
        fs::create_dir(t.root.join(".git")).unwrap();
        fs::write(t.root.join(".git/config"), "private").unwrap();
        fs::write(t.root.join(".env"), "private").unwrap();
        fs::write(
            t.root.join(OsString::from_vec(vec![0xff])),
            "unrepresentable",
        )
        .unwrap();
        fs::write(t.root.join("public"), "normal").unwrap();
        let op = t.ops(true);
        for invalid in [
            "",
            ".",
            "..",
            "../x",
            "a/../x",
            "a/./x",
            "/tmp/x",
            "//server/share",
            r"C:\x",
            r"\root\x",
            r"folder\name",
            "name:stream",
            ".mcp-trash",
            ".mcp-trash/x",
            ".workspace-mcp-stage-0000",
            "p/",
            "a//b",
            "bad\0n",
            "a\nb",
            "trailing ",
            "trailing.",
            "COM1.txt",
            "lpt².idx",
            "Con .txt",
            "aux",
            "NULL~1.TXT",
            "file?.txt",
            "dir|name",
        ] {
            assert!(op.read(invalid).is_err(), "{invalid:?}");
            assert!(op.write(invalid, "", false).is_err(), "{invalid:?}");
            assert!(op.write(invalid, "", true).is_err(), "{invalid:?}");
            if !matches!(invalid, "" | ".") {
                assert!(op.list(invalid).is_err(), "{invalid:?}");
            }
        }
        assert!(relative(&"a".repeat(MAX_NAME + 1), false).is_err());
        assert!(relative(&"x/".repeat(MAX_PATH), false).is_err());
        assert_eq!(op.list(".").unwrap(), [".env", ".git", "public"]);
        assert_eq!(op.read(".env").unwrap(), "private");
    }

    #[test]
    fn links_and_special_entries_are_neither_opened_nor_overwritten() {
        let t = Temp::new();
        let outside = t.base.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("sentinel"), "untouched").unwrap();
        symlink(outside.join("sentinel"), t.root.join("leaf-link")).unwrap();
        symlink(&outside, t.root.join("dir-link")).unwrap();
        symlink(outside.join("absent"), t.root.join("dangling")).unwrap();
        fs::hard_link(outside.join("sentinel"), t.root.join("hard")).unwrap();
        let fifo = CString::new(t.root.join("pipe").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        // An inert socket inode exercises file-type handling without opening a
        // listening network/IPC socket in restricted test environments.
        let socket = CString::new(t.root.join("socket").as_os_str().as_bytes()).unwrap();
        assert_eq!(
            unsafe { libc::mknod(socket.as_ptr(), libc::S_IFSOCK | 0o600, 0) },
            0
        );
        fs::write(t.root.join("allowed"), "fine").unwrap();
        let op = t.ops(true);
        for p in [
            "leaf-link",
            "dir-link/sentinel",
            "dangling",
            "hard",
            "pipe",
            "socket",
        ] {
            assert!(op.read(p).is_err(), "{p}");
            assert!(op.write(p, "blocked", true).is_err(), "{p}");
            assert!(op.write(p, "blocked", false).is_err(), "{p}");
        }
        assert!(op.list("dir-link").is_err());
        assert!(op.write("dir-link/new", "blocked", false).is_err());
        assert_eq!(op.list(".").unwrap(), ["allowed"]);
        assert_eq!(
            fs::read_to_string(outside.join("sentinel")).unwrap(),
            "untouched"
        );
        assert!(!outside.join("new").exists());
    }

    #[test]
    fn utf8_only_and_io_are_exactly_bounded_in_both_directions() {
        let t = Temp::new();
        let op = t.ops(true);
        let max = "a".repeat(MAX_BYTES);
        let over = format!("{max}a");
        op.write("edge", &max, false).unwrap();
        assert_eq!(op.read("edge").unwrap(), max);
        assert!(op.write("edge", &over, true).is_err());
        assert_eq!(op.read("edge").unwrap(), max);
        assert!(op.write("too-big", &over, false).is_err());
        assert!(op.write("nul", "one\0two", false).is_err());
        for (name, bytes) in [
            ("large", over.as_bytes()),
            ("invalid", &[0xffu8][..]),
            ("binary", b"a\0b".as_slice()),
        ] {
            fs::write(t.root.join(name), bytes).unwrap();
            assert!(op.read(name).is_err());
            assert!(op.write(name, "do not destroy", true).is_err());
            assert_eq!(fs::read(t.root.join(name)).unwrap().as_slice(), bytes);
        }
    }

    #[test]
    fn scan_budget_includes_hidden_and_filtered_entries_without_partial_results() {
        let t = Temp::new();
        let op = t.ops(false);
        fs::write(t.root.join("visible"), "").unwrap();
        for n in 1..MAX_ENTRIES {
            // portable_name이 필터링하는 내부 스테이징 이름도 256개 스캔 한도에 포함되어야 합니다.
            fs::write(t.root.join(format!(".workspace-mcp-stage-{n}")), "").unwrap();
        }
        assert_eq!(op.list(".").unwrap(), ["visible"]);
        fs::write(t.root.join(".workspace-mcp-stage-overflow"), "").unwrap();
        assert!(op.list(".").unwrap_err().contains("256"));
    }

    #[test]
    fn replacement_respects_readonly_bits_special_modes_and_visible_xattrs() {
        let t = Temp::new();
        let path = t.root.join("target");
        fs::write(&path, "old").unwrap();
        let op = t.ops(true);
        for mode in [0o444, 0o4644, 0o2644, 0o1644] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(op.write("target", "new", true).is_err(), "{mode:o}");
            assert_eq!(fs::read_to_string(&path).unwrap(), "old");
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
        let rc = unsafe {
            libc::setxattr(
                cpath.as_ptr(),
                c"user.workspace_mcp_test".as_ptr(),
                b"x".as_ptr().cast(),
                1,
                0,
            )
        };
        if rc != 0 {
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::EOPNOTSUPP)
            );
            return; // this filesystem cannot supply an xattr fixture
        }
        assert!(op.write("target", "new", true).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "old");
    }

    #[test]
    fn compatibility_publication_on_shares_without_rename_flags_or_hardlinks() {
        let t = Temp::new();
        let op = t.ops(true);
        for (n, link_errno) in [0, libc::EOPNOTSUPP, libc::ENOSYS].into_iter().enumerate() {
            TEST_PUBLISH_ERRNO.with(|v| v.set((libc::EOPNOTSUPP, link_errno)));
            let path = format!("case-{n}");
            op.write(&path, "new", false).unwrap();
            assert_eq!(op.read(&path).unwrap(), "new");
            assert!(op.write(&path, "no clobber", false).is_err());
            let hold = File::open(t.root.join(&path)).unwrap();
            op.write(&path, "updated", true).unwrap();
            assert_eq!(op.read(&path).unwrap(), "updated");
            let mut original = String::new();
            (&hold).read_to_string(&mut original).unwrap();
            assert_eq!(original, "new"); // never writes even through a formerly valid file fd
            assert!(!identity(
                &hold.metadata().unwrap(),
                &fs::metadata(t.root.join(&path)).unwrap()
            ));
            assert!(op.write("missing", "no upsert", true).is_err());
        }
        TEST_PUBLISH_ERRNO.with(|v| v.set((0, 0)));
        assert_eq!(fs::read_dir(&t.root).unwrap().count(), 3);
    }

    #[test]
    fn compatibility_is_never_selected_to_bypass_a_denial() {
        let t = Temp::new();
        let op = t.ops(true);
        fs::write(t.root.join("existing"), "old").unwrap();
        for errno in [libc::EPERM, libc::EACCES, libc::EXDEV, libc::EROFS] {
            TEST_PUBLISH_ERRNO.with(|v| v.set((errno, 0)));
            assert!(op.write("new", "not created", false).is_err());
            assert!(op.write("existing", "not updated", true).is_err());
            assert!(!t.root.join("new").exists());
            assert_eq!(op.read("existing").unwrap(), "old");
        }
        TEST_PUBLISH_ERRNO.with(|v| v.set((libc::EINVAL, libc::EPERM)));
        assert!(op.write("denied-link", "not created", false).is_err());
        assert!(!t.root.join("denied-link").exists());
        TEST_PUBLISH_ERRNO.with(|v| v.set((0, 0)));
        assert_eq!(fs::read_dir(&t.root).unwrap().count(), 1);
    }

    #[test]
    fn strict_resolver_rejects_a_real_mount_crossing_without_privileged_test_setup() {
        // procfs, required by this implementation, is a separate Linux mount.
        // Pin its parent and attempt only an O_PATH metadata lookup, never I/O.
        let system = open2(
            libc::AT_FDCWD,
            c"/",
            PIN_DIR,
            0,
            NO_MAGICLINKS | NO_SYMLINKS,
        )
        .unwrap();
        let result = scoped(system.as_raw_fd(), c"proc", PIN_DIR).unwrap_err();
        assert_eq!(result.raw_os_error(), Some(libc::EXDEV));
    }

    /// mkdir, patch, read_range, move_file, trash, tree(.gitignore), search, archive_tar_gz 동작을 검증합니다.
    #[test]
    fn patch_read_range_mkdir_move_trash_tree_search_archive_and_gitignore() {
        let t = Temp::new();
        let op = t.ops(true);
        op.write(".gitignore", "*.log\nignored_dir/\n", false).unwrap();
        op.mkdir("src/sub").unwrap();
        op.mkdir("ignored_dir").unwrap();
        op.write("src/sub/app.rs", "line1\nfn target() {}\nline3\n", false).unwrap();
        op.write("debug.log", "secret log\n", false).unwrap();
        op.write("ignored_dir/skip.txt", "skip me\n", false).unwrap();

        // read_range & patch
        let slice = op.read_range("src/sub/app.rs", Some(2), Some(2)).unwrap();
        assert!(slice.contains("2: fn target() {}"));
        op.patch("src/sub/app.rs", "fn target() {}", "fn updated() {}").unwrap();
        assert!(op.read("src/sub/app.rs").unwrap().contains("fn updated() {}"));
        assert!(op.patch("src/sub/app.rs", "nonexistent", "x").is_err());

        // tree & search (.gitignore 존중 확인)
        let tree = op.tree("", 6, false).unwrap();
        assert!(tree.contains("src/sub/app.rs"));
        assert!(!tree.contains("debug.log"));
        assert!(tree.contains("ignored_dir/ (skipped)"));
        let found = op.search("updated", "").unwrap();
        assert!(found.contains("src/sub/app.rs:2:"));
        assert!(op.search("secret log", "").unwrap().contains("No matches"));

        // archive_tar_gz
        let (gz, files, _) = op.archive_tar_gz("", false).unwrap();
        assert_eq!(files, 2); // .gitignore + src/sub/app.rs
        assert!(!gz.is_empty());

        // move_file & trash
        op.move_file("src/sub/app.rs", "src/moved.rs").unwrap();
        assert!(op.read("src/sub/app.rs").is_err());
        assert!(op.read("src/moved.rs").unwrap().contains("fn updated() {}"));
        let trashed = op.trash("src/moved.rs").unwrap();
        assert!(trashed.starts_with(".mcp-trash/"));
        assert!(t.root.join(&trashed).is_file());
    }
}
