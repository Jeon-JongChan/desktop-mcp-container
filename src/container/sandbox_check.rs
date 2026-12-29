//! Container-side checks on observable Linux sandbox properties. Host paths and
//! the identity of the Docker endpoint are checked on the trusted launcher,
//! never inferred here or accepted from an MCP request.
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub const MAX_GRANTS: usize = 8;
pub const USAGE: &str = "Usage (inside the Linux container): workspace-mcp-server [--write] | --grant <32hex>:<ro|rw>:<alias> [--grant ...]";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub id: String,
    pub alias: String,
    pub writable: bool,
}

impl Grant {
    pub fn parse(value: &str) -> Result<Self, String> {
        let invalid = || "invalid grant; expected lower-case 32-hex ID:ro|rw:ALIAS".to_owned();
        // Bound before splitting or allocating. Fields are intentionally ASCII.
        if value.len() > 32 + 1 + 2 + 1 + 32 {
            return Err(invalid());
        }
        let mut fields = value.split(':');
        let id = fields.next().ok_or_else(invalid)?;
        let writable = match fields.next() {
            Some("ro") => false,
            Some("rw") => true,
            _ => return Err(invalid()),
        };
        let alias = fields.next().ok_or_else(invalid)?;
        if fields.next().is_some()
            || id.len() != 32
            || !id
                .bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
            || alias.is_empty()
            || alias.len() > 32
            || !alias.as_bytes()[0].is_ascii_lowercase()
            || alias.ends_with('-')
            || matches!(alias, "root" | "admin" | "default" | "all" | "workspace")
            || !alias
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return Err(invalid());
        }
        Ok(Self {
            id: id.into(),
            alias: alias.into(),
            writable,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Layout {
    Legacy { writable: bool },
    Profile(Vec<Grant>),
}

impl Layout {
    /// None denotes --help alone. No option ever accepts a path.
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Option<Self>, String> {
        let mut args = args.into_iter();
        let Some(first) = args.next() else {
            return Ok(Some(Self::Legacy { writable: false }));
        };
        if first == OsStr::new("--write") || first == OsStr::new("--help") {
            if args.next().is_some() {
                return Err(USAGE.into());
            }
            return Ok((first == OsStr::new("--write")).then_some(Self::Legacy { writable: true }));
        }
        let mut grants: Vec<Grant> = Vec::new();
        let mut flag = Some(first);
        while let Some(current) = flag {
            if current != OsStr::new("--grant") {
                return Err(USAGE.into());
            }
            if grants.len() >= MAX_GRANTS {
                return Err("at most eight grants are allowed".into());
            }
            let value = args.next().ok_or_else(|| USAGE.to_string())?;
            let grant = Grant::parse(value.to_str().ok_or_else(|| USAGE.to_string())?)?;
            if grants
                .iter()
                .any(|g| g.id == grant.id || g.alias == grant.alias)
            {
                return Err("grant IDs and aliases must be unique".into());
            }
            grants.push(grant);
            flag = args.next();
        }
        Ok(Some(Self::Profile(grants)))
    }
}

fn bounded_text(path: &str, limit: u64) -> Result<String, String> {
    let mut value = String::new();
    File::open(path)
        .and_then(|f| f.take(limit + 1).read_to_string(&mut value))
        .map_err(|_| "cannot read required Linux sandbox metadata".to_owned())?;
    if value.len() as u64 > limit {
        return Err("sandbox metadata exceeds the validation limit".into());
    }
    Ok(value)
}

pub fn check(layout: &Layout) -> Result<(), String> {
    const PROC_LIMIT: u64 = 4 * 1024 * 1024;
    verify(
        layout,
        &bounded_text("/proc/self/status", PROC_LIMIT)?,
        &bounded_text("/proc/self/mountinfo", PROC_LIMIT)?,
        &bounded_text("/proc/net/dev", PROC_LIMIT)?,
    )?;
    if let Layout::Profile(grants) = layout {
        // Private cgroup v2 namespace with this very process at its root. A
        // host-side request for the right Docker flags alone isn't enforcement.
        let meta = |name| {
            bounded_text(name, 4096).map_err(|_| "cannot verify private cgroup v2 resource limits (CPU, RAM, no swap, PIDs); no session was started".to_string())
        };
        verify_cgroup(
            std::process::id(),
            &meta("/proc/self/cgroup")?,
            &meta("/sys/fs/cgroup/cgroup.procs")?,
            &meta("/sys/fs/cgroup/cpu.max")?,
            &meta("/sys/fs/cgroup/memory.max")?,
            &meta("/sys/fs/cgroup/memory.swap.max")?,
            &meta("/sys/fs/cgroup/pids.max")?,
        )?;
        check_parent_contents(Path::new("/workspaces"), grants)?;
    }
    Ok(())
}

fn check_parent_contents(parent: &Path, grants: &[Grant]) -> Result<(), String> {
    let error = || {
        "the image must have an ordinary /workspaces directory containing only the approved mountpoints".to_owned()
    };
    if !fs::symlink_metadata(parent).map_err(|_| error())?.is_dir() {
        return Err(error());
    }
    let mut remaining: HashSet<&str> = grants.iter().map(|g| g.id.as_str()).collect();
    let mut identities = HashSet::new();
    for entry in fs::read_dir(parent).map_err(|_| error())? {
        let entry = entry.map_err(|_| error())?;
        // Two independent mount IDs must not alias the same root inode, even
        // when one ID is RW and the other is RO. Host-side native identities
        // remain authoritative on virtualized Desktop file shares.
        let meta = fs::symlink_metadata(entry.path()).map_err(|_| error())?;
        if !meta.is_dir()
            || meta.ino() == 0
            || !identities.insert((meta.dev(), meta.ino()))
            || !entry
                .file_name()
                .to_str()
                .is_some_and(|s| remaining.remove(s))
        {
            return Err(error());
        }
    }
    if !remaining.is_empty() {
        return Err(error());
    }
    Ok(())
}

fn status_value<'a>(data: &'a str, key: &str) -> Option<&'a str> {
    let mut found = data.lines().filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| value.trim())
    });
    let value = found.next()?;
    found.next().is_none().then_some(value)
}

struct Mount<'a> {
    id: u64,
    parent: u64,
    point: &'a str,
    root: &'a str,
    options: &'a str,
    private: bool,
    fstype: &'a str,
}
impl Mount<'_> {
    fn mode(&self, writable: bool) -> bool {
        let has = |s: &str| self.options.split(',').any(|v| v == s);
        has(if writable { "rw" } else { "ro" }) && !has(if writable { "ro" } else { "rw" })
    }
}

fn mount_table(text: &str) -> Result<HashMap<&str, Mount<'_>>, String> {
    let invalid = || "invalid or ambiguous Linux mount table".to_string();
    let mut table = HashMap::new();
    let mut ids = HashSet::new();
    for line in text.lines() {
        let (pre, post) = line.split_once(" - ").ok_or_else(invalid)?;
        let mut pre = pre.split_ascii_whitespace();
        let mut post = post.split_ascii_whitespace();
        let id = pre
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(invalid)?;
        let parent = pre
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(invalid)?;
        pre.next().filter(|s| s.contains(':')).ok_or_else(invalid)?;
        let root = pre
            .next()
            .filter(|s| s.starts_with('/'))
            .ok_or_else(invalid)?;
        let point = pre
            .next()
            .filter(|s| s.starts_with('/'))
            .ok_or_else(invalid)?;
        let options = pre.next().ok_or_else(invalid)?;
        let private = !pre.any(|field| {
            field.starts_with("shared:")
                || field.starts_with("master:")
                || field.starts_with("propagate_from:")
        });
        let fstype = post.next().ok_or_else(invalid)?;
        if post.next().is_none()
            || post.next().is_none()
            || post.next().is_some()
            || !ids.insert(id)
        {
            return Err(invalid());
        }
        // Reject stacked mounts, even with the same mode: do not trust a
        // covered entry. Kernel mountinfo escapes whitespace in paths.
        let mount = Mount {
            id,
            parent,
            point,
            root,
            options,
            private,
            fstype,
        };
        if table.insert(point, mount).is_some() {
            return Err(invalid());
        }
    }
    Ok(table)
}

// Docker constructs these runtime mounts even for a scratch image. The host
// inspect must separately reject ANY unexpected user data bind (including
// over a standard target). No broad /proc, /sys, /dev or /etc prefix exception.
fn runtime_mount(m: &Mount<'_>) -> bool {
    match m.point {
        "/" => true,
        "/proc" => m.fstype == "proc" && m.root == "/",
        "/sys" => m.fstype == "sysfs" && m.mode(false),
        "/sys/fs/cgroup" => m.fstype == "cgroup2" && m.mode(false),
        "/dev" => m.fstype == "tmpfs",
        "/dev/pts" => m.fstype == "devpts",
        // Some runtimes bind the container devpts node instead of symlinking.
        "/dev/ptmx" => m.fstype == "devpts" && m.root == "/ptmx",
        "/dev/mqueue" => m.fstype == "mqueue",
        "/dev/shm" | "/dev/null" | "/dev/zero" | "/dev/full" | "/dev/random" | "/dev/urandom"
        | "/dev/tty" | "/dev/console" => m.fstype == "tmpfs",
        "/etc/hostname" | "/etc/hosts" | "/etc/resolv.conf" => true,
        "/proc/bus" | "/proc/fs" | "/proc/irq" | "/proc/sys" | "/proc/sysrq-trigger" => {
            m.fstype == "proc" && m.mode(false)
        }
        "/proc/asound"
        | "/proc/acpi"
        | "/proc/kcore"
        | "/proc/keys"
        | "/proc/interrupts"
        | "/proc/latency_stats"
        | "/proc/timer_list"
        | "/proc/timer_stats"
        | "/proc/sched_debug"
        | "/proc/scsi"
        | "/sys/firmware"
        | "/sys/devices/virtual/powercap" => m.fstype == "tmpfs",
        name => {
            m.fstype == "tmpfs"
                && name
                    .strip_prefix("/sys/devices/system/cpu/cpu")
                    .and_then(|s| s.strip_suffix("/thermal_throttle"))
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
        }
    }
}

fn verify(layout: &Layout, status: &str, mounts: &str, interfaces: &str) -> Result<(), String> {
    for name in ["Uid", "Gid"] {
        let mut ids = status_value(status, name)
            .unwrap_or_default()
            .split_whitespace();
        if !(0..4).all(|_| {
            ids.next()
                .and_then(|s| s.parse::<u32>().ok())
                .is_some_and(|id| id != 0)
        }) || ids.next().is_some()
        {
            return Err("sandbox must run with nonzero user and group IDs".into());
        }
    }
    for name in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        if status_value(status, name).and_then(|v| u64::from_str_radix(v, 16).ok()) != Some(0) {
            return Err("sandbox must drop all Linux capabilities".into());
        }
    }
    if status_value(status, "NoNewPrivs") != Some("1")
        || status_value(status, "Seccomp") != Some("2")
    {
        return Err("no-new-privileges and a seccomp filter are required".into());
    }
    let mut names = interfaces
        .lines()
        .filter_map(|s| s.split_once(':').map(|(n, _)| n.trim()));
    if names.next() != Some("lo") || names.next().is_some() {
        return Err("sandbox network must contain only loopback".into());
    }

    let table = mount_table(mounts)?;
    let root = table
        .get("/")
        .filter(|m| m.mode(false))
        .ok_or_else(|| "a read-only root mount is required".to_string())?;
    if !table.get("/proc").is_some_and(runtime_mount) {
        return Err("a dedicated procfs mount is required".into());
    }
    match layout {
        Layout::Legacy { writable } => {
            if !table
                .get("/workspace")
                .is_some_and(|m| m.parent == root.id && m.mode(*writable))
                || table.keys().any(|p| p.starts_with("/workspace/"))
            {
                return Err("a separate /workspace mount matching the selected mode, without nested mounts, is required".into());
            }
        }
        Layout::Profile(grants) => {
            let err = || {
                "actual workspace mounts must exactly match the approved IDs and modes; extra, nested, missing or stacked mounts are forbidden".to_string()
            };
            if grants.is_empty() || grants.len() > MAX_GRANTS {
                return Err(err());
            }
            if !table.get("/sys/fs/cgroup").is_some_and(runtime_mount) {
                return Err("profile mode requires a read-only private cgroup v2 mount with verifiable limits".into());
            }
            let mut expected = grants
                .iter()
                .map(|g| (format!("/workspaces/{}", g.id), g.writable))
                .collect::<HashMap<_, _>>();
            if expected.len() != grants.len() {
                return Err(err());
            }
            for m in table.values() {
                if let Some(writable) = expected.remove(m.point) {
                    // /workspaces is ordinary image storage, never a host
                    // parent bind. Sibling mounts attach directly to root.
                    if m.parent != root.id || !m.mode(writable) || !m.private {
                        return Err(err());
                    }
                } else if !runtime_mount(m) {
                    return Err(err());
                }
            }
            if !expected.is_empty() {
                return Err(err());
            }
        }
    }
    Ok(())
}

fn verify_cgroup(
    pid: u32,
    group: &str,
    members: &str,
    cpu: &str,
    memory: &str,
    swap: &str,
    pids: &str,
) -> Result<(), String> {
    let bounded = |v: &str, maximum: u64| {
        v.trim()
            .parse::<u64>()
            .ok()
            .is_some_and(|n| n > 0 && n <= maximum)
    };
    let mut parts = cpu.split_ascii_whitespace();
    let quota = parts.next().and_then(|s| s.parse::<u64>().ok());
    let period = parts.next().and_then(|s| s.parse::<u64>().ok());
    if group.trim() != "0::/"
        || !members
            .lines()
            .any(|line| line.trim().parse::<u32>().ok() == Some(pid))
        || !matches!((quota, period), (Some(q), Some(p)) if q > 0 && q <= p)
        || parts.next().is_some()
        || !bounded(memory, 256 * 1024 * 1024)
        || swap.trim() != "0"
        || !bounded(pids, 64)
    {
        return Err("unverified cgroup membership or resource limits; required: private cgroup v2, at most 1 CPU, 256 MiB RAM, zero swap and 64 PIDs".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, DirBuilderExt};
    const STATUS: &str = "Uid:\t1000 1000 1000 1000\nGid:\t1000 1000 1000 1000\nCapInh: 0\nCapPrm: 0\nCapEff: 0\nCapBnd: 0\nCapAmb: 0\nNoNewPrivs: 1\nSeccomp: 2\n";
    const MOUNTS: &str = "1 9 0:1 / / ro,relatime - overlay overlay rw\n2 1 0:2 / /proc rw - proc proc rw\n3 1 0:3 /x /workspace ro,relatime - ext4 disk rw\n";
    const NET: &str = "Inter-| Receive\n face | bytes\n  lo: 0 0\n";
    const A: &str = "0123456789abcdef0123456789abcdef";
    const B: &str = "0123456789abcdef0123456789abcde0";

    fn legacy(writable: bool) -> Layout {
        Layout::Legacy { writable }
    }
    fn parse(words: &[&str]) -> Result<Option<Layout>, String> {
        Layout::parse(words.iter().map(OsString::from))
    }
    fn spec(id: &str, mode: &str, alias: &str) -> String {
        format!("{id}:{mode}:{alias}")
    }
    fn profile() -> Layout {
        parse(&[
            "--grant",
            &spec(A, "rw", "work"),
            "--grant",
            &spec(B, "ro", "docs"),
        ])
        .unwrap()
        .unwrap()
    }
    fn mounts() -> String {
        format!("1 9 0:1 / / ro,relatime - overlay overlay rw\n2 1 0:2 / /proc rw - proc proc rw\n3 1 0:3 /x /workspaces/{A} rw - ext4 disk rw\n4 1 0:3 /y /workspaces/{B} ro - ext4 disk rw\n5 1 0:4 / /sys ro,nosuid,nodev,noexec - sysfs sysfs ro\n6 5 0:5 / /sys/fs/cgroup ro,nosuid,nodev,noexec - cgroup2 cgroup ro\n7 2 0:6 /null /proc/keys rw - tmpfs tmpfs rw\n8 2 0:2 /sys /proc/sys ro - proc proc rw\n")
    }
    #[test]
    fn requires_the_workspace_mode_selected_by_its_launcher() {
        assert!(verify(&legacy(false), STATUS, MOUNTS, NET).is_ok());
        assert!(verify(&legacy(true), STATUS, MOUNTS, NET).is_err());
        let rw = MOUNTS.replace("/workspace ro,", "/workspace rw,");
        assert!(verify(&legacy(true), STATUS, &rw, NET).is_ok());
        assert!(verify(&legacy(false), STATUS, &rw, NET).is_err());
    }
    #[test]
    fn rejects_direct_host_like_or_ambiguous_runtime_metadata() {
        for bad in [
            MOUNTS.replace("/workspace", "/not-mounted-here"),
            MOUNTS.replace(" / ro,", " / rw,"),
            MOUNTS.replace(" - proc proc ", " - tmpfs tmpfs "),
            format!("{MOUNTS}4 1 0:3 /x /workspace ro - ext4 disk rw\n"),
            format!("{MOUNTS}5 3 0:3 /x /workspace/nested ro - ext4 disk rw\n"),
        ] {
            assert!(verify(&legacy(false), STATUS, &bad, NET).is_err());
        }
        for bad in [
            STATUS.replace("1000 1000 1000 1000", "1000 0 1000 1000"),
            STATUS.replace("CapBnd: 0", "CapBnd: 1"),
            STATUS.replace("NoNewPrivs: 1", "NoNewPrivs: 0"),
            STATUS.replace("Seccomp: 2", "Seccomp: 0"),
        ] {
            assert!(verify(&legacy(false), &bad, MOUNTS, NET).is_err());
        }
        assert!(verify(&legacy(false), STATUS, MOUNTS, &format!("{NET} eth0: 0\n")).is_err());
    }
    #[test]
    fn grant_argv_cannot_select_paths_aliases_as_ids_or_implicit_modes() {
        assert_eq!(parse(&[]).unwrap(), Some(legacy(false)));
        assert_eq!(parse(&["--write"]).unwrap(), Some(legacy(true)));
        assert_eq!(parse(&["--help"]).unwrap(), None);
        let good = spec(A, "rw", "my-project-2");
        assert_eq!(
            parse(&["--grant", &good]).unwrap(),
            Some(Layout::Profile(vec![Grant::parse(&good).unwrap()]))
        );
        for text in [
            spec(&A.to_uppercase(), "rw", "ok"),
            spec("../etc", "rw", "ok"),
            spec("0", "rw", "ok"),
            spec(A, "RO", "ok"),
            spec(A, "", "ok"),
            spec(A, "ro", "x-"),
            spec(A, "rw", "3p"),
            spec(A, "rw", "root"),
            spec(A, "rw", "default"),
            spec(A, "rw", "A"),
            spec(A, "ro", "a_b"),
            spec(A, "ro", "a/b"),
            spec(A, "ro", "한글"),
            spec(A, "ro", &"a".repeat(33)),
            spec(A, "ro", "a:x"),
            format!("{A}:rw"),
            format!("{A}:rw:"),
            "--write".into(),
        ] {
            assert!(parse(&["--grant", &text]).is_err(), "{text}");
        }
        for argv in [
            vec!["--grant"],
            vec!["--grant", &good, "--write"],
            vec!["--write", "--grant", &good],
            vec!["--help", "--write"],
            vec!["/tmp"],
        ] {
            assert!(parse(&argv).is_err());
        }
        assert!(parse(&["--grant", &good, "--grant", &spec(A, "ro", "other")]).is_err());
        assert!(parse(&["--grant", &good, "--grant", &spec(B, "ro", "my-project-2")]).is_err());
        let values: Vec<OsString> = (0..=MAX_GRANTS)
            .flat_map(|n| {
                [
                    OsString::from("--grant"),
                    OsString::from(format!("{n:032x}:ro:dir-{n}")),
                ]
            })
            .collect();
        assert!(Layout::parse(values[..2 * MAX_GRANTS].iter().cloned()).is_ok());
        assert!(Layout::parse(values).is_err());
    }
    #[test]
    fn exact_mount_set_requires_expected_siblings_modes_and_no_extra_data_anywhere() {
        let layout = profile();
        let valid = mounts();
        assert!(verify(&layout, STATUS, &valid, NET).is_ok());
        for bad in [
            valid.replace(&format!("/{A} rw"), &format!("/{A} ro")),
            valid.replace(&format!("/{B} ro"), &format!("/{B} rw")),
            valid.replace(&format!("/{A} rw"), &format!("/{A} ro,rw")),
            valid.replace(&format!("/workspaces/{B}"), "/workspaces/other"),
            valid.replace("4 1 0:3", "4 3 0:3"),
            valid.replace(&format!("/{A} rw -"), &format!("/{A} rw shared:31 -")),
            valid.replace(&format!("/{B} ro -"), &format!("/{B} ro master:10 -")),
            valid.replace(" - cgroup2 ", " - tmpfs "),
            valid.replace("/sys/fs/cgroup ro,", "/sys/fs/cgroup rw,"),
            valid.replace("/ /proc rw", "/other /proc rw"),
            format!("{valid}9 1 0:6 /z /workspaces ro - ext4 disk rw\n"),
            format!("{valid}9 1 0:6 /z /workspaces/extra ro - ext4 disk rw\n"),
            format!("{valid}9 3 0:6 /z /workspaces/{A}/nested rw - ext4 disk rw\n"),
            format!("{valid}9 1 0:6 /z /workspaces/{B} ro - ext4 disk rw\n"),
            format!("{valid}9 1 0:6 /z /another-data-bind rw - ext4 disk rw\n"),
            format!("{valid}9 2 0:6 /z /proc/self/status ro - tmpfs tmpfs ro\n"),
            format!("{valid}9 6 0:6 /z /sys/fs/cgroup/cpu.max ro - tmpfs tmpfs ro\n"),
            format!("{valid}malformed\n"),
        ] {
            assert!(verify(&layout, STATUS, &bad, NET).is_err(), "{bad}");
        }
        assert!(verify(&layout, STATUS, MOUNTS, NET).is_err());
        assert!(verify(&legacy(false), STATUS, &valid, NET).is_err());
    }
    #[test]
    fn cgroup_values_must_bound_actual_process_and_forbid_swap() {
        let good = [
            "0::/\n",
            "1\n17\n",
            "100000 100000\n",
            "268435456\n",
            "0\n",
            "64\n",
        ];
        let checked = |v: [&str; 6]| verify_cgroup(17, v[0], v[1], v[2], v[3], v[4], v[5]);
        assert!(checked(good).is_ok());
        for (pos, bad) in [
            (0, "0::/other"),
            (1, "1\n71\n"),
            (2, "max 100000"),
            (2, "100001 100000"),
            (2, "0 0"),
            (2, "1 2 extra"),
            (3, "max"),
            (3, "268435457"),
            (3, "0"),
            (4, "max"),
            (4, "1"),
            (5, "max"),
            (5, "65"),
            (5, "0"),
        ] {
            let mut data = good;
            data[pos] = bad;
            assert!(checked(data).is_err());
        }
        assert!(checked(["0::/", "17", "50000 100000", "134217728", "0", "32"]).is_ok());
    }
    #[test]
    fn image_parent_rejects_unregistered_ordinary_entries_and_symlinks() {
        let Layout::Profile(grants) = profile() else {
            panic!()
        };
        // A fresh private fixture; production never accepts this path.
        let mut n = 0;
        let dir = loop {
            let path = std::env::temp_dir()
                .join(format!("workspace-mcp-parent-{}-{n}", std::process::id()));
            n += 1;
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => break path,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("test parent: {e}"),
            }
        };
        fs::create_dir(dir.join(A)).unwrap();
        assert!(check_parent_contents(&dir, &grants).is_err());
        symlink(A, dir.join(B)).unwrap();
        assert!(check_parent_contents(&dir, &grants).is_err());
        fs::remove_file(dir.join(B)).unwrap();
        fs::create_dir(dir.join(B)).unwrap();
        assert!(check_parent_contents(&dir, &grants).is_ok());
        fs::write(dir.join(".extra"), "excluded").unwrap();
        assert!(check_parent_contents(&dir, &grants).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
