//! Clearing what a machine keeps for no one: downloaded packages, old
//! journal entries, rotated logs, crash dumps, oversized container logs,
//! and the images and build cache Docker no longer needs. Only what the
//! panel names, only these kinds, and never an app's data.

use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use daemon_core::safefs::Dir;
use daemon_inventory::background;
use daemon_jobs::{capture_child, Failure, JobContext};
use daemon_protocol::DiskTarget;
use daemon_services::docker::DockerAdapter;
use serde::Serialize;
use serde_json::{json, Value};

use super::disk_usage::df;

/// The newest journal entries kept, as journalctl is told.
const JOURNAL_KEEP: u64 = 200 * 1024 * 1024;
/// A container's log is only worth emptying from here.
const LOG_AT_LEAST: u64 = 50 * 1024 * 1024;
/// A rotated log somebody wrote to in the last day may still be in use.
const ROTATED_FOR: Duration = Duration::from_secs(24 * 60 * 60);
/// Folders this deep in /var/log are looked in.
const LOG_DEPTH: usize = 5;
const LOGS: &str = "/var/log";
const CRASHES: [&str; 2] = ["/var/crash", "/var/lib/systemd/coredump"];
/// Where each package manager keeps what it downloaded.
const PACKAGES: [&str; 4] = [
    "/var/cache/apt/archives",
    "/var/cache/dnf",
    "/var/cache/libdnf5",
    "/var/cache/yum",
];

#[derive(Debug, Default, Serialize)]
pub struct Cleanable {
    /// All the journal takes, and what clearing it down gives back.
    pub journal_size: u64,
    pub journal: u64,
    pub packages: u64,
    pub old_logs: Files,
    pub crash_dumps: Files,
    pub container_logs: Vec<ContainerLog>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Files {
    pub count: u64,
    pub bytes: u64,
}

impl Files {
    fn add(&mut self, bytes: u64) {
        self.count += 1;
        self.bytes += bytes;
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ContainerLog {
    pub container: String,
    pub bytes: u64,
}

/// What clearing each kind would give back now.
pub fn cleanable(docker_root: Option<&Path>, containers: &[(String, String)]) -> Cleanable {
    let journal_size = journal();
    Cleanable {
        journal_size,
        journal: journal_size.saturating_sub(JOURNAL_KEEP),
        packages: packages(),
        old_logs: old_logs(Path::new(LOGS), now(), false),
        crash_dumps: crash_dumps(false),
        container_logs: docker_root
            .map(|root| container_logs(root, containers))
            .unwrap_or_default(),
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// What the files under `dir` that `wanted` picks take, following no link.
fn sum(dir: &Path, depth: usize, wanted: &dyn Fn(&OsStr) -> bool) -> u64 {
    let mut total = 0;
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.is_dir() && depth > 0 {
            total += sum(&entry.path(), depth - 1, wanted);
        } else if meta.is_file() && wanted(&entry.file_name()) {
            total += meta.blocks() * 512;
        }
    }
    total
}

/// Only the journal on disk: the one in /run is memory.
fn journal() -> u64 {
    sum(Path::new("/var/log/journal"), 2, &|_| true)
}

fn packages() -> u64 {
    let package = |name: &OsStr| {
        Path::new(name)
            .extension()
            .is_some_and(|e| e == "deb" || e == "rpm")
    };
    PACKAGES
        .iter()
        .map(|dir| sum(Path::new(dir), 4, &package))
        .sum()
}

/// Whether a name in /var/log is a log that was rotated out: `syslog.1`,
/// `nginx/access.log.12.gz`, `messages-20261224`, `boot.log.old`. Never a
/// database's own files, which some keep there (`mysql-bin.000012`), nor
/// somebody's archive (`backup.sql.gz`).
fn rotated(name: &str) -> bool {
    let bare = [".gz", ".xz", ".bz2", ".zst", ".lz4"]
        .iter()
        .find_map(|end| name.strip_suffix(end));
    let compressed = bare.is_some();
    let name = bare.unwrap_or(name);
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    // A stem ending in a digit is a version (`php8.4`), not a rotation.
    let numbered = name.rsplit_once('.').is_some_and(|(stem, end)| {
        stem.ends_with(|c: char| !c.is_ascii_digit())
            && digits(end)
            && end.len() <= 3
            && !end.starts_with('0')
    });
    let dated = name
        .rsplit_once('-')
        .map(|(stem, end)| (stem, end.strip_suffix(".log").unwrap_or(end)))
        .is_some_and(|(stem, end)| !stem.is_empty() && digits(end) && end.len() == 8);
    let logged = name.ends_with(".log");

    numbered || dated || name.ends_with(".log.old") || (compressed && logged)
}

/// The rotated logs under `/var/log`, counted, or removed as well. Goes
/// from one open folder to the next, so a link planted by a user who owns
/// one of them leads nowhere. The journal and the audit trail stay.
fn old_logs(root: &Path, now: i64, remove: bool) -> Files {
    let mut found = Files::default();
    if let Ok(dir) = Dir::open(root) {
        for name in dir.names().unwrap_or_default() {
            if name != "journal" && name != "audit" {
                visit(&dir, &name, LOG_DEPTH, now, remove, &mut found);
            }
        }
    }
    found
}

fn visit(dir: &Dir, name: &OsStr, depth: usize, now: i64, remove: bool, found: &mut Files) {
    let Ok(stat) = dir.stat(name) else { return };
    if stat.is_dir() && depth > 0 {
        let Ok(inner) = dir.sub(name) else { return };
        for child in inner.names().unwrap_or_default() {
            visit(&inner, &child, depth - 1, now, remove, found);
        }
        return;
    }
    let old = now - stat.modified >= ROTATED_FOR.as_secs() as i64;
    if stat.is_file()
        && old
        && name.to_str().is_some_and(rotated)
        && (!remove || dir.remove_file(name).is_ok())
    {
        found.add(stat.size);
    }
}

fn crash_dumps(remove: bool) -> Files {
    let mut found = Files::default();
    for folder in CRASHES {
        let Ok(dir) = Dir::open_strict(Path::new(folder)) else {
            continue;
        };
        for name in dir.names().unwrap_or_default() {
            let Ok(stat) = dir.stat(&name) else { continue };
            if stat.is_file() && (!remove || dir.remove_file(&name).is_ok()) {
                found.add(stat.size);
            }
        }
    }
    found
}

/// Docker's json-file log of a container. Only root can write in there.
fn log_path(docker_root: &Path, id: &str) -> Option<PathBuf> {
    let plain = id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit());
    plain.then(|| {
        docker_root
            .join("containers")
            .join(id)
            .join(format!("{id}-json.log"))
    })
}

fn container_logs(docker_root: &Path, containers: &[(String, String)]) -> Vec<ContainerLog> {
    let mut logs: Vec<ContainerLog> = containers
        .iter()
        .filter_map(|(id, name)| {
            let meta = std::fs::symlink_metadata(log_path(docker_root, id)?).ok()?;
            let bytes = meta.blocks() * 512;
            (meta.is_file() && bytes >= LOG_AT_LEAST).then(|| ContainerLog {
                container: name.clone(),
                bytes,
            })
        })
        .collect();
    logs.sort_by_key(|l| std::cmp::Reverse(l.bytes));
    logs
}

/// Empties the logs `container_logs` lists. Docker keeps writing to the
/// same file, at its end, so nothing restarts.
fn empty_container_logs(docker_root: &Path, containers: &[(String, String)]) -> Files {
    let big: Vec<String> = container_logs(docker_root, containers)
        .into_iter()
        .map(|l| l.container)
        .collect();
    let mut emptied = Files::default();
    for (id, name) in containers {
        if !big.contains(name) {
            continue;
        }
        let Some(path) = log_path(docker_root, id) else {
            continue;
        };
        let size = std::fs::symlink_metadata(&path)
            .map(|m| m.blocks() * 512)
            .unwrap_or(0);
        if size < LOG_AT_LEAST {
            continue;
        }
        let file = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path);
        if file.and_then(|f| f.set_len(0)).is_ok() {
            emptied.add(size);
        }
    }
    emptied
}

/// Clears what was asked for, one kind after another. One that fails is
/// said and the rest still run; only when nothing worked does the job fail.
pub async fn clean(
    ctx: &JobContext,
    what: &[DiskTarget],
    images: &[String],
    build_cache: bool,
) -> Result<Value, Failure> {
    let (_, _, before) = df("/").await;
    let mut done: Vec<Value> = Vec::new();
    let mut skipped: Vec<Value> = Vec::new();
    let steps = what.len() + usize::from(build_cache || !images.is_empty());
    let mut cancel = ctx.cancel.clone();

    for (index, target) in what.iter().enumerate() {
        if *cancel.borrow() {
            return Err(Failure::new("cancelled", "stopped before it was done"));
        }
        ctx.progress
            .phase("clearing", Some((index * 100 / steps.max(1)) as u8))
            .await;
        let result = match target {
            DiskTarget::Packages => {
                let before = background::run(packages).await.unwrap_or(0);
                let (program, args): (&str, &[&str]) = if Path::new("/usr/bin/apt-get").exists() {
                    ("apt-get", &["clean"])
                } else if Path::new("/usr/bin/dnf").exists() {
                    ("dnf", &["clean", "packages"])
                } else {
                    ("yum", &["clean", "packages"])
                };
                match run(program, args, &mut cancel).await {
                    Ok(()) => {
                        Ok(before.saturating_sub(background::run(packages).await.unwrap_or(0)))
                    }
                    Err(why) => Err(why),
                }
            }
            DiskTarget::Journal => {
                let before = background::run(journal).await.unwrap_or(0);
                match run("journalctl", &["--vacuum-size=200M"], &mut cancel).await {
                    Ok(()) => {
                        Ok(before.saturating_sub(background::run(journal).await.unwrap_or(0)))
                    }
                    Err(why) => Err(why),
                }
            }
            DiskTarget::OldLogs => gone(|| old_logs(Path::new(LOGS), now(), true)).await,
            DiskTarget::CrashDumps => gone(|| crash_dumps(true)).await,
            DiskTarget::ContainerLogs => match docker_containers().await {
                Ok((root, containers)) => {
                    gone(move || empty_container_logs(&root, &containers)).await
                }
                Err(why) => Err(why),
            },
        };
        let name = json!(target);
        match result {
            Ok(bytes) => done.push(json!({"what": name, "bytes": bytes})),
            Err(why) => skipped.push(json!({"what": name, "reason": why})),
        }
    }

    if build_cache || !images.is_empty() {
        ctx.progress.phase("clearing", Some(80)).await;
        match DockerAdapter::default()
            .prune(images, &[], build_cache)
            .await
        {
            Ok(pruned) => {
                let sizes = pruned["images"].as_array().into_iter().flatten();
                if !images.is_empty() {
                    let count = pruned["images"].as_array().map_or(0, Vec::len);
                    let bytes: u64 = sizes.filter_map(|i| i["size"].as_u64()).sum();
                    done.push(json!({"what": "images", "bytes": bytes, "count": count}));
                }
                if build_cache {
                    done.push(json!({"what": "build_cache", "bytes": pruned["build_cache"]}));
                }
                for kept in pruned["skipped"].as_array().into_iter().flatten() {
                    skipped.push(json!({"what": "images", "reason": kept["reason"]}));
                }
            }
            Err(e) => skipped.push(json!({"what": "docker", "reason": e.to_string()})),
        }
    }

    if done.is_empty() && !skipped.is_empty() {
        let reasons: Vec<String> = skipped
            .iter()
            .filter_map(|s| s["reason"].as_str().map(str::to_string))
            .collect();
        return Err(Failure::new("clearing", reasons.join("; ")));
    }
    let (total, used, available) = df("/").await;

    Ok(json!({
        "done": done,
        "skipped": skipped,
        "freed": available.zip(before).map(|(after, before)| after.saturating_sub(before)),
        "total": total,
        "used": used,
        "available": available,
    }))
}

async fn gone<F>(work: F) -> Result<u64, String>
where
    F: FnOnce() -> Files + Send + 'static,
{
    background::run(work)
        .await
        .map(|files| files.bytes)
        .ok_or_else(|| "it stopped unexpectedly".into())
}

async fn docker_containers() -> Result<(PathBuf, Vec<(String, String)>), String> {
    let docker = DockerAdapter::default();
    let store = docker.store().await.map_err(|e| e.to_string())?;
    let containers = docker.names().await.map_err(|e| e.to_string())?;
    Ok((store.root, containers))
}

async fn run(
    program: &str,
    args: &[&str],
    cancel: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    let ran = capture_child(program, args, &[], Duration::from_secs(120), cancel, 200).await;
    if ran.code() == Some(0) {
        return Ok(());
    }
    Err(ran
        .stderr()
        .iter()
        .rev()
        .find(|line| !line.trim().is_empty())
        .map(|line| line.trim().to_string())
        .unwrap_or_else(|| format!("{program} didn't finish")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_logs_that_were_rotated_out_count() {
        for old in [
            "syslog.1",
            "syslog.2.gz",
            "access.log.12.gz",
            "messages-20261224",
            "access.log-20261224.gz",
            "app-20261224.log",
            "boot.log.old",
            "dpkg.log.gz",
        ] {
            assert!(rotated(old), "{old}");
        }
        for kept in [
            "syslog",
            "access.log",
            "mysql-bin.000012",
            "mariadb-bin.000001",
            "relay-bin.000123",
            "backup.sql.gz",
            "data-2026.tar.gz",
            "wtmp",
            "app-2026-12-31.log",
            "report.007",
            ".1",
            "-20261224",
            "release-1.2.3",
            "php8.4",
        ] {
            assert!(!rotated(kept), "{kept}");
        }
    }

    #[test]
    fn old_logs_go_and_everything_else_stays() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("log");
        let outside = dir.path().join("outside");
        for folder in ["nginx", "journal/abc", "audit"] {
            std::fs::create_dir_all(root.join(folder)).unwrap();
        }
        std::fs::create_dir_all(&outside).unwrap();
        for file in [
            "syslog",
            "syslog.1",
            "nginx/access.log",
            "nginx/access.log.2.gz",
            "journal/abc/system.log.1",
            "audit/audit.log.1",
            "mysql-bin.000012",
        ] {
            std::fs::write(root.join(file), vec![1u8; 1000]).unwrap();
        }
        std::fs::write(outside.join("other.log.1"), "keep").unwrap();
        // A folder a service owns could point anywhere.
        std::os::unix::fs::symlink(&outside, root.join("app")).unwrap();
        std::os::unix::fs::symlink(outside.join("other.log.1"), root.join("x.log.1")).unwrap();
        let tomorrow = now() + 2 * 24 * 60 * 60;

        assert_eq!(old_logs(&root, now(), true), Files::default(), "too new");
        let two = Files {
            count: 2,
            bytes: 2000,
        };
        assert_eq!(old_logs(&root, tomorrow, false), two);
        assert!(root.join("syslog.1").exists(), "only counted");
        assert_eq!(old_logs(&root, tomorrow, true), two);

        assert!(!root.join("syslog.1").exists());
        assert!(!root.join("nginx/access.log.2.gz").exists());
        for kept in [
            "syslog",
            "nginx/access.log",
            "journal/abc/system.log.1",
            "audit/audit.log.1",
            "mysql-bin.000012",
            "x.log.1",
        ] {
            assert!(root.join(kept).symlink_metadata().is_ok(), "{kept}");
        }
        assert!(outside.join("other.log.1").exists());
    }

    #[test]
    fn a_big_container_log_is_emptied_in_place_and_small_ones_are_left() {
        let docker = tempfile::tempdir().unwrap();
        let (big, small) = ("a".repeat(64), "b".repeat(64));
        for (id, bytes) in [(&big, LOG_AT_LEAST as usize + 4096), (&small, 4096)] {
            let path = log_path(docker.path(), id).unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, vec![7u8; bytes]).unwrap();
        }
        let containers = [
            (big.clone(), "web".to_string()),
            (small.clone(), "db".to_string()),
            ("../../etc".to_string(), "odd".to_string()),
        ];

        let listed = container_logs(docker.path(), &containers);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].container, "web");

        let emptied = empty_container_logs(docker.path(), &containers);
        assert_eq!(emptied.count, 1);
        let size = |id: &str| {
            std::fs::metadata(log_path(docker.path(), id).unwrap())
                .unwrap()
                .len()
        };
        assert_eq!((size(&big), size(&small)), (0, 4096));
    }
}
