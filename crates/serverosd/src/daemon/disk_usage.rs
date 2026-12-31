//! What's using a machine's disk, read-only: everything big on one
//! filesystem, how full it is, what Docker keeps, which deleted files are
//! still held open, and what could be cleared. Nothing is deleted here;
//! `disk_clean` does that, when the panel asks for it by name.

use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use daemon_inventory::background;
use daemon_jobs::Failure;
use daemon_services::docker::DockerAdapter;
use daemon_services::images::Store;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::process::Command;

use super::disk_clean::{self, Cleanable};
use super::disk_walk::{self, Node};

/// Biggest folders and files reported.
const TOP: usize = 800;
/// Longest the walk runs; a huge disk reports what it got through.
const WALK_LIMIT: Duration = Duration::from_secs(60);
/// Longest Docker gets to add up its images and volumes.
const DOCKER_LIMIT: Duration = Duration::from_secs(75);
/// Anything smaller isn't worth listing.
const MIN_BYTES: u64 = 10 * 1024 * 1024;
/// What panels that predate `tree` read: this many folders, this deep.
const OLD_TOP: usize = 30;
const OLD_DEPTH: usize = 3;

#[derive(Serialize)]
pub struct DiskUsage {
    pub path: String,
    pub total: Option<u64>,
    pub used: Option<u64>,
    pub available: Option<u64>,
    /// The biggest folders, for panels that predate `tree`.
    pub dirs: Vec<Dir>,
    /// Everything of 10 MB or more, biggest first, each with the folders
    /// above it.
    pub tree: Vec<Node>,
    /// The walk stopped at its time limit, so some of it may be missing.
    pub partial: bool,
    pub seconds: f64,
    pub journal: Option<u64>,
    pub docker: Option<Vec<DockerUsage>>,
    /// Docker's images, volumes, containers and build cache (as
    /// `docker_resources`), with where it keeps them and what that takes.
    pub store: Option<Value>,
    /// Deleted files a running process still holds open: their space comes
    /// back when it's restarted.
    pub held: Vec<Held>,
    /// What `disk_clean` could clear. Only for the root filesystem.
    pub clean: Option<Cleanable>,
}

#[derive(Serialize)]
pub struct Dir {
    pub path: String,
    pub bytes: u64,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct DockerUsage {
    pub kind: String,
    pub count: String,
    pub active: String,
    pub size: String,
    pub reclaimable: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Held {
    pub process: String,
    pub pid: u32,
    pub bytes: u64,
}

/// Checks a path asked for: absolute, no `..`, and a folder.
pub fn checked_path(path: Option<String>) -> Result<String, Failure> {
    let path = path.filter(|p| !p.is_empty()).unwrap_or_else(|| "/".into());
    if !path.starts_with('/') || path.split('/').any(|part| part == "..") {
        return Err(Failure::new(
            "disk",
            format!("{path} isn't an absolute path"),
        ));
    }
    if !Path::new(&path).is_dir() {
        return Err(Failure::new(
            "disk",
            format!("{path} isn't a folder on this machine"),
        ));
    }
    Ok(path)
}

pub async fn report(path: &str) -> Result<DiskUsage, Failure> {
    let started = Instant::now();
    let root = std::fs::canonicalize(path)
        .map_err(|e| Failure::new("disk", format!("could not open {path}: {e}")))?;
    let device = device_of(&root);
    let whole = path == "/";
    let docker = DockerAdapter::default();
    let store = docker.store().await.ok();
    // Docker's own folders hold millions of small files nobody can act on
    // by path. It says what's in them; walking them would take minutes.
    let ours = store
        .as_ref()
        .filter(|s| s.root.starts_with(&root) && device_of(&s.root) == device);
    let skip = ours.map(own_folders).unwrap_or_default();

    let walked = {
        let (root, skip) = (root.clone(), skip.clone());
        background::run(move || {
            let mounts = mounts();
            let at_mount = mounts.iter().any(|m| m.at == root);
            let walk = disk_walk::walk(
                &root,
                &skip,
                &second_views(&mounts, &root),
                MIN_BYTES,
                Instant::now() + WALK_LIMIT,
            );
            (walk, at_mount, held(Path::new("/proc"), device))
        })
    };
    let listed = async {
        if store.is_none() || !(whole || ours.is_some()) {
            return None;
        }
        tokio::time::timeout(DOCKER_LIMIT, docker.resources())
            .await
            .ok()?
            .ok()
    };
    let (walked, mut listed) = tokio::join!(walked, listed);
    let (walk, at_mount, held) =
        walked.ok_or_else(|| Failure::new("disk", "the scan stopped unexpectedly"))?;
    let mut walk = walk.map_err(|e| Failure::new("disk", format!("could not read {path}: {e}")))?;
    let (total, used, available) = df(path).await;

    if let (Some(store), Some(docker)) = (&store, listed.as_mut()) {
        docker["root"] = json!(store.root);
        docker["here"] = json!(ours.is_some());
    }
    if let Some(store) = ours {
        let elsewhere = walk.total + held.iter().map(|h| h.bytes).sum::<u64>();
        // On a filesystem walked to the end, Docker's folders are what's
        // left. Its own figures count shared layers more than once.
        let left = used.map(|used| used.saturating_sub(elsewhere));
        let says = listed.as_ref().map(stored);
        let bytes = match (left, says) {
            (Some(left), _) if walk.complete && at_mount => left,
            (Some(left), Some(says)) => left.min(says),
            (_, says) => says.unwrap_or(0),
        };
        if bytes >= MIN_BYTES {
            disk_walk::add(&mut walk.nodes, &root, &store.layers, bytes);
        }
        if let Some(docker) = listed.as_mut() {
            docker["bytes"] = json!(bytes);
            docker["folder"] = json!(store.layers);
        }
    }
    disk_walk::biggest(&mut walk.nodes, usize::MAX);
    let dirs = shallow(&walk.nodes, &root);
    walk.nodes.truncate(TOP);

    let clean = if whole {
        let containers = listed.as_ref().map(containers).unwrap_or_default();
        let docker_root = store.as_ref().map(|s| s.root.clone());
        background::run(move || disk_clean::cleanable(docker_root.as_deref(), &containers)).await
    } else {
        None
    };

    Ok(DiskUsage {
        path: path.to_string(),
        total,
        used,
        available,
        dirs,
        tree: walk.nodes,
        partial: !walk.complete,
        seconds: (started.elapsed().as_millis() as f64) / 1000.0,
        journal: clean.as_ref().map(|c| c.journal_size).filter(|b| *b > 0),
        docker: listed.as_ref().filter(|_| whole).map(old_rows),
        store: listed,
        held,
        clean,
    })
}

/// The filesystem a path is on.
fn device_of(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.dev()).unwrap_or(0)
}

/// Everything in Docker's folder but its volumes and its containers' logs,
/// which are the customer's, and containerd's when images are there.
fn own_folders(store: &Store) -> HashSet<PathBuf> {
    let mut folders: HashSet<PathBuf> = std::fs::read_dir(&store.root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name() != "volumes" && e.file_name() != "containers")
        .map(|e| e.path())
        .collect();
    folders.insert(store.layers.clone());
    folders
}

/// What Docker says its images, containers and build cache take together.
fn stored(docker: &Value) -> u64 {
    let number = |value: &Value| value.as_u64().unwrap_or(0);
    let written: u64 = docker["container_list"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| number(&c["written"]))
        .sum();
    number(&docker["layers"]) + number(&docker["build_cache"]["reclaimable"]) + written
}

/// `(id, name)` of every container Docker listed.
fn containers(docker: &Value) -> Vec<(String, String)> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    docker["container_list"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| (text(&c["id"]), text(&c["name"])))
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
struct Mount {
    device: String,
    /// The folder of the filesystem that's mounted: `/` but for bind mounts
    /// and subvolumes.
    from: PathBuf,
    at: PathBuf,
}

/// Every filesystem and bind mount there is.
fn mounts() -> Vec<Mount> {
    parse_mounts(&std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default())
}

fn parse_mounts(mountinfo: &str) -> Vec<Mount> {
    // Spaces and tabs in a path are written in octal.
    let path = |text: &str| PathBuf::from(text.replace("\\040", " ").replace("\\011", "\t"));
    mountinfo
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ').skip(2);
            Some(Mount {
                device: fields.next()?.to_string(),
                from: path(fields.next()?),
                at: path(fields.next()?),
            })
        })
        .collect()
}

/// Mounts that show, somewhere else, a folder the walk of `root` comes to
/// anyway: a bind mount, or a filesystem mounted twice. One folder mounted
/// on itself is not one, and Docker does that with its own.
fn second_views(mounts: &[Mount], root: &Path) -> HashSet<PathBuf> {
    mounts
        .iter()
        .filter(|mount| {
            let main = mounts
                .iter()
                .filter(|m| m.device == mount.device)
                .min_by_key(|m| m.from.components().count());
            main.and_then(|main| Some(main.at.join(mount.from.strip_prefix(&main.from).ok()?)))
                .is_some_and(|first| first != mount.at && first.starts_with(root))
        })
        .map(|mount| mount.at.clone())
        .collect()
}

/// Files somebody deleted that a process still has open, on the filesystem
/// scanned: `du` can't see them and `df` still counts them.
fn held(proc_root: &Path, device: u64) -> Vec<Held> {
    let mut seen = HashSet::new();
    let mut by_process: BTreeMap<u32, u64> = BTreeMap::new();
    for process in std::fs::read_dir(proc_root).into_iter().flatten().flatten() {
        let Some(pid) = process.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        for fd in std::fs::read_dir(process.path().join("fd"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let gone = std::fs::read_link(fd.path())
                .is_ok_and(|to| to.as_os_str().to_string_lossy().ends_with(" (deleted)"));
            if !gone {
                continue;
            }
            // Through the descriptor: the file itself, which has no name.
            let Ok(meta) = std::fs::metadata(fd.path()) else {
                continue;
            };
            if meta.is_file() && meta.dev() == device && seen.insert(meta.ino()) {
                *by_process.entry(pid).or_default() += meta.blocks() * 512;
            }
        }
    }
    let mut held: Vec<Held> = by_process
        .into_iter()
        .filter(|(_, bytes)| *bytes >= MIN_BYTES)
        .map(|(pid, bytes)| Held {
            process: std::fs::read_to_string(proc_root.join(pid.to_string()).join("comm"))
                .map(|name| name.trim().to_string())
                .unwrap_or_default(),
            pid,
            bytes,
        })
        .collect();
    held.sort_by_key(|h| std::cmp::Reverse(h.bytes));
    held.truncate(20);
    held
}

fn shallow(nodes: &[Node], root: &Path) -> Vec<Dir> {
    nodes
        .iter()
        .filter(|n| {
            !n.file
                && Path::new(&n.path)
                    .strip_prefix(root)
                    .is_ok_and(|rest| rest.components().count() <= OLD_DEPTH)
        })
        .take(OLD_TOP)
        .map(|n| Dir {
            path: n.path.clone(),
            bytes: n.bytes,
        })
        .collect()
}

/// `docker system df`'s table, as panels that predate `store` read it.
fn old_rows(docker: &Value) -> Vec<DockerUsage> {
    let list = |key: &str| docker[key].as_array().cloned().unwrap_or_default();
    let number = |value: &Value| value.as_u64().unwrap_or(0);
    let used = |item: &Value| item["containers"].as_array().is_some_and(|c| !c.is_empty());
    let row = |kind: &str, count: usize, active: usize, size: u64, free: u64| DockerUsage {
        kind: kind.into(),
        count: count.to_string(),
        active: active.to_string(),
        size: decimal(size),
        reclaimable: decimal(free),
    };
    let (images, volumes) = (list("images"), list("volumes"));
    let unused = |items: &[Value], own: &dyn Fn(&Value) -> u64| -> u64 {
        items.iter().filter(|i| !used(i)).map(own).sum()
    };

    vec![
        row(
            "Images",
            images.len(),
            images.iter().filter(|i| used(i)).count(),
            number(&docker["layers"]),
            unused(&images, &|i| {
                number(&i["size"]).saturating_sub(number(&i["shared"]))
            }),
        ),
        row(
            "Local Volumes",
            volumes.len(),
            volumes.iter().filter(|v| used(v)).count(),
            volumes.iter().map(|v| number(&v["size"])).sum(),
            unused(&volumes, &|v| number(&v["size"])),
        ),
        row(
            "Build Cache",
            0,
            0,
            number(&docker["build_cache"]["size"]),
            number(&docker["build_cache"]["reclaimable"]),
        ),
    ]
}

/// `8.1GB`, as Docker writes sizes. Nothing is `0B`.
fn decimal(bytes: u64) -> String {
    let mut size = bytes as f64;
    for unit in ["B", "kB", "MB", "GB"] {
        if size < 1000.0 {
            return format!("{}{unit}", (size * 10.0).round() / 10.0);
        }
        size /= 1000.0;
    }
    format!("{}TB", (size * 10.0).round() / 10.0)
}

pub async fn df(path: &str) -> (Option<u64>, Option<u64>, Option<u64>) {
    let Some(out) = output("df", &["-B1", "--output=size,used,avail", path]).await else {
        return (None, None, None);
    };
    let numbers: Vec<u64> = out
        .lines()
        .nth(1)
        .unwrap_or("")
        .split_whitespace()
        .filter_map(|n| n.parse().ok())
        .collect();
    match numbers[..] {
        [size, used, avail] => (Some(size), Some(used), Some(avail)),
        _ => (None, None, None),
    }
}

async fn output(program: &str, args: &[&str]) -> Option<String> {
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        Command::new(program).args(args).kill_on_drop(true).output(),
    )
    .await
    .ok()?
    .ok()?;
    (!result.stdout.is_empty()).then(|| String::from_utf8_lossy(&result.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panels_that_predate_the_tree_get_its_top_folders() {
        let node = |path: &str, bytes, file| Node {
            path: path.into(),
            bytes,
            file,
        };
        let nodes = [
            node("/var", 90, false),
            node("/var/lib/app/data", 80, false),
            node("/var/lib/app", 80, false),
            node("/swapfile", 40, true),
        ];
        assert_eq!(
            shallow(&nodes, Path::new("/"))
                .iter()
                .map(|d| d.path.as_str())
                .collect::<Vec<_>>(),
            ["/var", "/var/lib/app"]
        );
    }

    #[test]
    fn only_absolute_folders_without_dotdot_are_scanned() {
        assert_eq!(checked_path(None).unwrap(), "/");
        assert!(checked_path(Some("var".into())).is_err());
        assert!(checked_path(Some("/var/../etc".into())).is_err());
        assert!(checked_path(Some("/definitely/not/here".into())).is_err());
    }

    #[test]
    fn a_folder_mounted_a_second_time_is_counted_once() {
        let mounts = parse_mounts(
            "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
             23 22 0:21 / /proc rw - proc proc rw\n\
             40 22 8:1 /home/me/my\\040files /srv/my\\040files rw - ext4 /dev/sda1 rw\n\
             41 22 8:1 /var/lib/docker /var/lib/docker rw - ext4 /dev/sda1 rw\n\
             42 22 8:16 / /data rw - ext4 /dev/sdb rw\n\
             43 22 8:16 / /mnt/again rw - ext4 /dev/sdb rw\n",
        );
        assert_eq!(mounts[2].at, PathBuf::from("/srv/my files"));

        let views = |root: &str| second_views(&mounts, Path::new(root));
        assert_eq!(views("/data"), HashSet::from(["/mnt/again".into()]));
        assert_eq!(
            views("/"),
            HashSet::from(["/srv/my files".into(), "/mnt/again".into()]),
            "but not Docker's folder, mounted on itself"
        );
        assert!(
            views("/srv").is_empty(),
            "the walk never comes to what it shows"
        );
    }

    #[test]
    fn docker_s_table_is_kept_for_older_panels() {
        let docker = json!({
            "layers": 8_105_000_000u64,
            "images": [
                {"size": 5_000_000_000u64, "shared": 1_000_000_000u64, "containers": []},
                {"size": 3_000_000_000u64, "shared": 1_000_000_000u64, "containers": ["db"]},
            ],
            "volumes": [{"size": 500, "containers": ["db"]}],
            "build_cache": {"size": 30_800_000_000u64, "reclaimable": 30_100_000_000u64},
        });
        let rows = old_rows(&docker);
        assert_eq!(rows[0].size, "8.1GB");
        assert_eq!(rows[0].reclaimable, "4GB");
        assert_eq!(
            (rows[0].count.as_str(), rows[0].active.as_str()),
            ("2", "1")
        );
        // Panels leave out a row that starts with 0B.
        assert_eq!(rows[1].reclaimable, "0B");
        assert_eq!(rows[2].reclaimable, "30.1GB");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_deleted_file_still_open_is_found_with_who_holds_it() {
        use std::io::Write;

        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        let path = dir.path().join("app.log");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(&vec![7u8; MIN_BYTES as usize + 4096])
            .unwrap();
        file.sync_all().unwrap();
        let device = device_of(dir.path());
        let mine = |held: Vec<Held>| held.into_iter().find(|h| h.pid == std::process::id());

        assert_eq!(mine(held(Path::new("/proc"), device)), None);
        std::fs::remove_file(&path).unwrap();
        let found = mine(held(Path::new("/proc"), device)).unwrap();
        assert!(found.bytes >= MIN_BYTES);
        assert!(!found.process.is_empty());
    }
}
