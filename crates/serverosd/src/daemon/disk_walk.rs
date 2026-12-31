//! Walks one filesystem and says how big everything in it is, reading only
//! names and sizes. It stops at a deadline with what it has: a folder it
//! was still in counts what was found so far, so the totals always add up.

use std::collections::HashSet;
use std::fs::ReadDir;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Serialize;

/// Nodes kept while walking before the smallest are dropped.
const ROOM: usize = 20_000;
/// How often the clock is read, in entries.
const CHECK_EVERY: u32 = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Node {
    pub path: String,
    pub bytes: u64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub file: bool,
}

#[derive(Debug)]
pub struct Walk {
    /// Every folder and file of at least `min` bytes, without the root.
    pub nodes: Vec<Node>,
    /// What everything walked takes, small files included.
    pub total: u64,
    /// False when the deadline came first.
    pub complete: bool,
}

struct Open {
    path: PathBuf,
    entries: ReadDir,
    bytes: u64,
}

/// Walks `root` without leaving its filesystem, following no link and
/// counting a file with several names once. `skip` and everything in it is
/// left out; so is a folder in `views`, which shows a folder of this
/// filesystem that is walked where it really is (a bind mount).
pub fn walk(
    root: &Path,
    skip: &HashSet<PathBuf>,
    views: &HashSet<PathBuf>,
    min: u64,
    deadline: Instant,
) -> io::Result<Walk> {
    let top = std::fs::metadata(root)?;
    let device = top.dev();
    let mut linked: HashSet<u64> = HashSet::new();
    let mut nodes: Vec<Node> = Vec::new();
    let mut open = vec![Open {
        path: root.to_path_buf(),
        entries: std::fs::read_dir(root)?,
        bytes: top.blocks() * 512,
    }];
    let mut seen = 0u32;
    let mut complete = true;

    loop {
        seen = seen.wrapping_add(1);
        if complete && seen.is_multiple_of(CHECK_EVERY) && Instant::now() >= deadline {
            complete = false;
        }
        let Some(current) = open.last_mut() else {
            unreachable!("the loop ends with the root");
        };
        let next = if complete {
            current.entries.next()
        } else {
            None
        };
        let Some(entry) = next else {
            let done = open.pop().expect("just looked at it");
            let Some(parent) = open.last_mut() else {
                return Ok(Walk {
                    nodes,
                    total: done.bytes,
                    complete,
                });
            };
            parent.bytes += done.bytes;
            keep(&mut nodes, &done.path, done.bytes, false, min);
            continue;
        };
        // Gone since it was listed, or not to be read: nothing to count.
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.dev() != device || skip.contains(&path) {
            continue;
        }
        if meta.is_dir() {
            if views.contains(&path) {
                continue;
            }
            let own = meta.blocks() * 512;
            match std::fs::read_dir(&path) {
                Ok(entries) => open.push(Open {
                    path,
                    entries,
                    bytes: own,
                }),
                Err(_) => current.bytes += own,
            }
            continue;
        }
        if meta.nlink() > 1 && !linked.insert(meta.ino()) {
            continue;
        }
        let bytes = meta.blocks() * 512;
        current.bytes += bytes;
        keep(&mut nodes, &path, bytes, true, min);
    }
}

fn keep(nodes: &mut Vec<Node>, path: &Path, bytes: u64, file: bool, min: u64) {
    if bytes < min {
        return;
    }
    nodes.push(Node {
        path: path.to_string_lossy().into_owned(),
        bytes,
        file,
    });
    if nodes.len() >= ROOM {
        biggest(nodes, ROOM / 2);
    }
}

/// Keeps the biggest `count`, biggest first. A folder is never smaller
/// than what's in it and comes before it, so one that's kept always has
/// the folders above it.
pub fn biggest(nodes: &mut Vec<Node>, count: usize) {
    nodes.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| a.path.len().cmp(&b.path.len()))
            .then_with(|| a.path.cmp(&b.path))
    });
    nodes.truncate(count);
}

/// Adds `bytes` at `path`, and to every folder above it below `root`, for
/// something measured another way.
pub fn add(nodes: &mut Vec<Node>, root: &Path, path: &Path, bytes: u64) {
    for folder in path.ancestors() {
        if folder == root || !folder.starts_with(root) {
            break;
        }
        let name = folder.to_string_lossy();
        match nodes.iter_mut().find(|n| n.path == name) {
            Some(node) => node.bytes += bytes,
            None => nodes.push(Node {
                path: name.into_owned(),
                bytes,
                file: false,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn write(path: &Path, kib: usize) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, vec![7u8; kib * 1024]).unwrap();
    }

    fn size(walk: &Walk, path: &Path) -> Option<u64> {
        let name = path.to_string_lossy();
        walk.nodes.iter().find(|n| n.path == name).map(|n| n.bytes)
    }

    #[test]
    fn folders_count_what_s_in_them_and_links_are_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(&root.join("app/uploads/big.bin"), 512);
        write(&root.join("app/small.txt"), 1);
        write(&root.join("skipped/huge.bin"), 1024);
        write(&root.join("again/huge.bin"), 1024);
        std::os::unix::fs::symlink(root.join("app"), root.join("elsewhere")).unwrap();
        std::fs::hard_link(root.join("app/uploads/big.bin"), root.join("app/same.bin")).unwrap();

        let walk = walk(
            root,
            &HashSet::from([root.join("skipped")]),
            &HashSet::from([root.join("again")]),
            100 * 1024,
            far(),
        )
        .unwrap();

        assert!(walk.complete);
        let app = size(&walk, &root.join("app")).unwrap();
        let k = 1024;
        assert!((512 * k..600 * k).contains(&app), "{app}");
        assert!((app..app + 64 * k).contains(&walk.total), "{}", walk.total);
        assert!(walk.nodes.iter().any(|n| n.file && n.bytes >= 512 * k));
        for gone in ["skipped", "again", "elsewhere", "app/small.txt"] {
            assert_eq!(size(&walk, &root.join(gone)), None, "{gone}");
        }
    }

    #[test]
    fn out_of_time_it_still_answers_with_what_it_found() {
        let dir = tempfile::tempdir().unwrap();
        for n in 0..200 {
            write(&dir.path().join(format!("a/b/{n}.bin")), 4);
        }
        let none = HashSet::new();

        let cut = walk(dir.path(), &none, &none, 1, Instant::now()).unwrap();
        let whole = walk(dir.path(), &none, &none, 1, far()).unwrap();

        assert!(!cut.complete);
        assert!(cut.total > 0 && cut.total < whole.total);
        let b = size(&cut, &dir.path().join("a/b")).unwrap();
        assert!(size(&cut, &dir.path().join("a")).unwrap() >= b);
        assert!(cut.total >= b);
    }

    #[test]
    fn the_biggest_are_kept_with_the_folders_above_them() {
        let node = |path: &str, bytes| Node {
            path: path.into(),
            bytes,
            file: false,
        };
        let mut nodes = vec![
            node("/a/b/c", 50),
            node("/z", 10),
            node("/a/b", 50),
            node("/a", 60),
        ];
        biggest(&mut nodes, 3);
        assert_eq!(
            nodes.iter().map(|n| n.path.as_str()).collect::<Vec<_>>(),
            ["/a", "/a/b", "/a/b/c"]
        );
    }

    #[test]
    fn something_measured_another_way_counts_in_the_folders_above_it() {
        let mut nodes = vec![Node {
            path: "/var".into(),
            bytes: 5,
            file: false,
        }];
        add(
            &mut nodes,
            Path::new("/"),
            Path::new("/var/lib/containerd"),
            100,
        );
        biggest(&mut nodes, 9);
        assert_eq!(
            nodes
                .iter()
                .map(|n| (n.path.as_str(), n.bytes))
                .collect::<Vec<_>>(),
            [
                ("/var", 105),
                ("/var/lib", 100),
                ("/var/lib/containerd", 100)
            ]
        );

        let mut inside = Vec::new();
        add(
            &mut inside,
            Path::new("/var/lib"),
            Path::new("/var/lib/docker"),
            7,
        );
        assert_eq!(inside.len(), 1);
    }
}
