//! Handing an app's data from one release to the next.
//!
//! A deploy starts the new release beside the live one, so nothing is down
//! in between. That's only safe for an app two of which can run at once. A
//! database can't: for as long as both ran on one volume, what was saved to
//! the old one was lost, and the deploy still said it worked. So when both
//! would write to the same volume, the live release is stopped first, and
//! started again if the new one doesn't make it.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use daemon_jobs::{Failure, Progress};
use daemon_state::State;
use serde::{Deserialize, Serialize};

use super::scaling::is_database_service;
use super::{lock_app, never, Deployer};
use crate::container;
use crate::releases::ReleaseLedger;

/// How long a release gets to shut down before Docker kills it.
const GRACE: Duration = Duration::from_secs(30);

/// How long a database gets: it may have a lot in memory to write out.
const DATABASE_GRACE: Duration = Duration::from_secs(120);

/// How long to give `container`, going by what it runs.
async fn grace(container: &str) -> Duration {
    match container::what_it_runs(container).await {
        Ok(what) if runs_a_database(&what) => DATABASE_GRACE,
        _ => GRACE,
    }
}

/// Whether an image and command look like a database's: its name, or its
/// server's (`mysqld`, `mongod`).
fn runs_a_database(what: &str) -> bool {
    what.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| is_database_service(word) || is_database_service(word.trim_end_matches('d')))
}

/// Kept in state.db from before a release is stopped until the new one is
/// live, so a daemon that's stopped in between knows what to start again.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Record {
    /// The containers that were stopped, the live release's own first.
    stopped: Vec<String>,
    /// The container taking over.
    next: String,
    /// The one taking over is an older release, kept for a rollback: it's
    /// stopped rather than removed when it doesn't make it.
    #[serde(default)]
    keep_next: bool,
    #[serde(default)]
    domains: Vec<String>,
}

fn key(service: &str) -> String {
    format!("handover.{service}")
}

fn overlap_key(service: &str) -> String {
    format!("overlap.{service}")
}

/// What was stopped to make way for a release. Until it's settled, dropping
/// it (the job runner's own timeout, or a panic) starts that again.
pub(super) struct Handover {
    state: Arc<State>,
    service: String,
    next: String,
    keep_next: bool,
    stopped: Mutex<Vec<String>>,
    since: Mutex<Option<Instant>>,
    down: Mutex<Option<Duration>>,
}

impl Handover {
    pub(super) fn new(state: &Arc<State>, service: &str, next: &str, keep_next: bool) -> Self {
        Self {
            state: Arc::clone(state),
            service: service.to_string(),
            next: next.to_string(),
            keep_next,
            stopped: Mutex::default(),
            since: Mutex::default(),
            down: Mutex::default(),
        }
    }

    fn list(&self) -> Vec<String> {
        self.stopped
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The container taking over.
    pub(super) fn next(&self) -> &str {
        &self.next
    }

    pub(super) fn any(&self) -> bool {
        !self.list().is_empty()
    }

    /// The new release answers (or runs, when nothing is asked of it): the
    /// time the app was down ends here.
    pub(super) fn up(&self) {
        let since = *self.since.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(since) = since {
            self.down
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get_or_insert(since.elapsed());
        }
    }

    pub(super) fn note(&self) -> Option<String> {
        if !self.any() {
            return None;
        }
        let secs = self
            .down
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .map(|d| d.as_secs().max(1));
        let how_long = match secs {
            Some(1) => " for about a second".to_string(),
            Some(secs) => format!(" for about {secs} seconds"),
            None => String::new(),
        };
        Some(format!(
            "{} keeps data in a volume, so the old release was stopped before the new one started. It was down{how_long}.",
            self.service
        ))
    }

    /// The new release is live and on record: nothing is started again.
    pub(super) fn settle(&self) {
        self.stopped
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        let _ = self.state.kv_delete(&key(&self.service));
    }

    /// The new release didn't make it, and is out of the way: starts what
    /// was stopped for it. Whether all of it came back.
    pub(super) async fn start_again(&self, progress: &Progress) -> bool {
        let stopped = self.list();
        if stopped.is_empty() {
            return true;
        }
        let mut back = true;
        for name in &stopped {
            match container::start_again(name, grace(name).await).await {
                Ok(()) => progress.line(format!("started {name} again")).await,
                Err(why) => {
                    back = false;
                    progress
                        .line(format!("{name} couldn't be started again: {why}"))
                        .await;
                }
            }
        }
        // One that didn't come back stays on record, so the daemon tries it
        // again the next time it starts.
        if back {
            self.settle();
        } else {
            self.stopped
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
        }
        back
    }
}

impl Drop for Handover {
    fn drop(&mut self) {
        let stopped = self.list();
        if stopped.is_empty() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let state = Arc::clone(&self.state);
        let service = self.service.clone();
        let next = self.next.clone();
        let keep_next = self.keep_next;
        runtime.spawn(async move {
            if put_back(&stopped, &next, keep_next).await {
                let _ = state.kv_delete(&key(&service));
            }
        });
    }
}

/// Takes the release that didn't make it out of the way, then starts what
/// was stopped for it.
async fn put_back(stopped: &[String], next: &str, keep_next: bool) -> bool {
    if container::clear_away(next, keep_next, grace(next).await)
        .await
        .is_err()
    {
        return false;
    }
    let mut back = true;
    for name in stopped {
        back &= container::start_again(name, grace(name).await)
            .await
            .is_ok();
    }
    back
}

impl Deployer {
    /// Whether two of the app's releases may run at once on its volumes: it
    /// was set to, or its volumes are on storage made to be shared.
    pub(super) fn may_overlap(&self, service: &str) -> bool {
        self.shared_storage(service)
            || self
                .state
                .kv_get(&overlap_key(service))
                .ok()
                .flatten()
                .is_some_and(|v| v == "1")
    }

    /// Kept from the app's last deploy, for a rollback to go by.
    pub(super) fn set_overlap(&self, service: &str, overlap: bool) {
        let _ = if overlap {
            self.state.kv_set(&overlap_key(service), "1")
        } else {
            self.state.kv_delete(&overlap_key(service))
        };
    }

    /// Stops the app's containers named in `running`, and doesn't return
    /// until they have: from here the new release has the data to itself.
    pub(super) async fn make_way(
        &self,
        handover: &Handover,
        running: Vec<String>,
        domains: &[String],
        progress: &Progress,
    ) -> Result<(), Failure> {
        if running.is_empty() {
            return Ok(());
        }
        let service = &handover.service;
        let record = Record {
            stopped: running.clone(),
            next: handover.next.clone(),
            keep_next: handover.keep_next,
            domains: domains.to_vec(),
        };
        let json =
            serde_json::to_string(&record).map_err(|e| Failure::new("stop", e.to_string()))?;
        self.state
            .kv_set(&key(service), &json)
            .map_err(|e| Failure::new("stop", e.to_string()))?;

        progress
            .line(format!(
                "{service} keeps data in a volume, and two releases writing to it at once can lose it: stopping the live one before the new one starts"
            ))
            .await;
        *handover.stopped.lock().unwrap_or_else(|p| p.into_inner()) = running.clone();
        *handover.since.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
        for name in &running {
            let grace = grace(name).await;
            let asked = Instant::now();
            container::stop_and_wait(name, grace).await.map_err(|why| {
                Failure::new(
                    "stop",
                    format!("{name} didn't stop, so the new release wasn't started: {why}"),
                )
                .with_next_step("Check the app's log for what keeps it busy, then deploy again.")
            })?;
            // One that ignores being asked to stop serves until it's killed.
            if asked.elapsed() >= grace {
                *handover.since.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
            }
        }
        Ok(())
    }

    /// For work no job is following.
    fn quiet(&self) -> Progress {
        let (updates, _) = tokio::sync::mpsc::channel(1);
        Progress::new(uuid::Uuid::nil(), Arc::clone(&self.state), updates, vec![])
    }

    /// Whether any app is still waiting for `finish_handovers`.
    pub fn handovers_left(&self) -> bool {
        self.state
            .kv_keys("handover.")
            .is_ok_and(|keys| !keys.is_empty())
    }

    /// Starts the releases a deploy or rollback had stopped when the daemon
    /// itself was stopped, and takes the one that was taking over out of
    /// the way. Run when the daemon starts. The apps it put back.
    pub async fn finish_handovers(&self) -> Vec<String> {
        let mut back = Vec::new();
        for key in self.state.kv_keys("handover.").unwrap_or_default() {
            let Some(service) = key.strip_prefix("handover.").map(str::to_string) else {
                continue;
            };
            let progress = self.quiet();
            let (_tx, mut cancel) = never();
            let until = Instant::now() + Duration::from_secs(1800);
            let Ok(_lock) = lock_app(&service, until, &mut cancel, &progress).await else {
                continue;
            };
            // Read once it's this one's turn: a deploy that got in first
            // may have settled it.
            let Some(record) = self
                .state
                .kv_get(&key)
                .ok()
                .flatten()
                .and_then(|json| serde_json::from_str::<Record>(&json).ok())
            else {
                continue;
            };
            // Without knowing what's live, nothing is stopped or started.
            let Ok(all) = ReleaseLedger::new(&self.state).try_load(&service) else {
                continue;
            };
            let live = all
                .current
                .as_ref()
                .and_then(|c| all.releases.iter().find(|r| &r.commit == c));
            if live.is_some_and(|r| r.container == record.next) {
                let _ = self.state.kv_delete(&key);
                continue;
            }
            if !put_back(&record.stopped, &record.next, record.keep_next).await {
                continue;
            }
            let _ = self.state.kv_delete(&key);
            self.send_site_back(&service, &record.domains, live, &progress)
                .await;
            back.push(service);
        }
        back
    }

    /// Points the app's site at the live release if it was left on the one
    /// that didn't make it.
    async fn send_site_back(
        &self,
        service: &str,
        domains: &[String],
        live: Option<&crate::releases::Release>,
        progress: &Progress,
    ) {
        let Some(live) = live.filter(|_| !domains.is_empty()) else {
            return;
        };
        let elsewhere = self
            .proxy()
            .our_sites()
            .iter()
            .find(|(stem, _)| *stem == crate::git::sanitise(service))
            .is_some_and(|(_, site)| !site.ports().contains(&live.port));
        if elsewhere {
            let (_tx, mut cancel) = never();
            let _ = self
                .point_proxy_back(service, domains, Some(live), &mut cancel, progress)
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployer() -> (tempfile::TempDir, Deployer) {
        let dir = tempfile::tempdir().unwrap();
        let deployer = Deployer {
            paths: daemon_core::Paths::under(dir.path()),
            state: Arc::new(State::in_memory().unwrap()),
            proxy: std::sync::RwLock::new(crate::proxy::Proxy::default()),
            build_limits: container::BuildLimits {
                cpu_percent: 100,
                memory_mb: 512,
            },
        };
        (dir, deployer)
    }

    #[test]
    fn an_app_overlaps_only_when_it_was_set_to_or_shares_storage() {
        let (_dir, deployer) = deployer();
        assert!(!deployer.may_overlap("db"));

        deployer.set_overlap("db", true);
        assert!(deployer.may_overlap("db"));
        assert!(!deployer.may_overlap("shop"));

        // The next deploy decides again.
        deployer.set_overlap("db", false);
        assert!(!deployer.may_overlap("db"));

        deployer.confirm_shared_storage("shop");
        assert!(deployer.may_overlap("shop"));
    }

    #[test]
    fn the_note_says_how_long_the_app_was_down_and_only_when_it_was() {
        let state = Arc::new(State::in_memory().unwrap());
        let handover = Handover::new(&state, "db", "serveros-db-b", false);
        handover.up();
        assert_eq!(handover.note(), None);

        *handover.stopped.lock().unwrap() = vec!["serveros-db-a".into()];
        assert!(handover.note().unwrap().ends_with("It was down."));

        *handover.down.lock().unwrap() = Some(Duration::from_millis(400));
        assert!(handover.note().unwrap().ends_with("for about a second."));
        *handover.down.lock().unwrap() = Some(Duration::from_secs(12));
        assert!(handover.note().unwrap().ends_with("for about 12 seconds."));

        handover.settle();
        assert_eq!(handover.note(), None);
    }

    #[test]
    fn a_database_is_told_by_its_image_or_its_command() {
        for what in [
            r#"postgres:17-alpine ["postgres"]"#,
            r#"redis:7 ["redis-server"]"#,
            r#"serveros/orders:abc ["mysqld"]"#,
            r#"ghcr.io/acme/store@sha256:ab ["mongod","--bind_ip_all"]"#,
            r#"mariadb:11 ["mariadbd"]"#,
        ] {
            assert!(runs_a_database(what), "{what}");
        }
        for what in [
            r#"serveros/shop:abc ["npm","start"]"#,
            r#"nginx:alpine ["nginx","-g","daemon off;"]"#,
            "ghost:5 null",
        ] {
            assert!(!runs_a_database(what), "{what}");
        }
    }

    #[tokio::test]
    async fn a_handover_whose_release_is_live_needs_nothing_put_back() {
        let (_dir, deployer) = deployer();
        let release: crate::releases::Release = serde_json::from_value(serde_json::json!({
            "commit": "b", "image": "serveros/db:b", "container": "serveros-db-b",
            "port": 20_001, "deployed_at": 1, "status": "live",
        }))
        .unwrap();
        ReleaseLedger::new(&deployer.state)
            .promote("db", release, 3)
            .unwrap();
        let record = Record {
            stopped: vec!["serveros-db-a".into()],
            next: "serveros-db-b".into(),
            keep_next: false,
            domains: Vec::new(),
        };
        let json = serde_json::to_string(&record).unwrap();
        deployer.state.kv_set(&key("db"), &json).unwrap();

        assert!(deployer.finish_handovers().await.is_empty());
        assert_eq!(deployer.state.kv_get(&key("db")).unwrap(), None);
        // It never reads as one of the app's releases.
        deployer.state.kv_set(&key("db"), &json).unwrap();
        assert_eq!(ReleaseLedger::new(&deployer.state).live_releases().len(), 1);
    }
}
