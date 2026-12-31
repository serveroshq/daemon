//! Deploys against a real Docker: `SERVEROS_LIVE_DOCKER=1 cargo test -p
//! daemon-deploy --test deploy_live -- --ignored --nocapture`. Needs Docker
//! and the busybox image (pulled if missing). Leaves nothing behind.

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use daemon_core::Paths;
use daemon_deploy::container::BuildLimits;
use daemon_deploy::proxy::Proxy;
use daemon_deploy::{Deployer, ReleaseLedger};
use daemon_jobs::{JobContext, Progress};
use daemon_protocol::{Actor, ActorKind, DeploySpec, HealthCheck, Job, VolumeMount};
use daemon_state::State;
use tokio::sync::watch;
use uuid::Uuid;

fn docker(args: &[&str]) -> String {
    let out = Command::new("docker").args(args).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn context(state: &Arc<State>) -> (JobContext, watch::Sender<bool>) {
    let id = Uuid::new_v4();
    state.record_job(id, "test", "deploy", "{}").unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let progress = Progress::new(id, Arc::clone(state), tx, vec!["s3cret-value".into()]);
    let (cancel_tx, cancel) = watch::channel(false);
    let ctx = JobContext {
        id,
        command: daemon_protocol::Command {
            actor: Actor {
                kind: ActorKind::Panel,
                name: "test".into(),
                id: None,
                via: None,
                client: None,
                tool: None,
                call: None,
            },
            confirmed: true,
            timeout_secs: None,
            job: Job::Discover,
        },
        progress,
        cancel,
        timeout: Duration::from_secs(600),
    };
    (ctx, cancel_tx)
}

fn log_of(state: &State, ctx: &JobContext) -> String {
    state.job(ctx.id).unwrap().unwrap().log
}

const DOCKERFILE: &str = "FROM busybox:1.36
EXPOSE 8080
VOLUME [\"/declared\"]
CMD [\"sh\", \"-c\", \"mkdir -p /www && echo ok > /www/index.html && printenv MULTI > /www/multi.txt && exec httpd -f -p $PORT -h /www\"]
";

fn spec(service: &str, commit: &str, network: &str) -> DeploySpec {
    let mut spec: DeploySpec = serde_json::from_value(serde_json::json!({
        "service": service,
        "commit": commit,
        "files": {"Dockerfile": DOCKERFILE},
    }))
    .unwrap();
    spec.snapshot_before = false;
    spec.env = BTreeMap::from([
        ("MULTI".to_string(), "line one\nline two".to_string()),
        ("APP_TOKEN".to_string(), "s3cret-value".to_string()),
    ]);
    spec.volumes = vec![VolumeMount {
        name: "data".into(),
        path: "/data".into(),
        read_only: false,
    }];
    spec.network = Some(network.into());
    spec.release_command =
        Some("echo migrating; printenv MULTI | wc -l > /data/release.txt".into());
    spec.post_deploy_command = Some("cat /data/release.txt".into());
    spec.health = Some(HealthCheck {
        path: "/".into(),
        expected_status: 0,
        timeout_secs: 5,
        retries: 3,
        start_period_secs: 10,
        interval_secs: Some(1),
    });
    spec
}

#[tokio::test]
#[ignore]
async fn deploys_runs_its_commands_and_rolls_back_on_a_real_docker() {
    if std::env::var("SERVEROS_LIVE_DOCKER").is_err() {
        return;
    }
    let service = format!("sos-live-{}", std::process::id());
    let network = format!("sos-live-net-{}", std::process::id());
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(State::in_memory().unwrap());
    let deployer = Deployer {
        paths: Paths::under(dir.path()),
        state: Arc::clone(&state),
        proxy: std::sync::RwLock::new(Proxy::default()),
        build_limits: BuildLimits {
            cpu_percent: 200,
            memory_mb: 2048,
        },
    };
    let a = "a".repeat(40);
    let b = "b".repeat(40);
    let _cleanup = Cleanup {
        service: service.clone(),
        network: network.clone(),
    };

    {
        // A first deploy: port from EXPOSE, settings over lines, its own
        // volume, the shared network, a release and a post-deploy command.
        let (ctx, _c) = context(&state);
        let result = deployer.deploy(&ctx, &spec(&service, &a, &network)).await;
        let log = log_of(&state, &ctx);
        println!("{log}");
        let result = result.unwrap_or_else(|f| panic!("{f:?}\n{log}"));
        assert_eq!(result.container_port, Some(8080));
        assert!(log.contains("from the image's EXPOSE"), "{log}");
        assert!(log.contains("PORT is set to 8080"), "{log}");
        assert!(log.contains("migrating"), "{log}");
        assert!(log.contains("the post-deploy command finished"), "{log}");
        assert!(!log.contains("s3cret-value"), "{log}");

        let name = &result.container;
        let env = docker(&["inspect", "--format", "{{json .Config.Env}}", name]);
        let env: Vec<String> = serde_json::from_str(&env).unwrap();
        assert!(
            env.contains(&"MULTI=line one\nline two".to_string()),
            "{env:?}"
        );
        assert!(env.contains(&"PORT=8080".to_string()), "{env:?}");
        assert_eq!(
            docker(&["exec", name, "cat", "/www/multi.txt"]),
            "line one\nline two"
        );
        assert_eq!(docker(&["exec", name, "cat", "/data/release.txt"]), "2");

        let networks = docker(&[
            "inspect",
            "--format",
            "{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{join $v.Aliases \",\"}} {{end}}",
            name,
        ]);
        assert!(networks.contains("bridge="), "{networks}");
        assert!(networks.contains(&format!("{network}=")), "{networks}");
        assert!(networks.contains(&service), "{networks}");
        let hosts = docker(&[
            "inspect",
            "--format",
            "{{json .HostConfig.ExtraHosts}}",
            name,
        ]);
        assert!(
            hosts.contains("host.docker.internal:host-gateway"),
            "{hosts}"
        );
        let logs = docker(&[
            "inspect",
            "--format",
            "{{json .HostConfig.LogConfig.Config}}",
            name,
        ]);
        assert!(logs.contains("\"max-size\":\"10m\""), "{logs}");
        let volume = format!("serveros-{service}-data");
        assert_eq!(
            docker(&[
                "volume",
                "inspect",
                "--format",
                "{{index .Labels \"com.serveros.app\"}}",
                &volume
            ]),
            service
        );
        let release = ReleaseLedger::new(&state).current(&service).unwrap();
        assert_eq!(release.network.as_deref(), Some(network.as_str()));
        assert_eq!(release.health.as_ref().unwrap().start_period_secs, 10);
        // The release command's container is gone.
        assert_eq!(
            docker(&["ps", "-aq", "--filter", &format!("name={name}-release")]),
            ""
        );

        // A release command that fails: nothing changes, and it says so.
        let (ctx, _c) = context(&state);
        let mut failing = spec(&service, &b, &network);
        failing.release_command = Some("echo nope; exit 3".into());
        let failure = deployer.deploy(&ctx, &failing).await.unwrap_err();
        let log = log_of(&state, &ctx);
        assert_eq!(failure.phase, "release", "{failure:?}");
        assert!(
            failure.output_tail.iter().any(|l| l == "nope"),
            "{failure:?}"
        );
        assert!(
            log.contains(&format!("{service} is still live on release aaaaaaa")),
            "{log}"
        );
        assert_eq!(
            docker(&["inspect", "--format", "{{.State.Status}}", name]),
            "running"
        );

        // An app that listens on another port than it's checked on.
        let (ctx, _c) = context(&state);
        let mut wrong = spec(&service, &b, &network);
        wrong.release_command = None;
        wrong.env.insert("PORT".into(), "9999".into());
        wrong.health.as_mut().unwrap().start_period_secs = 2;
        wrong.health.as_mut().unwrap().retries = 2;
        let failure = deployer.deploy(&ctx, &wrong).await.unwrap_err();
        assert_eq!(failure.phase, "health", "{failure:?}");
        assert!(
            failure
                .message
                .contains("nothing is accepting connections on port 8080"),
            "{failure:?}"
        );
        assert!(failure.next_step.unwrap().contains("0.0.0.0"));
        let gone = docker(&[
            "ps",
            "-aq",
            "--filter",
            &format!("name=serveros-{service}-bbbbbbbbbbbb"),
        ]);
        assert_eq!(gone, "", "the failed release's container was removed");

        // A second release, then back to the first.
        let (ctx, _c) = context(&state);
        let second = deployer.deploy(&ctx, &spec(&service, &b, &network)).await;
        let second = second.unwrap_or_else(|f| panic!("{f:?}\n{}", log_of(&state, &ctx)));
        assert_eq!(
            docker(&["inspect", "--format", "{{.State.Status}}", name]),
            "exited",
            "the first release was stopped"
        );
        let (ctx, _c) = context(&state);
        let back = deployer
            .rollback(&ctx, &service, Some("aaaaaaa"), &[])
            .await;
        let log = log_of(&state, &ctx);
        let back = back.unwrap_or_else(|f| panic!("{f:?}\n{log}"));
        assert_eq!(back.container, *name);
        assert_eq!(back.container_port, Some(8080));
        assert!(log.contains("giving it 10 seconds to start"), "{log}");
        assert_eq!(docker(&["exec", name, "cat", "/data/release.txt"]), "2");
        let networks = docker(&[
            "inspect",
            "--format",
            "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}",
            name,
        ]);
        assert!(networks.contains(&network), "{networks}");
        assert_eq!(
            docker(&[
                "inspect",
                "--format",
                "{{.State.Status}}",
                &second.container
            ]),
            "exited"
        );
    }
}

/// Leaves nothing behind, even when an assertion fails.
struct Cleanup {
    service: String,
    network: String,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let label = format!("label=com.serveros.app={}", self.service);
        for id in docker(&["ps", "-aq", "--filter", &label]).split_whitespace() {
            docker(&["rm", "-f", id]);
        }
        for volume in docker(&["volume", "ls", "-q", "--filter", &label]).split_whitespace() {
            docker(&["volume", "rm", volume]);
        }
        docker(&["network", "rm", &self.network]);
        let images = docker(&["images", "-q", &format!("serveros/{}", self.service)]);
        for image in images.split_whitespace() {
            docker(&["rmi", "-f", image]);
        }
    }
}

const COMPOSE: &str = "services:
  web:
    image: busybox:1.36
    command: [\"sh\", \"-c\", \"mkdir -p /www && printenv GREETING > /www/index.html && exec httpd -f -p 8080 -h /www\"]
    environment:
      GREETING: ${GREETING}
    ports: [\"127.0.0.1:${HOST_PORT}:8080\"]
";

const CRASHING: &str = "services:
  web:
    image: busybox:1.36
    command: [\"sh\", \"-c\", \"echo broken; exit 1\"]
    ports: [\"127.0.0.1:${HOST_PORT}:8080\"]
";

fn get(port: u16) -> String {
    use std::io::{Read, Write};
    let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return String::new();
    };
    let _ = stream.write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n");
    let mut body = String::new();
    let _ = stream.read_to_string(&mut body);
    body
}

#[tokio::test]
#[ignore]
async fn a_failed_compose_deploy_puts_the_live_stack_back_on_a_real_docker() {
    if std::env::var("SERVEROS_LIVE_DOCKER").is_err() {
        return;
    }
    let service = format!("sos-compose-{}", std::process::id());
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(State::in_memory().unwrap());
    let deployer = Deployer {
        paths: Paths::under(dir.path()),
        state: Arc::clone(&state),
        proxy: std::sync::RwLock::new(Proxy::default()),
        build_limits: BuildLimits {
            cpu_percent: 200,
            memory_mb: 2048,
        },
    };
    let _cleanup = ComposeCleanup(format!("serveros-{service}"));
    let compose = |commit: &str, file: &str, with_port: bool| {
        let mut spec: DeploySpec = serde_json::from_value(serde_json::json!({
            "service": service,
            "commit": commit,
            "compose_file": "compose.yaml",
            "files": {"compose.yaml": file},
        }))
        .unwrap();
        spec.snapshot_before = false;
        spec.port = with_port.then_some(port);
        spec.env = BTreeMap::from([
            ("GREETING".to_string(), "it's $HOME, \"quoted\"".to_string()),
            ("HOST_PORT".to_string(), port.to_string()),
        ]);
        spec
    };

    let (ctx, _c) = context(&state);
    let first = deployer
        .deploy(&ctx, &compose(&"a".repeat(40), COMPOSE, true))
        .await;
    let log = log_of(&state, &ctx);
    first.unwrap_or_else(|f| panic!("{f:?}\n{log}"));
    assert!(
        get(port).ends_with("it's $HOME, \"quoted\"\n"),
        "{}",
        get(port)
    );

    // A stack whose web service crashes: its port never answers, and the
    // live files go back and come up again.
    let (ctx, _c) = context(&state);
    let failure = deployer
        .deploy(&ctx, &compose(&"b".repeat(40), CRASHING, true))
        .await
        .unwrap_err();
    let log = log_of(&state, &ctx);
    println!("{log}");
    assert_eq!(failure.phase, "health", "{failure:?}");
    assert!(
        log.contains("putting back the Compose files of release aaaaaaa"),
        "{log}"
    );
    assert!(log.contains("started release aaaaaaa again"), "{log}");
    assert!(!log.contains("still live"), "{log}");
    assert!(
        get(port).ends_with("it's $HOME, \"quoted\"\n"),
        "{}",
        get(port)
    );

    // Without a port, the stack's containers have to keep running.
    let (ctx, _c) = context(&state);
    let failure = deployer
        .deploy(&ctx, &compose(&"c".repeat(40), CRASHING, false))
        .await
        .unwrap_err();
    assert_eq!(failure.phase, "health", "{failure:?}");
    assert!(failure.message.contains("exited 1"), "{failure:?}");
    assert!(
        failure.output_tail.iter().any(|l| l.contains("broken")),
        "{failure:?}"
    );
    assert!(get(port).ends_with("it's $HOME, \"quoted\"\n"));
}

struct ComposeCleanup(String);

impl Drop for ComposeCleanup {
    fn drop(&mut self) {
        let label = format!("label=com.docker.compose.project={}", self.0);
        for id in docker(&["ps", "-aq", "--filter", &label]).split_whitespace() {
            docker(&["rm", "-f", id]);
        }
        docker(&["network", "rm", &format!("{}_default", self.0)]);
    }
}

/// A deploy that leaves an app with no domains (a machine move takes them
/// to the new machine this way) takes its old site off the proxy, and so
/// does a rollback to a release while the app has none. Run with no proxy
/// of ServerOS's, so nothing is reloaded: the site files are in a folder
/// of the test's own.
#[tokio::test]
#[ignore]
async fn a_deploy_with_no_domains_takes_its_old_site_off_on_a_real_docker() {
    if std::env::var("SERVEROS_LIVE_DOCKER").is_err() {
        return;
    }
    let service = format!("sos-nosite-{}", std::process::id());
    let network = format!("sos-nosite-net-{}", std::process::id());
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(State::in_memory().unwrap());
    let proxy = Proxy {
        backend: daemon_core::config::ProxyBackend::None,
        main_config: dir.path().join("Caddyfile"),
        include_dir: dir.path().join("serveros.d"),
        cert_root: dir.path().join("live"),
        sites_dir: dir.path().join("sites"),
        traffic_dir: dir.path().join("traffic"),
        address: None,
    };
    std::fs::create_dir_all(&proxy.include_dir).unwrap();
    let site = proxy.site_file(&service);
    let deployer = Deployer {
        paths: Paths::under(dir.path()),
        state: Arc::clone(&state),
        proxy: std::sync::RwLock::new(proxy),
        build_limits: BuildLimits {
            cpu_percent: 200,
            memory_mb: 2048,
        },
    };
    let _cleanup = Cleanup {
        service: service.clone(),
        network: network.clone(),
    };
    let plain = |commit: &str| {
        let mut spec = spec(&service, commit, &network);
        spec.volumes.clear();
        spec.release_command = None;
        spec.post_deploy_command = None;
        spec
    };
    // The site an earlier deploy with a domain left, pointing at a port
    // nothing will listen on once the release before is stopped.
    let old_site = daemon_deploy::proxy::render(&["shop.test".to_string()], 20001, false).unwrap();

    let a = "a".repeat(40);
    std::fs::write(&site, &old_site).unwrap();
    let (ctx, _c) = context(&state);
    let result = deployer.deploy(&ctx, &plain(&a)).await;
    let log = log_of(&state, &ctx);
    result.unwrap_or_else(|f| panic!("{f:?}\n{log}"));
    assert!(!site.exists(), "the old site is still there\n{log}");
    assert!(log.contains("its site was taken off the proxy"), "{log}");

    let b = "b".repeat(40);
    let (ctx, _c) = context(&state);
    deployer.deploy(&ctx, &plain(&b)).await.unwrap();

    // A rollback with no domains does the same.
    std::fs::write(&site, &old_site).unwrap();
    let (ctx, _c) = context(&state);
    let rolled = deployer
        .rollback(&ctx, &service, Some("aaaaaaa"), &[])
        .await;
    let log = log_of(&state, &ctx);
    rolled.unwrap_or_else(|f| panic!("{f:?}\n{log}"));
    assert!(!site.exists(), "the rollback left the old site\n{log}");
}

fn deployer(dir: &tempfile::TempDir, state: &Arc<State>) -> Deployer {
    Deployer {
        paths: Paths::under(dir.path()),
        state: Arc::clone(state),
        proxy: std::sync::RwLock::new(Proxy::default()),
        build_limits: BuildLimits {
            cpu_percent: 200,
            memory_mb: 2048,
        },
    }
}

fn status(container: &str) -> String {
    docker(&["inspect", "--format", "{{.State.Status}}", container])
}

fn running(service: &str) -> Vec<String> {
    let label = format!("label=com.serveros.app={service}");
    docker(&["ps", "--filter", &label, "--format", "{{.Names}}"])
        .split_whitespace()
        .map(String::from)
        .collect()
}

/// Postgres from an image, as the panel sends it: the volume is only the
/// one the image declares.
fn postgres(service: &str, commit: &str) -> DeploySpec {
    let mut spec: DeploySpec = serde_json::from_value(serde_json::json!({
        "service": service,
        "commit": commit,
        "build": {"method": "image", "image": "postgres:17-alpine"},
        "port": 5432,
        "env": {"POSTGRES_PASSWORD": "s3cret-value"},
    }))
    .unwrap();
    spec.snapshot_before = false;
    spec
}

fn psql(container: &str, sql: &str) -> Option<String> {
    let out = Command::new("docker")
        .args([
            "exec",
            container,
            "psql",
            "-U",
            "postgres",
            "-h",
            "127.0.0.1",
            "-qtAc",
            sql,
        ])
        .output()
        .unwrap();
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Saves numbered rows to whichever of the app's containers takes them,
/// without stopping, and counts the ones the database said were saved.
struct Writer {
    stop: Arc<std::sync::atomic::AtomicBool>,
    most_at_once: Arc<std::sync::atomic::AtomicUsize>,
    saved: std::thread::JoinHandle<Vec<u64>>,
}

impl Writer {
    fn start(service: &str) -> Self {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let stop = Arc::new(AtomicBool::new(false));
        let most_at_once = Arc::new(AtomicUsize::new(0));
        let (stopping, most, service) = (
            Arc::clone(&stop),
            Arc::clone(&most_at_once),
            service.to_string(),
        );
        let saved = std::thread::spawn(move || {
            let mut saved = Vec::new();
            let mut n = 0u64;
            while !stopping.load(Ordering::SeqCst) {
                let up = running(&service);
                most.fetch_max(up.len(), Ordering::SeqCst);
                for container in up {
                    n += 1;
                    if psql(&container, &format!("insert into orders values ({n})")).is_some() {
                        saved.push(n);
                    }
                }
            }
            saved
        });
        Self {
            stop,
            most_at_once,
            saved,
        }
    }

    fn finish(self) -> (Vec<u64>, usize) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let saved = self.saved.join().unwrap();
        (
            saved,
            self.most_at_once.load(std::sync::atomic::Ordering::SeqCst),
        )
    }
}

fn rows(container: &str) -> Vec<u64> {
    psql(container, "select id from orders order by id")
        .expect("the database answers")
        .lines()
        .map(|l| l.parse().unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn a_database_keeps_every_row_through_a_redeploy_and_a_rollback_on_a_real_docker() {
    if std::env::var("SERVEROS_LIVE_DOCKER").is_err() {
        return;
    }
    let service = format!("sos-live-db-{}", std::process::id());
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(State::in_memory().unwrap());
    let deployer = deployer(&dir, &state);
    let _cleanup = Cleanup {
        service: service.clone(),
        network: format!("{service}-net"),
    };

    let (ctx, _c) = context(&state);
    let first = deployer
        .deploy(&ctx, &postgres(&service, &"a".repeat(40)))
        .await
        .unwrap_or_else(|f| panic!("{f:?}\n{}", log_of(&state, &ctx)));
    assert_eq!(first.restart_note, None, "nothing ran before it");
    psql(
        &first.container,
        "create table orders (id bigint primary key)",
    )
    .unwrap();

    // Deployed again while rows are being saved.
    let writer = Writer::start(&service);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (ctx, _c) = context(&state);
    let second = deployer
        .deploy(&ctx, &postgres(&service, &"b".repeat(40)))
        .await
        .unwrap_or_else(|f| panic!("{f:?}\n{}", log_of(&state, &ctx)));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (mut saved, at_once) = writer.finish();
    println!("{}\n{} rows saved", log_of(&state, &ctx), saved.len());
    assert!(saved.len() > 10, "{saved:?}");
    assert_eq!(at_once, 1, "two databases ran on one volume");
    assert_eq!(rows(&second.container), saved);
    assert_eq!(second.port, first.port, "it's still where it was");
    let note = second.restart_note.expect("it says it was down");
    assert!(
        note.contains("was stopped before the new one started"),
        "{note}"
    );
    assert_eq!(status(&first.container), "exited");

    // And back again.
    let writer = Writer::start(&service);
    // Numbered on from the rows there are.
    let (ctx, _c) = context(&state);
    psql(&second.container, "truncate orders").unwrap();
    let back = deployer
        .rollback(&ctx, &service, Some("aaaaaaa"), &[])
        .await
        .unwrap_or_else(|f| panic!("{f:?}\n{}", log_of(&state, &ctx)));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (after, at_once) = writer.finish();
    assert_eq!(at_once, 1, "two databases ran on one volume");
    let kept = rows(&back.container);
    // Rows from before the table was emptied are gone, as asked.
    saved = after.into_iter().filter(|n| *n >= kept[0]).collect();
    assert_eq!(kept, saved);
    assert!(back.restart_note.is_some());
    assert_eq!(status(&second.container), "exited");
    assert!(!deployer.handovers_left());
}

/// An app that writes to its volume and only starts when told to.
fn keeper(service: &str, commit: &str, starts: bool) -> DeploySpec {
    let dockerfile = format!(
        "FROM busybox:1.36
VOLUME [\"/data\"]
CMD [\"sh\", \"-c\", \"echo {commit} >> /data/log; {}\"]
",
        if starts {
            "trap 'exit 0' TERM; while :; do sleep 1; done"
        } else {
            "exit 1"
        }
    );
    let mut spec: DeploySpec = serde_json::from_value(serde_json::json!({
        "service": service,
        "commit": commit,
        "files": {"Dockerfile": dockerfile},
    }))
    .unwrap();
    spec.snapshot_before = false;
    spec
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn an_app_stopped_for_a_deploy_comes_back_when_it_fails_on_a_real_docker() {
    if std::env::var("SERVEROS_LIVE_DOCKER").is_err() {
        return;
    }
    let service = format!("sos-live-keep-{}", std::process::id());
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(State::in_memory().unwrap());
    let deployer = Arc::new(deployer(&dir, &state));
    let _cleanup = Cleanup {
        service: service.clone(),
        network: format!("{service}-net"),
    };
    let (a, b) = ("a".repeat(40), "b".repeat(40));
    let (ctx, _c) = context(&state);
    let live = deployer
        .deploy(&ctx, &keeper(&service, &a, true))
        .await
        .unwrap_or_else(|f| panic!("{f:?}\n{}", log_of(&state, &ctx)));

    // The new release crashes.
    let (ctx, _c) = context(&state);
    deployer
        .deploy(&ctx, &keeper(&service, &b, false))
        .await
        .unwrap_err();
    let log = log_of(&state, &ctx);
    assert_eq!(running(&service), [live.container.as_str()], "{log}");
    assert!(log.contains("stopping the live one"), "{log}");
    assert!(log.contains("is still live on release aaaaaaa"), "{log}");
    assert!(!deployer.handovers_left());

    // The deploy is cancelled once the live one has been stopped.
    let (ctx, cancel) = context(&state);
    let (deploying, spec, name) = (
        Arc::clone(&deployer),
        keeper(&service, &b, true),
        live.container.clone(),
    );
    let deploy = tokio::spawn(async move { deploying.deploy(&ctx, &spec).await });
    while status(&name) != "exited" {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cancel.send(true).unwrap();
    deploy.await.unwrap().unwrap_err();
    assert_eq!(running(&service), [live.container.as_str()]);
    assert!(!deployer.handovers_left());

    // The job runner gives up on it: the deploy is dropped where it stands.
    let (ctx, _c) = context(&state);
    let (deploying, spec) = (Arc::clone(&deployer), keeper(&service, &b, true));
    let deploy = tokio::spawn(async move { deploying.deploy(&ctx, &spec).await });
    while status(&live.container) != "exited" {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    deploy.abort();
    let _ = deploy.await;
    for _ in 0..200 {
        if running(&service) == [live.container.as_str()] && !deployer.handovers_left() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(running(&service), [live.container.as_str()]);
    assert!(!deployer.handovers_left());

    // The machine loses power between the two: only state.db remembers.
    let next = format!("serveros-{service}-{}", &b[..12]);
    docker(&["stop", "-t", "1", &live.container]);
    docker(&["run", "-d", "--name", &next, "busybox:1.36", "sleep", "600"]);
    let record = serde_json::json!({"stopped": [live.container], "next": next});
    state
        .kv_set(&format!("handover.{service}"), &record.to_string())
        .unwrap();
    assert_eq!(deployer.finish_handovers().await, [service.as_str()]);
    assert_eq!(running(&service), [live.container.as_str()]);
    assert_eq!(status(&next), "", "the one taking over was removed");
    assert!(!deployer.handovers_left());

    // Set to overlap, it never stops first.
    let (ctx, _c) = context(&state);
    let mut both = keeper(&service, &b, true);
    both.overlap = true;
    let result = deployer.deploy(&ctx, &both).await.unwrap();
    let log = log_of(&state, &ctx);
    assert_eq!(result.restart_note, None);
    assert!(!log.contains("stopping the live one"), "{log}");
}
