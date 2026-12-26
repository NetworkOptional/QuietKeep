//! quietkeep-agent: per-host service exposing scan, patch and reboot over pinned mutual TLS.
//!
//! State lives in one directory (default /etc/quietkeep-agent):
//!   identity.key        ed25519 private key, mode 600, created on first run
//!   authorized_clients  one SHA256 fingerprint per line; enrolled apps
//!   enrollment-token    one-time pairing token, deleted after the first enrollment

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use qk_collect::telemetry;
use qk_collect::{Action, Runner};
use qk_core::host::OsType;
use qk_net::frame::{read_json, write_json};
use qk_net::tls::{peer_key_bytes, server_config};
use qk_net::{fingerprint_of_raw_key, Identity};
use qk_proto::{Request, Response, DEFAULT_PORT, PROTOCOL_VERSION};
use qk_collect::cmd::{Command, Output};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

fn state_dir() -> PathBuf {
    std::env::var("QK_AGENT_STATE").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/etc/quietkeep-agent"))
}

/// Compose file backups live in the agent's own data directory, so updating a compose
/// file never needs write permission on the project directory, only on the file itself.
fn backup_dir() -> String {
    let dir = std::env::var("QK_AGENT_BACKUP_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/var/lib/quietkeep/backups"));
    let _ = std::fs::create_dir_all(&dir);
    dir.to_string_lossy().to_string()
}

fn os_type() -> OsType {
    let release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let id = release
        .lines()
        .find_map(|l| l.strip_prefix("ID="))
        .map(|v| v.trim_matches('"').to_lowercase())
        .unwrap_or_default();
    if id == "arch" || id == "manjaro" || id == "endeavouros" {
        return OsType::Pacman;
    }
    if id == "kali" {
        return OsType::Kali;
    }
    if Path::new("/usr/bin/pveversion").exists() || Path::new("/usr/sbin/pveversion").exists() {
        return OsType::Proxmox;
    }
    OsType::Apt
}

fn os_version() -> (String, String) {
    let release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let get = |key: &str| {
        release
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .map(|v| v.trim_matches('"').to_string())
            .unwrap_or_default()
    };
    (get("ID"), get("VERSION_ID"))
}

fn euid_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|v| v.split_whitespace().next().map(|n| n == "0"))
                .unwrap_or(false)
        })
        .unwrap_or(false)
}

/// Runs commands locally with the same shell semantics the SSH transport uses, so scan
/// results are identical on both paths.
struct LocalRunner;

impl Runner for LocalRunner {
    async fn run<'a>(&'a self, cmd: &'a Command) -> qk_collect::cmd::Result<Output> {
        let line = cmd.as_str().to_string();
        let child = tokio::process::Command::new("sh")
            .arg("-c")
            .arg(line)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .stdin(std::process::Stdio::null())
            .spawn();
        let child = match child {
            Ok(c) => c,
            Err(e) => return Err(qk_collect::cmd::CmdError::Io(e)),
        };
        let wait = tokio::time::timeout(std::time::Duration::from_secs(900), child.wait_with_output()).await;
        match wait {
            Ok(Ok(out)) => Ok(Output {
                exit_status: out.status.code().map(|c| c as u32),
                stdout: out.stdout,
                stderr: out.stderr,
            }),
            Ok(Err(e)) => Err(qk_collect::cmd::CmdError::Io(e)),
            Err(_) => Err(qk_collect::cmd::CmdError::Timeout),
        }
    }
}

fn read_clients(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("authorized_clients"))
        .map(|s| s.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect())
        .unwrap_or_default()
}

fn token_plausible(token: &str) -> bool {
    token.len() <= 32 && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

async fn handle_request(req: &Request, enrolled_peer: bool, state: &Path, peer_fp: &str) -> Response {
    match req {
        Request::Hello => {
            let (id, version) = os_version();
            Response::Hello {
                agent_version: env!("CARGO_PKG_VERSION").to_string(),
                protocol: PROTOCOL_VERSION,
                enrolled: enrolled_peer,
                os_id: id,
                os_version: version,
            }
        }
        Request::Enroll { token } => {
            if enrolled_peer {
                return Response::Error("already enrolled".into());
            }
            if !token_plausible(token) {
                return Response::Error("bad token".into());
            }
            let path = state.join("enrollment-token");
            let expected = std::fs::read_to_string(&path).unwrap_or_default().trim().to_string();
            if expected.is_empty() || expected != token.trim() {
                return Response::Error("enrollment token does not match".into());
            }
            let clients = state.join("authorized_clients");
            let mut existing = read_clients(state);
            if !existing.contains(&peer_fp.to_string()) {
                existing.push(peer_fp.to_string());
                let body = existing.join("\n") + "\n";
                if std::fs::write(&clients, body).is_err() {
                    return Response::Error("could not store client key".into());
                }
            }
            let _ = std::fs::remove_file(&path);
            eprintln!("quietkeep-agent: enrolled {peer_fp}");
            Response::Enrolled
        }
        _ if !enrolled_peer => Response::Error("not enrolled".into()),
        Request::Scan => {
            let os = os_type();
            match qk_collect::scan(&LocalRunner, os).await {
                Ok(result) => {
                    let tele = telemetry::collect(&LocalRunner).await.ok().flatten();
                    Response::Scan { result: Box::new(result), telemetry: tele }
                }
                Err(e) => Response::Error(e.to_string()),
            }
        }
        Request::Telemetry => match telemetry::collect(&LocalRunner).await {
            Ok(Some(t)) => Response::Telemetry(t),
            Ok(None) => Response::Error("telemetry unavailable".into()),
            Err(e) => Response::Error(e.to_string()),
        },
        Request::DockerScan { .. }
        | Request::DockerInspect { .. }
        | Request::DockerEditImage { .. }
        | Request::DockerEditEnvTag { .. }
        | Request::DockerUpdateCompose { .. }
        | Request::DockerMoveToCompose { .. }
        | Request::DockerUnusedImages
        | Request::DockerRemoveImages { .. }
        | Request::DockerRemoveRollback { .. } => docker_request(req).await,
        Request::ApplyUpdates { include_held } => run_action(os_type(), if *include_held { Action::Held } else { Action::Patch }).await,
        Request::Autoremove => run_action(os_type(), Action::Autoremove).await,
        Request::Reboot => run_action(os_type(), Action::Reboot).await,
    }
}


fn valid_container(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn valid_image_ref(r: &str) -> bool {
    !r.is_empty() && r.len() <= 256 && r.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'@' | b'+' | b'-'))
}

fn valid_compose_file(f: &str) -> bool {
    f.len() <= 256
        && f.starts_with('/')
        && (f.ends_with(".yml") || f.ends_with(".yaml"))
        && f.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn cmd_output(out: qk_collect::cmd::Output) -> qk_proto::CmdOutput {
    qk_proto::CmdOutput {
        exit_status: out.exit_status,
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

async fn run_cmd(cmd: &Command) -> Response {
    match LocalRunner.run(cmd).await {
        Ok(out) => Response::Cmd(cmd_output(out)),
        Err(e) => Response::Error(e.to_string()),
    }
}

async fn docker_request(req: &Request) -> Response {
    match req {
        Request::DockerScan { check_registry } => {
            let r = async {
                let mut containers = qk_collect::docker::inventory(&LocalRunner).await?;
                qk_collect::docker::probe_compose_writable(&mut containers);
                qk_collect::docker::check_updates(&LocalRunner, &mut containers, *check_registry).await?;
                let unused = match qk_collect::docker::unused_images(&LocalRunner).await {
                    Ok(Ok(list)) => Some(list.len()),
                    _ => None,
                };
                Ok::<_, qk_collect::cmd::CmdError>((containers, unused))
            }
            .await;
            match r {
                Ok((containers, unused)) => Response::DockerScan { containers, unused },
                Err(e) => Response::Error(e.to_string()),
            }
        }
        Request::DockerInspect { container } => {
            if !valid_container(container) {
                return Response::Error("bad container name".into());
            }
            match qk_collect::docker::inspect(&LocalRunner, container).await {
                Ok(Some((c, i))) => Response::DockerInspect { json: serde_json::json!({ "container": c, "image": i }) },
                Ok(None) => Response::Error("container not found".into()),
                Err(e) => Response::Error(e.to_string()),
            }
        }
        Request::DockerEditImage { file, old, new } => {
            if !valid_compose_file(file) || !valid_image_ref(old) || !valid_image_ref(new) {
                return Response::Error("bad file or image reference".into());
            }
            run_cmd(&qk_collect::docker::set_image_command(file, old, new, &backup_dir())).await
        }
        Request::DockerEditEnvTag { file, repo, old_tag, new_tag } => {
            let valid_tag = |t: &str| !t.is_empty() && t.len() <= 128 && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
            if !valid_compose_file(file) || !valid_image_ref(repo) || !valid_tag(old_tag) || !valid_tag(new_tag) {
                return Response::Error("bad file, repository or tag".into());
            }
            run_cmd(&qk_collect::docker::set_env_tag_command(file, repo, old_tag, new_tag, &backup_dir())).await
        }
        Request::DockerUpdateCompose { file } => {
            if !valid_compose_file(file) {
                return Response::Error("bad compose file".into());
            }
            match qk_collect::docker::update_compose(&LocalRunner, file).await {
                Ok(report) => Response::Action(report),
                Err(e) => Response::Error(e.to_string()),
            }
        }
        Request::DockerMoveToCompose { container, restart, yaml } => {
            let valid_restart = |r: &str| r.len() <= 32 && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if !valid_container(container) || !valid_restart(restart) || yaml.len() > 1_000_000 {
                return Response::Error("bad container, restart policy or yaml".into());
            }
            let tmp = std::env::temp_dir().join(format!("qk-move-{}-{}.yaml", std::process::id(), container));
            if std::fs::write(&tmp, yaml).is_err() {
                return Response::Error("could not stage the compose file".into());
            }
            let cmdline = format!(
                "sh -c {} sh {} {} < {}",
                qk_collect::cmd::quote(qk_collect::docker::MOVE_TO_COMPOSE),
                qk_collect::cmd::quote(container),
                qk_collect::cmd::quote(restart),
                qk_collect::cmd::quote(&tmp.display().to_string())
            );
            let cmd = Command::new("sh").args(["-c", &cmdline]);
            let resp = run_cmd(&cmd).await;
            let _ = std::fs::remove_file(&tmp);
            resp
        }
        Request::DockerUnusedImages => match qk_collect::docker::unused_images(&LocalRunner).await {
            Ok(r) => Response::UnusedImages(r),
            Err(e) => Response::Error(e.to_string()),
        },
        Request::DockerRemoveImages { ids } => {
            if ids.is_empty() || ids.len() > 500 || !ids.iter().all(|i| qk_collect::docker::valid_image_id(i)) {
                return Response::Error("bad image id list".into());
            }
            // Re-check every id is still unused, mirroring the app's safety rule.
            match qk_collect::docker::unused_images(&LocalRunner).await {
                Ok(Ok(unused)) => {
                    let free: std::collections::HashSet<_> = unused.iter().map(|i| i.id.clone()).collect();
                    if let Some(busy) = ids.iter().find(|i| !free.contains(*i)) {
                        return Response::Error(format!("{busy} is used by a container or no longer exists"));
                    }
                }
                Ok(Err(e)) => return Response::Error(e),
                Err(e) => return Response::Error(e.to_string()),
            }
            let mut cmd = Command::new("docker").args(["image", "rm"]);
            for i in ids {
                cmd = cmd.arg(i);
            }
            run_cmd(&cmd).await
        }
        Request::DockerRemoveRollback { container } => {
            if !valid_container(container) || !container.ends_with("-old") {
                return Response::Error("only stopped rollback copies ending in -old can be removed".into());
            }
            run_cmd(&Command::new("docker").args(["rm", container])).await
        }
        _ => Response::Error("not a docker request".into()),
    }
}

async fn run_action(os: OsType, action: Action) -> Response {
    match qk_collect::run_action(&LocalRunner, os, action, euid_is_root()).await {
        Ok(report) => Response::Action(report),
        Err(e) => Response::Error(e.to_string()),
    }
}

async fn serve_conn(stream: TcpStream, acceptor: TlsAcceptor, state: Arc<PathBuf>) -> std::io::Result<()> {
    let mut tls = acceptor.accept(stream).await?;
    let (_, conn) = tls.get_ref();
    let peer_fp = match peer_key_bytes(conn.peer_certificates()) {
        Ok(key) => fingerprint_of_raw_key(&key),
        Err(_) => return Ok(()),
    };
    loop {
        let req: std::result::Result<Request, _> = read_json(&mut tls).await;
        let Ok(req) = req else { return Ok(()) };
        let enrolled_peer = read_clients(&state).contains(&peer_fp);
        let resp = handle_request(&req, enrolled_peer, &state, &peer_fp).await;
        if write_json(&mut tls, &resp).await.is_err() {
            return Ok(());
        }
    }
}

/// Writes the exact sudoers rule for this distro directly to the target file, so the
/// rule never passes through stdout or logs. The installer validates it with visudo after.
fn write_sudoers(path: &str) -> std::io::Result<()> {
    let rule = qk_collect::sudoers_rule_aliased("quietkeep", os_type(), "QUIETKEEP_AGENT");
    std::fs::write(path, rule)
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--write-sudoers") {
        let Some(path) = args.get(pos + 1) else {
            eprintln!("usage: quietkeep-agent --write-sudoers <path>");
            std::process::exit(2);
        };
        write_sudoers(path)?;
        return Ok(());
    }
    let state = state_dir();
    if args.iter().any(|a| a == "--print-token") {
        match std::fs::read_to_string(state.join("enrollment-token")) {
            Ok(t) => {
                println!("{}", t.trim());
                return Ok(());
            }
            Err(_) => {
                eprintln!("no enrollment token: the agent is already paired or has not started yet");
                std::process::exit(1);
            }
        }
    }
    if args.iter().any(|a| a == "--new-token") {
        // Recovery path: mint a fresh one-time token so a new client can pair, for example
        // after reinstalling the app. Must run as root since the state directory is locked down.
        let token = make_token();
        std::fs::write(state.join("enrollment-token"), &token)?;
        println!("{token}");
        return Ok(());
    }
    std::fs::create_dir_all(&state)?;

    let key_path = state.join("identity.key");
    let identity = if key_path.exists() {
        Identity::load(&key_path).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?
    } else {
        let id = Identity::generate().map_err(|e| std::io::Error::other(e.to_string()))?;
        id.save(&key_path).map_err(|e| std::io::Error::other(e.to_string()))?;
        id
    };
    eprintln!("quietkeep-agent: fingerprint {}", identity.fingerprint());
    let _ = std::fs::write(state.join("fingerprint"), format!("{}\n", identity.fingerprint()));

    if read_clients(&state).is_empty() && !state.join("enrollment-token").exists() {
        let token = make_token();
        std::fs::write(state.join("enrollment-token"), &token)?;
        eprintln!("quietkeep-agent: enrollment token {token}");
    }

    let cfg = server_config(&identity).map_err(|e| std::io::Error::other(e.to_string()))?;
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let addr = SocketAddr::from(([0, 0, 0, 0], DEFAULT_PORT));
    let listener = TcpListener::bind(addr).await?;
    eprintln!("quietkeep-agent: listening on port {DEFAULT_PORT}");

    let state = Arc::new(state);
    loop {
        let (stream, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = serve_conn(stream, acceptor, state).await;
        });
    }
}

/// Unambiguous pairing token such as `K7P2-QM9X`, no vowels or lookalikes.
fn make_token() -> String {
    const ALPHABET: &[u8] = b"BCDFGHJKMNPQRSTVWXZ23456789";
    let mut raw = [0u8; 8];
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut raw);
    }
    let s: String = raw.iter().map(|b| ALPHABET[(b % ALPHABET.len() as u8) as usize] as char).collect();
    format!("{}-{}", &s[..4], &s[4..])
}
