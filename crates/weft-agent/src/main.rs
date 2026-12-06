// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! `weft-agent`: the L1 device agent. Reads signed documents from an inbox directory, lets
//! weft-verifier decide, writes configuration and calls the install hook, and reports.
//!
//! - `weft-agent run`: everything in one process (development, simple setups).
//! - `weft-agent decider` + `weft-agent executor`: the separated form (weft-design docs/20 §1).
//!   The decider parses all untrusted input and runs without privileges; the executor runs
//!   with privileges and accepts only typed instructions over a Unix socket.
// Doc comments here are clap help texts, shown as plain text: no Markdown backticks.
#![allow(clippy::doc_markdown)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand};
use weft_agent::executor::HookExecutor;
use weft_agent::keys::parse_public;
use weft_agent::offline::{OfflineAgent, Paths};
use weft_decider::Executor;
use weft_verifier::{DeviceFacts, TrustAnchor};

#[derive(Parser)]
#[command(
    name = "weft-agent",
    version,
    about = "weft device agent (L1: inbox, decide, execute, report)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Decider and executor in one process.
    Run {
        #[command(flatten)]
        decider: DeciderArgs,
        #[command(flatten)]
        executor: ExecutorArgs,
    },
    /// Unprivileged part: inbox, documents, decisions, report. Sends instructions to the executor.
    Decider {
        #[command(flatten)]
        decider: DeciderArgs,
        /// Socket of the executor.
        #[arg(long, default_value = "/run/weft/executor.sock")]
        executor_socket: PathBuf,
    },
    /// Network part: document sync with other nodes over Zenoh. No keys, no decisions: received
    /// documents go to a network inbox the decider scans; only documents the decider reported as
    /// verified are shared.
    #[cfg(feature = "zenoh")]
    Sync(SyncArgs),
    /// Privileged part: performs instructions from the decider, nothing else.
    Executor {
        #[command(flatten)]
        executor: ExecutorArgs,
        /// Socket to listen on (mode 0660; restrict its directory to the decider's group).
        #[arg(long, default_value = "/run/weft/executor.sock")]
        socket: PathBuf,
    },
}

#[derive(Args)]
struct DeciderArgs {
    /// Device name in reports.
    #[arg(long, default_value = "device")]
    name: String,
    /// Tenant of this device.
    #[arg(long, env = "WEFT_TENANT")]
    tenant: String,
    /// Trust anchor public key file from `weft key new` (repeatable).
    #[arg(long = "anchor", required = true)]
    anchors: Vec<PathBuf>,
    /// Device label `key=value` (repeatable).
    #[arg(long = "label", value_name = "KEY=VALUE")]
    labels: Vec<String>,
    /// State directory: documents, verifier state, executed results.
    #[arg(long, default_value = "/var/lib/weft")]
    state_dir: PathBuf,
    /// Directory scanned for new documents (e.g. a USB stick, or the network inbox of weft-agent
    /// sync); never modified. Repeatable.
    #[arg(long = "inbox")]
    inboxes: Vec<PathBuf>,
    /// Directory for report.json (default: <state-dir>/outbox).
    #[arg(long)]
    outbox: Option<PathBuf>,
    /// Use the system clock as a trusted lower bound on time (only with a trusted time source).
    #[arg(long)]
    trust_system_clock: bool,
    /// Run one round and exit.
    #[arg(long)]
    once: bool,
    /// Seconds between rounds.
    #[arg(long, default_value_t = 10)]
    interval: u64,
}

#[cfg(feature = "zenoh")]
#[derive(Args)]
struct SyncArgs {
    /// Node name, unique within the tenant (lowercase letters, digits, - and _).
    #[arg(long)]
    name: String,
    /// Tenant of this node.
    #[arg(long, env = "WEFT_TENANT")]
    tenant: String,
    /// The decider's state directory (read only): documents/ and outbox/report.json.
    #[arg(long, default_value = "/var/lib/weft")]
    state_dir: PathBuf,
    /// The decider's report (default: <state-dir>/outbox/report.json).
    #[arg(long)]
    report: Option<PathBuf>,
    /// Network inbox for received documents; give it to the decider as --inbox.
    #[arg(long, default_value = "/var/lib/weft/net-inbox")]
    net_inbox: PathBuf,
    /// Zenoh mode: peer, client or router.
    #[arg(long, default_value = "peer")]
    mode: String,
    /// Zenoh endpoint to listen on, e.g. tcp/0.0.0.0:7447 (repeatable).
    #[arg(long = "listen")]
    listen: Vec<String>,
    /// Zenoh endpoint to connect to, e.g. tcp/gateway:7447 (repeatable).
    #[arg(long = "connect")]
    connect: Vec<String>,
    /// Find peers by multicast on the local network as well.
    #[arg(long)]
    multicast_scouting: bool,
    /// The tenant's (or site's) CA certificate, PEM. With --tls-cert and --tls-key: mutual TLS
    /// on every link, and only tls/ endpoints.
    #[arg(long, requires_all = ["tls_cert", "tls_key"])]
    tls_ca: Option<PathBuf>,
    /// This node's certificate, PEM, issued by --tls-ca for the name others connect to.
    #[arg(long, requires = "tls_ca")]
    tls_cert: Option<PathBuf>,
    /// This node's private key, PEM.
    #[arg(long, requires = "tls_ca")]
    tls_key: Option<PathBuf>,
    /// Store other nodes' reported state here, one <node>.json each (a gateway, site services).
    #[arg(long)]
    collect_reports: Option<PathBuf>,
    /// Seconds between summaries (anti-entropy) and re-reading the decider's verdicts.
    #[arg(long, default_value_t = 5)]
    interval: u64,
}

/// Runs the sync process until the transport closes.
///
/// @relation(AGT-030, AGT-031, scope=function)
#[cfg(feature = "zenoh")]
fn sync(args: &SyncArgs) -> Result<(), String> {
    use weft_agent::net::{SyncConfig, SyncPaths, SyncProcess};
    use weft_zenoh::{Mode, ZenohConfig, ZenohTransport};

    let mode = match args.mode.as_str() {
        "peer" => Mode::Peer,
        "client" => Mode::Client,
        "router" => Mode::Router,
        other => return Err(format!("--mode {other}: expected peer, client or router")),
    };
    let config = SyncConfig {
        name: args.name.clone(),
        tenant: args.tenant.clone(),
        interval: Duration::from_secs(args.interval.max(1)),
        limits: weft_sync::Limits::DEFAULT,
    };
    let paths = SyncPaths {
        documents: args.state_dir.join("documents"),
        report: args
            .report
            .clone()
            .unwrap_or_else(|| args.state_dir.join("outbox/report.json")),
        inbox: args.net_inbox.clone(),
        reports: args.collect_reports.clone(),
    };
    let keys = SyncProcess::<ZenohTransport>::keys(&config).map_err(|e| e.to_string())?;
    let patterns =
        SyncProcess::<ZenohTransport>::patterns(&config, &paths).map_err(|e| e.to_string())?;
    let zenoh = ZenohConfig {
        mode,
        listen: args.listen.clone(),
        connect: args.connect.clone(),
        multicast_scouting: args.multicast_scouting,
        tls: match (&args.tls_ca, &args.tls_cert, &args.tls_key) {
            (Some(ca), Some(certificate), Some(key)) => Some(weft_zenoh::Tls {
                ca: ca.clone(),
                certificate: certificate.clone(),
                key: key.clone(),
            }),
            _ => None,
        },
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    runtime.block_on(async {
        let transport = ZenohTransport::open(&zenoh, &keys, &patterns)
            .await
            .map_err(|e| e.to_string())?;
        println!(
            "sync: node {} of {} on zenoh {} (listen {:?}, connect {:?})",
            config.name,
            config.tenant,
            transport.id(),
            zenoh.listen,
            zenoh.connect
        );
        SyncProcess::new(config, paths, transport)
            .run()
            .await
            .map_err(|e| e.to_string())
    })
}

#[derive(Args)]
struct ExecutorArgs {
    /// Directory for <component>.json configuration files.
    #[arg(long, env = "WEFT_CONFIG_DIR", default_value = "/etc/weft/config")]
    config_dir: PathBuf,
    /// Command run after a configuration file changed (env: WEFT_COMPONENT, WEFT_CONFIG,
    /// WEFT_CONFIG_HASH).
    #[arg(long, env = "WEFT_ON_CONFIG")]
    on_config: Option<String>,
    /// Command that installs an artifact (env: WEFT_COMPONENT, WEFT_ARTIFACT = SHA-256 hex,
    /// WEFT_ACTIVATION and WEFT_GRANTS as JSON when the deployment has them).
    #[arg(long, env = "WEFT_ON_INSTALL")]
    on_install: Option<String>,
    /// Command that removes a component (an absent deployment; env: WEFT_COMPONENT,
    /// WEFT_ACTIVATION).
    #[arg(long, env = "WEFT_ON_REMOVE")]
    on_remove: Option<String>,
    #[command(flatten)]
    os: OsArgs,
    #[command(flatten)]
    apps: AppArgs,
}

/// Apps as Podman containers under systemd (Quadlet; weft-design docs/08). Off unless
/// --app-prefix is set. Image archives come from --artifact-source.
#[derive(Args)]
struct AppArgs {
    /// Components below this prefix are apps (e.g. app/ for app/pump).
    #[arg(long, env = "WEFT_APP_PREFIX")]
    app_prefix: Option<String>,
    /// Directory for the apps' artifact store.
    #[arg(long, env = "WEFT_APP_STATE_DIR", default_value = "/var/lib/weft/apps")]
    app_state_dir: PathBuf,
    /// Quadlet unit directory.
    #[arg(
        long,
        env = "WEFT_APP_UNITS",
        default_value = "/etc/containers/systemd"
    )]
    app_units: PathBuf,
    /// The podman binary.
    #[arg(long, env = "WEFT_PODMAN", default_value = "podman")]
    podman: PathBuf,
    /// The systemctl binary.
    #[arg(long, env = "WEFT_SYSTEMCTL", default_value = "systemctl")]
    systemctl: PathBuf,
    /// Seconds a started app may take to become active.
    #[arg(long, env = "WEFT_APP_START_TIMEOUT", default_value_t = 120)]
    app_start_timeout: u64,
    /// Seconds it must then stay active to count as healthy.
    #[arg(long, env = "WEFT_APP_HEALTHY_AFTER", default_value_t = 10)]
    app_healthy_after: u64,
}

/// OS updates through SWUpdate on U-Boot A/B (weft-design docs/24). Off unless --os-component
/// is set.
#[derive(Args)]
struct OsArgs {
    /// Component name whose installs are OS images (e.g. os).
    #[arg(long, env = "WEFT_OS_COMPONENT")]
    os_component: Option<String>,
    /// Directory for the update state and the artifact store.
    #[arg(
        long,
        env = "WEFT_OS_STATE_DIR",
        default_value = "/var/lib/weft/executor"
    )]
    os_state_dir: PathBuf,
    /// Directory to take artifacts from (repeatable), e.g. <inbox>/artifacts.
    #[arg(
        long = "artifact-source",
        env = "WEFT_ARTIFACT_SOURCES",
        value_delimiter = ','
    )]
    artifact_sources: Vec<PathBuf>,
    /// Largest artifact in bytes.
    #[arg(long, env = "WEFT_ARTIFACT_MAX", default_value_t = 4 << 30)]
    artifact_max: u64,
    /// The swupdate binary.
    #[arg(long, env = "WEFT_SWUPDATE", default_value = "/usr/bin/swupdate")]
    swupdate: PathBuf,
    /// Certificate (CMS: the CA) or public key for SWUpdate's own signature check (-k), as the
    /// image build installed it (weft-design docs/24 §3.4). Required unless
    /// --swupdate-unsigned.
    #[arg(long, env = "WEFT_SWUPDATE_KEY")]
    swupdate_key: Option<PathBuf>,
    /// Pipe the verified bundle into swupdate -i /dev/stdin instead of passing its path.
    #[arg(long, env = "WEFT_SWUPDATE_STREAM")]
    swupdate_stream: bool,
    /// Development only: let SWUpdate install bundles without checking their signature.
    #[arg(long, env = "WEFT_SWUPDATE_UNSIGNED")]
    swupdate_unsigned: bool,
    /// SWUpdate selection (-e) that writes slot a. Selections contain a comma, so each slot has
    /// its own option.
    #[arg(
        long,
        env = "WEFT_SWUPDATE_SELECTION_A",
        default_value = "stable,copy1"
    )]
    swupdate_selection_a: String,
    /// SWUpdate selection (-e) that writes slot b.
    #[arg(
        long,
        env = "WEFT_SWUPDATE_SELECTION_B",
        default_value = "stable,copy2"
    )]
    swupdate_selection_b: String,
    /// libubootenv's fw_printenv.
    #[arg(long, env = "WEFT_FW_PRINTENV", default_value = "/usr/bin/fw_printenv")]
    fw_printenv: PathBuf,
    /// libubootenv's fw_setenv.
    #[arg(long, env = "WEFT_FW_SETENV", default_value = "/usr/bin/fw_setenv")]
    fw_setenv: PathBuf,
    /// Run with sh -c to reboot.
    #[arg(long, env = "WEFT_REBOOT_COMMAND", default_value = "systemctl reboot")]
    reboot_command: String,
    /// systemd unit that must be active after an update (repeatable).
    #[arg(long = "health-unit", env = "WEFT_HEALTH_UNITS", value_delimiter = ',')]
    health_units: Vec<String>,
    /// Command (sh -c) that must succeed after an update.
    #[arg(long, env = "WEFT_HEALTH_COMMAND")]
    health_command: Option<String>,
    /// Seconds the health check may take.
    #[arg(long, env = "WEFT_HEALTH_TIMEOUT",
          default_value_t = weft_agent::os::DEFAULT_HEALTH_TIMEOUT.as_secs())]
    health_timeout: u64,
}

impl ExecutorArgs {
    fn hooks(&self) -> HookExecutor {
        HookExecutor {
            config_dir: self.config_dir.clone(),
            on_config: self.on_config.clone(),
            on_install: self.on_install.clone(),
            on_remove: self.on_remove.clone(),
        }
    }

    /// The hooks plus OS updates when configured, with an interrupted update resumed.
    ///
    /// @relation(AGT-027, scope=function)
    #[cfg(unix)]
    fn build(&self) -> Result<weft_agent::os::AgentExecutor, String> {
        use weft_agent::os::{AgentExecutor, OsComponent, SystemdHost};
        use weft_executor::artifacts::{ArtifactStore, HostFs};
        use weft_executor::os_update::OsUpdater;
        use weft_executor::swupdate::{Swupdate, SwupdateConfig, UBootEnv};

        let os = match &self.os.os_component {
            None => None,
            Some(name) => {
                let o = &self.os;
                match (&o.swupdate_key, o.swupdate_unsigned) {
                    (Some(_), true) => {
                        return Err("give either --swupdate-key or --swupdate-unsigned".into());
                    }
                    (None, false) => {
                        return Err("OS updates need --swupdate-key (SWUpdate's certificate \
                                    from the image build); --swupdate-unsigned only for \
                                    development"
                            .into());
                    }
                    (Some(key), false) if !key.is_file() => {
                        return Err(format!("SWUpdate key {} is missing", key.display()));
                    }
                    _ => {}
                }
                let artifacts_dir = o.os_state_dir.join("artifacts");
                std::fs::create_dir_all(&artifacts_dir)
                    .map_err(|e| format!("{}: {e}", artifacts_dir.display()))?;
                let backend = Swupdate::new(
                    SwupdateConfig {
                        swupdate: o.swupdate.clone(),
                        public_key: o.swupdate_key.clone(),
                        selection: [
                            o.swupdate_selection_a.clone(),
                            o.swupdate_selection_b.clone(),
                        ],
                        default_bootlimit: 3,
                        stream: o.swupdate_stream,
                    },
                    UBootEnv {
                        printenv: o.fw_printenv.clone(),
                        setenv: o.fw_setenv.clone(),
                        scratch: o.os_state_dir.clone(),
                    },
                );
                let host = SystemdHost {
                    reboot_command: o.reboot_command.clone(),
                    units: o.health_units.clone(),
                    command: o.health_command.clone(),
                    timeout: Duration::from_secs(o.health_timeout),
                };
                let updater = OsUpdater::open(
                    HostFs,
                    o.os_state_dir.join("os-update"),
                    ArtifactStore::new(HostFs, artifacts_dir, o.artifact_max),
                    backend,
                    host,
                )
                .map_err(|e| e.message)?;
                Some(OsComponent {
                    name: name.clone(),
                    updater,
                    sources: o.artifact_sources.clone(),
                    max_size: o.artifact_max,
                })
            }
        };
        let apps = self.apps()?;
        let mut executor = AgentExecutor {
            hooks: self.hooks(),
            os,
            apps,
        };
        executor
            .resume()
            .map_err(|e| format!("resuming the OS update: {}", e.message))?;
        Ok(executor)
    }

    /// Apps through Podman, when --app-prefix is set.
    ///
    /// @relation(AGT-029, scope=function)
    #[cfg(unix)]
    fn apps(&self) -> Result<Option<weft_agent::os::Apps>, String> {
        use weft_executor::artifacts::{ArtifactStore, HostFs};
        Ok(match &self.apps.app_prefix {
            None => None,
            Some(prefix) => {
                use weft_agent::os::Apps;
                use weft_executor::podman::{Podman, PodmanConfig};
                let a = &self.apps;
                if !prefix.ends_with('/') {
                    return Err(format!("--app-prefix `{prefix}` must end with /"));
                }
                let dir = a.app_state_dir.join("artifacts");
                std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                Some(Apps {
                    podman: Podman::new(
                        PodmanConfig {
                            podman: a.podman.clone(),
                            systemctl: a.systemctl.clone(),
                            units: a.app_units.clone(),
                            prefix: prefix.clone(),
                            start_timeout: Duration::from_secs(a.app_start_timeout),
                            healthy_after: Duration::from_secs(a.app_healthy_after),
                            weft_config: self.config_dir.clone(),
                            config_root: a.app_state_dir.join("config"),
                        },
                        ArtifactStore::new(HostFs, dir, self.os.artifact_max),
                    ),
                    sources: self.os.artifact_sources.clone(),
                    max_size: self.os.artifact_max,
                })
            }
        })
    }

    #[cfg(not(unix))]
    fn build(&self) -> Result<HookExecutor, String> {
        if self.os.os_component.is_some() || self.apps.app_prefix.is_some() {
            return Err("OS updates and apps need a Unix system".into());
        }
        Ok(self.hooks())
    }
}

fn decide(args: &DeciderArgs, executor: impl Executor) -> Result<(), String> {
    let anchors = args
        .anchors
        .iter()
        .map(|p| {
            let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            let key = parse_public(&text).map_err(|e| format!("{}: {e}", p.display()))?;
            Ok(TrustAnchor {
                tenant: args.tenant.clone(),
                key,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let labels = args
        .labels
        .iter()
        .map(|l| {
            l.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .ok_or_else(|| format!("label `{l}`: expected key=value"))
        })
        .collect::<Result<_, String>>()?;
    let clock = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    };
    let facts = DeviceFacts {
        tenant: args.tenant.clone(),
        labels,
        trusted_time: if args.trust_system_clock { clock() } else { 0 },
        ..DeviceFacts::default()
    };
    let paths = Paths {
        outbox: args
            .outbox
            .clone()
            .unwrap_or_else(|| args.state_dir.join("outbox")),
        state_dir: args.state_dir.clone(),
        inboxes: args.inboxes.clone(),
    };
    let mut agent = OfflineAgent::open(&args.name, anchors, facts, &paths, executor)
        .map_err(|e| e.to_string())?;
    loop {
        let report = agent.round().map_err(|e| e.to_string())?;
        let count = |k: &str| report.get(k).and_then(|v| v.as_array()).map_or(0, Vec::len);
        println!(
            "round: {} executed, {} failed, {} conflicts, {} rejected, {} withheld",
            count("executed"),
            count("failed"),
            count("conflicts"),
            count("rejected"),
            count("withheld")
        );
        if args.once {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(args.interval));
    }
}

/// Dispatch. The decider is built without executor options: hooks and directories exist only on
/// the executor's side.
///
/// @relation(AGT-018, scope=function)
fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Run { decider, executor } => decide(&decider, executor.build()?),
        #[cfg(unix)]
        Command::Decider {
            decider,
            executor_socket,
        } => decide(
            &decider,
            weft_agent::ipc::SocketExecutor {
                socket: executor_socket,
            },
        ),
        #[cfg(feature = "zenoh")]
        Command::Sync(args) => sync(&args),
        #[cfg(unix)]
        Command::Executor { executor, socket } => {
            // Resume first: after a reboot into a new slot this runs the health check.
            let mut executor = executor.build()?;
            let listener =
                weft_agent::ipc::bind(&socket).map_err(|e| format!("{}: {e}", socket.display()))?;
            println!("executor listening on {}", socket.display());
            weft_agent::ipc::serve(&listener, &mut executor).map_err(|e| e.to_string())
        }
        #[cfg(not(unix))]
        Command::Decider { .. } | Command::Executor { .. } => {
            Err("the separated decider/executor needs Unix sockets; use `run`".into())
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("weft-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unreachable)]
mod tests {
    use super::*;

    /// The executor's command line with only the OS component set: every default must parse
    /// (the SWUpdate selections contain commas).
    #[test]
    fn executor_defaults_parse() {
        let cli = Cli::try_parse_from(["weft-agent", "executor", "--os-component", "os"])
            .expect("defaults parse");
        let Command::Executor { executor, .. } = cli.command else {
            unreachable!("parsed as executor");
        };
        assert_eq!(executor.os.os_component.as_deref(), Some("os"));
        assert_eq!(executor.os.swupdate_selection_a, "stable,copy1");
        assert_eq!(executor.os.swupdate_selection_b, "stable,copy2");
        assert_eq!(executor.os.health_timeout, 300);
        assert_eq!(executor.os.artifact_sources, Vec::<PathBuf>::new());
    }

    /// OS updates refuse to start without SWUpdate's key, unless explicitly unsigned, and not
    /// with both (weft-design docs/24 §3.4).
    /// @relation(AGT-027, scope=function)
    #[cfg(unix)]
    #[test]
    fn os_updates_need_swupdates_key() {
        let build = |extra: &[&str]| {
            let mut args = vec!["weft-agent", "executor", "--os-component", "os"];
            args.extend_from_slice(extra);
            let cli = Cli::try_parse_from(args).expect("parses");
            let Command::Executor { executor, .. } = cli.command else {
                unreachable!("parsed as executor");
            };
            executor.build().err().unwrap_or_default()
        };
        assert!(build(&[]).contains("need --swupdate-key"));
        assert!(build(&["--swupdate-key", "/nonexistent/ca.pem"]).contains("is missing"));
        assert!(
            build(&["--swupdate-key", "/etc/hostname", "--swupdate-unsigned"]).contains("either")
        );
    }
}
