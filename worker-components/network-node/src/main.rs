// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `network-node` binary — thin CLI over [`network_node::run`].
//!
//! Modes:
//! * `monolith` (default): one process maintains the network and its secrets and
//!   serves user requests.
//! * `maintainer`: maintenance only. Serves the PQ pull route on `--port`. The
//!   per-chain Aptos RPC flags are not needed.
//! * `handler`: user request handling only. Reads the epoch keys and shares from the
//!   `--state-store` the maintainer writes, and forwards PQ pulls to the peer maintainer given by
//!   `--maintainer-url`. The account and `--ace-deployment-*` flags are not needed.

use clap::{Parser, Subcommand, ValueEnum};
use serde::Deserialize;
use std::env;
use tokio::sync::oneshot;
use vss_common::AptosRpc;

#[derive(Parser)]
#[command(name = "network-node", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the network-node supervisor for one committee member.
    Run(RunArgs),
    /// The dealer of one PQ VSS session: commit its dealing, serve the ciphertexts, reveal.
    PqVssDealer(VssDealerArgs),
    /// The recipient of one PQ VSS session: pull this account's ciphertext, verify, store, ACK.
    PqVssRecipient(VssRecipientArgs),
    /// This node's part in one PQ DKG session (dealer and recipient of each of its VSS sessions).
    PqDkg(DkgArgs),
    /// An old holder of one PQ DKR session.
    PqDkrSrc(DkrSrcArgs),
    /// A new holder of one PQ DKR session.
    PqDkrDst(DkrDstArgs),
    /// A holder of one PQ reconstruction session.
    PqRecon(ReconArgs),
    /// One committee's side of one epoch-change attempt: registers the epoch key, then runs the
    /// DKGs and DKRs the attempt creates, until the attempt is over.
    PqEpochChange(EpochChangeArgs),
}

/// What every per-protocol command connects to: the chain, the account and the state store; and
/// the port a command that serves its peers serves them on (the peer endpoint the node registered
/// must reach it).
#[derive(Parser)]
struct ConnectArgs {
    #[arg(long, default_value = "http://localhost:8080/v1")]
    ace_deployment_api: String,
    #[arg(long)]
    ace_deployment_apikey: Option<String>,
    /// The deployment's core address (`ace_core::core`).
    #[arg(long)]
    ace_deployment_addr: String,
    #[arg(long)]
    account_addr: String,
    /// Ed25519 private key hex (0x prefix optional).
    #[arg(long)]
    account_sk: String,
    #[arg(long)]
    state_store: String,
    /// The port of the maintainer data server, for a command that serves its peers (the dealer,
    /// `pq-dkg`, `pq-dkr-src`, `pq-recon`, `pq-epoch-change`).
    #[arg(long)]
    peer_port: Option<u16>,
}

/// What a maintainer erases a protocol's material by: opaque strings given by whoever starts the
/// protocol (a parent protocol passes its own on). A directory without a tag is never erased that
/// way.
#[derive(Parser)]
struct TagArgs {
    /// Tag of the material of the epoch change this protocol runs in.
    #[arg(long)]
    tag: Option<String>,
    /// Tag of the material derived from an old share (a DKR's old holders, the first segment of a
    /// dual VSS session): that of the epoch change it reshares from.
    #[arg(long)]
    old_tag: Option<String>,
}

impl ConnectArgs {
    fn connect(self) -> network_node::pq::Connect {
        network_node::pq::Connect {
            rpc_url: self.ace_deployment_api,
            rpc_api_key: self.ace_deployment_apikey,
            rpc_gas_key: None,
            ace_core: self.ace_deployment_addr,
            account_addr: self.account_addr,
            account_sk_hex: self.account_sk,
            state_store: self.state_store,
            peer_port: self.peer_port,
        }
    }
}

/// As `vss-recipient run` of the v5 stack, plus the state store the shares are kept in.
#[derive(Parser)]
struct VssRecipientArgs {
    #[command(flatten)]
    connect: ConnectArgs,
    #[command(flatten)]
    tags: TagArgs,
    #[arg(long)]
    vss_session: String,
    /// The decryption key (`pke.DecryptionKey.toBytes()`, hex) of the key the session lists.
    #[arg(long)]
    pke_dk: String,
}

#[derive(Parser)]
struct VssDealerArgs {
    #[command(flatten)]
    connect: ConnectArgs,
    #[command(flatten)]
    tags: TagArgs,
    #[arg(long)]
    vss_session: String,
}

#[derive(Parser)]
struct DkgArgs {
    #[command(flatten)]
    connect: ConnectArgs,
    #[command(flatten)]
    tags: TagArgs,
    #[arg(long)]
    dkg_session: String,
    #[arg(long)]
    pke_dk: String,
}

#[derive(Parser)]
struct DkrSrcArgs {
    #[command(flatten)]
    connect: ConnectArgs,
    #[command(flatten)]
    tags: TagArgs,
    #[arg(long)]
    dkr_session: String,
    /// The `pq_dkg` or `pq_dkr` session whose output the old holders reshare.
    #[arg(long)]
    prev_session: String,
    #[arg(long)]
    pke_dk: String,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum EpochChangeRole {
    /// A member of the outgoing committee: an old holder of every DKR.
    Source,
    /// A member of the incoming committee: a new holder of every DKR, and a worker of every DKG.
    Incoming,
}

#[derive(Parser)]
struct EpochChangeArgs {
    #[command(flatten)]
    connect: ConnectArgs,
    #[command(flatten)]
    tags: TagArgs,
    #[arg(long)]
    epoch_change_session: String,
    #[arg(long, value_enum)]
    role: EpochChangeRole,
    /// With `--role source`: this node is not in the incoming committee, so it registers its
    /// epoch key here.
    #[arg(long)]
    register: bool,
}

#[derive(Parser)]
struct DkrDstArgs {
    #[command(flatten)]
    connect: ConnectArgs,
    #[command(flatten)]
    tags: TagArgs,
    #[arg(long)]
    dkr_session: String,
    #[arg(long)]
    pke_dk: String,
}

#[derive(Parser)]
struct ReconArgs {
    #[command(flatten)]
    connect: ConnectArgs,
    #[command(flatten)]
    tags: TagArgs,
    #[arg(long)]
    recon_session: String,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum CliMode {
    /// Default — secrets + user requests in one process.
    Monolith,
    /// Maintenance only — serves the PQ pull route for peers and handlers.
    Maintainer,
    /// User requests only — answered from the state store the maintainer writes.
    Handler,
}

#[derive(Parser)]
struct RunArgs {
    /// Deployment mode.
    #[arg(long, value_enum, default_value = "monolith")]
    mode: CliMode,

    /// Aptos fullnode URL for the ACE deployment (maintainer / monolith).
    #[arg(long, default_value = "http://localhost:8080/v1")]
    ace_deployment_api: String,
    /// Optional API key for the ACE deployment Aptos fullnode.
    #[arg(long)]
    ace_deployment_apikey: Option<String>,
    /// Gas station API key for fee-sponsored transactions.
    #[arg(long)]
    ace_deployment_gaskey: Option<String>,
    /// The deployment's core address (`ace_core::core`): the node reads which version runs
    /// the network from it.
    #[arg(long, default_value = "")]
    ace_deployment_addr: String,
    #[arg(long, default_value = "")]
    account_addr: String,
    /// Ed25519 private key hex (0x prefix optional).
    #[arg(long, default_value = "")]
    account_sk: String,
    /// Persistent state store for post-quantum secret material, shared by every process of the
    /// node: the maintainer writes it, the handler reads it (required in handler mode). One of
    /// `file:///dir`, `sqlite:///path.db` (one host), `redis://host:6379/0`,
    /// `postgres://user@host/db`, `s3://bucket/prefix?endpoint=…&region=…`. Unset in a
    /// maintainer or monolith = no state store, no PQ work.
    /// Falls back to `ACE_STATE_STORE` / `ACE_CONFIG_JSON.stateStore`.
    #[arg(long)]
    state_store: Option<String>,
    /// Where clients send their requests, e.g. `https://node1.example.com` (maintainer /
    /// monolith): the node's user endpoint, the user port from outside. Registered in
    /// `ace_core::worker_config`; the epoch's state carries it. Required with a state store.
    /// Falls back to `ACE_USER_ENDPOINT` / `ACE_CONFIG_JSON.userEndpoint`.
    #[arg(long)]
    user_endpoint: Option<String>,
    /// Where the other nodes pull what this node's protocols serve, e.g.
    /// `https://peer.node1.example.com` (maintainer / monolith): the node's peer endpoint, the
    /// peer port from outside. Registered in `ace_core::worker_config`. Required with a state store.
    /// Falls back to `ACE_PEER_ENDPOINT` / `ACE_CONFIG_JSON.peerEndpoint`.
    #[arg(long)]
    peer_endpoint: Option<String>,
    /// The port of the maintainer data server: what the protocols serve the other nodes, and the
    /// maintainer's health and status. Required in maintainer mode and with a state store.
    #[arg(long)]
    peer_port: Option<u16>,

    /// The user port (monolith and handler modes): serves `POST /`, user requests. Optional in
    /// monolith mode (omitting it runs maintenance only).
    #[arg(long)]
    port: Option<u16>,
    /// Maximum concurrent in-flight HTTP requests.
    #[arg(long)]
    max_concurrent: Option<usize>,

    /// Per-chain Aptos fullnode URLs and API keys, used by user-request verification.
    #[arg(long, default_value = "https://api.mainnet.aptoslabs.com/v1")]
    aptos_mainnet_api: String,
    #[arg(long)]
    aptos_mainnet_apikey: Option<String>,
    #[arg(long, default_value = "https://api.testnet.aptoslabs.com/v1")]
    aptos_testnet_api: String,
    #[arg(long)]
    aptos_testnet_apikey: Option<String>,
    #[arg(long, default_value = "http://127.0.0.1:8080/v1")]
    aptos_localnet_api: String,
    #[arg(long)]
    aptos_localnet_apikey: Option<String>,
    #[arg(long, default_value = "https://api.shelbynet.shelby.xyz/v1")]
    aptos_shelbynet_api: String,
    #[arg(long)]
    aptos_shelbynet_apikey: Option<String>,
    #[arg(long)]
    aptos_shelby_private_beta_api: Option<String>,
    #[arg(long)]
    aptos_shelby_private_beta_apikey: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnvConfig {
    account_sk: Option<String>,
    state_store: Option<String>,
    user_endpoint: Option<String>,
    peer_endpoint: Option<String>,
    deployment_api_key: Option<String>,
    deployment_gas_key: Option<String>,
    aptos_mainnet_api_key: Option<String>,
    aptos_testnet_api_key: Option<String>,
    aptos_localnet_api_key: Option<String>,
    aptos_shelbynet_api_key: Option<String>,
    aptos_shelby_private_beta_api_key: Option<String>,
}

fn env_nonempty(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

fn config_from_env() -> EnvConfig {
    match env_nonempty("ACE_CONFIG_JSON") {
        Some(raw) => serde_json::from_str(&raw).unwrap_or_else(|e| {
            eprintln!("network-node: invalid ACE_CONFIG_JSON: {}", e);
            std::process::exit(2);
        }),
        None => EnvConfig::default(),
    }
}

fn option_or_env_or_config(
    v: Option<String>,
    env_name: &str,
    config_value: Option<String>,
) -> Option<String> {
    v.or_else(|| env_nonempty(env_name)).or(config_value)
}

fn string_or_env_or_config(v: String, env_name: &str, config_value: Option<String>) -> String {
    if v.is_empty() {
        env_nonempty(env_name).or(config_value).unwrap_or_default()
    } else {
        v
    }
}

impl RunArgs {
    fn apply_env_fallbacks(mut self) -> Self {
        let cfg = config_from_env();
        self.ace_deployment_apikey = option_or_env_or_config(
            self.ace_deployment_apikey,
            "ACE_DEPLOYMENT_APIKEY",
            cfg.deployment_api_key.clone(),
        );
        self.ace_deployment_gaskey = option_or_env_or_config(
            self.ace_deployment_gaskey,
            "ACE_DEPLOYMENT_GASKEY",
            cfg.deployment_gas_key.clone(),
        );
        self.account_sk =
            string_or_env_or_config(self.account_sk, "ACE_ACCOUNT_SK", cfg.account_sk.clone());
        self.state_store = option_or_env_or_config(
            self.state_store,
            "ACE_STATE_STORE",
            cfg.state_store.clone(),
        );
        self.user_endpoint = option_or_env_or_config(self.user_endpoint, "ACE_USER_ENDPOINT", cfg.user_endpoint.clone());
        self.peer_endpoint = option_or_env_or_config(self.peer_endpoint, "ACE_PEER_ENDPOINT", cfg.peer_endpoint.clone());
        self.aptos_mainnet_apikey = option_or_env_or_config(
            self.aptos_mainnet_apikey,
            "ACE_APTOS_MAINNET_APIKEY",
            cfg.aptos_mainnet_api_key.clone(),
        );
        self.aptos_testnet_apikey = option_or_env_or_config(
            self.aptos_testnet_apikey,
            "ACE_APTOS_TESTNET_APIKEY",
            cfg.aptos_testnet_api_key.clone(),
        );
        self.aptos_localnet_apikey = option_or_env_or_config(
            self.aptos_localnet_apikey,
            "ACE_APTOS_LOCALNET_APIKEY",
            cfg.aptos_localnet_api_key.clone(),
        );
        self.aptos_shelbynet_apikey = option_or_env_or_config(
            self.aptos_shelbynet_apikey,
            "ACE_APTOS_SHELBYNET_APIKEY",
            cfg.aptos_shelbynet_api_key.clone(),
        );
        self.aptos_shelby_private_beta_apikey = option_or_env_or_config(
            self.aptos_shelby_private_beta_apikey,
            "ACE_APTOS_SHELBY_PRIVATE_BETA_APIKEY",
            cfg.aptos_shelby_private_beta_api_key.clone(),
        );
        self
    }
}

fn require<T>(label: &str, v: Option<T>) -> T {
    v.unwrap_or_else(|| {
        eprintln!("network-node: missing required flag --{}", label);
        std::process::exit(2);
    })
}

fn require_str(label: &str, v: &str) -> String {
    if v.is_empty() {
        eprintln!(
            "network-node: missing required flag --{} (or matching ACE_CONFIG_JSON / ACE_* env var)",
            label
        );
        std::process::exit(2);
    }
    v.to_string()
}

fn build_chain_rpc(args: &RunArgs) -> network_node::ChainRpcConfig {
    network_node::ChainRpcConfig {
        aptos_mainnet: AptosRpc::new_with_key(
            args.aptos_mainnet_api.clone(),
            args.aptos_mainnet_apikey.clone(),
        ),
        aptos_testnet: AptosRpc::new_with_key(
            args.aptos_testnet_api.clone(),
            args.aptos_testnet_apikey.clone(),
        ),
        aptos_localnet: AptosRpc::new_with_key(
            args.aptos_localnet_api.clone(),
            args.aptos_localnet_apikey.clone(),
        ),
        aptos_shelbynet: AptosRpc::new_with_key(
            args.aptos_shelbynet_api.clone(),
            args.aptos_shelbynet_apikey.clone(),
        ),
        aptos_shelby_private_beta: args.aptos_shelby_private_beta_api.as_ref().map(|api| {
            AptosRpc::new_with_key(api.clone(), args.aptos_shelby_private_beta_apikey.clone())
        }),
    }
}

fn build_maintainer_config(args: &RunArgs) -> network_node::MaintainerConfig {
    network_node::MaintainerConfig {
        ace_deployment_api: args.ace_deployment_api.clone(),
        ace_deployment_apikey: args.ace_deployment_apikey.clone(),
        ace_deployment_gaskey: args.ace_deployment_gaskey.clone(),
        ace_deployment_addr: require_str("ace-deployment-addr", &args.ace_deployment_addr),
        account_addr: require_str("account-addr", &args.account_addr),
        account_sk_hex: require_str("account-sk", &args.account_sk),
        state_store: args.state_store.clone(),
        user_endpoint: args.user_endpoint.clone(),
        peer_endpoint: args.peer_endpoint.clone(),
        peer_port: args.peer_port,
    }
}

fn build_mode(args: &RunArgs) -> network_node::Mode {
    match args.mode {
        CliMode::Monolith => network_node::Mode::Monolith {
            maintainer: build_maintainer_config(args),
            // No --port: maintenance only.
            handler: args.port.map(|p| network_node::HandlerLocalConfig {
                port: p,
                chain_rpc: build_chain_rpc(args),
                max_concurrent: args.max_concurrent,
            }),
        },
        CliMode::Maintainer => {
            require("peer-port", args.peer_port);
            network_node::Mode::Maintainer { maintainer: build_maintainer_config(args) }
        }
        CliMode::Handler => {
            network_node::Mode::Handler {
                state_store: require("state-store", args.state_store.clone()),
                port: require("port", args.port),
                chain_rpc: build_chain_rpc(args),
                max_concurrent: args.max_concurrent,
            }
        }
    }
}

fn shutdown_on_ctrl_c() -> oneshot::Receiver<()> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(());
    });
    shutdown_rx
}

/// A command that serves its peers: run it to its end, then keep serving what it served until it
/// is stopped.
async fn finish_serving<F, Fut>(name: &str, run: F)
where
    F: FnOnce(oneshot::Receiver<()>) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<()>>,
{
    let mut ctrl_c = shutdown_on_ctrl_c();
    let (stop_tx, stop_rx) = oneshot::channel();
    let work = run(stop_rx);
    tokio::pin!(work);
    tokio::select! {
        r = &mut work => {
            if let Err(e) = r {
                network_node::wlog!("{name}: fatal: {:#}", e);
                std::process::exit(1);
            }
            network_node::wlog!("{name}: duties done; still serving peers");
            loop {
                network_node::maintainer_data_server::renew_all();
                tokio::select! {
                    _ = &mut ctrl_c => return,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
                }
            }
        }
        _ = &mut ctrl_c => {
            let _ = stop_tx.send(());
            let _ = work.await;
        }
    }
}

/// Run a protocol command to its end; a failure ends the process.
async fn finish(name: &str, run: impl std::future::Future<Output = anyhow::Result<()>>) {
    if let Err(e) = run.await {
        network_node::wlog!("{name}: fatal: {:#}", e);
        std::process::exit(1);
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run(args) => {
            let args = args.apply_env_fallbacks();
            let mode = build_mode(&args);

            let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = shutdown_tx.send(());
            });

            if let Err(e) = network_node::run(mode, shutdown_rx).await {
                network_node::wlog!("network-node: fatal: {:#}", e);
                std::process::exit(1);
            }
        }
        Commands::PqVssRecipient(a) => {
            use network_node::pq::vss_recipient::{run, RunConfig};
            let cfg = RunConfig {
                connect: a.connect.connect(),
                vss_session: a.vss_session,
                pke_dk_hex: a.pke_dk,
                tag: a.tags.tag,
                old_tag: a.tags.old_tag,
            };
            finish("vss-recipient", run(cfg, shutdown_on_ctrl_c())).await
        }
        Commands::PqVssDealer(a) => {
            use network_node::pq::vss_dealer::{run, RunConfig};
            let cfg = RunConfig {
                connect: a.connect.connect(),
                vss_session: a.vss_session,
                tag: a.tags.tag,
                old_tag: a.tags.old_tag,
            };
            finish_serving("vss-dealer", |stop| run(cfg, stop)).await
        }
        Commands::PqDkg(a) => {
            use network_node::pq::dkg::{run, RunConfig};
            let cfg = RunConfig {
                connect: a.connect.connect(),
                dkg_session: a.dkg_session,
                pke_dk_hex: Some(a.pke_dk),
                tag: a.tags.tag,
            };
            finish_serving("pq-dkg", |stop| run(cfg, stop)).await
        }
        Commands::PqDkrSrc(a) => {
            use network_node::pq::dkr_src::{run, RunConfig};
            let cfg = RunConfig {
                connect: a.connect.connect(),
                dkr_session: a.dkr_session,
                prev_session: a.prev_session,
                pke_dk_hex: Some(a.pke_dk),
                tag: a.tags.tag,
                old_tag: a.tags.old_tag,
            };
            finish_serving("pq-dkr-src", |stop| run(cfg, stop)).await
        }
        Commands::PqDkrDst(a) => {
            use network_node::pq::dkr_dst::{run, RunConfig};
            let cfg = RunConfig {
                connect: a.connect.connect(),
                dkr_session: a.dkr_session,
                pke_dk_hex: Some(a.pke_dk),
                tag: a.tags.tag,
                old_tag: a.tags.old_tag,
            };
            finish("pq-dkr-dst", run(cfg, shutdown_on_ctrl_c())).await
        }
        Commands::PqEpochChange(a) => {
            use network_node::pq::epoch_change::{run, Role, RunConfig};
            let role = match a.role {
                EpochChangeRole::Source => Role::Source { register: a.register },
                EpochChangeRole::Incoming => Role::Incoming,
            };
            let cfg = RunConfig {
                connect: a.connect.connect(),
                epoch_change_session: a.epoch_change_session,
                role,
                tag: a.tags.tag,
                old_tag: a.tags.old_tag,
            };
            finish("pq-epoch-change", run(cfg, shutdown_on_ctrl_c())).await
        }
        Commands::PqRecon(a) => {
            use network_node::pq::recon::{run, RunConfig};
            let cfg = RunConfig {
                connect: a.connect.connect(),
                recon_session: a.recon_session,
                tag: a.tags.tag,
                old_tag: a.tags.old_tag,
            };
            finish_serving("pq-recon", |stop| run(cfg, stop)).await
        }
    }
}
