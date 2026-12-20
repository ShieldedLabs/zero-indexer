//! Command-line and environment configuration.
//!
//! Small on purpose: an address to accept submissions on, the indexers to
//! broadcast through, the network, and the ingress switches. The flush cadence
//! and expiry margins are compiled constants in `batcher`, not configuration.

use std::net::SocketAddr;

use clap::Parser;

use crate::tls::IndexerTls;
use crate::BoxError;

/// The hub's whole configuration surface (env prefix `ZIH_`).
#[derive(Parser, Debug, Clone)]
#[command(
    name = "zero-indexer-hub",
    version,
    about = "Receives diverted migration transactions and broadcasts them to the Zcash network"
)]
pub struct Config {
    /// Address to accept shim submissions on. Plaintext HTTP: on Caution the
    /// platform terminates wallet-facing TLS and forwards here, exactly as for
    /// the shim, so the shim-to-hub hop is protected by the transport around it,
    /// not by this socket.
    #[arg(long, env = "ZIH_LISTEN", default_value = "0.0.0.0:8090")]
    pub listen: SocketAddr,

    /// An indexer's `CompactTxStreamer`, `IPv4:port=name`. Repeatable, and at
    /// least one is required.
    ///
    /// The address is LITERAL: the hub resolves no names, so a hostname there
    /// does not degrade, it fails to parse and the enclave never starts. `name`
    /// is the DNS name that indexer's certificate must carry, so a hijacked
    /// address cannot present a valid certificate for it, and indexers run by
    /// different parties each keep their own.
    ///
    /// An entry with no `=name` is PLAINTEXT h2c, which is correct only for a
    /// test or a trusted local path and needs `--allow-plaintext-indexer`.
    ///
    /// Every batch member is published to EVERY endpoint: a migration that only
    /// ever entered one mempool is one outage away from never being mined.
    #[arg(
        long = "indexer",
        env = "ZIH_INDEXERS",
        value_delimiter = ',',
        required = true
    )]
    pub indexers: Vec<IndexerEntry>,

    /// The Zcash network the indexers serve.
    ///
    /// On mainnet the hub bounds every tip an indexer reports against a
    /// compiled anchor and the real chain's block rate (`tip_guard`). Testnet
    /// and regtest run unguarded, because their blocks do not follow mainnet's
    /// rate. Required with no default, since either default is wrong for
    /// someone: a testnet hub assuming mainnet refuses every height, and a
    /// mainnet hub assuming testnet runs unguarded.
    #[arg(long, env = "ZIH_NETWORK", value_enum)]
    pub network: Network,

    /// Run with an UNAUTHENTICATED hop to the indexer. Off by default, and it
    /// must stay that way in any real deployment.
    ///
    /// An indexer with no name gets cleartext h2c, so
    /// the enclave's parent host reads every flushed batch moments before it is
    /// public -- which is the whole exposure the hub exists to remove. That case
    /// used to fail OPEN behind a `warn!` the operator of an attested enclave
    /// cannot even read, there being no console (Hornby review, 2026-08-19).
    ///
    /// It is a flag rather than a hard refusal because a local run against a
    /// plaintext lightwalletd is legitimate. It is safe as a flag because the
    /// manifest's `unit.env` -- every `ZIH_*` value AND their absence -- is
    /// measured into PCR0/PCR1, so a deployment that sets this cannot hide it
    /// from anyone running `caution verify`.
    /// Takes an explicit `true`/`false` for the same reason `--http-submit`
    /// does: it is usually set from the environment, where a bare flag would
    /// read as set whenever the variable merely exists -- which for THIS flag
    /// would silently turn the protection off.
    #[arg(
        long = "allow-plaintext-indexer",
        env = "ZIH_ALLOW_PLAINTEXT_INDEXER",
        action = clap::ArgAction::Set,
        default_value_t = false
    )]
    pub allow_plaintext_indexer: bool,

    /// Also accept submissions over the Nym mixnet (M5), alongside the clearnet
    /// `--listen` socket. The hub's mixnet address is logged at startup; publish
    /// it to shims as `--hub-nym`. Requires a build with the `mixnet-driver`
    /// feature; set on a binary without it, it is a startup error.
    ///
    /// Takes an explicit `true`/`false` rather than being a bare flag, for the
    /// same reason `--allow-plaintext-indexer` does: it is usually set from
    /// the environment, where a bare flag would read as set whenever the
    /// variable merely exists.
    #[arg(long, env = "ZIH_NYM", action = clap::ArgAction::Set, default_value_t = false)]
    pub nym: bool,

    /// Localnet end-to-end tests only: load the mixnet topology from this file
    /// instead of connecting to the default network. Implies `--nym`. Requires a
    /// build with the `mixnet-localnet` feature.
    #[arg(long, env = "ZIH_NYM_TOPOLOGY")]
    pub nym_topology: Option<std::path::PathBuf>,

    /// Pin the hub's ENTRY gateway by identity key. A SINGLE value, not a list
    /// like the shim's: the hub's Nym address embeds its gateway and must stay
    /// stable (D10), so it holds ONE gateway and does not rotate. Unset = the SDK
    /// picks (and the address is then whatever gateway it lands on). The enclave's
    /// egress rule must allow this gateway's IP, or connect fails closed with no
    /// console. Only meaningful with `--nym`.
    #[arg(long, env = "ZIH_NYM_GATEWAY")]
    pub nym_gateway: Option<String>,

    /// Accept clearnet submissions on `POST /`, the transitional shim-to-hub
    /// hop. **Off by default** (NYM_PLAN M7): once the mixnet path works,
    /// nothing legitimate posts there, while the enclave declares an
    /// `0.0.0.0/0` ingress and the hub has no submitter ACL by design — the
    /// mixnet address IS the credential. Leaving it on ships an open,
    /// unauthenticated submit endpoint.
    ///
    /// Turn it on for a transitional clearnet shim, a local demo, or a test.
    /// It also opens the clearnet lookup path (`POST /transaction`), which only
    /// a clearnet shim uses: a Nym shim looks up over the mixnet, and an open
    /// lookup tells anyone whether a txid sits in the queue. `/nym-address` and
    /// `/healthz` stay open; they are read-only.
    ///
    /// Takes an explicit `true`/`false` for the same reason `--nym` does: it is
    /// usually set from the environment, where a bare flag would read as set
    /// whenever the variable merely exists.
    #[arg(long = "http-submit", env = "ZIH_HTTP_SUBMIT", action = clap::ArgAction::Set, default_value_t = false)]
    pub http_submit: bool,
}

/// A Zcash network, as `--network` names it.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Regtest,
}

/// One `--indexer` entry: the address to dial and, for TLS, the name to verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexerEntry {
    pub addr: SocketAddr,
    /// `None` means plaintext h2c.
    pub name: Option<String>,
}

impl std::str::FromStr for IndexerEntry {
    type Err = String;

    /// `IPv4:port` or `IPv4:port=name`. An `=` with no name is refused, not
    /// read as plaintext: a deploy script whose name variable came out empty
    /// must not switch TLS off.
    fn from_str(entry: &str) -> Result<Self, Self::Err> {
        let (addr, name) = match entry.split_once('=') {
            Some((addr, name)) => (addr, Some(name.trim())),
            None => (entry, None),
        };
        let addr = addr
            .trim()
            .parse()
            .map_err(|_| format!("{entry:?}: the address must be a literal IP:port"))?;
        if let Some(name) = name {
            IndexerTls::new(name).map_err(|err| format!("{entry:?}: {err}"))?;
        }
        Ok(Self {
            addr,
            name: name.map(str::to_owned),
        })
    }
}

impl Config {
    /// Each indexer's address with the TLS verifier for its name, if it has one.
    pub fn indexer_endpoints(&self) -> Result<Vec<(SocketAddr, Option<IndexerTls>)>, BoxError> {
        self.indexers
            .iter()
            .map(|entry| {
                let tls = entry.name.as_deref().map(IndexerTls::new).transpose()?;
                Ok((entry.addr, tls))
            })
            .collect()
    }

    /// Refuse to start with an unauthenticated hop to any indexer unless it was
    /// asked for by name.
    ///
    /// This used to be a `warn!`, which fails OPEN twice over: the deployment
    /// runs, and the warning goes to a log the operator of an ATTESTED enclave
    /// cannot read, because attestation is what closes the console. So the one
    /// signal that every flushed batch was readable by the parent host reached
    /// nobody (Hornby review, 2026-08-19).
    pub fn check_indexer_tls(&self) -> Result<(), BoxError> {
        let Some(bare) = self.indexers.iter().find(|entry| entry.name.is_none()) else {
            return Ok(());
        };
        if self.allow_plaintext_indexer {
            tracing::warn!(
                "--allow-plaintext-indexer: the hop to an indexer is PLAINTEXT and the \
                 parent host can read every batch before it is public. Never deploy this."
            );
            return Ok(());
        }
        Err(format!(
            "refusing to start: indexer {} has no TLS name, so the hop to it would be \
             plaintext h2c and the enclave's parent host would read every flushed batch \
             minutes before it is public. Write it as {}=<name on its certificate>, or \
             pass --allow-plaintext-indexer to say you meant it.",
            bare.addr, bare.addr
        )
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a config with only the fields these tests care about.
    fn cfg(indexers: &str, allow_plaintext: bool) -> Config {
        let mut c = Config::parse_from([
            "zero-indexer-hub",
            "--network",
            "regtest",
            "--indexer",
            indexers,
        ]);
        c.allow_plaintext_indexer = allow_plaintext;
        c
    }

    #[test]
    fn a_bare_indexer_refuses_to_start() {
        // It used to warn and continue, into a console attestation has closed,
        // so nobody learned the parent host could read every batch.
        assert!(cfg("127.0.0.1:1", false).check_indexer_tls().is_err());
    }

    #[test]
    fn named_indexers_start_and_keep_their_own_names() {
        let c = cfg(
            "1.2.3.4:443=na.zec.rocks,5.6.7.8:443=lwd.example.net",
            false,
        );
        assert!(c.check_indexer_tls().is_ok());
        let authorities: Vec<_> = c
            .indexer_endpoints()
            .expect("valid names")
            .into_iter()
            .map(|(_, tls)| tls.expect("named").authority().to_owned())
            .collect();
        assert_eq!(authorities, ["na.zec.rocks", "lwd.example.net"]);
    }

    #[test]
    fn one_bare_indexer_in_a_named_list_refuses_to_start() {
        let list = "1.2.3.4:443=na.zec.rocks,5.6.7.8:443";
        assert!(cfg(list, false).check_indexer_tls().is_err());
        assert!(cfg(list, true).check_indexer_tls().is_ok());
    }

    #[test]
    fn an_empty_or_bad_name_fails_to_parse() {
        // An empty name is what a deploy script templates in when its variable
        // is unset. Reading it as plaintext would switch TLS off in silence.
        for entry in ["1.2.3.4:443=", "1.2.3.4:443=   ", "1.2.3.4:443=not a name"] {
            assert!(entry.parse::<IndexerEntry>().is_err(), "{entry:?}");
        }
    }

    #[test]
    fn plaintext_is_allowed_only_when_asked_for_by_name() {
        assert!(cfg("127.0.0.1:1", true).check_indexer_tls().is_ok());
    }

    #[test]
    fn the_network_is_required_and_named() {
        assert!(Config::try_parse_from(["zero-indexer-hub", "--indexer", "1.2.3.4:443"]).is_err());
        let cfg = Config::parse_from([
            "zero-indexer-hub",
            "--network",
            "mainnet",
            "--indexer",
            "1.2.3.4:443",
        ]);
        assert_eq!(cfg.network, Network::Mainnet);
    }

    #[test]
    fn a_comma_separated_indexer_list_splits() {
        let cfg = Config::parse_from([
            "zero-indexer-hub",
            "--network",
            "regtest",
            "--indexer",
            "1.2.3.4:443,5.6.7.8:443",
        ]);
        assert_eq!(cfg.indexers.len(), 2);
    }

    #[test]
    fn repeating_the_flag_accumulates_endpoints() {
        let cfg = Config::parse_from([
            "zero-indexer-hub",
            "--network",
            "regtest",
            "--indexer",
            "1.2.3.4:443",
            "--indexer",
            "5.6.7.8:443",
        ]);
        assert_eq!(cfg.indexers.len(), 2);
    }

    #[test]
    fn a_hostname_is_refused_because_the_enclave_resolves_no_dns() {
        // Caught by clap's SocketAddr parse, where the error is readable, rather
        // than inside an enclave with no console.
        assert!(Config::try_parse_from([
            "zero-indexer-hub",
            "--network",
            "regtest",
            "--indexer",
            "example.net:443"
        ])
        .is_err());
    }
}
