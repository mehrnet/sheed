//! Core adapter contract.
//!
//! A core owns one protocol implementation on a node. The executor decides
//! what the desired state is; adapters render it, apply it, and report health.
//! Adapters never make routing decisions: they authenticate users and expose
//! either a source address or a socket mark that the kernel router uses.

use anyhow::{Result, bail};
use sheed_control::{InboundSpec, OutboundSpec, PolicyRoute};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreKind {
    WireGuard,
    AmneziaWg,
    OpenVpn,
    L2tp,
    Mtproto,
    Shadowsocks,
    Hysteria2,
}

impl CoreKind {
    pub fn from_protocol(protocol: &str) -> Option<Self> {
        match protocol {
            "wireguard" => Some(Self::WireGuard),
            "amneziawg" => Some(Self::AmneziaWg),
            "openvpn" => Some(Self::OpenVpn),
            "l2tp" => Some(Self::L2tp),
            "mtproto" | "mtg" | "halfmt" => Some(Self::Mtproto),
            "shadowsocks" | "ss" => Some(Self::Shadowsocks),
            "hysteria2" | "hy2" => Some(Self::Hysteria2),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::WireGuard => "wireguard",
            Self::AmneziaWg => "amneziawg",
            Self::OpenVpn => "openvpn",
            Self::L2tp => "l2tp",
            Self::Mtproto => "mtproto",
            Self::Shadowsocks => "shadowsocks",
            Self::Hysteria2 => "hysteria2",
        }
    }

    /// How the core can expose users to the kernel router.
    pub fn mark_support(self) -> MarkSupport {
        match self {
            Self::WireGuard | Self::AmneziaWg | Self::OpenVpn | Self::L2tp => {
                MarkSupport::SourceAddress
            }
            Self::Mtproto => MarkSupport::Native,
            // shadowsocks-go serves every user on one port and marks
            // outbound sockets per client, not per user.
            Self::Shadowsocks => MarkSupport::Unsupported,
            // One Hysteria 2 process per egress group; usage comes from its
            // traffic-stats API.
            Self::Hysteria2 => MarkSupport::Unsupported,
        }
    }
}

/// How this core lets the kernel distinguish users.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkSupport {
    /// The core sets `SO_MARK` on each authenticated user's sockets.
    Native,
    /// The core gives each user a unique tunnel/source address.
    SourceAddress,
    /// The core cannot distinguish users for routing.
    Unsupported,
}

/// Read-only policy slice handed to one adapter.
pub struct AdapterContext<'a> {
    pub node_id: sheed_id::Id,
    pub generation: u64,
    pub inbounds: &'a [InboundSpec],
    pub outbounds: &'a [OutboundSpec],
    pub routes: &'a [PolicyRoute],
}

impl AdapterContext<'_> {
    pub fn inbounds_for(&self, core: CoreKind) -> impl Iterator<Item = &InboundSpec> {
        self.inbounds
            .iter()
            .filter(move |inbound| CoreKind::from_protocol(&inbound.protocol) == Some(core))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterStatus {
    pub core: CoreKind,
    pub running: bool,
    pub generation: u64,
    pub users: usize,
    pub last_error: Option<String>,
}

/// One protocol implementation.
///
/// `render` may be called without `apply` when the node is in dry-run mode.
/// `apply` must be idempotent and must not restart unrelated users. `start`
/// and `stop` own the core process lifecycle; the executor never signals a
/// process directly.
pub trait CoreAdapter {
    fn core(&self) -> CoreKind;
    fn mark_support(&self) -> MarkSupport;

    /// Validate policy and write protocol artifacts.
    fn render(&mut self, context: &AdapterContext<'_>) -> Result<()>;

    /// Install the rendered artifacts without restarting unrelated users.
    fn apply(&mut self) -> Result<()>;

    fn start(&mut self) -> Result<()>;
    fn stop(&mut self) -> Result<()>;
    fn status(&self) -> AdapterStatus;

    /// Add or replace one user's credentials.
    fn add_user(&mut self, _subscription_id: u64, _credentials: &str) -> Result<()> {
        bail!(
            "{} adapter does not support hot user add",
            self.core().as_str()
        )
    }

    fn remove_user(&mut self, _subscription_id: u64) -> Result<()> {
        bail!(
            "{} adapter does not support hot user removal",
            self.core().as_str()
        )
    }

    fn rotate_user(&mut self, _subscription_id: u64, _credentials: &str) -> Result<()> {
        bail!(
            "{} adapter does not support hot credential rotation",
            self.core().as_str()
        )
    }

    /// Cumulative bytes for a subscription, when the core can report them.
    fn usage(&mut self, _subscription_id: u64) -> u64 {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeAdapter {
        applied: bool,
    }

    impl CoreAdapter for FakeAdapter {
        fn core(&self) -> CoreKind {
            CoreKind::WireGuard
        }

        fn mark_support(&self) -> MarkSupport {
            MarkSupport::SourceAddress
        }

        fn render(&mut self, _context: &AdapterContext<'_>) -> Result<()> {
            Ok(())
        }

        fn apply(&mut self) -> Result<()> {
            self.applied = true;
            Ok(())
        }

        fn start(&mut self) -> Result<()> {
            Ok(())
        }

        fn stop(&mut self) -> Result<()> {
            Ok(())
        }

        fn status(&self) -> AdapterStatus {
            AdapterStatus {
                core: self.core(),
                running: self.applied,
                generation: 1,
                users: 0,
                last_error: None,
            }
        }
    }

    #[test]
    fn protocol_names_map_to_cores() {
        assert_eq!(
            CoreKind::from_protocol("amneziawg"),
            Some(CoreKind::AmneziaWg)
        );
        assert_eq!(CoreKind::from_protocol("halfmt"), Some(CoreKind::Mtproto));
        assert_eq!(CoreKind::from_protocol("unknown"), None);
        assert_eq!(
            CoreKind::WireGuard.mark_support(),
            MarkSupport::SourceAddress
        );
    }

    #[test]
    fn adapter_contract_is_object_safe() {
        let mut adapter: Box<dyn CoreAdapter> = Box::new(FakeAdapter { applied: false });
        adapter.apply().unwrap();
        assert!(adapter.status().running);
        assert_eq!(adapter.mark_support(), MarkSupport::SourceAddress);
        assert!(adapter.add_user(1, "{}").is_err());
    }
}
