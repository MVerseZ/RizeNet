uniffi::setup_scaffolding!();

pub mod data;
pub mod events;
pub mod gossip;
pub mod http;
pub mod keystore;
pub mod messages;
pub mod nat;
pub mod node;
pub mod protocol;
pub mod registry;
pub mod routing;
pub mod session;
pub(crate) mod store;

use std::time::Duration;

/// Таймаут установки TCP-соединения (dial, hole punching).
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

pub use events::{
    NodeEvent, NodeEventListener, PacketDirection, PacketTrace, set_event_listener,
    set_packet_tracer,
};
pub use gossip::{gossip_loop, network_changed};
pub use http::start_http_listener;
pub use keystore::set_require_encryption;
pub use messages::send_message_to;
pub use nat::punch_to;
pub use node::{ContactDto, MessageDto, Node, NodeConfig, NodeError};
pub use registry::{PeerInfo, connected_peers};
pub use session::start_listener;
