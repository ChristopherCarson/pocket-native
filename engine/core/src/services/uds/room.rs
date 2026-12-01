//! Experimental Pocket Native room transport, not a 3DS wireless protocol.
//!
//! Peers are identified by their UDP endpoint and session ID, not authenticated.
//! Experimental DLP and UDS sessions use this transport.

use super::discovery::{self, NETWORK_SIZE};
use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};
use sha1::Sha1;
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 4] = b"PNRM";
const VERSION: u8 = 1;
const HEADER: usize = 16;
const JOIN: u8 = 1;
const ACCEPT: u8 = 2;
const FULL: u8 = 3;
const LEAVE: u8 = 4;
const DATA: u8 = 5;
const CLOSED: u8 = 6;
const MEMBERS: u8 = 7;
const MAX_PAYLOAD: usize = 0x5c6;
const MAX_PACKETS: usize = 32;
const MAX_QUEUED: usize = 64;
const PEER_TIMEOUT: Duration = Duration::from_secs(30);
const JOIN_RETRY: Duration = Duration::from_millis(500);
const KEEPALIVE: Duration = Duration::from_secs(10);

struct Peer {
    address: SocketAddr,
    node: u16,
    user_data: Option<[u8; 32]>,
    last_seen: Instant,
}

/// A packet delivered to the host's virtual node.
pub struct Packet {
    pub source: u16,
    pub channel: u8,
    pub data: Vec<u8>,
}

/// A LAN host. Polling is nonblocking and bounded; dropping it closes the room.
pub struct Host {
    discovery: discovery::Host,
    socket: UdpSocket,
    network: [u8; NETWORK_SIZE],
    session: u64,
    lobby: Option<discovery::LobbyMetadata>,
    peers: Vec<Peer>,
    received: VecDeque<Packet>,
    membership_revision: u64,
    membership_dirty: bool,
    accepting: bool,
    passphrase_digest: Option<[u8; 32]>,
}

fn passphrase_digest(session: u64, passphrase: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"Pocket Native UDS room");
    hash.update(session.to_be_bytes());
    hash.update(passphrase);
    hash.finalize().into()
}

fn header(kind: u8, session: u64) -> [u8; HEADER] {
    let mut bytes = [0; HEADER];
    bytes[..4].copy_from_slice(MAGIC);
    bytes[4] = VERSION;
    bytes[5] = kind;
    bytes[8..].copy_from_slice(&session.to_be_bytes());
    bytes
}

fn send(socket: &UdpSocket, bytes: &[u8], address: SocketAddr) -> io::Result<()> {
    if socket.send_to(bytes, address)? != bytes.len() {
        return Err(io::Error::new(
            ErrorKind::WriteZero,
            "incomplete room datagram",
        ));
    }
    Ok(())
}

fn data_packet(session: u64, source: u16, destination: u16, channel: u8, data: &[u8]) -> Vec<u8> {
    let mut bytes = header(DATA, session).to_vec();
    bytes.extend_from_slice(&source.to_be_bytes());
    bytes.extend_from_slice(&destination.to_be_bytes());
    bytes.push(channel);
    bytes.extend_from_slice(data);
    bytes
}

impl Host {
    pub fn bind(
        discovery_address: SocketAddrV4,
        session_address: SocketAddrV4,
        mut network: [u8; NETWORK_SIZE],
        session: u64,
    ) -> io::Result<Self> {
        if session == 0
            || network[0x08] == 0
            || !(2..=16).contains(&network[0x1d])
            || network[0x3f] > 0xc8
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid room metadata",
            ));
        }
        let socket = UdpSocket::bind(session_address)?;
        socket.set_nonblocking(true)?;
        let discovery = discovery::Host::bind(discovery_address)?;
        network[0x1c] = 1;
        Ok(Self {
            discovery,
            socket,
            network,
            session,
            lobby: None,
            peers: Vec::new(),
            received: VecDeque::new(),
            membership_revision: 0,
            membership_dirty: false,
            accepting: true,
            passphrase_digest: None,
        })
    }

    pub fn discovery_addr(&self) -> io::Result<SocketAddr> {
        self.discovery.local_addr()
    }

    pub fn session_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn nodes(&self) -> Vec<discovery::NodeInfo> {
        self.peers.iter().filter_map(|peer| {
            peer.user_data.map(|user_data| discovery::NodeInfo { id: peer.node, user_data })
        }).collect()
    }

    pub fn set_accepting(&mut self, accepting: bool) {
        self.accepting = accepting;
    }

    pub fn require_passphrase(&mut self, passphrase: &[u8]) {
        self.passphrase_digest = Some(passphrase_digest(self.session, passphrase));
    }

    pub fn disconnect(&mut self, node: u16) -> io::Result<bool> {
        let Some(index) = self.peers.iter().position(|peer| peer.node == node) else {
            return Ok(false);
        };
        send(&self.socket, &header(CLOSED, self.session), self.peers[index].address)?;
        self.peers.remove(index);
        self.membership_dirty = true;
        Ok(true)
    }

    pub fn close(&mut self) -> io::Result<()> {
        for peer in &self.peers {
            send(&self.socket, &header(CLOSED, self.session), peer.address)?;
        }
        self.peers.clear();
        Ok(())
    }

    pub fn set_lobby(&mut self, lobby: discovery::LobbyMetadata) -> io::Result<()> {
        if lobby.nodes.len() != 1 || lobby.nodes[0].id != 1 {
            return Err(io::Error::new(ErrorKind::InvalidInput, "lobby must contain the host node"));
        }
        self.lobby = Some(lobby);
        self.membership_dirty = true;
        Ok(())
    }

    fn send_membership(&mut self, changed: bool) -> io::Result<()> {
        let Some(lobby) = self.lobby.as_ref() else { return Ok(()) };
        let nodes = self.nodes();
        if nodes.len() != self.peers.len() {
            return Ok(());
        }
        if changed {
            self.membership_revision = self.membership_revision.wrapping_add(1);
        }
        let mut bytes = header(MEMBERS, self.session).to_vec();
        bytes.extend_from_slice(&self.membership_revision.to_be_bytes());
        bytes.push((nodes.len() + 1) as u8);
        for node in std::iter::once(&lobby.nodes[0]).chain(nodes.iter()) {
            bytes.extend_from_slice(&node.id.to_be_bytes());
            bytes.extend_from_slice(&node.user_data);
        }
        for peer in &self.peers {
            send(&self.socket, &bytes, peer.address)?;
        }
        Ok(())
    }

    pub fn receive(&mut self) -> Option<Packet> {
        self.received.pop_front()
    }

    /// Send from the host node to one peer or all peers (destination 0xffff).
    pub fn send(&self, destination: u16, channel: u8, data: &[u8]) -> io::Result<()> {
        if channel == 0
            || data.len() > MAX_PAYLOAD
            || (destination != 0xffff && self.peers.iter().all(|peer| peer.node != destination))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid room packet",
            ));
        }
        let bytes = data_packet(self.session, 1, destination, channel, data);
        for peer in self
            .peers
            .iter()
            .filter(|peer| destination == 0xffff || destination == peer.node)
        {
            send(&self.socket, &bytes, peer.address)?;
        }
        Ok(())
    }

    /// Processes at most 32 discovery and 32 session datagrams.
    pub fn poll(&mut self, now: Instant) -> io::Result<()> {
        let previous_count = self.peers.len();
        self.peers
            .retain(|peer| now.saturating_duration_since(peer.last_seen) < PEER_TIMEOUT);
        self.membership_dirty |= previous_count != self.peers.len();
        self.network[0x1c] = (self.peers.len() + 1) as u8;
        self.network[0x2b..0x3f].fill(0);
        let hash = Sha1::digest(&self.network[0x0c..0x40 + usize::from(self.network[0x3f])]);
        self.network[0x2b..0x3f].copy_from_slice(&hash);
        if let Some(lobby) = self.lobby.as_mut() {
            lobby.nodes.truncate(1);
            lobby.nodes.extend(self.peers.iter().filter_map(|peer| {
                peer.user_data.map(|user_data| discovery::NodeInfo {
                    id: peer.node,
                    user_data,
                })
            }));
        }
        let lobby = self.lobby.as_ref().filter(|lobby| lobby.nodes.len() == self.peers.len() + 1);
        self.discovery.poll_with_room(
            &self.network,
            Some(discovery::RoomEndpoint {
                port: self.socket.local_addr()?.port(),
                session: self.session,
            }),
            lobby,
        )?;
        let mut bytes = [0; HEADER + 5 + MAX_PAYLOAD + 1];
        let mut refresh_membership = false;
        for _ in 0..MAX_PACKETS {
            let (len, source) = match self.socket.recv_from(&mut bytes) {
                Ok(packet) => packet,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            };
            if len < HEADER
                || bytes[..4] != *MAGIC
                || bytes[4] != VERSION
                || bytes[6..8] != [0, 0]
                || bytes[8..16] != self.session.to_be_bytes()
            {
                continue;
            }
            match bytes[5] {
                JOIN if len == HEADER || len == HEADER + 32 || len == HEADER + 64 => {
                    if self.passphrase_digest.as_ref().is_some_and(|digest|
                        len != HEADER + 64 || bytes[HEADER + 32..len] != digest[..])
                        || (self.passphrase_digest.is_none() && len == HEADER + 64)
                    {
                        send(&self.socket, &header(FULL, self.session), source)?;
                        continue;
                    }
                    let user_data = if len >= HEADER + 32 {
                        Some(bytes[HEADER..HEADER + 32].try_into().unwrap())
                    } else {
                        None
                    };
                    if let Some(peer) = self.peers.iter_mut().find(|peer| peer.address == source) {
                        if peer.user_data != user_data {
                            continue;
                        }
                        let mut reply = header(ACCEPT, self.session).to_vec();
                        reply.extend_from_slice(&peer.node.to_be_bytes());
                        send(&self.socket, &reply, source)?;
                        peer.last_seen = now;
                        refresh_membership = true;
                    } else if !self.accepting || self.peers.len() + 1 >= self.network[0x1d] as usize {
                        send(&self.socket, &header(FULL, self.session), source)?;
                    } else {
                        let node = (2..=u16::from(self.network[0x1d]))
                            .find(|node| self.peers.iter().all(|peer| peer.node != *node))
                            .expect("room capacity and node IDs agree");
                        let mut reply = header(ACCEPT, self.session).to_vec();
                        reply.extend_from_slice(&node.to_be_bytes());
                        send(&self.socket, &reply, source)?;
                        self.peers.push(Peer {
                            address: source,
                            node,
                            user_data,
                            last_seen: now,
                        });
                        self.membership_dirty = true;
                        refresh_membership = true;
                    }
                }
                LEAVE if len == HEADER => {
                    let previous_count = self.peers.len();
                    self.peers.retain(|peer| peer.address != source);
                    self.membership_dirty |= previous_count != self.peers.len();
                }
                DATA if (HEADER + 5..=HEADER + 5 + MAX_PAYLOAD).contains(&len) => {
                    let node = u16::from_be_bytes([bytes[HEADER], bytes[HEADER + 1]]);
                    let destination = u16::from_be_bytes([bytes[HEADER + 2], bytes[HEADER + 3]]);
                    let channel = bytes[HEADER + 4];
                    if channel == 0
                        || (destination != 1
                            && destination != 0xffff
                            && self.peers.iter().all(|peer| peer.node != destination))
                    {
                        continue;
                    }
                    let Some(peer) = self
                        .peers
                        .iter_mut()
                        .find(|peer| peer.address == source && peer.node == node)
                    else {
                        continue;
                    };
                    peer.last_seen = now;
                    if destination == 1 || destination == 0xffff {
                        if self.received.len() < MAX_QUEUED {
                            self.received.push_back(Packet {
                                source: node,
                                channel,
                                data: bytes[HEADER + 5..len].to_vec(),
                            });
                        } else {
                            log::warn!("UDS room receive queue full; dropping packet");
                        }
                    }
                    for peer in self.peers.iter().filter(|peer| {
                        peer.node != node && (destination == 0xffff || destination == peer.node)
                    }) {
                        send(&self.socket, &bytes[..len], peer.address)?;
                    }
                }
                _ => {}
            }
        }
        self.network[0x1c] = (self.peers.len() + 1) as u8;
        if self.membership_dirty || refresh_membership {
            self.send_membership(self.membership_dirty)?;
            self.membership_dirty = false;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientStatus {
    Joining,
    Connected(u16),
    Full,
    Disconnected,
}

/// A Pocket Native client for the experimental host transport.
pub struct Client {
    socket: UdpSocket,
    host: SocketAddr,
    session: u64,
    maximum: u8,
    status: ClientStatus,
    user_data: Option<[u8; 32]>,
    last_request: Instant,
    last_response: Instant,
    received: VecDeque<Packet>,
    membership: Option<(u64, Vec<discovery::NodeInfo>)>,
    passphrase_digest: Option<[u8; 32]>,
}

impl Client {
    pub fn connect(
        bind: SocketAddrV4,
        network: &discovery::DiscoveredNetwork,
        now: Instant,
    ) -> io::Result<Self> {
        Self::connect_inner(bind, network, now, None, None)
    }

    pub fn connect_with_identity(
        bind: SocketAddrV4,
        network: &discovery::DiscoveredNetwork,
        now: Instant,
        user_data: [u8; 32],
    ) -> io::Result<Self> {
        Self::connect_inner(bind, network, now, Some(user_data), None)
    }

    pub fn connect_with_passphrase(
        bind: SocketAddrV4,
        network: &discovery::DiscoveredNetwork,
        now: Instant,
        user_data: [u8; 32],
        passphrase: &[u8],
    ) -> io::Result<Self> {
        Self::connect_inner(bind, network, now, Some(user_data), Some(passphrase))
    }

    fn connect_inner(
        bind: SocketAddrV4,
        network: &discovery::DiscoveredNetwork,
        now: Instant,
        user_data: Option<[u8; 32]>,
        passphrase: Option<&[u8]>,
    ) -> io::Result<Self> {
        let endpoint = network.room.ok_or_else(|| {
            io::Error::new(
                ErrorKind::InvalidInput,
                "discovery response has no room endpoint",
            )
        })?;
        if endpoint.session == 0 || endpoint.port == 0 || !(2..=16).contains(&network.network[0x1d])
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid room endpoint",
            ));
        }
        let SocketAddr::V4(address) = network.address else {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "expected IPv4 host",
            ));
        };
        let host = SocketAddr::V4(SocketAddrV4::new(*address.ip(), endpoint.port));
        let socket = UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        let mut join = header(JOIN, endpoint.session).to_vec();
        if let Some(user_data) = user_data {
            join.extend_from_slice(&user_data);
        }
        let passphrase_digest = passphrase.map(|passphrase| passphrase_digest(endpoint.session, passphrase));
        if let Some(digest) = passphrase_digest {
            join.extend_from_slice(&digest);
        }
        send(&socket, &join, host)?;
        Ok(Self {
            socket,
            host,
            session: endpoint.session,
            maximum: network.network[0x1d],
            status: ClientStatus::Joining,
            user_data,
            last_request: now,
            last_response: now,
            received: VecDeque::new(),
            membership: None,
            passphrase_digest,
        })
    }

    pub fn status(&self) -> ClientStatus {
        self.status
    }

    pub fn receive(&mut self) -> Option<Packet> {
        self.received.pop_front()
    }

    pub fn nodes(&self) -> Option<&[discovery::NodeInfo]> {
        let ClientStatus::Connected(id) = self.status else { return None };
        let (_, nodes) = self.membership.as_ref()?;
        if !nodes.iter().any(|node| node.id == id && Some(node.user_data) == self.user_data) {
            return None;
        }
        Some(nodes)
    }

    pub fn send(&self, destination: u16, channel: u8, data: &[u8]) -> io::Result<()> {
        let ClientStatus::Connected(node) = self.status else {
            return Err(io::Error::new(
                ErrorKind::NotConnected,
                "room client is not connected",
            ));
        };
        if channel == 0
            || data.len() > MAX_PAYLOAD
            || (destination != 0xffff
                && (!(1..=u16::from(self.maximum)).contains(&destination) || destination == node))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid room packet",
            ));
        }
        let bytes = data_packet(self.session, node, destination, channel, data);
        send(&self.socket, &bytes, self.host)
    }

    pub fn leave(&mut self) -> io::Result<()> {
        if matches!(
            self.status,
            ClientStatus::Joining | ClientStatus::Connected(_)
        ) {
            send(&self.socket, &header(LEAVE, self.session), self.host)?;
        }
        self.status = ClientStatus::Disconnected;
        self.received.clear();
        Ok(())
    }

    /// Poll incoming datagrams and retry joining or refresh membership.
    pub fn poll(&mut self, now: Instant) -> io::Result<()> {
        let mut bytes = [0; HEADER + 5 + MAX_PAYLOAD + 1];
        for _ in 0..MAX_PACKETS {
            let (len, source) = match self.socket.recv_from(&mut bytes) {
                Ok(packet) => packet,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            };
            if source != self.host
                || len < HEADER
                || bytes[..4] != *MAGIC
                || bytes[4] != VERSION
                || bytes[6..8] != [0, 0]
                || bytes[8..16] != self.session.to_be_bytes()
            {
                continue;
            }
            match bytes[5] {
                ACCEPT if len == HEADER + 2 => {
                    let node = u16::from_be_bytes([bytes[HEADER], bytes[HEADER + 1]]);
                    if (2..=u16::from(self.maximum)).contains(&node)
                        && (self.status == ClientStatus::Joining
                            || self.status == ClientStatus::Connected(node))
                    {
                        self.status = ClientStatus::Connected(node);
                        self.last_response = now;
                    }
                }
                FULL if len == HEADER && self.status == ClientStatus::Joining => {
                    self.status = ClientStatus::Full
                }
                CLOSED if len == HEADER
                    && matches!(self.status, ClientStatus::Joining | ClientStatus::Connected(_)) =>
                {
                    self.status = ClientStatus::Disconnected;
                }
                MEMBERS if len >= HEADER + 9 && matches!(self.status, ClientStatus::Joining | ClientStatus::Connected(_)) => {
                    let revision = u64::from_be_bytes(bytes[HEADER..HEADER + 8].try_into().unwrap());
                    let count = usize::from(bytes[HEADER + 8]);
                    if count == 0 || count > usize::from(self.maximum)
                        || len != HEADER + 9 + count * 34
                        || self.membership.as_ref().is_some_and(|(old, _)| revision < *old)
                    {
                        continue;
                    }
                    let mut nodes = Vec::with_capacity(count);
                    let mut seen = 0u16;
                    for entry in bytes[HEADER + 9..len].chunks_exact(34) {
                        let id = u16::from_be_bytes([entry[0], entry[1]]);
                        if !(1..=u16::from(self.maximum)).contains(&id) || seen & (1 << (id - 1)) != 0 {
                            nodes.clear();
                            break;
                        }
                        seen |= 1 << (id - 1);
                        nodes.push(discovery::NodeInfo { id, user_data: entry[2..].try_into().unwrap() });
                    }
                    if nodes.len() != count || seen & 1 == 0 {
                        continue;
                    }
                    nodes.sort_by_key(|node| node.id);
                    self.membership = Some((revision, nodes));
                    self.last_response = now;
                }
                DATA if (HEADER + 5..=HEADER + 5 + MAX_PAYLOAD).contains(&len) => {
                    let ClientStatus::Connected(node) = self.status else {
                        continue;
                    };
                    let source = u16::from_be_bytes([bytes[HEADER], bytes[HEADER + 1]]);
                    let destination = u16::from_be_bytes([bytes[HEADER + 2], bytes[HEADER + 3]]);
                    let channel = bytes[HEADER + 4];
                    if !(1..=u16::from(self.maximum)).contains(&source)
                        || source == node
                        || (destination != node && destination != 0xffff)
                        || channel == 0
                    {
                        continue;
                    }
                    self.last_response = now;
                    if self.received.len() < MAX_QUEUED {
                        self.received.push_back(Packet {
                            source,
                            channel,
                            data: bytes[HEADER + 5..len].to_vec(),
                        });
                    } else {
                        log::warn!("UDS room receive queue full; dropping packet");
                    }
                }
                _ => {}
            }
        }
        if matches!(self.status, ClientStatus::Joining | ClientStatus::Connected(_))
            && now.saturating_duration_since(self.last_response) >= PEER_TIMEOUT
        {
            self.status = ClientStatus::Disconnected;
        }
        let interval = match self.status {
            ClientStatus::Joining => JOIN_RETRY,
            ClientStatus::Connected(_) if self.user_data.is_some() && self.nodes().is_none() => JOIN_RETRY,
            ClientStatus::Connected(_) => KEEPALIVE,
            ClientStatus::Full | ClientStatus::Disconnected => return Ok(()),
        };
        if now.saturating_duration_since(self.last_request) >= interval {
            let mut join = header(JOIN, self.session).to_vec();
            if let Some(user_data) = self.user_data {
                join.extend_from_slice(&user_data);
            }
            if let Some(digest) = self.passphrase_digest {
                join.extend_from_slice(&digest);
            }
            send(&self.socket, &join, self.host)?;
            self.last_request = now;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn loopback() -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
    }

    fn network(maximum: u8) -> [u8; NETWORK_SIZE] {
        let mut network = [0; NETWORK_SIZE];
        network[0x08] = 1;
        network[0x10..0x14].copy_from_slice(&0x2810u32.to_be_bytes());
        network[0x14] = 0x55;
        network[0x1d] = maximum;
        network
    }

    fn client() -> UdpSocket {
        let socket = UdpSocket::bind(loopback()).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    }

    fn exchange(host: &mut Host, client: &UdpSocket, now: Instant) -> Vec<u8> {
        let until = Instant::now() + Duration::from_secs(2);
        let mut response = [0; 2048];
        loop {
            host.poll(now).unwrap();
            match client.recv_from(&mut response) {
                Ok((len, _)) => return response[..len].to_vec(),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => panic!("receiving room datagram: {error}"),
            }
            assert!(Instant::now() < until, "room response timed out");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn join(host: &mut Host, client: &UdpSocket, session: u64, now: Instant) -> Vec<u8> {
        client
            .send_to(&header(JOIN, session), host.socket.local_addr().unwrap())
            .unwrap();
        exchange(host, client, now)
    }

    fn data(session: u64, source: u16, destination: u16, channel: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = header(DATA, session).to_vec();
        packet.extend_from_slice(&source.to_be_bytes());
        packet.extend_from_slice(&destination.to_be_bytes());
        packet.push(channel);
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn discovers_joins_routes_and_leaves() {
        let session = 0x1020_3040_5060_7080;
        let mut metadata = network(3);
        metadata[0x3f] = 4;
        metadata[0x40..0x44].copy_from_slice(b"game");
        let mut host = Host::bind(loopback(), loopback(), metadata, session).unwrap();
        let lobby = discovery::LobbyMetadata {
            title_id: 0x0004_0001_0003_0800,
            username: [1; 24],
            title_info: Box::new([2; discovery::TITLE_INFO_SIZE]),
            nodes: vec![discovery::NodeInfo { id: 1, user_data: [3; 32] }],
        };
        host.set_lobby(lobby.clone()).unwrap();
        let mut discovery = discovery::Client::bind(loopback()).unwrap();
        let filter = discovery::Filter {
            wlan_comm_id: 0x2810,
            id: 0x55,
        };
        let SocketAddr::V4(address) = host.discovery_addr().unwrap() else {
            panic!("expected IPv4")
        };
        discovery.query_with_lobby(address, filter).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let found = loop {
            host.poll(Instant::now()).unwrap();
            let mut found = discovery.poll(filter).unwrap();
            if let Some(found) = found.pop() {
                break found;
            }
            assert!(Instant::now() < until, "discovery response timed out");
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(
            found.room,
            Some(discovery::RoomEndpoint {
                port: host.socket.local_addr().unwrap().port(),
                session
            })
        );
        assert_eq!(found.network[0x3f], 4);
        assert_eq!(&found.network[0x40..0x44], b"game");
        assert_eq!(found.lobby.as_ref(), Some(&lobby));

        let first = client();
        let second = client();
        let now = Instant::now();
        let first_reply = join(&mut host, &first, session, now);
        let second_reply = join(&mut host, &second, session, now);
        assert_eq!(
            first_reply,
            [header(ACCEPT, session).as_slice(), &[0, 2]].concat()
        );
        assert_eq!(
            second_reply,
            [header(ACCEPT, session).as_slice(), &[0, 3]].concat()
        );
        assert_eq!(host.peer_count(), 2);

        let packet = data(session, 2, 0xffff, 2, b"hello");
        first
            .send_to(&packet, host.socket.local_addr().unwrap())
            .unwrap();
        assert_eq!(exchange(&mut host, &second, now), packet);
        let received = host.receive().unwrap();
        assert_eq!(
            (received.source, received.channel, received.data.as_slice()),
            (2, 2, b"hello".as_slice())
        );
        host.send(2, 3, b"reply").unwrap();
        assert_eq!(
            exchange(&mut host, &first, now),
            data(session, 1, 2, 3, b"reply")
        );

        first
            .send_to(&header(LEAVE, session), host.socket.local_addr().unwrap())
            .unwrap();
        host.poll(now).unwrap();
        assert_eq!(host.peer_count(), 1);
        assert_eq!(join(&mut host, &first, session, now), first_reply);

        let discovery_address = host.discovery_addr().unwrap();
        let session_address = host.socket.local_addr().unwrap();
        drop(host);
        assert!(UdpSocket::bind(discovery_address).is_ok());
        assert!(UdpSocket::bind(session_address).is_ok());
    }

    #[test]
    fn advertised_lobby_tracks_node_data_and_removal() {
        let session = 123;
        let mut host = Host::bind(loopback(), loopback(), network(3), session).unwrap();
        let lobby = discovery::LobbyMetadata {
            title_id: 0x0004_0001_0003_0800,
            username: [0; 24],
            title_info: Box::new([0; discovery::TITLE_INFO_SIZE]),
            nodes: vec![discovery::NodeInfo { id: 1, user_data: [11; 32] }],
        };
        host.set_lobby(lobby.clone()).unwrap();
        let mut scanner = discovery::Client::bind(loopback()).unwrap();
        let filter = discovery::Filter { wlan_comm_id: 0x2810, id: 0x55 };
        let SocketAddr::V4(address) = host.discovery_addr().unwrap() else { unreachable!() };
        let mut scan = |host: &mut Host, now| {
            scanner.query_with_lobby(address, filter).unwrap();
            let until = Instant::now() + Duration::from_secs(2);
            loop {
                host.poll(now).unwrap();
                if let Some(found) = scanner.poll(filter).unwrap().pop() {
                    break found;
                }
                assert!(Instant::now() < until, "lobby discovery timed out");
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        let now = Instant::now();
        let found = scan(&mut host, now);
        assert_eq!(found.lobby.as_ref(), Some(&lobby));
        let mut client = Client::connect_with_identity(loopback(), &found, now, [22; 32]).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        while client.status() == ClientStatus::Joining {
            host.poll(now).unwrap();
            client.poll(now).unwrap();
            assert!(Instant::now() < until, "identity join timed out");
        }
        assert_eq!(client.status(), ClientStatus::Connected(2));
        let found = scan(&mut host, now);
        assert_eq!(found.network[0x1c], 2);
        assert_eq!(found.lobby.unwrap().nodes, vec![
            discovery::NodeInfo { id: 1, user_data: [11; 32] },
            discovery::NodeInfo { id: 2, user_data: [22; 32] },
        ]);
        client.poll(now + KEEPALIVE).unwrap();
        host.poll(now + KEEPALIVE).unwrap();
        client.poll(now + KEEPALIVE).unwrap();
        assert_eq!(client.status(), ClientStatus::Connected(2));
        client.leave().unwrap();
        host.poll(now + KEEPALIVE).unwrap();
        let found = scan(&mut host, now + KEEPALIVE);
        assert_eq!(found.network[0x1c], 1);
        assert_eq!(found.lobby.as_ref(), Some(&lobby));
    }

    #[test]
    fn anonymous_peer_does_not_produce_incomplete_lobby_metadata() {
        let session = 456;
        let mut host = Host::bind(loopback(), loopback(), network(2), session).unwrap();
        host.set_lobby(discovery::LobbyMetadata {
            title_id: 0,
            username: [0; 24],
            title_info: Box::new([0; discovery::TITLE_INFO_SIZE]),
            nodes: vec![discovery::NodeInfo { id: 1, user_data: [0; 32] }],
        }).unwrap();
        let peer = client();
        let now = Instant::now();
        join(&mut host, &peer, session, now);
        let mut scanner = discovery::Client::bind(loopback()).unwrap();
        let filter = discovery::Filter { wlan_comm_id: 0x2810, id: 0x55 };
        let SocketAddr::V4(address) = host.discovery_addr().unwrap() else { unreachable!() };
        scanner.query_with_lobby(address, filter).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            host.poll(now).unwrap();
            if let Some(found) = scanner.poll(filter).unwrap().pop() {
                assert_eq!(found.network[0x1c], 2);
                assert!(found.lobby.is_none());
                break;
            }
            assert!(Instant::now() < until, "discovery response timed out");
        }
    }

    #[test]
    fn rejects_invalid_packets_and_enforces_capacity_and_timeout() {
        let session = 7;
        assert_eq!(
            Host::bind(loopback(), loopback(), network(1), session)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::InvalidInput
        );
        let mut host = Host::bind(loopback(), loopback(), network(2), session).unwrap();
        let first = client();
        let other = client();
        let now = Instant::now();
        let accepted = join(&mut host, &first, session, now);
        assert_eq!(join(&mut host, &first, session, now), accepted);
        assert_eq!(join(&mut host, &other, session, now), header(FULL, session));

        let address = host.socket.local_addr().unwrap();
        other
            .send_to(&data(session, 2, 1, 1, b"spoof"), address)
            .unwrap();
        first
            .send_to(&data(session + 1, 2, 1, 1, b"wrong session"), address)
            .unwrap();
        first
            .send_to(&data(session, 2, 1, 0, b"wrong channel"), address)
            .unwrap();
        first
            .send_to(&data(session, 2, 1, 1, &vec![0; MAX_PAYLOAD + 1]), address)
            .unwrap();
        first
            .send_to(&data(session, 2, 1, 1, b"valid"), address)
            .unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let received = loop {
            host.poll(now).unwrap();
            if let Some(packet) = host.receive() {
                break packet;
            }
            assert!(Instant::now() < until, "host receive timed out");
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(received.data, b"valid");
        assert!(host.receive().is_none());
        assert_eq!(
            host.send(3, 1, b"missing").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        host.poll(now + PEER_TIMEOUT).unwrap();
        assert_eq!(host.peer_count(), 0);
        assert_eq!(
            join(&mut host, &other, session, now + PEER_TIMEOUT),
            accepted
        );
    }

    #[test]
    fn clients_join_exchange_packets_refresh_and_disconnect() {
        let session = 123;
        let mut host = Host::bind(loopback(), loopback(), network(3), session).unwrap();
        let advertised = discovery::DiscoveredNetwork {
            address: host.discovery_addr().unwrap(),
            network: network(3),
            room: Some(discovery::RoomEndpoint {
                port: host.socket.local_addr().unwrap().port(),
                session,
            }),
            lobby: None,
        };
        let now = Instant::now();
        let mut first = Client::connect(loopback(), &advertised, now).unwrap();
        let mut second = Client::connect(loopback(), &advertised, now).unwrap();
        assert_eq!(
            first.send(1, 1, b"early").unwrap_err().kind(),
            ErrorKind::NotConnected
        );
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            host.poll(now).unwrap();
            first.poll(now).unwrap();
            second.poll(now).unwrap();
            if matches!(first.status(), ClientStatus::Connected(_))
                && matches!(second.status(), ClientStatus::Connected(_))
            {
                break;
            }
            assert!(Instant::now() < until, "clients did not join");
            std::thread::sleep(Duration::from_millis(1));
        }
        let ClientStatus::Connected(first_node) = first.status() else {
            unreachable!()
        };
        let ClientStatus::Connected(second_node) = second.status() else {
            unreachable!()
        };
        assert_ne!(first_node, second_node);
        first.send(second_node, 2, b"client packet").unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let received = loop {
            host.poll(now).unwrap();
            second.poll(now).unwrap();
            if let Some(packet) = second.receive() {
                break packet;
            }
            assert!(Instant::now() < until, "client packet timed out");
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(
            (received.source, received.channel, received.data.as_slice()),
            (first_node, 2, b"client packet".as_slice())
        );

        first.poll(now + KEEPALIVE).unwrap();
        host.poll(now + KEEPALIVE).unwrap();
        first.poll(now + KEEPALIVE).unwrap();
        host.poll(now + PEER_TIMEOUT).unwrap();
        assert_eq!(host.peer_count(), 1);
        assert_eq!(first.status(), ClientStatus::Connected(first_node));
        second.poll(now + PEER_TIMEOUT).unwrap();
        assert_eq!(second.status(), ClientStatus::Disconnected);

        first.leave().unwrap();
        host.poll(now + PEER_TIMEOUT).unwrap();
        assert_eq!(first.status(), ClientStatus::Disconnected);
        assert_eq!(host.peer_count(), 0);
    }

    #[test]
    fn client_retries_lost_join_and_reports_full_and_host_timeout() {
        let session = 321;
        let mut host = Host::bind(loopback(), loopback(), network(2), session).unwrap();
        let advertised = discovery::DiscoveredNetwork {
            address: host.discovery_addr().unwrap(),
            network: network(2),
            room: Some(discovery::RoomEndpoint {
                port: host.socket.local_addr().unwrap().port(),
                session,
            }),
            lobby: None,
        };
        let now = Instant::now();
        let mut first = Client::connect(loopback(), &advertised, now).unwrap();
        let mut lost = [0; HEADER];
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            match host.socket.recv_from(&mut lost) {
                Ok(_) => break,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => panic!("receiving join: {error}"),
            }
            assert!(Instant::now() < until, "initial join timed out");
            std::thread::sleep(Duration::from_millis(1));
        }
        first.poll(now + JOIN_RETRY).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        while first.status() == ClientStatus::Joining {
            host.poll(now + JOIN_RETRY).unwrap();
            first.poll(now + JOIN_RETRY).unwrap();
            assert!(Instant::now() < until, "retried join timed out");
        }
        assert_eq!(first.status(), ClientStatus::Connected(2));

        let mut second = Client::connect(loopback(), &advertised, now).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        while second.status() == ClientStatus::Joining {
            host.poll(now + JOIN_RETRY).unwrap();
            second.poll(now + JOIN_RETRY).unwrap();
            assert!(Instant::now() < until, "full response timed out");
        }
        assert_eq!(second.status(), ClientStatus::Full);
        drop(host);
        first.poll(now + JOIN_RETRY + PEER_TIMEOUT).unwrap();
        assert_eq!(first.status(), ClientStatus::Disconnected);
    }

    #[test]
    fn unanswered_identity_join_times_out() {
        let host = Host::bind(loopback(), loopback(), network(2), 8).unwrap();
        let advertised = discovery::DiscoveredNetwork {
            address: host.discovery_addr().unwrap(),
            network: network(2),
            room: Some(discovery::RoomEndpoint {
                port: host.socket.local_addr().unwrap().port(),
                session: 8,
            }),
            lobby: None,
        };
        let now = Instant::now();
        let mut client = Client::connect_with_identity(loopback(), &advertised, now, [1; 32]).unwrap();
        client.poll(now + PEER_TIMEOUT).unwrap();
        assert_eq!(client.status(), ClientStatus::Disconnected);
    }
}
