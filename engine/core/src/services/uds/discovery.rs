//! Nonblocking LAN discovery transport for experimental UDS networks.
//!
//! The experimental UDS and DLP services use this transport. LAN replies are
//! unauthenticated and must not be trusted as proof of a peer's identity.

use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

pub const PORT: u16 = 44765;
pub const NETWORK_SIZE: usize = 0x108;
const HEADER_SIZE: usize = 12;
const PACKET_SIZE: usize = HEADER_SIZE + NETWORK_SIZE;
const ROOM_EXTENSION_SIZE: usize = 10;
pub const TITLE_INFO_SIZE: usize = 0x13A8;
pub const MAX_NODES: usize = 16;
const NODE_SIZE: usize = 34;
const LOBBY_SIZE: usize = 8 + 24 + TITLE_INFO_SIZE + MAX_NODES * NODE_SIZE;
const LOBBY_HEADER_SIZE: usize = 16;
const LOBBY_CHUNK_SIZE: usize = 1024;
const LOBBY_CHUNKS: usize = LOBBY_SIZE.div_ceil(LOBBY_CHUNK_SIZE);
const MAX_PENDING_LOBBIES: usize = 16;
const LOBBY_TIMEOUT: Duration = Duration::from_secs(3);
const LOBBY_MAGIC: &[u8; 4] = b"PNLM";
const MAX_PACKETS_PER_POLL: usize = 32;
const MAGIC: &[u8; 4] = b"PNUD";
const VERSION: u8 = 1;
const QUERY: u8 = 1;
const ADVERTISEMENT: u8 = 2;

/// A network structure and the host address from which it was received.
pub struct DiscoveredNetwork {
    pub address: SocketAddr,
    pub network: [u8; NETWORK_SIZE],
    pub room: Option<RoomEndpoint>,
    pub lobby: Option<LobbyMetadata>,
}

/// Pocket Native lobby data, not an authenticated 3DS beacon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LobbyMetadata {
    pub title_id: u64,
    pub username: [u8; 24],
    pub title_info: Box<[u8; TITLE_INFO_SIZE]>,
    pub nodes: Vec<NodeInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    pub id: u16,
    pub user_data: [u8; 32],
}

impl LobbyMetadata {
    fn encode(&self) -> io::Result<[u8; LOBBY_SIZE]> {
        if self.nodes.len() > MAX_NODES {
            return Err(io::Error::new(ErrorKind::InvalidInput, "too many lobby nodes"));
        }
        let mut bytes = [0; LOBBY_SIZE];
        bytes[..8].copy_from_slice(&self.title_id.to_be_bytes());
        bytes[8..32].copy_from_slice(&self.username);
        bytes[32..32 + TITLE_INFO_SIZE].copy_from_slice(self.title_info.as_slice());
        let mut seen = 0u16;
        for node in &self.nodes {
            if !(1..=MAX_NODES as u16).contains(&node.id) || seen & (1 << (node.id - 1)) != 0 {
                return Err(io::Error::new(ErrorKind::InvalidInput, "invalid lobby node ID"));
            }
            seen |= 1 << (node.id - 1);
            let start = 32 + TITLE_INFO_SIZE + (usize::from(node.id) - 1) * NODE_SIZE;
            bytes[start..start + 2].copy_from_slice(&node.id.to_be_bytes());
            bytes[start + 2..start + NODE_SIZE].copy_from_slice(&node.user_data);
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8; LOBBY_SIZE]) -> Option<Self> {
        let mut title_info = Box::new([0; TITLE_INFO_SIZE]);
        title_info.copy_from_slice(&bytes[32..32 + TITLE_INFO_SIZE]);
        let mut username = [0; 24];
        username.copy_from_slice(&bytes[8..32]);
        let mut nodes = Vec::new();
        for (index, node) in bytes[32 + TITLE_INFO_SIZE..].chunks_exact(NODE_SIZE).enumerate() {
            let id = u16::from_be_bytes([node[0], node[1]]);
            if id == 0 {
                if node.iter().any(|byte| *byte != 0) {
                    return None;
                }
                continue;
            }
            if usize::from(id) != index + 1 {
                return None;
            }
            let mut user_data = [0; 32];
            user_data.copy_from_slice(&node[2..]);
            nodes.push(NodeInfo {
                id,
                user_data,
            });
        }
        Some(Self {
            title_id: u64::from_be_bytes(bytes[..8].try_into().unwrap()),
            username,
            title_info,
            nodes,
        })
    }
}

// Detects mixed revisions and damaged chunks; it does not authenticate peers.
fn lobby_revision(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325u64, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
    })
}

/// Pocket Native transport information, separate from guest application data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomEndpoint {
    pub port: u16,
    pub session: u64,
}

/// The application and network identifiers used by a 3DS UDS scan.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Filter {
    pub wlan_comm_id: u32,
    pub id: u8,
}

impl Filter {
    fn from_network(network: &[u8; NETWORK_SIZE]) -> Self {
        Self {
            wlan_comm_id: u32::from_be_bytes([network[0x10], network[0x11], network[0x12], network[0x13]]),
            id: network[0x14],
        }
    }

    fn read(packet: &[u8; PACKET_SIZE]) -> Self {
        Self {
            wlan_comm_id: u32::from_be_bytes([packet[6], packet[7], packet[8], packet[9]]),
            id: packet[10],
        }
    }
}

fn socket(bind: SocketAddrV4) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(bind)?;
    socket.set_nonblocking(true)?;
    socket.set_broadcast(true)?;
    Ok(socket)
}

fn packet(kind: u8, filter: Filter) -> [u8; PACKET_SIZE] {
    let mut packet = [0; PACKET_SIZE];
    packet[..4].copy_from_slice(MAGIC);
    packet[4] = VERSION;
    packet[5] = kind;
    packet[6..10].copy_from_slice(&filter.wlan_comm_id.to_be_bytes());
    packet[10] = filter.id;
    packet
}

fn valid(packet: &[u8], kind: u8) -> bool {
    packet.len() == PACKET_SIZE && &packet[..4] == MAGIC && packet[4] == VERSION && packet[5] == kind && packet[11] == 0
}

fn valid_network(network: &[u8; NETWORK_SIZE]) -> bool {
    let nodes = network[0x1c];
    let maximum = network[0x1d];
    network[0x08] != 0 && (2..=16).contains(&maximum) && (1..=maximum).contains(&nodes) && network[0x3f] <= 0xc8
}

fn send(socket: &UdpSocket, packet: &[u8], address: impl std::net::ToSocketAddrs) -> io::Result<()> {
    if socket.send_to(packet, address)? != packet.len() {
        return Err(io::Error::new(
            ErrorKind::WriteZero,
            "incomplete UDS discovery datagram",
        ));
    }
    Ok(())
}

/// A host responds to matching queries when polled by its owner.
pub struct Host {
    socket: UdpSocket,
}

impl Host {
    pub fn bind(address: SocketAddrV4) -> io::Result<Self> {
        Ok(Self {
            socket: socket(address)?,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn poll(&self, network: &[u8; NETWORK_SIZE]) -> io::Result<usize> {
        self.poll_with_room(network, None, None)
    }

    pub fn poll_with_room(
        &self,
        network: &[u8; NETWORK_SIZE],
        room: Option<RoomEndpoint>,
        lobby: Option<&LobbyMetadata>,
    ) -> io::Result<usize> {
        if !valid_network(network) {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid UDS network metadata"));
        }
        if room.is_some_and(|room| room.port == 0 || room.session == 0) {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid room endpoint"));
        }
        if lobby.is_some() && room.is_none() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "lobby requires a room endpoint",
            ));
        }
        let filter = Filter::from_network(network);
        let mut reply = [0; PACKET_SIZE + ROOM_EXTENSION_SIZE];
        reply[..PACKET_SIZE].copy_from_slice(&packet(ADVERTISEMENT, filter));
        reply[HEADER_SIZE..PACKET_SIZE].copy_from_slice(network);
        let reply_len = if let Some(room) = room {
            reply[PACKET_SIZE..PACKET_SIZE + 2].copy_from_slice(&room.port.to_be_bytes());
            reply[PACKET_SIZE + 2..].copy_from_slice(&room.session.to_be_bytes());
            reply.len()
        } else {
            PACKET_SIZE
        };
        let mut received = [0; PACKET_SIZE + 1];
        let mut answered = 0;
        for _ in 0..MAX_PACKETS_PER_POLL {
            let (len, source) = match self.socket.recv_from(&mut received) {
                Ok(received) => received,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            };
            if !valid(&received[..len], QUERY)
                || received[HEADER_SIZE] > 1
                || received[HEADER_SIZE + 1..len].iter().any(|&byte| byte != 0)
            {
                continue;
            }
            let mut query = [0; PACKET_SIZE];
            query.copy_from_slice(&received[..len]);
            if Filter::read(&query) == filter {
                if let Some(lobby) = lobby.filter(|_| received[HEADER_SIZE] == 1) {
                    let data = lobby.encode()?;
                    let revision = lobby_revision(&data);
                    for (index, chunk) in data.chunks(LOBBY_CHUNK_SIZE).enumerate() {
                        let mut response = Vec::with_capacity(reply_len + LOBBY_HEADER_SIZE + chunk.len());
                        response.extend_from_slice(&reply[..reply_len]);
                        response.extend_from_slice(LOBBY_MAGIC);
                        response.extend_from_slice(&[2, index as u8, LOBBY_CHUNKS as u8, 0]);
                        response.extend_from_slice(&revision.to_be_bytes());
                        response.extend_from_slice(chunk);
                        send(&self.socket, &response, source)?;
                    }
                } else {
                    send(&self.socket, &reply[..reply_len], source)?;
                }
                answered += 1;
            }
        }
        Ok(answered)
    }
}

/// A client broadcasts a query and polls for matching advertisements.
pub struct Client {
    socket: UdpSocket,
    pending: Vec<PendingLobby>,
}

struct PendingLobby {
    address: SocketAddr,
    network: [u8; NETWORK_SIZE],
    room: RoomEndpoint,
    revision: u64,
    received: u8,
    data: Box<[u8; LOBBY_SIZE]>,
    updated: Instant,
}

impl Client {
    pub fn bind(address: SocketAddrV4) -> io::Result<Self> {
        Ok(Self {
            socket: socket(address)?,
            pending: Vec::new(),
        })
    }

    pub fn broadcast(&self, filter: Filter) -> io::Result<()> {
        self.query(SocketAddrV4::new(Ipv4Addr::BROADCAST, PORT), filter)
    }

    pub fn query(&self, address: SocketAddrV4, filter: Filter) -> io::Result<()> {
        send(&self.socket, &packet(QUERY, filter), address)
    }

    pub fn query_with_lobby(&self, address: SocketAddrV4, filter: Filter) -> io::Result<()> {
        let mut query = packet(QUERY, filter);
        query[HEADER_SIZE] = 1;
        send(&self.socket, &query, address)
    }

    pub fn broadcast_with_lobby(&self, filter: Filter) -> io::Result<()> {
        self.query_with_lobby(SocketAddrV4::new(Ipv4Addr::BROADCAST, PORT), filter)
    }

    pub fn poll(&mut self, filter: Filter) -> io::Result<Vec<DiscoveredNetwork>> {
        let now = Instant::now();
        self.pending
            .retain(|pending| now.saturating_duration_since(pending.updated) < LOBBY_TIMEOUT);
        let mut received = [0; PACKET_SIZE + ROOM_EXTENSION_SIZE + LOBBY_HEADER_SIZE + LOBBY_CHUNK_SIZE + 1];
        let mut networks = Vec::new();
        for _ in 0..MAX_PACKETS_PER_POLL {
            let (len, address) = match self.socket.recv_from(&mut received) {
                Ok(received) => received,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            };
            if len < PACKET_SIZE || !valid(&received[..PACKET_SIZE], ADVERTISEMENT) {
                continue;
            }
            let mut response = [0; PACKET_SIZE];
            response.copy_from_slice(&received[..PACKET_SIZE]);
            let mut network = [0; NETWORK_SIZE];
            network.copy_from_slice(&response[HEADER_SIZE..]);
            let room = if len >= PACKET_SIZE + ROOM_EXTENSION_SIZE {
                let port = u16::from_be_bytes([received[PACKET_SIZE], received[PACKET_SIZE + 1]]);
                let mut session = [0; 8];
                session.copy_from_slice(&received[PACKET_SIZE + 2..PACKET_SIZE + ROOM_EXTENSION_SIZE]);
                let session = u64::from_be_bytes(session);
                if port == 0 || session == 0 {
                    continue;
                }
                Some(RoomEndpoint { port, session })
            } else if len == PACKET_SIZE {
                None
            } else {
                continue;
            };
            if Filter::read(&response) == filter && Filter::from_network(&network) == filter && valid_network(&network)
            {
                let base = PACKET_SIZE + ROOM_EXTENSION_SIZE;
                if len == PACKET_SIZE || len == base {
                    networks.push(DiscoveredNetwork {
                        address,
                        network,
                        room,
                        lobby: None,
                    });
                    continue;
                }
                let Some(room) = room else { continue };
                if len < base + LOBBY_HEADER_SIZE
                    || &received[base..base + 4] != LOBBY_MAGIC
                    || received[base + 4] != 2
                    || received[base + 6] != LOBBY_CHUNKS as u8
                    || received[base + 7] != 0
                {
                    continue;
                }
                let index = usize::from(received[base + 5]);
                if index >= LOBBY_CHUNKS {
                    continue;
                }
                let start = index * LOBBY_CHUNK_SIZE;
                let chunk_len = (LOBBY_SIZE - start).min(LOBBY_CHUNK_SIZE);
                if len != base + LOBBY_HEADER_SIZE + chunk_len {
                    continue;
                }
                let revision = u64::from_be_bytes(received[base + 8..base + 16].try_into().unwrap());
                let matching = self.pending.iter().position(|pending| {
                    pending.address == address
                        && pending.room == room
                        && pending.network == network
                        && pending.revision == revision
                });
                let position = match matching {
                    Some(position) => position,
                    None => {
                        if self.pending.len() >= MAX_PENDING_LOBBIES {
                            let oldest = self
                                .pending
                                .iter()
                                .enumerate()
                                .min_by_key(|(_, pending)| pending.updated)
                                .unwrap()
                                .0;
                            self.pending.swap_remove(oldest);
                        }
                        self.pending.push(PendingLobby {
                            address,
                            network,
                            room,
                            revision,
                            received: 0,
                            data: Box::new([0; LOBBY_SIZE]),
                            updated: now,
                        });
                        self.pending.len() - 1
                    }
                };
                let pending = &mut self.pending[position];
                pending.data[start..start + chunk_len].copy_from_slice(&received[base + LOBBY_HEADER_SIZE..len]);
                pending.received |= 1 << index;
                pending.updated = now;
                if pending.received == (1 << LOBBY_CHUNKS) - 1 {
                    let pending = self.pending.swap_remove(position);
                    if lobby_revision(pending.data.as_slice()) == revision {
                        let Some(lobby) = LobbyMetadata::decode(&pending.data) else { continue };
                        networks.push(DiscoveredNetwork {
                            address,
                            network,
                            room: Some(room),
                            lobby: Some(lobby),
                        });
                    }
                }
            } else {
                log::debug!("UDS discovery: ignoring invalid or mismatched advertisement from {address}");
            }
        }
        Ok(networks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn loopback() -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
    }

    #[test]
    fn lobby_chunks_reassemble_out_of_order_and_reject_corruption() {
        let host = Host::bind(loopback()).unwrap();
        let receiver = UdpSocket::bind(loopback()).unwrap();
        receiver.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut client = Client::bind(loopback()).unwrap();
        let filter = Filter {
            wlan_comm_id: 0x2810,
            id: 0x55,
        };
        let mut network = [0; NETWORK_SIZE];
        network[0x08] = 1;
        network[0x10..0x14].copy_from_slice(&filter.wlan_comm_id.to_be_bytes());
        network[0x14] = filter.id;
        network[0x1c] = 1;
        network[0x1d] = 2;
        let room = RoomEndpoint {
            port: 1234,
            session: 99,
        };
        let mut lobby = LobbyMetadata {
            title_id: 0x0004_0001_0003_0800,
            username: [42; 24],
            title_info: Box::new([0; TITLE_INFO_SIZE]),
            nodes: vec![NodeInfo { id: 1, user_data: [7; 32] }],
        };
        for (i, byte) in lobby.title_info.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        let SocketAddr::V4(address) = host.local_addr().unwrap() else {
            panic!("expected IPv4")
        };
        let mut query = packet(QUERY, filter);
        query[HEADER_SIZE] = 1;
        receiver.send_to(&query, address).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        while host.poll_with_room(&network, Some(room), Some(&lobby)).unwrap() == 0 {
            assert!(Instant::now() < until, "lobby query timed out");
        }
        let mut chunks = Vec::new();
        for _ in 0..LOBBY_CHUNKS {
            let mut bytes = [0; 1400];
            let (len, _) = receiver.recv_from(&mut bytes).unwrap();
            assert!(len <= 1400);
            chunks.push(bytes[..len].to_vec());
        }
        let target = client.socket.local_addr().unwrap();
        receiver.send_to(&chunks[0][..chunks[0].len() - 1], target).unwrap();
        let mut bad_index = chunks[0].clone();
        bad_index[PACKET_SIZE + ROOM_EXTENSION_SIZE + 5] = LOBBY_CHUNKS as u8;
        receiver.send_to(&bad_index, target).unwrap();
        assert!(client.poll(filter).unwrap().is_empty());
        assert!(client.pending.is_empty());
        let mut bad = chunks[0].clone();
        *bad.last_mut().unwrap() ^= 1;
        receiver.send_to(&bad, target).unwrap();
        for chunk in chunks.iter().skip(1).rev() {
            receiver.send_to(chunk, target).unwrap();
        }
        assert!(client.poll(filter).unwrap().is_empty());
        assert!(client.pending.is_empty(), "corrupted assembly must be discarded");
        for chunk in chunks.iter().rev().skip(1) {
            receiver.send_to(chunk, target).unwrap();
        }
        assert!(
            client.poll(filter).unwrap().is_empty(),
            "incomplete metadata must not be delivered"
        );
        receiver.send_to(chunks.last().unwrap(), target).unwrap();
        let found = client.poll(filter).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].room, Some(room));
        assert_eq!(found[0].network, network);
        assert_eq!(found[0].lobby.as_ref(), Some(&lobby));
    }

    #[test]
    fn rejects_invalid_lobby_node_slots() {
        let mut lobby = LobbyMetadata {
            title_id: 0,
            username: [0; 24],
            title_info: Box::new([0; TITLE_INFO_SIZE]),
            nodes: vec![NodeInfo { id: 1, user_data: [7; 32] }],
        };
        let mut bytes = lobby.encode().unwrap();
        let start = 32 + TITLE_INFO_SIZE;
        bytes[start + 1] = 2;
        assert!(LobbyMetadata::decode(&bytes).is_none());
        bytes[start + 1] = 0;
        assert!(LobbyMetadata::decode(&bytes).is_none());
        lobby.nodes.push(lobby.nodes[0].clone());
        assert_eq!(lobby.encode().unwrap_err().kind(), ErrorKind::InvalidInput);
        lobby.nodes[1].id = 17;
        assert_eq!(lobby.encode().unwrap_err().kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn pending_lobby_assemblies_are_bounded_and_expire() {
        let mut client = Client::bind(loopback()).unwrap();
        let sender = UdpSocket::bind(loopback()).unwrap();
        let target = client.socket.local_addr().unwrap();
        let filter = Filter { wlan_comm_id: 7, id: 1 };
        let mut response = packet(ADVERTISEMENT, filter).to_vec();
        response[HEADER_SIZE + 8] = 1;
        response[HEADER_SIZE + 0x10..HEADER_SIZE + 0x14].copy_from_slice(&7u32.to_be_bytes());
        response[HEADER_SIZE + 0x14] = 1;
        response[HEADER_SIZE + 0x1c] = 1;
        response[HEADER_SIZE + 0x1d] = 2;
        response.extend_from_slice(&1234u16.to_be_bytes());
        response.extend_from_slice(&1u64.to_be_bytes());
        response.extend_from_slice(LOBBY_MAGIC);
        response.extend_from_slice(&[2, 0, LOBBY_CHUNKS as u8, 0]);
        let revision_offset = response.len();
        response.extend_from_slice(&[0; 8]);
        response.extend_from_slice(&[0; LOBBY_CHUNK_SIZE]);
        for revision in 0..MAX_PENDING_LOBBIES + 1 {
            response[revision_offset..revision_offset + 8].copy_from_slice(&(revision as u64).to_be_bytes());
            sender.send_to(&response, target).unwrap();
        }
        assert!(client.poll(filter).unwrap().is_empty());
        assert_eq!(client.pending.len(), MAX_PENDING_LOBBIES);
        for pending in &mut client.pending {
            pending.updated = Instant::now() - LOBBY_TIMEOUT;
        }
        client.poll(filter).unwrap();
        assert!(client.pending.is_empty());
    }

    #[test]
    fn matching_queries_discover_a_host() {
        let host = Host::bind(loopback()).unwrap();
        let mut client = Client::bind(loopback()).unwrap();
        let filter = Filter {
            wlan_comm_id: 0x1234_5678,
            id: 9,
        };
        let mut network = [0; NETWORK_SIZE];
        network[0x08] = 1;
        network[0x10..0x14].copy_from_slice(&filter.wlan_comm_id.to_be_bytes());
        network[0x14] = filter.id;
        network[0x1c] = 1;
        network[0x1d] = 4;
        let SocketAddr::V4(address) = host.local_addr().unwrap() else {
            panic!("expected IPv4")
        };
        client.query(address, filter).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            host.poll(&network).unwrap();
            let found = client.poll(filter).unwrap();
            if !found.is_empty() {
                assert_eq!(found.len(), 1);
                assert_eq!(found[0].address, SocketAddr::V4(address));
                assert_eq!(found[0].network, network);
                break;
            }
            assert!(Instant::now() < until, "discovery response timed out");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn ignores_mismatched_and_malformed_queries() {
        let host = Host::bind(loopback()).unwrap();
        let sender = UdpSocket::bind(loopback()).unwrap();
        let address = host.local_addr().unwrap();
        let filter = Filter {
            wlan_comm_id: 42,
            id: 3,
        };
        let mut network = [0; NETWORK_SIZE];
        network[0x08] = 1;
        network[0x10..0x14].copy_from_slice(&filter.wlan_comm_id.to_be_bytes());
        network[0x14] = filter.id;
        network[0x1c] = 1;
        network[0x1d] = 4;
        let wrong = packet(
            QUERY,
            Filter {
                wlan_comm_id: 43,
                id: 3,
            },
        );
        sender.send_to(&wrong, address).unwrap();
        sender.send_to(&wrong[..10], address).unwrap();
        let mut invalid = packet(QUERY, filter);
        invalid[HEADER_SIZE] = 2;
        sender.send_to(&invalid, address).unwrap();
        sender.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sender.send_to(&packet(QUERY, filter), address).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            let answered = host.poll(&network).unwrap();
            if answered != 0 {
                assert_eq!(answered, 1);
                break;
            }
            assert!(Instant::now() < until, "discovery request timed out");
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut reply = [0; PACKET_SIZE];
        assert_eq!(sender.recv_from(&mut reply).unwrap().0, PACKET_SIZE);
        assert!(valid(&reply, ADVERTISEMENT));
        sender.set_nonblocking(true).unwrap();
        assert_eq!(sender.recv_from(&mut reply).unwrap_err().kind(), ErrorKind::WouldBlock);
    }

    #[test]
    fn client_ignores_invalid_advertisements() {
        let mut client = Client::bind(loopback()).unwrap();
        let sender = UdpSocket::bind(loopback()).unwrap();
        let filter = Filter {
            wlan_comm_id: 42,
            id: 3,
        };
        let mut network = [0; NETWORK_SIZE];
        network[0x08] = 1;
        network[0x10..0x14].copy_from_slice(&filter.wlan_comm_id.to_be_bytes());
        network[0x14] = filter.id;
        network[0x1c] = 1;
        network[0x1d] = 4;
        let mut response = packet(ADVERTISEMENT, filter);
        response[HEADER_SIZE..].copy_from_slice(&network);
        let target = client.socket.local_addr().unwrap();
        sender.send_to(&response[..20], target).unwrap();
        response[HEADER_SIZE + 0x1d] = 17;
        sender.send_to(&response, target).unwrap();
        response[HEADER_SIZE + 0x1d] = 4;
        sender.send_to(&response, target).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let mut found = Vec::new();
        while found.is_empty() {
            found.extend(client.poll(filter).unwrap());
            assert!(Instant::now() < until, "discovery response timed out");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].network, network);
    }

    #[test]
    fn broadcast_query_reaches_a_host_on_the_local_interface() {
        let host = Host::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let mut client = Client::bind(loopback()).unwrap();
        let filter = Filter { wlan_comm_id: 1, id: 2 };
        let mut network = [0; NETWORK_SIZE];
        network[0x08] = 1;
        network[0x10..0x14].copy_from_slice(&filter.wlan_comm_id.to_be_bytes());
        network[0x14] = filter.id;
        network[0x1c] = 1;
        network[0x1d] = 2;
        let address = SocketAddrV4::new(Ipv4Addr::new(127, 255, 255, 255), host.local_addr().unwrap().port());
        client.query(address, filter).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            host.poll(&network).unwrap();
            if !client.poll(filter).unwrap().is_empty() {
                break;
            }
            assert!(Instant::now() < until, "broadcast discovery timed out");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn polling_is_bounded_and_invalid_host_metadata_is_rejected() {
        let host = Host::bind(loopback()).unwrap();
        let sender = UdpSocket::bind(loopback()).unwrap();
        let filter = Filter { wlan_comm_id: 1, id: 2 };
        let mut network = [0; NETWORK_SIZE];
        assert_eq!(host.poll(&network).unwrap_err().kind(), ErrorKind::InvalidInput);
        network[0x08] = 1;
        network[0x10..0x14].copy_from_slice(&filter.wlan_comm_id.to_be_bytes());
        network[0x14] = filter.id;
        network[0x1c] = 1;
        network[0x1d] = 2;
        for _ in 0..(MAX_PACKETS_PER_POLL + 1) {
            sender
                .send_to(&packet(QUERY, filter), host.local_addr().unwrap())
                .unwrap();
        }
        assert_eq!(host.poll(&network).unwrap(), MAX_PACKETS_PER_POLL);
        assert_eq!(host.poll(&network).unwrap(), 1);
    }
}
