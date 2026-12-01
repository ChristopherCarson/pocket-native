//! Experimental Download Play lobby and two-cartridge session handling.

use crate::kernel::ipc::{CommandBuffer, Descriptor, Header};
use crate::kernel::object::{KObject, ObjectId};
use crate::kernel::sync::{Event, ResetType};
use crate::kernel::thread::{ThreadId, ThreadStatus};
use crate::services::uds::discovery::{self, Filter};
use crate::services::uds::room;
use crate::System;
use std::hash::{BuildHasher, Hasher};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};
use zakuro_common::result::{errors, Level, Module, ResultCode, Summary};
use zakuro_cpu::Bus;

const INVALID_STATE: u32 = ResultCode::new(Level::Status, Summary::InvalidState, Module::Dlp, 1002).0;
const NO_DATA: u32 = ResultCode::new(Level::Status, Summary::NotFound, Module::Dlp, 1007).0;
const CHANNELS: u32 = 0x0421;
const DLP_FILTER: Filter = Filter {
    wlan_comm_id: 0x2810,
    id: 0x55,
};
const SCAN_INTERVAL: Duration = Duration::from_secs(1);
const ROOM_EXPIRY: Duration = Duration::from_secs(4);
const JOIN_TIMEOUT: Duration = Duration::from_secs(3);
const JOIN_TIMED_OUT: u32 = ResultCode::new(Level::Status, Summary::Canceled, Module::Dlp, 1022).0;
const CONTROL_CHANNEL: u8 = 0xfe;
const CONTROL_MAGIC: &[u8; 4] = b"PNDL";
const CONTROL_RETRY: Duration = Duration::from_millis(250);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const DISTRIBUTE: u8 = 1;
const DISTRIBUTE_ACK: u8 = 2;
const PASSPHRASE: u8 = 3;
const PASSPHRASE_ACK: u8 = 4;

#[derive(Default)]
pub struct DlpState {
    server: Option<Server>,
    client: Option<Client>,
}

struct Server {
    memory: ObjectId,
    event: ObjectId,
    max_clients: u8,
    child_title_id: u64,
    username: [u8; 24],
    lobby: Option<discovery::LobbyMetadata>,
    host: Option<room::Host>,
    nodes: Vec<discovery::NodeInfo>,
    phase: ServerPhase,
    pending: Vec<u16>,
    passphrase: [u8; 9],
    next_control: Instant,
    control_deadline: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ServerPhase {
    Initialized,
    Accepting,
    Distributing,
    AwaitPassphrase,
    SendingPassphrase,
    Complete,
}

impl ServerPhase {
    fn state(self) -> u32 {
        match self {
            Self::Initialized => 1,
            Self::Accepting => 2,
            Self::Distributing => 6,
            Self::AwaitPassphrase | Self::SendingPassphrase => 8,
            Self::Complete => 9,
        }
    }
}

fn title_info(
    icon: &[u8],
    title_id: u64,
    size: u32,
    language: u8,
    username: [u8; 24],
) -> Result<discovery::LobbyMetadata, &'static str> {
    if icon.len() != 0x36C0 || &icon[..4] != b"SMDH" || language >= 12 {
        return Err("invalid child icon or system language");
    }
    let text = 8 + usize::from(language) * 0x200;
    let mut info = Box::new([0; 0x13A8]);
    info[0..4].copy_from_slice(&((title_id as u32) >> 8).to_le_bytes());
    info[0x10..0x20].copy_from_slice(&icon[0x2008..0x2018]);
    info[0x20..0xA0].copy_from_slice(&icon[text..text + 0x80]);
    info[0xA0..0x1A0].copy_from_slice(&icon[text + 0x80..text + 0x180]);
    info[0x1A0..0x13A0].copy_from_slice(&icon[0x24C0..0x36C0]);
    info[0x13A0..0x13A4].copy_from_slice(&size.to_le_bytes());
    Ok(discovery::LobbyMetadata {
        title_id,
        username,
        title_info: info,
        nodes: Vec::new(),
    })
}

struct Client {
    memory: ObjectId,
    event: ObjectId,
    max_rooms: usize,
    rooms: Vec<ScannedRoom>,
    next_room: usize,
    unavailable_logged: bool,
    scan: Option<Scan>,
    user_data: [u8; 32],
    session: Option<ClientSession>,
    completed_passphrase: Option<[u8; 9]>,
}

struct ClientSession {
    transport: room::Client,
    pending: Option<PendingJoin>,
    phase: ClientPhase,
    passphrase: Option<[u8; 9]>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientPhase {
    Joined,
    WaitingForServer,
    Complete,
}

struct PendingJoin {
    thread: ThreadId,
    event: ObjectId,
    deadline: Instant,
}

struct Scan {
    socket: discovery::Client,
    next_query: Instant,
    title_filter: u64,
    mac_filter: [u8; 6],
    failed: bool,
}

struct ScannedRoom {
    network: discovery::DiscoveredNetwork,
    seen: Instant,
}

fn mac_arg(system: &mut System, buffer: &CommandBuffer, first: u32) -> [u8; 6] {
    let a = buffer.get(&mut system.memory, first).to_le_bytes();
    let b = buffer.get(&mut system.memory, first + 1).to_le_bytes();
    [a[0], a[1], a[2], a[3], b[0], b[1]]
}

fn room_mac(room: &ScannedRoom) -> &[u8] {
    &room.network.network[..6]
}

fn matches_scan(network: &discovery::DiscoveredNetwork, title_filter: u64, mac_filter: [u8; 6]) -> bool {
    let Some(lobby) = network.lobby.as_ref() else {
        return false;
    };
    let mac = &network.network[..6];
    let unique_id = u32::from_le_bytes(lobby.title_info[..4].try_into().unwrap());
    network.room.is_some()
        && mac != [0; 6]
        && mac[0] & 1 == 0
        && lobby.title_id >> 32 == 0x0004_0001
        && unique_id == (lobby.title_id as u32 >> 8)
        && (title_filter == 0 || title_filter == lobby.title_id)
        && (mac_filter == [0; 6] || mac_filter == [0xff; 6] || mac_filter == mac)
}

fn write_static_reply(system: &mut System, buffer: &CommandBuffer, command: u16, data: &[u8]) -> bool {
    write_static_reply_values(system, buffer, command, &[], data)
}

fn write_static_reply_values(system: &mut System, buffer: &CommandBuffer, command: u16, values: &[u32], data: &[u8]) -> bool {
    let Some(thread) = system.kernel.current() else {
        return false;
    };
    let tls = thread.tls;
    let descriptor = system
        .memory
        .read32(tls + zakuro_common::memory_map::TLS_IPC_STATIC_BUFFERS);
    let (ptr, capacity) = buffer.static_buffer(&mut system.memory, tls, 0);
    if !matches!(
        Descriptor::parse(descriptor),
        Descriptor::StaticBuffer { buffer_id: 0, .. }
    ) || capacity < data.len() as u32
        || ptr == 0
        || ptr.checked_add(data.len() as u32).is_none()
    {
        log::warn!("DLP command {command:#06x} has an invalid or undersized output buffer");
        buffer.reply_error(&mut system.memory, command, INVALID_STATE);
        return false;
    }
    if !system.memory.write_bytes_quiet(ptr, data) {
        log::warn!("DLP command {command:#06x} output buffer is not mapped");
        buffer.reply_error(&mut system.memory, command, INVALID_STATE);
        return false;
    }
    buffer.set(&mut system.memory, 0, Header::new(command, 1 + values.len() as u32, 2).0);
    buffer.set(&mut system.memory, 1, 0);
    for (index, value) in values.iter().enumerate() {
        buffer.set(&mut system.memory, 2 + index as u32, *value);
    }
    buffer.set(&mut system.memory, 2 + values.len() as u32, Descriptor::static_buffer(data.len() as u32, 0));
    buffer.set(&mut system.memory, 3 + values.len() as u32, ptr);
    true
}

fn title_bytes(room: &ScannedRoom) -> Option<Box<[u8; discovery::TITLE_INFO_SIZE]>> {
    let mut title = room.network.lobby.as_ref()?.title_info.clone();
    title[8..14].copy_from_slice(room_mac(room));
    Some(title)
}

fn server_bytes(room: &ScannedRoom) -> Option<[u8; 0x298]> {
    let lobby = room.network.lobby.as_ref()?;
    let count = room.network.network[0x1c];
    let maximum = room.network.network[0x1d];
    if !(2..=16).contains(&maximum)
        || !(1..=maximum).contains(&count)
        || lobby.nodes.len() != usize::from(count)
        || !lobby.nodes.iter().any(|node| node.id == 1)
    {
        return None;
    }
    let mut result = [0; 0x298];
    result[..6].copy_from_slice(room_mac(room));
    result[7] = 3;
    result[8] = maximum;
    result[9] = count;
    let mut seen = 0u16;
    for node in &lobby.nodes {
        if !(1..=u16::from(maximum)).contains(&node.id) || seen & (1 << (node.id - 1)) != 0 {
            return None;
        }
        seen |= 1 << (node.id - 1);
        let start = 0x10 + (usize::from(node.id) - 1) * 0x28;
        result[start..start + 0x28].copy_from_slice(&node_bytes(node));
    }
    result[0x294..0x298].copy_from_slice(&6u32.to_le_bytes());
    Some(result)
}

fn node_bytes(node: &discovery::NodeInfo) -> [u8; 0x28] {
    let mut result = [0; 0x28];
    result[..8].copy_from_slice(&node.user_data[..8]);
    result[12..32].copy_from_slice(&node.user_data[8..28]);
    result[36..40].copy_from_slice(&u32::from(node.id).to_le_bytes());
    result
}

fn control(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(5 + data.len());
    packet.extend_from_slice(CONTROL_MAGIC);
    packet.push(kind);
    packet.extend_from_slice(data);
    packet
}

fn poll_host_control(server: &mut Server, now: Instant) -> std::io::Result<bool> {
    let Some(host) = server.host.as_mut() else { return Ok(false) };
    let mut changed = false;
    while let Some(packet) = host.receive() {
        if packet.channel != CONTROL_CHANNEL || packet.data.len() != 5 || packet.data[..4] != *CONTROL_MAGIC {
            continue;
        }
        let expected = match server.phase {
            ServerPhase::Distributing => DISTRIBUTE_ACK,
            ServerPhase::SendingPassphrase => PASSPHRASE_ACK,
            _ => continue,
        };
        if packet.data[4] == expected {
            let before = server.pending.len();
            server.pending.retain(|node| *node != packet.source);
            changed |= before != server.pending.len();
        }
    }
    if matches!(server.phase, ServerPhase::Distributing | ServerPhase::SendingPassphrase) {
        if server.pending.is_empty() {
            server.phase = if server.phase == ServerPhase::Distributing {
                ServerPhase::AwaitPassphrase
            } else {
                ServerPhase::Complete
            };
            changed = true;
        } else if now >= server.control_deadline {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "DLP session control timed out"));
        } else if now >= server.next_control {
            let packet = if server.phase == ServerPhase::Distributing {
                control(DISTRIBUTE, &[])
            } else {
                control(PASSPHRASE, &server.passphrase)
            };
            for &node in &server.pending {
                host.send(node, CONTROL_CHANNEL, &packet)?;
            }
            server.next_control = now + CONTROL_RETRY;
        }
    }
    Ok(changed)
}

fn poll_host(system: &mut System, now: Instant) {
    let Some(server) = system.services.dlp.server.as_mut() else { return };
    let Some(host) = server.host.as_mut() else { return };
    let result = host.poll(now);
    if let Err(error) = result {
        log::error!("DLP host session failed: {error}");
        server.host = None;
        server.nodes.clear();
        server.phase = ServerPhase::Initialized;
        system.kernel.signal_event(server.event);
        return;
    }
    let mut nodes = host.nodes();
    nodes.sort_by_key(|node| node.id);
    if nodes != server.nodes {
        server.nodes = nodes;
        system.kernel.signal_event(server.event);
    }
    match poll_host_control(server, now) {
        Ok(true) => system.kernel.signal_event(server.event),
        Ok(false) => {}
        Err(error) => {
            log::error!("DLP host session control failed: {error}");
            if let Err(error) = stop_host(server) {
                log::warn!("DLP host shutdown failed: {error}");
            }
            system.kernel.signal_event(server.event);
        }
    }
}

fn stop_host(server: &mut Server) -> std::io::Result<()> {
    let result = if let Some(mut host) = server.host.take() {
        host.close()
    } else {
        Ok(())
    };
    server.nodes.clear();
    server.pending.clear();
    server.phase = ServerPhase::Initialized;
    result
}

fn shared_objects(system: &mut System, buffer: &CommandBuffer, normal: u32) -> Result<(ObjectId, ObjectId, u32), u32> {
    let size = buffer.get(&mut system.memory, 1);
    let descriptor = buffer.get(&mut system.memory, normal + 1);
    let memory_handle = buffer.get(&mut system.memory, normal + 2);
    let event_handle = buffer.get(&mut system.memory, normal + 3);
    if !matches!(Descriptor::parse(descriptor), Descriptor::Handles { count: 2, .. }) {
        return Err(errors::INVALID_HANDLE.0);
    }
    let memory = system.kernel.resolve(memory_handle).ok_or(errors::INVALID_HANDLE.0)?;
    let event = system.kernel.resolve(event_handle).ok_or(errors::INVALID_HANDLE.0)?;
    let Some(KObject::SharedMemory(shared)) = system.kernel.objects.get(memory) else {
        return Err(errors::INVALID_HANDLE.0);
    };
    if !matches!(system.kernel.objects.get(event), Some(KObject::Event(_))) {
        return Err(errors::INVALID_HANDLE.0);
    }
    if size == 0 || size > shared.size {
        return Err(INVALID_STATE);
    }
    Ok((memory, event, size))
}

fn complete_join(system: &mut System, pending: PendingJoin, result: u32) {
    let thread = system.kernel.thread(pending.thread);
    if thread.status == ThreadStatus::WaitSync && thread.wait_objects.as_slice() == [pending.event] {
        let buffer = CommandBuffer::new(thread.tls);
        if result == 0 {
            buffer.reply(&mut system.memory, 0x000B, &[]);
        } else {
            buffer.reply_error(&mut system.memory, 0x000B, result);
        }
        system.kernel.signal_event(pending.event);
    }
    system.kernel.objects.release(pending.event);
}

fn stop_session(system: &mut System) -> std::io::Result<()> {
    let client = system.services.dlp.client.as_mut().expect("client is initialized");
    let event = client.event;
    let Some(mut session) = client.session.take() else {
        return Ok(());
    };
    if let Some(pending) = session.pending.take() {
        complete_join(system, pending, errors::SESSION_CLOSED.0);
    }
    let result = session.transport.leave();
    system.kernel.signal_event(event);
    result
}

fn poll_session(system: &mut System, now: Instant) {
    let Some(client) = system.services.dlp.client.as_mut() else { return };
    let Some(session) = client.session.as_mut() else { return };
    let old_nodes = session.transport.nodes().map(|nodes| nodes.to_vec());
    let old_phase = session.phase;
    let result = (|| {
        session.transport.poll(now)?;
        while let Some(packet) = session.transport.receive() {
            if packet.channel != CONTROL_CHANNEL || packet.source != 1
                || packet.data.len() < 5 || packet.data[..4] != *CONTROL_MAGIC
            {
                continue;
            }
            match packet.data[4] {
                DISTRIBUTE if packet.data.len() == 5 && session.phase != ClientPhase::Complete => {
                    session.transport.send(1, CONTROL_CHANNEL, &control(DISTRIBUTE_ACK, &[]))?;
                    session.phase = ClientPhase::WaitingForServer;
                }
                PASSPHRASE if packet.data.len() == 14
                    && (session.phase == ClientPhase::WaitingForServer
                        || session.passphrase.as_ref().is_some_and(|passphrase| *passphrase == packet.data[5..14])) => {
                    session.transport.send(1, CONTROL_CHANNEL, &control(PASSPHRASE_ACK, &[]))?;
                    session.passphrase = Some(packet.data[5..14].try_into().unwrap());
                    session.phase = ClientPhase::Complete;
                }
                _ => {}
            }
        }
        Ok::<(), std::io::Error>(())
    })();
    let status = session.transport.status();
    if session.phase == ClientPhase::Complete {
        client.completed_passphrase = session.passphrase;
    }
    let nodes_changed = old_nodes.as_deref() != session.transport.nodes();
    let phase_changed = old_phase != session.phase;
    let cancelled = session.pending.as_ref().is_some_and(|pending| {
        let thread = system.kernel.thread(pending.thread);
        thread.status != ThreadStatus::WaitSync || thread.wait_objects.as_slice() != [pending.event]
    });
    let timeout = session.pending.as_ref().is_some_and(|pending| now >= pending.deadline);
    let completion = if result.is_err() || status == room::ClientStatus::Full || status == room::ClientStatus::Disconnected {
        Some(errors::NOT_CONNECTED.0)
    } else if timeout {
        Some(JOIN_TIMED_OUT)
    } else if matches!(status, room::ClientStatus::Connected(_)) && session.transport.nodes().is_some() {
        Some(0)
    } else {
        None
    };
    if let Err(error) = &result {
        log::error!("DLP room connection failed: {error}");
    }
    let event = client.event;
    let pending = if cancelled || completion.is_some() {
        session.pending.take()
    } else {
        None
    };
    if let Some(pending) = pending {
        complete_join(system, pending, completion.unwrap_or(errors::SESSION_CLOSED.0));
        system.kernel.signal_event(event);
    } else if nodes_changed || phase_changed {
        system.kernel.signal_event(event);
    }
    if cancelled || completion.is_some_and(|code| code != 0) || result.is_err()
        || status == room::ClientStatus::Disconnected
    {
        if let Err(error) = stop_session(system) {
            log::warn!("DLP room disconnect failed: {error}");
        }
    }
}

/// Poll active discovery independently of guest IPC so games can wait on events.
pub fn poll(system: &mut System) {
    let now = Instant::now();
    poll_host(system, now);
    poll_session(system, now);
    let Some(client) = system.services.dlp.client.as_mut() else {
        return;
    };
    let Some(scan) = client.scan.as_mut() else { return };
    if scan.failed {
        return;
    }
    let result = (|| {
        if now >= scan.next_query {
            scan.socket.broadcast_with_lobby(DLP_FILTER)?;
            scan.next_query = now + SCAN_INTERVAL;
        }
        let old_len = client.rooms.len();
        client
            .rooms
            .retain(|room| now.saturating_duration_since(room.seen) < ROOM_EXPIRY);
        if client.rooms.len() != old_len {
            client.next_room = 0;
            system.kernel.signal_event(client.event);
        }
        for network in scan.socket.poll(DLP_FILTER)? {
            if !matches_scan(&network, scan.title_filter, scan.mac_filter) {
                continue;
            }
            let mac = &network.network[..6];
            if let Some(existing) = client.rooms.iter_mut().find(|room| room_mac(room) == mac) {
                let changed = existing.network.network != network.network
                    || existing.network.room != network.room
                    || existing.network.lobby != network.lobby;
                existing.network = network;
                existing.seen = now;
                if changed {
                    system.kernel.signal_event(client.event);
                }
            } else if client.rooms.len() < client.max_rooms {
                client.rooms.push(ScannedRoom { network, seen: now });
                log::debug!("DLP discovery cached a matching room");
                system.kernel.signal_event(client.event);
            }
        }
        Ok::<(), std::io::Error>(())
    })();
    if let Err(error) = result {
        log::error!("DLP discovery failed: {error}");
        scan.failed = true;
        system.kernel.signal_event(client.event);
    }
}

pub fn handle_client(system: &mut System, buffer: &CommandBuffer, header: Header) -> bool {
    let command = header.command_id();
    log::trace!("dlp:FKCL command {command:#06x}");
    match command {
        0x0001 | 0x0011 => {
            let normal = if command == 0x0001 { 2 } else { 8 };
            if header != Header::new(command, normal, 3) || system.services.dlp.client.is_some() {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            }
            let max_beacons = buffer.get(&mut system.memory, 2);
            let (memory, event, _) = match shared_objects(system, buffer, normal) {
                Ok(objects) => objects,
                Err(error) => {
                    buffer.reply_error(&mut system.memory, command, error);
                    return true;
                }
            };
            if max_beacons == 0 || max_beacons > 64 {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            }
            let mut user_data = [0; 32];
            if command == 0x0011 {
                for (i, chunk) in user_data[8..].chunks_exact_mut(4).enumerate() {
                    chunk.copy_from_slice(&buffer.get(&mut system.memory, 3 + i as u32).to_le_bytes());
                }
            } else {
                for (chunk, unit) in user_data[8..28].chunks_exact_mut(2).zip(system.config.user_name.encode_utf16()) {
                    chunk.copy_from_slice(&unit.to_le_bytes());
                }
            }
            system.kernel.objects.add_ref(memory);
            system.kernel.objects.add_ref(event);
            system.services.dlp.client = Some(Client {
                memory,
                event,
                max_rooms: max_beacons as usize,
                rooms: Vec::new(),
                next_room: 0,
                unavailable_logged: false,
                scan: None,
                user_data,
                session: None,
                completed_passphrase: None,
            });
            buffer.reply(&mut system.memory, command, &[]);
            true
        }
        0x0002 if header == Header::new(command, 0, 0) => {
            if system.services.dlp.client.is_some() {
                if let Err(error) = stop_session(system) {
                    log::error!("DLP room disconnect failed: {error}");
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                    return true;
                }
                let client = system.services.dlp.client.take().unwrap();
                system.kernel.objects.release(client.memory);
                system.kernel.objects.release(client.event);
                buffer.reply(&mut system.memory, command, &[]);
            } else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
            }
            true
        }
        0x0004 if header == Header::new(command, 0, 0) => {
            if system.services.dlp.client.is_some() {
                buffer.reply(&mut system.memory, command, &[CHANNELS]);
            } else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
            }
            true
        }
        0x0005 if header == Header::new(command, 6, 0) => {
            let channel = buffer.get(&mut system.memory, 1) as u16;
            let title_filter =
                u64::from(buffer.get(&mut system.memory, 2)) | (u64::from(buffer.get(&mut system.memory, 3)) << 32);
            let mac_filter = mac_arg(system, buffer, 4);
            let Some(client) = system.services.dlp.client.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            if channel != CHANNELS as u16 || client.scan.is_some() || client.session.is_some() || client.completed_passphrase.is_some() {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            }
            let result = discovery::Client::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).and_then(|socket| {
                socket.broadcast_with_lobby(DLP_FILTER)?;
                Ok(socket)
            });
            match result {
                Ok(socket) => {
                    client.rooms.clear();
                    client.next_room = 0;
                    client.scan = Some(Scan {
                        socket,
                        next_query: Instant::now() + SCAN_INTERVAL,
                        title_filter,
                        mac_filter,
                        failed: false,
                    });
                    buffer.reply(&mut system.memory, command, &[]);
                }
                Err(error) => {
                    log::error!("DLP discovery could not start: {error}");
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                }
            }
            true
        }
        0x0006 if header == Header::new(command, 0, 0) => {
            let Some(client) = system.services.dlp.client.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            if client.scan.take().is_none() {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
            } else {
                buffer.reply(&mut system.memory, command, &[]);
            }
            true
        }
        0x0007 if header == Header::new(command, 2, 0) => {
            let mac = mac_arg(system, buffer, 1);
            let Some(client) = system.services.dlp.client.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            let Some(room) = client.rooms.iter().find(|room| room_mac(room) == mac) else {
                buffer.reply_error(&mut system.memory, command, NO_DATA);
                return true;
            };
            if let Some(data) = server_bytes(room) {
                write_static_reply(system, buffer, command, &data);
            } else {
                if !client.unavailable_logged {
                    log::warn!("DLP server information is unavailable for an incomplete room");
                    client.unavailable_logged = true;
                }
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            }
            true
        }
        0x0008 if header == Header::new(command, 4, 0) => {
            let mac = mac_arg(system, buffer, 1);
            let title_id =
                u64::from(buffer.get(&mut system.memory, 3)) | (u64::from(buffer.get(&mut system.memory, 4)) << 32);
            let Some(client) = system.services.dlp.client.as_ref() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            let Some(room) = client.rooms.iter().find(|room| room_mac(room) == mac) else {
                buffer.reply_error(&mut system.memory, command, NO_DATA);
                return true;
            };
            if room
                .network
                .lobby
                .as_ref()
                .is_none_or(|lobby| lobby.title_id != title_id)
            {
                buffer.reply_error(&mut system.memory, command, NO_DATA);
                return true;
            }
            let data = title_bytes(room).expect("only complete lobbies are cached");
            write_static_reply(system, buffer, command, data.as_slice());
            true
        }
        0x0009 if header == Header::new(command, 1, 0) => {
            let reset = buffer.get(&mut system.memory, 1) as u8 == 1;
            let Some(client) = system.services.dlp.client.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            if reset {
                client.next_room = 0;
            }
            let Some(room) = client.rooms.get(client.next_room) else {
                let code = if client.scan.as_ref().is_some_and(|scan| scan.failed) {
                    errors::NOT_CONNECTED.0
                } else {
                    NO_DATA
                };
                buffer.reply_error(&mut system.memory, command, code);
                return true;
            };
            let data = title_bytes(room).expect("only complete lobbies are cached");
            if write_static_reply(system, buffer, command, data.as_slice()) {
                system.services.dlp.client.as_mut().unwrap().next_room += 1;
            }
            true
        }
        0x000A if header == Header::new(command, 2, 0) => {
            let mac = mac_arg(system, buffer, 1);
            let Some(client) = system.services.dlp.client.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            if let Some(index) = client.rooms.iter().position(|room| room_mac(room) == mac) {
                client.rooms.remove(index);
                if index < client.next_room {
                    client.next_room -= 1;
                }
                buffer.reply(&mut system.memory, command, &[]);
            } else {
                buffer.reply_error(&mut system.memory, command, NO_DATA);
            }
            true
        }
        0x000B if header == Header::new(command, 4, 0) => {
            let mac = mac_arg(system, buffer, 1);
            let title_id = u64::from(buffer.get(&mut system.memory, 3))
                | (u64::from(buffer.get(&mut system.memory, 4)) << 32);
            let Some(thread) = system.kernel.current_thread else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            let Some(client) = system.services.dlp.client.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            if client.scan.is_some() || client.session.is_some() || client.completed_passphrase.is_some() {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            }
            let Some(room) = client.rooms.iter().find(|room| room_mac(room) == mac
                && room.network.lobby.as_ref().is_some_and(|lobby| lobby.title_id == title_id)) else {
                buffer.reply_error(&mut system.memory, command, NO_DATA);
                return true;
            };
            let now = Instant::now();
            let transport = match room::Client::connect_with_identity(
                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
                &room.network,
                now,
                client.user_data,
            ) {
                Ok(transport) => transport,
                Err(error) => {
                    log::error!("DLP room connection could not start: {error}");
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                    return true;
                }
            };
            let event = system.kernel.objects.insert(KObject::Event(Event::new(ResetType::OneShot, "DLP join reply")));
            system.kernel.objects.add_ref(event);
            system.kernel.begin_wait(vec![event], false, None, system.cpu.cycles);
            client.session = Some(ClientSession {
                transport,
                pending: Some(PendingJoin { thread, event, deadline: now + JOIN_TIMEOUT }),
                phase: ClientPhase::Joined,
                passphrase: None,
            });
            true
        }
        0x000C if header == Header::new(command, 0, 0) => {
            let Some(client) = system.services.dlp.client.as_ref() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            if client.scan.as_ref().is_some_and(|scan| scan.failed) {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                let state = match client.session.as_ref().map(|session| session.transport.status()) {
                    Some(room::ClientStatus::Connected(node)) => {
                        let phase = client.session.as_ref().unwrap().phase;
                        let state = match phase {
                            ClientPhase::Joined => 5,
                            ClientPhase::WaitingForServer => 7,
                            ClientPhase::Complete => 9,
                        };
                        (state << 24) | (1 << 16) | u32::from(node)
                    }
                    Some(room::ClientStatus::Joining) => 5 << 24,
                    _ if client.completed_passphrase.is_some() => 9 << 24,
                    _ if client.scan.is_some() => 2 << 24,
                    _ => 1 << 24,
                };
                buffer.reply(&mut system.memory, command, &[state, 0, 0, 0, 0]);
            }
            true
        }
        0x000D if header == Header::new(command, 1, 0) => {
            let capacity = buffer.get(&mut system.memory, 1) as u16 as usize;
            let Some(nodes) = system.services.dlp.client.as_ref()
                .and_then(|client| client.session.as_ref())
                .and_then(|session| session.transport.nodes()) else {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                return true;
            };
            if capacity > discovery::MAX_NODES {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            }
            let count = nodes.len() as u32;
            let mut data = vec![0; capacity * 2];
            for (output, node) in data.chunks_exact_mut(2).zip(nodes) {
                output.copy_from_slice(&node.id.to_le_bytes());
            }
            write_static_reply_values(system, buffer, command, &[count], &data);
            true
        }
        0x000E if header == Header::new(command, 1, 0) => {
            let id = buffer.get(&mut system.memory, 1) as u16;
            let Some(node) = system.services.dlp.client.as_ref()
                .and_then(|client| client.session.as_ref())
                .and_then(|session| session.transport.nodes())
                .and_then(|nodes| nodes.iter().find(|node| node.id == id)) else {
                buffer.reply_error(&mut system.memory, command, NO_DATA);
                return true;
            };
            let data = node_bytes(node);
            let words: Vec<u32> = data.chunks_exact(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())).collect();
            buffer.reply(&mut system.memory, command, &words);
            true
        }
        0x000F if header == Header::new(command, 0, 0) => {
            let Some(passphrase) = system.services.dlp.client.as_ref()
                .and_then(|client| client.completed_passphrase) else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            let mut padded = [0; 12];
            padded[..9].copy_from_slice(&passphrase);
            let words: Vec<u32> = padded.chunks_exact(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())).collect();
            buffer.reply(&mut system.memory, command, &words);
            true
        }
        0x0010 if header == Header::new(command, 0, 0) => {
            if system.services.dlp.client.is_none() {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
            } else if let Err(error) = stop_session(system) {
                log::error!("DLP room disconnect failed: {error}");
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                system.services.dlp.client.as_mut().unwrap().completed_passphrase = None;
                buffer.reply(&mut system.memory, command, &[]);
            }
            true
        }
        _ => false,
    }
}

pub fn handle(system: &mut System, buffer: &CommandBuffer, header: Header) -> bool {
    let command = header.command_id();
    log::trace!("dlp:SRVR command {command:#06x}");
    match command {
        0x0001 | 0x000F => {
            let normal = if command == 0x0001 { 6 } else { 12 };
            if header != Header::new(command, normal, 3) || system.services.dlp.server.is_some() {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            }
            let max_clients = buffer.get(&mut system.memory, 2) as u8;
            let child_index = buffer.get(&mut system.memory, 4) as u8;
            let child_title_id =
                0x0004_0001_0000_0000 | (system.kernel.program_id & 0xFFFF_FF00) | u64::from(child_index);
            let mut username = [0; 24];
            if command == 0x000F {
                for (i, chunk) in username.chunks_exact_mut(4).enumerate() {
                    chunk.copy_from_slice(&buffer.get(&mut system.memory, 7 + i as u32).to_le_bytes());
                }
            } else {
                for (chunk, unit) in username.chunks_exact_mut(2).zip(system.config.user_name.encode_utf16()) {
                    chunk.copy_from_slice(&unit.to_le_bytes());
                }
            }
            let (memory, event, size) = match shared_objects(system, buffer, normal) {
                Ok(objects) => objects,
                Err(error) => {
                    buffer.reply_error(&mut system.memory, command, error);
                    return true;
                }
            };
            log::debug!("dlp:SRVR initialize size={size:#x} clients={max_clients}");
            if !(1..=15).contains(&max_clients) {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            }
            system.kernel.objects.add_ref(memory);
            system.kernel.objects.add_ref(event);
            system.services.dlp.server = Some(Server {
                memory,
                event,
                max_clients,
                child_title_id,
                username,
                lobby: None,
                host: None,
                nodes: Vec::new(),
                phase: ServerPhase::Initialized,
                pending: Vec::new(),
                passphrase: [0; 9],
                next_control: Instant::now(),
                control_deadline: Instant::now(),
            });
            buffer.reply(&mut system.memory, command, &[]);
            true
        }
        0x0002 if header == Header::new(command, 0, 0) => {
            if let Some(mut server) = system.services.dlp.server.take() {
                let result = stop_host(&mut server);
                system.kernel.objects.release(server.memory);
                system.kernel.objects.release(server.event);
                if let Err(error) = result {
                    log::error!("DLP host shutdown failed: {error}");
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                } else {
                    buffer.reply(&mut system.memory, command, &[]);
                }
            } else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
            }
            true
        }
        0x0003 if header == Header::new(command, 0, 0) => {
            buffer.reply(
                &mut system.memory,
                command,
                &[system.services.dlp.server.as_ref().map_or(0, |server| server.phase.state())],
            );
            true
        }
        0x0005 if header == Header::new(command, 2, 0) => {
            let manual_accept = buffer.get(&mut system.memory, 1) != 0;
            let channel = buffer.get(&mut system.memory, 2) as u8;
            let Some(server) = system.services.dlp.server.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            if !matches!(channel, 0 | 1 | 6 | 11) || server.host.is_some() {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            }
            if manual_accept {
                log::warn!("DLP manual client acceptance is not implemented");
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                return true;
            }
            let metadata = system
                .title
                .as_ref()
                .ok_or_else(|| "no cartridge loaded".to_owned())
                .and_then(|title| {
                    zakuro_fs::dlp::child_metadata(title.image().data(), server.child_title_id)
                        .map_err(|error| error.to_string())
                })
                .and_then(|child| {
                    title_info(
                        child.icon,
                        server.child_title_id,
                        child.cia_size,
                        system.config.language,
                        server.username,
                    )
                    .map_err(str::to_owned)
                });
            match metadata {
                Ok(mut lobby) => {
                    log::info!("DLP lobby metadata ready for {:016X}, maximum {} clients, channel {channel}, manual accept {manual_accept}",
                        server.child_title_id, server.max_clients);
                    let mut user_data = [0; 32];
                    user_data[8..].copy_from_slice(&server.username);
                    lobby.nodes.push(discovery::NodeInfo { id: 1, user_data });
                    let session = std::collections::hash_map::RandomState::new().build_hasher().finish() | 1;
                    let mut network = [0; discovery::NETWORK_SIZE];
                    network[..6].copy_from_slice(&system.services.uds.mac);
                    network[6] = if channel == 0 { 11 } else { channel };
                    network[8] = 1;
                    network[0x0c..0x0f].copy_from_slice(&[0x00, 0x1f, 0x32]);
                    network[0x0f] = 0x15;
                    network[0x10..0x14].copy_from_slice(&DLP_FILTER.wlan_comm_id.to_be_bytes());
                    network[0x14] = DLP_FILTER.id;
                    network[0x18..0x1c].copy_from_slice(&(session as u32).to_be_bytes());
                    network[0x1d] = server.max_clients + 1;
                    let result = room::Host::bind(
                        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, discovery::PORT),
                        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
                        network,
                        session,
                    ).and_then(|mut host| {
                        host.set_lobby(lobby.clone())?;
                        Ok(host)
                    });
                    match result {
                        Ok(host) => {
                            server.lobby = Some(lobby);
                            server.host = Some(host);
                            server.phase = ServerPhase::Accepting;
                            system.kernel.signal_event(server.event);
                            buffer.reply(&mut system.memory, command, &[]);
                        }
                        Err(error) => {
                            log::error!("DLP host could not start: {error}");
                            buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                        }
                    }
                }
                Err(error) => {
                    log::error!("DLP lobby metadata unavailable: {error}");
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                }
            }
            true
        }
        0x0006 if header == Header::new(command, 0, 0) => {
            let Some(server) = system.services.dlp.server.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            if server.host.is_none() {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
            } else if let Err(error) = stop_host(server) {
                log::error!("DLP host shutdown failed: {error}");
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                system.kernel.signal_event(server.event);
                buffer.reply(&mut system.memory, command, &[]);
            }
            true
        }
        0x0007 if header == Header::new(command, 0, 0) => {
            let Some(server) = system.services.dlp.server.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            let Some(host) = server.host.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            if server.phase != ServerPhase::Accepting || server.nodes.is_empty()
                || host.peer_count() != server.nodes.len()
            {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            }
            host.set_accepting(false);
            server.pending = server.nodes.iter().map(|node| node.id).collect();
            server.phase = ServerPhase::Distributing;
            server.next_control = Instant::now();
            server.control_deadline = server.next_control + CONTROL_TIMEOUT;
            system.kernel.signal_event(server.event);
            buffer.reply(&mut system.memory, command, &[]);
            true
        }
        0x0008 if header == Header::new(command, 3, 0) => {
            let mut passphrase = [0; 12];
            for (index, word) in passphrase.chunks_exact_mut(4).enumerate() {
                word.copy_from_slice(&buffer.get(&mut system.memory, 1 + index as u32).to_le_bytes());
            }
            let Some(server) = system.services.dlp.server.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            if server.phase != ServerPhase::AwaitPassphrase || server.nodes.is_empty() {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            }
            server.passphrase.copy_from_slice(&passphrase[..9]);
            server.pending = server.nodes.iter().map(|node| node.id).collect();
            server.phase = ServerPhase::SendingPassphrase;
            server.next_control = Instant::now();
            server.control_deadline = server.next_control + CONTROL_TIMEOUT;
            system.kernel.signal_event(server.event);
            buffer.reply(&mut system.memory, command, &[]);
            true
        }
        0x000A if header == Header::new(command, 1, 0) => {
            let node = buffer.get(&mut system.memory, 1) as u16;
            let Some(server) = system.services.dlp.server.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            let Some(host) = server.host.as_mut() else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            match host.disconnect(node) {
                Ok(true) => {
                    server.nodes.retain(|entry| entry.id != node);
                    system.kernel.signal_event(server.event);
                    buffer.reply(&mut system.memory, command, &[]);
                }
                Ok(false) => buffer.reply_error(&mut system.memory, command, NO_DATA),
                Err(error) => {
                    log::error!("DLP client disconnect failed: {error}");
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                }
            }
            true
        }
        0x000B if header == Header::new(command, 1, 2) => {
            let capacity = buffer.get(&mut system.memory, 1) as usize;
            let descriptor = buffer.get(&mut system.memory, 2);
            let ptr = buffer.get(&mut system.memory, 3);
            let Some(server) = system.services.dlp.server.as_ref().filter(|server| server.host.is_some()) else {
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            };
            let bytes: Vec<u8> = server.nodes.iter().take(capacity).flat_map(|node| node.id.to_le_bytes()).collect();
            if !matches!(Descriptor::parse(descriptor), Descriptor::MappedBuffer { size, permission: 0xC } if size as usize >= bytes.len())
                || (!bytes.is_empty() && (ptr == 0 || ptr.checked_add(bytes.len() as u32).is_none()
                    || !system.memory.write_bytes_quiet(ptr, &bytes)))
            {
                log::warn!("DLP connecting-clients output buffer is invalid");
                buffer.reply_error(&mut system.memory, command, INVALID_STATE);
                return true;
            }
            let count = server.nodes.len() as u32;
            buffer.set(&mut system.memory, 0, Header::new(command, 2, 2).0);
            buffer.set(&mut system.memory, 1, 0);
            buffer.set(&mut system.memory, 2, count);
            buffer.set(&mut system.memory, 3, descriptor);
            buffer.set(&mut system.memory, 4, ptr);
            true
        }
        0x000C | 0x000D if header == Header::new(command, 1, 0) => {
            let id = buffer.get(&mut system.memory, 1) as u16;
            let Some(node) = system.services.dlp.server.as_ref()
                .and_then(|server| server.nodes.iter().find(|node| node.id == id)) else {
                buffer.reply_error(&mut system.memory, command, NO_DATA);
                return true;
            };
            if command == 0x000C {
                let data = node_bytes(node);
                let words: Vec<u32> = data.chunks_exact(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())).collect();
                buffer.reply(&mut system.memory, command, &words);
            } else {
                let server = system.services.dlp.server.as_ref().unwrap();
                let state = match server.phase {
                    ServerPhase::Distributing if server.pending.contains(&id) => 6,
                    ServerPhase::AwaitPassphrase | ServerPhase::SendingPassphrase => 7,
                    ServerPhase::Complete => 9,
                    _ => 5,
                };
                buffer.reply(&mut system.memory, command, &[(state << 24) | (1 << 16) | u32::from(id), 0, 0]);
            }
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::object::SharedMemory;
    use crate::kernel::sync::ResetType;
    use crate::services::tests::system_with_thread;
    use crate::services::{handle_request, Target};

    fn request(system: &mut System, buffer: &CommandBuffer, header: Header) {
        buffer.set(&mut system.memory, 0, header.0);
        handle_request(system, Target::service("dlp:SRVR".into(), 0));
    }

    fn client_request(system: &mut System, buffer: &CommandBuffer, header: Header) {
        buffer.set(&mut system.memory, 0, header.0);
        handle_request(system, Target::service("dlp:FKCL".into(), 0));
    }

    fn join_fixture() -> (System, CommandBuffer, room::Host) {
        let (mut system, buffer) = system_with_thread();
        system.services.uds.enabled = true;
        let thread = system.kernel.current_thread.unwrap();
        system.kernel.thread_mut(thread).status = ThreadStatus::Running;
        let memory = system.kernel.objects.insert(KObject::SharedMemory(SharedMemory {
            name: "DLP client".into(),
            address: 0,
            size: 0x1000,
            paddr: 0,
            mapped_at: None,
        }));
        let memory_handle = system.kernel.handles.create(&mut system.kernel.objects, memory, "DLP client");
        let (_, event_handle) = system.kernel.create_event(ResetType::OneShot, "DLP client");
        buffer.set(&mut system.memory, 1, 0x1000);
        buffer.set(&mut system.memory, 2, 4);
        for index in 0..6 {
            buffer.set(&mut system.memory, 3 + index, 0x1122_3300 + index);
        }
        buffer.set(&mut system.memory, 9, Descriptor::handles(2));
        buffer.set(&mut system.memory, 10, memory_handle);
        buffer.set(&mut system.memory, 11, event_handle);
        client_request(&mut system, &buffer, Header::new(0x0011, 8, 3));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);

        let mut network = [0; discovery::NETWORK_SIZE];
        network[..6].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        network[8] = 1;
        network[0x1c] = 1;
        network[0x1d] = 2;
        network[0x10..0x14].copy_from_slice(&DLP_FILTER.wlan_comm_id.to_be_bytes());
        network[0x14] = DLP_FILTER.id;
        let loopback = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut host = room::Host::bind(loopback, loopback, network, 7).unwrap();
        host.set_lobby(discovery::LobbyMetadata {
            title_id: 0x0004_0001_0003_0800,
            username: [0; 24],
            title_info: Box::new([0; discovery::TITLE_INFO_SIZE]),
            nodes: vec![discovery::NodeInfo { id: 1, user_data: [0; 32] }],
        }).unwrap();
        system.services.dlp.client.as_mut().unwrap().rooms.push(ScannedRoom {
            network: discovery::DiscoveredNetwork {
                address: host.discovery_addr().unwrap(),
                network,
                room: Some(discovery::RoomEndpoint { port: host.session_addr().unwrap().port(), session: 7 }),
                lobby: Some(discovery::LobbyMetadata {
                    title_id: 0x0004_0001_0003_0800,
                    username: [0; 24],
                    title_info: Box::new([0; discovery::TITLE_INFO_SIZE]),
                    nodes: vec![discovery::NodeInfo { id: 1, user_data: [0; 32] }],
                }),
            },
            seen: Instant::now(),
        });
        (system, buffer, host)
    }

    fn start_join(system: &mut System, buffer: &CommandBuffer) {
        buffer.set(&mut system.memory, 1, 0x0302_0102);
        buffer.set(&mut system.memory, 2, 0x0504);
        buffer.set(&mut system.memory, 3, 0x30800);
        buffer.set(&mut system.memory, 4, 0x0004_0001);
        client_request(system, buffer, Header::new(11, 4, 0));
    }

    #[test]
    fn fake_session_waits_for_a_real_room_acknowledgment() {
        let (mut system, buffer, mut host) = join_fixture();
        let thread = system.kernel.current_thread.unwrap();
        start_join(&mut system, &buffer);
        assert_eq!(system.kernel.thread(thread).status, ThreadStatus::WaitSync);
        assert_eq!(buffer.header(&mut system.memory), Header::new(11, 4, 0));
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            host.poll(Instant::now()).unwrap();
            poll(&mut system);
            if system.services.dlp.client.as_ref().unwrap().session.as_ref().unwrap().pending.is_none() {
                break;
            }
            assert!(Instant::now() < until, "room join timed out");
        }
        assert_eq!(host.peer_count(), 1);
        assert_eq!(buffer.header(&mut system.memory), Header::new(11, 1, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        system.reschedule();
        assert_eq!(system.kernel.thread(thread).status, ThreadStatus::Running);
        client_request(&mut system, &buffer, Header::new(12, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 2), (5 << 24) | (1 << 16) | 2);
        client_request(&mut system, &buffer, Header::new(16, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        host.poll(Instant::now()).unwrap();
        assert_eq!(host.peer_count(), 0);
    }

    #[test]
    fn fake_session_timeout_and_cancellation_wake_the_waiter() {
        let (mut system, buffer, _host) = join_fixture();
        let thread = system.kernel.current_thread.unwrap();
        start_join(&mut system, &buffer);
        let pending = system.services.dlp.client.as_ref().unwrap().session.as_ref().unwrap().pending.as_ref().unwrap();
        let event = pending.event;
        let deadline = pending.deadline;
        poll_session(&mut system, deadline);
        assert_eq!(buffer.get(&mut system.memory, 1), JOIN_TIMED_OUT);
        assert!(system.services.dlp.client.as_ref().unwrap().session.is_none());
        system.reschedule();
        assert_eq!(system.kernel.thread(thread).status, ThreadStatus::Running);
        assert!(system.kernel.objects.get(event).is_none());

        start_join(&mut system, &buffer);
        let second = system.kernel.create_thread("cancel", 0, 0, 0, 0x30, 0);
        system.map_tls_page(second);
        system.kernel.current_thread = Some(second);
        system.kernel.thread_mut(second).status = ThreadStatus::Running;
        let other_buffer = CommandBuffer::new(system.kernel.thread(second).tls);
        client_request(&mut system, &other_buffer, Header::new(16, 0, 0));
        assert_eq!(other_buffer.get(&mut system.memory, 1), 0);
        assert_eq!(buffer.get(&mut system.memory, 1), errors::SESSION_CLOSED.0);
        system.reschedule();
        assert!(system.kernel.thread(thread).is_runnable());
    }

    #[test]
    fn abandoned_join_does_not_write_to_reused_thread_tls() {
        let (mut system, buffer, _host) = join_fixture();
        let thread = system.kernel.current_thread.unwrap();
        start_join(&mut system, &buffer);
        let event = system.services.dlp.client.as_ref().unwrap().session.as_ref().unwrap().pending.as_ref().unwrap().event;
        let tls = system.kernel.thread(thread).tls;
        system.kernel.end_thread(thread);
        let replacement = system.kernel.create_thread("replacement", 0, 0, 0, 0x30, 0);
        assert_eq!(system.kernel.thread(replacement).tls, tls);
        let replacement_buffer = CommandBuffer::new(tls);
        replacement_buffer.set(&mut system.memory, 0, 0x1234_5678);
        poll_session(&mut system, Instant::now());
        assert_eq!(replacement_buffer.get(&mut system.memory, 0), 0x1234_5678);
        assert!(system.kernel.objects.get(event).is_none());
        assert!(system.services.dlp.client.as_ref().unwrap().session.is_none());
    }

    #[test]
    fn two_cartridge_sessions_exchange_membership_and_passphrase() {
        let (mut client, client_buffer, host) = join_fixture();
        let (mut server, server_buffer) = system_with_thread();
        server.services.uds.enabled = true;
        let memory = server.kernel.objects.insert(KObject::SharedMemory(SharedMemory {
            name: "DLP host".into(),
            address: 0,
            size: 0x1000,
            paddr: 0,
            mapped_at: None,
        }));
        let memory_handle = server.kernel.handles.create(&mut server.kernel.objects, memory, "DLP host");
        let (_, event_handle) = server.kernel.create_event(ResetType::OneShot, "DLP host");
        server_buffer.set(&mut server.memory, 1, 0x1000);
        server_buffer.set(&mut server.memory, 2, 1);
        server_buffer.set(&mut server.memory, 7, Descriptor::handles(2));
        server_buffer.set(&mut server.memory, 8, memory_handle);
        server_buffer.set(&mut server.memory, 9, event_handle);
        request(&mut server, &server_buffer, Header::new(1, 6, 3));
        assert_eq!(server_buffer.get(&mut server.memory, 1), 0);
        let state = server.services.dlp.server.as_mut().unwrap();
        state.host = Some(host);
        state.phase = ServerPhase::Accepting;
        start_join(&mut client, &client_buffer);
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            poll(&mut server);
            poll(&mut client);
            if client.services.dlp.client.as_ref().unwrap().session.as_ref().unwrap().pending.is_none() {
                break;
            }
            assert!(Instant::now() < until, "DLP join timed out");
        }
        client.reschedule();
        assert_eq!(server.services.dlp.server.as_ref().unwrap().nodes.len(), 1);
        let nodes = client.services.dlp.client.as_ref().unwrap().session.as_ref().unwrap().transport.nodes().unwrap();
        assert_eq!(nodes.iter().map(|node| node.id).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(&nodes[1].user_data[8..12], &0x1122_3300u32.to_le_bytes());

        request(&mut server, &server_buffer, Header::new(7, 0, 0));
        assert_eq!(server_buffer.get(&mut server.memory, 1), 0);
        assert_eq!(server.services.dlp.server.as_ref().unwrap().phase.state(), 6);
        poll(&mut server);
        server.services.dlp.server.as_mut().unwrap().next_control = Instant::now();
        poll(&mut server);
        loop {
            poll(&mut server);
            poll(&mut client);
            if server.services.dlp.server.as_ref().unwrap().phase == ServerPhase::AwaitPassphrase {
                break;
            }
            assert!(Instant::now() < until, "DLP distribution acknowledgment timed out");
        }
        client_request(&mut client, &client_buffer, Header::new(12, 0, 0));
        assert_eq!(client_buffer.get(&mut client.memory, 2) >> 24, 7);
        server_buffer.set(&mut server.memory, 1, 0x3433_3231);
        server_buffer.set(&mut server.memory, 2, 0x3837_3635);
        server_buffer.set(&mut server.memory, 3, 0x39);
        request(&mut server, &server_buffer, Header::new(8, 3, 0));
        assert_eq!(server_buffer.get(&mut server.memory, 1), 0);
        loop {
            poll(&mut server);
            poll(&mut client);
            if server.services.dlp.server.as_ref().unwrap().phase == ServerPhase::Complete {
                break;
            }
            assert!(Instant::now() < until, "DLP passphrase acknowledgment timed out");
        }
        server.services.dlp.server.as_mut().unwrap().host.as_mut().unwrap()
            .send(2, CONTROL_CHANNEL, &control(PASSPHRASE, b"123456789")).unwrap();
        server.services.dlp.server.as_mut().unwrap().host.as_mut().unwrap()
            .send(2, CONTROL_CHANNEL, &control(PASSPHRASE, b"987654321")).unwrap();
        poll(&mut client);
        poll(&mut server);
        assert_eq!(server.services.dlp.server.as_ref().unwrap().phase.state(), 9);
        request(&mut server, &server_buffer, Header::new(6, 0, 0));
        assert_eq!(server_buffer.get(&mut server.memory, 1), 0);
        poll(&mut client);
        client_request(&mut client, &client_buffer, Header::new(12, 0, 0));
        assert_eq!(client_buffer.get(&mut client.memory, 2) >> 24, 9);
        client_request(&mut client, &client_buffer, Header::new(15, 0, 0));
        assert_eq!(client_buffer.get(&mut client.memory, 1), 0);
        assert_eq!(client_buffer.get(&mut client.memory, 2), 0x3433_3231);
        assert_eq!(client_buffer.get(&mut client.memory, 3), 0x3837_3635);
        assert_eq!(client_buffer.get(&mut client.memory, 4), 0x39);
        client_request(&mut client, &client_buffer, Header::new(16, 0, 0));
        client_request(&mut client, &client_buffer, Header::new(15, 0, 0));
        assert_eq!(client_buffer.get(&mut client.memory, 1), INVALID_STATE);

        let (_, _, host) = join_fixture();
        let state = server.services.dlp.server.as_mut().unwrap();
        state.host = Some(host);
        state.phase = ServerPhase::Distributing;
        state.pending = vec![2];
        state.control_deadline = Instant::now() - Duration::from_secs(1);
        poll(&mut server);
        let state = server.services.dlp.server.as_ref().unwrap();
        assert!(state.host.is_none());
        assert_eq!(state.phase.state(), 1);
        assert!(state.pending.is_empty());
    }

    #[test]
    fn scan_filters_reject_mismatched_and_incomplete_rooms() {
        let title = 0x0004_0001_0003_0800;
        let mac = [2, 1, 2, 3, 4, 5];
        let mut network = [0; discovery::NETWORK_SIZE];
        network[..6].copy_from_slice(&mac);
        let mut info = Box::new([0; discovery::TITLE_INFO_SIZE]);
        info[..4].copy_from_slice(&0x308u32.to_le_bytes());
        let mut found = discovery::DiscoveredNetwork {
            address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234).into(),
            network,
            room: Some(discovery::RoomEndpoint { port: 4321, session: 1 }),
            lobby: Some(discovery::LobbyMetadata {
                title_id: title,
                username: [0; 24],
                title_info: info,
                nodes: Vec::new(),
            }),
        };
        assert!(matches_scan(&found, title, mac));
        assert!(matches_scan(&found, 0, [0xff; 6]));
        assert!(!matches_scan(&found, title + 1, mac));
        assert!(!matches_scan(&found, title, [2, 1, 2, 3, 4, 6]));
        found.lobby.as_mut().unwrap().title_info[0] ^= 1;
        assert!(!matches_scan(&found, title, mac));
        found.lobby.as_mut().unwrap().title_info[0] ^= 1;
        found.network[0] = 1;
        assert!(!matches_scan(&found, title, [0; 6]));
        found.network[0] = 2;
        found.room = None;
        assert!(!matches_scan(&found, title, mac));
    }

    #[test]
    fn server_info_requires_complete_consistent_nodes() {
        let mut network = [0; discovery::NETWORK_SIZE];
        network[..6].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        network[0x1c] = 2;
        network[0x1d] = 3;
        let mut room = ScannedRoom {
            network: discovery::DiscoveredNetwork {
                address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234).into(),
                network,
                room: Some(discovery::RoomEndpoint { port: 4321, session: 1 }),
                lobby: Some(discovery::LobbyMetadata {
                    title_id: 0,
                    username: [0; 24],
                    title_info: Box::new([0; discovery::TITLE_INFO_SIZE]),
                    nodes: vec![
                        discovery::NodeInfo { id: 1, user_data: [11; 32] },
                        discovery::NodeInfo { id: 3, user_data: [22; 32] },
                    ],
                }),
            },
            seen: Instant::now(),
        };
        let info = server_bytes(&room).unwrap();
        assert_eq!(&info[8..10], &[3, 2]);
        assert_eq!(&info[0x60..0x68], &[22; 8]);
        assert_eq!(&info[0x6c..0x80], &[22; 20]);
        assert_eq!(&info[0x84..0x88], &3u32.to_le_bytes());
        assert!(info[0x38..0x60].iter().all(|byte| *byte == 0));
        room.network.lobby.as_mut().unwrap().nodes[1].id = 1;
        assert!(server_bytes(&room).is_none());
        room.network.lobby.as_mut().unwrap().nodes[1].id = 4;
        assert!(server_bytes(&room).is_none());
        room.network.lobby.as_mut().unwrap().nodes.pop();
        assert!(server_bytes(&room).is_none());
    }

    #[test]
    fn child_metadata_populates_lobby_title_info() {
        let mut icon = vec![0; 0x36C0];
        icon[..4].copy_from_slice(b"SMDH");
        icon[8 + 0x200] = b'A';
        icon[8 + 0x200 + 0x80] = b'B';
        icon[0x2008] = 0x80;
        icon[0x24C0] = 0x12;
        icon[0x36BF] = 0x34;
        let info = title_info(&icon, 0x0004_0001_0003_0800, 0x1234, 1, [0; 24])
            .unwrap()
            .title_info;
        assert_eq!(&info[..4], &0x308u32.to_le_bytes());
        assert_eq!(info[0x10], 0x80);
        assert_eq!(info[0x20], b'A');
        assert_eq!(info[0xA0], b'B');
        assert_eq!(info[0x1A0], 0x12);
        assert_eq!(info[0x139F], 0x34);
        assert_eq!(&info[0x13A0..0x13A4], &0x1234u32.to_le_bytes());
        assert!(title_info(&icon[..100], 0, 0, 1, [0; 24]).is_err());
        assert!(title_info(&icon, 0, 0, 12, [0; 24]).is_err());
        icon[0] = 0;
        assert!(title_info(&icon, 0, 0, 1, [0; 24]).is_err());
    }

    #[test]
    fn fake_client_scans_and_retains_handles_until_finalized() {
        let (mut system, buffer) = system_with_thread();
        system.services.uds.enabled = true;
        let memory = system.kernel.objects.insert(KObject::SharedMemory(SharedMemory {
            name: "DLP client".into(),
            address: 0,
            size: 0x1000,
            paddr: 0,
            mapped_at: None,
        }));
        let memory_handle = system
            .kernel
            .handles
            .create(&mut system.kernel.objects, memory, "DLP client");
        let (event, event_handle) = system.kernel.create_event(ResetType::OneShot, "DLP client");
        buffer.set(&mut system.memory, 1, 0x1000);
        buffer.set(&mut system.memory, 2, 4);
        buffer.set(&mut system.memory, 9, Descriptor::handles(2));
        buffer.set(&mut system.memory, 10, memory_handle);
        buffer.set(&mut system.memory, 11, event_handle);
        client_request(&mut system, &buffer, Header::new(0x0011, 8, 3));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert!(system.kernel.handles.close(&mut system.kernel.objects, memory_handle));
        assert!(system.kernel.handles.close(&mut system.kernel.objects, event_handle));
        assert!(system.kernel.objects.get(memory).is_some());
        assert!(system.kernel.objects.get(event).is_some());
        client_request(&mut system, &buffer, Header::new(0x000C, 0, 0));
        assert_eq!(buffer.header(&mut system.memory), Header::new(0x000C, 6, 0));
        assert_eq!(buffer.get(&mut system.memory, 2), 1 << 24);
        client_request(&mut system, &buffer, Header::new(4, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 2), CHANNELS);
        buffer.set(&mut system.memory, 1, CHANNELS);
        for word in 2..=6 {
            buffer.set(&mut system.memory, word, 0);
        }
        client_request(&mut system, &buffer, Header::new(5, 6, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        buffer.set(&mut system.memory, 1, CHANNELS);
        client_request(&mut system, &buffer, Header::new(5, 6, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), INVALID_STATE);
        client_request(&mut system, &buffer, Header::new(0x000C, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 2), 2 << 24);
        client_request(&mut system, &buffer, Header::new(9, 1, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), NO_DATA);

        let mut network = [0; discovery::NETWORK_SIZE];
        network[..6].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        network[0x08] = 1;
        network[0x10..0x14].copy_from_slice(&DLP_FILTER.wlan_comm_id.to_be_bytes());
        network[0x14] = DLP_FILTER.id;
        network[0x1d] = 2;
        let mut host = crate::services::uds::room::Host::bind(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            network,
            1,
        )
        .unwrap();
        let mut info = Box::new([0; discovery::TITLE_INFO_SIZE]);
        info[..4].copy_from_slice(&0x308u32.to_le_bytes());
        host.set_lobby(discovery::LobbyMetadata {
            title_id: 0x0004_0001_0003_0800,
            username: [0; 24],
            title_info: info,
            nodes: vec![discovery::NodeInfo { id: 1, user_data: [0x42; 32] }],
        }).unwrap();
        let std::net::SocketAddr::V4(address) = host.discovery_addr().unwrap() else {
            panic!("expected IPv4")
        };
        system
            .services
            .dlp
            .client
            .as_ref()
            .unwrap()
            .scan
            .as_ref()
            .unwrap()
            .socket
            .query_with_lobby(address, DLP_FILTER)
            .unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            host.poll(Instant::now()).unwrap();
            poll(&mut system);
            if !system.services.dlp.client.as_ref().unwrap().rooms.is_empty() {
                break;
            }
            assert!(Instant::now() < until, "room discovery timed out");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(matches!(system.kernel.objects.get(event), Some(KObject::Event(event)) if event.signaled));
        let out = 0x0800_0000;
        let block = system
            .memory
            .phys
            .allocate(crate::memory::MemoryRegion::Base, 0x2000)
            .unwrap();
        system.memory.map(
            out,
            block.addr,
            0x2000,
            crate::memory::Permission::RW,
            crate::memory::MemoryState::Private,
        );
        let tls = system.kernel.current().unwrap().tls;
        let slot = tls + zakuro_common::memory_map::TLS_IPC_STATIC_BUFFERS;
        system.memory.write32(slot, Descriptor::static_buffer(1, 0));
        system.memory.write32(slot + 4, out);
        buffer.set(&mut system.memory, 1, 1);
        client_request(&mut system, &buffer, Header::new(9, 1, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), INVALID_STATE);
        system
            .memory
            .write32(slot, Descriptor::static_buffer(discovery::TITLE_INFO_SIZE as u32, 0));
        buffer.set(&mut system.memory, 1, 0);
        client_request(&mut system, &buffer, Header::new(9, 1, 0));
        assert_eq!(buffer.header(&mut system.memory), Header::new(9, 1, 2));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        let mut mac = [0; 6];
        system.memory.read_bytes(out + 8, &mut mac);
        assert_eq!(mac, [2, 1, 2, 3, 4, 5]);
        buffer.set(&mut system.memory, 1, 0);
        client_request(&mut system, &buffer, Header::new(9, 1, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), NO_DATA);
        buffer.set(&mut system.memory, 1, 0x0302_0102);
        buffer.set(&mut system.memory, 2, 0x0504);
        client_request(&mut system, &buffer, Header::new(7, 2, 0));
        assert_eq!(buffer.header(&mut system.memory), Header::new(7, 1, 2));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        let mut server_info = [0; 0x298];
        system.memory.read_bytes(out, &mut server_info);
        assert_eq!(&server_info[..6], &[2, 1, 2, 3, 4, 5]);
        assert_eq!(&server_info[8..10], &[2, 1]);
        assert_eq!(&server_info[0x10..0x18], &[0x42; 8]);
        assert_eq!(&server_info[0x1c..0x30], &[0x42; 20]);
        assert_eq!(&server_info[0x34..0x38], &1u32.to_le_bytes());
        client_request(&mut system, &buffer, Header::new(6, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        buffer.set(&mut system.memory, 1, 0x0302_0102);
        buffer.set(&mut system.memory, 2, 0x0504);
        buffer.set(&mut system.memory, 3, 0x30800);
        buffer.set(&mut system.memory, 4, 0x0004_0001);
        client_request(&mut system, &buffer, Header::new(8, 4, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        buffer.set(&mut system.memory, 1, 0x0302_0102);
        buffer.set(&mut system.memory, 2, 0x0504);
        buffer.set(&mut system.memory, 3, 0x30801);
        buffer.set(&mut system.memory, 4, 0x0004_0001);
        client_request(&mut system, &buffer, Header::new(11, 4, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), NO_DATA);
        buffer.set(&mut system.memory, 1, 1);
        client_request(&mut system, &buffer, Header::new(9, 1, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        buffer.set(&mut system.memory, 1, 0x0302_0102);
        buffer.set(&mut system.memory, 2, 0x0504);
        client_request(&mut system, &buffer, Header::new(10, 2, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        buffer.set(&mut system.memory, 1, 1);
        client_request(&mut system, &buffer, Header::new(9, 1, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), NO_DATA);
        client_request(&mut system, &buffer, Header::new(2, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert!(system.kernel.objects.get(memory).is_none());
        assert!(system.kernel.objects.get(event).is_none());
    }

    #[test]
    fn server_initialization_keeps_objects_until_finalization() {
        let (mut system, buffer) = system_with_thread();
        system.services.uds.enabled = true;
        let memory = system.kernel.objects.insert(KObject::SharedMemory(SharedMemory {
            name: "DLP".into(),
            address: 0,
            size: 0x1000,
            paddr: 0,
            mapped_at: None,
        }));
        let memory_handle = system.kernel.handles.create(&mut system.kernel.objects, memory, "DLP");
        let (event, event_handle) = system.kernel.create_event(ResetType::OneShot, "DLP");
        request(&mut system, &buffer, Header::new(3, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 2), 0);

        buffer.set(&mut system.memory, 1, 0x1000);
        buffer.set(&mut system.memory, 2, 7);
        buffer.set(&mut system.memory, 12, 0x1234_5678);
        buffer.set(&mut system.memory, 13, Descriptor::handles(2));
        buffer.set(&mut system.memory, 14, memory_handle);
        buffer.set(&mut system.memory, 15, event_handle);
        request(&mut system, &buffer, Header::new(0x000F, 12, 3));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert_eq!(
            &system.services.dlp.server.as_ref().unwrap().username[20..24],
            &0x1234_5678u32.to_le_bytes()
        );
        request(&mut system, &buffer, Header::new(0x000F, 12, 3));
        assert_eq!(buffer.get(&mut system.memory, 1), INVALID_STATE);
        assert!(system.kernel.handles.close(&mut system.kernel.objects, memory_handle));
        assert!(system.kernel.handles.close(&mut system.kernel.objects, event_handle));
        assert!(system.kernel.objects.get(memory).is_some());
        assert!(system.kernel.objects.get(event).is_some());

        request(&mut system, &buffer, Header::new(3, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 2), 1);
        buffer.set(&mut system.memory, 2, 2);
        request(&mut system, &buffer, Header::new(5, 2, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), INVALID_STATE);
        assert!(system.services.dlp.server.as_ref().unwrap().lobby.is_none());
        buffer.set(&mut system.memory, 2, 0);
        request(&mut system, &buffer, Header::new(5, 2, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), errors::NOT_CONNECTED.0);
        request(&mut system, &buffer, Header::new(2, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert!(system.kernel.objects.get(memory).is_none());
        assert!(system.kernel.objects.get(event).is_none());
        request(&mut system, &buffer, Header::new(2, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), INVALID_STATE);
    }

    #[test]
    fn server_rejects_bad_handles_and_sizes() {
        let (mut system, buffer) = system_with_thread();
        system.services.uds.enabled = true;
        let memory = system.kernel.objects.insert(KObject::SharedMemory(SharedMemory {
            name: "DLP".into(),
            address: 0,
            size: 0x1000,
            paddr: 0,
            mapped_at: None,
        }));
        let memory_handle = system.kernel.handles.create(&mut system.kernel.objects, memory, "DLP");
        let (_, event_handle) = system.kernel.create_event(ResetType::OneShot, "DLP");
        buffer.set(&mut system.memory, 1, 0x1001);
        buffer.set(&mut system.memory, 2, 7);
        buffer.set(&mut system.memory, 7, Descriptor::move_handles(2));
        buffer.set(&mut system.memory, 8, memory_handle);
        buffer.set(&mut system.memory, 9, event_handle);
        request(&mut system, &buffer, Header::new(1, 6, 3));
        assert_eq!(buffer.get(&mut system.memory, 1), INVALID_STATE);
        buffer.set(&mut system.memory, 1, 0x1000);
        buffer.set(&mut system.memory, 9, memory_handle);
        request(&mut system, &buffer, Header::new(1, 6, 3));
        assert_eq!(buffer.get(&mut system.memory, 1), errors::INVALID_HANDLE.0);
        assert!(system.services.dlp.server.is_none());
    }
}
