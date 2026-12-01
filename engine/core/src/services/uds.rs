//! Experimental local UDS state and host network lifecycle.

pub mod discovery;
pub mod room;

use crate::kernel::ipc::{CommandBuffer, Descriptor, Header};
use crate::kernel::object::{KObject, ObjectId};
use crate::kernel::sync::{Event, ResetType};
use crate::kernel::thread::{ThreadId, ThreadStatus};
use crate::System;
use std::collections::{BTreeMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};
use zakuro_common::result::errors;
use zakuro_cpu::Bus;

const COMMAND_NOT_ALLOWED: u32 = 0xC8A1_13EA;
const INVALID_SIZE: u32 = 0xE101_13E9;
const INVALID_BIND: u32 = 0xE101_13EA;
const MAX_BINDS: usize = 16;
const MIN_RECEIVE_SIZE: u32 = 0x5F4;
const MAX_PACKET_SIZE: usize = 0x5c6;
const SCAN_DURATION: Duration = Duration::from_millis(500);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_SCAN_RESULTS: usize = 16;
const BEACON_MAGIC: &[u8; 4] = b"PNUD";

struct Binding {
    size: u32,
    channel: u8,
    source: u16,
    event: ObjectId,
    packets: VecDeque<room::Packet>,
    queued_bytes: usize,
}

pub struct UdsState {
    pub enabled: bool,
    // Both DLP and UDS must advertise the same host identity across the handoff.
    pub(super) mac: [u8; 6],
    memory: Option<ObjectId>,
    connection_event: Option<ObjectId>,
    memory_size: u32,
    bindings: BTreeMap<u32, Binding>,
    local_node: [u8; 32],
    host: Option<HostNetwork>,
    client: Option<ClientNetwork>,
    scan: Option<Scan>,
    discovered: Vec<discovery::DiscoveredNetwork>,
    changed_nodes: u16,
}

struct HostNetwork {
    transport: room::Host,
    channel: u8,
    max_nodes: u8,
    nodes: Vec<discovery::NodeInfo>,
}

struct ClientNetwork {
    transport: room::Client,
    channel: u8,
    max_nodes: u8,
    nodes: Vec<discovery::NodeInfo>,
    pending: Option<Pending>,
}

struct Pending {
    thread: ThreadId,
    event: ObjectId,
    deadline: Instant,
}

struct Scan {
    socket: discovery::Client,
    filter: discovery::Filter,
    mac: [u8; 6],
    output: u32,
    capacity: u32,
    descriptor: u32,
    completion_event: ObjectId,
    pending: Pending,
}

impl Default for UdsState {
    fn default() -> Self {
        let random = std::collections::hash_map::RandomState::new().build_hasher().finish().to_be_bytes();
        let mac = [0x02, random[3], random[4], random[5], random[6], random[7]];
        Self {
            enabled: std::env::var_os("ZAKURO_UDS_EXPERIMENTAL").is_some(),
            mac,
            memory: None,
            connection_event: None,
            memory_size: 0,
            bindings: BTreeMap::new(),
            local_node: [0; 32],
            host: None,
            client: None,
            scan: None,
            discovered: Vec::new(),
            changed_nodes: 0,
        }
    }
}

fn pending_active(system: &System, pending: &Pending) -> bool {
    let thread = system.kernel.thread(pending.thread);
    thread.status == ThreadStatus::WaitSync && thread.wait_objects.as_slice() == [pending.event]
}

fn finish_pending(system: &mut System, pending: Pending, command: u16, result: u32) {
    if pending_active(system, &pending) {
        let buffer = CommandBuffer::new(system.kernel.thread(pending.thread).tls);
        if result == 0 {
            buffer.reply(&mut system.memory, command, &[]);
        } else {
            buffer.reply_error(&mut system.memory, command, result);
        }
        system.kernel.signal_event(pending.event);
    }
    system.kernel.objects.release(pending.event);
}

fn notify_connection(system: &mut System) {
    if let Some(event) = system.services.uds.connection_event {
        system.kernel.signal_event(event);
    }
}

fn node_mask(nodes: &[discovery::NodeInfo]) -> u16 {
    nodes.iter().fold(0, |mask, node| mask | (1 << (node.id - 1)))
}

fn queue_packet(system: &mut System, packet: room::Packet) {
    for binding in system.services.uds.bindings.values_mut() {
        if binding.channel != packet.channel || (binding.source != 0xffff && binding.source != packet.source) {
            continue;
        }
        let size = packet.data.len() + 0x20;
        if binding.packets.len() >= 64 || binding.queued_bytes + size > binding.size as usize {
            log::warn!("UDS receive binding is full; dropping packet");
            continue;
        }
        binding.queued_bytes += size;
        binding.packets.push_back(room::Packet {
            source: packet.source, channel: packet.channel, data: packet.data.clone(),
        });
        system.kernel.signal_event(binding.event);
    }
}

fn beacon(network: &discovery::DiscoveredNetwork) -> Vec<u8> {
    let data = &network.network;
    let app_size = usize::from(data[0x3f]);
    let tag_size = 0x34 + app_size;
    let mut entry = vec![0u8; 0x1c + 12];
    entry[5] = data[6];
    entry[8..14].copy_from_slice(&data[..6]);
    entry[0x18..0x1c].copy_from_slice(&0x1cu32.to_le_bytes());
    entry[0x1c + 8..0x1c + 10].copy_from_slice(&100u16.to_le_bytes());
    entry[0x1c + 10..0x1c + 12].copy_from_slice(&0x0431u16.to_le_bytes());
    entry.extend_from_slice(&[0, 8]);
    entry.extend_from_slice(format!("{:08X}", u32::from_be_bytes(data[0x18..0x1c].try_into().unwrap())).as_bytes());
    entry.extend_from_slice(&[0xdd, 7, 0, 0x1f, 0x32, 0x14, 0x0a, 0, 0]);
    entry.extend_from_slice(&[0xdd, tag_size as u8]);
    entry.extend_from_slice(&data[0x0c..0x0c + tag_size]);
    let payload_size = 0x12 + 0x1e * usize::from(data[0x1d]);
    let first_size = payload_size.min(0xfa);
    entry.extend_from_slice(&[0xdd, (4 + first_size) as u8, 0, 0x1f, 0x32, 0x18]);
    entry.extend_from_slice(BEACON_MAGIC);
    entry.resize(entry.len() + first_size - BEACON_MAGIC.len(), 0);
    if payload_size > first_size {
        let remaining = payload_size - first_size;
        entry.extend_from_slice(&[0xdd, (4 + remaining) as u8, 0, 0x1f, 0x32, 0x19]);
        entry.resize(entry.len() + remaining, 0);
    }
    let size = entry.len() as u32;
    entry[..4].copy_from_slice(&size.to_le_bytes());
    entry[0x14..0x18].copy_from_slice(&size.to_le_bytes());
    entry
}

fn poll_scan(system: &mut System, now: Instant) {
    let Some(mut scan) = system.services.uds.scan.take() else { return };
    if !pending_active(system, &scan.pending) {
        system.kernel.objects.release(scan.completion_event);
        finish_pending(system, scan.pending, 0x000f, errors::SESSION_CLOSED.0);
        return;
    }
    let result = scan.socket.poll(scan.filter);
    if let Ok(networks) = &result {
        if !networks.is_empty() {
            log::debug!("UDS scan received {} advertisements", networks.len());
        }
        for network in networks {
            let Some(lobby) = network.lobby.as_ref() else { continue };
            if network.room.is_none() || lobby.title_id != 0
                || lobby.nodes.len() != usize::from(network.network[0x1c])
                || !lobby.nodes.iter().any(|node| node.id == 1)
                || lobby.nodes.iter().any(|node| node.id > u16::from(network.network[0x1d]))
                || (scan.mac != [0xff; 6] && scan.mac != network.network[..6])
            {
                continue;
            }
            if let Some(existing) = system.services.uds.discovered.iter_mut()
                .find(|existing| existing.network[..6] == network.network[..6])
            {
                *existing = discovery::DiscoveredNetwork {
                    address: network.address, network: network.network, room: network.room, lobby: network.lobby.clone(),
                };
            } else if system.services.uds.discovered.len() < MAX_SCAN_RESULTS {
                system.services.uds.discovered.push(discovery::DiscoveredNetwork {
                    address: network.address, network: network.network, room: network.room, lobby: network.lobby.clone(),
                });
            }
        }
    }
    if result.is_ok() && now < scan.pending.deadline {
        system.services.uds.scan = Some(scan);
        return;
    }
    let code = if let Err(error) = result {
        log::error!("UDS scan failed: {error}");
        errors::NOT_CONNECTED.0
    } else {
        let mut output = vec![0u8; 12];
        let mut count = 0u32;
        for network in &system.services.uds.discovered {
            let entry = beacon(network);
            if output.len() + entry.len() > scan.capacity as usize {
                break;
            }
            output.extend_from_slice(&entry);
            count += 1;
        }
        output[..4].copy_from_slice(&scan.capacity.to_le_bytes());
        let output_len = output.len() as u32;
        output[4..8].copy_from_slice(&output_len.to_le_bytes());
        output[8..12].copy_from_slice(&count.to_le_bytes());
        log::debug!("UDS scan completed with {count} matching networks");
        if system.memory.write_bytes_quiet(scan.output, &output) {
            0
        } else {
            log::warn!("UDS scan output buffer is no longer mapped");
            INVALID_SIZE
        }
    };
    system.kernel.signal_event(scan.completion_event);
    system.kernel.objects.release(scan.completion_event);
    if code == 0 && pending_active(system, &scan.pending) {
        let buffer = CommandBuffer::new(system.kernel.thread(scan.pending.thread).tls);
        buffer.set(&mut system.memory, 0, Header::new(0x000f, 1, 2).0);
        buffer.set(&mut system.memory, 1, 0);
        buffer.set(&mut system.memory, 2, scan.descriptor);
        buffer.set(&mut system.memory, 3, scan.output);
        system.kernel.signal_event(scan.pending.event);
        system.kernel.objects.release(scan.pending.event);
    } else {
        finish_pending(system, scan.pending, 0x000f, code);
    }
}

pub fn poll(system: &mut System) {
    let now = Instant::now();
    poll_scan(system, now);
    let mut packets = Vec::new();
    let mut connection_changed = false;
    if let Some(host) = system.services.uds.host.as_mut() {
        if let Err(error) = host.transport.poll(now) {
            log::error!("UDS host network failed: {error}");
            system.services.uds.changed_nodes |= node_mask(&host.nodes);
            system.services.uds.host = None;
            connection_changed = true;
        } else {
            let mut nodes = vec![discovery::NodeInfo { id: 1, user_data: system.services.uds.local_node }];
            nodes.extend(host.transport.nodes());
            nodes.sort_by_key(|node| node.id);
            if host.nodes != nodes {
                system.services.uds.changed_nodes |= node_mask(&host.nodes) ^ node_mask(&nodes);
                host.nodes = nodes;
                connection_changed = true;
            }
            while let Some(packet) = host.transport.receive() {
                packets.push(packet);
            }
        }
    }
    let mut pending = None;
    let mut remove_client = false;
    let abandoned = system.services.uds.client.as_ref()
        .and_then(|client| client.pending.as_ref())
        .is_some_and(|pending| !pending_active(system, pending));
    if abandoned {
        if let Some(mut client) = system.services.uds.client.take() {
            if let Some(pending) = client.pending.take() {
                finish_pending(system, pending, 0x001e, errors::SESSION_CLOSED.0);
            }
            if let Err(error) = client.transport.leave() {
                log::warn!("UDS abandoned connection shutdown failed: {error}");
            }
        }
    }
    if let Some(client) = system.services.uds.client.as_mut() {
        let result = client.transport.poll(now);
        if let Err(error) = &result {
            log::error!("UDS client network failed: {error}");
        }
        let status = client.transport.status();
        if let Some(nodes) = client.transport.nodes() {
            if client.nodes != nodes {
                system.services.uds.changed_nodes |= node_mask(&client.nodes) ^ node_mask(nodes);
                client.nodes = nodes.to_vec();
                connection_changed = true;
            }
        }
        while let Some(packet) = client.transport.receive() {
            packets.push(packet);
        }
        let complete = if result.is_err() || matches!(status, room::ClientStatus::Full | room::ClientStatus::Disconnected) {
            Some(errors::NOT_CONNECTED.0)
        } else if client.pending.as_ref().is_some_and(|pending| now >= pending.deadline) {
            Some(errors::NOT_CONNECTED.0)
        } else if matches!(status, room::ClientStatus::Connected(_)) && client.transport.nodes().is_some() {
            Some(0)
        } else {
            None
        };
        if let Some(code) = complete {
            pending = client.pending.take().map(|pending| (pending, code));
            if code != 0 {
                remove_client = true;
                connection_changed = true;
            }
        }
    }
    if let Some((pending, code)) = pending {
        finish_pending(system, pending, 0x001e, code);
        connection_changed = true;
    }
    if remove_client {
        if let Some(mut client) = system.services.uds.client.take() {
            system.services.uds.changed_nodes |= node_mask(&client.nodes);
            if let Err(error) = client.transport.leave() {
                log::warn!("UDS client shutdown failed: {error}");
            }
        }
    }
    for packet in packets {
        queue_packet(system, packet);
    }
    if connection_changed {
        notify_connection(system);
    }
}

fn read_static(system: &mut System, buffer: &CommandBuffer, index: u32, slot: u32, data: &mut [u8]) -> bool {
    let descriptor = buffer.get(&mut system.memory, index);
    let ptr = buffer.get(&mut system.memory, index + 1);
    matches!(Descriptor::parse(descriptor), Descriptor::StaticBuffer { size, buffer_id } if size as usize == data.len() && buffer_id == slot)
        && ptr != 0
        && ptr.checked_add(data.len() as u32).is_some()
        && system.memory.read_bytes_quiet(ptr, data)
}

pub fn handle(system: &mut System, buffer: &CommandBuffer, header: Header) -> bool {
    let command = header.command_id();
    log::trace!("nwm::UDS command 0x{command:04x}");
    match command {
        0x001B => {
            if header.normal_params() != 12 || header.translate_params() != 2 {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            }

            if system.services.uds.memory.is_some() {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            }
            let size = buffer.get(&mut system.memory, 1);
            let descriptor = buffer.get(&mut system.memory, 13);
            let handle = buffer.get(&mut system.memory, 14);
            if descriptor != Descriptor::handles(1) {
                buffer.reply_error(&mut system.memory, command, errors::INVALID_HANDLE.0);
                return true;
            }
            let Some(object) = system.kernel.resolve(handle) else {
                buffer.reply_error(&mut system.memory, command, errors::INVALID_HANDLE.0);
                return true;
            };
            let Some(KObject::SharedMemory(memory)) = system.kernel.objects.get(object) else {
                buffer.reply_error(&mut system.memory, command, errors::INVALID_HANDLE.0);
                return true;
            };
            if size == 0 || size > memory.size {
                buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                return true;
            }
            system.kernel.objects.add_ref(object);
            let (event, handle) = system.kernel.create_event(ResetType::OneShot, "nwm::UDS connection");
            system.kernel.objects.add_ref(event);
            system.services.uds.memory = Some(object);
            system.services.uds.connection_event = Some(event);
            system.services.uds.memory_size = size;
            for (index, chunk) in system.services.uds.local_node.chunks_exact_mut(4).enumerate() {
                chunk.copy_from_slice(&buffer.get(&mut system.memory, 2 + index as u32).to_le_bytes());
            }
            buffer.set(&mut system.memory, 0, Header::new(command, 1, 2).0);
            buffer.set(&mut system.memory, 1, 0);
            buffer.set(&mut system.memory, 2, Descriptor::handles(1));
            buffer.set(&mut system.memory, 3, handle);
            true
        }
        0x0003 if system.services.uds.memory.is_some() => {
            if let Some(scan) = system.services.uds.scan.take() {
                system.kernel.objects.release(scan.completion_event);
                finish_pending(system, scan.pending, 0x000f, errors::SESSION_CLOSED.0);
            }
            let client_close = if let Some(mut client) = system.services.uds.client.take() {
                if let Some(pending) = client.pending.take() {
                    finish_pending(system, pending, 0x001e, errors::SESSION_CLOSED.0);
                }
                client.transport.leave()
            } else {
                Ok(())
            };
            let close = if let Some(mut host) = system.services.uds.host.take() {
                host.transport.close()
            } else {
                Ok(())
            };
            for binding in std::mem::take(&mut system.services.uds.bindings).into_values() {
                system.kernel.objects.release(binding.event);
            }
            if let Some(memory) = system.services.uds.memory.take() {
                system.kernel.objects.release(memory);
            }
            if let Some(event) = system.services.uds.connection_event.take() {
                system.kernel.objects.release(event);
            }
            system.services.uds.memory_size = 0;
            system.services.uds.local_node = [0; 32];
            system.services.uds.discovered.clear();
            system.services.uds.changed_nodes = 0;
            if let Err(error) = client_close.and(close) {
                log::error!("UDS network shutdown failed: {error}");
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                buffer.reply(&mut system.memory, command, &[]);
            }
            true
        }
        0x0008 if system.services.uds.memory.is_some() && header == Header::new(command, 0, 0) => {
            let Some(mut host) = system.services.uds.host.take() else {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            };
            system.services.uds.changed_nodes = 0;
            if let Err(error) = host.transport.close() {
                log::error!("UDS host shutdown failed: {error}");
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                buffer.reply(&mut system.memory, command, &[]);
            }
            true
        }
        0x000A if system.services.uds.memory.is_some() && header == Header::new(command, 0, 0) => {
            let Some(mut client) = system.services.uds.client.take() else {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            };
            system.services.uds.changed_nodes = 0;
            if let Some(pending) = client.pending.take() {
                finish_pending(system, pending, 0x001e, errors::SESSION_CLOSED.0);
            }
            if let Err(error) = client.transport.leave() {
                log::error!("UDS client disconnect failed: {error}");
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                buffer.reply(&mut system.memory, command, &[]);
            }
            true
        }
        0x000B if system.services.uds.memory.is_some() => {
            let mut status = [0; 12];
            let session = if let Some(host) = &system.services.uds.host {
                Some((6, 1, host.max_nodes, host.nodes.as_slice()))
            } else if let Some(client) = &system.services.uds.client {
                match client.transport.status() {
                    room::ClientStatus::Connected(id) if client.pending.is_none() =>
                        Some((9, id, client.max_nodes, client.nodes.as_slice())),
                    _ => None,
                }
            } else {
                None
            };
            if let Some((state, id, maximum, nodes)) = session {
                status[0] = state;
                status[1] = 1;
                status[2] = u32::from(id);
                let mut bitmask = 0u16;
                for node in nodes {
                    let slot = usize::from(node.id - 1);
                    status[3 + slot / 2] |= u32::from(node.id) << (16 * (slot % 2));
                    bitmask |= 1 << slot;
                }
                status[11] = nodes.len() as u32 | (u32::from(maximum) << 8) | (u32::from(bitmask) << 16);
            } else {
                status[0] = 3;
            }
            status[2] |= u32::from(std::mem::take(&mut system.services.uds.changed_nodes)) << 16;
            buffer.reply(&mut system.memory, command, &status);
            true
        }
        0x000D if system.services.uds.memory.is_some() && header == Header::new(command, 1, 0) => {
            let id = buffer.get(&mut system.memory, 1);
            let node = system.services.uds.host.as_ref().map(|host| &host.nodes)
                .or_else(|| system.services.uds.client.as_ref().map(|client| &client.nodes))
                .and_then(|nodes| nodes.iter().find(|node| u32::from(node.id) == id));
            let Some(node) = node else {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                return true;
            };
            let mut bytes = [0u8; 40];
            bytes[..32].copy_from_slice(&node.user_data);
            bytes[32..34].copy_from_slice(&node.id.to_le_bytes());
            let words: Vec<u32> = bytes.chunks_exact(4).map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap())).collect();
            buffer.reply(&mut system.memory, command, &words);
            true
        }
        0x000F if system.services.uds.memory.is_some() && header == Header::new(command, 16, 4) => {
            if system.services.uds.host.is_some() || system.services.uds.client.is_some() || system.services.uds.scan.is_some() {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            }
            let capacity = buffer.get(&mut system.memory, 1);
            let descriptor = buffer.get(&mut system.memory, 19);
            let output = buffer.get(&mut system.memory, 20);
            let event_descriptor = buffer.get(&mut system.memory, 17);
            let event_handle = buffer.get(&mut system.memory, 18);
            let Some(event) = system.kernel.resolve(event_handle) else {
                buffer.reply_error(&mut system.memory, command, errors::INVALID_HANDLE.0);
                return true;
            };
            if event_descriptor != Descriptor::handles(1) || !matches!(system.kernel.objects.get(event), Some(KObject::Event(_))) {
                buffer.reply_error(&mut system.memory, command, errors::INVALID_HANDLE.0);
                return true;
            }
            if !(12..=0x10000).contains(&capacity) || output == 0 || output.checked_add(capacity).is_none()
                || !matches!(Descriptor::parse(descriptor), Descriptor::MappedBuffer { size, permission: 0xc } if size >= capacity)
            {
                log::warn!("UDS scan has an invalid output buffer");
                buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                return true;
            }
            let Some(thread) = system.kernel.current_thread else {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            };
            let filter = discovery::Filter {
                wlan_comm_id: buffer.get(&mut system.memory, 15),
                id: buffer.get(&mut system.memory, 16) as u8,
            };
            log::debug!("UDS scan started for {:08x}/{:02x}", filter.wlan_comm_id, filter.id);
            let a = buffer.get(&mut system.memory, 4).to_le_bytes();
            let b = buffer.get(&mut system.memory, 5).to_le_bytes();
            let mac = [a[0], a[1], a[2], a[3], b[0], b[1]];
            let socket = match discovery::Client::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                .and_then(|socket| { socket.broadcast_with_lobby(filter)?; Ok(socket) })
            {
                Ok(socket) => socket,
                Err(error) => {
                    log::error!("UDS scan could not start: {error}");
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                    return true;
                }
            };
            system.services.uds.discovered.clear();
            system.kernel.objects.add_ref(event);
            let reply_event = system.kernel.objects.insert(KObject::Event(Event::new(ResetType::OneShot, "UDS scan reply")));
            system.kernel.objects.add_ref(reply_event);
            system.kernel.begin_wait(vec![reply_event], false, None, system.cpu.cycles);
            system.services.uds.scan = Some(Scan {
                socket, filter, mac, output, capacity, descriptor, completion_event: event,
                pending: Pending { thread, event: reply_event, deadline: Instant::now() + SCAN_DURATION },
            });
            true
        }
        0x001A if system.services.uds.memory.is_some() => {
            let channel = system.services.uds.host.as_ref().map(|host| host.channel)
                .or_else(|| system.services.uds.client.as_ref().map(|client| client.channel)).unwrap_or(0);
            buffer.reply(&mut system.memory, command, &[u32::from(channel)]);
            true
        }
        0x001D if system.services.uds.memory.is_some() && header == Header::new(command, 1, 4) => {
            if system.services.uds.host.is_some() || system.services.uds.client.is_some() || system.services.uds.scan.is_some() {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            }
            let passphrase_size = buffer.get(&mut system.memory, 1);
            if !(8..=255).contains(&passphrase_size) {
                buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                return true;
            }
            let mut network = [0; discovery::NETWORK_SIZE];
            let mut passphrase = vec![0; passphrase_size as usize];
            if !read_static(system, buffer, 2, 1, &mut network)
                || !read_static(system, buffer, 4, 0, &mut passphrase)
            {
                log::warn!("UDS CreateNetwork2 has invalid input buffers");
                buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                return true;
            }
            if network[8] == 0 || !(2..=16).contains(&network[0x1d])
                || network[0x3f] > 0xc8 || !matches!(network[6], 0 | 1 | 6 | 11)
            {
                log::warn!("UDS CreateNetwork2 has invalid network metadata");
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            }
            let session = std::collections::hash_map::RandomState::new().build_hasher().finish() | 1;
            network[..6].copy_from_slice(&system.services.uds.mac);
            network[0x0c..0x10].copy_from_slice(&[0, 0x1f, 0x32, 0x15]);
            if network[6] == 0 {
                network[6] = 11;
            }
            let channel = network[6];
            let max_nodes = network[0x1d];
            log::debug!("UDS host created for {:08x}/{:02x}",
                u32::from_be_bytes(network[0x10..0x14].try_into().unwrap()), network[0x14]);
            match room::Host::bind(
                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, discovery::PORT),
                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
                network,
                session,
            ) {
                Ok(mut transport) => {
                    transport.require_passphrase(&passphrase);
                    transport.set_accepting(u16::from_be_bytes([network[0x16], network[0x17]]) & 2 == 0);
                    let nodes = vec![discovery::NodeInfo { id: 1, user_data: system.services.uds.local_node }];
                    let lobby = discovery::LobbyMetadata {
                        title_id: 0, username: [0; 24],
                        title_info: Box::new([0; discovery::TITLE_INFO_SIZE]), nodes: nodes.clone(),
                    };
                    if let Err(error) = transport.set_lobby(lobby) {
                        log::error!("UDS host node metadata failed: {error}");
                        buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                        return true;
                    }
                    system.services.uds.host = Some(HostNetwork { transport, channel, max_nodes, nodes });
                    system.services.uds.changed_nodes = 1;
                    if let Some(event) = system.services.uds.connection_event {
                        system.kernel.signal_event(event);
                    }
                    buffer.reply(&mut system.memory, command, &[]);
                }
                Err(error) => {
                    log::error!("UDS host could not start: {error}");
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                }
            }
            true
        }
        0x001E if system.services.uds.memory.is_some() && header == Header::new(command, 2, 4) => {
            if system.services.uds.host.is_some() || system.services.uds.client.is_some() || system.services.uds.scan.is_some() {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            }
            if buffer.get(&mut system.memory, 1) != 1 {
                log::warn!("UDS spectator connections are not implemented");
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            }
            let size = buffer.get(&mut system.memory, 2);
            if !(8..=255).contains(&size) {
                buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                return true;
            }
            let mut network = [0; discovery::NETWORK_SIZE];
            let mut passphrase = vec![0; size as usize];
            if !read_static(system, buffer, 3, 1, &mut network) || !read_static(system, buffer, 5, 0, &mut passphrase) {
                log::warn!("UDS ConnectNetwork2 has invalid input buffers");
                buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                return true;
            }
            let Some(found) = system.services.uds.discovered.iter().find(|found| {
                found.network[..6] == network[..6]
                    && found.network[0x10..0x15] == network[0x10..0x15]
                    && found.network[0x18..0x1c] == network[0x18..0x1c]
            }) else {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                return true;
            };
            let Some(thread) = system.kernel.current_thread else {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            };
            let now = Instant::now();
            let transport = match room::Client::connect_with_passphrase(
                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0), found, now, system.services.uds.local_node, &passphrase,
            ) {
                Ok(transport) => transport,
                Err(error) => {
                    log::error!("UDS client connection could not start: {error}");
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                    return true;
                }
            };
            let event = system.kernel.objects.insert(KObject::Event(Event::new(ResetType::OneShot, "UDS connect reply")));
            system.kernel.objects.add_ref(event);
            system.kernel.begin_wait(vec![event], false, None, system.cpu.cycles);
            system.services.uds.client = Some(ClientNetwork {
                transport, channel: found.network[6], max_nodes: found.network[0x1d], nodes: Vec::new(),
                pending: Some(Pending { thread, event, deadline: now + CONNECT_TIMEOUT }),
            });
            true
        }
        0x0012 if system.services.uds.memory.is_some() => {
            if header != Header::new(command, 4, 0) {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            }
            let id = buffer.get(&mut system.memory, 1);
            let size = buffer.get(&mut system.memory, 2);
            let channel = buffer.get(&mut system.memory, 3) as u8;
            let source = buffer.get(&mut system.memory, 4) as u16;
            if id == 0 || channel == 0 || system.services.uds.bindings.contains_key(&id) {
                buffer.reply_error(&mut system.memory, command, INVALID_BIND);
                return true;
            }
            if size < MIN_RECEIVE_SIZE {
                buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                return true;
            }
            let allocated = system.services.uds.bindings.values().map(|binding| u64::from(binding.size)).sum::<u64>();
            if system.services.uds.bindings.len() >= MAX_BINDS
                || allocated + u64::from(size) > u64::from(system.services.uds.memory_size)
            {
                buffer.reply_error(&mut system.memory, command, errors::OUT_OF_MEMORY.0);
                return true;
            }
            let (event, handle) = system.kernel.create_event(ResetType::OneShot, "nwm::UDS receive");
            system.kernel.objects.add_ref(event);
            let binding = Binding { size, channel, source, event, packets: VecDeque::new(), queued_bytes: 0 };
            log::debug!("nwm::UDS: bind {id} channel {} source {}", binding.channel, binding.source);
            system.services.uds.bindings.insert(id, binding);
            buffer.set(&mut system.memory, 0, Header::new(command, 1, 2).0);
            buffer.set(&mut system.memory, 1, 0);
            buffer.set(&mut system.memory, 2, Descriptor::handles(1));
            buffer.set(&mut system.memory, 3, handle);
            true
        }
        0x0013 if system.services.uds.memory.is_some() => {
            if header != Header::new(command, 1, 0) {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            }
            let id = buffer.get(&mut system.memory, 1);
            if let Some(binding) = system.services.uds.bindings.remove(&id) {
                system.kernel.objects.release(binding.event);
                buffer.reply(&mut system.memory, command, &[]);
            } else {
                buffer.reply_error(&mut system.memory, command, INVALID_BIND);
            }
            true
        }
        0x0014 if system.services.uds.memory.is_some() && header == Header::new(command, 3, 0) => {
            let id = buffer.get(&mut system.memory, 1);
            let capacity = buffer.get(&mut system.memory, 3);
            let Some(thread) = system.kernel.current() else {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            };
            let tls = thread.tls;
            let static_descriptor = system.memory.read32(tls + zakuro_common::memory_map::TLS_IPC_STATIC_BUFFERS);
            let (ptr, available) = buffer.static_buffer(&mut system.memory, tls, 0);
            if !matches!(Descriptor::parse(static_descriptor), Descriptor::StaticBuffer { buffer_id: 0, .. })
                || available < capacity || ptr == 0 || ptr.checked_add(capacity).is_none()
            {
                log::warn!("UDS PullPacket has an invalid output buffer");
                buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                return true;
            }
            let Some(binding) = system.services.uds.bindings.get_mut(&id) else {
                buffer.reply_error(&mut system.memory, command, INVALID_BIND);
                return true;
            };
            let (size, source) = if let Some(packet) = binding.packets.front() {
                if packet.data.len() > capacity as usize {
                    buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                    return true;
                }
                if !system.memory.write_bytes_quiet(ptr, &packet.data) {
                    log::warn!("UDS PullPacket output buffer is not mapped");
                    buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                    return true;
                }
                let packet = binding.packets.pop_front().unwrap();
                binding.queued_bytes -= packet.data.len() + 0x20;
                (packet.data.len() as u32, u32::from(packet.source))
            } else {
                (0, 0)
            };
            buffer.set(&mut system.memory, 0, Header::new(command, 3, 2).0);
            buffer.set(&mut system.memory, 1, 0);
            buffer.set(&mut system.memory, 2, size);
            buffer.set(&mut system.memory, 3, source);
            buffer.set(&mut system.memory, 4, Descriptor::static_buffer(available, 0));
            buffer.set(&mut system.memory, 5, ptr);
            true
        }
        0x0017 if system.services.uds.memory.is_some() && header == Header::new(command, 6, 2) => {
            let destination = buffer.get(&mut system.memory, 2);
            let channel = buffer.get(&mut system.memory, 3);
            let size = buffer.get(&mut system.memory, 5) as usize;
            let aligned = (size + 3) & !3;
            if destination > u16::MAX as u32 || channel == 0 || channel > u8::MAX as u32
                || size > MAX_PACKET_SIZE || buffer.get(&mut system.memory, 4) != (aligned / 4) as u32
            {
                buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                return true;
            }
            let mut data = vec![0; aligned];
            if !read_static(system, buffer, 7, 5, &mut data) {
                log::warn!("UDS SendTo has an invalid input buffer");
                buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                return true;
            }
            data.truncate(size);
            let result = if let Some(host) = system.services.uds.host.as_ref() {
                host.transport.send(destination as u16, channel as u8, &data)
            } else if let Some(client) = system.services.uds.client.as_ref().filter(|client| client.pending.is_none()) {
                client.transport.send(destination as u16, channel as u8, &data)
            } else {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                return true;
            };
            if let Err(error) = result {
                log::warn!("UDS SendTo failed: {error}");
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                buffer.reply(&mut system.memory, command, &[]);
            }
            true
        }
        0x001F if system.services.uds.memory.is_some() && header == Header::new(command, 0, 6) => {
            let mut network = [0; discovery::NETWORK_SIZE];
            let mut tag0 = [0; 0xfe];
            let mut tag1 = [0; 0xfe];
            if !read_static(system, buffer, 1, 1, &mut network)
                || !read_static(system, buffer, 3, 2, &mut tag0)
                || !read_static(system, buffer, 5, 3, &mut tag1)
                || tag0[..8] != [0, 0x1f, 0x32, 0x18, b'P', b'N', b'U', b'D']
            {
                log::warn!("UDS node list has invalid beacon data");
                buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                return true;
            }
            let Some(found) = system.services.uds.discovered.iter().find(|found| {
                found.network[..6] == network[..6] && found.network[0x10..0x15] == network[0x10..0x15]
                    && found.network[0x18..0x1c] == network[0x18..0x1c]
            }) else {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                return true;
            };
            let Some(lobby) = found.lobby.as_ref() else {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                return true;
            };
            let mut nodes = [0; 0x280];
            for node in &lobby.nodes {
                let offset = usize::from(node.id - 1) * 40;
                nodes[offset..offset + 32].copy_from_slice(&node.user_data);
                nodes[offset + 32..offset + 34].copy_from_slice(&node.id.to_le_bytes());
            }
            let Some(thread) = system.kernel.current() else {
                buffer.reply_error(&mut system.memory, command, COMMAND_NOT_ALLOWED);
                return true;
            };
            let tls = thread.tls;
            let desc = system.memory.read32(tls + zakuro_common::memory_map::TLS_IPC_STATIC_BUFFERS);
            let (ptr, capacity) = buffer.static_buffer(&mut system.memory, tls, 0);
            if !matches!(Descriptor::parse(desc), Descriptor::StaticBuffer { buffer_id: 0, .. })
                || capacity < nodes.len() as u32 || ptr == 0 || ptr.checked_add(nodes.len() as u32).is_none()
                || !system.memory.write_bytes_quiet(ptr, &nodes)
            {
                log::warn!("UDS node list output buffer is invalid");
                buffer.reply_error(&mut system.memory, command, INVALID_SIZE);
                return true;
            }
            buffer.reply(&mut system.memory, command, &[]);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::object::SharedMemory;
    use crate::memory::{MemoryRegion, MemoryState, Permission};
    use crate::services::tests::system_with_thread;
    use crate::services::{handle_request, Target};
    use std::time::Duration;
    static HOST_PORT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn request(system: &mut System, buffer: &CommandBuffer, header: Header) {
        buffer.set(&mut system.memory, 0, header.0);
        handle_request(system, Target::service("nwm::UDS".into(), 0));
    }

    #[test]
    fn initialization_status_and_finalization_keep_shared_objects_alive() {
        let (mut system, buffer) = system_with_thread();
        system.services.uds.enabled = true;
        let memory = system.kernel.objects.insert(KObject::SharedMemory(SharedMemory {
            name: "UDS".into(),
            address: 0,
            size: 0x1000,
            paddr: 0,
            mapped_at: None,
        }));
        let memory_handle = system.kernel.handles.create(&mut system.kernel.objects, memory, "UDS");
        buffer.set(&mut system.memory, 1, 0x1000);
        buffer.set(&mut system.memory, 13, Descriptor::handles(1));
        buffer.set(&mut system.memory, 14, memory_handle);
        request(&mut system, &buffer, Header::new(0x001B, 12, 2));
        assert_eq!(buffer.header(&mut system.memory), Header::new(0x001B, 1, 2));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert_eq!(buffer.get(&mut system.memory, 2), 0);
        let event_handle = buffer.get(&mut system.memory, 3);
        let event = system.kernel.resolve(event_handle).unwrap();
        assert!(matches!(system.kernel.objects.get(event), Some(KObject::Event(_))));
        assert!(system.kernel.handles.close(&mut system.kernel.objects, memory_handle));
        assert!(system.kernel.handles.close(&mut system.kernel.objects, event_handle));
        assert!(system.kernel.objects.get(memory).is_some());
        assert!(system.kernel.objects.get(event).is_some());

        request(&mut system, &buffer, Header::new(0x000B, 0, 0));
        assert_eq!(buffer.header(&mut system.memory), Header::new(0x000B, 13, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert_eq!(buffer.get(&mut system.memory, 2), 3);
        for word in 3..14 {
            assert_eq!(buffer.get(&mut system.memory, word), 0);
        }
        request(&mut system, &buffer, Header::new(0x001A, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert_eq!(buffer.get(&mut system.memory, 2), 0);
        request(&mut system, &buffer, Header::new(0x0003, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert!(system.kernel.objects.get(memory).is_none());
        assert!(system.kernel.objects.get(event).is_none());
        request(&mut system, &buffer, Header::new(0x000B, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), errors::UDS_WIRELESS_OFF.0);
    }

    #[test]
    fn initialization_rejects_bad_handles_and_sizes() {
        let (mut system, buffer) = system_with_thread();
        system.services.uds.enabled = true;
        buffer.set(&mut system.memory, 1, 0x1000);
        buffer.set(&mut system.memory, 13, Descriptor::handles(1));
        buffer.set(&mut system.memory, 14, 0);
        request(&mut system, &buffer, Header::new(0x001B, 12, 2));
        assert_eq!(buffer.get(&mut system.memory, 1), errors::INVALID_HANDLE.0);

        let memory = system.kernel.objects.insert(KObject::SharedMemory(SharedMemory {
            name: "UDS".into(),
            address: 0,
            size: 0x1000,
            paddr: 0,
            mapped_at: None,
        }));
        let memory_handle = system.kernel.handles.create(&mut system.kernel.objects, memory, "UDS");
        buffer.set(&mut system.memory, 1, 0x1001);
        buffer.set(&mut system.memory, 13, Descriptor::handles(1));
        buffer.set(&mut system.memory, 14, memory_handle);
        request(&mut system, &buffer, Header::new(0x001B, 12, 2));
        assert_eq!(buffer.get(&mut system.memory, 1), INVALID_SIZE);
        assert!(system.services.uds.memory.is_none());
    }

    #[test]
    fn bindings_are_bounded_and_release_their_events() {
        let (mut system, buffer) = system_with_thread();
        system.services.uds.enabled = true;
        let memory = system.kernel.objects.insert(KObject::SharedMemory(SharedMemory {
            name: "UDS".into(),
            address: 0,
            size: 0x1000,
            paddr: 0,
            mapped_at: None,
        }));
        let handle = system.kernel.handles.create(&mut system.kernel.objects, memory, "UDS");
        buffer.set(&mut system.memory, 1, 0x1000);
        buffer.set(&mut system.memory, 13, Descriptor::handles(1));
        buffer.set(&mut system.memory, 14, handle);
        request(&mut system, &buffer, Header::new(0x001B, 12, 2));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);

        let bind = |system: &mut System, id, size, channel| {
            buffer.set(&mut system.memory, 1, id);
            buffer.set(&mut system.memory, 2, size);
            buffer.set(&mut system.memory, 3, channel);
            buffer.set(&mut system.memory, 4, 0xFFFF);
            request(system, &buffer, Header::new(0x0012, 4, 0));
            buffer.get(&mut system.memory, 1)
        };
        assert_eq!(bind(&mut system, 0, MIN_RECEIVE_SIZE, 1), INVALID_BIND);
        assert_eq!(bind(&mut system, 2, MIN_RECEIVE_SIZE, 0), INVALID_BIND);
        assert_eq!(bind(&mut system, 2, MIN_RECEIVE_SIZE - 1, 1), INVALID_SIZE);
        assert_eq!(bind(&mut system, 2, MIN_RECEIVE_SIZE, 1), 0);
        assert_eq!(buffer.header(&mut system.memory), Header::new(0x0012, 1, 2));
        let event_handle = buffer.get(&mut system.memory, 3);
        let event = system.kernel.resolve(event_handle).unwrap();
        assert!(system.kernel.handles.close(&mut system.kernel.objects, event_handle));
        assert!(system.kernel.objects.get(event).is_some());
        assert_eq!(bind(&mut system, 2, MIN_RECEIVE_SIZE, 1), INVALID_BIND);
        assert_eq!(bind(&mut system, 4, MIN_RECEIVE_SIZE, 1), 0);
        assert_eq!(bind(&mut system, 6, MIN_RECEIVE_SIZE, 1), errors::OUT_OF_MEMORY.0);
        buffer.set(&mut system.memory, 1, 2);
        request(&mut system, &buffer, Header::new(0x0013, 1, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert!(system.kernel.objects.get(event).is_none());
        assert_eq!(bind(&mut system, 6, MIN_RECEIVE_SIZE, 1), 0);
        let last = system.kernel.resolve(buffer.get(&mut system.memory, 3)).unwrap();
        request(&mut system, &buffer, Header::new(0x0003, 0, 0));
        assert!(system.services.uds.bindings.is_empty());
        assert!(system.kernel.objects.get(last).is_some());
    }

    #[test]
    fn host_creation_advertises_and_rejects_unauthenticated_clients() {
        let _lock = HOST_PORT_LOCK.lock().unwrap();
        let (mut system, buffer) = system_with_thread();
        system.services.uds.enabled = true;
        system.services.uds.mac = [2, 1, 2, 3, 4, 5];
        let memory = system.kernel.objects.insert(KObject::SharedMemory(SharedMemory {
            name: "UDS".into(), address: 0, size: 0x1000, paddr: 0, mapped_at: None,
        }));
        let handle = system.kernel.handles.create(&mut system.kernel.objects, memory, "UDS");
        buffer.set(&mut system.memory, 1, 0x1000);
        buffer.set(&mut system.memory, 2, 0x1122_3344);
        buffer.set(&mut system.memory, 13, Descriptor::handles(1));
        buffer.set(&mut system.memory, 14, handle);
        request(&mut system, &buffer, Header::new(0x001B, 12, 2));
        let event = system.kernel.resolve(buffer.get(&mut system.memory, 3)).unwrap();

        let addr = 0x1400_0000;
        let block = system.memory.phys.allocate(MemoryRegion::Base, 0x1000).unwrap();
        system.memory.map(addr, block.addr, 0x1000, Permission::RW, MemoryState::Private);
        let mut network = [0; discovery::NETWORK_SIZE];
        network[8] = 1;
        network[0x10..0x14].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        network[0x14] = 4;
        network[0x18..0x1c].copy_from_slice(&0x1357_2468u32.to_be_bytes());
        network[0x1d] = 4;
        assert!(system.memory.write_bytes_quiet(addr, &network));
        assert!(system.memory.write_bytes_quiet(addr + 0x200, b"password\0"));
        buffer.set(&mut system.memory, 1, 9);
        buffer.set(&mut system.memory, 2, Descriptor::static_buffer(discovery::NETWORK_SIZE as u32, 1));
        buffer.set(&mut system.memory, 3, addr);
        buffer.set(&mut system.memory, 4, Descriptor::static_buffer(9, 0));
        buffer.set(&mut system.memory, 5, addr + 0x200);
        request(&mut system, &buffer, Header::new(0x001D, 1, 4));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert!(matches!(system.kernel.objects.get(event), Some(KObject::Event(event)) if event.signaled));
        request(&mut system, &buffer, Header::new(0x000B, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 2), 6);
        assert_eq!(buffer.get(&mut system.memory, 4), 0x0001_0001);
        assert_eq!(buffer.get(&mut system.memory, 5), 1);
        assert_eq!(buffer.get(&mut system.memory, 13), 0x0001_0401);
        buffer.set(&mut system.memory, 1, 1);
        request(&mut system, &buffer, Header::new(0x000D, 1, 0));
        assert_eq!(buffer.get(&mut system.memory, 2), 0x1122_3344);
        assert_eq!(buffer.get(&mut system.memory, 10), 1);
        request(&mut system, &buffer, Header::new(0x001A, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 2), 11);

        let mut discovery = discovery::Client::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let filter = discovery::Filter { wlan_comm_id: 0x1234_5678, id: 4 };
        discovery.query(SocketAddrV4::new(Ipv4Addr::LOCALHOST, discovery::PORT), filter).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let found = loop {
            poll(&mut system);
            if let Some(found) = discovery.poll(filter).unwrap().pop() {
                break found;
            }
            assert!(Instant::now() < deadline, "UDS host did not advertise");
        };
        assert_eq!(found.network[0x1c], 1);
        assert_eq!(found.network[0x1d], 4);
        assert_eq!(&found.network[..6], &system.services.uds.mac);
        assert_eq!(&found.network[0x0c..0x10], &[0, 0x1f, 0x32, 0x15]);
        assert_eq!(&found.network[0x18..0x1c], &0x1357_2468u32.to_be_bytes());
        assert_eq!(found.network[6], 11);
        let mut client = room::Client::connect(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), &found, Instant::now(),
        ).unwrap();
        loop {
            poll(&mut system);
            client.poll(Instant::now()).unwrap();
            if client.status() == room::ClientStatus::Full {
                break;
            }
            assert!(Instant::now() < deadline, "unfinished UDS connection was not rejected");
        }
        request(&mut system, &buffer, Header::new(0x0008, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        request(&mut system, &buffer, Header::new(0x000B, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 2), 3);
        request(&mut system, &buffer, Header::new(0x0003, 0, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
    }

    #[test]
    fn host_creation_rejects_bad_buffers_and_metadata() {
        let (mut system, buffer) = system_with_thread();
        system.services.uds.enabled = true;
        let memory = system.kernel.objects.insert(KObject::SharedMemory(SharedMemory {
            name: "UDS".into(), address: 0, size: 0x1000, paddr: 0, mapped_at: None,
        }));
        let handle = system.kernel.handles.create(&mut system.kernel.objects, memory, "UDS");
        buffer.set(&mut system.memory, 1, 0x1000);
        buffer.set(&mut system.memory, 13, Descriptor::handles(1));
        buffer.set(&mut system.memory, 14, handle);
        request(&mut system, &buffer, Header::new(0x001B, 12, 2));
        let addr = 0x1400_0000;
        let block = system.memory.phys.allocate(MemoryRegion::Base, 0x1000).unwrap();
        system.memory.map(addr, block.addr, 0x1000, Permission::RW, MemoryState::Private);
        let mut network = [0; discovery::NETWORK_SIZE];
        network[8] = 1;
        network[0x1d] = 1;
        assert!(system.memory.write_bytes_quiet(addr, &network));
        buffer.set(&mut system.memory, 1, 7);
        request(&mut system, &buffer, Header::new(0x001D, 1, 4));
        assert_eq!(buffer.get(&mut system.memory, 1), INVALID_SIZE);
        buffer.set(&mut system.memory, 1, 9);
        buffer.set(&mut system.memory, 2, Descriptor::static_buffer(discovery::NETWORK_SIZE as u32, 1));
        buffer.set(&mut system.memory, 3, addr);
        buffer.set(&mut system.memory, 4, Descriptor::static_buffer(9, 0));
        buffer.set(&mut system.memory, 5, addr + 0x200);
        request(&mut system, &buffer, Header::new(0x001D, 1, 4));
        assert_eq!(buffer.get(&mut system.memory, 1), COMMAND_NOT_ALLOWED);
        network[0x1d] = 2;
        assert!(system.memory.write_bytes_quiet(addr, &network));
        buffer.set(&mut system.memory, 1, 9);
        buffer.set(&mut system.memory, 2, Descriptor::static_buffer(discovery::NETWORK_SIZE as u32, 0));
        request(&mut system, &buffer, Header::new(0x001D, 1, 4));
        assert_eq!(buffer.get(&mut system.memory, 1), INVALID_SIZE);
        assert!(system.services.uds.host.is_none());
    }

    fn initialized_system() -> (System, CommandBuffer, u32) {
        let (mut system, buffer) = system_with_thread();
        system.services.uds.enabled = true;
        let thread = system.kernel.current_thread.unwrap();
        system.kernel.thread_mut(thread).status = ThreadStatus::Running;
        let memory = system.kernel.objects.insert(KObject::SharedMemory(SharedMemory {
            name: "UDS".into(), address: 0, size: 0x4000, paddr: 0, mapped_at: None,
        }));
        let handle = system.kernel.handles.create(&mut system.kernel.objects, memory, "UDS");
        buffer.set(&mut system.memory, 1, 0x4000);
        buffer.set(&mut system.memory, 2, 0x1234_5678);
        buffer.set(&mut system.memory, 13, Descriptor::handles(1));
        buffer.set(&mut system.memory, 14, handle);
        request(&mut system, &buffer, Header::new(0x001B, 12, 2));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        let address = 0x1400_0000;
        let block = system.memory.phys.allocate(MemoryRegion::Base, 0x4000).unwrap();
        system.memory.map(address, block.addr, 0x4000, Permission::RW, MemoryState::Private);
        (system, buffer, address)
    }

    fn bind(system: &mut System, buffer: &CommandBuffer, id: u32) -> ObjectId {
        buffer.set(&mut system.memory, 1, id);
        buffer.set(&mut system.memory, 2, 0x1000);
        buffer.set(&mut system.memory, 3, 7);
        buffer.set(&mut system.memory, 4, 0xffff);
        request(system, buffer, Header::new(0x0012, 4, 0));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        system.kernel.resolve(buffer.get(&mut system.memory, 3)).unwrap()
    }

    #[test]
    fn game_ipc_scans_connects_and_exchanges_packets() {
        let _lock = HOST_PORT_LOCK.lock().unwrap();
        let (mut host, host_buffer, haddr) = initialized_system();
        let (mut client, client_buffer, caddr) = initialized_system();
        let mut network = [0; discovery::NETWORK_SIZE];
        network[8] = 1;
        network[0x0c..0x10].copy_from_slice(&[0, 0x1f, 0x32, 0x15]);
        network[0x10..0x14].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        network[0x14] = 4;
        network[0x1d] = 4;
        assert!(host.memory.write_bytes_quiet(haddr, &network));
        assert!(host.memory.write_bytes_quiet(haddr + 0x200, b"password\0"));
        host_buffer.set(&mut host.memory, 1, 9);
        host_buffer.set(&mut host.memory, 2, Descriptor::static_buffer(discovery::NETWORK_SIZE as u32, 1));
        host_buffer.set(&mut host.memory, 3, haddr);
        host_buffer.set(&mut host.memory, 4, Descriptor::static_buffer(9, 0));
        host_buffer.set(&mut host.memory, 5, haddr + 0x200);
        request(&mut host, &host_buffer, Header::new(0x001D, 1, 4));
        assert_eq!(host_buffer.get(&mut host.memory, 1), 0);

        let (_, scan_event) = client.kernel.create_event(ResetType::OneShot, "scan");
        client_buffer.set(&mut client.memory, 1, 0x1000);
        client_buffer.set(&mut client.memory, 4, 0xffff_ffff);
        client_buffer.set(&mut client.memory, 5, 0x0000_ffff);
        client_buffer.set(&mut client.memory, 15, 0x1234_5678);
        client_buffer.set(&mut client.memory, 16, 4);
        client_buffer.set(&mut client.memory, 17, Descriptor::handles(1));
        client_buffer.set(&mut client.memory, 18, scan_event);
        client_buffer.set(&mut client.memory, 19, (0x1000 << 4) | 0xc);
        client_buffer.set(&mut client.memory, 20, caddr + 0x1000);
        request(&mut client, &client_buffer, Header::new(0x000F, 16, 4));
        assert!(client.services.uds.scan.is_some());
        let scan = client.services.uds.scan.as_ref().unwrap();
        scan.socket.query_with_lobby(SocketAddrV4::new(Ipv4Addr::LOCALHOST, discovery::PORT), scan.filter).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            poll(&mut host);
            poll(&mut client);
            if !client.services.uds.discovered.is_empty() { break; }
            assert!(Instant::now() < until, "UDS scan timed out");
        }
        client.services.uds.scan.as_mut().unwrap().pending.deadline = Instant::now();
        poll(&mut client);
        client.reschedule();
        assert_eq!(client_buffer.get(&mut client.memory, 1), 0);
        assert_eq!(client_buffer.header(&mut client.memory), Header::new(0x000F, 1, 2));
        assert_eq!(client_buffer.get(&mut client.memory, 3), caddr + 0x1000);
        assert_eq!(client.memory.read32(caddr + 0x1000), 0x1000);
        assert_eq!(client.memory.read32(caddr + 0x1008), 1);
        assert_eq!(client.memory.read32(caddr + 0x100c), client.memory.read32(caddr + 0x1020));
        let mut scan_output = [0; 0x1000];
        assert!(client.memory.read_bytes_quiet(caddr + 0x1000, &mut scan_output));
        let entry = &scan_output[12..];
        let vendor = &entry[0x1c + 12 + 10 + 9..];
        assert_eq!(&vendor[..2], &[0xdd, 0x34]);
        let tag21 = &vendor[2..2 + 0x34];
        assert_eq!(&tag21[..4], &[0, 0x1f, 0x32, 0x15]);
        network = [0; discovery::NETWORK_SIZE];
        network[..6].copy_from_slice(&entry[8..14]);
        network[6] = entry[5];
        network[8] = 1;
        network[0x0c..0x2b].copy_from_slice(&tag21[..0x1f]);
        let tag24 = &vendor[2 + 0x34..];
        assert_eq!(&tag24[..2], &[0xdd, 0x8e]);
        assert!(client.memory.write_bytes_quiet(caddr, &network));
        assert!(client.memory.write_bytes_quiet(caddr + 0x200, b"password\0"));
        let mut tag = [0u8; 0xfe];
        tag[..0x8e].copy_from_slice(&tag24[2..2 + 0x8e]);
        assert!(client.memory.write_bytes_quiet(caddr + 0x400, &tag));
        assert!(client.memory.write_bytes_quiet(caddr + 0x500, &[0; 0xfe]));
        let tls = client.kernel.current().unwrap().tls;
        let static_slot = tls + zakuro_common::memory_map::TLS_IPC_STATIC_BUFFERS;
        client.memory.write32(static_slot, Descriptor::static_buffer(0x280, 0));
        client.memory.write32(static_slot + 4, caddr + 0x800);
        client_buffer.set(&mut client.memory, 1, Descriptor::static_buffer(discovery::NETWORK_SIZE as u32, 1));
        client_buffer.set(&mut client.memory, 2, caddr);
        client_buffer.set(&mut client.memory, 3, Descriptor::static_buffer(0xfe, 2));
        client_buffer.set(&mut client.memory, 4, caddr + 0x400);
        client_buffer.set(&mut client.memory, 5, Descriptor::static_buffer(0xfe, 3));
        client_buffer.set(&mut client.memory, 6, caddr + 0x500);
        request(&mut client, &client_buffer, Header::new(0x001F, 0, 6));
        assert_eq!(client_buffer.get(&mut client.memory, 1), 0);
        assert_eq!(client.memory.read32(caddr + 0x800), 0x1234_5678);
        assert_eq!(client.memory.read16(caddr + 0x820), 1);

        let connect = |client: &mut System, pass: &[u8; 9]| {
            assert!(client.memory.write_bytes_quiet(caddr + 0x200, pass));
            client_buffer.set(&mut client.memory, 1, 1);
            client_buffer.set(&mut client.memory, 2, 9);
            client_buffer.set(&mut client.memory, 3, Descriptor::static_buffer(discovery::NETWORK_SIZE as u32, 1));
            client_buffer.set(&mut client.memory, 4, caddr);
            client_buffer.set(&mut client.memory, 5, Descriptor::static_buffer(9, 0));
            client_buffer.set(&mut client.memory, 6, caddr + 0x200);
            request(client, &client_buffer, Header::new(0x001E, 2, 4));
        };
        connect(&mut client, b"badpass!\0");
        loop {
            poll(&mut host);
            poll(&mut client);
            if client.services.uds.client.is_none() { break; }
            assert!(Instant::now() < until, "UDS rejection timed out");
        }
        client.reschedule();
        assert_eq!(client_buffer.get(&mut client.memory, 1), errors::NOT_CONNECTED.0);
        connect(&mut client, b"password\0");
        loop {
            poll(&mut host);
            poll(&mut client);
            if client.services.uds.client.as_ref().is_some_and(|client| client.pending.is_none()) { break; }
            assert!(Instant::now() < until, "UDS connection timed out");
        }
        client.reschedule();
        assert_eq!(client_buffer.get(&mut client.memory, 1), 0);
        request(&mut client, &client_buffer, Header::new(0x000B, 0, 0));
        assert_eq!(client_buffer.get(&mut client.memory, 2), 9);
        assert_eq!(client_buffer.get(&mut client.memory, 4), 0x0003_0002);
        assert_eq!(client_buffer.get(&mut client.memory, 13), 0x0003_0402);

        let host_event = bind(&mut host, &host_buffer, 2);
        let client_event = bind(&mut client, &client_buffer, 2);
        let payload = vec![0x5a; MAX_PACKET_SIZE];
        assert!(client.memory.write_bytes_quiet(caddr + 0x2000, &payload));
        client_buffer.set(&mut client.memory, 2, 1);
        client_buffer.set(&mut client.memory, 3, 7);
        client_buffer.set(&mut client.memory, 4, 0x5c8 / 4);
        client_buffer.set(&mut client.memory, 5, MAX_PACKET_SIZE as u32);
        client_buffer.set(&mut client.memory, 7, Descriptor::static_buffer(0x5c8, 5));
        client_buffer.set(&mut client.memory, 8, caddr + 0x2000);
        request(&mut client, &client_buffer, Header::new(0x0017, 6, 2));
        assert_eq!(client_buffer.get(&mut client.memory, 1), 0);
        loop {
            poll(&mut host);
            if !host.services.uds.bindings[&2].packets.is_empty() { break; }
            assert!(Instant::now() < until, "UDS data timed out");
        }
        assert!(matches!(host.kernel.objects.get(host_event), Some(KObject::Event(event)) if event.signaled));
        let hslot = host.kernel.current().unwrap().tls + zakuro_common::memory_map::TLS_IPC_STATIC_BUFFERS;
        host.memory.write32(hslot, Descriptor::static_buffer(0x600, 0));
        host.memory.write32(hslot + 4, haddr + 0x2000);
        host_buffer.set(&mut host.memory, 1, 2);
        host_buffer.set(&mut host.memory, 3, 4);
        request(&mut host, &host_buffer, Header::new(0x0014, 3, 0));
        assert_eq!(host_buffer.get(&mut host.memory, 1), INVALID_SIZE);
        host_buffer.set(&mut host.memory, 1, 2);
        host_buffer.set(&mut host.memory, 3, 0x600);
        request(&mut host, &host_buffer, Header::new(0x0014, 3, 0));
        assert_eq!(host_buffer.get(&mut host.memory, 2), MAX_PACKET_SIZE as u32);
        assert_eq!(host_buffer.get(&mut host.memory, 3), 2);
        let mut received = vec![0; MAX_PACKET_SIZE];
        assert!(host.memory.read_bytes_quiet(haddr + 0x2000, &mut received));
        assert_eq!(received, payload);
        host_buffer.set(&mut host.memory, 2, 2);
        host_buffer.set(&mut host.memory, 3, 7);
        host_buffer.set(&mut host.memory, 4, 1);
        host_buffer.set(&mut host.memory, 5, 4);
        host_buffer.set(&mut host.memory, 7, Descriptor::static_buffer(4, 5));
        host_buffer.set(&mut host.memory, 8, haddr + 0x2000);
        request(&mut host, &host_buffer, Header::new(0x0017, 6, 2));
        assert_eq!(host_buffer.get(&mut host.memory, 1), 0);
        loop {
            poll(&mut client);
            if !client.services.uds.bindings[&2].packets.is_empty() { break; }
            assert!(Instant::now() < until, "UDS reply timed out");
        }
        assert!(matches!(client.kernel.objects.get(client_event), Some(KObject::Event(event)) if event.signaled));
        client.memory.write32(static_slot, Descriptor::static_buffer(4, 0));
        client.memory.write32(static_slot + 4, caddr + 0x3000);
        client_buffer.set(&mut client.memory, 1, 2);
        client_buffer.set(&mut client.memory, 3, 4);
        request(&mut client, &client_buffer, Header::new(0x0014, 3, 0));
        assert_eq!(client_buffer.get(&mut client.memory, 2), 4);
        assert_eq!(client_buffer.get(&mut client.memory, 3), 1);
        assert_eq!(client.memory.read32(caddr + 0x3000), 0x5a5a_5a5a);
        request(&mut host, &host_buffer, Header::new(0x0008, 0, 0));
        poll(&mut client);
        assert!(client.services.uds.client.is_none());
    }

    #[test]
    fn cancelled_scan_does_not_write_to_reused_memory() {
        let (mut client, buffer, addr) = initialized_system();
        let (_, event) = client.kernel.create_event(ResetType::OneShot, "scan");
        buffer.set(&mut client.memory, 1, 0x1000);
        buffer.set(&mut client.memory, 4, u32::MAX);
        buffer.set(&mut client.memory, 5, 0xffff);
        buffer.set(&mut client.memory, 15, 123);
        buffer.set(&mut client.memory, 16, 1);
        buffer.set(&mut client.memory, 17, Descriptor::handles(1));
        buffer.set(&mut client.memory, 18, event);
        buffer.set(&mut client.memory, 19, (0x1000 << 4) | 0xc);
        buffer.set(&mut client.memory, 20, addr + 0x1000);
        request(&mut client, &buffer, Header::new(0x000F, 16, 4));
        let thread = client.services.uds.scan.as_ref().unwrap().pending.thread;
        client.kernel.thread_mut(thread).status = ThreadStatus::Dead;
        buffer.set(&mut client.memory, 0, 0xfeed_beef);
        client.memory.write32(addr + 0x1000, 0xdead_beef);
        poll(&mut client);
        assert!(client.services.uds.scan.is_none());
        assert_eq!(buffer.get(&mut client.memory, 0), 0xfeed_beef);
        assert_eq!(client.memory.read32(addr + 0x1000), 0xdead_beef);
    }
}
