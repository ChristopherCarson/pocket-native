# Local wireless multiplayer implementation plan

## Objective

Add Nintendo 3DS local wireless multiplayer to Pocket Native at the runtime and
HLE service level. Mario Kart 7 is the initial proof of concept. The
implementation must not modify individual recompiled games or synchronize
emulator state, framebuffers, save states, or complete game memory.

The player-visible goal is:

- each handheld runs an independent copy of the recompiled game;
- the game retains responsibility for its gameplay synchronization;
- Pocket Native translates its `nwm::UDS` requests into communication over the
  local Linux IP network.

Azahar's current local wireless implementation is not a reliable reference for
Mario Kart 7: historical Citra behavior was known to work for this title.
Implementation decisions should therefore be based on IPC traces from Pocket
Native and documented Nintendo 3DS behavior, not by assuming Azahar parity.

## Current repository state

UDS support is experimental and incomplete.

- `ZAKURO_UDS_EXPERIMENTAL=1` enables preliminary initialization, finalization,
  status and channel queries, bounded receive-channel binding, host
  advertisement, client scanning and joining, and packet send/receive IPC.
  It also enables experimental two-cartridge DLP hosting, scanning, joining and
  session handoff. Unimplemented operations return an error. Without the
  switch, existing behavior remains.
- UDS discovery returns synthetic beacons and node metadata using the
  Pocket Native transport; it does not produce real encrypted 3DS beacons.
  A service-level test exercises scanning, passphrase-checked joining and
  bidirectional packet exchange. Two interpreted Mario Kart 7 instances in an
  isolated network namespace have joined, selected Grand Prix and started
  the same race, each showing the other player's kart. This is a first
  multiplayer-testable build; no complete race, handheld session or
  repeated session has been verified.
- `APT:Wrap` and `APT:Unwrap` implement the documented AES-CCM layout with a
  Pocket Native key instead of the console's key. Wrapped data round-trips
  between Pocket Native instances but is not compatible with real consoles.
- A nonblocking LAN discovery transport exchanges network metadata for UDS
  and DLP. Advertisements are unauthenticated and are not compatible with
  real 3DS systems.
- The fake-client scan sends periodic LAN queries and polls for replies while
  the game is running. The standalone room transport can exchange the child
  title information and node identities as bounded, reassembled UDP chunks.
  The game-facing scan can return matching title and server information when
  the room supplies a consistent node list. Signal strength is reported as
  strong because this transport has no radio-strength measurement.
- On a host request, the experimental DLP service can extract the child CIA's
  plaintext icon metadata from the cartridge and prepare title information
  without decrypting or distributing the child application. Host requests
  advertise this information and accept fake clients automatically; manual
  acceptance and actual game-content distribution are not implemented.
- A separate experimental room transport can advertise a session, accept
  bounded peers, route datagrams, and expire inactive peers. A standalone
  client retries joining and refreshes membership while polled. The DLP service
  uses this transport for hosting, joining, node lists and a retrying
  two-cartridge distribution/passphrase handshake.
  Its UDP packets are best-effort, its endpoints are unauthenticated, and
  peers expire after 30 seconds of inactivity. The UDS join checks a
  session-bound SHA-256 passphrase digest, but this is not secure peer
  authentication and does not provide confidentiality. Discovery carries
  its endpoint separately from guest application data. This transport does not implement
  the real 3DS wireless protocol or a multiplayer-testable game session.
  Lobby chunks and their checksum detect accidental corruption and mixed
  revisions but do not authenticate the sender. Use only on trusted LANs.
- `engine/core/src/services/mod.rs` dispatches unknown network services through
  `offline`.
- `nwm::UDS` is classified as a network service.
- `offline` currently returns `UDS_WIRELESS_OFF` (`0xC9411002`) for every
  unhandled UDS command.
- `engine/common/src/result.rs` defines that code as the result returned when
  wireless is off or UDS was used before initialization.
- `engine/core/src/services/mod.rs` already records unimplemented service
  commands in `ServiceState::unimplemented`, but UDS request parameters are not
  retained for unimplemented requests.
- `misc.rs` only handles small, unrelated service families; it does not contain
  UDS handling.

Unhandled UDS commands return wireless-off rather than generic success, but
other required services can still return generic success.

### Mario Kart 7 probe

Two interpreted Linux instances in an isolated network namespace displayed
both players in a DLP room. Starting the session exercised the distribution
and passphrase commands on the host and the passphrase command on the client.
The host initially showed a communication error at UDS `CreateNetwork2`
(`0x001D`). After host and scan support was added, the client found but
rejected the gameplay network because its host address differed from the
previous DLP lobby. With a consistent virtual address, two interpreted
instances joined the gameplay network and exchanged packets in both
directions. Both remained on the "Please wait" screen in an extended probe;
the host later reported a communication error after the client probe ended.
A further probe ran both instances at approximately 40% of console speed.
The first 80 sampled packets in each direction had matching normalized
fingerprints at the other peer, and no receive-queue drops were logged, but
both games still waited. These samples do not establish reliable delivery
throughout the session or explain the synchronization failure. The probes
also returned offline errors for two friends-service calls; their relevance
is unknown; their first occurrences preceded the UDS handoff. In separate
probes, changing one console's Mii ID, Mii and shared-page MAC, and console
hash, or loading the packaged Mii resource placeholder, did not advance
either game. Both games observed two connected UDS nodes in the status
reply. A later trace found that the sampled initial reliable PRUDP messages
were acknowledged by their peers; this does not establish that the overall
game handshake completed. In another probe, both games repeatedly queried
only their own node information, and sampled friends-service failures were
recorded before the UDS join. These experiments do not establish which
game-side condition remains unsatisfied. No race or handheld session has
been verified.

A subsequent probe showed that both games continued pulling nonempty packets
while waiting, interspersed with many empty receive polls. After an initial
reliable message, the host receive thread entered a repeating poll-and-sleep
cycle. This does not show whether the application accepted the messages or
what state it expects next.

A Citra capture of a working two-console session explained the stall. After
the PRUDP connection, each game broadcasts a block that carries its Mii,
wrapped with `APT:Wrap` (96 bytes, an 8-byte nonce at offset 12, wrapped to
112 bytes). The peer unwraps it with `APT:Unwrap`. Both commands were
success-only stubs that left their output untouched, so each game received
an empty Mii. Its handshake state stopped at `01 00` instead of advancing to
`01 01` and `02 00`. With both commands implemented, the probe's games pass
the handshake, as in the capture, and reach the race. The slower probe
instance occasionally dropped packets when its receive binding was full; the
race continued.

Download Play services are required for the initial lobby even when both
players have the game. Mario Kart 7 passes copied shared-memory and event
handles to `InitializeWithName`, although the published description calls
them moved handles; both descriptor forms are accepted.

## Scope

### Initial scope

- Two or more Pocket Native instances on one local IP network.
- Two-cartridge play: each instance already has its own game. Downloading or
  installing a game on a second device is not required.
- Mario Kart 7 host/client lobby discovery and joining.
- Only the Download Play fake-client and server operations actually used by
  the two-cartridge lobby, despite their service names.
- Linux sockets for transport.
- Automatic LAN discovery, as selected for the first implementation.
- UDP or acknowledged application packets as required by traced 3DS behavior.
- Shared multiplayer service state and event signaling.
- Bounded packet queues and validated packet lengths.
- Optional debug logging disabled by default.
- KNULLI deployment and H700/H700-like hardware.

### Deferred scope

- Automatic hotspot and access-point setup.
- Download Play guest software distribution.
- Internet multiplayer.
- Nintendo Network/friends services.
- Emulator-state synchronization or RetroArch-style lockstep netplay.
- General room/account infrastructure.
- Recompiling or modifying Mario Kart 7.

Automatic network setup belongs behind a launcher or platform helper. The UDS
service and transport abstraction should remain OS-independent.

## Technical structure

Add a dedicated UDS module and keep it separate from the Linux transport:

```text
nwm::UDS IPC
  -> UDSService
  -> UDSNetworkManager
  -> UDSSession
  -> IWirelessTransport
  -> LinuxWirelessTransport
```

Responsibilities:

- `UDSService`: handle IPC commands, shared memory, event handles, and correct
  result codes.
- `UDSNetworkManager`: manage network lifecycle, host/client role, node
  identifiers, and virtual network state.
- `UDSSession`: track participants and route packets between virtual nodes.
- `UDSDiscovery`: advertise and discover a session on the local IP network.
- `IWirelessTransport`: provide nonblocking send/receive and lifecycle methods.
- `LinuxWirelessTransport`: implement the selected socket backend and network
  interface behavior.

Add `nwm::UDS` state to `ServiceState` rather than storing session state in
global process variables. This keeps state tied to the runtime instance and
matches existing per-service state patterns.

## Required audit before implementation

Do not add networking based on command guesses. First trace Mario Kart 7 and
produce exact command records.

Audit:

1. `nwm::UDS` command IDs and parameter layouts.
2. Shared-memory addresses, sizes, permissions, and update behavior.
3. Event handle creation, waiting, and signaling.
4. Network creation, beacon, discovery, join, leave, and destroy flows.
5. Channel binding and packet send/receive semantics.
6. Broadcast and unicast addressing.
7. Packet ordering, acknowledgment, duplicate, timeout, and buffer ownership
   requirements.
8. The role of `nwm::INF`, `nwm::EXT`, `ac:u`, `soc:U`, `dlp:SRVR`, and
   `dlp:CLNT`; implement only services proven necessary.

Use existing tracing conventions before introducing a new framework:

```text
ZAKURO_UDS_DEBUG=1
ZAKURO_NETWORK_DEBUG=1
```

The logging switches are proposals and may be combined or renamed to match
Pocket Native's existing environment-variable conventions. They must be
disabled in normal builds and must not dump payload contents continuously.

Each debug record should include, when available:

- service name and IPC command ID;
- command name if confirmed;
- normal and translated parameters;
- result code;
- shared-memory and event handles;
- network and virtual node identifiers;
- packet size and direction;
- connection-state transition and timestamp;
- whether the command is unimplemented.

## Transport design

Prefer a small native Linux transport initially. Reuse Citra/Azahar code only
after license review and architectural fit; do not copy it wholesale.

The transport must:

- use nonblocking sockets;
- avoid main-thread blocking;
- use bounded packet queues;
- validate source, destination, channel, packet length, and session ID;
- support host/client, broadcast/unicast routing, shutdown, and peer timeout;
- avoid unbounded allocation or trust of network input;
- preserve arbitrary game payload bytes.

The network envelope may carry protocol version, session ID, source node,
destination node, channel, packet type, sequence, and payload length. This is
an implementation detail, not an assertion about 3DS wire behavior. The payload
sent to the 3DS HLE layer must remain unchanged.

UDP is suitable for gameplay packets only after tracing determines whether
ordering and reliability are required. Control operations and connection setup
may need application-level acknowledgments or a reliable transport. Do not
commit to UDP-only implementation until the trace establishes packet semantics.

## Discovery

The first proof of concept uses automatic LAN discovery:

1. host creates a network through `nwm::UDS`;
2. host creates a UDP session and starts advertising it;
3. client broadcasts a discovery request on the local network;
4. host/client runtimes exchange 3DS-style network metadata;
5. the runtime populates the virtual beacons seen by Mario Kart 7;
6. the player joins normally from the game;
7. the runtime registers virtual nodes and signals connection events.

Automatic hotspot setup remains separate from discovery.

## Implementation milestones

### Milestone 0: Baseline

- build and deploy the current runtime;
- confirm Mario Kart 7 single-player on both devices;
- confirm direct IP connectivity;
- record baseline FPS, CPU, memory, temperature, and frame time.

### Milestone 1: Audit and instrumentation

- add optional UDS tracing;
- launch and enter Mario Kart 7 local multiplayer;
- capture initialization, network, discovery, and packet attempts;
- document exact command IDs and state transitions;
- compare only proven Citra/Azahar behavior.

Acceptance: a documented, replayable trace identifies the first missing UDS
behavior and every command Mario Kart 7 invokes during lobby entry.

### Milestone 2: UDS initialization and local state

- add a dedicated UDS service module;
- model initialization and shutdown;
- add network, node, channel, shared-memory, and event state;
- return accurate result codes instead of the generic wireless-off code;
- add unit tests for IPC replies and state transitions.

Acceptance: Mario Kart 7 initializes local wireless without crashing or
waiting indefinitely.

### Milestone 3: Basic communication

- add the transport abstraction and Linux backend;
- support automatic LAN discovery;
- establish host/client sessions;
- exchange bounded test packets;
- implement clean shutdown and peer timeout.

Acceptance: two runtime instances establish a session and exchange test packets.

### Milestone 4: Network creation and discovery

- implement network creation and destruction;
- implement session advertisement and discovery;
- translate host metadata into the beacon format expected by the game;
- add virtual node registration.

Acceptance: the client sees the host's Mario Kart 7 multiplayer group in the
normal in-game interface.

### Milestone 5: Lobby

- implement join/leave state transitions;
- signal connection events;
- bind the required data channels;
- route discovery and lobby packets;
- preserve ordering and duplicate behavior established by the trace.

Acceptance: both players appear together in the Mario Kart 7 multiplayer lobby.

### Milestone 6: Race

- implement remaining packet and channel operations used by the race;
- resolve timeout, ordering, and reliability issues;
- run multiple starts and full race completion;
- measure overhead against the Milestone 0 baseline.

Acceptance: two devices complete a race and return to the lobby without a
runtime crash or stall.

### Milestone 7: Stability

Test:

- consecutive races and track changes;
- client and host disconnect/reconnect;
- host and client game shutdown;
- packet loss and peer timeout;
- low-memory and low-power KNULLI operation;
- both H700 handhelds with no external router.

Acceptance: session lifecycle is repeatable and multiplayer performance stays
within measured handheld limits.

## Performance and safety limits

- packet, event, node, and session counts must be bounded;
- no busy-wait polling or continuous payload logging;
- no blocking calls in the main game/rendering thread;
- no elevated CPU frequency or disabled thermal protection as a requirement;
- no hostnames, credentials, or fixed IP addresses compiled into the runtime;
- all incoming packet lengths and identifiers must be validated;
- game payload copying should be avoided or minimized.

## Verification

Use focused unit tests for service replies and state transitions, plus handheld
integration tests for the milestones. Capture before/after measurements for:

- FPS and frame-time consistency;
- CPU and memory utilization;
- network throughput;
- round-trip latency;
- packet loss;
- queue depth;
- CPU temperature;
- session recovery time.

## Documentation updates

- add this plan to the documentation index;
- update the Mario Kart 7 compatibility entry when a multiplayer proof exists;
- document discovery and debug switches;
- do not claim stable support until Milestone 7 passes on the target hardware.
