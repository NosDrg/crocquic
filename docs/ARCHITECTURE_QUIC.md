# Architecture, version .2

The executable has one transport stack: QUIC v1/TLS 1.3 over UDP. The croc framed
messages, PAKE key confirmation, AES-GCM encryption, metadata checks, archive
validation, chunking, hashing, throttling and resume remain application logic.

`src/relay` replaces `src/tcp`: room pairing, admission limits and forwarding
operate on QUIC stream adapters. The listener backend and comm dialer fail closed
when QUIC is uninitialized; they have no stream-socket implementation. Analytics,
HTTP IP lookups, updates, SOCKS/CONNECT, web, SSH, stored transfers and the
Tailcat/Tailscale backend have been removed from the source tree used to build
this executable. The application DNS resolver rejects a request for DNS stream
fallback. External Go libraries may contain other network implementations;
production code selects only ICE UDP4/UDP6 and does not invoke them.

A standalone relay binds one UDP port (default 9009). QUIC stream prefaces route
streams to logical control/data channels. 9010... are channel IDs, not network
listeners. An owned quic.Transport and PacketConn are explicitly closed so a
stopped relay releases its actual UDP port.

Without a configured external relay, the sender starts an embedded relay and
publishes LAN discovery on UDP 39009. A private, short-lived same-user endpoint
hint also allows two terminals on the same machine to connect when multicast
loopback is unavailable. The hint holds no transfer code/key and confers no
admission or file-decryption authority; full PAKE is mandatory.

Peer control is authenticated by PAKE/key confirmation. The sender's route
policy and parallelism are sent inside the encrypted control channel. Direct
QUIC uses UDP ICE/STUN candidates with HMAC-authenticated offers/answers and
mutual certificate pins. Ordinary connectivity failure in auto mode falls back
to QUIC relay; identity/MAC/pin failures remain fatal. Direct file data bypasses
the relay while rendezvous/control continues through it.

Relay identities are ephemeral Ed25519 keys generated with crypto/rand at
process startup and kept in memory. The default relay TLS connection encrypts
transport but does not establish CA-backed relay identity. This follows the
original untrusted-relay model: PAKE authenticates the end peers, and the relay
cannot decrypt file data. This is distinct from PKI-authenticated relay TLS.
Direct connections additionally pin both peer certificates after PAKE.
An internal Config.CAFile API remains available and retains strict PKI checks;
it is not required or exposed as a setup step in the normal CLI.

Generated receive codes use the upstream cryptographic codephrase generator;
PAKE salts/session material and AEAD nonces remain random. --remember stores
explicit preferences in a separate crocquic profile, never generated codes or
private keys. Expired fast-admission tokens are skipped locally in favor of
full PAKE over QUIC, rather than generating expected-rejection debug noise.

Real QUIC fixtures replace socket fixtures in the inherited protocol tests.
Some fixtures bind a separate UDP listener per logical channel to isolate the
room engine; the production CLI integration tests exercise one shared UDP port.
No raw stream sockets are opened by these fixtures.

Explicit datagram-family helpers avoid Go wildcard capability probes that create unconnected stream sockets. Linux amd64 integration tests install a fatal kernel guard against every IP stream-socket creation; see the test report.


## UDP policy boundary (.3)

The public croc.New constructor always enables the authenticated QUIC protocol.
The CLI wires only a QUIC manager into comm/relay; unset factories fail closed.
Hostname resolution is explicit UDP-only, including the old models helper.
ICE receives udpOnlyNet for OS, explicit-IP and virtual test networks; all stream
methods fail before delegation and all generic datagram methods select an
explicit address family. Active stream ICE is disabled and signaling rejects
non-UDP candidates. Optional X11 clipboard transport is forced to local Unix IPC.

Terminal progressbar is a local MIT-licensed adaptation without its HTTP server,
so net/http is absent from the CLI dependency graph. General-purpose Go/Pion
packages can retain stream types internally; they are not an enabled transport.
Behavior is checked by negative unit tests, the inherited Linux syscall guard,
and qlog showing negotiated QUIC handshakes and STREAM payloads.

Internet relay deployment is documented in RELAY_INTERNET_VI.md. The physical
server port is UDP 9009; data channel numbers are multiplexed logical IDs.
