# ADR-018: Drone link transports (Wi-Fi, LoRa, MAVLink telemetry radio)

- **Status:** Proposed
- **Date:** 2026-12-06
- **Revision:** 1 (draft for maintainer review)

- **Depends on:** ADR-015 (postcard payloads, hand-rolled frame header), ADR-016 (pure-Rust rustls provider), ADR-017 (mesh identity authentication and TLS channel binding)
- **Governed by:** `.cursor/rules/crypto-boundary.mdc`, `.cursor/rules/docs-discipline.mdc`

This ADR is a proposal. Nothing in it is normative until the maintainer marks it Accepted. It allocates no message codes, bound constants, algorithm codes, or golden vectors. Those are maintainer-only and are listed under *Open questions*.

## Context

The goal is for a drone to join the mesh and act as a communication node: a flying relay that lets ground nodes reach each other when they have no direct path.

Three physical links are in scope:

| Link | Typical hardware | Rough throughput | Packet shape |
|---|---|---|---|
| Wi-Fi (IP) | Raspberry Pi companion computer on the drone, ground laptop or Pi | Mbps | Reliable byte stream over TCP |
| LoRa | SX127x or SX126x module, often behind an ESP32 or a USB serial bridge | Well under 1 kbps to tens of kbps, depending on spreading factor | Small, lossy datagrams, roughly 50 to 250 bytes |
| MAVLink telemetry radio | SiK or similar radio paired to a Pixhawk | About 57.6 kbps air rate, shared with flight telemetry | MAVLink frames; arbitrary bytes carried in `TUNNEL` messages, small payload per frame |

ADR-017 is built for a reliable byte stream. It runs TLS 1.3, then `AUTH_INIT`, `AUTH_RESPONSE`, and `AUTH_CONFIRM`, each carrying certificates. The authentication messages are bounded at 4096, 4096, and 1024 bytes (`crates/mw-proto/src/bounds.rs`), and the cumulative pre-authentication budget is 16 384 bytes (ADR-017 §*Pre-authentication resource bounds*). Add TLS records and the certificate chain and a single mutual authentication is several kilobytes over several round trips.

That fits Wi-Fi with no changes. It does not fit LoRa or a shared telemetry radio: at a few hundred bytes per second with packet loss, a handshake takes tens of seconds to minutes, and the radio carries nothing else meanwhile. ADR-015 already names the degraded-link case as a design force for payload size.

## Decision

Split the work by link class. Do not weaken ADR-017 to fit the slow links.

### 1. Stream links (Wi-Fi first): reuse ADR-017 unchanged

- The drone carries a Linux companion computer (Raspberry Pi 4 or 5) that runs `mw-agent` as an ordinary mesh node.
- The link is TCP over Wi-Fi. `mw-transport` and `mw-session` are used exactly as ADR-017 specifies. No new wire format, no new bounds.
- The drone node relays mesh frames between ground nodes it is authenticated to. Relay policy belongs to `mw-trust` and `mw-policy`, not to the transport.
- Build target: `aarch64-unknown-linux-musl`, static, following the existing musl build gate.

This is the first deliverable because it needs no new security design. It needs Slices 4 and 5 finished and `mw-agent` doing real work.

### 2. Packet links (LoRa and MAVLink): new datagram profile, separate ADR

Slow links get a **datagram profile** designed in its own follow-up ADR. This ADR records only the constraints that profile must meet:

1. **Same identities.** It authenticates the same `NodeId` and `NodeCertificate` as ADR-017. No second identity system.
2. **Authenticate once over a fast link where possible.** A drone and a ground node that already authenticated over Wi-Fi or a wired link before flight may carry that trust onto the slow link. How that is bound and how long it lasts is the follow-up ADR's job, and it must respect certificate lifetimes (ADR-017 coupling to short certificate lifetimes).
3. **Small frames.** Every frame fits one radio packet, or is split with explicit fragment headers and reassembly bounded before allocation (ADR-017 §*Bounds-before-allocation obligation*).
4. **Loss tolerant.** Replay protection that survives dropped and reordered packets. No reliance on in-order delivery.
5. **No new crypto outside `mw-crypto`.** Any AEAD or key schedule lives behind the crypto-agility boundary, tagged with `AlgId`.
6. **Fail closed.** Unknown or oversized frames are typed rejections, same as `docs/spec/wire-registry.md`.

### 3. Radio adapters are dumb pipes

- An ESP32 or a LoRa USB bridge is a radio modem only. It moves bytes and does not hold mesh keys or make trust decisions. `mw-agent` does not run on it.
- For MAVLink, the companion computer tunnels mesh datagrams in `TUNNEL` messages through the flight controller and SiK radio. Mesh traffic must be rate-limited so it never starves flight telemetry or RC failsafe traffic.

### 4. Crate placement (proposed)

- Stream links: no new crate. `mw-transport` already owns TCP and TLS.
- Packet links: a new `mw-link` crate (name open) that exposes a `DatagramLink` trait with LoRa-serial and MAVLink-tunnel implementations. It must not depend on `mw-identity`, `mw-session`, or `mw-trust`, mirroring the `mw-transport` row in ADR-017 §*Crate ownership*. Adding it changes the crate graph, so it needs maintainer approval.

## Alternatives considered

- **Run full ADR-017 over LoRa and MAVLink.** Rejected. Handshake size and round trips are far past what these links carry in reasonable time, and loss makes TCP-style streams unreliable.
- **Unauthenticated relay on the slow links, security only end to end.** Rejected for now. It lets anyone inject traffic and burn scarce airtime. Revisit if end-to-end payload signing turns out to be enough.
- **Run the agent on the ESP32.** Rejected. The agent depends on std and tokio, and putting long-term keys on a radio modem widens the attack surface.

## Consequences

- The Wi-Fi drone demo depends only on finishing Slice 4 (machine), Slice 5 (driver), and a minimal `mw-agent`, plus an aarch64 musl build.
- LoRa and MAVLink need a second ADR and new wire registry entries before any code.
- Mesh traffic on a MAVLink radio competes with flight safety traffic. A hard rate cap is a safety requirement, not a tuning knob.

## Safety and scope

The drone is a communication relay. This ADR adds no flight control, targeting, or payload actuation. Autonomous weaponization remains an explicit non-goal (`docs/01-prd.md`). Mesh software never commands the flight controller; on the MAVLink link it only sends and receives `TUNNEL` data.

## Open questions (maintainer decides)

1. Accept the split: stream links now under ADR-017, packet links under a follow-up ADR.
2. Name and crate edges for the packet-link crate.
3. LoRa hardware and region settings (frequency band, spreading factor, duty cycle limits).
4. MAVLink: which `TUNNEL` payload type value to use, and the mesh rate cap on the telemetry radio.
5. Whether pre-flight authentication over a fast link may seed trust on a slow link, and for how long.
6. Companion computer model (Pi 4 or Pi 5).

## Next steps

1. Finish Slice 4 (`ops/loop/QUEUE.md` T2 to T7) and Slice 5 (driver over real TCP).
2. Make `mw-agent` and `mw-ca` minimal: issue a certificate, start a node, complete one mutual authentication between two machines over TCP.
3. Add the `aarch64-unknown-linux-musl` build and run `mw-agent` on a Pi.
4. Wi-Fi drone demo: ground node A, drone node, ground node B; A reaches B only through the drone.
5. Draft the packet-link ADR (ADR-019 or next free number), then LoRa, then MAVLink.
