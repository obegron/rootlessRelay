# Changelog

## 0.6.11 — 2027-01-01

### Changed

- The admin interface answers only to `localhost`, to addresses, and to the names in the new setting
  `ADMIN_ALLOWED_HOSTS`. If you reach it by another name, for example behind a reverse proxy, set it.

### Security

- A web page opened on the relay's computer could change port forwards when the site gave its
  own name the address 127.0.0.1 (DNS rebinding). Requests from other web pages are refused now.

## 0.6.10 — 2026-12-30

### Added

- `IPV6_PEERS` connects a fixed set of VMs with private IPv6 (experimental). They can
  ping each other and reach the TCP and UDP ports that you list. Without it, nothing
  changes. See "Private IPv6 peers" in the README.

### Fixed

- A client that was refused, for example at `MAX_CONNECTIONS_PER_IP`, could stop the
  relay with a broken WebSocket frame.

## 0.6.9 — 2026-12-27

### Fixed

- A connection from a VM to a closed port of the gateway is refused at once.
  Before, the VM ignored the reset and tried again until it timed out.

## 0.6.8 — 2026-12-25

### Added

- `DELETE /api/rules/<id>?connections=close` also ends the TCP connections of a
  port forward. The VM gets a reset, so its side is gone at once.

## 0.6.7 — 2026-12-25

### Added

- `EGRESS` limits which addresses VMs may reach: `public`, `lan`, IPv4 ranges and host
  names, each with an optional port. Without it, nothing changes.
- `HOST_PORTS` lets VMs reach chosen services on the host's loopback address
  through the gateway, for example `HOST_PORTS=5000:41234` for a package or
  image cache at `10.0.2.2:5000`. All other gateway ports stay closed.

## 0.6.5 — 2026-12-22

### Changed

- A VM gets the IP address it asks for when that address is free and in the
  DHCP pool. The relay reads it from the DHCP request (option 50, or the
  current address in a renewal) or from the sender address of the first ARP
  packet. VMs that keep their address while the relay restarts, such as
  several VMs resumed from snapshots, no longer swap addresses when they come
  back in another order.

## 0.6.4 — 2026-12-22

### Fixed

- TCP keepalive probes are acknowledged. A Linux keepalive probe is an empty
  segment one below the expected sequence number, and the relay dropped it
  without the ACK that RFC 9293 requires. The VM then reset idle connections
  after its probes ran out: about 150 s for Go servers, which probe every 15 s
  nine times. For example, `docker run` through a port forward lost its
  `/wait` request when a container ran longer than that. Both forwarded and
  outbound connections are fixed. Probes that carry one old byte (BSD,
  Windows) were already acknowledged, and ordinary empty ACKs still get no
  reply.

## 0.6.3 — 2026-12-17

### Added

- Port forwards can take `host_port: 0` (or a blank Local Port in the admin
  UI) to use any free host port. The kernel picks the port, and a TCP+UDP
  rule gets the same number for both protocols.
- `POST /api/rules` also takes an array of up to 256 rules. The batch is all or
  nothing, and its port rules bind in parallel. Creating rules in batches of
  64 costs about 29 µs per rule, compared with about 200 µs for one rule per
  request.
- `npm run bench:port-allocation` benchmarks port allocation and the admin API.
- A relay started with `child_process.fork()` sends `ready` (with the bound
  WebSocket, admin and proxy ports), `vm-ip` and `vm-ip-released` messages
  to its parent, so a launcher does not have to poll the admin API. Ports set
  to 0 pick free ports. Waiting for `ready` took 51 ms where polling with a
  10 ms backoff took 80 ms.

### Fixed

- Creating a port forward now answers only after its listeners are bound, and
  the response holds the bound port. A port that cannot be bound returns an
  error (409 when it is already in use) and no rule is created. Before, the
  rule was created and returned even when binding failed.
- Two requests for the same host port at the same time can no longer both
  succeed.
- The startup log shows the bound port when a server port is 0.
- A port forward logs one line when it starts listening, naming the protocols,
  host address and VM target. Before, it logged one line per protocol.

## 0.6.2 — 2026-12-15

### Fixed

- TCP downloads keep moving even when the per-VM limit is smaller than
  one full segment. The relay splits the segment to fit the remaining budget.
- Both outbound TCP and port forwards deliver the VM's final reply after the
  host stops sending. A FIN following retransmitted data is now acknowledged
  even if all the data was already received.
- Late socket events from closed TCP and UDP flows no longer interfere with
  new connections that reuse the same addresses and ports.

- A malformed admin API request body no longer crashes the relay. Rule and
  nickname requests are validated, limited to 64 KiB, and must use
  `Content-Type: application/json`, so other web pages cannot create port
  forwards through a browser. Removing a session nickname now works.
- UDP port forwarding keeps one NAT mapping per external client, refreshed on
  use and expired when idle, instead of one per datagram. A burst of about
  10,000 datagrams no longer hangs the relay in an endless port search.
- VM UDP traffic to Internet hosts is no longer diverted to port-forward
  clients when its destination port happens to match a NAT mapping.
- `TCP_WINDOW_SIZE` above 65535 is rejected at startup instead of failing on
  the first connection.
- A SYN on an established outbound connection (e.g. after a VM reboot reuses a
  port) gets a challenge ACK (RFC 5961) so the VM can reset the stale
  connection, instead of being ignored. Ports of just-closed connections can
  be reused immediately.
- The relay no longer answers the VM's handshake-completing ACK with an extra
  ACK.
- Sessions that share a MAC address (cloned VMs, emulator defaults) get
  distinct IPs, and closing one no longer unregisters the other. DHCP
  requests always receive the session's own IP, so a VM cannot drain the pool
  by varying its client hardware address.
- `GATEWAY_IP` now determines the VM subnet; it was previously hard-coded to
  `10.0.2.0/24` in several places.
- HTTP proxy rules with a target path keep the query string and the client's
  path unchanged instead of normalizing them with `path.join`.
- Generated UDP datagrams with a computed checksum of zero now carry `0xffff`
  (RFC 768).
- The number of buffered out-of-order TCP ranges is bounded, so tiny segments
  cannot make each packet sort tens of thousands of ranges.

### Changed

- `LOG_LEVEL` defaults to `0`. Debug logging writes several lines per packet
  and cost about 8% of loopback throughput even with output discarded.
- The TCP retransmission timeout adapts to measured round-trip time (RFC 6298,
  with Karn's algorithm), bounded below by `TCP_RTO_MIN_MS`. Connections are
  aborted only after both `TCP_RTO_MAX_RETRANSMISSIONS` and
  `TCP_RTO_GIVE_UP_MS` are exhausted.

### Performance

- Each VM uses one timer to resume rate-limited downloads as bandwidth
  becomes available, replacing repeated polling per connection.
- UDP cleanup skips scanning the flow table until a flow could expire.
- Packet construction writes IPv4 addresses directly into the frame and
  uses 32-bit checksum reads even after a 14-byte Ethernet header.

- Outgoing frames are built in a single buffer instead of three, with one
  payload copy per segment.
- Internet checksums are computed with 32-bit reads, about 2.4x faster for
  full-size segments. Building and checksumming a 1460-byte TCP packet is
  about 3x faster overall.
- Clock reads are shared within each synchronous batch of work, and ACKs no
  longer cancel and re-create the retransmission timer. Both matter on hosts
  where reading the clock is a system call (HPET or ACPI PM clocksource).

## 0.6.1 — 2026-10-18

### Fixed

- Deduplicate overlapping out-of-order TCP receive ranges and deliver their
  remaining tails, including across sequence-number wraparound.
- Recover lost zero-window reopening updates with backed-off probes in both TCP
  directions, preserving byte accounting and cleaning up probe timers on close.
- Honor small nonzero peer MSS values and use the 536-byte IPv4 default when no
  MSS is advertised, as specified by RFC 9293 section 3.7.1.

### Changed

- Forward small outbound TCP writes without waiting for earlier ACKs, matching
  reverse TCP behavior and avoiding delayed-ACK stalls for interactive traffic.
  Pacing, congestion control, and flow control remain in effect.
- Use slow start below ssthresh (RFC 5681, with RFC 3465 byte counting) instead
  of always growing the congestion window by one segment per round trip.

## 0.6.0 — 2026-09-12

### Added

- Published `rootlessrelay` command for global installs and `npx`, with all runtime modules and the admin page included in the npm package.
- TCP retransmission timeouts with exponential backoff for handshakes, data, and connection teardown in both relay directions.
- Configurable adaptive, fixed, and disabled TCP pacing, with ACK-driven congestion control and loss recovery.
- Optional jumbo VM MTUs advertised through DHCP and TCP MSS negotiation.
- TCP input backpressure, bounded send queues, and delayed cumulative ACKs for VM uploads.
- Repeatable IP-stack, WebSocket/UDP, and TCP throughput benchmarks, Git revision comparisons, and relay CPU profiling.
- Regression tests for TCP stream integrity, flow control, retransmission, packet checksums, and UDP flow isolation.

### Changed

- Reduce forwarding overhead by reusing parsed addresses, avoiding transport-checksum copies, and batching socket writes.
- Restrict WebSocket write batching to unpaced mode to preserve the timing of paced bursts.
- Resume TCP output when WebSocket writes complete instead of polling transport backpressure on a timer.
- Aggregate rate-limit accounting within each millisecond while preserving exact expiration boundaries.
- Reuse UDP sockets per flow, with idle expiry and per-session flow limits.
- Update the locked `ws` dependency to 8.21.3.

### Fixed

- Load the admin page from the installed package directory when launched from another working directory.
- Preserve valid six-byte TCP payloads containing only spaces or zero bytes.
- Deliver data carried on the final outbound TCP handshake ACK.
- Resume queued TCP data on valid window-only ACKs and reject window changes from invalid ACKs.
- Ignore unnegotiated TCP window scaling and avoid counting data-bearing ACKs or window updates as duplicate ACKs.
- Isolate UDP flows that share a VM source port but use different remote endpoints.
- Handle IPv4 header lengths, packet padding, and transport checksum boundaries consistently.
- Make zero-delay benchmark ACKs immediate, and make backpressure tests explicitly exercise sink recovery.

See the [performance investigation](https://github.com/obegron/rootlessRelay/blob/v0.6.0/benchmarks/PERFORMANCE.md) for measurements,
reproduction commands, and remaining correctness limitations.
