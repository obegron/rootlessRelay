# RootlessRelay

A WebSocket based VPN/proxy relay for virtual machines.

## Features

- **Secure Communication:** Supports secure WebSockets (WSS) for encrypted data transfer.
- **Dynamic IP Allocation:** Built-in DHCP-like server to automatically assign IP
  addresses to virtual machines.
- **VM-to-VM Networking:** Allows virtual machines on the same relay to communicate
  with each other (configurable).
- **Admin Interface:** A web-based UI to monitor active sessions and manage
  proxy rules.
- **HTTP Proxying:** Reverse proxy functionality to expose services from VMs to
  the host network.
- **Rate Limiting:** TCP downloads share a configurable limit per VM.
- **TCP Loss Recovery:** Fast retransmit plus backed-off retransmission timeouts
  for handshakes, data, and connection teardown in both relay directions.
- **TCP Flow Recovery:** Overlapping receive ranges are deduplicated, and
  zero-window probes recover lost window-reopen updates in both directions.

## Configuration

These default values can be overridden by setting corresponding environment variables.

### General Settings

| Setting                  | Purpose                                                                | Default     |
| ------------------------ | ---------------------------------------------------------------------- | ----------- |
| `RATE_LIMIT_KBPS`        | Maximum TCP download bandwidth (Internet to VM) per VM, in KiB/s. Uploads, UDP, and port forwards are not limited. | `1024`      |
| `MAX_CONNECTIONS_PER_IP` | Maximum number of concurrent WebSocket connections from a single IP.   | `4`         |
| `ENABLE_WSS`             | Use Secure WebSockets (WSS). Requires `cert.pem` and `key.pem`.        | `true`      |
| `ENABLE_VM_TO_VM`        | Allow VMs on the same relay to communicate with each other.            | `true`      |
| `IPV6_PEERS` | [Private IPv6 peer manifest](#private-ipv6-peers-experimental) (JSON). | disabled |
| `HOST_PORTS`             | Services on this computer that VMs may reach at the gateway's address, as `gatewayPort:hostPort`, separated by commas. The relay connects to `127.0.0.1`. | none |
| `EGRESS`                 | Limits which addresses VMs may reach. A comma-separated list of `public`, `lan`, IPv4 addresses or ranges, and host names, each with an optional `:port`. An empty value allows none. See [Limit outgoing connections](#limit-outgoing-connections). | no limits |
| `LOG_LEVEL`              | Controls logging verbosity. `0` (Disabled), `1` (Debug), `2` (Trace). Debug logs every packet and costs significant throughput. | `0` (Disabled) |

### Private IPv6 peers (experimental)

A relay can carry IPv6 between a fixed set of VMs on one private link. Enable
this only for machines that should see each other. Leave `IPV6_PEERS` unset
for the original WebSocket and IPv4 behavior. An explicit `ENABLE_VM_TO_VM=true`
is required alongside the manifest, even though IPv4 defaults to allowing peers.

An embedding application can generate the environment and client URLs like this:

```js
const { randomBytes } = require("node:crypto");
const peers = [1, 2].map(n => ({
  token: randomBytes(32).toString("hex"),
  mac: "02:00:00:00:77:0" + n,
  address: "fd42:7464:6f63:0001:0000:0000:0000:000" + n,
}));
const env = {
  ...process.env, ENABLE_VM_TO_VM: "true",
  IPV6_PEERS: JSON.stringify({ peers, ports: ["tcp/179", "udp/5000"] }),
};
const urls = peers.map(p => "wss://localhost:8443/" + p.token);
```

Pass `env` to the relay child and give each emulator only its own URL.
Tokens are bearer credentials. Regenerate them on startup, keep URLs out of
logs, and use WSS outside a trusted loopback connection. Each token admits
one connection at a time, including for IPv4. Use separate relays for separate
segments. This check does not authenticate the admin or proxy servers.

Supply 1–32 distinct locally administered unicast MACs, random 64-digit hex
tokens and distinct fully expanded lowercase fd00::/8 addresses. Configure
the corresponding MAC and static /64 on each guest, for example
`ip -6 addr add fd42:7464:6f63:1::1/64 dev eth0`. Use EUI-64 link-local
addresses. Only these two addresses per MAC are switched. A reconnect with
the same token recovers its identity after the old socket closes.

- The link permits neighbor solicitation/advertisement, unicast echo and
  the listed TCP/UDP destination ports between **all** peers. Use `ports: []`
  for ping only. Grant only intended services, especially with wildcard
  listeners. Reply permissions are exact reverse tuples, limited to 4096,
  expire 120 seconds after traffic to the granted port and clear on disconnect.
  An unsolicited reverse TCP SYN is dropped. This is a packet filter, not
  full TCP connection tracking.
- Only NDP multicast is accepted, up to 64 frames per sender per second.
  The relay skips receivers with at least 1 MiB queued. Set the same MTU on
  all guests and the relay (minimum 1280). Oversize frames are dropped.
- No router advertisements, arbitrary multicast, extension headers, fragments,
  VLANs, transit prefixes, host/Internet IPv6, DNS changes, IPv6 port forwarding
  or ICMPv6 errors. IPv4 rules, including `EGRESS`, are independent. This
  feature does not isolate existing IPv4 peers from one another.

### Limit outgoing connections

Without `EGRESS`, VMs can reach everything that this computer can. Examples:

| `EGRESS` | VMs can reach |
| --- | --- |
| (empty) | nothing |
| `public` | the internet, but not the local network or this computer |
| `public,lan` | the internet and the local network |
| `pypi.org:443,*.pythonhosted.org:443` | only these sites, over HTTPS |
| `192.168.1.0/24:5432` | PostgreSQL servers in one network |

- Names go through DNS. The relay passes on queries for allowed names, only to
  `DNS_SERVER_IP`, and opens the IPv4 addresses in the answers for at least 10 minutes.
  All other names do not exist for the VM.
- A name opens its addresses, not only the site itself. Other sites at the same
  address, such as a shared CDN, can be reached as well.
- Loopback, link-local and cloud metadata addresses stay closed unless a rule has the address
  itself. That is so for names, too.
- `HOST_PORTS`, port forwards, the proxy and traffic between VMs are not affected.
  `ENABLE_VM_TO_VM=false` separates the VMs.

### Network & Port Settings

| Setting              | Purpose                                                    | Default                    |
| -------------------- | ---------------------------------------------------------- | -------------------------- |
| `GATEWAY_IP`         | IP address of the virtual gateway. The VM network is the /24 containing it. | `10.0.2.2`                 |
| `DHCP_START`         | The starting IP address for the DHCP pool (last octet).    | `15`                       |
| `DHCP_END`           | The ending IP address for the DHCP pool (last octet).      | `254`                      |
| `DNS_SERVER_IP`      | DNS server provided to VMs via DHCP.                       | `8.8.8.8`                  |
| `VM_MTU`             | VM-to-relay link MTU; also controls the negotiated TCP MSS. | `1500`                    |
| `TCP_WINDOW_SIZE`    | TCP window size for connections to/from the VM (at most `65535`; window scaling is not negotiated). | `10240`                    |
| `TCP_PACING_MODE`     | VM-bound pacing mode: `adaptive`, `fixed`, or `off`.       | `adaptive`                 |
| `TCP_SEND_BURST_SEGMENTS` | Initial adaptive or exact fixed TCP burst.           | `3`                        |
| `TCP_SEND_BURST_MAX_SEGMENTS` | Maximum burst used by adaptive pacing.           | `8`                        |
| `TCP_SEND_BURST_INTERVAL_MS` | Delay between paced TCP bursts sent to a VM.       | `6`                        |
| `TCP_INITIAL_CWND_BYTES` | Initial ACK-driven TCP congestion window.                | `10240`                    |
| `TCP_SEND_QUEUE_HIGH_WATER_BYTES` | Pause the real input stream at this queued size. | `1048576`                  |
| `TCP_ACK_EVERY_SEGMENTS` | VM upload segments per cumulative ACK.                  | `2`                        |
| `TCP_ACK_DELAY_MS`    | Maximum delay before ACKing VM upload data.                 | `10`                       |
| `UDP_FLOW_IDLE_TIMEOUT_MS` | Idle lifetime of a UDP flow mapping.                  | `30000`                    |
| `MAX_UDP_FLOWS_PER_SESSION` | Maximum concurrent UDP flows per VM session.          | `256`                      |
| `TCP_RTO_INITIAL_MS` | TCP retransmission timeout before the first RTT measurement.   | `1000`                     |
| `TCP_RTO_MIN_MS` | Lower bound for the RTT-derived timeout (RFC 6298).                 | `200`                      |
| `TCP_RTO_MAX_MS` | Maximum backed-off TCP retransmission timeout.                      | `60000`                    |
| `TCP_RTO_MAX_RETRANSMISSIONS` | Minimum retransmissions before a TCP connection is aborted. | `4`                  |
| `TCP_RTO_GIVE_UP_MS` | Minimum time without progress before a TCP connection is aborted. | `30000`                  |
| `WS_PORT`            | Port for the WebSocket server.                             | `8443` (WSS) / `8086` (WS) |
| `WS_BIND_ADDRESS`    | IP address for the WebSocket server to bind to.            | `0.0.0.0`                  |
| `ADMIN_PORT`         | Port for the web-based admin interface.                    | `8001`                     |
| `ADMIN_BIND_ADDRESS` | IP address for the admin interface to bind to.             | `127.0.0.1`                |
| `ADMIN_ALLOWED_HOSTS` | Names, separated by commas, that the admin interface answers to besides `localhost` and addresses. `*` allows all. | (none) |
| `PROXY_PORT`         | Port for the HTTP reverse proxy server.                    | `8080`                     |
| `PROXY_BIND_ADDRESS` | IP address for the reverse proxy to bind to.               | `127.0.0.1`                |

### Upgrading from 0.6.2

- `POST /api/rules` answers after the port forward's listeners are bound. A
  port that cannot be bound now returns 409 (in use) or 400 and creates no
  rule, where 0.6.2 returned 201 and only logged the error. Code that checked
  the port itself before or after creating a rule can rely on the status.
- A port forward logs one `[PORT FORWARD]` line when it starts listening,
  instead of one `[TCP PROXY]` or `[UDP PROXY]` line per protocol.

### Upgrading from 0.6.1

- Set `LOG_LEVEL=1` if you need the previous debug output. The new default
  is `0` to avoid logging every packet.
- Keep `TCP_WINDOW_SIZE` at or below 65535. Larger values prevent startup.
- Send admin rule and nickname updates with `Content-Type: application/json`
  and a request body of at most 64 KiB.

## How to use

### 1. Installation

Run the published package directly with npm:

```bash
npx rootlessrelay
```

WSS is enabled by default and requires `key.pem` and `cert.pem` in your current
directory (see below). To run without TLS:

```bash
ENABLE_WSS=false npx rootlessrelay
```

Alternatively, install the command globally:

```bash
npm install -g rootlessrelay
rootlessrelay
```

This project requires Node.js. You can install the dependencies using npm:

```bash
npm install
```

### 2. Generating SSL/TLS key pair (for WSS)

For secure WebSockets (WSS), you need to generate a private key and a certificate.
You can generate a self-signed pair using the following npm script:

```bash
npm run keygen
```

This will create `key.pem` and `cert.pem` in your project directory. When prompted,
you can leave the fields for distinguished name blank.

Alternatively, you can run the `openssl` command directly.
This is useful if you want to use different settings:

```bash
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes
```

### 3. Running the relay

Once the dependencies are installed and you have your key pair (if using WSS),
you can start the relay server:

```bash
npm start

```

| In the browser you will use the relay first visit <https://127.0.0.1:8443> and
| trust the certificate you created.

The server will start, and you can see log output in your console.

### 4. Admin UI

The project includes a simple web-based admin UI. By default, it's available at `http://localhost:8001`.

It has no password. Requests from pages of other web sites are refused, also when a site gives
its own name the address of this computer. So the admin UI and its API answer only to `localhost`, to
addresses, and to the names in `ADMIN_ALLOWED_HOSTS`. Set that if you reach them by another name, for
example behind a reverse proxy.

### 5. Admin API and embedding

Port forwards are managed with the admin API:

- `POST /api/rules` with `Content-Type: application/json` and a rule such as
  `{"type":"port","vm":"10.0.2.15","port":22,"protocols":["tcp"],"host_port":2222,"bind_address":"127.0.0.1"}`.
  `host_port: 0` uses any free port. The response is sent after the listeners
  are bound and holds the bound `host_port`. A port that cannot be bound
  returns 409 (in use) or 400, and no rule is created. An array of up to 256
  rules creates them all or none.
- `DELETE /api/rules/<id>` removes a rule. Connections that are open already
  stay. With `?connections=close` they end too, and the VM gets a reset for
  each. `GET /api/rules` and
  `GET /api/sessions` list rules and connected VMs.

A program that starts the relay with `child_process.fork()` gets these
messages on the IPC channel and does not need to poll:

| Message | When |
| --- | --- |
| `{ type: "ready", wsPort, adminPort, proxyPort }` | Every server is listening. The ports are the bound ones, so `WS_PORT=0`, `ADMIN_PORT=0` and `PROXY_PORT=0` pick free ports. |
| `{ type: "vm-ip", sessionId, vmIP, vmMAC }` | A connected VM was given an IP address. |
| `{ type: "vm-ip-released", sessionId, vmIP }` | That address was released. |

## Testing from a source checkout

Run `npm ci`, then `npm test` for the unit suite. Run `npm run test:network`
on a host that allows loopback sockets to test TCP and UDP forwarding.
Run `npm run verify` for the model checks. The [verification guide](verification/README.md)
explains how to enable the optional Z3 proofs.

## IP-stack choke test

The [performance investigation](benchmarks/PERFORMANCE.md) records the correctness
fixes, baseline revisions (including `main`), CPU hotspots, and measured results.

Run the single-process packet construction and checksum benchmark with:

```bash
npm run bench:ip-stack
```

The benchmark reports packets per second, application-payload throughput, and
IPv4 throughput for TCP and UDP across several payload sizes. It measures the
CPU ceiling of the relay's packet-building hot path; it does not include
WebSocket, kernel socket, rate limiting, or network I/O. TCP packets larger than
the relay's 1460-byte MSS are synthetic stress cases; the separately reported
`Production TCP MSS ceiling` is the relevant packet-building limit for TCP.
Use longer samples or select cases with:

```bash
npm run bench:ip-stack -- --duration-ms=3000 --protocol=tcp --sizes=1460,8192,32768
```

Use `--json` to capture comparable results before and after an optimization.

To include the real WebSocket ingress and relay UDP forwarding path, run:

```bash
npm run bench:ws
```

This starts a temporary loopback relay, sends Ethernet/IPv4/UDP frames through
WebSocket, and reports the payload received by an isolated-worker UDP socket.
Separating the sender and receiver event loops prevents the load generator from
creating its own receive loss. Packet loss is still reported when strict
sent/relayed/received accounting detects it. Payloads above 1400 bytes are
synthetic jumbo-frame stress cases; use the reported standard-MTU reference for
ordinary Ethernet. Customize it with `--duration-ms`, `--buffer-bytes`,
`--sizes`, or `--json`.

To measure the opposite, TCP-download direction without requiring a browser or
VM image, run:

```bash
npm run bench:tcp-egress
```

This starts a real loopback TCP source and relay, then connects a fake VM over
WebSocket. The fake VM completes the TCP handshake, validates received payload,
and sends delayed cumulative ACKs. Its bounded fake NIC queue makes burst loss
and retransmission visible. The defaults compare the relay's `10240`- and
`65535`-byte TCP windows with a 20 ms ACK delay and an eight-packet receive
queue. Use `--rx-queue-packets=0` to remove the artificial NIC queue limit, or
customize the workload with `--duration-ms`, `--ack-delay-ms`, `--ack-every`,
`--rx-service-ms`, `--send-burst-segments`, `--send-burst-interval-ms`,
`--send-burst-max-segments`, `--pacing-mode`, `--initial-cwnd-bytes`,
`--tcp-mss`, `--source-bytes`, `--windows`, or `--json`.

To benchmark TCP uploads from a fake VM through the relay to a real loopback
TCP sink, run:

```bash
npm run bench:tcp-ingress
```

This direction checks byte integrity, cumulative-ACK frequency, maximum bytes
in flight, and the relay's advertised receive window. Use `--sink-pause-ms` to
exercise socket backpressure. Compare it to a Git revision with:

```bash
npm run bench:tcp-ingress-compare -- --baseline-ref=main --runs=5
```

For a repeatable comparison against a Git revision, run:

```bash
npm run bench:tcp-compare -- --baseline-ref=main --runs=5
```

The comparison extracts the baseline revision to a temporary directory and
alternates baseline/current runs to reduce run-order bias. It reports median
goodput and coefficient of variation; `--json` includes every sample plus loss,
retransmission, and payload-validity counters. The benchmark driver remains in
the current worktree for both candidates, so only the relay implementation is
changed. Use `--relay-runtime=/path/to/runtime` to run both relay candidates on
another compatible JavaScript runtime while keeping the Node.js driver fixed.
For example, after installing Bun:

```bash
npm run bench:tcp-compare -- --relay-runtime=/usr/bin/bun --runs=5
```

The default comparison models a constrained VM receive path and is useful for
detecting burst loss and recovery collapse. To measure the end-to-end TCP relay
ceiling without the simulated NIC and ACK delays, run:

```bash
npm run bench:tcp-ceiling -- --runs=5 --duration-ms=2000
```

Ceiling runs use a larger finite source payload. If a candidate delivers all of
it before the sample ends, the report warns that `--source-bytes` must be raised
before treating the result as a throughput ceiling.

Adaptive pacing starts conservatively, grows its burst after clean ACK progress,
and halves it on detected loss. Fixed mode is useful for controlled experiments;
off mode removes pacing timers while retaining a cooperative event-loop yield.

Small TCP writes are forwarded as soon as pacing, flow control, and rate limits
allow, without waiting for an earlier write's ACK. This favors interactive
latency and can produce more short packets. If a peer omits its MSS option, the
relay uses the IPv4 default of 536 bytes; smaller nonzero advertised MSS values
are also honored.

When a VM closes its receive window, the relay probes with exponential backoff
using the configured TCP RTO intervals. Valid probe ACKs keep a responsive peer
alive; consecutive unanswered probes use `TCP_RTO_MAX_RETRANSMISSIONS` as their
limit. Existing reverse-connection idle timeouts still apply. Window reopening
repairs unacknowledged probe data immediately without waiting for another RTO.

For CPU profiling, add `--relay-cpu-prof-dir` to either TCP benchmark. This profiles
only the relay child using Node's CPU profiler and flushes the profile when the
benchmark stops it. Create the output directory first:

```bash
mkdir -p performance-results/profiles
npm run bench:tcp-egress -- --duration-ms=10000 --windows=65535 \
  --ack-delay-ms=0 --ack-every=1 --rx-queue-packets=0 --rx-service-ms=0 \
  --pacing-mode=off --send-burst-segments=64 --send-burst-max-segments=64 \
  --send-burst-interval-ms=0 --source-bytes=8589934592 \
  --relay-cpu-prof-dir=performance-results/profiles
npm run bench:tcp-ingress -- --duration-ms=10000 \
  --relay-cpu-prof-dir=performance-results/profiles
```

Open the resulting `.cpuprofile` files in a CPU-profile viewer such as Chrome
DevTools. Use separate runs without profiling for throughput comparisons.
`--ack-delay-ms=0` sends fake-VM ACKs immediately; it does not schedule zero-delay
timers. For a sink that pauses and then recovers, ingress also accepts
`--sink-pause-ms=500 --sink-pause-count=3`; omitting the count keeps pausing.

### Experimental jumbo VM link

The relay terminates TCP instead of forwarding Internet IP packets directly.
That means only the private VM-to-relay link needs to support a larger MTU. To
reduce WebSocket messages and virtual-NIC packets per byte, start the relay with
an opt-in jumbo MTU, for example:

```bash
VM_MTU=9000 \
TCP_WINDOW_SIZE=65535 \
TCP_INITIAL_CWND_BYTES=17920 \
TCP_SEND_BURST_SEGMENTS=3 \
TCP_SEND_BURST_INTERVAL_MS=5 \
node relay.js
```

`VM_MTU` is advertised with DHCP option 26 and as a TCP MSS option. Confirm the
guest interface reports the requested MTU before testing a new TCP connection:

```bash
ip link show
```

If the DHCP client ignores the MTU option, set it explicitly inside the guest:

```bash
ip link set dev eth0 mtu 9000
```

Jumbo support depends on the browser VM's virtual NIC. If connectivity stalls,
return to `VM_MTU=1500`. The default remains 1500, and the relay limits outbound
segments to the MSS advertised by the guest, so a guest that advertises 1460
will not receive jumbo TCP segments.

The real-socket UDP flow collision test is opt-in:

```bash
npm run test:network
```
