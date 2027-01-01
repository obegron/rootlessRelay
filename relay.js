#!/usr/bin/env node
const WebSocket = require("ws");
const dgram = require("dgram");
const net = require("net");
const crypto = require("crypto");
const {
  bufferTCPOutOfOrder,
  corkForTurn,
  drainTCPOutOfOrder,
  getReverseFlow,
  parseTCPOptions,
  takeQueuedBytes,
} = require("./tcp_utils");
const { coarseNow } = require("./clock");
const { SlidingWindowRateLimiter } = require("./rate_limiter");
const { TCPPacer, VALID_MODES } = require("./tcp_pacer");
const { TCPRetransmissionQueue } = require("./tcp_retransmission");
const { UDPFlowManager } = require("./udp_flow_manager");
const { bindPortForward } = require("./port_allocator");
const { Egress } = require("./egress");

// When the relay runs under child_process.fork(), it reports events over the
// IPC channel so the launcher does not have to poll the admin API:
//   { type: "ready", wsPort, adminPort, proxyPort }  every server is listening
//   { type: "vm-ip", sessionId, vmIP, vmMAC }         a VM was given an IP
//   { type: "vm-ip-released", sessionId, vmIP }       that IP was released
// Ports are the bound ones, so a launcher can pass port 0 for any free port.
function notifyParent(message) {
  if (process.send && process.connected) process.send(message);
}
const {
  buildIPv4Packet,
  internetChecksum,
  ipv4Bytes,
  parseIPv4Packet,
  parseUDPDatagram,
  tcpChecksum,
  udpChecksum,
  writeIPv4Header,
} = require("./packet_utils");

// ==============================================================================
// CONFIGURATION
// Settings can be configured here as defaults, but can be overridden by
// environment variables.
// ==============================================================================

// --- Basic Settings ---
// ==============================================================================

// RATE_LIMIT_KBPS: Maximum TCP download bandwidth for each VM in KiB/s.
// ENV: RATE_LIMIT_KBPS
const RATE_LIMIT_KBPS = process.env.RATE_LIMIT_KBPS ? parseInt(process.env.RATE_LIMIT_KBPS, 10) : 1024;

// MAX_CONNECTIONS_PER_IP: The maximum number of concurrent WebSocket connections allowed from a single IP address.
// ENV: MAX_CONNECTIONS_PER_IP
const MAX_CONNECTIONS_PER_IP = process.env.MAX_CONNECTIONS_PER_IP ? parseInt(process.env.MAX_CONNECTIONS_PER_IP, 10) : 4;

// ENABLE_WSS: Set to true to use Secure WebSockets (WSS), false for standard WebSockets (WS).
// Requires cert.pem and key.pem files to be present if true.
// ENV: ENABLE_WSS
const ENABLE_WSS = process.env.ENABLE_WSS !== undefined ? process.env.ENABLE_WSS === 'true' : true;

// ENABLE_VM_TO_VM: Set to true to allow virtual machines on the same relay to communicate with each other.
// If false, VMs are isolated and can only access the gateway/internet.
// ENV: ENABLE_VM_TO_VM
const ENABLE_VM_TO_VM = process.env.ENABLE_VM_TO_VM !== undefined ? process.env.ENABLE_VM_TO_VM === 'true' : true;

// HOST_PORTS: Services on this computer that VMs may reach at the gateway's address,
// as a comma-separated list of gatewayPort:hostPort. The relay connects to 127.0.0.1.
// Example: "5000:41234" lets VMs open 10.0.2.2:5000. By default there are none.
// ENV: HOST_PORTS
const HOST_PORTS = new Map((process.env.HOST_PORTS || "").split(",").filter(Boolean).map((entry) => {
  const ports = entry.trim().split(":").map(Number);
  if (ports.length !== 2 || !ports.every((port) => Number.isInteger(port) && port > 0 && port < 65536)) {
    throw new RangeError("HOST_PORTS must be a list of gatewayPort:hostPort");
  }
  return ports;
}));

// --- Advanced Settings ---
// ==============================================================================

const LOG_LEVEL_DISABLED = 0;
const LOG_LEVEL_DEBUG = 1;
const LOG_LEVEL_TRACE = 2;

// log_level: Set to LOG_LEVEL_DEBUG for general debug logging,
// LOG_LEVEL_TRACE for verbose packet-level trace logging, or
// LOG_LEVEL_DISABLED to disable all debug/trace logging.
// ENV: LOG_LEVEL
// Debug logging writes several synchronous lines per packet, which costs far
// more than the packet processing itself, so it is opt-in.
const log_level = process.env.LOG_LEVEL ? parseInt(process.env.LOG_LEVEL, 10) : LOG_LEVEL_DISABLED;

// GATEWAY_IP: The IP address of the virtual gateway within the VM's network.
// ENV: GATEWAY_IP
const GATEWAY_IP = process.env.GATEWAY_IP || "10.0.2.2";
if (!/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(GATEWAY_IP) ||
  GATEWAY_IP.split(".").some((octet) => Number(octet) > 255)) {
  throw new RangeError("GATEWAY_IP must be a dotted IPv4 address");
}
// The VM network is the /24 containing the gateway.
const SUBNET_PREFIX = GATEWAY_IP.slice(0, GATEWAY_IP.lastIndexOf(".") + 1);
const GATEWAY_OCTET = Number(GATEWAY_IP.slice(SUBNET_PREFIX.length));
const BROADCAST_IP = `${SUBNET_PREFIX}255`;

// DHCP_START: The starting IP address for the DHCP pool (the last octet).
// ENV: DHCP_START
const DHCP_START = process.env.DHCP_START ? parseInt(process.env.DHCP_START, 10) : 15; // Assigns IPs from <subnet>.15

// DHCP_END: The ending IP address for the DHCP pool (the last octet).
// ENV: DHCP_END
const DHCP_END = process.env.DHCP_END ? parseInt(process.env.DHCP_END, 10) : 254; // Assigns IPs up to <subnet>.254
if (
  !Number.isInteger(DHCP_START) || !Number.isInteger(DHCP_END) ||
  DHCP_START < 1 || DHCP_END > 254 || DHCP_START > DHCP_END
) {
  throw new RangeError("DHCP_START and DHCP_END must satisfy 1 <= start <= end <= 254");
}

// DNS_SERVER_IP: The IP address of the DNS server provided to the VMs via DHCP.
// ENV: DNS_SERVER_IP
const DNS_SERVER_IP = process.env.DNS_SERVER_IP || "8.8.8.8";

// EGRESS: Which addresses VMs may reach, as a comma-separated list of `public`, `lan`,
// IPv4 addresses or ranges, and host names (`example.com`, `*.example.com`), each with an
// optional :port. An empty list allows none. Not set: no limits.
// ENV: EGRESS
const egress = process.env.EGRESS === undefined
  ? undefined
  : new Egress(process.env.EGRESS, { dnsServer: DNS_SERVER_IP });

// VM_MTU: MTU of the private VM-to-relay link. The relay terminates TCP, so
// this may be larger than the public Internet MTU when the virtual NIC accepts
// jumbo frames. It is advertised through DHCP option 26 and TCP MSS options.
// ENV: VM_MTU
const VM_MTU = process.env.VM_MTU
  ? parseInt(process.env.VM_MTU, 10)
  : 1500;
if (!Number.isInteger(VM_MTU) || VM_MTU < 576 || VM_MTU > 65535) {
  throw new RangeError("VM_MTU must be an integer from 576 through 65535");
}
// Enabling peer IPv6 requires both explicit VM permission and a peer manifest.
let ipv6;
if (process.env.IPV6_PEERS) {
  if (process.env.ENABLE_VM_TO_VM !== "true") throw new Error("IPV6_PEERS requires ENABLE_VM_TO_VM=true");
  const { IPv6Switch } = require("./ipv6_switch");
  let manifest;
  try { manifest = JSON.parse(process.env.IPV6_PEERS); }
  catch { throw new Error("Invalid IPV6_PEERS JSON"); } // Do not print tokens.
  ipv6 = new IPv6Switch(manifest, VM_MTU);
}

const TCP_MSS = VM_MTU - 40;
const TCP_FALLBACK_MSS = 536;

// TCP_WINDOW_SIZE: The TCP window size used for connections to and from the VM.
// A larger size may improve performance for high-latency connections.
// ENV: TCP_WINDOW_SIZE
const TCP_WINDOW_SIZE = process.env.TCP_WINDOW_SIZE ? parseInt(process.env.TCP_WINDOW_SIZE, 10) : 1024 * 10;
// The relay does not negotiate window scaling, so the window field is 16 bits.
if (!Number.isInteger(TCP_WINDOW_SIZE) || TCP_WINDOW_SIZE < 1 || TCP_WINDOW_SIZE > 0xffff) {
  throw new RangeError("TCP_WINDOW_SIZE must be an integer from 1 through 65535");
}

// TCP_PACING_MODE: adaptive grows the burst on clean ACK progress and backs off
// on loss; fixed always uses TCP_SEND_BURST_SEGMENTS; off only yields
// cooperatively and never creates a pacing timer.
// ENV: TCP_PACING_MODE
const TCP_PACING_MODE = (process.env.TCP_PACING_MODE || "adaptive").toLowerCase();
if (!VALID_MODES.has(TCP_PACING_MODE)) {
  throw new RangeError("TCP_PACING_MODE must be adaptive, fixed, or off");
}

// TCP_SEND_BURST_SEGMENTS: Initial adaptive burst or exact fixed-mode burst.
// ENV: TCP_SEND_BURST_SEGMENTS
const TCP_SEND_BURST_SEGMENTS = process.env.TCP_SEND_BURST_SEGMENTS
  ? Number(process.env.TCP_SEND_BURST_SEGMENTS)
  : 3;
if (!Number.isInteger(TCP_SEND_BURST_SEGMENTS) || TCP_SEND_BURST_SEGMENTS < 1) {
  throw new RangeError("TCP_SEND_BURST_SEGMENTS must be a positive integer");
}

// TCP_SEND_BURST_MAX_SEGMENTS: Loss-averse adaptive burst ceiling.
// ENV: TCP_SEND_BURST_MAX_SEGMENTS
const TCP_SEND_BURST_MAX_SEGMENTS = process.env.TCP_SEND_BURST_MAX_SEGMENTS
  ? Number(process.env.TCP_SEND_BURST_MAX_SEGMENTS)
  : Math.max(8, TCP_SEND_BURST_SEGMENTS);
if (
  !Number.isInteger(TCP_SEND_BURST_MAX_SEGMENTS) ||
  TCP_SEND_BURST_MAX_SEGMENTS < TCP_SEND_BURST_SEGMENTS
) {
  throw new RangeError(
    "TCP_SEND_BURST_MAX_SEGMENTS must be at least TCP_SEND_BURST_SEGMENTS",
  );
}

// TCP_SEND_BURST_INTERVAL_MS: Delay between paced TCP bursts toward a VM.
// ENV: TCP_SEND_BURST_INTERVAL_MS
const TCP_SEND_BURST_INTERVAL_MS = process.env.TCP_SEND_BURST_INTERVAL_MS
  ? Number(process.env.TCP_SEND_BURST_INTERVAL_MS)
  : 6;
if (
  !Number.isInteger(TCP_SEND_BURST_INTERVAL_MS) ||
  TCP_SEND_BURST_INTERVAL_MS < 0
) {
  throw new RangeError(
    "TCP_SEND_BURST_INTERVAL_MS must be a non-negative integer",
  );
}

// TCP_INITIAL_CWND_BYTES: Initial congestion window for new TCP connections.
// Unlike the VM receive window, this grows from ACK feedback and shrinks on
// loss so a large receive window cannot remain full of missing segments.
// ENV: TCP_INITIAL_CWND_BYTES
const TCP_INITIAL_CWND_BYTES = process.env.TCP_INITIAL_CWND_BYTES
  ? Math.max(1460, parseInt(process.env.TCP_INITIAL_CWND_BYTES, 10))
  : 10240;

// TCP_SEND_QUEUE_HIGH_WATER_BYTES: Pause the real input stream after this much
// data is queued behind the VM. It resumes below half of this value.
// ENV: TCP_SEND_QUEUE_HIGH_WATER_BYTES
const TCP_SEND_QUEUE_HIGH_WATER_BYTES = process.env.TCP_SEND_QUEUE_HIGH_WATER_BYTES
  ? Math.max(1460, parseInt(process.env.TCP_SEND_QUEUE_HIGH_WATER_BYTES, 10))
  : 1024 * 1024;
const TCP_SEND_QUEUE_LOW_WATER_BYTES = Math.floor(
  TCP_SEND_QUEUE_HIGH_WATER_BYTES / 2,
);

const TCP_ACK_EVERY_SEGMENTS = process.env.TCP_ACK_EVERY_SEGMENTS
  ? Number(process.env.TCP_ACK_EVERY_SEGMENTS)
  : 2;
if (!Number.isInteger(TCP_ACK_EVERY_SEGMENTS) || TCP_ACK_EVERY_SEGMENTS < 1) {
  throw new RangeError("TCP_ACK_EVERY_SEGMENTS must be a positive integer");
}

const TCP_ACK_DELAY_MS = process.env.TCP_ACK_DELAY_MS
  ? Number(process.env.TCP_ACK_DELAY_MS)
  : 10;
if (!Number.isInteger(TCP_ACK_DELAY_MS) || TCP_ACK_DELAY_MS < 0) {
  throw new RangeError("TCP_ACK_DELAY_MS must be a non-negative integer");
}

// WS_PORT: The port on which the WebSocket server will listen.
// Defaults to 8443 for WSS and 8086 for WS.
// ENV: WS_PORT
const WS_PORT = process.env.WS_PORT ? parseInt(process.env.WS_PORT, 10) : (ENABLE_WSS ? 8443 : 8086);

// WS_BIND_ADDRESS: IP address for the WebSocket server to bind to.
// ENV: WS_BIND_ADDRESS
const WS_BIND_ADDRESS = process.env.WS_BIND_ADDRESS || "0.0.0.0"; // Default to binding on all interfaces

// ADMIN_PORT: The port for the web-based admin interface.
// ENV: ADMIN_PORT
const ADMIN_PORT = process.env.ADMIN_PORT ? parseInt(process.env.ADMIN_PORT, 10) : 8001;

// ADMIN_BIND_ADDRESS: IP address for the admin interface to bind to.
// ENV: ADMIN_BIND_ADDRESS
const ADMIN_BIND_ADDRESS = process.env.ADMIN_BIND_ADDRESS || "127.0.0.1"; // Default to binding on localhost

// ADMIN_ALLOWED_HOSTS: Names other than localhost that the admin interface answers to, separated by
// commas, for example behind a reverse proxy. "*" allows every name.
// ENV: ADMIN_ALLOWED_HOSTS
const ADMIN_ALLOWED_HOSTS = (process.env.ADMIN_ALLOWED_HOSTS || "").split(",").map((name) => name.trim().toLowerCase()).filter(Boolean);

// PROXY_PORT: The port for the HTTP reverse proxy server.
// ENV: PROXY_PORT
const PROXY_PORT = process.env.PROXY_PORT ? parseInt(process.env.PROXY_PORT, 10) : 8080;

// PROXY_BIND_ADDRESS: IP address for the reverse proxy to bind to.
// ENV: PROXY_BIND_ADDRESS
const PROXY_BIND_ADDRESS = process.env.PROXY_BIND_ADDRESS || "127.0.0.1"; // Default to binding on localhost

// REVERSE_TCP_IDLE_TIMEOUT_MS: Idle timeout for reverse TCP connections in milliseconds.
// ENV: REVERSE_TCP_IDLE_TIMEOUT_MS
const REVERSE_TCP_IDLE_TIMEOUT_MS = process.env.REVERSE_TCP_IDLE_TIMEOUT_MS
  ? parseInt(process.env.REVERSE_TCP_IDLE_TIMEOUT_MS, 10)
  : 45000;

const UDP_FLOW_IDLE_TIMEOUT_MS = process.env.UDP_FLOW_IDLE_TIMEOUT_MS
  ? parseInt(process.env.UDP_FLOW_IDLE_TIMEOUT_MS, 10)
  : 30000;

const MAX_UDP_FLOWS_PER_SESSION = process.env.MAX_UDP_FLOWS_PER_SESSION
  ? parseInt(process.env.MAX_UDP_FLOWS_PER_SESSION, 10)
  : 256;

const TCP_RTO_INITIAL_MS = process.env.TCP_RTO_INITIAL_MS
  ? parseInt(process.env.TCP_RTO_INITIAL_MS, 10)
  : 1000;

const TCP_RTO_MAX_MS = process.env.TCP_RTO_MAX_MS
  ? parseInt(process.env.TCP_RTO_MAX_MS, 10)
  : 60000;

const TCP_RTO_MAX_RETRANSMISSIONS = process.env.TCP_RTO_MAX_RETRANSMISSIONS
  ? parseInt(process.env.TCP_RTO_MAX_RETRANSMISSIONS, 10)
  : 4;

// TCP_RTO_MIN_MS: Lower bound for the RTT-derived retransmission timeout
// (RFC 6298). TCP_RTO_INITIAL_MS applies until the first RTT sample.
// ENV: TCP_RTO_MIN_MS
const TCP_RTO_MIN_MS = process.env.TCP_RTO_MIN_MS
  ? parseInt(process.env.TCP_RTO_MIN_MS, 10)
  : Math.min(200, TCP_RTO_INITIAL_MS);

// TCP_RTO_GIVE_UP_MS: Minimum time a connection keeps retransmitting without
// progress before it is aborted, in addition to TCP_RTO_MAX_RETRANSMISSIONS.
// This keeps an adaptive (often short) RTO from aborting connections to a VM
// that briefly stalls, e.g. in a throttled background browser tab.
// ENV: TCP_RTO_GIVE_UP_MS
const TCP_RTO_GIVE_UP_MS = process.env.TCP_RTO_GIVE_UP_MS
  ? parseInt(process.env.TCP_RTO_GIVE_UP_MS, 10)
  : 30000;

// Fail at startup rather than on every connection attempt, where the error
// would only surface as silently dropped SYNs.
if (
  !(TCP_RTO_INITIAL_MS > 0) || !(TCP_RTO_MIN_MS > 0) ||
  !(TCP_RTO_MAX_MS >= TCP_RTO_INITIAL_MS) || !(TCP_RTO_MAX_MS >= TCP_RTO_MIN_MS)
) {
  throw new RangeError(
    "TCP RTO settings must satisfy 0 < TCP_RTO_INITIAL_MS, TCP_RTO_MIN_MS <= TCP_RTO_MAX_MS",
  );
}
if (!Number.isInteger(TCP_RTO_MAX_RETRANSMISSIONS) || TCP_RTO_MAX_RETRANSMISSIONS < 1) {
  throw new RangeError("TCP_RTO_MAX_RETRANSMISSIONS must be a positive integer");
}
if (!Number.isInteger(TCP_RTO_GIVE_UP_MS) || TCP_RTO_GIVE_UP_MS < 0) {
  throw new RangeError("TCP_RTO_GIVE_UP_MS must be a non-negative integer");
}

// ==============================================================================
// END OF CONFIGURATION
// ==============================================================================

const RATE_LIMIT_BPS = RATE_LIMIT_KBPS * 1024;
const MAX_ETHERNET_IPV4_FRAME_SIZE = 14 + 0xffff;
const GATEWAY_MAC = Buffer.from([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
const ETHERNET_HEADER_LENGTH = 14;
const IPV4_HEADER_LENGTH = 20;
// Offset of the transport header in frames the relay builds.
const TRANSPORT_OFFSET = ETHERNET_HEADER_LENGTH + IPV4_HEADER_LENGTH;

// UDP port forwarding NATs each external client to a gateway port in this
// range when delivering to the VM, so VM replies can be routed back.
const UDP_PROXY_NAT_PORT_MIN = 40000;
const UDP_PROXY_NAT_PORT_COUNT = 10000;
const UDP_PROXY_NAT_MAX_ENTRIES = 4096;

const connectionsPerIP = new Map();
const activeSessions = new Map();
const macToIP = new Map(); // Preferred (sticky) IP per MAC
const ipToSession = new Map(); // Track IP -> VMSession for inter-VM routing
const usedIPs = new Set([GATEWAY_OCTET]); // Gateway is always reserved

// Each session owns at most one IP. A MAC keeps its previous IP when that IP
// is free, but two live sessions with the same MAC (e.g. cloned VMs or
// emulator defaults) get distinct IPs rather than silently sharing one.
//
// An address that the client asks for comes first. A VM that kept its lease
// while the relay restarted, such as one resumed from a snapshot, still uses
// its old address and must not get another VM's.
function allocateIP(mac, session, requested) {
  if (session.vmIP) return session.vmIP;

  for (const preferred of [requested, macToIP.get(mac)]) {
    if (!preferred?.startsWith(SUBNET_PREFIX)) continue;
    const octet = Number(preferred.slice(SUBNET_PREFIX.length));
    if (octet >= DHCP_START && octet <= DHCP_END && !usedIPs.has(octet)) {
      usedIPs.add(octet);
      macToIP.set(mac, preferred);
      session.vmIP = preferred;
      ipToSession.set(preferred, session);
      notifyParent({ type: "vm-ip", sessionId: session.sessionId, vmIP: preferred, vmMAC: mac });
      return preferred;
    }
  }

  for (let i = DHCP_START; i <= DHCP_END; i++) {
    if (!usedIPs.has(i)) {
      const ip = `${SUBNET_PREFIX}${i}`;
      usedIPs.add(i);
      macToIP.set(mac, ip);
      session.vmIP = ip;
      ipToSession.set(ip, session);
      console.log(`📋 Allocated ${ip} to MAC ${mac}`);
      notifyParent({ type: "vm-ip", sessionId: session.sessionId, vmIP: ip, vmMAC: mac });
      return ip;
    }
  }

  throw new Error("No available IPs in pool");
}

function releaseIP(session) {
  const ip = session.vmIP;
  if (!ip) return;
  if (ipToSession.get(ip) === session) ipToSession.delete(ip);
  usedIPs.delete(Number(ip.slice(SUBNET_PREFIX.length)));
  session.vmIP = null;
  console.log(`🔓 Released ${ip}`);
  notifyParent({ type: "vm-ip-released", sessionId: session.sessionId, vmIP: ip });
}

// Sends "ready" once the WebSocket, admin and proxy servers all listen.
const listeningPorts = {};
function serverListening(name, port) {
  listeningPorts[name] = port;
  if ("ws" in listeningPorts && "admin" in listeningPorts && "proxy" in listeningPorts) {
    notifyParent({
      type: "ready",
      wsPort: listeningPorts.ws,
      adminPort: listeningPorts.admin,
      proxyPort: listeningPorts.proxy,
    });
  }
}

let wss;
if (ENABLE_WSS) {
  const https = require("https");
  const fs = require("fs");

  const httpsServer = https.createServer({
    cert: fs.readFileSync("cert.pem"),
    key: fs.readFileSync("key.pem"),
  });

  wss = new WebSocket.Server({
    server: httpsServer,
    perMessageDeflate: false,
    maxPayload: MAX_ETHERNET_IPV4_FRAME_SIZE,
  });

  httpsServer.listen(WS_PORT, WS_BIND_ADDRESS, () => {
    const { port } = httpsServer.address();
    console.log(
      `Secure WebSocket (WSS) VPN server, visit https://${WS_BIND_ADDRESS}:${port} and trust your certificate`,
    );
    serverListening("ws", port);
  });
} else {
  wss = new WebSocket.Server({
    port: WS_PORT,
    host: WS_BIND_ADDRESS,
    perMessageDeflate: false,
    maxPayload: MAX_ETHERNET_IPV4_FRAME_SIZE,
  });
  wss.once("listening", () => {
    const { port } = wss.address();
    console.log(`WebSocket VPN server listening on ${WS_BIND_ADDRESS}:${port}`);
    serverListening("ws", port);
  });
}

console.log(
  "\x1b[33m%s\x1b[0m",
  `
═══════════════════════════════════════════════════════════════
  ⚠️  SECURITY NOTICE
═══════════════════════════════════════════════════════════════
  
  This relay provides network access to virtual machines.
  
  • Only expose this service to trusted networks
  • Consider using firewall rules to restrict access
  • Authentication is not built-in - add it if needed
  
═══════════════════════════════════════════════════════════════
`,
);

console.log(`Rate limit: ${RATE_LIMIT_KBPS} KB/s`);
console.log(`VM MTU: ${VM_MTU} bytes (maximum TCP MSS: ${TCP_MSS} bytes)`);
console.log(`TCP Window: ${TCP_WINDOW_SIZE} bytes`);
console.log(
  `TCP pacing: ${TCP_PACING_MODE}, ${TCP_SEND_BURST_SEGMENTS}` +
  `${TCP_PACING_MODE === "adaptive" ? `..${TCP_SEND_BURST_MAX_SEGMENTS}` : ""} ` +
  `segments every ${TCP_SEND_BURST_INTERVAL_MS} ms`,
);
console.log(`TCP initial congestion window: ${TCP_INITIAL_CWND_BYTES} bytes`);
console.log(`TCP send queue high water: ${TCP_SEND_QUEUE_HIGH_WATER_BYTES} bytes`);
console.log(
  `TCP delayed ACK: every ${TCP_ACK_EVERY_SEGMENTS} segments or ` +
  `${TCP_ACK_DELAY_MS} ms`,
);
console.log(`DHCP Pool: ${SUBNET_PREFIX}${DHCP_START} - ${SUBNET_PREFIX}${DHCP_END}`);
console.log(`VM-to-VM routing: ${ENABLE_VM_TO_VM ? "ENABLED" : "DISABLED"}`);

const PassThrough = require("stream").PassThrough;

class VMSession {
  constructor(ws, clientIP, transportSocket) {
    this.ws = ws;
    this.transportSocket = transportSocket;
    this.tcpTransportWaiters = new Map();
    this.rateWaiters = new Map();
    this.rateTimer = null;
    this.clientIP = clientIP;
    this.vmIP = null;
    this.sessionId = null; // set by the WebSocket connection handler
    this.vmMAC = null;
    this.vmMACBytes = null;
    this.bytesSent = 0;
    this.bytesReceived = 0;

    this.udpFlows = new UDPFlowManager({
      idleTimeoutMs: UDP_FLOW_IDLE_TIMEOUT_MS,
      maxFlows: MAX_UDP_FLOWS_PER_SESSION,
      onResponse: (payload, flow) => {
        if (flow.isDNS) egress?.learn(payload);
        const response = flow.isDNS ? this.filterDNSResponse(payload) : payload;
        // Parse each flow's addresses once rather than for every datagram.
        flow.remoteAddress ??= ipv4Bytes(flow.remoteIP);
        flow.vmAddress ??= ipv4Bytes(flow.vmIP);
        this.sendUDPToVM(
          response,
          flow.remotePort,
          flow.vmPort,
          flow.remoteAddress,
          flow.vmAddress,
        );
      },
      onError: (err, flow) => {
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.error(
            `UDP flow error for ${flow.remoteIP}:${flow.remotePort}: ${err.message}`,
          );
        }
      },
    });
    this.tcpConnections = new Map();
    this.reverseTcpConnections = new Map();
    this.recentlyClosed = new Set();
    this.udpProxyNatTable = new Map(); // gateway port -> client entry
    this.udpProxyNatByClient = new Map(); // rule/client key -> gateway port
    this.nextUdpProxyNatPort = 0;
    this.udpProxyNatSweep = setInterval(
      () => this.sweepUdpProxyNat(),
      Math.min(5000, UDP_FLOW_IDLE_TIMEOUT_MS),
    );
    this.udpProxyNatSweep.unref?.();

    this.rateLimiter = new SlidingWindowRateLimiter(RATE_LIMIT_BPS, 1000, coarseNow);

    if (log_level >= LOG_LEVEL_DEBUG) {
      console.log(`New session created for ${clientIP}`);
    }
  }

  forwardUdpPacket(payload, vmPort, clientRinfo, ruleId) {
    if (!this.vmIP) return;
    const clientKey = `${ruleId}|${clientRinfo.address}|${clientRinfo.port}`;
    let ephemeralPort = this.udpProxyNatByClient.get(clientKey);
    let entry = ephemeralPort === undefined
      ? undefined
      : this.udpProxyNatTable.get(ephemeralPort);

    if (entry) {
      entry.lastSeen = Date.now();
    } else {
      ephemeralPort = this.allocateUdpProxyNatPort();
      entry = {
        clientKey,
        clientRinfo,
        ruleId,
        vmPort,
        lastSeen: Date.now(),
      };
      this.udpProxyNatTable.set(ephemeralPort, entry);
      this.udpProxyNatByClient.set(clientKey, ephemeralPort);
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(
          `[UDP PROXY NAT] Creating NAT entry for ${clientRinfo.address}:${clientRinfo.port} on ephemeral port ${ephemeralPort}`,
        );
      }
    }

    this.sendUDPToVM(payload, ephemeralPort, vmPort, GATEWAY_IP, this.vmIP);
  }

  allocateUdpProxyNatPort() {
    if (this.udpProxyNatTable.size >= UDP_PROXY_NAT_MAX_ENTRIES) {
      this.sweepUdpProxyNat();
    }
    if (this.udpProxyNatTable.size >= UDP_PROXY_NAT_MAX_ENTRIES) {
      // Evict the least recently created entry rather than refusing clients.
      const [oldestPort] = this.udpProxyNatTable.keys();
      this.removeUdpProxyNat(oldestPort);
    }
    // The table holds fewer entries than the port range, so this terminates.
    for (let i = 0; i < UDP_PROXY_NAT_PORT_COUNT; i++) {
      const port = UDP_PROXY_NAT_PORT_MIN + this.nextUdpProxyNatPort;
      this.nextUdpProxyNatPort =
        (this.nextUdpProxyNatPort + 1) % UDP_PROXY_NAT_PORT_COUNT;
      if (!this.udpProxyNatTable.has(port)) return port;
    }
    throw new Error("UDP proxy NAT port range exhausted");
  }

  removeUdpProxyNat(port) {
    const entry = this.udpProxyNatTable.get(port);
    if (!entry) return;
    this.udpProxyNatTable.delete(port);
    if (this.udpProxyNatByClient.get(entry.clientKey) === port) {
      this.udpProxyNatByClient.delete(entry.clientKey);
    }
  }

  sweepUdpProxyNat(now = Date.now()) {
    for (const [port, entry] of this.udpProxyNatTable) {
      if (now - entry.lastSeen >= UDP_FLOW_IDLE_TIMEOUT_MS) {
        this.removeUdpProxyNat(port);
      }
    }
  }

  sendRSTForReverse(srcPort, dstPort, srcIP, dstIP, seqNum) {
    const tcp = Buffer.alloc(20);
    tcp.writeUInt16BE(srcPort, 0);
    tcp.writeUInt16BE(dstPort, 2);
    tcp.writeUInt32BE(seqNum, 4);
    tcp.writeUInt32BE(0, 8);
    tcp[12] = 0x50;
    tcp[13] = 0x04; // RST
    tcp.writeUInt16BE(0, 14);
    tcp.writeUInt16BE(0, 16);
    tcp.writeUInt16BE(0, 18);

    const ip = this.buildIP(tcp, srcIP, dstIP, 6);
    const cksum = this.calcTCPChecksum(ip);
    ip.writeUInt16BE(cksum, 20 + 16);

    this.sendIPToVM(ip);
  }

  onTCPCongestionLoss(conn, reason) {
    const inFlight = conn.retransmission?.payloadBytesInFlight || 0;
    if (inFlight === 0) return;

    const mss = this.tcpMss(conn);
    const threshold = Math.max(2 * mss, Math.floor(inFlight / 2));
    conn.congestionThreshold = threshold;
    conn.congestionWindow = reason === "timeout" ? mss : threshold;
    conn.congestionRecoveryUntil = conn.retransmission.sndNxt;
    conn.fastRetransmitAck = conn.retransmission.sndUna;
    conn.pacer?.noteLoss();

    if (log_level >= LOG_LEVEL_DEBUG) {
      console.log(
        `   📉 TCP ${reason}: cwnd=${conn.congestionWindow} ` +
        `ssthresh=${threshold} recover=${conn.congestionRecoveryUntil}`,
      );
    }
  }

  onTCPCongestionAck(conn, ackedDataBytes, ackNumber) {
    if (ackedDataBytes <= 0) return;

    if (conn.congestionRecoveryUntil !== null) {
      const recoveryComplete =
        ackNumber === conn.congestionRecoveryUntil ||
        this.seqLessThan(conn.congestionRecoveryUntil, ackNumber);
      if (!recoveryComplete) {
        this.retransmitTCPRecoveryHead(conn);
        return;
      }
      conn.congestionRecoveryUntil = null;
      return;
    }

    const mss = this.tcpMss(conn);
    const current = Math.max(mss, conn.congestionWindow || mss);
    // Slow start below ssthresh (RFC 5681), byte counting capped at 2*SMSS
    // per ACK (RFC 3465).
    const slowStart = current < (conn.congestionThreshold || TCP_WINDOW_SIZE);
    const increment = slowStart
      ? Math.min(ackedDataBytes, 2 * mss)
      : Math.max(1, Math.floor((mss * ackedDataBytes) / current));
    conn.congestionWindow = Math.min(TCP_WINDOW_SIZE, current + increment);
    conn.pacer?.noteAck(ackedDataBytes, conn.congestionWindow);
  }

  retransmitTCPRecoveryHead(conn) {
    const segment = conn.retransmission.oldest;
    if (!segment) return false;
    conn.fastRetransmitAck = conn.retransmission.sndUna;
    conn.retransmission.noteRetransmitted(segment);
    if (log_level >= LOG_LEVEL_DEBUG) {
      console.log(
        `   🩹 TCP recovery retransmit seq=${segment.seq} ` +
        `len=${segment.payload.length}`,
      );
    }
    this.sendTCP(
      conn,
      segment.payload,
      conn.tx.srcPort,
      conn.tx.dstPort,
      conn.tx.srcIP,
      conn.tx.dstIP,
      segment.flags,
      { sequence: segment.seq, advanceSequence: false },
    );
    return true;
  }

  isTCPCongestionRecoveryActive(conn) {
    if (conn.congestionRecoveryUntil === null) return false;
    const acknowledged = conn.retransmission.sndUna;
    if (
      acknowledged === conn.congestionRecoveryUntil ||
      this.seqLessThan(conn.congestionRecoveryUntil, acknowledged)
    ) {
      conn.congestionRecoveryUntil = null;
      return false;
    }
    return true;
  }

  tcpMss(conn) {
    return Math.max(
      1,
      Math.min(TCP_MSS, conn.sendMss || TCP_FALLBACK_MSS),
    );
  }

  tcpSendLimit(conn) {
    return Math.max(
      0,
      Math.min(
        conn.vmWindow,
        Math.floor(conn.congestionWindow || TCP_INITIAL_CWND_BYTES),
      ),
    );
  }

  enqueueTCPData(conn, data, source) {
    conn.sendQueue.push(data);
    conn.sendQueueBytes += data.length;
    if (
      !conn.sendSourcePaused &&
      conn.sendQueueBytes >= TCP_SEND_QUEUE_HIGH_WATER_BYTES &&
      typeof source?.pause === "function"
    ) {
      conn.sendSourcePaused = true;
      source.pause();
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(`   ⏸ TCP input paused at ${conn.sendQueueBytes} queued bytes`);
      }
    }
  }

  consumeTCPQueuedData(conn, bytes, source) {
    conn.sendQueueBytes = Math.max(0, conn.sendQueueBytes - bytes);
    if (
      conn.sendSourcePaused &&
      conn.sendQueueBytes <= TCP_SEND_QUEUE_LOW_WATER_BYTES &&
      typeof source?.resume === "function"
    ) {
      conn.sendSourcePaused = false;
      source.resume();
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(`   ▶ TCP input resumed at ${conn.sendQueueBytes} queued bytes`);
      }
    }
  }

  updateTCPWindow(conn, sequence, ack, window) {
    if (conn.windowUpdateSeq !== undefined && (
      this.seqLessThan(sequence, conn.windowUpdateSeq) ||
      (sequence === conn.windowUpdateSeq && this.seqLessThan(ack, conn.windowUpdateAck))
    )) return false;
    const changed = conn.vmWindow !== window;
    conn.vmWindow = window;
    conn.windowUpdateSeq = sequence;
    conn.windowUpdateAck = ack;
    return changed;
  }

  tcpReceiveWindow(conn) {
    if (conn.receiveBackpressured) return 0;
    const buffered = conn.vmOutOfOrderBytes || 0;
    return Math.max(
      0,
      Math.min(0xffff, TCP_WINDOW_SIZE - buffered),
    );
  }

  clearDelayedTCPAck(conn) {
    if (conn.receiveAckTimer !== null) {
      clearTimeout(conn.receiveAckTimer);
      conn.receiveAckTimer = null;
    }
    conn.receiveAckPendingSegments = 0;
  }

  sendTCPAck(conn) {
    this.clearDelayedTCPAck(conn);
    this.sendTCP(
      conn,
      Buffer.alloc(0),
      conn.tx.srcPort,
      conn.tx.dstPort,
      conn.tx.srcIP,
      conn.tx.dstIP,
      { ack: true, windowSize: this.tcpReceiveWindow(conn) },
    );
  }

  scheduleTCPAck(conn, segments = 1, immediate = false) {
    conn.receiveAckPendingSegments += segments;
    if (
      immediate ||
      TCP_ACK_DELAY_MS === 0 ||
      conn.receiveAckPendingSegments >= TCP_ACK_EVERY_SEGMENTS ||
      this.tcpReceiveWindow(conn) === 0
    ) {
      this.sendTCPAck(conn);
      return;
    }
    if (conn.receiveAckTimer !== null) return;
    conn.receiveAckTimer = setTimeout(() => {
      conn.receiveAckTimer = null;
      if (conn.state !== "CLOSED" && conn.receiveAckPendingSegments > 0) {
        this.sendTCPAck(conn);
      }
    }, TCP_ACK_DELAY_MS);
  }

  // Both TCP directions have the same receive sequence space. Return true
  // only when this segment delivers a new FIN to the local stream.
  receiveTCPSegment(conn, sequence, payload, fin) {
    if (!payload.length && !fin) {
      // An empty segment below RCV.NXT is a keepalive probe (Linux sends no
      // data). RFC 9293 requires an ACK for it; without one the peer resets
      // an idle connection once its probes run out. Ordinary ACKs carry
      // RCV.NXT and get no reply.
      if (((sequence - conn.vmSeq) | 0) < 0) this.sendTCPAck(conn);
      return false;
    }
    const finSequence = (sequence + payload.length) >>> 0;
    const offset = (sequence - conn.vmSeq) | 0;
    if (conn.peerFin || offset > 0) {
      if (!conn.peerFin && payload.length && !conn.receiveBackpressured) {
        bufferTCPOutOfOrder(conn, sequence, payload, TCP_WINDOW_SIZE);
      }
      this.sendTCPAck(conn);
      return false;
    }

    // Only trim data already delivered. A FIN following entirely duplicate
    // payload still consumes its own sequence number at RCV.NXT.
    let accepted = 0;
    if (payload.length > -offset) {
      const data = offset === 0 ? payload : payload.subarray(-offset);
      if (!this.writeTCPReceiveData(conn, conn.receiveSink, data)) {
        this.sendTCPAck(conn);
        return false;
      }
      conn.vmSeq = finSequence;
      accepted = 1;
      if (conn.vmOutOfOrder.size) {
        accepted += drainTCPOutOfOrder(conn, (buffered) => {
          this.writeTCPReceiveData(conn, conn.receiveSink, buffered);
        });
      }
    }

    if (fin && finSequence === conn.vmSeq) {
      conn.vmSeq = (conn.vmSeq + 1) >>> 0;
      conn.peerFin = true;
      conn.state = "CLOSING";
      this.sendTCPAck(conn);
      conn.receiveSink.end();
      return true;
    }
    this.scheduleTCPAck(conn, accepted, fin || accepted === 0);
    return false;
  }

  writeTCPReceiveData(conn, sink, payload) {
    if (!sink?.writable) return false;
    // Coalesce packets received together into one socket writev. Uncork on
    // nextTick so ACK/pacing timers never have to wait for a batching timer.
    corkForTurn(sink);
    if (!sink.write(payload)) conn.receiveBackpressured = true;
    return true;
  }

  onTCPReceiveDrain(conn, isCurrent) {
    if (!isCurrent() || !conn.receiveBackpressured) return;
    conn.receiveBackpressured = false;
    this.scheduleTCPAck(conn, 0, true);
  }

  initializeRetransmission(conn, initialSequence, isCurrent, onExhausted) {
    conn.tx.srcAddress = ipv4Bytes(conn.tx.srcIP);
    conn.tx.dstAddress = ipv4Bytes(conn.tx.dstIP);
    conn.congestionWindow = Math.min(
      TCP_INITIAL_CWND_BYTES,
      TCP_WINDOW_SIZE,
    );
    conn.congestionThreshold = TCP_WINDOW_SIZE;
    conn.congestionRecoveryUntil = null;
    conn.fastRetransmitAck = null;
    conn.sendQueueBytes = 0;
    conn.sendSourcePaused = false;
    conn.vmOutOfOrderBytes = 0;
    conn.receiveBackpressured = false;
    conn.receiveAckPendingSegments = 0;
    conn.receiveAckTimer = null;
    conn.pacer = new TCPPacer({
      mode: TCP_PACING_MODE,
      initialBurstSegments: TCP_SEND_BURST_SEGMENTS,
      maxBurstSegments: TCP_SEND_BURST_MAX_SEGMENTS,
      intervalMs: TCP_SEND_BURST_INTERVAL_MS,
      now: coarseNow,
    });
    conn.retransmission = new TCPRetransmissionQueue({
      initialSequence,
      initialRtoMs: TCP_RTO_INITIAL_MS,
      minRtoMs: TCP_RTO_MIN_MS,
      maxRtoMs: TCP_RTO_MAX_MS,
      maxRetransmissions: TCP_RTO_MAX_RETRANSMISSIONS,
      giveUpMs: TCP_RTO_GIVE_UP_MS,
      now: coarseNow,
      onRetransmit: (segment, reason) => {
        if (!isCurrent()) {
          conn.retransmission.close();
          return;
        }
        if (reason !== "window-open") this.onTCPCongestionLoss(conn, reason);
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(
            `TCP ${reason} retransmit seq=${segment.seq} ` +
            `len=${segment.payload.length}`,
          );
        }
        this.sendTCP(
          conn,
          segment.payload,
          conn.tx.srcPort,
          conn.tx.dstPort,
          conn.tx.srcIP,
          conn.tx.dstIP,
          segment.flags,
          { sequence: segment.seq, advanceSequence: false },
        );
      },
      onPersistProbe: (segment) => {
        if (!isCurrent() || conn.state === "CLOSED") {
          conn.retransmission.close();
          return;
        }
        if (this.ws.bufferedAmount > 32768) return false;
        if (segment) {
          this.sendTCP(
            conn, segment.payload.subarray(0, 1),
            conn.tx.srcPort, conn.tx.dstPort, conn.tx.srcIP, conn.tx.dstIP,
            { ack: true, fin: segment.payload.length === 0 && segment.flags.fin },
            { sequence: segment.seq, advanceSequence: false },
          );
        } else if (conn.sendQueueBytes > 0) {
          const byte = takeQueuedBytes(conn.sendQueue, 1);
          this.sendTrackedTCP(conn, byte, { ack: true });
          this.consumeTCPQueuedData(conn, 1, conn.socket || conn.upstream);
        } else if (conn.pendingFin) {
          conn.pendingFin = false;
          conn.finSent = true;
          conn.state = "FIN_WAIT";
          this.sendTrackedTCP(conn, Buffer.alloc(0), { fin: true, ack: true });
        }
      },
      onExhausted,
    });
  }

  sendTrackedTCP(conn, payload, flags = {}, options = {}) {
    const segments = this.sendTCP(
      conn,
      payload,
      conn.tx.srcPort,
      conn.tx.dstPort,
      conn.tx.srcIP,
      conn.tx.dstIP,
      flags,
      options,
    );
    for (const segment of segments) conn.retransmission.track(segment);
    return segments;
  }

  abortReverseConnection(connKey, conn, error, sendReset = true) {
    if (this.reverseTcpConnections.get(connKey) !== conn) return;
    if (sendReset && this.ws.readyState === WebSocket.OPEN) {
      this.sendTCP(
        conn,
        Buffer.alloc(0),
        conn.tx.srcPort,
        conn.tx.dstPort,
        conn.tx.srcIP,
        conn.tx.dstIP,
        { rst: true, ack: true },
      );
    }
    conn.state = "CLOSED";
    this.tcpTransportWaiters.delete(conn);
    conn.pacer?.close();
    this.clearDelayedTCPAck(conn);
    conn.retransmission?.close();
    this.clearReverseConnTimer(connKey);
    this.reverseTcpConnections.delete(connKey);
    conn.upstream.destroy();
    conn.downstream.destroy();
    conn.onError?.(error);
    this.recentlyClosed.add(connKey);
    setTimeout(() => this.recentlyClosed.delete(connKey), 2000);
  }

  finishReverseConnection(connKey, conn) {
    if (this.reverseTcpConnections.get(connKey) !== conn) return;
    conn.state = "CLOSED";
    this.tcpTransportWaiters.delete(conn);
    conn.pacer?.close();
    this.clearDelayedTCPAck(conn);
    conn.retransmission.close();
    this.clearReverseConnTimer(connKey);
    this.reverseTcpConnections.delete(connKey);
    conn.downstream.end();
    conn.upstream.destroy();
    this.recentlyClosed.add(connKey);
    setTimeout(() => this.recentlyClosed.delete(connKey), 2000);
  }

  abortTCPConnection(connKey, conn, error, sendReset = true) {
    if (this.tcpConnections.get(connKey) !== conn) return;
    conn.state = "CLOSED";
    this.rateWaiters.delete(conn);
    this.tcpTransportWaiters.delete(conn);
    conn.pacer?.close();
    this.clearDelayedTCPAck(conn);
    conn.retransmission?.close();
    this.tcpConnections.delete(connKey);
    if (sendReset && this.ws.readyState === WebSocket.OPEN) {
      this.sendTCP(
        conn,
        Buffer.alloc(0),
        conn.tx.srcPort,
        conn.tx.dstPort,
        conn.tx.srcIP,
        conn.tx.dstIP,
        { rst: true, ack: true },
      );
    }
    conn.socket?.destroy();
    if (log_level >= LOG_LEVEL_DEBUG && error) {
      console.error(`TCP connection ${connKey} aborted: ${error.message}`);
    }
  }

  finishTCPConnection(connKey, conn) {
    if (this.tcpConnections.get(connKey) !== conn) return;
    conn.state = "CLOSED";
    this.rateWaiters.delete(conn);
    this.tcpTransportWaiters.delete(conn);
    conn.pacer?.close();
    this.clearDelayedTCPAck(conn);
    conn.retransmission.close();
    conn.socket?.end();
    setTimeout(() => {
      if (this.tcpConnections.get(connKey) === conn) {
        this.tcpConnections.delete(connKey);
      }
    }, 2000);
  }

  createTCPConnection(port) {
    return new Promise((resolve, reject) => {
      let srcPort;
      let attempts = 0;
      do {
        srcPort = nextProxyPort++;
        if (nextProxyPort > 65535) {
          nextProxyPort = 30000;
        }
        attempts++;
        if (attempts > 1000) {
          return reject(new Error("No available proxy ports"));
        }
      } while (
        this.reverseTcpConnections.has(srcPort) ||
        this.recentlyClosed.has(srcPort)
      );
      const dstPort = port;
      const srcIP = GATEWAY_IP;
      const dstIP = this.vmIP;
      const connKey = srcPort;

      const isn = Math.floor(Math.random() * 0xFFFFFFFF);
      let promiseSettled = false;
      const conn = {
        state: "SYN_SENT",
        relayIsn: isn,
        relaySeq: isn >>> 0,
        vmSeq: 0,
        vmLastAck: isn >>> 0,
        vmWindow: TCP_WINDOW_SIZE,
        vmWindowScale: 0,
        sendMss: TCP_MSS,
        sendQueue: [],
        sending: false,
        dupAckCount: 0,
        vmOutOfOrder: new Map(),
        idleTimer: null,
        pendingFin: false,
        finSent: false,
        srcPort,
        dstPort,
        srcIP,
        dstIP,
        tx: { srcPort, dstPort, srcIP, dstIP },
        upstream: new PassThrough(),
        downstream: new PassThrough(),
        onConnected: () => {
          if (promiseSettled) return;
          promiseSettled = true;
          resolve({
            upstream: conn.upstream,
            downstream: conn.downstream,
            connKey: connKey,
          });
        },
        onError: (err) => {
          if (promiseSettled) return;
          promiseSettled = true;
          reject(err);
        },
      };
      conn.receiveSink = conn.downstream;
      this.reverseTcpConnections.set(connKey, conn);
      this.initializeRetransmission(
        conn,
        conn.relaySeq,
        () => this.reverseTcpConnections.get(connKey) === conn,
        (error) => this.abortReverseConnection(connKey, conn, error),
      );
      this.bumpReverseConnActivity(connKey);

      conn.upstream.on("data", (data) => {
        this.bumpReverseConnActivity(connKey);
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(
            `[UPSTREAM] Received ${data.length} bytes from client. Forwarding to VM.`,
          );
        }
        this.enqueueTCPData(conn, data, conn.upstream);
        this.trySendReverseToVM(connKey);
      });

      conn.upstream.on("close", () => {
        if (
          this.reverseTcpConnections.get(connKey) !== conn ||
          conn.state === "CLOSED"
        ) return;
        this.bumpReverseConnActivity(connKey);
        conn.pendingFin = true;
        this.trySendReverseToVM(connKey);
      });

      conn.downstream.on("drain", () => {
        this.onTCPReceiveDrain(
          conn,
          () => this.reverseTcpConnections.get(connKey) === conn,
        );
      });

      this.sendTrackedTCP(conn, Buffer.alloc(0), {
        syn: true,
      });
    });
  }

  handleReverseTCP(ipPacket, parsed = parseIPv4Packet(ipPacket)) {
    if (!parsed) return;
    const ihl = (ipPacket[0] & 0x0f) * 4;

    if (ipPacket.length < ihl + 20) return;

    const { srcIP, dstIP } = parsed;
    const srcPort = ipPacket.readUInt16BE(ihl);
    const dstPort = ipPacket.readUInt16BE(ihl + 2);
    const seqNum = ipPacket.readUInt32BE(ihl + 4);
    const ackNum = ipPacket.readUInt32BE(ihl + 8);
    const flags = ipPacket[ihl + 13];
    const dataOffset = (ipPacket[ihl + 12] >> 4) * 4;
    if (dataOffset < 20 || ihl + dataOffset > ipPacket.length) return;
    const window = ipPacket.readUInt16BE(ihl + 14);
    const SYN = (flags & 0x02) !== 0;
    const ACK = (flags & 0x10) !== 0;
    const FIN = (flags & 0x01) !== 0;
    const RST = (flags & 0x04) !== 0;
    const payload = ipPacket.slice(ihl + dataOffset);
    const reverseFlow = getReverseFlow(srcIP, dstIP, srcPort, dstPort);

    if (log_level >= LOG_LEVEL_TRACE) {
      const f = [
        SYN ? "SYN" : "",
        ACK ? "ACK" : "",
        FIN ? "FIN" : "",
        RST ? "RST" : "",
      ].filter((x) => x).join(",");

      console.log(
        `[R-TRACE] RECV [${f}] seq=${seqNum} ack=${ackNum} len=${payload.length}`,
      );

      const conn = this.reverseTcpConnections.get(dstPort);

      if (conn) {
        console.log(
          `          STATE: vmSeq=${conn.vmSeq} relaySeq=${conn.relaySeq}`,
        );
      }
    }

    const connKey = dstPort;
    const conn = this.reverseTcpConnections.get(connKey);

    if (log_level >= LOG_LEVEL_TRACE) {
      console.log(
        `[R-TRACE-SEQ] Packet: seq=${seqNum} len=${payload.length}, Current: vmSeq=${conn?.vmSeq}, Expected next: ${
          (conn?.vmSeq || 0) + payload.length
        }`,
      );
    }

    if (!conn) {
      if (SYN && !ACK) {
        // The VM opens a connection to a closed port of the gateway. It only
        // believes a reset that acknowledges its SYN, and else keeps trying.
        this.refuseTCP(srcIP, srcPort, dstIP, dstPort, (seqNum + 1) >>> 0);
        return;
      }
      if (this.recentlyClosed.has(connKey)) {
        return;
      }
      if (!RST && log_level >= LOG_LEVEL_DEBUG) {
        console.log(
          `[REVERSE TCP] No connection for port ${connKey}, sending RST`,
        );
      }
      if (!RST) {
        this.sendRSTForReverse(
          reverseFlow.relaySrcPort,
          reverseFlow.relayDstPort,
          reverseFlow.relaySrcIP,
          reverseFlow.relayDstIP,
          ackNum,
        );
      }
      return;
    }

    this.bumpReverseConnActivity(connKey);

    if (RST) {
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(
          `[REVERSE TCP] RST received, closing connection ${connKey}`,
        );
      }
      this.abortReverseConnection(
        connKey,
        conn,
        new Error("VM reset reverse TCP connection"),
        false,
      );
      return;
    }

    if (conn.state === "SYN_SENT" && SYN && ACK) {
      const ackResult = conn.retransmission.acknowledge(ackNum);
      if (ackResult.status !== "advanced" || conn.retransmission.hasOutstanding) {
        return;
      }
      const tcpOptions = dataOffset > 20
        ? parseTCPOptions(ipPacket, ihl + 20, ihl + dataOffset)
        : {};
      const windowScale = 0; // Our SYN does not offer window scaling.

      conn.state = "ESTABLISHED";
      conn.vmSeq = (seqNum + 1) >>> 0;
      conn.vmLastAck = conn.retransmission.sndUna;
      conn.vmWindowScale = windowScale;
      conn.vmWindow = window << windowScale;
      conn.sendMss = Math.min(
        TCP_MSS,
        tcpOptions.mss || TCP_FALLBACK_MSS,
      );

      this.sendTCPAck(conn);

      if (conn.onConnected) {
        conn.onConnected();
      }
      this.trySendReverseToVM(connKey);
      return;
    }

    if (conn.state === "SYN_SENT") return;

    if (SYN && ACK) {
      // Our final handshake ACK may have been lost. ACK a repeated SYN-ACK
      // without changing established sequence state.
      this.sendTCPAck(conn);
      return;
    }

    if (
      conn.state !== "ESTABLISHED" &&
      conn.state !== "FIN_WAIT" &&
      conn.state !== "CLOSING"
    ) return;

    // Track peer receive window and acknowledged bytes for reverse stream writes.
    if (ACK) {
      const ackResult = conn.retransmission.acknowledge(ackNum);
      if (ackResult.status === "future" || ackResult.status === "stale") return;
      const windowChanged = this.updateTCPWindow(conn, seqNum, ackNum, window);
      if (ackResult.status === "advanced") {
        conn.dupAckCount = 0;
        conn.fastRetransmitAck = null;
        conn.vmLastAck = conn.retransmission.sndUna;
        this.onTCPCongestionAck(conn, ackResult.ackedDataBytes, ackNum);
        if (
          conn.peerFin &&
          conn.finSent &&
          !conn.retransmission.hasOutstanding
        ) {
          this.finishReverseConnection(connKey, conn);
          return;
        }
        this.trySendReverseToVM(connKey);
      } else if (
        ackResult.status === "duplicate" &&
        conn.vmWindow > 0 &&
        !windowChanged && !SYN && !FIN &&
        ipPacket.length === ihl + dataOffset &&
        conn.retransmission.hasOutstanding
      ) {
        conn.dupAckCount++;
        if (conn.dupAckCount === 3) {
          if (conn.fastRetransmitAck !== ackNum) {
            conn.retransmission.fastRetransmit();
          }
          conn.dupAckCount = 0;
        }
      }
      if (windowChanged) {
        conn.dupAckCount = 0;
        this.trySendReverseToVM(connKey);
      }
    }

    if (this.receiveTCPSegment(conn, seqNum, payload, FIN) &&
        conn.finSent && !conn.retransmission.hasOutstanding) {
      this.finishReverseConnection(connKey, conn);
    }
  }

  handleEthernetFrame(data) {
    this.bytesReceived += data.length;
    try {
      const frame = Buffer.isBuffer(data) ? data : Buffer.from(data);
      if (frame.length < 14) return;

      const srcMAC = frame.slice(6, 12);
      const etherType = frame.readUInt16BE(12);
      if (ipv6 && etherType === 0x86dd) {
        ipv6.forward(this, frame);
        return;
      }

      // Store MAC address
      if (!this.vmMACBytes || !this.vmMACBytes.equals(srcMAC)) {
        this.vmMACBytes = Buffer.from(srcMAC);
        const macStr = Array.from(srcMAC).map((b) =>
          b.toString(16).padStart(2, "0")
        ).join(":");
        this.vmMAC = macStr;
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(`🔖 – VM MAC: ${macStr}`);
        }
      }

      if (etherType === 0x0806) {
        this.handleARP(frame.slice(14));
      } else if (etherType === 0x0800) {
        this.handleIPv4(frame.slice(14));
      }
    } catch (err) {
      if (log_level >= LOG_LEVEL_DEBUG) console.error("❌ Error:", err);
    }
  }

  handleARP(arpPacket) {
    if (arpPacket.length < 28) return;

    const opcode = arpPacket.readUInt16BE(6);
    const senderIP = Array.from(arpPacket.slice(14, 18)).join(".");
    const targetIP = Array.from(arpPacket.slice(24, 28)).join(".");

    if (log_level >= LOG_LEVEL_DEBUG) {
      console.log(
        `🔍 ARP ${
          opcode === 1 ? "Request" : "Reply"
        }: ${senderIP} -> ${targetIP}`,
      );
    }

    // Assign IP based on MAC if not already assigned
    if (!this.vmIP && this.vmMAC) {
      try {
        allocateIP(this.vmMAC, this, senderIP);
        console.log(`✅ VM IP assigned: ${this.vmIP} (MAC: ${this.vmMAC})`);
      } catch (err) {
        console.error(`❌ Failed to allocate IP: ${err.message}`);
        return;
      }
    }

    if (opcode === 1 && targetIP === GATEWAY_IP) {
      const reply = Buffer.alloc(42);
      arpPacket.slice(8, 14).copy(reply, 0);
      Buffer.from([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]).copy(reply, 6);
      reply.writeUInt16BE(0x0806, 12);
      reply.writeUInt16BE(1, 14);
      reply.writeUInt16BE(0x0800, 16);
      reply.writeUInt8(6, 18);
      reply.writeUInt8(4, 19);
      reply.writeUInt16BE(2, 20);
      Buffer.from([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]).copy(reply, 22);
      Buffer.from(GATEWAY_IP.split(".").map(Number)).copy(reply, 28);
      arpPacket.slice(8, 14).copy(reply, 32);
      arpPacket.slice(14, 18).copy(reply, 38);

      if (log_level >= LOG_LEVEL_DEBUG) console.log(`Sending ARP reply`);
      this.sendToVM(reply);
    } else if (opcode === 1) {
      // ARP request for another VM on the network
      if (!ENABLE_VM_TO_VM) {
        // Don't respond to ARP requests for other VMs if routing is disabled
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(
            `🚫 VM-to-VM routing disabled, ignoring ARP for ${targetIP}`,
          );
        }
        return;
      }

      const targetSession = ipToSession.get(targetIP);
      if (targetSession && targetSession.vmMAC) {
        // Reply with the target VM's MAC
        const reply = Buffer.alloc(42);
        arpPacket.slice(8, 14).copy(reply, 0); // Dest MAC (requester)

        const targetMACBytes = targetSession.vmMAC.split(":").map((hex) =>
          parseInt(hex, 16)
        );
        Buffer.from(targetMACBytes).copy(reply, 6); // Source MAC (target VM)

        reply.writeUInt16BE(0x0806, 12);
        reply.writeUInt16BE(1, 14);
        reply.writeUInt16BE(0x0800, 16);
        reply.writeUInt8(6, 18);
        reply.writeUInt8(4, 19);
        reply.writeUInt16BE(2, 20); // ARP Reply

        Buffer.from(targetMACBytes).copy(reply, 22); // Sender MAC
        Buffer.from(targetIP.split(".").map(Number)).copy(reply, 28); // Sender IP
        arpPacket.slice(8, 14).copy(reply, 32); // Target MAC
        arpPacket.slice(14, 18).copy(reply, 38); // Target IP

        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(`Sending ARP reply for ${targetIP} (VM-to-VM)`);
        }
        this.sendToVM(reply);
      }
    }
  }

  handleIPv4(ipPacket) {
    const parsed = parseIPv4Packet(ipPacket);
    if (!parsed) return;

    ipPacket = parsed.packet;
    const { protocol, srcIP, dstIP } = parsed;

    if (log_level >= LOG_LEVEL_DEBUG) {
      const proto = protocol === 6
        ? "TCP"
        : protocol === 17
        ? "UDP"
        : protocol === 1
        ? "ICMP"
        : protocol;
      console.log(`📦 IPv4 ${proto}: ${srcIP} -> ${dstIP}`);
    }

    if (protocol === 6 && dstIP === GATEWAY_IP) {
      if (parsed.moreFragments || parsed.fragmentOffset !== 0) return;
      const ihl = (ipPacket[0] & 0x0f) * 4;
      if (HOST_PORTS.size > 0 && ipPacket.length >= ihl + 20) {
        const dstPort = ipPacket.readUInt16BE(ihl + 2);
        // A connection to the VM can have the same port at the gateway.
        if (HOST_PORTS.has(dstPort) && !this.reverseTcpConnections.has(dstPort)) {
          this.handleTCP(ipPacket, parsed);
          return;
        }
      }
      this.handleReverseTCP(ipPacket, parsed);
      return;
    }

    // Handle UDP broadcast
    if (ENABLE_VM_TO_VM && dstIP === BROADCAST_IP && protocol === 17) {
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(`📢 Broadcasting UDP packet from ${srcIP}`);
      }
      activeSessions.forEach((session, _sessionId) => {
        if (session.vmIP && session.vmIP !== srcIP) {
          if (log_level >= LOG_LEVEL_DEBUG) {
            console.log(`   -> Relaying to ${session.vmIP}`);
          }
          session.sendIPToVM(ipPacket);
        }
      });
      return;
    }

    // Check if this is VM-to-VM traffic
    if (
      ENABLE_VM_TO_VM && dstIP.startsWith(SUBNET_PREFIX) && dstIP !== GATEWAY_IP &&
      dstIP !== BROADCAST_IP
    ) {
      const targetSession = ipToSession.get(dstIP);
      if (targetSession) {
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(`🔄 Routing to VM ${dstIP}`);
        }
        targetSession.sendIPToVM(ipPacket);
        return;
      }
    }

    // Internet-bound fragments require reassembly before transport parsing.
    // VM-to-VM fragments above are forwarded unchanged and do not need it.
    if (parsed.moreFragments || parsed.fragmentOffset !== 0) return;

    // Otherwise handle normally (internet-bound traffic)
    if (protocol === 1) this.handleICMP(ipPacket, parsed);
    else if (protocol === 17) this.handleUDP(ipPacket, parsed);
    else if (protocol === 6) this.handleTCP(ipPacket, parsed);
  }

  // Answer a SYN as a closed port does.
  refuseTCP(vmIP, vmPort, remoteIP, remotePort, ack) {
    if (log_level >= LOG_LEVEL_DEBUG) console.log(`🚫 Refusing TCP ${remoteIP}:${remotePort}`);
    const tcp = Buffer.alloc(20);
    tcp.writeUInt16BE(remotePort, 0);
    tcp.writeUInt16BE(vmPort, 2);
    tcp.writeUInt32BE(ack, 8);
    tcp[12] = 5 << 4;
    tcp[13] = 0x14; // RST, ACK
    const packet = buildIPv4Packet(tcp, remoteIP, vmIP, 6);
    packet.writeUInt16BE(tcpChecksum(packet), 36);
    this.sendIPToVM(packet);
  }

  handleTCP(ipPacket, parsed = parseIPv4Packet(ipPacket)) {
    if (!parsed) return;
    const ihl = (ipPacket[0] & 0x0f) * 4;
    if (ipPacket.length < ihl + 20) return;

    const { srcIP, dstIP } = parsed;
    const srcPort = ipPacket.readUInt16BE(ihl);
    const dstPort = ipPacket.readUInt16BE(ihl + 2);
    const seqNum = ipPacket.readUInt32BE(ihl + 4);
    const ackNum = ipPacket.readUInt32BE(ihl + 8);
    const flags = ipPacket[ihl + 13];
    const dataOffset = (ipPacket[ihl + 12] >> 4) * 4;
    if (dataOffset < 20 || ihl + dataOffset > ipPacket.length) return;
    const window = ipPacket.readUInt16BE(ihl + 14);

    const SYN = (flags & 0x02) !== 0;
    const ACK = (flags & 0x10) !== 0;
    const FIN = (flags & 0x01) !== 0;
    const RST = (flags & 0x04) !== 0;
    const PSH = (flags & 0x08) !== 0;

    const tcpOptions = SYN && dataOffset > 20
      ? parseTCPOptions(ipPacket, ihl + 20, ihl + dataOffset)
      : {};
    const windowScale = 0; // Our SYN-ACK does not offer window scaling.
    if (SYN && log_level >= LOG_LEVEL_DEBUG) {
      if (tcpOptions.mss) console.log(`     VM MSS: ${tcpOptions.mss}`);
      if (windowScale) console.log(`     Window scale: ${windowScale}`);
    }

    if (log_level >= LOG_LEVEL_DEBUG) {
      const f = [
        SYN ? "SYN" : "",
        ACK ? "ACK" : "",
        FIN ? "FIN" : "",
        RST ? "RST" : "",
        PSH ? "PSH" : "",
      ].filter((x) => x).join(",");
      console.log(
        `🔌 TCP ${srcIP}:${srcPort} -> ${dstIP}:${dstPort} [${f}] seq=${seqNum} ack=${ackNum} win=${window}`,
      );
    }

    const connKey = `${srcPort}:${dstIP}:${dstPort}`;

    if (SYN && !ACK) {
      const existing = this.tcpConnections.get(connKey);
      if (existing) {
        if (existing.state === "SYN_SENT") {
          // A retransmitted SYN: resend our SYN-ACK.
          if (((seqNum + 1) >>> 0) === existing.vmSeq) {
            existing.retransmission.fastRetransmit();
            return;
          }
          // A new SYN on the same 4-tuple before the handshake completed:
          // the VM abandoned the first attempt. Start over.
          this.abortTCPConnection(
            connKey,
            existing,
            new Error("VM restarted TCP handshake"),
            false,
          );
        } else if (existing.state === "CLOSED") {
          // Lingering entry from a finished connection: allow port reuse
          // immediately instead of ignoring SYNs for the linger period.
          this.tcpConnections.delete(connKey);
        } else {
          // SYN on a synchronized connection (e.g. the VM rebooted and reused
          // the port). Send a challenge ACK (RFC 5961 section 4); a VM with
          // no such connection answers with RST, which aborts the stale one
          // and lets its SYN retransmission open a fresh connection.
          this.sendTCPAck(existing);
          return;
        }
      }
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(`   Opening connection to ${dstIP}:${dstPort}`);
      }

      if (egress && dstIP !== GATEWAY_IP && !egress.allows(dstIP, dstPort)) {
        this.refuseTCP(srcIP, srcPort, dstIP, dstPort, (seqNum + 1) >>> 0);
        return;
      }

      // A host FIN closes only the host-to-VM direction. Keep the write
      // side available until the VM sends its own FIN.
      const target = dstIP === GATEWAY_IP
        ? { port: HOST_PORTS.get(dstPort), host: "127.0.0.1" }
        : { port: dstPort, host: dstIP };
      const socket = net.connect({ ...target, allowHalfOpen: true }, () => {
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(`   ✅ Connected to ${dstIP}:${dstPort}`);
        }
      });

      // Increase socket buffer sizes for better performance
      socket.setNoDelay(true);
      try {
        socket.setKeepAlive(true, 30000);
      } catch (_e) {}

      const isn = Math.floor(Math.random() * 0xFFFFFFFF);
      const actualWindow = window << windowScale;
      const conn = {
        socket: socket,
        relayIsn: isn,
        relaySeq: (isn + 1) >>> 0,
        vmSeq: (seqNum + 1) >>> 0,
        vmOutOfOrder: new Map(),
        vmLastAck: isn >>> 0,
        state: "SYN_SENT",
        sendQueue: [],
        vmWindow: Math.min(actualWindow, TCP_WINDOW_SIZE),
        vmWindowScale: windowScale,
        sendMss: Math.min(
          TCP_MSS,
          tcpOptions.mss || TCP_FALLBACK_MSS,
        ),
        dupAckCount: 0,
        pendingFin: false,
        finSent: false,
        peerFin: false,
        tx: {
          srcPort: dstPort,
          dstPort: srcPort,
          srcIP: dstIP,
          dstIP: srcIP,
        },
        receiveSink: socket,
      };
      this.tcpConnections.set(connKey, conn);
      this.initializeRetransmission(
        conn,
        conn.vmLastAck,
        () => this.tcpConnections.get(connKey) === conn,
        (error) => this.abortTCPConnection(connKey, conn, error),
      );

      socket.on("data", (data) => {
        if (this.tcpConnections.get(connKey) !== conn || conn.state === "CLOSED") return;
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(`   Received ${data.length} bytes from ${dstIP}:${dstPort}`);
        }
        this.enqueueTCPData(conn, data, socket);
        this.trySendToVM(connKey);
      });

      socket.on("end", () => {
        if (this.tcpConnections.get(connKey) !== conn || conn.state === "CLOSED") return;
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(`   Connection ended: ${dstIP}:${dstPort}`);
        }
        conn.pendingFin = true;
        this.trySendToVM(connKey);
      });

      socket.on("error", (err) => {
        // abortTCPConnection checks identity in case the tuple was reused.
        this.abortTCPConnection(connKey, conn, err);
      });

      socket.on("drain", () => {
        this.onTCPReceiveDrain(
          conn,
          () => this.tcpConnections.get(connKey) === conn,
        );
      });

      this.sendTrackedTCP(
        conn,
        Buffer.alloc(0),
        { syn: true, ack: true, windowSize: TCP_WINDOW_SIZE },
        { sequence: conn.relayIsn, advanceSequence: false },
      );
      return;
    }

    const conn = this.tcpConnections.get(connKey);
    if (!conn) {
      if (log_level >= LOG_LEVEL_DEBUG && !RST) {
        console.log(`   ⚠ No connection for ${connKey}`);
      }
      return;
    }

    if (RST) {
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(`   🛑 RST received, closing connection`);
      }
      this.abortTCPConnection(
        connKey,
        conn,
        new Error("VM reset TCP connection"),
        false,
      );
      return;
    }

    let ackResult = null;
    let windowChanged = false;
    if (ACK) {
      ackResult = conn.retransmission.acknowledge(ackNum);
      if (ackResult.status === "future" || ackResult.status === "stale") return;
      windowChanged = this.updateTCPWindow(conn, seqNum, ackNum, window);
      if (ackResult.status === "advanced") {
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(
            `   ✅ VM ACKed ${ackResult.ackedDataBytes} data bytes (to ${ackNum})`,
          );
        }
        conn.dupAckCount = 0;
        conn.fastRetransmitAck = null;
        conn.vmLastAck = conn.retransmission.sndUna;
        this.onTCPCongestionAck(conn, ackResult.ackedDataBytes, ackNum);
      } else if (
        ackResult.status === "duplicate" &&
        conn.vmWindow > 0 &&
        !windowChanged && !SYN && !FIN &&
        ipPacket.length === ihl + dataOffset &&
        conn.retransmission.hasOutstanding
      ) {
        conn.dupAckCount++;
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(`   🔄 Duplicate ACK #${conn.dupAckCount} for ${ackNum}`);
        }
        if (conn.dupAckCount === 3) {
          if (conn.fastRetransmitAck !== ackNum) {
            if (log_level >= LOG_LEVEL_DEBUG) {
              console.log(`   ⚡ Fast retransmit triggered`);
            }
            conn.retransmission.fastRetransmit();
          }
          conn.dupAckCount = 0;
        }
      }
    }

    const payloadOffset = ihl + dataOffset;
    const payload = ipPacket.slice(payloadOffset);

    if (conn.state === "SYN_SENT") {
      if (
        !ACK ||
        ackResult?.status !== "advanced" ||
        conn.retransmission.hasOutstanding
      ) return;
      conn.state = "ESTABLISHED";
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(`   🤝 Connection established: ${connKey}`);
      }
      // The VM's ACK completed the handshake; it needs no reply of its own.
      // Any data or FIN on this ACK is processed and ACKed below.
    }

    if (
      conn.state !== "ESTABLISHED" &&
      conn.state !== "FIN_WAIT" &&
      conn.state !== "CLOSING"
    ) return;

    if (ackResult?.status === "advanced" || windowChanged) {
      if (
        conn.peerFin &&
        conn.finSent &&
        !conn.retransmission.hasOutstanding
      ) {
        this.finishTCPConnection(connKey, conn);
        return;
      }
      if (windowChanged) conn.dupAckCount = 0;
      this.trySendToVM(connKey);
    }

    if (this.receiveTCPSegment(conn, seqNum, payload, FIN) &&
        conn.finSent && !conn.retransmission.hasOutstanding) {
      this.finishTCPConnection(connKey, conn);
    }
  }

  seqLessThan(a, b) {
    // Handle 32-bit unsigned integer wrap-around
    const diff = (a - b) >>> 0;
    return diff > 0x7FFFFFFF;
  }

  bumpReverseConnActivity(connKey) {
    const conn = this.reverseTcpConnections.get(connKey);
    if (!conn) return;

    if (conn.idleTimer) {
      clearTimeout(conn.idleTimer);
    }

    conn.idleTimer = setTimeout(() => {
      const stale = this.reverseTcpConnections.get(connKey);
      if (!stale) return;
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(`[REVERSE TCP] Idle timeout closing connection ${connKey}`);
      }

      this.abortReverseConnection(
        connKey,
        stale,
        new Error("Reverse TCP connection timed out"),
      );
    }, REVERSE_TCP_IDLE_TIMEOUT_MS);
  }

  clearReverseConnTimer(connKey) {
    const conn = this.reverseTcpConnections.get(connKey);
    if (conn && conn.idleTimer) {
      clearTimeout(conn.idleTimer);
      conn.idleTimer = null;
    }
  }

  maybeSendReverseFin(connKey, conn) {
    if (
      !conn.pendingFin ||
      conn.finSent ||
      conn.sendQueue.length > 0 ||
      conn.retransmission.payloadBytesInFlight >= conn.vmWindow ||
      this.isTCPCongestionRecoveryActive(conn) ||
      this.reverseTcpConnections.get(connKey) !== conn
    ) return;

    conn.pendingFin = false;
    conn.finSent = true;
    conn.state = "FIN_WAIT";
    this.sendTrackedTCP(conn, Buffer.alloc(0), { fin: true, ack: true });
  }

  notePacedTCPSegment(conn, resume) {
    const blocked = conn.pacer.noteSegment(resume);
    if (blocked) conn.sending = false;
    return blocked;
  }

  // One wakeup per VM at the next budget expiry. A connection that
  // exhausts the new budget rejoins the queue behind the other waiters.
  scheduleRateWakeup() {
    if (this.rateTimer !== null || !this.rateWaiters.size) return;
    this.rateTimer = setTimeout(() => {
      this.rateTimer = null;
      for (const [conn, resume] of this.rateWaiters) {
        if (this.rateLimiter.usage >= this.rateLimiter.maxBytes) break;
        this.rateWaiters.delete(conn);
        resume();
      }
      this.scheduleRateWakeup();
    }, this.rateLimiter.nextExpiryDelayMs);
  }

  drainTCPToVM(conn, {
    isCurrent,
    resume,
    source,
    maybeFin,
    rateLimited = false,
  }) {
    conn.sending = true;
    let cooperativeSegments = 0;

    conn.retransmission.setPersist(conn.vmWindow === 0 && (
      conn.retransmission.hasOutstanding || conn.sendQueueBytes > 0 || conn.pendingFin
    ));
    if (rateLimited && this.rateWaiters.has(conn)) {
      conn.sending = false;
      return;
    }

    while (true) {
      if (!isCurrent()) {
        conn.sending = false;
        return;
      }
      if (conn.sendQueue.length === 0) {
        conn.sending = false;
        maybeFin();
        return;
      }
      if (this.ws.bufferedAmount > 32768) {
        conn.sending = false;
        // A send completion wakes this connection once queued writes flush.
        // Polling on a timer adds artificial stalls when writes are batched.
        this.tcpTransportWaiters.set(conn, resume);
        return;
      }

      const inFlightBytes = conn.retransmission.payloadBytesInFlight;
      const sendLimit = this.tcpSendLimit(conn);
      const available = this.isTCPCongestionRecoveryActive(conn)
        ? 0
        : Math.max(0, sendLimit - inFlightBytes);
      const MSS = this.tcpMss(conn);
      let toSend = Math.min(MSS, conn.sendQueueBytes, available);
      if (toSend <= 0) {
        conn.sending = false;
        return;
      }
      if (rateLimited) {
        toSend = this.rateLimiter.consumeUpTo(toSend);
        if (!toSend) {
          conn.sending = false;
          this.rateWaiters.set(conn, resume);
          this.scheduleRateWakeup();
          return;
        }
      }

      const chunk = takeQueuedBytes(conn.sendQueue, toSend);
      this.sendTrackedTCP(conn, chunk, { ack: true, psh: true });
      this.consumeTCPQueuedData(conn, toSend, source);
      cooperativeSegments++;

      if (this.notePacedTCPSegment(conn, resume)) return;
      if (conn.sendQueue.length === 0 || available <= toSend) {
        conn.sending = false;
        maybeFin();
        return;
      }
      if (conn.pacer.isOff && cooperativeSegments >= 64) {
        conn.sending = false;
        setImmediate(resume);
        return;
      }
    }
  }

  trySendReverseToVM(connKey) {
    const conn = this.reverseTcpConnections.get(connKey);
    if (
      !conn ||
      conn.sending ||
      conn.pacer.blocked ||
      (
        conn.state !== "ESTABLISHED" &&
        conn.state !== "FIN_WAIT" &&
        conn.state !== "CLOSING"
      )
    ) return;

    this.drainTCPToVM(conn, {
      isCurrent: () => this.reverseTcpConnections.get(connKey) === conn,
      resume: () => this.trySendReverseToVM(connKey),
      source: conn.upstream,
      maybeFin: () => this.maybeSendReverseFin(connKey, conn),
    });
  }

  maybeSendTCPFin(connKey, conn) {
    if (
      !conn.pendingFin ||
      conn.finSent ||
      conn.sendQueue.length > 0 ||
      conn.retransmission.payloadBytesInFlight >= conn.vmWindow ||
      this.isTCPCongestionRecoveryActive(conn) ||
      this.tcpConnections.get(connKey) !== conn
    ) return;

    conn.pendingFin = false;
    conn.finSent = true;
    conn.state = "FIN_WAIT";
    this.sendTrackedTCP(conn, Buffer.alloc(0), { fin: true, ack: true });
  }

  trySendToVM(connKey) {
    const conn = this.tcpConnections.get(connKey);
    if (
      !conn ||
      conn.sending ||
      conn.pacer.blocked ||
      conn.state === "SYN_SENT" ||
      conn.state === "CLOSED"
    ) return;

    this.drainTCPToVM(conn, {
      isCurrent: () => this.tcpConnections.get(connKey) === conn,
      resume: () => this.trySendToVM(connKey),
      source: conn.socket,
      maybeFin: () => this.maybeSendTCPFin(connKey, conn),
      rateLimited: true,
    });
  }

  sendTCP(
    conn,
    payload,
    srcPort,
    dstPort,
    srcIP,
    dstIP,
    flags = {},
    options = {},
  ) {
    const MSS = this.tcpMss(conn);
    let offset = 0;
    let sequence = options.sequence === undefined
      ? conn.relaySeq
      : options.sequence >>> 0;
    const sentSegments = [];

    // This loop handles TCP segmentation if the payload is larger than the MSS.
    // It also handles zero-length payloads (like pure ACKs).
    while (offset < payload.length || (offset === 0 && payload.length === 0)) {
      const chunk = payload.slice(offset, offset + MSS);
      offset += chunk.length;

      const isLastSegment = offset >= payload.length;

      // The PSH (push) flag should only be set on the final segment of a push.
      const pshFlag = flags.psh && isLastSegment;
      // The FIN flag also only applies to the very last segment of the connection.
      const finFlag = flags.fin && isLastSegment;

      // Create a flags object for this specific segment.
      const segmentFlags = { ...flags, psh: pshFlag, fin: finFlag };

      // The SYN flag should only be on the very first packet of a connection.
      // We can infer this is not the first packet if we're segmenting.
      if (offset > chunk.length) {
        delete segmentFlags.syn;
      }

      const { fin, rst, ack, psh, syn } = segmentFlags;
      // Build Ethernet, IPv4, and TCP headers and the payload in one buffer:
      // one allocation and one payload copy per segment.
      const tcpHeaderLength = syn ? 24 : 20; // SYNs carry the MSS option.
      const frame = this.allocIPv4Frame(
        tcpHeaderLength + chunk.length,
        6,
        (conn.tx?.srcIP === srcIP && conn.tx.srcAddress) || srcIP,
        (conn.tx?.dstIP === dstIP && conn.tx.dstAddress) || dstIP,
      );
      const t = TRANSPORT_OFFSET;
      frame.writeUInt16BE(srcPort, t);
      frame.writeUInt16BE(dstPort, t + 2);
      frame.writeUInt32BE(sequence, t + 4);
      frame.writeUInt32BE(conn.vmSeq, t + 8);
      frame[t + 12] = (tcpHeaderLength / 4) << 4;
      frame[t + 13] = (ack ? 0x10 : 0) | (fin ? 0x01 : 0) | (rst ? 0x04 : 0) |
        (psh ? 0x08 : 0) | (syn ? 0x02 : 0);
      frame.writeUInt16BE(
        flags.windowSize ?? this.tcpReceiveWindow(conn),
        t + 14,
      );
      frame.writeUInt32BE(0, t + 16); // Checksum placeholder + urgent pointer
      if (syn) {
        frame[t + 20] = 2; // MSS option
        frame[t + 21] = 4;
        frame.writeUInt16BE(TCP_MSS, t + 22);
      }
      if (chunk.length > 0) chunk.copy(frame, t + tcpHeaderLength);

      // Increment the sequence number by the size of the chunk for the next segment.
      const seqIncr = chunk.length + (fin ? 1 : 0) + (syn ? 1 : 0);
      if (seqIncr > 0 && !rst) {
        sentSegments.push({
          seq: sequence,
          payload: chunk,
          flags: segmentFlags,
        });
        sequence = (sequence + seqIncr) >>> 0;
        if (options.advanceSequence !== false) {
          conn.relaySeq = sequence;
        }
      }

      frame.writeUInt16BE(
        tcpChecksum(frame.subarray(ETHERNET_HEADER_LENGTH)),
        t + 16,
      );
      this.sendFrameToVM(frame);

      // If we sent a zero-length payload (e.g., a pure ACK or SYN), we've done our one and only loop.
      if (payload.length === 0) {
        break;
      }
    }

    return sentSegments;
  }

  buildIP(payload, srcIP, dstIP, protocol) {
    return buildIPv4Packet(payload, srcIP, dstIP, protocol);
  }

  calcTCPChecksum(ipPacket) {
    return tcpChecksum(ipPacket);
  }

  calcUDPChecksum(ipPacket) {
    return udpChecksum(ipPacket);
  }

  handleICMP(ipPacket, parsed = parseIPv4Packet(ipPacket)) {
    if (!parsed || ipPacket.length < parsed.headerLength + 8) return;
    const icmpOffset = parsed.headerLength;
    const icmpType = ipPacket[icmpOffset];
    const { srcIP, dstIP } = parsed;

    if (icmpType === 8 && dstIP === GATEWAY_IP) {
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(`🔍 ICMP ping from ${srcIP}`);
      }

      const reply = Buffer.alloc(ipPacket.length);
      ipPacket.copy(reply);

      Buffer.from(ipPacket.slice(16, 20)).copy(reply, 12);
      Buffer.from(ipPacket.slice(12, 16)).copy(reply, 16);
      reply[icmpOffset] = 0;

      reply.writeUInt16BE(0, icmpOffset + 2);
      const icmpCksum = this.calcChecksum(reply.subarray(icmpOffset));
      reply.writeUInt16BE(icmpCksum, icmpOffset + 2);

      reply.writeUInt16BE(0, 10);
      const ipCksum = this.calcChecksum(reply.subarray(0, parsed.headerLength));
      reply.writeUInt16BE(ipCksum, 10);

      if (log_level >= LOG_LEVEL_DEBUG) console.log(` ICMP reply`);
      this.sendIPToVM(reply);
    }
  }

  handleUDP(ipPacket, parsed = parseIPv4Packet(ipPacket)) {
    const datagram = parseUDPDatagram(ipPacket, parsed);
    if (!datagram) return;
    const { srcPort, dstPort, payload } = datagram;
    const { srcIP, dstIP } = parsed;

    if (log_level >= LOG_LEVEL_DEBUG) {
      console.log(`📡 UDP: ${srcPort} -> ${dstPort}`);
    }

    // Check if this is a VM reply to a port-forwarded UDP client. Only
    // datagrams addressed to the gateway's NAT port from the forwarded VM port
    // qualify; Internet-bound traffic must not be diverted by port alone.
    const natEntry = dstIP === GATEWAY_IP
      ? this.udpProxyNatTable.get(dstPort)
      : undefined;
    if (natEntry && natEntry.vmPort === srcPort) {
      const { clientRinfo, ruleId } = natEntry;
      natEntry.lastSeen = Date.now();
      const hostSocket = udpProxySockets.get(ruleId);

      if (hostSocket) {
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(
            `[UDP PROXY NAT] Forwarding reply from VM to ${clientRinfo.address}:${clientRinfo.port}`,
          );
        }
        hostSocket.send(payload, clientRinfo.port, clientRinfo.address);
      }

      // The entry stays for further exchanges and expires when idle.
      return;
    }

    if (dstPort === 67) {
      this.handleDHCP(payload);
      return;
    }

    // Check if this is a DNS query (port 53)
    if (dstPort === 53) {
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(`🔍 DNS query detected from port ${srcPort}`);
      }
      if (log_level >= LOG_LEVEL_TRACE && payload.length >= 12) {
        // Parse the DNS question name for tracing
        let qdcount = payload.readUInt16BE(4);
        let offset = 12;
        let hostname = "";
        if (qdcount > 0) {
          hostname = this.parseDnsQuestionName(payload, offset);
        }
        console.log(`   🔎 DNS Query for: ${hostname}`);
      }

      const answer = egress ? egress.query(payload, dstIP) : true;
      if (answer !== true) {
        if (answer) this.sendUDPToVM(answer, dstPort, srcPort, ipv4Bytes(dstIP), ipv4Bytes(srcIP));
        return;
      }

      const accepted = this.udpFlows.send(payload, {
        vmPort: srcPort,
        vmIP: srcIP,
        remotePort: dstPort,
        remoteIP: dstIP,
        isDNS: true,
      });
      if (!accepted && log_level >= LOG_LEVEL_DEBUG) {
        console.log(`UDP flow limit reached; dropping DNS query`);
      }
      return;
    }

    if (egress && !egress.allows(dstIP, dstPort)) {
      if (log_level >= LOG_LEVEL_DEBUG) console.log(`🚫 EGRESS drops UDP to ${dstIP}:${dstPort}`);
      return;
    }

    if (log_level >= LOG_LEVEL_DEBUG) {
      console.log(`📀 Forwarding UDP to ${dstIP}:${dstPort}`);
    }

    const accepted = this.udpFlows.send(payload, {
      vmPort: srcPort,
      vmIP: srcIP,
      remotePort: dstPort,
      remoteIP: dstIP,
      isDNS: false,
    });
    if (!accepted && log_level >= LOG_LEVEL_DEBUG) {
      console.log(`UDP flow limit reached; dropping packet`);
    }
  }

  filterDNSResponse(dnsPacket) {
    if (dnsPacket.length < 12) return dnsPacket;

    try {
      //const id = dnsPacket.readUInt16BE(0);
      //const flags = dnsPacket.readUInt16BE(2);
      const qdcount = dnsPacket.readUInt16BE(4);
      const ancount = dnsPacket.readUInt16BE(6);
      //const nscount = dnsPacket.readUInt16BE(8);
      //const arcount = dnsPacket.readUInt16BE(10);

      // If there are no answers, don't filter (might be NXDOMAIN or error)
      if (ancount === 0) return dnsPacket;

      let offset = 12;
      const questionStart = offset;

      // Skip question section
      for (let i = 0; i < qdcount; i++) {
        while (offset < dnsPacket.length && dnsPacket[offset] !== 0) {
          const len = dnsPacket[offset];
          if ((len & 0xC0) === 0xC0) {
            offset += 2;
            break;
          }
          offset += len + 1;
        }
        if (offset < dnsPacket.length && dnsPacket[offset] === 0) offset++;
        offset += 4; // QTYPE + QCLASS
      }

      const questionSection = dnsPacket.slice(questionStart, offset);

      // Parse and filter answers
      const keptAnswers = [];
      let newAncount = 0;
      let hasIPv6Only = true;

      for (let i = 0; i < ancount && offset < dnsPacket.length; i++) {
        const recordStart = offset;

        // Skip name (can be compressed)
        while (offset < dnsPacket.length) {
          const len = dnsPacket[offset];
          if (len === 0) {
            offset++;
            break;
          }
          if ((len & 0xC0) === 0xC0) {
            offset += 2;
            break;
          }
          offset += len + 1;
        }

        if (offset + 10 > dnsPacket.length) break;

        const type = dnsPacket.readUInt16BE(offset);
        const rdlength = dnsPacket.readUInt16BE(offset + 8);
        const recordEnd = offset + 10 + rdlength;

        if (recordEnd > dnsPacket.length) break;

        // Keep everything except AAAA (type 28)
        if (type !== 28) {
          keptAnswers.push(dnsPacket.slice(recordStart, recordEnd));
          newAncount++;
          hasIPv6Only = false;
        } else {
          if (log_level >= LOG_LEVEL_DEBUG) {
            console.log(`   🚫 Filtered out IPv6 (AAAA) record`);
          }
        }

        offset = recordEnd;
      }

      // If ALL answers were IPv6, return original to avoid breaking DNS
      // (client will handle lack of IPv4 support)
      if (hasIPv6Only && keptAnswers.length === 0) {
        if (log_level >= LOG_LEVEL_DEBUG) {
          console.log(`   ⚠ Only IPv6 answers, returning original packet`);
        }
        return dnsPacket;
      }

      // Keep authority and additional sections as-is
      const remainingData = dnsPacket.slice(offset);

      // If we filtered anything, rebuild the packet
      if (newAncount < ancount) {
        const newHeader = Buffer.alloc(12);
        dnsPacket.copy(newHeader, 0, 0, 12);
        newHeader.writeUInt16BE(newAncount, 6); // Update answer count

        return Buffer.concat([
          newHeader,
          questionSection,
          ...keptAnswers,
          remainingData,
        ]);
      }

      return dnsPacket;
    } catch (err) {
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.error(`   ⚠ DNS filtering error: ${err.message}`);
      }
      return dnsPacket; // Return original on error
    }
  }

  parseDnsQuestionName(dnsPacket, offset) {
    let name = "";
    let currentOffset = offset;
    while (currentOffset < dnsPacket.length && dnsPacket[currentOffset] !== 0) {
      const len = dnsPacket[currentOffset];
      if ((len & 0xC0) === 0xC0) { // Pointer
        const pointerOffset = dnsPacket.readUInt16BE(currentOffset) & 0x3FFF;
        name += this.parseDnsQuestionName(dnsPacket, pointerOffset);
        currentOffset += 2;
        break;
      } else {
        name += dnsPacket.toString(
          "ascii",
          currentOffset + 1,
          currentOffset + 1 + len,
        );
        currentOffset += len + 1;
        if (dnsPacket[currentOffset] !== 0) {
          name += ".";
        }
      }
    }
    return name;
  }

  sendUDPToVM(payload, srcPort, dstPort, srcIP, dstIP) {
    const udpLen = 8 + payload.length;
    const frame = this.allocIPv4Frame(udpLen, 17, srcIP, dstIP);
    const u = TRANSPORT_OFFSET;
    frame.writeUInt16BE(srcPort, u);
    frame.writeUInt16BE(dstPort, u + 2);
    frame.writeUInt16BE(udpLen, u + 4);
    frame.writeUInt16BE(0, u + 6);
    payload.copy(frame, u + 8);
    // A computed checksum of zero is transmitted as all ones (RFC 768).
    const cksum = udpChecksum(frame.subarray(ETHERNET_HEADER_LENGTH)) || 0xffff;
    frame.writeUInt16BE(cksum, u + 6);

    this.sendFrameToVM(frame);
    if (log_level >= LOG_LEVEL_TRACE) console.log(`  UDP response sent`);
  }

  handleDHCP(udp) {
    if (udp.length < 240) return;

    const xid = udp.readUInt32BE(4);
    const clientMAC = udp.slice(28, 34);
    const clientMACStr = Array.from(clientMAC).map((b) =>
      b.toString(16).padStart(2, "0")
    ).join(":");

    let msgType = 0;
    // A renewal has the current address in ciaddr, other requests in option 50.
    let requested = udp.readUInt32BE(12) ? udp.subarray(12, 16).join(".") : undefined;
    let off = 240;

    if (udp.readUInt32BE(236) !== 0x63825363) return;

    while (off < udp.length) {
      const opt = udp[off];
      if (opt === 255) break;
      if (opt === 0) {
        off++;
        continue;
      }

      if (off + 1 >= udp.length) return;
      const len = udp[off + 1];
      if (off + 2 + len > udp.length) return;
      if (opt === 53) msgType = udp[off + 2];
      if (opt === 50 && len === 4) requested ??= udp.subarray(off + 2, off + 6).join(".");
      off += 2 + len;
    }

    // Get or allocate IP for this MAC
    let assignedIP;
    try {
      // The session's IP, regardless of the client hardware address claimed
      // in the request, so one VM cannot drain the pool.
      assignedIP = allocateIP(clientMACStr, this, requested);
    } catch (err) {
      console.error(`❌ ${err.message}`);
      return;
    }

    if (msgType === 1) {
      console.log(`🌐 DHCP DISCOVER from ${clientMACStr}`);
      this.sendDHCP(xid, clientMAC, 2, assignedIP);
      console.log(`   DHCP OFFER: ${assignedIP}`);
    } else if (msgType === 3) {
      console.log(`🌐 DHCP REQUEST from ${clientMACStr}`);
      this.sendDHCP(xid, clientMAC, 5, assignedIP);
      console.log(`✅ DHCP ACK: ${assignedIP}`);
    }
  }

  sendDHCP(xid, clientMAC, msgType, assignedIP) {
    const dhcp = Buffer.alloc(300);
    dhcp[0] = 2;
    dhcp[1] = 1;
    dhcp[2] = 6;
    dhcp[3] = 0;
    dhcp.writeUInt32BE(xid, 4);
    dhcp.writeUInt16BE(0, 8);
    dhcp.writeUInt16BE(0, 10);
    dhcp.fill(0, 12, 16);
    Buffer.from(assignedIP.split(".").map(Number)).copy(dhcp, 16);
    Buffer.from(GATEWAY_IP.split(".").map(Number)).copy(dhcp, 20);
    Buffer.from(GATEWAY_IP.split(".").map(Number)).copy(dhcp, 24);
    clientMAC.copy(dhcp, 28);
    dhcp.writeUInt32BE(0x63825363, 236);

    let off = 240;
    dhcp[off++] = 53;
    dhcp[off++] = 1;
    dhcp[off++] = msgType;
    dhcp[off++] = 54;
    dhcp[off++] = 4;
    Buffer.from(GATEWAY_IP.split(".").map(Number)).copy(dhcp, off);
    off += 4;
    dhcp[off++] = 51;
    dhcp[off++] = 4;
    dhcp.writeUInt32BE(3600, off);
    off += 4;
    dhcp[off++] = 1;
    dhcp[off++] = 4;
    Buffer.from([255, 255, 255, 0]).copy(dhcp, off);
    off += 4;
    dhcp[off++] = 3;
    dhcp[off++] = 4;
    Buffer.from(GATEWAY_IP.split(".").map(Number)).copy(dhcp, off);
    off += 4;
    dhcp[off++] = 6;
    dhcp[off++] = 4;
    Buffer.from(DNS_SERVER_IP.split(".").map(Number)).copy(dhcp, off);
    off += 4;
    dhcp[off++] = 26;
    dhcp[off++] = 2;
    dhcp.writeUInt16BE(VM_MTU, off);
    off += 2;
    dhcp[off++] = 255;

    const udpLen = 8 + off;
    const udp = Buffer.alloc(udpLen);
    udp.writeUInt16BE(67, 0);
    udp.writeUInt16BE(68, 2);
    udp.writeUInt16BE(udpLen, 4);
    udp.writeUInt16BE(0, 6);
    dhcp.slice(0, off).copy(udp, 8);

    const ip = this.buildIP(udp, GATEWAY_IP, "255.255.255.255", 17);
    this.sendIPToVM(ip);
  }

  writeEthernetHeader(frame) {
    if (this.vmMACBytes) {
      this.vmMACBytes.copy(frame, 0);
    } else {
      frame.fill(0xff, 0, 6);
    }
    GATEWAY_MAC.copy(frame, 6);
    frame[12] = 0x08; // IPv4
    frame[13] = 0x00;
  }

  // Allocate a frame with Ethernet and IPv4 headers written. The caller fills
  // the transport header and payload at TRANSPORT_OFFSET.
  allocIPv4Frame(transportLength, protocol, srcIP, dstIP) {
    const frame = Buffer.allocUnsafe(TRANSPORT_OFFSET + transportLength);
    this.writeEthernetHeader(frame);
    writeIPv4Header(
      frame,
      ETHERNET_HEADER_LENGTH,
      IPV4_HEADER_LENGTH + transportLength,
      protocol,
      srcIP,
      dstIP,
    );
    return frame;
  }

  sendFrameToVM(frame, callback) {
    this.bytesSent += frame.length - ETHERNET_HEADER_LENGTH;
    this.sendToVM(frame, callback);
  }

  sendIPToVM(ipPacket, callback) {
    const frame = Buffer.allocUnsafe(ETHERNET_HEADER_LENGTH + ipPacket.length);
    this.writeEthernetHeader(frame);
    ipPacket.copy(frame, ETHERNET_HEADER_LENGTH);
    this.sendFrameToVM(frame, callback);
  }

  resumeTCPTransportWaiters() {
    if (this.tcpTransportWaiters.size === 0 || this.ws.bufferedAmount > 32768) return;
    const resumes = [...this.tcpTransportWaiters.values()];
    this.tcpTransportWaiters.clear();
    for (const resume of resumes) setImmediate(resume);
  }

  sendToVM(data, callback) {
    if (this.ws.readyState === WebSocket.OPEN) {
      // Preserve the wire timing of paced bursts. Deferring their flush can
      // compress consecutive bursts at a constrained VM's receive queue.
      if (TCP_PACING_MODE === "off" || TCP_SEND_BURST_INTERVAL_MS === 0) {
        corkForTurn(this.transportSocket);
      }
      this.ws.send(data, {
        binary: true,
      }, (err) => {
        if (err && log_level >= LOG_LEVEL_DEBUG) {
          console.log(`   ❌ Error sending to VM: ${err.message}`);
        }
        if (callback) callback(err);
        this.resumeTCPTransportWaiters();
      });
    } else {
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(`   ❌ WebSocket not open (state: ${this.ws.readyState})`);
      }
      if (callback) callback(new Error("WebSocket not open"));
    }
  }

  calcChecksum(data) {
    return internetChecksum(data);
  }

  close() {
    // Release IP when session closes
    releaseIP(this);

    this.udpFlows.close();
    clearInterval(this.udpProxyNatSweep);
    this.udpProxyNatTable.clear();
    this.udpProxyNatByClient.clear();

    /*
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
    }
    */

    for (const [key, conn] of this.tcpConnections) {
      conn.pacer?.close();
      this.clearDelayedTCPAck(conn);
      conn.retransmission?.close();
      if (conn.socket) {
        conn.socket.destroy();
      }
    }
    this.tcpConnections.clear();
    this.tcpTransportWaiters.clear();
    this.rateWaiters.clear();
    clearTimeout(this.rateTimer);
    this.rateTimer = null;

    for (const [key, conn] of this.reverseTcpConnections) {
      conn.pacer?.close();
      this.clearDelayedTCPAck(conn);
      conn.retransmission?.close();
      if (conn.idleTimer) {
        clearTimeout(conn.idleTimer);
      }
      conn.upstream.destroy();
      conn.downstream.destroy();
      conn.onError?.(new Error("VM session closed"));
    }
    this.reverseTcpConnections.clear();
  }
}

wss.on("connection", (ws, req) => {
  const clientIP = req.socket.remoteAddress;
  // Also for clients that are refused below: they can still send until they are gone.
  ws.on("error", (err) => {
    console.error("⚠️ WebSocket error:", err.message);
  });
  try {
    if (ws._socket && typeof ws._socket.setNoDelay === "function") {
      ws._socket.setNoDelay(true);
      ws._socket.setKeepAlive(true, 30000);
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(`🚀 WS transport tuned: TCP_NODELAY + keepalive for ${clientIP}`);
      }
    }
  } catch (e) {
    if (log_level >= LOG_LEVEL_DEBUG) {
      console.log(`⚠️ Failed to tune WS transport socket: ${e.message}`);
    }
  }

  const currentConnections = connectionsPerIP.get(clientIP) || 0;
  if (currentConnections >= MAX_CONNECTIONS_PER_IP) {
    console.log(`⛔ Connection limit reached for ${clientIP}`);
    ws.close(1008, "Connection limit reached");
    return;
  }

  const session = new VMSession(ws, clientIP, req.socket);
  if (ipv6 && !ipv6.attach(session, req.url)) {
    session.close();
    ws.close(1008, "Invalid or busy peer");
    return;
  }
  connectionsPerIP.set(clientIP, currentConnections + 1);
  console.log(`✅ New connection from ${clientIP}`);

  const sessionId = crypto.randomUUID();
  session.sessionId = sessionId;
  activeSessions.set(sessionId, session);

  ws.on("message", (data, isBinary) => {
    if (!isBinary) {
      const str = data.toString();
      if (str.startsWith("ping:")) {
        ws.send("pong:" + str.substring(5), () => session.resumeTCPTransportWaiters());
      }
      return;
    }

    session.handleEthernetFrame(data);
  });

  ws.on("close", () => {
    const remaining = (connectionsPerIP.get(clientIP) || 1) - 1;
    if (remaining > 0) connectionsPerIP.set(clientIP, remaining);
    else connectionsPerIP.delete(clientIP);
    console.log(`❌ Connection closed from ${clientIP}`);

    session.close();
    ipv6?.detach(session);
    activeSessions.delete(sessionId);
  });
});

console.log(
  `💡 VMs will be assigned IPs from ${SUBNET_PREFIX}${DHCP_START} to ${SUBNET_PREFIX}${DHCP_END}`,
);
console.log(`💡 Gateway: ${GATEWAY_IP}`);
console.log(`💡 DNS: ${DNS_SERVER_IP}`);
if (ENABLE_VM_TO_VM) {
  console.log(`💡 VMs can communicate with each other on the same network`);
} else {
  console.log(
    `💡 VMs are isolated - they can only access the internet, not each other`,
  );
}

const http = require("http");
const fs = require("fs");
const path = require("path");

// Admin server
let nextRuleId = 1;
const proxyRules = [];
// Next gateway-side source port for port-forward connections into a VM
// (used by VMSession.createTCPConnection).
let nextProxyPort = 30000;
const runningTcpProxies = new Map();
const runningUdpProxies = new Map();
const udpProxySockets = new Map();
// "tcp:<port>" / "udp:<port>" for every port rule that is bound or binding.
const claimedHostPorts = new Set();

// The local clients of each port rule, by rule id.
const tcpForwardClients = new Map();

// Ends the connections of a port rule. The VM gets a reset, so that its side
// is gone at once.
function closeForwardedConnections(ruleId) {
  for (const socket of tcpForwardClients.get(ruleId) ?? []) {
    socket.destroy(new Error("the port forward was removed"));
  }
}

function stopTcpForward(ruleId) {
  if (runningTcpProxies.has(ruleId)) {
    if (log_level >= LOG_LEVEL_DEBUG) {
      console.log(`[TCP PROXY] Stopping proxy for rule ${ruleId}`);
    }
    const server = runningTcpProxies.get(ruleId);
    server.close();
    runningTcpProxies.delete(ruleId);
  }
}

function stopUdpForward(ruleId) {
  if (runningUdpProxies.has(ruleId)) {
    if (log_level >= LOG_LEVEL_DEBUG) {
      console.log(`[UDP PROXY] Stopping proxy for rule ${ruleId}`);
    }
    const server = runningUdpProxies.get(ruleId);
    server.close();
    runningUdpProxies.delete(ruleId);
    udpProxySockets.delete(ruleId);
  }
}

function stopPortForward(rule) {
  if (rule.protocols.includes("tcp")) {
    stopTcpForward(rule.id);
  }
  if (rule.protocols.includes("udp")) {
    stopUdpForward(rule.id);
  }
}

// Binds every listener a port rule needs and resolves with the bound port
// only after all of them are listening. host_port 0 lets the kernel pick a
// free port. On failure nothing stays bound and the error is rethrown.
async function startPortForward(rule) {
  const bindAddress = rule.bind_address || "0.0.0.0";
  const { port, tcpServer, udpSocket } = await bindPortForward({
    protocols: rule.protocols,
    port: rule.host_port,
    host: bindAddress,
    createTcpServer: () => createTcpForwardServer(rule, bindAddress),
    createUdpSocket: () => createUdpForwardSocket(rule),
  });
  rule.host_port = port;
  if (tcpServer) {
    tcpServer.on("error", (err) => {
      console.error(
        `[TCP PROXY] Server error on port ${rule.host_port}: ${err.message}`,
      );
    });
    runningTcpProxies.set(rule.id, tcpServer);
  }
  if (udpSocket) {
    udpSocket.on("error", (err) => {
      console.error(
        `[UDP PROXY] Server error on port ${rule.host_port}: ${err.message}`,
      );
      stopUdpForward(rule.id);
    });
    runningUdpProxies.set(rule.id, udpSocket);
    udpProxySockets.set(rule.id, udpSocket);
  }
  console.log(
    `[PORT FORWARD] ${rule.protocols.join("+").toUpperCase()} listening on ${bindAddress}:${port} -> ${rule.vm}:${rule.port}`,
  );
  return port;
}

function createTcpForwardServer(rule, bindAddress) {
  if (log_level >= LOG_LEVEL_DEBUG) {
    console.log(
      `[TCP PROXY] Starting proxy for rule ${rule.id}: host port ${rule.host_port} -> ${rule.vm}:${rule.port}`,
    );
  }

  return net.createServer({ allowHalfOpen: true }, async (localSocket) => {
    // Disable Nagle's algorithm for this socket.
    // This is crucial for responsive interactive sessions like SSH,
    // preventing delays by sending small packets immediately.
    localSocket.setNoDelay(true);

    let clients = tcpForwardClients.get(rule.id);
    if (!clients) tcpForwardClients.set(rule.id, clients = new Set());
    clients.add(localSocket);
    localSocket.once("close", () => {
      clients.delete(localSocket);
      if (clients.size === 0 && tcpForwardClients.get(rule.id) === clients) tcpForwardClients.delete(rule.id);
    });
    // Until the VM has answered. Later errors are handled below.
    const ignore = () => {};
    localSocket.on("error", ignore);

    const targetSession = ipToSession.get(rule.vm);
    if (!targetSession) {
      console.log(
        `[TCP PROXY] VM ${rule.vm} not connected for incoming connection on ${bindAddress}:${rule.host_port}`,
      );
      localSocket.end();
      return;
    }

    console.log(
      `[TCP PROXY] Incoming connection on ${bindAddress}:${rule.host_port}, connecting to VM ${rule.vm}:${rule.port}`,
    );

    try {
      const {
        upstream,
        downstream,
        connKey,
      } = await targetSession
        .createTCPConnection(rule.port);
      if (localSocket.destroyed) {
        const conn = targetSession.reverseTcpConnections.get(connKey);
        if (conn) targetSession.abortReverseConnection(connKey, conn, new Error("the client left"));
        return;
      }
      localSocket.off("error", ignore);
      console.log(
        `[TCP PROXY] Connection to VM established (key: ${connKey}). Piping data.`,
      );

      // Pipe data between the local client and the VM
      localSocket.pipe(upstream);
      downstream.pipe(localSocket);

      // A normal downstream end flushes the reply through pipe(). An
      // aborted VM stream must also release a half-open client socket.
      downstream.on("close", () => {
        if (!downstream.readableEnded) localSocket.destroy();
      });

      localSocket.on("close", () => {
        console.log(
          `[TCP PROXY] Local client disconnected from ${bindAddress}:${rule.host_port}`,
        );
        downstream.unpipe(localSocket);
        const conn = targetSession.reverseTcpConnections.get(connKey);
        if (conn) {
          conn.localClosed = true;
          conn.pendingFin = true;
          targetSession.trySendReverseToVM(connKey);
        }
      });

      localSocket.on("error", (err) => {
        console.error(`[TCP PROXY] Local client socket error: ${err.message}`);
        const conn = targetSession.reverseTcpConnections.get(connKey);
        if (conn) targetSession.abortReverseConnection(connKey, conn, err);
      });

      downstream.on("error", (err) => {
        console.error(`[TCP PROXY] VM downstream error: ${err.message}`);
        localSocket.destroy();
      });

      upstream.on("error", (err) => {
        console.error(`[TCP PROXY] VM upstream error: ${err.message}`);
        localSocket.destroy();
      });
    } catch (err) {
      console.error(
        `[TCP PROXY] Failed to create TCP connection to VM: ${err.message}`,
      );
      localSocket.end();
    }
  });
}

function createUdpForwardSocket(rule) {
  if (log_level >= LOG_LEVEL_DEBUG) {
    console.log(
      `[UDP PROXY] Starting proxy for rule ${rule.id}: host port ${rule.host_port} -> ${rule.vm}:${rule.port}`,
    );
  }

  const hostSocket = dgram.createSocket("udp4");
  hostSocket.on("message", (msg, rinfo) => {
    const targetSession = ipToSession.get(rule.vm);
    if (!targetSession) {
      if (log_level >= LOG_LEVEL_DEBUG) {
        console.log(
          `[UDP PROXY] VM ${rule.vm} not connected for incoming packet on port ${rule.host_port}`,
        );
      }
      return;
    }

    if (log_level >= LOG_LEVEL_DEBUG) {
      console.log(
        `[UDP PROXY] Incoming packet on port ${rule.host_port} from ${rinfo.address}:${rinfo.port}, forwarding to VM ${rule.vm}:${rule.port}`,
      );
    }
    targetSession.forwardUdpPacket(msg, rule.port, rinfo, rule.id);
  });

  return hostSocket;
}

const ADMIN_MAX_BODY_BYTES = 64 * 1024;

function sendAdminError(res, status, message) {
  if (res.headersSent) return;
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: message }));
}

// Read a JSON request body. Requiring the application/json content type means
// a browser cannot send it cross-origin without a CORS preflight, which this
// server never approves, so other web pages cannot drive the admin API.
function readAdminJson(req, res, onBody, { allowArray = false } = {}) {
  const contentType = (req.headers["content-type"] || "").split(";")[0].trim();
  if (contentType.toLowerCase() !== "application/json") {
    req.resume();
    sendAdminError(res, 415, "Content-Type must be application/json");
    return;
  }
  const chunks = [];
  let size = 0;
  let aborted = false;
  req.on("data", (chunk) => {
    if (aborted) return;
    size += chunk.length;
    if (size > ADMIN_MAX_BODY_BYTES) {
      aborted = true;
      sendAdminError(res, 413, "Request body too large");
      req.destroy();
      return;
    }
    chunks.push(chunk);
  });
  req.on("end", () => {
    if (aborted) return;
    let body;
    try {
      body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    } catch {
      sendAdminError(res, 400, "Invalid JSON");
      return;
    }
    if (
      body === null || typeof body !== "object" ||
      (Array.isArray(body) && !allowArray)
    ) {
      sendAdminError(res, 400, allowArray
        ? "Expected a JSON object or array"
        : "Expected a JSON object");
      return;
    }
    try {
      onBody(body);
    } catch (err) {
      console.error(`Admin API error: ${err.message}`);
      sendAdminError(res, 500, "Internal error");
    }
  });
  req.on("error", () => {});
}

const ADMIN_MAX_BATCH_RULES = 256;

function bindErrorStatus(err) {
  if (err.code === "EADDRINUSE") return 409;
  if (err.code === "EACCES" || err.code === "EADDRNOTAVAIL") return 400;
  return 500;
}

// Creates one rule (object body) or several (array body). A batch is all or
// nothing: every rule is validated before anything binds, all port rules bind
// in parallel, and if any bind fails every listener the batch opened is
// closed. The response is sent only once all listeners are bound, and holds
// the bound host ports.
async function createRules(res, input) {
  const isBatch = Array.isArray(input);
  const inputs = isBatch ? input : [input];
  if (isBatch && (inputs.length === 0 || inputs.length > ADMIN_MAX_BATCH_RULES)) {
    sendAdminError(res, 400, `A batch must hold 1 to ${ADMIN_MAX_BATCH_RULES} rules`);
    return;
  }

  // Claim fixed ports synchronously so a concurrent request, or a later rule
  // in this batch, cannot take the same port while this one is binding.
  const rules = [];
  const fixedPortRules = [];
  const releaseFixed = () => {
    for (const rule of fixedPortRules) releaseHostPorts(rule, rule.host_port);
  };
  for (let i = 0; i < inputs.length; i++) {
    const item = inputs[i];
    const rule = item !== null && typeof item === "object" && !Array.isArray(item)
      ? validateRule(item)
      : "Expected a JSON object";
    if (typeof rule === "string") {
      releaseFixed();
      sendAdminError(res, 400, isBatch ? `Rule ${i}: ${rule}` : rule);
      return;
    }
    if (rule.type === "port" && rule.host_port !== 0) {
      claimHostPorts(rule, rule.host_port);
      fixedPortRules.push(rule);
    }
    rules.push(rule);
  }
  for (const rule of rules) rule.id = nextRuleId++;

  const portRules = rules.filter((rule) => rule.type === "port");
  const requested = portRules.map((rule) => rule.host_port);
  const results = await Promise.allSettled(portRules.map(startPortForward));
  const failedIndex = results.findIndex((result) => result.status === "rejected");
  if (failedIndex !== -1) {
    results.forEach((result, i) => {
      if (result.status === "fulfilled") stopPortForward(portRules[i]);
    });
    releaseFixed();
    const err = results[failedIndex].reason;
    const failedPort = requested[failedIndex] || "(any)";
    const prefix = isBatch ? `Rule ${rules.indexOf(portRules[failedIndex])}: ` : "";
    sendAdminError(
      res,
      bindErrorStatus(err),
      `${prefix}Failed to bind host port ${failedPort}: ${err.code || err.message}`,
    );
    return;
  }
  portRules.forEach((rule, i) => {
    if (requested[i] === 0) claimHostPorts(rule, rule.host_port);
  });
  for (const rule of rules) proxyRules.push(rule);
  res.writeHead(201, { "Content-Type": "application/json" });
  res.end(JSON.stringify(isBatch ? rules : rules[0]));
}

function claimHostPorts(rule, port) {
  for (const protocol of rule.protocols) {
    claimedHostPorts.add(`${protocol}:${port}`);
  }
}

function releaseHostPorts(rule, port) {
  for (const protocol of rule.protocols) {
    claimedHostPorts.delete(`${protocol}:${port}`);
  }
}

function isPort(value) {
  return Number.isInteger(value) && value >= 1 && value <= 65535;
}

function isIPv4(value) {
  if (typeof value !== "string") return false;
  try {
    ipv4Bytes(value);
    return true;
  } catch {
    return false;
  }
}

function isOptionalString(value, maxLength = 1024) {
  return value === undefined || value === null ||
    (typeof value === "string" && value.length <= maxLength);
}

// Returns a normalized rule containing only known fields, or an error string.
function validateRule(input) {
  if (!isIPv4(input.vm)) return "vm must be an IPv4 address";
  if (!isPort(input.port)) return "port must be an integer from 1 through 65535";

  if (input.type === "port") {
    const protocols = input.protocols;
    if (
      !Array.isArray(protocols) || protocols.length === 0 ||
      !protocols.every((protocol) => protocol === "tcp" || protocol === "udp")
    ) {
      return "protocols must be a non-empty array of \"tcp\" and/or \"udp\"";
    }
    // host_port 0 asks for any free port. It must be given explicitly, so a
    // request that forgets the field is an error rather than a random port.
    const hostPort = input.host_port;
    if (hostPort !== 0 && !isPort(hostPort)) {
      return "host_port must be 0 (any free port) or an integer from 1 through 65535";
    }
    if (input.bind_address && !isIPv4(input.bind_address)) {
      return "bind_address must be an IPv4 address";
    }
    if (hostPort !== 0 && protocols.some((protocol) =>
      claimedHostPorts.has(`${protocol}:${hostPort}`)
    )) {
      return `host port ${hostPort} is already forwarded`;
    }
    return {
      type: "port",
      vm: input.vm,
      port: input.port,
      protocols: [...new Set(protocols)],
      host_port: hostPort,
      bind_address: input.bind_address || "",
    };
  }

  if (input.type === "http") {
    if (typeof input.path !== "string" || !input.path.startsWith("/")) {
      return "path must start with /";
    }
    if (!isOptionalString(input.vhost, 255) || !isOptionalString(input.targetPath)) {
      return "vhost and targetPath must be strings";
    }
    if (input.targetPath && !input.targetPath.startsWith("/")) {
      return "targetPath must start with /";
    }
    return {
      type: "http",
      vm: input.vm,
      port: input.port,
      vhost: input.vhost || "",
      path: input.path,
      targetPath: input.targetPath || "",
    };
  }

  return "type must be \"port\" or \"http\"";
}

// A page of any web site can send requests to 127.0.0.1 from a visitor's browser. It cannot read
// the answers, unless it gives its own name this address (DNS rebinding). Then it counts as the
// same origin, and only the Host header still tells its name. So names have to be known here.
function adminRefusal(req) {
  const host = (req.headers.host || "").toLowerCase();
  const name = host.replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
  const known = !name || net.isIP(name) || name === "localhost" || name.endsWith(".localhost") ||
    name === ADMIN_BIND_ADDRESS.toLowerCase() || ADMIN_ALLOWED_HOSTS.includes(name) || ADMIN_ALLOWED_HOSTS.includes("*");
  if (!known) return `The admin interface does not answer to the name ${name}. Use localhost or an address, or set ADMIN_ALLOWED_HOSTS`;
  const site = req.headers["sec-fetch-site"];
  const { origin } = req.headers;
  // A link from another page to the admin page itself does no harm.
  if (site === "cross-site" && req.url !== "/") return "Other web pages cannot use the admin interface";
  if (origin !== undefined && origin.toLowerCase().replace(/^https?:\/\//, "") !== host) return "Other web pages cannot use the admin interface";
  return undefined;
}

const adminServer = http.createServer((req, res) => {
  const refusal = adminRefusal(req);
  if (refusal) {
    req.resume();
    sendAdminError(res, 403, refusal);
    return;
  }
  if (req.url === "/") {
    fs.readFile(path.join(__dirname, "admin.html"), (err, data) => {
      if (err) {
        res.writeHead(500);
        res.end("Error loading admin.html");
        return;
      }
      res.writeHead(200, {
        "Content-Type": "text/html",
      });
      res.end(data);
    });
  } else if (req.url === "/api/sessions") {
    const sessions = [];
    activeSessions.forEach((session, sessionId) => {
      sessions.push({
        sessionId,
        clientIP: session.clientIP,
        vmIP: session.vmIP,
        vmMAC: session.vmMAC,
        bytesSent: session.bytesSent,
        bytesReceived: session.bytesReceived,
        udpFlowCount: session.udpFlows.size,
        udpDroppedPackets: session.udpFlows.droppedPackets,
        udpSendErrors: session.udpFlows.sendErrors,
        nickname: session.nickname,
      });
    });
    res.writeHead(200, {
      "Content-Type": "application/json",
    });
    res.end(JSON.stringify(sessions));
  } else if (
    /^\/api\/sessions\/[^/]+\/nickname$/.test(req.url) &&
    (req.method === "POST" || req.method === "DELETE")
  ) {
    const sessionId = req.url.split("/")[3];
    const session = activeSessions.get(sessionId);
    if (!session) {
      req.resume();
      sendAdminError(res, 404, "Unknown session");
    } else if (req.method === "DELETE") {
      req.resume();
      delete session.nickname;
      res.writeHead(204);
      res.end();
    } else {
      readAdminJson(req, res, ({ nickname }) => {
        if (typeof nickname !== "string" || nickname.length > 64) {
          sendAdminError(res, 400, "nickname must be a string of at most 64 characters");
          return;
        }
        session.nickname = nickname;
        res.writeHead(200);
        res.end();
      });
    }
  } else if (req.url === "/api/rules" && req.method === "GET") {
    res.writeHead(200, {
      "Content-Type": "application/json",
    });
    res.end(JSON.stringify(proxyRules));
  } else if (req.url === "/api/rules" && req.method === "POST") {
    readAdminJson(req, res, (input) => {
      createRules(res, input).catch((err) => {
        console.error(`Admin API error: ${err.message}`);
        sendAdminError(res, 500, "Internal error");
      });
    }, { allowArray: true });
  } else if (req.url.startsWith("/api/rules/") && req.method === "DELETE") {
    const url = new URL(req.url, "http://relay");
    const id = parseInt(url.pathname.split("/")[3]);
    const index = proxyRules.findIndex((rule) => rule.id === id);
    if (index !== -1) {
      const rule = proxyRules[index];
      if (rule.type === "port") {
        stopPortForward(rule);
        if (url.searchParams.get("connections") === "close") closeForwardedConnections(rule.id);
        releaseHostPorts(rule, rule.host_port);
      } else {
        // Legacy support for old tcp/udp rules
        stopTcpForward(rule.id);
        stopUdpForward(rule.id);
      }
      proxyRules.splice(index, 1);
      res.writeHead(204);
      res.end();
    } else {
      res.writeHead(404);
      res.end();
    }
  } else {
    res.writeHead(404);
    res.end();
  }
});

adminServer.listen(ADMIN_PORT, ADMIN_BIND_ADDRESS, () => {
  const { port } = adminServer.address();
  console.log(`💡 Admin UI listening on http://${ADMIN_BIND_ADDRESS}:${port}`);
  serverListening("admin", port);
});

// Append the unmatched request remainder to a rule's target path. Unlike
// path.join this preserves the query string and does not normalize the
// client's path (e.g. "..", "//", or a trailing slash).
function joinTargetPath(targetPath, remainder) {
  if (!remainder) return targetPath || "/";
  const base = targetPath.endsWith("/") ? targetPath.slice(0, -1) : targetPath;
  if (remainder.startsWith("/") || remainder.startsWith("?")) {
    return base + remainder;
  }
  return `${base}/${remainder}`;
}

function findProxyRule(req) {
  const host = req.headers.host;
  const urlPath = req.url;

  let bestMatch = null;
  let bestMatchScore = -1;

  for (const rule of proxyRules) {
    if (rule.type !== "http") continue;

    const vhostMatches = !rule.vhost || rule.vhost === host;
    const pathMatches = urlPath.startsWith(rule.path);

    if (vhostMatches && pathMatches) {
      let score = 0;
      if (rule.vhost) score += 1000; // vhost match is much better
      score += rule.path.length; // longer path is better

      if (score > bestMatchScore) {
        bestMatch = rule;
        bestMatchScore = score;
      }
    }
  }

  return bestMatch;
}

async function proxyRequest(req, res, rule) {
  console.log(
    `[PROXY] Request: ${req.method} ${req.url} -> ${rule.vm}:${rule.port}`,
  );

  const targetSession = ipToSession.get(rule.vm);
  if (!targetSession) {
    res.writeHead(502, {
      "Content-Type": "text/plain",
    });
    res.end("Bad Gateway: VM not connected");
    return;
  }

  try {
    console.log(`[PROXY] Creating TCP connection to ${rule.vm}:${rule.port}`);
    const {
      upstream,
      downstream,
      connKey,
    } = await targetSession
      .createTCPConnection(rule.port);
    console.log(`[PROXY] TCP connection established with key ${connKey}`);
    const clientSocket = res.socket;
    let finished = false;
    let receivedAny = false;
    let responseTimeout = null;

    let url = req.url;
    if (rule.targetPath) {
      const remainingPath = req.url.substring(rule.path.length);
      url = joinTargetPath(rule.targetPath, remainingPath);
    }

    const headers = [`${req.method} ${url} HTTP/1.1`];
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      if (
        req.rawHeaders[i].toLowerCase() !== "host" &&
        req.rawHeaders[i].toLowerCase() !== "connection"
      ) {
        headers.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
      }
    }
    headers.push(`Host: ${rule.vm}:${rule.port}`);
    headers.push(`Connection: close`);
    headers.push(""); // Empty line to end headers
    headers.push(""); // This creates \r\n\r\n when joined

    const requestData = headers.join("\r\n");
    if (log_level >= LOG_LEVEL_DEBUG) {
      console.log(`[PROXY] Forwarding request headers (${requestData.length} bytes)`);
    }

    const cleanup = () => {
      if (finished) return;
      finished = true;
      if (responseTimeout) clearTimeout(responseTimeout);
      const conn = targetSession.reverseTcpConnections.get(connKey);
      if (conn) {
        targetSession.abortReverseConnection(
          connKey,
          conn,
          new Error("HTTP proxy request completed"),
        );
      }
      upstream.destroy();
      downstream.destroy();
    };

    const resetTimeout = () => {
      if (responseTimeout) clearTimeout(responseTimeout);
      responseTimeout = setTimeout(() => {
        console.log(`[PROXY] ⏰ Response timeout on ${connKey}`);
        if (!receivedAny && !res.headersSent) {
          res.writeHead(504, { "Content-Type": "text/plain" });
          res.end("Gateway Timeout");
        } else if (clientSocket && !clientSocket.destroyed) {
          clientSocket.end();
        }
        cleanup();
      }, 10000);
    };

    resetTimeout();

    const sent = upstream.write(requestData);
    if (!sent) {
      await new Promise((resolve) => upstream.once("drain", resolve));
    }
    req.pipe(upstream);

    req.on("aborted", () => {
      console.log(`[PROXY] Client aborted request`);
      cleanup();
    });

    res.on("close", () => {
      if (!finished) {
        cleanup();
      }
    });

    upstream.on("error", (err) => {
      console.error("[PROXY] Upstream error:", err);
      if (!finished && !res.headersSent) {
        res.writeHead(502, {
          "Content-Type": "text/plain",
        });
        res.end("Bad Gateway");
      }
      cleanup();
    });

    downstream.on("data", (chunk) => {
      receivedAny = true;
      resetTimeout();
      if (clientSocket && !clientSocket.destroyed) {
        clientSocket.write(chunk);
      }
    });

    downstream.on("end", () => {
      if (responseTimeout) clearTimeout(responseTimeout);
      if (!receivedAny && !res.headersSent) {
        res.writeHead(502, {
          "Content-Type": "text/plain",
        });
        res.end("Bad Gateway: No response from VM");
      } else if (clientSocket && !clientSocket.destroyed) {
        clientSocket.end();
      }
      cleanup();
    });

    downstream.on("error", (err) => {
      console.error("[PROXY] Downstream error:", err);
      if (!finished && !res.headersSent) {
        res.writeHead(502, {
          "Content-Type": "text/plain",
        });
        res.end("Bad Gateway");
      }
      cleanup();
    });
  } catch (err) {
    console.error("[PROXY] Error creating TCP connection:", err);
    res.writeHead(502, {
      "Content-Type": "text/plain",
    });
    res.end("Bad Gateway: Could not connect to VM");
  }
}

const proxyServer = http.createServer((req, res) => {
  const rule = findProxyRule(req);
  if (rule) {
    proxyRequest(req, res, rule);
  } else {
    res.writeHead(404, {
      "Content-Type": "text/plain",
    });
    res.end("No proxy rule found.");
  }
});

proxyServer.on("upgrade", async (req, socket, head) => {
  const rule = findProxyRule(req);
  if (!rule) {
    socket.end("HTTP/1.1 404 Not Found\r\n\r\n");
    return;
  }

  const targetSession = ipToSession.get(rule.vm);
  if (!targetSession) {
    socket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
    return;
  }

  try {
    const {
      upstream,
      downstream,
      connKey,
    } = await targetSession.createTCPConnection(rule.port);

    let url = req.url;
    if (rule.targetPath) {
      const remainingPath = req.url.substring(rule.path.length);
      url = joinTargetPath(rule.targetPath, remainingPath);
    }

    const headers = [`${req.method} ${url} HTTP/${req.httpVersion}`];
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      if (req.rawHeaders[i].toLowerCase() !== "host") {
        headers.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
      }
    }
    headers.push(`Host: ${rule.vm}:${rule.port}`);
    headers.push("");
    headers.push("");

    const requestData = headers.join("\r\n");
    const sent = upstream.write(requestData);
    if (!sent) {
      await new Promise((resolve) => upstream.once("drain", resolve));
    }
    if (head && head.length > 0) {
      upstream.write(head);
    }

    socket.pipe(upstream);
    downstream.pipe(socket);

    let closed = false;
    const cleanup = () => {
      if (closed) return;
      closed = true;
      const conn = targetSession.reverseTcpConnections.get(connKey);
      if (conn) {
        targetSession.abortReverseConnection(
          connKey,
          conn,
          new Error("Upgrade proxy connection closed"),
        );
      }
      upstream.destroy();
      downstream.destroy();
      socket.destroy();
    };

    socket.on("close", cleanup);
    socket.on("error", cleanup);
    upstream.on("error", cleanup);
    downstream.on("error", cleanup);
  } catch (err) {
    console.error("[PROXY] Upgrade error:", err);
    if (!socket.destroyed) {
      socket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
    }
  }
});

proxyServer.listen(PROXY_PORT, PROXY_BIND_ADDRESS, () => {
  const { port } = proxyServer.address();
  console.log(
    `💡 Proxy server listening on http://${PROXY_BIND_ADDRESS}:${port}`,
  );
  serverListening("proxy", port);
});
