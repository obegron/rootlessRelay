"use strict";

// HOST_PORTS opens chosen services on the host to VMs, and only those.

const test = require("node:test");
const assert = require("node:assert/strict");
const { fork } = require("node:child_process");
const { once } = require("node:events");
const net = require("node:net");
const path = require("node:path");
const WebSocket = require("ws");
const { buildIPv4Packet, parseIPv4Packet, tcpChecksum } = require("../packet_utils");

const ROOT = path.resolve(__dirname, "..");
const HOST = "127.0.0.1";
const VM = "10.0.2.15";
const GATEWAY = "10.0.2.2";
const SYN = 2, RST = 4, PSH = 8, ACK = 16;

function frame(srcPort, dstPort, seq, ack, flags, payload = Buffer.alloc(0)) {
  const tcp = Buffer.alloc(20 + payload.length);
  tcp.writeUInt16BE(srcPort, 0);
  tcp.writeUInt16BE(dstPort, 2);
  tcp.writeUInt32BE(seq, 4);
  tcp.writeUInt32BE(ack, 8);
  tcp[12] = 5 << 4;
  tcp[13] = flags;
  tcp.writeUInt16BE(65535, 14);
  payload.copy(tcp, 20);
  const ethernet = Buffer.from([0x52, 0x54, 0, 0x12, 0x34, 0x56, 2, 0, 0, 0, 0, 1, 8, 0]);
  const packet = buildIPv4Packet(tcp, VM, GATEWAY, 6);
  packet.writeUInt16BE(tcpChecksum(packet), 36);
  return Buffer.concat([ethernet, packet]);
}

test("a VM reaches the host's services in HOST_PORTS, and no others", { timeout: 15000 }, async (t) => {
  let connections = 0;
  const service = net.createServer((socket) => {
    connections++;
    socket.on("error", () => {}).on("data", (data) => socket.write(`echo ${data}`));
  }).listen(0, HOST);
  await once(service, "listening");
  t.after(() => service.close());
  const { port } = service.address();

  const env = { ...process.env, ENABLE_WSS: "false", LOG_LEVEL: "0", HOST_PORTS: `5000:${port}` };
  for (const name of ["WS", "ADMIN", "PROXY"]) {
    env[`${name}_BIND_ADDRESS`] = HOST;
    env[`${name}_PORT`] = "0";
  }
  const child = fork(path.join(ROOT, "relay.js"), [], { cwd: ROOT, env, stdio: ["ignore", "ignore", "inherit", "ipc"] });
  t.after(() => child.kill("SIGKILL"));
  const [{ wsPort }] = await once(child, "message");
  const ws = new WebSocket(`ws://${HOST}:${wsPort}/`);
  await once(ws, "open");
  t.after(() => ws.terminate());

  const segments = [];
  ws.on("message", (data) => {
    if (data.length < 54 || data.readUInt16BE(12) !== 0x0800) return;
    const packet = data.subarray(14), parsed = parseIPv4Packet(packet);
    if (parsed?.protocol !== 6) return;
    const tcp = packet.subarray((packet[0] & 15) * 4, packet.readUInt16BE(2));
    segments.push({ from: parsed.srcIP, srcPort: tcp.readUInt16BE(0), dstPort: tcp.readUInt16BE(2), seq: tcp.readUInt32BE(4), ack: tcp.readUInt32BE(8), flags: tcp[13], data: tcp.subarray((tcp[12] >> 4) * 4) });
    ws.emit("segment");
  });
  async function segment(matches) {
    for (;;) {
      const found = segments.find(matches);
      if (found) return found;
      await once(ws, "segment");
    }
  }

  ws.send(frame(40000, 5000, 100, 0, SYN));
  const answer = await segment(({ dstPort, flags }) => dstPort === 40000 && (flags & SYN) && (flags & ACK));
  assert.equal(answer.from, GATEWAY);
  assert.equal(answer.srcPort, 5000);
  ws.send(frame(40000, 5000, 101, answer.seq + 1, ACK));
  ws.send(frame(40000, 5000, 101, answer.seq + 1, ACK | PSH, Buffer.from("hello")));
  assert.equal(String((await segment(({ data }) => data.length > 0)).data), "echo hello");
  assert.equal(connections, 1);

  // The service's real port, and any other, stay closed.
  ws.send(frame(40001, port, 100, 0, SYN));
  ws.send(frame(40002, 5001, 100, 0, SYN));
  await new Promise((resolve) => setTimeout(resolve, 500));
  assert.equal(connections, 1);
  assert.equal(segments.some(({ dstPort, flags }) => dstPort !== 40000 && !(flags & RST)), false);
  // A VM only believes a reset that acknowledges its SYN.
  const refused = segments.filter(({ dstPort }) => dstPort !== 40000);
  assert.deepEqual(refused.map(({ from, srcPort, flags, ack }) => [from, srcPort, flags, ack]), [[GATEWAY, port, RST | ACK, 101], [GATEWAY, 5001, RST | ACK, 101]]);
});
