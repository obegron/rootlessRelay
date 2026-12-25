"use strict";

// DELETE /api/rules/<id> stops listening. With ?connections=close it also ends
// what is connected, on both sides.

const test = require("node:test");
const assert = require("node:assert/strict");
const { fork } = require("node:child_process");
const { once } = require("node:events");
const net = require("node:net");
const path = require("node:path");
const WebSocket = require("ws");
const { buildIPv4Packet, parseIPv4Packet, tcpChecksum } = require("../packet_utils");

const HOST = "127.0.0.1", VM = "10.0.2.15", GATEWAY = "10.0.2.2";
const SYN = 2, RST = 4, ACK = 16;
const macs = Buffer.from([0x52, 0x54, 0, 0x12, 0x34, 0x56, 2, 0, 0, 0, 0, 1]);

test("removing a port forward keeps or closes its connections", { timeout: 15000 }, async (t) => {
  const env = { ...process.env, ENABLE_WSS: "false", LOG_LEVEL: "0" };
  for (const name of ["WS", "ADMIN", "PROXY"]) Object.assign(env, { [`${name}_BIND_ADDRESS`]: HOST, [`${name}_PORT`]: "0" });
  const child = fork(path.join(__dirname, "../relay.js"), [], { env, stdio: ["ignore", "ignore", "ignore", "ipc"] });
  t.after(() => child.kill("SIGKILL"));
  const [{ wsPort, adminPort }] = await once(child, "message");
  const ws = new WebSocket(`ws://${HOST}:${wsPort}/`);
  await once(ws, "open");
  t.after(() => ws.terminate());

  // A VM that accepts every connection, except to port 81, and counts resets.
  const resets = [];
  let syns = 0;
  function send(srcPort, dstPort, seq, ack, flags) {
    const tcp = Buffer.alloc(20);
    tcp.writeUInt16BE(srcPort, 0);
    tcp.writeUInt16BE(dstPort, 2);
    tcp.writeUInt32BE(seq, 4);
    tcp.writeUInt32BE(ack, 8);
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    tcp.writeUInt16BE(65535, 14);
    const packet = buildIPv4Packet(tcp, VM, GATEWAY, 6);
    packet.writeUInt16BE(tcpChecksum(packet), 36);
    ws.send(Buffer.concat([macs, Buffer.from([8, 0]), packet]));
  }
  let late;
  ws.on("message", (data) => {
    if (data.length < 54 || data.readUInt16BE(12) !== 0x0800) return;
    const packet = data.subarray(14);
    if (parseIPv4Packet(packet)?.protocol !== 6) return;
    const tcp = packet.subarray(20), from = tcp.readUInt16BE(0), to = tcp.readUInt16BE(2);
    if (tcp[13] & SYN) {
      syns++;
      const accept = () => send(to, from, 100, tcp.readUInt32BE(4) + 1, SYN | ACK);
      if (to === 81) late = accept; else accept();
    } else if (tcp[13] & RST) resets.push(to);
  });
  const arp = Buffer.concat([macs, Buffer.from([8, 6, 0, 1, 8, 0, 6, 4, 0, 1]), macs.subarray(6), Buffer.from([10, 0, 2, 15, 0, 0, 0, 0, 0, 0, 10, 0, 2, 2])]);
  const known = once(child, "message");
  ws.send(arp);
  assert.equal((await known)[0].vmIP, VM);

  const api = `http://${HOST}:${adminPort}/api/rules`;
  async function forward(port) {
    const res = await fetch(api, { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: "port", vm: VM, port, protocols: ["tcp"], host_port: 0, bind_address: HOST }) });
    return res.json();
  }
  async function connect({ host_port }) {
    const before = syns, client = net.connect(host_port, HOST).on("error", () => {});
    t.after(() => client.destroy());
    while (syns === before) await new Promise((resolve) => setTimeout(resolve, 10));
    await new Promise((resolve) => setTimeout(resolve, 50));
    return client;
  }
  const remove = async ({ id }, query = "") => assert.equal((await fetch(`${api}/${id}${query}`, { method: "DELETE" })).status, 204);

  const kept = await forward(80), closing = await forward(82), slow = await forward(81);
  const a = await connect(kept), b = await connect(closing), c = await connect(closing), d = await connect(slow);
  await remove(kept);
  await new Promise((resolve) => setTimeout(resolve, 200));
  assert.equal(a.destroyed, false);
  assert.deepEqual(resets, []);

  const closed = [b, c, d].map((client) => once(client, "close"));
  await remove(closing, "?connections=close");
  await remove(slow, "?connections=close");
  await Promise.all(closed);
  late(); // the VM answers after the client is gone
  while (resets.length < 3) await new Promise((resolve) => setTimeout(resolve, 10));
  assert.deepEqual(resets.sort(), [81, 82, 82]);
  assert.equal(a.destroyed, false);
  const again = await (await fetch(api)).json();
  assert.deepEqual(again, []);
});
