"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { fork } = require("node:child_process");
const dgram = require("node:dgram");
const { once } = require("node:events");
const net = require("node:net");
const path = require("node:path");
const WebSocket = require("ws");
const { Egress, parseDNS } = require("../egress");
const { buildIPv4Packet, parseIPv4Packet, tcpChecksum } = require("../packet_utils");

const DNS = "10.1.1.1";
const make = (text, options) => new Egress(text, { dnsServer: DNS, interfaces: () => ({ eth0: [{ address: "8.9.9.9" }] }), ...options });
const encode = (name) => Buffer.concat([...name.split(".").map((label) => Buffer.from([label.length, ...Buffer.from(label)])), Buffer.from([0, 0, 1, 0, 1])]);

function query(name, id = 7) {
  const header = Buffer.from([0, id, 1, 0x20, 0, 1, 0, 0, 0, 0, 0, 1]);
  return Buffer.concat([header, encode(name), Buffer.from([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0])]);
}

// A CNAME first, as large sites have.
function answer(name, addresses, ttl = 60) {
  const record = (type, data) => Buffer.from([0xc0, 12, 0, type, 0, 1, 0, 0, 0, ttl, 0, data.length, ...data]);
  return Buffer.concat([Buffer.from([0, 7, 0x81, 0x80, 0, 1, 0, addresses.length + 1, 0, 0, 0, 0]), encode(name),
    record(5, [1, 120, 0]), ...addresses.map((address) => record(1, address.split(".").map(Number)))]);
}

test("presets and ranges", () => {
  const targets = ["1.1.1.1", "192.168.1.5", "10.0.0.8", "8.9.9.9", "127.0.0.1", "169.254.169.254", "0.0.0.0", "255.255.255.255"];
  const open = (text) => targets.filter((address) => make(text).allows(address, 443));
  assert.deepEqual(open(""), []);
  assert.deepEqual(open("public"), ["1.1.1.1"]);
  assert.deepEqual(open("lan"), ["192.168.1.5", "10.0.0.8", "8.9.9.9"]);
  assert.deepEqual(open("public, LAN"), targets.slice(0, 4));
  assert.deepEqual(open("192.168.1.0/24:443,169.254.169.254"), ["192.168.1.5", "169.254.169.254"]);
  assert.deepEqual(open("192.168.1.0/24:80,public:80"), []);
  for (const text of ["10.0.0.0/33", "10.0.0", "a..b", "*", "*.*.com", "a.com:0", "a.com:x", "::1", "http://a.com", "1.2.3.4/8/8"]) {
    assert.throws(() => make(text), /EGRESS/, text);
  }
});

test("a name opens the addresses in its answers, for a while", () => {
  let time = 0;
  const egress = make("pypi.org:443,*.example.com", { now: () => time });
  assert.equal(egress.query(query("PyPI.org"), DNS), true);
  assert.equal(egress.allows("1.2.3.4", 443), false);
  egress.learn(answer("pypi.org", ["1.2.3.4", "127.0.0.1", "169.254.169.254"]));
  assert.deepEqual([443, 80].map((port) => egress.allows("1.2.3.4", port)), [true, false]);
  assert.deepEqual(["127.0.0.1", "169.254.169.254", "1.2.3.5"].map((address) => egress.allows(address, 443)), [false, false, false]);
  egress.learn(answer("a.b.example.com", ["1.2.3.4"]));
  assert.equal(egress.allows("1.2.3.4", 80), true);
  egress.learn(answer("evil.org", ["6.6.6.6"]));
  assert.equal(egress.allows("6.6.6.6", 443), false);
  time = 10 * 60 * 1000;
  assert.equal(egress.allows("1.2.3.4", 443), false);
});

test("other names do not exist, and other servers are not asked", () => {
  const egress = make("*.example.com");
  for (const [name, server] of [["example.com", DNS], ["notexample.com", DNS], ["secret.evil.org", DNS], ["a.example.com", "6.6.6.6"]]) {
    const packet = egress.query(query(name), server);
    assert.equal(packet.readUInt16BE(0), 7);
    assert.equal(packet.readUInt16BE(2), 0x8183, "a response: no such name");
    assert.deepEqual([4, 6, 8, 10].map((at) => packet.readUInt16BE(at)), [1, 0, 0, 0]);
    assert.equal(parseDNS(packet).name, name);
  }
  assert.equal(make("public").query(query("any.org"), DNS), true);
  assert.notEqual(make("10.0.0.0/8").query(query("any.org"), DNS), true);
  for (let end = 0; end < 30; end++) {
    egress.learn(answer("a.example.com", ["1.2.3.4"]).subarray(0, end));
    egress.query(query("a.example.com").subarray(0, end), DNS);
  }
  assert.equal(egress.learned.size, 0);
});

const VM = "10.0.2.15", SYN = 2, RST = 4, ACK = 16;
const ethernet = Buffer.from([0x52, 0x54, 0, 0x12, 0x34, 0x56, 2, 0, 0, 0, 0, 1, 8, 0]);

test("the relay refuses connections and queries", { timeout: 15000 }, async (t) => {
  // An address of this computer that is not loopback stands for the LAN.
  const lan = Object.values(require("node:os").networkInterfaces()).flat().find((item) => item.family === "IPv4" && !item.internal)?.address;
  if (!lan) return t.skip("no network");
  const server = net.createServer((socket) => socket.on("error", () => {})).listen(0, lan);
  await once(server, "listening");
  const udp = dgram.createSocket("udp4");
  udp.bind(0, lan);
  await once(udp, "listening");
  t.after(() => { server.close(); udp.close(); });
  const received = [];
  udp.on("message", (data) => received.push(String(data)));

  async function relay(EGRESS) {
    const env = { ...process.env, ENABLE_WSS: "false", LOG_LEVEL: "0", EGRESS, DNS_SERVER_IP: "10.1.1.1" };
    for (const name of ["WS", "ADMIN", "PROXY"]) Object.assign(env, { [`${name}_BIND_ADDRESS`]: "127.0.0.1", [`${name}_PORT`]: "0" });
    const child = fork(path.join(__dirname, "../relay.js"), [], { env, stdio: ["ignore", "ignore", "inherit", "ipc"] });
    t.after(() => child.kill("SIGKILL"));
    const [{ wsPort }] = await once(child, "message");
    const ws = new WebSocket(`ws://127.0.0.1:${wsPort}/`);
    await once(ws, "open");
    t.after(() => ws.terminate());
    // The next TCP or UDP packet to one of the VM's ports.
    const next = (port) => new Promise((resolve) => ws.on("message", function listen(data) {
      const packet = data.subarray(14), parsed = data.readUInt16BE(12) === 0x0800 && parseIPv4Packet(packet);
      if (!parsed || packet.readUInt16BE(22) !== port) return;
      ws.off("message", listen);
      resolve({ from: parsed.srcIP, valid: parsed.protocol !== 6 || tcpChecksum(packet) === packet.readUInt16BE(36), body: packet.subarray(20, packet.readUInt16BE(2)) });
    }));
    function connect(port) {
      const tcp = Buffer.alloc(20);
      tcp.writeUInt16BE(port, 0);
      tcp.writeUInt16BE(server.address().port, 2);
      tcp.writeUInt32BE(100, 4);
      tcp[12] = 5 << 4;
      tcp[13] = SYN;
      const packet = buildIPv4Packet(tcp, VM, lan, 6);
      packet.writeUInt16BE(tcpChecksum(packet), 36);
      const result = next(port);
      ws.send(Buffer.concat([ethernet, packet]));
      return result;
    }
    function send(port, target, targetPort, payload) {
      const head = Buffer.alloc(8);
      head.writeUInt16BE(port, 0);
      head.writeUInt16BE(targetPort, 2);
      head.writeUInt16BE(8 + payload.length, 4);
      ws.send(Buffer.concat([ethernet, buildIPv4Packet(Buffer.concat([head, payload]), VM, target, 17)]));
    }
    return { next, connect, send };
  }

  const closed = await relay("");
  const refused = await closed.connect(40000);
  assert.deepEqual([refused.from, refused.valid, refused.body[13], refused.body.readUInt32BE(8)], [lan, true, RST | ACK, 101]);
  closed.send(40001, lan, udp.address().port, Buffer.from("closed"));
  const missing = closed.next(40002);
  closed.send(40002, "10.1.1.1", 53, query("pypi.org"));
  assert.equal((await missing).body.readUInt16BE(8 + 2) & 15, 3);

  const open = await relay("lan");
  assert.equal((await open.connect(40000)).body[13], SYN | ACK);
  const arrived = once(udp, "message");
  open.send(40001, lan, udp.address().port, Buffer.from("open"));
  await arrived;
  assert.deepEqual(received, ["open"]);
});
