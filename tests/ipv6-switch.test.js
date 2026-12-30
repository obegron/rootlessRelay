"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { IPv6Switch } = require("../ipv6_switch");
const { internetChecksum } = require("../packet_utils");

const peers = [1, 2, 3].map(n => ({
  token: String(n).repeat(64),
  mac: "02:00:00:00:77:0" + n,
  address: "fd42:0000:0000:0000:0000:0000:0000:000" + n,
}));
const manifest = { peers, ports: ["tcp/179", "udp/5000"] };
const bytes = text => Buffer.from(text.replaceAll(":", ""), "hex");
const session = () => ({ ws: { bufferedAmount: 0 }, frames: [], sendToVM(frame) { this.frames.push(frame); } });

function fixture() {
  let now = 0;
  const link = new IPv6Switch(manifest, 1500, () => now);
  const [a, b, c] = peers.map(peer => {
    const client = session();
    assert.ok(link.attach(client, "/" + peer.token));
    return client;
  });
  return { link, a, b, c, tick: ms => now += ms };
}

function checksum(f) {
  const protocol = f[20];
  const offset = 54 + ({ 6: 16, 17: 6, 58: 2 })[protocol];
  f.writeUInt16BE(0, offset);
  const header = Buffer.alloc(8);
  header.writeUInt32BE(f.length - 54);
  header[7] = protocol;
  f.writeUInt16BE(internetChecksum(Buffer.concat([f.subarray(22, 54), header, f.subarray(54)])) || 65535, offset);
  return f;
}

function packet(protocol = 6, port = 179, reverse = false, source = 32123) {
  const [a, b] = reverse ? [peers[1], peers[0]] : peers;
  const f = Buffer.alloc(54 + ({ 6: 20, 17: 9, 58: 32 })[protocol]);
  bytes(b.mac).copy(f);
  bytes(a.mac).copy(f, 6);
  f.writeUInt16BE(0x86dd, 12);
  f[14] = 0x60;
  f.writeUInt16BE(f.length - 54, 18);
  f[20] = protocol;
  f[21] = 255;
  bytes(a.address).copy(f, 22);
  bytes(b.address).copy(f, 38);
  f.writeUInt16BE(source, 54);
  f.writeUInt16BE(port, 56);
  if (protocol === 6) {
    f[66] = 80;
    f[67] = reverse ? 18 : 2;
  } else if (protocol === 17) f.writeUInt16BE(9, 58);
  else {
    f[54] = 135;
    f[55] = 0;
    bytes("3333ff000002").copy(f);
    bytes("ff0200000000000000000001ff000002").copy(f, 38);
    bytes(b.address).copy(f, 62);
    f[78] = f[79] = 1;
    bytes(a.mac).copy(f, 80);
  }
  return checksum(f);
}

test("manifest, attachment, segment and MAC boundaries", () => {
  for (const key of ["token", "mac", "address"]) {
    assert.throws(() => new IPv6Switch({ ...manifest, peers: [peers[0], { ...peers[1], [key]: peers[0][key] }] }, 1500));
  }
  assert.throws(() => new IPv6Switch(manifest, 1279));
  assert.throws(() => new IPv6Switch({ ...manifest, ports: ["tcp/65536"] }, 1500));
  const { link, a, b, c } = fixture();
  assert.equal(link.attach(session(), "/bad"), false);
  assert.equal(link.attach(session(), "/" + peers[0].token), false);
  link.forward(fixture().a, packet());
  link.forward(c, packet());
  for (const i of [0, 6, 22, 38]) {
    const f = packet();
    f[i] ^= 1;
    link.forward(a, checksum(f));
  }
  assert.equal(b.frames.length, 0);
  link.forward(a, packet());
  assert.deepEqual(b.frames, [packet()]);
  assert.deepEqual(c.frames, []);
});

test("NDP only reaches target, validates MAC options and bounds replication", () => {
  const { link, a, b, c, tick } = fixture();
  for (let i = 0; i < 100; i++) link.forward(a, packet(58));
  assert.equal(b.frames.length, 64);
  assert.equal(c.frames.length, 0);
  tick(1000);
  for (const i of [0, 21, 54, 62, 79, 80]) {
    const f = packet(58);
    f[i] ^= 1;
    link.forward(a, checksum(f));
  }
  assert.equal(b.frames.length, 64);
  link.forward(a, packet(58));
  assert.equal(b.frames.length, 65);
});

test("deny malformed, control and unlisted traffic; drop for slow clients", () => {
  const { link, a, b } = fixture();
  for (const port of [2375, 7946, 443, 5000]) link.forward(a, packet(6, port));
  link.forward(a, packet(17, 179));
  for (let n = 0; n < 74; n++) link.forward(a, packet().subarray(0, n));
  for (const i of [12, 14, 18, 20, 70]) {
    const f = packet();
    f[i] ^= i === 14 ? 16 : 1;
    link.forward(a, f);
  }
  for (const type of [134, 137]) {
    const f = packet(58);
    f[54] = type;
    link.forward(a, checksum(f));
  }
  const udp = packet(17, 5000);
  udp.writeUInt16BE(0, 60);
  link.forward(a, udp);
  b.ws.bufferedAmount = 2 ** 20;
  link.forward(a, packet());
  assert.deepEqual(b.frames, []);
});

test("reverse paths require exact, live tuples and expire on detach", () => {
  const { link, a, b, tick } = fixture();
  for (const [protocol, port] of [[6, 179], [17, 5000]]) {
    const reply = packet(protocol, 32123, true, port);
    const before = a.frames.length;
    link.forward(b, reply);
    link.forward(a, packet(protocol, port));
    link.forward(b, packet(protocol, 32124, true, port));
    if (protocol === 6) {
      const syn = Buffer.from(reply);
      syn[67] = 2;
      link.forward(b, checksum(syn));
    }
    assert.equal(a.frames.length, before);
    link.forward(b, reply);
    assert.equal(a.frames.length, before + 1);
    tick(120001);
    link.forward(b, reply);
    assert.equal(a.frames.length, before + 1);
  }
  link.forward(a, packet());
  link.detach(a);
  const next = session();
  assert.ok(link.attach(next, "/" + peers[0].token));
  link.forward(b, packet(6, 32123, true, 179));
  assert.deepEqual(next.frames, []);
  link.forward(next, packet());
  link.forward(b, packet(6, 32123, true, 179));
  assert.equal(next.frames.length, 1);
});

test("a neighbor that routes can still be reached", () => {
  const { link, a, b } = fixture();
  // Linux sets the router flag in its answers while it forwards IPv6.
  for (const flags of [0x60, 0xe0]) {
    const f = packet(58, 0, true).subarray(0, 86);
    bytes(peers[0].mac).copy(f);
    f[54] = 136;
    f[58] = flags;
    bytes(peers[0].address).copy(f, 38);
    bytes(peers[1].address).copy(f, 62);
    f[78] = 2;
    const before = a.frames.length;
    link.forward(b, checksum(f));
    assert.equal(a.frames.length, before + 1, `flags ${flags}`);
  }
});

test("a flow in use outlives newer ones that are idle", () => {
  const { link, a, b, c } = fixture();
  const other = source => {
    const f = packet(17, 5000, false, source);
    bytes(peers[2].mac).copy(f, 6);
    bytes(peers[2].address).copy(f, 22);
    return checksum(f);
  };
  link.forward(a, packet());
  for (let i = 0; i < 4096; i++) {
    if (i % 1000 === 0) link.forward(a, packet());
    link.forward(c, other(1024 + i));
  }
  link.forward(b, packet(6, 32123, true, 179));
  assert.equal(a.frames.length, 1);
});

test("relay rejects implicit peer permission and malformed manifests without logging tokens", () => {
  const { spawnSync } = require("node:child_process");
  for (const value of ["false", undefined, "true"]) {
    const result = spawnSync(process.execPath, [require.resolve("../relay")], {
      env: { ENABLE_VM_TO_VM: value, IPV6_PEERS: value === "true" ? "secret broken" : JSON.stringify(manifest) },
      timeout: 3000, encoding: "utf8",
    });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /IPV6_PEERS/);
    assert.doesNotMatch(result.stderr, /secret broken/);
  }
});

test("WebSocket entry point rejects unknown and concurrent tokens, then switches a valid frame",
  { timeout: 10000 }, async t => {
    const { fork } = require("node:child_process");
    const { once } = require("node:events");
    const WebSocket = require("ws");
    const host = "127.0.0.1";
    const child = fork(require.resolve("../relay"), [], {
      env: {
        ENABLE_VM_TO_VM: "true", IPV6_PEERS: JSON.stringify(manifest), EGRESS: "",
        ENABLE_WSS: "false", WS_PORT: "0", ADMIN_PORT: "0", PROXY_PORT: "0",
        WS_BIND_ADDRESS: host, ADMIN_BIND_ADDRESS: host, PROXY_BIND_ADDRESS: host,
      },
      stdio: ["ignore", "ignore", "inherit", "ipc"],
    });
    const clients = [];
    t.after(() => {
      for (const client of clients) client.terminate();
      child.kill();
    });
    const [ready] = await once(child, "message");
    const connect = token => {
      const client = new WebSocket(`ws://${host}:${ready.wsPort}/${token}`);
      clients.push(client);
      return client;
    };
    const a = connect(peers[0].token);
    await once(a, "open");
    for (const token of ["unknown", peers[0].token]) {
      const [code] = await once(connect(token), "close");
      assert.equal(code, 1008);
    }
    const b = connect(peers[1].token);
    await once(b, "open");
    const next = once(b, "message");
    a.send(packet(6, 2375));
    a.send(packet());
    assert.deepEqual((await next)[0], packet());
  });

test("a refused client cannot stop the relay with a broken frame", { timeout: 10000 }, async t => {
  const { fork } = require("node:child_process");
  const { once } = require("node:events");
  const net = require("node:net");
  const host = "127.0.0.1";
  const upgrade = path => `GET ${path} HTTP/1.1\r\nHost: relay\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
  // Refused for its token, and for the number of connections.
  for (const [extra, path] of [[{ ENABLE_VM_TO_VM: "true", IPV6_PEERS: JSON.stringify(manifest) }, "/unknown"], [{ MAX_CONNECTIONS_PER_IP: "0" }, "/"]]) {
    const child = fork(require.resolve("../relay"), [], {
      env: {
        EGRESS: "", ENABLE_WSS: "false", WS_PORT: "0", ADMIN_PORT: "0", PROXY_PORT: "0",
        WS_BIND_ADDRESS: host, ADMIN_BIND_ADDRESS: host, PROXY_BIND_ADDRESS: host, ...extra,
      },
      stdio: ["ignore", "ignore", "ignore", "ipc"],
    });
    t.after(() => child.kill());
    const [ready] = await once(child, "message");
    const client = net.connect(ready.wsPort, host);
    client.on("error", () => {});
    client.write(Buffer.concat([Buffer.from(upgrade(path)), Buffer.from([255, 255, 255, 255, 255])]));
    client.resume();
    await once(client, "close");
    await new Promise(resolve => setTimeout(resolve, 200));
    assert.equal(child.exitCode, null, path);
  }
});
