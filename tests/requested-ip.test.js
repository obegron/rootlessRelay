"use strict";

// A VM that still uses an address from before the relay started, such as one
// resumed from a snapshot, gets that address when it is free.

const test = require("node:test");
const assert = require("node:assert/strict");
const { fork } = require("node:child_process");
const { once } = require("node:events");
const path = require("node:path");
const WebSocket = require("ws");

const ROOT = path.resolve(__dirname, "..");
const HOST = "127.0.0.1";
const bytes = (ip) => Buffer.from(ip.split(".").map(Number));
const macOf = (n) => Buffer.from([0x02, 0, 0, 0, 0, n]);

function arp(n, ip) {
  const frame = Buffer.alloc(42);
  frame.fill(0xff, 0, 6);
  macOf(n).copy(frame, 6);
  frame.writeUInt16BE(0x0806, 12);
  frame.writeUInt16BE(1, 14);
  frame.writeUInt16BE(0x0800, 16);
  frame[18] = 6;
  frame[19] = 4;
  frame.writeUInt16BE(1, 20);
  macOf(n).copy(frame, 22);
  bytes(ip).copy(frame, 28);
  bytes("10.0.2.2").copy(frame, 38);
  return frame;
}

// option 50 asks for an address, ciaddr renews the current one.
function dhcp(n, { type, option50, ciaddr }) {
  const options = [53, 1, type, ...(option50 ? [50, 4, ...bytes(option50)] : []), 255];
  const bootp = Buffer.alloc(240 + options.length);
  bootp.set([1, 1, 6, 0]);
  bootp.writeUInt32BE(n, 4);
  if (ciaddr) bytes(ciaddr).copy(bootp, 12);
  macOf(n).copy(bootp, 28);
  bootp.writeUInt32BE(0x63825363, 236);
  bootp.set(options, 240);
  const frame = Buffer.alloc(42 + bootp.length);
  frame.fill(0xff, 0, 6);
  macOf(n).copy(frame, 6);
  frame.writeUInt16BE(0x0800, 12);
  frame[14] = 0x45;
  frame.writeUInt16BE(28 + bootp.length, 16);
  frame[22] = 64;
  frame[23] = 17;
  if (ciaddr) bytes(ciaddr).copy(frame, 26);
  frame.fill(0xff, 30, 34);
  frame.writeUInt16BE(68, 34);
  frame.writeUInt16BE(67, 36);
  frame.writeUInt16BE(8 + bootp.length, 38);
  bootp.copy(frame, 42);
  return frame;
}

test("a VM gets the free address it asks for", { timeout: 15000 }, async (t) => {
  const env = { ...process.env, ENABLE_WSS: "false", LOG_LEVEL: "0", MAX_CONNECTIONS_PER_IP: "20" };
  for (const name of ["WS", "ADMIN", "PROXY"]) {
    env[`${name}_BIND_ADDRESS`] = HOST;
    env[`${name}_PORT`] = "0";
  }
  const child = fork(path.join(ROOT, "relay.js"), [], { cwd: ROOT, env, stdio: ["ignore", "ignore", "inherit", "ipc"] });
  t.after(() => child.kill("SIGKILL"));
  const messages = [];
  child.on("message", (message) => messages.push(message));
  async function message(type) {
    for (;;) {
      const i = messages.findIndex((m) => m.type === type);
      if (i >= 0) return messages.splice(i, 1)[0];
      await once(child, "message");
    }
  }
  const { wsPort } = await message("ready");
  async function vm(frame) {
    const ws = new WebSocket(`ws://${HOST}:${wsPort}/`);
    await once(ws, "open");
    ws.send(frame);
    const { vmIP } = await message("vm-ip");
    return { ws, vmIP };
  }

  const second = await vm(arp(2, "10.0.2.16"));
  assert.equal(second.vmIP, "10.0.2.16", "ARP sender address");
  assert.equal((await vm(arp(1, "10.0.2.15"))).vmIP, "10.0.2.15");
  assert.equal((await vm(dhcp(3, { type: 1, option50: "10.0.2.40" }))).vmIP, "10.0.2.40", "DHCP option 50");
  assert.equal((await vm(dhcp(4, { type: 3, ciaddr: "10.0.2.41" }))).vmIP, "10.0.2.41", "DHCP renewal");

  assert.equal((await vm(arp(5, "10.0.2.16"))).vmIP, "10.0.2.17", "an address in use");
  for (const [n, ip] of [[6, "10.0.2.2"], [7, "10.0.2.3"], [8, "10.0.2.255"], [9, "192.168.1.20"], [10, "0.0.0.0"]]) {
    assert.equal((await vm(arp(n, ip))).vmIP, `10.0.2.${n + 12}`, `${ip} is not in the pool`);
  }

  // The address stays with the MAC, also when the next request names none.
  second.ws.close();
  await message("vm-ip-released");
  assert.equal((await vm(dhcp(2, { type: 1 }))).vmIP, "10.0.2.16");
});
