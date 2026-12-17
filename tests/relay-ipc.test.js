"use strict";

// The relay reports readiness and VM IP changes to a parent that forked it.

const test = require("node:test");
const assert = require("node:assert/strict");
const { fork } = require("node:child_process");
const path = require("node:path");
const WebSocket = require("ws");

const ROOT = path.resolve(__dirname, "..");
const HOST = "127.0.0.1";
const VM_MAC = Buffer.from([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

function buildARPRequest() {
  const frame = Buffer.alloc(42);
  frame.fill(0xff, 0, 6);
  VM_MAC.copy(frame, 6);
  frame.writeUInt16BE(0x0806, 12);
  frame.writeUInt16BE(1, 14);
  frame.writeUInt16BE(0x0800, 16);
  frame[18] = 6;
  frame[19] = 4;
  frame.writeUInt16BE(1, 20);
  VM_MAC.copy(frame, 22);
  Buffer.from([10, 0, 2, 15]).copy(frame, 28);
  Buffer.from([10, 0, 2, 2]).copy(frame, 38);
  return frame;
}

function nextMessage(child, type) {
  return new Promise((resolve, reject) => {
    const onMessage = (message) => {
      if (message.type !== type) return;
      child.off("message", onMessage);
      child.off("exit", onExit);
      resolve(message);
    };
    const onExit = (code) => reject(new Error(`relay exited (${code}) before "${type}"`));
    child.on("message", onMessage);
    child.once("exit", onExit);
  });
}

test("forked relay reports bound ports and VM IP changes over IPC", { timeout: 15000 }, async (t) => {
  const child = fork(path.join(ROOT, "relay.js"), [], {
    cwd: ROOT,
    env: {
      ...process.env,
      ENABLE_WSS: "false",
      LOG_LEVEL: "0",
      WS_BIND_ADDRESS: HOST,
      WS_PORT: "0",
      ADMIN_BIND_ADDRESS: HOST,
      ADMIN_PORT: "0",
      PROXY_BIND_ADDRESS: HOST,
      PROXY_PORT: "0",
    },
    stdio: ["ignore", "ignore", "inherit", "ipc"],
  });
  t.after(() => child.kill("SIGKILL"));

  const ready = await nextMessage(child, "ready");
  for (const name of ["wsPort", "adminPort", "proxyPort"]) {
    assert.ok(Number.isInteger(ready[name]) && ready[name] > 0, `${name} is a bound port`);
  }
  // "ready" means listening: the admin API answers without any retry.
  const sessions = await fetch(`http://${HOST}:${ready.adminPort}/api/sessions`);
  assert.equal(sessions.status, 200);

  const ws = new WebSocket(`ws://${HOST}:${ready.wsPort}/`);
  await new Promise((resolve, reject) => {
    ws.once("open", resolve);
    ws.once("error", reject);
  });
  const assigned = nextMessage(child, "vm-ip");
  ws.send(buildARPRequest());
  const vmIp = await assigned;
  assert.equal(vmIp.vmMAC, "52:54:00:12:34:56");
  assert.match(vmIp.vmIP, /^\d+\.\d+\.\d+\.\d+$/);

  const listed = await (await fetch(`http://${HOST}:${ready.adminPort}/api/sessions`)).json();
  assert.deepEqual(
    listed.map(({ sessionId, vmIP }) => ({ sessionId, vmIP })),
    [{ sessionId: vmIp.sessionId, vmIP: vmIp.vmIP }],
  );

  const released = nextMessage(child, "vm-ip-released");
  ws.close();
  assert.deepEqual(await released, {
    type: "vm-ip-released",
    sessionId: vmIp.sessionId,
    vmIP: vmIp.vmIP,
  });
});
