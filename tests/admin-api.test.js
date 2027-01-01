"use strict";

// Drives the admin API of a real relay on loopback.

const test = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const http = require("node:http");
const net = require("node:net");
const dgram = require("node:dgram");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..");
const HOST = "127.0.0.1";

function freeTcpPort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, HOST, () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

async function startRelay(env = {}) {
  const adminPort = await freeTcpPort();
  const wsPort = await freeTcpPort();
  const child = spawn(process.execPath, [path.join(ROOT, "relay.js")], {
    cwd: ROOT,
    env: {
      ...process.env,
      ENABLE_WSS: "false",
      LOG_LEVEL: "0",
      WS_BIND_ADDRESS: HOST,
      WS_PORT: String(wsPort),
      ADMIN_BIND_ADDRESS: HOST,
      ADMIN_PORT: String(adminPort),
      PROXY_BIND_ADDRESS: HOST,
      PROXY_PORT: "0",
      ...env,
    },
    stdio: ["ignore", "ignore", "pipe"],
  });
  let stderr = "";
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const base = `http://${HOST}:${adminPort}/api/rules`;
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) throw new Error(`relay exited:\n${stderr}`);
    try {
      await fetch(base);
      return { child, base, stderr: () => stderr };
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  }
  child.kill("SIGKILL");
  throw new Error(`relay did not start:\n${stderr}`);
}

async function post(base, body) {
  const response = await fetch(base, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
}

function canConnect(port) {
  return new Promise((resolve) => {
    const socket = net.connect(port, HOST);
    socket.once("connect", () => {
      socket.destroy();
      resolve(true);
    });
    socket.once("error", () => resolve(false));
  });
}

const RULE = {
  type: "port",
  vm: "10.0.2.15",
  port: 22,
  protocols: ["tcp", "udp"],
  bind_address: HOST,
};

test("admin API binds port forwards before answering", { timeout: 20000 }, async (t) => {
  const relay = await startRelay();
  t.after(() => relay.child.kill("SIGKILL"));
  const rules = async () => (await fetch(relay.base)).json();

  await t.test("host_port 0 returns a port that is already listening", async () => {
    const created = await post(relay.base, { ...RULE, host_port: 0 });
    assert.equal(created.status, 201);
    assert.ok(created.body.host_port > 0);
    assert.equal(await canConnect(created.body.host_port), true);

    const deleted = await fetch(`${relay.base}/${created.body.id}`, { method: "DELETE" });
    assert.equal(deleted.status, 204);
    assert.equal(await canConnect(created.body.host_port), false);
    assert.equal(relay.child.exitCode, null, relay.stderr());
  });

  await t.test("concurrent requests for one fixed port: exactly one wins", async () => {
    const port = await freeTcpPort();
    const results = await Promise.all([
      post(relay.base, { ...RULE, host_port: port }),
      post(relay.base, { ...RULE, host_port: port }),
    ]);
    assert.deepEqual(results.map((r) => r.status).sort(), [201, 400]);
    const winner = results.find((r) => r.status === 201).body;
    await fetch(`${relay.base}/${winner.id}`, { method: "DELETE" });
  });

  await t.test("a port held by another process returns 409 and creates nothing", async () => {
    const blocker = dgram.createSocket("udp4");
    await new Promise((resolve) => blocker.bind(0, HOST, resolve));
    try {
      const before = (await rules()).length;
      const result = await post(relay.base, { ...RULE, host_port: blocker.address().port });
      assert.equal(result.status, 409);
      assert.equal((await rules()).length, before);
    } finally {
      blocker.close();
    }
  });

  await t.test("a batch creates every rule with distinct bound ports", async () => {
    const result = await post(relay.base, Array.from({ length: 8 }, () => ({ ...RULE, host_port: 0 })));
    assert.equal(result.status, 201);
    assert.equal(result.body.length, 8);
    const ports = new Set(result.body.map((rule) => rule.host_port));
    assert.equal(ports.size, 8);
    for (const port of ports) assert.equal(await canConnect(port), true);
    for (const rule of result.body) {
      await fetch(`${relay.base}/${rule.id}`, { method: "DELETE" });
    }
  });

  await t.test("a batch with one unbindable rule creates nothing", async () => {
    const blocker = net.createServer();
    await new Promise((resolve) => blocker.listen(0, HOST, resolve));
    try {
      const before = (await rules()).length;
      const result = await post(relay.base, [
        { ...RULE, host_port: 0 },
        { ...RULE, protocols: ["tcp"], host_port: blocker.address().port },
      ]);
      assert.equal(result.status, 409);
      assert.match(result.body.error, /^Rule 1: /);
      assert.equal((await rules()).length, before);
    } finally {
      blocker.close();
    }
  });

  await t.test("a batch repeating a fixed port is rejected before binding", async () => {
    const port = await freeTcpPort();
    const result = await post(relay.base, [
      { ...RULE, host_port: port },
      { ...RULE, host_port: port },
    ]);
    assert.equal(result.status, 400);
    assert.match(result.body.error, /^Rule 1: host port \d+ is already forwarded/);
    // The failed batch released its claim, so the port is usable again.
    const retry = await post(relay.base, { ...RULE, host_port: port });
    assert.equal(retry.status, 201);
    await fetch(`${relay.base}/${retry.body.id}`, { method: "DELETE" });
  });
});

test("the admin interface refuses other web pages and unknown names", { timeout: 20000 }, async (t) => {
  const relay = await startRelay({ ADMIN_ALLOWED_HOSTS: "relay.example, Other.example" });
  t.after(() => relay.child.kill("SIGKILL"));
  const { port } = new URL(relay.base);
  const status = (headers, method = "GET", url = "/api/rules") => new Promise((resolve, reject) => {
    const body = method === "POST" ? JSON.stringify({ ...RULE, protocols: ["tcp"], host_port: 0 }) : undefined;
    http.request({ host: HOST, port, path: url, method, agent: false, headers: { ...(body && { "Content-Type": "application/json" }), ...headers } }, (res) => {
      res.resume();
      resolve(res.statusCode);
    }).on("error", reject).end(body);
  });
  // A site whose name leads to 127.0.0.1
  const rebound = { Host: `evil.example:${port}`, Origin: `http://evil.example:${port}` };
  assert.equal(await status(rebound), 403);
  assert.equal(await status(rebound, "POST"), 403);
  assert.equal(await status({ Host: "evil.example" }, "GET", "/"), 403);
  // Another site
  assert.equal(await status({ Origin: "http://evil.example" }, "POST"), 403);
  assert.equal(await status({ Origin: "null" }, "DELETE", "/api/rules/1"), 403);
  assert.equal(await status({ "Sec-Fetch-Site": "cross-site" }), 403);
  assert.deepEqual(await (await fetch(relay.base)).json(), []);

  assert.equal(await status({}), 200);
  for (const host of [`localhost:${port}`, `admin.localhost:${port}`, `[::1]:${port}`, "192.0.2.1", "relay.example", "other.example:443"]) assert.equal(await status({ Host: host }), 200, host);
  // The admin page itself, also through a proxy that speaks HTTPS
  assert.equal(await status({ Host: `localhost:${port}`, Origin: `http://localhost:${port}`, "Sec-Fetch-Site": "same-origin" }, "POST"), 201);
  assert.equal(await status({ Host: "relay.example", Origin: "https://relay.example", "Sec-Fetch-Site": "same-origin" }), 200);
  assert.equal(await status({ "Sec-Fetch-Site": "cross-site" }, "GET", "/"), 200, "a link to the page");
});
