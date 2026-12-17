#!/usr/bin/env node
"use strict";

// Measures how fast port forwards can be created.
//
//   allocator: bindPortForward() alone, in process
//   api:       POST /api/rules (+ DELETE) against a spawned relay, over a
//              keep-alive connection so the client is not the bottleneck
//
// Usage: node benchmarks/port-allocation.js [--iterations=N] [--concurrency=N] [--json]

const { spawn } = require("node:child_process");
const http = require("node:http");
const net = require("node:net");
const dgram = require("node:dgram");
const path = require("node:path");
const { performance } = require("node:perf_hooks");
const { bindPortForward } = require("../port_allocator");

const ROOT = path.resolve(__dirname, "..");
const HOST = "127.0.0.1";

function parseArgs(args) {
  const options = { iterations: 2000, concurrency: 32, json: false };
  for (const arg of args) {
    if (arg === "--json") options.json = true;
    else if (arg.startsWith("--iterations=")) options.iterations = Number(arg.split("=")[1]);
    else if (arg.startsWith("--concurrency=")) options.concurrency = Number(arg.split("=")[1]);
    else throw new TypeError(`Unknown option: ${arg}`);
  }
  if (!(options.iterations > 0) || !(options.concurrency > 0)) {
    throw new TypeError("--iterations and --concurrency must be positive");
  }
  return options;
}

function summarize(samples, totalMs) {
  const sorted = Float64Array.from(samples).sort();
  const at = (q) => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))];
  return {
    n: sorted.length,
    meanUs: +((sorted.reduce((a, b) => a + b, 0) / sorted.length) * 1000).toFixed(1),
    p50Us: +(at(0.5) * 1000).toFixed(1),
    p99Us: +(at(0.99) * 1000).toFixed(1),
    perSecond: Math.round(sorted.length / (totalMs / 1000)),
  };
}

const factories = {
  createTcpServer: () => net.createServer(),
  createUdpSocket: () => dgram.createSocket("udp4"),
};

function closeResult(result) {
  result.tcpServer?.close();
  result.udpSocket?.close();
}

async function benchAllocator(protocols, iterations, fixed) {
  const samples = [];
  const start = performance.now();
  for (let i = 0; i < iterations; i++) {
    let port = 0;
    if (fixed) {
      // Find a free port outside the timed region.
      const probe = await bindPortForward({ protocols, port: 0, host: HOST, ...factories });
      port = probe.port;
      closeResult(probe);
      await new Promise((resolve) => setImmediate(resolve));
    }
    const t = performance.now();
    const result = await bindPortForward({ protocols, port, host: HOST, ...factories });
    samples.push(performance.now() - t);
    closeResult(result);
  }
  return summarize(samples, fixed ? samples.reduce((a, b) => a + b, 0) : performance.now() - start);
}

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

function request(agent, port, method, urlPath, body) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const req = http.request({
      host: HOST,
      port,
      method,
      path: urlPath,
      agent,
      headers: payload === undefined ? {} : {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(payload),
      },
    }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString();
        resolve({ status: res.statusCode, body: text ? JSON.parse(text) : null });
      });
    });
    req.on("error", reject);
    req.end(payload);
  });
}

async function startRelay() {
  const adminPort = await freeTcpPort();
  const wsPort = await freeTcpPort();
  // RELAY_NODE_ARGS passes extra flags to the relay, e.g. --cpu-prof.
  const nodeArgs = (process.env.RELAY_NODE_ARGS || "").split(" ").filter(Boolean);
  const child = spawn(process.execPath, [...nodeArgs, path.join(ROOT, "relay.js")], {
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
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.resume();
  child.stderr.on("data", (d) => process.stderr.write(d));
  const agent = new http.Agent({ keepAlive: true });
  for (let i = 0; i < 100; i++) {
    try {
      await request(agent, adminPort, "GET", "/api/rules");
      return { child, adminPort };
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  }
  child.kill("SIGKILL");
  throw new Error("relay did not start");
}

const RULE = {
  type: "port",
  vm: "10.0.2.15",
  port: 22,
  protocols: ["tcp", "udp"],
  bind_address: HOST,
  host_port: 0,
};

// User+system CPU time of a process in microseconds (Linux only).
function processCpuUs(pid) {
  try {
    const stat = require("node:fs").readFileSync(`/proc/${pid}/stat`, "utf8");
    const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
    return (Number(fields[11]) + Number(fields[12])) * (1e6 / 100);
  } catch {
    return NaN;
  }
}

async function benchApi(adminPort, iterations, concurrency, pid) {
  const agent = new http.Agent({ keepAlive: true, maxSockets: concurrency });
  const create = [];
  const remove = [];
  let next = 0;
  const cpuStart = processCpuUs(pid);
  const start = performance.now();
  async function worker() {
    while (next++ < iterations) {
      let t = performance.now();
      const created = await request(agent, adminPort, "POST", "/api/rules", RULE);
      create.push(performance.now() - t);
      if (created.status !== 201) throw new Error(`POST returned ${created.status}`);
      t = performance.now();
      const deleted = await request(agent, adminPort, "DELETE", `/api/rules/${created.body.id}`);
      remove.push(performance.now() - t);
      if (deleted.status !== 204) throw new Error(`DELETE returned ${deleted.status}`);
    }
  }
  await Promise.all(Array.from({ length: concurrency }, worker));
  const totalMs = performance.now() - start;
  const relayCpuUsPerCycle = +((processCpuUs(pid) - cpuStart) / iterations).toFixed(1);
  agent.destroy();
  return {
    create: summarize(create, totalMs),
    delete: summarize(remove, totalMs),
    relayCpuUsPerCycle,
  };
}

// Creates rules in batches of batchSize; times and costs only the creates.
async function benchApiBatch(adminPort, iterations, batchSize) {
  const agent = new http.Agent({ keepAlive: true });
  const body = Array.from({ length: batchSize }, () => RULE);
  const perRule = [];
  let totalMs = 0;
  for (let done = 0; done < iterations; done += batchSize) {
    const t = performance.now();
    const created = await request(agent, adminPort, "POST", "/api/rules", body);
    const elapsed = performance.now() - t;
    totalMs += elapsed;
    if (created.status !== 201) throw new Error(`POST returned ${created.status}`);
    for (let i = 0; i < batchSize; i++) perRule.push(elapsed / batchSize);
    for (const rule of created.body) {
      await request(agent, adminPort, "DELETE", `/api/rules/${rule.id}`);
    }
  }
  agent.destroy();
  return { create: summarize(perRule, totalMs), batchSize };
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const n = options.iterations;
  const allocator = {
    tcp: await benchAllocator(["tcp"], n, false),
    udp: await benchAllocator(["udp"], n, false),
    tcpUdp: await benchAllocator(["tcp", "udp"], n, false),
    tcpUdpFixed: await benchAllocator(["tcp", "udp"], n, true),
  };
  const relay = await startRelay();
  let api;
  try {
    const pid = relay.child.pid;
    await benchApi(relay.adminPort, 500, 1, pid); // warm up
    api = {
      sequential: await benchApi(relay.adminPort, n, 1, pid),
      [`concurrent${options.concurrency}`]:
        await benchApi(relay.adminPort, n, options.concurrency, pid),
    };
    for (const size of [16, 64, 256]) {
      api[`batch${size}`] = await benchApiBatch(relay.adminPort, n, size);
    }
  } finally {
    relay.child.kill("SIGTERM");
  }
  const result = { node: process.version, iterations: n, allocator, api };
  if (options.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }
  const row = (name, s) =>
    console.log(`${name.padEnd(28)} mean ${String(s.meanUs).padStart(7)} µs  p50 ${String(s.p50Us).padStart(7)} µs  p99 ${String(s.p99Us).padStart(8)} µs  ${String(s.perSecond).padStart(7)}/s`);
  for (const [name, s] of Object.entries(allocator)) row(`allocator ${name}`, s);
  for (const [name, s] of Object.entries(api)) {
    if (s.batchSize !== undefined) {
      row(`api ${name} POST per rule`, s.create);
      continue;
    }
    row(`api ${name} POST`, s.create);
    row(`api ${name} DELETE`, s.delete);
    console.log(`${`api ${name} relay CPU`.padEnd(28)} ${s.relayCpuUsPerCycle} µs per POST+DELETE`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
