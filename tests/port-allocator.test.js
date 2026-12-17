"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const net = require("node:net");
const dgram = require("node:dgram");
const { bindPortForward } = require("../port_allocator");

const HOST = "127.0.0.1";

function factories(created = []) {
  return {
    createTcpServer: () => {
      const server = net.createServer((socket) => socket.end("ok"));
      created.push(server);
      return server;
    },
    createUdpSocket: () => {
      const socket = dgram.createSocket("udp4");
      created.push(socket);
      return socket;
    },
  };
}

function closeAll(result) {
  result.tcpServer?.close();
  result.udpSocket?.close();
}

function isListening(handle) {
  try {
    return handle.address().port > 0;
  } catch {
    return false;
  }
}

test("any free port binds TCP and UDP to the same number before resolving", async () => {
  const result = await bindPortForward({
    protocols: ["tcp", "udp"],
    port: 0,
    host: HOST,
    ...factories(),
  });
  try {
    assert.ok(result.port > 0);
    assert.equal(result.tcpServer.address().port, result.port);
    assert.equal(result.udpSocket.address().port, result.port);
    const reply = await new Promise((resolve, reject) => {
      const client = net.connect(result.port, HOST);
      client.setEncoding("utf8");
      client.on("data", resolve);
      client.on("error", reject);
    });
    assert.equal(reply, "ok");
  } finally {
    closeAll(result);
  }
});

test("single protocol with any free port returns the bound port", async () => {
  for (const protocol of ["tcp", "udp"]) {
    const result = await bindPortForward({
      protocols: [protocol],
      port: 0,
      host: HOST,
      ...factories(),
    });
    try {
      const handle = result.tcpServer || result.udpSocket;
      assert.equal(handle.address().port, result.port);
      assert.equal(protocol === "tcp" ? result.udpSocket : result.tcpServer, null);
    } finally {
      closeAll(result);
    }
  }
});

test("a taken fixed port rejects and leaves nothing bound", async () => {
  const blocker = dgram.createSocket("udp4");
  await new Promise((resolve) => blocker.bind(0, HOST, resolve));
  const takenPort = blocker.address().port;
  const created = [];
  try {
    await assert.rejects(
      bindPortForward({
        protocols: ["tcp", "udp"],
        port: takenPort,
        host: HOST,
        ...factories(created),
      }),
      { code: "EADDRINUSE" },
    );
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(created.length, 2);
    for (const handle of created) assert.equal(isListening(handle), false);
  } finally {
    blocker.close();
  }
});

test("retries with a fresh port when UDP cannot share the TCP port", async () => {
  // Make the first kernel-chosen TCP port collide with a bound UDP socket.
  const blocker = dgram.createSocket("udp4");
  let tcpCalls = 0;
  const base = factories();
  const result = await bindPortForward({
    protocols: ["tcp", "udp"],
    port: 0,
    host: HOST,
    createTcpServer: () => {
      tcpCalls++;
      const server = base.createTcpServer();
      if (tcpCalls === 1) {
        server.once("listening", () => {
          blocker.bind(server.address().port, HOST);
        });
      }
      return server;
    },
    createUdpSocket: base.createUdpSocket,
  });
  try {
    assert.ok(tcpCalls >= 2);
    assert.notEqual(result.port, blocker.address().port);
    assert.equal(result.udpSocket.address().port, result.port);
  } finally {
    closeAll(result);
    blocker.close();
  }
});
