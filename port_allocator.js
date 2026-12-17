"use strict";

// Binds the host-side listeners for a port forward and resolves only after
// every requested protocol is bound, so callers never publish a port that is
// not actually listening.
//
// Port 0 asks the kernel for a free port, which is a single syscall and race
// free, instead of probing candidate ports from userland. When TCP and UDP
// must share one port, TCP picks the port and UDP binds the same number; if
// UDP finds it taken, both are released and the kernel is asked again.

const DEFAULT_MAX_ATTEMPTS = 32;

function listenTcp(server, port, host) {
  return new Promise((resolve, reject) => {
    const onError = (err) => {
      server.removeListener("listening", onListening);
      reject(err);
    };
    const onListening = () => {
      server.removeListener("error", onError);
      resolve(server.address().port);
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen({ port, host, exclusive: true });
  });
}

function bindUdp(socket, port, host) {
  return new Promise((resolve, reject) => {
    const onError = (err) => {
      socket.removeListener("listening", onListening);
      reject(err);
    };
    const onListening = () => {
      socket.removeListener("error", onError);
      resolve(socket.address().port);
    };
    socket.once("error", onError);
    socket.once("listening", onListening);
    socket.bind({ port, address: host, exclusive: true });
  });
}

function closeQuietly(handle) {
  if (!handle) return;
  try {
    handle.close();
  } catch {
    // A handle that failed to bind may already be closed.
  }
}

// options:
//   protocols: array containing "tcp" and/or "udp"
//   port: requested port, or 0 for any free port
//   host: bind address
//   createTcpServer(): returns an unbound net.Server
//   createUdpSocket(): returns an unbound dgram.Socket
// Resolves { port, tcpServer, udpSocket }. Rejects with the bind error (for
// example EADDRINUSE or EACCES) after releasing anything it bound.
async function bindPortForward({
  protocols,
  port,
  host,
  createTcpServer,
  createUdpSocket,
  maxAttempts = DEFAULT_MAX_ATTEMPTS,
}) {
  const wantTcp = protocols.includes("tcp");
  const wantUdp = protocols.includes("udp");
  if (!wantTcp && !wantUdp) throw new Error("no protocols requested");

  // A fixed port, or a single protocol, needs no coordination: bind
  // everything in parallel and fail fast.
  if (port !== 0 || !(wantTcp && wantUdp)) {
    const tcpServer = wantTcp ? createTcpServer() : null;
    const udpSocket = wantUdp ? createUdpSocket() : null;
    const results = await Promise.allSettled([
      tcpServer ? listenTcp(tcpServer, port, host) : null,
      udpSocket ? bindUdp(udpSocket, port, host) : null,
    ]);
    const failed = results.find((result) => result.status === "rejected");
    if (failed) {
      closeQuietly(tcpServer);
      closeQuietly(udpSocket);
      throw failed.reason;
    }
    return {
      port: results[0].value ?? results[1].value,
      tcpServer,
      udpSocket,
    };
  }

  let lastError;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const tcpServer = createTcpServer();
    const bound = await listenTcp(tcpServer, 0, host);
    const udpSocket = createUdpSocket();
    try {
      await bindUdp(udpSocket, bound, host);
      return { port: bound, tcpServer, udpSocket };
    } catch (err) {
      closeQuietly(tcpServer);
      closeQuietly(udpSocket);
      if (err.code !== "EADDRINUSE") throw err;
      lastError = err;
    }
  }
  throw lastError;
}

module.exports = { bindPortForward };
