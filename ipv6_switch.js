"use strict";

const { internetChecksum } = require("./packet_utils");

// One private link per relay. No forwarding to the host or the IPv4 stack.
const ALL_NODES = "ff020000000000000000000000000001";
const UNSPECIFIED = "0".repeat(32);
const MAX_QUEUE = 1024 * 1024;
const MAX_REPLIES = 4096;
const IDLE_MS = 120000;

function peer({ token, mac, address }) {
  if (typeof token !== "string" || !/^[a-f0-9]{64}$/.test(token) ||
      typeof mac !== "string" || !/^[a-f0-9][26ae](:[a-f0-9]{2}){5}$/.test(mac) ||
      typeof address !== "string" || !/^fd[a-f0-9]{2}(:[a-f0-9]{4}){7}$/.test(address)) {
    throw new Error("Invalid IPv6 peer identity");
  }
  const bytes = Buffer.from(mac.replaceAll(":", ""), "hex");
  const id = Buffer.concat([bytes.subarray(0, 3), Buffer.from([255, 254]), bytes.subarray(3)]);
  id[0] ^= 2;
  return {
    mac: bytes, ula: address.replaceAll(":", ""),
    local: "fe80000000000000" + id.toString("hex"),
  };
}

function owns(port, address) {
  return port.ula === address || port.local === address;
}

// Validate the IPv6 pseudo-header and payload together. Do not let invalid
// packets open reverse paths, even if Linux would discard them on arrival.
function validChecksum(frame, protocol) {
  const pseudo = Buffer.alloc(frame.length - 14);
  frame.copy(pseudo, 0, 22, 54);
  pseudo.writeUInt32BE(frame.length - 54, 32);
  pseudo[39] = protocol;
  frame.copy(pseudo, 40, 54);
  return internetChecksum(pseudo) === 0;
}

// Only ordinary NS/NA (including DAD). No router advertisements, redirects,
// arbitrary options or advertisements on behalf of other nodes.
function neighbor(frame, sender, receiver, src, dst) {
  if (frame[21] !== 255 || (frame.length !== 78 && frame.length !== 86)) return false;
  const solicitation = frame[54] === 135;
  const target = frame.toString("hex", 62, 78);
  if (frame.length === 86 && (frame[78] !== (solicitation ? 1 : 2) ||
      frame[79] !== 1 || !sender.mac.equals(frame.subarray(80)))) return false;
  if (solicitation) {
    if (!owns(receiver, target)) return false;
    if (src === UNSPECIFIED && frame.length !== 78) return false;
    return dst === "ff0200000000000000000001ff" + target.slice(-6) ||
      (src !== UNSPECIFIED && dst === target);
  }
  // The router flag is fine: Linux sets it while a guest forwards IPv6, as for BGP.
  return src === target && owns(sender, target) &&
    (owns(receiver, dst) || (dst === ALL_NODES && !(frame[58] & 0x40)));
}

class IPv6Switch {
  constructor({ peers, ports }, mtu, now = () => performance.now()) {
    if (!Array.isArray(peers) || !peers.length || peers.length > 32 ||
        !Array.isArray(ports) || !ports.every(p => typeof p === "string" &&
          /^(tcp|udp)\/[1-9]\d{0,4}$/.test(p) && Number(p.split("/")[1]) <= 65535) ||
        !Number.isInteger(mtu) || mtu < 1280) throw new Error("Invalid IPv6 switch configuration");
    this.ports = new Set(ports);
    this.peers = new Map();
    this.attached = new Map();
    this.byMac = new Map();
    this.replies = new Map();
    this.now = now;
    this.mtu = mtu;
    for (const entry of peers) {
      const port = peer(entry);
      if (this.peers.has(entry.token) || [...this.peers.values()].some(other =>
        other.mac.equals(port.mac) || other.ula === port.ula)) throw new Error("Duplicate IPv6 peer");
      this.peers.set(entry.token, port);
    }
  }

  attach(session, url) {
    if (!url.startsWith("/")) return false;
    const port = this.peers.get(url.slice(1));
    if (!port || port.session || this.attached.has(session)) return false;
    port.session = session;
    port.remaining = 64;
    port.start = this.now();
    this.attached.set(session, port);
    this.byMac.set(port.mac.toString("hex"), port);
    return true;
  }

  detach(session) {
    const port = this.attached.get(session);
    if (!port) return;
    this.attached.delete(session);
    this.byMac.delete(port.mac.toString("hex"));
    delete port.session;
    for (const [key, flow] of this.replies) {
      if (flow.from === port || flow.to === port) this.replies.delete(key);
    }
  }

  transport(frame, protocol, from, to, src, dst) {
    const tcp = protocol === 6;
    if (tcp) {
      const size = (frame[66] >> 4) * 4;
      if (size < 20 || frame.length < 54 + size) return false;
    } else if (frame.readUInt16BE(58) !== frame.length - 54 || !frame.readUInt16BE(60)) return false;
    const sport = frame.readUInt16BE(54), dport = frame.readUInt16BE(56);
    if (!sport || !dport) return false;
    const now = this.now();
    if (!this.ports.has((tcp ? "tcp/" : "udp/") + dport)) {
      const reply = this.replies.get([protocol, src, sport, dst, dport].join());
      // A reverse TCP SYN must never open a second connection.
      if (!reply || now >= reply.until || (tcp && (frame[67] & 18) === 2)) return false;
      return true;
    }
    const key = [protocol, dst, dport, src, sport].join();
    // Again at the end, so the first one is always the one unused for longest.
    this.replies.delete(key);
    if (this.replies.size >= MAX_REPLIES) this.replies.delete(this.replies.keys().next().value);
    this.replies.set(key, { from, to, until: now + IDLE_MS });
    return true;
  }

  forward(session, frame) {
    const sender = this.attached.get(session);
    if (!sender || frame.length < 62 || frame.length > 14 + this.mtu ||
        !sender.mac.equals(frame.subarray(6, 12)) || frame.readUInt16BE(12) !== 0x86dd ||
        frame[14] >> 4 !== 6 || frame.readUInt16BE(18) !== frame.length - 54 || !frame[21]) return;
    const protocol = frame[20];
    if (![6, 17, 58].includes(protocol)) return; // includes fragments and extension headers
    const src = frame.toString("hex", 22, 38), dst = frame.toString("hex", 38, 54);
    const nd = protocol === 58 && (frame[54] === 135 || frame[54] === 136);
    if (!owns(sender, src) && !(nd && frame[54] === 135 && src === UNSPECIFIED)) return;
    if (protocol === 58 && (frame[55] || (!nd && ![128, 129].includes(frame[54])))) return;
    const multicast = frame[38] === 255;
    if (multicast) {
      if (!nd || frame.readUInt16BE(0) !== 0x3333 || frame.readUInt32BE(2) !== frame.readUInt32BE(50)) return;
      const now = this.now();
      if (now - sender.start >= 1000) {
        sender.remaining = 64;
        sender.start = now;
      }
      if (!sender.remaining) return;
      sender.remaining--;
    }
    const target = multicast ? null : this.byMac.get(frame.toString("hex", 0, 6));
    if (!multicast && (!target || !owns(target, dst))) return;
    if (!validChecksum(frame, protocol)) return;
    for (const receiver of target ? [target] : this.attached.values()) {
      if (receiver === sender || receiver.session.ws.bufferedAmount >= MAX_QUEUE) continue;
      if (nd && !neighbor(frame, sender, receiver, src, dst)) continue;
      if (protocol !== 58 && !this.transport(frame, protocol, sender, receiver, src, dst)) continue;
      receiver.session.sendToVM(frame);
    }
  }
}

module.exports = { IPv6Switch };
