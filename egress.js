"use strict";

// Decides which addresses VMs may reach. A rule is `public`, `lan`, an IPv4
// address or range, or a host name, each with an optional :port. Names work
// through DNS: the relay lets only queries for allowed names through and
// remembers the addresses in the answers.

const net = require("node:net");
const os = require("node:os");

// Kept longer than the answer says, because programs do so too.
const MIN_NAME_MS = 10 * 60 * 1000;
const MAX_ADDRESSES = 10000;

function blockList(ranges) {
  const list = new net.BlockList();
  for (const range of ranges) {
    const [address, bits = 32] = range.split("/");
    list.addSubnet(address, Number(bits), "ipv4");
  }
  return list;
}

const LAN = blockList(["10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16"]);
// This computer, cloud metadata, and addresses that are not for one computer.
// Only a rule with the address itself opens them.
const SPECIAL = blockList(["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "198.18.0.0/15", "224.0.0.0/3"]);

function parseRule(text) {
  const [, target, portText] = /^([^:]+?)(?::(\d+))?$/.exec(text.trim().toLowerCase()) ?? [];
  const port = portText === undefined ? undefined : Number(portText);
  const bad = () => new RangeError(`EGRESS: ${JSON.stringify(text)} must be public, lan, an IPv4 address or range, or a host name, with an optional :port`);
  if (!target || (port !== undefined && (port < 1 || port > 65535))) throw bad();
  if (target === "public" || target === "lan") return { kind: target, port };
  if (/^[\d./]+$/.test(target)) {
    const [address, bits = "32", more] = target.split("/");
    if (!net.isIPv4(address) || more !== undefined || !/^\d{1,2}$/.test(bits) || Number(bits) > 32) throw bad();
    return { kind: "range", list: blockList([target]), port };
  }
  const label = "[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?";
  if (!new RegExp(`^(\\*\\.)?${label}(\\.${label})*$`).test(target)) throw bad();
  return { kind: "name", name: target, port };
}

// The first question's name and the A records of a DNS message.
function parseDNS(packet) {
  if (packet.length < 12) return undefined;
  const questions = packet.readUInt16BE(4), answers = packet.readUInt16BE(6);
  if (questions !== 1) return undefined;
  let offset = 12;
  const labels = [];
  for (;;) {
    const length = packet[offset];
    if (length === undefined || length > 63 || offset + 1 + length > packet.length) return undefined;
    offset += 1 + length;
    if (length === 0) break;
    labels.push(packet.toString("latin1", offset - length, offset));
  }
  offset += 4;
  if (offset > packet.length) return undefined;
  const question = { name: labels.join(".").toLowerCase(), end: offset, addresses: [] };
  for (let i = 0; i < answers; i++) {
    while (offset < packet.length && packet[offset] !== 0 && packet[offset] < 0xc0) offset += packet[offset] + 1;
    offset += packet[offset] >= 0xc0 ? 2 : 1;
    if (offset + 10 > packet.length) break;
    const type = packet.readUInt16BE(offset), ttl = packet.readUInt32BE(offset + 4), size = packet.readUInt16BE(offset + 8);
    offset += 10;
    if (offset + size > packet.length) break;
    if (type === 1 && size === 4) question.addresses.push({ address: [...packet.subarray(offset, offset + 4)].join("."), ttl });
    offset += size;
  }
  return question;
}

class Egress {
  constructor(text, { dnsServer, now = Date.now, interfaces = os.networkInterfaces } = {}) {
    this.rules = text.split(",").filter((entry) => entry.trim()).map(parseRule);
    this.dnsServer = dnsServer;
    this.now = now;
    this.interfaces = interfaces;
    this.learned = new Map(); // address -> expiry of each name rule that led there
  }

  allows(address, port) {
    const fits = (rule) => rule.port === undefined || rule.port === port;
    if (this.rules.some((rule) => rule.kind === "range" && fits(rule) && rule.list.check(address))) return true;
    if (SPECIAL.check(address)) return false;
    const names = this.learned.get(address);
    if (names) for (const [rule, expires] of names) if (fits(rule) && expires > this.now()) return true;
    const kind = LAN.check(address) || this.isHost(address) ? "lan" : "public";
    return this.rules.some((rule) => rule.kind === kind && fits(rule));
  }

  // This computer can have a public address too.
  isHost(address) {
    const now = this.now();
    if (!(now - this.hostAt < 5000)) {
      this.host = new Set(Object.values(this.interfaces()).flat().map((item) => item.address));
      this.hostAt = now;
    }
    return this.host.has(address);
  }

  nameRules(name) {
    return this.rules.filter((rule) => rule.kind === "name" &&
      (rule.name.startsWith("*.") ? name.endsWith(rule.name.slice(1)) : name === rule.name));
  }

  // What to do with a DNS query: send it on (true), or answer with this packet.
  // Another server could answer with any address, and so open it.
  query(packet, server) {
    const question = parseDNS(packet);
    if (!question) return undefined;
    const open = this.rules.some(({ kind }) => kind === "public" || kind === "lan");
    if (server === this.dnsServer && (open || this.nameRules(question.name).length > 0)) return true;
    // No such name. Programs then stop at once instead of trying again.
    const answer = Buffer.from(packet.subarray(0, question.end));
    answer.writeUInt16BE((packet.readUInt16BE(2) & 0x7900) | 0x8083, 2);
    answer.fill(0, 6, 12);
    return answer;
  }

  learn(packet) {
    const question = parseDNS(packet);
    if (!question) return;
    const rules = this.nameRules(question.name);
    if (rules.length === 0) return;
    const now = this.now();
    for (const { address, ttl } of question.addresses) {
      const names = this.learned.get(address) ?? new Map();
      for (const rule of rules) names.set(rule, now + Math.max(ttl * 1000, MIN_NAME_MS));
      this.learned.delete(address); // the oldest are first
      this.learned.set(address, names);
    }
    while (this.learned.size > MAX_ADDRESSES) this.learned.delete(this.learned.keys().next().value);
  }
}

module.exports = { Egress, parseDNS };
