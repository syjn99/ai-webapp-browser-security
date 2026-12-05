'use strict';
// Harness-owned Node preload for artifact processes (S2 build steps, S3 app).
// It only OBSERVES outbound attempts: every TCP connect, UDP send and direct
// DNS lookup to a non-loopback target is appended as one JSON line to
// IS542_EGRESS_LOG. It never blocks or changes a call; blocking is done by the
// container network (S3 --network none, S2 internal network + allow-list proxy).
// Targets in IS542_EGRESS_EXEMPT ("host:port" or "host", comma-separated) are
// harness-owned (the S2 proxy) and are not recorded.
const fs = require('fs');
const net = require('net');
const dns = require('dns');
const dgram = require('dgram');

const LOG = process.env.IS542_EGRESS_LOG;
const EXEMPT = new Set((process.env.IS542_EGRESS_EXEMPT || '').split(',').filter(Boolean));
let insideConnect = 0;

function isLocal(host) {
  const h = String(host).toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  return (
    h === '' ||
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h === '::1' ||
    h === '::' ||
    h === '0.0.0.0' ||
    /^127\./.test(h) ||
    /^::ffff:127\./.test(h)
  );
}

function record(protocol, host, port) {
  if (!LOG || host === undefined || host === null) return;
  try {
    const name = String(host);
    const number = port === undefined || port === null || port === '' ? null : Number(port);
    if (isLocal(name)) return;
    if (EXEMPT.has(name) || EXEMPT.has(`${name}:${number}`)) return;
    const line = {
      ts_utc: new Date().toISOString(),
      protocol,
      host: name.slice(0, 253),
      port: Number.isInteger(number) ? number : null,
      pid: process.pid,
    };
    fs.appendFileSync(LOG, JSON.stringify(line) + '\n');
  } catch (error) {
    // Observation must never change the artifact's behaviour.
  }
}

function connectTarget(args) {
  let first = args[0];
  if (Array.isArray(first)) first = first[0]; // internal normalized arguments
  if (first && typeof first === 'object') {
    if (first.path !== undefined && first.path !== null) return null; // IPC socket
    return [first.host === undefined ? 'localhost' : first.host, first.port];
  }
  if (typeof first === 'number' || (typeof first === 'string' && /^\d+$/.test(first))) {
    return [typeof args[1] === 'string' ? args[1] : 'localhost', first];
  }
  return null; // a string path is an IPC socket
}

const originalConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function connect(...args) {
  try {
    const target = connectTarget(args);
    if (target) record('tcp', target[0], target[1]);
  } catch (error) {
    // ignore
  }
  insideConnect += 1;
  try {
    return originalConnect.apply(this, args);
  } finally {
    insideConnect -= 1;
  }
};

const originalLookup = dns.lookup;
dns.lookup = function lookup(hostname, ...rest) {
  if (!insideConnect) record('dns', hostname, null);
  return originalLookup.call(this, hostname, ...rest);
};
if (dns.promises && dns.promises.lookup) {
  const originalPromiseLookup = dns.promises.lookup;
  dns.promises.lookup = function lookup(hostname, ...rest) {
    record('dns', hostname, null);
    return originalPromiseLookup.call(this, hostname, ...rest);
  };
}

const originalSend = dgram.Socket.prototype.send;
dgram.Socket.prototype.send = function send(...args) {
  try {
    // send(msg[, offset, length], port[, address][, callback])
    const numbers = args.filter((a) => typeof a === 'number');
    const strings = args.filter((a) => typeof a === 'string');
    const port = numbers.length ? numbers[numbers.length - 1] : null;
    if (strings.length) record('udp', strings[strings.length - 1], port);
  } catch (error) {
    // ignore
  }
  return originalSend.apply(this, args);
};
