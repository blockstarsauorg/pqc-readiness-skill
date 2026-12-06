#!/usr/bin/env node
/*
 * Outbound TLS check for Node.js runtimes (Action 2 of the NSA advisory: clients matter too).
 *
 * Answers: when THIS runtime calls a service, is the link encrypted, and does it use hybrid
 * post-quantum key exchange (X25519MLKEM768)? Run it where the app runs (container, VM, CI image),
 * because the result depends on the Node build's bundled OpenSSL, not on your laptop.
 *
 * Usage:
 *   node outbound_check.cjs [--show-hosts] [--control] [--timeout MS] TARGET [TARGET ...]
 *
 *   TARGET    host            (TLS on port 443)
 *             host:port
 *             a URL           https://api.example.com, rediss://cache:6380, mongodb+srv://cluster.example.net
 *             env:VAR_NAME    read the URL from an environment variable; the host is NOT printed
 *                             unless --show-hosts is given (the label is the variable name)
 *   --control   also test www.google.com, a server known to support the hybrid group
 *
 * Handshake only: it connects, completes TLS, and closes. It never sends application data and
 * never prints credentials. Output is JSON on stdout.
 *
 * It opens its own TLS connection with this runtime's default settings. If the app configures its
 * own agent, driver options, proxy or TLS context, those can differ: check that code as well.
 *
 * Verdicts: "hybrid"                 the default handshake used a hybrid PQ group
 *           "hybrid-available"       the server accepts the hybrid group, but the default handshake used a classical one
 *           "classical-server"       the server rejected the hybrid group
 *           "inconclusive"           the hybrid test failed for another reason (timeout, reset): no conclusion
 *           "classical-client"       this Node/OpenSSL build cannot do ML-KEM (needs OpenSSL >= 3.5)
 *           "plaintext"              the URL scheme has no TLS at all
 *           "not-tested"             protocol negotiates TLS in-band (Postgres, MySQL, SMTP ...) or bad input
 *           "error"                  could not connect or handshake
 */
'use strict';
const tls = require('tls');
const dns = require('dns').promises;

const HYBRID = 'X25519MLKEM768';
const TLS_SCHEMES = { 'https:': 443, 'wss:': 443, 'rediss:': 6379, 'amqps:': 5671, 'mqtts:': 8883, 'ldaps:': 636, 'tls:': 443 };
const PLAIN_SCHEMES = { 'http:': 'https', 'ws:': 'wss', 'redis:': 'rediss', 'amqp:': 'amqps', 'mqtt:': 'mqtts', 'ftp:': 'sftp/ftps', 'ldap:': 'ldaps' };
const INBAND_SCHEMES = ['postgres:', 'postgresql:', 'mysql:', 'mariadb:', 'smtp:', 'sqlserver:', 'mssql:'];

function opensslAtLeast(major, minor) {
  const m = /^(\d+)\.(\d+)/.exec(process.versions.openssl || '');
  if (!m) return false;
  return +m[1] > major || (+m[1] === major && +m[2] >= minor);
}

function handshake(host, port, timeout, extra) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); } };
    let socket;
    try {
      socket = tls.connect({ host, port, servername: host, timeout, ...extra }, () => {
        const key = socket.getEphemeralKeyInfo() || {};
        finish({
          ok: true,
          protocol: socket.getProtocol(),
          cipher: (socket.getCipher() || {}).name,
          // Node reports no name for hybrid groups on some versions; a classical group shows its name.
          // Node gives an object with no usable fields for PQ groups; treat that as "not reported".
          group: key.name || (key.type === 'DH' ? `ffdhe (${key.size} bit)`
            : (JSON.stringify(key) === '{}' ? 'not reported' : JSON.stringify(key))),
          certificateValid: socket.authorized,
        });
        socket.end();
      });
    } catch (e) {
      return finish({ ok: false, error: e.code || e.message });
    }
    socket.on('error', (e) => finish({ ok: false, error: e.code || e.message }));
    socket.on('timeout', () => { finish({ ok: false, error: 'timeout' }); socket.destroy(); });
  });
}

async function resolveTarget(raw, showHosts) {
  let label = raw;
  let text = raw;
  let hidden = false;
  if (raw.startsWith('env:')) {
    const name = raw.slice(4);
    label = name;
    text = process.env[name];
    hidden = !showHosts;
    if (!text) return { label, verdict: 'not-tested', note: 'environment variable is not set' };
  }
  let scheme = 'tls:';
  let host;
  let port;
  let url = null;
  if (text.includes('://')) {
    try { url = new URL(text); } catch {
      // never echo an unparseable value: it may contain credentials
      return { label: raw.startsWith('env:') ? label : '(unparseable URL)', verdict: 'not-tested', note: 'value is not a valid URL' };
    }
    scheme = url.protocol;
    host = url.hostname;
    port = url.port ? +url.port : undefined;
  } else {
    const m = /^([A-Za-z0-9.-]+)(?::(\d+))?$/.exec(text);
    if (!m) {
      // never echo a value we could not parse: it may contain credentials
      return { label: raw.startsWith('env:') ? label : '(invalid target)', verdict: 'not-tested', note: 'expected host, host:port or a URL' };
    }
    host = m[1];
    port = m[2] ? +m[2] : 443;
  }
  const shown = hidden ? '(hidden)' : host;
  if (!raw.startsWith('env:')) label = url ? `${scheme}//${host}${port ? ':' + port : ''}` : text;

  if (PLAIN_SCHEMES[scheme]) {
    return { label, scheme, host: shown, verdict: 'plaintext',
      note: `No TLS at all: anyone on the path can read and change this traffic. Use ${PLAIN_SCHEMES[scheme]}.` };
  }
  if (scheme === 'mongodb:' && !/^(true|1)$/i.test((url.searchParams.get('tls') || url.searchParams.get('ssl') || ''))) {
    return { label, scheme, host: shown, verdict: 'plaintext',
      note: 'mongodb:// without tls=true is unencrypted unless the driver options enable TLS. Check the driver config.' };
  }
  if (INBAND_SCHEMES.includes(scheme)) {
    return { label, scheme, host: shown, verdict: 'not-tested',
      note: 'This protocol starts TLS inside its own handshake; check the driver setting (e.g. sslmode=verify-full) and the server.' };
  }
  if (scheme === 'mongodb+srv:') {
    try {
      const srv = await dns.resolveSrv('_mongodb._tcp.' + host);
      host = srv[0].name;
      port = srv[0].port;
    } catch (e) {
      return { label, scheme, host: shown, verdict: 'error', note: 'SRV lookup failed: ' + (e.code || e.message) };
    }
  } else if (scheme === 'mongodb:') {
    port = port || 27017;
  } else if (!(scheme in TLS_SCHEMES)) {
    return { label, scheme, host: shown, verdict: 'not-tested', note: 'unknown scheme' };
  }
  return { label, scheme, host: shown, connectHost: host, port: port || TLS_SCHEMES[scheme] || 443 };
}

async function check(raw, opts) {
  const t = await resolveTarget(raw, opts.showHosts);
  if (t.verdict) return t;
  const { connectHost, port } = t;
  delete t.connectHost;
  const def = await handshake(connectHost, port, opts.timeout, {});
  if (!def.ok) return { ...t, port, verdict: 'error', note: def.error };
  const out = { ...t, port, protocol: def.protocol, cipher: def.cipher, group: def.group, certificateValid: def.certificateValid };
  if (!opts.clientCapable) {
    return { ...out, verdict: 'classical-client',
      note: `This runtime's OpenSSL (${process.versions.openssl}) has no ML-KEM; upgrade to a Node build with OpenSSL >= 3.5.` };
  }
  // Allow ONLY the hybrid group: success proves both ends can do it; failure means the server cannot.
  const hyb = await handshake(connectHost, port, opts.timeout, { ecdhCurve: HYBRID, minVersion: 'TLSv1.3' });
  if (hyb.ok) {
    const g = String(def.group);
    if (/MLKEM/i.test(g)) {
      return { ...out, verdict: /^MLKEM/i.test(g) ? 'pq' : 'hybrid', note: `${g} was negotiated by the default handshake.` };
    }
    if (g === 'not reported') {
      // Node gives no name for PQ groups. The group is unnamed and the server accepts the hybrid, so the default
      // handshake used a PQ or hybrid group; which one is not known.
      out.group = 'PQ or hybrid group (name not reported by Node)';
      return { ...out, verdict: 'hybrid', note: 'The default handshake used a PQ or hybrid group; Node does not report which one.' };
    }
    return { ...out, verdict: 'hybrid-available',
      note: `The server accepts ${HYBRID}, but the default handshake used ${def.group}. The link is classical today; check for an explicit ecdhCurve/group setting.` };
  }
  if (/ALERT|HANDSHAKE_FAILURE|NO_SHARED|ILLEGAL_PARAMETER/i.test(String(hyb.error))) {
    return { ...out, verdict: 'classical-server',
      note: `Server rejected ${HYBRID} (${hyb.error}); the link uses classical key exchange (${def.group}). Ask the provider for its roadmap.` };
  }
  return { ...out, verdict: 'inconclusive',
    note: `The ${HYBRID} test did not complete (${hyb.error}); the default handshake used ${def.group}. Run it again before drawing a conclusion.` };
}

async function main() {
  const args = process.argv.slice(2);
  const opts = { showHosts: false, control: false, timeout: 8000, clientCapable: opensslAtLeast(3, 5) };
  const targets = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--show-hosts') opts.showHosts = true;
    else if (a === '--control') opts.control = true;
    else if (a === '--timeout') opts.timeout = +args[++i] || 8000;
    else if (a === '-h' || a === '--help') { console.log('usage: node outbound_check.cjs [--show-hosts] [--control] [--timeout MS] TARGET...\nTARGET: host | host:port | URL | env:VAR_NAME'); return; }
    else targets.push(a);
  }
  if (opts.control) targets.unshift('www.google.com');
  if (!targets.length) { console.error('error: give at least one target (host, host:port, URL or env:VAR_NAME)'); process.exit(2); }
  const results = [];
  for (const t of targets) results.push(await check(t, opts));
  console.log(JSON.stringify({
    tool: 'pqc-readiness/outbound_check.cjs',
    runtime: { node: process.version, openssl: process.versions.openssl, hybridCapable: opts.clientCapable,
      defaults: { minVersion: tls.DEFAULT_MIN_VERSION, maxVersion: tls.DEFAULT_MAX_VERSION, ecdhCurve: tls.DEFAULT_ECDH_CURVE } },
    results,
  }, null, 1));
}

main().catch((e) => { console.error('error:', e.message); process.exit(1); });
