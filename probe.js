'use strict';

// Standalone, zero-dependency proxy prober (Node 16+).
// Can be required by detectProxies.js for local runs or piped JSON on stdin
// when executed on remote workers over SSH.
const net = require('net');
const tls = require('tls');
const dns = require('dns');
const { once } = require('events');

const DEFAULT_TEST_HOST = 'icanhazip.com';
const DEFAULT_TIMEOUT = 9000;
const DEFAULT_CONCURRENCY = 300;
const TCP_CONNECT_TIMEOUT = 2800;
const HANDSHAKE_TIMEOUT = 5000;
const MAX_CONNECT_REPLY_BYTES = 4096;
const MAX_HTTP_RESPONSE_BYTES = 2048;
const PORT_443 = Buffer.from([0x01, 0xbb]);
const PROTOCOLS = ['socks5', 'socks4', 'http', 'https'];
const TCP_DEAD_CODES = new Set(['ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH', 'ETIMEDOUT']);

// Resolves with what the peer sent once `complete(bytes)` holds.
function readReply(socket, complete) {
  return new Promise((resolve, reject) => {
    let bytes = Buffer.alloc(0);
    const onReadable = () => {
      for (let chunk; (chunk = socket.read()) !== null;) bytes = Buffer.concat([bytes, chunk]);
      if (complete(bytes)) settle();
    };
    const onClose = () => settle(new Error('Proxy closed the connection'));
    const settle = (err) => {
      socket.off('readable', onReadable).off('end', onClose).off('close', onClose);
      if (err) reject(err);
      else resolve(bytes);
    };
    socket.on('readable', onReadable).on('end', onClose).on('close', onClose);
  });
}

// VER REP RSV ATYP BND.ADDR BND.PORT, where ATYP gives the length of BND.ADDR.
function socks5ReplyComplete(b) {
  if (b.length >= 2 && b[1] !== 0) return true;
  if (b.length < 5) return false;
  return b.length >= 6 + (b[3] === 1 ? 4 : b[3] === 4 ? 16 : 1 + b[4]);
}

// Direct TLS GET to testHost (bound to localAddress when set) — works on Node 16+
// without fetch/AbortSignal.timeout and bypasses VPN default routes when pinned.
async function fetchDirectPublicIp({ testHost = DEFAULT_TEST_HOST, testHostIp = null, localAddress = null, timeout = 7000 } = {}) {
  const hostIp = testHostIp || (await dns.promises.lookup(testHost, { family: 4 })).address;
  const connectOpts = { host: hostIp, port: 443, family: 4 };
  if (localAddress) connectOpts.localAddress = localAddress;

  const socket = net.connect(connectOpts);
  let secure;
  let fail;
  const failed = new Promise((_, reject) => { fail = reject; });
  const timer = setTimeout(() => fail(new Error('Direct public IP check timed out')), timeout);
  socket.on('error', (err) => fail(err));

  try {
    return await Promise.race([failed, (async () => {
      await once(socket, 'connect');
      secure = tls.connect({ socket, servername: testHost, rejectUnauthorized: true });
      secure.on('error', (err) => fail(err));
      await once(secure, 'secureConnect');
      secure.write(`GET / HTTP/1.0\r\nHost: ${testHost}\r\nAccept: */*\r\nConnection: close\r\n\r\n`);
      let response = '';
      for await (const chunk of secure) {
        response += chunk;
        const headerEnd = response.indexOf('\r\n\r\n');
        if (headerEnd !== -1) {
          if (!/^HTTP\/1\.[01] 200/.test(response)) throw new Error(`Unexpected HTTP status: ${response.split('\r\n', 1)[0].slice(0, 60)}`);
          const body = response.slice(headerEnd + 4);
          if (body.includes('\n') || body.length >= 64) break;
        }
        if (response.length >= MAX_HTTP_RESPONSE_BYTES) break;
      }
      const headerEnd = response.indexOf('\r\n\r\n');
      if (headerEnd < 0) throw new Error('No HTTP response');
      const ip = response.slice(headerEnd + 4).trim().split(/\s+/)[0];
      if (!net.isIP(ip)) throw new Error(`Invalid IP format received: ${ip}`);
      return ip;
    })()]);
  } finally {
    clearTimeout(timer);
    socket.destroy();
    if (secure) secure.destroy();
  }
}

// HTTP/HTTPS proxies get CONNECT :443; SOCKS proxies get testHostIp directly.
async function openTunnel(socket, type, testHost, testHostIp) {
  if (type === 'http' || type === 'https') {
    socket.write(`CONNECT ${testHost}:443 HTTP/1.1\r\nHost: ${testHost}:443\r\n\r\n`);
    // Fail fast as soon as the first 12 bytes (or status line) are not HTTP 2xx,
    // avoiding kilobytes of error headers/HTML from non-CONNECT servers.
    const reply = await readReply(socket, (b) => {
      if (b.length >= 12 && !/^HTTP\/1\.[01] 2\d\d/.test(b.subarray(0, 12).toString('latin1'))) return true;
      const eol = b.indexOf('\r\n');
      if (eol !== -1 && !/^HTTP\/1\.[01] 2\d\d/.test(b.subarray(0, eol).toString('latin1'))) return true;
      return b.includes('\r\n\r\n') || b.length >= MAX_CONNECT_REPLY_BYTES;
    });
    const status = reply.toString('latin1').split('\r\n', 1)[0];
    if (!/^HTTP\/1\.[01] 2\d\d/.test(status)) throw new Error(`Proxy CONNECT failed: ${status.substring(0, 80)}`);
    return;
  }
  const address = Buffer.from(testHostIp.split('.').map(Number));
  if (type === 'socks4') {
    socket.write(Buffer.concat([Buffer.from([4, 1]), PORT_443, address, Buffer.from([0])]));
    const reply = await readReply(socket, (b) => b.length >= 8 || (b.length >= 2 && b[1] !== 90));
    if (reply[1] !== 90) {
      const err = new Error(`SOCKS4 connect failed (reply ${reply[1]})`);
      if (reply[0] === 0x48 && reply[1] === 0x54) err.spokeHttp = true;
      throw err;
    }
    return;
  }
  socket.write(Buffer.from([5, 1, 0]));
  const [version, method] = await readReply(socket, (b) => b.length >= 2);
  if (version !== 5 || method !== 0) {
    const err = new Error(`SOCKS5 proxy refused unauthenticated access (method ${method})`);
    if (version === 0x48 && method === 0x54) err.spokeHttp = true;
    throw err;
  }
  socket.write(Buffer.concat([Buffer.from([5, 1, 0, 1]), address, PORT_443]));
  const reply = await readReply(socket, socks5ReplyComplete);
  if (reply[1] !== 0) throw new Error(`SOCKS5 connect failed (reply ${reply[1]})`);
}

async function fetchThroughProxy({ type, host, port }, { testHost = DEFAULT_TEST_HOST, testHostIp, localAddress = null, timeout = DEFAULT_TIMEOUT }) {
  const connectOpts = { host, port: Number(port), family: 4 };
  if (localAddress) connectOpts.localAddress = localAddress;

  const socket = net.connect(connectOpts);
  let secure;
  let tcpConnected = false;
  let fail;
  const failed = new Promise((_, reject) => { fail = reject; });
  const tcpTimer = setTimeout(() => {
    const e = new Error('TCP connect timeout');
    e.tcpDead = true;
    fail(e);
  }, TCP_CONNECT_TIMEOUT);
  const handshakeTimer = setTimeout(() => fail(new Error('Handshake timeout')), HANDSHAKE_TIMEOUT);
  const totalTimer = setTimeout(() => fail(new Error('Timeout')), timeout);
  socket.on('error', (err) => {
    if (!tcpConnected || TCP_DEAD_CODES.has(err.code)) err.tcpDead = true;
    fail(err);
  });

  try {
    return await Promise.race([failed, (async () => {
      await once(socket, 'connect');
      tcpConnected = true;
      clearTimeout(tcpTimer);
      await openTunnel(socket, type, testHost, testHostIp);
      secure = tls.connect({ socket, servername: testHost, rejectUnauthorized: type.startsWith('socks') });
      secure.on('error', (err) => fail(err));
      await once(secure, 'secureConnect');
      clearTimeout(handshakeTimer);
      secure.write(`GET / HTTP/1.0\r\nHost: ${testHost}\r\nAccept: */*\r\nConnection: close\r\n\r\n`);
      let response = '';
      for await (const chunk of secure) {
        response += chunk;
        const headerEnd = response.indexOf('\r\n\r\n');
        if (headerEnd !== -1) {
          if (!/^HTTP\/1\.[01] 200/.test(response)) throw new Error(`Unexpected HTTP status: ${response.split('\r\n', 1)[0].slice(0, 60)}`);
          const body = response.slice(headerEnd + 4);
          if (body.includes('\n') || body.length >= 64) break;
        }
        if (response.length >= MAX_HTTP_RESPONSE_BYTES) break;
      }
      const headerEnd = response.indexOf('\r\n\r\n');
      if (headerEnd < 0) throw new Error('No HTTP response');
      return response.slice(headerEnd + 4).trim().split(/\s+/)[0];
    })()]);
  } finally {
    clearTimeout(tcpTimer);
    clearTimeout(handshakeTimer);
    clearTimeout(totalTimer);
    socket.destroy();
    if (secure) secure.destroy();
  }
}

async function testProxy(proxyObj, currentPublicIp, opts = {}) {
  const started = Date.now();
  const failure = (error, extra = {}) => ({ success: false, proxy: proxyObj.normalized, error: String(error).substring(0, 200), ...extra });
  try {
    const testHost = opts.testHost || DEFAULT_TEST_HOST;
    const testHostIp = opts.testHostIp || (await dns.promises.lookup(testHost, { family: 4 })).address;
    const ip = await fetchThroughProxy(proxyObj, { ...opts, testHost, testHostIp });
    if (ip === currentPublicIp) return failure('Proxy resolves to client IP, not a working proxy');
    if (!net.isIP(ip)) return failure(`Invalid IP format received: ${ip}`);
    return { success: true, ip, proxy: proxyObj.normalized, latencyMs: Date.now() - started };
  } catch (err) {
    return failure(err.message || err.code || 'Unknown error', {
      tcpDead: Boolean(err.tcpDead),
      spokeHttp: Boolean(err.spokeHttp),
    });
  }
}

function normalizeCandidate(item, type) {
  if (Array.isArray(item)) {
    const [host, port] = item;
    const hostPort = `${host}:${port}`;
    return { type, host, port: String(port), hostPort, normalized: `${type}://${hostPort}` };
  }
  const hostPort = item.hostPort || `${item.host}:${item.port}`;
  return {
    type,
    host: item.host,
    port: String(item.port),
    hostPort,
    normalized: item.normalized || `${type}://${hostPort}`,
  };
}

function getEmptyResults() {
  return {
    socks5: { working: [], failedCount: 0 },
    socks4: { working: [], failedCount: 0 },
    http: { working: [], failedCount: 0 },
    https: { working: [], failedCount: 0 },
  };
}

/**
 * Probe a batch of candidates across socks5, socks4, http, https using fixed
 * concurrency, skipping TCP-dead endpoints and reusing HTTP CONNECT results
 * for HTTPS on the same host:port.
 */
async function probeBatch({
  proxiesByType,
  testHost = DEFAULT_TEST_HOST,
  testHostIp = null,
  localAddress = null,
  strictLocalIp = false,
  concurrency = DEFAULT_CONCURRENCY,
  timeout = DEFAULT_TIMEOUT,
  saveInterval = 5000,
  onSave = null,
  logStream = process.stdout,
  label = '',
} = {}) {
  const resolvedTestHostIp = testHostIp || (await dns.promises.lookup(testHost, { family: 4 })).address;
  const currentPublicIp = await fetchDirectPublicIp({ testHost, testHostIp: resolvedTestHostIp, localAddress });
  if (strictLocalIp && localAddress && currentPublicIp !== localAddress) {
    throw new Error(`Egress IP mismatch before probing: got ${currentPublicIp}, expected ${localAddress}`);
  }

  const results = getEmptyResults();
  const deadTcpHp = new Set();
  const spokeHttpHp = new Set();
  const httpResultByHp = new Map();
  const workingHpRun = new Set();
  const testedHpRun = new Set();
  const prefix = label ? `[${label}] ` : '';
  const isTTY = Boolean(logStream && logStream.isTTY);
  const probeOpts = { testHost, testHostIp: resolvedTestHostIp, localAddress, timeout };

  for (const type of PROTOCOLS) {
    const rawList = (proxiesByType && proxiesByType[type]) || [];
    if (rawList.length === 0) continue;

    const currentResults = results[type];
    const workingSet = new Set();
    const proxiesToTest = [];
    let skippedDeadTcp = 0;
    let reusedHttp = 0;

    for (const raw of rawList) {
      const candidate = normalizeCandidate(raw, type);
      if (workingSet.has(candidate.normalized)) continue;
      const hp = candidate.hostPort;

      // `http` and `https` execute the exact same CONNECT :443 + TLS probe.
      if (type === 'https' && httpResultByHp.has(hp)) {
        reusedHttp++;
        const prev = httpResultByHp.get(hp);
        if (prev.success) {
          const entry = { ...prev, proxy: candidate.normalized };
          currentResults.working.push(entry);
          workingSet.add(entry.proxy);
        } else {
          currentResults.failedCount++;
        }
        continue;
      }

      if (deadTcpHp.has(hp) || (type === 'socks4' && spokeHttpHp.has(hp))) {
        skippedDeadTcp++;
        currentResults.failedCount++;
        continue;
      }

      proxiesToTest.push(candidate);
    }

    const total = proxiesToTest.length;
    const skipNote = [
      reusedHttp ? `${reusedHttp} reused-http` : '',
      skippedDeadTcp ? `${skippedDeadTcp} tcp-dead` : '',
    ].filter(Boolean).join(', ');

    if (total === 0) {
      logStream.write(`${prefix}[${type}] 0 tested | ${currentResults.working.length} working${skipNote ? ` (skipped: ${skipNote})` : ''}\n`);
      continue;
    }

    const startTime = Date.now();
    let index = 0;
    let finished = 0;
    let testedSinceSave = 0;
    const latencies = [];
    const workerCount = Math.min(concurrency, total);

    if (!isTTY) {
      logStream.write(`${prefix}[${type}] Testing ${total} proxies with ${workerCount} workers${skipNote ? ` (skipped: ${skipNote})` : ''}...\n`);
    }

    let lastPlainLog = Date.now();
    const progressInterval = setInterval(() => {
      const elapsed = ((Date.now() - startTime) / 1000).toFixed(0);
      const rate = (finished / Math.max(Number(elapsed), 1)).toFixed(1);
      const line = `${prefix}[${type}] ${finished}/${total} tested | ${currentResults.working.length} working | ${currentResults.failedCount} failed | ${rate}/s | ${elapsed}s`;
      if (isTTY) {
        logStream.write(`\r${line}`);
      } else if (Date.now() - lastPlainLog >= 30000) {
        lastPlainLog = Date.now();
        logStream.write(`${line}\n`);
      }
    }, 2000);

    const workers = Array.from({ length: workerCount }, async () => {
      while (true) {
        const currentIndex = index++;
        if (currentIndex >= total) break;

        const proxyObj = proxiesToTest[currentIndex];
        const hp = proxyObj.hostPort;
        testedHpRun.add(hp);
        try {
          const result = await testProxy(proxyObj, currentPublicIp, probeOpts);
          if (result.success) {
            if (!workingSet.has(result.proxy)) {
              currentResults.working.push(result);
              workingSet.add(result.proxy);
            }
            workingHpRun.add(hp);
            if (result.latencyMs) latencies.push(result.latencyMs);
          } else {
            currentResults.failedCount++;
            if (result.tcpDead) deadTcpHp.add(hp);
            if (result.spokeHttp) spokeHttpHp.add(hp);
          }
          if (type === 'http') httpResultByHp.set(hp, result);
        } catch (_) {
          currentResults.failedCount++;
        } finally {
          finished++;
          testedSinceSave++;
          if (onSave && testedSinceSave >= saveInterval) {
            testedSinceSave = 0;
            try { onSave(results); } catch (_) {}
          }
        }
      }
    });

    await Promise.all(workers);
    clearInterval(progressInterval);
    if (onSave) {
      try { onSave(results); } catch (_) {}
    }

    const sorted = latencies.slice().sort((a, b) => a - b);
    const avg = sorted.length ? (sorted.reduce((a, b) => a + b, 0) / sorted.length).toFixed(0) : '-';
    const med = sorted.length ? sorted[Math.floor(sorted.length / 2)] : '-';
    const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);
    logStream.write(
      `${isTTY ? '\r' : ''}${prefix}[${type}] ${finished}/${total} tested | ${currentResults.working.length} working | `
      + `${currentResults.failedCount} failed | ${elapsed}s | avg ${avg}ms med ${med}ms`
      + `${skipNote ? ` | skipped: ${skipNote}` : ''}\n`,
    );
  }

  // Catch mid-run network loss or VPN firewall interception before the caller
  // records false dead-proxy backoffs.
  if (strictLocalIp || (testedHpRun.size >= 200 && workingHpRun.size === 0)) {
    const postIp = await fetchDirectPublicIp({ testHost, testHostIp: resolvedTestHostIp, localAddress });
    if (strictLocalIp && localAddress && postIp !== localAddress) {
      throw new Error(`Egress IP mismatch after probing: got ${postIp}, expected ${localAddress}`);
    }
  }

  return {
    publicIp: currentPublicIp,
    results,
    workingHp: [...workingHpRun],
    testedHp: [...testedHpRun],
    deadTcpHp: [...deadTcpHp],
  };
}

const isBenignSocketErr = (err) => Boolean(err && typeof err === 'object' && (
  err.code === 'ECONNRESET'
  || err.code === 'EPIPE'
  || (err.message && (
    err.message.includes('Client network socket disconnected before secure TLS connection was established')
    || err.message.includes('socket hang up')
    || err.message.includes('read ECONNRESET')
  ))
));

if (require.main === module) {
  process.on('uncaughtException', (err) => {
    if (!isBenignSocketErr(err)) throw err;
  });
  process.on('unhandledRejection', (reason) => {
    if (!isBenignSocketErr(reason)) throw reason;
  });

  (async () => {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    const payload = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const outcome = await probeBatch({ ...payload, logStream: process.stderr });
    await new Promise((resolve, reject) => {
      process.stdout.write(JSON.stringify(outcome), (err) => (err ? reject(err) : resolve()));
    });
    process.exit(0);
  })().catch((err) => {
    process.stderr.write(`Worker error: ${err && err.message ? err.message : String(err)}\n`, () => process.exit(1));
  });
}

module.exports = {
  PROTOCOLS,
  DEFAULT_TEST_HOST,
  DEFAULT_TIMEOUT,
  DEFAULT_CONCURRENCY,
  fetchDirectPublicIp,
  fetchThroughProxy,
  testProxy,
  probeBatch,
  getEmptyResults,
};
