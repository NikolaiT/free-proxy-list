const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');
const { socks5sources, socks4sources, httpSources, httpsSources } = require('./proxySources.js');
const {
  downloadSource,
  getCurrentPublicIp,
  normalizeProxyLine,
  TIMEOUT,
  TEST_URL,
  CONCURRENCY,
  SAVE_INTERVAL,
  saveResults,
  saveUniqueIpResults,
  writeWorkingProxiesToFiles,
  convertSourceLine,
} = require('./helpers.js');
const { PROTOCOLS, testProxy, probeBatch } = require('./probe.js');

const { readFile } = fs.promises;

const TEST_HOST = new URL(TEST_URL).hostname;
const DAY_MS = 24 * 60 * 60 * 1000;
const FAILED_COOLDOWN_MS = 21 * DAY_MS;
const HEALTH_PRUNE_AGE_MS = 35 * DAY_MS;
const HEALTH_CACHE_PATH = path.join(__dirname, 'outputs', 'proxy_health.json');

function groupProxiesByType(dedupedProxies) {
  const proxiesByType = { socks5: [], socks4: [], http: [], https: [] };
  for (const obj of dedupedProxies) {
    if (proxiesByType[obj.type]) proxiesByType[obj.type].push(obj);
  }
  return proxiesByType;
}

// Compact cross-run failure backoff cache: { "host:port": [streak, nextCheckAt, lastSeenAt] }
function loadHealthCache() {
  try {
    return JSON.parse(fs.readFileSync(HEALTH_CACHE_PATH, 'utf8'));
  } catch (_) {
    return {};
  }
}

function saveHealthCache(health, now) {
  const pruned = {};
  for (const [hp, rec] of Object.entries(health)) {
    if (Array.isArray(rec) && now - (rec[2] || 0) <= HEALTH_PRUNE_AGE_MS) {
      pruned[hp] = rec;
    }
  }
  try {
    fs.mkdirSync(path.dirname(HEALTH_CACHE_PATH), { recursive: true });
    fs.writeFileSync(HEALTH_CACHE_PATH, JSON.stringify(pruned));
  } catch (_) {}
}

async function loadProxiesFromSource({ url, type }) {
  const proxies = [];
  const filePath = await downloadSource(url);
  if (!filePath) return { type, proxies, error: 'download failed' };

  let content;
  try {
    content = await readFile(filePath, 'utf8');
  } catch (readError) {
    return { type, proxies, error: readError.message };
  }

  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const conversion = convertSourceLine(lines[i], type, url);
    if (conversion.skip || conversion.error) continue;
    const norm = normalizeProxyLine(conversion.value, type);
    if (norm) proxies.push({ ...norm, source: url });
  }
  return { type, proxies };
}

async function loadAndNormalizeSources(sources) {
  const perSourceResults = await Promise.all(sources.map(loadProxiesFromSource));
  const dedupedMap = new Map();
  let combinedCount = 0;

  for (const { proxies } of perSourceResults) {
    combinedCount += proxies.length;
    for (let i = 0; i < proxies.length; i++) {
      const proxy = proxies[i];
      const existing = dedupedMap.get(proxy.normalized);
      if (!existing) {
        proxy.sourceCount = 1;
        dedupedMap.set(proxy.normalized, proxy);
      } else {
        existing.sourceCount += 1;
      }
    }
  }

  const dedupedProxies = Array.from(dedupedMap.values());
  return {
    combinedCount,
    dedupedProxies,
    proxiesByType: groupProxiesByType(dedupedProxies),
  };
}

function csvEscape(value) {
  if (value === undefined || value === null) return '';
  const stringValue = String(value);
  return /[",\n]/.test(stringValue) ? `"${stringValue.replace(/"/g, '""')}"` : stringValue;
}

async function exportAllProxiesCsv(dedupedProxies = null) {
  if (!dedupedProxies) {
    const allSources = [
      ...socks5sources.map((url) => ({ url, type: 'socks5' })),
      ...socks4sources.map((url) => ({ url, type: 'socks4' })),
      ...httpSources.map((url) => ({ url, type: 'http' })),
      ...httpsSources.map((url) => ({ url, type: 'https' })),
    ];
    ({ dedupedProxies } = await loadAndNormalizeSources(allSources));
  }

  const counts = { socks5: 0, socks4: 0, http: 0, https: 0 };
  const rows = ['host,port,protocol,source'];
  for (const proxy of dedupedProxies) {
    const { host, port, type, source } = proxy;
    if (counts[type] !== undefined) counts[type] += 1;
    rows.push([csvEscape(host), csvEscape(port), csvEscape(type), csvEscape(source || '')].join(','));
  }

  const outputPath = path.join(__dirname, 'all_proxies.csv');
  fs.writeFileSync(outputPath, rows.join('\n'), 'utf8');
  return { outputPath, total: dedupedProxies.length, counts };
}

async function detectProxies({ forceFull = false, probeRunner = null } = {}) {
  const outputDir = path.join(__dirname, 'outputs');
  const outputPath = path.join(outputDir, 'proxy_results.json');
  const startedAt = Date.now();

  const allSources = [
    ...socks5sources.map((url) => ({ url, type: 'socks5' })),
    ...socks4sources.map((url) => ({ url, type: 'socks4' })),
    ...httpSources.map((url) => ({ url, type: 'http' })),
    ...httpsSources.map((url) => ({ url, type: 'https' })),
  ];

  const { combinedCount, dedupedProxies, proxiesByType } = await loadAndNormalizeSources(allSources);
  const uniqueHp = new Set(dedupedProxies.map((p) => p.hostPort));
  const typeCounts = Object.entries(proxiesByType).map(([t, arr]) => `${t}: ${arr.length}`).join(' | ');
  console.log(`[proxy-list] Loaded ${dedupedProxies.length} unique entries (${uniqueHp.size} unique host:port) from ${allSources.length} sources (${combinedCount} raw, ${typeCounts})`);

  const now = Date.now();
  const health = loadHealthCache();
  // Touch lastSeenAt for every currently listed host:port so active entries stay tracked
  for (const hp of uniqueHp) {
    if (health[hp]) health[hp][2] = now;
  }

  const full = forceFull || process.env.FORCE_FULL_CHECK === '1' || process.argv.includes('--full');
  const toProbeByType = { socks5: [], socks4: [], http: [], https: [] };
  let skippedBackoff = 0;

  for (const type of PROTOCOLS) {
    const candidates = [];
    for (const candidate of proxiesByType[type] || []) {
      const rec = health[candidate.hostPort];
      if (!full && rec && rec[0] > 0 && now < rec[1]) {
        skippedBackoff++;
        continue;
      }
      candidates.push(candidate);
    }
    // Test previously working proxies first, then multi-source candidates, then
    // brand-new endpoints — surfaces healthy proxies earliest.
    candidates.sort((a, b) => {
      const aWork = health[a.hostPort]?.[0] === 0 ? 1 : 0;
      const bWork = health[b.hostPort]?.[0] === 0 ? 1 : 0;
      if (aWork !== bWork) return bWork - aWork;
      return (b.sourceCount || 1) - (a.sourceCount || 1);
    });
    toProbeByType[type] = candidates;
  }

  const toProbeTotal = PROTOCOLS.reduce((sum, t) => sum + toProbeByType[t].length, 0);
  if (skippedBackoff > 0) {
    console.log(`[proxy-list] Queued ${toProbeTotal} entries for probing (${skippedBackoff} skipped via backoff)`);
  }

  let probeOutcome;
  if (probeRunner) {
    probeOutcome = await probeRunner({
      proxiesByType: toProbeByType,
      testHost: TEST_HOST,
      concurrency: CONCURRENCY,
      timeout: TIMEOUT,
    });
    if (!probeOutcome) {
      console.log('[-] Remote proxy probing aborted. Keeping previous proxy lists.');
      return null;
    }
  } else {
    try {
      probeOutcome = await probeBatch({
        proxiesByType: toProbeByType,
        testHost: TEST_HOST,
        concurrency: CONCURRENCY,
        timeout: TIMEOUT,
        saveInterval: SAVE_INTERVAL,
        onSave: (partial) => {
          saveResults(partial, outputPath);
          saveUniqueIpResults(partial, outputDir);
        },
      });
    } catch (err) {
      console.log(`[-] Unable to probe proxies locally (${err.message}). Abort.`);
      return null;
    }
  }

  const results = probeOutcome.results;
  const workingHpRun = new Set(probeOutcome.workingHp || []);
  const testedHpRun = new Set(probeOutcome.testedHp || []);

  // Update cross-run health cache: working proxies stay eligible for the next
  // run; any failed proxy sits out for FAILED_COOLDOWN_MS (21 days).
  const finishNow = Date.now();
  for (const hp of workingHpRun) {
    health[hp] = [0, 0, finishNow];
  }
  for (const hp of testedHpRun) {
    if (workingHpRun.has(hp)) continue;
    const streak = (health[hp]?.[0] || 0) + 1;
    health[hp] = [streak, finishNow + FAILED_COOLDOWN_MS, finishNow];
  }
  saveHealthCache(health, finishNow);

  saveResults(results, outputPath);
  saveUniqueIpResults(results, outputDir);

  const allLatencies = [];
  const counts = {};
  let totalFailed = 0;
  for (const type of PROTOCOLS) {
    const w = results[type].working;
    counts[type] = w.length;
    totalFailed += results[type].failedCount;
    for (const entry of w) {
      if (entry.latencyMs) allLatencies.push(entry.latencyMs);
    }
  }
  const totalWorking = counts.socks5 + counts.socks4 + counts.http + counts.https;
  const sorted = allLatencies.slice().sort((a, b) => a - b);
  const avg = sorted.length ? (sorted.reduce((a, b) => a + b, 0) / sorted.length).toFixed(0) : '-';
  const med = sorted.length ? sorted[Math.floor(sorted.length / 2)] : '-';
  const totalSec = ((Date.now() - startedAt) / 1000).toFixed(1);

  console.log(`\n[proxy-list] Done in ${totalSec}s: ${testedHpRun.size} endpoints probed, ${totalWorking} working (${workingHpRun.size} unique host:port), ${totalFailed} failed`);
  console.log(`[proxy-list] http: ${counts.http} | https: ${counts.https} | socks5: ${counts.socks5} | socks4: ${counts.socks4}`);
  console.log(`[proxy-list] Latency: avg ${avg}ms, median ${med}ms, min ${sorted[0] || '-'}ms, max ${sorted[sorted.length - 1] || '-'}ms`);

  return { results, dedupedProxies };
}

// Lazy-loaded mmdb reader for IP-to-country lookups
let _locationReader = null;
let _location6Reader = null;
function getCountryCode(ip) {
  if (!_locationReader) {
    try {
      const mmdb = require('mmdb-lib');
      const locationPath = path.join(__dirname, '..', 'ip_api_data', 'ipapi_database', 'mmdb', 'location.mmdb');
      const location6Path = path.join(__dirname, '..', 'ip_api_data', 'ipapi_database', 'mmdb', 'location6.mmdb');
      if (fs.existsSync(locationPath)) _locationReader = new mmdb.Reader(fs.readFileSync(locationPath));
      if (fs.existsSync(location6Path)) _location6Reader = new mmdb.Reader(fs.readFileSync(location6Path));
    } catch (err) {
      console.error(`[proxy-list] Failed to load mmdb for country lookup: ${err.message}`);
      return null;
    }
  }
  try {
    const reader = ip.includes(':') ? _location6Reader : _locationReader;
    return reader ? (reader.get(ip)?.countryCode || null) : null;
  } catch {
    return null;
  }
}

function exportRankedProxiesForScrapeApi(results, verbose = true) {
  // scrapeapi.dev reads this as its proxy pool (src/config.js proxyPoolFile).
  const SCRAPEAPI_PROXY_FILE = path.join(__dirname, '..', 'scrapeapi.dev', 'data', 'ranked_proxies.json');
  const FREE_PROXY_LIST_FILE = path.join(__dirname, 'ranked_proxies.json');

  // Dedupe identical host:port across http/https so scrapeapi doesn't get twin entries
  const byKey = new Map();
  for (const type of ['http', 'https', 'socks5', 'socks4']) {
    for (const entry of results[type]?.working || []) {
      if (!entry.proxy || !entry.ip || !entry.latencyMs) continue;
      const parts = entry.proxy.match(/^(\w+):\/\/(.+):(\d+)$/);
      if (!parts) continue;
      const scheme = parts[1];
      const host = parts[2];
      const port = parseInt(parts[3], 10);
      const dedupeKey = `${scheme === 'https' ? 'http' : scheme}|${host}:${port}`;
      const existing = byKey.get(dedupeKey);
      if (!existing || entry.latencyMs < existing.latencyMs) {
        byKey.set(dedupeKey, {
          scheme,
          host,
          port,
          exitIp: entry.ip,
          exitCountry: getCountryCode(entry.ip),
          latencyMs: entry.latencyMs,
        });
      }
    }
  }

  const ranked = [...byKey.values()].sort((a, b) => a.latencyMs - b.latencyMs);
  const output = {
    generatedAt: new Date().toISOString(),
    count: ranked.length,
    proxies: ranked,
  };
  const payload = JSON.stringify(output, null, 2);

  try {
    fs.mkdirSync(path.dirname(SCRAPEAPI_PROXY_FILE), { recursive: true });
    fs.writeFileSync(SCRAPEAPI_PROXY_FILE, payload);
    if (verbose) console.log(`[proxy-list] Exported ${ranked.length} ranked proxies to ${SCRAPEAPI_PROXY_FILE}`);
  } catch (err) {
    console.error(`[proxy-list] Failed to write ranked proxies to scrapeapi: ${err.message}`);
  }

  try {
    fs.writeFileSync(FREE_PROXY_LIST_FILE, payload);
    if (verbose) console.log(`[proxy-list] Exported ${ranked.length} ranked proxies to ${FREE_PROXY_LIST_FILE}`);
  } catch (err) {
    console.error(`[proxy-list] Failed to write ranked proxies to free-proxy-list: ${err.message}`);
  }
}

async function updateFreeProxyList(opts = {}) {
  const outcome = await detectProxies(opts);
  if (!outcome) {
    return { status: 'UPDATE_WARNING', message: 'Proxy detection aborted — keeping previous proxy lists', error: null };
  }

  const { results, dedupedProxies } = outcome;
  writeWorkingProxiesToFiles(results);
  await exportAllProxiesCsv(dedupedProxies);
  exportRankedProxiesForScrapeApi(results);

  const totalWorking = PROTOCOLS
    .reduce((sum, type) => sum + ((results[type] && results[type].working.length) || 0), 0);

  if (opts.skipGitPush) {
    return { status: 'UPDATE_SUCCESS', message: `Free proxy list updated: ${totalWorking} working proxies (git push skipped)`, error: null };
  }

  try {
    const hasChanges = execSync('git status --porcelain', { cwd: __dirname, timeout: 15000 }).toString().trim().length > 0;
    if (hasChanges) {
      execSync('git add . && git commit -m "auto commit (I am lazy)" && git push origin main', {
        cwd: __dirname,
        stdio: 'inherit',
        timeout: 30000,
      });
      console.log('[proxy-list] Repository pushed successfully');
    } else {
      console.log('[proxy-list] No changes to commit');
    }
  } catch (err) {
    console.error('[proxy-list] Git push failed:', err.message);
    return { status: 'UPDATE_WARNING', message: `Free proxy list updated (${totalWorking} working proxies) but git push failed: ${err.message}`, error: null };
  }

  return { status: 'UPDATE_SUCCESS', message: `Free proxy list updated: ${totalWorking} working proxies`, error: null };
}

if (require.main === module) {
  (async () => {
    if (process.argv.includes('updateFreeProxyList')) {
      await updateFreeProxyList();
      process.exit(0);
    } else if (process.argv.includes('detectOnly')) {
      const outcome = await detectProxies();
      if (outcome) {
        writeWorkingProxiesToFiles(outcome.results);
        await exportAllProxiesCsv(outcome.dedupedProxies);
        exportRankedProxiesForScrapeApi(outcome.results);
      }
      process.exit(0);
    } else if (process.argv.includes('testProxy')) {
      const currentPublicIp = await getCurrentPublicIp();
      const tests = [
        'https://13.234.24.116:1080',
        'https://35.90.245.227:3128',
      ];
      for (const test of tests) {
        const norm = normalizeProxyLine(test);
        if (norm) console.log(test, await testProxy(norm, currentPublicIp));
      }
    }
  })();
}

module.exports = {
  updateFreeProxyList,
  detectProxies,
  exportAllProxiesCsv,
  exportRankedProxiesForScrapeApi,
};
