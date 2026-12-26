const CLOUDFLARE_DOH = 'https://cloudflare-dns.com/dns-query';
const GOOGLE_DOH = 'https://dns.google/resolve';
const DOH_TIMEOUT_MS = 6000;
const MAX_SPF_LOOKUPS = 15;

export function cleanTxtData(raw) {
  const s = String(raw || '').trim();
  // DoH TXT records may be quoted and split into adjacent quoted segments: "part1" "part2"
  if (s.startsWith('"') && s.endsWith('"')) {
    const segments = [];
    const regex = /"((?:[^"\\]|\\.)*)"/g;
    let match;
    while ((match = regex.exec(s)) !== null) {
      segments.push(match[1].replace(/\\"/g, '"').replace(/\\\\/g, '\\'));
    }
    if (segments.length > 0) return segments.join('');
  }
  return s.replace(/^"|"$/g, '');
}

async function fetchDohEndpoint(baseUrl, name, type, timeoutMs = DOH_TIMEOUT_MS) {
  const url = `${baseUrl}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: 'GET',
      headers: { Accept: 'application/dns-json' },
      signal: controller.signal,
    });
    if (!res.ok) {
      return { ok: false, status: res.status, answers: [], error: `DoH HTTP ${res.status}` };
    }
    const json = await res.json();
    // DNS RCODE 0 = NOERROR, 3 = NXDOMAIN (valid DNS answer with 0 records)
    const answers = Array.isArray(json.Answer) ? json.Answer : [];
    return {
      ok: true,
      rcode: json.Status ?? 0,
      answers,
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      answers: [],
      error: err?.message || String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Queries Cloudflare DoH first, falling back to Google DoH on network/HTTP errors.
 */
export async function queryDoh(name, type, timeoutMs = DOH_TIMEOUT_MS) {
  const cf = await fetchDohEndpoint(CLOUDFLARE_DOH, name, type, timeoutMs);
  if (cf.ok) {
    return { ...cf, provider: 'cloudflare' };
  }
  const google = await fetchDohEndpoint(GOOGLE_DOH, name, type, timeoutMs);
  if (google.ok) {
    return { ...google, provider: 'google' };
  }
  return {
    ok: false,
    rcode: -1,
    answers: [],
    provider: 'none',
    error: `Cloudflare DoH failed (${cf.error}); Google DoH failed (${google.error})`,
  };
}

export async function queryTxtRecords(domain) {
  const res = await queryDoh(domain, 'TXT');
  const records = res.answers
    .filter((a) => a.type === 16 || a.type === 'TXT')
    .map((a) => cleanTxtData(a.data))
    .filter(Boolean);
  return { ...res, records };
}

export async function queryMxRecords(domain) {
  const res = await queryDoh(domain, 'MX');
  const records = res.answers
    .filter((a) => a.type === 15 || a.type === 'MX')
    .map((a) => {
      const parts = String(a.data || '').trim().split(/\s+/);
      const priority = parts.length >= 2 ? Number(parts[0]) : 0;
      const exchange = (parts.length >= 2 ? parts[1] : parts[0] || '').toLowerCase().replace(/\.+$/, '');
      return { priority: Number.isFinite(priority) ? priority : 0, exchange, raw: String(a.data || '').trim() };
    })
    .filter((m) => Boolean(m.exchange))
    .sort((a, b) => a.priority - b.priority);
  return { ...res, records };
}

export function extractSpfTargets(spfRecord) {
  const targets = [];
  const includeRe = /\binclude:([a-z0-9._-]+)/gi;
  let m;
  while ((m = includeRe.exec(spfRecord)) !== null) {
    targets.push({ directive: 'include', domain: m[1].toLowerCase().replace(/\.+$/, '') });
  }
  const redirectRe = /\bredirect=([a-z0-9._-]+)/gi;
  while ((m = redirectRe.exec(spfRecord)) !== null) {
    targets.push({ directive: 'redirect', domain: m[1].toLowerCase().replace(/\.+$/, '') });
  }
  return targets;
}

/**
 * Cycle-safe recursive SPF include:/redirect= expander.
 * Hard-capped at maxDepth (0..5) and MAX_SPF_LOOKUPS (15).
 */
export async function expandSpfRecursive(
  rootDomain,
  rootTxtRecords,
  {
    maxDepth = 3,
    maxLookups = MAX_SPF_LOOKUPS,
    queryTxtFn = queryTxtRecords,
  } = {},
) {
  const clampedDepth = Math.max(0, Math.min(5, Number.isInteger(maxDepth) ? maxDepth : 3));
  const clampedLookups = Math.max(1, Math.min(MAX_SPF_LOOKUPS, maxLookups));

  const visited = new Set([rootDomain.toLowerCase()]);
  const spfRecords = [];
  const includes = [];
  let lookups = 0;
  let cycleDetected = false;
  let maxDepthReached = false;
  let lookupCapReached = false;

  const rootSpfs = (rootTxtRecords || []).filter((r) => /^v=spf1\b/i.test(r.trim()));
  for (const spf of rootSpfs) {
    spfRecords.push({ domain: rootDomain.toLowerCase(), depth: 0, record: spf });
  }

  async function walk(record, depth) {
    const targets = extractSpfTargets(record);
    for (const target of targets) {
      includes.push({
        domain: target.domain,
        directive: target.directive,
        depth: depth + 1,
        rawToken: `${target.directive}${target.directive === 'include' ? ':' : '='}${target.domain}`,
      });

      if (visited.has(target.domain)) {
        cycleDetected = true;
        continue;
      }
      if (depth >= clampedDepth) {
        maxDepthReached = true;
        continue;
      }
      if (lookups >= clampedLookups) {
        lookupCapReached = true;
        continue;
      }

      visited.add(target.domain);
      lookups += 1;

      const childRes = await queryTxtFn(target.domain);
      const childSpfs = (childRes?.records || []).filter((r) => /^v=spf1\b/i.test(r.trim()));
      for (const childSpf of childSpfs) {
        spfRecords.push({ domain: target.domain, depth: depth + 1, record: childSpf });
        await walk(childSpf, depth + 1);
      }
    }
  }

  for (const spf of rootSpfs) {
    await walk(spf, 0);
  }

  return {
    rootSpfPresent: rootSpfs.length > 0,
    spfRecords,
    includes,
    lookups,
    maxDepth: clampedDepth,
    cycleDetected,
    maxDepthReached,
    lookupCapReached,
  };
}
