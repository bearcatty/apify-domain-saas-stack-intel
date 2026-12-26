import dns from 'node:dns/promises';
import net from 'node:net';

export const DEFAULT_USER_AGENT = 'DomainSaaSStackIntel/1.0 (+https://github.com/bearcatty/apify-domain-saas-stack-intel)';
export const DEFAULT_HTML_TIMEOUT_MS = 8000;
export const DEFAULT_HTML_MAX_BYTES = 512 * 1024;
const MAX_REDIRECTS = 5;

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
]);

export function isBlockedIpv4(ip) {
  const parts = String(ip || '').split('.').map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 Loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 Link-local & Cloud Metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 Benchmark
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 Multicast & 240.0.0.0/4 Reserved
  return false;
}

export function isBlockedIpv6(rawIp) {
  const ip = String(rawIp || '').toLowerCase().split('%')[0].replace(/^\[|\]$/g, '');
  if (!ip) return true;

  // Unspecified & loopback
  if (ip === '::' || ip === '::1') return true;
  if (/^(?:0+:){7}0*1?$/.test(ip)) return true;

  // IPv4-mapped IPv6 (dotted quad form: ::ffff:127.0.0.1 or 0:0:0:0:0:ffff:127.0.0.1)
  const v4MappedDotted = ip.match(/^(?:::ffff:|(?:0+:){5}ffff:)(\d+\.\d+\.\d+\.\d+)$/i);
  if (v4MappedDotted) {
    return isBlockedIpv4(v4MappedDotted[1]);
  }

  // IPv4-mapped IPv6 (hex form: ::ffff:7f00:1 or 0:0:0:0:0:ffff:a9fe:a9fe)
  const v4MappedHex = ip.match(/^(?:::ffff:|(?:0+:){5}ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (v4MappedHex) {
    const hi = parseInt(v4MappedHex[1], 16);
    const lo = parseInt(v4MappedHex[2], 16);
    const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    return isBlockedIpv4(ipv4);
  }

  // Unique Local Addresses (fc00::/7 -> fc00..fdff)
  if (/^f[cd][0-9a-f]{2}:/i.test(ip) || /^f[cd][0-9a-f]{0,2}$/i.test(ip)) return true;

  // Link-Local (fe80::/10 -> fe80..febf)
  if (/^fe[89ab][0-9a-f]:/i.test(ip)) return true;

  // Multicast (ff00::/8)
  if (/^ff[0-9a-f]{2}:/i.test(ip)) return true;

  // Discard / documentation / Teredo / 6to4 private ranges
  if (/^100::/.test(ip) || /^2001:0?db8:/i.test(ip)) return true;

  return false;
}

export function isBlockedIp(ip) {
  const cleaned = String(ip || '').replace(/^\[|\]$/g, '');
  const family = net.isIP(cleaned);
  if (family === 4) return isBlockedIpv4(cleaned);
  if (family === 6) return isBlockedIpv6(cleaned);
  return true;
}

export function isBlockedHostname(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!h) return true;
  if (BLOCKED_HOSTNAMES.has(h)) return true;
  if (
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h.endsWith('.localdomain') ||
    h.endsWith('.arpa')
  ) {
    return true;
  }
  return false;
}

/**
 * Normalizes a raw domain or URL input (e.g. "stripe.com", "https://www.stripe.com/pricing")
 * into a validated public domain + HTTPS URL, or returns an SSRF_BLOCKED error descriptor.
 */
export function parseTargetDomain(rawInput) {
  const s = String(rawInput || '').trim();
  if (!s) {
    return { ok: false, ssrfBlocked: true, error: 'SSRF_BLOCKED: Empty domain input' };
  }

  // Reject any explicit non-http(s) scheme (file://, ftp://, javascript:, data:, gopher://)
  const schemeMatch = s.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  let candidate = s;
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') {
      return {
        ok: false,
        ssrfBlocked: true,
        error: `SSRF_BLOCKED: Disallowed URL scheme '${scheme}:'`,
      };
    }
    if (!/^https?:\/\//i.test(s)) {
      return {
        ok: false,
        ssrfBlocked: true,
        error: 'SSRF_BLOCKED: Malformed URL scheme',
      };
    }
  } else {
    if (s.startsWith('/') || s.startsWith('\\')) {
      return { ok: false, ssrfBlocked: true, error: 'SSRF_BLOCKED: Relative path is not a valid domain' };
    }
    candidate = `https://${s}`;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, ssrfBlocked: true, error: 'SSRF_BLOCKED: Invalid URL or domain syntax' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, ssrfBlocked: true, error: `SSRF_BLOCKED: Disallowed protocol '${parsed.protocol}'` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, ssrfBlocked: true, error: 'SSRF_BLOCKED: Embedded URL credentials are not allowed' };
  }

  const rawHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!rawHost) {
    return { ok: false, ssrfBlocked: true, error: 'SSRF_BLOCKED: Missing hostname' };
  }

  // Block raw IPs (private/loopback/metadata immediately; also non-domain raw IPs have no company DNS SaaS)
  if (net.isIP(rawHost) !== 0) {
    if (isBlockedIp(rawHost)) {
      return { ok: false, ssrfBlocked: true, error: `SSRF_BLOCKED: Blocked IP address '${rawHost}'` };
    }
    return { ok: false, ssrfBlocked: true, error: `SSRF_BLOCKED: Raw IP address '${rawHost}' is not a public domain` };
  }

  if (isBlockedHostname(rawHost)) {
    return { ok: false, ssrfBlocked: true, error: `SSRF_BLOCKED: Blocked internal hostname '${rawHost}'` };
  }

  // Must look like a valid public hostname with a dot and valid DNS label characters
  if (!rawHost.includes('.') || !/^[a-z0-9.-]+$/.test(rawHost) || rawHost.includes('..')) {
    return { ok: false, ssrfBlocked: true, error: `SSRF_BLOCKED: Invalid domain hostname '${rawHost}'` };
  }

  // Strip leading www. for root DNS SaaS enrichment
  const dnsDomain = rawHost.startsWith('www.') && rawHost.split('.').length >= 3
    ? rawHost.slice(4)
    : rawHost;

  const htmlUrl = `https://${rawHost}/`;

  return {
    ok: true,
    ssrfBlocked: false,
    domain: dnsDomain,
    hostname: rawHost,
    htmlUrl,
    error: null,
  };
}

export async function assertSafePublicUrl(urlString) {
  let u;
  try {
    u = new URL(urlString);
  } catch {
    throw new Error('SSRF_BLOCKED: Invalid URL');
  }

  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error(`SSRF_BLOCKED: Disallowed scheme '${u.protocol}'`);
  }
  if (u.username || u.password) {
    throw new Error('SSRF_BLOCKED: Embedded URL credentials are not allowed');
  }

  const hostname = u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!hostname) {
    throw new Error('SSRF_BLOCKED: Missing hostname');
  }

  if (isBlockedHostname(hostname)) {
    throw new Error(`SSRF_BLOCKED: Blocked internal hostname '${hostname}'`);
  }

  if (net.isIP(hostname) !== 0) {
    if (isBlockedIp(hostname)) {
      throw new Error(`SSRF_BLOCKED: Blocked IP address '${hostname}'`);
    }
    return u.toString();
  }

  let addresses;
  try {
    addresses = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch (err) {
    throw new Error(`DNS_LOOKUP_FAILED: Could not resolve '${hostname}' (${err?.code || err?.message || err})`);
  }

  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw new Error(`DNS_LOOKUP_FAILED: No DNS records for '${hostname}'`);
  }

  for (const entry of addresses) {
    if (isBlockedIp(entry.address)) {
      throw new Error(`SSRF_BLOCKED: Hostname '${hostname}' resolved to blocked IP '${entry.address}'`);
    }
  }

  return u.toString();
}

export async function safePassiveFetch(
  url,
  {
    timeoutMs = DEFAULT_HTML_TIMEOUT_MS,
    maxBytes = DEFAULT_HTML_MAX_BYTES,
    userAgent = DEFAULT_USER_AGENT,
  } = {},
) {
  let currentUrl = url;
  const startTime = Date.now();

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    try {
      await assertSafePublicUrl(currentUrl);
    } catch (err) {
      const msg = err?.message || String(err);
      return {
        ok: false,
        status: 0,
        finalUrl: currentUrl,
        headers: {},
        body: '',
        ssrfBlocked: msg.startsWith('SSRF_BLOCKED'),
        timedOut: false,
        error: msg,
      };
    }

    const elapsed = Date.now() - startTime;
    const remainingMs = Math.max(500, timeoutMs - elapsed);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), remainingMs);

    try {
      const res = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'User-Agent': userAgent,
          Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
        },
        signal: controller.signal,
      });

      if ([301, 302, 303, 307, 308].includes(res.status)) {
        const location = res.headers.get('location');
        try {
          if (res.body) await res.body.cancel();
        } catch {
          // ignore
        }
        if (!location) {
          return {
            ok: false,
            status: res.status,
            finalUrl: currentUrl,
            headers: {},
            body: '',
            ssrfBlocked: false,
            timedOut: false,
            error: `HTTP ${res.status} redirect without Location header`,
          };
        }
        if (hop === MAX_REDIRECTS) {
          return {
            ok: false,
            status: res.status,
            finalUrl: currentUrl,
            headers: {},
            body: '',
            ssrfBlocked: false,
            timedOut: false,
            error: `Too many redirects (exceeded max ${MAX_REDIRECTS})`,
          };
        }
        currentUrl = new URL(location, currentUrl).toString();
        continue;
      }

      let body = '';
      if (res.body) {
        const reader = res.body.getReader();
        const chunks = [];
        let total = 0;
        while (total < maxBytes) {
          const { done, value } = await reader.read();
          if (done) break;
          chunks.push(value);
          total += value.byteLength;
        }
        try {
          await reader.cancel();
        } catch {
          // ignore cancel errors
        }
        const merged = new Uint8Array(Math.min(total, maxBytes));
        let offset = 0;
        for (const chunk of chunks) {
          const take = Math.min(chunk.byteLength, merged.byteLength - offset);
          if (take <= 0) break;
          merged.set(chunk.subarray(0, take), offset);
          offset += take;
        }
        body = new TextDecoder('utf-8', { fatal: false }).decode(merged);
      }

      const headers = {};
      for (const [k, v] of res.headers.entries()) {
        headers[k.toLowerCase()] = v;
      }

      return {
        ok: res.ok,
        status: res.status,
        finalUrl: currentUrl,
        headers,
        body,
        ssrfBlocked: false,
        timedOut: false,
        error: null,
      };
    } catch (err) {
      const isAbort = err?.name === 'AbortError' || /abort/i.test(String(err?.message || ''));
      return {
        ok: false,
        status: 0,
        finalUrl: currentUrl,
        headers: {},
        body: '',
        ssrfBlocked: false,
        timedOut: isAbort,
        error: isAbort ? `HTML fetch timed out after ${timeoutMs}ms` : (err?.message || String(err)),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    ok: false,
    status: 0,
    finalUrl: currentUrl,
    headers: {},
    body: '',
    ssrfBlocked: false,
    timedOut: false,
    error: `Too many redirects (exceeded max ${MAX_REDIRECTS})`,
  };
}
