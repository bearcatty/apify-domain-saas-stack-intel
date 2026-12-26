import {
  EMAIL_PROVIDER_RULES,
  EMAIL_SECURITY_GATEWAY_RULES,
  SAAS_FINGERPRINTS,
} from './fingerprints.js';
import { expandSpfRecursive, queryMxRecords, queryTxtRecords } from './doh.js';
import {
  DEFAULT_HTML_MAX_BYTES,
  DEFAULT_HTML_TIMEOUT_MS,
  parseTargetDomain,
  safePassiveFetch,
} from './ssrf.js';

const SOURCE_PRIORITY = {
  dns_txt: 1,
  dns_mx: 2,
  dns_spf: 3,
  dns_dmarc: 4,
  http_header: 5,
  html: 6,
};

function trimEvidence(str, maxLen = 180) {
  const clean = String(str || '').replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, maxLen - 3)}...`;
}

function classifyMxGateways(mxRecords) {
  let emailProvider = null;
  let emailSecurityGateway = null;

  for (const mx of mxRecords) {
    if (!emailSecurityGateway) {
      for (const rule of EMAIL_SECURITY_GATEWAY_RULES) {
        if (rule.pattern.test(mx.exchange)) {
          emailSecurityGateway = {
            name: rule.name,
            exchange: mx.exchange,
            priority: mx.priority,
          };
          break;
        }
      }
    }
    if (!emailProvider) {
      for (const rule of EMAIL_PROVIDER_RULES) {
        if (rule.pattern.test(mx.exchange)) {
          emailProvider = {
            name: rule.name,
            exchange: mx.exchange,
            priority: mx.priority,
          };
          break;
        }
      }
    }
  }

  return { emailProvider, emailSecurityGateway };
}

function detectWafFromHtmlResponse(htmlRes) {
  if (!htmlRes) return false;
  if ([403, 429, 503].includes(htmlRes.status)) return true;
  const h = htmlRes.headers || {};
  const bodySample = String(htmlRes.body || '').slice(0, 4000);
  if (h['cf-mitigated'] === 'challenge') return true;
  if (/attention required! \| cloudflare|cf-browser-verification|just a moment\.\.\./i.test(bodySample)) {
    return true;
  }
  if (/access denied.*akamai|datadome|perimeterx|incapsula/i.test(bodySample)) {
    return true;
  }
  return false;
}

function parseDmarcPolicy(dmarcRecords) {
  const rec = (dmarcRecords || []).find((r) => /^v=DMARC1\b/i.test(r.trim()));
  if (!rec) return { present: false, policy: null, record: null };
  const pMatch = rec.match(/\bp=([a-z]+)/i);
  return {
    present: true,
    policy: pMatch ? pMatch[1].toLowerCase() : null,
    record: trimEvidence(rec, 200),
  };
}

export function matchFingerprints({ txtRecords = [], spfRecords = [], mxRecords = [], headers = {}, htmlBody = '' }) {
  const detectedMap = new Map();

  function recordDetection(fp, source, confidence, evidence) {
    const existing = detectedMap.get(fp.name);
    if (!existing || SOURCE_PRIORITY[source] < SOURCE_PRIORITY[existing.source]) {
      detectedMap.set(fp.name, {
        name: fp.name,
        category: fp.category,
        confidence,
        source,
        evidence: trimEvidence(evidence),
      });
    }
  }

  for (const fp of SAAS_FINGERPRINTS) {
    // 1. Root TXT records (highest precision; trimmed for `^` prefix anchors)
    if (fp.txt && txtRecords.length > 0) {
      for (const rawTxt of txtRecords) {
        const txt = String(rawTxt || '').trim();
        const hit = fp.txt.find((re) => re.test(txt));
        if (hit) {
          recordDetection(fp, 'dns_txt', fp.txtConfidence || 'high', txt);
          break;
        }
      }
    }

    // 2. MX records
    if (fp.mx && mxRecords.length > 0) {
      for (const mx of mxRecords) {
        const hit = fp.mx.find((re) => re.test(mx.exchange));
        if (hit) {
          recordDetection(fp, 'dns_mx', 'high', `${mx.priority} ${mx.exchange}`);
          break;
        }
      }
    }

    // 3. Recursive SPF records (root + expanded includes)
    if (fp.spf && spfRecords.length > 0) {
      for (const entry of spfRecords) {
        const hit = fp.spf.find((re) => re.test(entry.record));
        if (hit) {
          const matchedToken = entry.record.match(hit)?.[0] || entry.record;
          const prefix = entry.depth > 0 ? `[via ${entry.domain}] ` : '';
          recordDetection(fp, 'dns_spf', 'high', `${prefix}${matchedToken}`);
          break;
        }
      }
    }

    // 4. HTTP headers (Layer-1)
    if (fp.header && headers && Object.keys(headers).length > 0) {
      for (const hRule of fp.header) {
        const val = headers[hRule.name.toLowerCase()];
        if (val && hRule.pattern.test(val)) {
          recordDetection(fp, 'http_header', 'high', `${hRule.name}: ${val}`);
          break;
        }
      }
    }

    // 5. Passive HTML body snippets (Layer-1)
    if (fp.html && htmlBody) {
      for (const re of fp.html) {
        const m = htmlBody.match(re);
        if (m) {
          recordDetection(fp, 'html', 'medium', m[0]);
          break;
        }
      }
    }
  }

  return Array.from(detectedMap.values()).sort((a, b) => {
    const pDiff = (SOURCE_PRIORITY[a.source] || 99) - (SOURCE_PRIORITY[b.source] || 99);
    if (pDiff !== 0) return pDiff;
    return a.name.localeCompare(b.name);
  });
}

export async function enrichSingleDomain(rawInput, options = {}) {
  const includeHtmlScan = options.includeHtmlScan !== false;
  const maxSpfDepth = options.maxSpfDepth ?? 3;
  const htmlTimeoutMs = options.htmlTimeoutMs ?? DEFAULT_HTML_TIMEOUT_MS;
  const htmlMaxBytes = options.htmlMaxBytes ?? DEFAULT_HTML_MAX_BYTES;

  const parsed = parseTargetDomain(rawInput);
  if (!parsed.ok) {
    return {
      input: rawInput,
      domain: null,
      enriched: false,
      ssrfBlocked: true,
      saasCount: 0,
      aiSignals: [],
      emailProvider: null,
      emailSecurityGateway: null,
      saasStack: [],
      saasByCategory: {},
      dnsSummary: null,
      htmlStatus: 0,
      wafDetected: false,
      htmlLayerStatus: 'ssrf_blocked',
      error: parsed.error,
      enrichedAt: new Date().toISOString(),
    };
  }

  const { domain, htmlUrl } = parsed;

  // Run Layer-2 DoH queries + optional Layer-1 HTML scan in parallel
  const [txtRes, mxRes, dmarcRes, htmlRes] = await Promise.all([
    queryTxtRecords(domain),
    queryMxRecords(domain),
    queryTxtRecords(`_dmarc.${domain}`),
    includeHtmlScan
      ? safePassiveFetch(htmlUrl, { timeoutMs: htmlTimeoutMs, maxBytes: htmlMaxBytes })
      : Promise.resolve(null),
  ]);

  // If HTML fetch hit an SSRF block (e.g., DNS rebinding / hostname resolving to private IP or redirect to metadata),
  // block immediately and discard any HTML data.
  if (htmlRes && htmlRes.ssrfBlocked) {
    return {
      input: rawInput,
      domain,
      enriched: false,
      ssrfBlocked: true,
      saasCount: 0,
      aiSignals: [],
      emailProvider: null,
      emailSecurityGateway: null,
      saasStack: [],
      saasByCategory: {},
      dnsSummary: null,
      htmlStatus: 0,
      wafDetected: false,
      htmlLayerStatus: 'ssrf_blocked',
      error: htmlRes.error,
      enrichedAt: new Date().toISOString(),
    };
  }

  // Recursive SPF expansion (cycle-safe, depth & lookup capped)
  const spfExpanded = await expandSpfRecursive(domain, txtRes.records, { maxDepth: maxSpfDepth });

  const dmarcInfo = parseDmarcPolicy(dmarcRes.records);
  const { emailProvider, emailSecurityGateway } = classifyMxGateways(mxRes.records);

  // Graceful Layer-1 HTML status classification
  let htmlStatus = 0;
  let wafDetected = false;
  let htmlLayerStatus = 'skipped';
  let htmlHeaders = {};
  let htmlBody = '';

  if (includeHtmlScan && htmlRes) {
    htmlStatus = htmlRes.status || 0;
    wafDetected = detectWafFromHtmlResponse(htmlRes);
    htmlHeaders = htmlRes.headers || {};

    if (wafDetected) {
      htmlLayerStatus = 'waf_blocked';
      // Still inspect safe CDN headers (e.g., Cloudflare/Fastly) even on 403, but ignore challenge body
      htmlBody = '';
    } else if (htmlRes.timedOut) {
      htmlLayerStatus = 'timeout';
    } else if (htmlRes.ok) {
      htmlLayerStatus = 'ok';
      htmlBody = htmlRes.body || '';
    } else if (htmlStatus > 0) {
      htmlLayerStatus = `http_${htmlStatus}`;
      htmlBody = '';
    } else {
      htmlLayerStatus = 'error';
    }
  }

  const saasStack = matchFingerprints({
    txtRecords: txtRes.records,
    spfRecords: spfExpanded.spfRecords,
    mxRecords: mxRes.records,
    headers: htmlHeaders,
    htmlBody,
  });

  const aiSignals = saasStack
    .filter((item) => item.category === 'AI & LLM')
    .map((item) => item.name);

  const saasByCategory = {};
  for (const item of saasStack) {
    saasByCategory[item.category] = (saasByCategory[item.category] || 0) + 1;
  }

  const dnsSucceeded = txtRes.ok || mxRes.ok || dmarcRes.ok;
  const htmlSucceeded = htmlLayerStatus === 'ok';
  const enriched = dnsSucceeded || htmlSucceeded;

  return {
    input: rawInput,
    domain,
    enriched,
    ssrfBlocked: false,
    saasCount: saasStack.length,
    aiSignals,
    emailProvider: emailProvider ? emailProvider.name : null,
    emailSecurityGateway: emailSecurityGateway ? emailSecurityGateway.name : null,
    mxClassification: {
      emailProvider,
      emailSecurityGateway,
      mxCount: mxRes.records.length,
    },
    saasStack,
    saasByCategory,
    dnsSummary: {
      dohProvider: txtRes.provider !== 'none' ? txtRes.provider : mxRes.provider,
      txtRecordCount: txtRes.records.length,
      mxRecordCount: mxRes.records.length,
      dmarcPresent: dmarcInfo.present,
      dmarcPolicy: dmarcInfo.policy,
      spfRootPresent: spfExpanded.rootSpfPresent,
      spfExpandedLookups: spfExpanded.lookups,
      spfIncludedDomains: [...new Set(spfExpanded.includes.map((i) => i.domain))],
      spfCycleDetected: spfExpanded.cycleDetected,
    },
    htmlStatus,
    wafDetected,
    htmlLayerStatus,
    error: enriched ? null : (txtRes.error || htmlRes?.error || 'Both DNS and HTML enrichment failed'),
    enrichedAt: new Date().toISOString(),
  };
}

export async function enrichDomains(domains, options = {}) {
  const list = Array.isArray(domains) ? domains.slice(0, 500) : [];
  const concurrency = Math.max(1, Math.min(10, Number(options.concurrency) || 5));
  const results = new Array(list.length);
  let cursor = 0;

  async function worker() {
    while (cursor < list.length) {
      const idx = cursor;
      cursor += 1;
      results[idx] = await enrichSingleDomain(list[idx], options);
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, list.length) }, () => worker()));
  return results;
}
