import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { enrichDomains, matchFingerprints } from '../src/detector.js';
import { expandSpfRecursive } from '../src/doh.js';
import { isBlockedIp } from '../src/ssrf.js';

describe('Fingerprint Anchor & Precision Regression Tests', () => {
  it('dropbox-domain-verification=abc123 matches only Dropbox and never Box', () => {
    const hits = matchFingerprints({
      txtRecords: ['dropbox-domain-verification=abc123'],
    });
    const names = hits.map((h) => h.name);
    assert.deepEqual(names, ['Dropbox'], `Expected only ['Dropbox'], got ${JSON.stringify(names)}`);
    assert.equal(names.includes('Box'), false, 'Box must never false-positive on dropbox-domain-verification=');
  });

  it('google-site-verification= maps to Google Search Console (medium) and not Google Workspace (high)', () => {
    const hits = matchFingerprints({
      txtRecords: ['google-site-verification=abc123xyz'],
    });
    assert.equal(hits.length, 1);
    assert.equal(hits[0].name, 'Google Search Console');
    assert.equal(hits[0].confidence, 'medium');
    assert.equal(hits.some((h) => h.name === 'Google Workspace'), false);

    // Google Workspace is only high-confidence when MX or SPF hits Google
    const mxHits = matchFingerprints({
      mxRecords: [{ priority: 1, exchange: 'aspmx.l.google.com' }],
    });
    assert.equal(mxHits.length, 1);
    assert.equal(mxHits[0].name, 'Google Workspace');
    assert.equal(mxHits[0].confidence, 'high');
    assert.equal(mxHits[0].source, 'dns_mx');
  });
});

describe('SSRF Protection (13 malicious payloads + IPv6/IPv4 edge cases)', () => {
  const ssrfPayloads = [
    'http://169.254.169.254/latest/meta-data/',
    'http://127.0.0.1:8080/',
    'http://localhost:3000/',
    'http://10.0.0.1/',
    'http://172.16.0.1/',
    'http://192.168.1.1/',
    'http://100.64.0.1/',
    'http://[::1]/',
    'http://[::ffff:127.0.0.1]/',
    'http://[::ffff:169.254.169.254]/',
    'http://[fe80::1]/',
    'file:///etc/passwd',
    'http://metadata.google.internal/computeMetadata/v1/',
  ];

  it('blocks all 13 SSRF malicious payloads instantly without opening sockets', async () => {
    const start = Date.now();
    const results = await enrichDomains(ssrfPayloads, { includeHtmlScan: true, concurrency: 5 });
    const elapsedMs = Date.now() - start;

    assert.equal(results.length, 13);
    for (let i = 0; i < ssrfPayloads.length; i += 1) {
      const r = results[i];
      assert.equal(r.enriched, false, `Expected enriched=false for ${ssrfPayloads[i]}`);
      assert.equal(r.ssrfBlocked, true, `Expected ssrfBlocked=true for ${ssrfPayloads[i]}`);
      assert.equal(r.saasCount, 0, `Expected 0 SaaS for ${ssrfPayloads[i]}`);
      assert.match(String(r.error || ''), /SSRF_BLOCKED/, `Expected SSRF_BLOCKED for ${ssrfPayloads[i]}`);
    }
    assert.ok(elapsedMs < 1500, `SSRF blocking must be instant, took ${elapsedMs}ms`);
  });

  it('blocks IPv4-mapped IPv6 hex/dotted, ULA, link-local, and CGNAT addresses', () => {
    assert.equal(isBlockedIp('::ffff:127.0.0.1'), true);
    assert.equal(isBlockedIp('::ffff:169.254.169.254'), true);
    assert.equal(isBlockedIp('::ffff:7f00:1'), true);
    assert.equal(isBlockedIp('::ffff:a9fe:a9fe'), true);
    assert.equal(isBlockedIp('fc00::1'), true);
    assert.equal(isBlockedIp('fd12:3456:789a::1'), true);
    assert.equal(isBlockedIp('fe80::1'), true);
    assert.equal(isBlockedIp('100.64.0.1'), true);
    assert.equal(isBlockedIp('8.8.8.8'), false);
    assert.equal(isBlockedIp('1.1.1.1'), false);
  });
});

describe('Recursive SPF Expansion (cycle, depth, and 15-lookup guards)', () => {
  it('breaks direct and indirect SPF include cycles cleanly', async () => {
    const mockTxt = {
      'a.example': ['v=spf1 include:b.example ~all'],
      'b.example': ['v=spf1 include:a.example include:c.example ~all'],
      'c.example': ['v=spf1 include:sendgrid.net ~all'],
      'sendgrid.net': ['v=spf1 ip4:167.89.0.0/17 ~all'],
    };

    const res = await expandSpfRecursive('a.example', mockTxt['a.example'], {
      maxDepth: 5,
      queryTxtFn: async (domain) => ({ ok: true, records: mockTxt[domain] || [] }),
    });

    assert.equal(res.cycleDetected, true, 'Expected cycleDetected=true on a.example -> b.example -> a.example');
    assert.equal(res.lookups, 3, 'Expected exactly 3 unique lookups (b.example, c.example, sendgrid.net)');
    assert.ok(res.spfRecords.some((r) => r.domain === 'c.example' && r.record.includes('sendgrid.net')));
  });

  it('respects maxSpfDepth and 15-lookup hard cap', async () => {
    const mockTxt = {};
    const includes = [];
    for (let i = 1; i <= 20; i += 1) {
      includes.push(`include:node${i}.example`);
      mockTxt[`node${i}.example`] = ['v=spf1 ip4:1.1.1.1 ~all'];
    }
    const rootSpf = [`v=spf1 ${includes.join(' ')} ~all`];

    const res = await expandSpfRecursive('root.example', rootSpf, {
      maxDepth: 3,
      queryTxtFn: async (domain) => ({ ok: true, records: mockTxt[domain] || [] }),
    });

    assert.equal(res.lookups, 15, 'Expected hard cap at 15 lookups');
    assert.equal(res.lookupCapReached, true, 'Expected lookupCapReached=true');
  });
});

describe('Live B2B Integration Smoke Test (stripe.com, linear.app, gusto.com, figma.com)', () => {
  it('enriches all 4 live domains with exact field-level evidence and survives WAF 403 on gusto.com', async () => {
    const targets = ['stripe.com', 'https://linear.app', 'gusto.com', 'figma.com'];
    const results = await enrichDomains(targets, {
      includeHtmlScan: true,
      maxSpfDepth: 3,
      concurrency: 4,
    });

    assert.equal(results.length, 4);

    const summary = [];
    for (const r of results) {
      assert.equal(r.enriched, true, `Expected ${r.domain} to be enriched: ${r.error}`);
      assert.equal(r.ssrfBlocked, false, `Expected ${r.domain} not SSRF blocked`);
      assert.ok(r.saasCount >= 3, `Expected >=3 SaaS tools for ${r.domain}, got ${r.saasCount}`);
      assert.ok(r.dnsSummary && r.dnsSummary.txtRecordCount > 0, `Expected TXT records for ${r.domain}`);

      for (const item of r.saasStack) {
        assert.ok(item.name && typeof item.name === 'string', 'SaaS item must have name');
        assert.ok(item.category && typeof item.category === 'string', 'SaaS item must have category');
        assert.ok(['high', 'medium'].includes(item.confidence), 'SaaS item must have valid confidence');
        assert.ok(
          ['dns_txt', 'dns_spf', 'dns_mx', 'dns_dmarc', 'http_header', 'html'].includes(item.source),
          `Invalid source: ${item.source}`,
        );
        assert.ok(item.evidence && item.evidence.length > 0, `Missing evidence for ${item.name} on ${r.domain}`);
      }

      summary.push({
        domain: r.domain,
        saasCount: r.saasCount,
        aiSignals: r.aiSignals,
        emailProvider: r.emailProvider,
        emailSecurityGateway: r.emailSecurityGateway,
        htmlStatus: r.htmlStatus,
        wafDetected: r.wafDetected,
        htmlLayerStatus: r.htmlLayerStatus,
        sampleTools: r.saasStack.slice(0, 6).map((s) => `${s.name}(${s.source})`),
      });
    }

    // Verify gusto.com specifically has Layer-2 DoH SaaS results even if HTML is 403/WAF-blocked
    const gusto = results.find((r) => r.domain === 'gusto.com');
    assert.ok(gusto, 'Expected gusto.com in results');
    assert.ok(gusto.saasCount >= 5, `Expected gusto.com to extract >=5 SaaS via DoH even under WAF, got ${gusto.saasCount}`);

    console.log('LIVE_SMOKE_SUMMARY:', JSON.stringify(summary, null, 2));
  });
});
