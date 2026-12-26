import { Actor } from 'apify';
import { enrichDomains } from './detector.js';

async function safeCharge(eventName, count = 1) {
  try {
    if (typeof Actor.charge === 'function') {
      await Actor.charge({ eventName, count });
    }
  } catch (err) {
    console.log(`[PPE] Skipping charge (${eventName} x${count}) in local/non-PPE runtime: ${err?.message || err}`);
  }
}

await Actor.init();

try {
  const input = (await Actor.getInput()) || {};
  const domains = Array.isArray(input.domains) && input.domains.length > 0
    ? input.domains.slice(0, 500)
    : ['stripe.com', 'linear.app', 'gusto.com'];

  const includeHtmlScan = input.includeHtmlScan !== false;
  const maxSpfDepth = Math.max(0, Math.min(5, Number.isInteger(input.maxSpfDepth) ? input.maxSpfDepth : 3));
  const concurrency = Math.max(1, Math.min(10, Number.isInteger(input.concurrency) ? input.concurrency : 5));

  const results = await enrichDomains(domains, {
    includeHtmlScan,
    maxSpfDepth,
    concurrency,
  });

  let chargedCount = 0;
  for (const item of results) {
    if (item.enriched && !item.ssrfBlocked && !item.error) {
      await safeCharge('domain-enriched', 1);
      chargedCount += 1;
    }
  }

  if (results.length > 0) {
    await Actor.pushData(results);
  }

  const summary = {
    processedCount: results.length,
    enrichedCount: chargedCount,
    ssrfBlockedCount: results.filter((r) => r.ssrfBlocked).length,
    wafDegradedCount: results.filter((r) => r.wafDetected).length,
    averageSaasDetected: chargedCount > 0
      ? Math.round((results.reduce((acc, r) => acc + (r.saasCount || 0), 0) / chargedCount) * 10) / 10
      : 0,
    results: results.map((r) => ({
      domain: r.domain || r.input,
      enriched: r.enriched,
      saasCount: r.saasCount,
      aiSignals: r.aiSignals,
      emailProvider: r.emailProvider,
      emailSecurityGateway: r.emailSecurityGateway,
      htmlStatus: r.htmlStatus,
      wafDetected: r.wafDetected,
    })),
  };

  await Actor.setValue('OUTPUT', summary);
  console.log(
    `[Domain-SaaS-Stack-Intel] Enriched ${chargedCount}/${results.length} domains (avg SaaS: ${summary.averageSaasDetected}).`,
  );
} finally {
  await Actor.exit();
}
