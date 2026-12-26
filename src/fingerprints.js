/**
 * High-precision B2B SaaS & AI fingerprint registry (85+ vendors).
 * Every match must trace back to an exact raw DNS TXT, SPF, MX, HTTP header, or HTML snippet.
 * Prefix-style DNS TXT verification rules are anchored with `^` to prevent substring false positives
 * (e.g. `dropbox-domain-verification=` must never match `Box`).
 */

export const EMAIL_PROVIDER_RULES = [
  { name: 'Google Workspace', pattern: /(?:aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com)/i },
  { name: 'Microsoft 365', pattern: /mail\.protection\.outlook\.com/i },
  { name: 'Fastmail', pattern: /messagingengine\.com/i },
  { name: 'Zoho Mail', pattern: /mx\d*\.zoho\.(?:com|eu|in|com\.au)/i },
  { name: 'Proton Mail', pattern: /mail\.protonmail\.ch/i },
  { name: 'Amazon WorkMail', pattern: /inbound-smtp\.[a-z0-9-]+\.amazonaws\.com/i },
  { name: 'Rackspace Email', pattern: /emailsrvr\.com/i },
  { name: 'Migadu', pattern: /migadu\.com/i },
  { name: 'iCloud Mail', pattern: /mail\.icloud\.com/i },
];

export const EMAIL_SECURITY_GATEWAY_RULES = [
  { name: 'Proofpoint', pattern: /(?:pphosted\.com|ppe-hosted\.com)/i },
  { name: 'Mimecast', pattern: /mimecast\.com/i },
  { name: 'Barracuda', pattern: /barracudanetworks\.com/i },
  { name: 'Cisco Secure Email (IronPort)', pattern: /iphmx\.com/i },
  { name: 'Cloudflare Email Routing', pattern: /mx\.cloudflare\.net/i },
  { name: 'Sophos Email', pattern: /hydra\.sophos\.com|sophos\.com/i },
  { name: 'Hornetsecurity', pattern: /hornetsecurity\.com/i },
  { name: 'Trend Micro', pattern: /tmes\.trendmicro\.com/i },
];

export const SAAS_FINGERPRINTS = [
  // === AI & LLM ===
  {
    name: 'OpenAI',
    category: 'AI & LLM',
    txt: [/^openai-domain-verification=/i],
  },
  {
    name: 'Anthropic',
    category: 'AI & LLM',
    txt: [/^anthropic-domain-verification/i],
  },
  {
    name: 'Cursor',
    category: 'AI & LLM',
    txt: [/^cursor-domain-verification/i],
  },
  {
    name: 'Perplexity',
    category: 'AI & LLM',
    txt: [/^perplexity-domain-verification/i],
  },
  {
    name: 'Cohere',
    category: 'AI & LLM',
    txt: [/^cohere-domain-verification/i],
  },
  {
    name: 'Hugging Face',
    category: 'AI & LLM',
    txt: [/^huggingface-domain-verification/i],
  },
  {
    name: 'ElevenLabs',
    category: 'AI & LLM',
    txt: [/^elevenlabs-domain-verification/i],
  },
  {
    name: 'Grammarly',
    category: 'AI & LLM',
    txt: [/^grammarly-domain-verification/i],
  },

  // === Identity & Security ===
  {
    name: 'Google Workspace',
    category: 'Identity & Productivity',
    spf: [/include:_spf\.google\.com/i],
    mx: [/(?:aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com)/i],
  },
  {
    name: 'Google Search Console',
    category: 'Analytics & Data',
    txt: [/^google-site-verification=/i],
    txtConfidence: 'medium',
  },
  {
    name: 'Microsoft 365',
    category: 'Identity & Productivity',
    txt: [/^MS=ms\d+/i],
    spf: [/include:spf\.protection\.outlook\.com/i],
    mx: [/mail\.protection\.outlook\.com/i],
  },
  {
    name: 'Okta',
    category: 'Identity & Security',
    txt: [/^okta-verification/i, /^oktaverification/i],
  },
  {
    name: 'Auth0',
    category: 'Identity & Security',
    txt: [/^auth0-domain-verification/i],
  },
  {
    name: '1Password',
    category: 'Identity & Security',
    txt: [/^1password-site-verification/i],
  },
  {
    name: 'CrowdStrike',
    category: 'Identity & Security',
    txt: [/^crowdstrike-domain-verification/i],
  },
  {
    name: 'Vanta',
    category: 'Identity & Security',
    txt: [/^vanta-domain-verification/i],
  },
  {
    name: 'Drata',
    category: 'Identity & Security',
    txt: [/^drata-domain-verification/i],
  },
  {
    name: 'KnowBe4',
    category: 'Identity & Security',
    txt: [/^knowbe4-site-verification/i],
  },
  {
    name: 'HackerOne',
    category: 'Identity & Security',
    txt: [/^hackerone-domain-verification/i],
  },
  {
    name: 'Wiz',
    category: 'Identity & Security',
    txt: [/^wiz-domain-verification/i],
  },
  {
    name: 'Snyk',
    category: 'Identity & Security',
    txt: [/^snyk-domain-verification/i],
  },
  {
    name: 'Abnormal Security',
    category: 'Identity & Security',
    txt: [/^abnormal-domain-verification/i],
  },
  {
    name: 'Onfido',
    category: 'Identity & Security',
    txt: [/^onfido-domain-verification/i],
  },

  // === Collaboration & Productivity ===
  {
    name: 'Slack',
    category: 'Collaboration',
    txt: [/^slack-domain-verification/i],
  },
  {
    name: 'Notion',
    category: 'Collaboration',
    txt: [/^notion-domain-verification/i],
  },
  {
    name: 'Atlassian',
    category: 'Collaboration',
    txt: [/^atlassian-domain-verification=/i, /^atlassian-sending-domain-verification=/i],
    spf: [/include:_spf\.atlassian\.net/i],
  },
  {
    name: 'Linear',
    category: 'Collaboration',
    txt: [/^linear-domain-verification/i],
  },
  {
    name: 'Miro',
    category: 'Collaboration',
    txt: [/^miro-verification=/i],
  },
  {
    name: 'Figma',
    category: 'Collaboration',
    txt: [/^figma-domain-verification=/i],
  },
  {
    name: 'Zoom',
    category: 'Collaboration',
    txt: [/^ZOOM_verify_/i, /^zoom-domain-verification/i],
  },
  {
    name: 'Loom',
    category: 'Collaboration',
    txt: [/^loom-domain-verification/i],
  },
  {
    name: 'Calendly',
    category: 'Collaboration',
    txt: [/^calendly-domain-verification/i],
    html: [/assets\.calendly\.com/i],
  },
  {
    name: 'Airtable',
    category: 'Collaboration',
    txt: [/^airtable-verification=/i],
  },
  {
    name: 'Asana',
    category: 'Collaboration',
    txt: [/^asana-domain-verification/i],
  },
  {
    name: 'Monday.com',
    category: 'Collaboration',
    txt: [/^monday-domain-verification/i],
  },
  {
    name: 'ClickUp',
    category: 'Collaboration',
    txt: [/^clickup-domain-verification/i],
  },
  {
    name: 'Dropbox',
    category: 'Collaboration',
    txt: [/^dropbox-domain-verification=/i],
  },
  {
    name: 'Box',
    category: 'Collaboration',
    txt: [/^box-domain-verification=/i],
  },
  {
    name: 'DocuSign',
    category: 'Collaboration',
    txt: [/^docusign=/i],
    spf: [/include:.*docusign\.net/i],
  },
  {
    name: 'PandaDoc',
    category: 'Collaboration',
    txt: [/^pandadoc-domain-verification/i],
  },
  {
    name: 'Canva',
    category: 'Collaboration',
    txt: [/^canva-site-verification=/i],
  },
  {
    name: 'Zapier',
    category: 'Collaboration',
    txt: [/^zapier-domain-verification/i],
  },
  {
    name: 'Retool',
    category: 'Collaboration',
    txt: [/^retool-domain-verification/i],
  },
  {
    name: 'GitHub',
    category: 'Developer Tools',
    txt: [/^github-domain-verification/i],
  },
  {
    name: 'GitLab',
    category: 'Developer Tools',
    txt: [/^gitlab-domain-verification/i],
  },
  {
    name: 'Docker',
    category: 'Developer Tools',
    txt: [/^docker-verification=/i],
  },
  {
    name: 'Postman',
    category: 'Developer Tools',
    txt: [/^postman-domain-verification/i],
  },
  {
    name: 'PagerDuty',
    category: 'Developer Tools',
    txt: [/^pagerduty-domain-verification/i],
  },
  {
    name: 'Statuspage',
    category: 'Developer Tools',
    txt: [/^statuspage-domain-verification/i],
  },

  // === CRM & Sales ===
  {
    name: 'HubSpot',
    category: 'CRM & Sales',
    txt: [/^hubspot-developer-verification/i, /^hubspot-domain-verification/i],
    spf: [/include:[^\s]*hubspotemail\.net/i],
    html: [/js\.hs-scripts\.com|js\.hsforms\.net|js\.hscollectedforms\.net/i],
  },
  {
    name: 'Salesforce',
    category: 'CRM & Sales',
    txt: [/^salesforce-domain-verification/i],
    spf: [/include:_spf\.salesforce\.com/i, /include:[^\s]*exacttarget\.com/i],
  },
  {
    name: 'Marketo',
    category: 'Marketing Automation',
    txt: [/^marketo-domain-verification/i],
    spf: [/include:mktomail\.com/i],
    html: [/munchkin\.marketo\.net/i],
  },
  {
    name: 'Pardot',
    category: 'Marketing Automation',
    txt: [/^pardot\d+=/i],
    spf: [/include:[^\s]*pardot\.com/i],
    html: [/pi\.pardot\.com/i],
  },
  {
    name: 'Gong',
    category: 'CRM & Sales',
    txt: [/^gong-domain-verification/i],
  },
  {
    name: 'Outreach',
    category: 'CRM & Sales',
    txt: [/^outreach-domain-verification/i],
    spf: [/include:[^\s]*outreach\.io/i],
  },
  {
    name: 'Salesloft',
    category: 'CRM & Sales',
    spf: [/include:[^\s]*salesloft\.com/i],
  },
  {
    name: 'Apollo.io',
    category: 'CRM & Sales',
    txt: [/^apollo-domain-verification/i],
    html: [/assets\.apollo\.io/i],
  },
  {
    name: '6sense',
    category: 'CRM & Sales',
    html: [/j\.6sc\.co/i],
  },
  {
    name: 'Clearbit',
    category: 'CRM & Sales',
    html: [/tag\.clearbitscripts\.com/i],
  },
  {
    name: 'Drift',
    category: 'CRM & Sales',
    html: [/js\.driftt\.com/i],
  },
  {
    name: 'Chili Piper',
    category: 'CRM & Sales',
    html: [/js\.chilipiper\.com/i],
  },

  // === Marketing & Customer Messaging ===
  {
    name: 'Klaviyo',
    category: 'Marketing Automation',
    txt: [/^klaviyo-site-verification=/i],
    spf: [/include:[^\s]*klaviyomail\.com/i],
    html: [/static\.klaviyo\.com/i],
  },
  {
    name: 'Braze',
    category: 'Marketing Automation',
    txt: [/^braze-domain-verification/i],
    spf: [/include:[^\s]*braze\.com/i],
    html: [/js\.appboycdn\.com|sdk\.[a-z0-9-]+\.braze\.com/i],
  },
  {
    name: 'Customer.io',
    category: 'Marketing Automation',
    spf: [/include:[^\s]*customeriomail\.com/i],
    html: [/assets\.customer\.io/i],
  },
  {
    name: 'Mailchimp',
    category: 'Marketing Automation',
    spf: [/include:servers\.mcsv\.net/i],
    html: [/chimpstatic\.com|list-manage\.com/i],
  },
  {
    name: 'ActiveCampaign',
    category: 'Marketing Automation',
    spf: [/include:emsd1\.com/i],
    html: [/trackcmp\.net/i],
  },
  {
    name: 'Brevo',
    category: 'Marketing Automation',
    txt: [/^(?:brevo-code|sendinblue-code):/i],
    spf: [/include:spf\.(?:sendinblue|brevo)\.com/i],
  },
  {
    name: 'Iterable',
    category: 'Marketing Automation',
    spf: [/include:[^\s]*iterable\.com/i],
  },
  {
    name: 'ConvertKit',
    category: 'Marketing Automation',
    spf: [/include:[^\s]*convertkit\.com/i],
  },
  {
    name: 'Meta Business',
    category: 'Marketing & Ads',
    txt: [/^facebook-domain-verification=/i],
    html: [/connect\.facebook\.net\/[a-z_]+\/fbevents\.js/i],
  },
  {
    name: 'LinkedIn Insight',
    category: 'Marketing & Ads',
    html: [/snap\.licdn\.com\/li\.lms-analytics/i],
  },
  {
    name: 'Pinterest',
    category: 'Marketing & Ads',
    txt: [/^pinterest-site-verification=/i],
  },
  {
    name: 'TikTok Business',
    category: 'Marketing & Ads',
    txt: [/^tiktok-developers-site-verification=/i],
  },

  // === Customer Support ===
  {
    name: 'Intercom',
    category: 'Customer Support',
    txt: [/^intercom-domain-verification/i],
    spf: [/include:[^\s]*intercom\.io/i],
    html: [/widget\.intercom\.io/i],
  },
  {
    name: 'Zendesk',
    category: 'Customer Support',
    txt: [/^zendeskverification/i],
    spf: [/include:mail\.zendesk\.com/i],
    html: [/static\.zdassets\.com/i],
  },
  {
    name: 'Help Scout',
    category: 'Customer Support',
    spf: [/include:helpscoutemail\.com/i],
    html: [/beacon-v2\.helpscout\.net/i],
  },
  {
    name: 'Freshdesk',
    category: 'Customer Support',
    txt: [/^freshworks-verification/i],
    spf: [/include:email\.freshdesk\.com/i],
  },
  {
    name: 'Front',
    category: 'Customer Support',
    spf: [/include:[^\s]*frontapp\.com/i],
  },
  {
    name: 'Crisp',
    category: 'Customer Support',
    html: [/client\.crisp\.chat/i],
  },

  // === Product Analytics & Observability ===
  {
    name: 'Segment',
    category: 'Analytics & Data',
    txt: [/^segment-domain-verification/i],
    html: [/cdn\.segment\.com\/analytics\.js/i],
  },
  {
    name: 'PostHog',
    category: 'Analytics & Data',
    html: [/(?:us|eu|app)\.i?\.?posthog\.com/i],
  },
  {
    name: 'Mixpanel',
    category: 'Analytics & Data',
    txt: [/^mixpanel-domain-verify/i],
    html: [/cdn\.mxpnl\.com/i],
  },
  {
    name: 'Amplitude',
    category: 'Analytics & Data',
    html: [/cdn\.amplitude\.com/i],
  },
  {
    name: 'FullStory',
    category: 'Analytics & Data',
    html: [/edge\.fullstory\.com|fullstory\.com\/s\/fs\.js/i],
  },
  {
    name: 'Hotjar',
    category: 'Analytics & Data',
    html: [/static\.hotjar\.com/i],
  },
  {
    name: 'Datadog',
    category: 'Analytics & Data',
    txt: [/^datadog-domain-verification/i],
    html: [/datadoghq-browser-agent/i],
  },
  {
    name: 'Sentry',
    category: 'Analytics & Data',
    txt: [/^sentry-domain-verification/i],
    html: [/browser\.sentry-cdn\.com/i],
  },
  {
    name: 'LaunchDarkly',
    category: 'Analytics & Data',
    txt: [/^launchdarkly-domain-verification/i],
  },
  {
    name: 'Google Tag Manager',
    category: 'Analytics & Data',
    html: [/googletagmanager\.com\/gtm\.js/i],
  },

  // === Email Infrastructure ===
  {
    name: 'AWS SES',
    category: 'Email Infrastructure',
    txt: [/^amazonses:/i],
    spf: [/include:amazonses\.com/i],
  },
  {
    name: 'SendGrid',
    category: 'Email Infrastructure',
    spf: [/include:sendgrid\.net/i],
  },
  {
    name: 'Mailgun',
    category: 'Email Infrastructure',
    spf: [/include:mailgun\.org/i],
  },
  {
    name: 'Postmark',
    category: 'Email Infrastructure',
    spf: [/include:spf\.mtasv\.net/i],
  },
  {
    name: 'Resend',
    category: 'Email Infrastructure',
    spf: [/include:[^\s]*resend\.com/i],
  },
  {
    name: 'SparkPost',
    category: 'Email Infrastructure',
    spf: [/include:[^\s]*sparkpostmail\.com/i],
  },
  {
    name: 'Mandrill',
    category: 'Email Infrastructure',
    spf: [/include:spf\.mandrillapp\.com/i],
  },
  {
    name: 'Mailjet',
    category: 'Email Infrastructure',
    spf: [/include:spf\.mailjet\.com/i],
  },
  {
    name: 'Fastmail',
    category: 'Email Infrastructure',
    spf: [/include:spf\.messagingengine\.com/i],
    mx: [/messagingengine\.com/i],
  },
  {
    name: 'Zoho Mail',
    category: 'Email Infrastructure',
    txt: [/^zoho-verification=/i],
    spf: [/include:zoho\.(?:com|eu)/i],
    mx: [/mx\d*\.zoho\.(?:com|eu|in)/i],
  },
  {
    name: 'Proton Mail',
    category: 'Email Infrastructure',
    txt: [/^protonmail-verification=/i],
    mx: [/mail\.protonmail\.ch/i],
  },

  // === Email Security Gateway ===
  {
    name: 'Proofpoint',
    category: 'Email Security',
    spf: [/include:[^\s]*(?:pphosted|ppe-hosted)\.com/i],
    mx: [/(?:pphosted|ppe-hosted)\.com/i],
  },
  {
    name: 'Mimecast',
    category: 'Email Security',
    spf: [/include:[^\s]*mimecast\.com/i],
    mx: [/mimecast\.com/i],
  },
  {
    name: 'Barracuda',
    category: 'Email Security',
    spf: [/include:[^\s]*barracudanetworks\.com/i],
    mx: [/barracudanetworks\.com/i],
  },
  {
    name: 'Cisco Secure Email',
    category: 'Email Security',
    mx: [/iphmx\.com/i],
  },

  // === Cloud, CDN, Commerce, Finance & HR ===
  {
    name: 'Cloudflare',
    category: 'Cloud & CDN',
    mx: [/mx\.cloudflare\.net/i],
    spf: [/include:_spf\.mx\.cloudflare\.net/i],
    header: [
      { name: 'cf-ray', pattern: /.+/ },
      { name: 'server', pattern: /^cloudflare/i },
    ],
  },
  {
    name: 'Fastly',
    category: 'Cloud & CDN',
    header: [
      { name: 'x-fastly-request-id', pattern: /.+/ },
      { name: 'x-served-by', pattern: /cache-/i },
    ],
  },
  {
    name: 'AWS CloudFront',
    category: 'Cloud & CDN',
    header: [
      { name: 'x-amz-cf-id', pattern: /.+/ },
      { name: 'via', pattern: /cloudfront/i },
    ],
  },
  {
    name: 'Vercel',
    category: 'Cloud & CDN',
    txt: [/^vc-domain-verify=/i],
    header: [
      { name: 'x-vercel-id', pattern: /.+/ },
      { name: 'server', pattern: /^vercel/i },
    ],
  },
  {
    name: 'Netlify',
    category: 'Cloud & CDN',
    txt: [/^netlify-verification/i],
    header: [
      { name: 'x-nf-request-id', pattern: /.+/ },
      { name: 'server', pattern: /^netlify/i },
    ],
  },
  {
    name: 'Shopify',
    category: 'Commerce & CMS',
    txt: [/^shopify-verification-code/i],
    header: [{ name: 'x-shopid', pattern: /.+/ }],
    html: [/cdn\.shopify\.com/i],
  },
  {
    name: 'Webflow',
    category: 'Commerce & CMS',
    txt: [/^webflow-verification/i],
    html: [/assets-global\.website-files\.com|cdn\.prod\.website-files\.com/i],
  },
  {
    name: 'Stripe',
    category: 'Finance & Billing',
    txt: [/^stripe-verification=/i],
    html: [/js\.stripe\.com/i],
  },
  {
    name: 'Brex',
    category: 'Finance & Billing',
    txt: [/^brex-domain-verification/i],
  },
  {
    name: 'Ramp',
    category: 'Finance & Billing',
    txt: [/^ramp-domain-verification/i],
  },
  {
    name: 'Gusto',
    category: 'HR & Payroll',
    txt: [/^gusto-domain-verification/i],
  },
  {
    name: 'Rippling',
    category: 'HR & Payroll',
    txt: [/^rippling-domain-verification/i],
  },
  {
    name: 'Deel',
    category: 'HR & Payroll',
    txt: [/^deel-domain-verification/i],
  },
  {
    name: 'Workday',
    category: 'HR & Payroll',
    spf: [/include:[^\s]*myworkday\.com/i],
  },
  {
    name: 'Greenhouse',
    category: 'Recruiting & ATS',
    spf: [/include:[^\s]*greenhouse\.io/i],
    html: [/boards\.greenhouse\.io/i],
  },
  {
    name: 'Lever',
    category: 'Recruiting & ATS',
    spf: [/include:[^\s]*lever\.co/i],
    html: [/jobs\.lever\.co/i],
  },
  {
    name: 'Ashby',
    category: 'Recruiting & ATS',
    spf: [/include:[^\s]*ashbyhq\.com/i],
    html: [/jobs\.ashbyhq\.com/i],
  },
  {
    name: 'Apple Business',
    category: 'Identity & Security',
    txt: [/^apple-domain-verification=/i],
  },
];
