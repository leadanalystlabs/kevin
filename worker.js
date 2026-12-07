/**
 * Kevin — Behavioral Network Threat Hunting & AiTM/C2 PCAP Analyzer
 * Hardened for Cloudflare Workers Free Tier (<10ms CPU, 128MB RAM)
 */

const MAX_BYTES = 10 * 1024 * 1024;
const MAX_JSON_BYTES = 2 * 1024 * 1024;
const MAX_FRAMES_TO_PARSE = 4000;
const CPU_TIME_LIMIT_MS = 8;
const TIME_CHECK_INTERVAL = 32;

const MAX_UNIQUE_DOMAINS = 2000;
const MAX_DISPLAY_TLS_SESSIONS = 40;
const MAX_DISPLAY_HTTP_FLOWS = 40;
const MAX_DISPLAY_NETFLOWS = 80;
const MAX_ENRICHMENT_CANDIDATES = 5;
const ENRICHMENT_FETCH_TIMEOUT_MS = 3500;

const API_SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none';",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()'
};

const ASSET_SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' https://challenges.cloudflare.com https://static.cloudflareinsights.com; worker-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: https:; connect-src 'self' https://challenges.cloudflare.com https://*.cloudflare.com https://static.cloudflareinsights.com https://*.leadanalystlabs.com https://*.workers.dev; frame-src https://challenges.cloudflare.com; frame-ancestors 'none'; base-uri 'self';",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()'
};

const MONITORED_BRANDS = {
  screenconnect: {
    canonical: 'screenconnect.com',
    name: 'ConnectWise ScreenConnect',
    category: 'RMM',
    weight: 45,
    matchTokens: ['screenconnect'],
    legitSuffixes: ['screenconnect.com', 'connectwise.com', 'screenconnect.cloud']
  },
  connectwise: {
    canonical: 'connectwise.com',
    name: 'ConnectWise',
    category: 'RMM',
    weight: 40,
    matchTokens: ['connectwise'],
    legitSuffixes: ['connectwise.com', 'connectwise.net']
  },
  anydesk: {
    canonical: 'anydesk.com',
    name: 'AnyDesk',
    category: 'RMM',
    weight: 40,
    matchTokens: ['anydesk'],
    legitSuffixes: ['anydesk.com', 'anydesk.net']
  },
  teamviewer: {
    canonical: 'teamviewer.com',
    name: 'TeamViewer',
    category: 'RMM',
    weight: 40,
    matchTokens: ['teamviewer'],
    legitSuffixes: ['teamviewer.com']
  },
  kaseya: {
    canonical: 'kaseya.com',
    name: 'Kaseya',
    category: 'RMM',
    weight: 40,
    matchTokens: ['kaseya'],
    legitSuffixes: ['kaseya.com', 'kaseya.net']
  },
  microsoft: {
    canonical: 'login.microsoftonline.com',
    name: 'Microsoft 365',
    category: 'IdP',
    weight: 45,
    matchTokens: ['microsoft', 'microsoftonline', 'office365', 'o365', 'msftauth', 'onmicrosoft'],
    legitSuffixes: [
      'microsoft.com', 'microsoftonline.com', 'live.com', 'office.com',
      'office365.com', 'onmicrosoft.com', 'azure.com', 'windows.net',
      'windows.com', 'wns.windows.com', 'msftstatic.com', 'msauth.net',
      'msftauth.net', 'microsoftapp.net', 'azureedge.net', 'trafficmanager.net',
      'msedge.net', 'a-msedge.net', 'b-msedge.net', 'c-msedge.net',
      'ax-msedge.net', 'bx-msedge.net', 'ln-msedge.net', 't-msedge.net',
      'dc-msedge.net', 'msidentity.com', 'aadg.akadns.net',
      'skype.com', 'teams.office.com', 'cloudapp.azure.com',
      'azurefd.net', 'tm-azurefd.net',
      'onecdn.static.microsoft', 'static.microsoft', 'bing.com', 'office.net'
    ]
  },
  google: {
    canonical: 'accounts.google.com',
    name: 'Google Workspace',
    category: 'IdP',
    weight: 40,
    matchTokens: ['google', 'googleworkspace', 'gmail'],
    legitSuffixes: [
      'google.com', 'accounts.google.com', 'gstatic.com', 'googleapis.com',
      'googletagmanager.com', 'google-analytics.com', 'doubleclick.net',
      'googleusercontent.com', 'youtube.com', '1e100.net'
    ]
  },
  okta: {
    canonical: 'okta.com',
    name: 'Okta Identity Cloud',
    category: 'IdP',
    weight: 45,
    matchTokens: ['okta', 'oktapreview'],
    legitSuffixes: ['okta.com', 'oktapreview.com', 'oktacdn.com']
  }
};

const GLOBAL_BENIGN_ROOTS = [
  'cloudflare.com', 'cloudflare.net', 'cloudflare-ech.com', 'cloudflareinsights.com',
  'digicert.com', 'globalsign.com', 'letsencrypt.org', 'jsdelivr.net', 'w3.org',
  'amazonaws.com', 'fastly.net', 'akamaiedge.net', 'akamai.net', 'edgekey.net',
  'cloudfront.net', 'github.com', 'github.io', 'githubusercontent.com',
  'hcaptcha.com', 'msn.com', 'bing.com', 'windowsupdate.com', 'msedge.net',
  'akadns.net', 'akamaized.net', 'akahost.net', 'edgesuite.net',
  'jquery.com', 'bootstrapcdn.com', 'apple.com', 'icloud.com',
  'ntp.org', 'ubuntu.com', 'debian.org', 'redhat.com',
  'stripe.com', 'stripecdn.com', 'stripe.network', 'reddit.com', 'redditstatic.com',
  'vimeo.com', 'vimeocdn.com', 'mux.com', 'linkedin.com', 'licdn.com',
  'facebook.com', 'facebook.net', 'fbcdn.net', 'twitter.com', 't.co', 'x.com',
  'tiktok.com', 'tiktokw.us', 'ttdns2.com', 'clarity.ms', 'scorecardresearch.com',
  'vercel-dns.com', 'nelreports.net'
];

const MULTI_PART_TLDS = new Set([
  'com.vu', 'com.au', 'co.uk', 'com.br', 'com.co', 'co.nz',
  'com.mx', 'co.za', 'com.sg', 'com.tr', 'org.uk', 'net.au'
]);

const ANOMALOUS_TLDS = new Set(['vu', 'com.vu', 'ru', 'top', 'xyz']);

// Precomputed O(1) Lookup Structures at Isolate Startup
const BRAND_LIST = Object.values(MONITORED_BRANDS);
const BENIGN_SUFFIX_SET = new Set([
  ...GLOBAL_BENIGN_ROOTS,
  ...BRAND_LIST.flatMap((b) => b.legitSuffixes)
]);
const IDP_LEGIT_SET = new Set(
  BRAND_LIST.filter((b) => b.category === 'IdP').flatMap((b) => b.legitSuffixes)
);

const TOKEN_TO_BRAND = new Map();
for (const brand of BRAND_LIST) {
  for (const token of brand.matchTokens) {
    TOKEN_TO_BRAND.set(token, brand);
  }
}

const COS_BUCKET_DIGIT_REGEX = /[0-9]{4,}/;

const TTP_CORROBORATION_TAGS = {
  'masquerading-idp': ['phish', 'phishing', 'credential', 'o365', 'okta', 'aitm', 'evilginx', 'adversary-in-the-middle'],
  'masquerading-rmm': ['rat', 'remote', 'remoteaccess', 'screenconnect', 'anydesk', 'teamviewer', 'connectwise', 'rmm', 'kaseya'],
  'c2-beacon': ['c2', 'cobalt', 'sliver', 'mythic', 'havoc', 'brute-ratel', 'beacon', 'rat', 'trojan', 'loader'],
  'staging-infra': ['loader', 'dropper', 'downloader', 'stager', 'malware', 'phish'],
  'unclassified': []
};

const LINKTYPE_ETHERNET = 1;
const LINKTYPE_RAW = 101;
const LINKTYPE_LINUX_SLL = 113;

const HTTP_REQUEST_LINE_REGEX = /^(GET|POST|HEAD)\s+([^\s]+)\s+HTTP\/1\.[01]/i;
const HOST_HEADER_REGEX = /^Host:\s*([^\r\n]+)/im;
const CREDENTIAL_PATH_REGEX = /(?:^|\/|\?|&)(?:login|sign-?in|auth|oauth|token|sso|mfa|verify|password|session|account|billing|invoice|payment|updateaccountbillinginformation|wire[-_]?transfer)(?:\/|\?|&|$)/i;
const IDP_COOKIE_REGEX = /(?:ESTSAUTH|MSISAuth|session_admin_auth|idx=|DT=)/i;
const RELAY_ARTIFACT_REGEX = /\/s\/[a-f0-9]{32,64}(?:\.js|\.png|\.css)?/i;

// ---------------------------------------------------------------------------
// DOMAIN DECOMPOSITION & O(1) DETECTION ENGINE
// ---------------------------------------------------------------------------

function normalizeDomain(raw) {
  if (!raw || typeof raw !== 'string') return '';
  return raw.toLowerCase().trim().replace(/^\.+|\.+$/g, '').split(':')[0];
}

function decomposeDomain(domain) {
  const clean = normalizeDomain(domain);
  const parts = clean.split('.');
  if (parts.length < 2) return { subdomain: '', sld: clean, tld: '' };

  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return {
      tld: lastTwo,
      sld: parts[parts.length - 3],
      subdomain: parts.slice(0, parts.length - 3).join('.')
    };
  }
  return {
    tld: parts[parts.length - 1],
    sld: parts[parts.length - 2],
    subdomain: parts.slice(0, parts.length - 2).join('.')
  };
}

function hasSuffixInSet(cleanDomain, suffixSet) {
  if (!cleanDomain) return false;
  if (suffixSet.has(cleanDomain)) return true;
  let dotIdx = cleanDomain.indexOf('.');
  while (dotIdx !== -1) {
    if (suffixSet.has(cleanDomain.slice(dotIdx + 1))) return true;
    dotIdx = cleanDomain.indexOf('.', dotIdx + 1);
  }
  return false;
}

function isCloudBucketHost(cleanDomain) {
  return (
    cleanDomain.endsWith('.myqcloud.com') ||
    cleanDomain.endsWith('.s3.amazonaws.com') ||
    (cleanDomain.includes('.s3.') && cleanDomain.endsWith('.amazonaws.com')) ||
    cleanDomain.endsWith('.blob.core.windows.net')
  );
}

function isDomainBenign(domain) {
  const clean = normalizeDomain(domain);
  if (!clean || isCloudBucketHost(clean)) return false;
  return hasSuffixInSet(clean, BENIGN_SUFFIX_SET);
}

function evaluateComboSquat(domain, alreadyKnownBenign) {
  const clean = normalizeDomain(domain);
  if (!clean) return null;
  if (alreadyKnownBenign === undefined ? isDomainBenign(clean) : alreadyKnownBenign) {
    return null;
  }

  const { subdomain, sld, tld } = decomposeDomain(clean);
  const prefix = subdomain ? `${subdomain}.${sld}` : sld;
  const tokens = prefix.split(/[.-]+/);

  for (let i = 0; i < tokens.length; i++) {
    const brand = TOKEN_TO_BRAND.get(tokens[i]);
    if (!brand) continue;

    const isAnomalousTLD = ANOMALOUS_TLDS.has(tld);
    return {
      brand: brand.name,
      category: brand.category,
      canonical: brand.canonical,
      riskScore: brand.weight + (isAnomalousTLD ? 20 : 0),
      confidence: isAnomalousTLD ? 'HIGH' : 'MEDIUM',
      tld
    };
  }
  return null;
}

function evaluateCloudStorageAbuse(domain) {
  const clean = normalizeDomain(domain);
  if (!clean || !isCloudBucketHost(clean)) return null;

  const bucket = clean.split('.')[0];
  if (bucket.length >= 16 && COS_BUCKET_DIGIT_REGEX.test(bucket)) {
    const provider = clean.endsWith('.myqcloud.com')
      ? 'Tencent Cloud Object Storage (COS)'
      : clean.endsWith('.blob.core.windows.net')
        ? 'Azure Blob Storage'
        : 'Amazon S3 Bucket';
    return { provider, bucket, riskScore: 40 };
  }
  return null;
}

// ---------------------------------------------------------------------------
// CONCURRENT THREAT INTEL ENRICHMENT (Promise.allSettled)
// ---------------------------------------------------------------------------

async function queryTriage(domain, apiKey) {
  try {
    const q = encodeURIComponent(`domain:${domain}`);
    const res = await fetch(`https://api.tria.ge/v0/search?query=${q}&subset=public&limit=3`, {
      headers: {
        Authorization: `Bearer ${apiKey}`,
        Accept: 'application/json'
      },
      signal: AbortSignal.timeout(ENRICHMENT_FETCH_TIMEOUT_MS)
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (!Array.isArray(data.data) || data.data.length === 0) return null;

    const sample = data.data[0];
    let score = 6;
    let family = 'Unclassified';
    let tags = ['public-detonation'];

    const overviewRes = await fetch(
      `https://api.tria.ge/v0/samples/${encodeURIComponent(sample.id)}/overview.json`,
      {
        headers: {
          Authorization: `Bearer ${apiKey}`,
          Accept: 'application/json'
        },
        signal: AbortSignal.timeout(ENRICHMENT_FETCH_TIMEOUT_MS)
      }
    );
    if (overviewRes.ok) {
      const overview = await overviewRes.json();
      score = overview.analysis?.score ?? score;
      family = overview.analysis?.family || family;
      if (Array.isArray(overview.analysis?.tags) && overview.analysis.tags.length > 0) {
        tags = overview.analysis.tags;
      }
    }

    if (score < 5) return null;
    return {
      source: 'Hatching Triage',
      sampleId: sample.id,
      family,
      tags: tags.map((t) => String(t).toLowerCase())
    };
  } catch {
    return null;
  }
}

async function queryUrlhaus(domain, apiKey) {
  try {
    const body = new URLSearchParams({ host: domain });
    const res = await fetch('https://urlhaus-api.abuse.ch/v1/host/', {
      method: 'POST',
      headers: {
        'Auth-Key': apiKey,
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: body.toString(),
      signal: AbortSignal.timeout(ENRICHMENT_FETCH_TIMEOUT_MS)
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (data.query_status !== 'ok') return null;
    const tags = (data.urls || []).flatMap((u) => (u.tags || []).map((t) => String(t).toLowerCase()));
    return {
      source: 'URLhaus',
      family: tags[0] || 'Unclassified',
      tags: tags.length ? tags : ['malware-distribution']
    };
  } catch {
    return null;
  }
}

async function queryHybridAnalysis(domain, apiKey) {
  try {
    const body = new URLSearchParams({ domain });
    const res = await fetch('https://www.hybrid-analysis.com/api/v2/search/terms', {
      method: 'POST',
      headers: {
        'api-key': apiKey,
        'user-agent': 'Falcon Sandbox',
        Accept: 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: body.toString(),
      signal: AbortSignal.timeout(ENRICHMENT_FETCH_TIMEOUT_MS)
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (!Array.isArray(data.result) || data.result.length === 0) return null;
    const top = data.result.reduce(
      (a, b) => ((b.threat_score || 0) > (a.threat_score || 0) ? b : a),
      data.result[0]
    );
    const isMalicious = top.verdict === 'malicious' || top.verdict === 'suspicious' || (top.threat_score || 0) >= 60;
    if (!isMalicious) return null;
    return {
      source: 'Hybrid Analysis',
      family: top.vx_family || 'Unclassified',
      tags: [String(top.vx_family || top.verdict || 'malicious').toLowerCase()]
    };
  } catch {
    return null;
  }
}

async function enrichCandidate(candidate, env) {
  const jobs = [];
  if (env?.TRIAGE_API_KEY) jobs.push(queryTriage(candidate.domain, env.TRIAGE_API_KEY));
  if (env?.ABUSE_CH_API_KEY) jobs.push(queryUrlhaus(candidate.domain, env.ABUSE_CH_API_KEY));
  if (env?.HYBRID_ANALYSIS_API_KEY) jobs.push(queryHybridAnalysis(candidate.domain, env.HYBRID_ANALYSIS_API_KEY));
  if (jobs.length === 0) return null;

  const settled = await Promise.allSettled(jobs);
  const results = settled
    .filter((s) => s.status === 'fulfilled' && s.value)
    .map((s) => s.value);

  if (results.length === 0) return null;

  const expectedTags = TTP_CORROBORATION_TAGS[candidate.suspectedTTP] || [];
  let strength = 'moderate';
  const sources = [];
  const families = new Set();
  const sampleIds = [];

  for (const r of results) {
    sources.push(r.source);
    if (r.sampleId) sampleIds.push(r.sampleId);
    if (r.family && r.family !== 'Unclassified') families.add(r.family);
    const hitsExpected =
      expectedTags.length > 0 &&
      r.tags.some((t) => expectedTags.some((e) => t.includes(e)));
    if (hitsExpected) strength = 'strong';
  }

  return {
    domain: candidate.domain,
    suspectedTTP: candidate.suspectedTTP,
    strength,
    sources,
    sampleIds,
    families: Array.from(families)
  };
}

// ---------------------------------------------------------------------------
// EDGE BINARY PCAP / PCAPNG FALLBACK PARSER (<=10MB, <=4,000 FRAMES, <=8ms)
// ---------------------------------------------------------------------------

function extractPackets(bytes, startTime) {
  const frames = [];
  let linkType = LINKTYPE_ETHERNET;
  let totalPackets = 0;
  let truncated = false;

  if (bytes.byteLength < 24) {
    return { valid: false, linkType, frames, totalPackets: 0, truncated: false };
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = view.getUint32(0, false);

  if (
    magic === 0xa1b2c3d4 ||
    magic === 0xd4c3b2a1 ||
    magic === 0xa1b23c4d ||
    magic === 0x4d3cb2a1
  ) {
    const littleEndian = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1;
    linkType = view.getUint32(20, littleEndian);
    let offset = 24;
    let sinceCheck = 0;

    while (offset + 16 <= bytes.byteLength) {
      if (++sinceCheck >= TIME_CHECK_INTERVAL) {
        sinceCheck = 0;
        if (performance.now() - startTime >= CPU_TIME_LIMIT_MS) {
          truncated = true;
          break;
        }
      }

      const capLen = view.getUint32(offset + 8, littleEndian);
      offset += 16;
      if (capLen === 0 || capLen > 65535 || offset + capLen > bytes.byteLength) break;

      totalPackets++;
      if (frames.length < MAX_FRAMES_TO_PARSE) {
        frames.push({ data: bytes.subarray(offset, offset + capLen), linkType });
      } else {
        truncated = true;
        break;
      }
      offset += capLen;
    }
    return { valid: true, linkType, frames, totalPackets, truncated };
  }

  if (magic === 0x0a0d0d0a) {
    let offset = 0;
    let littleEndian = true;
    const ifaceLinkTypes = [LINKTYPE_ETHERNET];
    let sinceCheck = 0;

    while (offset + 12 <= bytes.byteLength) {
      if (++sinceCheck >= TIME_CHECK_INTERVAL) {
        sinceCheck = 0;
        if (performance.now() - startTime >= CPU_TIME_LIMIT_MS) {
          truncated = true;
          break;
        }
      }

      const blockType = view.getUint32(offset, littleEndian);
      if (blockType === 0x0a0d0d0a) {
        const bom = view.getUint32(offset + 8, false);
        if (bom === 0x1a2b3c4d) littleEndian = false;
        else if (bom === 0x4d3c2b1a) littleEndian = true;
        else break;
      }

      const blockLen = view.getUint32(offset + 4, littleEndian);
      if (blockLen < 12 || offset + blockLen > bytes.byteLength) break;

      if (blockType === 0x00000001 && blockLen >= 16) {
        const lt = view.getUint16(offset + 8, littleEndian);
        ifaceLinkTypes.push(lt);
        linkType = ifaceLinkTypes[1] ?? lt;
      } else if (blockType === 0x00000006 && blockLen >= 32) {
        const ifaceId = view.getUint32(offset + 8, littleEndian);
        const capLen = view.getUint32(offset + 20, littleEndian);
        const pktStart = offset + 28;
        if (capLen > 0 && pktStart + capLen <= offset + blockLen - 4) {
          totalPackets++;
          if (frames.length < MAX_FRAMES_TO_PARSE) {
            const pktLink = ifaceLinkTypes[ifaceId + 1] ?? linkType;
            frames.push({ data: bytes.subarray(pktStart, pktStart + capLen), linkType: pktLink });
          } else {
            truncated = true;
            break;
          }
        }
      } else if (blockType === 0x00000003 && blockLen >= 16) {
        const capLen = Math.min(view.getUint32(offset + 8, littleEndian), blockLen - 16);
        const pktStart = offset + 12;
        if (capLen > 0 && pktStart + capLen <= offset + blockLen - 4) {
          totalPackets++;
          if (frames.length < MAX_FRAMES_TO_PARSE) {
            frames.push({ data: bytes.subarray(pktStart, pktStart + capLen), linkType });
          } else {
            truncated = true;
            break;
          }
        }
      }
      offset += (blockLen + 3) & ~3;
    }
    return { valid: true, linkType, frames, totalPackets, truncated };
  }

  return { valid: false, linkType, frames, totalPackets: 0, truncated: false };
}

function parseDnsName(bytes, startOffset) {
  const labels = [];
  let pos = startOffset;
  let nextOffset = startOffset;
  let jumped = false;
  let jumps = 0;

  while (pos < bytes.length && jumps < 10) {
    const len = bytes[pos];
    if (len === 0) {
      if (!jumped) nextOffset = pos + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= bytes.length) return { name: '', nextOffset: bytes.length };
      if (!jumped) nextOffset = pos + 2;
      pos = ((len & 0x3f) << 8) | bytes[pos + 1];
      jumped = true;
      jumps++;
      continue;
    }
    if (len > 63 || pos + 1 + len > bytes.length) {
      return { name: '', nextOffset: bytes.length };
    }
    let label = '';
    for (let i = 0; i < len; i++) {
      const c = bytes[pos + 1 + i];
      if (c >= 0x21 && c <= 0x7e) label += String.fromCharCode(c);
    }
    if (label) labels.push(label);
    pos += 1 + len;
    if (!jumped) nextOffset = pos;
  }

  return { name: normalizeDomain(labels.join('.')), nextOffset };
}

function parseDnsPayload(bytes) {
  if (bytes.length < 12) return null;
  const qdCount = Math.min((bytes[4] << 8) | bytes[5], 16);
  const anCount = Math.min((bytes[6] << 8) | bytes[7], 24);
  if (qdCount === 0 && anCount === 0) return null;

  let offset = 12;
  const questions = [];
  for (let i = 0; i < qdCount && offset < bytes.length; i++) {
    const { name, nextOffset } = parseDnsName(bytes, offset);
    offset = nextOffset;
    if (offset + 4 > bytes.length) break;
    offset += 4;
    if (name && name.includes('.')) questions.push(name);
  }

  const answers = [];
  for (let i = 0; i < anCount && offset < bytes.length; i++) {
    const { name, nextOffset } = parseDnsName(bytes, offset);
    offset = nextOffset;
    if (offset + 10 > bytes.length) break;
    const type = (bytes[offset] << 8) | bytes[offset + 1];
    const ttl =
      ((bytes[offset + 4] << 24) >>> 0) +
      (bytes[offset + 5] << 16) +
      (bytes[offset + 6] << 8) +
      bytes[offset + 7];
    const rdLength = (bytes[offset + 8] << 8) | bytes[offset + 9];
    const rdataStart = offset + 10;
    if (rdataStart + rdLength > bytes.length) break;

    let ip = null;
    let cname = null;
    if (type === 1 && rdLength === 4) {
      ip = `${bytes[rdataStart]}.${bytes[rdataStart + 1]}.${bytes[rdataStart + 2]}.${bytes[rdataStart + 3]}`;
    } else if (type === 5) {
      cname = parseDnsName(bytes, rdataStart).name || null;
    }
    if (name && name.includes('.')) answers.push({ name, ip, cname, ttl });
    offset = rdataStart + rdLength;
  }

  return { questions, answers };
}

function extractTlsSni(payload) {
  if (payload.length < 44 || payload[0] !== 0x16 || payload[5] !== 0x01) return null;
  let pos = 43;
  const sessIdLen = payload[pos];
  pos += 1 + sessIdLen;
  if (payload.length <= pos + 2) return null;

  const cipherLen = (payload[pos] << 8) | payload[pos + 1];
  pos += 2 + cipherLen;
  if (payload.length <= pos + 1) return null;

  const compLen = payload[pos];
  pos += 1 + compLen;
  if (payload.length <= pos + 2) return null;

  const extTotalLen = (payload[pos] << 8) | payload[pos + 1];
  pos += 2;
  const limit = Math.min(pos + extTotalLen, payload.length);

  while (pos + 4 <= limit) {
    const extType = (payload[pos] << 8) | payload[pos + 1];
    const extLen = (payload[pos + 2] << 8) | payload[pos + 3];
    pos += 4;
    if (extType === 0x0000 && extLen >= 5 && pos + extLen <= limit) {
      const nameType = payload[pos + 2];
      const nameLen = (payload[pos + 3] << 8) | payload[pos + 4];
      if (nameType === 0 && pos + 5 + nameLen <= limit) {
        let sni = '';
        for (let i = 0; i < nameLen; i++) {
          const ch = payload[pos + 5 + i];
          if (ch >= 0x21 && ch <= 0x7e) sni += String.fromCharCode(ch);
        }
        return normalizeDomain(sni);
      }
    }
    pos += extLen;
  }
  return null;
}

function extractTelemetryFromBytes(bytes) {
  const startTime = performance.now();
  const extracted = extractPackets(bytes, startTime);
  if (!extracted.valid) {
    const err = new Error('Malformed or unsupported capture header. Expected valid .pcap or .pcapng binary.');
    err.statusCode = 422;
    throw err;
  }

  let tcpCount = 0;
  let udpCount = 0;
  let truncated = extracted.truncated;
  const dnsMap = new Map();
  const tlsRecords = [];
  const httpRecords = [];
  const decoder = new TextDecoder('utf-8', { fatal: false });

  let sinceCheck = 0;
  for (let i = 0; i < extracted.frames.length; i++) {
    if (++sinceCheck >= TIME_CHECK_INTERVAL) {
      sinceCheck = 0;
      if (performance.now() - startTime >= CPU_TIME_LIMIT_MS) {
        truncated = true;
        break;
      }
    }

    const { data: frame, linkType: lt } = extracted.frames[i];
    let offset = lt === LINKTYPE_ETHERNET ? 14 : lt === LINKTYPE_LINUX_SLL ? 16 : lt === LINKTYPE_RAW ? 0 : 14;
    if (offset >= frame.length) continue;

    if (lt === LINKTYPE_ETHERNET && frame.length >= 18) {
      const etherType = (frame[12] << 8) | frame[13];
      if (etherType === 0x8100 || etherType === 0x88a8) offset = 18;
    }

    const ipVer = (frame[offset] >> 4) & 0x0f;
    let proto = 0;
    let l4Offset = 0;
    let srcIP = '';
    let dstIP = '';

    if (ipVer === 4) {
      const ipHdrLen = (frame[offset] & 0x0f) * 4;
      if (ipHdrLen < 20 || offset + ipHdrLen > frame.length) continue;
      proto = frame[offset + 9];
      srcIP = `${frame[offset + 12]}.${frame[offset + 13]}.${frame[offset + 14]}.${frame[offset + 15]}`;
      dstIP = `${frame[offset + 16]}.${frame[offset + 17]}.${frame[offset + 18]}.${frame[offset + 19]}`;
      l4Offset = offset + ipHdrLen;
    } else if (ipVer === 6) {
      if (offset + 40 > frame.length) continue;
      proto = frame[offset + 6];
      srcIP = 'IPv6';
      dstIP = 'IPv6';
      l4Offset = offset + 40;
    } else {
      continue;
    }

    if (l4Offset >= frame.length) continue;

    if (proto === 17 && l4Offset + 8 <= frame.length) {
      udpCount++;
      const srcPort = (frame[l4Offset] << 8) | frame[l4Offset + 1];
      const dstPort = (frame[l4Offset + 2] << 8) | frame[l4Offset + 3];
      if (srcPort === 53 || dstPort === 53) {
        const dns = parseDnsPayload(frame.subarray(l4Offset + 8));
        if (dns) {
          for (const q of dns.questions) {
            let entry = dnsMap.get(q);
            if (!entry) {
              if (dnsMap.size >= MAX_UNIQUE_DOMAINS) continue;
              entry = { queries: 0, ips: new Set(), cnames: new Set(), ttl: null };
              dnsMap.set(q, entry);
            }
            entry.queries++;
          }
          for (const a of dns.answers) {
            let entry = dnsMap.get(a.name);
            if (!entry) {
              if (dnsMap.size >= MAX_UNIQUE_DOMAINS) continue;
              entry = { queries: 1, ips: new Set(), cnames: new Set(), ttl: a.ttl };
              dnsMap.set(a.name, entry);
            }
            if (a.ip) entry.ips.add(a.ip);
            if (a.cname) entry.cnames.add(a.cname);
            if (a.ttl !== null && a.ttl !== undefined) entry.ttl = a.ttl;
          }
        }
      }
    }

    if (proto === 6 && l4Offset + 20 <= frame.length) {
      tcpCount++;
      const dstPort = (frame[l4Offset + 2] << 8) | frame[l4Offset + 3];
      const tcpHdrLen = ((frame[l4Offset + 12] >> 4) & 0x0f) * 4;
      const payloadOffset = l4Offset + tcpHdrLen;
      if (payloadOffset >= frame.length) continue;

      const payload = frame.subarray(payloadOffset);

      if (payload.length > 45 && payload[0] === 0x16 && payload[5] === 0x01) {
        const sni = extractTlsSni(payload);
        if (sni && tlsRecords.length < 250) {
          tlsRecords.push({ sni, clientIP: srcIP, serverIP: dstIP, serverPort: dstPort });
        }
      }

      if (payload.length > 10) {
        const sample = decoder.decode(payload.subarray(0, Math.min(payload.length, 1024)));
        const reqMatch = sample.match(HTTP_REQUEST_LINE_REGEX);
        if (reqMatch && httpRecords.length < 250) {
          const method = reqMatch[1].toUpperCase();
          const path = reqMatch[2].slice(0, 200);
          const hostMatch = sample.match(HOST_HEADER_REGEX);
          const host = hostMatch ? normalizeDomain(hostMatch[1]) : dstIP;
          httpRecords.push({
            method,
            host,
            path,
            hasIdpCookie: IDP_COOKIE_REGEX.test(sample)
          });
        }
      }
    }
  }

  const dnsEntries = [];
  for (const [domain, info] of dnsMap.entries()) {
    dnsEntries.push({
      domain,
      queries: info.queries,
      ips: Array.from(info.ips).slice(0, 8),
      cnames: Array.from(info.cnames).slice(0, 4),
      ttl: info.ttl
    });
  }

  return {
    totalPackets: extracted.totalPackets,
    parsedFrames: extracted.frames.length,
    tcpCount,
    udpCount,
    truncated,
    parsedBy: 'worker',
    dnsEntries,
    tlsRecords,
    httpRecords,
    flowBehaviors: []
  };
}

// ---------------------------------------------------------------------------
// BEHAVIORAL THREAT HUNTING + CORRELATION + ENRICHMENT ENGINE
// ---------------------------------------------------------------------------

async function scoreAndEnrichTelemetry(telemetry, filename, env) {
  const findings = [];
  const domains = [];
  const tlsSessions = [];
  const httpFlows = [];
  const netflows = [];
  const iocMatches = [];
  const lookalikeDomains = [];
  const suspiciousSNIs = [];
  const redirectChains = [];
  const loginPOSTs = [];
  const hostSignals = new Map();
  const evalCache = new Map();

  let threatScore = 0;
  let foundCosAbuse = false;

  function evalHost(rawDomain) {
    const clean = normalizeDomain(rawDomain);
    if (!clean) return { clean: '', benign: false, squat: null, cosAbuse: null };
    let cached = evalCache.get(clean);
    if (cached) return cached;
    const benign = isDomainBenign(clean);
    const cosAbuse = benign ? null : evaluateCloudStorageAbuse(clean);
    const squat = benign || cosAbuse ? null : evaluateComboSquat(clean, false);
    cached = { clean, benign, squat, cosAbuse };
    evalCache.set(clean, cached);
    return cached;
  }

  const domainMap = new Map();
  for (const item of (telemetry.dnsEntries || []).slice(0, MAX_UNIQUE_DOMAINS)) {
    const clean = normalizeDomain(item.domain);
    if (!clean) continue;
    domainMap.set(clean, {
      queries: Number(item.queries) || 1,
      ips: Array.isArray(item.ips) ? item.ips.slice(0, 8).map(String) : [],
      cnames: Array.isArray(item.cnames) ? item.cnames.slice(0, 4).map(String) : [],
      ttl: item.ttl ?? null
    });
  }

  // 1. Behavioral Network Hunting (Beacons, Persistent Tunnels, Exfiltration, SNI-less TLS)
  const enrichmentCandidates = [];
  const flowBehaviors = Array.isArray(telemetry.flowBehaviors) ? telemetry.flowBehaviors.slice(0, 400) : [];

  for (const fb of flowBehaviors) {
    const serverPort = Number(fb.serverPort) || 0;
    if (serverPort >= 49152) continue;

    const hostLabel = normalizeDomain(fb.domain) || String(fb.serverIP || '');
    if (!hostLabel) continue;
    const isBenign = fb.domain ? isDomainBenign(fb.domain) : false;

    if (!hostSignals.has(hostLabel)) hostSignals.set(hostLabel, new Set());
    let flowRisk = isBenign ? 'benign' : 'neutral';

    // A. Periodic C2 Beaconing (Requires >= 8 check-ins & low CV jitter)
    if (!isBenign && Number(fb.beaconScore) >= 65 && Number(fb.beaconCount) >= 8) {
      const score = Number(fb.beaconScore);
      const isHighConfidence = score >= 80;
      flowRisk = isHighConfidence ? 'critical' : 'high';
      threatScore += isHighConfidence ? 40 : 25;
      hostSignals.get(hostLabel).add('c2-beacon');
      redirectChains.push(`${fb.clientIP} -> ${hostLabel}:${serverPort} periodic beacon (~${fb.avgIntervalSec}s, jitter ${fb.jitterPct}%)`);

      findings.push({
        title: `Behavioral Hunt: Periodic C2 Beaconing Detected (${fb.avgIntervalSec}s Interval)`,
        description: `Endpoint ${fb.clientIP} exhibited ${fb.beaconCount} periodic check-ins to '${hostLabel}:${serverPort}' with ${fb.jitterPct}% timing jitter (Coefficient of Variation), matching automated C2 heartbeat behavior.`,
        severity: isHighConfidence ? 'critical' : 'high',
        evidence: [
          { field: 'Beacon Destination', value: `${hostLabel}:${serverPort}`, context: `${fb.proto} · ${fb.beaconCount} check-ins` },
          { field: 'Timing Regularity', value: `Every ~${fb.avgIntervalSec}s (±${fb.jitterPct}% jitter)`, context: `Beacon Score: ${score}/100` }
        ],
        mitigation: 'Isolate endpoint and inspect the process holding an open socket to this destination for C2 implants (Cobalt Strike, Sliver, Mythic, or custom RAT).'
      });

      iocMatches.push({
        severity: isHighConfidence ? 'critical' : 'high',
        value: `${hostLabel}:${serverPort}`,
        type: `C2 Beacon (~${fb.avgIntervalSec}s)`
      });

      if (fb.domain && !/^\d+\.\d+\.\d+\.\d+$/.test(fb.domain)) {
        enrichmentCandidates.push({
          domain: fb.domain,
          suspectedTTP: 'c2-beacon',
          riskScore: score,
          priority: 1
        });
      }
    }

    // B. Long-Lived Persistent Connection (Reverse Shell / RMM / Interactive C2 Tunnel)
    if (!isBenign && Number(fb.durationSec) >= 300 && Number(fb.packets) >= 40) {
      if (flowRisk !== 'critical') flowRisk = 'high';
      threatScore += 25;
      hostSignals.get(hostLabel).add('long-connection');
      findings.push({
        title: `Behavioral Hunt: Long-Lived Persistent Session (${Math.round(fb.durationSec)}s)`,
        description: `Host ${fb.clientIP} maintained an active session with '${hostLabel}:${serverPort}' for ${fb.durationSec}s across ${fb.packets} packets, characteristic of an interactive C2 tunnel or unauthorized RMM session.`,
        severity: 'high',
        evidence: [
          { field: 'Persistent Flow', value: `${fb.clientIP} -> ${hostLabel}:${serverPort}`, context: `Duration: ${fb.durationSec}s` },
          { field: 'Volume', value: `${fb.packets} packets (${fb.bytesOut}B out / ${fb.bytesIn}B in)`, context: 'Sustained Session' }
        ],
        mitigation: 'Verify whether an approved remote-support session was active; otherwise terminate socket and collect memory/process telemetry.'
      });
      iocMatches.push({
        severity: 'high',
        value: `${hostLabel}:${serverPort}`,
        type: `Long Connection (${Math.round(fb.durationSec)}s)`
      });
    }

    // C. Direct-to-IP / SNI-Less HTTPS Evasion
    if (!fb.domain && !fb.hasSni && (serverPort === 443 || serverPort === 8443) && Number(fb.packets) >= 12) {
      if (flowRisk !== 'critical') flowRisk = 'high';
      threatScore += 20;
      hostSignals.get(hostLabel).add('direct-ip-tls');
      findings.push({
        title: 'Behavioral Hunt: Direct-to-IP TLS Session Without SNI (MITRE T1071.001)',
        description: `Client ${fb.clientIP} established encrypted TLS traffic directly to IP ${fb.serverIP}:${serverPort} without a DNS lookup or TLS Server Name Indication (SNI), a common C2 evasion technique.`,
        severity: 'high',
        evidence: [
          { field: 'Target Socket', value: `${fb.serverIP}:${serverPort}`, context: 'No DNS / No TLS SNI' },
          { field: 'Flow Volume', value: `${fb.packets} packets (${fb.bytesOut}B out / ${fb.bytesIn}B in)`, context: 'Direct IP Egress' }
        ],
        mitigation: 'Inspect endpoint process initiating raw IP TLS connections and block unapproved direct-IP egress at perimeter firewall.'
      });
      iocMatches.push({
        severity: 'high',
        value: `${fb.serverIP}:${serverPort}`,
        type: 'SNI-Less Direct-IP TLS'
      });
    }

    // D. Asymmetric Outbound Data Staging / Exfiltration
    if (!isBenign && Number(fb.bytesOut) >= 500000 && Number(fb.bytesOut) > Number(fb.bytesIn) * 4) {
      if (flowRisk !== 'critical') flowRisk = 'high';
      threatScore += 25;
      hostSignals.get(hostLabel).add('exfiltration-asymmetry');
      findings.push({
        title: 'Behavioral Hunt: Asymmetric Outbound Data Transfer (Potential Exfiltration)',
        description: `Endpoint ${fb.clientIP} transmitted ${(fb.bytesOut / 1024).toFixed(1)} KB outbound to '${hostLabel}' vs ${(fb.bytesIn / 1024).toFixed(1)} KB inbound (>4:1 upload asymmetry).`,
        severity: 'high',
        evidence: [
          { field: 'Destination', value: hostLabel, context: `${fb.proto}:${serverPort}` },
          { field: 'Byte Ratio', value: `${(fb.bytesOut / 1024).toFixed(1)} KB Out / ${(fb.bytesIn / 1024).toFixed(1)} KB In`, context: 'Upload-Heavy Flow' }
        ],
        mitigation: 'Review proxy/DLP logs and endpoint file-access telemetry for archived data staged prior to transfer.'
      });
    }

    netflows.push({
      clientIP: String(fb.clientIP || 'internal'),
      serverIP: String(fb.serverIP || ''),
      serverPort,
      proto: String(fb.proto || 'TCP'),
      domain: normalizeDomain(fb.domain) || '',
      packets: Number(fb.packets) || 0,
      bytesOut: Number(fb.bytesOut) || 0,
      bytesIn: Number(fb.bytesIn) || 0,
      durationSec: Number(fb.durationSec) || 0,
      beaconCount: Number(fb.beaconCount) || 0,
      avgIntervalSec: fb.avgIntervalSec ?? null,
      jitterPct: fb.jitterPct ?? null,
      beaconScore: Number(fb.beaconScore) || 0,
      risk: flowRisk
    });
  }

  // 2. Evaluate TLS Sessions
  const seenSni = new Set();
  for (const tls of (telemetry.tlsRecords || []).slice(0, 400)) {
    const { clean: sni, squat, cosAbuse } = evalHost(tls.sni);
    if (!sni) continue;

    if (!domainMap.has(sni) && domainMap.size < MAX_UNIQUE_DOMAINS) {
      domainMap.set(sni, {
        queries: 0,
        ips: tls.serverIP ? [String(tls.serverIP)] : [],
        cnames: [],
        ttl: null
      });
    }

    if (tlsSessions.length < MAX_DISPLAY_TLS_SESSIONS) {
      tlsSessions.push({
        sni,
        clientIP: String(tls.clientIP || '—'),
        serverIP: String(tls.serverIP || '—'),
        serverPort: Number(tls.serverPort) || 443,
        tlsVersion: String(tls.tlsVersion || 'TLSv1.3'),
        alpn: String(tls.alpn || 'h2'),
        isSuspicious: Boolean(squat || cosAbuse || hostSignals.get(sni)?.has('c2-beacon'))
      });
    }

    if (squat && !seenSni.has(sni)) {
      seenSni.add(sni);
      suspiciousSNIs.push(sni);
      if (!hostSignals.has(sni)) hostSignals.set(sni, new Set());
      hostSignals.get(sni).add('masquerading');
    }
  }

  // 3. Evaluate HTTP Flows
  for (const req of (telemetry.httpRecords || []).slice(0, 400)) {
    const method = String(req.method || 'GET').toUpperCase().slice(0, 10);
    const path = String(req.path || '/').slice(0, 200);
    const { clean: host, squat: hostSquat } = evalHost(req.host);
    if (!host) continue;

    if (!domainMap.has(host) && !/^\d+\.\d+\.\d+\.\d+$/.test(host) && domainMap.size < MAX_UNIQUE_DOMAINS) {
      domainMap.set(host, { queries: 0, ips: [], cnames: [], ttl: null });
    }

    const isLogin = CREDENTIAL_PATH_REGEX.test(path);
    const hasIdpCookie = Boolean(req.hasIdpCookie);

    if (httpFlows.length < MAX_DISPLAY_HTTP_FLOWS) {
      httpFlows.push({
        method,
        host,
        path: path.length > 120 ? path.slice(0, 117) + '...' : path,
        statusCode: 200,
        location: hostSquat ? hostSquat.brand : null,
        proxyTarget: hostSquat ? hostSquat.brand : null,
        isLogin,
        hasSetCookie: method === 'POST' || hasIdpCookie,
        hasIdpCookie
      });
    }

    if (method === 'POST' && isLogin) {
      loginPOSTs.push(`POST ${host}${path}`);
    }

    if (!hostSignals.has(host)) hostSignals.set(host, new Set());

    if (RELAY_ARTIFACT_REGEX.test(path)) {
      hostSignals.get(host).add('relay-artifact');
      threatScore += 25;
      findings.push({
        title: 'Reverse-Proxy Relay Path Artifact (AiTM Tooling Signature)',
        description: `Request '${method} ${host}${path}' matches the randomized asset-loader pattern used by AiTM reverse-proxy phishing kits.`,
        severity: 'high',
        evidence: [{ field: 'URI Path', value: path, context: 'Reverse-Proxy Relay Artifact' }],
        mitigation: 'Investigate destination host further and corroborate with sandbox intelligence.'
      });
    }

    if (isLogin) {
      hostSignals.get(host).add('credential-lure');
      if (hostSquat) {
        threatScore += 20;
        findings.push({
          title: `Credential/Financial Lure Path Requested on Impersonated ${hostSquat.brand} Host`,
          description: `Host '${host}' (impersonating ${hostSquat.brand}) received credential/billing path '${path}'.`,
          severity: 'critical',
          evidence: [{ field: 'URI Path', value: path, context: 'AiTM Credential/Financial Lure' }],
          mitigation: 'Revoke active session cookies/tokens exchanged with this host and enforce FIDO2 MFA.'
        });
      } else if (!isDomainBenign(host)) {
        findings.push({
          title: 'Credential/Financial-Pattern Request to Unverified Host',
          description: `Unverified host '${host}' received credential or billing URI '${path}'.`,
          severity: 'medium',
          evidence: [{ field: 'URI Path', value: path, context: 'Unverified Host' }],
          mitigation: 'Corroborate this host against sandbox/reputation intelligence before blocking.'
        });
      }
    }
  }

  // 4. Evaluate Deduplicated Domains (Masquerading, Cloud Buckets, True Fast-Flux DNS)
  const unclassifiedCandidates = [];

  for (const [dom, info] of domainMap.entries()) {
    const { benign, squat, cosAbuse } = evalHost(dom);
    if (!hostSignals.has(dom)) hostSignals.set(dom, new Set());

    if (!benign && info.ttl !== null && info.ttl <= 60 && info.ips.length >= 5) {
      threatScore += 20;
      hostSignals.get(dom).add('fast-flux-dns');
      findings.push({
        title: `Behavioral Hunt: Fast-Flux DNS IP Rotation (${info.ttl}s TTL · ${info.ips.length} IPs)`,
        description: `Unverified domain '${dom}' returned ${info.ips.length} distinct A-record IPs with a ${info.ttl}s TTL across ${info.queries} queries, indicative of fast-flux C2/phishing hosting.`,
        severity: 'high',
        evidence: [
          { field: 'Domain', value: dom, context: `TTL: ${info.ttl}s · ${info.queries} queries` },
          { field: 'Resolved IP Pool', value: info.ips.join(', '), context: `${info.ips.length} Rotating IPs` }
        ],
        mitigation: 'Pivot on ASN diversity across resolved IPs and block domain if unassociated with a sanctioned CDN.'
      });
    }

    if (cosAbuse) {
      foundCosAbuse = true;
      hostSignals.get(dom).add('staging-infra');
      threatScore += cosAbuse.riskScore;
      findings.push({
        title: 'Cloud Object Storage (COS) Phishing Staging Abuse',
        description: `Observed high-entropy numeric bucket '${dom}' on ${cosAbuse.provider}, matching second-stage payload/phishing staging infrastructure.`,
        severity: 'critical',
        evidence: [
          { field: 'Storage Bucket', value: cosAbuse.bucket, context: 'High-Entropy Numeric Bucket' },
          { field: 'Hosting Service', value: cosAbuse.provider, context: 'Abused Public Cloud Storage' }
        ],
        mitigation: 'Block bucket FQDN at web proxy and inspect endpoints that downloaded payloads from it.'
      });
      iocMatches.push({ severity: 'critical', value: dom, type: 'Cloud Bucket Abuse' });
      enrichmentCandidates.push({ domain: dom, suspectedTTP: 'staging-infra', riskScore: cosAbuse.riskScore, priority: 2 });
    }

    if (squat) {
      lookalikeDomains.push(dom);
      hostSignals.get(dom).add('masquerading');
      threatScore += squat.riskScore;
      findings.push({
        title: `Masquerading: Combo-Squatted ${squat.brand} Domain (MITRE T1036.005)`,
        description: `Domain '${dom}' impersonates ${squat.brand} infrastructure (${squat.canonical}) with ${squat.confidence} confidence (TLD: .${squat.tld}).`,
        severity: squat.confidence === 'HIGH' ? 'critical' : 'high',
        evidence: [
          { field: 'Observed Host', value: dom, context: `Spoofed Infrastructure (.${squat.tld})` },
          { field: 'Impersonated Service', value: squat.brand, context: `${squat.category} Infrastructure` }
        ],
        mitigation: 'Sinkhole domain in recursive DNS resolvers and treat any credential/RMM activity toward it as compromised.'
      });
      iocMatches.push({
        severity: squat.confidence === 'HIGH' ? 'critical' : 'high',
        value: dom,
        type: `Combo-Squat (${squat.category})`
      });
      enrichmentCandidates.push({
        domain: dom,
        suspectedTTP: squat.category === 'RMM' ? 'masquerading-rmm' : 'masquerading-idp',
        riskScore: squat.riskScore,
        priority: 1
      });
    }

    if (!benign && !squat && !cosAbuse) {
      unclassifiedCandidates.push({ domain: dom, queries: info.queries || 1 });
    }

    let displayIps = ['— (Observed via SNI/HTTP/DNS Query)'];
    if (info.ips.length > 0) displayIps = info.ips;
    else if (info.cnames.length > 0) displayIps = info.cnames.map((c) => `CNAME: ${c}`);

    domains.push({
      domain: dom,
      ips: displayIps,
      queryCount: info.queries,
      brand: squat ? squat.brand : null,
      isLookalike: Boolean(squat),
      verified: benign,
      ttl: info.ttl !== null && info.ttl !== undefined ? `${info.ttl}s` : 'n/a'
    });
  }

  // 5. Concurrent Threat-Intel Corroboration
  unclassifiedCandidates
    .sort((a, b) => b.queries - a.queries)
    .forEach((c) => enrichmentCandidates.push({ domain: c.domain, suspectedTTP: 'unclassified', riskScore: c.queries, priority: 3 }));

  const seenCandidates = new Set();
  const candidatesToQuery = enrichmentCandidates
    .sort((a, b) => a.priority - b.priority || b.riskScore - a.riskScore)
    .filter((c) => {
      if (seenCandidates.has(c.domain)) return false;
      seenCandidates.add(c.domain);
      return true;
    })
    .slice(0, MAX_ENRICHMENT_CANDIDATES);

  const strongCorroboratedDomains = [];
  if (candidatesToQuery.length > 0 && env) {
    const settledEnrichments = await Promise.allSettled(
      candidatesToQuery.map((c) => enrichCandidate(c, env))
    );

    settledEnrichments.forEach((entry, idx) => {
      if (entry.status !== 'fulfilled' || !entry.value) return;
      const result = entry.value;
      const candidate = candidatesToQuery[idx];

      if (result.strength === 'strong') {
        strongCorroboratedDomains.push(result.domain);
      }
      if (!hostSignals.has(result.domain)) hostSignals.set(result.domain, new Set());
      hostSignals.get(result.domain).add('threat-intel-corroborated');

      // Escalate matching NetFlow edge risk if corroborated
      for (const nf of netflows) {
        if (nf.domain === result.domain && nf.risk !== 'critical') {
          nf.risk = result.strength === 'strong' ? 'critical' : 'high';
        }
      }

      const familyLabel = result.families.length ? result.families.join(', ') : 'unattributed';
      const sourceLabel = result.sources.join(' + ');
      const sampleRef = result.sampleIds.length ? ` [Sample: ${result.sampleIds[0]}]` : '';

      if (candidate.suspectedTTP === 'unclassified') {
        const weight = result.strength === 'strong' ? 30 : 15;
        threatScore += weight;
        const sev = result.strength === 'strong' ? 'high' : 'medium';
        findings.push({
          title: `Threat-Intel Corroborated Infrastructure (${familyLabel})`,
          description: `'${candidate.domain}' matched public detonations in ${sourceLabel}${sampleRef}.`,
          severity: sev,
          evidence: [{ field: 'Corroborating Source(s)', value: `${sourceLabel}${sampleRef}`, context: familyLabel }],
          mitigation: 'Block domain pending internal investigation and pivot on communicating endpoints.'
        });
        iocMatches.push({ severity: sev, value: candidate.domain, type: 'Threat-Intel Corroboration' });
      } else {
        const weight = result.strength === 'strong' ? 15 : 8;
        threatScore += weight;
        findings.push({
          title: `Corroboration: ${familyLabel !== 'unattributed' ? familyLabel : 'Malicious Activity'} Confirmed for ${candidate.domain}`,
          description: `${sourceLabel} independently corroborates behavioral findings on '${candidate.domain}' (${result.strength} TTP match)${sampleRef}.`,
          severity: 'critical',
          evidence: [{ field: 'Corroborating Source(s)', value: `${sourceLabel}${sampleRef}`, context: `${candidate.suspectedTTP} (${result.strength})` }],
          mitigation: 'Treat compromise as confirmed; isolate host, block infrastructure, and revoke credentials.'
        });
        iocMatches.push({ severity: 'critical', value: candidate.domain, type: 'Threat-Intel Corroboration' });
      }
    });
  }

  // 6. Compound Per-Host Multi-Technique Correlation
  for (const [host, tags] of hostSignals.entries()) {
    if (tags.size >= 2) {
      const tagList = Array.from(tags).join(', ');
      threatScore += 30;
      redirectChains.push(`${host} exhibited compound behavioral & TTP signals: ${tagList}`);
      findings.push({
        title: `Compound Threat Chain Confirmed on ${host}`,
        description: `Host '${host}' triggered multiple independent behavioral/TTP indicators (${tagList}) — high-confidence active intrusion or AiTM/C2 infrastructure.`,
        severity: 'critical',
        evidence: [{ field: 'Combined Signals', value: tagList, context: 'Multi-Technique Correlation' }],
        mitigation: 'Contain communicating endpoints immediately, block host at perimeter, and revoke active sessions.'
      });
      iocMatches.push({ severity: 'critical', value: host, type: 'Compound Behavior Chain' });
    }
  }

  // 7. Multi-Stage AiTM Session Replay Check
  const accessesIdpAuthCdn = domains.some((d) => hasSuffixInSet(d.domain, IDP_LEGIT_SET));
  const hasConfirmedAitmOrigin =
    lookalikeDomains.length > 0 ||
    foundCosAbuse ||
    strongCorroboratedDomains.length > 0;

  if (hasConfirmedAitmOrigin && accessesIdpAuthCdn) {
    const originDomain = lookalikeDomains[0] || strongCorroboratedDomains[0] || 'suspect staging origin';
    threatScore += 25;
    const campaignEvidence = `${originDomain} co-occurs with live identity-provider authentication traffic in the same capture`;
    redirectChains.push(campaignEvidence);
    findings.push({
      title: 'Multi-Stage AiTM Session Replay Pattern Detected',
      description: 'Correlated a suspect/impersonated origin with traffic to legitimate identity-provider authentication infrastructure in the same capture.',
      severity: 'critical',
      evidence: [{ field: 'Attack Chain', value: campaignEvidence, context: 'Multi-Stage AiTM Infrastructure' }],
      mitigation: 'Enforce FIDO2/WebAuthn phishing-resistant hardware keys across enterprise identities.'
    });
    iocMatches.push({ severity: 'critical', value: campaignEvidence, type: 'AiTM Multi-Stage Chain' });
  }

  if (telemetry.truncated) {
    findings.push({
      title: '[Resource Guard] Analysis Completed within 8ms Budget',
      description: `Parsed ${telemetry.parsedFrames} frames under strict Cloudflare Worker CPU limits. Upload via the web UI to parse 250MB+ captures locally in your browser.`,
      severity: 'low',
      evidence: [{ field: 'Parsed Frames', value: String(telemetry.parsedFrames), context: 'Resource Safeguard' }],
      mitigation: 'Use browser Web Worker mode (default in UI) for full-file behavioral analysis.'
    });
  }

  threatScore = Math.min(100, threatScore);
  const threatLevel =
    threatScore >= 75 ? 'CRITICAL' :
    threatScore >= 50 ? 'HIGH' :
    threatScore >= 25 ? 'MEDIUM' : 'CLEAN';

  const totalDnsQueries = Array.from(domainMap.values()).reduce((sum, d) => sum + (d.queries || 0), 0);

  // Sort NetFlows: critical/high first, then by total bytes descending
  const riskRank = { critical: 0, high: 1, neutral: 2, benign: 3 };
  netflows.sort((a, b) => {
    const rDiff = (riskRank[a.risk] ?? 2) - (riskRank[b.risk] ?? 2);
    if (rDiff !== 0) return rDiff;
    return (b.bytesOut + b.bytesIn) - (a.bytesOut + a.bytesIn);
  });

  return {
    filename,
    summary: {
      threatScore,
      threatLevel,
      findingsCount: findings.length,
      criticalCount: findings.filter((f) => f.severity === 'critical').length,
      highCount: findings.filter((f) => f.severity === 'high').length,
      mediumCount: findings.filter((f) => f.severity === 'medium').length,
      lowCount: findings.filter((f) => f.severity === 'low').length,
      totalPackets: Number(telemetry.totalPackets) || 0,
      tcpFlows: Number(telemetry.tcpCount) || 0,
      udpFlows: Number(telemetry.udpCount) || 0,
      uniqueDomains: domains.length,
      dnsQueriesCount: totalDnsQueries
    },
    findings,
    domains,
    tlsSessions,
    httpFlows,
    netflows: netflows.slice(0, MAX_DISPLAY_NETFLOWS),
    flowTimeline: findings.map((f) => ({
      time: new Date().toISOString(),
      severity: f.severity,
      event: f.title,
      detail: f.description
    })),
    iocMetadata: {
      lookalikeDomains,
      suspiciousSNIs,
      redirectChains,
      loginPOSTs,
      iocMatches
    }
  };
}

// ---------------------------------------------------------------------------
// TURNSTILE MANAGED-WIDGET VERIFICATION & CORS HELPERS
// ---------------------------------------------------------------------------

function parseAllowedHosts(env) {
  return (env?.ALLOWED_HOSTS || 'leadanalystlabs.com,leadanalystlabs.github.io,localhost,127.0.0.1')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
}

function isHostnameAllowed(hostname, allowedHosts) {
  if (!hostname) return false;
  const clean = hostname.toLowerCase();
  return allowedHosts.some((allowed) => {
    if (clean === allowed) return true;
    if (allowed.includes('.') && !/^\d+\.\d+\.\d+\.\d+$/.test(allowed)) {
      return clean.endsWith('.' + allowed);
    }
    return false;
  });
}

function isOriginAllowed(origin, env) {
  if (!origin) return false;
  try {
    const parsed = new URL(origin);
    const host = parsed.hostname.toLowerCase();
    const allowedHosts = parseAllowedHosts(env);
    if (!isHostnameAllowed(host, allowedHosts)) return false;

    if (host === 'localhost' || host === '127.0.0.1') {
      return parsed.protocol === 'http:' || parsed.protocol === 'https:';
    }
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function buildApiHeaders(request, env, extra = {}) {
  const origin = request.headers.get('Origin') || '';
  const headers = { ...API_SECURITY_HEADERS, ...extra };

  if (origin && isOriginAllowed(origin, env)) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    headers['Access-Control-Allow-Headers'] = 'Content-Type, X-Turnstile-Token';
    headers['Access-Control-Max-Age'] = '86400';
    headers['Vary'] = 'Origin';
  }
  return headers;
}

function jsonResponse(body, status, request, env) {
  return new Response(JSON.stringify(body), {
    status,
    headers: buildApiHeaders(request, env, { 'Content-Type': 'application/json; charset=utf-8' })
  });
}

async function verifyTurnstileToken(token, remoteIp, env) {
  if (env?.ALLOW_DEV_BYPASS === 'true' && !env?.TURNSTILE_SECRET_KEY) {
    return { ok: true };
  }
  if (!env?.TURNSTILE_SECRET_KEY) {
    return { ok: false, status: 503, error: 'Turnstile verification secret is not configured on Worker.' };
  }
  if (!token || typeof token !== 'string' || token.length > 2048) {
    return { ok: false, status: 403, error: 'Turnstile verification token required. Complete the check and retry.' };
  }

  try {
    const form = new URLSearchParams();
    form.set('secret', env.TURNSTILE_SECRET_KEY);
    form.set('response', token);
    if (remoteIp) form.set('remoteip', remoteIp);

    const verifyRes = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
      signal: AbortSignal.timeout(3000)
    });

    if (!verifyRes.ok) {
      return { ok: false, status: 502, error: 'Turnstile verification service unavailable.' };
    }

    const outcome = await verifyRes.json();
    if (!outcome.success) {
      const codes = Array.isArray(outcome['error-codes']) ? outcome['error-codes'] : [];
      const expired = codes.includes('timeout-or-duplicate');
      return {
        ok: false,
        status: 403,
        error: expired
          ? 'Turnstile token expired or was already used. Please drop the file again.'
          : 'Turnstile bot verification failed.'
      };
    }

    const allowedHosts = parseAllowedHosts(env);
    if (outcome.hostname && !isHostnameAllowed(outcome.hostname, allowedHosts)) {
      return { ok: false, status: 403, error: 'Turnstile hostname mismatch.' };
    }

    return { ok: true };
  } catch {
    return { ok: false, status: 502, error: 'Turnstile verification timed out.' };
  }
}

// ---------------------------------------------------------------------------
// WORKER FETCH ENTRYPOINT
// ---------------------------------------------------------------------------

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: buildApiHeaders(request, env) });
    }

    if (url.pathname === '/api/demo' && request.method === 'GET') {
      return jsonResponse({ success: true, result: getPortfolioDemoReport() }, 200, request, env);
    }

    if (url.pathname === '/api/analyze' && request.method === 'POST') {
      const contentLength = Number(request.headers.get('Content-Length') || 0);
      const contentType = (request.headers.get('Content-Type') || '').toLowerCase();
      const clientIp = request.headers.get('CF-Connecting-IP') || '';

      try {
        if (contentType.includes('application/json')) {
          if (contentLength > MAX_JSON_BYTES) {
            return jsonResponse({ success: false, error: 'Telemetry payload exceeds 2MB limit.' }, 413, request, env);
          }

          const rawText = await request.text();
          if (rawText.length > MAX_JSON_BYTES) {
            return jsonResponse({ success: false, error: 'Telemetry payload exceeds 2MB limit.' }, 413, request, env);
          }

          let payload;
          try {
            payload = JSON.parse(rawText);
          } catch {
            return jsonResponse({ success: false, error: 'Invalid JSON payload.' }, 400, request, env);
          }

          const token = payload.turnstileToken || request.headers.get('X-Turnstile-Token');
          const auth = await verifyTurnstileToken(token, clientIp, env);
          if (!auth.ok) {
            return jsonResponse({ success: false, error: auth.error }, auth.status, request, env);
          }

          if (!payload.telemetry || typeof payload.telemetry !== 'object') {
            return jsonResponse({ success: false, error: 'Missing telemetry object.' }, 400, request, env);
          }

          const filename = String(payload.filename || 'capture.pcap').slice(0, 128);
          const result = await scoreAndEnrichTelemetry(payload.telemetry, filename, env);
          return jsonResponse({ success: true, result }, 200, request, env);
        }

        if (contentType.includes('multipart/form-data')) {
          if (contentLength > MAX_BYTES + 65536) {
            return jsonResponse(
              { success: false, error: 'File exceeds 10MB Worker limit. Use the web UI to parse 250MB+ files locally.' },
              413,
              request,
              env
            );
          }

          const formData = await request.formData();
          const token = formData.get('cf-turnstile-response') || request.headers.get('X-Turnstile-Token');
          const auth = await verifyTurnstileToken(typeof token === 'string' ? token : '', clientIp, env);
          if (!auth.ok) {
            return jsonResponse({ success: false, error: auth.error }, auth.status, request, env);
          }

          const file = formData.get('pcap') || formData.get('file');
          if (!file || typeof file === 'string') {
            return jsonResponse({ success: false, error: 'No PCAP file provided.' }, 400, request, env);
          }

          const fileName = file.name ? file.name.toLowerCase() : '';
          if (fileName && !fileName.endsWith('.pcap') && !fileName.endsWith('.pcapng') && !fileName.endsWith('.cap')) {
            return jsonResponse(
              { success: false, error: 'Invalid file format. Supported: .pcap, .pcapng, .cap' },
              400,
              request,
              env
            );
          }

          if (file.size > MAX_BYTES) {
            return jsonResponse(
              { success: false, error: 'File exceeds 10MB free-tier Worker limit.' },
              413,
              request,
              env
            );
          }

          const bytes = new Uint8Array(await file.arrayBuffer());
          const telemetry = extractTelemetryFromBytes(bytes);
          const result = await scoreAndEnrichTelemetry(telemetry, file.name || 'capture.pcap', env);
          return jsonResponse({ success: true, result }, 200, request, env);
        }

        return jsonResponse(
          { success: false, error: 'Unsupported Content-Type. Expected application/json or multipart/form-data.' },
          415,
          request,
          env
        );
      } catch (err) {
        const status = err?.statusCode || 400;
        const safeMessage = err?.statusCode ? err.message : 'Unable to process capture payload.';
        return jsonResponse({ success: false, error: safeMessage }, status, request, env);
      }
    }

    if (env?.ASSETS) {
      const assetResponse = await env.ASSETS.fetch(request);
      const modifiedHeaders = new Headers(assetResponse.headers);
      for (const [key, value] of Object.entries(ASSET_SECURITY_HEADERS)) {
        modifiedHeaders.set(key, value);
      }
      return new Response(assetResponse.body, {
        status: assetResponse.status,
        headers: modifiedHeaders
      });
    }

    return jsonResponse({ success: false, error: 'Route not found.' }, 404, request, env);
  }
};

function getPortfolioDemoReport() {
  return {
    filename: 'demo_c2_beacon_and_aitm_campaign.pcapng',
    summary: {
      threatScore: 100,
      threatLevel: 'CRITICAL',
      findingsCount: 4,
      criticalCount: 3,
      highCount: 1,
      mediumCount: 0,
      lowCount: 0,
      totalPackets: 4500,
      tcpFlows: 450,
      udpFlows: 225,
      uniqueDomains: 4,
      dnsQueriesCount: 72
    },
    findings: [
      {
        title: 'Behavioral Hunt: Periodic C2 Beaconing Detected (60.02s Interval)',
        description: "Endpoint 192.168.1.145 exhibited 28 periodic check-ins to 'cloud.screenconnect.com.vu:443' with 4.2% timing jitter (Coefficient of Variation), matching automated C2 heartbeat behavior.",
        severity: 'critical',
        evidence: [
          { field: 'Beacon Destination', value: 'cloud.screenconnect.com.vu:443', context: 'TCP · 28 check-ins' },
          { field: 'Timing Regularity', value: 'Every ~60.02s (±4.2% jitter)', context: 'Beacon Score: 95/100' }
        ],
        mitigation: 'Isolate endpoint and inspect the process holding an open socket to this destination for C2 implants.'
      },
      {
        title: 'Masquerading: Combo-Squatted ConnectWise ScreenConnect Domain (MITRE T1036.005)',
        description: "Domain 'cloud.screenconnect.com.vu' impersonates ConnectWise ScreenConnect infrastructure (screenconnect.com) with HIGH confidence (TLD: .com.vu).",
        severity: 'critical',
        evidence: [
          { field: 'Observed Host', value: 'cloud.screenconnect.com.vu', context: 'Spoofed Infrastructure (.com.vu)' },
          { field: 'Impersonated Service', value: 'ConnectWise ScreenConnect', context: 'RMM Infrastructure' }
        ],
        mitigation: 'Sinkhole domain in recursive DNS resolvers and treat any credential/RMM activity toward it as compromised.'
      },
      {
        title: 'Behavioral Hunt: Direct-to-IP TLS Session Without SNI (MITRE T1071.001)',
        description: 'Client 192.168.1.145 established encrypted TLS traffic directly to IP 185.220.101.44:8443 without a DNS lookup or TLS Server Name Indication (SNI).',
        severity: 'high',
        evidence: [
          { field: 'Target Socket', value: '185.220.101.44:8443', context: 'No DNS / No TLS SNI' },
          { field: 'Flow Volume', value: '64 packets (12400B out / 4820B in)', context: 'Direct IP Egress' }
        ],
        mitigation: 'Inspect endpoint process initiating raw IP TLS connections and block unapproved direct-IP egress.'
      },
      {
        title: 'Compound Threat Chain Confirmed on cloud.screenconnect.com.vu',
        description: "Host 'cloud.screenconnect.com.vu' triggered multiple independent behavioral/TTP indicators (c2-beacon, masquerading, relay-artifact).",
        severity: 'critical',
        evidence: [{ field: 'Combined Signals', value: 'c2-beacon, masquerading, relay-artifact', context: 'Multi-Technique Correlation' }],
        mitigation: 'Contain communicating endpoints immediately, block host at perimeter, and revoke active sessions.'
      }
    ],
    domains: [
      { domain: 'cloud.screenconnect.com.vu', ips: ['104.21.90.211'], queryCount: 28, brand: 'ConnectWise ScreenConnect', isLookalike: true, verified: false, ttl: '60s' },
      { domain: 'r.bnpmail.collaborativeperks.com', ips: ['172.246.243.65'], queryCount: 6, brand: null, isLookalike: false, verified: false, ttl: '300s' },
      { domain: 'login.microsoftonline.com', ips: ['20.190.151.38'], queryCount: 14, brand: 'Microsoft 365', isLookalike: false, verified: true, ttl: '3600s' },
      { domain: 'www.googletagmanager.com', ips: ['142.250.190.42'], queryCount: 24, brand: 'Google Workspace', isLookalike: false, verified: true, ttl: '300s' }
    ],
    tlsSessions: [
      { sni: 'cloud.screenconnect.com.vu', clientIP: '192.168.1.145', serverIP: '104.21.90.211', serverPort: 443, tlsVersion: 'TLSv1.3', alpn: 'h2', isSuspicious: true },
      { sni: 'login.microsoftonline.com', clientIP: '192.168.1.145', serverIP: '20.190.151.38', serverPort: 443, tlsVersion: 'TLSv1.3', alpn: 'h2', isSuspicious: false }
    ],
    httpFlows: [
      { method: 'GET', host: 'cloud.screenconnect.com.vu', path: '/s/d99ba53e17d5509d3416c9785af20a206135adc787804d3c3e164ef096792057.js', statusCode: 200, isLogin: false, hasSetCookie: false, hasIdpCookie: false, proxyTarget: null },
      { method: 'POST', host: 'cloud.screenconnect.com.vu', path: '/UpdateAccountBillinginformation', statusCode: 200, isLogin: true, hasSetCookie: true, hasIdpCookie: true, proxyTarget: 'ConnectWise ScreenConnect' }
    ],
    netflows: [
      { clientIP: '192.168.1.145', serverIP: '104.21.90.211', serverPort: 443, proto: 'TCP', domain: 'cloud.screenconnect.com.vu', packets: 312, bytesOut: 48200, bytesIn: 194500, durationSec: 1680.4, beaconCount: 28, avgIntervalSec: 60.02, jitterPct: 4.2, beaconScore: 95, risk: 'critical' },
      { clientIP: '192.168.1.145', serverIP: '185.220.101.44', serverPort: 8443, proto: 'TCP', domain: '', packets: 64, bytesOut: 12400, bytesIn: 4820, durationSec: 410.2, beaconCount: 9, avgIntervalSec: 45.5, jitterPct: 11.4, beaconScore: 95, risk: 'high' },
      { clientIP: '192.168.1.145', serverIP: '172.246.243.65', serverPort: 443, proto: 'TCP', domain: 'r.bnpmail.collaborativeperks.com', packets: 28, bytesOut: 4120, bytesIn: 18900, durationSec: 3.1, beaconCount: 2, avgIntervalSec: null, jitterPct: null, beaconScore: 0, risk: 'neutral' },
      { clientIP: '192.168.1.145', serverIP: '20.190.151.38', serverPort: 443, proto: 'TCP', domain: 'login.microsoftonline.com', packets: 185, bytesOut: 22100, bytesIn: 142000, durationSec: 18.5, beaconCount: 3, avgIntervalSec: null, jitterPct: null, beaconScore: 0, risk: 'benign' },
      { clientIP: '192.168.1.145', serverIP: '142.250.190.42', serverPort: 443, proto: 'TCP', domain: 'www.googletagmanager.com', packets: 94, bytesOut: 9800, bytesIn: 88400, durationSec: 6.2, beaconCount: 2, avgIntervalSec: null, jitterPct: null, beaconScore: 0, risk: 'benign' }
    ],
    flowTimeline: [
      { time: new Date().toISOString(), severity: 'critical', event: 'Behavioral Hunt: Periodic C2 Beaconing Detected (60.02s Interval)', detail: '192.168.1.145 -> cloud.screenconnect.com.vu:443 (±4.2% jitter)' },
      { time: new Date().toISOString(), severity: 'critical', event: 'Masquerading: Combo-Squatted ConnectWise ScreenConnect Domain', detail: 'DNS & TLS SNI observed for cloud.screenconnect.com.vu' }
    ],
    iocMetadata: {
      lookalikeDomains: ['cloud.screenconnect.com.vu'],
      suspiciousSNIs: ['cloud.screenconnect.com.vu'],
      redirectChains: ['192.168.1.145 -> cloud.screenconnect.com.vu:443 periodic beacon (~60.02s, jitter 4.2%)'],
      loginPOSTs: ['POST cloud.screenconnect.com.vu/UpdateAccountBillinginformation'],
      iocMatches: [
        { severity: 'critical', value: 'cloud.screenconnect.com.vu:443', type: 'C2 Beacon (~60.02s)' },
        { severity: 'high', value: '185.220.101.44:8443', type: 'SNI-Less Direct-IP TLS' }
      ]
    }
  };
}
