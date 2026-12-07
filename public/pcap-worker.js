/**
 * Browser Web Worker: Local PCAP / PCAPNG Behavioral & Metadata Parser
 * Extracts packet timestamps, true client->server byte ratios, DNS, TLS SNI/Version,
 * and HTTP metadata locally in the browser.
 */
'use strict';

const LINKTYPE_ETHERNET = 1;
const LINKTYPE_RAW = 101;
const LINKTYPE_LINUX_SLL = 113;

const MAX_UNIQUE_DOMAINS = 2000;
const MAX_TLS_RECORDS = 300;
const MAX_HTTP_RECORDS = 300;
const MAX_TRACKED_FLOWS = 600;
const MAX_FLOW_TIMESTAMPS = 64;

const HTTP_REQUEST_LINE_REGEX = /^(GET|POST|HEAD|PUT|OPTIONS)\s+([^\s]+)\s+HTTP\/1\.[01]/i;
const HOST_HEADER_REGEX = /^Host:\s*([^\r\n]+)/im;
const IDP_COOKIE_REGEX = /(?:ESTSAUTH|MSISAuth|session_admin_auth|idx=|DT=)/i;

function normalizeDomain(raw) {
  if (!raw) return '';
  return raw.toLowerCase().trim().replace(/^\.+|\.+$/g, '').split(':')[0];
}

function parseDnsName(bytes, startOffset) {
  const labels = [];
  let pos = startOffset;
  let nextOffset = startOffset;
  let jumped = false;
  let jumps = 0;

  while (pos < bytes.length && jumps < 12) {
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
      const ch = bytes[pos + 1 + i];
      if (ch >= 33 && ch <= 126) label += String.fromCharCode(ch);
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

  const questions = [];
  const answers = [];
  let offset = 12;

  for (let i = 0; i < qdCount && offset < bytes.length; i++) {
    const parsed = parseDnsName(bytes, offset);
    offset = parsed.nextOffset;
    if (offset + 4 > bytes.length) return { questions, answers };
    offset += 4;
    if (parsed.name && parsed.name.includes('.')) questions.push(parsed.name);
  }

  for (let i = 0; i < anCount && offset < bytes.length; i++) {
    const parsed = parseDnsName(bytes, offset);
    offset = parsed.nextOffset <= bytes.length ? parsed.nextOffset : bytes.length;
    if (offset + 10 > bytes.length) break;

    const rtype = (bytes[offset] << 8) | bytes[offset + 1];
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
    if (rtype === 1 && rdLength === 4) {
      ip = `${bytes[rdataStart]}.${bytes[rdataStart + 1]}.${bytes[rdataStart + 2]}.${bytes[rdataStart + 3]}`;
    } else if (rtype === 5) {
      cname = parseDnsName(bytes, rdataStart).name || null;
    }
    if (parsed.name && parsed.name.includes('.')) {
      answers.push({ name: parsed.name, ip, cname, ttl });
    }
    offset = rdataStart + rdLength;
  }

  return { questions, answers };
}

function extractTlsClientHello(payload) {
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

  let sni = null;
  let tlsVersion = 'TLSv1.2';
  let alpn = 'http/1.1';

  while (pos + 4 <= limit) {
    const extType = (payload[pos] << 8) | payload[pos + 1];
    const extLen = (payload[pos + 2] << 8) | payload[pos + 3];
    pos += 4;

    if (extType === 0x0000 && extLen >= 5 && pos + extLen <= limit) {
      const nameType = payload[pos + 2];
      const nameLen = (payload[pos + 3] << 8) | payload[pos + 4];
      if (nameType === 0 && pos + 5 + nameLen <= limit) {
        let rawSni = '';
        for (let i = 0; i < nameLen; i++) {
          const ch = payload[pos + 5 + i];
          if (ch >= 33 && ch <= 126) rawSni += String.fromCharCode(ch);
        }
        sni = normalizeDomain(rawSni);
      }
    } else if (extType === 0x002b && extLen >= 3 && pos + extLen <= limit) {
      for (let i = 1; i + 1 < extLen; i += 2) {
        if (payload[pos + i] === 0x03 && payload[pos + i + 1] === 0x04) {
          tlsVersion = 'TLSv1.3';
          break;
        }
      }
    } else if (extType === 0x0010 && extLen >= 4 && pos + extLen <= limit) {
      const protoLen = payload[pos + 2];
      if (protoLen > 0 && pos + 3 + protoLen <= limit) {
        let protoStr = '';
        for (let i = 0; i < protoLen; i++) {
          protoStr += String.fromCharCode(payload[pos + 3 + i]);
        }
        if (protoStr) alpn = protoStr;
      }
    }
    pos += extLen;
  }

  return { sni, tlsVersion, alpn };
}

function isPrivateIPv4(ip) {
  if (!ip) return false;
  if (ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('127.')) return true;
  if (ip.startsWith('172.')) {
    const second = Number(ip.split('.')[1]);
    return second >= 16 && second <= 31;
  }
  return false;
}

self.onmessage = function (e) {
  const buffer = e.data.buffer;
  const bytes = new Uint8Array(buffer);

  if (bytes.byteLength < 24) {
    self.postMessage({ ok: false, error: 'Capture file is smaller than a valid 24-byte PCAP/PCAPNG header.' });
    return;
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = view.getUint32(0, false);

  let totalPackets = 0;
  let tcpCount = 0;
  let udpCount = 0;

  const dnsMap = new Map();
  const ipToDomain = new Map();
  const cnameToRoot = new Map();
  const tlsRecords = [];
  const seenTlsKeys = new Set();
  const httpRecords = [];
  const flowMap = new Map();
  const decoder = new TextDecoder('utf-8', { fatal: false });

  function resolveRootDomain(name) {
    let cur = name;
    let depth = 0;
    while (cnameToRoot.has(cur) && depth < 6) {
      cur = cnameToRoot.get(cur);
      depth++;
    }
    return cur;
  }

  function recordFlow(srcIP, dstIP, srcPort, dstPort, proto, payloadLen, tsSec, sniOrHost, isSynOnly) {
    const srcPriv = isPrivateIPv4(srcIP);
    const dstPriv = isPrivateIPv4(dstIP);

    let clientIP = srcIP;
    let serverIP = dstIP;
    let serverPort = dstPort;
    let isOutbound = true;

    if (srcPriv && !dstPriv) {
      clientIP = srcIP;
      serverIP = dstIP;
      serverPort = dstPort;
      isOutbound = true;
    } else if (!srcPriv && dstPriv) {
      clientIP = dstIP;
      serverIP = srcIP;
      serverPort = srcPort;
      isOutbound = false;
    } else if (srcPort >= 49152 && dstPort < 49152) {
      clientIP = srcIP;
      serverIP = dstIP;
      serverPort = dstPort;
      isOutbound = true;
    } else if (dstPort >= 49152 && srcPort < 49152) {
      clientIP = dstIP;
      serverIP = srcIP;
      serverPort = srcPort;
      isOutbound = false;
    }

    if (serverPort >= 49152) return;

    if (isPrivateIPv4(serverIP) || serverIP === '255.255.255.255' || serverIP.startsWith('224.') || serverIP.startsWith('239.')) {
      return;
    }

    const key = `${clientIP}->${serverIP}:${serverPort}/${proto}`;
    let flow = flowMap.get(key);
    if (!flow) {
      if (flowMap.size >= MAX_TRACKED_FLOWS) return;
      const mappedDomain = sniOrHost || (ipToDomain.has(serverIP) ? resolveRootDomain(ipToDomain.get(serverIP)) : '');
      flow = {
        clientIP,
        serverIP,
        serverPort,
        proto,
        domain: mappedDomain,
        packets: 0,
        bytesOut: 0,
        bytesIn: 0,
        firstTs: tsSec,
        lastTs: tsSec,
        hasSni: Boolean(sniOrHost),
        outboundTs: []
      };
      flowMap.set(key, flow);
    }

    flow.packets++;
    if (sniOrHost) {
      flow.domain = sniOrHost;
      flow.hasSni = true;
    } else if (!flow.domain && ipToDomain.has(serverIP)) {
      flow.domain = resolveRootDomain(ipToDomain.get(serverIP));
    }

    if (tsSec > 0) {
      if (tsSec < flow.firstTs) flow.firstTs = tsSec;
      if (tsSec > flow.lastTs) flow.lastTs = tsSec;
    }

    if (isOutbound) {
      flow.bytesOut += payloadLen;
      if ((isSynOnly || payloadLen >= 24) && tsSec > 0 && flow.outboundTs.length < MAX_FLOW_TIMESTAMPS) {
        const prev = flow.outboundTs[flow.outboundTs.length - 1];
        if (prev === undefined || tsSec - prev >= 1.0) {
          flow.outboundTs.push(tsSec);
        }
      }
    } else {
      flow.bytesIn += payloadLen;
    }
  }

  function processFrame(frame, linkType, tsSec) {
    totalPackets++;
    let offset = linkType === LINKTYPE_ETHERNET ? 14 : linkType === LINKTYPE_LINUX_SLL ? 16 : linkType === LINKTYPE_RAW ? 0 : 14;
    if (offset >= frame.length) return;

    if (linkType === LINKTYPE_ETHERNET && frame.length >= 18) {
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
      if (ipHdrLen < 20 || offset + ipHdrLen > frame.length) return;
      proto = frame[offset + 9];
      srcIP = `${frame[offset + 12]}.${frame[offset + 13]}.${frame[offset + 14]}.${frame[offset + 15]}`;
      dstIP = `${frame[offset + 16]}.${frame[offset + 17]}.${frame[offset + 18]}.${frame[offset + 19]}`;
      l4Offset = offset + ipHdrLen;
    } else if (ipVer === 6) {
      if (offset + 40 > frame.length) return;
      proto = frame[offset + 6];
      srcIP = 'IPv6';
      dstIP = 'IPv6';
      l4Offset = offset + 40;
    } else {
      return;
    }

    if (l4Offset >= frame.length) return;

    if (proto === 17 && l4Offset + 8 <= frame.length) {
      udpCount++;
      const srcPort = (frame[l4Offset] << 8) | frame[l4Offset + 1];
      const dstPort = (frame[l4Offset + 2] << 8) | frame[l4Offset + 3];
      const payloadLen = Math.max(0, frame.length - (l4Offset + 8));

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
            if (a.ip) {
              entry.ips.add(a.ip);
              ipToDomain.set(a.ip, a.name);
            }
            if (a.cname) {
              entry.cnames.add(a.cname);
              cnameToRoot.set(a.cname, a.name);
            }
            if (a.ttl !== null && a.ttl !== undefined) entry.ttl = a.ttl;
          }
        }
      } else {
        recordFlow(srcIP, dstIP, srcPort, dstPort, 'UDP', payloadLen, tsSec, '', false);
      }
      return;
    }

    if (proto === 6 && l4Offset + 20 <= frame.length) {
      tcpCount++;
      const srcPort = (frame[l4Offset] << 8) | frame[l4Offset + 1];
      const dstPort = (frame[l4Offset + 2] << 8) | frame[l4Offset + 3];
      const tcpFlags = frame[l4Offset + 13];
      const tcpHdrLen = ((frame[l4Offset + 12] >> 4) & 0x0f) * 4;
      const payloadOffset = l4Offset + tcpHdrLen;
      const payload = payloadOffset < frame.length ? frame.subarray(payloadOffset) : new Uint8Array(0);

      let detectedHost = '';

      if (payload.length > 45 && payload[0] === 0x16 && payload[5] === 0x01) {
        const hello = extractTlsClientHello(payload);
        if (hello && hello.sni) {
          detectedHost = hello.sni;
          ipToDomain.set(dstIP, hello.sni);
          const dedupKey = `${hello.sni}|${srcIP}|${dstIP}|${dstPort}`;
          if (!seenTlsKeys.has(dedupKey) && tlsRecords.length < MAX_TLS_RECORDS) {
            seenTlsKeys.add(dedupKey);
            tlsRecords.push({
              sni: hello.sni,
              clientIP: srcIP,
              serverIP: dstIP,
              serverPort: dstPort,
              tlsVersion: hello.tlsVersion,
              alpn: hello.alpn
            });
          }
        }
      }

      if (payload.length > 12) {
        const sample = decoder.decode(payload.subarray(0, Math.min(payload.length, 1024)));
        const reqMatch = sample.match(HTTP_REQUEST_LINE_REGEX);
        if (reqMatch && httpRecords.length < MAX_HTTP_RECORDS) {
          const method = reqMatch[1].toUpperCase();
          const path = reqMatch[2].slice(0, 200);
          const hostMatch = sample.match(HOST_HEADER_REGEX);
          const host = hostMatch ? normalizeDomain(hostMatch[1]) : dstIP;
          if (host && !/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
            detectedHost = host;
            ipToDomain.set(dstIP, host);
          }
          httpRecords.push({
            method,
            host,
            path,
            hasIdpCookie: IDP_COOKIE_REGEX.test(sample)
          });
        }
      }

      const isSynOnly = (tcpFlags & 0x02) !== 0 && (tcpFlags & 0x10) === 0;
      if (isSynOnly || payload.length > 0) {
        recordFlow(srcIP, dstIP, srcPort, dstPort, 'TCP', payload.length, tsSec, detectedHost, isSynOnly);
      }
    }
  }

  // Classic libpcap (.pcap)
  if (magic === 0xa1b2c3d4 || magic === 0xd4c3b2a1 || magic === 0xa1b23c4d || magic === 0x4d3cb2a1) {
    const littleEndian = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1;
    const isNanosecond = magic === 0xa1b23c4d || magic === 0x4d3cb2a1;
    const subSecDivisor = isNanosecond ? 1e9 : 1e6;
    const linkType = view.getUint32(20, littleEndian);
    let offset = 24;
    let lastProgress = 0;

    while (offset + 16 <= bytes.byteLength) {
      const tsSecInt = view.getUint32(offset, littleEndian);
      const tsSubSec = view.getUint32(offset + 4, littleEndian);
      const capLen = view.getUint32(offset + 8, littleEndian);
      offset += 16;
      if (capLen === 0 || capLen > 65535 || offset + capLen > bytes.byteLength) break;

      const tsSec = tsSecInt + tsSubSec / subSecDivisor;
      processFrame(bytes.subarray(offset, offset + capLen), linkType, tsSec);
      offset += capLen;

      const pct = Math.floor((offset / bytes.byteLength) * 100);
      if (pct >= lastProgress + 15) {
        lastProgress = pct;
        self.postMessage({ progress: pct, packets: totalPackets });
      }
    }
  } else if (magic === 0x0a0d0d0a) {
    // PCAP Next Generation (.pcapng)
    let offset = 0;
    let littleEndian = true;
    const ifaceMeta = [{ linkType: LINKTYPE_ETHERNET, tsResol: 1e-6 }];
    let lastProgress = 0;

    while (offset + 12 <= bytes.byteLength) {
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
        ifaceMeta.push({ linkType: lt, tsResol: 1e-6 });
      } else if (blockType === 0x00000006 && blockLen >= 32) {
        const ifaceId = view.getUint32(offset + 8, littleEndian);
        const tsHigh = view.getUint32(offset + 12, littleEndian);
        const tsLow = view.getUint32(offset + 16, littleEndian);
        const capLen = view.getUint32(offset + 20, littleEndian);
        const pktStart = offset + 28;
        if (capLen > 0 && pktStart + capLen <= offset + blockLen - 4) {
          const meta = ifaceMeta[ifaceId + 1] || ifaceMeta[1] || ifaceMeta[0];
          const tsSec = (tsHigh * 4294967296 + tsLow) * meta.tsResol;
          processFrame(bytes.subarray(pktStart, pktStart + capLen), meta.linkType, tsSec);
        }
      } else if (blockType === 0x00000003 && blockLen >= 16) {
        const capLen = Math.min(view.getUint32(offset + 8, littleEndian), blockLen - 16);
        const pktStart = offset + 12;
        if (capLen > 0 && pktStart + capLen <= offset + blockLen - 4) {
          const meta = ifaceMeta[1] || ifaceMeta[0];
          processFrame(bytes.subarray(pktStart, pktStart + capLen), meta.linkType, 0);
        }
      }

      offset += (blockLen + 3) & ~3;
      const pct = Math.floor((offset / bytes.byteLength) * 100);
      if (pct >= lastProgress + 15) {
        lastProgress = pct;
        self.postMessage({ progress: pct, packets: totalPackets });
      }
    }
  } else {
    self.postMessage({ ok: false, error: 'Unsupported capture header. Please upload a valid .pcap or .pcapng file.' });
    return;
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

  // Synthesize DNS-correlated HTTPS sessions if capture missed the initial ClientHello handshake
  for (const flow of flowMap.values()) {
    if (flow.proto === 'TCP' && (flow.serverPort === 443 || flow.serverPort === 8443) && flow.domain) {
      const dedupKey = `${flow.domain}|${flow.clientIP}|${flow.serverIP}|${flow.serverPort}`;
      if (!seenTlsKeys.has(dedupKey) && tlsRecords.length < MAX_TLS_RECORDS) {
        seenTlsKeys.add(dedupKey);
        tlsRecords.push({
          sni: flow.domain,
          clientIP: flow.clientIP,
          serverIP: flow.serverIP,
          serverPort: flow.serverPort,
          tlsVersion: 'TLS (DNS-Correlated)',
          alpn: 'h2/http1.1'
        });
      }
    }
  }

  // Compute Behavioral Flow Metrics (Beaconing Jitter, Duration, Byte Asymmetry)
  const flowBehaviors = [];
  for (const flow of flowMap.values()) {
    const durationSec = Math.max(0, Number((flow.lastTs - flow.firstTs).toFixed(2)));
    let beaconScore = 0;
    let avgIntervalSec = null;
    let jitterPct = null;

    if (flow.outboundTs.length >= 8) {
      const intervals = [];
      for (let i = 1; i < flow.outboundTs.length; i++) {
        const delta = flow.outboundTs[i] - flow.outboundTs[i - 1];
        if (delta >= 2.0 && delta <= 3600) intervals.push(delta);
      }

      if (intervals.length >= 7) {
        const mean = intervals.reduce((a, b) => a + b, 0) / intervals.length;
        const variance = intervals.reduce((sum, v) => sum + Math.pow(v - mean, 2), 0) / intervals.length;
        const stdDev = Math.sqrt(variance);
        const cv = mean > 0 ? stdDev / mean : 1;

        avgIntervalSec = Number(mean.toFixed(2));
        jitterPct = Number((cv * 100).toFixed(1));

        if (cv <= 0.12) beaconScore = 95;
        else if (cv <= 0.22) beaconScore = 80;
        else if (cv <= 0.30) beaconScore = 65;
      }
    }

    flowBehaviors.push({
      clientIP: flow.clientIP,
      serverIP: flow.serverIP,
      serverPort: flow.serverPort,
      proto: flow.proto,
      domain: flow.domain || (ipToDomain.has(flow.serverIP) ? resolveRootDomain(ipToDomain.get(flow.serverIP)) : ''),
      packets: flow.packets,
      bytesOut: flow.bytesOut,
      bytesIn: flow.bytesIn,
      durationSec,
      beaconCount: flow.outboundTs.length,
      avgIntervalSec,
      jitterPct,
      beaconScore,
      hasSni: flow.hasSni
    });
  }

  self.postMessage({
    ok: true,
    telemetry: {
      totalPackets,
      parsedFrames: totalPackets,
      tcpCount,
      udpCount,
      truncated: false,
      parsedBy: 'client-web-worker',
      dnsEntries,
      tlsRecords,
      httpRecords,
      flowBehaviors
    }
  });
};
