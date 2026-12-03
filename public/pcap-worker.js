/**
 * Browser Web Worker: Local PCAP / PCAPNG Binary Parser
 * Parses 100MB+ captures locally in the browser and sends only compact,
 * deduplicated domain/SNI/HTTP telemetry to the Cloudflare Worker.
 */
'use strict';

const LINKTYPE_ETHERNET = 1;
const LINKTYPE_RAW = 101;
const LINKTYPE_LINUX_SLL = 113;

const MAX_UNIQUE_DOMAINS = 2000;
const MAX_TLS_RECORDS = 300;
const MAX_HTTP_RECORDS = 300;

const HTTP_REQUEST_LINE_REGEX = /^(GET|POST|HEAD)\s+([^\s]+)\s+HTTP\/1\.[01]/i;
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
    offset = nextOffsetIfValid(parsed.nextOffset, bytes.length);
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

function nextOffsetIfValid(nextOffset, maxLen) {
  return nextOffset <= maxLen ? nextOffset : maxLen;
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
    if (extType === 0 && extLen >= 5 && pos + extLen <= limit) {
      const nameType = payload[pos + 2];
      const nameLen = (payload[pos + 3] << 8) | payload[pos + 4];
      if (nameType === 0 && pos + 5 + nameLen <= limit) {
        let sni = '';
        for (let i = 0; i < nameLen; i++) {
          const ch = payload[pos + 5 + i];
          if (ch >= 33 && ch <= 126) sni += String.fromCharCode(ch);
        }
        return normalizeDomain(sni);
      }
    }
    pos += extLen;
  }
  return null;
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
  const tlsRecords = [];
  const seenTlsKeys = new Set();
  const httpRecords = [];
  const decoder = new TextDecoder('utf-8', { fatal: false });

  function processFrame(frame, linkType) {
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
      const dstPort = (frame[l4Offset] << 8) | frame[l4Offset + 3];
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
      return;
    }

    if (proto === 6 && l4Offset + 20 <= frame.length) {
      tcpCount++;
      const srcPort = (frame[l4Offset] << 8) | frame[l4Offset + 1];
      const dstPort = (frame[l4Offset] << 8) | frame[l4Offset + 3];
      const tcpHdrLen = ((frame[l4Offset + 12] >> 4) & 0x0f) * 4;
      const payloadOffset = l4Offset + tcpHdrLen;
      if (payloadOffset >= frame.length) return;

      const payload = frame.subarray(payloadOffset);

      if ((dstPort === 443 || srcPort === 443 || dstPort === 8443) && payload.length > 50 && payload[0] === 0x16 && payload[5] === 0x01) {
        const sni = extractTlsSni(payload);
        const dedupKey = `${sni}|${dstIP}|${dstPort}`;
        if (sni && !seenTlsKeys.has(dedupKey) && tlsRecords.length < MAX_TLS_RECORDS) {
          seenTlsKeys.add(dedupKey);
          tlsRecords.push({ sni, clientIP: srcIP, serverIP: dstIP, serverPort: dstPort });
        }
      }

      if (payload.length > 10 && (dstPort === 80 || dstPort === 8080 || srcPort === 80 || srcPort === 8080 || dstPort === 443)) {
        const sample = decoder.decode(payload.subarray(0, Math.min(payload.length, 1024)));
        const reqMatch = sample.match(HTTP_REQUEST_LINE_REGEX);
        if (reqMatch && httpRecords.length < MAX_HTTP_RECORDS) {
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

  // Classic libpcap (.pcap)
  if (magic === 0xa1b2c3d4 || magic === 0xd4c3b2a1 || magic === 0xa1b23c4d || magic === 0x4d3cb2a1) {
    const littleEndian = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1;
    const linkType = view.getUint32(20, littleEndian);
    let offset = 24;
    let lastProgress = 0;

    while (offset + 16 <= bytes.byteLength) {
      const capLen = view.getUint32(offset + 8, littleEndian);
      offset += 16;
      if (capLen === 0 || capLen > 65535 || offset + capLen > bytes.byteLength) break;
      processFrame(bytes.subarray(offset, offset + capLen), linkType);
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
    const ifaceLinkTypes = [LINKTYPE_ETHERNET];
    let defaultLinkType = LINKTYPE_ETHERNET;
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
        ifaceLinkTypes.push(lt);
        defaultLinkType = ifaceLinkTypes[1] ?? lt;
      } else if (blockType === 0x00000006 && blockLen >= 32) {
        const ifaceId = view.getUint32(offset + 8, littleEndian);
        const capLen = view.getUint32(offset + 20, littleEndian);
        const pktStart = offset + 28;
        if (capLen > 0 && pktStart + capLen <= offset + blockLen - 4) {
          const lt = ifaceLinkTypes[ifaceId + 1] ?? defaultLinkType;
          processFrame(bytes.subarray(pktStart, pktStart + capLen), lt);
        }
      } else if (blockType === 0x00000003 && blockLen >= 16) {
        const capLen = Math.min(view.getUint32(offset + 8, littleEndian), blockLen - 16);
        const pktStart = offset + 12;
        if (capLen > 0 && pktStart + capLen <= offset + blockLen - 4) {
          processFrame(bytes.subarray(pktStart, pktStart + capLen), defaultLinkType);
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
      httpRecords
    }
  });
};
