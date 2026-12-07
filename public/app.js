/**
 * Kevin — Behavioral PCAP Threat Hunter, NetFlow Visualizer & AiTM Triage Frontend
 */
(function () {
  'use strict';

  var PRODUCTION_WORKER_URL = 'https://kevin.leadanalystlabs.com';
  var host = window.location.hostname;
  var isExternalStaticHost =
    host.endsWith('.github.io') ||
    ((host === 'localhost' || host === '127.0.0.1') && window.location.port !== '8787');

  var API_BASE = isExternalStaticHost ? PRODUCTION_WORKER_URL : '';
  var MAX_LOCAL_PCAP_BYTES = 250 * 1024 * 1024; // 250MB local Web Worker limit

  var currentResult = null;
  var turnstileToken = '';
  var pendingFile = null;
  var netflowFilter = 'all';
  var renderedEdges = [];

  // ===== Turnstile Managed Callbacks =====
  window.onTurnstileSuccess = function (token) {
    turnstileToken = token || '';
    if (pendingFile && turnstileToken) {
      var queuedFile = pendingFile;
      pendingFile = null;
      executeAnalysis(queuedFile, turnstileToken);
    }
  };

  window.onTurnstileExpired = function () {
    turnstileToken = '';
    if (window.turnstile) {
      try { window.turnstile.reset(); } catch (_) {}
    }
  };

  window.onTurnstileError = function (errorCode) {
    turnstileToken = '';
    pendingFile = null;
    showStatus(
      'error',
      'Turnstile verification error (' + errorCode + '). Ensure this domain is allowlisted in your Cloudflare Turnstile widget.'
    );
  };

  var dropzone = document.getElementById('dropzone');
  var fileInput = document.getElementById('file-input');
  var demoBtn = document.getElementById('demo-btn');
  var newAnalysisBtn = document.getElementById('new-analysis-btn');
  var copyReportBtn = document.getElementById('copy-report-btn');
  var downloadMdBtn = document.getElementById('download-md-btn');
  var downloadJsonBtn = document.getElementById('download-json-btn');
  var uploadSection = document.getElementById('upload-section');
  var resultsSection = document.getElementById('results-section');
  var uploadStatus = document.getElementById('upload-status');
  var limitationsLink = document.getElementById('limitations-link');
  var limitationsPopup = document.getElementById('limitations-popup');
  var netflowCanvas = document.getElementById('netflow-canvas');
  var netflowTooltip = document.getElementById('netflow-tooltip');

  // ===== Theme Toggle =====
  var themeToggle = document.querySelector('[data-theme-toggle]');
  var html = document.documentElement;
  var theme = window.matchMedia('(prefers-color-scheme:dark)').matches ? 'dark' : 'light';
  html.setAttribute('data-theme', theme);

  if (themeToggle) {
    themeToggle.addEventListener('click', function () {
      theme = theme === 'dark' ? 'light' : 'dark';
      html.setAttribute('data-theme', theme);
      themeToggle.setAttribute('aria-label', 'Switch to ' + (theme === 'dark' ? 'light' : 'dark') + ' mode');
      themeToggle.innerHTML = theme === 'dark'
        ? '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/></svg>'
        : '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
      if (currentResult) renderNetFlow(currentResult.netflows || []);
    });
  }

  // ===== Tab Switching =====
  var tabs = document.querySelectorAll('.tab');
  tabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      var target = tab.getAttribute('data-tab');
      tabs.forEach(function (t) { t.classList.remove('active'); });
      document.querySelectorAll('.tab-content').forEach(function (c) { c.classList.remove('active'); });
      tab.classList.add('active');
      var content = document.getElementById('tab-' + target);
      if (content) content.classList.add('active');

      // Re-measure canvas dimensions once NetFlow tab becomes visible
      if (target === 'netflow' && currentResult) {
        requestAnimationFrame(function () {
          renderNetFlow(currentResult.netflows || []);
        });
      }
    });
  });

  // ===== NetFlow Filter Controls & Resize Listener =====
  document.querySelectorAll('.netflow-filter').forEach(function (btn) {
    btn.addEventListener('click', function () {
      document.querySelectorAll('.netflow-filter').forEach(function (b) { b.classList.remove('active'); });
      btn.classList.add('active');
      netflowFilter = btn.getAttribute('data-nf-filter') || 'all';
      if (currentResult) renderNetFlow(currentResult.netflows || []);
    });
  });

  window.addEventListener('resize', function () {
    var tabEl = document.getElementById('tab-netflow');
    if (currentResult && tabEl && tabEl.classList.contains('active')) {
      renderNetFlow(currentResult.netflows || []);
    }
  });

  // ===== Copy & Download Report Handlers =====
  function defangIndicator(value) {
    return String(value || '')
      .replace(/^https?:\/\//i, function (m) { return m.toLowerCase().replace('http', 'hxxp'); })
      .replace(/\./g, '[.]');
  }

  function sanitizeBaseFilename(name) {
    return String(name || 'capture')
      .replace(/\.[^.]+$/, '')
      .replace(/[^a-zA-Z0-9._-]+/g, '_')
      .slice(0, 80) || 'capture';
  }

  function buildMarkdownReport(result) {
    var s = result.summary || {};
    var ioc = result.iocMetadata || {};
    var lines = [];

    lines.push('# Kevin PCAP Threat Hunt Report');
    lines.push('');
    lines.push('- **Capture File:** `' + (result.filename || 'unknown.pcap') + '`');
    lines.push('- **Generated (UTC):** ' + new Date().toISOString());
    lines.push('- **Threat Score:** **' + (s.threatScore ?? 0) + '/100 (' + (s.threatLevel || 'CLEAN') + ')**');
    lines.push('- **Findings:** ' + (s.findingsCount ?? 0) + ' (' +
      (s.criticalCount || 0) + ' critical, ' +
      (s.highCount || 0) + ' high, ' +
      (s.mediumCount || 0) + ' medium, ' +
      (s.lowCount || 0) + ' low)');
    lines.push('- **Traffic Volume:** ' + (s.totalPackets || 0).toLocaleString() + ' packets (' +
      (s.tcpFlows || 0) + ' TCP, ' + (s.udpFlows || 0) + ' UDP)');
    lines.push('- **DNS Activity:** ' + (s.uniqueDomains || 0) + ' unique domains (' + (s.dnsQueriesCount || 0) + ' queries)');
    lines.push('');

    lines.push('## Findings');
    lines.push('');
    var findings = result.findings || [];
    if (!findings.length) {
      lines.push('_No behavioral C2, AiTM, or RMM threats detected._');
      lines.push('');
    } else {
      findings.forEach(function (f, idx) {
        lines.push('### ' + (idx + 1) + '. [' + String(f.severity || 'INFO').toUpperCase() + '] ' + f.title);
        lines.push(f.description || '');
        (f.evidence || []).forEach(function (ev) {
          lines.push('- **' + ev.field + ':** `' + ev.value + '`' + (ev.context ? ' (' + ev.context + ')' : ''));
        });
        if (f.mitigation) {
          lines.push('- **Mitigation:** ' + f.mitigation);
        }
        lines.push('');
      });
    }

    lines.push('## Defanged IOC & Beacon Summary');
    lines.push('');
    var matches = ioc.iocMatches || [];
    if (matches.length) {
      matches.forEach(function (m) {
        lines.push('- `[' + String(m.severity || '').toUpperCase() + ']` `' + defangIndicator(m.value) + '` — ' + m.type);
      });
    } else {
      lines.push('- None detected');
    }

    if ((ioc.redirectChains || []).length) {
      lines.push('');
      lines.push('### Beacons & Attack Chains');
      ioc.redirectChains.forEach(function (chain) {
        lines.push('- ' + defangIndicator(chain));
      });
    }

    if ((ioc.lookalikeDomains || []).length) {
      lines.push('');
      lines.push('### Lookalike Domains');
      ioc.lookalikeDomains.forEach(function (dom) {
        lines.push('- `' + defangIndicator(dom) + '`');
      });
    }

    lines.push('');
    lines.push('---');
    lines.push('_Generated by Kevin Behavioral PCAP Hunter (https://kevin.leadanalystlabs.com)_');
    return lines.join('\n');
  }

  function triggerDownload(content, filename, mimeType) {
    var blob = new Blob([content], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  if (copyReportBtn) {
    copyReportBtn.addEventListener('click', function () {
      if (!currentResult) return;
      var md = buildMarkdownReport(currentResult);
      var originalLabel = copyReportBtn.textContent;

      function onCopied() {
        copyReportBtn.textContent = 'Copied!';
        setTimeout(function () { copyReportBtn.textContent = originalLabel; }, 2000);
      }

      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(md).then(onCopied).catch(function () {
          fallbackCopyText(md, onCopied);
        });
      } else {
        fallbackCopyText(md, onCopied);
      }
    });
  }

  function fallbackCopyText(text, done) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      if (done) done();
    } finally {
      document.body.removeChild(ta);
    }
  }

  if (downloadMdBtn) {
    downloadMdBtn.addEventListener('click', function () {
      if (!currentResult) return;
      var md = buildMarkdownReport(currentResult);
      var base = sanitizeBaseFilename(currentResult.filename);
      triggerDownload(md, base + '_triage_report.md', 'text/markdown;charset=utf-8');
    });
  }

  if (downloadJsonBtn) {
    downloadJsonBtn.addEventListener('click', function () {
      if (!currentResult) return;
      var json = JSON.stringify(currentResult, null, 2);
      var base = sanitizeBaseFilename(currentResult.filename);
      triggerDownload(json, base + '_triage_report.json', 'application/json;charset=utf-8');
    });
  }

  // ===== Upload Handlers =====
  if (dropzone && fileInput) {
    dropzone.addEventListener('click', function () { fileInput.click(); });

    dropzone.addEventListener('dragover', function (e) {
      e.preventDefault();
      dropzone.classList.add('dragover');
    });

    dropzone.addEventListener('dragleave', function () {
      dropzone.classList.remove('dragover');
    });

    dropzone.addEventListener('drop', function (e) {
      e.preventDefault();
      dropzone.classList.remove('dragover');
      if (e.dataTransfer.files.length > 0) {
        handleFile(e.dataTransfer.files[0]);
      }
    });

    fileInput.addEventListener('change', function (e) {
      if (e.target.files.length > 0) {
        handleFile(e.target.files[0]);
      }
    });
  }

  if (demoBtn) {
    demoBtn.addEventListener('click', function () {
      showStatus('loading', 'Loading demo hunt report...');
      fetch(API_BASE + '/api/demo')
        .then(function (res) { return res.json(); })
        .then(function (data) {
          var report = data.result || (data.summary ? data : null);
          if (report) {
            currentResult = report;
            uploadStatus.classList.add('hidden');
            renderResults(report);
          } else {
            showStatus('error', data.error || 'Failed to load demo');
          }
        })
        .catch(function (err) {
          showStatus('error', 'Connection error: ' + err.message);
        });
    });
  }

  if (newAnalysisBtn) {
    newAnalysisBtn.addEventListener('click', function () {
      currentResult = null;
      uploadSection.classList.remove('hidden');
      resultsSection.classList.add('hidden');
      uploadStatus.classList.add('hidden');
      fileInput.value = '';
      pendingFile = null;
      resetTurnstile();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });
  }

  if (limitationsLink && limitationsPopup) {
    limitationsLink.addEventListener('click', function (e) {
      e.preventDefault();
      limitationsPopup.classList.toggle('hidden');
    });
    document.addEventListener('click', function (e) {
      if (!limitationsPopup.contains(e.target) && e.target !== limitationsLink) {
        limitationsPopup.classList.add('hidden');
      }
    });
  }

  // ===== Helpers =====
  function escapeHtml(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatBytes(bytes) {
    var b = Number(bytes) || 0;
    if (b >= 1048576) return (b / 1048576).toFixed(2) + ' MB';
    if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
    return b + ' B';
  }

  function resetTurnstile() {
    turnstileToken = '';
    if (window.turnstile) {
      try { window.turnstile.reset(); } catch (_) {}
    }
  }

  function getActiveTurnstileToken() {
    if (turnstileToken) return turnstileToken;
    if (window.turnstile && typeof window.turnstile.getResponse === 'function') {
      var token = window.turnstile.getResponse();
      if (token) {
        turnstileToken = token;
        return token;
      }
    }
    var hiddenField = document.querySelector('[name="cf-turnstile-response"]');
    return hiddenField && hiddenField.value ? hiddenField.value : '';
  }

  function showStatus(type, message) {
    uploadStatus.className = 'upload-status ' + type;
    uploadStatus.classList.remove('hidden');
    var icon = type === 'loading' ? '<span class="spinner"></span> ' : '';
    uploadStatus.innerHTML = icon + escapeHtml(message);
  }

  function parseLocallyInWebWorker(file) {
    return new Promise(function (resolve, reject) {
      var worker = new Worker('./pcap-worker.js');
      worker.onmessage = function (e) {
        if (e.data && e.data.progress !== undefined) {
          showStatus(
            'loading',
            'Parsing ' + file.name + ' locally (' + e.data.progress + '% · ' + e.data.packets.toLocaleString() + ' packets)...'
          );
          return;
        }
        worker.terminate();
        if (!e.data || !e.data.ok) {
          reject(new Error((e.data && e.data.error) || 'Failed to parse PCAP locally.'));
        } else {
          resolve(e.data.telemetry);
        }
      };
      worker.onerror = function (err) {
        worker.terminate();
        reject(new Error('Local Web Worker error: ' + (err.message || 'Unknown failure')));
      };
      file.arrayBuffer()
        .then(function (buf) { worker.postMessage({ buffer: buf }, [buf]); })
        .catch(reject);
    });
  }

  // ===== File Upload & Analysis =====
  function handleFile(file) {
    var ext = (file.name.split('.').pop() || '').toLowerCase();
    if (ext !== 'pcap' && ext !== 'pcapng' && ext !== 'cap') {
      showStatus('error', 'Invalid file type. Please upload a .pcap or .pcapng file.');
      return;
    }

    if (file.size > MAX_LOCAL_PCAP_BYTES) {
      showStatus('error', 'File too large. Maximum local browser size is 250MB.');
      return;
    }

    var token = getActiveTurnstileToken();
    if (!token) {
      pendingFile = file;
      if (window.turnstile && typeof window.turnstile.isExpired === 'function' && window.turnstile.isExpired()) {
        resetTurnstile();
      }
      showStatus('loading', 'Waiting for Cloudflare Turnstile verification — analysis will start automatically...');
      return;
    }

    executeAnalysis(file, token);
  }

  function executeAnalysis(file, token) {
    showStatus('loading', 'Parsing ' + file.name + ' locally in Web Worker...');

    parseLocallyInWebWorker(file)
      .then(function (telemetry) {
        showStatus(
          'loading',
          'Parsed ' + telemetry.totalPackets.toLocaleString() + ' packets (' +
            telemetry.dnsEntries.length + ' unique domains). Running behavioral hunt & Triage corroboration...'
        );

        return fetch(API_BASE + '/api/analyze', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Turnstile-Token': token
          },
          body: JSON.stringify({
            filename: file.name,
            turnstileToken: token,
            telemetry: telemetry
          })
        });
      })
      .then(function (res) {
        return res.json().then(function (data) {
          if (!res.ok || !data.success || !data.result) {
            throw new Error(data.error || ('Analysis failed (HTTP ' + res.status + ')'));
          }
          return data.result;
        });
      })
      .then(function (result) {
        resetTurnstile();
        currentResult = result;
        uploadStatus.classList.add('hidden');
        renderResults(result);
      })
      .catch(function (err) {
        resetTurnstile();
        showStatus('error', err.message || 'Connection error');
      });
  }

  // ===== Render Results =====
  function renderResults(result) {
    uploadSection.classList.add('hidden');
    resultsSection.classList.remove('hidden');

    document.getElementById('filename-display').textContent = result.filename;

    var s = result.summary;

    var scoreCard = document.getElementById('threat-score-card');
    scoreCard.className = 'summary-card threat-score-card ' + s.threatLevel.toLowerCase();
    document.getElementById('threat-score-value').textContent = s.threatScore;

    var badge = document.getElementById('threat-level-badge');
    badge.textContent = s.threatLevel;
    badge.className = 'summary-badge ' + s.threatLevel.toLowerCase();

    document.getElementById('findings-count').textContent = s.findingsCount;
    var breakdown = [];
    if (s.criticalCount) breakdown.push(s.criticalCount + ' critical');
    if (s.highCount) breakdown.push(s.highCount + ' high');
    if (s.mediumCount) breakdown.push(s.mediumCount + ' medium');
    if (s.lowCount) breakdown.push(s.lowCount + ' low');
    document.getElementById('findings-breakdown').textContent = breakdown.join(' · ') || 'no findings';

    document.getElementById('packets-count').textContent = s.totalPackets.toLocaleString();
    document.getElementById('flows-info').textContent = s.tcpFlows + ' TCP · ' + s.udpFlows + ' UDP flows';

    document.getElementById('domains-count').textContent = s.uniqueDomains;
    document.getElementById('domains-info').textContent = s.dnsQueriesCount + ' DNS queries';

    renderFindings(result.findings || []);
    renderNetFlow(result.netflows || []);
    renderDomains(result.domains || []);
    renderTLS(result.tlsSessions || []);
    renderHTTP(result.httpFlows || []);
    renderTimeline(result.flowTimeline || []);
    renderIOC(result.iocMetadata || {});

    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  // ===== Render NetFlow Topology Graph & Volume Bars =====
  function renderNetFlow(allFlows) {
    var barsContainer = document.getElementById('netflow-bars');
    if (!netflowCanvas || !barsContainer) return;

    var flows = allFlows.slice();
    if (netflowFilter === 'suspicious') {
      flows = flows.filter(function (f) { return f.risk === 'critical' || f.risk === 'high'; });
    } else if (netflowFilter === 'top-bytes') {
      flows = flows
        .slice()
        .sort(function (a, b) { return (b.bytesOut + b.bytesIn) - (a.bytesOut + a.bytesIn); })
        .slice(0, 12);
    } else {
      flows = flows.slice(0, 24);
    }

    var dpr = window.devicePixelRatio || 1;
    var rect = netflowCanvas.getBoundingClientRect();
    var width = Math.max(rect.width || 860, 320);
    var height = Math.max(440, flows.length * 24 + 80);

    netflowCanvas.style.height = height + 'px';
    netflowCanvas.width = Math.floor(width * dpr);
    netflowCanvas.height = Math.floor(height * dpr);

    var ctx = netflowCanvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    renderedEdges = [];

    if (!flows.length) {
      ctx.fillStyle = '#94a3b8';
      ctx.font = '13px "JetBrains Mono", monospace';
      ctx.textAlign = 'center';
      ctx.fillText('No flows match the active NetFlow filter.', width / 2, height / 2);
      barsContainer.innerHTML = '<p style="color:#94a3b8;font-size:0.85rem;">No flow volume data for this filter.</p>';
      return;
    }

    // Collect distinct internal client nodes (left) and external destinations (right)
    var clientSet = [];
    var destMap = new Map();

    flows.forEach(function (f) {
      if (clientSet.indexOf(f.clientIP) === -1) clientSet.push(f.clientIP);
      var destLabel = f.domain ? f.domain : (f.serverIP + ':' + f.serverPort);
      var existing = destMap.get(destLabel);
      if (!existing) {
        destMap.set(destLabel, {
          label: destLabel,
          sub: f.domain ? (f.serverIP + ':' + f.serverPort) : (f.proto + '/' + f.serverPort),
          risk: f.risk,
          totalBytes: f.bytesOut + f.bytesIn
        });
      } else {
        existing.totalBytes += f.bytesOut + f.bytesIn;
        if (f.risk === 'critical' || (f.risk === 'high' && existing.risk !== 'critical')) {
          existing.risk = f.risk;
        }
      }
    });

    var destList = Array.from(destMap.values());
    var leftX = Math.min(180, width * 0.22);
    var rightX = Math.max(width - 260, width * 0.65);

    var riskColors = {
      critical: '#ef4444',
      high: '#f59e0b',
      neutral: '#64748b',
      benign: '#10b981'
    };

    // Column Headers
    ctx.fillStyle = '#64748b';
    ctx.font = '600 11px "JetBrains Mono", monospace';
    ctx.textAlign = 'left';
    ctx.fillText('INTERNAL ENDPOINTS (' + clientSet.length + ')', 18, 24);
    ctx.fillText('EXTERNAL DESTINATIONS (' + destList.length + ')', rightX - 10, 24);

    var clientCoords = new Map();
    clientSet.forEach(function (ip, idx) {
      var y = 55 + ((height - 90) * (idx + 0.5)) / clientSet.length;
      clientCoords.set(ip, { x: leftX, y: y, ip: ip });
    });

    var destCoords = new Map();
    destList.forEach(function (d, idx) {
      var y = 55 + ((height - 90) * (idx + 0.5)) / destList.length;
      destCoords.set(d.label, { x: rightX, y: y, meta: d });
    });

    var maxFlowBytes = flows.reduce(function (m, f) {
      return Math.max(m, (f.bytesOut + f.bytesIn) || 1);
    }, 1);

    // Draw Bezier Flow Edges
    flows.forEach(function (f) {
      var src = clientCoords.get(f.clientIP);
      var destLabel = f.domain ? f.domain : (f.serverIP + ':' + f.serverPort);
      var dst = destCoords.get(destLabel);
      if (!src || !dst) return;

      var totalB = (f.bytesOut + f.bytesIn) || 1;
      var lineWidth = Math.max(1.5, Math.min(7.5, 1.5 + (Math.log10(totalB + 1) / Math.log10(maxFlowBytes + 1)) * 6));
      var color = riskColors[f.risk] || riskColors.neutral;

      var cp1x = src.x + (dst.x - src.x) * 0.45;
      var cp2x = src.x + (dst.x - src.x) * 0.55;

      ctx.beginPath();
      ctx.moveTo(src.x, src.y);
      ctx.bezierCurveTo(cp1x, src.y, cp2x, dst.y, dst.x, dst.y);
      ctx.strokeStyle = color;
      ctx.globalAlpha = f.risk === 'critical' || f.risk === 'high' ? 0.9 : 0.45;
      ctx.lineWidth = lineWidth;
      ctx.stroke();
      ctx.globalAlpha = 1;

      renderedEdges.push({
        x1: src.x,
        y1: src.y,
        x2: dst.x,
        y2: dst.y,
        flow: f
      });
    });

    // Draw Client Nodes
    clientCoords.forEach(function (pt) {
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, 7, 0, Math.PI * 2);
      ctx.fillStyle = '#38bdf8';
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = '#0f172a';
      ctx.stroke();

      ctx.fillStyle = '#e2e8f0';
      ctx.font = '12px "JetBrains Mono", monospace';
      ctx.textAlign = 'right';
      ctx.fillText(pt.ip, pt.x - 14, pt.y + 4);
    });

    // Draw Destination Nodes
    destCoords.forEach(function (pt) {
      var color = riskColors[pt.meta.risk] || riskColors.neutral;
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, 6.5, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = '#0f172a';
      ctx.stroke();

      var label = pt.meta.label.length > 34 ? pt.meta.label.slice(0, 31) + '...' : pt.meta.label;
      ctx.fillStyle = pt.meta.risk === 'critical' ? '#fca5a5' : (pt.meta.risk === 'high' ? '#fcd34d' : '#cbd5e1');
      ctx.font = '11.5px "JetBrains Mono", monospace';
      ctx.textAlign = 'left';
      ctx.fillText(label, pt.x + 12, pt.y + 4);
    });

    // Render Byte Asymmetry Bars Below Canvas
    var topVolumeFlows = flows
      .slice()
      .sort(function (a, b) { return (b.bytesOut + b.bytesIn) - (a.bytesOut + a.bytesIn); })
      .slice(0, 10);

    var maxBarBytes = topVolumeFlows.reduce(function (m, f) {
      return Math.max(m, (f.bytesOut + f.bytesIn) || 1);
    }, 1);

    barsContainer.innerHTML = topVolumeFlows.map(function (f) {
      var total = (f.bytesOut + f.bytesIn) || 1;
      var outPct = Math.max(2, Math.round((f.bytesOut / maxBarBytes) * 100));
      var inPct = Math.max(2, Math.round((f.bytesIn / maxBarBytes) * 100));
      var target = f.domain ? (f.domain + ':' + f.serverPort) : (f.serverIP + ':' + f.serverPort);
      var badgeColor = riskColors[f.risk] || riskColors.neutral;
      var beaconTag = f.beaconScore >= 65
        ? ' · Beacon ~' + f.avgIntervalSec + 's (±' + f.jitterPct + '% jitter)'
        : '';

      return '<div style="background: rgba(15, 23, 42, 0.65); border: 1px solid rgba(148, 163, 184, 0.14); border-radius: 8px; padding: 8px 12px; font-family: \'JetBrains Mono\', monospace; font-size: 0.78rem;">' +
        '<div style="display: flex; justify-content: space-between; flex-wrap: wrap; gap: 6px; margin-bottom: 6px;">' +
          '<span><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:' + badgeColor + ';margin-right:6px;"></span>' +
          '<strong>' + escapeHtml(f.clientIP) + '</strong> &rarr; <code>' + escapeHtml(target) + '</code> (' + escapeHtml(f.proto) + ')' + escapeHtml(beaconTag) + '</span>' +
          '<span style="color: #94a3b8;">Out: ' + formatBytes(f.bytesOut) + ' · In: ' + formatBytes(f.bytesIn) + ' · ' + f.packets + ' pkts</span>' +
        '</div>' +
        '<div style="display: flex; flex-direction: column; gap: 3px;">' +
          '<div style="height: 5px; width: ' + outPct + '%; background: #f97316; border-radius: 3px;" title="Outbound Upload"></div>' +
          '<div style="height: 5px; width: ' + inPct + '%; background: #38bdf8; border-radius: 3px;" title="Inbound Download"></div>' +
        '</div>' +
      '</div>';
    }).join('');
  }

  // Hover Tooltip Hit-Testing on NetFlow Canvas
  if (netflowCanvas && netflowTooltip) {
    netflowCanvas.addEventListener('mousemove', function (e) {
      if (!renderedEdges.length) return;
      var rect = netflowCanvas.getBoundingClientRect();
      var mx = e.clientX - rect.left;
      var my = e.clientY - rect.top;

      var best = null;
      var bestDist = 14;

      for (var i = 0; i < renderedEdges.length; i++) {
        var edge = renderedEdges[i];
        // Sample 12 points along the Bezier curve for accurate hover detection
        var cp1x = edge.x1 + (edge.x2 - edge.x1) * 0.45;
        var cp2x = edge.x1 + (edge.x2 - edge.x1) * 0.55;
        for (var s = 0; s <= 12; s++) {
          var t = s / 12;
          var mt = 1 - t;
          var bx = mt * mt * mt * edge.x1 + 3 * mt * mt * t * cp1x + 3 * mt * t * t * cp2x + t * t * t * edge.x2;
          var by = mt * mt * mt * edge.y1 + 3 * mt * mt * t * edge.y1 + 3 * mt * t * t * edge.y2 + t * t * t * edge.y2;
          var dist = Math.hypot(mx - bx, my - by);
          if (dist < bestDist) {
            bestDist = dist;
            best = edge.flow;
          }
        }
      }

      if (!best) {
        netflowTooltip.classList.add('hidden');
        return;
      }

      var hostStr = best.domain ? (best.domain + ' (' + best.serverIP + ')') : best.serverIP;
      var beaconHtml = best.beaconScore >= 65
        ? '<div style="color:#fca5a5;margin-top:4px;">Beacon: ~' + escapeHtml(best.avgIntervalSec) + 's (±' + escapeHtml(best.jitterPct) + '% jitter)</div>'
        : '';

      netflowTooltip.innerHTML =
        '<div style="font-weight:700;color:#38bdf8;margin-bottom:4px;">' + escapeHtml(best.clientIP) + ' &rarr; ' + escapeHtml(hostStr) + ':' + escapeHtml(best.serverPort) + '</div>' +
        '<div>Proto: ' + escapeHtml(best.proto) + ' · Risk: <strong>' + escapeHtml(best.risk.toUpperCase()) + '</strong></div>' +
        '<div>Packets: ' + escapeHtml(best.packets) + ' · Duration: ' + escapeHtml(best.durationSec) + 's</div>' +
        '<div>Upload: ' + escapeHtml(formatBytes(best.bytesOut)) + ' · Download: ' + escapeHtml(formatBytes(best.bytesIn)) + '</div>' +
        beaconHtml;

      netflowTooltip.style.left = Math.min(mx + 14, rect.width - 330) + 'px';
      netflowTooltip.style.top = Math.max(10, my - 20) + 'px';
      netflowTooltip.classList.remove('hidden');
    });

    netflowCanvas.addEventListener('mouseleave', function () {
      netflowTooltip.classList.add('hidden');
    });
  }

  // ===== Render Findings =====
  function renderFindings(findings) {
    var container = document.getElementById('findings-list');
    if (!findings.length) {
      container.innerHTML = '<div class="finding-card"><p class="finding-description">No behavioral C2, AiTM, or RMM threats detected in this capture.</p></div>';
      return;
    }

    container.innerHTML = findings.map(function (f, i) {
      var sev = escapeHtml(f.severity || 'low');
      var evidenceHtml = (f.evidence || []).map(function (ev) {
        return '<div class="evidence-row">' +
          '<span class="evidence-field">' + escapeHtml(ev.field) + '</span>' +
          '<span class="evidence-value">' + escapeHtml(ev.value) + '</span>' +
          '</div>' +
          (ev.context ? '<div class="evidence-row"><span class="evidence-field"></span><span class="evidence-context">' + escapeHtml(ev.context) + '</span></div>' : '');
      }).join('');

      return '<div class="finding-card ' + sev + '" data-finding="' + i + '">' +
        '<div class="finding-header">' +
          '<div>' +
            '<h3 class="finding-title">' + escapeHtml(f.title) + '</h3>' +
            '<p class="finding-description">' + escapeHtml(f.description) + '</p>' +
          '</div>' +
          '<span class="severity-badge ' + sev + '">' + sev + '</span>' +
        '</div>' +
        '<div class="finding-details hidden">' +
          '<div class="finding-evidence">' + evidenceHtml + '</div>' +
          (f.mitigation ? '<div class="finding-mitigation"><strong>Mitigation:</strong> ' + escapeHtml(f.mitigation) + '</div>' : '') +
        '</div>' +
      '</div>';
    }).join('');

    container.querySelectorAll('.finding-card').forEach(function (card) {
      card.addEventListener('click', function () {
        var details = card.querySelector('.finding-details');
        if (details) {
          details.classList.toggle('hidden');
        }
      });
    });
  }

  // ===== Render Domains Table =====
  function renderDomains(domains) {
    var tbody = document.getElementById('domains-table-body');
    if (!domains.length) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--color-text-muted)">No domains found</td></tr>';
      return;
    }

    tbody.innerHTML = domains.map(function (d) {
      return '<tr>' +
        '<td>' + escapeHtml(d.domain) + '</td>' +
        '<td>' + (d.ips || []).map(function (ip) { return escapeHtml(ip); }).join('<br>') + '</td>' +
        '<td>' + escapeHtml(d.queryCount) + '</td>' +
        '<td>' + (d.brand ? '<span class="tag warning">' + escapeHtml(d.brand) + '</span>' : '—') + '</td>' +
        '<td>' + (d.isLookalike ? '<span class="tag danger">YES</span>' : '<span class="tag success">NO</span>') + '</td>' +
        '<td>' + escapeHtml(d.ttl || '—') + '</td>' +
      '</tr>';
    }).join('');
  }

  // ===== Render TLS Sessions =====
  function renderTLS(sessions) {
    var tbody = document.getElementById('tls-table-body');
    if (!sessions.length) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--color-text-muted)">No TLS sessions found</td></tr>';
      return;
    }

    tbody.innerHTML = sessions.map(function (t) {
      return '<tr>' +
        '<td>' + escapeHtml(t.sni) + '</td>' +
        '<td>' + escapeHtml(t.clientIP || '—') + '</td>' +
        '<td>' + escapeHtml(t.serverIP || '—') + '</td>' +
        '<td>' + escapeHtml(t.serverPort || '—') + '</td>' +
        '<td>' + escapeHtml(t.tlsVersion || '—') + '</td>' +
        '<td>' + escapeHtml(t.alpn || '—') + '</td>' +
        '<td>' + (t.isSuspicious ? '<span class="tag danger">YES</span>' : '<span class="tag neutral">NO</span>') + '</td>' +
      '</tr>';
    }).join('');
  }

  // ===== Render HTTP Flows =====
  function renderHTTP(flows) {
    var tbody = document.getElementById('http-table-body');
    if (!flows.length) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--color-text-muted)">No HTTP flows found</td></tr>';
      return;
    }

    tbody.innerHTML = flows.map(function (h) {
      var locOrTarget = h.location || h.proxyTarget;
      return '<tr>' +
        '<td><span class="' + (h.method === 'POST' ? 'tag warning' : 'tag neutral') + '">' + escapeHtml(h.method) + '</span></td>' +
        '<td>' + escapeHtml(h.host) + '</td>' +
        '<td>' + escapeHtml(h.path) + '</td>' +
        '<td>' + escapeHtml(h.statusCode || '—') + '</td>' +
        '<td>' + (locOrTarget ? escapeHtml(locOrTarget) : '—') + '</td>' +
        '<td>' + (h.hasSetCookie ? '<span class="tag warning">YES</span>' : '—') + '</td>' +
        '<td>' + (h.isLogin ? '<span class="tag danger">YES</span>' : '—') + '</td>' +
      '</tr>';
    }).join('');
  }

  // ===== Render Timeline =====
  function renderTimeline(timeline) {
    var container = document.getElementById('timeline-list');
    if (!timeline.length) {
      container.innerHTML = '<p style="color:var(--color-text-muted);text-align:center;padding:2rem">No timeline events</p>';
      return;
    }

    container.innerHTML = timeline.map(function (t) {
      var time = t.time ? t.time.replace('T', ' ').replace(/\.\d+Z$/, 'Z').replace('Z', '') : '';
      var sev = escapeHtml(t.severity || 'info');
      return '<div class="timeline-item">' +
        '<span class="timeline-time">' + escapeHtml(time) + '</span>' +
        '<span class="timeline-dot ' + sev + '"></span>' +
        '<div class="timeline-content">' +
          '<div class="timeline-event">' + escapeHtml(t.event) + '</div>' +
          '<div class="timeline-detail">' + escapeHtml(t.detail) + '</div>' +
        '</div>' +
      '</div>';
    }).join('');
  }

  // ===== Render IOC Summary =====
  function renderIOC(ioc) {
    function renderList(items, formatter) {
      if (!items || !items.length) return '<li class="ioc-empty">No items found</li>';
      return items.map(formatter).join('');
    }

    document.getElementById('ioc-lookalike').innerHTML = renderList(ioc.lookalikeDomains, function (d) {
      return '<li>' + escapeHtml(d) + '</li>';
    });

    document.getElementById('ioc-sni').innerHTML = renderList(ioc.suspiciousSNIs, function (s) {
      return '<li>' + escapeHtml(s) + '</li>';
    });

    document.getElementById('ioc-redirects').innerHTML = renderList(ioc.redirectChains, function (r) {
      return '<li>' + escapeHtml(r) + '</li>';
    });

    document.getElementById('ioc-logins').innerHTML = renderList(ioc.loginPOSTs, function (l) {
      return '<li>' + escapeHtml(l) + '</li>';
    });

    document.getElementById('ioc-matches').innerHTML = renderList(ioc.iocMatches, function (m) {
      var sev = escapeHtml(m.severity || 'low');
      return '<li><span class="severity-badge ' + sev + '">' + sev + '</span>' +
        escapeHtml(m.value) + ' <span class="evidence-context">(' + escapeHtml(m.type) + ')</span></li>';
    });
  }
})();
