/**
 * Kevin — AiTM, RMM & Cloud-Bucket PCAP Detector Frontend
 * Configured for Cloudflare Turnstile Managed Mode + Report Copy/Download Export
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
    });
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
    renderDomains(result.domains || []);
    renderTLS(result.tlsSessions || []);
    renderHTTP(result.httpFlows || []);
    renderTimeline(result.flowTimeline || []);
    renderIOC(result.iocMetadata || {});

    window.scrollTo({ top: 0, behavior: 'smooth' });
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
