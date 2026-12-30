// SPDX-License-Identifier: Apache-2.0
// Copyright 2025-2026 Quashawn Ashley
/* Loopback-only Phase 2 Workflow Overlays for VulnParse-Pin (`vpp gui`). */

(function () {
  'use strict';

  function getMeta(name) {
    var el = document.querySelector('meta[name="' + name + '"]');
    return el ? String(el.getAttribute('content') || '').trim() : '';
  }

  if (getMeta('vpp-gui-mode') !== 'loopback') {
    return;
  }

  var CSRF_TOKEN = getMeta('vpp-csrf');
  var ALLOW_WRITE = getMeta('vpp-allow-write') === 'true';
  var IS_OFFLINE = getMeta('vpp-offline') === 'true';

  var latestState = null;
  var dropWired = false;
  var unassignedSeq = 0;
  var zombiesSeq = 0;
  var lastUnassignedRunId = null;
  var lastZombiesRunId = null;
  var inFlightUnassignedRunId = null;
  var inFlightZombiesRunId = null;
  var lastObservedRunId = null;
  var cachedUnassigned = null;

  function invalidateUnassignedFetchState() {
    unassignedSeq += 1;
    lastUnassignedRunId = null;
    inFlightUnassignedRunId = null;
    cachedUnassigned = null;
  }

  function invalidateZombiesFetchState() {
    zombiesSeq += 1;
    lastZombiesRunId = null;
    inFlightZombiesRunId = null;
  }

  function invalidateAllWorkflowFetchState() {
    invalidateUnassignedFetchState();
    invalidateZombiesFetchState();
  }
  var VULN_ID_RE = /^(?:CVE-\d{4}-\d{4,}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4})$/i;

  var VEX_JUSTIFICATIONS = [
    { value: 'vulnerable_code_not_in_execute_path', label: 'Not in execute path' },
    { value: 'inline_mitigations_already_exist', label: 'Mitigated by firewall / inline control' },
    { value: 'component_not_present', label: 'Component not present' },
    { value: 'vulnerable_code_not_present', label: 'Vulnerable code not present' },
    { value: 'vulnerable_code_cannot_be_controlled_by_adversary', label: 'Not adversary-controllable' },
    { value: 'protected_at_perimeter', label: 'Protected at perimeter' },
    { value: 'protected_at_runtime', label: 'Protected at runtime' },
    { value: 'protected_by_mitigating_control', label: 'Protected by mitigating control' },
  ];

  function makeEl(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) {
      node.className = cls;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearChildren(node) {
    if (!node) {
      return;
    }
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function isCanonicalJiraBrowseUrl(rawUrl, configuredBaseUrl, expectedKey) {
    if (typeof window.__vppJiraIsValidBrowseUrl !== 'function') {
      return false;
    }
    if (typeof configuredBaseUrl !== 'string' || !configuredBaseUrl.trim()) {
      return false;
    }
    return Boolean(window.__vppJiraIsValidBrowseUrl(rawUrl, configuredBaseUrl, expectedKey));
  }

  function injectStyles() {
    if (document.getElementById('vpp-wf-style')) {
      return;
    }
    var style = document.createElement('style');
    style.id = 'vpp-wf-style';
    style.textContent = [
      '.vpp-wf-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:10px 14px;border-radius:8px;border:1px solid var(--vpp-border,#2d3748);background:var(--vpp-card,#141a24);margin-bottom:10px;}',
      '#vpp-wf-sprint-bar{position:sticky;top:0;z-index:35;box-shadow:0 4px 14px rgba(0,0,0,0.3);}',
      '.vpp-wf-stats{display:flex;flex-wrap:wrap;gap:14px;align-items:center;}',
      '.vpp-wf-stat{display:flex;flex-direction:column;gap:2px;}',
      '.vpp-wf-stat-val{font-size:15px;font-weight:700;color:var(--vpp-fg,#f1f5f9);}',
      '.vpp-wf-stat-lbl{font-size:11px;color:var(--vpp-muted,#94a3b8);text-transform:uppercase;}',
      '.vpp-wf-pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;cursor:pointer;border:1px solid #f59e0b;color:#fcd34d;background:rgba(245,158,11,0.14);}',
      '.vpp-wf-pill-ok{border-color:#22c55e;color:#86efac;background:rgba(34,197,94,0.12);}',
      '.vpp-wf-banner{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:10px 14px;border-radius:8px;margin-bottom:12px;font-size:13px;}',
      '.vpp-wf-banner-info{border:1px solid #38bdf8;background:rgba(56,189,248,0.12);color:#e0f2fe;}',
      '.vpp-wf-banner-warn{border:1px solid #f59e0b;background:rgba(245,158,11,0.14);color:#fef3c7;}',
      '.vpp-wf-banner-err{border:1px solid #ef4444;background:rgba(239,68,68,0.15);color:#fecaca;}',
      '.vpp-wf-banner-ok{border:1px solid #22c55e;background:rgba(34,197,94,0.14);color:#bbf7d0;}',
      '.vpp-wf-backdrop{position:fixed;inset:0;z-index:1100;background:rgba(2,6,14,0.74);display:flex;align-items:center;justify-content:center;padding:16px;}',
      '.vpp-wf-drawer-backdrop{justify-content:flex-end;padding:0;}',
      '.vpp-wf-modal{width:min(860px,96vw);max-height:90vh;overflow-y:auto;border-radius:10px;border:1px solid var(--vpp-border,#334155);background:var(--vpp-card,#0f172a);color:var(--vpp-fg,#e2e8f0);padding:18px;box-shadow:0 16px 40px rgba(0,0,0,0.55);}',
      '.vpp-wf-drawer{width:min(520px,96vw);height:100vh;max-height:100vh;border-radius:0;border-left:1px solid var(--vpp-border,#334155);}',
      '.vpp-wf-head{display:flex;align-items:center;justify-content:space-between;gap:10px;border-bottom:1px solid var(--vpp-border,#334155);padding-bottom:10px;margin-bottom:12px;}',
      '.vpp-wf-head h3{margin:0;font-size:16px;}',
      '.vpp-wf-field{display:flex;flex-direction:column;gap:4px;margin-bottom:10px;font-size:12px;}',
      '.vpp-wf-field input,.vpp-wf-field select,.vpp-wf-field textarea{padding:7px 9px;border-radius:6px;border:1px solid var(--vpp-border,#334155);background:var(--vpp-bg,#0b1120);color:var(--vpp-fg,#f1f5f9);font-size:13px;}',
      '.vpp-wf-field textarea{min-height:76px;resize:vertical;}',
      '.vpp-wf-row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:8px 0;}',
      '.vpp-wf-group-card{border:1px solid var(--vpp-border,#334155);border-radius:8px;padding:10px;margin-bottom:10px;background:rgba(15,23,42,0.45);}',
      '.vpp-wf-group-grid{display:grid;grid-template-columns:24px 1.2fr 120px 1fr;gap:8px;align-items:center;margin-top:6px;}',
      '#vpp-wf-dropzone{position:fixed;inset:0;z-index:1200;background:rgba(15,23,42,0.88);border:3px dashed #38bdf8;display:none;align-items:center;justify-content:center;flex-direction:column;gap:10px;color:#e0f2fe;font-size:18px;font-weight:700;pointer-events:none;}',
      '#vpp-wf-dropzone.is-open{display:flex;}',
      '.vpp-wf-finding-strip{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:8px 10px;margin:8px 0;border-radius:8px;border:1px solid var(--vpp-border,#334155);background:rgba(30,41,59,0.4);}',
      '.vpp-wf-link{color:#7dd3fc;font-weight:600;text-decoration:none;margin-right:8px;}',
      '.vpp-wf-link:hover{text-decoration:underline;}',
    ].join('\n');
    document.head.appendChild(style);
  }

  function apiRequest(url, method, bodyObj) {
    var opts = {
      method: method || 'GET',
      headers: {
        'X-VPP-CSRF': CSRF_TOKEN,
      },
    };
    if (bodyObj !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(bodyObj);
    }
    return fetch(url, opts).then(function (res) {
      return res.json().catch(function () {
        return { ok: false, error: 'HTTP ' + String(res.status) };
      }).then(function (data) {
        if (!res.ok || (data && data.ok === false)) {
          var msg = (data && data.error) ? String(data.error) : ('HTTP ' + String(res.status));
          var err = new Error(msg);
          err.status = res.status;
          err.payload = data;
          throw err;
        }
        return (data && Object.prototype.hasOwnProperty.call(data, 'result')) ? data.result : data;
      });
    });
  }

  function downloadTextBlob(content, filename, mimeType) {
    var blob = new Blob([String(content || '')], { type: mimeType || 'text/plain; charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename || 'vpp_export.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function getActiveFinding(state) {
    if (!state) {
      return null;
    }
    if (state.findingDetail && typeof state.findingDetail === 'object') {
      return state.findingDetail.finding || state.findingDetail;
    }
    if (state.selectedFindingId && Array.isArray(state.findings)) {
      for (var i = 0; i < state.findings.length; i += 1) {
        if (state.findings[i] && state.findings[i].finding_id === state.selectedFindingId) {
          return state.findings[i];
        }
      }
    }
    return null;
  }

  function findingHasCveOrGhsa(f) {
    if (!f) {
      return false;
    }
    if (f.primary_cve && VULN_ID_RE.test(String(f.primary_cve).trim())) {
      return true;
    }
    var arrs = [f.cves, f.ghsa_ids];
    for (var i = 0; i < arrs.length; i += 1) {
      if (Array.isArray(arrs[i])) {
        for (var j = 0; j < arrs[i].length; j += 1) {
          if (VULN_ID_RE.test(String(arrs[i][j] || '').trim())) {
            return true;
          }
        }
      }
    }
    return false;
  }

  function showInlineStatus(parent, kind, text) {
    if (!parent) {
      return;
    }
    var cls = 'vpp-wf-banner ' + (
      kind === 'ok' ? 'vpp-wf-banner-ok'
        : kind === 'warn' ? 'vpp-wf-banner-warn'
        : kind === 'err' ? 'vpp-wf-banner-err'
        : 'vpp-wf-banner-info'
    );
    var div = makeEl('div', cls, text);
    parent.appendChild(div);
    return div;
  }

  // ------------------------------------------------------------------
  // Overlay #1: Dismiss / Snooze Drawer + Export (GitOps YAML / OpenVEX)
  // ------------------------------------------------------------------

  function renderFindingQuickTriageBar(state) {
    var detail = document.getElementById('vpp-finding-detail');
    if (!detail) {
      return;
    }
    var existing = document.getElementById('vpp-wf-finding-actions');
    if (existing) {
      existing.remove();
    }
    var f = getActiveFinding(state);
    if (!f || !f.finding_id) {
      return;
    }

    var strip = makeEl('div', 'vpp-wf-finding-strip');
    strip.id = 'vpp-wf-finding-actions';
    strip.appendChild(makeEl('strong', null, 'Quick Triage:'));

    var hasCve = findingHasCveOrGhsa(f);
    var dismissBtn = makeEl('button', 'vpp-btn vpp-btn-primary', 'Dismiss (OpenVEX)');
    dismissBtn.type = 'button';
    if (!ALLOW_WRITE) {
      dismissBtn.disabled = true;
      dismissBtn.title = 'Start vpp gui with --allow-write to record OpenVEX dismissals.';
    } else if (!hasCve) {
      dismissBtn.disabled = true;
      dismissBtn.title = 'OpenVEX dismissal requires a CVE or GHSA ID; use Snooze for Track B exposures.';
    }
    dismissBtn.addEventListener('click', function () {
      openDismissDrawer(state, f, 'vex_dismiss');
    });
    strip.appendChild(dismissBtn);

    var snoozeBtn = makeEl('button', 'vpp-btn', 'Snooze 30d');
    snoozeBtn.type = 'button';
    if (!ALLOW_WRITE) {
      snoozeBtn.disabled = true;
      snoozeBtn.title = 'Start vpp gui with --allow-write to record snooze waivers.';
    }
    snoozeBtn.addEventListener('click', function () {
      openDismissDrawer(state, f, 'snooze');
    });
    strip.appendChild(snoozeBtn);

    var expYamlBtn = makeEl('button', 'vpp-btn', 'Export GitOps YAML');
    expYamlBtn.type = 'button';
    expYamlBtn.addEventListener('click', function () {
      apiRequest('/api/workflows/decisions/export?format=yaml', 'GET')
        .then(function (res) {
          downloadTextBlob(res.content || '', res.filename || 'vpp_gui_decisions.yaml', res.mime_type || 'text/yaml; charset=utf-8');
        })
        .catch(function (err) {
          showTopBanner('err', 'GitOps YAML export failed: ' + String(err.message || err));
        });
    });
    strip.appendChild(expYamlBtn);

    var expVexBtn = makeEl('button', 'vpp-btn', 'Export OpenVEX JSON');
    expVexBtn.type = 'button';
    expVexBtn.addEventListener('click', function () {
      apiRequest('/api/workflows/decisions/export?format=openvex', 'GET')
        .then(function (res) {
          downloadTextBlob(res.content || '', res.filename || 'vpp_gui_decisions.openvex.json', res.mime_type || 'application/json; charset=utf-8');
        })
        .catch(function (err) {
          showTopBanner('err', 'OpenVEX export failed: ' + String(err.message || err));
        });
    });
    strip.appendChild(expVexBtn);

    if (detail.firstChild) {
      detail.insertBefore(strip, detail.firstChild);
    } else {
      detail.appendChild(strip);
    }
  }

  function closeOverlayBackdrop(id) {
    var el = document.getElementById(id);
    if (el) {
      el.remove();
    }
  }

  function openDismissDrawer(state, finding, initialMode) {
    closeOverlayBackdrop('vpp-wf-dismiss-drawer');
    var pinnedRunId = (state && state.runId) ? String(state.runId) : undefined;
    var hasCve = findingHasCveOrGhsa(finding);
    var mode = (initialMode === 'vex_dismiss' && hasCve) ? 'vex_dismiss' : 'snooze';

    var backdrop = makeEl('div', 'vpp-wf-backdrop vpp-wf-drawer-backdrop');
    backdrop.id = 'vpp-wf-dismiss-drawer';
    var panel = makeEl('div', 'vpp-wf-modal vpp-wf-drawer');
    backdrop.appendChild(panel);
    backdrop.addEventListener('click', function (ev) {
      if (ev.target === backdrop) {
        closeOverlayBackdrop('vpp-wf-dismiss-drawer');
      }
    });
    document.body.appendChild(backdrop);

    function renderDrawerBody(activeMode) {
      clearChildren(panel);
      var head = makeEl('div', 'vpp-wf-head');
      head.appendChild(makeEl('h3', null, activeMode === 'vex_dismiss' ? 'Dismiss Finding (OpenVEX not_affected)' : 'Snooze Finding (Risk Accepted / Deferred)'));
      var closeBtn = makeEl('button', 'vpp-btn', 'Close');
      closeBtn.type = 'button';
      closeBtn.addEventListener('click', function () {
        closeOverlayBackdrop('vpp-wf-dismiss-drawer');
      });
      head.appendChild(closeBtn);
      panel.appendChild(head);

      var summaryText = String(finding.primary_cve || finding.title || finding.finding_id) +
        ' on ' + String(finding.hostname || finding.ip_address || finding.asset_id || 'asset');
      panel.appendChild(makeEl('p', 'vpp-sub', summaryText));

      var toggleRow = makeEl('div', 'vpp-wf-row');
      var vexTab = makeEl('button', 'vpp-btn' + (activeMode === 'vex_dismiss' ? ' vpp-btn-primary' : ''), 'Dismiss (OpenVEX)');
      vexTab.type = 'button';
      if (!hasCve) {
        vexTab.disabled = true;
        vexTab.title = 'Requires a CVE or GHSA ID.';
      }
      vexTab.addEventListener('click', function () { renderDrawerBody('vex_dismiss'); });
      var snoozeTab = makeEl('button', 'vpp-btn' + (activeMode === 'snooze' ? ' vpp-btn-primary' : ''), 'Snooze (30d)');
      snoozeTab.type = 'button';
      snoozeTab.addEventListener('click', function () { renderDrawerBody('snooze'); });
      toggleRow.appendChild(vexTab);
      toggleRow.appendChild(snoozeTab);
      panel.appendChild(toggleRow);

      var msgBox = makeEl('div', null);
      panel.appendChild(msgBox);

      var ownerField = makeEl('label', 'vpp-wf-field', 'Owner');
      var ownerIn = makeEl('input');
      ownerIn.type = 'text';
      ownerIn.placeholder = 'analyst@acme.com';
      ownerIn.value = 'gui-analyst';
      ownerField.appendChild(ownerIn);

      if (activeMode === 'vex_dismiss') {
        var justField = makeEl('label', 'vpp-wf-field', 'OpenVEX Justification');
        var justSel = makeEl('select');
        for (var i = 0; i < VEX_JUSTIFICATIONS.length; i += 1) {
          var opt = makeEl('option', null, VEX_JUSTIFICATIONS[i].label + ' (' + VEX_JUSTIFICATIONS[i].value + ')');
          opt.value = VEX_JUSTIFICATIONS[i].value;
          justSel.appendChild(opt);
        }
        justField.appendChild(justSel);
        panel.appendChild(justField);
        panel.appendChild(ownerField);

        var ratField = makeEl('label', 'vpp-wf-field', 'Impact Statement / Evidence (Required)');
        var ratIn = makeEl('textarea');
        ratIn.placeholder = 'Explain why vulnerable code is unreachable or mitigated...';
        ratField.appendChild(ratIn);
        panel.appendChild(ratField);

        var submitBtn = makeEl('button', 'vpp-btn vpp-btn-primary', 'Persist OpenVEX Dismissal');
        submitBtn.type = 'button';
        submitBtn.addEventListener('click', function () {
          clearChildren(msgBox);
          var rationaleVal = String(ratIn.value || '').trim();
          if (!rationaleVal) {
            showInlineStatus(msgBox, 'err', 'Impact statement is required for OpenVEX not_affected.');
            return;
          }
          submitBtn.disabled = true;
          submitBtn.textContent = 'Saving...';
          apiRequest('/api/workflows/dismiss', 'POST', {
            run_id: pinnedRunId,
            finding_id: finding.finding_id,
            mode: 'vex_dismiss',
            justification: justSel.value,
            owner: String(ownerIn.value || 'gui-analyst').trim(),
            rationale: rationaleVal,
          }).then(function (res) {
            renderDismissOutcome(panel, msgBox, res, pinnedRunId);
          }).catch(function (err) {
            submitBtn.disabled = false;
            submitBtn.textContent = 'Persist OpenVEX Dismissal';
            showInlineStatus(msgBox, 'err', String(err.message || err));
          });
        });
        panel.appendChild(submitBtn);
      } else {
        var presetRow = makeEl('div', 'vpp-wf-row');
        var daysField = makeEl('label', 'vpp-wf-field', 'Snooze Duration (1..365 days)');
        var daysIn = makeEl('input');
        daysIn.type = 'number';
        daysIn.min = '1';
        daysIn.max = '365';
        daysIn.value = '30';
        daysField.appendChild(daysIn);

        [30, 60, 90].forEach(function (d) {
          var pBtn = makeEl('button', 'vpp-btn', String(d) + 'd');
          pBtn.type = 'button';
          pBtn.addEventListener('click', function () { daysIn.value = String(d); });
          presetRow.appendChild(pBtn);
        });
        panel.appendChild(presetRow);
        panel.appendChild(daysField);

        var stField = makeEl('label', 'vpp-wf-field', 'Decision Status');
        var stSel = makeEl('select');
        var optDef = makeEl('option', null, 'deferred (Deferred)');
        optDef.value = 'deferred';
        optDef.selected = true;
        var optAcc = makeEl('option', null, 'accepted (Risk Accepted)');
        optAcc.value = 'accepted';
        stSel.appendChild(optDef);
        stSel.appendChild(optAcc);
        stSel.value = 'deferred';
        stField.appendChild(stSel);
        panel.appendChild(stField);

        var asmRow = makeEl('label', 'vpp-wf-row');
        var noKevCb = makeEl('input');
        noKevCb.type = 'checkbox';
        noKevCb.checked = !Boolean(finding.in_kev);
        asmRow.appendChild(noKevCb);
        asmRow.appendChild(makeEl('span', null, 'Falsifiable assumption: in_kev = false'));
        panel.appendChild(asmRow);

        var epssField = makeEl('label', 'vpp-wf-field', 'Optional Max EPSS Assumption (0..1)');
        var epssIn = makeEl('input');
        epssIn.type = 'text';
        epssIn.placeholder = '0.25';
        epssField.appendChild(epssIn);
        panel.appendChild(epssField);

        panel.appendChild(ownerField);

        var ratFieldS = makeEl('label', 'vpp-wf-field', 'Rationale (Required)');
        var ratInS = makeEl('textarea');
        ratInS.placeholder = 'Document compensating control and review cadence...';
        ratFieldS.appendChild(ratInS);
        panel.appendChild(ratFieldS);

        var submitBtnS = makeEl('button', 'vpp-btn vpp-btn-primary', 'Persist Snooze');
        submitBtnS.type = 'button';
        submitBtnS.addEventListener('click', function () {
          clearChildren(msgBox);
          var rationaleVal = String(ratInS.value || '').trim();
          if (!rationaleVal) {
            showInlineStatus(msgBox, 'err', 'Rationale is required.');
            return;
          }
          var assumptions = {};
          if (noKevCb.checked) {
            assumptions.in_kev = false;
          }
          var epssRaw = String(epssIn.value || '').trim();
          if (epssRaw) {
            var parsedEpss = Number(epssRaw);
            if (!isFinite(parsedEpss) || parsedEpss < 0 || parsedEpss > 1) {
              showInlineStatus(msgBox, 'err', 'Max EPSS must be between 0 and 1.');
              return;
            }
            assumptions.max_epss = parsedEpss;
          }
          if (Object.keys(assumptions).length === 0) {
            showInlineStatus(msgBox, 'err', 'Specify at least one falsifiable assumption (in_kev=false or Max EPSS).');
            return;
          }
          var rawDaysStr = String(daysIn.value || '').trim();
          var parsedDays = Number(rawDaysStr);
          if (!rawDaysStr || !isFinite(parsedDays) || Math.floor(parsedDays) !== parsedDays || parsedDays < 1 || parsedDays > 365) {
            showInlineStatus(msgBox, 'err', 'Snooze duration must be a whole number between 1 and 365 days.');
            return;
          }
          submitBtnS.disabled = true;
          submitBtnS.textContent = 'Saving...';
          apiRequest('/api/workflows/dismiss', 'POST', {
            run_id: pinnedRunId,
            finding_id: finding.finding_id,
            mode: 'snooze',
            snooze_days: parsedDays,
            status: stSel.value,
            owner: String(ownerIn.value || 'gui-analyst').trim(),
            rationale: rationaleVal,
            assumptions: assumptions,
          }).then(function (res) {
            renderDismissOutcome(panel, msgBox, res, pinnedRunId);
          }).catch(function (err) {
            submitBtnS.disabled = false;
            submitBtnS.textContent = 'Persist Snooze';
            showInlineStatus(msgBox, 'err', String(err.message || err));
          });
        });
        panel.appendChild(submitBtnS);
      }
    }

    renderDrawerBody(mode);
  }

  function renderDismissOutcome(panel, msgBox, res, targetRunId) {
    clearChildren(msgBox);
    if (res.conflict_override) {
      showInlineStatus(
        msgBox,
        'warn',
        'Recorded with Fail-Closed Override (Projected Status: ' +
          String(res.projected_status || 'active') + '): ' +
          String(res.conflict_reason || 'Active exploitation or statutory P1 rules prevented suppression.')
      );
    } else {
      showInlineStatus(
        msgBox,
        'ok',
        'Saved to DuckDB (Decision ID: ' +
          String((res.decision && res.decision.decision_id) || '') +
          ' | Projected Status: ' + String(res.projected_status || '') + ').'
      );
    }

    var dlRow = makeEl('div', 'vpp-wf-row');
    if (res.yaml_fragment) {
      var yBtn = makeEl('button', 'vpp-btn', 'Download GitOps YAML');
      yBtn.type = 'button';
      yBtn.addEventListener('click', function () {
        downloadTextBlob(res.yaml_fragment, 'vpp_decision.yaml', 'text/yaml; charset=utf-8');
      });
      dlRow.appendChild(yBtn);
    }
    if (res.openvex_json) {
      var vBtn = makeEl('button', 'vpp-btn', 'Download OpenVEX JSON');
      vBtn.type = 'button';
      vBtn.addEventListener('click', function () {
        downloadTextBlob(res.openvex_json, 'vpp_decision.openvex.json', 'application/json; charset=utf-8');
      });
      dlRow.appendChild(vBtn);
    }
    msgBox.appendChild(dlRow);

    invalidateAllWorkflowFetchState();
    var activeRunId = (latestState && latestState.runId) ? String(latestState.runId) : '';
    var refreshRunId = (targetRunId && (!activeRunId || activeRunId === targetRunId)) ? targetRunId : activeRunId;
    if (typeof window.__vppSwitchRun === 'function' && refreshRunId) {
      window.__vppSwitchRun(refreshRunId);
    }
  }

  // ------------------------------------------------------------------
  // Overlay #2: Drag-and-Drop "Drop & Diff"
  // ------------------------------------------------------------------

  function showTopBanner(kind, text, bannerId) {
    var main = document.querySelector('main');
    if (!main) {
      return;
    }
    var id = bannerId || 'vpp-wf-what-changed-banner';
    var existing = document.getElementById(id);
    if (existing) {
      existing.remove();
    }
    var cls = 'vpp-wf-banner ' + (
      kind === 'ok' ? 'vpp-wf-banner-ok'
        : kind === 'warn' ? 'vpp-wf-banner-warn'
        : kind === 'err' ? 'vpp-wf-banner-err'
        : 'vpp-wf-banner-info'
    );
    var banner = makeEl('div', cls);
    banner.id = id;
    banner.appendChild(makeEl('span', null, text));
    var closeBtn = makeEl('button', 'vpp-btn', 'Dismiss');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', function () { banner.remove(); });
    banner.appendChild(closeBtn);
    if (main.firstChild) {
      main.insertBefore(banner, main.firstChild);
    } else {
      main.appendChild(banner);
    }
  }

  function uploadDroppedFiles(fileList) {
    if (!ALLOW_WRITE) {
      showTopBanner('warn', 'Drop & Diff requires writable mode (`vpp gui --allow-write`).');
      return;
    }
    if (!fileList || fileList.length === 0) {
      return;
    }
    var fd = new FormData();
    for (var i = 0; i < fileList.length; i += 1) {
      fd.append('files', fileList[i], fileList[i].name);
    }
    showTopBanner('info', 'Ingesting ' + String(fileList.length) + ' scan file(s) using local offline caches and computing diff...');
    fetch('/api/workflows/drop-ingest', {
      method: 'POST',
      headers: {
        'X-VPP-CSRF': CSRF_TOKEN,
      },
      body: fd,
    }).then(function (res) {
      return res.json().catch(function () {
        return { ok: false, error: 'HTTP ' + String(res.status) };
      }).then(function (data) {
        if (!res.ok || (data && data.ok === false)) {
          throw new Error((data && data.error) ? String(data.error) : ('HTTP ' + String(res.status)));
        }
        return data;
      });
    }).then(function (data) {
      var wc = (data && data.what_changed) || {};
      var msg = 'Drop & Diff complete (' + String(data.new_run_id || '') + '): ' +
        '+' + String(wc.new_act || 0) + ' New Act | ' +
        String(wc.fixed || 0) + ' Fixed | ' +
        String(wc.regressions || 0) + ' Regressions | ' +
        String(wc.invalidated_waivers || 0) + ' Invalidated Waivers';
      showTopBanner('ok', msg, 'vpp-wf-what-changed-banner');
      invalidateAllWorkflowFetchState();
      if (typeof window.__vppSwitchRun === 'function' && data.new_run_id) {
        window.__vppSwitchRun(data.new_run_id);
      }
    }).catch(function (err) {
      showTopBanner('err', 'Drop & Diff failed: ' + String(err.message || err), 'vpp-wf-what-changed-banner');
    });
  }

  function wireDropAndDiff() {
    if (!dropWired) {
      dropWired = true;
      var dropzone = document.getElementById('vpp-wf-dropzone');
      if (!dropzone) {
        dropzone = makeEl('div', null);
        dropzone.id = 'vpp-wf-dropzone';
        dropzone.appendChild(makeEl('div', null, 'Drop scan files (.nessus, .sarif, .xml, .jsonl, .json, .csv) to Ingest & Diff'));
        dropzone.appendChild(makeEl('div', 'vpp-sub', 'Offline local-cache enrichment only (<= 50 MiB/file, <= 100 MiB total)'));
        document.body.appendChild(dropzone);
      }
      var dragDepth = 0;
      window.addEventListener('dragenter', function (ev) {
        if (!ALLOW_WRITE) {
          return;
        }
        ev.preventDefault();
        dragDepth += 1;
        dropzone.className = 'is-open';
      });
      window.addEventListener('dragover', function (ev) {
        if (!ALLOW_WRITE) {
          return;
        }
        ev.preventDefault();
      });
      window.addEventListener('dragleave', function (ev) {
        if (!ALLOW_WRITE) {
          return;
        }
        ev.preventDefault();
        dragDepth = Math.max(0, dragDepth - 1);
        if (dragDepth === 0) {
          dropzone.className = '';
        }
      });
      window.addEventListener('drop', function (ev) {
        if (!ALLOW_WRITE) {
          return;
        }
        ev.preventDefault();
        dragDepth = 0;
        dropzone.className = '';
        if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length > 0) {
          uploadDroppedFiles(ev.dataTransfer.files);
        }
      });
    }

    var modeBar = document.querySelector('.vpp-mode-bar');
    if (modeBar && !document.getElementById('vpp-wf-drop-diff-btn')) {
      var btn = makeEl('button', 'vpp-btn', 'Drop & Diff Scan');
      btn.id = 'vpp-wf-drop-diff-btn';
      btn.type = 'button';
      if (!ALLOW_WRITE) {
        btn.disabled = true;
        btn.title = 'Start vpp gui with --allow-write to drop and ingest scans.';
      }
      btn.addEventListener('click', function () {
        var inp = document.createElement('input');
        inp.type = 'file';
        inp.multiple = true;
        inp.accept = '.nessus,.sarif,.xml,.jsonl,.json,.csv';
        inp.addEventListener('change', function () {
          if (inp.files && inp.files.length > 0) {
            uploadDroppedFiles(inp.files);
          }
        });
        inp.click();
      });
      modeBar.appendChild(btn);
    }
  }

  // ------------------------------------------------------------------
  // Overlay #3: Interactive Sprint Budget Simulator Sticky Bar
  // ------------------------------------------------------------------

  function renderSprintBudgetBar(state) {
    var list = document.getElementById('vpp-remediation-list');
    if (!list) {
      return;
    }
    var existing = document.getElementById('vpp-wf-sprint-bar');
    if (existing) {
      existing.remove();
    }
    var actions = (state && Array.isArray(state.actions)) ? state.actions : [];
    var selMap = (state && state.selectedActionIds) ? state.selectedActionIds : {};

    var selectedCount = 0;
    var totalKev = 0;
    var selKev = 0;
    var selFindings = 0;
    var totalRisk = 0;
    var selRisk = 0;

    for (var i = 0; i < actions.length; i += 1) {
      var a = actions[i] || {};
      var kev = Number(a.kev_count || 0) || 0;
      var risk = Number(a.operational_risk_reduced || 0) || 0;
      var fcnt = Number(a.finding_count || 0) || 0;
      totalKev += kev;
      totalRisk += risk;
      if (a.action_id && selMap[a.action_id]) {
        selectedCount += 1;
        selKev += kev;
        selFindings += fcnt;
        selRisk += risk;
      }
    }

    var pct = totalRisk > 0 ? Math.min(100, Math.round((selRisk / totalRisk) * 1000) / 10) : 0;
    var sr = (state && state.simResult && typeof state.simResult === 'object') ? state.simResult : null;
    var simMatchesSelection = true;
    if (sr && Array.isArray(sr.matched_action_ids)) {
      var activeSelIds = Object.keys(selMap).filter(function (k) { return Boolean(selMap[k]); }).sort();
      var simIds = sr.matched_action_ids.map(function (x) { return String(x); }).sort();
      if (activeSelIds.length !== simIds.length) {
        simMatchesSelection = false;
      } else {
        for (var mIdx = 0; mIdx < activeSelIds.length; mIdx += 1) {
          if (activeSelIds[mIdx] !== simIds[mIdx]) {
            simMatchesSelection = false;
            break;
          }
        }
      }
    }
    if (sr && selectedCount > 0 && simMatchesSelection) {
      var simBefore = (sr.before && typeof sr.before === 'object') ? sr.before : {};
      var simAfter = (sr.after && typeof sr.after === 'object') ? sr.after : {};
      var simDelta = (sr.delta && typeof sr.delta === 'object') ? sr.delta : {};
      if (simBefore.kev_count !== undefined && isFinite(Number(simBefore.kev_count))) {
        totalKev = Number(simBefore.kev_count);
      }
      var kRes = sr.kev_resolved !== undefined ? Number(sr.kev_resolved)
        : (simDelta.kev_count !== undefined ? Number(simDelta.kev_count)
          : ((simBefore.kev_count !== undefined && simAfter.kev_count !== undefined)
            ? Math.max(0, Number(simBefore.kev_count) - Number(simAfter.kev_count))
            : NaN));
      if (isFinite(kRes)) {
        selKev = kRes;
      }
      var fRes = sr.findings_resolved !== undefined ? Number(sr.findings_resolved)
        : (simDelta.finding_count !== undefined ? Number(simDelta.finding_count)
          : ((simBefore.finding_count !== undefined && simAfter.finding_count !== undefined)
            ? Math.max(0, Number(simBefore.finding_count) - Number(simAfter.finding_count))
            : NaN));
      if (isFinite(fRes)) {
        selFindings = fRes;
      }
      var rBefore = sr.total_risk_before !== undefined ? Number(sr.total_risk_before)
        : (simBefore.total_operational_risk !== undefined ? Number(simBefore.total_operational_risk) : NaN);
      var rRed = sr.risk_reduced !== undefined ? Number(sr.risk_reduced)
        : (simDelta.total_operational_risk !== undefined ? Number(simDelta.total_operational_risk) : NaN);
      if (isFinite(rRed)) {
        selRisk = rRed;
      }
      var pctVal = sr.risk_reduction_pct !== undefined ? Number(sr.risk_reduction_pct)
        : ((isFinite(rBefore) && rBefore > 0 && isFinite(rRed)) ? ((rRed / rBefore) * 100) : NaN);
      if (isFinite(pctVal)) {
        pct = Math.min(100, Math.round(pctVal * 10) / 10);
      }
    }

    var bar = makeEl('div', 'vpp-wf-bar');
    bar.id = 'vpp-wf-sprint-bar';
    var stats = makeEl('div', 'vpp-wf-stats');

    var items = [
      { lbl: 'Sprint Patches', val: String(selectedCount) + ' / ' + String(actions.length) },
      { lbl: 'KEVs Eliminated', val: String(selKev) + ' / ' + String(totalKev) },
      { lbl: 'Findings Collapsed', val: String(selFindings) },
      { lbl: 'Risk Reduction', val: String(pct) + '% (-' + selRisk.toFixed(2) + ')' },
    ];
    for (var j = 0; j < items.length; j += 1) {
      var st = makeEl('div', 'vpp-wf-stat');
      st.appendChild(makeEl('span', 'vpp-wf-stat-val', items[j].val));
      st.appendChild(makeEl('span', 'vpp-wf-stat-lbl', items[j].lbl));
      stats.appendChild(st);
    }
    bar.appendChild(stats);

    var sendBtn = makeEl('button', 'vpp-btn vpp-btn-primary', 'Send Selected Sprint to Jira');
    sendBtn.id = 'vpp-wf-sprint-jira-btn';
    sendBtn.type = 'button';
    if (selectedCount === 0) {
      sendBtn.disabled = true;
      sendBtn.title = 'Select one or more patch groups below to send to Jira.';
    }
    sendBtn.addEventListener('click', function () {
      if (typeof window.__vppJiraOpenModal === 'function') {
        window.__vppJiraOpenModal();
      }
    });
    bar.appendChild(sendBtn);

    if (list.firstChild) {
      list.insertBefore(bar, list.firstChild);
    } else {
      list.appendChild(bar);
    }
  }

  // ------------------------------------------------------------------
  // Overlay #4: Unassigned Assets Triage Pill & Bulk-Assign Modal
  // ------------------------------------------------------------------

  function renderUnassignedPill(data, state) {
    var modeBar = document.querySelector('.vpp-mode-bar');
    if (!modeBar) {
      return;
    }
    var existing = document.getElementById('vpp-wf-unassigned-pill');
    if (existing) {
      existing.remove();
    }
    var cnt = Number((data && data.unassigned_count) || 0);
    var pill = makeEl(
      'button',
      'vpp-wf-pill' + (cnt === 0 ? ' vpp-wf-pill-ok' : ''),
      cnt > 0 ? (String(cnt) + ' Unassigned Hosts') : 'All Hosts Assigned'
    );
    pill.id = 'vpp-wf-unassigned-pill';
    pill.type = 'button';
    pill.addEventListener('click', function () {
      openUnassignedModal(data, state);
    });
    modeBar.appendChild(pill);
  }

  function refreshUnassignedAssets(state, force) {
    var runId = (state && state.runId) ? String(state.runId) : '';
    if (!runId) {
      return;
    }
    if (!force && runId === lastUnassignedRunId && cachedUnassigned) {
      renderUnassignedPill(cachedUnassigned, state);
      return;
    }
    if (!force && inFlightUnassignedRunId === runId) {
      return;
    }
    if (runId !== lastUnassignedRunId) {
      cachedUnassigned = null;
      var stalePill = document.getElementById('vpp-wf-unassigned-pill');
      if (stalePill) {
        stalePill.remove();
      }
    }
    inFlightUnassignedRunId = runId;
    var seq = ++unassignedSeq;
    apiRequest('/api/workflows/unassigned-assets?run_id=' + encodeURIComponent(runId), 'GET')
      .then(function (data) {
        var activeRun = (latestState && latestState.runId) ? String(latestState.runId) : '';
        if (seq !== unassignedSeq || (activeRun && activeRun !== runId)) {
          return;
        }
        if (inFlightUnassignedRunId === runId) {
          inFlightUnassignedRunId = null;
        }
        lastUnassignedRunId = runId;
        cachedUnassigned = data;
        renderUnassignedPill(data, state);
      })
      .catch(function () {
        if (seq === unassignedSeq) {
          if (inFlightUnassignedRunId === runId) {
            inFlightUnassignedRunId = null;
          }
          cachedUnassigned = null;
          lastUnassignedRunId = null;
        }
      });
  }

  function openUnassignedModal(data, state) {
    closeOverlayBackdrop('vpp-wf-unassigned-modal');
    var pinnedRunId = (data && data.run_id) ? String(data.run_id) : ((state && state.runId) ? String(state.runId) : undefined);
    var backdrop = makeEl('div', 'vpp-wf-backdrop');
    backdrop.id = 'vpp-wf-unassigned-modal';
    var modal = makeEl('div', 'vpp-wf-modal');
    backdrop.appendChild(modal);
    backdrop.addEventListener('click', function (ev) {
      if (ev.target === backdrop) {
        closeOverlayBackdrop('vpp-wf-unassigned-modal');
      }
    });
    document.body.appendChild(backdrop);

    var head = makeEl('div', 'vpp-wf-head');
    head.appendChild(makeEl('h3', null, 'Unassigned Hosts Bulk Owner Triage (' + String((data && data.unassigned_count) || 0) + ')'));
    var closeBtn = makeEl('button', 'vpp-btn', 'Close');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', function () { closeOverlayBackdrop('vpp-wf-unassigned-modal'); });
    head.appendChild(closeBtn);
    modal.appendChild(head);

    var msgBox = makeEl('div', null);
    modal.appendChild(msgBox);

    var sections = [
      { title: 'Grouped by Subnet (/24 or /48 CIDR)', items: (data && data.subnet_groups) || [] },
      { title: 'Grouped by Hostname Prefix', items: (data && data.prefix_groups) || [] },
      { title: 'Individual Hosts', items: (data && data.direct_groups) || [] },
    ];

    var rowRefs = [];
    var defaultProj = (data && data.default_project) ? String(data.default_project) : '';

    for (var s = 0; s < sections.length; s += 1) {
      var sec = sections[s];
      if (!sec.items.length) {
        continue;
      }
      var card = makeEl('div', 'vpp-wf-group-card');
      card.appendChild(makeEl('strong', null, sec.title));
      for (var i = 0; i < sec.items.length; i += 1) {
        var grp = sec.items[i];
        var grid = makeEl('div', 'vpp-wf-group-grid');
        var cb = makeEl('input');
        cb.type = 'checkbox';
        var labelText = String(grp.match_pattern || '') + ' (' + String(grp.asset_count || 0) + ' host' +
          ((grp.asset_count === 1) ? '' : 's') + ')';
        var lbl = makeEl('span', null, labelText);
        if (Array.isArray(grp.sample_hosts) && grp.sample_hosts.length) {
          lbl.title = grp.sample_hosts.join(', ');
        }
        var projIn = makeEl('input');
        projIn.type = 'text';
        projIn.placeholder = 'PROJ (e.g. SEC)';
        projIn.value = defaultProj;
        var emailIn = makeEl('input');
        emailIn.type = 'email';
        emailIn.placeholder = 'owner@acme.com';

        grid.appendChild(cb);
        grid.appendChild(lbl);
        grid.appendChild(projIn);
        grid.appendChild(emailIn);
        card.appendChild(grid);
        rowRefs.push({ cb: cb, grp: grp, projIn: projIn, emailIn: emailIn });
      }
      modal.appendChild(card);
    }

    if (rowRefs.length === 0) {
      modal.appendChild(makeEl('p', 'vpp-sub', 'Every asset in this run matches an owner routing rule.'));
    }

    var footer = makeEl('div', 'vpp-wf-row');
    var saveBtn = makeEl('button', 'vpp-btn vpp-btn-primary', 'Save Selected Owner Rules');
    saveBtn.type = 'button';
    if (!ALLOW_WRITE || rowRefs.length === 0) {
      saveBtn.disabled = true;
    }
    saveBtn.addEventListener('click', function () {
      clearChildren(msgBox);
      var assignments = [];
      for (var k = 0; k < rowRefs.length; k += 1) {
        if (!rowRefs[k].cb.checked) {
          continue;
        }
        var projVal = String(rowRefs[k].projIn.value || '').trim().toUpperCase();
        var emailVal = String(rowRefs[k].emailIn.value || '').trim();
        assignments.push({
          match_type: rowRefs[k].grp.match_type,
          match_pattern: rowRefs[k].grp.match_pattern,
          jira_project: projVal,
          owner_email: emailVal || null,
        });
      }
      if (assignments.length === 0) {
        showInlineStatus(msgBox, 'warn', 'Check at least one subnet, prefix, or host group first.');
        return;
      }
      saveBtn.disabled = true;
      saveBtn.textContent = 'Saving...';
      apiRequest('/api/workflows/bulk-assign-owners', 'POST', {
        run_id: pinnedRunId,
        assignments: assignments,
      }).then(function (res) {
        saveBtn.disabled = false;
        saveBtn.textContent = 'Save Selected Owner Rules';
        showInlineStatus(msgBox, 'ok', 'Saved ' + String(res.saved_count || 0) + ' owner rule(s). Remaining unassigned: ' + String(res.unassigned_count || 0) + '.');
        invalidateAllWorkflowFetchState();
        refreshUnassignedAssets(latestState || state, true);
        refreshJiraZombies(latestState || state, true);
        if (typeof window.__vppJiraRefreshStatus === 'function') {
          window.__vppJiraRefreshStatus(false);
        }
      }).catch(function (err) {
        saveBtn.disabled = false;
        saveBtn.textContent = 'Save Selected Owner Rules';
        showInlineStatus(msgBox, 'err', String(err.message || err));
      });
    });
    footer.appendChild(saveBtn);
    modal.appendChild(footer);
  }

  // ------------------------------------------------------------------
  // Overlay #5: Zombie-Ticket Reconciliation Banner
  // ------------------------------------------------------------------

  function renderZombieBanner(data, targetRunId) {
    var main = document.querySelector('main');
    if (!main) {
      return;
    }
    var existing = document.getElementById('vpp-wf-zombie-banner');
    if (existing) {
      existing.remove();
    }
    var zombies = (data && Array.isArray(data.zombies)) ? data.zombies : [];
    if (zombies.length === 0) {
      return;
    }
    var configuredBaseUrl = (data && typeof data.base_url === 'string') ? data.base_url : '';
    var pinnedRunId = (data && data.run_id) ? String(data.run_id) : (targetRunId || undefined);

    var banner = makeEl('div', 'vpp-wf-banner vpp-wf-banner-warn');
    banner.id = 'vpp-wf-zombie-banner';

    var infoWrap = makeEl('div', null);
    infoWrap.appendChild(makeEl('strong', null, 'Zombie-Ticket Alert: ' + String(zombies.length) + ' Jira ticket(s) marked Done remain active in latest scan — '));
    for (var i = 0; i < zombies.length; i += 1) {
      var z = zombies[i] || {};
      var key = String(z.jira_key || '');
      if (isCanonicalJiraBrowseUrl(z.browse_url, configuredBaseUrl, key)) {
        var a = makeEl('a', 'vpp-wf-link', key);
        a.href = new URL(String(z.browse_url).trim()).href;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        infoWrap.appendChild(a);
      } else {
        infoWrap.appendChild(makeEl('span', 'vpp-wf-link', key));
      }
      var hostCnt = Array.isArray(z.remaining_assets) ? z.remaining_assets.length : 0;
      infoWrap.appendChild(makeEl('span', null, '(' + String(hostCnt || z.remaining_finding_count || 1) + ' active) '));
    }
    banner.appendChild(infoWrap);

    var reopenBtn = makeEl('button', 'vpp-btn vpp-btn-primary', 'Reopen Tickets with Scan Evidence');
    reopenBtn.id = 'vpp-wf-zombie-reopen-btn';
    reopenBtn.type = 'button';
    if (!ALLOW_WRITE || IS_OFFLINE) {
      reopenBtn.disabled = true;
      reopenBtn.title = IS_OFFLINE ? 'Offline mode blocks outbound Jira reopen.' : 'Requires --allow-write.';
    }
    reopenBtn.addEventListener('click', function () {
      reopenBtn.disabled = true;
      reopenBtn.textContent = 'Reopening...';
      apiRequest('/api/jira/reopen', 'POST', { run_id: pinnedRunId })
        .then(function (res) {
          var errors = (res && Array.isArray(res.errors)) ? res.errors : [];
          var reopenedCount = Number((res && res.reopened_count) || 0);
          var hasErrors = (res && res.ok === false) || errors.length > 0;
          invalidateZombiesFetchState();
          if (hasErrors) {
            reopenBtn.disabled = false;
            reopenBtn.textContent = 'Reopen Tickets with Scan Evidence';
            var errDetails = errors.map(function (e) {
              var k = (e && e.jira_key) ? (String(e.jira_key) + ': ') : '';
              return k + String((e && (e.detail || e.error)) || 'Reopen failed');
            }).join('; ');
            var errMsg = reopenedCount > 0
              ? ('Partially reopened ' + String(reopenedCount) + ' ticket(s), but ' + String(errors.length) + ' failed' + (errDetails ? ': ' + errDetails : '.'))
              : ('Zombie reopen failed' + (errDetails ? ': ' + errDetails : '.'));
            showTopBanner('err', errMsg, 'vpp-wf-what-changed-banner');
            refreshJiraZombies(latestState || { runId: pinnedRunId }, true);
          } else {
            banner.remove();
            showTopBanner(
              'ok',
              'Reopened ' + String(reopenedCount) + ' zombie Jira ticket(s) with scan evidence.',
              'vpp-wf-what-changed-banner'
            );
          }
          if (typeof window.__vppJiraRefreshStatus === 'function') {
            window.__vppJiraRefreshStatus(false);
          }
        })
        .catch(function (err) {
          reopenBtn.disabled = false;
          reopenBtn.textContent = 'Reopen Tickets with Scan Evidence';
          showTopBanner('err', 'Zombie reopen failed: ' + String(err.message || err));
        });
    });
    banner.appendChild(reopenBtn);

    if (main.firstChild) {
      main.insertBefore(banner, main.firstChild);
    } else {
      main.appendChild(banner);
    }
  }

  function refreshJiraZombies(state, force) {
    var runId = (state && state.runId) ? String(state.runId) : '';
    if (!runId || IS_OFFLINE) {
      return;
    }
    if (!force && runId === lastZombiesRunId) {
      return;
    }
    if (!force && inFlightZombiesRunId === runId) {
      return;
    }
    // Remove stale banner from previous run immediately during switch/refresh
    if (runId !== lastZombiesRunId) {
      var staleBanner = document.getElementById('vpp-wf-zombie-banner');
      if (staleBanner) {
        staleBanner.remove();
      }
    }
    inFlightZombiesRunId = runId;
    var seq = ++zombiesSeq;
    apiRequest('/api/jira/zombies?run_id=' + encodeURIComponent(runId), 'GET')
      .then(function (data) {
        var activeRun = (latestState && latestState.runId) ? String(latestState.runId) : '';
        if (seq !== zombiesSeq || (activeRun && activeRun !== runId)) {
          return;
        }
        if (inFlightZombiesRunId === runId) {
          inFlightZombiesRunId = null;
        }
        lastZombiesRunId = runId;
        renderZombieBanner(data, runId);
      })
      .catch(function () {
        if (seq === zombiesSeq) {
          if (inFlightZombiesRunId === runId) {
            inFlightZombiesRunId = null;
          }
          lastZombiesRunId = null;
          var staleOnErr = document.getElementById('vpp-wf-zombie-banner');
          if (staleOnErr) {
            staleOnErr.remove();
          }
        }
      });
  }

  // ------------------------------------------------------------------
  // Overlay #6: Auditor & Exec Packet Export
  // ------------------------------------------------------------------

  function triggerAuditPacketDownload() {
    var runId = (latestState && latestState.runId) ? String(latestState.runId) : undefined;
    var btn = document.getElementById('vpp-wf-audit-packet-btn');
    var qBtn = document.getElementById('vpp-wf-quick-audit-btn');
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Generating Packet...';
    }
    if (qBtn) {
      qBtn.disabled = true;
      qBtn.textContent = 'Generating...';
    }
    apiRequest('/api/rpc', 'POST', {
      method: 'gui_render_export',
      params: {
        format: 'audit-packet',
        run_id: runId,
      },
    }).then(function (res) {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Auditor & Exec Packet (HTML)';
      }
      if (qBtn) {
        qBtn.disabled = false;
        qBtn.textContent = 'Audit Packet';
      }
      downloadTextBlob(
        res.content || '',
        res.filename || 'vpp_audit_packet.html',
        res.mime_type || 'text/html; charset=utf-8'
      );
    }).catch(function (err) {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Auditor & Exec Packet (HTML)';
      }
      if (qBtn) {
        qBtn.disabled = false;
        qBtn.textContent = 'Audit Packet';
      }
      showTopBanner('err', 'Auditor & Exec Packet export failed: ' + String(err.message || err));
    });
  }

  function renderAuditPacketButtons() {
    var exportToolbar = document.querySelector('#vpp-export-actions .vpp-toolbar');
    if (exportToolbar && !document.getElementById('vpp-wf-audit-packet-btn')) {
      var btn = makeEl('button', 'vpp-btn vpp-btn-primary', 'Auditor & Exec Packet (HTML)');
      btn.id = 'vpp-wf-audit-packet-btn';
      btn.type = 'button';
      btn.addEventListener('click', triggerAuditPacketDownload);
      exportToolbar.appendChild(btn);
    }

    var modeBar = document.querySelector('.vpp-mode-bar');
    if (modeBar && !document.getElementById('vpp-wf-quick-audit-btn')) {
      var qBtn = makeEl('button', 'vpp-btn', 'Audit Packet');
      qBtn.id = 'vpp-wf-quick-audit-btn';
      qBtn.type = 'button';
      qBtn.title = 'Download standalone print-ready Executive & Auditor HTML packet';
      qBtn.addEventListener('click', triggerAuditPacketDownload);
      modeBar.appendChild(qBtn);
    }
  }

  window.__vppWorkflowsOnRender = function (state) {
    latestState = state || latestState || {};
    var curRunId = (latestState && latestState.runId) ? String(latestState.runId) : '';
    if (curRunId && lastObservedRunId && curRunId !== lastObservedRunId) {
      invalidateAllWorkflowFetchState();
      var oldBanner = document.getElementById('vpp-wf-zombie-banner');
      if (oldBanner) {
        oldBanner.remove();
      }
      var oldPill = document.getElementById('vpp-wf-unassigned-pill');
      if (oldPill) {
        oldPill.remove();
      }
    }
    if (curRunId) {
      lastObservedRunId = curRunId;
    }
    injectStyles();
    wireDropAndDiff();
    renderAuditPacketButtons();
    renderSprintBudgetBar(latestState);
    renderFindingQuickTriageBar(latestState);
    refreshUnassignedAssets(latestState, false);
    refreshJiraZombies(latestState, false);
  };

  function boot() {
    injectStyles();
    wireDropAndDiff();
    renderAuditPacketButtons();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
