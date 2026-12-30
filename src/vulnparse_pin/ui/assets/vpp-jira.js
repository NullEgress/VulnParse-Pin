// SPDX-License-Identifier: Apache-2.0
// Copyright 2025-2026 Quashawn Ashley
/* Loopback-only Jira Handoff UI module for VulnParse-Pin (`vpp gui`). */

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
  var jiraStatus = {
    configured: false,
    offline: IS_OFFLINE,
    allow_write: ALLOW_WRITE,
    keyring_available: false,
    base_url: null,
    default_project: null,
    projects: [],
    assignable_users_by_project: {},
    badges_by_action: {},
    routing_rules_count: 0,
  };

  var stickyBar = null;
  var modalBackdrop = null;
  var modalDialog = null;
  var modalBody = null;
  var modalKeyHandler = null;
  var previewTimer = null;
  var lastFetchedRunId = null;
  var statusLoadSeq = 0;
  var ISSUE_KEY_RE = /^[A-Z][A-Z0-9_]{0,15}-[1-9][0-9]{0,9}$/;

  function isValidJiraBrowseUrl(rawUrl, configuredBaseUrl, expectedKey) {
    if (typeof rawUrl !== 'string' || typeof configuredBaseUrl !== 'string') {
      return false;
    }
    var trimmed = rawUrl.trim();
    var key = String(expectedKey || '').trim();
    if (!trimmed || !ISSUE_KEY_RE.test(key)) {
      return false;
    }
    if (trimmed.indexOf('\\') !== -1 || /[\s"'<>]/.test(trimmed)) {
      return false;
    }
    try {
      var u = new URL(trimmed);
      var base = new URL(configuredBaseUrl.trim());
      if (u.protocol !== 'https:' || base.protocol !== 'https:') {
        return false;
      }
      if (u.username !== '' || u.password !== '' || base.username !== '' || base.password !== '') {
        return false;
      }
      if (base.search !== '' || base.hash !== '') {
        return false;
      }
      if (u.origin !== base.origin) {
        return false;
      }
      if (u.search !== '' || u.hash !== '') {
        return false;
      }
      var basePath = base.pathname.replace(/\/+$/, '');
      return u.pathname === (basePath + '/browse/' + key);
    } catch (_err) {
      return false;
    }
  }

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

  function injectStyles() {
    if (document.getElementById('vpp-jira-style')) {
      return;
    }
    var style = document.createElement('style');
    style.id = 'vpp-jira-style';
    style.textContent = [
      '#vpp-jira-sticky-bar{position:sticky;bottom:0;z-index:40;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:10px 14px;margin-top:12px;border-radius:8px;border:1px solid var(--border,#2d3748);background:var(--card,#141a24);box-shadow:0 -4px 16px rgba(0,0,0,0.35);}',
      '.vpp-jira-bar-meta{display:flex;flex-wrap:wrap;align-items:center;gap:10px;font-size:13px;}',
      '.vpp-jira-badge-wrap{display:inline-flex;flex-wrap:wrap;gap:6px;margin-left:8px;vertical-align:middle;}',
      '.vpp-jira-badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;text-decoration:none;border:1px solid #38bdf8;color:#7dd3fc;background:rgba(56,189,248,0.12);}',
      '.vpp-jira-badge:hover{text-decoration:underline;}',
      '.vpp-jira-badge-closed{border-color:#22c55e;color:#86efac;background:rgba(34,197,94,0.12);}',
      '.vpp-jira-badge-reopen{border-color:#f59e0b;color:#fcd34d;background:rgba(245,158,11,0.14);}',
      '#vpp-jira-backdrop{position:fixed;inset:0;z-index:1000;background:rgba(2,6,14,0.72);display:flex;align-items:center;justify-content:center;padding:16px;}',
      '#vpp-jira-modal{width:min(860px,96vw);max-height:90vh;overflow-y:auto;border-radius:10px;border:1px solid var(--border,#334155);background:var(--card,#0f172a);color:var(--fg,#e2e8f0);padding:18px;box-shadow:0 16px 40px rgba(0,0,0,0.55);}',
      '.vpp-jira-head{display:flex;align-items:center;justify-content:space-between;gap:12px;border-bottom:1px solid var(--border,#334155);padding-bottom:10px;margin-bottom:14px;}',
      '.vpp-jira-head h3{margin:0;font-size:16px;}',
      '.vpp-jira-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-bottom:12px;}',
      '.vpp-jira-field{display:flex;flex-direction:column;gap:4px;font-size:12px;}',
      '.vpp-jira-field input,.vpp-jira-field select,.vpp-jira-field textarea{padding:7px 9px;border-radius:6px;border:1px solid var(--border,#334155);background:var(--bg,#0b1120);color:var(--fg,#f1f5f9);font-size:13px;}',
      '.vpp-jira-row-card{border:1px solid var(--border,#334155);border-radius:8px;padding:10px 12px;margin-bottom:10px;background:rgba(15,23,42,0.55);}',
      '.vpp-jira-row-title{font-weight:600;font-size:13px;margin-bottom:6px;}',
      '.vpp-jira-row-controls{display:grid;grid-template-columns:160px 1fr;gap:8px;align-items:center;}',
      '.vpp-jira-preview-bar{padding:10px 12px;border-radius:8px;border:1px solid var(--border,#334155);background:rgba(30,41,59,0.55);margin:12px 0;font-size:13px;}',
      '.vpp-jira-warn{padding:10px 12px;border-radius:8px;border:1px solid #ef4444;background:rgba(239,68,68,0.14);color:#fecaca;margin:10px 0;font-size:13px;}',
      '.vpp-jira-ok{padding:10px 12px;border-radius:8px;border:1px solid #22c55e;background:rgba(34,197,94,0.14);color:#bbf7d0;margin:10px 0;font-size:13px;}',
      '.vpp-jira-actions{display:flex;flex-wrap:wrap;align-items:center;justify-content:flex-end;gap:10px;margin-top:14px;}',
      '.vpp-jira-csv-box{border:1px dashed var(--border,#475569);border-radius:8px;padding:10px;margin:10px 0;}',
      '.vpp-jira-links{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px;}',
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

  function statusUrl(includeMetadata) {
    var qs = [];
    if (includeMetadata) {
      qs.push('include_metadata=1');
    }
    if (latestState && latestState.runId) {
      qs.push('run_id=' + encodeURIComponent(String(latestState.runId)));
    }
    return '/api/jira/status' + (qs.length ? ('?' + qs.join('&')) : '');
  }

  function getSelectedActions() {
    if (!latestState || !Array.isArray(latestState.actions)) {
      return [];
    }
    var sel = latestState.selectedActionIds || {};
    return latestState.actions.filter(function (act) {
      return act && act.action_id && Boolean(sel[act.action_id]);
    });
  }

  function badgeClassForAction(actionName) {
    var act = String(actionName || '').toUpperCase();
    if (act === 'CLOSE') {
      return 'vpp-jira-badge vpp-jira-badge-closed';
    }
    if (act === 'REOPEN') {
      return 'vpp-jira-badge vpp-jira-badge-reopen';
    }
    return 'vpp-jira-badge';
  }

  function renderRowBadges() {
    var rows = document.querySelectorAll('[data-action-id]');
    var badgesMap = (jiraStatus && jiraStatus.badges_by_action) || {};
    for (var i = 0; i < rows.length; i += 1) {
      var row = rows[i];
      var old = row.querySelector('.vpp-jira-badge-wrap');
      if (old) {
        old.remove();
      }
      var aid = row.getAttribute('data-action-id') || '';
      var items = badgesMap[aid];
      if (!Array.isArray(items) || items.length === 0) {
        continue;
      }
      var wrap = makeEl('span', 'vpp-jira-badge-wrap');
      for (var j = 0; j < items.length; j += 1) {
        var b = items[j] || {};
        if (!b.jira_key) {
          continue;
        }
        var label = String(b.jira_key) + ' [' + String(b.action || 'Synced') + ']';
        var cls = badgeClassForAction(b.action);
        if (isValidJiraBrowseUrl(b.browse_url, jiraStatus && jiraStatus.base_url, b.jira_key)) {
          var a = makeEl('a', cls, label);
          a.href = new URL(String(b.browse_url).trim()).href;
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          wrap.appendChild(a);
        } else {
          wrap.appendChild(makeEl('span', cls, label));
        }
      }
      if (wrap.childNodes.length > 0) {
        var topRow = row.querySelector('.vpp-row-top');
        (topRow || row).appendChild(wrap);
      }
    }
  }

  function ensureStickyBar() {
    var simPanel = document.querySelector('section[data-panel="simulator"]');
    if (!simPanel) {
      return null;
    }
    if (!stickyBar || !simPanel.contains(stickyBar)) {
      stickyBar = makeEl('div', null);
      stickyBar.id = 'vpp-jira-sticky-bar';
      var meta = makeEl('div', 'vpp-jira-bar-meta');
      meta.appendChild(makeEl('strong', null, 'Jira Handoff'));
      var selBadge = makeEl('span', 'vpp-badge', '0 patch groups selected');
      selBadge.id = 'vpp-jira-sel-count';
      var cveBadge = makeEl('span', 'vpp-badge', '0 findings compressed');
      cveBadge.id = 'vpp-jira-cve-count';
      var connBadge = makeEl('span', 'vpp-badge', 'Jira: checking...');
      connBadge.id = 'vpp-jira-conn-pill';
      meta.appendChild(selBadge);
      meta.appendChild(cveBadge);
      meta.appendChild(connBadge);

      var btn = makeEl('button', 'vpp-btn vpp-btn-primary', 'Send to Jira');
      btn.id = 'vpp-jira-open-btn';
      btn.type = 'button';
      btn.addEventListener('click', openJiraModal);

      stickyBar.appendChild(meta);
      stickyBar.appendChild(btn);
      simPanel.appendChild(stickyBar);
    }
    return stickyBar;
  }

  function updateStickyBar() {
    var bar = ensureStickyBar();
    if (!bar) {
      return;
    }
    var selected = getSelectedActions();
    var totalFindings = 0;
    for (var i = 0; i < selected.length; i += 1) {
      totalFindings += Number(selected[i].finding_count || 0);
    }
    var selEl = document.getElementById('vpp-jira-sel-count');
    var cveEl = document.getElementById('vpp-jira-cve-count');
    var pill = document.getElementById('vpp-jira-conn-pill');
    var btn = document.getElementById('vpp-jira-open-btn');

    if (selEl) {
      selEl.textContent = String(selected.length) + ' patch group(s) selected';
    }
    if (cveEl) {
      cveEl.textContent = String(totalFindings) + ' finding(s) compressed';
    }
    var offlineNow = IS_OFFLINE || Boolean(jiraStatus.offline);
    if (pill) {
      if (offlineNow) {
        pill.textContent = 'Jira: Offline Mode (Egress Blocked)';
      } else if (jiraStatus.configured) {
        pill.textContent = 'Jira: Connected (' + String(jiraStatus.default_project || 'configured') + ')';
      } else {
        pill.textContent = 'Jira: Not Configured';
      }
    }
    if (btn) {
      if (offlineNow) {
        btn.disabled = true;
        btn.title = 'Outbound Jira sync is disabled in --offline mode.';
      } else if (selected.length === 0 && jiraStatus.configured) {
        btn.disabled = true;
        btn.title = 'Select at least one patch group checkbox above to send to Jira.';
      } else {
        btn.disabled = false;
        btn.title = ALLOW_WRITE
          ? 'Preview and sync selected patch groups to Jira.'
          : 'Preview Jira handoff (launch vpp gui --allow-write to push tickets).';
      }
    }
  }

  function closeModal() {
    if (modalKeyHandler) {
      document.removeEventListener('keydown', modalKeyHandler);
      modalKeyHandler = null;
    }
    if (modalBackdrop && modalBackdrop.parentNode) {
      modalBackdrop.parentNode.removeChild(modalBackdrop);
    }
    modalBackdrop = null;
    modalDialog = null;
    modalBody = null;
  }

  function openModalShell(titleText) {
    closeModal();
    modalBackdrop = makeEl('div', null);
    modalBackdrop.id = 'vpp-jira-backdrop';
    modalBackdrop.addEventListener('click', function (ev) {
      if (ev.target === modalBackdrop) {
        closeModal();
      }
    });

    modalDialog = makeEl('div', null);
    modalDialog.id = 'vpp-jira-modal';
    modalDialog.setAttribute('role', 'dialog');
    modalDialog.setAttribute('aria-modal', 'true');
    modalDialog.setAttribute('aria-label', titleText);

    var head = makeEl('div', 'vpp-jira-head');
    head.appendChild(makeEl('h3', null, titleText));
    var closeBtn = makeEl('button', 'vpp-btn', 'Close');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', closeModal);
    head.appendChild(closeBtn);

    modalBody = makeEl('div', null);
    modalDialog.appendChild(head);
    modalDialog.appendChild(modalBody);
    modalBackdrop.appendChild(modalDialog);
    document.body.appendChild(modalBackdrop);

    modalKeyHandler = function (ev) {
      if (ev.key === 'Escape') {
        closeModal();
      }
    };
    document.addEventListener('keydown', modalKeyHandler);
  }

  function renderSetupForm(container) {
    container.textContent = '';
    var offlineNow = IS_OFFLINE || Boolean(jiraStatus.offline);
    container.appendChild(
      makeEl(
        'p',
        'vpp-sub',
        'Connect this workspace to Jira REST API v3. API tokens are stored in your OS keyring (vulnparse-pin[jira]) or read from JIRA_API_TOKEN and are never written to DuckDB.'
      )
    );
    if (!ALLOW_WRITE) {
      container.appendChild(
        makeEl('div', 'vpp-jira-warn', 'Read-Only Mode: restart with `vpp gui --allow-write` (or run `vpp jira init`) to save Jira configuration.')
      );
    }

    var grid = makeEl('div', 'vpp-jira-grid');

    function addField(label, id, type, placeholder, defaultVal) {
      var wrap = makeEl('label', 'vpp-jira-field', label);
      var inp = document.createElement('input');
      inp.id = id;
      inp.type = type || 'text';
      if (placeholder) {
        inp.placeholder = placeholder;
      }
      if (defaultVal) {
        inp.value = defaultVal;
      }
      wrap.appendChild(inp);
      grid.appendChild(wrap);
      return inp;
    }

    var urlInp = addField('Jira Base URL (HTTPS)', 'vpp-jira-cfg-url', 'url', 'https://acme.atlassian.net', jiraStatus.base_url || '');
    var emailInp = addField('Account Email', 'vpp-jira-cfg-email', 'email', 'secops@acme.com', jiraStatus.user_email || '');
    var projInp = addField('Default Project Key', 'vpp-jira-cfg-proj', 'text', 'SEC', jiraStatus.default_project || '');
    var typeInp = addField('Default Issue Type', 'vpp-jira-cfg-type', 'text', 'Task', jiraStatus.default_issue_type || 'Task');

    var authWrap = makeEl('label', 'vpp-jira-field', 'Secret Backend');
    var authSel = document.createElement('select');
    authSel.id = 'vpp-jira-cfg-auth';
    var optKr = makeEl('option', null, jiraStatus.keyring_available ? 'OS Keyring (vulnparse-pin)' : 'OS Keyring (install vulnparse-pin[jira])');
    optKr.value = 'keyring';
    var optEnv = makeEl('option', null, 'Environment Variable (JIRA_API_TOKEN)');
    optEnv.value = 'env';
    authSel.appendChild(optKr);
    authSel.appendChild(optEnv);
    authSel.value = jiraStatus.keyring_available ? 'keyring' : 'env';
    authWrap.appendChild(authSel);
    grid.appendChild(authWrap);

    var tokWrap = makeEl('label', 'vpp-jira-field', 'Jira API Token (for OS Keyring only)');
    var tokInp = document.createElement('input');
    tokInp.id = 'vpp-jira-cfg-token';
    tokInp.type = 'password';
    tokInp.autocomplete = 'off';
    tokInp.placeholder = 'Stored in OS keyring (ignored when auth=env)';
    tokWrap.appendChild(tokInp);
    grid.appendChild(tokWrap);

    function syncTokenVisibility() {
      tokWrap.style.display = authSel.value === 'keyring' ? 'flex' : 'none';
    }
    authSel.addEventListener('change', syncTokenVisibility);
    syncTokenVisibility();

    container.appendChild(grid);

    var feedback = makeEl('div', null);
    container.appendChild(feedback);

    var actions = makeEl('div', 'vpp-jira-actions');
    var saveBtn = makeEl('button', 'vpp-btn vpp-btn-primary', 'Verify & Save Jira Config');
    saveBtn.type = 'button';
    saveBtn.disabled = !ALLOW_WRITE || offlineNow;
    saveBtn.addEventListener('click', function () {
      feedback.textContent = '';
      saveBtn.disabled = true;
      var payload = {
        base_url: urlInp.value.trim(),
        user_email: emailInp.value.trim(),
        default_project: projInp.value.trim().toUpperCase(),
        default_issue_type: typeInp.value.trim() || 'Task',
        auth_mode: authSel.value,
      };
      if (authSel.value === 'keyring' && tokInp.value.trim()) {
        payload.api_token = tokInp.value.trim();
      }
      apiRequest('/api/jira/config', 'POST', payload)
        .then(function () {
          tokInp.value = '';
          return refreshStatus(true).then(function () {
            renderHandoffModalBody();
          });
        })
        .catch(function (err) {
          feedback.textContent = '';
          feedback.appendChild(makeEl('div', 'vpp-jira-warn', 'Configuration failed: ' + String(err.message || err)));
          saveBtn.disabled = !ALLOW_WRITE || offlineNow;
        });
    });
    actions.appendChild(saveBtn);
    container.appendChild(actions);
  }

  function populateOwnerDatalist(datalistEl, projectKey) {
    datalistEl.textContent = '';
    var usersMap = jiraStatus.assignable_users_by_project || {};
    var users = usersMap[projectKey] || [];
    for (var i = 0; i < users.length; i += 1) {
      var u = users[i];
      if (!u || !u.email) {
        continue;
      }
      var opt = document.createElement('option');
      opt.value = u.email;
      opt.label = (u.display_name ? (u.display_name + ' <' + u.email + '>') : u.email);
      datalistEl.appendChild(opt);
    }
  }

  function renderHandoffModalBody() {
    if (!modalBody) {
      return;
    }
    if (!jiraStatus.configured) {
      renderSetupForm(modalBody);
      return;
    }

    var container = modalBody;
    container.textContent = '';
    var selected = getSelectedActions();
    var selectedIds = selected.map(function (a) { return String(a.action_id); });
    var runId = latestState && latestState.runId ? String(latestState.runId) : undefined;
    var offlineNow = IS_OFFLINE || Boolean(jiraStatus.offline);

    if (jiraStatus.metadata_error) {
      container.appendChild(makeEl('div', 'vpp-jira-warn', 'Jira metadata warning: ' + String(jiraStatus.metadata_error)));
    }
    if (selected.length === 0) {
      container.appendChild(makeEl('div', 'vpp-jira-warn', 'No patch groups selected. Close this dialog and check one or more rows in What-If Simulator.'));
      return;
    }

    var projects = Array.isArray(jiraStatus.projects) && jiraStatus.projects.length > 0
      ? jiraStatus.projects
      : [{ key: jiraStatus.default_project || 'SEC', name: jiraStatus.default_project || 'Default' }];

    var rowControls = {};
    for (var i = 0; i < selected.length; i += 1) {
      var act = selected[i];
      var aid = String(act.action_id);
      var card = makeEl('div', 'vpp-jira-row-card');
      card.appendChild(
        makeEl(
          'div',
          'vpp-jira-row-title',
          '#' + String(act.rank || (i + 1)) + ' ' + String(act.title || act.target_key || aid) +
            ' (' + String(act.finding_count || 0) + ' findings, ' + String(act.asset_count || 0) + ' assets)'
        )
      );

      var ctrlGrid = makeEl('div', 'vpp-jira-row-controls');
      var projSel = document.createElement('select');
      projSel.setAttribute('aria-label', 'Jira project for ' + aid);
      for (var pIdx = 0; pIdx < projects.length; pIdx += 1) {
        var pObj = projects[pIdx];
        var opt = makeEl('option', null, String(pObj.key) + ' - ' + String(pObj.name || pObj.key));
        opt.value = String(pObj.key);
        if (String(pObj.key) === String(jiraStatus.default_project || '')) {
          opt.selected = true;
        }
        projSel.appendChild(opt);
      }

      var dlId = 'vpp-jira-owners-dl-' + String(i);
      var dl = document.createElement('datalist');
      dl.id = dlId;
      populateOwnerDatalist(dl, projSel.value);

      var ownerInp = document.createElement('input');
      ownerInp.type = 'email';
      ownerInp.setAttribute('list', dlId);
      ownerInp.setAttribute('aria-label', 'Owner email for ' + aid);
      ownerInp.placeholder = 'Search owner email (optional, auto-routed from owners.csv / memory)';

      (function (selectNode, datalistNode, actionId) {
        selectNode.addEventListener('change', function () {
          if (rowControls[actionId]) {
            rowControls[actionId].dirty = true;
            rowControls[actionId].projectDirty = true;
          }
          populateOwnerDatalist(datalistNode, selectNode.value);
          schedulePreview();
        });
      })(projSel, dl, aid);
      (function (actionId) {
        ownerInp.addEventListener('input', function () {
          if (rowControls[actionId]) {
            rowControls[actionId].dirty = true;
            rowControls[actionId].ownerDirty = true;
          }
        });
        ownerInp.addEventListener('change', function () {
          if (rowControls[actionId]) {
            rowControls[actionId].dirty = true;
            rowControls[actionId].ownerDirty = true;
          }
          schedulePreview();
        });
      })(aid);

      ctrlGrid.appendChild(projSel);
      ctrlGrid.appendChild(ownerInp);
      ctrlGrid.appendChild(dl);
      card.appendChild(ctrlGrid);
      container.appendChild(card);

      rowControls[aid] = {
        projectSel: projSel,
        ownerInp: ownerInp,
        dirty: false,
        projectDirty: false,
        ownerDirty: false,
      };
    }

    // Remember owner assignments toggle (checked by default)
    var remLabel = makeEl('label', null);
    remLabel.style.display = 'inline-flex';
    remLabel.style.alignItems = 'center';
    remLabel.style.gap = '8px';
    remLabel.style.fontSize = '13px';
    var remCb = document.createElement('input');
    remCb.type = 'checkbox';
    remCb.checked = true;
    remLabel.appendChild(remCb);
    remLabel.appendChild(makeEl('span', null, 'Remember owner assignments for future scans'));
    container.appendChild(remLabel);

    // Inline Import owners.csv section
    var csvToggle = makeEl('button', 'vpp-btn', 'Import owners.csv');
    csvToggle.type = 'button';
    csvToggle.style.marginLeft = '12px';
    container.appendChild(csvToggle);

    var csvBox = makeEl('div', 'vpp-jira-csv-box');
    csvBox.style.display = 'none';
    csvBox.appendChild(makeEl('div', 'vpp-sub', 'Upload or paste 3-column CSV (target,jira_project,owner_email[,components,labels]):'));
    var csvFile = document.createElement('input');
    csvFile.type = 'file';
    csvFile.accept = '.csv,text/csv';
    var csvArea = document.createElement('textarea');
    csvArea.rows = 4;
    csvArea.style.width = '100%';
    csvArea.style.marginTop = '8px';
    csvArea.placeholder = 'target,jira_project,owner_email,components,labels\ndb-prod-01.corp,DBA,mike@acme.com,"postgres","tier-1"';
    csvFile.addEventListener('change', function () {
      var f = csvFile.files && csvFile.files[0];
      if (!f) {
        return;
      }
      var reader = new FileReader();
      reader.onload = function (ev) {
        csvArea.value = String((ev.target && ev.target.result) || '');
      };
      reader.readAsText(f);
    });
    var csvMsg = makeEl('div', 'vpp-sub');
    var csvImportBtn = makeEl('button', 'vpp-btn vpp-btn-primary', 'Import CSV Rules');
    csvImportBtn.type = 'button';
    csvImportBtn.style.marginTop = '8px';
    csvImportBtn.disabled = !ALLOW_WRITE;
    csvImportBtn.addEventListener('click', function () {
      var rawCsv = csvArea.value.trim();
      if (!rawCsv) {
        csvMsg.textContent = 'Provide CSV text or pick a .csv file first.';
        return;
      }
      csvImportBtn.disabled = true;
      apiRequest('/api/jira/owners/import', 'POST', { csv_text: rawCsv })
        .then(function (res) {
          csvMsg.textContent = 'Imported ' + String(res.imported || 0) + ' routing rule(s). Refreshing preview...';
          csvImportBtn.disabled = !ALLOW_WRITE;
          runPreview(true);
        })
        .catch(function (err) {
          csvMsg.textContent = 'CSV import failed: ' + String(err.message || err);
          csvImportBtn.disabled = !ALLOW_WRITE;
        });
    });
    csvBox.appendChild(csvFile);
    csvBox.appendChild(csvArea);
    csvBox.appendChild(csvImportBtn);
    csvBox.appendChild(csvMsg);
    container.appendChild(csvBox);

    csvToggle.addEventListener('click', function () {
      csvBox.style.display = csvBox.style.display === 'none' ? 'block' : 'none';
    });

    // Live Dry-Run Preview bar + Circuit breaker banner
    var previewBar = makeEl('div', 'vpp-jira-preview-bar', 'Computing dry-run Jira sync preview...');
    container.appendChild(previewBar);
    var cbWarn = makeEl('div', 'vpp-jira-warn');
    cbWarn.style.display = 'none';
    container.appendChild(cbWarn);
    var pushOutcome = makeEl('div', null);
    container.appendChild(pushOutcome);

    var actionsRow = makeEl('div', 'vpp-jira-actions');
    var reconfigBtn = makeEl('button', 'vpp-btn', 'Jira Settings');
    reconfigBtn.type = 'button';
    reconfigBtn.addEventListener('click', function () {
      renderSetupForm(container);
    });
    var pushBtn = makeEl('button', 'vpp-btn vpp-btn-primary', 'Push to Jira');
    pushBtn.type = 'button';
    pushBtn.disabled = true;
    actionsRow.appendChild(reconfigBtn);
    actionsRow.appendChild(pushBtn);
    container.appendChild(actionsRow);

    function ensureSelectOption(selectNode, projKey) {
      var key = String(projKey || '').trim();
      if (!key) {
        return;
      }
      for (var oIdx = 0; oIdx < selectNode.options.length; oIdx += 1) {
        if (selectNode.options[oIdx].value === key) {
          return;
        }
      }
      var dynamicOpt = makeEl('option', null, key);
      dynamicOpt.value = key;
      selectNode.appendChild(dynamicOpt);
    }

    function resetRowDirtyState() {
      for (var rIdx = 0; rIdx < selectedIds.length; rIdx += 1) {
        var c = rowControls[selectedIds[rIdx]];
        if (c) {
          c.dirty = false;
          c.projectDirty = false;
          c.ownerDirty = false;
        }
      }
    }

    function collectOverrides() {
      var out = {};
      for (var k = 0; k < selectedIds.length; k += 1) {
        var gid = selectedIds[k];
        var ctrl = rowControls[gid];
        if (!ctrl || !ctrl.dirty) {
          continue;
        }
        var projVal = ctrl.projectSel.value.trim();
        var ownerVal = ctrl.ownerInp.value.trim();
        var ov = {};
        if (ctrl.projectDirty && projVal) {
          ov.project = projVal;
        }
        if (ctrl.ownerDirty) {
          // Transmit explicit empty string so clearing an auto-routed owner clears it server-side
          ov.owner_email = ownerVal;
        }
        if (Object.keys(ov).length > 0) {
          out[gid] = ov;
        }
      }
      return out;
    }

    var firstPreviewApplied = false;
    function runPreview(useRoutedDefaults) {
      if (useRoutedDefaults) {
        firstPreviewApplied = false;
        resetRowDirtyState();
      }
      previewBar.textContent = 'Computing dry-run Jira sync preview...';
      cbWarn.style.display = 'none';
      pushBtn.disabled = true;
      var body = {
        run_id: runId,
        patch_group_ids: selectedIds,
        overrides: useRoutedDefaults ? {} : collectOverrides(),
      };
      apiRequest('/api/jira/preview', 'POST', body)
        .then(function (plan) {
          var counts = (plan && plan.counts) || {};
          previewBar.textContent =
            'Dry-Run Preview: Create ' + String(counts.CREATE || 0) +
            ' | Update ' + String(counts.UPDATE || 0) +
            ' | Reopen ' + String(counts.REOPEN || 0) +
            ' | Close ' + String(counts.CLOSE || 0) +
            ' | No-op ' + String(counts.NOOP || 0) +
            ' (max_create=' + String(plan.max_create || 25) + ')';

          if (!firstPreviewApplied && Array.isArray(plan.items)) {
            firstPreviewApplied = true;
            for (var m = 0; m < plan.items.length; m += 1) {
              var it = plan.items[m];
              var ctrl = rowControls[it.remediation_action_key];
              if (ctrl) {
                if (it.jira_project) {
                  ensureSelectOption(ctrl.projectSel, it.jira_project);
                  ctrl.projectSel.value = String(it.jira_project);
                  var dlEl = document.getElementById(ctrl.ownerInp.getAttribute('list') || '');
                  if (dlEl) {
                    populateOwnerDatalist(dlEl, ctrl.projectSel.value);
                  }
                }
                ctrl.ownerInp.value = it.owner_email ? String(it.owner_email) : '';
              }
            }
          }

          if (plan.circuit_breaker_tripped) {
            cbWarn.style.display = 'block';
            cbWarn.textContent =
              'Circuit breaker tripped: ' + String(plan.planned_creates || 0) +
              ' planned ticket creations exceed limit (' + String(plan.max_create || 25) + '). Narrow your selection.';
            pushBtn.disabled = true;
          } else if (!ALLOW_WRITE) {
            cbWarn.style.display = 'block';
            cbWarn.textContent = 'Read-Only Mode: preview only. Launch with `vpp gui --allow-write` to push tickets to Jira.';
            pushBtn.disabled = true;
          } else if (offlineNow) {
            cbWarn.style.display = 'block';
            cbWarn.textContent = 'Offline Mode active: outbound Jira push is blocked.';
            pushBtn.disabled = true;
          } else {
            pushBtn.disabled = false;
          }
        })
        .catch(function (err) {
          previewBar.textContent = 'Preview unavailable.';
          cbWarn.style.display = 'block';
          cbWarn.textContent = 'Preview failed: ' + String(err.message || err);
          pushBtn.disabled = true;
        });
    }

    function schedulePreview() {
      if (previewTimer) {
        clearTimeout(previewTimer);
      }
      previewTimer = setTimeout(function () {
        runPreview(false);
      }, 200);
    }

    pushBtn.addEventListener('click', function () {
      pushBtn.disabled = true;
      pushBtn.textContent = 'Pushing...';
      pushOutcome.textContent = '';
      var body = {
        run_id: runId,
        patch_group_ids: selectedIds,
        overrides: collectOverrides(),
        remember_owners: Boolean(remCb.checked),
      };
      apiRequest('/api/jira/push', 'POST', body)
        .then(function (res) {
          pushBtn.textContent = 'Push to Jira';
          var counts = (res && res.counts) || {};
          var okBox = makeEl(
            'div',
            'vpp-jira-ok',
            'Jira sync complete: Created ' + String(counts.CREATE || 0) +
              ', Updated ' + String(counts.UPDATE || 0) +
              ', Reopened ' + String(counts.REOPEN || 0) +
              ', Closed ' + String(counts.CLOSE || 0) +
              ', No-op ' + String(counts.NOOP || 0) +
              (counts.ERROR ? (', Errors ' + String(counts.ERROR)) : '')
          );
          var linksWrap = makeEl('div', 'vpp-jira-links');
          var receipts = Array.isArray(res && res.receipts) ? res.receipts : [];
          for (var rIdx = 0; rIdx < receipts.length; rIdx += 1) {
            var r = receipts[rIdx];
            if (!r || !r.jira_key) {
              continue;
            }
            var txt = String(r.jira_key) + ' (' + String(r.action || 'SYNC') + ')';
            if (isValidJiraBrowseUrl(r.browse_url, jiraStatus && jiraStatus.base_url, r.jira_key)) {
              var link = makeEl('a', badgeClassForAction(r.action), txt);
              link.href = new URL(String(r.browse_url).trim()).href;
              link.target = '_blank';
              link.rel = 'noopener noreferrer';
              linksWrap.appendChild(link);
            } else {
              linksWrap.appendChild(makeEl('span', badgeClassForAction(r.action), txt));
            }
          }
          if (linksWrap.childNodes.length > 0) {
            okBox.appendChild(linksWrap);
          }
          pushOutcome.appendChild(okBox);
          refreshStatus(false);
          pushBtn.disabled = false;
        })
        .catch(function (err) {
          pushBtn.textContent = 'Push to Jira';
          pushBtn.disabled = !ALLOW_WRITE || offlineNow;
          pushOutcome.appendChild(makeEl('div', 'vpp-jira-warn', 'Jira push failed: ' + String(err.message || err)));
        });
    });

    // Run initial preview using workspace routing defaults (populates routed projects/owners)
    runPreview(true);
  }

  function refreshStatus(includeMetadata) {
    var seq = ++statusLoadSeq;
    lastFetchedRunId = (latestState && latestState.runId) ? String(latestState.runId) : null;
    return apiRequest(statusUrl(Boolean(includeMetadata)), 'GET')
      .then(function (data) {
        if (seq !== statusLoadSeq) {
          return jiraStatus;
        }
        if (data && typeof data === 'object') {
          jiraStatus = data;
        }
        updateStickyBar();
        renderRowBadges();
        return jiraStatus;
      })
      .catch(function () {
        if (seq === statusLoadSeq) {
          updateStickyBar();
        }
        return jiraStatus;
      });
  }

  function openJiraModal() {
    openModalShell('Send Selected Patch Groups to Jira');
    if (modalBody) {
      modalBody.appendChild(makeEl('p', 'vpp-sub', 'Loading Jira workspace status and assignable owners...'));
    }
    refreshStatus(true).then(function () {
      renderHandoffModalBody();
    });
  }

  window.__vppJiraOpenModal = openJiraModal;
  window.__vppJiraRefreshStatus = refreshStatus;
  window.__vppJiraIsValidBrowseUrl = isValidJiraBrowseUrl;

  window.__vppJiraOnRender = function (state) {
    latestState = state;
    injectStyles();
    var activeRunId = (state && state.runId) ? String(state.runId) : null;
    if (activeRunId && activeRunId !== lastFetchedRunId) {
      refreshStatus(false);
    } else {
      updateStickyBar();
      renderRowBadges();
    }
  };

  function boot() {
    injectStyles();
    refreshStatus(false);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
