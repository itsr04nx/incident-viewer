// @ts-nocheck
/**
 * Incident viewer behaviour, moved verbatim from static/index.html inline
 * script during the React+Vite template refactor. DOM ids/classes and API
 * calls are unchanged; inline handlers resolve via window assignments below.
 * New code should land as typed modules and shrink this file.
 */
export function initIncidentViewer(): void {
    let allIncidents = [], stats = {}, peopleList = [], alertsData = {alerts: [], events: []};
    let meProfile = null, activeSlug = null, activeDetail = null;
    let curView = 'incidents', page = 1, pageSize = 12, sortKey = 'id', sortAsc = false;

    const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    const fmtBytes = b => b < 1024 ? b + ' B' : (b < 1048576 ? (b/1024).toFixed(1) + ' KB' : (b/1048576).toFixed(2) + ' MB');
    const fmtTs = epoch => !epoch ? '—' : new Date(epoch * 1000).toISOString().slice(0, 19).replace('T', ' ') + ' UTC';

    function sevBadge(s) {
      const cls = s === 'SEV-1' ? 'b-red' : s === 'SEV-2' ? 'b-amber' : s === 'SEV-3' ? 'b-blue' : 'b-slate';
      return `<span class="badge ${cls}">${esc(s)}</span>`;
    }
    function statusBadge(st, raw) {
      const cls = st === 'resolved' ? 'b-green' : st === 'escalated' ? 'b-red' : (st === 'monitoring' || st === 'investigating') ? 'b-amber' : 'b-slate';
      const label = raw || st;
      return `<span class="badge ${cls}">${esc(label.length > 26 ? label.slice(0,24) + '…' : label)}</span>`;
    }

    function renderMdLite(md) {
      if (!md) return '<span style="color:#94a3b8">None recorded</span>';
      const lines = esc(md).split('\n');
      let out = [], inUl = false, inPre = false;
      for (const line of lines) {
        if (line.trim().startsWith('```')) {
          if (!inPre) { out.push('<pre><code>'); inPre = true; }
          else { out.push('</code></pre>'); inPre = false; }
          continue;
        }
        if (inPre) { out.push(line + '\n'); continue; }
        let h = line.replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
        if (/^\s*[-*]\s+/.test(line)) {
          if (!inUl) { out.push('<ul>'); inUl = true; }
          out.push('<li>' + h.replace(/^\s*[-*]\s+/, '') + '</li>');
        } else {
          if (inUl) { out.push('</ul>'); inUl = false; }
          if (/^#{1,4}\s+/.test(line)) {
            out.push('<h4>' + h.replace(/^#{1,4}\s+/, '') + '</h4>');
          } else if (line.trim() === '---') {
            out.push('<hr style="border:0;border-top:1px solid #e2e8f0;margin:10px 0">');
          } else if (line.trim()) {
            out.push('<p style="margin:4px 0">' + h + '</p>');
          }
        }
      }
      if (inUl) out.push('</ul>');
      if (inPre) out.push('</code></pre>');
      return out.join('');
    }

    async function api(url, opts) {
      const r = await fetch(url, opts);
      if (!r.ok) throw new Error(await r.text());
      return r.json();
    }

    async function loadMe() {
      try {
        meProfile = await api('/api/me');
        document.getElementById('hdrUserName').textContent = meProfile.full_name || meProfile.user;
        document.getElementById('hdrUserRole').textContent = meProfile.role || 'User';
        document.getElementById('hdrAvatar').src = meProfile.avatar_url || '/favicon.svg';
        if (meProfile.can_write) document.getElementById('newIncBtn').style.display = 'inline-flex';
      } catch (e) { console.warn('me err', e); }
    }

    async function reloadAll() {
      await Promise.all([loadIncidents(), loadAlerts(), loadPeople()]);
      if (window.RunUI && RunUI.toast) RunUI.toast('Incidents & alerts refreshed');
    }

    async function loadIncidents() {
      const data = await api('/api/incidents');
      allIncidents = data.incidents || [];
      stats = data.stats || {};
      renderKPIs();
      populateOwners();
      renderTable();
      document.getElementById('hdrStatus').textContent = `${stats.total || 0} incidents · ${stats.open || 0} active · ${fmtBytes(stats.index_bytes || 0)} index`;
      document.getElementById('cnt-all').textContent = stats.total || 0;
      document.getElementById('cnt-open').textContent = stats.open || 0;
      document.getElementById('cnt-s1').textContent = (stats.by_severity || {})['SEV-1'] || 0;
      document.getElementById('cnt-s2').textContent = (stats.by_severity || {})['SEV-2'] || 0;
      document.getElementById('cnt-s3').textContent = (stats.by_severity || {})['SEV-3'] || 0;
    }

    async function loadAlerts() {
      alertsData = await api('/api/alerts');
      document.getElementById('cnt-alerts').textContent = (alertsData.alerts || []).length;
      if (curView === 'alerts') renderAlertsView();
    }

    async function loadPeople() {
      const d = await api('/api/people');
      peopleList = d.people || [];
      document.getElementById('cnt-people').textContent = peopleList.length;
      if (curView === 'people') renderPeopleView();
    }

    function renderKPIs() {
      const bs = stats.by_severity || {};
      const latest = allIncidents[0];
      document.getElementById('kpiGrid').innerHTML = `
        <div class="inc-kpi"><div><div class="inc-kpi-lbl">Total Incidents</div><div class="inc-kpi-val">${stats.total || 0}</div><div class="inc-kpi-sub"><span style="color:#16a34a;font-weight:700">${stats.resolved || 0} resolved</span> · ${stats.open || 0} active</div></div><span class="badge b-blue">Indexed</span></div>
        <div class="inc-kpi"><div><div class="inc-kpi-lbl">Severity Mix</div><div class="inc-kpi-val">${bs['SEV-1'] || 0} <span style="font-size:13px;font-weight:600;color:#dc2626">SEV-1</span></div><div class="inc-kpi-sub">${bs['SEV-2'] || 0} SEV-2 · ${bs['SEV-3'] || 0} SEV-3</div></div><span class="badge b-red">Triage</span></div>
        <div class="inc-kpi"><div><div class="inc-kpi-lbl">Latest Record</div><div class="inc-kpi-val mono" style="font-size:15px">${latest ? esc(latest.id) : '—'}</div><div class="inc-kpi-sub">${latest ? esc(latest.detected) : 'No records'}</div></div><span class="badge b-slate">Timeline</span></div>
        <div class="inc-kpi"><div><div class="inc-kpi-lbl">Archive Efficiency</div><div class="inc-kpi-val">${fmtBytes(stats.index_bytes || 0)}</div><div class="inc-kpi-sub">Index size vs ${fmtBytes(stats.archive_bytes || 0)} split files</div></div><span class="badge b-green">Optimized</span></div>
      `;
    }

    function populateOwners() {
      const sel = document.getElementById('ownerFilter');
      const cur = sel.value;
      const owners = [...new Set(allIncidents.map(x => (x.owner || {}).full_name || x.owner_raw).filter(Boolean))].sort();
      sel.innerHTML = '<option value="">All Responders</option>' + owners.map(o => `<option value="${esc(o)}">${esc(o)}</option>`).join('');
      sel.value = cur;
    }

    function setView(v) {
      curView = v;
      ['incidents', 'open', 'alerts', 'people'].forEach(k => {
        const el = document.getElementById('nav-' + k);
        if (el) el.classList.toggle('active', k === v);
      });
      document.getElementById('view-incidents').style.display = (v === 'incidents' || v === 'open') ? 'block' : 'none';
      document.getElementById('view-alerts').style.display = v === 'alerts' ? 'block' : 'none';
      document.getElementById('view-people').style.display = v === 'people' ? 'block' : 'none';
      if (v === 'open') { document.getElementById('statusFilter').value = 'open'; page = 1; renderTable(); }
      else if (v === 'incidents') { if (document.getElementById('statusFilter').value === 'open') document.getElementById('statusFilter').value = ''; page = 1; renderTable(); }
      else if (v === 'alerts') renderAlertsView();
      else if (v === 'people') renderPeopleView();
    }

    function quickSeverity(s) { setView('incidents'); document.getElementById('sevFilter').value = s; page = 1; renderTable(); }
    function setSort(k) { if (sortKey === k) sortAsc = !sortAsc; else { sortKey = k; sortAsc = false; } renderTable(); }

    function filteredIncidents() {
      const q = (document.getElementById('searchBox').value || '').toLowerCase().trim();
      const sev = document.getElementById('sevFilter').value;
      const st = document.getElementById('statusFilter').value;
      const ow = document.getElementById('ownerFilter').value;
      const hideDrills = document.getElementById('hideDrills').checked;

      return allIncidents.filter(x => {
        if (sev && x.severity !== sev) return false;
        if (st === 'resolved' && x.status !== 'resolved') return false;
        if (st === 'open' && x.status === 'resolved') return false;
        if (st && st !== 'open' && st !== 'resolved' && x.status !== st) return false;
        if (ow && ((x.owner || {}).full_name || x.owner_raw) !== ow) return false;
        if (hideDrills && x.is_drill) return false;
        if (q) {
          const hay = `${x.id} ${x.title} ${x.summary_preview} ${x.primary_issue} ${(x.owner||{}).full_name} ${x.status_raw}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      }).sort((a, b) => {
        const av = String(a[sortKey] || '').toLowerCase();
        const bv = String(b[sortKey] || '').toLowerCase();
        return sortAsc ? av.localeCompare(bv) : bv.localeCompare(av);
      });
    }

    function renderTable() {
      const items = filteredIncidents();
      const totalPages = Math.max(1, Math.ceil(items.length / pageSize));
      if (page > totalPages) page = totalPages;
      const slice = items.slice((page - 1) * pageSize, page * pageSize);
      document.getElementById('resultCount').textContent = `${items.length} of ${allIncidents.length} incidents`;

      document.getElementById('incBody').innerHTML = slice.map(x => {
        const ow = x.owner || {};
        const pc = (x.issues || [])[0];
        return `<tr onclick="openIncident('${esc(x.slug)}')">
          <td>
            <div class="mono" style="font-weight:700;color:#2563eb">${esc(x.id)}</div>
            <div style="font-size:10.5px;color:var(--rui-text-muted,#64748b)">${fmtBytes(x.size_bytes)} · ${x.addenda_count ? x.addenda_count + ' addenda' : 'single log'}</div>
          </td>
          <td class="inc-title-cell">
            <div class="inc-title">${esc(x.title)}</div>
            <div class="inc-summary">${esc(x.summary_preview || '')}</div>
          </td>
          <td>${sevBadge(x.severity)}</td>
          <td>${statusBadge(x.status, x.status_raw)}</td>
          <td>
            <div class="person-chip">
              <img class="inc-avatar-sm" src="${esc(ow.avatar_url || '/favicon.svg')}" alt="" />
              <div>
                <div class="person-name">${esc(ow.full_name || x.owner_raw)}</div>
                <div class="person-role">${esc(ow.role || 'Responder')}</div>
              </div>
            </div>
          </td>
          <td onclick="event.stopPropagation()">
            ${pc ? `<a class="badge b-slate mono" href="${esc(pc.url)}" target="_blank" style="text-decoration:none">${esc(pc.identifier)}${pc.status ? ' · ' + esc(pc.status) : ''}</a>` : '<span style="color:var(--rui-text-subtle,#94a3b8)">—</span>'}
          </td>
          <td class="mono" style="white-space:nowrap;font-size:11px">${esc(x.detected)}</td>
          <td onclick="event.stopPropagation()">
            <div style="display:flex;gap:5px">
              <button class="btn-sm" onclick="openIncident('${esc(x.slug)}')">Inspect</button>
              <a class="btn-sm" href="${esc(x.docs_url)}" target="_blank">Docs</a>
            </div>
          </td>
        </tr>`;
      }).join('') || '<tr><td colspan="8" style="text-align:center;padding:24px;color:var(--rui-text-muted,#64748b)">No incidents match the current filters</td></tr>';

      document.getElementById('pager').innerHTML = `
        <div style="font-size:12px;color:var(--rui-text-muted,#64748b)">Page ${page} of ${totalPages}</div>
        <div class="rui-page-controls">
          <button class="rui-page-btn" ${page<=1?'disabled':''} onclick="page--;renderTable()">Prev</button>
          <button class="rui-page-btn" ${page>=totalPages?'disabled':''} onclick="page++;renderTable()">Next</button>
        </div>
      `;
    }

    function renderAlertsView() {
      document.getElementById('alertsBody').innerHTML = (alertsData.alerts || []).map(a => `
        <tr>
          <td><strong>${esc(a.target)}</strong></td>
          <td><span class="badge b-slate">${esc(a.source)}</span></td>
          <td>${sevBadge(a.severity)}</td>
          <td><span class="badge ${a.last_status==='UP'||a.last_status==='CLEAR'?'b-green':'b-amber'}">${esc(a.last_status)}</span></td>
          <td class="mono">${a.event_count}</td>
          <td>${a.issue_ident ? `<a class="badge b-blue mono" href="https://paperclip.rohan.run.place/ROH/issues/${esc(a.issue_ident)}" target="_blank" style="text-decoration:none">${esc(a.issue_ident)}</a>` : '—'}</td>
          <td class="mono">${fmtTs(a.last_wake_at || a.opened_at)}</td>
          <td class="mono">${fmtTs(a.last_event_at)}</td>
        </tr>`).join('') || '<tr><td colspan="8" style="text-align:center;padding:20px">No tracked alerts</td></tr>';

      document.getElementById('eventsBody').innerHTML = (alertsData.events || []).slice(0, 60).map(e => `
        <tr>
          <td class="mono" style="white-space:nowrap">${fmtTs(e.at)}</td>
          <td><span class="badge b-slate">${esc(e.source)}</span></td>
          <td>${esc(e.target)}</td>
          <td><span class="badge b-slate">${esc(e.status)}</span></td>
          <td><span class="badge ${e.action==='created'?'b-blue':e.action==='recovery-comment'?'b-green':'b-slate'}">${esc(e.action)}</span></td>
          <td class="mono">${esc(e.issue_ident || '—')}</td>
          <td style="max-width:340px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(e.detail || '')}</td>
        </tr>`).join('');
    }

    function renderPeopleView() {
      const counts = {};
      for (const inc of allIncidents) {
        const uid = (inc.owner || {}).user;
        if (uid) counts[uid] = (counts[uid] || 0) + 1;
      }
      document.getElementById('peopleGrid').innerHTML = peopleList.map(p => `
        <div class="person-card">
          <img class="inc-avatar-md" src="${esc(p.avatar_url)}" alt="${esc(p.full_name)}" />
          <div style="min-width:0;flex:1">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px">
              <strong style="font-size:13.5px">${esc(p.full_name)}</strong>
              <span class="badge ${p.is_agent?'b-purple':'b-blue'}">${p.is_agent?'AI Agent':'Human'}</span>
            </div>
            <div style="font-size:11.5px;color:#2563eb;font-weight:600;margin-top:2px">${esc(p.role)}</div>
            <div class="mono" style="font-size:11px;color:#64748b;margin-top:3px">${esc(p.email)}</div>
            ${p.persona ? `<div style="font-size:11.2px;color:#475569;margin-top:5px">${esc(p.persona)}</div>` : ''}
            <div style="margin-top:7px;display:flex;gap:6px;flex-wrap:wrap">
              <span class="badge b-slate">${counts[p.user] || 0} owned incidents</span>
              ${(p.groups || []).filter(g => !g.startsWith('lldap_') && g !== 'users').slice(0,3).map(g => `<span class="badge b-slate">${esc(g)}</span>`).join('')}
            </div>
          </div>
        </div>`).join('');
    }

    async function openIncident(slug) {
      activeSlug = slug;
      activeDetail = await api('/api/incidents/' + encodeURIComponent(slug));
      const ow = activeDetail.owner || {};
      document.getElementById('mOwnerAvatar').src = ow.avatar_url || '/favicon.svg';
      document.getElementById('mId').textContent = activeDetail.id;
      document.getElementById('mTitle').textContent = activeDetail.title;
      document.getElementById('mSevBadge').innerHTML = sevBadge(activeDetail.severity);
      document.getElementById('mStatusBadge').innerHTML = statusBadge(activeDetail.status, activeDetail.status_raw);
      const pc = (activeDetail.issues || [])[0];
      document.getElementById('mTicketBadge').innerHTML = pc ? `<a class="badge b-slate mono" href="${esc(pc.url)}" target="_blank" style="text-decoration:none">${esc(pc.identifier)}</a>` : '';
      document.getElementById('mMeta').textContent = `Owner: ${ow.full_name || activeDetail.owner_raw} (${ow.role || 'Responder'}) · Detected: ${activeDetail.detected} · Resolved: ${activeDetail.resolved}`;
      document.getElementById('mDocsBtn').href = activeDetail.docs_url;

      switchModalTab('report');
      renderModalContent();
      document.getElementById('modalBackdrop').classList.add('open');
    }

    function renderModalContent() {
      const d = activeDetail;
      document.getElementById('mpane-report').innerHTML = `
        <div class="report-grid">
          <div class="report-box"><h4>Summary</h4><div class="report-md">${renderMdLite(d.summary)}</div></div>
          <div class="report-box"><h4>Impact</h4><div class="report-md">${renderMdLite(d.impact)}</div></div>
          <div class="report-box"><h4>Root Cause</h4><div class="report-md">${renderMdLite(d.root_cause)}</div></div>
          <div class="report-box"><h4>Remediation</h4><div class="report-md">${renderMdLite(d.remediation)}</div></div>
        </div>
        <div class="report-box"><h4>Full Incident Log (${esc(d.filename)})</h4><div class="report-md">${renderMdLite(d.raw_markdown)}</div></div>
      `;

      const issHtml = (d.issues || []).map(i => `
        <div class="report-box" style="display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:8px">
          <div style="display:flex;align-items:center;gap:10px">
            ${i.assignee ? `<img class="inc-avatar-sm" src="${esc(i.assignee.avatar_url)}" alt="" />` : ''}
            <div>
              <div><strong class="mono">${esc(i.identifier)}</strong> ${i.status ? `<span class="badge b-slate">${esc(i.status)}</span>` : ''}</div>
              <div style="font-size:12px;color:#475569">${esc(i.title || 'Linked Paperclip ticket')} ${i.assignee ? '· ' + esc(i.assignee.full_name) : ''}</div>
            </div>
          </div>
          <a class="btn-sm" href="${esc(i.url)}" target="_blank">Open in Paperclip</a>
        </div>`).join('') || '<div class="report-box">No linked Paperclip tickets found</div>';

      const alHtml = (d.related_alerts || []).map(a => `
        <div class="report-box" style="margin-bottom:8px">
          <strong>${esc(a.target)}</strong> (${esc(a.source)}) — ${sevBadge(a.severity)} <span class="badge b-slate">${esc(a.last_status)}</span>
          <div class="mono" style="margin-top:4px;font-size:11px;color:#64748b">Events: ${a.event_count} · Opened: ${fmtTs(a.opened_at)} · Last wake: ${fmtTs(a.last_wake_at)}</div>
        </div>`).join('') || '<div class="report-box">No matching active ingest record in alerts.db</div>';

      document.getElementById('mpane-alerts').innerHTML = `<h4 style="margin:0 0 8px">Linked Paperclip Issues</h4>${issHtml}<h4 style="margin:14px 0 8px">Related Alert Ingest Records</h4>${alHtml}`;

      const writeBox = (meProfile && meProfile.can_write) ? `
        <form onsubmit="submitAddendum(event)" class="report-box" style="margin-bottom:14px">
          <h4>Add Addendum / Update Status (Logged under ${esc(meProfile.full_name)} · ${esc(meProfile.role)})</h4>
          <div style="display:grid;gap:8px">
            <select class="form-ctl" id="aStatus" style="max-width:240px">
              <option value="">Keep current status (${esc(d.status_raw)})</option>
              <option value="Investigating">Investigating</option>
              <option value="Monitoring">Monitoring</option>
              <option value="Mitigated">Mitigated</option>
              <option value="Resolved">Resolved</option>
            </select>
            <textarea class="form-ctl" id="aNote" rows="3" placeholder="Enter verification notes, actions taken, or resolution evidence..."></textarea>
            <div><button class="btn-sm btn-primary" type="submit">Save Addendum to ${esc(d.filename)}</button></div>
          </div>
        </form>` : '';

      document.getElementById('mpane-raw').innerHTML = `${writeBox}<pre class="report-md" style="background:#0f172a;color:#f8fafc;padding:14px;border-radius:9px;overflow:auto">${esc(d.raw_markdown)}</pre>`;
    }

    function switchModalTab(t) {
      ['report', 'alerts', 'raw'].forEach(k => {
        document.getElementById('mtab-' + k).classList.toggle('active', k === t);
        document.getElementById('mpane-' + k).style.display = k === t ? 'block' : 'none';
      });
    }

    async function submitAddendum(e) {
      e.preventDefault();
      const note = document.getElementById('aNote').value.trim();
      const status = document.getElementById('aStatus').value;
      if (!note && !status) return;
      await api(`/api/incidents/${encodeURIComponent(activeSlug)}/addendum`, {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ note, status })
      });
      await loadIncidents();
      await openIncident(activeSlug);
    }

    function openCreateModal() { document.getElementById('createBackdrop').classList.add('open'); }
    function closeCreateModal() { document.getElementById('createBackdrop').classList.remove('open'); }
    async function submitNewIncident(e) {
      e.preventDefault();
      const res = await api('/api/incidents', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          title: document.getElementById('cTitle').value,
          severity: document.getElementById('cSev').value,
          status: document.getElementById('cStatus').value,
          ticket: document.getElementById('cTicket').value,
          owner: document.getElementById('cOwner').value,
          summary: document.getElementById('cSummary').value,
          evidence: document.getElementById('cEvidence').value,
        })
      });
      closeCreateModal();
      await loadIncidents();
      if (res.slug) await openIncident(res.slug);
    }

    function closeModal() { document.getElementById('modalBackdrop').classList.remove('open'); }
    window.addEventListener('keydown', e => { if (e.key === 'Escape') { closeModal(); closeCreateModal(); } });

    Object.assign(window, { openCreateModal, closeCreateModal, submitNewIncident, closeModal, reloadAll, setView, quickSeverity, setSort, loadAlerts, switchModalTab, renderTable, openIncident, submitAddendum });
    Object.defineProperty(window, 'page', { configurable: true, get: () => page, set: (v) => { page = v; } });
    void (async () => { await loadMe(); await reloadAll(); })();
}
