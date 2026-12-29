/* Kawal — Security Monitor · dasbor vanilla JS (tanpa build step) */
(function () {
  'use strict';

  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
  const view = $('#view');

  const SEVS = ['critical', 'high', 'medium', 'low'];
  const SEV_LABEL = { critical: 'Kritis', high: 'Tinggi', medium: 'Sedang', low: 'Rendah' };
  const STATUS_LABEL = { open: 'Terbuka', ack: 'Ditangani', false_positive: 'False positive', resolved: 'Selesai', closed: 'Selesai' };
  const INC_STATUS = { open: 'Terbuka', ack: 'Ditangani', closed: 'Selesai' };
  const EVENT_LABEL = {
    process_start: 'Proses mulai', net_connect: 'Koneksi keluar', net_listen: 'Port dibuka',
    autorun_added: 'Autorun ditambah', autorun_removed: 'Autorun dihapus', file_change: 'Perubahan berkas',
  };
  const SOURCE_LABEL = { process: 'Proses', network: 'Jaringan', autorun: 'Autorun', fim: 'FIM' };
  const KIND_LABEL = { ip: 'Alamat IP', domain: 'Domain / URL', hash: 'Hash berkas', path: 'Path', 'kata kunci': 'Kata kunci' };
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'Mei', 'Jun', 'Jul', 'Agu', 'Sep', 'Okt', 'Nov', 'Des'];
  const SHELL_PROCS = ['cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe'];
  const LOLBINS = ['powershell.exe', 'pwsh.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'wscript.exe', 'cscript.exe'];

  const svg = (paths, cls) => `<svg${cls ? ` class="${cls}"` : ''} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${paths}</svg>`;
  const ICON = {
    search: svg('<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>', 'ico'),
    shield: svg('<path d="M12 3l7 3v5c0 4.5-2.9 8.2-7 10-4.1-1.8-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/>'),
    alert: svg('<path d="M10.3 3.7L2.6 17a2 2 0 001.7 3h15.4a2 2 0 001.7-3L13.7 3.7a2 2 0 00-3.4 0z"/><path d="M12 9v4"/><path d="M12 17h.01"/>'),
    inbox: svg('<path d="M4 13l2.5-7h11L20 13"/><path d="M4 13v5a2 2 0 002 2h12a2 2 0 002-2v-5"/><path d="M4 13h4l1.5 2.5h5L16 13h4"/>'),
    clock: svg('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>'),
    check: svg('<path d="M4 12.5l5 5L20 6.5"/>'),
    x: svg('<path d="M6 6l12 12M18 6L6 18"/>'),
    flask: svg('<path d="M9 3h6"/><path d="M10 3v6l-5 8.5A2 2 0 006.7 21h10.6a2 2 0 001.7-3.5L14 9V3"/><path d="M7.5 15h9"/>'),
    activity: svg('<path d="M3 12h4l2.5-7 4.5 14 2.5-7H21"/>'),
    chevron: svg('<path d="M9 6l6 6-6 6"/>'),
    shieldAlert: svg('<path d="M12 3l7 3v5c0 4.5-2.9 8.2-7 10-4.1-1.8-7-5.5-7-10V6l7-3z"/><path d="M12 8v4"/><path d="M12 15.5h.01"/>'),
    refresh: svg('<path d="M20 11a8 8 0 10-2.3 5.7"/><path d="M20 5v6h-6"/>', 'ico'),
  };

  const state = {
    page: 'overview',
    token: 0,
    timers: [],
    pendingAlert: null,
    health: null,
    offline: false,
    offlineAttempts: 0,
    offlineTimer: null,
    overview: null,
    alerts: { status: 'all', severity: '', q: '', limit: 25, offset: 0, total: 0, items: [] },
    events: { type: '', q: '', limit: 60, total: 0, items: [], expanded: new Set() },
    incidents: { items: [], activeId: null, activeSig: '', detail: null },
    processes: { items: [], time: null, host: '', hasSnapshot: false, q: '' },
    connections: { items: [], time: null, host: '', hasSnapshot: false, q: '', filter: 'all', listenCount: 0, estCount: 0 },
    autoruns: { items: [], loaded: false },
    rules: { items: [], mitre: null, dir: '' },
    search: { q: '', data: null, expanded: new Set() },
    simulate: { infos: [], available: false, running: {}, results: {} },
    drawerAlertId: null,
    drawerAlert: null,
  };

  // ---------- util ----------
  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  function fmtNum(n) { return Number(n || 0).toLocaleString('id-ID'); }
  function pad2(n) { return String(n).padStart(2, '0'); }
  function parseDate(v) {
    if (!v) return null;
    const d = new Date(v);
    if (isNaN(d.getTime()) || d.getFullYear() < 2001) return null;
    return d;
  }
  function fmtClock(v) {
    const d = parseDate(v);
    return d ? `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}` : '—';
  }
  function fmtShortDate(v) {
    const d = parseDate(v);
    return d ? `${d.getDate()} ${MONTHS[d.getMonth()]}` : '—';
  }
  function fmtDateTime(v) {
    const d = parseDate(v);
    return d ? `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()} · ${fmtClock(v)}` : '—';
  }
  function relTime(v) {
    const d = parseDate(v);
    if (!d) return '—';
    const s = Math.round((Date.now() - d.getTime()) / 1000);
    if (s < 5) return 'baru saja';
    if (s < 60) return `${s} dtk lalu`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m} mnt lalu`;
    const h = Math.floor(m / 60);
    if (h < 24) return `${h} jam lalu`;
    return `${Math.floor(h / 24)} hari lalu`;
  }
  function durationText(start, end) {
    const a = parseDate(start), b = parseDate(end);
    if (!a || !b) return '—';
    let s = Math.max(0, Math.round((b - a) / 1000));
    if (s < 1) return '< 1 dtk';
    if (s < 60) return `${s} dtk`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m} mnt ${s % 60} dtk`;
    return `${Math.floor(m / 60)} jam ${m % 60} mnt`;
  }
  function debounce(fn, ms) {
    let t;
    return function () { const args = arguments; clearTimeout(t); t = setTimeout(() => fn.apply(null, args), ms); };
  }
  function sevLabel(s) { return SEV_LABEL[s] || s || '—'; }
  function statusLabel(s) { return STATUS_LABEL[s] || s || '—'; }
  function eventTypeLabel(t) { return EVENT_LABEL[t] || t || '—'; }
  function sourceLabel(s) { return SOURCE_LABEL[s] || s || '—'; }
  function pillSeverity(s) { return `<span class="pill sev-${esc(s)}">${esc(sevLabel(s))}</span>`; }
  function pillStatus(s) { return `<span class="pill st-${esc(s)}">${esc(statusLabel(s))}</span>`; }
  function etypePill(t) { return `<span class="etype ${esc(t)}">${esc(eventTypeLabel(t))}</span>`; }
  function incStatusClass(s) { return s === 'closed' ? 'st-resolved' : `st-${s}`; }
  function emptyHTML(icon, title, text, extra) {
    return `<div class="empty"><div class="empty-icon">${ICON[icon] || ICON.inbox}</div><b>${esc(title)}</b><p>${esc(text || '')}</p>${extra || ''}</div>`;
  }

  async function api(path, opts) {
    const o = Object.assign({ headers: {} }, opts || {});
    if (o.body && typeof o.body !== 'string') {
      o.headers['Content-Type'] = 'application/json';
      o.body = JSON.stringify(o.body);
    }
    o.headers.Accept = 'application/json';
    let res;
    try { res = await fetch(path, o); }
    catch (e) {
      const err = new Error('Tidak dapat terhubung ke server Kawal');
      err.network = true;
      markOffline();
      throw err;
    }
    let data = null;
    const txt = await res.text();
    if (txt) { try { data = JSON.parse(txt); } catch (e) { data = null; } }
    if (!res.ok) throw new Error((data && data.error) || `HTTP ${res.status}`);
    return data;
  }

  function toast(title, msg, kind) {
    const root = $('#toasts');
    if (!root) return;
    const el = document.createElement('div');
    el.className = `toast ${kind || 'success'}`;
    el.innerHTML = `<div><b>${esc(title)}</b>${msg ? `<span>${esc(msg)}</span>` : ''}</div>`;
    root.appendChild(el);
    setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 260); }, 4200);
  }

  // ---------- global chrome ----------
  let lastUpdated = '';
  function updateAgentState(host, connected, version) {
    const el = $('#agent-state');
    if (el) {
      el.classList.toggle('online', !!connected);
      el.classList.toggle('offline', !connected);
    }
    const lbl = $('#agent-label');
    if (lbl) lbl.textContent = connected ? 'Agen aktif' : 'Agen belum terhubung';
    const h = $('#agent-host');
    if (h) h.textContent = host ? `${host}${connected ? '' : ' · menunggu snapshot'}` : '—';
    if (version) { const v = $('#ver'); if (v) v.textContent = `Kawal v${version}`; }
  }
  function setUpdated(v) {
    lastUpdated = fmtClock(v);
    const el = $('#last-updated');
    if (el) el.textContent = `Diperbarui ${lastUpdated}`;
  }
  function applyHealth(h) {
    state.health = h;
    if (!h) return;
    const badge = $('#badge-alerts');
    if (badge) {
      if (h.open_alerts > 0) { badge.hidden = false; badge.textContent = h.open_alerts > 99 ? '99+' : String(h.open_alerts); }
      else badge.hidden = true;
    }
    updateAgentState(h.host, h.agent_connected, h.version);
    const live = $('#live-chip');
    if (live) live.classList.toggle('stale', !h.agent_connected);
    const lu = $('#last-updated');
    if (lu) {
      if (!h.agent_connected) lu.textContent = 'Menunggu agen…';
      else if (!lastUpdated || /Menunggu|Memuat|Tidak dapat|Tidak terhubung/.test(lu.textContent)) lu.textContent = 'Agen aktif';
    }
  }
  async function refreshHealth() {
    try {
      const h = await api('/api/health');
      if (state.offline) { reconnect(h); return; }
      applyHealth(h);
    } catch (e) {
      markOffline();
    }
  }

  // ---------- server terputus & sambung ulang otomatis ----------
  function serverBase() {
    return /^https?:$/.test(location.protocol) ? location.origin : 'http://127.0.0.1:8787';
  }
  function reconnectCommand() {
    const customPort = location.port && location.port !== '8787' && location.hostname;
    return customPort ? `.\\kawal.exe --listen ${location.host}` : '.\\kawal.exe';
  }
  function setOfflineChrome() {
    const el = $('#agent-state');
    if (el) { el.classList.remove('online'); el.classList.add('offline'); }
    const lbl = $('#agent-label');
    if (lbl) lbl.textContent = 'Server terputus';
    const lu = $('#last-updated');
    if (lu) lu.textContent = 'Tidak terhubung';
    const live = $('#live-chip');
    if (live) live.classList.add('stale');
    const host = $('#agent-host');
    const curHost = host ? host.textContent.trim() : '';
    if (host && (!curHost || curHost === '-' || curHost === '—')) {
      host.textContent = serverBase().replace(/^https?:\/\//, '');
    }
  }
  function offlineHTML() {
    const base = serverBase();
    return `<section class="offline-card" id="offline-card" role="alert" aria-live="polite">
      <div class="offline-icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/><path d="M15 7.5h2M15 16.5h2"/></svg>
      </div>
      <span class="offline-kicker">Koneksi terputus</span>
      <h2>Server Kawal tidak berjalan</h2>
      <p class="offline-lead">Dasbor ini masih terbuka di peramban, tetapi server di <code class="mono">${esc(base)}</code> tidak dapat dihubungi. Menutup jendela terminal atau menghentikan proses <code class="mono">kawal.exe</code> akan mematikan server.</p>
      <div class="offline-cmd">
        <div class="offline-cmd-label">Jalankan kembali Kawal dari folder aplikasi:</div>
        <code>${esc(reconnectCommand())}</code>
      </div>
      <div class="offline-actions">
        <button class="btn primary" id="offline-retry" type="button">${ICON.refresh}<span>Hubungkan ulang sekarang</span></button>
      </div>
      <div class="offline-status" id="offline-status" aria-live="polite"><span class="offline-spin" aria-hidden="true"></span><span id="offline-status-text">Mencoba menyambung ulang otomatis…</span></div>
      <p class="offline-note">Halaman ini akan tersambung kembali sendiri begitu server aktif. Data Anda tetap tersimpan di <code class="mono">%LOCALAPPDATA%\\Kawal\\kawal.db</code> dan tidak ada yang hilang. Jika Kawal dijalankan di port lain, buka alamat port tersebut di tab baru.</p>
    </section>`;
  }
  function renderOffline() {
    view.innerHTML = offlineHTML();
    const btn = $('#offline-retry');
    if (btn) btn.addEventListener('click', () => {
      if (state.offlineTimer) { clearTimeout(state.offlineTimer); state.offlineTimer = null; }
      btn.disabled = true;
      btn.innerHTML = '<span>Menghubungkan…</span>';
      const st = $('#offline-status-text');
      if (st) st.textContent = 'Menghubungkan ke server…';
      probeServer(true);
    });
  }
  function setRetryIdle() {
    const btn = $('#offline-retry');
    if (!btn) return;
    btn.disabled = false;
    btn.innerHTML = `${ICON.refresh}<span>Hubungkan ulang sekarang</span>`;
  }
  function scheduleProbe(delay) {
    if (state.offlineTimer) clearTimeout(state.offlineTimer);
    state.offlineTimer = setTimeout(() => probeServer(false), delay);
  }
  async function probeServer(manual) {
    if (state.offlineTimer) { clearTimeout(state.offlineTimer); state.offlineTimer = null; }
    if (!state.offline) return;
    state.offlineAttempts++;
    const st = $('#offline-status-text');
    if (st && !manual) st.textContent = `Mencoba menyambung ulang otomatis… percobaan ${state.offlineAttempts}`;
    try {
      const res = await fetch('/api/health', { cache: 'no-store', headers: { Accept: 'application/json' } });
      let h = null;
      if (res.ok) { try { h = await res.json(); } catch (e) { h = null; } }
      if (!res.ok || !h) throw new Error('health');
      if (!state.offline) return;
      reconnect(h);
    } catch (e) {
      if (!state.offline) return;
      if (manual) {
        setRetryIdle();
        if (st) st.textContent = `Belum tersambung — mencoba lagi otomatis… percobaan ${state.offlineAttempts}`;
      }
      scheduleProbe(manual ? 1800 : 2200);
    }
  }
  function reconnect(h) {
    state.offline = false;
    state.offlineAttempts = 0;
    if (state.offlineTimer) { clearTimeout(state.offlineTimer); state.offlineTimer = null; }
    applyHealth(h);
    toast('Tersambung kembali', 'Server Kawal aktif di ' + serverBase() + '.', 'success');
    route();
  }
  function markOffline() {
    const first = !state.offline;
    state.offline = true;
    if (first) state.offlineAttempts = 0;
    setOfflineChrome();
    if (first) {
      closeDrawer(true);
      renderOffline();
      scheduleProbe(2200);
    } else if (!$('#offline-card')) {
      renderOffline();
    }
  }

  // ---------- router ----------
  function addTimer(fn, ms) { state.timers.push(setInterval(fn, ms)); }
  function clearTimers() { state.timers.forEach(clearInterval); state.timers = []; }
  function closeSidebar() {
    const sb = $('#sidebar'), bd = $('#sidebar-backdrop');
    if (sb) sb.classList.remove('open');
    if (bd) bd.classList.remove('show');
  }
  function currentPage() {
    const name = (location.hash.replace(/^#\/?/, '').split('?')[0] || 'overview').toLowerCase();
    return PAGES[name] ? name : 'overview';
  }
  function hashQuery() {
    const h = location.hash.replace(/^#\/?/, '');
    const i = h.indexOf('?');
    return new URLSearchParams(i >= 0 ? h.slice(i + 1) : '');
  }
  function route() {
    const page = currentPage();
    clearTimers();
    closeDrawer(true);
    closeSidebar();
    state.page = page;
    const token = ++state.token;
    $$('.nav-item').forEach((a) => a.classList.toggle('active', a.dataset.page === page));
    const meta = PAGES[page];
    $('#page-title').textContent = meta.title;
    $('#page-sub').textContent = meta.sub;
    document.title = `${meta.title} · Kawal`;
    window.scrollTo(0, 0);
    if (state.offline) { renderOffline(); return; }
    view.innerHTML = '<div class="boot"><p>Memuat…</p></div>';
    meta.init(token);
  }
  function gotoAlert(id) {
    if (state.page === 'alerts') { openAlertDrawer(id); return; }
    state.pendingAlert = id;
    location.hash = '#/alerts';
  }

  // ---------- drawer alert ----------
  function closeDrawer(silent) {
    const root = $('#drawer-root');
    if (!root || !root.innerHTML) return;
    root.innerHTML = '';
    document.body.style.overflow = '';
    state.drawerAlertId = null;
    state.drawerAlert = null;
  }
  async function openAlertDrawer(id) {
    try {
      const a = await api(`/api/alerts/${id}`);
      state.drawerAlertId = id;
      state.drawerAlert = a;
      renderDrawer(a);
    } catch (e) {
      toast('Gagal membuka alert', e.message, 'error');
    }
  }
  function renderDrawer(a) {
    const root = $('#drawer-root');
    if (!root) return;
    const ev = a.event || null;
    const raw = ev ? JSON.stringify(ev, null, 2) : '(data peristiwa tidak ditemukan)';
    const actions = [];
    if (a.status !== 'ack') actions.push('<button class="btn warn sm" data-triage="ack">Tandai ditangani</button>');
    if (a.status !== 'false_positive') actions.push('<button class="btn ghost sm" data-triage="false_positive">False positive</button>');
    if (a.status !== 'resolved') actions.push('<button class="btn ok sm" data-triage="resolved">Selesaikan</button>');
    if (a.status !== 'open') actions.push('<button class="btn ghost sm" data-triage="open">Buka kembali</button>');
    const meta = [
      ['Waktu', fmtDateTime(a.time), true],
      ['Host', a.host || '—', false],
      ['Proses', a.process || '—', true],
      ['PID', a.pid ? String(a.pid) : '—', false],
      ['Teknik MITRE', a.mitre || '—', true],
      ['Taktik', a.tactic || '—', false],
      ['Jenis peristiwa', a.event_type ? eventTypeLabel(a.event_type) : '—', false],
      ['Insiden', a.incident_id ? `#${a.incident_id}` : '—', false],
    ].map(([k, v, mono]) => `<div class="meta-item"><div class="k">${esc(k)}</div><div class="v${mono ? ' mono' : ''}">${esc(v)}</div></div>`).join('');
    const updated = parseDate(a.updated_at) ? ` · diperbarui ${relTime(a.updated_at)}` : '';
    root.innerHTML = `<div class="drawer-backdrop" data-drawer-close></div>
      <aside class="drawer" role="dialog" aria-modal="true" aria-label="Detail alert">
        <div class="drawer-head">
          <div class="drawer-head-main">
            <div class="drawer-badges">${pillSeverity(a.severity)}${pillStatus(a.status)}${a.simulated ? '<span class="tag amber">Simulasi</span>' : ''}${a.mitre ? `<span class="tag mono sky">${esc(a.mitre)}</span>` : ''}${a.tactic ? `<span class="tag">${esc(a.tactic)}</span>` : ''}</div>
            <h2 class="drawer-title">${esc(a.title)}</h2>
            <div class="drawer-sub"><span class="mono">${esc(a.rule_id)}</span><span>·</span><span>${esc(fmtDateTime(a.time))}</span>${a.incident_id ? `<span>·</span><button class="incident-ref" data-goto-incident="${a.incident_id}">Insiden #${a.incident_id} →</button>` : ''}</div>
          </div>
          <button class="drawer-close" data-drawer-close aria-label="Tutup">${ICON.x}</button>
        </div>
        <div class="drawer-body">
          ${a.description ? `<p class="detail-desc">${esc(a.description)}</p>` : ''}
          <div><div class="drawer-section-label">Ringkasan peristiwa</div><div class="summary-box">${esc(a.summary || '—')}</div></div>
          <div><div class="drawer-section-label">Konteks</div><div class="meta-grid">${meta}</div></div>
          <div><div class="drawer-section-label">Data peristiwa mentah</div><pre class="code-block">${esc(raw)}</pre></div>
          <div><div class="drawer-section-label">Tindak lanjut</div>
            <div class="triage-box">
              <textarea id="triage-note" class="control" rows="2" placeholder="Catatan analis (opsional) — mis. sudah diverifikasi dengan pengguna">${esc(a.note || '')}</textarea>
              <div class="triage-actions">${actions.join('')}</div>
              <div class="cell-sub" style="margin-top:8px">Status saat ini: <b>${esc(statusLabel(a.status))}</b>${updated}</div>
            </div>
          </div>
        </div>
      </aside>`;
    document.body.style.overflow = 'hidden';
    $$('[data-drawer-close]', root).forEach((el) => el.addEventListener('click', () => closeDrawer()));
    $$('[data-triage]', root).forEach((el) => el.addEventListener('click', () => triageAlert(el.dataset.triage, el)));
    const ref = $('[data-goto-incident]', root);
    if (ref) ref.addEventListener('click', () => {
      state.incidents.activeId = Number(ref.dataset.gotoIncident);
      state.incidents.activeSig = '';
      closeDrawer(true);
      if (location.hash === '#/timeline') route(); else location.hash = '#/timeline';
    });
    const closeBtn = $('.drawer-close', root);
    if (closeBtn) closeBtn.focus();
  }

  async function triageAlert(status, btn) {
    const a = state.drawerAlert;
    if (!a) return;
    const noteEl = $('#triage-note');
    const note = noteEl ? noteEl.value.trim() : '';
    $$('[data-triage]', $('#drawer-root')).forEach((b) => { b.disabled = true; });
    if (btn) btn.textContent = 'Menyimpan…';
    try {
      const updated = await api(`/api/alerts/${a.id}/status`, { method: 'POST', body: { status, note } });
      state.drawerAlert = updated;
      state.drawerAlertId = updated.id;
      renderDrawer(updated);
      toast('Status alert diperbarui', `${updated.title} → ${statusLabel(status)}`);
      refreshHealth();
      if (state.page === 'alerts') loadAlerts(state.token, true);
      if (state.page === 'timeline') loadIncidents(state.token, true);
    } catch (e) {
      $$('[data-triage]', $('#drawer-root')).forEach((b) => { b.disabled = false; });
      if (btn) btn.textContent = 'Coba lagi';
      toast('Gagal memperbarui alert', e.message, 'error');
    }
  }

  // ---------- halaman: ikhtisar ----------
  const I_ALERT = svg('<path d="M10.3 3.7L2.6 17a2 2 0 001.7 3h15.4a2 2 0 001.7-3L13.7 3.7a2 2 0 00-3.4 0z"/><path d="M12 9v4"/><path d="M12 17h.01"/>');
  const I_BELL = svg('<path d="M18 8a6 6 0 10-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9z"/><path d="M10.3 21a2 2 0 003.4 0"/>');
  const I_ACT = svg('<path d="M3 12h4l2.5-7 4.5 14 2.5-7H21"/>');
  const I_RULES = svg('<path d="M4 6h10M18 6h2M4 12h2M10 12h10M4 18h7M15 18h5"/><circle cx="16" cy="6" r="2"/><circle cx="8" cy="12" r="2"/><circle cx="13" cy="18" r="2"/>');

  function statCard(kind, label, iconSvg, value, sub) {
    return `<div class="stat ${kind}"><div class="stat-top"><span class="stat-label">${esc(label)}</span><span class="stat-icon">${iconSvg}</span></div><div class="stat-value">${value}</div><div class="stat-sub">${sub}</div></div>`;
  }
  function niceMax(v) {
    if (v <= 4) return 4;
    const exp = Math.pow(10, Math.floor(Math.log10(v)));
    const f = v / exp;
    const nf = f <= 1 ? 1 : f <= 1.5 ? 1.5 : f <= 2 ? 2 : f <= 3 ? 3 : f <= 5 ? 5 : f <= 7 ? 7 : 10;
    return nf * exp;
  }
  function activityChart(points) {
    const W = 640, H = 212, ml = 38, mr = 12, mt = 12, mb = 28;
    const iw = W - ml - mr, ih = H - mt - mb;
    const pts = points || [];
    const n = Math.max(pts.length, 1);
    const yMax = niceMax(Math.max(1, ...pts.map((p) => p.events || 0)));
    const maxAl = Math.max(1, ...pts.map((p) => p.alerts || 0));
    const bw = iw / n;
    const barW = Math.max(3, Math.min(13, bw * 0.52));
    let grid = '';
    for (let i = 0; i <= 3; i++) {
      const val = Math.round(yMax * i / 3);
      const y = mt + ih - (ih * i / 3);
      grid += `<line x1="${ml}" y1="${y.toFixed(1)}" x2="${W - mr}" y2="${y.toFixed(1)}" stroke="#1a2838" stroke-width="1" stroke-dasharray="${i === 0 ? '' : '3 5'}"/>`;
      grid += `<text x="${ml - 8}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" font-size="10" fill="#5d6f84">${fmtNum(val)}</text>`;
    }
    let bars = '', line = '', dots = '', labels = '';
    pts.forEach((p, i) => {
      const x = ml + i * bw;
      const ev = p.events || 0, al = p.alerts || 0;
      const h = (ev / yMax) * ih;
      const y = mt + ih - h;
      bars += `<rect x="${(x + (bw - barW) / 2).toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(h, 0.6).toFixed(1)}" rx="2" fill="url(#kawalBar)" opacity="${ev ? 0.95 : 0.35}"><title>${esc(p.label)} — ${fmtNum(ev)} peristiwa, ${fmtNum(al)} alert</title></rect>`;
      const ly = mt + ih - (al / maxAl) * (ih * 0.82);
      const cx = x + bw / 2;
      line += `${i === 0 ? 'M' : 'L'}${cx.toFixed(1)},${ly.toFixed(1)} `;
      if (al > 0) dots += `<circle cx="${cx.toFixed(1)}" cy="${ly.toFixed(1)}" r="3" fill="#fb7185" stroke="#0d1520" stroke-width="1.2"><title>${esc(p.label)} — ${fmtNum(al)} alert</title></circle>`;
      if (i % 5 === 0 || i === n - 1) labels += `<text x="${cx.toFixed(1)}" y="${H - 8}" text-anchor="middle" font-size="10" fill="#5d6f84">${esc(p.label)}</text>`;
    });
    return `<div class="chart-wrap"><svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Grafik aktivitas 30 menit terakhir"><defs><linearGradient id="kawalBar" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2dd4bf" stop-opacity=".9"/><stop offset="1" stop-color="#0f766e" stop-opacity=".35"/></linearGradient></defs>${grid}${bars}<path d="${line.trim()}" fill="none" stroke="#fb7185" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round" opacity=".85"/>${dots}${labels}</svg></div>`;
  }
  function miniAlertHTML(a) {
    return `<button class="mini-alert" data-open-alert="${a.id}"><span class="sev-dot ${esc(a.severity)}"></span><span class="mini-alert-main"><span class="mini-alert-title">${esc(a.title)}</span><span class="mini-alert-meta">${esc(a.process || a.rule_id)} · ${esc(relTime(a.time))}</span></span><span class="mini-alert-time">${fmtClock(a.time)}</span></button>`;
  }
  function renderOverview(d) {
    const root = $('#ov-root');
    if (!root) return;
    const st = d.stats || {}, counts = d.counts || {}, status = counts.status || {};
    const sevAll = counts.severity_all || {}, sevOpen = counts.severity_open || {};
    const statsHTML = [
      statCard(st.open_high > 0 ? 'crit' : 'ok', 'Alert terbuka', I_ALERT, fmtNum(st.open_total), `<span class="sev-dot ${st.open_high > 0 ? 'critical' : 'low'}"></span><b>${fmtNum(st.open_high)}</b> kritis/tinggi · ${fmtNum(status.ack || 0)} ditangani`),
      statCard('warn', 'Alert 24 jam', I_BELL, fmtNum(st.alerts_24h), `<b>${fmtNum(st.alerts_total)}</b> total sepanjang waktu`),
      statCard('info', 'Peristiwa 24 jam', I_ACT, fmtNum(st.events_24h), `<b>${fmtNum(st.events_total)}</b> total telemetri tercatat`),
      statCard('ok', 'Aturan deteksi', I_RULES, fmtNum(d.rules_count), `<b>${fmtNum(d.rules_count - d.custom_rules)}</b> bawaan · <b>${fmtNum(d.custom_rules)}</b> kustom`),
    ].join('');
    const maxOpen = Math.max(1, ...SEVS.map((s) => sevOpen[s] || 0));
    const sevRows = SEVS.map((s) => {
      const o = sevOpen[s] || 0, t = sevAll[s] || 0;
      const pct = o ? Math.max(4, Math.round((o / maxOpen) * 100)) : 0;
      return `<div class="sev-row"><div class="sev-row-head"><span class="lbl"><span class="sev-dot ${s}"></span>${sevLabel(s)}</span><span class="nums"><b>${fmtNum(o)}</b> belum selesai <span class="faint">/ ${fmtNum(t)} total</span></span></div><div class="sev-bar-track"><div class="sev-bar-fill ${s}" style="width:${pct}%"></div></div></div>`;
    }).join('');
    const recent = d.recent_alerts || [];
    const alertsHTML = recent.length
      ? `<div class="mini-list">${recent.map(miniAlertHTML).join('')}</div>`
      : emptyHTML('check', 'Belum ada alert', 'Sistem sedang tenang. Jalankan simulasi untuk menguji aturan deteksi.', '<a class="btn primary sm" href="#/simulate">Jalankan simulasi</a>');
    const collectors = d.collectors || [];
    const snapTxt = parseDate(d.snapshot_at) ? `Snapshot terakhir ${fmtClock(d.snapshot_at)}` : 'Belum ada snapshot dari agen';
    const colHTML = collectors.length ? collectors.map((c) => {
      const dot = c.status === 'aktif' ? 'aktif' : c.status === 'error' ? 'error' : 'menunggu';
      return `<div class="collector-row"><span class="status-dot ${dot}"></span><div style="min-width:0;flex:1"><div class="collector-name">${esc(c.name)}<span class="tag slate">${esc(c.status || '—')}</span></div><div class="collector-detail">${esc(c.detail || 'Belum ada keterangan')}</div></div>${c.events ? `<div class="collector-meta"><b>${fmtNum(c.events)}</b>event</div>` : ''}</div>`;
    }).join('') : emptyHTML('inbox', 'Belum ada kolektor', 'Kolektor akan muncul setelah agen mengirim snapshot.');
    const topRules = d.top_rules || [];
    const maxRule = Math.max(1, ...topRules.map((r) => r.count || 0));
    const rulesHTML = topRules.length ? `<div class="bar-list">${topRules.map((r) => `<div class="bar-row"><div class="bar-title"><span class="sev-dot ${esc(r.severity)}"></span><span class="truncate" title="${esc(r.title)}">${esc(r.title)}</span></div><div class="bar-count">${fmtNum(r.count)}</div><div class="bar-track"><div class="bar-fill" style="width:${Math.max(5, Math.round((r.count / maxRule) * 100))}%"></div></div></div>`).join('')}</div>`
      : `<div class="empty" style="padding:22px 12px"><b>Belum ada alert yang dipicu</b><p>Aturan yang paling sering memicu akan tampil di sini.</p></div>`;
    const tactics = d.top_tactics || [];
    const mitreHTML = tactics.length ? `<div class="tactic-chips">${tactics.map((t) => `<div class="tactic-chip"><span class="t-name">${esc(t.tactic)}</span><span class="t-meta"><span class="tag">${fmtNum(t.rules)} aturan</span>${t.alerts > 0 ? `<span class="tag rose">${fmtNum(t.alerts)} alert</span>` : ''}</span></div>`).join('')}</div>`
      : `<div class="empty" style="padding:22px 12px"><b>Belum ada taktik MITRE</b><p>Aturan deteksi belum termuat.</p></div>`;
    root.innerHTML = `
      <div class="page-head">
        <div><h2>Ringkasan keamanan</h2><p>Semua data diproses dan disimpan lokal di komputer ini${d.host ? ` · host <b>${esc(d.host)}</b>` : ''}.</p></div>
        <div class="actions-row"><a class="btn ghost sm" href="#/timeline">Lihat insiden</a><a class="btn primary sm" href="#/simulate">Jalankan simulasi</a></div>
      </div>
      <div class="grid-stats">${statsHTML}</div>
      <div class="grid-2 wide-left">
        <section class="card">
          <div class="card-head"><div><h3>Aktivitas 30 menit</h3><div class="sub">Peristiwa per menit (batang) dan alert (garis, skala terpisah)</div></div><div class="chart-legend"><span class="legend-item"><span class="legend-swatch"></span>Peristiwa</span><span class="legend-item"><span class="legend-swatch rose"></span>Alert</span></div></div>
          ${activityChart(d.activity || [])}
        </section>
        <section class="card">
          <div class="card-head"><h3>Alert berdasarkan tingkat</h3><span class="c-dim">belum selesai / total</span></div>
          <div class="sev-bars">${sevRows}</div>
          <div class="sev-foot"><span>Total <b>${fmtNum(st.alerts_total)}</b> alert</span><span><b>${fmtNum(status.open || 0)}</b> terbuka · <b>${fmtNum(status.resolved || 0)}</b> selesai · <b>${fmtNum(status.false_positive || 0)}</b> false positive</span></div>
        </section>
      </div>
      <div class="grid-2">
        <section class="card">
          <div class="card-head"><h3>Alert terbaru</h3><a class="link" href="#/alerts">Lihat semua →</a></div>
          ${alertsHTML}
        </section>
        <section class="card">
          <div class="card-head"><div><h3>Kolektor agen</h3><div class="sub">${esc(snapTxt)}</div></div><span class="tag ${d.agent_connected ? 'green' : 'amber'}">${d.agent_connected ? 'Terhubung' : 'Menunggu agen'}</span></div>
          <div>${colHTML}</div>
        </section>
      </div>
      <div class="grid-2">
        <section class="card">
          <div class="card-head"><h3>Aturan paling sering memicu</h3><a class="link" href="#/rules">Lihat aturan →</a></div>
          ${rulesHTML}
        </section>
        <section class="card">
          <div class="card-head"><h3>Cakupan MITRE ATT&amp;CK</h3><a class="link" href="#/rules">Detail →</a></div>
          ${mitreHTML}
        </section>
      </div>`;
    $$('[data-open-alert]', root).forEach((b) => b.addEventListener('click', () => gotoAlert(Number(b.dataset.openAlert))));
  }

  async function initOverview(token) {
    view.innerHTML = '<div id="ov-root"><div class="loading">Memuat ringkasan keamanan…</div></div>';
    const load = async (silent) => {
      try {
        const d = await api('/api/overview');
        if (token !== state.token) return;
        state.overview = d;
        renderOverview(d);
        updateAgentState(d.host, d.agent_connected, d.version);
        setUpdated(d.now);
      } catch (e) {
        if (token !== state.token || silent) return;
        const root = $('#ov-root');
        if (root) {
          root.innerHTML = emptyHTML('alert', 'Gagal memuat ringkasan', e.message, '<button class="btn ghost sm" id="ov-retry">Coba lagi</button>');
          const b = $('#ov-retry');
          if (b) b.addEventListener('click', () => load(false));
        }
      }
    };
    await load(false);
    if (token !== state.token) return;
    addTimer(() => load(true), 5000);
  }

  // ---------- halaman: alert ----------
  async function initAlerts(token) {
    const A = state.alerts;
    const deepAlert = Number(hashQuery().get('alert') || 0);
    if (deepAlert > 0) state.pendingAlert = deepAlert;
    view.innerHTML = `
      <div class="page-head">
        <div><h2>Alert</h2><p>Tinjau temuan dari aturan deteksi, tandai sedang ditangani, atau tutup sebagai false positive. Klik baris untuk melihat konteks lengkap dan data mentah.</p></div>
        <div class="actions-row"><button class="btn ghost sm" id="al-refresh">Muat ulang</button></div>
      </div>
      <div class="toolbar">
        <select class="control" id="al-status" aria-label="Filter status">
          <option value="all">Semua status</option>
          <option value="open">Terbuka</option>
          <option value="ack">Ditangani</option>
          <option value="false_positive">False positive</option>
          <option value="resolved">Selesai</option>
        </select>
        <select class="control" id="al-sev" aria-label="Filter tingkat">
          <option value="">Semua tingkat</option>
          <option value="critical">Kritis</option>
          <option value="high">Tinggi</option>
          <option value="medium">Sedang</option>
          <option value="low">Rendah</option>
        </select>
        <div class="search-box">${ICON.search}<input id="al-q" class="control" type="search" placeholder="Cari judul, proses, rule, MITRE…" autocomplete="off"></div>
      </div>
      <div class="card flush">
        <div id="al-table-wrap"><div class="loading">Memuat alert…</div></div>
        <div id="al-pager" style="padding:0 16px 12px"></div>
      </div>`;
    $('#al-status').value = A.status;
    $('#al-sev').value = A.severity;
    $('#al-q').value = A.q;
    $('#al-status').addEventListener('change', (e) => { A.status = e.target.value; A.offset = 0; loadAlerts(token, false); });
    $('#al-sev').addEventListener('change', (e) => { A.severity = e.target.value; A.offset = 0; loadAlerts(token, false); });
    $('#al-q').addEventListener('input', debounce((e) => { A.q = e.target.value.trim(); A.offset = 0; loadAlerts(token, false); }, 320));
    $('#al-refresh').addEventListener('click', () => loadAlerts(token, false));
    await loadAlerts(token, false);
    if (token !== state.token) return;
    const pending = state.pendingAlert;
    state.pendingAlert = null;
    if (pending) openAlertDrawer(pending);
  }

  async function loadAlerts(token, silent) {
    const A = state.alerts;
    const params = new URLSearchParams();
    if (A.status !== 'all') params.set('status', A.status);
    if (A.severity) params.set('severity', A.severity);
    if (A.q) params.set('q', A.q);
    params.set('limit', A.limit);
    params.set('offset', A.offset);
    try {
      const d = await api('/api/alerts?' + params.toString());
      if (token !== state.token) return;
      A.items = d.alerts || [];
      A.total = d.total || 0;
      if (A.offset > 0 && A.items.length === 0 && A.total > 0) {
        A.offset = Math.max(0, Math.floor((A.total - 1) / A.limit) * A.limit);
        return loadAlerts(token, silent);
      }
      renderAlertsTable(token);
    } catch (e) {
      if (token !== state.token || silent) return;
      const wrap = $('#al-table-wrap');
      if (wrap) wrap.innerHTML = emptyHTML('alert', 'Gagal memuat alert', e.message);
      const pg = $('#al-pager');
      if (pg) pg.innerHTML = '';
    }
  }

  function renderAlertsTable(token) {
    const A = state.alerts;
    const wrap = $('#al-table-wrap');
    const pager = $('#al-pager');
    if (!wrap) return;
    if (!A.items.length) {
      const filtered = A.status !== 'all' || A.severity || A.q;
      wrap.innerHTML = filtered
        ? emptyHTML('search', 'Tidak ada alert yang cocok', 'Coba ubah filter status, tingkat, atau kata kunci pencarian.')
        : emptyHTML('shield', 'Belum ada alert', 'Sistem sedang tenang. Jalankan simulasi jinak untuk menguji aturan deteksi.', '<a class="btn primary sm" href="#/simulate">Jalankan simulasi</a>');
      if (pager) pager.innerHTML = '';
      return;
    }
    const rows = A.items.map((a) => `
      <tr class="clickable" data-alert-id="${a.id}">
        <td>${pillSeverity(a.severity)}</td>
        <td><div class="cell-main">${esc(a.title)}${a.simulated ? ' <span class="tag amber">Simulasi</span>' : ''}</div><div class="cell-sub"><span class="mono">${esc(a.rule_id)}</span>${a.incident_id ? ` · Insiden #${a.incident_id}` : ''}</div></td>
        <td>${a.process ? `<span class="cell-mono">${esc(a.process)}</span>${a.pid ? `<div class="cell-sub">PID ${a.pid}</div>` : ''}` : '<span class="faint">—</span>'}</td>
        <td>${a.mitre ? `<span class="tag mono sky">${esc(a.mitre)}</span>` : '<span class="faint">—</span>'}${a.tactic ? `<div class="cell-sub">${esc(a.tactic)}</div>` : ''}</td>
        <td><div class="c-time">${fmtClock(a.time)}</div><div class="c-dim">${esc(relTime(a.time))}</div></td>
        <td>${pillStatus(a.status)}</td>
      </tr>`).join('');
    wrap.innerHTML = `<div class="table-wrap"><table class="data"><thead><tr><th>Tingkat</th><th>Alert</th><th>Proses</th><th>MITRE</th><th>Waktu</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table></div>`;
    $$('tr[data-alert-id]', wrap).forEach((tr) => tr.addEventListener('click', () => openAlertDrawer(Number(tr.dataset.alertId))));
    if (pager) {
      const from = A.offset + 1, to = A.offset + A.items.length;
      pager.innerHTML = `<div class="pager" style="margin-top:0"><span class="pager-info">Menampilkan ${from}–${to} dari ${fmtNum(A.total)} alert</span><span class="pager-btns"><button class="btn ghost sm" id="al-prev" ${A.offset <= 0 ? 'disabled' : ''}>← Sebelumnya</button><button class="btn ghost sm" id="al-next" ${to >= A.total ? 'disabled' : ''}>Berikutnya →</button></span></div>`;
      const prev = $('#al-prev'), next = $('#al-next');
      if (prev) prev.addEventListener('click', () => { A.offset = Math.max(0, A.offset - A.limit); loadAlerts(token, false); });
      if (next) next.addEventListener('click', () => { A.offset += A.limit; loadAlerts(token, false); });
    }
  }

  // ---------- tabel peristiwa (dipakai ulang) ----------
  function eventsTableHTML(items, expanded) {
    const rows = items.map((ev) => {
      const open = expanded.has(ev.id);
      return `<tr class="clickable ${open ? 'open' : ''}" data-ev-id="${ev.id}">
          <td><div class="c-time">${fmtClock(ev.time)}</div><div class="c-dim">${fmtShortDate(ev.time)}</div></td>
          <td>${etypePill(ev.type)}</td>
          <td><span class="tag">${esc(sourceLabel(ev.source))}</span></td>
          <td><div style="max-width:560px;overflow-wrap:anywhere">${esc(ev.summary || '—')}</div></td>
          <td class="c-dim nowrap">${esc(ev.host || '—')}${ev.pid ? ` · PID ${ev.pid}` : ''}</td>
          <td class="row-chevron">›</td>
        </tr>${open ? `<tr class="raw-row"><td colspan="6"><pre class="code-block">${esc(JSON.stringify(ev, null, 2))}</pre></td></tr>` : ''}`;
    }).join('');
    return `<div class="table-wrap"><table class="data"><thead><tr><th>Waktu</th><th>Jenis</th><th>Sumber</th><th>Ringkasan</th><th>Host / PID</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }
  function bindEventToggles(root, expanded, rerender) {
    $$('tr[data-ev-id]', root).forEach((tr) => tr.addEventListener('click', () => {
      const id = Number(tr.dataset.evId);
      if (expanded.has(id)) expanded.delete(id); else expanded.add(id);
      rerender();
    }));
  }

  // ---------- halaman: peristiwa ----------
  async function initEvents(token) {
    const E = state.events;
    view.innerHTML = `
      <div class="page-head">
        <div><h2>Peristiwa mentah</h2><p>Aliran telemetri dari kolektor proses, jaringan, autorun, dan integritas berkas. Klik baris untuk melihat JSON lengkap.</p></div>
        <div class="actions-row"><button class="btn ghost sm" id="ev-refresh">Muat ulang</button></div>
      </div>
      <div class="toolbar">
        <select class="control" id="ev-type" aria-label="Filter jenis peristiwa">
          <option value="">Semua jenis</option>
          <option value="process_start">Proses mulai</option>
          <option value="net_connect">Koneksi keluar</option>
          <option value="net_listen">Port dibuka</option>
          <option value="autorun_added">Autorun ditambah</option>
          <option value="autorun_removed">Autorun dihapus</option>
          <option value="file_change">Perubahan berkas</option>
        </select>
        <div class="search-box">${ICON.search}<input id="ev-q" class="control" type="search" placeholder="Cari ringkasan atau isi data (IP, path, cmdline)…" autocomplete="off"></div>
        <span class="spacer"></span>
        <span class="c-dim" id="ev-total"></span>
      </div>
      <div class="card flush"><div id="ev-table"><div class="loading">Memuat peristiwa…</div></div></div>
      <div class="pager" id="ev-pager"></div>`;
    $('#ev-type').value = E.type;
    $('#ev-q').value = E.q;
    $('#ev-type').addEventListener('change', (e) => { E.type = e.target.value; E.items = []; loadEvents(token, false); });
    $('#ev-q').addEventListener('input', debounce((e) => { E.q = e.target.value.trim(); E.items = []; loadEvents(token, false); }, 320));
    $('#ev-refresh').addEventListener('click', () => loadEvents(token, false));
    await loadEvents(token, false);
  }

  async function loadEvents(token, append) {
    const E = state.events;
    const params = new URLSearchParams();
    params.set('limit', E.limit);
    params.set('offset', append ? E.items.length : 0);
    if (E.type) params.set('type', E.type);
    if (E.q) params.set('q', E.q);
    try {
      const d = await api('/api/events?' + params.toString());
      if (token !== state.token) return;
      const incoming = d.events || [];
      if (append) E.items = E.items.concat(incoming);
      else { E.items = incoming; E.expanded.clear(); }
      E.total = d.total || 0;
      renderEvents();
    } catch (e) {
      if (token !== state.token) return;
      const wrap = $('#ev-table');
      if (wrap) wrap.innerHTML = emptyHTML('alert', 'Gagal memuat peristiwa', e.message);
      const pg = $('#ev-pager');
      if (pg) pg.innerHTML = '';
    }
  }

  function renderEvents() {
    const E = state.events;
    const wrap = $('#ev-table'), pager = $('#ev-pager'), total = $('#ev-total');
    if (!wrap) return;
    if (total) total.textContent = `${fmtNum(E.total)} peristiwa`;
    if (!E.items.length) {
      const filtered = E.type || E.q;
      wrap.innerHTML = filtered
        ? emptyHTML('search', 'Tidak ada peristiwa yang cocok', 'Coba kata kunci atau jenis peristiwa lain.')
        : emptyHTML('inbox', 'Belum ada peristiwa', 'Peristiwa akan muncul setelah agen mengirim telemetri.');
      if (pager) pager.innerHTML = '';
      return;
    }
    wrap.innerHTML = eventsTableHTML(E.items, E.expanded);
    bindEventToggles(wrap, E.expanded, renderEvents);
    if (pager) {
      const more = E.total > E.items.length;
      pager.innerHTML = `<span class="pager-info">Menampilkan ${fmtNum(E.items.length)} dari ${fmtNum(E.total)} peristiwa</span>${more ? `<button class="btn ghost sm" id="ev-more">Muat lebih banyak</button>` : ''}`;
      const b = $('#ev-more');
      if (b) b.addEventListener('click', () => { b.disabled = true; b.textContent = 'Memuat…'; loadEvents(state.token, true); });
    }
  }

  // ---------- halaman: insiden / timeline ----------
  async function initTimeline(token) {
    const deepIncident = Number(hashQuery().get('incident') || 0);
    if (deepIncident > 0) { state.incidents.activeId = deepIncident; state.incidents.activeSig = ''; }
    view.innerHTML = `
      <div class="page-head">
        <div><h2>Kronologi insiden</h2><p>Alert dikorelasikan menjadi insiden bila berasal dari proses atau PID yang sama, atau muncul dalam 60 detik pada host yang sama (jendela korelasi 10 menit).</p></div>
        <div class="actions-row"><button class="btn ghost sm" id="inc-refresh">Muat ulang</button><a class="btn primary sm" href="#/simulate">Jalankan simulasi</a></div>
      </div>
      <div class="incident-layout">
        <div class="incident-list" id="inc-list"><div class="loading">Memuat insiden…</div></div>
        <div class="card incident-detail" id="inc-detail"><div class="empty">Memuat…</div></div>
      </div>`;
    $('#inc-refresh').addEventListener('click', () => loadIncidents(token, true, true));
    await loadIncidents(token, false, false);
    if (token !== state.token) return;
    addTimer(() => loadIncidents(token, true, false), 8000);
  }

  function incidentSig(inc) {
    return inc ? `${inc.id}|${inc.alert_count}|${inc.end}|${inc.status}|${inc.open_count}|${inc.ack_count}` : '';
  }

  async function loadIncidents(token, silent, force) {
    const I = state.incidents;
    if (force) I.activeSig = '';
    try {
      const d = await api('/api/incidents?limit=40');
      if (token !== state.token) return;
      const items = d.incidents || [];
      I.items = items;
      const active = items.find((x) => x.id === I.activeId) || items[0] || null;
      I.activeId = active ? active.id : null;
      renderIncidentList();
      if (!active) { I.activeSig = ''; I.detail = null; renderIncidentDetail(null); return; }
      const sig = incidentSig(active);
      if (sig !== I.activeSig) {
        I.activeSig = sig;
        await loadIncidentDetail(active.id, token);
      }
    } catch (e) {
      if (token !== state.token || silent) return;
      const list = $('#inc-list');
      if (list) list.innerHTML = emptyHTML('alert', 'Gagal memuat insiden', e.message);
    }
  }

  function renderIncidentList() {
    const I = state.incidents;
    const list = $('#inc-list');
    if (!list) return;
    if (!I.items.length) {
      list.innerHTML = emptyHTML('shield', 'Belum ada insiden', 'Insiden akan muncul di sini setelah aturan deteksi terpicu.', '<a class="btn primary sm" href="#/simulate">Jalankan simulasi</a>');
      return;
    }
    list.innerHTML = I.items.map((inc) => `
      <button class="incident-card ${inc.id === I.activeId ? 'active' : ''}" data-sev="${esc(inc.severity)}" data-inc-id="${inc.id}">
        <div class="incident-top"><span class="incident-id">#${inc.id}</span>${pillSeverity(inc.severity)}<span class="pill ${incStatusClass(inc.status)}">${esc(INC_STATUS[inc.status] || inc.status)}</span></div>
        <h4>${esc(inc.title)}</h4>
        <div class="incident-meta"><span>${fmtNum(inc.alert_count)} alert</span><span>·</span><span>${fmtClock(inc.start)}–${fmtClock(inc.end)}</span><span>·</span><span>${esc(relTime(inc.end))}</span></div>
        <div class="incident-tags">${(inc.tactics || []).slice(0, 3).map((t) => `<span class="tag">${esc(t)}</span>`).join('')}${(inc.mitres || []).slice(0, 3).map((m) => `<span class="tag mono sky">${esc(m)}</span>`).join('')}</div>
      </button>`).join('');
    $$('.incident-card', list).forEach((b) => b.addEventListener('click', () => {
      const id = Number(b.dataset.incId);
      if (state.incidents.activeId === id) return;
      state.incidents.activeId = id;
      state.incidents.activeSig = '';
      renderIncidentList();
      loadIncidentDetail(id, state.token);
    }));
  }

  async function loadIncidentDetail(id, token) {
    const box = $('#inc-detail');
    if (box && (!state.incidents.detail || state.incidents.detail.id !== id)) box.innerHTML = '<div class="loading">Memuat kronologi…</div>';
    try {
      const inc = await api(`/api/incidents/${id}`);
      if (token !== state.token || state.incidents.activeId !== id) return;
      state.incidents.detail = inc;
      renderIncidentDetail(inc);
    } catch (e) {
      if (token !== state.token) return;
      const d = $('#inc-detail');
      if (d) d.innerHTML = emptyHTML('alert', 'Gagal memuat insiden', e.message);
    }
  }

  function tlItemHTML(a) {
    const procLabel = a.process ? `${a.process}${a.pid ? ` · PID ${a.pid}` : ''}` : '';
    return `<div class="tl-item" data-sev="${esc(a.severity)}">
        <span class="tl-dot"></span>
        <div class="tl-time">${fmtClock(a.time)} <span class="faint">· ${fmtShortDate(a.time)}</span></div>
        <div class="tl-card">
          <div class="tl-card-top">${pillSeverity(a.severity)}${pillStatus(a.status)}${a.mitre ? `<span class="tag mono sky">${esc(a.mitre)}</span>` : ''}<button class="link" data-open-alert="${a.id}" style="background:none;border:0;padding:0;margin-left:auto;cursor:pointer">Detail alert →</button></div>
          <h4>${esc(a.title)}</h4>
          <div class="tl-kv">${procLabel ? `<span class="tag mono">${esc(procLabel)}</span>` : ''}<span class="tag mono">${esc(a.rule_id)}</span>${a.tactic ? `<span class="tag">${esc(a.tactic)}</span>` : ''}</div>
          <div class="tl-sum">${esc(a.summary || '—')}</div>
          ${a.event ? `<details><summary>Data peristiwa mentah</summary><pre class="code-block">${esc(JSON.stringify(a.event, null, 2))}</pre></details>` : ''}
        </div>
      </div>`;
  }

  function renderIncidentDetail(inc) {
    const box = $('#inc-detail');
    if (!box) return;
    if (!inc) {
      box.innerHTML = emptyHTML('activity', 'Belum ada kronologi', 'Setelah insiden terbentuk, urutan alert dan konteks peristiwanya akan tampil di sini.');
      return;
    }
    const alerts = inc.alerts || [];
    const procs = inc.processes || [], mitres = inc.mitres || [], tactics = inc.tactics || [];
    const dur = durationText(inc.start, inc.end);
    let narr = `Insiden ini menggabungkan <b>${fmtNum(inc.alert_count)} alert</b>`;
    if (procs.length) narr += ` dari proses <b>${esc(procs.join(', '))}</b>`;
    narr += ` dalam rentang <b>${esc(dur)}</b>`;
    if (mitres.length) narr += `, menyentuh teknik <b>${esc(mitres.join(', '))}</b>`;
    narr += '.';
    if (tactics.length) narr += ` Taktik: ${esc(tactics.join(', '))}.`;
    box.innerHTML = `
      <div class="incident-hero">
        <div class="badges">${pillSeverity(inc.severity)}<span class="pill ${incStatusClass(inc.status)}">${esc(INC_STATUS[inc.status] || inc.status)}</span><span class="tag mono">Insiden #${inc.id}</span>${inc.simulated ? '<span class="tag amber">Simulasi</span>' : ''}</div>
        <h3>${esc(inc.title)}</h3>
        <p class="narr">${narr}</p>
        <div class="incident-stats">
          <span class="stat-chip"><b>${fmtNum(inc.alert_count)}</b>alert</span>
          <span class="stat-chip"><b>${fmtNum(inc.open_count)}</b>terbuka</span>
          <span class="stat-chip"><b>${fmtNum(inc.ack_count)}</b>ditangani</span>
          <span class="stat-chip"><b>${esc(dur)}</b>durasi</span>
          <span class="stat-chip"><b>${fmtClock(inc.start)}</b>mulai</span>
          <span class="stat-chip"><b>${fmtClock(inc.end)}</b>selesai</span>
        </div>
      </div>
      <div class="timeline">${alerts.map(tlItemHTML).join('')}</div>`;
    $$('[data-open-alert]', box).forEach((b) => b.addEventListener('click', () => openAlertDrawer(Number(b.dataset.openAlert))));
  }

  // ---------- halaman: proses ----------
  function procFlags(p) {
    const flags = [];
    if ((p.flags || []).some((f) => String(f).toLowerCase() === 'simulasi')) flags.push({ t: 'Simulasi', c: 'amber' });
    const n = (p.name || '').toLowerCase();
    const lc = `${p.path || ''} ${p.cmdline || ''}`.toLowerCase();
    const cmd = (p.cmdline || '').toLowerCase();
    if (/\\appdata\\local\\temp\\|\\windows\\temp\\|\\users\\public\\/.test(lc)) flags.push({ t: 'Temp / Publik', c: 'high' });
    if (SHELL_PROCS.indexOf(n) >= 0) flags.push({ t: (n === 'cmd.exe' || n.indexOf('power') === 0 || n.indexOf('pwsh') === 0) ? 'Shell' : 'LOLBin', c: 'warn' });
    if (/-enc(odedcommand)?\b|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|windowstyle\s+hidden|-w\s+hidden|start-bitstransfer|schtasks\s+\/create|reg(\.exe)?\s+add[^&]*currentversion\\run|vssadmin[^&]*delete|shadowcopy\s+delete/.test(cmd)) {
      flags.push({ t: 'Argumen berisiko', c: 'high' });
    }
    return flags;
  }

  function renderProcTable() {
    const P = state.processes;
    const wrap = $('#proc-table'), cnt = $('#proc-count');
    if (!wrap) return;
    if (!P.hasSnapshot) {
      if (cnt) cnt.textContent = '';
      wrap.innerHTML = emptyHTML('inbox', 'Menunggu snapshot agen', 'Jalankan mode all-in-one (kawal) atau hubungkan agen ke server ini untuk melihat proses yang berjalan.');
      return;
    }
    const q = P.q;
    const items = q ? P.items.filter((p) => `${p.pid} ${p.ppid} ${p.name || ''} ${p.path || ''} ${p.cmdline || ''} ${p.parent || ''}`.toLowerCase().includes(q)) : P.items;
    if (cnt) cnt.textContent = q ? `${fmtNum(items.length)} dari ${fmtNum(P.items.length)} proses` : `${fmtNum(P.items.length)} proses berjalan`;
    if (!items.length) {
      wrap.innerHTML = emptyHTML('search', 'Tidak ada proses yang cocok', 'Coba kata kunci lain.');
      return;
    }
    const rows = items.map((p) => {
      const flags = procFlags(p);
      return `<tr>
        <td><div class="proc-name"><b>${esc(p.name || '(tanpa nama)')}</b></div><div class="proc-path truncate" style="max-width:300px" title="${esc(p.path || '')}">${esc(p.path || 'Path tidak tersedia')}</div></td>
        <td class="cell-mono">${p.pid}</td>
        <td><div>${p.parent ? `<span class="cell-mono">${esc(p.parent)}</span>` : '<span class="faint">—</span>'}</div><div class="c-dim">PPID ${p.ppid || 0}</div></td>
        <td class="cmd-cell">${p.cmdline ? `<span class="cell-mono truncate" style="max-width:440px" title="${esc(p.cmdline)}">${esc(p.cmdline)}</span>` : '<span class="faint">—</span>'}</td>
        <td><div class="flag-cell">${flags.length ? flags.map((f) => `<span class="flag-chip ${f.c}">${esc(f.t)}</span>`).join('') : '<span class="faint">—</span>'}</div></td>
      </tr>`;
    }).join('');
    wrap.innerHTML = `<div class="table-wrap"><table class="data"><thead><tr><th>Proses</th><th>PID</th><th>Induk</th><th>Command line</th><th style="text-align:right">Penanda</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  async function loadProcesses(token, silent) {
    try {
      const d = await api('/api/processes');
      if (token !== state.token) return;
      const P = state.processes;
      P.items = d.processes || [];
      P.time = d.time;
      P.host = d.host;
      P.hasSnapshot = !!d.has_snapshot;
      const tm = $('#proc-time');
      if (tm) tm.textContent = P.hasSnapshot && parseDate(P.time) ? `Snapshot ${fmtClock(P.time)}` : 'Belum ada snapshot';
      renderProcTable();
    } catch (e) {
      if (token !== state.token || silent) return;
      const wrap = $('#proc-table');
      if (wrap) wrap.innerHTML = emptyHTML('alert', 'Gagal memuat proses', e.message);
    }
  }

  async function initProcesses(token) {
    state.processes.q = '';
    view.innerHTML = `
      <div class="page-head">
        <div><h2>Proses berjalan</h2><p>Snapshot proses dari kolektor Toolhelp32 dan command line via NtQueryInformationProcess. Diperbarui otomatis setiap 3 detik.</p></div>
        <div class="actions-row"><span class="tag" id="proc-time">—</span><button class="btn ghost sm" id="proc-refresh">Segarkan</button></div>
      </div>
      <div class="toolbar">
        <div class="search-box">${ICON.search}<input id="proc-q" class="control" type="search" placeholder="Cari nama, PID, path, command line…" autocomplete="off"></div>
        <span class="spacer"></span><span class="c-dim" id="proc-count"></span>
      </div>
      <div class="card flush"><div id="proc-table"><div class="loading">Menunggu snapshot agen…</div></div></div>`;
    $('#proc-q').addEventListener('input', debounce((e) => { state.processes.q = e.target.value.trim().toLowerCase(); renderProcTable(); }, 100));
    $('#proc-refresh').addEventListener('click', () => loadProcesses(token, false));
    await loadProcesses(token, false);
    if (token !== state.token) return;
    addTimer(() => loadProcesses(token, true), 3000);
  }

  // ---------- halaman: koneksi ----------
  function isPrivateIP(ip) {
    if (!ip) return true;
    const s = String(ip).toLowerCase();
    if (s === '::1' || s === '::' || s === '0.0.0.0' || s === 'localhost') return true;
    if (s.indexOf(':') >= 0 && (s.startsWith('fe80') || s.startsWith('fc') || s.startsWith('fd'))) return true;
    const m = s.match(/^(\d+)\.(\d+)\./);
    if (!m) return false;
    const a = +m[1], b = +m[2];
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
  }
  function endpoint(ip, port) {
    if (!ip && !port) return '—';
    const host = String(ip || '').indexOf(':') >= 0 ? `[${ip}]` : ip;
    return `${host}:${port}`;
  }
  function connFlags(c) {
    const flags = [];
    if ((c.flags || []).some((f) => String(f).toLowerCase() === 'simulasi')) flags.push({ t: 'Simulasi', c: 'amber' });
    const n = (c.process || '').toLowerCase();
    if (c.state === 'LISTEN') {
      if (c.local_ip === '0.0.0.0' || c.local_ip === '::') flags.push({ t: 'Terbuka ke jaringan', c: 'warn' });
      else flags.push({ t: 'Lokal saja', c: 'ok' });
    } else if (c.state === 'ESTABLISHED' || c.state === 'SYN_SENT') {
      if (!isPrivateIP(c.remote_ip)) flags.push({ t: 'Remote publik', c: 'info' });
      else flags.push({ t: 'Jaringan lokal', c: 'slate' });
      if (SHELL_PROCS.indexOf(n) >= 0) flags.push({ t: 'Shell keluar', c: 'high' });
    }
    return flags;
  }
  function connStatePill(st) {
    if (st === 'LISTEN') return '<span class="pill st-ack">LISTEN</span>';
    if (st === 'ESTABLISHED') return '<span class="pill st-resolved">ESTABLISHED</span>';
    if (st === 'SYN_SENT') return '<span class="pill st-open">SYN_SENT</span>';
    return `<span class="tag">${esc(st)}</span>`;
  }

  function renderConnTable() {
    const C = state.connections;
    const wrap = $('#conn-table'), chips = $('#conn-chips');
    if (!wrap) return;
    if (chips) {
      chips.innerHTML = `<span class="stat-chip"><b>${fmtNum(C.estCount)}</b>koneksi keluar</span><span class="stat-chip"><b>${fmtNum(C.listenCount)}</b>port mendengarkan</span><span class="stat-chip"><b>${fmtNum(C.items.length)}</b>total di snapshot</span>`;
    }
    if (!C.hasSnapshot) {
      wrap.innerHTML = emptyHTML('inbox', 'Menunggu snapshot agen', 'Tabel koneksi TCP (IPv4 & IPv6) akan terisi setelah agen mengirim snapshot.');
      return;
    }
    let items = C.items;
    if (C.filter === 'listen') items = items.filter((c) => c.state === 'LISTEN');
    else if (C.filter === 'established') items = items.filter((c) => c.state !== 'LISTEN');
    if (C.q) {
      const q = C.q;
      items = items.filter((c) => `${c.process || ''} ${c.pid} ${c.proto} ${c.local_ip}:${c.local_port} ${c.remote_ip || ''}:${c.remote_port || 0} ${c.state}`.toLowerCase().includes(q));
    }
    if (!items.length) {
      wrap.innerHTML = emptyHTML('search', 'Tidak ada koneksi yang cocok', 'Ubah filter atau kata kunci pencarian.');
      return;
    }
    const rows = items.map((c) => {
      const flags = connFlags(c);
      const isListen = c.state === 'LISTEN';
      return `<tr>
        <td><div class="cell-main">${esc(c.process || `PID ${c.pid}`)}</div><div class="c-dim">PID ${c.pid}</div></td>
        <td><span class="tag mono">${esc(String(c.proto || '').toUpperCase())}</span></td>
        <td class="cell-mono">${esc(endpoint(c.local_ip, c.local_port))}</td>
        <td class="cell-mono">${isListen ? '<span class="faint">—</span>' : esc(endpoint(c.remote_ip, c.remote_port))}</td>
        <td>${connStatePill(c.state)}</td>
        <td><div class="flag-cell">${flags.length ? flags.map((f) => `<span class="flag-chip ${f.c}">${esc(f.t)}</span>`).join('') : '<span class="faint">—</span>'}</div></td>
      </tr>`;
    }).join('');
    wrap.innerHTML = `<div class="table-wrap"><table class="data"><thead><tr><th>Proses</th><th>Protokol</th><th>Lokal</th><th>Remote</th><th>Status</th><th style="text-align:right">Penanda</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  async function loadConnections(token, silent) {
    try {
      const d = await api('/api/connections');
      if (token !== state.token) return;
      const C = state.connections;
      C.items = d.connections || [];
      C.time = d.time;
      C.hasSnapshot = !!d.has_snapshot;
      C.listenCount = d.listen_count || 0;
      C.estCount = d.est_count || 0;
      const tm = $('#conn-time');
      if (tm) tm.textContent = C.hasSnapshot && parseDate(C.time) ? `Snapshot ${fmtClock(C.time)}` : 'Belum ada snapshot';
      renderConnTable();
    } catch (e) {
      if (token !== state.token || silent) return;
      const wrap = $('#conn-table');
      if (wrap) wrap.innerHTML = emptyHTML('alert', 'Gagal memuat koneksi', e.message);
    }
  }

  async function initConnections(token) {
    const C = state.connections;
    C.q = '';
    view.innerHTML = `
      <div class="page-head">
        <div><h2>Koneksi jaringan</h2><p>Koneksi TCP aktif dan port yang mendengarkan, dipetakan ke proses pemiliknya lewat GetExtendedTcpTable (IPv4 dan IPv6).</p></div>
        <div class="actions-row"><span class="tag" id="conn-time">—</span><button class="btn ghost sm" id="conn-refresh">Segarkan</button></div>
      </div>
      <div class="summary-chips" id="conn-chips"></div>
      <div class="toolbar">
        <div class="seg" id="conn-filter">
          <button type="button" data-filter="all">Semua</button>
          <button type="button" data-filter="established">Keluar</button>
          <button type="button" data-filter="listen">Mendengarkan</button>
        </div>
        <div class="search-box">${ICON.search}<input id="conn-q" class="control" type="search" placeholder="Cari proses, IP, port…" autocomplete="off"></div>
        <span class="spacer"></span>
      </div>
      <div class="card flush"><div id="conn-table"><div class="loading">Menunggu snapshot agen…</div></div></div>`;
    const syncSeg = () => $$('#conn-filter button').forEach((b) => b.classList.toggle('active', b.dataset.filter === C.filter));
    syncSeg();
    $$('#conn-filter button').forEach((b) => b.addEventListener('click', () => { C.filter = b.dataset.filter; syncSeg(); renderConnTable(); }));
    $('#conn-q').addEventListener('input', debounce((e) => { C.q = e.target.value.trim().toLowerCase(); renderConnTable(); }, 100));
    $('#conn-refresh').addEventListener('click', () => loadConnections(token, false));
    await loadConnections(token, false);
    if (token !== state.token) return;
    addTimer(() => loadConnections(token, true), 3000);
  }

  // ---------- halaman: autorun ----------
  function autorunTags(reason) {
    return String(reason || '').split(';').map((s) => s.trim()).filter(Boolean).map((s) => `<span class="flag-chip high">${esc(s)}</span>`).join('');
  }
  function renderAutoruns() {
    const A = state.autoruns;
    const wrap = $('#auto-table'), sum = $('#auto-sum');
    if (!wrap) return;
    const flagged = A.items.filter((a) => a.flagged).length;
    if (sum) {
      sum.textContent = `${fmtNum(A.items.length)} entri · ${fmtNum(flagged)} ditandai`;
      sum.className = `tag ${flagged ? 'amber' : ''}`;
    }
    if (!A.items.length) {
      wrap.innerHTML = emptyHTML('inbox', 'Belum ada data autorun', 'Entri Run/RunOnce dan folder Startup akan muncul setelah pemindaian pertama agen.');
      return;
    }
    const rows = A.items.map((a) => {
      const isStartup = /startup/i.test(a.location || '');
      return `<tr class="${a.flagged ? 'row-flagged' : ''}">
        <td><span class="tag ${isStartup ? 'violet' : 'slate'}">${esc(a.location || '—')}</span></td>
        <td><div class="cell-main">${esc(a.name || '—')}</div></td>
        <td><span class="cell-mono truncate" style="max-width:520px" title="${esc(a.command || '')}">${esc(a.command || '—')}</span></td>
        <td><div class="flag-cell">${a.flagged ? autorunTags(a.reason) : '<span class="faint">—</span>'}</div></td>
      </tr>`;
    }).join('');
    wrap.innerHTML = `<div class="table-wrap"><table class="data"><thead><tr><th>Lokasi</th><th>Nama</th><th>Perintah</th><th style="text-align:right">Penanda</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }
  async function loadAutoruns(token, silent) {
    try {
      const d = await api('/api/autoruns');
      if (token !== state.token) return;
      state.autoruns.items = d.autoruns || [];
      renderAutoruns();
    } catch (e) {
      if (token !== state.token || silent) return;
      const wrap = $('#auto-table');
      if (wrap) wrap.innerHTML = emptyHTML('alert', 'Gagal memuat autorun', e.message);
    }
  }
  async function initAutoruns(token) {
    view.innerHTML = `
      <div class="page-head">
        <div><h2>Autorun &amp; persistensi</h2><p>Entri startup dari registry Run/RunOnce (HKCU, HKLM, WOW6432Node) dan folder Startup pengguna/umum. Entri ditandai bila menjalankan interpreter skrip, LOLBin, URL, atau berkas dari Temp/Public.</p></div>
        <div class="actions-row"><span class="tag" id="auto-sum">—</span><button class="btn ghost sm" id="auto-refresh">Muat ulang</button></div>
      </div>
      <div class="card flush"><div id="auto-table"><div class="loading">Memuat autorun…</div></div></div>`;
    $('#auto-refresh').addEventListener('click', () => loadAutoruns(token, false));
    await loadAutoruns(token, false);
    if (token !== state.token) return;
    addTimer(() => loadAutoruns(token, true), 8000);
  }

  // ---------- halaman: aturan & MITRE ----------
  function renderRules() {
    const R = state.rules;
    const sumEl = $('#rules-summary'), mitreEl = $('#rules-mitre'), listEl = $('#rules-list'), dirEl = $('#rules-dir');
    if (!sumEl || !mitreEl || !listEl) return;
    const mitre = R.mitre || { tactics: [], total_techniques: 0, total_rules: 0, total_alerts: 0 };
    const custom = R.items.filter((r) => !r.builtin).length;
    sumEl.innerHTML = `<span class="stat-chip"><b>${fmtNum(R.items.length)}</b>aturan</span><span class="stat-chip"><b>${fmtNum(R.items.length - custom)}</b>bawaan</span><span class="stat-chip"><b>${fmtNum(custom)}</b>kustom</span><span class="stat-chip"><b>${fmtNum(mitre.total_techniques)}</b>teknik MITRE</span><span class="stat-chip"><b>${fmtNum(mitre.total_alerts)}</b>alert terpicu</span>`;
    if (dirEl) dirEl.textContent = R.dir || '';
    const tactics = mitre.tactics || [];
    mitreEl.innerHTML = tactics.length ? `<div class="coverage-grid">${tactics.map((t) => `
      <div class="tactic-card">
        <div class="tactic-card-head"><b>${esc(t.tactic)}</b><span>${fmtNum(t.rules)} aturan · ${fmtNum(t.alerts)} alert</span></div>
        <div class="tech-list">${(t.techniques || []).map((tech) => `<div class="tech-chip" title="${esc((tech.titles || []).join(' • '))}"><span class="t-id">${esc(tech.mitre)}</span><span class="t-cnt"><b>${fmtNum(tech.rules)}</b> aturan${tech.alerts ? ` · <b>${fmtNum(tech.alerts)}</b> alert` : ''}</span></div>`).join('')}</div>
      </div>`).join('')}</div>` : emptyHTML('inbox', 'Belum ada cakupan MITRE', 'Aturan deteksi belum termuat.');
    listEl.innerHTML = R.items.length ? R.items.map((r) => `
      <article class="rule-card" data-sev="${esc(r.severity)}">
        <div class="rule-card-head">${pillSeverity(r.severity)}<span class="tag mono">${esc(r.id)}</span><span class="tag ${r.builtin ? 'slate' : 'green'}">${r.builtin ? 'Bawaan' : 'Kustom'}</span>${r.mitre ? `<span class="tag mono sky">${esc(r.mitre)}</span>` : ''}${r.tactic ? `<span class="tag">${esc(r.tactic)}</span>` : ''}</div>
        <h4>${esc(r.title)}</h4>
        ${r.description ? `<p class="rule-desc">${esc(r.description)}</p>` : ''}
        <div class="rule-cond"><b>event_type</b> ${esc(r.event_type || 'semua')}   ·   <b>condition</b> ${esc(r.condition || '—')}</div>
        ${(r.tags && r.tags.length) ? `<div class="rule-card-head" style="margin:9px 0 0">${r.tags.map((t) => `<span class="tag">#${esc(t)}</span>`).join('')}</div>` : ''}
      </article>`).join('') : emptyHTML('inbox', 'Belum ada aturan', 'Folder aturan kosong.');
  }

  async function loadRules(token, silent) {
    try {
      const [rulesData, mitreData] = await Promise.all([api('/api/rules'), api('/api/mitre')]);
      if (token !== state.token) return;
      state.rules.items = rulesData.rules || [];
      state.rules.dir = rulesData.rules_dir || '';
      state.rules.mitre = mitreData;
      renderRules();
    } catch (e) {
      if (token !== state.token || silent) return;
      const listEl = $('#rules-list');
      if (listEl) listEl.innerHTML = emptyHTML('alert', 'Gagal memuat aturan', e.message);
    }
  }

  async function initRules(token) {
    view.innerHTML = `
      <div class="page-head">
        <div><h2>Aturan deteksi &amp; MITRE ATT&amp;CK</h2><p>Mesin aturan YAML bergaya Sigma dengan seleksi field (contains, startswith, endswith, re, all) dan kondisi boolean. Letakkan aturan kustom di folder aturan lalu muat ulang tanpa restart.</p></div>
        <div class="actions-row"><span class="c-dim mono" id="rules-dir"></span><button class="btn ghost sm" id="rules-reload">Muat ulang aturan</button></div>
      </div>
      <div class="summary-chips" id="rules-summary"></div>
      <div class="card" style="margin-bottom:16px">
        <div class="card-head"><div><h3>Cakupan MITRE ATT&amp;CK</h3><div class="sub">Taktik dan teknik yang tercakup aturan aktif, beserta jumlah alert yang pernah terpicu</div></div><a class="link" href="/report" target="_blank" rel="noopener">Lihat di laporan →</a></div>
        <div id="rules-mitre"><div class="loading">Memuat cakupan…</div></div>
      </div>
      <div class="rule-list" id="rules-list"><div class="loading">Memuat aturan…</div></div>`;
    $('#rules-reload').addEventListener('click', async () => {
      const btn = $('#rules-reload');
      btn.disabled = true;
      btn.textContent = 'Memuat ulang…';
      try {
        const d = await api('/api/rules/reload', { method: 'POST' });
        toast('Aturan dimuat ulang', `${d.count} aturan valid termuat.`);
        await loadRules(token, false);
      } catch (e) {
        toast('Gagal memuat ulang aturan', e.message, 'error');
      } finally {
        btn.disabled = false;
        btn.textContent = 'Muat ulang aturan';
      }
    });
    await loadRules(token, false);
  }

  // ---------- halaman: pencarian IOC ----------
  const SEARCH_CHIPS = ['powershell', 'certutil', '127.0.0.1', 'schtasks', 'CurrentVersion\\Run', 'temp'];

  function searchHeroHTML() {
    return `<section class="card search-hero">
      <h2>Cari indikator di seluruh telemetri</h2>
      <p>Telusuri alamat IP, domain/URL, hash berkas (MD5/SHA-1/SHA-256), path berkas, nama proses, atau kata kunci bebas. Pencarian mencakup ringkasan dan seluruh isi data peristiwa maupun alert.</p>
      <form class="search-form" id="ioc-search-form" autocomplete="off">
        <div class="search-input-wrap">${ICON.search}<input id="ioc-q" class="control" type="search" maxlength="200" placeholder="mis. 127.0.0.1, powershell -enc, C:\\Users\\Public, schtasks…" aria-label="Kata kunci pencarian IOC"></div>
        <button class="btn primary lg" type="submit">Cari</button>
      </form>
      <div class="search-chips"><span class="lbl">Contoh cepat:</span>${SEARCH_CHIPS.map((c) => `<button type="button" class="chip-btn" data-chip="${esc(c)}">${esc(c)}</button>`).join('')}</div>
    </section>`;
  }

  function renderSearchIdle() {
    const box = $('#search-results');
    if (!box) return;
    box.innerHTML = `<div class="card mt-16">
      <div class="card-head"><div><h3>Tips pencarian</h3><div class="sub">Hasil dibagi menjadi alert yang pernah dipicu dan peristiwa mentah yang cocok</div></div></div>
      <div class="coverage-grid">
        <div class="tactic-card"><div class="tactic-card-head"><b>Kenali jenis indikator</b></div><p class="rule-desc">Alamat IPv4, hash hex 32/40/64 karakter, domain/URL, path, dan kata kunci dikenali otomatis. Label jenis tampil di ringkasan hasil.</p></div>
        <div class="tactic-card"><div class="tactic-card-head"><b>Cocokkan sebagian</b></div><p class="rule-desc">Pencarian tidak peka huruf besar/kecil dan mencocokkan potongan teks. Kata kunci seperti <span class="mono">-enc</span>, <span class="mono">CurrentVersion\\Run</span>, atau nama host dapat menemukan alert terkait.</p></div>
        <div class="tactic-card"><div class="tactic-card-head"><b>Tindak lanjuti</b></div><p class="rule-desc">Klik alert hasil pencarian untuk membuka panel detail, membaca data peristiwa mentah, lalu tandai statusnya. Klik peristiwa untuk membuka JSON lengkapnya.</p></div>
      </div>
    </div>`;
  }

  function searchSummaryHTML(d) {
    const kind = d.kind || 'kata kunci';
    const al = d.alerts || [], ev = d.events || [];
    return `<div class="result-summary">
      <span>Hasil untuk <b>“${esc(d.query || '')}”</b></span>
      <span class="tag sky">${esc(KIND_LABEL[kind] || kind)}</span>
      <span class="tag">${fmtNum(d.alerts_total || 0)} alert</span>
      <span class="tag">${fmtNum(d.events_total || 0)} peristiwa</span>
      ${(d.alerts_total || 0) > al.length || (d.events_total || 0) > ev.length ? `<span class="faint">menampilkan maks. ${fmtNum(d.limit || 40)} per kategori</span>` : ''}
    </div>`;
  }

  function alertResultHTML(a) {
    return `<div class="alert-result-card" role="button" tabindex="0" data-open-alert="${a.id}">
        <span class="sev-dot ${esc(a.severity)}"></span>
        <div style="min-width:0;flex:1">
          <div class="t">${esc(a.title)}</div>
          <div class="m"><span class="mono">${esc(a.rule_id)}</span> · ${fmtDateTime(a.time)} · ${esc(statusLabel(a.status))}${a.process ? ` · ${esc(a.process)}` : ''}</div>
          ${a.summary ? `<div class="m"><span class="faint">${esc(a.summary)}</span></div>` : ''}
        </div>
        <div class="row-end">${a.simulated ? '<span class="tag amber">Simulasi</span>' : ''}${a.mitre ? `<span class="tag mono sky">${esc(a.mitre)}</span>` : ''}${pillSeverity(a.severity)}</div>
      </div>`;
  }

  function renderSearchResults() {
    const box = $('#search-results');
    if (!box) return;
    const d = state.search.data;
    if (!d) { renderSearchIdle(); return; }
    const alerts = d.alerts || [], events = d.events || [];
    const alertsHTML = alerts.length
      ? alerts.map(alertResultHTML).join('')
      : emptyHTML('shield', 'Tidak ada alert yang cocok', 'Indikator ini belum pernah memicu aturan deteksi. Periksa hasil peristiwa mentah di bawah.', '<a class="btn ghost sm" href="#/rules">Lihat cakupan aturan</a>');
    const eventsHTML = events.length
      ? eventsTableHTML(events, state.search.expanded)
      : emptyHTML('inbox', 'Tidak ada peristiwa yang cocok', 'Coba kata kunci lain, misalnya nama proses, alamat IP, atau potongan command line.');
    box.innerHTML = `${searchSummaryHTML(d)}
      <div class="search-grid">
        <section class="card">
          <div class="card-head"><div><h3>Alert cocok</h3><div class="sub">${fmtNum(d.alerts_total || 0)} alert ditemukan · klik untuk membuka detail &amp; tindak lanjut</div></div><a class="link" href="#/alerts">Semua alert →</a></div>
          ${alertsHTML}
        </section>
        <section class="card flush">
          <div class="card-head"><div><h3>Peristiwa cocok</h3><div class="sub">${fmtNum(d.events_total || 0)} peristiwa ditemukan · klik baris untuk melihat JSON lengkap</div></div><a class="link" href="#/events">Semua peristiwa →</a></div>
          ${eventsHTML}
        </section>
      </div>`;
    bindAlertOpeners(box);
    bindEventToggles(box, state.search.expanded, renderSearchResults);
  }

  async function runSearch(token, q) {
    const box = $('#search-results');
    const input = $('#ioc-q');
    if (input) input.value = q;
    if (!q) {
      state.search.q = '';
      state.search.data = null;
      try { history.replaceState(null, '', '#/search'); } catch (e) { /* abaikan */ }
      renderSearchIdle();
      return;
    }
    state.search.q = q;
    state.search.expanded.clear();
    try { history.replaceState(null, '', '#/search?q=' + encodeURIComponent(q)); } catch (e) { /* abaikan */ }
    if (box) box.innerHTML = '<div class="loading">Mencari indikator di seluruh telemetri…</div>';
    try {
      const d = await api('/api/search?q=' + encodeURIComponent(q));
      if (token !== state.token) return;
      state.search.data = d;
      renderSearchResults();
    } catch (e) {
      if (token !== state.token) return;
      state.search.data = null;
      if (box) {
        box.innerHTML = `<div class="mt-16">${emptyHTML('alert', 'Pencarian gagal', e.message, '<button class="btn ghost sm" id="ioc-retry">Coba lagi</button>')}</div>`;
        const b = $('#ioc-retry');
        if (b) b.addEventListener('click', () => runSearch(token, state.search.q));
      }
    }
  }

  async function initSearch(token) {
    const deepQ = (hashQuery().get('q') || '').trim();
    if (deepQ) state.search.q = deepQ;
    view.innerHTML = `${searchHeroHTML()}<div id="search-results"></div>`;
    const form = $('#ioc-search-form'), input = $('#ioc-q');
    input.value = state.search.q || '';
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const q = input.value.trim();
      if (!q) { runSearch(token, ''); return; }
      runSearch(token, q);
    });
    $$('[data-chip]', view).forEach((b) => b.addEventListener('click', () => {
      input.value = b.dataset.chip;
      runSearch(token, b.dataset.chip);
    }));
    if (state.search.q) await runSearch(token, state.search.q);
    else renderSearchIdle();
  }

  function bindAlertOpeners(root) {
    $$('[data-open-alert]', root).forEach((el) => {
      el.addEventListener('click', () => openAlertDrawer(Number(el.dataset.openAlert)));
      if (el.getAttribute('role') === 'button') {
        el.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openAlertDrawer(Number(el.dataset.openAlert)); }
        });
      }
    });
  }

  // ---------- halaman: simulasi ----------
  function simBannerHTML(available) {
    if (available) {
      return `<div class="sim-banner">
        <div class="sim-ico">${ICON.flask}</div>
        <div>
          <h3>Latihan serangan jinak — aman dijalankan di PC sendiri</h3>
          <p>Setiap skenario meniru satu perilaku serangan nyata dalam skala kecil, lalu membersihkan artefaknya sendiri. Tujuannya menguji apakah kolektor, aturan YAML, korelasi insiden, dan pencarian IOC bekerja seperti seharusnya. Jalankan satu per satu, lalu buka halaman Alert atau Insiden untuk melihat hasilnya.</p>
        </div>
      </div>`;
    }
    return `<div class="sim-banner warn">
      <div class="sim-ico">${ICON.shieldAlert}</div>
      <div>
        <h3>Simulasi hanya tersedia pada mode all-in-one</h3>
        <p>Server ini sedang berjalan tanpa agen (<span class="mono">kawal server</span>), jadi skenario tidak dapat dijalankan dari sini. Hentikan server lalu jalankan <span class="mono">kawal</span> atau <span class="mono">kawal run</span> untuk mengaktifkan agen + simulasi, atau gunakan <span class="mono">kawal simulate &lt;id&gt;</span> pada mesin yang menjalankan mode all-in-one.</p>
      </div>
    </div>`;
  }

  function simCardHTML(s, idx, available) {
    const S = state.simulate;
    const running = !!S.running[s.id];
    const res = S.results[s.id] || null;
    const tech = String(s.technique || '');
    const parts = tech ? tech.split('·').map((x) => x.trim()).filter(Boolean) : [];
    const techTags = parts.map((p, i) => `<span class="tag ${i === 0 ? 'mono sky' : 'violet'}">${esc(p)}</span>`).join('');
    let resultHTML = '';
    if (res) {
      resultHTML = `<div class="sim-result ${res.ok ? '' : 'err'}">${esc(res.message || '')}${res.ok ? `<div class="sim-links"><a class="link" href="#/alerts">Lihat alert →</a><a class="link" href="#/timeline">Lihat insiden →</a><a class="link" href="#/search">Cari IOC →</a></div>` : ''}</div>`;
    }
    return `<article class="sim-card">
      <div class="sim-card-top"><span class="sim-num">SKENARIO ${pad2(idx + 1)}</span>${techTags ? `<div class="sim-tech">${techTags}</div>` : ''}</div>
      <h4>${esc(s.title)}</h4>
      <p class="sim-desc">${esc(s.description || '')}</p>
      ${resultHTML}
      <div class="sim-foot">
        <span class="sim-id">${esc(s.id)}</span>
        <button class="btn primary sm" data-run-sim="${esc(s.id)}" ${(!available || running) ? 'disabled' : ''}>${running ? 'Menjalankan…' : (available ? 'Jalankan simulasi' : 'Tidak tersedia')}</button>
      </div>
    </article>`;
  }

  function renderSimGrid() {
    const S = state.simulate;
    const root = $('#sim-root');
    if (!root) return;
    if (!S.infos.length) {
      root.innerHTML = emptyHTML('flask', 'Tidak ada skenario simulasi', 'Daftar skenario tidak tersedia pada server ini.');
      return;
    }
    root.innerHTML = `<div class="sim-grid">${S.infos.map((s, i) => simCardHTML(s, i, S.available)).join('')}</div>
      <div class="card mt-16">
        <div class="card-head"><div><h3>Alur pengujian yang disarankan</h3><div class="sub">Tiga langkah singkat untuk memverifikasi rantai deteksi</div></div></div>
        <div class="coverage-grid">
          <div class="tactic-card"><div class="tactic-card-head"><b>1 · Jalankan skenario</b></div><p class="rule-desc">Klik <i>Jalankan simulasi</i> pada salah satu kartu. Agen akan menangkap proses, koneksi, autorun, atau perubahan berkas yang ditimbulkan.</p></div>
          <div class="tactic-card"><div class="tactic-card-head"><b>2 · Periksa alert &amp; insiden</b></div><p class="rule-desc">Aturan YAML mencocokkan peristiwa dan menghasilkan alert. Alert dari proses yang sama atau berdekatan waktu digabung menjadi satu insiden di halaman Insiden.</p></div>
          <div class="tactic-card"><div class="tactic-card-head"><b>3 · Tindak lanjuti</b></div><p class="rule-desc">Buka alert untuk membaca data mentah, tandai <i>ditangani</i>, <i>false positive</i>, atau <i>selesai</i> beserta catatan analis. Ekspor ringkasannya lewat tombol Ekspor laporan.</p></div>
        </div>
      </div>`;
    $$('[data-run-sim]', root).forEach((b) => b.addEventListener('click', () => runSimulation(state.token, b.dataset.runSim)));
  }

  function renderSimPage() {
    const banner = $('#sim-banner');
    if (banner) banner.innerHTML = simBannerHTML(state.simulate.available);
    renderSimGrid();
  }

  async function runSimulation(token, id) {
    const S = state.simulate;
    if (!S.available || S.running[id]) return;
    const info = S.infos.find((x) => x.id === id);
    S.running[id] = true;
    delete S.results[id];
    if (token === state.token) renderSimGrid();
    try {
      const d = await api('/api/simulate', { method: 'POST', body: { id } });
      S.results[id] = { ok: true, message: d.message || 'Simulasi dimulai. Pantau alert dalam beberapa detik.' };
      toast('Simulasi dimulai', info ? info.title : id);
      [2600, 6500].forEach((ms) => setTimeout(() => {
        if (token === state.token) refreshHealth();
      }, ms));
    } catch (e) {
      S.results[id] = { ok: false, message: e.message };
      toast('Gagal menjalankan simulasi', e.message, 'error');
    } finally {
      delete S.running[id];
      if (token === state.token && state.page === 'simulate') renderSimGrid();
    }
  }

  async function loadSimulations(token) {
    try {
      const d = await api('/api/simulations');
      if (token !== state.token) return;
      state.simulate.infos = d.simulations || [];
      state.simulate.available = !!d.available;
      renderSimPage();
    } catch (e) {
      if (token !== state.token) return;
      const root = $('#sim-root');
      if (root) {
        root.innerHTML = emptyHTML('alert', 'Gagal memuat skenario simulasi', e.message, '<button class="btn ghost sm" id="sim-retry">Coba lagi</button>');
        const b = $('#sim-retry');
        if (b) b.addEventListener('click', () => loadSimulations(token));
      }
    }
  }

  async function initSimulate(token) {
    view.innerHTML = `
      <div class="page-head">
        <div><h2>Simulasi serangan jinak</h2><p>Uji rantai deteksi Kawal dari ujung ke ujung: perilaku serangan terkendali → peristiwa → alert → insiden → laporan. Semua artefak dibersihkan otomatis.</p></div>
        <div class="actions-row"><a class="btn ghost sm" href="#/alerts">Lihat alert</a><a class="btn ghost sm" href="#/timeline">Lihat insiden</a></div>
      </div>
      <div id="sim-banner"></div>
      <div id="sim-root"><div class="loading">Memuat skenario simulasi…</div></div>`;
    await loadSimulations(token);
  }

  // ---------- registri halaman & inisialisasi ----------
  const PAGES = {
    overview:    { title: 'Ikhtisar',          sub: 'Ringkasan keamanan & aktivitas agen', init: initOverview },
    alerts:      { title: 'Alert',             sub: 'Temuan aturan deteksi & tindak lanjut analis', init: initAlerts },
    timeline:    { title: 'Insiden',           sub: 'Korelasi alert menjadi kronologi serangan', init: initTimeline },
    events:      { title: 'Peristiwa',         sub: 'Telemetri mentah dari kolektor agen', init: initEvents },
    processes:   { title: 'Proses',            sub: 'Proses berjalan & command line di mesin ini', init: initProcesses },
    connections: { title: 'Koneksi',           sub: 'Koneksi TCP dan port mendengarkan', init: initConnections },
    autoruns:    { title: 'Autorun',           sub: 'Mekanisme persistensi startup Windows', init: initAutoruns },
    rules:       { title: 'Aturan & MITRE',    sub: 'Aturan deteksi YAML dan cakupan MITRE ATT&CK', init: initRules },
    search:      { title: 'Pencarian IOC',     sub: 'Cari indikator di seluruh alert dan peristiwa', init: initSearch },
    simulate:    { title: 'Simulasi',          sub: 'Latihan serangan jinak untuk menguji deteksi', init: initSimulate },
  };

  function initApp() {
    const sb = $('#sidebar'), bd = $('#sidebar-backdrop'), menuBtn = $('#menu-btn');
    const openSidebar = () => { if (sb) sb.classList.add('open'); if (bd) bd.classList.add('show'); };
    if (menuBtn) menuBtn.addEventListener('click', () => {
      if (sb && sb.classList.contains('open')) closeSidebar(); else openSidebar();
    });
    if (bd) bd.addEventListener('click', closeSidebar);
    $$('.nav-item').forEach((a) => a.addEventListener('click', closeSidebar));
    document.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      if (state.drawerAlertId != null) closeDrawer();
      else closeSidebar();
    });
    window.addEventListener('hashchange', route);
    route();
    refreshHealth();
    setInterval(refreshHealth, 8000);
  }

  initApp();
})();
