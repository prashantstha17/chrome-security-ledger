/* ==========================================================================
   Chrome Security Ledger — application
   Static, dependency-light: d3-hierarchy (vendored) + vanilla DOM.
   Data: data/bugs-lite.json (columnar), data/releases.json, data/meta.json
   ========================================================================== */
(() => {
  'use strict';

  // ── Constants & state ────────────────────────────────────────────────
  const SEV_ORDER = ['Critical', 'High', 'Medium', 'Low'];
  const SEV_RANK = { Critical: 4, High: 3, Medium: 2, Low: 1 };
  const SEV_FILL = { Critical: '#8f1d1d', High: '#c2410c', Medium: '#b07d12', Low: '#4c7a6b', None: '#a7a39a' };
  const SEV_FILL_DARK = { Critical: '#e06060', High: '#e97a45', Medium: '#d9ac3e', Low: '#7fb5a3', None: '#6d6e6d' };
  let FIELDS = [];
  let F = {};
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  const state = {
    bugs: [],
    byCve: new Map(),
    releases: [],
    releaseById: new Map(),
    meta: null,
    view: 'overview',
    lens: 'type',
    orbNode: null,           // current d3 hierarchy node
    orbRoot: null,
    orbLayouts: new Map(),   // lens -> hierarchy
    orbApplied: {},          // select filters currently owned by the circle
    selectedCve: null,
    hoverCve: null,
    // filters
    f: {
      q: '',
      scope: 'browser',
      severity: '',
      bug_type: '',
      bug_family: '',
      finder: '',
      finder_org: '',
      component: '',
      reward: '',          // '', 'paid', 'tbd', 'na', 'ge:1000', ...
      month: '',
      from: '',
      to: '',
      exploit: false,
      paidOnly: false,
    },
    sort: { key: 'reward_usd', dir: 'desc' },
    groupBy: '',
    page: 1,
    pageSize: 100,
    leaderMode: 'type',
    releases: { onlySecurity: true, channel: '', platform: '' },
    theme: 'light',
    // Live-check / local-only storage
    today: { date: null, checkedAt: null, newCves: [], freshCves: [], status: 'idle', message: '' },
    // Home-time-range: the Atlas opens on the last 6 months by default.
    rangeKey: '6m',
    rangeDirty: false,
  };
  const DEFAULT_RANGE = '6m';
  const RANGE_MONTHS = { '1m': 1, '3m': 3, '6m': 6, '12m': 12, '24m': 24 };
  const DATA_LAST_DATE = () => {
    let last = state.meta?.range?.last_release || new Date().toISOString().slice(0, 10);
    for (const b of state.today.liveBugs || []) {
      if (b && b.first_release_date && b.first_release_date > last) last = b.first_release_date;
    }
    return last;
  };

  const STORAGE_KEYS = {
    seen: 'csl-seen-cves',
    lastCheck: 'csl-last-check',
    newCves: 'csl-new-cves',
    fresh: 'csl-fresh-cves',
  };
  const FEED_API = 'https://chromereleases.googleblog.com/feeds/posts/default';
  const CVE_RX = /CVE-\d{4}-\d+/g;

  // ── Small utilities ──────────────────────────────────────────────────
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmtInt = (n) => (n == null ? '—' : Number(n).toLocaleString('en-US'));
  const fmtUsd = (n) => (n == null ? '—' : '$' + Number(n).toLocaleString('en-US', { maximumFractionDigits: 0 }));
  const fmtDate = (d) => (d ? d : '—');
  const monthKey = (d) => (d ? d.slice(0, 7) : '');
  const monthLabel = (key) => {
    if (!key) return '—';
    const [y, m] = key.split('-');
    return `${MONTHS[Number(m) - 1]} ${y.slice(2)}`;
  };
  const monthLong = (key) => {
    if (!key) return '—';
    const [y, m] = key.split('-');
    return `${['January','February','March','April','May','June','July','August','September','October','November','December'][Number(m) - 1]} ${y}`;
  };
  const debounce = (fn, ms = 120) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
  const colorForSev = (sev) => (isDark() ? SEV_FILL_DARK : SEV_FILL)[sev || 'None'];
  const isDark = () => document.documentElement.dataset.theme === 'dark';
  const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

  function toast(msg) {
    const el = $('#toast');
    el.textContent = msg;
    el.classList.add('is-show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove('is-show'), 2200);
  }

  // ── Local live-check (client-side only, never touches the repo) ──────
  // The static dataset is refreshed by CI. A visitor can still ask this
  // browser to check the public Chrome Releases feed for anything newer than
  // the committed data. Results are stored only in localStorage (falling back
  // to sessionStorage / memory) and merged into the current view locally.
  function storeGet(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      if (raw != null) return JSON.parse(raw);
    } catch {}
    try {
      const raw = sessionStorage.getItem(key);
      if (raw != null) return JSON.parse(raw);
    } catch {}
    return fallback;
  }
  function storeSet(key, value) {
    const raw = JSON.stringify(value);
    try { localStorage.setItem(key, raw); return; } catch {}
    try { sessionStorage.setItem(key, raw); } catch {}
  }
  function storeRemove(key) {
    try { localStorage.removeItem(key); } catch {}
    try { sessionStorage.removeItem(key); } catch {}
  }

  function loadTodayState() {
    const t = state.today;
    t.checkAt = storeGet(STORAGE_KEYS.lastCheck, null);
    t.liveBugs = storeGet('csl-live-bugs', []);
    if (!Array.isArray(t.liveBugs)) t.liveBugs = [];
    t.freshCves = storeGet(STORAGE_KEYS.fresh, []);
    if (!Array.isArray(t.freshCves)) t.freshCves = [];
    t.seenCves = storeGet(STORAGE_KEYS.seen, null);
    if (!Array.isArray(t.seenCves)) t.seenCves = null;
    t.todayPosts = storeGet('csl-today-posts', []);
    t.freshSet = t.freshCves.length ? new Set(t.freshCves) : null;
  }
  function saveTodayState() {
    const t = state.today;
    storeSet(STORAGE_KEYS.lastCheck, t.checkAt || null);
    storeSet(STORAGE_KEYS.fresh, t.freshCves || []);
    storeSet('csl-live-bugs', t.liveBugs || []);
    storeSet('csl-today-posts', t.todayPosts || []);
    if (t.seenCves) storeSet(STORAGE_KEYS.seen, t.seenCves);
  }

  function bugSearchString(b) {
    return [b.cve, b.bug_id, b.bug_type, b.component, b.finder, b.finder_org, b.desc, b.reward_raw]
      .filter(Boolean).join(' ').toLowerCase();
  }

  function normalizeLiveBug(raw) {
    const b = raw;
    b.cve_year = b.cve_year || Number((b.cve || '').split('-')[1]) || 0;
    b.scope = b.scope || 'browser';
    b.bug_family = b.bug_family || liveBugFamily(b.bug_type);
    b.severity = b.severity || null;
    b.bug_id = b.bug_id || null;
    b.component = b.component || null;
    b.desc = b.desc || '';
    b.finder = b.finder || null;
    b.finder_org = b.finder_org || null;
    b.finder_note = b.finder_note || null;
    b.reported_date = b.reported_date || null;
    b.reward_state = b.reward_state || 'unknown';
    b.reward_usd = b.reward_usd == null ? null : Number(b.reward_usd);
    b.reward_raw = b.reward_raw || null;
    b.exploit_wild = !!b.exploit_wild;
    b.first_release_id = 0;
    b.first_release_date = b.first_release_date || '';
    b.last_release_date = b.last_release_date || b.first_release_date;
    b.appearances = Array.isArray(b.appearances) ? b.appearances : [];
    b.appearances_count = b.appearances.length || 1;
    b.issue_url = b.bug_id ? `https://issues.chromium.org/issues/${b.bug_id}` : null;
    b.nvd_url = `https://nvd.nist.gov/vuln/detail/${b.cve}`;
    b.source_url = b.source_url || '';
    b._live = true;
    b._month = (b.first_release_date || '').slice(0, 7);
    b._q = bugSearchString(b);
    b._finderDisplay = b.finder || '—';
    b._orgDisplay = b.finder_org || '';
    return b;
  }

  function liveBugFamily(t) {
    const l = (t || '').toLowerCase();
    if (/(use after free|buffer overflow|out of bounds|type confusion|integer overflow|uninitialized|memory corruption|race|bad cast|off-by-one)/.test(l)) return 'Memory & concurrency';
    if (/(authorization|policy|privilege|bypass|origin|security ui|ui misrepresentation)/.test(l)) return 'Access & policy';
    if (/(validation|input|injection|encoding|crypto|certificate)/.test(l)) return 'Input & crypto';
    if (/(information leak|disclosure|side-channel|observable)/.test(l)) return 'Disclosure';
    if (t) return 'Logic & implementation';
    return 'Unclassified';
  }

  function mergeLiveBugs() {
    const live = state.today.liveBugs || [];
    if (!live.length) return 0;
    let added = 0;
    for (const raw of live) {
      if (!raw || !raw.cve || state.byCve.has(raw.cve)) continue;
      const b = normalizeLiveBug({ ...raw });
      state.bugs.unshift(b);
      state.byCve.set(b.cve, b);
      added++;
    }
    if (added) {
      // ensure stable ordering by first release desc for default inserts
      state.bugs.sort((a, b) => (a.first_release_date < b.first_release_date ? 1 : a.first_release_date > b.first_release_date ? -1 : a.cve < b.cve ? -1 : 1));
    }
    return added;
  }

  function clearLiveState() {
    const t = state.today;
    t.liveBugs = [];
    t.freshCves = [];
    t.freshSet = null;
    t.seenCves = null;
    t.checkAt = null;
    t.todayPosts = [];
    storeRemove('csl-live-bugs'); storeRemove('csl-fresh-cves'); storeRemove('csl-last-check'); storeRemove('csl-today-posts'); storeRemove('csl-seen-cves');
    // Remove injected live rows from the in-memory view.
    state.bugs = state.bugs.filter((b) => !b._live);
    state.byCve = new Map(state.bugs.map((b) => [b.cve, b]));
    if (['6m', '12m', '24m', 'today'].includes(state.rangeKey) && !state.rangeDirty) {
      const b = rangeBounds(state.rangeKey); state.f.from = b.from; state.f.to = b.to;
    }
    buildFilterOptions(); syncFilterControls(); rebuildOrb(); updateChrome(); renderAll(); refreshFreshBar();
    toast('Cleared local additions (static data unchanged)');
  }

  let jsonpSeq = 0;
  function loadFeedJsonp(maxResults = 50, startIndex = 1) {
    return new Promise((resolve, reject) => {
      const cb = '__cslFeedCb' + (++jsonpSeq);
      const script = document.createElement('script');
      let done = false;
      const cleanup = () => {
        try { delete window[cb]; } catch { window[cb] = undefined; }
        script.remove();
        clearTimeout(timer);
      };
      const timer = setTimeout(() => { if (!done) { done = true; cleanup(); reject(new Error('Request timed out')); } }, 20000);
      window[cb] = (data) => { if (done) return; done = true; cleanup(); resolve(data); };
      script.onerror = () => { if (done) return; done = true; cleanup(); reject(new Error('Could not reach Chrome Releases feed')); };
      script.src = `${FEED_API}?alt=json-in-script&max-results=${maxResults}&start-index=${startIndex}&callback=${cb}`;
      document.head.appendChild(script);
    });
  }

  function livePostText(content) {
    // The feed's HTML carries inline style attributes from Blogger. Parsing it
    // with DOMParser inherits this page's CSP and logs style-src-attr
    // violations even though the document is inert, so strip presentation
    // attributes before parsing (we only need the text).
    const cleaned = (content || '')
      .replace(/<style[^>]*>[\s\S]*?<\/style>/gi, ' ')
      .replace(/\sstyle\s*=\s*("[^"]*"|'[^']*')/gi, '')
      .replace(/\son[a-z]+\s*=\s*("[^"]*"|'[^']*')/gi, '');
    const doc = new DOMParser().parseFromString(cleaned, 'text/html');
    doc.querySelectorAll('br').forEach((br) => br.replaceWith('\n'));
    doc.querySelectorAll('p,div,li,tr,h1,h2,h3,h4').forEach((el) => el.append('\n'));
    return (doc.body.textContent || '').replace(/\u00a0/g, ' ').split('\n')
      .map((x) => x.replace(/[ \t\r\f\v]+/g, ' ').trim()).filter(Boolean).join('\n');
  }

  function liveNormReward(raw) {
    if (!raw) return [null, null, 'unknown'];
    const r = String(raw).replace(/\s+/g, '').replace(/each$/i, '').toUpperCase();
    if (r === 'N/A' || r === 'NA') return ['N/A', null, 'na'];
    if (r === 'TBD' || r === 'TBA' || r === '$TBD' || r === '$TBA') return ['TBD', null, 'tbd'];
    const m = /^\$([0-9][0-9,]*(?:\.[0-9]+)?)$/.exec(r);
    if (m) { const val = Number(m[1].replace(/,/g, '')); return [`$${val.toLocaleString('en-US', { maximumFractionDigits: 0 })}`, val, 'paid']; }
    return [raw, null, 'unknown'];
  }

  // Lightweight modern-bulletin parser for live feed entries. It only needs
  // to extract the same core fields the static builder produces.
  function parseLivePost(entry) {
    const content = (entry.content && entry.content.$t) || '';
    const text = livePostText(content);
    if (!/CVE-\d{4}-\d+/.test(text)) return { cves: [], text };
    const date = ((entry.published && entry.published.$t) || '').slice(0, 10);
    const title = (entry.title && entry.title.$t) || '';
    const url = (entry.link || []).find((l) => l.rel === 'alternate')?.href || '';
    const tl = title.toLowerCase();
    let channel = 'Other';
    if (/long term support|\blts\b/.test(tl)) channel = 'LTS';
    else if (/extended stable/.test(tl)) channel = 'Extended Stable';
    else if (/stable/.test(tl)) channel = 'Stable';
    else if (/beta/.test(tl)) channel = 'Beta';
    else if (/dev/.test(tl)) channel = 'Dev';
    let platform = 'Other';
    if (/chromeos|chrome os/.test(tl)) platform = 'ChromeOS';
    else if (/desktop/.test(tl)) platform = 'Desktop';
    else if (/android/.test(tl)) platform = 'Android';
    else if (/ios/.test(tl)) platform = 'iOS';
    const cveRe = /CVE-\d{4}-\d+/g;
    const ms = Array.from(text.matchAll(cveRe));
    const out = [];
    for (let i = 0; i < ms.length; i++) {
      const m = ms[i];
      const cve = m[0];
      const start = m.index;
      const end = start + cve.length;
      const prevEnd = i > 0 ? ms[i - 1].index + ms[i - 1][0].length : 0;
      const pre = text.slice(Math.max(prevEnd, start - 500), start);
      const nextStart = i + 1 < ms.length ? ms[i + 1].index : text.length;
      let suf = text.slice(end, Math.min(nextStart, end + 700));
      const cutMarkers = ['\nWe would also like', '\nMany of our security', '\nInterested in switching', '\nGoogle is aware that an exploit', '\nIf you have devices', '\nPlease see the', '\nAnd also:'];
      let cut = suf.length;
      for (const mk of cutMarkers) { const p = suf.indexOf(mk); if (p >= 0) cut = Math.min(cut, p); }
      suf = suf.slice(0, cut);
      // skip reference list entries inside "And also:"
      const andAlso = text.indexOf('And also:');
      if (andAlso >= 0 && start > andAlso) continue;
      const rewardM = Array.from(pre.matchAll(/\[\s*(\$[0-9][0-9,]*(?:\.[0-9]+)?(?:\s*each)?|\$TBD|\$TBA|N\/?A|TBD|TBA)\s*\]/gi));
      const rewardRawIn = rewardM.length ? rewardM[rewardM.length - 1][1] : null;
      const bidM = Array.from(pre.matchAll(/\[\s*(\d{4,12})\s*\]/g));
      const bugId = bidM.length ? bidM[bidM.length - 1][1] : null;
      const sevM = Array.from(pre.matchAll(/\b(Critical|High|Medium|Moderate|Low)\b/g));
      const severity = sevM.length ? (sevM[sevM.length - 1][1] === 'Moderate' ? 'Medium' : sevM[sevM.length - 1][1]) : null;
      const firstLine = (suf.split('\n')[0] || '').trim().replace(/^:\s*/, '');
      let descPart = firstLine;
      let reporter = null;
      let reportedDate = null;
      const repM = /Reported by\s+(.*?)\s+on\s+(\d{4}-\d{2}-\d{2})/.exec(descPart);
      if (repM) {
        reporter = repM[1].trim().replace(/^\[|\]$/g, '').trim() || null;
        reportedDate = repM[2];
        descPart = descPart.slice(0, repM.index).trim();
      } else {
        const dm = /\s+on\s+(\d{4}-\d{2}-\d{2})\s*$/.exec(descPart);
        if (dm) { reportedDate = dm[1]; descPart = descPart.slice(0, dm.index).trim(); }
      }
      descPart = descPart.replace(/\s+/g, ' ').replace(/^:\s*/, '').replace(/[ .;]+$/, '');
      if (/^\[/.test(descPart) || /^Google is aware/.test(descPart)) descPart = '';
      let bugType = null, component = null;
      if (descPart) {
        const dm = /^(.*)\s+in\s+([^]+)$/.exec(descPart);
        if (dm && dm[1].length <= 70) { bugType = dm[1].trim(); component = dm[2].trim().replace(/[ .;:]+$/, ''); }
        else bugType = descPart;
      }
      const btAlias = { 'use-after-free': 'Use after free', 'use after free': 'Use after free', 'type confusion': 'Type confusion', 'race': 'Race condition', 'race condition': 'Race condition', 'out-of-bounds read': 'Out of bounds read', 'out of bounds read': 'Out of bounds read', 'out-of-bounds write': 'Out of bounds write', 'out of bounds write': 'Out of bounds write', 'buffer overflow': 'Buffer overflow', 'integer overflow': 'Integer overflow', 'use of uninitialized variable': 'Use of uninitialized variable', 'insufficient validation of untrusted input': 'Insufficient validation of untrusted input', 'incorrect authorization': 'Incorrect authorization', 'missing authorization': 'Missing authorization', 'insufficient policy enforcement': 'Insufficient policy enforcement', 'inappropriate implementation': 'Inappropriate implementation', 'improper input validation': 'Improper input validation', 'information leak': 'Information leak', 'side-channel information leakage': 'Side-channel information leakage', 'uninitialized resource': 'Uninitialized resource', 'incorrect security ui': 'Incorrect security UI', 'ui misrepresentation': 'UI misrepresentation' };
      if (bugType) { const k = bugType.toLowerCase(); bugType = btAlias[k] || bugType; if (bugType.length < 4) bugType = descPart; }
      let finder = reporter, finderOrg = null, finderNote = null;
      if (reporter) {
        let r = reporter.replace(/\s+for reporting.*$/i, '').trim();
        const assisted = /^(.*?),\s*assisted by\s+(.+)$/i.exec(r);
        if (assisted) { r = assisted[1].trim(); finderNote = 'assisted by ' + assisted[2].trim(); }
        const foundBy = /^(?:Found by|Identified by)\s+(.+?)(?:\s+and triaged by\s+(.+))?$/i.exec(r);
        if (foundBy) { r = foundBy[1].trim(); if (foundBy[2]) finderNote = 'triaged by ' + foundBy[2].trim(); }
        const aff = /^(.*?)\s+(?:from|at|of)\s+(.+)$/i.exec(r);
        if (aff && /(?:Security|Lab|University|Team|Google|Anthropic|Microsoft|Tencent|Research|Institute|Intern|depthfirst|VinFast|OpenAI|Mozilla|Meta|Apple|Palo Alto|STAR Labs|KAIST|Seoul|HexHive|XBOW|VRI|Neonix|KunLun|Amber|SYZD|DEVCORE|VNG|Vulcan|Qihoo|Kaspersky|Huawei|Cisco|NVIDIA|Qualcomm|Samsung|Sony|NEC|Fujitsu|Hitachi|MIT|CMU|Purdue|Georgia|ETH|EPFL)/i.test(aff[2])) { finder = aff[1].trim(); finderOrg = aff[2].trim(); } else finder = r;
        if (finder && /^google$/i.test(finder)) finderOrg = finderOrg || 'Google';
      }
      const [rewardRaw, rewardUsd, rewardState] = liveNormReward(rewardRawIn);
      const exploitWild = new RegExp(`exploit for\\s+${cve}\\s+exists in the wild`, 'i').test(text.replace(/\s+/g, ' '));
      const flat = (s) => (s ? s.replace(/\s+/g, ' ').trim() : s);
      out.push({
        cve, cve_year: Number((cve.split('-')[1]) || 0), bug_id: bugId, severity, scope: 'browser',
        bug_type: bugType, component, desc: descPart, finder, finder_org: finderOrg, finder_note: finderNote,
        reported_date: reportedDate, reward_state: rewardState, reward_usd: rewardUsd, reward_raw: rewardRaw,
        exploit_wild: exploitWild, first_release_date: date, last_release_date: date,
        appearances: [{ release_id: 0, date, channel, platform, severity, reward_raw: rewardRaw, reward_state: rewardState, reward_usd: rewardUsd, reported_date: reportedDate }],
        source_url: url, _live: true, _postTitle: title,
      });
    }
    return { cves: out, text, date, title, url, channel, platform };
  }

  async function checkToday() {
    const btn = $('#checkToday');
    const label = $('#checkTodayText');
    if (btn.disabled) return;
    btn.disabled = true;
    btn.classList.add('is-loading');
    label.textContent = 'Checking…';
    state.today.status = 'loading';
    try {
      const data = await loadFeedJsonp(50, 1);
      const entries = (data.feed && data.feed.entry) || [];
      const today = new Date().toISOString().slice(0, 10);
      const knownStatic = new Set(state.bugs.filter((b) => !b._live).map((b) => b.cve));
      const found = new Map();
      const todayPosts = [];
      let okayPosts = 0;
      for (const entry of entries) {
        const date = ((entry.published && entry.published.$t) || '').slice(0, 10);
        const parsed = parseLivePost(entry);
        if (date === today) {
          todayPosts.push({ date, title: parsed.title, url: parsed.url, cves: parsed.cves.map((c) => c.cve), noCve: !parsed.cves.length });
        }
        if (parsed.cves.length) okayPosts++;
        for (const b of parsed.cves) {
          if (!found.has(b.cve)) found.set(b.cve, b);
        }
      }
      // liveBugs stored locally: keep old ones plus anything new from the feed
      const stored = new Map((state.today.liveBugs || []).map((b) => [b.cve, b]));
      let newlyStored = 0;
      for (const [cve, b] of found) {
        if (knownStatic.has(cve)) continue;
        if (!stored.has(cve)) { stored.set(cve, b); newlyStored++; }
        else {
          // refresh fields with newer feed content, keeping the newest bulletin link
          const prev = stored.get(cve);
          if ((b.first_release_date || '') >= (prev.first_release_date || '')) stored.set(cve, b);
        }
      }
      state.today.liveBugs = Array.from(stored.values());
      // "seen" tracking: fresh = live CVEs never seen by a previous check
      const seen = new Set(state.today.seenCves || []);
      const fresh = Array.from(stored.keys()).filter((cve) => !seen.has(cve));
      // On the very first check, treat CVEs published after the static data's
      // newest release (or today) as fresh; older live items were already seen.
      const staticLast = state.meta?.range?.last_release || '';
      let freshFinal;
      if (!state.today.seenCves) {
        freshFinal = Array.from(stored.values()).filter((b) => (b.first_release_date || '') > staticLast).map((b) => b.cve);
      } else {
        freshFinal = fresh;
      }
      for (const cve of found.keys()) seen.add(cve);
      if (!state.today.seenCves) {
        // mark all existing non-new live CVEs as seen already
        for (const cve of stored.keys()) seen.add(cve);
        for (const cve of freshFinal) seen.delete(cve);
      }
      state.today.seenCves = Array.from(seen);
      state.today.freshCves = freshFinal;
      state.today.freshSet = freshFinal.length ? new Set(freshFinal) : null;
      state.today.todayPosts = todayPosts;
      state.today.checkAt = new Date().toISOString();
      state.today.status = 'done';
      state.today.newlyStored = newlyStored;
      // Persist all live items + state locally (localStorage, sessionStorage fallback)
      saveTodayState();
      mergeLiveBugs();
      // Relative presets (default 6m/12m/24m) are anchored to the newest data;
      // widen them when a live check brings in a newer date.
      if (['6m', '12m', '24m', 'today'].includes(state.rangeKey) && !state.rangeDirty) {
        const b = rangeBounds(state.rangeKey);
        state.f.from = b.from; state.f.to = b.to;
      } else if (state.rangeKey === 'today') {
        const b = rangeBounds('today'); state.f.from = b.from; state.f.to = b.to;
      }
      buildFilterOptions(); syncFilterControls(); rebuildOrb(); updateChrome(); refreshFreshBar(); renderAll();
      const freshText = freshFinal.length ? `${freshFinal.length} new finding${freshFinal.length === 1 ? '' : 's'} since last check` : 'no new findings since last check';
      const todayText = todayPosts.length
        ? (todayPosts.some((p) => p.cves.length) ? `${todayPosts.length} post${todayPosts.length === 1 ? '' : 's'} today with new CVEs` : `${todayPosts.length} post${todayPosts.length === 1 ? '' : 's'} today, no CVEs`)
        : 'no post today';
      toast(`Checked live feed · ${todayText} · ${freshText}`);
    } catch (err) {
      state.today.status = 'error';
      state.today.message = err.message || String(err);
      toast(`Live check failed: ${state.today.message}`);
      refreshFreshBar();
    } finally {
      btn.disabled = false;
      btn.classList.remove('is-loading');
      label.textContent = state.today.freshCves.length ? 'Check for new' : 'Check for new';
      refreshFreshBar();
    }
  }

  function refreshFreshBar() {
    const bar = $('#freshBar');
    if (!bar) return;
    const t = state.today;
    const badge = $('#newBadge');
    const freshN = (t.freshCves || []).length;
    if (badge) { badge.hidden = freshN === 0; badge.textContent = String(freshN); }
    const liveN = (t.liveBugs || []).length;
    if (!t.checkAt && !liveN) { bar.hidden = true; return; }
    bar.hidden = false;
    const checked = t.checkAt ? new Date(t.checkAt) : null;
    const checkedLabel = checked ? checked.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
    const parts = [];
    if (t.status === 'error') parts.push(`Live check failed (${esc(t.message || 'network error')})`);
    else {
      parts.push(`Checked ${checked ? checked.toLocaleDateString() + ' ' + checkedLabel : '—'} (local only)`);
      if (liveN) parts.push(`${liveN} live finding${liveN === 1 ? '' : 's'} not yet in the static data — stored in this browser only`);
      else parts.push('no findings newer than the static data');
      const todayPosts = t.todayPosts || [];
      if (todayPosts.length) {
        const withCve = todayPosts.filter((p) => (p.cves || []).length).length;
        parts.push(`today: ${todayPosts.length} post${todayPosts.length === 1 ? '' : 's'}${withCve ? ` (${withCve} with CVEs)` : ' (no CVEs)'}`);
      } else parts.push('no post today');
      if (freshN) parts.push(`${freshN} new since previous check`);
    }
    $('#freshText').textContent = parts.join(' · ');
    const viewBtn = $('#freshView');
    viewBtn.hidden = freshN === 0;
    if (freshN) viewBtn.textContent = `View ${freshN} new finding${freshN === 1 ? '' : 's'} →`;
    // local additions section in Data tab
    const local = $('#localState');
    if (local) {
      local.innerHTML = liveN
        ? `<p><strong>${liveN}</strong> live finding${liveN === 1 ? '' : 's'} were added in this browser from the live feed and are not in the shared static files.</p><button class="btn btn--ghost" type="button" id="clearLocal">Clear local additions</button>`
        : `<p class="ins-note">No local additions. Use <strong>Check for new</strong> in the header to query the live Chrome Releases feed; results stay in this browser's localStorage and never modify the repository.</p>`;
      const clr = $('#clearLocal');
      if (clr) clr.addEventListener('click', clearLiveState);
    }
  }

  // ── Data load & normalization ────────────────────────────────────────
  async function loadData() {
    const [meta, lite, releases] = await Promise.all([
      fetch('data/meta.json').then((r) => { if (!r.ok) throw new Error('meta'); return r.json(); }),
      fetch('data/bugs-lite.json').then((r) => { if (!r.ok) throw new Error('bugs'); return r.json(); }),
      fetch('data/releases.json').then((r) => { if (!r.ok) throw new Error('releases'); return r.json(); }),
    ]);
    FIELDS = lite.fields;
    F = Object.fromEntries(FIELDS.map((name, i) => [name, i]));
    state.meta = meta;
    state.releases = releases;
    state.releaseById = new Map(releases.map((r) => [r.id, r]));

    // Expand columnar rows into objects. Keep appearances compact.
    const rows = lite.rows;
    const bugs = new Array(rows.length);
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i];
      const b = {
        cve: r[F.cve],
        cve_year: r[F.cve_year],
        bug_id: r[F.bug_id],
        severity: r[F.severity],
        scope: r[F.scope],
        bug_type: r[F.bug_type],
        bug_family: r[F.bug_family],
        component: r[F.component],
        desc: r[F.desc],
        finder: r[F.finder],
        finder_org: r[F.finder_org],
        finder_note: r[F.finder_note],
        reported_date: r[F.reported_date],
        reward_state: r[F.reward_state],
        reward_usd: r[F.reward_usd],
        reward_raw: r[F.reward_raw],
        exploit_wild: !!r[F.exploit_wild],
        first_release_id: r[F.first_release_id],
        first_release_date: r[F.first_release_date],
        last_release_date: r[F.last_release_date],
        appearances_count: r[F.appearances_count],
        issue_url: r[F.issue_url],
        nvd_url: r[F.nvd_url],
        source_url: r[F.source_url],
        appearances: r[F.appearances].map((a) => ({
          release_id: a[0], date: a[1], channel: a[2], platform: a[3], severity: a[4],
          reward_raw: a[5], reward_state: a[6], reward_usd: a[7], reported_date: a[8],
        })),
      };
      // Precomputed search & grouping helpers
      b._month = monthKey(b.first_release_date);
      b._q = [b.cve, b.bug_id, b.bug_type, b.component, b.finder, b.finder_org, b.desc, b.reward_raw]
        .filter(Boolean).join(' ').toLowerCase();
      b._finderDisplay = b.finder || '—';
      b._orgDisplay = b.finder_org || '';
      bugs[i] = b;
    }
    state.bugs = bugs;
    state.byCve = new Map(bugs.map((b) => [b.cve, b]));
  }

  // ── Time range helpers (home page defaults to the last 6 months) ─────
  function isoAddMonths(iso, deltaMonths) {
    const [y0, m0, d0] = (iso || '').split('-').map(Number);
    if (!y0) return iso;
    let y = y0, m = m0 + deltaMonths;
    while (m <= 0) { m += 12; y -= 1; }
    while (m > 12) { m -= 12; y += 1; }
    const lastDay = new Date(Date.UTC(y, m, 0)).getUTCDate();
    const day = Math.min(d0 || 1, lastDay);
    return `${y}-${String(m).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
  }
  function rangeBounds(key) {
    const last = DATA_LAST_DATE();
    if (key === 'all' || !key) return { from: '', to: '' };
    if (key === 'year') {
      const y = last.slice(0, 4);
      return { from: `${y}-01-01`, to: `${y}-12-31` };
    }
    if (key === 'lastyear') {
      const y = Number(last.slice(0, 4)) - 1;
      return { from: `${y}-01-01`, to: `${y}-12-31` };
    }
    if (key === 'today') return { from: last, to: last };
    const months = RANGE_MONTHS[key];
    if (months) return { from: isoAddMonths(last, -months), to: last };
    return { from: '', to: '' };
  }
  function detectRangeKey(from, to) {
    if (!from && !to) return 'all';
    for (const key of ['6m', '12m', '24m', 'today', 'year', 'lastyear']) {
      const b = rangeBounds(key);
      if (b.from === from && b.to === to) return key;
    }
    return 'custom';
  }
  function rangeLabel(key, from, to) {
    if (key === '6m') return 'Last 6 months';
    if (key === '12m') return 'Last 12 months';
    if (key === '24m') return 'Last 2 years';
    if (key === 'all') return 'All time (2008+)';
    if (key === 'year') return 'This year';
    if (key === 'lastyear') return 'Last year';
    if (key === 'today') return 'Today';
    if (key === '1m') return 'Last 30 days';
    if (key === '3m') return 'Last 90 days';
    return `Custom${from ? ' ' + from : ''}${to ? ' → ' + to : ''}`;
  }
  function applyRange(key, { explicit = true } = {}) {
    const b = rangeBounds(key);
    state.rangeKey = key;
    state.f.from = b.from;
    state.f.to = b.to;
    state.f.month = '';
    state.rangeDirty = explicit;
    state.page = 1;
    state.orbNode = null;
    state.orbApplied = {};
    syncFilterControls();
    rebuildOrb();
    updateUrl();
    renderAll();
  }
  function syncRangeUi() {
    const key = state.rangeKey || detectRangeKey(state.f.from, state.f.to);
    const from = state.f.from || '';
    const to = state.f.to || '';
    $$('#homePresets button').forEach((b) => b.classList.toggle('is-active', b.dataset.range === key));
    const hf = $('#homeFrom'), ht = $('#homeTo');
    if (hf) hf.value = from;
    if (ht) ht.value = to;
    const sub = $('#homeRangeSub');
    if (sub) {
      const cur = filtered();
      const label = rangeLabel(key, from, to);
      sub.textContent = `${label} · ${from || '2008-09-08'} → ${to || DATA_LAST_DATE()} · ${fmtInt(cur.length)} findings in view`;
    }
    const hrf = $('#homeReset');
    if (hrf) hrf.hidden = key === DEFAULT_RANGE && !state.rangeDirty && !from && !to ? false : false;
  }
  function initRangeFromUrlOrDefault() {
    const f = state.f;
    if (f.from || f.to) {
      state.rangeKey = detectRangeKey(f.from, f.to);
      state.rangeDirty = true;
      return;
    }
    // No date in the URL: default home view = last 6 months of the dataset.
    const b = rangeBounds(DEFAULT_RANGE);
    f.from = b.from;
    f.to = b.to;
    state.rangeKey = DEFAULT_RANGE;
    state.rangeDirty = false;
  }

  // ── Filtering ────────────────────────────────────────────────────────
  function filtered() {
    const f = state.f;
    const q = f.q.trim().toLowerCase();
    const terms = q ? q.split(/\s+/) : [];
    const out = [];
    for (let i = 0; i < state.bugs.length; i++) {
      const b = state.bugs[i];
      if (f.scope && f.scope !== 'all' && b.scope !== f.scope) continue;
      if (f.severity && b.severity !== f.severity) continue;
      if (f.bug_type && b.bug_type !== f.bug_type) continue;
      if (f.bug_family && b.bug_family !== f.bug_family) continue;
      if (f.finder && b.finder !== f.finder) continue;
      if (f.finder_org && b.finder_org !== f.finder_org) continue;
      if (f.component && b.component !== f.component) continue;
      if (f.month && b._month !== f.month) continue;
      if (f.from && (!b.first_release_date || b.first_release_date < f.from)) continue;
      if (f.to && (!b.first_release_date || b.first_release_date > f.to)) continue;
      if (state.today.freshSet && !state.today.freshSet.has(b.cve)) continue;
      if (f.exploit && !b.exploit_wild) continue;
      if (f.paidOnly && b.reward_state !== 'paid') continue;
      if (f.reward) {
        if (f.reward === 'paid' || f.reward === 'tbd' || f.reward === 'na' || f.reward === 'unknown') {
          if (b.reward_state !== f.reward) continue;
        } else if (f.reward.startsWith('ge:')) {
          const min = Number(f.reward.slice(3));
          if (!(b.reward_usd >= min)) continue;
        } else if (f.reward.startsWith('top:')) {
          const min = Number(f.reward.slice(4));
          if (!(b.reward_usd >= min)) continue;
        }
      }
      if (terms.length) {
        let ok = true;
        for (let t = 0; t < terms.length; t++) { if (!b._q.includes(terms[t])) { ok = false; break; } }
        if (!ok) continue;
      }
      out.push(b);
    }
    return out;
  }

  function sortRows(rows) {
    const { key, dir } = state.sort;
    const mul = dir === 'asc' ? 1 : -1;
    const val = (b) => {
      switch (key) {
        case 'severity': return SEV_RANK[b.severity] || 0;
        case 'reward_usd': return b.reward_usd == null ? -1 : b.reward_usd;
        case 'reported_date': return b.reported_date || '';
        case 'first_release_date': return b.first_release_date || '';
        case 'appearances_count': return b.appearances_count || 0;
        case 'cve': return b.cve;
        default: return (b[key] || '').toString().toLowerCase();
      }
    };
    return rows.slice().sort((a, b) => {
      const va = val(a), vb = val(b);
      if (va < vb) return -1 * mul;
      if (va > vb) return 1 * mul;
      // stable tiebreak: newer release first, then CVE
      if (a.first_release_date !== b.first_release_date) return a.first_release_date < b.first_release_date ? 1 : -1;
      return a.cve < b.cve ? -1 : 1;
    });
  }

  function groupKey(b, field) {
    switch (field) {
      case 'bug_type': return b.bug_type || 'Unclassified';
      case 'bug_family': return b.bug_family || 'Unclassified';
      case 'finder': return b.finder || 'Unknown finder';
      case 'finder_org': return b.finder_org || 'No organisation';
      case 'component': return b.component || 'Unspecified component';
      case 'severity': return b.severity || 'Unrated';
      case 'month': return b._month || 'Unknown';
      case 'reward_state': return { paid: 'Paid', tbd: 'TBD', na: 'N/A', unknown: 'Unknown' }[b.reward_state] || 'Unknown';
      default: return '';
    }
  }

  // ── Orb (sunburst) ───────────────────────────────────────────────────
  const ORB_COLORS = {
    // grouped by coarse category; colors remain stable across lenses where possible
    blue: '#315e9d', rust: '#c2410c', ochre: '#b07d12', moss: '#4c7a6b', plum: '#7a4d7f',
    slate: '#4f5b66', teal: '#2d7f8a', clay: '#a8533a', olive: '#6e7a3a', indigo: '#4452a6',
    sand: '#b39a6a', rose: '#a4466a', cyan: '#3c7d9c', dark: '#3a3f46', grey: '#9a958c',
  };
  const TYPE_GROUP_COLOR = {
    'Memory & concurrency': ORB_COLORS.rust,
    'Access & policy': ORB_COLORS.blue,
    'Input & crypto': ORB_COLORS.teal,
    'Disclosure': ORB_COLORS.ochre,
    'Logic & implementation': ORB_COLORS.plum,
    'Other': ORB_COLORS.grey,
    'Unclassified': ORB_COLORS.sand,
  };
  const PALETTE = [ORB_COLORS.blue, ORB_COLORS.rust, ORB_COLORS.ochre, ORB_COLORS.moss, ORB_COLORS.plum, ORB_COLORS.teal, ORB_COLORS.clay, ORB_COLORS.indigo, ORB_COLORS.rose, ORB_COLORS.cyan, ORB_COLORS.olive, ORB_COLORS.slate, ORB_COLORS.sand, ORB_COLORS.grey];

  function orgFamily(org) {
    if (!org) return null;
    const o = org.toLowerCase();
    if (o === 'google' || o.startsWith('google ')) return 'Google';
    if (o.includes('anthropic')) return 'Anthropic';
    if (o.includes('openai')) return 'OpenAI';
    if (o.includes('university') || o.includes('research intern') || o.includes('compsec') || o.includes('kaist') || o.includes('hexhive')) return 'Academia & labs';
    if (o.includes('tencent') || o.includes('ant group') || o.includes('alibaba') || o.includes('bytedance') || o.includes('oppo') || o.includes('vri') || o.includes('360') || o.includes('kunlun')) return 'CN vendor labs';
    return 'Independent & other';
  }

  // Build the hierarchy for a lens against the current filtered set.
  // Children are capped per ring for legibility; the tail is grouped into an
  // "Other" segment that remembers its members so filtering stays exact.
  function buildHierarchy(lens, rows) {
    const root = { name: 'All', key: 'all', children: new Map() };
    const add = (path, row) => {
      let node = root;
      for (const step of path) {
        if (!step || !step.name) continue;
        if (!node.children.has(step.name)) {
          node.children.set(step.name, {
            name: step.name, key: step.key, children: new Map(), exact: step.exact, _color: step.color,
          });
        }
        node = node.children.get(step.name);
        node._count = (node._count || 0) + 1;
        if (row.reward_state === 'paid') node._paid = (node._paid || 0) + (row.reward_usd || 0);
        if (row.exploit_wild) node._exploit = (node._exploit || 0) + 1;
      }
    };

    for (const b of rows) {
      const sevName = b.severity || 'Unrated';
      const fam = b.bug_family || 'Unclassified';
      const type = b.bug_type || 'Unclassified';
      const finder = b.finder || 'Unknown finder';
      const org = b.finder_org || 'No organisation';
      const comp = b.component || 'Unspecified';
      const month = b._month || 'Unknown';
      const rewardBucket = b.reward_state === 'paid'
        ? (b.reward_usd >= 30000 ? '$30k+' : b.reward_usd >= 10000 ? '$10k–29k' : b.reward_usd >= 3000 ? '$3k–9k' : '$1–2.9k')
        : (b.reward_state === 'tbd' ? 'TBD' : b.reward_state === 'na' ? 'N/A' : 'Unknown');
      const mk = (name, key, exact, color) => ({ name, key, exact: exact || false, color });

      if (lens === 'type') {
        add([
          mk(fam, 'family', false, TYPE_GROUP_COLOR[fam] || ORB_COLORS.grey),
          mk(type, 'bug_type', true, TYPE_GROUP_COLOR[fam] || ORB_COLORS.grey),
          mk(comp, 'component', true, TYPE_GROUP_COLOR[fam] || ORB_COLORS.grey),
        ], b);
      } else if (lens === 'finder') {
        const famOrg = orgFamily(b.finder_org);
        const col = PALETTE[Math.abs(hash(famOrg || 'none')) % PALETTE.length];
        add([
          mk(famOrg || 'No organisation', 'finder_org_family', false, col),
          mk(org, 'finder_org', true, col),
          mk(finder, 'finder', true, col),
        ], b);
      } else if (lens === 'severity') {
        add([
          mk(fam, 'family', false, TYPE_GROUP_COLOR[fam] || ORB_COLORS.grey),
          mk(sevName, 'severity', true, colorForSev(b.severity)),
          mk(type, 'bug_type', true, colorForSev(b.severity)),
        ], b);
      } else if (lens === 'month') {
        const year = month !== 'Unknown' ? month.slice(0, 4) : 'Unknown';
        const col = PALETTE[Number(year) % PALETTE.length || 0];
        add([
          mk(year, 'year', false, col),
          mk(month, 'month', true, col),
          mk(type, 'bug_type', true, col),
        ], b);
      } else if (lens === 'reward') {
        const col = rewardColor(rewardBucket);
        add([
          mk(rewardBucket, 'reward_bucket', false, col),
          mk(type, 'bug_type', true, col),
        ], b);
      }
    }

    // Prune wide rings: keep the largest children and fold the rest into Other.
    const CAPS = { 0: 24, 1: 12, 2: 7, 3: 7 };
    const prune = (node, depth) => {
      const cap = CAPS[depth] || 7;
      if (node.children.size > cap) {
        const entries = Array.from(node.children.values()).sort((a, b) => (b._count || 0) - (a._count || 0));
        const keep = entries.slice(0, cap);
        const rest = entries.slice(cap);
        const firstKey = (keep[0] && keep[0].key) || 'other';
        const field = firstKey.split(':')[0];
        const other = {
          name: `Other (${rest.length})`, key: field + ':other', children: new Map(), exact: false, isOther: true,
          members: rest.map((c) => ({ key: c.key, name: c.name })),
          // Keep the parent ring's colour so the folded tail still reads as
          // part of the same group; grey would look like a separate family.
          _color: node._color || ORB_COLORS.grey,
          _count: rest.reduce((t, c) => t + (c._count || 0), 0),
          _paid: rest.reduce((t, c) => t + (c._paid || 0), 0),
          _exploit: rest.reduce((t, c) => t + (c._exploit || 0), 0),
        };
        node.children = new Map(keep.map((c) => [c.name, c]));
        node.children.set(other.name, other);
      }
      for (const c of node.children.values()) prune(c, depth + 1);
    };
    prune(root, 0);

    const toHierarchy = (node, depth) => ({
      name: node.name, key: node.key, exact: !!node.exact, count: node._count || 0,
      paid: node._paid || 0, exploit: node._exploit || 0, _color: node._color,
      isOther: !!node.isOther, members: node.members, depth,
      children: node.children.size ? Array.from(node.children.values()).map((c) => toHierarchy(c, depth + 1)) : undefined,
    });
    const h = toHierarchy(root, 0);
    h.name = 'All';
    h.key = 'all';
    h.count = rows.length;
    return d3.hierarchy(h, (d) => d.children).sum((d) => (d.children ? 0 : (d.count || 1)));
  }

  function orbPath(node) {
    if (!node || node.depth === 0) return [];
    return node.ancestors().reverse().slice(1).map((n) => [n.data.key, n.data.name]);
  }

  function restoreOrbPath(pairs) {
    if (!pairs || !pairs.length || !state.orbRoot) return null;
    let node = state.orbRoot;
    for (const pair of pairs) {
      const key = pair[0], name = pair[1];
      const next = (node.children || []).find((c) => c.data.key === key && c.data.name === name);
      if (!next) return null;
      node = next;
    }
    return node;
  }

  function hash(str) { let h = 0; for (let i = 0; i < str.length; i++) { h = (h * 31 + str.charCodeAt(i)) | 0; } return h; }
  function quarterIndex(q) { const m = /Q(\d)/.exec(q || ''); const y = /(\d{4})/.exec(q || ''); return (Number(y ? y[1] : 0) * 4 + Number(m ? m[1] : 1)) % 100; }
  function rewardColor(bucket) {
    return { '$30k+': ORB_COLORS.rust, '$10k–29k': ORB_COLORS.ochre, '$3k–9k': ORB_COLORS.moss, '$1–2.9k': ORB_COLORS.teal, 'TBD': ORB_COLORS.slate, 'N/A': ORB_COLORS.grey, 'Unknown': ORB_COLORS.sand }[bucket] || ORB_COLORS.grey;
  }

  // Node filtering: turning a clicked hierarchy node into ledger filters.
  function nodeToFilter(node) {
    // Walk ancestors to pick recognized exact keys in order.
    const chain = node.ancestors().reverse();
    const out = {};
    for (const n of chain) {
      if (n.data.isOther || String(n.data.key).endsWith(':other')) continue;
      switch (n.data.key) {
        case 'bug_type': out.bug_type = n.data.name; break;
        case 'component': out.component = n.data.name; break;
        case 'severity': out.severity = n.data.name === 'Unrated' ? '' : n.data.name; break;
        case 'finder': out.finder = n.data.name; break;
        case 'finder_org': out.finder_org = n.data.name; break;
        case 'month': out.month = n.data.name; break;
        case 'family': out.bug_family = n.data.name; break;
        case 'reward_bucket':
          // Buckets are enforced by rowInOrbNode; do not approximate with a
          // lower-bound select that would include neighbouring buckets.
          break;
        case 'finder_org_family':
          // not represented as a ledger select; only apply child exact orgs
          break;
      }
    }
    return out;
  }

  // Some hierarchy nodes are "range" or "family" aggregations. For the ledger,
  // apply only exact fields and derive a client-side extra predicate for buckets
  // where needed (handled by matching the selected hierarchy node against rows).
  function rowInOrbNode(row, node) {
    if (!node || node.depth === 0) return true;
    // Use path names/keys to verify membership by recomputing this row's path
    const chain = node.ancestors().reverse().slice(1);
    for (const n of chain) {
      if (n.data.isOther || String(n.data.key).endsWith(':other')) {
        const field = String(n.data.key).replace(':other', '');
        const val = field === 'bug_type' ? (row.bug_type || 'Unclassified')
          : field === 'component' ? (row.component || 'Unspecified')
          : field === 'finder' ? (row.finder || 'Unknown finder')
          : field === 'finder_org' ? (row.finder_org || 'No organisation')
          : field === 'bug_family' ? (row.bug_family || 'Unclassified')
          : null;
        if (val == null) continue;
        const members = n.data.members || [];
        if (!members.some((m) => m.name === val)) return false;
        continue;
      }
      switch (n.data.key) {
        case 'family': if ((row.bug_family || 'Unclassified') !== n.data.name) return false; break;
        case 'bug_type': if ((row.bug_type || 'Unclassified') !== n.data.name) return false; break;
        case 'component': if ((row.component || 'Unspecified') !== n.data.name) return false; break;
        case 'severity': if ((row.severity || 'Unrated') !== n.data.name) return false; break;
        case 'finder': if ((row.finder || 'Unknown finder') !== n.data.name) return false; break;
        case 'finder_org': if ((row.finder_org || 'No organisation') !== n.data.name) return false; break;
        case 'finder_org_family': if ((orgFamily(row.finder_org) || 'No organisation') !== n.data.name) return false; break;
        case 'month': if ((row._month || 'Unknown') !== n.data.name) return false; break;
        case 'year': if ((row._month || 'Unknown').slice(0, 4) !== n.data.name) return false; break;
        case 'quarter': {
          const mk = row._month || 'Unknown';
          const q = mk !== 'Unknown' ? mk.slice(0, 4) + ' Q' + (Math.floor((Number(mk.slice(5, 7)) - 1) / 3) + 1) : 'Unknown';
          if (q !== n.data.name) return false;
          break;
        }
        case 'reward_bucket': {
          const b = row.reward_state === 'paid'
            ? (row.reward_usd >= 30000 ? '$30k+' : row.reward_usd >= 10000 ? '$10k–29k' : row.reward_usd >= 3000 ? '$3k–9k' : '$1–2.9k')
            : (row.reward_state === 'tbd' ? 'TBD' : row.reward_state === 'na' ? 'N/A' : 'Unknown');
          if (b !== n.data.name) return false;
          break;
        }
      }
    }
    return true;
  }

  function renderOrb() {
    const svg = $('#sunburst');
    const stage = svg.parentElement;
    const size = Math.max(260, Math.min(stage.clientWidth || 500, 620));
    const radius = size / 2 - 4;
    const center = size / 2;
    svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
    svg.setAttribute('width', size);
    svg.setAttribute('height', size);

    const rows = orbRows();          // filtered rows (ledger filters) for this lens
    const root = state.orbLayouts.get(state.lens);
    const focus = state.orbNode && root && focusIsValid(state.orbNode) ? state.orbNode : root;

    // We draw fixed rings for the full hierarchy (up to 3 levels) and highlight/fade
    // based on focus, rather than re-laying out at every click. This keeps the
    // "rings" stable and makes zoom feel immediate.
    // d3.partition on focus for smooth geometry:
    const depthMax = 3;
    const partition = d3.partition().size([2 * Math.PI, radius])(root);
    const innerR = size * 0.126;
    const y = (depth) => innerR + ((radius - innerR) * (depth / depthMax));
    const pt = (r, a) => [center + r * Math.cos(a), center + r * Math.sin(a)];
    const arc = (d) => {
      // partition x0/x1 are in [0, 2π]; convert so 0 is 12 o'clock and angles
      // increase clockwise (SVG screen coordinates).
      const a0 = d.x0 - Math.PI / 2;
      const a1 = d.x1 - Math.PI / 2;
      const r0 = d.depth === 0 ? 0 : Math.max(innerR, y(d.depth - 1));
      const r1 = y(d.depth) - 1.4;
      if (a1 - a0 < 0.00001 || r1 <= r0) return '';
      const large = a1 - a0 > Math.PI ? 1 : 0;
      const [x0a, y0a] = pt(r0, a0);
      const [x1a, y1a] = pt(r0, a1);
      const [x0b, y0b] = pt(r1, a0);
      const [x1b, y1b] = pt(r1, a1);
      if (r0 <= 0.01) {
        return `M ${x0b} ${y0b} A ${r1} ${r1} 0 ${large} 1 ${x1b} ${y1b} L ${center} ${center} Z`;
      }
      return `M ${x0a} ${y0a} L ${x0b} ${y0b} A ${r1} ${r1} 0 ${large} 1 ${x1b} ${y1b} L ${x1a} ${y1a} A ${r0} ${r0} 0 ${large} 0 ${x0a} ${y0a} Z`;
    };

    const nodes = partition.descendants().filter((d) => d.depth > 0 && d.depth <= depthMax && d.x1 - d.x0 > 0.0005);

    svg.innerHTML = '';
    const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    svg.appendChild(g);

    const focusPath = new Set();
    if (focus && focus !== root) {
      focus.ancestors().forEach((n) => focusPath.add(n));
      focus.descendants().forEach((n) => focusPath.add(n));
    }

    const nodePath = new Set();
    if (state.orbNode) state.orbNode.ancestors().forEach((n) => nodePath.add(n));

    nodes.forEach((d) => {
      const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      p.setAttribute('d', arc(d));
      p.setAttribute('fill', d.data._color || ORB_COLORS.grey);
      p.setAttribute('data-key', d.data.key);
      p.setAttribute('data-name', d.data.name);
      p.setAttribute('data-depth', d.depth);
      p.setAttribute('role', 'button');
      p.setAttribute('tabindex', d.depth === 1 ? '0' : '-1');
      p.setAttribute('aria-label', `${d.data.name}: ${fmtInt(d.value || 0)} findings${d.children ? ', click to drill in' : ', click to select'}`);
      p.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); orbClick(d); }
      });
      // hover/focus state classes
      if (state.orbNode) {
        if (d === state.orbNode) p.classList.add('is-selected');
        else if (nodePath.has(d)) p.classList.add('is-ancestor');
        if (focus && focus !== root && !focusPath.has(d)) p.classList.add('is-dim');
      }
      // Labels for sufficiently wide arcs.
      const span = d.x1 - d.x0;
      const mid = (d.x0 + d.x1) / 2;
      const ringThickness = y(d.depth) - y(d.depth - 1);
      if (span > 0.13 && ringThickness > 13) {
        const r = (y(d.depth - 1) + y(d.depth)) / 2;
        const lx = center + Math.cos((mid - Math.PI / 2)) * r;
        const ly = center + Math.sin((mid - Math.PI / 2)) * r;
        let deg = (mid * 180) / Math.PI - 90;
        if (deg > 90) deg += 180;
        if (deg < -90) deg += 180;
        const txt = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        txt.setAttribute('x', lx);
        txt.setAttribute('y', ly + 3);
        txt.setAttribute('text-anchor', 'middle');
        txt.setAttribute('transform', `rotate(${deg} ${lx} ${ly})`);
        txt.setAttribute('font-size', d.depth === 1 ? Math.min(11, Math.max(8.5, ringThickness * 0.42)) : 8.5);
        txt.setAttribute('opacity', '0.95');
        const maxChars = Math.max(4, Math.floor((span * r) / 5.4));
        const label = d.data.name.length > maxChars ? d.data.name.slice(0, maxChars - 1) + '…' : d.data.name;
        txt.textContent = label;
        g.appendChild(p);
        g.appendChild(txt);
      } else {
        g.appendChild(p);
      }

      p.addEventListener('pointerenter', (ev) => orbHover(d, ev));
      p.addEventListener('pointerleave', () => orbHoverEnd());
      p.addEventListener('focus', () => orbHover(d));
      p.addEventListener('click', (ev) => { ev.stopPropagation(); orbClick(d); });
    });

    // footer
    const total = rows.length;
    const focusName = focus && focus !== root ? focus.ancestors().reverse().map((n) => n.data.name).join(' › ') : 'All findings';
    $('#orbFoot').textContent = `${focusName} · ${fmtInt(total)} findings in view · ring levels: group → type → component`;

    // center overlay
    const centerEl = $('#orbCenter');
    if (state.orbNode && state.orbNode !== root) {
      centerEl.hidden = false;
      $('#orbCenterLabel').textContent = state.orbNode.data.name;
      $('#orbCenterCount').textContent = `${fmtInt(state.orbNode.value || state.orbNode.data.count || 0)}`;
    } else {
      centerEl.hidden = true;
    }
    renderCrumbs();
    renderLegend();
    const sel = state.orbNode && state.orbNode.depth > 0;
    const clearBtn = $('#orbClear');
    if (clearBtn) clearBtn.hidden = !sel;
    const openBtn = $('#orbOpen');
    if (openBtn) {
      openBtn.hidden = !sel;
      if (sel) openBtn.textContent = `Open ${fmtInt(state.orbNode.value || 0)} in Ledger →`;
    }
  }

  function focusIsValid(node) { return !!(node && state.orbLayouts.get(state.lens) && state.orbRoot); }

  function orbRows() {
    // The circle always reflects the ledger's filter set except the hierarchy's
    // own exact selection (so orbits don't collapse while drilling unless user
    // changes a select). This lets the circle and filters combine.
    return filtered();
  }

  function orbHover(d, ev) {
    const tip = $('#orbTip');
    const chain = d.ancestors().reverse().map((n) => n.data.name).join(' › ');
    const paid = d.data.paid || 0;
    tip.innerHTML = `
      <div class="orb-tip__name">${esc(d.data.name)}</div>
      <div class="orb-tip__meta">${esc(chain)}</div>
      <div class="orb-tip__rows">
        <div><span>findings</span><b>${fmtInt(d.value || d.data.count || 0)}</b></div>
        <div><span>share of view</span><b>${((d.value || 0) / Math.max(1, state.orbRoot?.value || 1) * 100).toFixed(1)}%</b></div>
        ${paid ? `<div><span>paid bounties</span><b>${fmtUsd(paid)}</b></div>` : ''}
        ${d.data.exploit ? `<div><span>exploited in wild</span><b>${fmtInt(d.data.exploit)}</b></div>` : ''}
        <div><span>click</span><b>${d.data.isOther ? 'select tail group' : d.children ? 'drill in' : 'select segment'}</b></div>
      </div>`;
    const sm = svgDimming(d);
  }
  function svgDimming(d) { /* handled by CSS classes in renderOrb */ return null; }
  function orbHoverEnd() {
    const tip = $('#orbTip');
    if (!tip) return;
    const node = state.orbNode && state.orbNode !== state.orbRoot ? state.orbNode : null;
    if (node) {
      tip.innerHTML = `<div class="orb-tip__name">${esc(node.data.name)}</div><div class="orb-tip__meta">Selected · ${fmtInt(node.value || 0)} findings. Use ← in the centre or click the outer ring to go back up.</div>`;
    } else {
      tip.innerHTML = '<div class="orb-tip__name">Hover a segment</div><div class="orb-tip__meta">The ring is a hierarchy: inner ring is the coarse group, outer rings break it down. Click a segment to select and filter the Ledger.</div>';
    }
  }

  function orbClick(d) {
    // Clicking the currently-selected node goes back up one level; clicking the
    // root/none clears. Clicking a leaf (no children) selects it and opens the ledger.
    if (!state.orbNode) state.orbNode = null;
    if (state.orbNode === d) {
      state.orbNode = d.parent && d.parent.depth > 0 ? d.parent : null;
    } else {
      state.orbNode = d;
    }
    state.page = 1;
    renderOrb();
    orbHoverEnd();
    applyOrbToFilters();
  }

  function clearOrbApplied() {
    for (const [k, v] of Object.entries(state.orbApplied)) {
      if (state.f[k] === v) state.f[k] = '';
    }
    state.orbApplied = {};
  }

  function applyOrbToFilters() {
    // Exact fields from the hierarchy drive the ledger selects so the filter UI
    // and URL stay shareable. Fields written by the circle are remembered and
    // removed when the circle selection changes or clears; range buckets ("Other",
    // reward bands) remain a client-side predicate in rowInOrbNode.
    const node = state.orbNode;
    const f = state.f;
    clearOrbApplied();
    if (node && node.depth > 0) {
      const mapped = nodeToFilter(node);
      for (const [k, v] of Object.entries(mapped)) {
        if (k === 'family' || k === 'finder_org_family') continue;
        f[k] = v;
        state.orbApplied[k] = v;
      }
    }
    syncFilterControls();
    updateUrl();
    renderOrb();
    renderAll();
  }

  function renderCrumbs() {
    const el = $('#orbCrumbs');
    if (!state.orbNode) { el.innerHTML = '<span class="crumb is-current">All</span>'; return; }
    const chain = state.orbNode.ancestors().reverse();
    el.innerHTML = '';
    chain.forEach((n, i) => {
      if (i > 0) { const sep = document.createElement('span'); sep.className = 'crumb crumb--sep'; sep.textContent = '›'; el.appendChild(sep); }
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'crumb' + (n === state.orbNode ? ' is-current' : '');
      b.textContent = n === chain[0] ? 'All' : n.data.name;
      b.title = n === chain[0] ? 'Clear circle selection' : `Go to ${n.data.name}`;
      b.addEventListener('click', () => {
        state.orbNode = n === chain[0] || n.depth === 0 ? null : n;
        renderOrb(); orbHoverEnd(); applyOrbToFilters();
      });
      el.appendChild(b);
    });
  }

  function renderLegend() {
    const el = $('#orbLegend');
    const lens = state.lens;
    let items = [];
    if (lens === 'severity') items = SEV_ORDER.map((s) => [s, colorForSev(s)]);
    else if (lens === 'reward') items = [['$30k+', ORB_COLORS.rust], ['$10k–29k', ORB_COLORS.ochre], ['$3k–9k', ORB_COLORS.moss], ['$1–2.9k', ORB_COLORS.teal], ['TBD', ORB_COLORS.slate], ['N/A', ORB_COLORS.grey]];
    else if (lens === 'type') items = Object.entries(TYPE_GROUP_COLOR).filter(([k]) => k !== 'Unclassified');
    else if (lens === 'month') items = [['Year', ORB_COLORS.blue], ['Month', ORB_COLORS.ochre]];
    else if (lens === 'finder') items = [['Organisation', ORB_COLORS.blue], ['Finder', ORB_COLORS.rust]];
    el.innerHTML = items.map(([name, c]) => `<span><i data-fill="${esc(c)}"></i>${esc(name)}</span>`).join('');
  }

  function rebuildOrb() {
    const rows = filtered();
    const h = buildHierarchy(state.lens, rows);
    // Compute value/share aggregates on the hierarchy for hover data
    const root = h.sum((d) => (d.children ? 0 : 1));
    state.orbRoot = root;
    state.orbLayouts.set(state.lens, root);
    state.orbNode = null;
    renderOrb();
    orbHoverEnd();
  }

  // ── Stats, timeline, leaders, exploit list ───────────────────────────
  function renderStats(rows) {
    const paid = rows.filter((b) => b.reward_state === 'paid');
    const totalUsd = paid.reduce((s, b) => s + (b.reward_usd || 0), 0);
    const critical = rows.filter((b) => b.severity === 'Critical').length;
    const exploit = rows.filter((b) => b.exploit_wild).length;
    const uniqueFinders = new Set(rows.map((b) => b.finder).filter(Boolean)).size;
    const withDesc = rows.filter((b) => b.desc).length;
    const stats = [
      ['Findings', fmtInt(rows.length), 'unique CVEs in view', ''],
      ['Critical', fmtInt(critical), `${rows.length ? ((critical / rows.length) * 100).toFixed(1) : '0'}% of view`, ''],
      ['Paid bounties', fmtUsd(totalUsd), `${fmtInt(paid.length)} CVEs with a disclosed amount`, ''],
      ['Exploited in wild', fmtInt(exploit), exploit ? 'notices in release posts' : 'none in view', ''],
      ['Finders', fmtInt(uniqueFinders), 'named reporters / teams', ''],
      ['Described', `${rows.length ? Math.round((withDesc / rows.length) * 100) : 0}%`, `${fmtInt(withDesc)} of ${fmtInt(rows.length)} have a title`, ''],
    ];
    $('#statGrid').innerHTML = stats.map(([label, num, hint]) => `
      <div class="stat">
        <div class="stat__num">${num}</div>
        <div class="stat__label">${label}</div>
        <div class="stat__hint">${hint}</div>
      </div>`).join('');
  }

  function renderTimeline(rows) {
    const el = $('#timeline');
    const months = [];
    // derive month range from the active date filter, else the full dataset
    const dataFirst = (state.meta?.range?.first_release || '2008-09-01').slice(0, 7);
    const dataLast = (DATA_LAST_DATE() || new Date().toISOString().slice(0, 10)).slice(0, 7);
    const first = ((state.f.from || dataFirst).slice(0, 7)) <= dataLast ? (state.f.from || dataFirst).slice(0, 7) : dataLast;
    const last = ((state.f.to || dataLast).slice(0, 7)) >= first ? (state.f.to || dataLast).slice(0, 7) : dataLast;
    const [fy, fm] = first.split('-').map(Number);
    const [ly, lm] = last.split('-').map(Number);
    let y = fy, m = fm;
    while (y < ly || (y === ly && m <= lm)) {
      months.push(`${y}-${String(m).padStart(2, '0')}`);
      m++; if (m > 12) { m = 1; y++; }
    }
    // Full history is ~220 months: show every month, but thin labels/ticks so
    // the chart stays readable and fast. Compress to a dense SVG bar chart.
    const counts = new Map(months.map((k) => [k, 0]));
    const sevByMonth = new Map(months.map((k) => [k, { Critical: 0, High: 0, Medium: 0, Low: 0, None: 0 }]));
    for (const b of rows) {
      const k = b._month;
      if (!counts.has(k)) continue;
      counts.set(k, counts.get(k) + 1);
      const s = sevByMonth.get(k); s[b.severity || 'None']++;
    }
    const max = Math.max(1, ...months.map((k) => counts.get(k)));
    const W = Math.max(600, months.length * 5);
    const H = 118;
    const barW = Math.max(2, (W / months.length) - 1.2);
    let rects = '';
    const sevKeys = ['Critical', 'High', 'Medium', 'Low', 'None'];
    months.forEach((k, idx) => {
      const count = counts.get(k);
      if (!count) return;
      const totalH = Math.max(2, Math.round((count / max) * (H - 12)));
      for (const sv of sevKeys) {
        const segCount = sevByMonth.get(k)[sv];
        if (!segCount) continue;
        const h = Math.max(1, Math.round((segCount / count) * totalH));
        // y from bottom up: accumulate later; simpler draw stacked via per-severity
      }
    });
    // Build stacked rects accurately
    rects = '';
    months.forEach((k, idx) => {
      const count = counts.get(k);
      if (!count) return;
      const totalH = Math.max(2, Math.round((count / max) * (H - 12)));
      let yCursor = H;
      for (const sv of sevKeys) {
        const segCount = sevByMonth.get(k)[sv];
        if (!segCount) continue;
        const h = Math.max(1, Math.round((segCount / count) * totalH));
        yCursor -= h;
        rects += `<rect x="${(idx * (W / months.length)).toFixed(2)}" y="${yCursor}" width="${barW.toFixed(2)}" height="${h}" fill="${colorForSev(sv === 'None' ? null : sv)}" data-month="${k}" class="${state.f.month === k ? 'is-active' : (state.f.month ? 'is-dim' : '')}"/>`;
      }
    });
    // Year ticks (at January of each year)
    let ticks = '';
    months.forEach((k, idx) => {
      if (!k.endsWith('-01')) return;
      const x = (idx * (W / months.length)).toFixed(1);
      ticks += `<line x1="${x}" y1="${H}" x2="${x}" y2="${H + 4}" stroke="currentColor" stroke-width="1" opacity=".35"/><text x="${Number(x) + 2}" y="${H + 14}" font-size="9" font-family="var(--font-mono)" fill="currentColor" opacity=".55">${k.slice(2, 4)}</text>`;
    });
    el.innerHTML = `<svg class="tlsvg" viewBox="0 0 ${W} ${H + 20}" preserveAspectRatio="none" role="img" aria-label="Findings by release month, stacked by severity">${rects}${ticks}</svg>`;
    const svg = el.querySelector('svg');
    svg.addEventListener('click', (ev) => {
      const r = ev.target.closest('rect');
      if (!r) return;
      const k = r.getAttribute('data-month');
      state.f.month = state.f.month === k ? '' : k;
      state.f.from = ''; state.f.to = '';
      state.page = 1; state.orbNode = null; clearOrbApplied();
      syncFilterControls(); rebuildOrb(); updateUrl(); renderAll();
    });
    svg.addEventListener('pointermove', (ev) => {
      const r = ev.target.closest('rect');
      if (!r) return;
      const k = r.getAttribute('data-month');
      const c = counts.get(k) || 0;
      if (!svg._tip) {
        svg._tip = document.createElement('div');
        svg._tip.className = 'tl-tip';
        el.appendChild(svg._tip);
      }
      svg._tip.textContent = `${monthLong(k)} · ${fmtInt(c)} finding${c === 1 ? '' : 's'} · click to filter`;
      const box = el.getBoundingClientRect();
      svg._tip.hidden = false;
    });
    svg.addEventListener('pointerleave', () => { if (svg._tip) svg._tip.hidden = true; });
    // Keep a simple footer summary for assistive tech and quick reading
    const total = rows.length;
    el.setAttribute('aria-label', `Findings by release month: ${months.length} months, ${fmtInt(total)} findings in current view`);
    const note = document.createElement('div');
    note.className = 'tl-note';
    note.textContent = `${monthLong(first)} → ${monthLong(last)} · click a bar to filter that month · stacked by severity`;
    el.appendChild(note);
  }

  function renderLeaders(rows) {
    const el = $('#leaderBars');
    const mode = state.leaderMode;
    const map = new Map();
    for (const b of rows) {
      const k = mode === 'type' ? (b.bug_type || 'Unclassified') : (b.finder || 'Unknown finder');
      if (!map.has(k)) map.set(k, { count: 0, usd: 0, exploit: 0 });
      const o = map.get(k); o.count++; if (b.reward_state === 'paid') o.usd += b.reward_usd || 0; if (b.exploit_wild) o.exploit++;
    }
    const list = Array.from(map.entries()).sort((a, b) => b[1].count - a[1].count).slice(0, 11);
    const max = Math.max(1, ...list.map(([, v]) => v.count));
    const total = rows.length || 1;
    el.innerHTML = '';
    list.forEach(([name, v], i) => {
      const li = document.createElement('li');
      const btn = document.createElement('button');
      btn.type = 'button'; btn.className = 'bar-row';
      btn.innerHTML = `
        <span class="bar-rank">${String(i + 1).padStart(2, '0')}</span>
        <span class="bar-main">
          <span class="bar-line"><span class="bar-name">${esc(name)}</span><span class="bar-val">${fmtInt(v.count)} · ${((v.count / total) * 100).toFixed(1)}%${v.usd ? ' · ' + fmtUsd(v.usd) : ''}</span></span>
          <svg class="bar-track" viewBox="0 0 100 5" preserveAspectRatio="none" aria-hidden="true"><rect x="0" y="0" width="${((v.count / max) * 100).toFixed(1)}" height="5" class="bar-fill"/></svg>
        </span>`;
      btn.title = mode === 'type' ? `Filter bug type: ${name}` : `Filter finder: ${name}`;
      btn.addEventListener('click', () => {
        if (mode === 'type') state.f.bug_type = name; else state.f.finder = name;
        state.page = 1; state.orbNode = null; clearOrbApplied();
        syncFilterControls(); rebuildOrb(); updateUrl(); renderAll();
        switchView('explore');
      });
      li.appendChild(btn); el.appendChild(li);
    });
    if (!list.length) el.innerHTML = '<li class="ins-note">No findings match the current view.</li>';
    $('#leadersToggle').textContent = mode === 'type' ? 'Switch to finders →' : 'Switch to bug types →';
  }

  function renderExploits() {
    const rows = state.bugs.filter((b) => b.exploit_wild).sort((a, b) => (a.first_release_date < b.first_release_date ? 1 : -1));
    const el = $('#exploitList');
    if (!rows.length) { el.innerHTML = '<p class="ins-note">No exploit-in-the-wild notices in the data.</p>'; return; }
    el.innerHTML = rows.map((b) => `
      <button class="exploit-item" type="button" data-cve="${esc(b.cve)}">
        <span class="exploit-item__cve">${esc(b.cve)} <span class="pill pill--${esc(b.severity || 'None')}">${esc(b.severity || '—')}</span></span>
        <span class="exploit-item__desc">${esc(b.desc || b.bug_type || 'No description printed')}</span>
        <span class="exploit-item__meta">${esc(b.component || '—')} · first listed ${esc(b.first_release_date)} · ${esc(b.finder || 'finder not printed')}</span>
      </button>`).join('');
    $$('.exploit-item', el).forEach((btn) => btn.addEventListener('click', () => openInspector(btn.dataset.cve)));
  }

  // ── Ledger rendering ─────────────────────────────────────────────────
  function renderChips() {
    const el = $('#activeChips');
    const chips = [];
    const f = state.f;
    const add = (key, label, val) => chips.push({ key, label, val });
    if (f.q) add('q', 'search', f.q);
    if (f.scope && f.scope !== 'all') add('scope', 'scope', f.scope);
    if (f.severity) add('severity', 'severity', f.severity);
    if (f.bug_type) add('bug_type', 'type', f.bug_type);
    if (f.bug_family) add('bug_family', 'family', f.bug_family);
    if (f.finder) add('finder', 'finder', f.finder);
    if (f.finder_org) add('finder_org', 'org', f.finder_org);
    if (f.component) add('component', 'component', f.component);
    if (f.reward) add('reward', 'reward', rewardLabel(f.reward));
    if (f.month) add('month', 'month', monthLong(f.month));
    if (f.from) add('from', 'from', f.from);
    if (f.to) add('to', 'to', f.to);
    if (state.today.freshCves.length) add('fresh', 'new', `${state.today.freshCves.length} since last check`);
    if (f.exploit) add('exploit', 'flag', 'exploit in wild');
    if (f.paidOnly) add('paidOnly', 'flag', 'paid bounty');
    if (state.orbNode && state.orbNode.depth > 0) {
      add('orb', 'circle', state.orbNode.ancestors().reverse().slice(1).map((n) => n.data.name).join(' › '));
    }
    el.innerHTML = chips.map((c) => `<button class="chip" type="button" data-chip="${c.key}" title="Remove ${esc(c.label)} filter"><b>${esc(c.label)}</b>${esc(c.val)}<span class="chip__x" aria-hidden="true">×</span></button>`).join('');
    $$('.chip', el).forEach((btn) => btn.addEventListener('click', () => {
      const k = btn.dataset.chip;
      if (k === 'orb') {
        state.orbNode = null; clearOrbApplied(); rebuildOrb();
      } else if (k === 'fresh') {
        state.today.freshCves = [];
        state.today.freshSet = null;
        saveTodayState();
        refreshFreshBar();
        rebuildOrb(); updateUrl(); renderAll();
        return;
      } else if (k === 'exploit') f.exploit = false;
      else if (k === 'paidOnly') f.paidOnly = false;
      else if (k === 'scope') f.scope = 'browser';
      else {
        f[k] = '';
        if (k === 'from' || k === 'to') { state.rangeKey = detectRangeKey(f.from, f.to); state.rangeDirty = true; }
        // Removing a field the circle also enforces would otherwise be undone
        // by the hierarchy predicate; drop the circle selection with the chip.
        if (state.orbNode) { state.orbNode = null; clearOrbApplied(); rebuildOrb(); }
      }
      state.page = 1;
      syncFilterControls(); rebuildOrb(); updateUrl(); renderAll();
    }));
  }

  function rewardLabel(v) {
    if (!v) return '';
    if (v === 'paid') return 'paid';
    if (v === 'tbd') return 'TBD';
    if (v === 'na') return 'N/A';
    if (v === 'unknown') return 'unknown';
    if (v.startsWith('ge:')) return `≥ ${fmtUsd(Number(v.slice(3)))}`;
    if (v.startsWith('top:')) return `≥ ${fmtUsd(Number(v.slice(4)))}`;
    return v;
  }

  function renderGroupSummary(rows) {
    const el = $('#groupSummary');
    if (!state.groupBy) { el.hidden = true; el.innerHTML = ''; return; }
    const map = new Map();
    for (const b of rows) {
      const k = groupKey(b, state.groupBy);
      if (!map.has(k)) map.set(k, { n: 0, usd: 0, crit: 0, exploit: 0 });
      const v = map.get(k); v.n++; if (b.reward_state === 'paid') v.usd += b.reward_usd || 0; if (b.severity === 'Critical') v.crit++; if (b.exploit_wild) v.exploit++;
    }
    const list = Array.from(map.entries()).sort((a, b) => b[1].n - a[1].n);
    el.hidden = false;
    el.innerHTML = list.slice(0, 60).map(([name, v]) => {
      const display = state.groupBy === 'month' ? monthLong(name) : name;
      return `<button class="group-card" type="button" data-group="${esc(name)}" title="Click to filter by ${esc(display)}">
        <div class="group-card__name">${esc(display)}</div>
        <div class="group-card__meta">${fmtInt(v.n)} findings · ${v.crit} critical${v.usd ? ' · ' + fmtUsd(v.usd) : ''}${v.exploit ? ' · ' + v.exploit + ' exploited' : ''}</div>
      </button>`;
    }).join('') + (list.length > 60 ? `<div class="ins-note">…and ${list.length - 60} more groups</div>` : '');
    $$('.group-card', el).forEach((btn) => btn.addEventListener('click', () => {
      const name = btn.dataset.group;
      const map = { bug_type: 'bug_type', bug_family: 'bug_family', finder: 'finder', finder_org: 'finder_org', component: 'component', severity: 'severity', month: 'month', reward_state: 'reward' }[state.groupBy];
      if (map) state.f[map] = state.groupBy === 'severity' && name === 'Unrated' ? '' : name;
      if (state.groupBy === 'month') state.f.month = name;
      if (state.groupBy === 'reward_state') state.f.reward = name === 'Paid' ? 'paid' : name === 'TBD' ? 'tbd' : name === 'N/A' ? 'na' : 'unknown';
      state.page = 1; state.orbNode = null; clearOrbApplied();
      syncFilterControls(); rebuildOrb(); updateUrl(); renderAll();
    }));
  }

  function renderLedger() {
    const rows = sortedFiltered();
    const total = rows.length;
    const pageSize = state.pageSize;
    const pages = Math.max(1, Math.ceil(total / pageSize));
    if (state.page > pages) state.page = pages;
    if (state.page < 1) state.page = 1;
    const start = (state.page - 1) * pageSize;
    const slice = rows.slice(start, start + pageSize);

    $('#resultCount').textContent = `${fmtInt(total)} ${total === 1 ? 'finding' : 'findings'}`;
    $('#pageInfo').textContent = total ? `${fmtInt(start + 1)}–${fmtInt(Math.min(total, start + pageSize))} of ${fmtInt(total)} · page ${state.page} / ${pages}` : 'nothing to show';
    $('#prevPage').disabled = state.page <= 1;
    $('#nextPage').disabled = state.page >= pages;
    $('#emptyState').hidden = total > 0;
    $('#ledgerTable').classList.toggle('is-hidden', !total);
    $('#pager').classList.toggle('is-invisible', !total);

    const groupLabel = state.groupBy ? {
      bug_type: 'bug type', bug_family: 'family', finder: 'finder', finder_org: 'organisation',
      component: 'component', severity: 'severity', month: 'month', reward_state: 'reward state',
    }[state.groupBy] : '';
    $('#groupSummary').hidden = !state.groupBy || !total;
    if (state.groupBy && total) {
      const groups = new Set(rows.map((b) => groupKey(b, state.groupBy))).size;
      $('#groupSummary').dataset.note = `${groups} groups by ${groupLabel}`;
    }

    const body = $('#ledgerBody');
    const html = [];
    let lastGroup = null;
    const groupCounts = new Map();
    if (state.groupBy) {
      for (const x of rows) { const k = groupKey(x, state.groupBy); groupCounts.set(k, (groupCounts.get(k) || 0) + 1); }
    }
    for (let i = 0; i < slice.length; i++) {
      const b = slice[i];
      if (state.groupBy) {
        const g = groupKey(b, state.groupBy);
        const gLabel = state.groupBy === 'month' ? monthLong(g) : g;
        if (gLabel !== lastGroup) {
          lastGroup = gLabel;
          const count = groupCounts.get(g) || 0;
          html.push(`<tr class="group-row" aria-hidden="true"><td colspan="9"><span class="group-row__name">${esc(gLabel)}</span><span class="group-row__n">${fmtInt(count)}</span></td></tr>`);
        }
      }
      const sev = b.severity || 'None';
      const reward = b.reward_state === 'paid' ? `<span class="reward--paid">${fmtUsd(b.reward_usd)}</span>` : b.reward_state === 'tbd' ? '<span class="reward--tbd">TBD</span>' : b.reward_state === 'na' ? '<span class="reward--na">N/A</span>' : '<span class="reward--na">—</span>';
      const scopeTag = b.scope !== 'browser' ? `<span class="scope-tag" title="Scope: ${esc(b.scope)}">${b.scope === 'third_party' ? '3P' : b.scope === 'reference' ? 'ref' : esc(b.scope)}</span>` : '';
      const exploitTag = b.exploit_wild ? '<span class="flag-exploit" title="Google is aware an exploit exists in the wild">ITW</span>' : '';
      const liveTag = b._live ? '<span class="scope-tag scope-tag--live" title="Checked live from the Chrome Releases feed in this browser; not in the shared static data">LIVE</span>' : '';
      const desc = b.desc && b.desc !== b.bug_type ? `<span class="cell-desc">${esc(b.desc)}</span>` : '';
      html.push(`<tr data-cve="${esc(b.cve)}" class="${state.selectedCve === b.cve ? 'is-active' : ''}">
        <td class="col-cve"><span class="cell-cve"><a href="#cve=${esc(b.cve)}" data-open="${esc(b.cve)}">${esc(b.cve)}</a>${exploitTag}${liveTag}${scopeTag}</span>${b.bug_id ? `<span class="cell-sub">bug ${esc(b.bug_id)}</span>` : ''}</td>
        <td class="col-sev"><span class="pill pill--${esc(sev)}">${esc(b.severity || '—')}</span></td>
        <td class="col-type">${esc(b.bug_type || '—')}${desc}</td>
        <td class="col-comp">${esc(b.component || '—')}</td>
        <td class="col-finder"><span class="cell-finder"><span class="finder-name">${esc(b.finder || '—')}</span>${b.finder_org ? `<span class="finder-org">${esc(b.finder_org)}</span>` : ''}</span></td>
        <td class="col-date cell-mono">${esc(b.reported_date || '—')}</td>
        <td class="col-reward cell-mono">${reward}</td>
        <td class="col-rel"><span class="cell-mono">${esc(b.first_release_date || '—')}</span></td>
        <td class="col-apps cell-mono">${b.appearances_count || 1}</td>
      </tr>`);
    }
    body.innerHTML = html.join('');

    // bind row events
    $$('#ledgerBody tr[data-cve]').forEach((tr) => {
      tr.addEventListener('click', (ev) => {
        if (ev.target.closest('a')) return;
        openInspector(tr.dataset.cve);
      });
      tr.addEventListener('dblclick', () => openInspector(tr.dataset.cve));
    });
    $$('#ledgerBody a[data-open]').forEach((a) => a.addEventListener('click', (ev) => {
      ev.preventDefault(); openInspector(a.dataset.open);
    }));

    // header sort state
    $$('#ledgerTable thead th').forEach((th) => {
      const btn = th.querySelector('button');
      if (!btn) return;
      const is = btn.dataset.sort === state.sort.key;
      th.classList.toggle('is-sorted', is);
      th.dataset.dir = is ? state.sort.dir : '';
      th.setAttribute('aria-sort', is ? (state.sort.dir === 'asc' ? 'ascending' : 'descending') : 'none');
    });
  }

  function sortedFiltered() {
    // Ledger rows = select filters + orb node membership (the orb node can encode
    // range buckets/families the selects cannot).
    let rows = filtered();
    if (state.orbNode && state.orbNode.depth > 0) rows = rows.filter((b) => rowInOrbNode(b, state.orbNode));
    rows = sortRows(rows);
    if (state.groupBy) {
      // Keep groups contiguous: order by group size, then group key, then the
      // user's chosen sort inside each group.
      const counts = new Map();
      for (const b of rows) { const k = groupKey(b, state.groupBy); counts.set(k, (counts.get(k) || 0) + 1); }
      const rank = new Map();
      Array.from(counts.entries()).sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))).forEach(([k], i) => rank.set(k, i));
      rows = rows.slice().sort((a, b) => (rank.get(groupKey(a, state.groupBy)) - rank.get(groupKey(b, state.groupBy))));
    }
    return rows;
  }

  // ── Filters UI ───────────────────────────────────────────────────────
  function fillSelect(el, options, current, placeholder) {
    const html = [];
    if (placeholder != null) html.push(`<option value="">${esc(placeholder)}</option>`);
    for (const o of options) {
      const val = typeof o === 'string' ? o : o.value;
      const label = typeof o === 'string' ? o : o.label;
      html.push(`<option value="${esc(val)}"${String(val) === String(current) ? ' selected' : ''}>${esc(label)}</option>`);
    }
    el.innerHTML = html.join('');
  }

  function buildFilterOptions() {
    // Options are computed from the browser + third-party + reference rows so
    // changing scope never hides the option you need.
    const all = state.bugs;
    const scopeCount = new Map();
    all.forEach((b) => scopeCount.set(b.scope, (scopeCount.get(b.scope) || 0) + 1));
    fillSelect($('#fScope'), [
      { value: 'browser', label: `Browser fixes (${fmtInt(scopeCount.get('browser') || 0)})` },
      { value: 'third_party', label: `Third-party OS/kernel (${fmtInt(scopeCount.get('third_party') || 0)})` },
      { value: 'reference', label: `Cross-reference only (${fmtInt(scopeCount.get('reference') || 0)})` },
      { value: 'all', label: `All scopes (${fmtInt(all.length)})` },
    ], state.f.scope, null);

    fillSelect($('#fSeverity'), SEV_ORDER, state.f.severity, 'Any severity');

    const typeCount = new Map();
    all.forEach((b) => { if (b.bug_type) typeCount.set(b.bug_type, (typeCount.get(b.bug_type) || 0) + 1); });
    const typeOpts = Array.from(typeCount.entries()).sort((a, b) => b[1] - a[1]).map(([t, n]) => ({ value: t, label: `${t} (${n})` }));
    fillSelect($('#fType'), typeOpts, state.f.bug_type, 'Any bug type');

    const famCount = new Map();
    all.forEach((b) => { if (b.bug_family) famCount.set(b.bug_family, (famCount.get(b.bug_family) || 0) + 1); });
    fillSelect($('#fFamily'), Array.from(famCount.entries()).sort((a, b) => b[1] - a[1]).map(([t, n]) => ({ value: t, label: `${t} (${n})` })), state.f.bug_family, 'Any family');

    const finderCount = new Map();
    all.forEach((b) => { if (b.finder) finderCount.set(b.finder, (finderCount.get(b.finder) || 0) + 1); });
    const finderOpts = Array.from(finderCount.entries()).sort((a, b) => b[1] - a[1]).map(([t, n]) => ({ value: t, label: `${t} (${n})` }));
    fillSelect($('#fFinder'), finderOpts, state.f.finder, 'Any finder');

    const orgCount = new Map();
    all.forEach((b) => { if (b.finder_org) orgCount.set(b.finder_org, (orgCount.get(b.finder_org) || 0) + 1); });
    fillSelect($('#fOrg'), Array.from(orgCount.entries()).sort((a, b) => b[1] - a[1]).map(([t, n]) => ({ value: t, label: `${t} (${n})` })), state.f.finder_org, 'Any organisation');

    const compCount = new Map();
    all.forEach((b) => { if (b.component) compCount.set(b.component, (compCount.get(b.component) || 0) + 1); });
    const compOpts = Array.from(compCount.entries()).sort((a, b) => b[1] - a[1]).map(([t, n]) => ({ value: t, label: `${t} (${n})` }));
    fillSelect($('#fComponent'), compOpts, state.f.component, 'Any component');

    fillSelect($('#fReward'), [
      { value: 'paid', label: 'Paid bounty' },
      { value: 'tbd', label: 'TBD' },
      { value: 'na', label: 'N/A' },
      { value: 'unknown', label: 'Not printed' },
      { value: 'top:1', label: '≥ $1' },
      { value: 'top:1000', label: '≥ $1,000' },
      { value: 'top:3000', label: '≥ $3,000' },
      { value: 'top:5000', label: '≥ $5,000' },
      { value: 'top:10000', label: '≥ $10,000' },
      { value: 'top:30000', label: '≥ $30,000' },
      { value: 'top:50000', label: '≥ $50,000' },
    ], state.f.reward, 'Any reward');

    const months = Array.from(new Set(all.map((b) => b._month).filter(Boolean))).sort();
    fillSelect($('#fMonth'), months.map((m) => ({ value: m, label: monthLong(m) })), state.f.month, 'Any month');

    // releases filters
    const channels = Array.from(new Set(state.releases.map((r) => r.channel))).sort();
    fillSelect($('#rChannel'), channels, state.releases.channel, 'All channels');
    const platforms = Array.from(new Set(state.releases.map((r) => r.platform))).sort();
    fillSelect($('#rPlatform'), platforms, state.releases.platform, 'All platforms');
  }

  function syncFilterControls() {
    const f = state.f;
    $('#fScope').value = f.scope || 'browser';
    $('#fSeverity').value = f.severity;
    $('#fType').value = f.bug_type;
    $('#fFamily').value = f.bug_family;
    $('#fFinder').value = f.finder;
    $('#fOrg').value = f.finder_org;
    $('#fComponent').value = f.component;
    $('#fReward').value = f.reward;
    $('#fMonth').value = f.month;
    $('#fFrom').value = f.from || '';
    $('#fTo').value = f.to || '';
    const rk = state.rangeKey || detectRangeKey(f.from, f.to);
    $$('#datePresets button').forEach((b) => b.classList.toggle('is-active', false));
    $$('#dateYears button').forEach((b) => b.classList.toggle('is-active', f.from === b.dataset.year + '-01-01' && f.to === b.dataset.year + '-12-31'));
    $('#fExploit').checked = f.exploit;
    $('#fWithReward').checked = f.paidOnly;
    $('#globalSearch').value = f.q;
    $('#groupBy').value = state.groupBy;
  }

  function bindFilters() {
    const on = (id, key, transform) => {
      $(id).addEventListener('change', (e) => {
        state.f[key] = transform ? transform(e.target.value) : e.target.value;
        state.page = 1;
        if (key === 'scope' || key === 'severity' || key === 'bug_type' || key === 'bug_family' || key === 'finder' || key === 'finder_org' || key === 'component' || key === 'reward' || key === 'month') {
          // select-driven filter changes supersede orb's control of that field
          state.orbNode = null;
          state.orbApplied = {};
        }
        rebuildOrb(); updateUrl(); renderAll();
      });
    };
    on('#fScope', 'scope');
    on('#fSeverity', 'severity');
    on('#fType', 'bug_type');
    on('#fFamily', 'bug_family');
    on('#fFinder', 'finder');
    on('#fOrg', 'finder_org');
    on('#fComponent', 'component');
    on('#fReward', 'reward');
    on('#fMonth', 'month');
    const applyDate = (from, to) => {
      state.f.from = from || '';
      state.f.to = to || '';
      state.f.month = '';
      state.rangeKey = detectRangeKey(state.f.from, state.f.to);
      state.rangeDirty = true;
      state.page = 1; state.orbNode = null; state.orbApplied = {};
      syncFilterControls(); rebuildOrb(); updateUrl(); renderAll();
    };
    const onManualDate = (which) => (e) => {
      state.f[which] = e.target.value;
      state.f.month = '';
      state.rangeKey = detectRangeKey(state.f.from, state.f.to);
      state.rangeDirty = true;
      state.page = 1; state.orbNode = null; state.orbApplied = {};
      syncFilterControls(); rebuildOrb(); updateUrl(); renderAll();
    };
    $('#fFrom').addEventListener('change', onManualDate('from'));
    $('#fTo').addEventListener('change', onManualDate('to'));
    const todayStr = () => new Date().toISOString().slice(0, 10);
    const shiftDays = (n) => { const d = new Date(); d.setDate(d.getDate() - n); return d.toISOString().slice(0, 10); };
    const buildYears = () => {
      const years = Array.from(new Set(state.bugs.map((b) => b._month.slice(0, 4)).filter((y) => /^\d{4}$/.test(y)))).sort().reverse();
      $('#dateYears').innerHTML = years.map((y) => `<button type="button" data-year="${y}">${y}</button>`).join('');
      $$('#dateYears button').forEach((btn) => btn.addEventListener('click', () => {
        const y = btn.dataset.year;
        state.rangeDirty = true;
        if (state.f.from === `${y}-01-01` && state.f.to === `${y}-12-31`) { state.rangeKey = 'all'; applyDate('', ''); }
        else { state.rangeKey = 'custom'; applyDate(`${y}-01-01`, `${y}-12-31`); }
      }));
    };
    buildYears();
    $('#datePresets').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-preset]');
      if (!btn) return;
      const p = btn.dataset.preset;
      $$('#datePresets button').forEach((b) => b.classList.toggle('is-active', b === btn));
      const last = DATA_LAST_DATE();
      if (p === 'all') { state.rangeKey = 'all'; state.rangeDirty = true; applyDate('', ''); }
      else if (p === '6m') { const b = rangeBounds('6m'); state.rangeKey = '6m'; state.rangeDirty = true; applyDate(b.from, b.to); }
      else if (p === '12m') { const b = rangeBounds('12m'); state.rangeKey = '12m'; state.rangeDirty = true; applyDate(b.from, b.to); }
      else if (p === 'today') applyDate(last, last);
      else if (p === '7d') { const b = shiftDays(6); applyDate(b, todayStr()); }
      else if (p === '30d') { const b = shiftDays(29); applyDate(b, todayStr()); }
      else if (p === '90d') { const b = shiftDays(89); applyDate(b, todayStr()); }
      else if (p === 'year') { const y = last.slice(0, 4); applyDate(`${y}-01-01`, `${y}-12-31`); }
      else if (p === 'lastyear') { const y = Number(last.slice(0, 4)) - 1; applyDate(`${y}-01-01`, `${y}-12-31`); }
    });
    $('#fExploit').addEventListener('change', (e) => { state.f.exploit = e.target.checked; state.page = 1; rebuildOrb(); updateUrl(); renderAll(); });
    $('#fWithReward').addEventListener('change', (e) => { state.f.paidOnly = e.target.checked; state.page = 1; rebuildOrb(); updateUrl(); renderAll(); });

    const search = $('#globalSearch');
    const applySearch = debounce(() => {
      state.f.q = search.value;
      state.page = 1;
      rebuildOrb(); updateUrl(); renderAll();
      if (state.view !== 'explore' && search.value.trim()) switchView('explore');
    }, 110);
    search.addEventListener('input', applySearch);
    search.addEventListener('keydown', (e) => { if (e.key === 'Escape') { search.value = ''; applySearch(); search.blur(); } });

    $('#emptyReset').addEventListener('click', () => $('#resetFilters').click());
    $('#resetFilters').addEventListener('click', () => {
      const rb = rangeBounds(DEFAULT_RANGE);
      state.f = { q: '', scope: 'browser', severity: '', bug_type: '', bug_family: '', finder: '', finder_org: '', component: '', reward: '', month: '', from: rb.from, to: rb.to, exploit: false, paidOnly: false };
      state.orbNode = null;
      state.orbApplied = {};
      state.rangeKey = DEFAULT_RANGE;
      state.rangeDirty = false;
      state.page = 1;
      syncFilterControls(); rebuildOrb(); updateUrl(); renderAll();
    });

    $('#groupBy').addEventListener('change', (e) => { state.groupBy = e.target.value; state.page = 1; renderGroupSummary(sortedFiltered()); renderLedger(); });
    $('#pageSize').addEventListener('change', (e) => { state.pageSize = Number(e.target.value); state.page = 1; renderLedger(); });
    $('#prevPage').addEventListener('click', () => { state.page--; renderLedger(); window.scrollTo({ top: 0, behavior: 'smooth' }); });
    $('#nextPage').addEventListener('click', () => { state.page++; renderLedger(); window.scrollTo({ top: 0, behavior: 'smooth' }); });

    $$('#ledgerTable thead button[data-sort]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.sort;
        if (state.sort.key === key) state.sort.dir = state.sort.dir === 'desc' ? 'asc' : 'desc';
        else { state.sort.key = key; state.sort.dir = ['cve', 'first_release_date', 'reported_date', 'finder', 'bug_type', 'component'].includes(key) ? 'asc' : 'desc'; }
        state.page = 1;
        renderLedger();
      });
    });

    $('#exportCsv').addEventListener('click', exportCsv);
  }

  function csvCell(v) {
    const s = String(v ?? '');
    return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }

  function exportCsv() {
    const rows = sortedFiltered();
    const cols = ['cve', 'bug_id', 'severity', 'scope', 'bug_type', 'bug_family', 'component', 'finder', 'finder_org', 'reported_date', 'reward_state', 'reward_usd', 'exploit_wild', 'first_release_date', 'last_release_date', 'appearances_count', 'desc', 'issue_url', 'nvd_url', 'source_url'];
    const lines = [cols.join(',')];
    for (const b of rows) lines.push(cols.map((c) => csvCell(b[c])).join(','));
    const blob = new Blob([lines.join('\n') + '\n'], { type: 'text/csv;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `chrome-security-ledger-${rows.length}-rows.csv`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    toast(`Exported ${fmtInt(rows.length)} rows as CSV`);
  }

  // ── Releases view ────────────────────────────────────────────────────
  function renderReleases() {
    const onlySecurity = $('#onlySecurity').checked;
    const channel = $('#rChannel').value;
    const platform = $('#rPlatform').value;
    state.releases.onlySecurity = onlySecurity;
    let rows = state.releases.slice().sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : b.id - a.id));
    if (onlySecurity) rows = rows.filter((r) => r.is_security);
    if (channel) rows = rows.filter((r) => r.channel === channel);
    if (platform) rows = rows.filter((r) => r.platform === platform);
    $('#releaseCount').textContent = `${fmtInt(rows.length)} of ${fmtInt(state.releases.length)} posts`;
    const el = $('#releaseList');
    // Render in chunks to keep DOM light; 120 security posts is fine uncapped,
    // but non-security (663) gets a simple cap hint.
    const cap = 400;
    const shown = rows.slice(0, cap);
    el.innerHTML = shown.map((r) => {
      const cves = r.cve_ids || [];
      return `<details class="release" data-id="${r.id}">
        <summary>
          <span class="release__date">${esc(r.date)}</span>
          <span class="release__chan">${esc(r.channel)}</span>
          <span class="release__title">${esc(r.title)}${r.versions?.length ? `<small>${esc(r.versions.slice(0, 3).join(' · '))}</small>` : ''}</span>
          <span class="release__counts">${r.is_security ? `<b>${fmtInt(cves.length)}</b> CVEs${r.claimed_fixes ? ` · claims <b>${fmtInt(r.claimed_fixes)}</b>` : ''}` : 'no CVE list'}</span>
        </summary>
        <div class="release__body">
          <div class="release__links">
            <a href="${esc(r.url)}" target="_blank" rel="noopener">Original post ↗</a>
            ${r.author ? `<span class="release__vers">by ${esc(r.author)}</span>` : ''}
            ${r.versions?.length ? `<span class="release__vers">versions: ${esc(r.versions.join(', '))}</span>` : ''}
            ${cves.length ? `<button class="btn btn--ghost btn--sm" type="button" data-rel-cves="${r.id}">Show ${fmtInt(cves.length)} CVEs in Ledger</button>` : ''}
          </div>
          <div class="release__cves">${cves.slice(0, 200).map((c) => {
            const b = state.byCve.get(c);
            const sev = b?.severity || 'None';
            return `<button class="cve-mini cve-mini--${esc(sev)}" type="button" data-open-cve="${esc(c)}" title="${esc(b?.desc || b?.bug_type || c)}">${esc(c)}</button>`;
          }).join('')}${cves.length > 200 ? `<span class="ins-note">+${cves.length - 200} more</span>` : ''}</div>
          ${!cves.length ? '<p class="ins-note">This post lists no CVEs (stability and performance update).</p>' : ''}
        </div>
      </details>`;
    }).join('') + (rows.length > cap ? `<p class="ins-note">Showing first ${cap} of ${fmtInt(rows.length)} posts. Narrow with the filters above to see the rest.</p>` : '');

    $$('#releaseList .cve-mini').forEach((btn) => btn.addEventListener('click', (ev) => {
      ev.preventDefault(); ev.stopPropagation();
      openInspector(btn.dataset.openCve);
    }));
    $$('#releaseList [data-rel-cves]').forEach((btn) => btn.addEventListener('click', (ev) => {
      ev.preventDefault(); ev.stopPropagation();
      const rel = state.releaseById.get(Number(btn.dataset.relCves));
      if (!rel) return;
      // jump to ledger filtered by this release's CVEs via search can't OR; use month + scope all and list
      state.f.month = (rel.date || '').slice(0, 7);
      state.f.scope = 'all'; state.f.q = ''; state.orbNode = null; state.orbApplied = {}; state.page = 1;
      syncFilterControls(); rebuildOrb(); updateUrl(); renderAll();
      switchView('explore');
      toast(`Ledger filtered to ${monthLong(state.f.month)}. ${cvesNote(rel)}`);
    }));
  }
  function cvesNote(rel) { return `${(rel.cve_ids || []).length} CVEs in this release (some may first appear in other months).`; }

  // ── Inspector drawer ─────────────────────────────────────────────────
  function openInspector(cve) {
    const b = state.byCve.get(cve);
    if (!b) return;
    state.selectedCve = cve;
    updateUrl();
    $('#inspector').classList.add('is-open');
    $('#inspector').setAttribute('aria-hidden', 'false');
    $('#scrim').hidden = false;
    $('#insEyebrow').textContent = `${b._live ? 'Live · local only · ' : ''}${b.bug_family || 'Finding'} · ${b.scope}`;
    $('#insTitle').textContent = b.cve;
    const sev = b.severity || 'None';
    const rewardLine = b.reward_state === 'paid' ? `${fmtUsd(b.reward_usd)} <span class="ins-note">(${esc(b.reward_raw || '')})</span>` : b.reward_state === 'tbd' ? 'TBD (not disclosed at posting)' : b.reward_state === 'na' ? 'N/A (no reward / internal)' : 'Not printed';
    const chain = (() => {
      if (!state.orbNode || state.orbNode.depth === 0) return '';
      return state.orbNode.ancestors().reverse().slice(1).map((n) => n.data.name).join(' › ');
    })();
    const apps = b.appearances.slice().reverse();
    $('#insBody').innerHTML = `
      <div class="ins-desc"><strong>${esc(b.bug_type || 'Unclassified')}</strong>${b.component ? ` in <strong>${esc(b.component)}</strong>` : ''}${b.desc && b.desc !== b.bug_type ? `<div class="ins-note ins-note--top">Printed as: “${esc(b.desc)}”</div>` : ''}</div>

      <div class="ins-grid">
        <div class="ins-cell"><div class="ins-cell__k">Severity</div><div class="ins-cell__v"><span class="pill pill--${esc(sev)}">${esc(b.severity || 'not printed')}</span>${b.exploit_wild ? ' <span class="flag-exploit">IN THE WILD</span>' : ''}</div></div>
        <div class="ins-cell"><div class="ins-cell__k">Scope</div><div class="ins-cell__v">${esc(b.scope)}</div></div>
        <div class="ins-cell"><div class="ins-cell__k">Finder</div><div class="ins-cell__v">${esc(b.finder || 'not printed')}${b.finder_org ? `<div class="ins-note">${esc(b.finder_org)}</div>` : ''}${b.finder_note ? `<div class="ins-note">${esc(b.finder_note)}</div>` : ''}</div></div>
        <div class="ins-cell"><div class="ins-cell__k">Reported</div><div class="ins-cell__v mono">${esc(b.reported_date || 'not printed')}</div></div>
        <div class="ins-cell"><div class="ins-cell__k">Reward</div><div class="ins-cell__v mono">${rewardLine}</div></div>
        <div class="ins-cell"><div class="ins-cell__k">Chromium bug</div><div class="ins-cell__v mono">${b.bug_id ? esc(b.bug_id) : 'not printed'}</div></div>
        <div class="ins-cell"><div class="ins-cell__k">First listed</div><div class="ins-cell__v mono">${esc(b.first_release_date)}</div></div>
        <div class="ins-cell"><div class="ins-cell__k">Last listed</div><div class="ins-cell__v mono">${esc(b.last_release_date)}</div></div>
        <div class="ins-cell"><div class="ins-cell__k">CVE year</div><div class="ins-cell__v mono">${esc(b.cve_year)}</div></div>
        <div class="ins-cell"><div class="ins-cell__k">Listings</div><div class="ins-cell__v mono">${fmtInt(b.appearances_count)} release${b.appearances_count === 1 ? '' : 's'}</div></div>
      </div>

      ${b.reporter_raw ? `<div class="ins-section"><h3>Raw reporter string</h3><div class="ins-quote">${esc(b.reporter_raw)}</div></div>` : ''}

      <div class="ins-section">
        <h3>Links</h3>
        <div class="ins-links">
          ${b.issue_url ? `<a class="btn" href="${esc(b.issue_url)}" target="_blank" rel="noopener">Chromium issue ↗</a>` : ''}
          <a class="btn" href="${esc(b.nvd_url)}" target="_blank" rel="noopener">NVD ↗</a>
          <a class="btn" href="${esc(b.source_url)}" target="_blank" rel="noopener">Original bulletin ↗</a>
          ${chain ? `<button class="btn btn--ghost" type="button" id="insFilterOrb">Filter circle: ${esc(chain)}</button>` : ''}
        </div>
      </div>

      <div class="ins-section">
        <h3>Release appearances <span class="ins-note">(newest first)</span></h3>
        <div class="ins-apps">
          ${apps.map((a) => `<button class="ins-app" type="button" data-app-rel="${a.release_id}">
            <span class="ins-app__date">${esc(a.date)}</span>
            <span class="ins-app__title">${esc(state.releaseById.get(a.release_id)?.title || 'Release #' + a.release_id)}</span>
            <span class="ins-app__chan">${esc(a.channel)}${a.severity && a.severity !== b.severity ? ' · ' + esc(a.severity) : ''}${a.reward_state === 'paid' && a.reward_usd !== b.reward_usd ? ' · ' + fmtUsd(a.reward_usd) : ''}</span>
          </button>`).join('')}
        </div>
      </div>

      <p class="ins-note">Data as printed in Chrome Releases. Attribution and classification are normalized; verify against the original bulletin before citing.</p>`;

    const filterBtn = $('#insFilterOrb');
    if (filterBtn) filterBtn.addEventListener('click', () => {
      if (state.orbNode) { closeInspector(); switchView('explore'); }
    });
    $$('#insBody .ins-app').forEach((btn) => btn.addEventListener('click', () => {
      const r = state.releaseById.get(Number(btn.dataset.appRel));
      if (r) window.open(r.url, '_blank', 'noopener');
    }));
    $('#insCopy').onclick = async () => {
      const url = new URL(location.href);
      const p = new URLSearchParams(url.hash.replace(/^#/, ''));
      p.set('cve', cve);
      url.hash = p.toString();
      try { await navigator.clipboard.writeText(url.toString()); toast('Link copied to clipboard'); }
      catch { toast('Could not copy link'); }
    };
    // highlight row
    $$('#ledgerBody tr[data-cve]').forEach((tr) => tr.classList.toggle('is-active', tr.dataset.cve === cve));
  }

  function closeInspector() {
    state.selectedCve = null;
    updateUrl();
    $('#inspector').classList.remove('is-open');
    $('#inspector').setAttribute('aria-hidden', 'true');
    $('#scrim').hidden = true;
    $$('#ledgerBody tr[data-cve]').forEach((tr) => tr.classList.remove('is-active'));
  }

  // ── View switching & URL state ───────────────────────────────────────
  const VIEWS = ['overview', 'explore', 'releases', 'about'];

  function switchView(view, { push = true } = {}) {
    if (!VIEWS.includes(view)) view = 'overview';
    state.view = view;
    $$('.view').forEach((s) => { s.hidden = s.dataset.view !== view; });
    $$('.tab').forEach((t) => t.setAttribute('aria-selected', t.dataset.view === view ? 'true' : 'false'));
    if (push) updateUrl();
    if (view === 'overview') { if (state.orbNode) renderOrb(); else rebuildOrb(); }
    if (view === 'releases') renderReleases();
    if (view === 'explore') renderLedger();
    if (view === 'about') renderAbout();
  }

  function updateUrl() {
    const p = new URLSearchParams();
    p.set('view', state.view);
    const f = state.f;
    if (f.q) p.set('q', f.q);
    if (f.scope && f.scope !== 'browser') p.set('scope', f.scope);
    for (const k of ['severity', 'bug_type', 'bug_family', 'finder', 'finder_org', 'component', 'reward', 'month']) if (f[k]) p.set(k, f[k]);
    if (f.from) p.set('from', f.from);
    if (f.to) p.set('to', f.to);
    if (state.rangeKey && (state.rangeDirty || state.rangeKey === 'all')) p.set('range', state.rangeKey);
    if (state.today.freshCves.length) p.set('fresh', '1');
    if (f.exploit) p.set('exploit', '1');
    if (f.paidOnly) p.set('paid', '1');
    if (state.lens !== 'type') p.set('lens', state.lens);
    if (state.orbNode && state.orbNode.depth > 0) p.set('orb', JSON.stringify(orbPath(state.orbNode)));
    if (state.selectedCve) p.set('cve', state.selectedCve);
    if (state.page > 1) p.set('page', state.page);
    if (state.groupBy) p.set('group', state.groupBy);
    if (state.sort.key !== 'reward_usd' || state.sort.dir !== 'desc') { p.set('sort', state.sort.key); p.set('dir', state.sort.dir); }
    const hash = '#' + p.toString();
    if (location.hash !== hash) history.replaceState(null, '', hash);
  }

  function readUrl() {
    const raw = location.hash.replace(/^#/, '');
    const p = new URLSearchParams(raw);
    const f = state.f;
    state.view = VIEWS.includes(p.get('view')) ? p.get('view') : 'overview';
    if (p.has('q')) f.q = p.get('q');
    if (p.has('scope')) f.scope = p.get('scope');
    for (const k of ['severity', 'bug_type', 'bug_family', 'finder', 'finder_org', 'component', 'reward', 'month', 'from', 'to']) if (p.has(k)) f[k] = p.get(k);
    state._wantFresh = p.get('fresh') === '1';
    state._rangeFromUrl = p.get('range') || null;
    // "range=all" is explicit even with empty from/to; plain empty URL means default 6m.
    if (p.get('range') === 'all') { f.from = ''; f.to = ''; }
    f.exploit = p.get('exploit') === '1';
    f.paidOnly = p.get('paid') === '1';
    if (p.has('group')) state.groupBy = p.get('group');
    if (p.has('sort')) { state.sort.key = p.get('sort'); state.sort.dir = p.get('dir') === 'asc' ? 'asc' : 'desc'; }
    if (p.has('page')) state.page = Math.max(1, Number(p.get('page')) || 1);
    const LENSES = ['type', 'finder', 'severity', 'month', 'reward'];
    state.lens = LENSES.includes(p.get('lens')) ? p.get('lens') : 'type';
    state._initialOrb = null;
    if (p.has('orb')) { try { state._initialOrb = JSON.parse(p.get('orb')); } catch { state._initialOrb = null; } }
    state._initialCve = p.get('cve') || null;
  }

  function bindUrlEvents() {
    window.addEventListener('hashchange', () => {
      if (location.hash.startsWith('#cve=')) {
        const cve = location.hash.slice(5);
        if (state.byCve.has(cve)) openInspector(cve);
        return;
      }
      readUrl(); syncFilterControls(); rebuildOrb();
      if (state._initialOrb) {
        const restored = restoreOrbPath(state._initialOrb);
        if (restored) { state.orbNode = restored; applyOrbToFilters(); }
      }
      $$('#lensSeg button').forEach((b) => b.classList.toggle('is-active', b.dataset.lens === state.lens));
      switchView(state.view, { push: false });
      renderAll();
      if (state._initialCve && state.byCve.has(state._initialCve)) openInspector(state._initialCve);
    });
  }

  // ── About / coverage ────────────────────────────────────────────────
  function renderAbout() {
    const meta = state.meta;
    if (!meta) return;
    const c = meta.counts;
    const cov = [
      ['Description / title', c.bugs_with_description, c.bugs_total],
      ['Finder named', c.bugs_with_finder, c.bugs_total],
      ['Reported date', c.bugs_with_reported_date, c.bugs_total],
      ['Chromium issue id', c.bugs_with_bug_id, c.bugs_total],
      ['Paid reward disclosed', c.bugs_with_paid_reward, c.bugs_total],
    ];
    $('#coverageList').innerHTML = cov.map(([label, n, total]) => {
      const pct = total ? (n / total) * 100 : 0;
      return `<div class="cov-row"><span>${label}</span><span class="cov-row__val">${pct.toFixed(0)}% · ${fmtInt(n)}</span><svg class="cov-row__bar" viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true"><rect x="0" y="0" width="${pct.toFixed(1)}" height="4" class="cov-row__fill${pct < 70 ? ' is-warn' : ''}"/></svg></div>`;
    }).join('') + `<p class="ins-note ins-note--top">Coverage is over all ${fmtInt(c.bugs_total)} canonical CVEs in the ledger, including compact Extended Stable entries that print only a bug id, severity and CVE.</p>`;
    const kv = [
      ['feed updated', meta.generated_at],
      ['first release', meta.range.first_release],
      ['last release', meta.range.last_release],
      ['posts in range', fmtInt(c.releases_all)],
      ['security bulletins', fmtInt(c.releases_security)],
      ['canonical CVEs', fmtInt(c.bugs_total)],
      ['release listings', fmtInt(c.appearances_total)],
      ['unique finders', fmtInt(c.unique_finders)],
      ['unique orgs', fmtInt(c.unique_orgs)],
      ['unique components', fmtInt(c.unique_components)],
      ['bug types', fmtInt(c.unique_bug_types)],
      ['paid bounty total', fmtUsd(c.total_reward_usd)],
      ['exploited in wild', fmtInt(c.bugs_exploit_wild)],
    ];
    $('#buildKv').innerHTML = kv.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
    const repo = $('#repoLink');
    if (repo) {
      // If hosted on GitHub Pages, point at the repo root.
      const host = location.hostname;
      if (host.endsWith('.github.io')) {
        const user = host.split('.')[0];
        const seg = location.pathname.split('/').filter(Boolean)[0];
        repo.href = `https://github.com/${user}/${seg || (user + '.github.io')}`;
      }
    }
  }

  // ── Aggregated render ───────────────────────────────────────────────
  function renderAll() {
    const rows = sortedFiltered();
    renderStats(rows);
    renderTimeline(rows);
    renderLeaders(rows);
    renderExploits();
    renderChips();
    renderGroupSummary(rows);
    renderLedger();
    syncRangeUi();
  }

  function updateChrome() {
    const meta = state.meta;
    // The static counts come from meta.json; local live additions are counted
    // separately so the shared-data numbers stay trustworthy and visibly
    // distinguish "checked in this browser" from "committed in the repo".
    const bugs = state.bugs;
    const browser = bugs.filter((b) => b.scope === 'browser');
    const paid = browser.filter((b) => b.reward_state === 'paid');
    const paidUsd = paid.reduce((s, b) => s + (b.reward_usd || 0), 0);
    const exploit = browser.filter((b) => b.exploit_wild).length;
    const live = bugs.filter((b) => b._live);
    const liveBrowser = live.filter((b) => b.scope === 'browser');
    const lastDates = bugs.map((b) => b.first_release_date).filter(Boolean).sort();
    const firstDate = lastDates[0] || meta.range.first_release;
    const lastDate = lastDates[lastDates.length - 1] || meta.range.last_release;
    const liveText = live.length ? ` · +${live.length} live (local)` : '';
    const liveBrowserText = liveBrowser.length ? ` · +${liveBrowser.length} live (local)` : '';
    $('#rangeText').textContent = `${firstDate} → ${lastDate}${live.length ? ' · +local' : ''}`;
    $('#builtText').textContent = `feed updated ${meta.generated_at.slice(0, 10)}`;
    $('#tickerRange').textContent = `${firstDate} → ${lastDate}`;
    $('#tickerBugs').textContent = `${fmtInt(browser.length)} browser CVEs${liveBrowserText}`;
    $('#tickerPaid').textContent = `${fmtInt(paid.length)} CVEs · ${fmtUsd(paidUsd)}${live.length ? ' · local additions not priced' : ''}`;
    $('#tickerExploit').innerHTML = `<span class="hi">${fmtInt(exploit)}</span>`;
    $('#tickerLast').textContent = lastDate;
  }

  // ── Theme & global shortcuts ────────────────────────────────────────
  function setTheme(theme, persist = true) {
    state.theme = theme;
    document.documentElement.dataset.theme = theme;
    if (persist) { try { localStorage.setItem('csl-theme', theme); } catch {} }
    if (state.orbRoot) renderOrb();
    if (state.bugs.length) renderTimeline(sortedFiltered());
  }
  function initTheme() {
    let t = null;
    try { t = localStorage.getItem('csl-theme'); } catch {}
    if (!t) t = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    setTheme(t, false);
    $('#themeToggle').addEventListener('click', () => setTheme(isDark() ? 'light' : 'dark'));
  }

  function bindHomeRange() {
    const presets = $('#homePresets');
    if (!presets) return;
    presets.addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-range]');
      if (!btn) return;
      const k = btn.dataset.range;
      state.rangeDirty = k !== DEFAULT_RANGE || true;
      applyRange(k);
    });
    $('#homeApply').addEventListener('click', () => {
      const from = $('#homeFrom').value || '';
      const to = $('#homeTo').value || '';
      state.f.from = from; state.f.to = to; state.f.month = '';
      state.rangeKey = detectRangeKey(from, to);
      state.rangeDirty = true;
      state.page = 1; state.orbNode = null; state.orbApplied = {};
      syncFilterControls(); rebuildOrb(); updateUrl(); renderAll();
    });
    $('#homeReset').addEventListener('click', () => { applyRange(DEFAULT_RANGE); });
  }

  function bindGlobal() {
    $$('.tab').forEach((tab) => tab.addEventListener('click', () => switchView(tab.dataset.view)));
    $('#lensSeg').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-lens]');
      if (!btn) return;
      state.lens = btn.dataset.lens;
      $$('#lensSeg button').forEach((b) => b.classList.toggle('is-active', b === btn));
      state.orbNode = null;
      clearOrbApplied();
      syncFilterControls();
      state.page = 1;
      rebuildOrb();
      updateUrl();
      renderAll();
      orbHoverEnd();
    });
    $('#orbBack').addEventListener('click', () => {
      if (!state.orbNode) return;
      state.orbNode = state.orbNode.parent && state.orbNode.parent.depth > 0 ? state.orbNode.parent : null;
      renderOrb(); orbHoverEnd(); applyOrbToFilters();
    });
    $('#orbClear').addEventListener('click', () => {
      state.orbNode = null; renderOrb(); orbHoverEnd(); applyOrbToFilters();
    });
    $('#orbOpen').addEventListener('click', () => switchView('explore'));
    $('#leadersToggle').addEventListener('click', () => { state.leaderMode = state.leaderMode === 'type' ? 'finder' : 'type'; renderLeaders(sortedFiltered()); });
    $('#checkToday').addEventListener('click', checkToday);
    $('#freshView').addEventListener('click', () => {
      if (!state.today.freshCves.length) return;
      state.today.freshSet = new Set(state.today.freshCves);
      state.f.from = ''; state.f.to = ''; state.f.month = '';
      state.rangeKey = 'all'; state.rangeDirty = true;
      state.page = 1; state.orbNode = null; state.orbApplied = {};
      syncFilterControls(); rebuildOrb(); switchView('explore'); renderAll();
    });
    $('#freshDismiss').addEventListener('click', () => { $('#freshBar').hidden = true; });
    $('#insClose').addEventListener('click', closeInspector);
    $('#scrim').addEventListener('click', closeInspector);
    $('#repoLink').addEventListener('click', (e) => { if ($('#repoLink').getAttribute('href') === 'https://github.com/') e.preventDefault(); });

    // releases filters
    $('#onlySecurity').addEventListener('change', (e) => { state.releases.onlySecurity = e.target.checked; renderReleases(); });
    $('#rChannel').addEventListener('change', (e) => { state.releases.channel = e.target.value; renderReleases(); });
    $('#rPlatform').addEventListener('change', (e) => { state.releases.platform = e.target.value; renderReleases(); });

    // global keys
    document.addEventListener('keydown', (e) => {
      const tag = (e.target.tagName || '').toLowerCase();
      const typing = tag === 'input' || tag === 'textarea' || tag === 'select' || e.target.isContentEditable;
      if (e.key === 'Escape') {
        if ($('#inspector').classList.contains('is-open')) closeInspector();
        else if (typing) e.target.blur();
        return;
      }
      if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === '/') { e.preventDefault(); $('#globalSearch').focus(); return; }
      if (state.view === 'overview' && state.orbRoot && ['ArrowRight', 'ArrowLeft', 'ArrowUp', 'ArrowDown'].includes(e.key)) {
        // Keyboard drill: Right = enter the largest child, Left/Up = parent.
        const cur = state.orbNode || state.orbRoot;
        if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
          if (state.orbNode) {
            e.preventDefault();
            state.orbNode = state.orbNode.parent && state.orbNode.parent.depth > 0 ? state.orbNode.parent : null;
            applyOrbToFilters(); orbHoverEnd();
          }
        } else if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
          const kids = cur.children || [];
          if (kids.length) {
            e.preventDefault();
            const next = kids.slice().sort((a, b) => (b.value || 0) - (a.value || 0))[0];
            state.orbNode = next;
            applyOrbToFilters(); orbHoverEnd();
          }
        }
        return;
      }
      if (e.key === '1') switchView('overview');
      else if (e.key === '2') switchView('explore');
      else if (e.key === '3') switchView('releases');
      else if (e.key === '4') switchView('about');
      else if (e.key === 't') setTheme(isDark() ? 'light' : 'dark');
    });

    let resizeT;
    window.addEventListener('resize', () => { clearTimeout(resizeT); resizeT = setTimeout(() => { if (state.view === 'overview') renderOrb(); }, 160); });
  }

  // Expose a tiny read API for debugging / console exploration.
  window.__ledger = state;

  // ── Boot ─────────────────────────────────────────────────────────────
  async function boot() {
    initTheme();
    try {
      await loadData();
    } catch (err) {
      $('#loadingText').textContent = 'Could not load data files. Serve this site over HTTP (e.g. python -m http.server).';
      console.error(err);
      return;
    }
    loadTodayState();
    readUrl();
    if (state._rangeFromUrl) {
      const k = state._rangeFromUrl;
      if (k === 'all') { state.f.from = ''; state.f.to = ''; }
      else if (RANGE_MONTHS[k] || ['year', 'lastyear', 'today', '6m', '12m', '24m'].includes(k)) {
        const b = rangeBounds(k);
        state.f.from = b.from; state.f.to = b.to;
      }
      state.rangeKey = k;
      state.rangeDirty = true;
    } else {
      initRangeFromUrlOrDefault();
    }
    mergeLiveBugs();
    buildFilterOptions();
    syncFilterControls();
    $('#orbClear').hidden = true;
    $('#orbOpen').hidden = true;
    updateChrome();
    bindFilters();
    bindHomeRange();
    bindGlobal();
    bindUrlEvents();

    // reflect URL lens in segmented control
    $$('#lensSeg button').forEach((b) => b.classList.toggle('is-active', b.dataset.lens === state.lens));

    // initial renders
    rebuildOrb();
    if (state._initialOrb) {
      const restored = restoreOrbPath(state._initialOrb);
      if (restored) { state.orbNode = restored; applyOrbToFilters(); }
    }
    switchView(state.view, { push: false });
    renderAll();
    orbHoverEnd();
    if (state._initialCve && state.byCve.has(state._initialCve)) openInspector(state._initialCve);
    refreshFreshBar();
    if (state._wantFresh && state.today.freshCves.length) {
      state.today.freshSet = new Set(state.today.freshCves);
      state._wantFresh = false;
    }

    $('#loading').classList.add('is-done');
    setTimeout(() => { $('#loading').hidden = true; }, 320);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
