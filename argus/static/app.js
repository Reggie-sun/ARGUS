/* ARGUS Visual Intelligence Command Center — Zero-innerHTML Safe Client
 * Strictly uses textContent / createElement / addEventListener, safe HTTP/HTTPS URL checks,
 * ECharts richText tooltips (zero HTML injection), lazy-initialized deep views, and request-token guards.
 */
'use strict';

(function () {
  const I18N = window.ArgusI18n || {
    getLang: () => 'zh-CN',
    isEn: () => false,
    t: (k) => k,
    tr: (zh) => zh,
    topicLabel: (_id, fb) => fb || '',
    lensLabel: (ln) => (ln && ln.name) || '',
    lensDescription: (ln) => (ln && ln.description) || '',
    voiceLabel: (_id, fb) => fb || '',
    resolveItemTitle: (it) => (it && (it.chinese_title || it.title)) || '',
    resolveItemSummary: (it) => (it && (it.summary_zh || it.why_it_matters || it.summary)) || '',
    getBilingualMeta: (it) => ({
      primaryTitle: (it && (it.chinese_title || it.title)) || '',
      secondaryTitle: '',
      origTitle: (it && it.title) || '',
      zhTitle: (it && it.chinese_title) || '',
      enTitle: '',
      zhSummary: '',
      enSummary: '',
      hasDualTitle: false,
      hasDualSummary: false,
    }),
    getBilingualEnabled: () => true,
    setBilingualEnabled: () => {},
    speechLang: () => 'zh-CN',
    onChange: () => () => {},
    applyDom: () => {},
    setLang: () => 'zh-CN',
    toggleLang: () => 'zh-CN',
  };
  const t = (k, vars) => I18N.t(k, vars);
  const tr = (zh, en) => I18N.tr(zh, en);
  const isEn = () => I18N.isEn();

  const WORKSPACE_NAMES = new Set(['overview', 'holo', 'briefing', 'stream', 'hunter', 'memory']);
  function workspaceTitle(name) {
    return t(`ws.title.${name}`);
  }
  function kindLabel(k) {
    const key = `kind.${k}`;
    const v = t(key);
    return v === key ? String(k || '') : v;
  }
  function modeLabel(m) {
    const key = `mode.${m}`;
    const v = t(key);
    return v === key ? String(m || '') : v;
  }
  function evidenceLabel(e) {
    const key = `evidence.${e}`;
    const v = t(key);
    return v === key ? String(e || '') : v;
  }
  function deliveryLabel(d) {
    const key = `delivery.${d}`;
    const v = t(key);
    return v === key ? String(d || '') : v;
  }
  function feedbackLabel(f) {
    const key = `feedback.${f}`;
    const v = t(key);
    return v === key ? String(f || '') : v;
  }
  function topicDisplayName(idOrName, fallback, shortMode) {
    return I18N.topicLabel(idOrName, fallback, shortMode);
  }
  function itemDisplayTitle(it) {
    return I18N.resolveItemTitle(it);
  }
  function itemDisplaySummary(it, maxLen) {
    return I18N.resolveItemSummary(it, maxLen);
  }
  function gapStatusLabel(status, fallback) {
    if (!isEn()) return fallback || '';
    if (status === 'blind_spot') return 'Blind spot (0 hits)';
    if (status === 'under_covered') return 'Under-covered';
    if (status === 'single_source') return 'Single-source only';
    if (status === 'healthy') return 'Healthy coverage';
    return fallback || status || '';
  }

  const state = {
    publicShowcase: false,
    publicSiteTitle: '',
    localReadIds: new Set(),
    workspace: 'overview',
    scope: 'signal',
    tier: '',
    topic: '',
    source: '',
    analysisMode: '',
    sinceIso: '',
    untilIso: '',
    unreadOnly: true,
    hoursAgo: 24,
    foldClusters: true,
    funnelMode: true,
    funnelExpanded: false,
    showFallbackOnQuadrant: false,
    coverageMode: 'matrix',
    timelineAxis: 'collected',
    exploreTab: 'graph',
    focusItemId: '',
    selectedItemId: '',
    overview: null,
    overviewSeq: 0,
    synthesisAutoDoneKeys: new Set(),
    synthesisRefreshing: false,
    drawerSeq: 0,
    lastFocusBeforeDrawer: null,
    inFlight: new Set(),
    charts: {
      quadrant: null,
      radar: null,
      timeline: null,
      graph: null,
      sankey: null,
    },
    quadrantResizeObserver: null,
    quadrantResizeRaf: 0,
    exploreVisible: false,
    mobileQueueExpanded: false,
    streamItems: [],
    streamTotal: 0,
    streamOffset: 0,
    briefings: [],
    activeBriefId: '',
    activeEntity: 'openai',
    entityDays: 30,
    qaHistory: [],
    lenses: [],
    activeLensId: '',
    customCriteria: null,
    customCriteriaExplanation: '',
    holoData: null,
    holoEngine: null,
    holoTableMode: false,
    holoSeq: 0,
    spatialMode: 'panorama', // 'panorama' | 'hall' | 'focus' | 'inspect' | 'compare'
    spatialFormation: 'arc', // 'arc' | 'corridor'
    spatial4DProjection: 'radial', // 'radial' | 'prism'
    spatialTimeBasis: 'published', // 'published' | 'collected'
    spatialTimeMode: 'cumulative', // 'cumulative' | 'slice'
    spatialTimeCursor: 1.0, // 0.0 .. 1.0
    spatialTimePlaying: false,
    spatialTimeSpeed: 1, // 1 | 2 | 4
    spatialPlayRaf: 0,
    spatialPlayLastTs: 0,
    spatialSectorFilterId: '',
    spatialBlindspotsOpen: false,
    spatialRailCollapsed: false,
    spatialRailPriorityOnly: false,
    spatialRailFastKey: '',
    spatialRailListSig: '',
    spatialRailFocusSig: '',
    spatialRailRowById: new Map(),
    spatialRailActiveRowEl: null,
    spatialPinActiveEl: null,
    spatialHoverSyncTimer: 0,
    spatialHoverSyncRaf: 0,
    spatialLastFocusPaintMs: 0,
    spatialRailScrollingUntil: 0,
    spatialRailListLastPaintMs: 0,
    spatialRailListPendingTimer: 0,
    spatialScrubRaf: 0,
    spatialScrubbing: false,
    spatial4dPhaseSig: '',
    spatial4dSparkSig: '',
    spatial4dTicksSig: '',
    spatialHoveredId: '',
    spatialHoveredCandidates: [],
    spatialSelectedId: '',
    spatialPinOffsets: new Map(),
    spatialPanoCache: null,
    spatialCameraSnapshot: null,
    spatialPrevMode: 'panorama',
    spatialPage: 0,
    spatialChipId: 'all',
    spatialHours: 0,
    spatialQuery: '',
    spatialParsedCriteria: null,
    spatialParsedExplain: '',
    spatialInspectId: '',
    spatialInspectSeq: 0,
    spatialInspectDetail: null,
    spatialCompareA: 'Claude',
    spatialCompareB: 'Codex',
    mobileQrTimer: null,
    qrModalTimer: null,
    qrModalSeq: 0,
    qrModalOpen: false,
    qrModalEndpointId: '',
    qrModalCopyUrl: '',
    lastFocusBeforeQrModal: null,
    voiceSpeaking: false,
    tableView: {
      quadrant: false,
      timeline: false,
      graph: false,
      sankey: false,
    },
  };

  const $ = (id) => document.getElementById(id);

  const PUBLIC_READ_STORAGE_KEY = 'argus_public_read_ids_v1';
  function loadLocalReadIds() {
    try {
      const raw = window.localStorage.getItem(PUBLIC_READ_STORAGE_KEY);
      const arr = raw ? JSON.parse(raw) : [];
      state.localReadIds = new Set(Array.isArray(arr) ? arr.slice(-500).map(String) : []);
    } catch (_) {
      state.localReadIds = new Set();
    }
  }
  function saveLocalReadIds() {
    try {
      const arr = [...state.localReadIds].slice(-500);
      window.localStorage.setItem(PUBLIC_READ_STORAGE_KEY, JSON.stringify(arr));
    } catch (_) {}
  }
  function isItemReadClient(it) {
    if (!it || !it.item_id) return false;
    return state.publicShowcase ? state.localReadIds.has(String(it.item_id)) : Boolean(it.is_read);
  }
  function setLocalItemRead(itemId, isRead) {
    if (!itemId) return;
    if (isRead) state.localReadIds.add(String(itemId));
    else state.localReadIds.delete(String(itemId));
    saveLocalReadIds();
  }
  function parseLocalPublicFilterQuery(rawQuery) {
    const q = String(rawQuery || '').trim();
    const cmpRe = [
      /(?:对比|比较|对照)\s*([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24}?)\s*(?:和|与|跟|vs\.?|VS\.?|\/)\s*([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24})/,
      /\bcompare\s+([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24}?)\s+(?:and|with|vs\.?|versus|\/)\s+([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24})/i,
      /([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24}?)\s*(?:vs\.?|VS\.?|对比|对照)\s*([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24})/,
    ];
    for (const re of cmpRe) {
      const m = q.match(re);
      if (m && m[1] && m[2]) {
        return {
          compare_entities: [m[1].trim(), m[2].trim()],
          criteria: { scope: state.scope || 'signal' },
          explanation: tr(`双实体对照：${m[1].trim()} vs ${m[2].trim()}`, `Compare: ${m[1].trim()} vs ${m[2].trim()}`),
        };
      }
    }
    const tiers = [];
    if (/\bP0\b/i.test(q)) tiers.push('P0');
    if (/\bP1\b/i.test(q)) tiers.push('P1');
    if (/\bP2\b/i.test(q)) tiers.push('P2');
    let hoursAgo = 0;
    const hMatch = q.match(/(?:近|最近|last|past)\s*(\d+)\s*(小时|h|hours?|天|日|days?|d|周|weeks?|w)/i);
    if (hMatch) {
      const n = Number(hMatch[1] || 0);
      const u = String(hMatch[2] || '').toLowerCase();
      if (u.startsWith('天') || u.startsWith('日') || u.startsWith('d')) hoursAgo = Math.min(720, n * 24);
      else if (u.startsWith('周') || u.startsWith('w')) hoursAgo = Math.min(720, n * 168);
      else hoursAgo = Math.min(720, n);
    }
    let minScore = 0;
    const sMatch = q.match(/(\d+(?:\.\d+)?)\s*(?:分以上|分\+|以上|分|\+)/);
    if (sMatch) minScore = Math.min(10, Number(sMatch[1] || 0));
    const excludeKws = [];
    const exMatch = q.match(/(?:排除|不要|剔除|exclude|without)\s*([^，,。.;；]+)/i);
    if (exMatch && exMatch[1]) {
      exMatch[1].split(/[\s、,/]+/).forEach((x) => { if (x.trim()) excludeKws.push(x.trim()); });
    }
    const cleaned = q
      .replace(/(?:排除|不要|剔除|exclude|without)\s*[^，,。.;；]+/gi, ' ')
      .replace(/(?:近|最近|last|past)\s*\d+\s*(?:小时|h|hours?|天|日|days?|d|周|weeks?|w)/gi, ' ')
      .replace(/\d+(?:\.\d+)?\s*(?:分以上|分\+|以上|分|\+)/g, ' ')
      .replace(/\bP[012]\b/gi, ' ')
      .replace(/(?:只看|只要|的|和|与|发布|动态|情报|新闻|更新)/g, ' ');
    const includeKws = cleaned
      .split(/[\s，,。.;；\/]+/)
      .map((s) => s.trim())
      .filter((s) => s.length >= 2)
      .slice(0, 6);
    const criteria = {
      scope: state.scope || 'signal',
      include_keywords: includeKws,
      exclude_keywords: excludeKws,
      tiers,
      min_score: minScore,
      hours_ago: hoursAgo,
    };
    return {
      compare_entities: [],
      criteria,
      explanation: tr(`已应用本地筛选条件：${q}`, `Applied local filter: ${q}`),
    };
  }
  function applyPublicShowcaseChrome() {
    if (!state.publicShowcase) return;
    document.body.classList.add('is-public-showcase');
    const badge = $('publicShowcaseBadge');
    const badgeTxt = $('publicShowcaseBadgeText');
    if (badge) badge.classList.remove('is-hidden');
    if (badgeTxt) badgeTxt.textContent = tr('公开只读展示 · 自动更新', 'Public Showcase · Live');
    const footer = $('publicShowcaseFooter');
    const footerTxt = $('publicShowcaseFooterText');
    if (footer) footer.classList.remove('is-hidden');
    if (footerTxt) {
      footerTxt.textContent = tr(
        'ARGUS 全球 AI 情报态势公开展示台 · 自动定时采集与 AI 结构化研判 · 仅展示摘要与原文溯源链接',
        'ARGUS Global AI Intelligence Public Showcase · Automated Collection & Structured Analysis · Summaries & Original Source Links Only'
      );
    }
    if (state.publicSiteTitle && !isEn()) {
      document.title = state.publicSiteTitle;
    }
    // Remove private/legacy scope choices in public showcase selects
    const allowedScopes = new Set(['signal', 'signal_discovery', 'discovery', 'diff']);
    for (const selId of ['corpusScopeSelect', 'facetScope']) {
      const sel = $(selId);
      if (!sel) continue;
      [...sel.options].forEach((opt) => {
        if (!allowedScopes.has(opt.value)) opt.remove();
      });
      if (!allowedScopes.has(sel.value)) sel.value = 'signal';
    }
    const facetMode = $('facetMode');
    if (facetMode) {
      [...facetMode.options].forEach((opt) => {
        if (opt.value === 'legacy') opt.remove();
      });
    }
  }

  function isPrivateOrReservedHost(rawHost) {
    const host = String(rawHost || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (!host) return true;
    const blockedHosts = new Set([
      'localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback',
      'metadata.google.internal', 'metadata.google', 'metadata.azure.com', 'instance-data',
    ]);
    if (blockedHosts.has(host)) return true;
    if (['.localhost', '.local', '.internal', '.lan', '.home.arpa', '.localdomain'].some((s) => host.endsWith(s))) {
      return true;
    }
    const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4) {
      const [a, b, c, d] = ipv4.slice(1).map(Number);
      if (a > 255 || b > 255 || c > 255 || d > 255) return true;
      if (
        a === 0 || a === 10 || a === 127 ||
        (a === 100 && b >= 64 && b <= 127) ||
        (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        (a === 198 && (b === 18 || b === 19)) ||
        a >= 224
      ) {
        return true;
      }
      return false;
    }
    if (host.includes(':')) {
      if (host === '::' || host === '::1' || host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe8') || host.startsWith('fe9') || host.startsWith('fea') || host.startsWith('feb') || host.startsWith('ff') || host.startsWith('::ffff:')) {
        return true;
      }
    }
    return false;
  }

  function safeHttpUrl(raw) {
    if (!raw || typeof raw !== 'string') return '';
    try {
      const u = new URL(raw.trim());
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
      if (u.username || u.password) return '';
      if (isPrivateOrReservedHost(u.hostname)) return '';
      return u.href;
    } catch (_) {
      return '';
    }
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === 'className') {
          node.className = v;
        } else if (k === 'text') {
          node.textContent = String(v);
        } else if (k === 'dataset' && typeof v === 'object') {
          for (const [dk, dv] of Object.entries(v)) {
            if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
          }
        } else if (k.startsWith('on') && typeof v === 'function') {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else {
          node.setAttribute(k, v === true ? '' : String(v));
        }
      }
    }
    if (children !== undefined && children !== null) {
      const list = Array.isArray(children) ? children : [children];
      for (const child of list) {
        if (child === undefined || child === null || child === false) continue;
        if (typeof child === 'string' || typeof child === 'number') {
          node.appendChild(document.createTextNode(String(child)));
        } else {
          node.appendChild(child);
        }
      }
    }
    return node;
  }

  function clearEl(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtTime(iso) {
    if (!iso) return tr('未标注', 'Unspecified');
    return String(iso).replace('T', ' ').replace(/\+00:00|Z$/, ' UTC').slice(0, 19);
  }

  function stripLeadingEmoji(str) {
    if (!str) return '';
    return String(str)
      .replace(/^[\s\uFE0F\u200D\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{2300}-\u{23FF}]+/u, '')
      .trim() || String(str).trim();
  }

  function dismissToast() {
    clearTimeout(showToast._timer);
    const t = $('toast');
    if (t) t.classList.add('is-hidden');
  }

  function showToast(message) {
    const t = $('toast');
    if (!t) return;
    t.textContent = message;
    t.classList.remove('is-hidden');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => t.classList.add('is-hidden'), 3600);
  }

  function setOffline(isOffline, msg) {
    const banner = $('offlineBanner');
    if (!banner) return;
    if (isOffline) {
      $('offlineBannerText').textContent = msg || tr(
        '本地 ARGUS 服务连接失败，请确认 argus.service 运行状态。',
        'Failed to connect to local ARGUS server. Check that argus.service is running.'
      );
      banner.classList.remove('is-hidden');
    } else {
      banner.classList.add('is-hidden');
    }
  }

  async function apiJsonWithHeaders(url, options) {
    const method = ((options && options.method) || 'GET').toUpperCase();
    const extraHeaders = options && options.headers ? options.headers : {};
    const csrfHeaders = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) ? { 'X-ARGUS-CSRF': '1' } : {};
    const res = await fetch(url, {
      ...options,
      headers: { Accept: 'application/json', ...csrfHeaders, ...extraHeaders },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.detail || data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.payload = data;
      throw err;
    }
    setOffline(false);
    return { data, headers: res.headers };
  }

  async function apiJson(url, options) {
    const { data } = await apiJsonWithHeaders(url, options);
    return data;
  }

  function themeTokens() {
    const cs = getComputedStyle(document.documentElement);
    const get = (name) => cs.getPropertyValue(name).trim();
    return {
      textPrimary: get('--chart-text') || '#E2EAF4',
      axis: get('--chart-axis') || '#7D8FA8',
      grid: get('--chart-grid') || '#182233',
      plotBg: get('--chart-plot-bg') || '#0A0E15',
      zoneFill: get('--chart-zone-fill') || 'rgba(244, 63, 94, 0.06)',
      zoneBorder: get('--chart-zone-border') || 'rgba(244, 63, 94, 0.22)',
      dotHalo: get('--chart-dot-halo') || '#0A0E15',
      calloutBg: get('--chart-callout-bg') || '#131B28',
      calloutBorder: get('--chart-callout-border') || '#2D3E58',
      calloutText: get('--chart-callout-text') || '#F1F5F9',
      calloutActiveBg: get('--chart-callout-active-bg') || '#26141C',
      calloutActiveBorder: get('--chart-callout-active-border') || '#F43F5E',
      calloutActiveText: get('--chart-callout-active-text') || '#FFE4E6',
      tooltipBg: get('--chart-tooltip-bg') || '#0E141F',
      tooltipBorder: get('--chart-tooltip-border') || '#2E3E57',
      accent: get('--accent') || '#38BDF8',
      accentFill: get('--accent-fill') || '#0EA5E9',
      p0: get('--p0-ink') || '#FB7185',
      p1: get('--p1-ink') || '#FBBF24',
      p2: get('--p2-ink') || '#60A5FA',
      fact: get('--fact-ink') || '#34D399',
      judge: get('--judge-ink') || '#C4B5FD',
      rumor: get('--rumor-ink') || '#FDBA74',
      borderStrong: get('--border-strong') || '#2E3E57',
      surface: get('--bg-surface') || '#0F141D',
    };
  }

  function readSharedThemeCookie() {
    try {
      const m = document.cookie.match(/(?:^|;\s*)argus_theme=(light|dark)(?:;|$)/);
      return m ? m[1] : '';
    } catch (_e) {
      return '';
    }
  }

  function writeSharedThemeCookie(theme) {
    try {
      const h = (window.location.hostname || '').toLowerCase();
      const domainAttr = h === 'aurelisapi.com' || h.endsWith('.aurelisapi.com')
        ? '; Domain=.aurelisapi.com'
        : '';
      const secureAttr = window.location.protocol === 'https:' ? '; Secure' : '';
      document.cookie = `argus_theme=${theme}${domainAttr}; Path=/; Max-Age=31536000; SameSite=Lax${secureAttr}`;
    } catch (_e) {
      // ignore cookie restrictions
    }
  }

  function syncThemeColorMeta() {
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute('content', effectiveTheme() === 'dark' ? '#080B10' : '#0D1118');
    }
  }

  function effectiveTheme() {
    const cur = document.documentElement.getAttribute('data-theme');
    if (cur === 'light' || cur === 'dark') return cur;
    const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    return prefersDark ? 'dark' : 'light';
  }

  function updateThemeIcon() {
    const isLight = effectiveTheme() === 'light';
    const sun = $('themeIconSun');
    const moon = $('themeIconMoon');
    if (sun) sun.classList.toggle('is-hidden', isLight);
    if (moon) moon.classList.toggle('is-hidden', !isLight);
    syncThemeColorMeta();
    const btn = $('themeToggleBtn');
    if (btn) {
      const label = isLight
        ? tr('切换到暗色黑曜石战情室', 'Switch to Dark Obsidian Command Deck')
        : tr('切换到暖石指挥台模式', 'Switch to Split-Tone Tactical Studio');
      btn.setAttribute('aria-label', label);
      btn.setAttribute('title', label);
    }
  }

  function initTheme() {
    let saved = '';
    try {
      saved = localStorage.getItem('argus-theme') || '';
    } catch (_e) {
      saved = '';
    }
    if (saved !== 'light' && saved !== 'dark') {
      saved = readSharedThemeCookie();
    }
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.setAttribute('data-theme', saved);
    }
    updateThemeIcon();
    if (window.matchMedia) {
      window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
        updateThemeIcon();
        rerenderCharts();
      });
    }
  }

  function toggleTheme() {
    const next = effectiveTheme() === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try {
      localStorage.setItem('argus-theme', next);
    } catch (_e) {
      // ignore
    }
    writeSharedThemeCookie(next);
    updateThemeIcon();
    rerenderCharts();
    if (state.holoEngine) {
      state.holoEngine.resize();
    }
  }

  function makePill(text, extraClass) {
    return el('span', { className: `pill ${extraClass || ''}`.trim(), text });
  }

  function tierPillClass(tier) {
    if (tier === 'P0') return 'pill-p0';
    if (tier === 'P1') return 'pill-p1';
    return 'pill-p2';
  }

  function evidencePillClass(ev) {
    if (ev === 'complete') return 'pill-ok';
    if (ev === 'partial') return 'pill-warn';
    return '';
  }

  function deliveryPillClass(st) {
    if (st === 'sent') return 'pill-ok';
    if (st === 'suppressed_rate_limit' || st === 'suppressed_dnd') return 'pill-warn';
    if (st === 'dead_letter') return 'pill-danger';
    return '';
  }

  function renderDataTable(container, headers, rows, rightAlignIndices) {
    clearEl(container);
    if (!rows.length) {
      container.appendChild(el('p', { className: 'empty-hint', text: tr('当前筛选条件下暂无数据行。', 'No data rows match the current filter.') }));
      return;
    }
    const rightSet = new Set(rightAlignIndices || []);
    const thead = el(
      'thead',
      null,
      el(
        'tr',
        null,
        headers.map((h, idx) => el('th', { scope: 'col', className: rightSet.has(idx) ? 'num-col' : '', text: h }))
      )
    );
    const tbody = el(
      'tbody',
      null,
      rows.map((cells) =>
        el(
          'tr',
          null,
          cells.map((c, idx) => el('td', { className: rightSet.has(idx) ? 'num-col' : '' }, c))
        )
      )
    );
    container.appendChild(el('table', { className: 'data-table' }, [thead, tbody]));
  }

  /* ===================== WORKSPACE NAVIGATION ===================== */

  function syncMobileToolsBadge() {
    const btn = $('mobileToolsToggleBtn');
    if (!btn) return;
    const q = $('quickSearchInput') ? $('quickSearchInput').value.trim() : '';
    const nonDefaultScope = state.scope && state.scope !== 'signal';
    btn.classList.toggle('has-active-tool', Boolean(q || nonDefaultScope));
  }

  function setMobileToolsOpen(isOpen) {
    const topbar = document.querySelector('.topbar');
    const btn = $('mobileToolsToggleBtn');
    if (!topbar || !btn) return;
    const open = Boolean(isOpen);
    topbar.classList.toggle('is-tools-open', open);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    btn.setAttribute('aria-label', open ? t('topbar.mobileToolsCloseAria') : t('topbar.mobileToolsOpenAria'));
    syncMobileToolsBadge();
  }

  function switchWorkspace(name) {
    if (!WORKSPACE_NAMES.has(name)) return;
    if (state.publicShowcase && (name === 'hunter' || name === 'memory')) {
      name = 'overview';
    }
    setMobileToolsOpen(false);
    state.workspace = name;
    document.body.classList.toggle('is-workspace-holo', name === 'holo');
    if (name !== 'holo') {
      document.body.classList.remove('is-holo-table');
    }
    $('workspaceTitle').textContent = workspaceTitle(name);
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      const active = btn.dataset.workspace === name;
      btn.classList.toggle('is-active', active);
      if (active) {
        btn.setAttribute('aria-current', 'page');
        if (window.innerWidth <= 768 && typeof btn.scrollIntoView === 'function') {
          btn.scrollIntoView({ behavior: 'smooth', inline: 'nearest', block: 'nearest' });
        }
      } else {
        btn.removeAttribute('aria-current');
      }
    });
    document.querySelectorAll('.workspace-panel').forEach((sec) => {
      const match = sec.id === `ws-${name}`;
      sec.classList.toggle('is-hidden', !match);
      sec.classList.toggle('is-active', match);
    });
    const smartBar = $('smartLensBar');
    if (smartBar) {
      smartBar.classList.toggle('is-hidden', !['overview', 'stream'].includes(name));
    }
    if (name !== 'holo') {
      stopSpatial4dPlayback();
    }
    if (name === 'overview') {
      requestAnimationFrame(() => resizeCharts());
    } else if (name === 'holo') {
      loadHoloWorkspace();
    } else if (name === 'briefing') {
      loadBriefingWorkspace();
    } else if (name === 'stream') {
      loadStream();
    } else if (name === 'hunter') {
      loadHunterWorkspace();
    } else if (name === 'memory') {
      loadMemoryWorkspace();
    }
  }

  function appendLensQueryParams(p) {
    if (state.activeLensId) {
      p.set('lens_id', state.activeLensId);
      return;
    }
    const c = state.customCriteria;
    if (!c) return;
    if (Array.isArray(c.include_keywords) && c.include_keywords.length) p.set('include_kw', c.include_keywords.join(','));
    if (Array.isArray(c.exclude_keywords) && c.exclude_keywords.length) p.set('exclude_kw', c.exclude_keywords.join(','));
    if (Number(c.min_score || 0) > 0) p.set('min_score', String(c.min_score));
    if (Array.isArray(c.tiers) && c.tiers.length) p.set('tiers', c.tiers.join(','));
    if (Array.isArray(c.topics) && c.topics.length) p.set('topics', c.topics.join(','));
    if (Array.isArray(c.sources) && c.sources.length) p.set('sources', c.sources.join(','));
    if (Number(c.hours_ago || 0) > 0) p.set('hours_ago', String(c.hours_ago));
    if (c.analysis_mode && !p.get('analysis_mode')) p.set('analysis_mode', c.analysis_mode);
    if (c.unread_only) p.set('unread_only', 'true');
  }

  /* ===================== ANALYTICS OVERVIEW ===================== */

  function buildOverviewQuery() {
    const p = new URLSearchParams();
    p.set('scope', state.scope);
    if (state.tier) p.set('tier', state.tier);
    if (state.topic) p.set('topic', state.topic);
    if (state.source) p.set('source', state.source);
    if (state.analysisMode) p.set('analysis_mode', state.analysisMode);
    if (state.sinceIso) p.set('since_iso', state.sinceIso);
    if (state.untilIso) p.set('until_iso', state.untilIso);
    if (state.unreadOnly && !state.publicShowcase) p.set('unread_only', 'true');
    if (state.hoursAgo) p.set('hours_ago', String(state.hoursAgo));
    if (state.focusItemId) p.set('focus_item_id', state.focusItemId);
    if (window.I18N && typeof I18N.getLang === 'function') p.set('lang', I18N.getLang());
    appendLensQueryParams(p);
    return `/api/analytics/overview?${p.toString()}`;
  }

  function renderSynthesisBlock(container, syn, opts = {}) {
    clearEl(container);
    const isPublic = Boolean(opts.isPublic ?? state.publicShowcase);
    if (!syn || (!syn.overall_judgment && !(syn.trends || []).length)) {
      container.appendChild(
        el('p', {
          className: 'meta-caption',
          text: tr('当前视图窗口暂无足够信号生成总体判断。', 'Not enough signals in the current window to synthesize an overall judgment.'),
        })
      );
      return;
    }

    const modeRaw = String(syn.synthesis_mode || 'deterministic');
    const modeLabelTxt = modeRaw === 'llm'
      ? tr('AI 深度研判', 'AI Deep Synthesis')
      : modeRaw === 'deterministic_public'
        ? tr('公开态势综合', 'Public Synthesis')
        : tr('实时聚合研判', 'Live Synthesis');

    container.appendChild(
      el('div', { className: 'synthesis-judgment-box' }, [
        el('div', { className: 'synthesis-judgment-head' }, [
          el('h3', { className: 'synthesis-headline', text: syn.headline || tr('总体态势判断', 'Overall Judgment') }),
          makePill(modeLabelTxt, modeRaw === 'llm' ? 'pill-accent' : ''),
        ]),
        syn.overall_judgment ? el('p', { className: 'synthesis-judgment-text', text: syn.overall_judgment }) : null,
      ])
    );

    if (!isPublic && syn.relevance_to_current_work) {
      const workRowChildren = [
        el('div', { className: 'synthesis-work-copy' }, [
          el('span', { className: 'synthesis-work-label', text: tr('结合你正在做的事：', 'Impact on your active work:') }),
          el('span', { text: syn.relevance_to_current_work }),
        ]),
      ];
      if (!syn.has_work_context) {
        workRowChildren.push(
          el('button', {
            type: 'button',
            className: 'btn-secondary btn-sm',
            text: tr('填表或上传个人文档 →', 'Fill Form or Upload Doc →'),
            onClick: (ev) => openChannelDrawer(ev.currentTarget),
          })
        );
      }
      container.appendChild(el('div', { className: 'synthesis-work-box' }, workRowChildren));
    }

    const concreteRecs = !isPublic && Array.isArray(syn.concrete_recommendations) ? syn.concrete_recommendations : [];
    const actions = Array.isArray(syn.recommended_actions) ? syn.recommended_actions : [];
    if (concreteRecs.length) {
      const stanceMeta = {
        act_now: { zh: '立即执行', en: 'Act Now', cls: 'is-act-now' },
        adopt: { zh: '直接采用', en: 'Adopt', cls: 'is-adopt' },
        adjust: { zh: '方案调整', en: 'Adjust', cls: 'is-adjust' },
        watch: { zh: '暂缓观望', en: 'Defer / Watch', cls: 'is-watch' },
        ignore: { zh: '直接忽略', en: 'Ignore', cls: 'is-ignore' },
      };
      const recRows = concreteRecs.map((rec) => {
        const sm = stanceMeta[String(rec.stance || 'adjust').toLowerCase()] || stanceMeta.adjust;
        const headKids = [
          el('span', { className: `stance-pill ${sm.cls}`, text: tr(sm.zh, sm.en) }),
          rec.title ? el('span', { className: 'synthesis-rec-title', text: rec.title }) : null,
          rec.target_area ? el('span', { className: 'synthesis-rec-target', text: tr(`针对：${rec.target_area}`, `For: ${rec.target_area}`) }) : null,
        ];
        const rowKids = [
          el('div', { className: 'synthesis-rec-head' }, headKids),
          rec.decision ? el('p', { className: 'synthesis-rec-decision', text: rec.decision }) : null,
          rec.concrete_step
            ? el('p', { className: 'synthesis-rec-step' }, [
                el('span', { className: 'synthesis-rec-step-label', text: tr('具体做法：', 'Concrete move:') }),
                el('span', { text: rec.concrete_step }),
              ])
            : null,
          rec.rationale ? el('p', { className: 'synthesis-rec-rationale', text: rec.rationale }) : null,
        ];
        const recEvs = Array.isArray(rec.evidence_items) ? rec.evidence_items : [];
        if (recEvs.length) {
          rowKids.push(
            el(
              'div',
              { className: 'synthesis-rec-ev' },
              recEvs.slice(0, 2).map((evItem) =>
                el('button', {
                  type: 'button',
                  className: 'synthesis-ev-btn',
                  title: `${evItem.source || ''} · ${evItem.title || ''}`,
                  text: `↗ [${evItem.priority_tier || 'P2'}] ${String(evItem.title || '').trim()}`,
                  onClick: (ev) => openEvidenceDrawer(evItem.item_id, ev.currentTarget),
                })
              )
            )
          );
        }
        return el('div', { className: 'synthesis-rec-row' }, rowKids);
      });
      container.appendChild(
        el('div', { className: 'synthesis-actions-box' }, [
          el('div', { className: 'synthesis-actions-head' }, [
            el('div', {
              className: 'synthesis-actions-title',
              text: modeRaw === 'llm'
                ? tr('AI 具体决策建议（直接给结论，不让你自己翻原文）', 'AI Direct Decision Advice')
                : tr('即时决策建议（点击右上角「AI 深度重算」可由 LLM 深度定制）', 'Direct Decision Advice'),
            }),
          ]),
          el('div', { className: 'synthesis-rec-list' }, recRows),
        ])
      );
    } else if (actions.length) {
      container.appendChild(
        el('div', { className: 'synthesis-actions-box' }, [
          el('div', { className: 'synthesis-actions-title', text: tr('总体关注与行动建议', 'Recommended Next Actions') }),
          el('ul', { className: 'synthesis-actions-list' }, actions.map((a) => el('li', { text: a }))),
        ])
      );
    }

    const trends = Array.isArray(syn.trends) ? syn.trends : [];
    if (trends.length) {
      const grid = el('div', { className: 'synthesis-trends-grid' });
      for (const t of trends) {
        const mom = String(t.momentum || 'watch');
        const momTxt = mom === 'breakthrough'
          ? tr('突破加速', 'Breakthrough')
          : mom === 'rising'
            ? tr('持续升温', 'Rising')
            : tr('重点观察', 'Watch');
        const momCls = mom === 'breakthrough' ? 'pill-danger' : mom === 'rising' ? 'pill-ok' : '';
        const cardKids = [
          el('div', { className: 'synthesis-trend-top' }, [
            el('span', { className: 'synthesis-trend-title', text: t.title || '' }),
            makePill(`${momTxt} · ${Number(t.signal_count || 1)}`, momCls),
          ]),
          t.summary ? el('p', { className: 'synthesis-trend-summary', text: t.summary }) : null,
        ];
        if (!isPublic && t.relevance_to_you) {
          cardKids.push(el('p', { className: 'synthesis-trend-rel', text: t.relevance_to_you }));
        }
        const evs = Array.isArray(t.evidence_items) ? t.evidence_items : [];
        if (evs.length) {
          const evRow = el('div', { className: 'synthesis-ev-row' });
          for (const evItem of evs.slice(0, 3)) {
            evRow.appendChild(
              el('button', {
                type: 'button',
                className: 'synthesis-ev-btn',
                title: `${evItem.source || ''} · ${evItem.title || ''}`,
                text: `↗ [${evItem.priority_tier || 'P2'}] ${String(evItem.title || '').trim()}`,
                onClick: (ev) => openEvidenceDrawer(evItem.item_id, ev.currentTarget),
              })
            );
          }
          cardKids.push(evRow);
        }
        grid.appendChild(el('article', { className: 'synthesis-trend-card' }, cardKids));
      }
      container.appendChild(grid);
    }
  }

  async function triggerOverviewAiSynthesis(opts) {
    const { silent = false, hoursAgo = state.hoursAgo } = opts || {};
    if (state.publicShowcase || state.synthesisRefreshing) return null;
    const ovRefreshSynBtn = $('overviewRefreshSynthesisBtn');
    const origTxt = ovRefreshSynBtn ? ovRefreshSynBtn.textContent : '';
    state.synthesisRefreshing = true;
    if (ovRefreshSynBtn) {
      ovRefreshSynBtn.disabled = true;
      ovRefreshSynBtn.textContent = tr('AI 生成建议中...', 'Synthesizing...');
    }
    try {
      const res = await apiJson('/api/synthesis/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scope: state.scope,
          hours_ago: hoursAgo || null,
          unread_only: Boolean(state.unreadOnly),
          use_llm: true,
          lang: I18N.getLang(),
        }),
      });
      if (res && res.overall_synthesis) {
        if (state.overview) state.overview.overall_synthesis = res.overall_synthesis;
        renderOverviewSynthesis({ overall_synthesis: res.overall_synthesis });
        if (!silent) {
          showToast(
            res.overall_synthesis.synthesis_mode === 'llm'
              ? tr('已由 LLM 生成结合你个人关注的具体决策建议', 'LLM direct recommendations updated')
              : tr('已更新总体判断与建议', 'Overall judgment updated')
          );
        }
        return res.overall_synthesis;
      }
      return null;
    } catch (err) {
      if (!silent) {
        showToast(tr(`深度重算失败：${err.message}`, `Refresh failed: ${err.message}`));
      }
      return null;
    } finally {
      state.synthesisRefreshing = false;
      if (ovRefreshSynBtn) {
        ovRefreshSynBtn.disabled = false;
        ovRefreshSynBtn.textContent = origTxt || tr('AI 深度重算', 'AI Deep Refresh');
      }
    }
  }

  function renderOverviewSynthesis(data) {
    const body = $('overviewSynthesisBody');
    const meta = $('overviewSynthesisMeta');
    const tools = $('overviewSynthesisTools');
    const editBtn = $('overviewEditWorkCtxBtn');
    if (!body) return;
    if (tools) tools.classList.toggle('is-hidden', Boolean(state.publicShowcase));
    const syn = data && data.overall_synthesis ? data.overall_synthesis : null;
    if (meta) {
      if (state.publicShowcase) {
        meta.textContent = tr(
          `基于当前窗口 ${Number(syn?.signal_count || 0)} 条公开信号自动汇总`,
          `Synthesized from ${Number(syn?.signal_count || 0)} public signals in current view`
        );
      } else if (syn && syn.has_work_context) {
        meta.textContent = tr(
          `已结合你的个人关注与在研项目 · 覆盖 ${Number(syn.signal_count || 0)} 条独立信号`,
          `Bound to your personal focus & active work · ${Number(syn.signal_count || 0)} unique signals`
        );
      } else {
        meta.textContent = tr(
          `基于你的关注方向聚合 ${Number(syn?.signal_count || 0)} 条信号 · 填表或上传个人文档可解锁 AI 具体建议`,
          `Grounded in ${Number(syn?.signal_count || 0)} signals · fill form or upload doc for direct AI advice`
        );
      }
    }
    if (editBtn && !state.publicShowcase) {
      editBtn.textContent = syn && syn.has_work_context
        ? tr('编辑个人关注 / 上传文档', 'Edit Focus / Upload Doc')
        : tr('填写 / 上传个人关注', 'Set / Upload Focus');
    }
    renderSynthesisBlock(body, syn, { isPublic: state.publicShowcase });
  }

  async function loadOverview() {
    const seq = ++state.overviewSeq;
    try {
      const data = await apiJson(buildOverviewQuery());
      if (seq !== state.overviewSeq) return;
      state.overview = data;
      renderSystemAlerts(data.system_alerts || []);
      renderOverviewMeta(data);
      renderActiveFilters();
      renderKpiStrip(data);
      renderOverviewSynthesis(data);
      renderDecisionQueue(data);
      renderQuadrant(data);
      renderSentinel(data);
      renderCoverage(data);
      renderTimeline(data);
      if (state.exploreVisible) {
        renderExploreTab(data);
      }
      const syn = data && data.overall_synthesis;
      const isDefaultView = !state.topic && !state.source && !state.tier && !state.analysisMode && !state.activeLensId && !state.customCriteria;
      if (
        !state.publicShowcase &&
        isDefaultView &&
        data &&
        data.context &&
        data.context.llm_enabled &&
        syn &&
        syn.has_work_context &&
        syn.synthesis_mode !== 'llm' &&
        Number(syn.signal_count || 0) > 0
      ) {
        const autoKey = `${state.scope}|${state.hoursAgo || 0}|${state.unreadOnly ? 1 : 0}|${I18N.getLang()}|${data.context.work_context_updated_at || ''}`;
        if (!state.synthesisAutoDoneKeys.has(autoKey)) {
          state.synthesisAutoDoneKeys.add(autoKey);
          triggerOverviewAiSynthesis({ silent: true, hoursAgo: state.hoursAgo || 0 });
        }
      }
    } catch (err) {
      if (seq !== state.overviewSeq) return;
      setOffline(true, tr(`无法加载态势总览：${err.message}`, `Failed to load situation overview: ${err.message}`));
      const qEl = $('decisionQueueList');
      clearEl(qEl);
      qEl.appendChild(
        el('div', { className: 'inline-notice is-error' }, [
          el('span', { text: tr(`态势数据加载失败（${err.message}）。`, `Failed to load overview data (${err.message}).`) }),
          el('button', { type: 'button', className: 'btn-secondary btn-sm', text: tr('重试', 'Retry'), onClick: () => loadOverview() }),
        ])
      );
    }
  }

  function renderSystemAlerts(alerts) {
    const bar = $('systemAlertBar');
    if (!bar) return;
    clearEl(bar);
    if (!alerts || !alerts.length) {
      bar.classList.add('is-hidden');
      return;
    }
    bar.classList.remove('is-hidden');
    for (const al of alerts) {
      bar.appendChild(
        el('div', { className: `sys-alert-item ${al.severity === 'danger' ? 'is-danger' : ''}`.trim() }, [
          el('div', { className: 'sys-alert-main' }, [
            el('strong', { text: al.title }),
            el('span', { className: 'meta-caption', text: al.detail }),
          ]),
          al.target_workspace
            ? el('button', {
                type: 'button',
                className: 'btn-secondary btn-sm',
                text: tr('前往排查', 'Inspect'),
                onClick: () => switchWorkspace(al.target_workspace),
              })
            : null,
        ])
      );
    }
  }

  function renderOverviewMeta(data) {
    const ctx = data.context;
    const k = data.kpis || {};
    const runs = ctx.runs_summary || {};
    const metaEl = $('workspaceMeta');
    clearEl(metaEl);
    const segs = state.publicShowcase
      ? (isEn()
          ? [
              `${ctx.active_items ?? ctx.total_items} public items`,
              `${ctx.signal_count} signals`,
              `${ctx.llm_count ?? k.llm_total ?? 0} AI-analyzed`,
              `${ctx.distinct_sources ?? 0} active sources`,
              `Window ${fmtTime(ctx.window_start).slice(5, 16)} ~ ${fmtTime(ctx.window_end).slice(5, 16)}`,
            ]
          : [
              `公开情报 ${ctx.active_items ?? ctx.total_items} 条`,
              `常规信号 ${ctx.signal_count}`,
              `AI 精析 ${ctx.llm_count ?? k.llm_total ?? 0}`,
              `活跃信源 ${ctx.distinct_sources ?? 0} 个`,
              `窗口 ${fmtTime(ctx.window_start).slice(5, 16)} ~ ${fmtTime(ctx.window_end).slice(5, 16)}`,
            ])
      : (isEn()
          ? [
              `${ctx.total_items} stored`,
              `${ctx.signal_count} signals (${k.unread_signals ?? 0} unread)`,
              `Hunter ${ctx.discovery_count}`,
              `${ctx.baseline_count} baselines`,
              `${k.external_sent ?? 0} pushed`,
              `${k.obsidian_archived ?? 0} archived`,
              `${runs.total_fetched || 0} fetched`,
              `Window ${fmtTime(ctx.window_start).slice(5, 16)} ~ ${fmtTime(ctx.window_end).slice(5, 16)}`,
            ]
          : [
              `入库 ${ctx.total_items} 条`,
              `常规 ${ctx.signal_count}（未读 ${k.unread_signals ?? 0}）`,
              `Hunter ${ctx.discovery_count}`,
              `网页基线 ${ctx.baseline_count}`,
              `手机推送 ${k.external_sent ?? 0}`,
              `本地归档 ${k.obsidian_archived ?? 0}`,
              `累计采集 ${runs.total_fetched || 0} 次`,
              `窗口 ${fmtTime(ctx.window_start).slice(5, 16)} ~ ${fmtTime(ctx.window_end).slice(5, 16)}`,
            ]);
    segs.forEach((txt, i) => {
      metaEl.appendChild(el('span', { className: 'meta-seg', text: i === 0 ? txt : `· ${txt}` }));
    });
    if (state.publicShowcase) return;
    const alertBadge = $('workspaceAlertBadge');
    const alertTxt = tr(`信源告警 ${k.unhealthy_sources}`, `Source Alerts ${k.unhealthy_sources}`);
    if (alertBadge) {
      clearEl(alertBadge);
      if (k.unhealthy_sources > 0) {
        alertBadge.classList.remove('is-hidden');
        alertBadge.appendChild(makePill(alertTxt, 'pill-danger'));
      } else {
        alertBadge.classList.add('is-hidden');
      }
    } else if (k.unhealthy_sources > 0) {
      metaEl.appendChild(makePill(alertTxt, 'pill-danger'));
    }
  }

  function renderActiveFilters() {
    const bar = $('activeFiltersBar');
    clearEl(bar);
    const chips = [];
    if (state.tier) chips.push({ label: tr(`优先级: ${state.tier}`, `Priority: ${state.tier}`), clear: () => { state.tier = ''; loadOverview(); } });
    if (state.analysisMode) chips.push({ label: tr(`分析: ${modeLabel(state.analysisMode)}`, `Mode: ${modeLabel(state.analysisMode)}`), clear: () => { state.analysisMode = ''; loadOverview(); } });
    if (state.topic) chips.push({ label: tr(`方向: ${topicDisplayName(state.topic, state.topic, true)}`, `Direction: ${topicDisplayName(state.topic, state.topic, true)}`), clear: () => { state.topic = ''; loadOverview(); } });
    if (state.source) chips.push({ label: tr(`信源: ${state.source}`, `Source: ${state.source}`), clear: () => { state.source = ''; loadOverview(); } });
    if (state.unreadOnly) chips.push({ label: tr('仅未读', 'Unread only'), clear: () => { state.unreadOnly = false; syncTriageButtons(); loadOverview(); } });
    if (state.hoursAgo) chips.push({ label: tr(`近 ${state.hoursAgo} 小时`, `Last ${state.hoursAgo}h`), clear: () => { state.hoursAgo = 0; syncTriageButtons(); loadOverview(); } });
    if (state.sinceIso || state.untilIso) {
      chips.push({
        label: tr(`时段: ${(state.sinceIso || '').slice(5, 16)} ~ ${(state.untilIso || '').slice(5, 16)}`, `Window: ${(state.sinceIso || '').slice(5, 16)} ~ ${(state.untilIso || '').slice(5, 16)}`),
        clear: () => { state.sinceIso = ''; state.untilIso = ''; loadOverview(); },
      });
    }
    if (!chips.length) {
      bar.classList.add('is-hidden');
      return;
    }
    bar.classList.remove('is-hidden');
    for (const c of chips) {
      bar.appendChild(
        el('span', { className: 'filter-chip' }, [
          el('span', { text: c.label }),
          el('button', { type: 'button', className: 'btn-ghost btn-sm', text: '×', 'aria-label': tr(`移除筛选 ${c.label}`, `Remove filter ${c.label}`), onClick: c.clear }),
        ])
      );
    }
    bar.appendChild(
      el('button', {
        type: 'button',
        className: 'btn-secondary btn-sm',
        text: tr('重置全部筛选', 'Reset All Filters'),
        onClick: resetOverviewFilters,
      })
    );
  }

  function resetOverviewFilters() {
    state.tier = '';
    state.topic = '';
    state.source = '';
    state.analysisMode = '';
    state.sinceIso = '';
    state.untilIso = '';
    state.unreadOnly = false;
    state.hoursAgo = 0;
    state.funnelExpanded = false;
    state.focusItemId = '';
    state.activeLensId = '';
    state.customCriteria = null;
    state.customCriteriaExplanation = '';
    const sIn = $('smartFilterInput');
    if (sIn) sIn.value = '';
    syncQuickTierButtons();
    syncTriageButtons();
    renderSavedLensesBar();
    renderSmartCriteriaStrip();
    loadOverview();
    if (state.workspace === 'holo') loadHoloWorkspace();
    if (state.workspace === 'stream') loadStream();
  }

  function syncTriageButtons() {
    const flBtn = $('funnelLimitBtn');
    if (flBtn) {
      flBtn.classList.toggle('is-active', state.funnelMode);
      flBtn.setAttribute('aria-pressed', String(state.funnelMode));
      flBtn.textContent = tr('精选 Top 5+10', 'Top 5+10 Funnel');
    }
    const uBtn = $('unreadFilterBtn');
    if (uBtn) {
      uBtn.classList.toggle('is-active', state.unreadOnly);
      uBtn.setAttribute('aria-pressed', String(state.unreadOnly));
    }
    document.querySelectorAll('[data-hours-quick]').forEach((b) => {
      const hrs = Number(b.dataset.hoursQuick || 0);
      b.classList.toggle('is-active', state.hoursAgo === hrs);
    });
    const fBtn = $('foldClusterBtn');
    if (fBtn) {
      fBtn.classList.toggle('is-active', state.foldClusters);
      fBtn.setAttribute('aria-pressed', String(state.foldClusters));
    }
  }

  function syncQuickTierButtons() {
    document.querySelectorAll('[data-tier-quick]').forEach((b) => {
      b.classList.toggle('is-active', (b.dataset.tierQuick || '') === state.tier);
    });
  }

  function renderKpiStrip(data) {
    const wrap = $('kpiStrip');
    clearEl(wrap);
    const k = data.kpis;
    const ctx = data.context || {};
    const leadItem = (data.decision_queue || [])[0] || null;
    const p0n = Number(k.signals_p0 || 0);
    const p1n = Number(k.signals_p1 || 0);
    const p2n = Number(k.signals_p2 || 0);
    const pSum = Math.max(1, p0n + p1n + p2n);
    const tierBarSpec = {
      p0Pct: Math.max(p0n > 0 ? 6 : 0, Math.round((p0n / pSum) * 100)),
      p1Pct: Math.max(p1n > 0 ? 10 : 0, Math.round((p1n / pSum) * 100)),
    };

    const cards = state.publicShowcase
      ? [
          {
            label: tr('高优先级核心情报', 'Priority Signals'),
            value: `P0 ${k.signals_p0} · P1 ${k.signals_p1}`,
            sub: tr(
              `常规信号 ${k.signals_total} · P2 ${k.signals_p2}`,
              `Signals ${k.signals_total} · P2 ${k.signals_p2}`
            ),
            tierBar: tierBarSpec,
            active: state.scope === 'signal' && !state.analysisMode,
            onClick: () => {
              state.scope = 'signal';
              $('corpusScopeSelect').value = 'signal';
              state.analysisMode = '';
              state.tier = '';
              syncQuickTierButtons();
              loadOverview();
            },
          },
          {
            label: tr('AI 深度研判与可追溯证据', 'AI Deep Analysis & Evidence'),
            value: tr(`${k.llm_total} 条`, `${k.llm_total} items`),
            sub: tr(
              `完整证据映射 ${k.llm_complete_map} · 原文主证 ${k.llm_primary_only ?? 0}`,
              `Complete map ${k.llm_complete_map} · Primary ${k.llm_primary_only ?? 0}`
            ),
            active: state.analysisMode === 'llm',
            onClick: () => {
              state.analysisMode = state.analysisMode === 'llm' ? '' : 'llm';
              loadOverview();
            },
          },
          {
            label: tr('活跃信源与 4D 全景态势', 'Active Sources & 4D Panorama'),
            value: tr(`${ctx.distinct_sources ?? 0} 个信源`, `${ctx.distinct_sources ?? 0} Sources`),
            sub: tr(
              `覆盖 ${(data.profile_coverage || []).length} 大跟踪领域 · 进入 4D 星盘 →`,
              `${(data.profile_coverage || []).length} tracked domains · 4D Astrolabe →`
            ),
            active: false,
            onClick: () => switchWorkspace('holo'),
          },
          {
            label: tr('今日头号信号焦点', 'Lead Signal Spotlight'),
            value: leadItem ? `${Number(leadItem.score || 0).toFixed(2)} Top 1` : '--',
            sub: leadItem
              ? (itemDisplayTitle(leadItem) || leadItem.title || '').slice(0, 34)
              : tr('等待最新研判信号', 'Awaiting latest analyzed signals'),
            active: false,
            onClick: (ev) => {
              if (leadItem && leadItem.item_id) openEvidenceDrawer(leadItem.item_id, ev.currentTarget);
            },
          },
        ]
      : [
      {
        label: tr('常规高优情报（不含 Hunter/基线）', 'Priority Regular Signals (Excl. Hunter/Baselines)'),
        value: `P0 ${k.signals_p0} · P1 ${k.signals_p1}`,
        sub: tr(
          `未读 ${k.unread_signals ?? 0} / 常规 ${k.signals_total} · P2 ${k.signals_p2}`,
          `Unread ${k.unread_signals ?? 0} / Signals ${k.signals_total} · P2 ${k.signals_p2}`
        ),
        tierBar: tierBarSpec,
        active: state.scope === 'signal' && !state.analysisMode,
        onClick: () => {
          state.scope = 'signal';
          $('corpusScopeSelect').value = 'signal';
          state.analysisMode = '';
          state.tier = '';
          syncQuickTierButtons();
          loadOverview();
        },
      },
      {
        label: tr('全库 LLM 精析与证据映射', 'LLM Deep Analysis & Evidence Map'),
        value: tr(`${k.llm_total} 条`, `${k.llm_total} items`),
        sub: tr(
          `完整映射 ${k.llm_complete_map} · 原文主证 ${k.llm_primary_only ?? 0} · 历史缺映射 ${k.llm_partial_map}`,
          `Complete ${k.llm_complete_map} · Primary ${k.llm_primary_only ?? 0} · Partial ${k.llm_partial_map}`
        ),
        active: state.analysisMode === 'llm',
        onClick: () => {
          state.analysisMode = state.analysisMode === 'llm' ? '' : 'llm';
          if (state.scope === 'signal') {
            state.scope = 'active';
            $('corpusScopeSelect').value = 'active';
          }
          loadOverview();
        },
      },
      {
        label: tr('网页定价与政策哨兵', 'Webpage Pricing & Policy Sentinel'),
        value: tr(`变更 ${k.watches_diffs}`, `${k.watches_diffs} Diffs`),
        sub: tr(
          `监控目标 ${k.watches_total} · 已建立基线 ${k.watches_baseline}`,
          `Targets ${k.watches_total} · Baselines ${k.watches_baseline}`
        ),
        active: false,
        onClick: () => {
          const sec = $('sentinelSection');
          if (sec) sec.scrollIntoView({ behavior: 'smooth', block: 'center' });
        },
      },
      {
        label: tr('Hunter 与信源健康', 'Hunter & Source Health'),
        value: `${k.candidates_pending} / ${k.candidates_total}`,
        sub: k.unhealthy_sources > 0
          ? tr(
              `异常信源 ${k.unhealthy_sources} · 动态源 ${k.dynamic_sources_active} · 手机推送 ${k.external_sent ?? 0}`,
              `Unhealthy ${k.unhealthy_sources} · Dynamic ${k.dynamic_sources_active} · Pushed ${k.external_sent ?? 0}`
            )
          : tr(
              `信源全绿 · 动态源 ${k.dynamic_sources_active} · 手机推送 ${k.external_sent ?? 0}`,
              `All healthy · Dynamic ${k.dynamic_sources_active} · Pushed ${k.external_sent ?? 0}`
            ),
        active: false,
        onClick: () => switchWorkspace('hunter'),
      },
    ];
    for (const c of cards) {
      const children = [
        el('span', { className: 'kpi-label', text: c.label }),
        el('div', { className: 'kpi-value-row' }, [el('span', { className: 'kpi-value', text: c.value })]),
        el('span', { className: 'kpi-sub', text: c.sub }),
      ];
      if (c.tierBar) {
        const p0w = Math.max(0, Math.min(92, c.tierBar.p0Pct));
        const p1w = Math.max(0, Math.min(96 - p0w, c.tierBar.p1Pct));
        const p2x = Math.min(100, p0w + p1w + (p1w > 0 ? 1 : 0));
        const p2w = Math.max(0, 100 - p2x);
        const svgNS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(svgNS, 'svg');
        svg.setAttribute('class', 'kpi-tier-svg');
        svg.setAttribute('viewBox', '0 0 100 4');
        svg.setAttribute('preserveAspectRatio', 'none');
        svg.setAttribute('aria-hidden', 'true');
        const addRect = (x, w, cls) => {
          if (w <= 0) return;
          const r = document.createElementNS(svgNS, 'rect');
          r.setAttribute('x', String(x));
          r.setAttribute('y', '0');
          r.setAttribute('width', String(w));
          r.setAttribute('height', '4');
          r.setAttribute('class', cls);
          svg.appendChild(r);
        };
        addRect(0, 100, 'kpi-tier-bg');
        addRect(0, p0w, 'kpi-tier-seg-p0');
        addRect(p0w + (p0w > 0 ? 1 : 0), Math.max(0, p1w - (p0w > 0 ? 1 : 0)), 'kpi-tier-seg-p1');
        addRect(p2x, p2w, 'kpi-tier-seg-p2');
        const bar = el('div', { className: 'kpi-tier-bar', 'aria-hidden': 'true' }, [svg]);
        children.push(bar);
      }
      wrap.appendChild(
        el(
          'button',
          { type: 'button', className: `kpi-btn ${c.active ? 'is-active' : ''}`.trim(), onClick: c.onClick },
          children
        )
      );
    }
  }

  function renderMatchReasonsRow(reasons, className) {
    if (!Array.isArray(reasons) || !reasons.length) return null;
    const chips = [];
    for (const r of reasons.slice(0, 3)) {
      const txt = typeof r === 'string' ? r : (isEn() ? (r.en || r.zh || '') : (r.zh || r.en || ''));
      if (!txt) continue;
      const isCorr = txt.includes('来源') || txt.includes('交叉') || txt.toLowerCase().includes('sources');
      chips.push(el('span', { className: `reason-chip ${isCorr ? 'is-corroborated' : ''}`.trim(), text: txt }));
    }
    return chips.length ? el('div', { className: className || 'event-reasons-row' }, chips) : null;
  }

  function githubStreamPill(it) {
    const stream = String(it.github_stream || '').toLowerCase();
    const stype = String(it.source_type || '').toLowerCase();
    if (stream === 'commit' || stype === 'horizon_github_commit') {
      const ref = it.github_ref ? ` ${it.github_ref}` : '';
      return makePill(tr(`提交·未发版${ref}`, `Commit·Unreleased${ref}`), 'pill-warn');
    }
    if (stream === 'release' || stype === 'horizon_github_release') {
      if (it.is_prerelease) {
        return makePill(tr('预发布·谨慎升级', 'Pre-release'), 'pill-accent');
      }
      return makePill(tr('发版·可升级', 'Release·Upgrade'), 'pill-ok');
    }
    return null;
  }

  function summarizeMatchReasons(reasons) {
    if (!Array.isArray(reasons) || !reasons.length) return { shortText: '', fullText: '' };
    const fullParts = [];
    const shortParts = [];
    for (const r of reasons.slice(0, 3)) {
      const txt = typeof r === 'string' ? r : (isEn() ? (r.en || r.zh || '') : (r.zh || r.en || ''));
      if (!txt) continue;
      fullParts.push(txt);
      // Extract clean concise label (e.g. "命中「前沿大模型」权重 1.6" -> "前沿大模型")
      const zhQuoted = txt.match(/「([^」]+)」/);
      const enQuoted = txt.match(/"([^"]+)"/);
      let label = (zhQuoted && zhQuoted[1]) || (enQuoted && enQuoted[1]) || txt;
      if (label.length > 22) {
        const firstSeg = label.split(/\s*\/\s*/)[0];
        label = firstSeg.length <= 22 ? firstSeg : `${label.slice(0, 20)}…`;
      }
      if (!shortParts.includes(label) && !/来源|交叉|sources/i.test(label)) {
        shortParts.push(label);
      }
    }
    return {
      shortText: shortParts.slice(0, 2).join(' · '),
      fullText: fullParts.join(' | '),
    };
  }

  function buildEventRow(it, selected, foldedExtras, clusterInfo) {
    const bm = I18N.getBilingualMeta(it);
    const titleText = bm.primaryTitle || it.chinese_title || it.title;
    const secondaryTitle = I18N.getBilingualEnabled() && bm.hasDualTitle ? bm.secondaryTitle : '';
    const whyText = itemDisplaySummary(it, 240) || it.why_it_matters || it.summary_zh || '';
    const ghPill = githubStreamPill(it);
    const totalCluster = Math.max(Number(it.cluster_size || 1), 1 + Number(foldedExtras || 0));
    const distinctSrcs = (clusterInfo && clusterInfo.sources && clusterInfo.sources.length)
      ? clusterInfo.sources.length
      : (Array.isArray(it.cluster_sources) && it.cluster_sources.length ? it.cluster_sources.length : 1);
    const latestUpd = (clusterInfo && clusterInfo.latestAt) || it.cluster_updated_at || it.collected_at || '';

    const itemRead = isItemReadClient(it);
    const tierTag = el('span', {
      className: `event-tier-tag pill ${tierPillClass(it.priority_tier)}`,
      text: it.priority_tier,
    });
    const titleGroup = el('div', { className: 'event-row-title-group' }, [
      !itemRead ? el('span', { className: 'unread-dot', 'aria-hidden': 'true' }) : null,
      tierTag,
      ghPill,
      el('span', { className: 'event-row-title', text: titleText }),
    ]);

    const reasonSummary = summarizeMatchReasons(it.match_reasons);
    const metaNodes = [];
    const pushMeta = (node) => {
      if (!node) return;
      if (metaNodes.length > 0) metaNodes.push(el('span', { className: 'meta-sep', text: '·', 'aria-hidden': 'true' }));
      metaNodes.push(node);
    };

    if (reasonSummary.shortText) {
      pushMeta(el('span', { className: 'meta-topics', text: reasonSummary.shortText, title: reasonSummary.fullText }));
    }
    if (it.analysis_mode === 'llm') {
      const evCls = it.evidence_status === 'complete' ? 'meta-ev-ok' : (it.evidence_status === 'partial' ? 'meta-ev-warn' : '');
      const evPrefix = it.evidence_status === 'complete' ? '✓ ' : '';
      pushMeta(el('span', { className: evCls, text: `${evPrefix}${evidenceLabel(it.evidence_status)}` }));
    } else {
      pushMeta(el('span', { text: modeLabel(it.analysis_mode) }));
    }
    if (it.item_kind && it.item_kind !== 'signal') {
      pushMeta(el('span', { text: kindLabel(it.item_kind) }));
    }
    if (totalCluster > 1) {
      pushMeta(
        el('span', {
          className: 'meta-cluster-link',
          text: tr(`${distinctSrcs} 源 · ${totalCluster} 事件`, `${distinctSrcs} src · ${totalCluster} items`),
          title: tr('点击查看跨来源折叠事件核对', 'Click to inspect folded cross-source items'),
        })
      );
    }
    if (it.delivery_status && it.delivery_status !== 'none') {
      pushMeta(el('span', { text: deliveryLabel(it.delivery_status) }));
    }
    if (it.has_comments) {
      pushMeta(el('span', { text: tr('含评论', 'Comments') }));
    }
    pushMeta(el('span', { className: 'meta-source-txt', text: it.source }));
    pushMeta(el('span', { className: 'tabular', text: fmtTime(latestUpd || it.collected_at).slice(5, 16) }));

    const quickActions = state.publicShowcase
      ? null
      : el('span', { className: 'row-triage-bar' }, [
      el('button', {
        type: 'button',
        className: 'row-quick-btn is-useful',
        text: tr('有用', 'Useful'),
        title: tr('标记有用并上调所属主题权重 (+0.05)', 'Mark useful & boost topic weight (+0.05)'),
        onClick: (ev) => {
          ev.stopPropagation();
          submitFeedback(it.item_id, 'saved');
        },
      }),
      el('button', {
        type: 'button',
        className: 'row-quick-btn is-noise',
        text: tr('少看这类', 'Less like this'),
        title: tr('降权此类主题 (-0.05) 并从未读漏斗移除', 'Down-weight topic (-0.05) & clear from unread'),
        onClick: (ev) => {
          ev.stopPropagation();
          submitFeedback(it.item_id, 'not_interested');
        },
      }),
      el('button', {
        type: 'button',
        className: 'row-quick-btn is-mute',
        text: tr('静音来源', 'Mute source'),
        title: tr(`不再在精选漏斗显示来自「${it.source}」的内容`, `Mute source "${it.source}" from funnel`),
        onClick: (ev) => {
          ev.stopPropagation();
          muteSourceAction(it.source, true);
        },
      }),
      el('button', {
        type: 'button',
        className: 'row-quick-btn is-mute',
        text: tr('屏蔽词', 'Mute keyword'),
        title: tr('从本条选词加入屏蔽列表', 'Add a keyword from this item to muted list'),
        onClick: (ev) => {
          ev.stopPropagation();
          openMuteKeywordModal(it, ev.currentTarget);
        },
      }),
    ]);

    const row = el(
      'div',
      {
        role: 'option',
        tabindex: '0',
        'aria-selected': selected ? 'true' : 'false',
        className: `event-row ${selected ? 'is-selected' : ''} ${itemRead ? 'is-read' : ''}`.trim(),
        dataset: { itemId: it.item_id },
        onClick: (ev) => openEvidenceDrawer(it.item_id, ev.currentTarget),
        onKeydown: (ev) => {
          if (ev.target === ev.currentTarget && (ev.key === 'Enter' || ev.key === ' ')) {
            ev.preventDefault();
            openEvidenceDrawer(it.item_id, ev.currentTarget);
          }
        },
      },
      [
        el('div', { className: 'event-row-head' }, [
          titleGroup,
          el('span', { className: 'event-row-score' }, [
            Number(it.score || 0).toFixed(2),
            el('span', { className: 'event-row-score-den', text: '/10' }),
          ]),
        ]),
        secondaryTitle ? el('div', { className: 'bilingual-subline', text: secondaryTitle }) : null,
        whyText ? el('p', { className: 'event-row-why', text: whyText }) : null,
        el('div', { className: 'event-row-meta' }, [
          ...metaNodes,
          quickActions,
        ]),
      ]
    );
    return row;
  }

  function renderDecisionQueue(data) {
    const list = $('decisionQueueList');
    clearEl(list);
    const mutedBar = $('mutedHiddenNotice');
    const mutedHidden = Number((data.context && data.context.muted_hidden_count) || 0);
    if (mutedBar) {
      clearEl(mutedBar);
      if (mutedHidden > 0) {
        mutedBar.classList.remove('is-hidden');
        mutedBar.appendChild(
          el('span', {
            text: tr(
              `已自动过滤 ${mutedHidden} 条静音来源或屏蔽词噪音（可在全库口径查看）`,
              `Auto-hidden ${mutedHidden} muted source/keyword items (viewable in All scope)`
            ),
          })
        );
        mutedBar.appendChild(
          el('button', {
            type: 'button',
            className: 'btn-ghost btn-sm',
            text: tr('管理降噪规则', 'Manage Mutes'),
            onClick: (ev) => openChannelDrawer(ev.currentTarget),
          })
        );
      } else {
        mutedBar.classList.add('is-hidden');
      }
    }

    let rawItems = data.decision_queue || [];
    if (state.publicShowcase && state.unreadOnly) {
      rawItems = rawItems.filter((it) => !isItemReadClient(it));
    }
    let displayEntries;
    if (state.foldClusters) {
      const seenClusters = new Map();
      displayEntries = [];
      for (const it of rawItems) {
        if (it.cluster_id && seenClusters.has(it.cluster_id)) {
          const existing = seenClusters.get(it.cluster_id);
          existing.extras += 1;
          if (it.source && !existing.sources.includes(it.source)) existing.sources.push(it.source);
          const candAt = it.published_at || it.collected_at || '';
          if (candAt > existing.latestAt) existing.latestAt = candAt;
          continue;
        }
        const entry = {
          item: it,
          extras: 0,
          sources: Array.isArray(it.cluster_sources) && it.cluster_sources.length
            ? [...it.cluster_sources]
            : (it.source ? [it.source] : []),
          latestAt: it.cluster_updated_at || it.published_at || it.collected_at || '',
        };
        if (it.cluster_id) seenClusters.set(it.cluster_id, entry);
        displayEntries.push(entry);
      }
    } else {
      displayEntries = rawItems.map((item) => ({
        item,
        extras: 0,
        sources: item.source ? [item.source] : [],
        latestAt: item.published_at || item.collected_at || '',
      }));
    }

    const isNarrow = window.innerWidth < 1024;
    const capLimit = state.funnelMode && !state.funnelExpanded ? (isNarrow ? 8 : 15) : (isNarrow && !state.mobileQueueExpanded ? 8 : displayEntries.length);
    const visibleEntries = displayEntries.slice(0, capLimit);

    $('queueCountMeta').textContent = state.foldClusters
      ? tr(
          `${state.hoursAgo ? `近 ${state.hoursAgo}h · ` : ''}${state.unreadOnly ? '未读 ' : ''}${data.context.filtered_count} 条 → 折叠 ${displayEntries.length} 事件（精选展示 ${visibleEntries.length}）`,
          `${state.hoursAgo ? `Last ${state.hoursAgo}h · ` : ''}${state.unreadOnly ? 'Unread ' : ''}${data.context.filtered_count} → ${displayEntries.length} events (showing ${visibleEntries.length})`
        )
      : tr(
          `命中 ${data.context.filtered_count} 条（展示 ${visibleEntries.length} 条）`,
          `${data.context.filtered_count} matched (showing ${visibleEntries.length})`
        );

    if (!displayEntries.length) {
      const actions = [];
      if (state.hoursAgo > 0 && state.hoursAgo <= 24) {
        actions.push(
          el('button', {
            type: 'button',
            className: 'btn-primary btn-sm',
            text: tr('扩展至近 72h 未读', 'Expand to 72h Unread'),
            onClick: () => {
              state.hoursAgo = 72;
              syncTriageButtons();
              loadOverview();
            },
          })
        );
      }
      if (state.unreadOnly) {
        actions.push(
          el('button', {
            type: 'button',
            className: 'btn-secondary btn-sm',
            text: tr('包含已读查看', 'Include Read Items'),
            onClick: () => {
              state.unreadOnly = false;
              syncTriageButtons();
              loadOverview();
            },
          })
        );
      }
      actions.push(
        el('button', {
          type: 'button',
          className: 'btn-ghost btn-sm',
          text: tr('查看全部常规情报', 'View All Signals'),
          onClick: () => {
            state.scope = 'signal';
            $('corpusScopeSelect').value = 'signal';
            resetOverviewFilters();
          },
        })
      );
      list.appendChild(
        el('div', { className: 'empty-hint' }, [
          el('p', {
            text: state.unreadOnly && state.hoursAgo
              ? tr(`近 ${state.hoursAgo} 小时内没有更多未读情报，你已处理完当前精选漏斗！`, `No unread items in the last ${state.hoursAgo}h — you're all caught up!`)
              : tr('当前筛选条件下没有匹配的情报条目。', 'No intelligence items match the current filters.'),
          }),
          el('div', { className: 'funnel-empty-actions' }, actions),
        ])
      );
      return;
    }

    if (state.funnelMode) {
      const top5 = visibleEntries.slice(0, 5);
      const top10 = visibleEntries.slice(5, 15);
      const rest = visibleEntries.slice(15);

      if (top5.length) {
        list.appendChild(
          el('div', { className: 'funnel-tier-head is-top5' }, [
            el('span', { text: tr(`今日 Top ${top5.length} 头条事件`, `Top ${top5.length} Headline Events`) }),
            el('span', { className: 'funnel-tier-sub', text: tr('优先必读 · 按等级/精析/权重排序', 'Priority first · tier / LLM / weight') }),
          ])
        );
        for (const entry of top5) {
          list.appendChild(buildEventRow(entry.item, entry.item.item_id === state.selectedItemId, entry.extras, entry));
        }
      }
      if (top10.length) {
        list.appendChild(
          el('div', { className: 'funnel-tier-head is-top10' }, [
            el('span', { text: tr(`重要事件 Top ${top10.length}`, `Next ${top10.length} Important Events`) }),
            el('span', { className: 'funnel-tier-sub', text: tr('值得扫一眼 · 可一键标已读或降噪', 'Worth scanning · 1-click triage') }),
          ])
        );
        for (const entry of top10) {
          list.appendChild(buildEventRow(entry.item, entry.item.item_id === state.selectedItemId, entry.extras, entry));
        }
      }
      if (rest.length) {
        list.appendChild(
          el('div', { className: 'funnel-tier-head' }, [
            el('span', { text: tr(`已展开的其余 ${rest.length} 个事件`, `Expanded ${rest.length} Additional Events`) }),
            el('button', {
              type: 'button',
              className: 'btn-ghost btn-sm',
              text: tr('收起至 Top 5+10', 'Collapse to Top 5+10'),
              onClick: () => {
                state.funnelExpanded = false;
                renderDecisionQueue(data);
              },
            }),
          ])
        );
        for (const entry of rest) {
          list.appendChild(buildEventRow(entry.item, entry.item.item_id === state.selectedItemId, entry.extras, entry));
        }
      }
      if (displayEntries.length > visibleEntries.length) {
        const rem = displayEntries.length - visibleEntries.length;
        list.appendChild(
          el('div', { className: 'queue-expand-bar' }, [
            el('button', {
              type: 'button',
              className: 'btn-secondary btn-sm',
              text: tr(`展开其余 ${rem} 个折叠事件`, `Show ${rem} More Events`),
              onClick: () => {
                state.funnelExpanded = true;
                state.mobileQueueExpanded = true;
                renderDecisionQueue(data);
              },
            }),
            el('button', {
              type: 'button',
              className: 'btn-ghost btn-sm',
              text: tr('前往完整情报流', 'Open Full Stream'),
              onClick: () => switchWorkspace('stream'),
            }),
          ])
        );
      }
      return;
    }

    for (const entry of visibleEntries) {
      list.appendChild(buildEventRow(entry.item, entry.item.item_id === state.selectedItemId, entry.extras, entry));
    }
    if (isNarrow && displayEntries.length > 8) {
      list.appendChild(
        el('div', { className: 'queue-expand-bar' }, [
          el('button', {
            type: 'button',
            className: 'btn-secondary btn-sm',
            text: state.mobileQueueExpanded
              ? tr('收起列表', 'Collapse List')
              : tr(`展开其余 ${displayEntries.length - 8} 项`, `Show ${displayEntries.length - 8} More`),
            onClick: () => {
              state.mobileQueueExpanded = !state.mobileQueueExpanded;
              renderDecisionQueue(data);
            },
          }),
          el('button', {
            type: 'button',
            className: 'btn-ghost btn-sm',
            text: tr('前往完整情报流', 'Open Full Stream'),
            onClick: () => switchWorkspace('stream'),
          }),
        ])
      );
    }
  }

  /* ===================== CHART 1: QUADRANT SCATTER ===================== */

  function deterministicCredJitter(itemId, amplitude) {
    const s = String(itemId || '');
    let h = 2166136261;
    for (let i = 0; i < s.length; i += 1) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    const u1 = ((h >>> 0) % 1000) / 1000;
    const u2 = ((((h >>> 11) ^ (h >>> 3)) >>> 0) % 1000) / 1000;
    return (u1 + u2 - 1) * (amplitude || 0.015);
  }

  function renderQuadrantDock(meta) {
    const dock = $('quadrantActiveDock');
    if (!dock) return;
    if (!meta || !meta.item_id) {
      dock.classList.add('is-hidden');
      clearEl(dock);
      return;
    }
    dock.classList.remove('is-hidden');
    clearEl(dock);
    const tierCls = meta.tier === 'P0' ? '' : (meta.tier === 'P1' ? 'is-p1' : 'is-p2');
    const dispTitle = itemDisplayTitle(meta) || meta.title || '';
    dock.appendChild(
      el('div', { className: 'matrix-dock-main' }, [
        el('span', { className: `matrix-dock-pip ${tierCls}`.trim(), 'aria-hidden': 'true' }),
        el('div', { className: 'matrix-dock-copy' }, [
          el('div', { className: 'matrix-dock-title', text: dispTitle }),
          el('div', {
            className: 'matrix-dock-meta',
            text: tr(
              `${meta.tier || 'P2'} · 价值 ${Number(meta.score || 0).toFixed(2)} · 原始可信度 ${Number(meta.credibility || 0).toFixed(2)} · ${meta.source || ''}`,
              `${meta.tier || 'P2'} · Score ${Number(meta.score || 0).toFixed(2)} · Cred ${Number(meta.credibility || 0).toFixed(2)} · ${meta.source || ''}`
            ),
          }),
        ]),
      ])
    );
    dock.appendChild(
      el('button', {
        type: 'button',
        className: 'matrix-dock-btn',
        text: tr('展开证据抽屉 →', 'Open Evidence →'),
        onClick: (ev) => openEvidenceDrawer(meta.item_id, ev.currentTarget),
      })
    );
  }

  function renderQuadrant(data) {
    const q = data.quadrant;
    const llmPts = q.llm_points || [];
    const fbPts = q.fallback_points || [];
    const showingFb = state.showFallbackOnQuadrant;
    const scoreFormulaEn = 'Composite Value = 35% Rule Pre-Score + 65% LLM Score';
    $('quadrantCaption').textContent = showingFb
      ? tr(
          `LLM 精析 ${llmPts.length} + 规则初筛 ${fbPts.length} 条`,
          `LLM ${llmPts.length} + Rule-screened ${fbPts.length}`
        )
      : tr(
          `LLM 精析 ${llmPts.length} 条 · 点击任意节点展开证据链`,
          `LLM ${llmPts.length} signals · Click any dot to inspect evidence`
        );
    const fNote = $('quadrantFormulaNote');
    if (fNote) {
      fNote.textContent = tr(
        `${q.meta.score_formula}（已隔离 ${fbPts.length} 条固定 0.60 规则初筛与 ${q.meta.excluded_legacy} 条历史记录；横轴按事件 ID 做确定性微偏移防重叠，悬浮与数据表均显示原始精确可信度）`,
        `${scoreFormulaEn} (excluding ${fbPts.length} fixed-0.60 rule-screened & ${q.meta.excluded_legacy} legacy items; X-axis applies deterministic ID-hashed micro-jitter while tooltips and tables show exact raw credibility)`
      );
    }
    const fBtn = $('quadrantFormulaBtn');
    if (fBtn) {
      fBtn.textContent = tr('? 评分依据', '? Scoring');
    }

    const combined = showingFb ? [...llmPts, ...fbPts] : llmPts;
    const tableWrap = $('quadrantTableWrap');
    renderDataTable(
      tableWrap,
      isEn()
        ? ['Title', 'Source', 'Mode', 'Credibility', 'Score', 'Tier']
        : ['标题', '信源', '分析方式', '模型可信度', '综合价值分', '分级'],
      combined.map((p) => [
        el('button', {
          type: 'button',
          className: 'table-action-btn',
          text: itemDisplayTitle(p) || p.title,
          onClick: (ev) => openEvidenceDrawer(p.item_id, ev.currentTarget),
        }),
        p.source,
        modeLabel(p.analysis_mode),
        el('span', { className: 'tabular', text: Number(p.credibility).toFixed(2) }),
        el('span', { className: 'tabular', text: Number(p.score).toFixed(2) }),
        makePill(p.tier, tierPillClass(p.tier)),
      ])
    );

    const chartDom = $('quadrantChart');
    if (state.tableView.quadrant) {
      chartDom.classList.add('is-hidden');
      tableWrap.classList.remove('is-hidden');
      renderQuadrantDock(null);
      return;
    }
    chartDom.classList.remove('is-hidden');
    tableWrap.classList.add('is-hidden');

    if (typeof window.echarts === 'undefined') return;
    const tk = themeTokens();
    if (!state.charts.quadrant) {
      state.charts.quadrant = window.echarts.init(chartDom);
      state.charts.quadrant.on('click', (params) => {
        const d = params && params.data && params.data.meta;
        if (d && d.item_id) {
          renderQuadrantDock(d);
          openEvidenceDrawer(d.item_id, chartDom);
        }
      });
      state.charts.quadrant.on('mouseover', (params) => {
        const d = params && params.data && params.data.meta;
        if (d && d.item_id) renderQuadrantDock(d);
      });
    }
    if (!state.quadrantResizeObserver && typeof window.ResizeObserver !== 'undefined') {
      state.quadrantResizeObserver = new window.ResizeObserver(() => {
        if (state.quadrantResizeRaf) cancelAnimationFrame(state.quadrantResizeRaf);
        state.quadrantResizeRaf = requestAnimationFrame(() => {
          state.quadrantResizeRaf = 0;
          if (!state.charts.quadrant || state.charts.quadrant.isDisposed()) return;
          if (chartDom.classList.contains('is-hidden')) return;
          if (chartDom.clientWidth <= 0 || chartDom.clientHeight <= 0) return;
          state.charts.quadrant.resize();
        });
      });
      state.quadrantResizeObserver.observe(chartDom);
    }

    const thCred = q.thresholds.credibility || 0.68;
    const thScore = q.thresholds.p1 || 6.5;

    const p0Pts = llmPts.filter((p) => p.tier === 'P0');
    const p1Pts = llmPts.filter((p) => p.tier === 'P1');
    const p2Pts = llmPts.filter((p) => p.tier !== 'P0' && p.tier !== 'P1');

    const topP0Sorted = [...p0Pts]
      .sort((a, b) => (Number(b.score || 0) - Number(a.score || 0)) || (Number(b.credibility || 0) - Number(a.credibility || 0)));
    const leadHotspot = topP0Sorted[0] || llmPts[0] || null;
    renderQuadrantDock(leadHotspot);

    const showLeadCallout = (chartDom.clientWidth || 560) >= 460;
    const toSeriesData = (arr, amp, allowCallout) =>
      arr.map((p) => {
        const rawCred = Number(p.credibility || 0.6);
        const jx = Math.max(0.42, Math.min(0.985, rawCred + deterministicCredJitter(p.item_id, amp)));
        const isLead = allowCallout && leadHotspot && p.item_id === leadHotspot.item_id;
        const shortLbl = (itemDisplayTitle(p) || p.title || '').replace(/\s+/g, ' ').trim();
        const clippedLbl = shortLbl.length > 16 ? `${shortLbl.slice(0, 15)}…` : shortLbl;
        return {
          value: [Number(jx.toFixed(4)), Number(p.score || 0)],
          meta: p,
          label: isLead && showLeadCallout
            ? {
                show: true,
                position: jx > 0.72 ? 'left' : 'right',
                distance: 8,
                formatter: `${clippedLbl} ${Number(p.score || 0).toFixed(2)}`,
                backgroundColor: tk.calloutActiveBg,
                borderColor: tk.calloutActiveBorder,
                borderWidth: 1,
                borderRadius: 4,
                padding: [3, 7],
                color: tk.calloutActiveText,
                fontSize: 10.5,
                fontWeight: 600,
              }
            : { show: false },
          itemStyle: isLead
            ? {
                color: tk.p0,
                borderColor: tk.accent,
                borderWidth: 2,
              }
            : undefined,
        };
      });

    const lblP0 = tr('P0 紧急', 'P0 Critical');
    const lblP1 = tr('P1 重要', 'P1 Important');
    const lblP2 = tr('P2 常规', 'P2 Regular');
    const lblFb = tr('规则初筛 (0.60)', 'Rule-Screened (0.60)');

    const series = [
      {
        name: tr('参考线', 'Thresholds'),
        type: 'scatter',
        silent: true,
        data: [],
        legendHoverLink: false,
        markLine: {
          silent: true,
          symbol: ['none', 'none'],
          lineStyle: { color: tk.borderStrong, type: 'dashed', width: 1 },
          label: { color: tk.axis, fontSize: 10.5 },
          data: [
            { xAxis: thCred, label: { position: 'insideEndTop', formatter: tr(`可信度 ${thCred}`, `Cred ${thCred}`) } },
            { yAxis: thScore, label: { position: 'insideStartTop', formatter: tr(`P1 线 ${thScore}`, `P1 ${thScore}`) } },
          ],
        },
        markArea: {
          silent: true,
          itemStyle: { color: 'transparent' },
          label: { color: tk.axis, fontSize: 10.5, distance: 8 },
          data: [
            [
              {
                name: tr('优先研判区', 'Act First'),
                xAxis: thCred,
                yAxis: thScore,
                itemStyle: { color: tk.zoneFill, borderColor: tk.zoneBorder, borderWidth: 1 },
                label: { position: 'insideTopRight', color: tk.p0, fontWeight: 600 },
              },
              { xAxis: 1.0, yAxis: 10 },
            ],
            [{ name: tr('待交叉核验', 'Verify'), xAxis: 0.4, yAxis: thScore, label: { position: 'insideTopLeft' } }, { xAxis: thCred, yAxis: 10 }],
            [{ name: tr('高可信沉淀', 'Archive'), xAxis: thCred, yAxis: 3, label: { position: 'insideBottomRight' } }, { xAxis: 1.0, yAxis: thScore }],
            [{ name: tr('低优先级', 'Low Priority'), xAxis: 0.4, yAxis: 3, label: { position: 'insideBottomLeft' } }, { xAxis: thCred, yAxis: thScore }],
          ],
        },
      },
      {
        name: lblP0,
        type: 'scatter',
        z: 6,
        symbolSize: (val) => Math.max(10, Math.min(15, val[1] * 1.55)),
        itemStyle: { color: tk.p0, borderColor: tk.dotHalo, borderWidth: 1.2, opacity: 0.94 },
        labelLayout: { hideOverlap: true, moveOverlap: 'shiftY' },
        data: toSeriesData(p0Pts, 0.015, true),
      },
      {
        name: lblP1,
        type: 'scatter',
        z: 4,
        symbolSize: (val) => Math.max(8, Math.min(12.5, val[1] * 1.4)),
        itemStyle: { color: tk.p1, borderColor: tk.dotHalo, borderWidth: 1.1, opacity: 0.86 },
        data: toSeriesData(p1Pts, 0.015, false),
      },
      {
        name: lblP2,
        type: 'scatter',
        z: 2,
        symbolSize: (val) => Math.max(7, Math.min(10.5, val[1] * 1.3)),
        itemStyle: { color: tk.p2, borderColor: tk.dotHalo, borderWidth: 1, opacity: 0.76 },
        data: toSeriesData(p2Pts, 0.015, false),
      },
    ];

    const legendData = [lblP0, lblP1, lblP2];
    if (showingFb) {
      series.push({
        name: lblFb,
        type: 'scatter',
        symbol: 'diamond',
        symbolSize: 8.5,
        itemStyle: { color: tk.axis, opacity: 0.7, borderColor: tk.borderStrong, borderWidth: 1 },
        data: toSeriesData(fbPts, 0.008, false),
      });
      legendData.push(lblFb);
    }

    state.charts.quadrant.setOption(
      {
        animation: false,
        grid: {
          left: 44,
          right: 18,
          top: 34,
          bottom: 40,
          show: true,
          backgroundColor: tk.plotBg,
          borderColor: tk.grid,
          borderWidth: 1,
        },
        tooltip: {
          trigger: 'item',
          renderMode: 'richText',
          backgroundColor: tk.tooltipBg,
          borderColor: tk.tooltipBorder,
          textStyle: { color: tk.textPrimary, fontSize: 12 },
          formatter: (params) => {
            const m = params.data && params.data.meta;
            if (!m) return '';
            const dispTitle = itemDisplayTitle(m) || m.title;
            return [
              dispTitle.slice(0, 54),
              tr(
                `${m.tier} | 综合分 ${Number(m.score).toFixed(2)} | 原始可信度 ${Number(m.credibility).toFixed(2)}`,
                `${m.tier} | Score ${Number(m.score).toFixed(2)} | Raw Cred ${Number(m.credibility).toFixed(2)}`
              ),
              tr(
                `来源: ${m.source} (${modeLabel(m.analysis_mode)})`,
                `Source: ${m.source} (${modeLabel(m.analysis_mode)})`
              ),
              tr('点击打开证据抽屉', 'Click to open Evidence Inspector'),
            ].join('\n');
          },
        },
        legend: {
          top: 0,
          right: 4,
          data: legendData,
          textStyle: { color: tk.axis, fontSize: 11 },
        },
        xAxis: {
          name: tr('模型可信度（确定性蜂群防重叠）', 'Model Credibility (Deterministic Bee-Swarm)'),
          nameLocation: 'middle',
          nameGap: 24,
          min: 0.4,
          max: 1.0,
          axisLabel: { color: tk.axis, fontSize: 10.5 },
          nameTextStyle: { color: tk.axis, fontSize: 10.5 },
          splitLine: { lineStyle: { color: tk.grid } },
        },
        yAxis: {
          name: tr('综合价值分', 'Value Score'),
          min: 3,
          max: 10,
          axisLabel: { color: tk.axis, fontSize: 10.5 },
          nameTextStyle: { color: tk.axis, fontSize: 10.5 },
          splitLine: { lineStyle: { color: tk.grid } },
        },
        series,
      },
      true
    );
    requestAnimationFrame(() => {
      if (!state.charts.quadrant || state.charts.quadrant.isDisposed()) return;
      if (chartDom.classList.contains('is-hidden')) return;
      if (chartDom.clientWidth <= 0 || chartDom.clientHeight <= 0) return;
      state.charts.quadrant.resize();
    });
  }

  /* ===================== WEBPAGE DIFF SENTINEL ===================== */

  function renderSentinel(data) {
    if (state.publicShowcase) return;
    const watches = data.watches || [];
    const diffs = data.kpis.watches_diffs || 0;
    $('sentinelCaption').textContent = tr(`已建立基线 ${watches.length} · 实测变更 ${diffs}`, `Baselines ${watches.length} · Detected Diffs ${diffs}`);
    const wrap = $('sentinelList');
    clearEl(wrap);
    if (!watches.length) {
      wrap.appendChild(el('p', { className: 'empty-hint', text: tr('暂未配置网页变更监控目标。', 'No webpage monitoring targets configured.') }));
      return;
    }
    for (const w of watches) {
      const changed = w.status === 'changed';
      const safeUrl = safeHttpUrl(w.url);
      wrap.appendChild(
        el('div', { className: 'sentinel-row' }, [
          el('div', { className: 'sentinel-info' }, [
            el('div', { className: 'badge-row' }, [
              el('span', { className: 'sentinel-name', text: w.watch_id }),
              makePill(
                changed ? tr(`检测到变更 (${w.diff_count})`, `Changed (${w.diff_count})`) : tr('已建立基线 · 无新差异', 'Baseline Ready · No Diff'),
                changed ? 'pill-p0' : 'pill-ok'
              ),
            ]),
            el('span', {
              className: 'sentinel-meta',
              text: tr(
                `${fmtTime(w.checked_at)} · SHA ${String(w.content_hash || '').slice(0, 10)} · 快照\u00a0${w.snapshot_count}`,
                `${fmtTime(w.checked_at)} · SHA ${String(w.content_hash || '').slice(0, 10)} · Snapshots\u00a0${w.snapshot_count}`
              ),
            }),
          ]),
          el('div', { className: 'panel-tools' }, [
            el('button', {
              type: 'button',
              className: 'btn-secondary btn-sm',
              text: changed ? tr('查看差异', 'View Diff') : tr('查看基线', 'View Baseline'),
              onClick: (ev) => openWatchDrawer(w, ev.currentTarget),
            }),
            safeUrl
              ? el('a', {
                  href: safeUrl,
                  target: '_blank',
                  rel: 'noopener noreferrer',
                  className: 'btn-ghost btn-sm',
                  text: tr('原页', 'Source'),
                })
              : null,
          ]),
        ])
      );
    }
  }

  function openWatchDrawer(watch, triggerEl) {
    state.lastFocusBeforeDrawer = triggerEl || document.activeElement;
    const badges = $('drawerBadges');
    clearEl(badges);
    badges.appendChild(makePill(
      watch.status === 'changed' ? tr('检测到页面变更', 'Page Diff Detected') : tr('基线快照', 'Baseline Snapshot'),
      watch.status === 'changed' ? 'pill-p0' : 'pill-ok'
    ));
    badges.appendChild(makePill(tr(`快照数 ${watch.snapshot_count}`, `Snapshots ${watch.snapshot_count}`), ''));
    $('drawerTitle').textContent = tr(`网页哨兵：${watch.watch_id}`, `Webpage Sentinel: ${watch.watch_id}`);

    const body = $('drawerBody');
    clearEl(body);
    const kv = el('dl', { className: 'meta-kv' }, [
      el('dt', { text: tr('监控链接', 'Monitored URL') }),
      el('dd', { text: watch.url }),
      el('dt', { text: tr('最近核查', 'Last Checked') }),
      el('dd', { className: 'tabular', text: fmtTime(watch.checked_at) }),
      el('dt', { text: tr('内容摘要哈希', 'Content Hash') }),
      el('dd', { className: 'tabular', text: watch.content_hash || '-' }),
      el('dt', { text: tr('历史变更次数', 'Diff Count') }),
      el('dd', { className: 'tabular', text: String(watch.diff_count || 0) }),
    ]);
    body.appendChild(el('div', { className: 'drawer-section' }, [el('h3', { className: 'drawer-sec-title', text: tr('监控状态', 'Monitor Status') }), kv]));
    const diffText = watch.diff_summary || '';
    const diffViewer = el('div', { className: 'diff-viewer' });
    const lines = (diffText || tr('(当前仅有初始基线，尚无文本差异)', '(Initial baseline only — no text diff yet)')).split('\n');
    for (const ln of lines) {
      let cls = 'diff-ctx';
      if (ln.startsWith('+++') || ln.startsWith('---') || ln.startsWith('@@')) cls = 'diff-hunk';
      else if (ln.startsWith('+')) cls = 'diff-add';
      else if (ln.startsWith('-')) cls = 'diff-del';
      diffViewer.appendChild(el('div', { className: `diff-line ${cls}`, text: ln || ' ' }));
    }
    body.appendChild(
      el('div', { className: 'drawer-section' }, [
        el('h3', { className: 'drawer-sec-title', text: tr('差异高亮视图 (Unified Diff)', 'Unified Diff View') }),
        diffViewer,
      ])
    );
    body.appendChild(
      el('div', { className: 'drawer-section' }, [
        el('h3', { className: 'drawer-sec-title', text: tr('当前抓取正文摘录', 'Current Captured Excerpt') }),
        el('pre', { className: 'qa-answer-pre', text: watch.normalized_excerpt || tr('无摘录', 'No excerpt') }),
      ])
    );

    const footer = $('drawerFooter');
    clearEl(footer);
    const safeUrl = safeHttpUrl(watch.url);
    if (safeUrl) {
      footer.appendChild(
        el('a', { href: safeUrl, target: '_blank', rel: 'noopener noreferrer', className: 'btn-secondary', text: tr('打开监控原页', 'Open Monitored Page') })
      );
    }
    showDrawer();
  }

  /* ===================== CHART 2: PROFILE COVERAGE MATRIX + RADAR ===================== */

  function shortTopicLabel(name, topicId) {
    const loc = topicDisplayName(topicId || name, name, true);
    if (loc && loc !== name) return loc;
    const head = String(loc || name || '').split(' / ')[0].trim();
    return head.length > (isEn() ? 16 : 8) ? `${head.slice(0, isEn() ? 15 : 7)}…` : head;
  }

  function renderCoverage(data) {
    const rows = data.profile_coverage || [];
    const matrixWrap = $('coverageMatrixWrap');
    const radarDom = $('coverageRadarChart');
    const tableWrap = $('coverageTableWrap');
    const legendEl = $('coverageLegend');

    // Sync visibility (hide bar-scale legend whenever viewing Radar or Table)
    matrixWrap.classList.toggle('is-hidden', state.coverageMode !== 'matrix');
    radarDom.classList.toggle('is-hidden', state.coverageMode !== 'radar');
    tableWrap.classList.toggle('is-hidden', state.coverageMode !== 'table');
    if (legendEl) legendEl.classList.toggle('is-hidden', state.coverageMode !== 'matrix');

    // Matrix view (default — single shared denominator so subset LLM never exceeds superset signal_hits)
    clearEl(matrixWrap);
    const maxHits = Math.max(1, ...rows.map((r) => Number(r.signal_hits || 0)));
    for (const r of rows) {
      const dispName = topicDisplayName(r.id, r.name, false);
      const gapText = gapStatusLabel(r.gap_status, r.gap_label);
      const gapCls = r.gap_status === 'blind_spot' ? 'is-blind' : r.gap_status !== 'healthy' ? 'is-warn' : '';
      const hitPct = r.signal_hits > 0 ? Math.max(4, Math.min(100, (r.signal_hits / maxHits) * 100)) : 0;
      const llmPct = r.llm_hits > 0 ? Math.max(3, Math.min(hitPct, (r.llm_hits / maxHits) * 100)) : 0;
      const barHit = el('div', { className: 'bar-fill-hit' });
      barHit.style.width = `${hitPct.toFixed(1)}%`;
      const barLlm = el('div', { className: 'bar-fill-llm' });
      barLlm.style.width = `${llmPct.toFixed(1)}%`;

      matrixWrap.appendChild(
        el('div', { className: 'cov-row' }, [
          el('div', { className: 'cov-name-col' }, [
            el('div', { className: 'cov-name-row' }, [
              el('span', { className: 'cov-name', text: dispName }),
              makePill(tr(`权重 ${r.weight.toFixed(1)}`, `Wt ${r.weight.toFixed(1)}`), ''),
            ]),
            el('span', { className: `cov-gap-note ${gapCls}`.trim(), text: gapText }),
          ]),
          el('div', { className: 'cov-bars' }, [
            el('div', { className: 'bar-numbers' }, [
              el('span', { text: tr(`命中 ${r.signal_hits} · 精析 ${r.llm_hits}`, `Hits ${r.signal_hits} · LLM ${r.llm_hits}`) }),
              el('span', { text: tr(`${r.distinct_sources} 源`, `${r.distinct_sources} src`) }),
            ]),
            el(
              'div',
              {
                className: 'bar-track-composite',
                title: tr(
                  `常规命中 ${r.signal_hits} 条，其中 LLM 精析 ${r.llm_hits} 条（最大值 ${maxHits}）`,
                  `Regular hits: ${r.signal_hits}, LLM analyzed: ${r.llm_hits} (max scale: ${maxHits})`
                ),
              },
              [barHit, barLlm]
            ),
          ]),
          el('div', { className: 'cov-actions' }, [
            el('button', {
              type: 'button',
              className: 'btn-secondary btn-sm',
              text: tr('筛选', 'Filter'),
              onClick: () => {
                state.topic = state.topic === r.id ? '' : r.id;
                loadOverview();
              },
            }),
            !state.publicShowcase
              ? el('button', {
                  type: 'button',
                  className: 'btn-ghost btn-sm',
                  text: 'Hunter',
                  onClick: () => launchTargetedHunter((r.keywords || []).slice(0, 3).join(' ') || dispName),
                })
              : null,
          ]),
        ])
      );
    }

    // Accessible table
    renderDataTable(
      tableWrap,
      isEn()
        ? ['Direction', 'Weight', 'Regular Hits', 'LLM Analyzed', 'Sources', 'Coverage Status']
        : ['监控方向', '权重', '常规命中', 'LLM精析', '信源数', '覆盖诊断'],
      rows.map((r) => [
        el('button', {
          type: 'button',
          className: 'table-action-btn',
          text: topicDisplayName(r.id, r.name, false),
          onClick: () => { state.topic = r.id; loadOverview(); },
        }),
        el('span', { className: 'tabular', text: r.weight.toFixed(1) }),
        el('span', { className: 'tabular', text: String(r.signal_hits) }),
        el('span', { className: 'tabular', text: String(r.llm_hits) }),
        el('span', { className: 'tabular', text: String(r.distinct_sources) }),
        gapStatusLabel(r.gap_status, r.gap_label),
      ])
    );

    // Radar chart (when selected)
    if (state.coverageMode === 'radar' && typeof window.echarts !== 'undefined' && rows.length) {
      const tk = themeTokens();
      if (!state.charts.radar) {
        state.charts.radar = window.echarts.init(radarDom);
      }
      state.charts.radar.resize();
      state.charts.radar.setOption(
        {
          animationDuration: 220,
          tooltip: {
            trigger: 'item',
            renderMode: 'richText',
            backgroundColor: tk.tooltipBg,
            borderColor: tk.tooltipBorder,
            textStyle: { color: tk.textPrimary, fontSize: 12 },
          },
          legend: {
            bottom: 0,
            textStyle: { color: tk.axis, fontSize: 11 },
          },
          radar: {
            radius: '58%',
            center: ['50%', '46%'],
            indicator: rows.map((r) => ({ name: shortTopicLabel(r.name, r.id), max: 100 })),
            axisName: { color: tk.axis, fontSize: 11 },
            splitLine: { lineStyle: { color: tk.grid } },
            splitArea: { areaStyle: { color: ['transparent'] } },
            axisLine: { lineStyle: { color: tk.grid } },
          },
          series: [
            {
              type: 'radar',
              data: [
                {
                  name: tr('期望关注权重 (%)', 'Target Weight (%)'),
                  value: rows.map((r) => r.weight_pct),
                  lineStyle: { color: tk.axis, width: 1.5, type: 'dashed' },
                  itemStyle: { color: tk.axis },
                  areaStyle: { color: 'transparent' },
                },
                {
                  name: tr('当前窗口命中占比 (%)', 'Current Window Share (%)'),
                  value: rows.map((r) => r.coverage_pct),
                  lineStyle: { color: tk.accent, width: 2 },
                  itemStyle: { color: tk.accent },
                  areaStyle: { color: tk.accentFill, opacity: 0.16 },
                },
              ],
            },
          ],
        },
        true
      );
    }
  }

  function launchTargetedHunter(query) {
    switchWorkspace('hunter');
    const inp = $('hunterQueryInput');
    if (inp) {
      inp.value = query;
      inp.focus();
    }
    showToast(tr(
      `已填入盲区方向「${query}」，点击「运行受控 Hunter」即可主动拓源`,
      `Filled blind-spot query "${query}". Click "Run Bounded Hunter" to discover sources.`
    ));
  }

  /* ===================== CHART 3: HOURLY TIMELINE + BRUSH ===================== */

  function renderTimeline(data) {
    const tl = data.timeline || {};
    const buckets = state.timelineAxis === 'published' ? (tl.by_published || []) : (tl.by_collected || []);
    $('timelineCaption').textContent =
      state.timelineAxis === 'published'
        ? tr(
            `近 7 天含发布时间记录（${buckets.length} 个小时桶 · 另有 ${tl.undated_or_older_published || 0} 条无发布时间或早于 7 天）`,
            `Published timestamps in last 7d (${buckets.length} hourly buckets · ${tl.undated_or_older_published || 0} undated or older)`
          )
        : tr(
            `全库采集脉冲（${buckets.length} 个连续小时桶 · 拖动滑块可联动筛选）`,
            `Collection cadence (${buckets.length} hourly buckets · drag slider to cross-filter)`
          );

    const tableWrap = $('timelineTableWrap');
    renderDataTable(
      tableWrap,
      isEn()
        ? ['Hour Bucket (UTC)', 'LLM Analyzed', 'Rule Screened', 'Legacy Raw', 'Total']
        : ['时间桶 (UTC)', 'LLM 精析', '规则初筛', '历史未分析', '合计'],
      buckets.slice(-24).reverse().map((b) => [
        el('span', { className: 'tabular', text: b.hour.replace('T', ' ').slice(5, 16) }),
        el('span', { className: 'tabular', text: String(b.llm) }),
        el('span', { className: 'tabular', text: String(b.fallback) }),
        el('span', { className: 'tabular', text: String(b.legacy) }),
        el('span', { className: 'tabular', text: String(b.total) }),
      ])
    );

    const chartDom = $('timelineChart');
    if (state.tableView.timeline) {
      chartDom.classList.add('is-hidden');
      tableWrap.classList.remove('is-hidden');
      return;
    }
    chartDom.classList.remove('is-hidden');
    tableWrap.classList.add('is-hidden');

    if (typeof window.echarts === 'undefined') return;
    const tk = themeTokens();
    if (!state.charts.timeline) {
      state.charts.timeline = window.echarts.init(chartDom);
      state.charts.timeline.on('datazoom', () => {
        if (state.timelineAxis !== 'collected') return;
        const opt = state.charts.timeline.getOption();
        const dz = opt && opt.dataZoom && opt.dataZoom[0];
        const curBuckets = (state.overview && state.overview.timeline && state.overview.timeline.by_collected) || [];
        if (!dz || !curBuckets.length) return;
        const sIdx = Math.max(0, Math.floor((dz.start / 100) * (curBuckets.length - 1)));
        const eIdx = Math.min(curBuckets.length - 1, Math.ceil((dz.end / 100) * (curBuckets.length - 1)));
        clearTimeout(renderTimeline._zoomTimer);
        renderTimeline._zoomTimer = setTimeout(() => {
          if (dz.start <= 0.5 && dz.end >= 99.5) {
            if (state.sinceIso || state.untilIso) {
              state.sinceIso = '';
              state.untilIso = '';
              loadOverview();
            }
            return;
          }
          state.sinceIso = curBuckets[sIdx].hour.replace('Z', '+00:00');
          state.untilIso = curBuckets[eIdx].hour.slice(0, 13) + ':59:59+00:00';
          loadOverview();
        }, 320);
      });
    }

    const labels = buckets.map((b) => b.hour.slice(5, 16).replace('T', ' '));
    requestAnimationFrame(() => {
      if (!state.charts.timeline || state.charts.timeline.isDisposed()) return;
      state.charts.timeline.resize();
      state.charts.timeline.setOption(
        {
          animation: false,
          grid: { left: 42, right: 16, top: 34, bottom: 64 },
          tooltip: {
            trigger: 'axis',
            axisPointer: { type: 'shadow' },
            renderMode: 'richText',
            backgroundColor: tk.tooltipBg,
            borderColor: tk.tooltipBorder,
            textStyle: { color: tk.textPrimary, fontSize: 12 },
          },
          legend: { top: 0, right: 4, textStyle: { color: tk.axis, fontSize: 11 } },
          xAxis: {
            type: 'category',
            data: labels,
            axisLabel: { color: tk.axis, fontSize: 10, hideOverlap: true },
            axisLine: { lineStyle: { color: tk.grid } },
          },
          yAxis: {
            type: 'value',
            axisLabel: { color: tk.axis, fontSize: 11 },
            splitLine: { lineStyle: { color: tk.grid } },
          },
          dataZoom: [
            {
              type: 'slider',
              height: 22,
              bottom: 8,
              borderColor: tk.grid,
              textStyle: { color: tk.axis, fontSize: 10 },
            },
          ],
          series: [
            { name: modeLabel('llm'), type: 'bar', stack: 't', itemStyle: { color: tk.accent }, data: buckets.map((b) => b.llm) },
            { name: modeLabel('fallback'), type: 'bar', stack: 't', itemStyle: { color: tk.p1 }, data: buckets.map((b) => b.fallback) },
            { name: modeLabel('legacy'), type: 'bar', stack: 't', itemStyle: { color: tk.borderStrong }, data: buckets.map((b) => b.legacy) },
          ],
        },
        true
      );
    });
  }

  /* ===================== ROW 4: LAZY DEEP EXPLORATION ===================== */

  function renderExploreTab(data) {
    if (!data) return;
    document.querySelectorAll('.explore-pane').forEach((p) => {
      const active = p.id === `explore-${state.exploreTab}`;
      p.classList.toggle('is-hidden', !active);
      p.classList.toggle('is-active', active);
    });
    if (state.exploreTab === 'graph') renderGraph(data);
    else if (state.exploreTab === 'sankey') renderSankey(data);
    else if (state.exploreTab === 'sources') renderSourceMatrix(data);
  }

  function renderGraph(data) {
    const g = data.graph || { nodes: [], links: [], categories: [] };
    const rawCap = g.honest_caption || '';
    $('graphHonestCaption').textContent = isEn()
      ? tr(rawCap, `Source → Event → Profile Direction graph (${(g.nodes || []).length} nodes, ${(g.links || []).length} verified edges)`)
      : rawCap;
    $('graphResetFocusBtn').classList.toggle('is-hidden', !state.focusItemId);

    const tableWrap = $('graphTableWrap');
    renderDataTable(
      tableWrap,
      isEn() ? ['Node Name', 'Type', 'Score / Degree', 'Action'] : ['节点名称', '类型', '分值/连接度', '操作'],
      (g.nodes || []).map((n) => [
        n.node_type === 'topic' ? topicDisplayName(n.filter_key || n.name, n.full_title || n.name, false) : (n.full_title || n.name),
        n.node_type === 'source'
          ? tr('信源', 'Source')
          : n.node_type === 'topic'
            ? tr('画像方向', 'Direction')
            : tr('情报条目', 'Signal'),
        el('span', { className: 'tabular', text: String(n.value) }),
        el('button', {
          type: 'button',
          className: 'table-action-btn',
          text: n.node_type === 'event' ? tr('审查证据', 'Inspect') : tr('联动筛选', 'Cross-Filter'),
          onClick: (ev) => handleGraphNodeClick(n, ev.currentTarget),
        }),
      ])
    );

    const chartDom = $('graphChart');
    const emptyEl = $('graphEmptyState');
    if (state.tableView.graph) {
      chartDom.classList.add('is-hidden');
      if (emptyEl) emptyEl.classList.add('is-hidden');
      tableWrap.classList.remove('is-hidden');
      return;
    }
    tableWrap.classList.add('is-hidden');

    const rawNodes = g.nodes || [];
    if (!rawNodes.length) {
      chartDom.classList.add('is-hidden');
      if (state.charts.graph && !state.charts.graph.isDisposed()) {
        state.charts.graph.clear();
      }
      if (emptyEl) {
        clearEl(emptyEl);
        emptyEl.classList.remove('is-hidden');
        emptyEl.appendChild(el('p', { text: tr('当前筛选条件下没有可展示的关联节点（已同步置空，不回退全库）。', 'No connected nodes match the current filters (honestly empty without full-corpus fallback).') }));
        emptyEl.appendChild(el('button', { type: 'button', className: 'btn-secondary btn-sm', text: tr('重置筛选', 'Reset Filters'), onClick: resetOverviewFilters }));
      }
      return;
    }
    if (emptyEl) emptyEl.classList.add('is-hidden');
    chartDom.classList.remove('is-hidden');

    if (typeof window.echarts === 'undefined') return;
    const tk = themeTokens();
    if (!state.charts.graph) {
      state.charts.graph = window.echarts.init(chartDom);
      state.charts.graph.on('click', (params) => {
        if (params.dataType === 'node' && params.data) {
          handleGraphNodeClick(params.data, chartDom);
        }
      });
    }
    state.charts.graph.resize();

    // True 1:1 pixel-space 3-Column Tripartite Layout: Sources (left) -> Events (center) -> Topics (right)
    // Exact (maxX - minX) == innerW and (maxY - minY) == innerH guarantees true circular nodes at 390/768/1440/1920.
    const srcNodes = rawNodes.filter((n) => n.node_type === 'source').sort((a, b) => b.value - a.value);
    const evtNodes = rawNodes.filter((n) => n.node_type === 'event').sort((a, b) => b.value - a.value);
    const topNodes = rawNodes.filter((n) => n.node_type === 'topic').sort((a, b) => b.value - a.value);

    const chartW = chartDom.clientWidth || 640;
    const chartH = chartDom.clientHeight || 410;
    const isPhone = chartW < 520;
    const isTablet = chartW >= 520 && chartW < 920;

    const leftPad = isPhone ? 16 : isTablet ? 136 : 178;
    const rightPad = isPhone ? 16 : isTablet ? 120 : 156;
    const topPad = isPhone ? 74 : 50;
    const bottomPad = 24;

    const innerW = Math.max(120, chartW - leftPad - rightPad);
    const innerH = Math.max(180, chartH - topPad - bottomPad);

    const spreadY = (idx, total) => {
      if (total <= 1) return innerH / 2;
      return (idx / (total - 1)) * innerH;
    };

    const positioned = [];
    srcNodes.forEach((n, idx) => {
      const maxLen = isPhone ? 14 : isTablet ? 15 : 18;
      const display = n.name.length > maxLen ? `${n.name.slice(0, maxLen - 1)}…` : n.name;
      const sz = isPhone ? Math.min(10, 6.5 + n.value * 0.45) : isTablet ? Math.min(16, 9 + n.value * 0.9) : Math.min(22, 11 + n.value * 1.2);
      positioned.push({
        ...n,
        name: display,
        full_title: n.name,
        x: 0,
        y: spreadY(idx, srcNodes.length),
        symbolSize: sz,
        itemStyle: { color: tk.p1, opacity: 1 },
        label: isPhone
          ? {
              show: true,
              position: 'top',
              align: 'left',
              distance: 4,
              color: tk.textPrimary,
              fontSize: 10,
              fontWeight: 500,
              width: Math.max(84, Math.floor(innerW * 0.46)),
              overflow: 'truncate',
            }
          : {
              show: true,
              position: 'left',
              distance: 8,
              color: tk.textPrimary,
              fontSize: isTablet ? 11 : 12,
              fontWeight: 500,
              width: leftPad - 16,
              overflow: 'truncate',
            },
      });
    });

    evtNodes.forEach((n, idx) => {
      const col = idx % 2;
      const row = Math.floor(idx / 2);
      const totalRows = Math.ceil(evtNodes.length / 2);
      const tierCol = n.priority_tier === 'P0' ? tk.p0 : n.priority_tier === 'P1' ? tk.accent : tk.borderStrong;
      const sz = isPhone ? (n.priority_tier === 'P0' ? 9 : 6) : isTablet ? (n.priority_tier === 'P0' ? 12 : 8) : (n.item_id === state.focusItemId ? 16 : n.priority_tier === 'P0' ? 14 : 10);
      positioned.push({
        ...n,
        x: col === 0 ? innerW * 0.4 : innerW * 0.6,
        y: Math.max(0, Math.min(innerH, spreadY(row, totalRows) + (col === 1 ? 4 : -4))),
        symbolSize: sz,
        itemStyle: { color: tierCol, opacity: 1 },
        label: {
          show: false,
          position: 'top',
          color: tk.textPrimary,
          fontSize: 11,
          backgroundColor: tk.tooltipBg,
          padding: [3, 6],
          borderRadius: 4,
        },
      });
    });

    topNodes.forEach((n, idx) => {
      const shortName = shortTopicLabel(n.full_title || n.name, n.filter_key);
      const sz = isPhone ? Math.min(10, 6.5 + n.value * 0.35) : isTablet ? Math.min(17, 10 + n.value * 0.6) : Math.min(24, 12 + n.value * 0.8);
      positioned.push({
        ...n,
        name: shortName,
        x: innerW,
        y: spreadY(idx, topNodes.length),
        symbolSize: sz,
        itemStyle: { color: tk.fact, opacity: 1 },
        label: isPhone
          ? {
              show: true,
              position: 'top',
              align: 'right',
              distance: 4,
              color: tk.textPrimary,
              fontSize: 10,
              fontWeight: 500,
              width: Math.max(84, Math.floor(innerW * 0.44)),
              overflow: 'truncate',
            }
          : {
              show: true,
              position: 'right',
              distance: 8,
              color: tk.textPrimary,
              fontSize: isTablet ? 11 : 12,
              fontWeight: 500,
              width: rightPad - 14,
              overflow: 'truncate',
            },
      });
    });

    const palette = [tk.p1, tk.accent, tk.fact];
    const locCategories = (g.categories || []).map((cat, idx) => {
      if (!isEn()) return cat;
      const enCat = ['Sources', 'Signals', 'Profile Directions'][idx];
      return enCat ? { ...cat, name: enCat } : cat;
    });
    state.charts.graph.setOption(
      {
        animation: false,
        color: palette,
        tooltip: {
          trigger: 'item',
          renderMode: 'richText',
          backgroundColor: tk.tooltipBg,
          borderColor: tk.tooltipBorder,
          textStyle: { color: tk.textPrimary, fontSize: 12 },
          formatter: (params) => {
            if (params.dataType === 'edge') {
              return params.data.edge_kind === 'published_by'
                ? tr('关系：信源发布', 'Edge: Published by Source')
                : tr('关系：命中画像方向', 'Edge: Matched Profile Direction');
            }
            const d = params.data || {};
            if (d.node_type === 'event') {
              return tr(
                `${d.full_title || d.name}\n${d.priority_tier} · 综合分 ${d.value}\n点击打开证据抽屉`,
                `${d.full_title || d.name}\n${d.priority_tier} · Score ${d.value}\nClick to open Evidence Inspector`
              );
            }
            const dispName = d.node_type === 'topic' ? topicDisplayName(d.filter_key || d.name, d.full_title || d.name, false) : (d.full_title || d.name);
            return tr(
              `${dispName}\n关联记录数: ${d.value}\n点击按该节点联动筛选`,
              `${dispName}\nLinked records: ${d.value}\nClick to cross-filter by node`
            );
          },
        },
        legend: { top: 4, left: 4, textStyle: { color: tk.axis, fontSize: isPhone ? 10 : 12 } },
        series: [
          {
            type: 'graph',
            layout: 'none',
            roam: false,
            left: leftPad,
            right: rightPad,
            top: topPad,
            bottom: bottomPad,
            emphasis: { focus: 'adjacency', lineStyle: { width: 2.2, opacity: 0.95 }, label: { show: true } },
            categories: locCategories,
            data: positioned,
            links: (g.links || []).map((l) => ({
              ...l,
              lineStyle: { color: tk.borderStrong, width: 1.0, opacity: 0.5, curveness: 0.05 },
            })),
          },
        ],
      },
      true
    );
  }

  function handleGraphNodeClick(node, triggerEl) {
    if (node.node_type === 'event' && node.item_id) {
      state.focusItemId = node.item_id;
      openEvidenceDrawer(node.item_id, triggerEl);
      loadOverview();
    } else if (node.node_type === 'source' && node.filter_key) {
      state.source = state.source === node.filter_key ? '' : node.filter_key;
      loadOverview();
      showToast(state.source
        ? tr(`已联动筛选信源：${state.source}`, `Filtered by source: ${state.source}`)
        : tr('已取消信源筛选', 'Cleared source filter'));
    } else if (node.node_type === 'topic' && node.filter_key) {
      state.topic = state.topic === node.filter_key ? '' : node.filter_key;
      loadOverview();
      const tName = topicDisplayName(node.filter_key, node.name, false);
      showToast(state.topic
        ? tr(`已联动筛选方向：${tName}`, `Filtered by direction: ${tName}`)
        : tr('已取消方向筛选', 'Cleared direction filter'));
    }
  }

  function localizeSankeyLabel(raw) {
    if (!isEn()) return raw;
    const map = {
      '入库总计': 'Total Stored',
      '历史未分析': 'Legacy Raw',
      '结构化分析': 'Structured',
      'LLM 精析': 'LLM Analyzed',
      '规则初筛': 'Rule Screened',
      '常规情报': 'Regular Signals',
      'Hunter 发现': 'Hunter Leads',
      '网页基线': 'Page Baselines',
      '网页变更': 'Page Diffs',
      'P0 紧急': 'P0 Critical',
      'P1 重要': 'P1 Important',
      'P2 常规': 'P2 Regular',
    };
    return map[raw] || raw;
  }

  function renderSankey(data) {
    const sk = data.sankey || { nodes: [], links: [], delivery_reconciliation: {} };
    $('sankeyCaption').textContent = state.publicShowcase
      ? tr(
          `公开结构化信号共 ${sk.structured_total || 0} 条（分析方式 → 业务分类 → 优先级严格守恒流转）`,
          `Public structured signals: ${sk.structured_total || 0} (conserved flow: analysis mode → category → priority)`
        )
      : tr(
          `入库总计 ${sk.conserved_total || 0} = 历史未分析 ${sk.legacy_total || 0} + 结构化分析 ${sk.structured_total || 0}（下图展示 ${sk.structured_total || 0} 条结构化记录的严格守恒流转）`,
          `Total ${sk.conserved_total || 0} = Legacy ${sk.legacy_total || 0} + Structured ${sk.structured_total || 0} (flow below strictly conserves all ${sk.structured_total || 0} structured records)`
        );
    const tableWrap = $('sankeyTableWrap');
    const allAuditLinks = [...(sk.corpus_split || []), ...(sk.links || [])];
    renderDataTable(
      tableWrap,
      isEn() ? ['Upstream Stage', 'Downstream Stage', 'Item Count (Conserved)'] : ['上游阶段', '下游去向', '条目数（严格守恒）'],
      allAuditLinks.map((l) => [localizeSankeyLabel(l.source), localizeSankeyLabel(l.target), el('span', { className: 'tabular', text: String(l.value) })])
    );

    const recBox = $('deliveryReconcileBox');
    clearEl(recBox);
    const k = data.kpis || {};
    recBox.appendChild(el('strong', {
      text: tr(
        `外部手机推送对账（手机推送 ${k.external_sent ?? 0} · 本地 Obsidian 归档 ${k.obsidian_archived ?? 0}）：`,
        `External Delivery Reconciliation (Push Sent ${k.external_sent ?? 0} · Local Obsidian Archived ${k.obsidian_archived ?? 0}):`
      ),
    }));
    for (const tier of ['P0', 'P1', 'P2']) {
      const r = (sk.delivery_reconciliation || {})[tier];
      if (!r) continue;
      recBox.appendChild(
        el('span', {
          className: 'reconcile-item',
          text: tr(
            `${tier}: 已发 ${r.sent} · 频控延迟 ${r.suppressed_rate_limit} · 免打扰 ${r.suppressed_dnd} · 死信 ${r.dead_letter}`,
            `${tier}: Sent ${r.sent} · Rate-limited ${r.suppressed_rate_limit} · Quiet ${r.suppressed_dnd} · Failed ${r.dead_letter}`
          ),
        })
      );
    }

    const chartDom = $('sankeyChart');
    if (state.tableView.sankey) {
      chartDom.classList.add('is-hidden');
      tableWrap.classList.remove('is-hidden');
      return;
    }
    chartDom.classList.remove('is-hidden');
    tableWrap.classList.add('is-hidden');

    if (typeof window.echarts === 'undefined') return;
    const tk = themeTokens();
    if (!state.charts.sankey) {
      state.charts.sankey = window.echarts.init(chartDom);
    }
    const colorForNode = (name) => {
      if (name.startsWith('P0')) return tk.p0;
      if (name.startsWith('P1')) return tk.p1;
      if (name.startsWith('P2')) return tk.p2;
      if (name.startsWith('LLM')) return tk.accent;
      if (name.startsWith('常规情报') || name.startsWith('Regular')) return tk.fact;
      if (name.startsWith('Hunter')) return tk.judge;
      if (name.startsWith('网页') || name.startsWith('Page')) return tk.rumor;
      return tk.borderStrong;
    };

    requestAnimationFrame(() => {
      if (!state.charts.sankey || state.charts.sankey.isDisposed()) return;
      state.charts.sankey.resize();
      state.charts.sankey.setOption(
        {
          animation: false,
          tooltip: {
            trigger: 'item',
            renderMode: 'richText',
            backgroundColor: tk.tooltipBg,
            borderColor: tk.tooltipBorder,
            textStyle: { color: tk.textPrimary, fontSize: 12 },
          },
          series: [
            {
              type: 'sankey',
              nodeAlign: 'justify',
              left: 16,
              right: 136,
              top: 16,
              bottom: 16,
              emphasis: { focus: 'adjacency' },
              nodeGap: 16,
              nodeWidth: 16,
              data: (sk.nodes || []).map((n) => {
                const lname = localizeSankeyLabel(n.name);
                return { ...n, name: lname, itemStyle: { color: colorForNode(n.name) } };
              }),
              links: (sk.links || []).map((l) => ({
                ...l,
                source: localizeSankeyLabel(l.source),
                target: localizeSankeyLabel(l.target),
              })),
              label: { color: tk.textPrimary, fontSize: 12 },
              lineStyle: { color: 'gradient', curveness: 0.45, opacity: 0.4 },
            },
          ],
        },
        true
      );
    });
  }

  function renderSourceMatrix(data) {
    const rows = data.source_matrix || [];
    renderDataTable(
      $('sourceMatrixWrap'),
      isEn()
        ? ['Source Name', 'Channel', 'Structured', 'Signals', 'LLM', 'P0/P1', 'Avg Score', 'Last Collected']
        : ['信源名称', '渠道类型', '结构化条目', '常规情报', 'LLM精析', 'P0/P1', '均分', '最近采集'],
      rows.map((s) => [
        el('button', {
          type: 'button',
          className: 'table-action-btn',
          text: s.source,
          onClick: () => {
            state.source = s.source;
            loadOverview();
            showToast(tr(`已筛选信源：${s.source}`, `Filtered by source: ${s.source}`));
          },
        }),
        makePill(s.source_type, ''),
        el('span', { className: 'tabular', text: String(s.total) }),
        el('span', { className: 'tabular', text: String(s.signal_count) }),
        el('span', { className: 'tabular', text: String(s.llm_count) }),
        el('span', { className: 'tabular', text: String(s.p0_p1_count) }),
        el('span', { className: 'tabular', text: Number(s.avg_score).toFixed(2) }),
        el('span', { className: 'tabular', text: fmtTime(s.last_collected_at).slice(5, 16) }),
      ])
    );
  }

  /* ===================== RIGHT-HAND EVIDENCE INSPECTOR DRAWER ===================== */

  function syncOverlayScrollLock() {
    const overlayIds = ['evidenceDrawer', 'channelDrawer', 'mobileQrModal', 'muteKwModal'];
    const anyOpen = overlayIds.some((id) => {
      const node = $(id);
      return node && !node.classList.contains('is-hidden');
    });
    document.body.classList.toggle('has-open-overlay', anyOpen);
  }

  function setBackgroundInert(isInert) {
    const topbar = document.querySelector('.topbar');
    const main = $('mainContent');
    if (topbar) topbar.inert = isInert;
    if (main) main.inert = isInert;
  }

  function showDrawer() {
    setMobileToolsOpen(false);
    setBackgroundInert(true);
    $('drawerBackdrop').classList.remove('is-hidden');
    $('evidenceDrawer').classList.remove('is-hidden');
    syncOverlayScrollLock();
    $('drawerCloseBtn').focus();
  }

  function closeDrawer() {
    setBackgroundInert(false);
    $('drawerBackdrop').classList.add('is-hidden');
    $('evidenceDrawer').classList.add('is-hidden');
    syncOverlayScrollLock();
    if (state.lastFocusBeforeDrawer && typeof state.lastFocusBeforeDrawer.focus === 'function') {
      state.lastFocusBeforeDrawer.focus();
    }
    state.lastFocusBeforeDrawer = null;
  }

  async function openEvidenceDrawer(itemId, triggerEl) {
    if (!itemId) return;
    state.selectedItemId = itemId;
    state.lastFocusBeforeDrawer = triggerEl || document.activeElement;
    document.querySelectorAll('.event-row').forEach((row) => {
      const sel = row.dataset.itemId === itemId;
      row.classList.toggle('is-selected', sel);
      row.setAttribute('aria-selected', sel ? 'true' : 'false');
    });

    const seq = ++state.drawerSeq;
    clearEl($('drawerBadges'));
    $('drawerTitle').textContent = tr('正在读取完整证据链...', 'Loading full evidence chain...');
    const body = $('drawerBody');
    clearEl(body);
    body.appendChild(el('div', { className: 'list-skeleton' }));
    body.appendChild(el('div', { className: 'list-skeleton' }));
    clearEl($('drawerFooter'));
    showDrawer();

    try {
      const detail = await apiJson(`/api/items/${encodeURIComponent(itemId)}`);
      if (seq !== state.drawerSeq) return;
      state.selectedItemDetail = detail;
      if (state.publicShowcase) {
        if (!isItemReadClient(detail)) {
          setLocalItemRead(itemId, true);
          document.querySelectorAll(`.event-row[data-item-id="${itemId}"]`).forEach((elRow) => {
            elRow.classList.add('is-read');
            const dot = elRow.querySelector('.unread-dot');
            if (dot) dot.remove();
          });
        }
      } else if (!detail.is_read) {
        detail.is_read = true;
        apiJson(`/api/items/${encodeURIComponent(itemId)}/read`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ read: true }),
        })
          .then(() => {
            if (state.overview && Array.isArray(state.overview.decision_queue)) {
              const target = state.overview.decision_queue.find((x) => x.item_id === itemId);
              if (target && !target.is_read) {
                target.is_read = true;
                if (state.overview.kpis && state.overview.kpis.unread_signals > 0 && target.item_kind === 'signal') {
                  state.overview.kpis.unread_signals -= 1;
                }
                renderOverviewMeta(state.overview);
                renderKpiStrip(state.overview);
                document.querySelectorAll(`.event-row[data-item-id="${itemId}"]`).forEach((elRow) => {
                  elRow.classList.add('is-read');
                  const dot = elRow.querySelector('.unread-dot');
                  if (dot) dot.remove();
                });
              }
            }
          })
          .catch(() => {});
      }
      renderEvidenceDetail(detail);
    } catch (err) {
      if (seq !== state.drawerSeq) return;
      clearEl(body);
      body.appendChild(
        el('div', { className: 'inline-notice is-error' }, [
          el('span', { text: tr(`加载证据失败：${err.message}`, `Failed to load evidence: ${err.message}`) }),
          el('button', { type: 'button', className: 'btn-secondary btn-sm', text: tr('重试', 'Retry'), onClick: () => openEvidenceDrawer(itemId, triggerEl) }),
        ])
      );
    }
  }

  function renderEvidenceDetail(item) {
    state.selectedItemDetail = item;
    const a = item.analysis || {};
    const bm = I18N.getBilingualMeta(item);
    const audit = item.evidence_audit || { resolved_sources: {}, missing_ids: [] };
    const badges = $('drawerBadges');
    clearEl(badges);
    badges.appendChild(makePill(`${item.priority_tier} · ${Number(item.score || 0).toFixed(2)}/10`, tierPillClass(item.priority_tier)));
    const ghDrawerPill = githubStreamPill(item);
    if (ghDrawerPill) badges.appendChild(ghDrawerPill);
    badges.appendChild(makePill(kindLabel(item.item_kind), ''));
    badges.appendChild(makePill(modeLabel(item.analysis_mode), item.analysis_mode === 'llm' ? 'pill-accent' : ''));
    badges.appendChild(makePill(evidenceLabel(item.evidence_status), evidencePillClass(item.evidence_status)));
    if (!state.publicShowcase && item.delivery_status) {
      badges.appendChild(makePill(deliveryLabel(item.delivery_status), deliveryPillClass(item.delivery_status)));
    }

    $('drawerTitle').textContent = bm.primaryTitle || item.chinese_title || item.title;

    const body = $('drawerBody');
    clearEl(body);

    // 0. Bilingual Original / Translation Comparison Card
    if (bm.hasDualTitle || bm.hasDualSummary) {
      const bilingualOn = I18N.getBilingualEnabled();
      const rows = [];
      if (bm.origTitle) {
        rows.push(
          el('div', { className: 'bilingual-compare-row' }, [
            el('span', { className: 'bilingual-compare-label', text: t('drawer.origTitleLabel') }),
            el('p', { className: 'bilingual-compare-text', text: bm.origTitle }),
          ])
        );
      }
      if (bm.zhTitle && bm.zhTitle !== bm.origTitle) {
        rows.push(
          el('div', { className: 'bilingual-compare-row' }, [
            el('span', { className: 'bilingual-compare-label', text: t('drawer.zhTitleLabel') }),
            el('p', { className: 'bilingual-compare-text', text: bm.zhTitle }),
          ])
        );
      }
      if (bm.enTitle && bm.enTitle !== bm.origTitle) {
        rows.push(
          el('div', { className: 'bilingual-compare-row' }, [
            el('span', { className: 'bilingual-compare-label', text: t('drawer.enTitleLabel') }),
            el('p', { className: 'bilingual-compare-text', text: bm.enTitle }),
          ])
        );
      }
      if (bm.hasDualSummary) {
        rows.push(
          el('div', { className: 'bilingual-compare-row' }, [
            el('span', { className: 'bilingual-compare-label', text: isEn() ? 'ZH Summary' : 'EN Summary' }),
            el('p', { className: 'bilingual-compare-text', text: isEn() ? bm.zhSummary : bm.enSummary }),
          ])
        );
      }
      body.appendChild(
        el('div', { className: 'drawer-section' }, [
          el('div', { className: 'bilingual-compare-box' }, [
            el('div', { className: 'bilingual-compare-head' }, [
              el('h3', { className: 'drawer-sec-title', text: t('drawer.bilingualHeading') }),
              el('button', {
                type: 'button',
                className: 'btn-ghost btn-sm',
                text: bilingualOn ? t('drawer.bilingualHide') : t('drawer.bilingualShow'),
                onClick: () => I18N.setBilingualEnabled(!bilingualOn),
              }),
            ]),
            ...(bilingualOn ? rows : []),
          ]),
        ])
      );
    }

    // 1. Why it matters + localized summary
    const whyText = a.why_it_matters || item.why_it_matters || '';
    const sumText = itemDisplaySummary(item, 1200) || a.summary_zh || item.summary_zh || '';
    body.appendChild(
      el('div', { className: 'drawer-section' }, [
        el('h3', { className: 'drawer-sec-title', text: tr('为什么值得关注', 'Why It Matters') }),
        whyText ? el('p', { text: whyText }) : null,
        sumText && sumText !== whyText ? el('p', { className: 'meta-caption', text: sumText }) : null,
      ])
    );

    // 1.5 GitHub Commit <-> Release Lifecycle Section ("修没修" vs "现在能升级了")
    if (item.github_release_status && (item.source_type === 'horizon_github_commit' || item.github_stream === 'commit')) {
      const rs = item.github_release_status;
      const relList = Array.isArray(rs.later_releases) ? rs.later_releases : [];
      const relState = String(rs.release_state || 'unreleased');
      const brTxt = rs.branch && rs.branch !== 'default' ? rs.branch : tr('主分支', 'default branch');
      const isDefaultBr = rs.is_default_branch !== false;
      const statusNodes = [];
      if (relList.length) {
        let leadMsg = '';
        if (relState === 'confirmed_stable') {
          leadMsg = tr(
            '正式 Release Notes 已确认提及本提交的 PR/SHA，现在可评估升级：',
            'An official stable Release explicitly mentions this commit PR/SHA — ready to evaluate upgrade:'
          );
        } else if (relState === 'confirmed_prerelease') {
          leadMsg = tr(
            '仅在预发布版本（Pre-release）Release Notes 中提及该修复，生产环境请谨慎升级：',
            'Mentioned only in a Pre-release so far — evaluate before upgrading production:'
          );
        } else if (!isDefaultBr) {
          leadMsg = tr(
            `当前提交来自非默认分支（${brTxt}），同仓存在后续 Release，但 Release Notes 未提及本提交且分支包含关系未确认，请自行核对：`,
            `This commit is on non-default branch (${brTxt}). Newer Release(s) exist, but branch inclusion is unverified — check Release Notes:`
          );
        } else {
          leadMsg = tr(
            '提交后同仓库发布了新的 Release，但 Release Notes 未直接提及本提交的 SHA/PR，请点开核对是否已包含：',
            'Newer Release(s) shipped after this commit, but Release Notes did not cite this SHA/PR — verify inclusion:'
          );
        }
        statusNodes.push(el('p', { className: 'meta-caption', text: leadMsg }));
        statusNodes.push(
          el(
            'div',
            { className: 'compact-list' },
            relList.map((rel) =>
              el('div', { className: 'badge-row' }, [
                el('button', {
                  type: 'button',
                  className: 'table-action-btn',
                  text: `${rel.tag ? `[${rel.tag}] ` : ''}${rel.title || rel.orig_title}`,
                  onClick: (ev) => openEvidenceDrawer(rel.item_id, ev.currentTarget),
                }),
                rel.matched_in_notes
                  ? makePill(
                      rel.is_prerelease
                        ? tr(
                            `预发布 Notes 已提及 ${(rel.matched_refs || []).join(' ')}`.trim(),
                            `In Pre-release Notes ${(rel.matched_refs || []).join(' ')}`.trim()
                          )
                        : tr(
                            `正式版 Notes 已确认 ${(rel.matched_refs || []).join(' ')}`.trim(),
                            `Confirmed in Release Notes ${(rel.matched_refs || []).join(' ')}`.trim()
                          ),
                      rel.is_prerelease ? 'pill-accent' : 'pill-ok'
                    )
                  : makePill(
                      !isDefaultBr
                        ? tr('后续发版 · 分支关联未确认', 'Later release · Branch unverified')
                        : tr('后续发版 · 未在 Notes 提及', 'Later release · Unconfirmed in Notes'),
                      'pill-warn'
                    ),
              ])
            )
          )
        );
      } else {
        statusNodes.push(
          el('p', {
            text: tr(
              `代码已合入 ${rs.repo || ''}（${brTxt}），尚未发现更新的正式 Release（暂未发版，不可直接按发版升级）。`,
              `Merged to ${rs.repo || ''} (${brTxt}); no newer official Release found yet (unreleased).`
            ),
          })
        );
        if (rs.releases_subscribed) {
          statusNodes.push(
            el('p', {
              className: 'meta-caption',
              text: tr(
                '已分开订阅该仓库的 GitHub Releases，正式发版后将自动提醒「现在能升级了」。',
                'GitHub Releases is already subscribed for this repo; you will be alerted when a new version ships.'
              ),
            })
          );
        } else if (!state.publicShowcase && rs.repo) {
          statusNodes.push(
            el('button', {
              type: 'button',
              className: 'btn-secondary btn-sm',
              text: tr(`一键补充订阅 ${rs.repo} Releases（发版提醒升级）`, `Subscribe to ${rs.repo} Releases (Upgrade alerts)`),
              onClick: async (ev) => {
                const btn = ev.currentTarget;
                btn.disabled = true;
                try {
                  const res = await apiJson('/api/sources/manual', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                      kind: 'horizon_github_release',
                      name: `${rs.repo} Releases`,
                      target: rs.repo,
                      tags: ['github-oss'],
                    }),
                  });
                  showToast(res.verification || tr(`已订阅 ${rs.repo} Releases`, `Subscribed to ${rs.repo} Releases`));
                  openEvidenceDrawer(item.item_id, btn);
                } catch (err) {
                  showToast(tr(`订阅失败：${err.message}`, `Subscribe failed: ${err.message}`));
                  btn.disabled = false;
                }
              },
            })
          );
        }
      }
      body.appendChild(
        el('div', { className: 'drawer-section' }, [
          el('h3', { className: 'drawer-sec-title', text: tr('发版状态追踪（修没修 → 能升级了吗）', 'Release Status (Fixed → Upgradeable?)') }),
          el('div', { className: 'score-breakdown-box' }, statusNodes),
        ])
      );
    }

    if ((item.source_type === 'horizon_github_release' || item.github_stream === 'release') && Array.isArray(item.tracked_commits) && item.tracked_commits.length) {
      body.appendChild(
        el('div', { className: 'drawer-section' }, [
          el('h3', {
            className: 'drawer-sec-title',
            text: tr('发版前追踪到的同仓提交（核对修复是否已发版）', 'Tracked Commits Prior to This Release'),
          }),
          el(
            'div',
            { className: 'compact-list' },
            item.tracked_commits.map((tc) =>
              el('div', { className: 'badge-row' }, [
                tc.item_id
                  ? el('button', {
                      type: 'button',
                      className: 'table-action-btn',
                      text: `${tc.short_sha ? `[${tc.short_sha}] ` : ''}${tc.title || tc.orig_title}`,
                      onClick: (ev) => openEvidenceDrawer(tc.item_id, ev.currentTarget),
                    })
                  : el('span', { text: `${tc.short_sha ? `[${tc.short_sha}] ` : ''}${tc.title || tc.orig_title}` }),
                tc.matched_in_notes
                  ? makePill(
                      tr(
                        `Release Notes 已确认 ${(tc.matched_refs || []).join(' ')}`.trim(),
                        `Confirmed in Notes ${(tc.matched_refs || []).join(' ')}`.trim()
                      ),
                      'pill-ok'
                    )
                  : makePill(tr('发版前已合入（请核对 Notes）', 'Pre-release commit'), ''),
              ])
            )
          ),
        ])
      );
    }

    // 2. Verifiable Facts with strict S1..Sn audit
    const facts = Array.isArray(a.facts) ? a.facts : [];
    const factItems = facts.length
      ? facts.map((f) => {
          const sids = Array.isArray(f.source_ids) ? f.source_ids : [];
          const tagRow = el(
            'span',
            { className: 'evidence-tag-row' },
            sids.map((sid) => {
              const meta = (audit.resolved_sources || {})[sid];
              const href = meta && safeHttpUrl(meta.url);
              if (href) {
                return el('a', {
                  className: 'ev-link',
                  href,
                  target: '_blank',
                  rel: 'noopener noreferrer',
                  title: `${meta.source || ''}: ${meta.title || ''}`,
                  text: `[${sid}]`,
                });
              }
              return el('span', {
                className: 'ev-missing',
                title: tr(
                  '该历史记录未保存对应证据源映射，ARGUS 不自动补推链接',
                  'This legacy record did not persist a source map for this ID; ARGUS never guesses missing URLs'
                ),
                text: tr(`[${sid} 缺失]`, `[${sid} missing]`),
              });
            })
          );
          return el('li', null, [
            el('span', { text: f.statement || '' }),
            tagRow,
            f.quote_or_detail ? el('div', { className: 'meta-caption', text: tr(`依据：${f.quote_or_detail}`, `Basis: ${f.quote_or_detail}`) }) : null,
          ]);
        })
      : [el('li', { text: tr('规则初筛条目，暂无结构化事实拆解，请核对原文。', 'Rule-screened item without structured fact extraction; verify against primary source.') })];

    body.appendChild(
      el('div', { className: 'drawer-section' }, [
        el('h3', { className: 'drawer-sec-title' }, [
          el('span', { text: tr('可核查事实 (Facts)', 'Verifiable Facts') }),
          audit.missing_ids && audit.missing_ids.length
            ? makePill(
                tr(`历史缺 ${audit.missing_ids.join(', ')} 映射`, `Missing map: ${audit.missing_ids.join(', ')}`),
                'pill-warn'
              )
            : null,
        ]),
        el('div', { className: 'epistemic-block epistemic-fact' }, [el('ul', { className: 'epistemic-list' }, factItems)]),
      ])
    );

    // 3. Inferences & Rumors
    const infs = Array.isArray(a.inferences) && a.inferences.length ? a.inferences : [tr('无额外推测', 'No additional inferences')];
    const rumors = Array.isArray(a.rumors) && a.rumors.length ? a.rumors : [tr('未发现未证实传闻', 'No unverified rumors detected')];
    body.appendChild(
      el('div', { className: 'drawer-section' }, [
        el('h3', { className: 'drawer-sec-title', text: tr('推测与未证实传闻隔离', 'Inferences & Unverified Rumors') }),
        el('div', { className: 'epistemic-block epistemic-inf' }, [
          el('strong', { text: tr('合理推测 (Inferences)', 'Reasoned Inferences') }),
          el('ul', { className: 'epistemic-list' }, infs.map((x) => el('li', { text: x }))),
        ]),
        el('div', { className: 'epistemic-block epistemic-rumor' }, [
          el('strong', { text: tr('传闻 / 未证实信息 (Rumors)', 'Rumors / Unverified Claims') }),
          el('ul', { className: 'epistemic-list' }, rumors.map((x) => el('li', { text: x }))),
        ]),
      ])
    );

    // 4. Model Judgment & Action Items
    const actions = Array.isArray(a.action_items) && a.action_items.length ? a.action_items : [tr('保持观察', 'Keep monitoring')];
    body.appendChild(
      el('div', { className: 'drawer-section' }, [
        el('h3', { className: 'drawer-sec-title', text: tr('模型判断与建议行动', 'Model Judgment & Action Items') }),
        el('div', { className: 'epistemic-block epistemic-judge' }, [
          el('p', { text: a.model_judgment || tr('暂无模型独立研判（规则初筛条目）。', 'No independent LLM judgment yet (rule-screened item).') }),
          el('ul', { className: 'epistemic-list' }, actions.map((x) => el('li', { text: x }))),
        ]),
      ])
    );

    // 5. Transparent Score Breakdown
    if (item.score_breakdown) {
      const sb = item.score_breakdown;
      const factorChips = [
        makePill(tr(`基础分 +${Number(sb.base || 0).toFixed(1)}`, `Base +${Number(sb.base || 0).toFixed(1)}`), ''),
        ...(sb.topic_factors || []).map((tf) => makePill(`${topicDisplayName(tf.id || tf.name, tf.name, true)} +${Number(tf.delta).toFixed(1)}`, 'pill-accent')),
        sb.hn_boost > 0 ? makePill(tr(`社区热度 +${Number(sb.hn_boost).toFixed(1)}`, `Community +${Number(sb.hn_boost).toFixed(1)}`), '') : null,
        sb.cross_source_boost > 0 ? makePill(tr(`多源交叉 +${Number(sb.cross_source_boost).toFixed(1)}`, `Cross-Source +${Number(sb.cross_source_boost).toFixed(1)}`), 'pill-ok') : null,
        sb.diff_boost > 0 ? makePill(tr(`页面变更 +${Number(sb.diff_boost).toFixed(1)}`, `Page Diff +${Number(sb.diff_boost).toFixed(1)}`), 'pill-p0') : null,
        sb.tracked_release_boost > 0 ? makePill(tr(`关联已追踪提交 +${Number(sb.tracked_release_boost).toFixed(1)}`, `Tracked Fix Release +${Number(sb.tracked_release_boost).toFixed(1)}`), 'pill-ok') : null,
        sb.source_bias ? makePill(tr(`信源反馈 ${sb.source_bias > 0 ? '+' : ''}${Number(sb.source_bias).toFixed(2)}`, `Source Bias ${sb.source_bias > 0 ? '+' : ''}${Number(sb.source_bias).toFixed(2)}`), sb.source_bias > 0 ? 'pill-ok' : 'pill-warn') : null,
        sb.tag_bias ? makePill(tr(`标签反馈 ${sb.tag_bias > 0 ? '+' : ''}${Number(sb.tag_bias).toFixed(2)}`, `Tag Bias ${sb.tag_bias > 0 ? '+' : ''}${Number(sb.tag_bias).toFixed(2)}`), sb.tag_bias > 0 ? 'pill-ok' : 'pill-warn') : null,
        sb.llm_score != null ? makePill(tr(`原始模型分 ${Number(sb.llm_score).toFixed(2)}`, `LLM Raw ${Number(sb.llm_score).toFixed(2)}`), 'pill-accent') : null,
      ].filter(Boolean);
      body.appendChild(
        el('div', { className: 'drawer-section' }, [
          el('h3', { className: 'drawer-sec-title', text: tr('评分拆解与推荐依据', 'Score Breakdown & Rationale') }),
          el('div', { className: 'score-breakdown-box' }, [
            el('div', { className: 'meta-caption', text: sb.formula || '' }),
            el('div', { className: 'score-factor-list' }, factorChips),
          ]),
        ])
      );
    }

    // 6. Provenance & Cluster / Research Links
    const kv = el('dl', { className: 'meta-kv' }, [
      el('dt', { text: tr('原始信源', 'Primary Source') }),
      el('dd', { text: `${item.source} (${item.source_type})` }),
      el('dt', { text: tr('模型可信度', 'Model Credibility') }),
      el('dd', { className: 'tabular', text: item.credibility != null ? Number(item.credibility).toFixed(2) : tr('未评估', 'Unscored') }),
      el('dt', { text: tr('发布时间', 'Published') }),
      el('dd', { className: 'tabular', text: fmtTime(item.published_at) }),
      el('dt', { text: tr('采集时间', 'Collected') }),
      el('dd', { className: 'tabular', text: fmtTime(item.collected_at) }),
      el('dt', { text: tr('标签', 'Tags') }),
      el('dd', { text: (item.tags || []).join(' · ') || tr('无', 'None') }),
      ...(state.publicShowcase
        ? []
        : [
            el('dt', { text: tr('反馈记录', 'Feedback') }),
            el('dd', { text: (item.feedback || []).map((f) => `${feedbackLabel(f.label)} (${fmtTime(f.created_at).slice(5, 16)})`).join(isEn() ? '; ' : '；') || tr('暂无', 'None') }),
          ]),
    ]);
    body.appendChild(
      el('div', { className: 'drawer-section' }, [
        el('h3', { className: 'drawer-sec-title', text: tr('来源溯源与元数据', 'Provenance & Metadata') }),
        kv,
      ])
    );

    if (item.content && item.content.trim()) {
      body.appendChild(
        el('div', { className: 'drawer-section' }, [
          el('details', { className: 'raw-details' }, [
            el('summary', {
              text: item.has_comments
                ? tr(`原始采集正文与社区评论（${item.content.length} 字）`, `Captured Body & Community Comments (${item.content.length} chars)`)
                : tr(`原始采集正文预览（${item.content.length} 字）`, `Captured Body Preview (${item.content.length} chars)`),
            }),
            el('pre', { className: 'qa-answer-pre', text: item.content.slice(0, 6000) }),
          ]),
        ])
      );
    }

    if (item.cluster_siblings && item.cluster_siblings.length) {
      body.appendChild(
        el('div', { className: 'drawer-section' }, [
          el('h3', { className: 'drawer-sec-title', text: tr('同聚类关联条目', 'Same-Cluster Related Items') }),
          el(
            'div',
            { className: 'compact-list' },
            item.cluster_siblings.map((sib) =>
              el('button', {
                type: 'button',
                className: 'table-action-btn',
                text: `[${sib.priority_tier}] ${itemDisplayTitle(sib) || sib.chinese_title || sib.title} (${sib.source})`,
                onClick: (ev) => openEvidenceDrawer(sib.item_id, ev.currentTarget),
              })
            )
          ),
        ])
      );
    }

    if (item.related_research && item.related_research.length) {
      body.appendChild(
        el('div', { className: 'drawer-section' }, [
          el('h3', { className: 'drawer-sec-title', text: tr('已生成深度研究报告', 'Generated Deep Research Reports') }),
          ...item.related_research.map((r) =>
            el('details', null, [
              el('summary', { text: `${r.topic} (${fmtTime(r.created_at).slice(5, 16)})` }),
              el('pre', { className: 'qa-answer-pre', text: r.report_markdown }),
            ])
          ),
        ])
      );
    }

    // Drawer Footer Actions
    const footer = $('drawerFooter');
    clearEl(footer);
    const detailRead = isItemReadClient(item);
    if (!state.publicShowcase && item.analysis_mode !== 'llm') {
      footer.appendChild(
        el('button', {
          type: 'button',
          className: 'btn-primary btn-sm',
          text: tr('一键 LLM 精析并翻译', 'Analyze & Translate with LLM'),
          onClick: (ev) => runSingleItemAnalyze(item.item_id, ev.currentTarget),
        })
      );
    }
    footer.appendChild(
      el('button', {
        type: 'button',
        className: 'btn-ghost btn-sm',
        text: detailRead ? tr('标为未读', 'Mark Unread') : tr('标为已读', 'Mark Read'),
        onClick: () => toggleItemReadState(item.item_id, !detailRead),
      })
    );
    if (!state.publicShowcase) {
      footer.appendChild(
        el('button', { type: 'button', className: 'btn-secondary btn-sm', text: tr('收藏', 'Save'), onClick: () => submitFeedback(item.item_id, 'saved') })
      );
      footer.appendChild(
        el('button', { type: 'button', className: 'btn-secondary btn-sm', text: tr('忽略', 'Ignore'), onClick: () => submitFeedback(item.item_id, 'ignored') })
      );
      footer.appendChild(
        el('button', { type: 'button', className: 'btn-secondary btn-sm', text: tr('不感兴趣', 'Mute'), onClick: () => submitFeedback(item.item_id, 'not_interested') })
      );
      footer.appendChild(
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-sm',
          text: tr('深度研究', 'Deep Research'),
          onClick: (ev) => runItemResearch(item.item_id, ev.currentTarget),
        })
      );
      footer.appendChild(
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-sm',
          text: tr('语音播报', 'Speak'),
          onClick: () => speakVoiceTarget({ item_id: item.item_id }, true),
        })
      );
    }
    const safeUrl = safeHttpUrl(item.url);
    if (safeUrl) {
      footer.appendChild(
        el('a', { href: safeUrl, target: '_blank', rel: 'noopener noreferrer', className: 'btn-ghost btn-sm', text: tr('查看原文', 'Original') })
      );
    }
  }

  async function runSingleItemAnalyze(itemId, btn) {
    const key = `analyze:${itemId}`;
    if (state.inFlight.has(key)) return;
    state.inFlight.add(key);
    if (btn) {
      btn.disabled = true;
      btn.textContent = tr('Aurelis 精析中...', 'Analyzing via Aurelis...');
    }
    try {
      const updated = await apiJson(`/api/items/${encodeURIComponent(itemId)}/analyze?lang=${encodeURIComponent(I18N.getLang())}`, { method: 'POST' });
      showToast(tr('单条 LLM 精析与双语翻译已完成', 'LLM analysis & bilingual translation completed'));
      renderEvidenceDetail(updated);
      loadOverview();
    } catch (err) {
      showToast(tr(`单条精析失败：${err.message}`, `LLM analysis failed: ${err.message}`));
      if (btn) {
        btn.disabled = false;
        btn.textContent = tr('一键 LLM 精析并翻译', 'Analyze & Translate with LLM');
      }
    } finally {
      state.inFlight.delete(key);
    }
  }

  async function toggleItemReadState(itemId, nextRead) {
    if (state.publicShowcase) {
      setLocalItemRead(itemId, nextRead);
      showToast(nextRead ? tr('已在本机标为已读', 'Marked read locally') : tr('已在本机标为未读', 'Marked unread locally'));
      if (state.selectedItemDetail && state.selectedItemDetail.item_id === itemId) {
        renderEvidenceDetail(state.selectedItemDetail);
      }
      if (state.overview) renderDecisionQueue(state.overview);
      return;
    }
    try {
      await apiJson(`/api/items/${encodeURIComponent(itemId)}/read`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ read: nextRead }),
      });
      showToast(nextRead ? tr('已标为已读', 'Marked as read') : tr('已标为未读', 'Marked as unread'));
      const detail = await apiJson(`/api/items/${encodeURIComponent(itemId)}`);
      renderEvidenceDetail(detail);
      loadOverview();
    } catch (err) {
      showToast(tr(`更新已读状态失败：${err.message}`, `Failed to update read status: ${err.message}`));
    }
  }

  async function submitFeedback(itemId, label) {
    const key = `fb:${itemId}:${label}`;
    if (state.inFlight.has(key)) return;
    state.inFlight.add(key);
    try {
      const res = await apiJson(`/api/items/${encodeURIComponent(itemId)}/feedback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ label }),
      });
      const adapted = Array.isArray(res && res.adapted_topics) && res.adapted_topics.length
        ? res.adapted_topics.map((t) => `${t.name} ${t.old_weight}→${t.new_weight}`).join('、')
        : '';
      showToast(
        adapted
          ? tr(`已学习（${feedbackLabel(label)}）：${adapted}`, `Adapted (${feedbackLabel(label)}): ${adapted}`)
          : tr(`已记录反馈：${feedbackLabel(label)}`, `Feedback recorded: ${feedbackLabel(label)}`)
      );
      if (state.selectedItemId === itemId) {
        const detail = await apiJson(`/api/items/${encodeURIComponent(itemId)}`);
        renderEvidenceDetail(detail);
      }
      if (label === 'not_interested' || label === 'ignored' || label === 'saved') {
        loadOverview();
        if (state.workspace === 'holo') loadHoloWorkspace();
        if (state.workspace === 'stream') loadStream();
      }
    } catch (err) {
      showToast(tr(`反馈提交失败：${err.message}`, `Feedback failed: ${err.message}`));
    } finally {
      state.inFlight.delete(key);
    }
  }

  async function muteSourceAction(sourceName, mute = true) {
    const src = String(sourceName || '').trim();
    if (!src) return;
    try {
      await apiJson('/api/profile/mute-source', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source: src, mute: Boolean(mute) }),
      });
      showToast(
        mute
          ? tr(`已静音来源「${src}」（可在顶部「定制关注」随时撤销）`, `Muted source "${src}" (undo in Channels)`)
          : tr(`已恢复来源「${src}」`, `Unmuted source "${src}"`)
      );
      loadOverview();
      if (state.workspace === 'holo') loadHoloWorkspace();
      if (state.workspace === 'stream') loadStream();
      if (!$('channelDrawer').classList.contains('is-hidden')) {
        await refreshChannelDrawer();
      }
    } catch (err) {
      showToast(tr(`操作来源静音失败：${err.message}`, `Mute source failed: ${err.message}`));
    }
  }

  async function muteKeywordAction(keyword, mute = true) {
    const kw = String(keyword || '').trim();
    if (!kw) return;
    try {
      await apiJson('/api/profile/mute-keyword', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ keyword: kw, mute: Boolean(mute) }),
      });
      showToast(
        mute
          ? tr(`已屏蔽关键词「${kw}」（漏斗与 4D 已即时隐藏）`, `Muted keyword "${kw}"`)
          : tr(`已移除屏蔽词「${kw}」`, `Removed muted keyword "${kw}"`)
      );
      loadOverview();
      if (state.workspace === 'holo') loadHoloWorkspace();
      if (state.workspace === 'stream') loadStream();
      if (!$('channelDrawer').classList.contains('is-hidden')) {
        await refreshChannelDrawer();
      }
    } catch (err) {
      showToast(tr(`操作屏蔽词失败：${err.message}`, `Mute keyword failed: ${err.message}`));
    }
  }

  function extractCandidateMuteKeywords(it) {
    const out = [];
    const seen = new Set();
    const push = (w) => {
      const s = String(w || '').trim();
      if (!s || s.length < 2 || s.length > 32) return;
      const low = s.toLowerCase();
      if (seen.has(low) || ['ai', 'llm', 'the', 'and', 'for', 'with', 'from', 'new', 'release'].includes(low)) return;
      seen.add(low);
      out.push(s);
    };
    const rawText = `${it.chinese_title || ''} ${it.title || ''}`;
    for (const m of rawText.match(/[A-Za-z][A-Za-z0-9._-]{2,24}/g) || []) push(m);
    for (const m of rawText.match(/[\u4e00-\u9fff]{2,6}/g) || []) push(m);
    return out.slice(0, 8);
  }

  function openMuteKeywordModal(itemObj, triggerEl) {
    state.lastFocusBeforeDrawer = triggerEl || document.activeElement;
    const modal = $('muteKwModal');
    const backdrop = $('muteKwBackdrop');
    const body = $('muteKwBody');
    if (!modal || !body) return;
    clearEl(body);

    const suggs = extractCandidateMuteKeywords(itemObj || {});
    if (suggs.length) {
      body.appendChild(el('div', { className: 'meta-caption', text: tr('点击一键屏蔽本条中的高频词：', 'Click any term from this item to mute:') }));
      body.appendChild(
        el(
          'div',
          { className: 'mute-kw-suggestions' },
          suggs.map((kw) =>
            el('button', {
              type: 'button',
              className: 'btn-secondary btn-sm',
              text: `+ ${kw}`,
              onClick: async () => {
                await muteKeywordAction(kw, true);
                closeMuteKeywordModal();
              },
            })
          )
        )
      );
    }

    const inputEl = el('input', {
      type: 'text',
      placeholder: tr('或输入自定义屏蔽词（如 融资、游戏、广告）', 'Or type a custom keyword to mute...'),
    });
    const form = el(
      'form',
      {
        className: 'channel-add-row',
        onSubmit: async (ev) => {
          ev.preventDefault();
          const val = inputEl.value.trim();
          if (!val) return;
          await muteKeywordAction(val, true);
          closeMuteKeywordModal();
        },
      },
      [
        inputEl,
        el('button', { type: 'submit', className: 'btn-primary btn-sm', text: tr('屏蔽', 'Mute') }),
      ]
    );
    body.appendChild(form);
    backdrop.classList.remove('is-hidden');
    modal.classList.remove('is-hidden');
    syncOverlayScrollLock();
    inputEl.focus();
  }

  function closeMuteKeywordModal() {
    const modal = $('muteKwModal');
    const backdrop = $('muteKwBackdrop');
    if (modal) modal.classList.add('is-hidden');
    if (backdrop) backdrop.classList.add('is-hidden');
    syncOverlayScrollLock();
    if (state.lastFocusBeforeDrawer && typeof state.lastFocusBeforeDrawer.focus === 'function') {
      state.lastFocusBeforeDrawer.focus();
    }
  }

  async function openChannelDrawer(triggerEl) {
    setMobileToolsOpen(false);
    state.lastFocusBeforeDrawer = triggerEl || document.activeElement;
    $('channelBackdrop').classList.remove('is-hidden');
    $('channelDrawer').classList.remove('is-hidden');
    syncOverlayScrollLock();
    $('channelDrawerCloseBtn').focus();
    await refreshChannelDrawer();
  }

  function closeChannelDrawer() {
    $('channelBackdrop').classList.add('is-hidden');
    $('channelDrawer').classList.add('is-hidden');
    syncOverlayScrollLock();
    if (state.lastFocusBeforeDrawer && typeof state.lastFocusBeforeDrawer.focus === 'function') {
      state.lastFocusBeforeDrawer.focus();
    }
  }

  async function refreshChannelDrawer() {
    const body = $('channelDrawerBody');
    if (!body) return;
    clearEl(body);
    body.appendChild(el('p', { className: 'meta-caption', text: tr('正在加载频道配置与预算状态...', 'Loading channels & budget...') }));
    try {
      const [prof, ops] = await Promise.all([apiJson('/api/profile'), apiJson('/api/ops/status')]);
      clearEl(body);

      // Section 0: My Work Context ("What I'm Building, Specific Focus, Goals & Constraints")
      const wc = (prof && prof.work_context) || {};
      let activeDocName = String(wc.source_doc_name || '');
      const wcRole = el('input', {
        type: 'text',
        value: wc.role_title || '',
        placeholder: tr('例：AI 基础设施创业者 / 研发负责人 / 投研分析师', 'e.g. AI Infra Founder / Staff Engineer / Analyst'),
      });
      const wcProjects = el('textarea', {
        rows: '2',
        placeholder: tr('例：正在打磨多模型 API 网关与桌面端接入助手，重点解决低延迟和稳定性', 'e.g. Building a multi-model API gateway & desktop companion'),
      });
      wcProjects.value = wc.current_projects || '';
      const wcSpecificFocus = el('textarea', {
        rows: '3',
        placeholder: tr(
          '例：重点关注 Coding Agent 多代理编排、MCP 安全漏洞、推理引擎降本方案，想知道哪些值得直接接入、哪些可以跳过',
          'e.g. Specifically tracking Coding Agent orchestration, MCP security, and inference cost cuts; want adopt-vs-skip verdicts'
        ),
      });
      wcSpecificFocus.value = wc.specific_focus || '';
      const wcGoals = el('textarea', {
        rows: '2',
        placeholder: tr('例：评估新模型上线优先级、跟踪大厂降价对毛利影响、决定下季度技术选型', 'e.g. Prioritize model onboarding, watch API pricing moves'),
      });
      wcGoals.value = wc.current_goals || '';
      const wcEntities = el('input', {
        type: 'text',
        value: Array.isArray(wc.focus_entities) ? wc.focus_entities.join(', ') : '',
        placeholder: tr('逗号分隔：OpenAI, Anthropic, DeepSeek, MCP, vLLM', 'Comma-separated: OpenAI, Anthropic, DeepSeek, MCP'),
      });
      const wcRisks = el('input', {
        type: 'text',
        value: wc.constraints_or_risks || '',
        placeholder: tr('例：严守合规与风控、控制推理成本、不盲追纯概念', 'e.g. Strict compliance, control inference spend'),
      });
      const wcStatus = el('span', {
        className: 'meta-caption',
        text: wc.is_filled
          ? tr(
              activeDocName ? `已生效 · 最近导入：${activeDocName}` : '已生效：AI 建议已结合你的个人背景',
              activeDocName ? `Active · imported from ${activeDocName}` : 'Active in AI advice & briefings'
            )
          : tr('尚未填写', 'Not filled yet'),
      });

      const docStatusEl = el('p', {
        className: 'work-doc-status',
        text: activeDocName
          ? tr(`上次自动填表来源：${activeDocName}（可重新上传覆盖或直接手动编辑）`, `Last imported from ${activeDocName} (re-upload or edit manually)`)
          : '',
      });
      const docFileInput = el('input', {
        type: 'file',
        className: 'work-doc-file-input',
        accept: '.md,.markdown,.txt,.pdf,.docx,.json,.yaml,.yml,.csv,.tsv,.html,.htm,.rst,.org',
        'aria-label': tr('选择个人文档自动填入表格', 'Choose personal document to auto-fill form'),
      });
      const docPickBtn = el('button', {
        type: 'button',
        className: 'btn-secondary btn-sm',
        text: tr('上传个人文档自动填表', 'Upload Doc to Auto-Fill'),
        onClick: () => docFileInput.click(),
      });

      const formInputs = [wcRole, wcProjects, wcSpecificFocus, wcGoals, wcEntities, wcRisks];
      async function handlePersonalDocUpload(file) {
        if (!file) return;
        if (file.size > 2 * 1024 * 1024) {
          docStatusEl.className = 'work-doc-status is-err';
          docStatusEl.textContent = tr('文件超过 2 MB 上限，请精简后重新上传。', 'File exceeds the 2 MB limit.');
          return;
        }
        docPickBtn.disabled = true;
        docStatusEl.className = 'work-doc-status';
        docStatusEl.textContent = tr(`正在用 AI 解析《${file.name}》并自动填入下方表格...`, `Parsing "${file.name}" to auto-fill the form...`);
        try {
          const fd = new FormData();
          fd.append('file', file);
          fd.append('lang', I18N.getLang());
          fd.append('use_llm', 'true');
          const parsed = await apiJson('/api/profile/parse-document', {
            method: 'POST',
            body: fd,
          });
          const extracted = (parsed && parsed.work_context) || {};
          activeDocName = String(parsed.source_doc_name || file.name || '');
          const fieldPairs = [
            [wcRole, extracted.role_title || ''],
            [wcProjects, extracted.current_projects || ''],
            [wcSpecificFocus, extracted.specific_focus || ''],
            [wcGoals, extracted.current_goals || ''],
            [wcEntities, Array.isArray(extracted.focus_entities) ? extracted.focus_entities.join(', ') : ''],
            [wcRisks, extracted.constraints_or_risks || ''],
          ];
          for (const [inp, val] of fieldPairs) {
            if (val) {
              inp.value = val;
              inp.classList.add('is-autofilled');
            } else {
              inp.classList.remove('is-autofilled');
            }
          }
          const modeTxt = parsed.extraction_mode === 'llm'
            ? tr('AI 识别填表', 'AI extracted')
            : tr('结构化规则解析', 'Structured parser');
          const warnTxt = Array.isArray(parsed.warnings) && parsed.warnings.length ? `（${parsed.warnings[0]}）` : '';
          docStatusEl.className = 'work-doc-status is-ok';
          docStatusEl.textContent = `${modeTxt} · ${parsed.extraction_summary || tr('已自动填入下方表格，可核对微调后点击保存。', 'Form auto-filled; review and save.')}${warnTxt}`;
          wcStatus.className = 'meta-caption is-pending-save';
          wcStatus.textContent = tr('已自动填表 · 待点击保存生效', 'Auto-filled · Save to apply');
        } catch (err) {
          docStatusEl.className = 'work-doc-status is-err';
          docStatusEl.textContent = tr(`文档解析失败：${err.message}`, `Document parse failed: ${err.message}`);
        } finally {
          docPickBtn.disabled = false;
          docFileInput.value = '';
        }
      }

      docFileInput.addEventListener('change', () => {
        const f = docFileInput.files && docFileInput.files[0];
        if (f) handlePersonalDocUpload(f);
      });

      const dropzone = el('div', { className: 'work-doc-dropzone' }, [
        el('div', { className: 'work-doc-drop-top' }, [
          el('span', { className: 'work-doc-drop-title', text: tr('方式一：上传个人文档，AI 自动填入下方表格', 'Option 1: Upload Personal Document to Auto-Fill') }),
          docPickBtn,
        ]),
        el('p', {
          className: 'work-doc-drop-hint',
          text: tr(
            '支持拖拽或选择 .md / .txt / .pdf / .docx / .json / .csv（≤ 2 MB）。仅在内存提取你关注的方向与项目填入表单，不落盘，也可直接手动填写下方表格。',
            'Drag or pick .md / .txt / .pdf / .docx / .json / .csv (<= 2 MB). Parsed in memory to fill the form below; you can also edit any field manually.'
          ),
        }),
        docFileInput,
        docStatusEl,
      ]);
      dropzone.addEventListener('dragover', (ev) => {
        ev.preventDefault();
        dropzone.classList.add('is-dragover');
      });
      dropzone.addEventListener('dragleave', () => {
        dropzone.classList.remove('is-dragover');
      });
      dropzone.addEventListener('drop', (ev) => {
        ev.preventDefault();
        dropzone.classList.remove('is-dragover');
        const f = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
        if (f) handlePersonalDocUpload(f);
      });

      const clearWorkBtn = el('button', {
        type: 'button',
        className: 'btn-ghost btn-sm',
        text: tr('清空表格', 'Clear Form'),
        onClick: () => {
          formInputs.forEach((inp) => {
            inp.value = '';
            inp.classList.remove('is-autofilled');
          });
          activeDocName = '';
          docStatusEl.className = 'work-doc-status';
          docStatusEl.textContent = tr('已清空表单，点击保存即可清除已保存的个人关注。', 'Form cleared; click Save to clear stored context.');
        },
      });
      const saveWorkBtn = el('button', {
        type: 'submit',
        className: 'btn-primary btn-sm',
        text: tr('保存并生成 AI 具体建议', 'Save & Generate AI Advice'),
      });
      const secWorkCtx = el('section', { className: 'channel-section' }, [
        el('div', { className: 'channel-sec-head' }, [
          el('h3', { className: 'drawer-sec-title', text: tr('0. 我的个人关注与在研项目（AI 决策建议依据）', '0. My Personal Focus & Active Work (AI Advice Basis)') }),
          wcStatus,
        ]),
        dropzone,
        el(
          'form',
          {
            className: 'work-ctx-form',
            onSubmit: async (ev) => {
              ev.preventDefault();
              saveWorkBtn.disabled = true;
              const origSaveTxt = saveWorkBtn.textContent;
              saveWorkBtn.textContent = tr('保存并生成 AI 建议中...', 'Saving & generating AI advice...');
              try {
                const updated = await apiJson('/api/profile/context', {
                  method: 'PUT',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({
                    role_title: wcRole.value.trim(),
                    current_projects: wcProjects.value.trim(),
                    specific_focus: wcSpecificFocus.value.trim(),
                    current_goals: wcGoals.value.trim(),
                    focus_entities: wcEntities.value.trim(),
                    constraints_or_risks: wcRisks.value.trim(),
                    source_doc_name: activeDocName,
                  }),
                });
                formInputs.forEach((inp) => inp.classList.remove('is-autofilled'));
                const filled = Boolean(updated && updated.work_context && updated.work_context.is_filled);
                wcStatus.className = 'meta-caption';
                wcStatus.textContent = filled
                  ? tr('已保存 · 正在结合 LLM 生成专属建议', 'Saved · generating tailored AI advice')
                  : tr('已清空个人关注背景', 'Cleared personal context');
                state.synthesisAutoDoneKeys.clear();
                await loadOverview();
                if (filled) {
                  const aiSyn = await triggerOverviewAiSynthesis({ silent: false, hoursAgo: state.hoursAgo });
                  if (aiSyn) {
                    wcStatus.textContent = aiSyn.synthesis_mode === 'llm'
                      ? tr('已生效 · AI 具体决策建议已更新', 'Active · AI direct advice ready')
                      : tr('已保存并生效', 'Saved & active');
                  }
                } else {
                  showToast(tr('已清空个人关注背景', 'Cleared personal context'));
                }
                if (state.workspace === 'briefing') loadBriefingWorkspace();
              } catch (err) {
                showToast(tr(`保存失败：${err.message}`, `Save failed: ${err.message}`));
              } finally {
                saveWorkBtn.disabled = false;
                saveWorkBtn.textContent = origSaveTxt;
              }
            },
          },
          [
            el('label', { className: 'work-ctx-field' }, [el('span', { text: tr('身份 / 角色', 'Role / Identity') }), wcRole]),
            el('label', { className: 'work-ctx-field' }, [el('span', { text: tr('正在做的事情 / 项目', 'Current Projects / Work') }), wcProjects]),
            el('label', { className: 'work-ctx-field' }, [el('span', { text: tr('我具体关注什么 / 重点追踪方向与问题', 'What I Specifically Focus On & Key Questions') }), wcSpecificFocus]),
            el('label', { className: 'work-ctx-field' }, [el('span', { text: tr('当前最关心的目标或要做的决策', 'Key Goals & Decisions') }), wcGoals]),
            el('label', { className: 'work-ctx-field' }, [el('span', { text: tr('核心关注技术栈 / 竞品 / 实体', 'Focus Entities / Stack') }), wcEntities]),
            el('label', { className: 'work-ctx-field' }, [el('span', { text: tr('约束条件 / 风险红线（选填）', 'Constraints / Risk Guardrails') }), wcRisks]),
            el('div', { className: 'panel-tools' }, [saveWorkBtn, clearWorkBtn]),
          ]
        ),
      ]);
      body.appendChild(secWorkCtx);

      // Section 1: My Focus Channels (Toggle + Weight Slider + Keywords)
      const secTopics = el('section', { className: 'channel-section' }, [
        el('div', { className: 'channel-sec-head' }, [
          el('h3', { className: 'drawer-sec-title', text: tr('1. 我的关注频道（开关与权重）', '1. My Focus Channels (Toggle & Weight)') }),
          el('span', { className: 'meta-caption', text: tr('权重越高越容易进 Top 5', 'Higher weight = higher Top 5 rank') }),
        ]),
      ]);
      for (const topic of prof.topics || []) {
        const wVal = el('span', { className: 'meta-mono', text: Number(topic.weight).toFixed(2) });
        const chk = el('input', { type: 'checkbox' });
        chk.checked = Boolean(topic.enabled);
        const slider = el('input', { type: 'range', min: '0.6', max: '2.2', step: '0.1', value: String(topic.weight) });
        const kwIn = el('input', {
          type: 'text',
          className: 'channel-kw-input',
          value: (topic.keywords || []).join(', '),
          placeholder: tr('逗号分隔关键词', 'Comma-separated keywords'),
        });
        const card = el('div', { className: `channel-topic-card ${topic.enabled ? '' : 'is-disabled'}`.trim() }, [
          el('div', { className: 'channel-topic-top' }, [
            el('label', { className: 'channel-topic-toggle' }, [chk, el('span', { text: topic.name })]),
            el('button', {
              type: 'button',
              className: 'btn-ghost btn-sm',
              text: tr('保存', 'Save'),
              onClick: async () => {
                const kws = kwIn.value.split(/[,，]/).map((s) => s.trim()).filter(Boolean);
                await apiJson('/api/profile/topics', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({
                    id: topic.id,
                    name: topic.name,
                    keywords: kws,
                    weight: Number(slider.value),
                    enabled: chk.checked,
                  }),
                });
                showToast(tr(`已更新「${topic.name}」（权重 ${Number(slider.value).toFixed(1)}）`, `Updated "${topic.name}"`));
                loadOverview();
                if (state.workspace === 'holo') loadHoloWorkspace();
              },
            }),
          ]),
          el('div', { className: 'channel-weight-row' }, [
            el('span', { text: tr('权重', 'Weight') }),
            slider,
            wVal,
          ]),
          kwIn,
        ]);
        slider.addEventListener('input', () => {
          wVal.textContent = Number(slider.value).toFixed(2);
        });
        chk.addEventListener('change', async () => {
          card.classList.toggle('is-disabled', !chk.checked);
          const kws = kwIn.value.split(/[,，]/).map((s) => s.trim()).filter(Boolean);
          await apiJson('/api/profile/topics', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              id: topic.id,
              name: topic.name,
              keywords: kws,
              weight: Number(slider.value),
              enabled: chk.checked,
            }),
          });
          showToast(chk.checked ? tr(`已开启「${topic.name}」`, `Enabled "${topic.name}"`) : tr(`已关闭「${topic.name}」`, `Disabled "${topic.name}"`));
          loadOverview();
        });
        secTopics.appendChild(card);
      }
      body.appendChild(secTopics);

      // Section 2: Noise Suppression (Muted Keywords & Muted Sources)
      const secMute = el('section', { className: 'channel-section' }, [
        el('div', { className: 'channel-sec-head' }, [
          el('h3', { className: 'drawer-sec-title', text: tr('2. 负向降噪（屏蔽词与静音来源）', '2. Noise Suppression (Muted Keywords & Sources)') }),
        ]),
      ]);
      const mkChips = el('div', { className: 'mute-chip-list' });
      if ((prof.muted_keywords || []).length) {
        for (const kw of prof.muted_keywords) {
          mkChips.appendChild(
            el('span', { className: 'mute-chip' }, [
              el('span', { text: `🚫 ${kw}` }),
              el('button', {
                type: 'button',
                className: 'mute-chip-remove',
                'aria-label': tr(`移除屏蔽词 ${kw}`, `Remove ${kw}`),
                text: '×',
                onClick: () => muteKeywordAction(kw, false),
              }),
            ])
          );
        }
      } else {
        mkChips.appendChild(el('span', { className: 'meta-caption', text: tr('暂无屏蔽关键词', 'No muted keywords') }));
      }
      const mkInput = el('input', { type: 'text', placeholder: tr('输入屏蔽词（如 游戏、融资、广告）', 'Add muted keyword...') });
      secMute.appendChild(el('div', { className: 'meta-caption', text: tr('屏蔽关键词', 'Muted Keywords') }));
      secMute.appendChild(mkChips);
      secMute.appendChild(
        el(
          'form',
          {
            className: 'channel-add-row',
            onSubmit: async (ev) => {
              ev.preventDefault();
              if (!mkInput.value.trim()) return;
              await muteKeywordAction(mkInput.value.trim(), true);
              mkInput.value = '';
            },
          },
          [mkInput, el('button', { type: 'submit', className: 'btn-secondary btn-sm', text: tr('添加', 'Add') })]
        )
      );

      const msChips = el('div', { className: 'mute-chip-list' });
      if ((prof.muted_sources || []).length) {
        for (const src of prof.muted_sources) {
          msChips.appendChild(
            el('span', { className: 'mute-chip' }, [
              el('span', { text: `🔇 ${src}` }),
              el('button', {
                type: 'button',
                className: 'mute-chip-remove',
                'aria-label': tr(`恢复来源 ${src}`, `Unmute ${src}`),
                text: '×',
                onClick: () => muteSourceAction(src, false),
              }),
            ])
          );
        }
      } else {
        msChips.appendChild(el('span', { className: 'meta-caption', text: tr('暂无静音来源（可在任意卡片点「静音来源」）', 'No muted sources yet') }));
      }
      secMute.appendChild(el('div', { className: 'meta-caption', text: tr('已静音信源', 'Muted Sources') }));
      secMute.appendChild(msChips);
      body.appendChild(secMute);

      // Section 3: Push Thresholds & Model Backend (daily LLM call cap removed)
      const pol = (ops && ops.delivery_policy) || {};
      const usage = (ops && ops.llm_usage_today) || {};
      const p2In = el('input', { type: 'number', min: '0', max: '10', step: '0.5', value: String(pol.p2_threshold ?? 4.5) });
      const provSel = el('select', {}, [
        el('option', { value: 'aurelis', text: tr('Aurelis API（按量中转）', 'Aurelis API (Pay-as-you-go)') }),
        el('option', { value: 'agy_cli', text: tr('Antigravity 官方 CLI（个人 Ultra 订阅）', 'Antigravity Official CLI (Personal Ultra)') }),
      ]);
      provSel.value = pol.llm_provider || 'aurelis';
      const agyModelIn = el('select', {}, [
        el('option', { value: 'gemini-4-hydrogen-low', text: tr('Gemini Hydrogen Low（推荐 · 最省额度/快）', 'Gemini Hydrogen Low (Fastest / Best Quota)') }),
        el('option', { value: 'gemini-4-hydrogen-medium', text: tr('Gemini Hydrogen Medium（均衡）', 'Gemini Hydrogen Medium (Balanced)') }),
        el('option', { value: 'gemini-helium-low', text: tr('Gemini Helium Low', 'Gemini Helium Low') }),
        el('option', { value: 'gemini-4-carbon-low', text: tr('Gemini Carbon Low（高质量）', 'Gemini Carbon Low (High Quality)') }),
        el('option', { value: 'gemini-4-neon-low', text: tr('Gemini Neon Low（旗舰推理）', 'Gemini Neon Low (Flagship)') }),
      ]);
      agyModelIn.value = pol.agy_model || 'gemini-4-hydrogen-low';
      const agyFbChk = el('input', { type: 'checkbox' });
      agyFbChk.checked = Boolean(pol.agy_fallback_to_aurelis);
      const agyQuotaBox = el('div', { className: 'inline-notice is-hidden' });
      const checkAgyBtn = el('button', {
        type: 'button',
        className: 'btn-secondary btn-sm',
        text: tr('实时查 Antigravity 订阅额度', 'Check Live Antigravity Quota'),
        onClick: async () => {
          checkAgyBtn.disabled = true;
          agyQuotaBox.className = 'inline-notice';
          agyQuotaBox.textContent = tr('正在通过官方 agy usage 查询个人订阅额度...', 'Querying official agy usage...');
          try {
            const st = await apiJson('/api/ops/agy-status');
            if (!st.installed) {
              agyQuotaBox.className = 'inline-notice is-error';
              agyQuotaBox.textContent = st.error || tr('未检测到本机官方 agy CLI', 'Official agy CLI not found');
            } else {
              agyQuotaBox.className = 'inline-notice is-ok';
              const lines = (st.quota_lines || []).join(' | ') || tr('已检测到官方 agy CLI（零工具/零 MCP 沙箱隔离已启用）', 'Official agy CLI detected (zero-tool isolation active)');
              agyQuotaBox.textContent = lines;
            }
          } catch (err) {
            agyQuotaBox.className = 'inline-notice is-error';
            agyQuotaBox.textContent = err.message;
          } finally {
            checkAgyBtn.disabled = false;
          }
        },
      });

      const secBudget = el('section', { className: 'channel-section' }, [
        el('div', { className: 'channel-sec-head' }, [
          el('h3', { className: 'drawer-sec-title', text: tr('3. 模型后端与精析阈值', '3. Model Backend & Analysis Threshold') }),
          el('span', {
            className: 'meta-mono',
            text: tr(`今日已用 ${usage.calls || 0} 次 · ${(usage.total_tokens || 0).toLocaleString()} tok（不限次）`, `Today: ${usage.calls || 0} calls · ${(usage.total_tokens || 0).toLocaleString()} tok (unlimited)`),
          }),
        ]),
        el('div', { className: 'channel-budget-grid' }, [
          el('label', { className: 'channel-field' }, [el('span', { text: tr('进大模型精析最低初分', 'Min Pre-Score for LLM') }), p2In]),
          el('label', { className: 'channel-field' }, [el('span', { text: tr('分析模型后端', 'Analysis Provider') }), provSel]),
          el('label', { className: 'channel-field' }, [el('span', { text: tr('Antigravity 模型档位（零工具沙箱隔离）', 'Antigravity Model (Zero-Tool Sandbox)') }), agyModelIn]),
        ]),
        el('label', { className: 'channel-topic-toggle' }, [
          agyFbChk,
          el('span', { text: tr('Antigravity 限额用尽时允许回退付费 Aurelis（默认关闭，仅降级本机摘要）', 'Allow fallback to paid Aurelis when Ultra quota hits limit (default OFF)') }),
        ]),
        el('div', { className: 'panel-tools' }, [
          el('button', {
            type: 'button',
            className: 'btn-primary btn-sm',
            text: tr('保存模型设置', 'Save Model Settings'),
            onClick: async () => {
              try {
                await apiJson('/api/delivery/settings', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({
                    daily_llm_call_cap: 0,
                    p2_threshold: Number(p2In.value),
                    llm_provider: provSel.value,
                    agy_model: agyModelIn.value || 'gemini-4-hydrogen-low',
                    agy_fallback_to_aurelis: agyFbChk.checked,
                  }),
                });
                showToast(tr('已保存模型后端与精析设置', 'Saved model backend & analysis settings'));
                await refreshChannelDrawer();
              } catch (err) {
                showToast(tr(`保存失败：${err.message}`, `Save failed: ${err.message}`));
              }
            },
          }),
          checkAgyBtn,
        ]),
        agyQuotaBox,
      ]);
      body.appendChild(secBudget);
    } catch (err) {
      clearEl(body);
      body.appendChild(el('p', { className: 'inline-notice is-error', text: err.message }));
    }
  }

  async function runItemResearch(itemId, btn) {
    const key = `res:${itemId}`;
    if (state.inFlight.has(key)) return;
    state.inFlight.add(key);
    if (btn) {
      btn.disabled = true;
      btn.textContent = tr('研究中...', 'Researching...');
    }
    try {
      const res = await apiJson('/api/research', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ item_id: itemId, lang: I18N.getLang() }),
      });
      showToast(tr(`深度研究完成：${res.research_id}`, `Deep research completed: ${res.research_id}`));
      const detail = await apiJson(`/api/items/${encodeURIComponent(itemId)}`);
      renderEvidenceDetail(detail);
    } catch (err) {
      showToast(tr(`深度研究失败：${err.message}`, `Deep research failed: ${err.message}`));
    } finally {
      state.inFlight.delete(key);
      if (btn) {
        btn.disabled = false;
        btn.textContent = tr('深度研究', 'Deep Research');
      }
    }
  }

  /* ===================== WORKSPACE 2: STREAM ===================== */

  async function loadStream(append) {
    const isAppend = append === true;
    const list = $('streamList');
    if (!isAppend) {
      state.streamItems = [];
      state.streamOffset = 0;
      state.streamTotal = 0;
      clearEl(list);
      list.appendChild(el('div', { className: 'list-skeleton' }));
      list.appendChild(el('div', { className: 'list-skeleton' }));
    }

    const q = $('facetQuery').value.trim();
    const scope = $('facetScope').value;
    const pageLimit = 100;
    try {
      let pageItems = [];
      let total = 0;
      if (q) {
        const searchLimit = state.publicShowcase ? 50 : 100;
        pageItems = await apiJson(`/api/search?q=${encodeURIComponent(q)}&scope=${encodeURIComponent(scope)}&limit=${searchLimit}`);
        total = pageItems.length;
        state.streamItems = pageItems;
        state.streamOffset = pageItems.length;
      } else {
        const p = new URLSearchParams({
          scope,
          limit: String(pageLimit),
          offset: String(isAppend ? state.streamOffset : 0),
          compact: 'true',
        });
        if ($('facetMode').value) p.set('analysis_mode', $('facetMode').value);
        if ($('facetTier').value) p.set('tier', $('facetTier').value);
        if ($('facetEvidence').value) p.set('evidence_status', $('facetEvidence').value);
        if ($('facetDelivery').value) p.set('delivery_status', $('facetDelivery').value);
        appendLensQueryParams(p);
        const res = await apiJsonWithHeaders(`/api/items?${p.toString()}`);
        pageItems = Array.isArray(res.data) ? res.data : [];
        const hdrTotal = Number(res.headers.get('X-Total-Count'));
        state.streamItems = isAppend ? state.streamItems.concat(pageItems) : pageItems;
        state.streamOffset = state.streamItems.length;
        total = Number.isFinite(hdrTotal) && hdrTotal >= state.streamItems.length ? hdrTotal : state.streamItems.length;
      }
      state.streamTotal = total;
      clearEl(list);
      $('streamCountMeta').textContent =
        state.streamItems.length < total
          ? tr(`共命中 ${total} 条（当前展示 ${state.streamItems.length} 条）`, `${total} matched (showing ${state.streamItems.length})`)
          : tr(`当前筛选命中 ${total} 条`, `${total} matched`);
      if (!state.streamItems.length) {
        list.appendChild(el('p', { className: 'empty-hint', text: tr('没有符合当前五维组合条件的情报，可尝试放宽业务类型或重置筛选。', 'No items match the current 5D filter combination. Try widening scope or resetting filters.') }));
        return;
      }
      for (const it of state.streamItems) {
        list.appendChild(buildEventRow(it, it.item_id === state.selectedItemId));
      }
      if (!q && state.streamItems.length < total) {
        const remaining = total - state.streamItems.length;
        list.appendChild(
          el('div', { className: 'stream-load-more' }, [
            el('button', {
              type: 'button',
              className: 'btn-secondary btn-sm',
              text: tr(`加载更多（剩余 ${remaining} 条）`, `Load More (${remaining} remaining)`),
              onClick: () => loadStream(true),
            }),
          ])
        );
      }
    } catch (err) {
      if (!isAppend) clearEl(list);
      list.appendChild(el('div', { className: 'inline-notice is-error', text: tr(`情报流加载失败：${err.message}`, `Failed to load stream: ${err.message}`) }));
    }
  }

  /* ===================== WORKSPACE 3: HUNTER, RADAR SOURCES & PROFILE ===================== */

  async function loadHunterWorkspace() {
    try {
      const [cands, srcs, prof] = await Promise.all([
        apiJson('/api/hunter/candidates'),
        apiJson('/api/sources'),
        apiJson('/api/profile'),
      ]);
      renderHunterTable(cands);
      renderActiveSources(srcs);
      renderProfileManager(prof);
    } catch (err) {
      showToast(tr(`Hunter 工作区加载失败：${err.message}`, `Failed to load Hunter workspace: ${err.message}`));
    }
  }

  function renderHunterTable(cands) {
    $('hunterPoolMeta').textContent = tr(
      `候选池共 ${cands.length} 个（晋升前执行 OWASP SSRF 公网与格式核验）`,
      `${cands.length} candidates in pool (OWASP SSRF & feed validation before promotion)`
    );
    renderDataTable(
      $('hunterTableWrap'),
      isEn() ? ['Candidate Source & Notes', 'Type', 'Quality', 'Status', 'Action'] : ['候选源与评估说明', '类型', '质量分', '状态', '操作'],
      cands.map((c) => {
        const ds = c.dynamic_source;
        const safeUrl = safeHttpUrl(c.url);
        const candStatusText = c.status === 'approved'
          ? tr('已批准', 'Approved')
          : c.status === 'rejected'
            ? tr('已拒绝', 'Rejected')
            : c.status === 'candidate'
              ? tr('待审核', 'Candidate')
              : c.status;
        const statusLabel = ds && ds.status === 'active'
          ? makePill(tr('已激活雷达', 'Active Radar'), 'pill-ok')
          : ds && ds.status === 'failed'
            ? makePill(tr('核验失败（可重试）', 'Failed (Retryable)'), 'pill-danger')
            : makePill(candStatusText, c.status === 'approved' ? 'pill-ok' : '');

        const actions = el('div', { className: 'panel-tools' }, [
          ds && ds.status === 'active'
            ? el('span', { className: 'meta-caption', text: tr('运行中', 'Running') })
            : c.status === 'rejected'
              ? el('button', {
                  type: 'button',
                  className: 'btn-ghost btn-sm',
                  text: tr('恢复候选', 'Restore'),
                  onClick: () => setCandidateStatus(c.candidate_id, 'candidate'),
                })
              : el('button', {
                  type: 'button',
                  className: 'btn-secondary btn-sm',
                  text: ds && ds.status === 'failed' ? tr('重试晋升', 'Retry Promote') : tr('校验并晋升', 'Verify & Promote'),
                  onClick: (ev) => promoteCandidate(c.candidate_id, ev.currentTarget),
                }),
          c.status !== 'rejected' && !(ds && ds.status === 'active')
            ? el('button', {
                type: 'button',
                className: 'btn-ghost btn-sm',
                text: tr('拒绝', 'Reject'),
                onClick: () => setCandidateStatus(c.candidate_id, 'rejected'),
              })
            : null,
        ]);

        const nameCell = el('div', { className: 'compact-main' }, [
          safeUrl
            ? el('a', { href: safeUrl, target: '_blank', rel: 'noopener noreferrer', text: c.name })
            : el('span', { text: c.name }),
          el('span', { className: 'compact-sub', text: c.quality_notes || '-' }),
          ds && ds.last_error ? el('span', { className: 'cov-gap-note is-blind', text: ds.last_error }) : null,
        ]);

        return [
          nameCell,
          makePill(c.source_kind, ''),
          el('span', { className: 'tabular', text: Number(c.quality_score || 0).toFixed(1) }),
          statusLabel,
          actions,
        ];
      })
    );
  }

  async function promoteCandidate(candidateId, btn) {
    const key = `promote:${candidateId}`;
    if (state.inFlight.has(key)) return;
    state.inFlight.add(key);
    const notice = $('hunterFeedbackMsg');
    notice.classList.add('is-hidden');
    if (btn) {
      btn.disabled = true;
      btn.textContent = tr('SSRF 校验中...', 'Verifying SSRF...');
    }
    try {
      const res = await apiJson(`/api/hunter/candidates/${encodeURIComponent(candidateId)}/promote`, { method: 'POST' });
      notice.className = 'inline-notice is-ok';
      notice.textContent = res.verification || tr('候选源已晋升并纳入活跃雷达。', 'Candidate verified and promoted to active radar.');
      showToast(notice.textContent);
      await loadHunterWorkspace();
      loadOverview();
    } catch (err) {
      notice.className = 'inline-notice is-error';
      notice.textContent = tr(`晋升核验未通过：${err.message}`, `Promotion verification failed: ${err.message}`);
      showToast(notice.textContent);
      await loadHunterWorkspace();
    } finally {
      state.inFlight.delete(key);
    }
  }

  async function setCandidateStatus(candidateId, nextStatus) {
    try {
      await apiJson(`/api/hunter/candidates/${encodeURIComponent(candidateId)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: nextStatus }),
      });
      showToast(nextStatus === 'rejected'
        ? tr('已标记候选源为拒绝', 'Candidate marked as rejected')
        : tr('已恢复为待核验候选源', 'Candidate restored to pending pool'));
      loadHunterWorkspace();
    } catch (err) {
      showToast(tr(`操作失败：${err.message}`, `Action failed: ${err.message}`));
    }
  }

  function renderActiveSources(data) {
    const dyn = data.dynamic_sources || [];
    const stat = data.static_sources || [];
    const watches = data.webpage_watches || [];
    const healthMap = new Map((data.source_health || []).map((h) => [h.source_name, h]));
    const errCnt = (data.source_health || []).filter(
      (h) => h.status === 'error' || h.status === 'degraded' || h.consecutive_failures > 0
    ).length;
    const activeStat = stat.filter((s) => s.enabled !== false).length;
    $('activeSourcesMeta').textContent = tr(
      `静态雷达 ${activeStat}/${stat.length} · 动态源 ${dyn.filter((d) => d.status === 'active').length} · 网页哨兵 ${watches.length} · 异常 ${errCnt}`,
      `Static ${activeStat}/${stat.length} · Dynamic ${dyn.filter((d) => d.status === 'active').length} · Sentinels ${watches.length} · Errors ${errCnt}`
    );

    const healthBadge = (name, enabled) => {
      if (enabled === false) return makePill(tr('已停用', 'Disabled'), '');
      const h = healthMap.get(name);
      if (!h) return makePill(tr('待首轮检测', 'Pending Check'), '');
      if (h.status === 'error') {
        return makePill(tr(`失败 ×${h.consecutive_failures || 1}`, `Fail ×${h.consecutive_failures || 1}`), 'pill-danger');
      }
      if (h.status === 'degraded') {
        return makePill(tr(`部分异常 · 抓${h.last_fetched}`, `Degraded · ${h.last_fetched}`), 'pill-warn');
      }
      if (h.consecutive_failures > 0) {
        return makePill(tr(`失败 ×${h.consecutive_failures}`, `Fail ×${h.consecutive_failures}`), 'pill-danger');
      }
      if (h.status === 'empty') return makePill(tr(`正常 · 0新${h.last_latency_ms ? ` · ${h.last_latency_ms}ms` : ''}`, `OK · 0 new${h.last_latency_ms ? ` · ${h.last_latency_ms}ms` : ''}`), '');
      const rateTxt = h.total_runs > 0 ? ` · ${Number(h.success_rate || 100).toFixed(0)}%` : '';
      const latTxt = h.last_latency_ms ? ` · ${h.last_latency_ms}ms` : '';
      return makePill(tr(`正常 · 抓${h.last_fetched}${rateTxt}${latTxt}`, `OK · ${h.last_fetched}${rateTxt}${latTxt}`), 'pill-ok');
    };

    const wrap = $('activeSourcesList');
    clearEl(wrap);
    for (const d of dyn) {
      const h = healthMap.get(d.name);
      wrap.appendChild(
        el('div', { className: 'compact-row' }, [
          el('div', { className: 'compact-main' }, [
            el('div', { className: 'badge-row' }, [
              el('span', { className: 'compact-title', text: tr(`[动态源] ${d.name}`, `[Dynamic] ${d.name}`) }),
              healthBadge(d.name, d.status === 'active'),
            ]),
            el('span', { className: 'compact-sub tabular', text: `${d.kind} · ${d.status} · ${d.repo || d.url}` }),
            h && h.last_error ? el('span', { className: 'cov-gap-note is-blind', text: h.last_error }) : null,
          ]),
          el('button', {
            type: 'button',
            className: 'btn-danger btn-sm',
            text: tr('移除', 'Remove'),
            onClick: async () => {
              await apiJson(`/api/sources/dynamic/${encodeURIComponent(d.source_id)}`, { method: 'DELETE' });
              showToast(tr(`已移除动态源：${d.name}`, `Removed dynamic source: ${d.name}`));
              loadHunterWorkspace();
              loadOverview();
            },
          }),
        ])
      );
    }
    for (const w of watches) {
      const wKey = `WebWatch: ${w.name}`;
      const h = healthMap.get(wKey);
      wrap.appendChild(
        el('div', { className: 'compact-row' }, [
          el('div', { className: 'compact-main' }, [
            el('span', { className: 'compact-title', text: tr(`[网页哨兵] ${w.name}`, `[Sentinel] ${w.name}`) }),
            el('span', { className: 'compact-sub', text: `${w.watch_id} · ${w.url}` }),
            h && h.last_error ? el('span', { className: 'cov-gap-note is-blind', text: h.last_error }) : null,
          ]),
          w.enabled === false
            ? makePill(tr('已停用', 'Disabled'), '')
            : h
              ? healthBadge(wKey, true)
              : makePill(tr('已建基线', 'Baseline OK'), 'pill-ok'),
        ])
      );
    }
    for (const s of stat) {
      const h = healthMap.get(s.name);
      wrap.appendChild(
        el('div', { className: 'compact-row' }, [
          el('div', { className: 'compact-main' }, [
            el('span', { className: 'compact-title', text: s.name }),
            el('span', { className: 'compact-sub', text: `${s.kind} · ${s.repo ? `${s.repo}${s.branch ? `@${s.branch}` : ''}` : (s.channel || s.subreddit || s.url)}` }),
            s.disabled_reason && s.enabled === false ? el('span', { className: 'cov-gap-note is-warn', text: s.disabled_reason }) : null,
            h && h.last_error ? el('span', { className: 'cov-gap-note is-blind', text: h.last_error }) : null,
          ]),
          healthBadge(s.name, s.enabled),
        ])
      );
    }
  }

  function renderProfileManager(profile) {
    const wrap = $('profileTopicsList');
    clearEl(wrap);
    for (const tp of profile.topics || []) {
      const dispName = topicDisplayName(tp.id, tp.name, false);
      wrap.appendChild(
        el('div', { className: 'compact-row' }, [
          el('div', { className: 'compact-main' }, [
            el('span', { className: 'compact-title', text: `${dispName} (${tp.id})` }),
            el('span', { className: 'compact-sub', text: tr(`权重 ${Number(tp.weight).toFixed(1)} · 关键词：${(tp.keywords || []).join(', ')}`, `Weight ${Number(tp.weight).toFixed(1)} · Keywords: ${(tp.keywords || []).join(', ')}`) }),
          ]),
          el('button', {
            type: 'button',
            className: 'btn-ghost btn-sm',
            text: tr('删除', 'Delete'),
            onClick: async () => {
              await apiJson(`/api/profile/topics/${encodeURIComponent(tp.id)}`, { method: 'DELETE' });
              showToast(tr(`已删除关注方向：${dispName}`, `Deleted direction: ${dispName}`));
              loadHunterWorkspace();
              loadOverview();
            },
          }),
        ])
      );
    }
  }

  /* ===================== WORKSPACE 2: BRIEFING & ENTITY TIMELINE ===================== */

  async function loadBriefingWorkspace() {
    try {
      const langParam = encodeURIComponent(I18N.getLang());
      const [briefs, today, timeline] = await Promise.all([
        apiJson('/api/briefs?limit=30'),
        apiJson(`/api/briefs/today?lang=${langParam}`),
        apiJson(`/api/entities/timeline?entity=${encodeURIComponent(state.activeEntity)}&days=${state.entityDays}`),
      ]);
      const merged = Array.isArray(briefs) ? briefs : [];
      if (today && !today.empty && today.brief_id && !merged.some((b) => b.brief_id === today.brief_id)) {
        merged.unshift(today);
      }
      state.briefings = merged;
      if (!state.activeBriefId && merged.length) {
        state.activeBriefId = merged[0].brief_id;
      }
      renderBriefingSelector();
      renderActiveBriefing();
      renderEntityTimeline(timeline);
    } catch (err) {
      showToast(tr(`简报与演化加载失败：${err.message}`, `Failed to load briefing & timeline: ${err.message}`));
    }
  }

  function renderBriefingSelector() {
    const sel = $('briefHistorySelect');
    if (!sel) return;
    clearEl(sel);
    if (!state.briefings.length) {
      sel.appendChild(el('option', { value: '', text: tr('暂无历史简报', 'No archived briefings') }));
      return;
    }
    for (const b of state.briefings) {
      const opt = el('option', { value: b.brief_id, text: `${b.title} (${fmtTime(b.created_at).slice(5, 16)})` });
      if (b.brief_id === state.activeBriefId) opt.selected = true;
      sel.appendChild(opt);
    }
  }

  function renderActiveBriefing() {
    const wrap = $('briefReaderWrap');
    if (!wrap) return;
    clearEl(wrap);
    const brief = state.briefings.find((b) => b.brief_id === state.activeBriefId) || state.briefings[0];
    if (!brief) {
      wrap.appendChild(el('p', {
        className: 'empty-hint',
        text: state.publicShowcase
          ? tr('当前尚无已发布的公开简报，后台将在定时周期自动更新。', 'No published briefing yet. Scheduled updates will appear here automatically.')
          : tr('尚无已生成简报，点击右上角「生成今日简报」立即编排。', 'No briefing generated yet. Click "Generate Daily" above to compose one.'),
      }));
      return;
    }
    $('briefMeta').textContent = tr(
      `${brief.title} · 生成于 ${fmtTime(brief.created_at).slice(5, 16)} · 覆盖 ${(brief.item_ids || []).length} 条独立事件`,
      `${brief.title} · Generated ${fmtTime(brief.created_at).slice(5, 16)} · ${(brief.item_ids || []).length} unique events`
    );

    const metaRow = el('div', { className: 'brief-header-meta' }, [
      makePill(
        brief.kind === 'weekly'
          ? tr('周期周报', 'Weekly Brief')
          : brief.kind === 'monthly'
            ? tr('月度复盘', 'Monthly Review')
            : tr('每日核心简报', 'Daily Core Brief'),
        'pill-accent'
      ),
      ...(brief.delivered_channels || []).map((ch) => makePill(
        ch === 'obsidian' ? tr('已归档 Obsidian', 'Archived to Obsidian') : tr(`已推 ${ch}`, `Sent via ${ch}`),
        ch === 'obsidian' ? '' : 'pill-ok'
      )),
    ]);
    wrap.appendChild(metaRow);

    if (brief.overall_synthesis && (brief.overall_synthesis.overall_judgment || (brief.overall_synthesis.trends || []).length)) {
      const briefSynHost = el('div', { className: 'brief-synthesis-wrap synthesis-body' });
      renderSynthesisBlock(briefSynHost, brief.overall_synthesis, { isPublic: state.publicShowcase });
      wrap.appendChild(briefSynHost);
    }

    const sections = Array.isArray(brief.sections) ? brief.sections : [];
    if (!sections.length) {
      wrap.appendChild(el('pre', { className: 'qa-answer-pre', text: brief.markdown || tr('暂无内容', 'No content') }));
      return;
    }
    const briefSecTitle = (sec) => {
      if (!isEn()) return sec.title;
      const map = {
        p0: 'P0 Critical & Must-Read',
        competitors: 'Frontier Labs & Competitor Moves',
        agent_oss: 'Open Source & AI Agents / Harness',
        pricing_policy: 'Pricing, Policy & Sentinel Diffs',
        notable: 'Other High-Value Signals',
      };
      return map[sec.id] || sec.title;
    };
    for (const sec of sections) {
      const itemsNodes = (sec.items || []).map((c) => {
        const dispTitle = itemDisplayTitle(c) || c.title;
        const dispSum = itemDisplaySummary(c, 260) || c.summary;
        return el(
          'button',
          {
            type: 'button',
            className: 'brief-item-btn',
            onClick: (ev) => openEvidenceDrawer(c.item_id, ev.currentTarget),
          },
          [
            el('div', { className: 'event-row-head' }, [
              el('span', { className: 'event-row-title', text: dispTitle }),
              el('span', { className: 'event-row-score', text: `${Number(c.score || 0).toFixed(2)} / 10` }),
            ]),
            dispSum ? el('p', { className: 'event-row-why', text: dispSum }) : null,
            el('div', { className: 'event-row-meta' }, [
              makePill(c.priority_tier, tierPillClass(c.priority_tier)),
              makePill(modeLabel(c.analysis_mode), c.analysis_mode === 'llm' ? 'pill-accent' : ''),
              el('span', { text: c.source }),
              el('span', { className: 'tabular', text: fmtTime(c.collected_at).slice(5, 16) }),
            ]),
          ]
        );
      });
      wrap.appendChild(
        el('div', { className: 'brief-section' }, [
          el('h3', { className: 'brief-sec-title', text: `${briefSecTitle(sec)} (${itemsNodes.length})` }),
          ...itemsNodes,
        ])
      );
    }
  }

  async function loadEntityTimeline(entity, days) {
    state.activeEntity = entity || state.activeEntity || 'openai';
    if (days) state.entityDays = days;
    try {
      const data = await apiJson(`/api/entities/timeline?entity=${encodeURIComponent(state.activeEntity)}&days=${state.entityDays}`);
      renderEntityTimeline(data);
    } catch (err) {
      showToast(tr(`实体演化加载失败：${err.message}`, `Failed to load entity timeline: ${err.message}`));
    }
  }

  function renderEntityTimeline(data) {
    const presetsBar = $('entityPresetsBar');
    if (presetsBar && Array.isArray(data.presets)) {
      clearEl(presetsBar);
      for (const p of data.presets) {
        presetsBar.appendChild(
          el('button', {
            type: 'button',
            className: `entity-chip ${p.id === state.activeEntity ? 'is-active' : ''}`.trim(),
            text: p.label,
            onClick: () => loadEntityTimeline(p.id, state.entityDays),
          })
        );
      }
    }
    $('entityTimelineMeta').textContent = tr(
      `${data.entity} · 近 ${data.days} 天共 ${data.total_events} 条动态 · 覆盖 ${data.distinct_sources} 个信源`,
      `${data.entity} · ${data.total_events} updates over ${data.days}d · ${data.distinct_sources} sources`
    );

    const strip = $('entitySummaryStrip');
    clearEl(strip);
    strip.appendChild(el('span', { className: 'reconcile-item', text: tr(`实体：${data.entity}`, `Entity: ${data.entity}`) }));
    strip.appendChild(el('span', { className: 'reconcile-item', text: tr(`总动态 ${data.total_events}`, `Total ${data.total_events}`) }));
    strip.appendChild(el('span', { className: 'reconcile-item', text: `P0 ${data.p0_count} · P1 ${data.p1_count}` }));
    strip.appendChild(el('span', { className: 'reconcile-item', text: tr(`活跃天数 ${(data.daily_series || []).length}`, `Active days ${(data.daily_series || []).length}`) }));

    const feed = $('entityTimelineList');
    clearEl(feed);
    if (data.overall_judgment) {
      feed.appendChild(el('div', { className: 'entity-judgment-banner', text: data.overall_judgment }));
    }
    const events = data.events || [];
    if (!events.length) {
      feed.appendChild(el('p', {
        className: 'empty-hint',
        text: tr(
          `近 ${data.days} 天内未检索到与「${data.entity}」直接相关的结构化信号。`,
          `No structured signals directly matching "${data.entity}" in the last ${data.days} days.`
        ),
      }));
      return;
    }
    const grouped = new Map();
    for (const ev of events) {
      const day = ev.event_day || String(ev.collected_at || '').slice(0, 10) || tr('未知日期', 'Unknown Date');
      if (!grouped.has(day)) grouped.set(day, []);
      grouped.get(day).push(ev);
    }
    for (const [day, rows] of grouped.entries()) {
      feed.appendChild(
        el('div', { className: 'timeline-day-group' }, [
          el('div', { className: 'timeline-day-label', text: tr(`${day} · ${rows.length} 条信号`, `${day} · ${rows.length} signals`) }),
          ...rows.map((it) => buildEventRow(it, it.item_id === state.selectedItemId)),
        ])
      );
    }
  }

  /* ===================== WORKSPACE 4: MEMORY & OPS ===================== */

  async function loadMemoryWorkspace() {
    try {
      const [researches, outbox, runs, ops, mobSess, voiceHist] = await Promise.all([
        apiJson('/api/research'),
        apiJson('/api/outbox'),
        apiJson('/api/runs'),
        apiJson('/api/ops/status'),
        apiJson(`/api/mobile/sessions?lang=${encodeURIComponent(I18N.getLang())}`).catch(() => null),
        apiJson('/api/voice/broadcasts?limit=8').catch(() => []),
      ]);
      renderResearchList(researches);
      renderOpsPanel(ops);
      renderVoiceAndMobilePanel(ops, mobSess, voiceHist);
      renderOutboxTable(outbox);
      renderRunsTable(runs);
    } catch (err) {
      showToast(tr(`记忆与运维加载失败：${err.message}`, `Failed to load Memory & Ops: ${err.message}`));
    }
  }

  /* ===================== SMART INTENT LENSES, 3D HOLO & VOICE COMPANION ===================== */

  async function loadSavedLenses() {
    try {
      const list = await apiJson('/api/lenses');
      state.lenses = Array.isArray(list) ? list : [];
      renderSavedLensesBar();
      renderSmartCriteriaStrip();
    } catch (_) {}
  }

  function applyActiveLensOrCriteria() {
    renderSavedLensesBar();
    renderSmartCriteriaStrip();
    loadOverview();
    if (state.workspace === 'holo') loadHoloWorkspace();
    if (state.workspace === 'stream') loadStream();
  }

  function renderSavedLensesBar() {
    const row = $('savedLensesRow');
    if (!row) return;
    clearEl(row);
    for (const ln of state.lenses) {
      const active = state.activeLensId === ln.lens_id;
      const lnName = I18N.lensLabel(ln);
      const lnDesc = I18N.lensDescription(ln);
      const children = [
        el('span', { text: lnName }),
        el('span', { className: 'lens-chip-count', text: String(ln.match_count ?? 0) }),
      ];
      if (ln.voice_auto_broadcast) {
        children.push(el('span', { className: 'lens-chip-voice-tag', text: tr('自动播报', 'Auto-Voice') }));
      }
      row.appendChild(
        el(
          'button',
          {
            type: 'button',
            className: `lens-chip ${active ? 'is-active' : ''}`.trim(),
            title: lnDesc || lnName,
            onClick: () => {
              if (state.activeLensId === ln.lens_id) {
                state.activeLensId = '';
              } else {
                state.activeLensId = ln.lens_id;
                state.customCriteria = null;
                state.customCriteriaExplanation = '';
              }
              applyActiveLensOrCriteria();
            },
          },
          children
        )
      );
    }
    if (state.activeLensId || state.customCriteria) {
      row.appendChild(
        el('button', {
          type: 'button',
          className: 'btn-ghost btn-sm',
          text: tr('清除镜头', 'Clear Lens'),
          onClick: () => {
            state.activeLensId = '';
            state.customCriteria = null;
            state.customCriteriaExplanation = '';
            if ($('smartFilterInput')) $('smartFilterInput').value = '';
            applyActiveLensOrCriteria();
          },
        })
      );
    }
  }

  function renderSmartCriteriaStrip() {
    const strip = $('smartCriteriaStrip');
    if (!strip) return;
    clearEl(strip);
    const activeLens = state.activeLensId ? state.lenses.find((x) => x.lens_id === state.activeLensId) : null;
    const crit = activeLens ? activeLens.criteria : state.customCriteria;
    if (!crit) {
      strip.classList.add('is-hidden');
      return;
    }
    strip.classList.remove('is-hidden');
    const tags = [];
    if (activeLens) {
      tags.push(makePill(tr(`当前镜头：${I18N.lensLabel(activeLens)}`, `Active Lens: ${I18N.lensLabel(activeLens)}`), 'pill-accent'));
    } else if (state.customCriteriaExplanation) {
      tags.push(el('span', { className: 'meta-caption', text: state.customCriteriaExplanation }));
    }
    for (const kw of crit.include_keywords || []) {
      tags.push(makePill(tr(`包含: ${kw}`, `Include: ${kw}`), 'pill-accent'));
    }
    for (const ex of crit.exclude_keywords || []) {
      tags.push(makePill(tr(`排除: ${ex}`, `Exclude: ${ex}`), 'pill-warn'));
    }
    if (crit.tiers && crit.tiers.length) tags.push(makePill(tr(`优先级: ${crit.tiers.join('/')}`, `Priority: ${crit.tiers.join('/')}`), 'pill-p1'));
    if (Number(crit.min_score || 0) > 0) tags.push(makePill(tr(`评分 ≥ ${Number(crit.min_score).toFixed(1)}`, `Score ≥ ${Number(crit.min_score).toFixed(1)}`), 'pill-ok'));
    if (Number(crit.hours_ago || 0) > 0) tags.push(makePill(tr(`近 ${crit.hours_ago}h`, `Last ${crit.hours_ago}h`), ''));
    if (crit.unread_only) tags.push(makePill(tr('仅未读', 'Unread only'), ''));

    const actions = [];
    if (activeLens && !state.publicShowcase) {
      const lnName = I18N.lensLabel(activeLens);
      actions.push(
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-sm',
          text: activeLens.voice_auto_broadcast
            ? tr('取消手机自动播报绑定', 'Unbind Mobile Auto-Voice')
            : tr('设为手机自动播报规则', 'Bind to Mobile Auto-Voice'),
          onClick: async () => {
            try {
              await apiJson(`/api/lenses/${encodeURIComponent(activeLens.lens_id)}/voice`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ enabled: !activeLens.voice_auto_broadcast }),
              });
              showToast(activeLens.voice_auto_broadcast
                ? tr('已取消该镜头的自动语音播报', 'Disabled mobile auto-voice for this lens')
                : tr(`已将「${lnName}」设为手机自动播报规则`, `Bound "${lnName}" to mobile auto-voice`));
              await loadSavedLenses();
            } catch (err) {
              showToast(tr(`更新失败：${err.message}`, `Update failed: ${err.message}`));
            }
          },
        })
      );
      if (!activeLens.is_builtin) {
        actions.push(
          el('button', {
            type: 'button',
            className: 'btn-ghost btn-sm',
            text: tr('删除此自定义镜头', 'Delete Custom Lens'),
            onClick: async () => {
              await apiJson(`/api/lenses/${encodeURIComponent(activeLens.lens_id)}`, { method: 'DELETE' });
              state.activeLensId = '';
              showToast(tr('已删除自定义镜头', 'Deleted custom lens'));
              await loadSavedLenses();
              applyActiveLensOrCriteria();
            },
          })
        );
      }
    }
    strip.appendChild(el('div', { className: 'smart-criteria-tags' }, tags));
    if (actions.length) strip.appendChild(el('div', { className: 'panel-tools' }, actions));
  }

  /* ===================== WORKSPACE: ADAPTIVE SPATIAL INTELLIGENCE COCKPIT ===================== */

  const SPATIAL_QUICK_PRESETS = [
    { id: 'all', label: '今日焦点', labelEn: "Today's Focus", kind: 'hall', terms: [] },
    { id: 'p0', label: '仅 P0 紧急', labelEn: 'P0 Critical', kind: 'tier', tier: 'P0', terms: [] },
    { id: 'openai', label: 'OpenAI', labelEn: 'OpenAI', kind: 'entity', terms: ['openai', 'gpt', 'codex', 'sora', 'jalapeño', 'jalapeno', 'chatgpt'] },
    { id: 'claude', label: 'Claude', labelEn: 'Claude', kind: 'entity', terms: ['anthropic', 'claude', 'opus', 'sonnet', 'haiku'] },
    { id: 'google', label: 'Google', labelEn: 'Google', kind: 'entity', terms: ['google', 'deepmind', 'gemini', 'veo', 'gemma', 'antigravity'] },
    { id: 'deepseek', label: 'DeepSeek', labelEn: 'DeepSeek', kind: 'entity', terms: ['deepseek'] },
    { id: 'coding', label: 'AI 编程', labelEn: 'AI Coding', kind: 'entity', terms: ['coding', 'agent', 'harness', 'cursor', 'cline', 'openhands', 'codex', 'claude code', 'mcp', 'windsurf', 'aider', '编程'] },
    { id: 'video', label: 'AI 视频/图像', labelEn: 'Video & Image', kind: 'entity', terms: ['video', 'image', 'comfyui', 'sora', 'veo', 'flux', 'runway', 'kling', 'ltx', '视频', '图像', '生图', '生视频'] },
    { id: 'oss', label: '开源项目', labelEn: 'Open Source', kind: 'entity', terms: ['github', 'open source', 'open-source', 'release', '开源', '权重', 'apache', 'mit', 'vllm', 'sglang', 'ollama'] },
    { id: 'pricing', label: '价格与政策', labelEn: 'Pricing & Policy', kind: 'entity', terms: ['pricing', 'price', 'policy', 'regulation', 'api', '定价', '价格', '降价', '政策', '合规', '算力', '芯片'] },
  ];
  function spatialPresetLabel(p) {
    if (!p) return '';
    return isEn() ? (p.labelEn || p.label) : p.label;
  }

  const SPATIAL_COMPARE_PRESETS = [
    { a: 'Claude', b: 'Codex', label: 'Claude vs Codex' },
    { a: 'OpenAI', b: 'DeepSeek', label: 'OpenAI vs DeepSeek' },
    { a: 'Google', b: 'OpenAI', label: 'Google vs OpenAI' },
    { a: 'Cursor', b: 'OpenHands', label: 'Cursor vs OpenHands' },
  ];

  const SPATIAL_ENTITY_ALIASES = {
    openai: ['openai', 'gpt-4', 'gpt-5', 'gpt-6', 'codex', 'sora', 'chatgpt', 'jalapeno', 'jalapeño'],
    claude: ['claude', 'anthropic', 'opus', 'sonnet', 'haiku', 'claude code'],
    anthropic: ['anthropic', 'claude', 'opus', 'sonnet'],
    codex: ['codex', 'openai codex'],
    google: ['google', 'deepmind', 'gemini', 'veo', 'gemma'],
    gemini: ['gemini', 'deepmind'],
    deepseek: ['deepseek'],
    qwen: ['qwen', '通义', '千问'],
    cursor: ['cursor', 'anysphere'],
    openhands: ['openhands', 'all-hands'],
    cline: ['cline', 'roo'],
    sora: ['sora'],
    veo: ['veo'],
  };

  function spatialNodeSubjectHaystack(n) {
    // Strictly match against article subject/content fields (NOT why_it_matters profile boilerplate!)
    return [
      n.title || '',
      n.orig_title || '',
      n.summary_zh || '',
      n.source || '',
      (n.tags || []).join(' '),
      (n.facts_preview || []).join(' '),
    ].join(' ').toLowerCase();
  }

  function spatialNodeHaystack(n) {
    return `${spatialNodeSubjectHaystack(n)} ${String(n.topic_name || '').toLowerCase()}`;
  }

  function spatialDedupeByCluster(nodes) {
    const out = [];
    const seen = new Set();
    for (const n of nodes) {
      const ck = n.cluster_id || n.item_id;
      if (seen.has(ck)) continue;
      seen.add(ck);
      out.push(n);
    }
    return out;
  }

  function spatialNodeAgeHours(n) {
    const ts = Date.parse(n.published_at || n.collected_at || '');
    if (!Number.isFinite(ts)) return 0;
    return Math.max(0, (Date.now() - ts) / 3600000);
  }

  function spatialMatchesPreset(n, preset) {
    if (!preset || preset.id === 'all') return true;
    if (preset.kind === 'tier') return n.tier === preset.tier;
    const hay = spatialNodeSubjectHaystack(n);
    return (preset.terms || []).some((t) => hay.includes(t));
  }

  function spatialExpandEntityTerms(label) {
    const clean = String(label || '').trim().toLowerCase();
    if (!clean) return [];
    if (SPATIAL_ENTITY_ALIASES[clean]) return SPATIAL_ENTITY_ALIASES[clean];
    return clean.split(/[\s,/|]+/).filter((x) => x.length >= 2);
  }

  function spatialMatchesEntityQuery(n, entityLabel) {
    const terms = spatialExpandEntityTerms(entityLabel);
    if (!terms.length) return false;
    const hay = spatialNodeSubjectHaystack(n);
    return terms.some((t) => hay.includes(t));
  }

  function spatialExtractComparePair(raw) {
    const text = String(raw || '').trim();
    if (!text) return null;
    const patterns = [
      /(?:对比|比较|对照|compare)\s*([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24}?)\s*(?:和|与|跟|and|vs\.?|VS\.?|\/)\s*([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24})/i,
      /([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24}?)\s*(?:vs\.?|VS\.?|对比|对照)\s*([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24})/i,
    ];
    for (const pat of patterns) {
      const m = text.match(pat);
      if (!m) continue;
      const a = m[1].replace(/^(?:给我|帮我|请)?(?:看看|看下|看)?/, '').replace(/[ ，,。.;；?？!！]+$/g, '').trim();
      const b = m[2].replace(/(?:的区别|差异|对比|动态|情报|更新|新闻)?$/, '').replace(/[ ，,。.;；?？!！]+$/g, '').trim();
      if (a.length >= 2 && b.length >= 2 && a.toLowerCase() !== b.toLowerCase()) {
        return [a.slice(0, 24), b.slice(0, 24)];
      }
    }
    return null;
  }

  function spatialMatchesParsedCriteria(n, crit) {
    if (!crit) return true;
    if (Array.isArray(crit.tiers) && crit.tiers.length && !crit.tiers.includes(n.tier)) return false;
    if (Number(crit.min_score || 0) > 0 && Number(n.score || 0) < Number(crit.min_score)) return false;
    if (Number(crit.hours_ago || 0) > 0 && spatialNodeAgeHours(n) > Number(crit.hours_ago)) return false;
    if (crit.unread_only && n.is_read) return false;
    if (crit.analysis_mode && n.analysis_mode !== crit.analysis_mode) return false;
    if (Array.isArray(crit.sources) && crit.sources.length) {
      const sLow = String(n.source || '').toLowerCase();
      if (!crit.sources.some((s) => sLow.includes(String(s).toLowerCase()))) return false;
    }
    if (Array.isArray(crit.topics) && crit.topics.length) {
      const tagsLow = new Set([...(n.tags || []).map((t) => t.toLowerCase()), String(n.topic_id || '').toLowerCase()]);
      if (!crit.topics.some((t) => tagsLow.has(String(t).toLowerCase()))) return false;
    }
    const hay = spatialNodeHaystack(n);
    if (Array.isArray(crit.exclude_keywords) && crit.exclude_keywords.length) {
      if (crit.exclude_keywords.some((ex) => hay.includes(String(ex).toLowerCase()))) return false;
    }
    if (Array.isArray(crit.include_keywords) && crit.include_keywords.length) {
      if (!crit.include_keywords.some((kw) => hay.includes(String(kw).toLowerCase()))) return false;
    }
    return true;
  }

  function getSpatialFilteredEvents() {
    const rawNodes = (state.holoData && state.holoData.nodes) || [];
    const preset = SPATIAL_QUICK_PRESETS.find((p) => p.id === state.spatialChipId) || SPATIAL_QUICK_PRESETS[0];
    const filtered = rawNodes.filter((n) => {
      if (state.spatialHours > 0 && spatialNodeAgeHours(n) > state.spatialHours) return false;
      if (state.spatialChipId !== 'all' && !spatialMatchesPreset(n, preset)) return false;
      if (state.spatialParsedCriteria && !spatialMatchesParsedCriteria(n, state.spatialParsedCriteria)) return false;
      if (!state.spatialParsedCriteria && state.spatialQuery) {
        const toks = state.spatialQuery.toLowerCase().split(/[\s,，、]+/).filter((t) => t.length >= 2);
        if (toks.length) {
          const hay = spatialNodeHaystack(n);
          if (!toks.some((t) => hay.includes(t))) return false;
        }
      }
      return true;
    });
    return {
      rawMatched: filtered,
      events: spatialDedupeByCluster(filtered),
    };
  }

  function ensureHoloEngine() {
    if (state.holoEngine) return state.holoEngine;
    const host = $('holoCanvasHost');
    const cssView = $('spatialCss3dView');
    const cssCam = $('spatialViewport');
    const stageEl = $('spatialStage');
    if (!host || !cssView || !cssCam || !window.ARGUS_HOLO) return null;
    const engine = window.ARGUS_HOLO.mount(host, cssView, cssCam, stageEl, {
      onFallback: (reason) => {
        const notice = $('holoFallbackNotice');
        if (notice) {
          notice.className = 'inline-notice';
          notice.textContent = tr(
            `三维光栅背景已降级（${reason}），4D 时间轴与情报交互不受影响。`,
            `3D WebGL canvas fell back (${reason}); 4D timeline and intelligence controls remain active.`
          );
        }
      },
      onRestored: () => {
        const notice = $('holoFallbackNotice');
        if (notice) {
          notice.className = 'inline-notice is-hidden';
          notice.textContent = '';
        }
      },
      onMode3DChange: () => {
        if (state.workspace === 'holo' && state.holoData) {
          renderSpatialCockpit();
        }
      },
      onHoverNode: (nodeId, candidates) => {
        state.spatialHoveredId = nodeId || '';
        state.spatialHoveredCandidates = Array.isArray(candidates) ? candidates : [];
        scheduleSpatialHoverHudUpdate();
      },
      onClickNode: (nodeId) => {
        if (nodeId) {
          state.spatialSelectedId = nodeId;
          openSpatialInspect(nodeId);
        }
      },
      onProjectOverlay: (payload) => {
        renderSpatial4dOverlay(payload);
      },
    });
    if (engine) {
      engine.setMode(state.spatialMode, state.spatialFormation, state.spatial4DProjection);
      state.holoEngine = engine;
    }
    return engine;
  }

  /* ===================== 4D GLOBAL SPATIAL-TEMPORAL PANORAMA COMPUTE & UI ===================== */

  const SPATIAL_SLICE_WIDTH = 0.18;

  function spatialParseNodeTs(n, basis) {
    const raw = basis === 'collected' ? n.collected_at : n.published_at;
    const ms = raw ? Date.parse(raw) : NaN;
    if (Number.isFinite(ms)) return { ms, missing: false };
    return { ms: NaN, missing: true };
  }

  function spatialFormatShortTs(ms) {
    if (!Number.isFinite(ms)) return '--';
    const d = new Date(ms);
    const pad = (v) => String(v).padStart(2, '0');
    return `${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  }

  function spatialFormatDayLabel(ms) {
    if (!Number.isFinite(ms)) return '--';
    const d = new Date(ms);
    const pad = (v) => String(v).padStart(2, '0');
    return `${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  }

  function spatialBuild4DLayout() {
    const allNodes = (state.holoData && state.holoData.nodes) || [];
    const backendSectors = (state.holoData && state.holoData.sectors) || [];
    const backendLinks = (state.holoData && state.holoData.links) || [];
    const basis = state.spatialTimeBasis;
    const timeMode = state.spatialTimeMode;
    const cursor = Math.max(0, Math.min(1, state.spatialTimeCursor));
    const proj = state.spatial4DProjection;

    // 1. Determine active filter state (chips / sector click / search query / time window)
    const preset = SPATIAL_QUICK_PRESETS.find((p) => p.id === state.spatialChipId) || SPATIAL_QUICK_PRESETS[0];
    const hasFilter = (
      state.spatialChipId !== 'all' ||
      Boolean(state.spatialSectorFilterId) ||
      Boolean(state.spatialQuery) ||
      state.spatialHours > 0
    );

    const matchSet = new Set();
    for (const n of allNodes) {
      let ok = true;
      if (state.spatialHours > 0 && spatialNodeAgeHours(n) > state.spatialHours) ok = false;
      if (ok && state.spatialSectorFilterId && String(n.topic_id || '').toLowerCase() !== state.spatialSectorFilterId.toLowerCase()) ok = false;
      if (ok && state.spatialChipId !== 'all' && !spatialMatchesPreset(n, preset)) ok = false;
      if (ok && state.spatialParsedCriteria && !spatialMatchesParsedCriteria(n, state.spatialParsedCriteria)) ok = false;
      if (ok && !state.spatialParsedCriteria && state.spatialQuery) {
        const toks = state.spatialQuery.toLowerCase().split(/[\s,，、]+/).filter((t) => t.length >= 2);
        if (toks.length) {
          const hay = spatialNodeHaystack(n);
          if (!toks.some((t) => hay.includes(t))) ok = false;
        }
      }
      if (ok) matchSet.add(n.item_id);
    }

    // 2. Compute strict dual-basis time bounds (NEVER silently mix published_at & collected_at!)
    let minTs = Infinity;
    let maxTs = -Infinity;
    let missingTimeCount = 0;
    const parsedTsMap = new Map();
    for (const n of allNodes) {
      const p = spatialParseNodeTs(n, basis);
      parsedTsMap.set(n.item_id, p);
      if (p.missing) {
        missingTimeCount += 1;
      } else {
        if (p.ms < minTs) minTs = p.ms;
        if (p.ms > maxTs) maxTs = p.ms;
      }
    }
    if (!Number.isFinite(minTs) || !Number.isFinite(maxTs)) {
      minTs = Date.now() - 86400000;
      maxTs = Date.now();
    }
    if (maxTs <= minTs) maxTs = minTs + 3600000;

    // Piecewise non-linear 72h widened scale for published mode when span > 96h (Codex P0!)
    const totalSpanMs = maxTs - minTs;
    const usePiecewise72h = basis === 'published' && totalSpanMs > 96 * 3600 * 1000;
    const splitTs = usePiecewise72h ? (maxTs - 72 * 3600 * 1000) : minTs;

    function tsToNorm(ms) {
      if (!Number.isFinite(ms)) return 0.0;
      if (!usePiecewise72h) {
        return Math.max(0, Math.min(1, (ms - minTs) / totalSpanMs));
      }
      if (ms <= splitTs) {
        return Math.max(0, Math.min(0.38, ((ms - minTs) / Math.max(1, splitTs - minTs)) * 0.38));
      }
      return Math.max(0.38, Math.min(1, 0.38 + ((ms - splitTs) / Math.max(1, maxTs - splitTs)) * 0.62));
    }

    function normToTs(tn) {
      const u = Math.max(0, Math.min(1, tn));
      if (!usePiecewise72h) return minTs + u * totalSpanMs;
      if (u <= 0.38) return minTs + (u / 0.38) * Math.max(1, splitTs - minTs);
      return splitTs + ((u - 0.38) / 0.62) * Math.max(1, maxTs - splitTs);
    }

    // 3. Fixed 10-Sector Geometry: active sectors get min-angle + sqrt(count) weighting; ALL 5 blind spots explicitly preserved!
    const countsByTopic = new Map();
    for (const n of allNodes) {
      const tid = String(n.topic_id || 'general').toLowerCase();
      countsByTopic.set(tid, (countsByTopic.get(tid) || 0) + 1);
    }
    const activeSecDefs = [];
    const blindSecDefs = [];
    for (const s of backendSectors) {
      const tid = String(s.id || '').toLowerCase();
      const cnt = countsByTopic.get(tid) || 0;
      const fullName = topicDisplayName(tid, s.name || tid, false);
      const shortName = topicDisplayName(tid, s.short_name || s.name || tid, true);
      const entry = {
        id: tid,
        name: fullName,
        shortName: String(shortName || fullName).split(' / ')[0].slice(0, isEn() ? 24 : 12),
        weight: Number(s.weight || 1),
        count: cnt,
      };
      if (cnt > 0) activeSecDefs.push(entry);
      else blindSecDefs.push(entry);
    }
    if (!activeSecDefs.length) {
      const genName = tr('综合态势', 'General');
      activeSecDefs.push({ id: 'general', name: genName, shortName: genName, weight: 1, count: allNodes.length });
    }

    const blindArcRad = blindSecDefs.length ? 0.82 : 0; // ~47° dedicated arc for all zero-hit blind spots
    const availRad = Math.PI * 2 - blindArcRad;
    const minSecRad = Math.min(0.46, availRad / Math.max(1, activeSecDefs.length * 1.4));
    const remRad = Math.max(0.2, availRad - minSecRad * activeSecDefs.length);
    const sqrtSum = activeSecDefs.reduce((acc, s) => acc + Math.sqrt(s.count), 0) || 1;

    const radialSectors = [];
    let curA = -Math.PI * 0.72; // Start front-left so AI 行业 & 前沿大厂 sit prominently in foreground
    const secAngleMap = new Map();
    for (const s of activeSecDefs) {
      const span = minSecRad + (Math.sqrt(s.count) / sqrtSum) * remRad;
      const rec = {
        id: s.id,
        label: s.shortName,
        fullName: s.name,
        count: s.count,
        startAngle: curA,
        endAngle: curA + span,
        isBlindGroup: false,
      };
      radialSectors.push(rec);
      secAngleMap.set(s.id, rec);
      curA += span;
    }
    if (blindSecDefs.length) {
      radialSectors.push({
        id: '__blindspots__',
        label: tr(`0 命中盲区 (${blindSecDefs.length})`, `Blind Spots (${blindSecDefs.length})`),
        fullName: blindSecDefs.map((b) => b.name).join(' / '),
        count: 0,
        startAngle: curA,
        endAngle: curA + blindArcRad,
        isBlindGroup: true,
      });
    }

    // Prism Lanes (X axis = active domains + blind-spot lane on right; generous 26.4 width + crisp compact labels!)
    const laneCount = activeSecDefs.length + (blindSecDefs.length ? 1 : 0);
    const xTotal = 26.4;
    const laneW = xTotal / Math.max(1, laneCount);
    const prismLanes = [];
    const laneMap = new Map();
    const compactLaneLabel = (lbl) => lbl
      .replace('GitHub 开源项目', 'GitHub 开源')
      .replace('AI 视频和图像生成', '视频/图像');
    activeSecDefs.forEach((s, idx) => {
      const xEdge = -13.2 + idx * laneW;
      const ln = {
        id: s.id,
        label: s.shortName,
        shortLabel: compactLaneLabel(s.shortName),
        count: s.count,
        xEdge,
        xCenter: xEdge + laneW * 0.5,
        width: laneW,
        isBlindGroup: false,
      };
      prismLanes.push(ln);
      laneMap.set(s.id, ln);
    });
    if (blindSecDefs.length) {
      const idx = activeSecDefs.length;
      const xEdge = -13.2 + idx * laneW;
      const blindLbl = tr(`盲区 (${blindSecDefs.length})`, `Blind (${blindSecDefs.length})`);
      prismLanes.push({
        id: '__blindspots__',
        label: blindLbl,
        shortLabel: blindLbl,
        count: 0,
        xEdge,
        xCenter: xEdge + laneW * 0.5,
        width: laneW,
        isBlindGroup: true,
      });
    }

    // 4. Deterministic 3D coordinates + 4D visibility per item (Score altitude FIXED!)
    const RADIAL_INNER = 3.5;
    const RADIAL_OUTER = 11.4;
    const PRISM_Z_MIN = -10.2;
    const PRISM_Z_MAX = 7.4;
    const perSectorOrdinal = new Map();
    const items = [];
    const itemById = new Map();
    const sparkBuckets = new Array(24).fill(0);
    const sparkP0Buckets = new Array(24).fill(0);
    const visibleItems = [];
    const visibleDayCounts = new Map();
    const visibleSectorCounts = new Map();
    let visibleP0 = 0;
    let visibleP1 = 0;
    let visibleWavefrontCount = 0;

    // Sort deterministically by (topic, tNorm, item_id) so per-sector slot assignment never jitters
    const orderedNodes = [...allNodes].sort((a, b) => {
      const ta = String(a.topic_id || '');
      const tb = String(b.topic_id || '');
      if (ta !== tb) return ta.localeCompare(tb);
      const pa = parsedTsMap.get(a.item_id);
      const pb = parsedTsMap.get(b.item_id);
      const ma = pa && !pa.missing ? pa.ms : 0;
      const mb = pb && !pb.missing ? pb.ms : 0;
      if (ma !== mb) return ma - mb;
      return String(a.item_id).localeCompare(String(b.item_id));
    });

    const cursorTs = normToTs(cursor);
    const sliceMinTs = normToTs(Math.max(0, cursor - SPATIAL_SLICE_WIDTH));

    for (const n of orderedNodes) {
      const pTs = parsedTsMap.get(n.item_id) || { ms: NaN, missing: true };
      const tNorm = pTs.missing ? 0.0 : tsToNorm(pTs.ms);
      const bIdx = Math.min(23, Math.max(0, Math.floor(tNorm * 24)));
      if (!pTs.missing) {
        sparkBuckets[bIdx] += 1;
        if (n.tier === 'P0') sparkP0Buckets[bIdx] += 1;
      }

      // STRICT zero-future-leakage visibility boundary (no positive tolerance lookahead!)
      let visibleAtT = false;
      if (pTs.missing) {
        visibleAtT = cursor >= 0.999 && timeMode === 'cumulative';
      } else if (timeMode === 'slice') {
        visibleAtT = pTs.ms <= cursorTs && pTs.ms >= sliceMinTs;
      } else {
        visibleAtT = pTs.ms <= cursorTs;
      }
      const isWavefront = visibleAtT && !pTs.missing && cursor < 0.999 && (cursor - tNorm) <= 0.085 && (cursor - tNorm) >= 0;

      const tid = String(n.topic_id || '').toLowerCase();
      const secRec = secAngleMap.get(tid) || radialSectors[0];
      const laneRec = laneMap.get(tid) || prismLanes[0];
      const ord = perSectorOrdinal.get(secRec.id) || 0;
      perSectorOrdinal.set(secRec.id, ord + 1);

      // Golden-ratio lateral spread ONLY along angle (radial) or X (prism) — ZERO jitter on time dimension!
      const frac = ((ord * 0.618033988749895) + 0.13) % 1;
      const padA = Math.min(0.1, (secRec.endAngle - secRec.startAngle) * 0.11);
      const theta = secRec.startAngle + padA + frac * Math.max(0.05, (secRec.endAngle - secRec.startAngle) - padA * 2);
      const rPos = RADIAL_INNER + tNorm * (RADIAL_OUTER - RADIAL_INNER);

      let x = 0;
      let z = 0;
      if (proj === 'prism') {
        x = laneRec.xEdge + laneRec.width * (0.14 + frac * 0.72);
        z = PRISM_Z_MIN + tNorm * (PRISM_Z_MAX - PRISM_Z_MIN);
      } else {
        x = Math.sin(theta) * rPos;
        z = Math.cos(theta) * rPos;
      }

      // Score altitude is STRICTLY FIXED by real score (never distorted by arrival glow!)
      const scoreNum = Math.max(0, Math.min(10, Number(n.score || 0)));
      const pillarH = 0.48 + (scoreNum / 10) * 4.25;
      const matched = matchSet.has(n.item_id);

      const itemObj = {
        id: n.item_id,
        item_id: n.item_id,
        node: n,
        title: stripLeadingEmoji(isEn() ? (n.english_title || (!I18N.hasCjk(n.orig_title) && n.orig_title) || n.title || n.orig_title) : (n.title || n.orig_title)),
        source: stripLeadingEmoji(n.source || tr('未知信源', 'Unknown Source')),
        tier: n.tier || 'P2',
        score: scoreNum,
        topicId: secRec.id,
        topicName: secRec.label,
        tMs: pTs.ms,
        missingTime: pTs.missing,
        tNorm,
        visibleAtT,
        isWavefront,
        matched,
        x,
        z,
        pillarH,
      };
      items.push(itemObj);
      itemById.set(n.item_id, itemObj);

      if (visibleAtT) {
        visibleItems.push(itemObj);
        if (itemObj.tier === 'P0') visibleP0 += 1;
        else if (itemObj.tier === 'P1') visibleP1 += 1;
        if (isWavefront) visibleWavefrontCount += 1;
        visibleSectorCounts.set(secRec.id, (visibleSectorCounts.get(secRec.id) || 0) + 1);
        if (!pTs.missing) {
          const dayKey = basis === 'collected' ? spatialFormatShortTs(pTs.ms).slice(0, 8) + ':00' : spatialFormatDayLabel(pTs.ms);
          visibleDayCounts.set(dayKey, (visibleDayCounts.get(dayKey) || 0) + 1);
        }
      }
    }

    // Attach strictly current-moment visible counts to every sector & prism lane (zero future count leakage!)
    for (const s of radialSectors) {
      s.visibleCount = s.isBlindGroup ? 0 : (visibleSectorCounts.get(s.id) || 0);
    }
    for (const ln of prismLanes) {
      ln.visibleCount = ln.isBlindGroup ? 0 : (visibleSectorCounts.get(ln.id) || 0);
    }

    // 5. Honest 3-Tier Link Assembly (cluster + topic + optional entity co-occurrence timeline)
    const links = [];
    for (const lk of backendLinks) {
      links.push({
        source: lk.source,
        target: lk.target,
        kind: lk.kind === 'cluster' ? 'cluster' : 'topic',
        label: lk.label || '',
      });
    }
    if (hasFilter) {
      const matchedOrdered = items
        .filter((it) => it.matched && !it.missingTime)
        .sort((a, b) => a.tMs - b.tMs);
      const step = Math.max(1, Math.floor(matchedOrdered.length / 15));
      let prev = null;
      for (let i = 0; i < matchedOrdered.length; i += step) {
        const cur = matchedOrdered[i];
        if (prev && prev.id !== cur.id) {
          links.push({
            source: prev.id,
            target: cur.id,
            kind: 'entity_timeline',
            label: tr('同筛选实体时间序（共现轨迹，非因果）', 'Filtered entity timeline (co-occurrence, non-causal)'),
          });
        }
        prev = cur;
      }
    }

    // 6. Time axis ticks (honestly marking non-linear 72h widened boundary!)
    const timeTicks = usePiecewise72h
      ? [
          { tNorm: 0.0, label: spatialFormatDayLabel(minTs) },
          { tNorm: 0.38, label: `${spatialFormatDayLabel(splitTs)} ${tr('(近72h展宽)', '(72h expanded)')}` },
          { tNorm: 0.69, label: spatialFormatDayLabel(normToTs(0.69)) },
          { tNorm: 1.0, label: `${spatialFormatDayLabel(maxTs)} ${tr('今日', 'Today')}` },
        ]
      : [
          { tNorm: 0.0, label: spatialFormatShortTs(minTs) },
          { tNorm: 0.5, label: spatialFormatShortTs(normToTs(0.5)) },
          { tNorm: 1.0, label: `${spatialFormatShortTs(maxTs)} ${tr('最新', 'Latest')}` },
        ];

    // Summary answers for the 4 executive questions at current 4D cursor T (0 future leakage!)
    let topSector = { label: '--', count: 0, pct: 0 };
    for (const s of activeSecDefs) {
      const c = visibleSectorCounts.get(s.id) || 0;
      if (c > topSector.count) {
        topSector = {
          label: s.shortName,
          count: c,
          pct: visibleItems.length ? ((c / visibleItems.length) * 100).toFixed(1) : '0.0',
        };
      }
    }
    let peakDay = { label: '--', count: 0 };
    for (const [k, v] of visibleDayCounts.entries()) {
      if (v > peakDay.count) peakDay = { label: k, count: v };
    }

    return {
      projection: proj,
      basis,
      timeMode,
      timeCursor: cursor,
      cursorTs: normToTs(cursor),
      minTs,
      maxTs,
      usePiecewise72h,
      missingTimeCount,
      items,
      itemById,
      visibleItems,
      links,
      sectors: radialSectors,
      prismLanes,
      activeSectors: activeSecDefs,
      blindSectors: blindSecDefs,
      timeTicks,
      sparkBuckets,
      sparkP0Buckets,
      highlightFilterActive: hasFilter,
      selectedId: state.spatialSelectedId,
      stats: {
        totalCorpus: allNodes.length,
        visibleCount: visibleItems.length,
        matchedVisibleCount: visibleItems.filter((x) => x.matched).length,
        visibleP0,
        visibleP1,
        wavefrontCount: visibleWavefrontCount,
        topSector,
        peakDay,
      },
    };
  }

  function renderSpatial4dSummaryAndTimeline(pano) {
    const sumBar = $('spatial4dSummaryBar');
    const blindDrawer = $('spatialBlindspotDrawer');
    const phaseBadge = $('spatial4dPhaseBadge');
    const readout = $('spatial4dReadout');
    const ticksEl = $('spatial4dTicks');
    const sparkEl = $('spatial4dSparkline');
    const scrubber = $('spatial4dScrubber');
    const playBtn = $('spatial4dPlayBtn');
    const speedBtn = $('spatial4dSpeedBtn');

    if (sumBar && pano) {
      clearEl(sumBar);
      const st = pano.stats;
      const latestDayStr = spatialFormatDayLabel(pano.maxTs);
      const isIncompleteToday = st.peakDay.label === latestDayStr;
      const overviewHl = state.overview && state.overview.overall_synthesis && state.overview.overall_synthesis.headline;
      sumBar.appendChild(
        el('div', { className: 'spatial-4d-kpi-strip' }, [
          overviewHl
            ? el('span', { className: 'spatial-4d-kpi', text: overviewHl })
            : null,
          el('span', {
            className: 'spatial-4d-kpi',
            text: tr(
              `全域信号 ${st.visibleCount}/${st.totalCorpus} 条 · P0 ${st.visibleP0} · P1 ${st.visibleP1}`,
              `Signals ${st.visibleCount}/${st.totalCorpus} · P0 ${st.visibleP0} · P1 ${st.visibleP1}`
            ),
          }),
          el('span', {
            className: 'spatial-4d-kpi',
            text: tr(
              `最密板块：${st.topSector.label} ${st.topSector.count} 条 (${st.topSector.pct}%)`,
              `Densest: ${st.topSector.label} ${st.topSector.count} (${st.topSector.pct}%)`
            ),
          }),
          el('span', {
            className: 'spatial-4d-kpi',
            text: tr(
              `爆发峰值：${st.peakDay.label} (${st.peakDay.count} 条${isIncompleteToday ? ' · 实时累积中' : ''})`,
              `Peak: ${st.peakDay.label} (${st.peakDay.count}${isIncompleteToday ? ' · live' : ''})`
            ),
          }),
          pano.blindSectors.length
            ? el('button', {
                type: 'button',
                id: 'spatialBlindspotToggleBtn',
                className: `spatial-4d-blind-btn ${state.spatialBlindspotsOpen ? 'is-active' : ''}`.trim(),
                'aria-expanded': String(state.spatialBlindspotsOpen),
                text: tr(
                  `0 命中盲区 ${pano.blindSectors.length}/10 方向 ${state.spatialBlindspotsOpen ? '▲' : '▼'}`,
                  `Blind Spots ${pano.blindSectors.length}/10 ${state.spatialBlindspotsOpen ? '▲' : '▼'}`
                ),
                onClick: () => {
                  state.spatialBlindspotsOpen = !state.spatialBlindspotsOpen;
                  renderSpatial4dSummaryAndTimeline(state.spatialPanoCache);
                },
              })
            : el('span', { className: 'spatial-4d-kpi', text: tr('全部 10 个方向均有命中覆盖', 'All 10 directions have active hits') }),
        ])
      );
    }

    if (blindDrawer && pano) {
      clearEl(blindDrawer);
      const showDrawer = state.spatialBlindspotsOpen && pano.blindSectors.length > 0;
      blindDrawer.classList.toggle('is-hidden', !showDrawer);
      if (showDrawer) {
        blindDrawer.appendChild(
          el('div', { className: 'spatial-blind-list' }, [
            el('span', {
              className: 'spatial-wing-sub',
              text: tr(
                '以下画像方向在当前范围内 0 命中（非代表行业无事件，可前往 Hunter 扩源）：',
                '0 hits in current window for these profile directions (expand sources via Hunter):'
              ),
            }),
            ...pano.blindSectors.map((b) =>
              el('span', { className: 'sp-badge', text: tr(`${b.name} · 0 命中`, `${b.name} · 0 hits`) })
            ),
            el('button', {
              type: 'button',
              className: 'spatial-mini-btn',
              text: tr('去 Hunter 补盲扩源 →', 'Expand via Hunter →'),
              onClick: () => switchWorkspace('hunter'),
            }),
          ])
        );
      }
    }

    if (phaseBadge && pano) {
      const phaseSig = `${I18N.getLang()}|${pano.projection}|${pano.basis}|${pano.usePiecewise72h ? 1 : 0}|${pano.timeMode}`;
      if (phaseSig !== state.spatial4dPhaseSig) {
        state.spatial4dPhaseSig = phaseSig;
        clearEl(phaseBadge);
        const modeLbl = pano.projection === 'prism' ? tr('4D 时空棱镜', '4D Space-Time Prism') : tr('4D 全局星盘', '4D Global Astrolabe');
        const basisLbl = pano.basis === 'collected'
          ? tr('采集波次', 'Collected')
          : (pano.usePiecewise72h ? tr('发布演化 · 近72h展宽', 'Published · 72h Expanded') : tr('发布演化', 'Published'));
        const sliceLbl = pano.timeMode === 'slice' ? tr('切片窗口', 'Time Slice') : tr('累计 ≤T', 'Cumulative ≤T');
        phaseBadge.appendChild(el('div', { className: 'spatial-phase-title', text: `${modeLbl} · ${basisLbl} · ${sliceLbl}` }));
        phaseBadge.appendChild(
          el('div', { className: 'spatial-phase-legend' }, [
            el('span', { className: 'sp-dot-lbl is-p0', text: tr('P0 爆点 / 红弧=同事件簇', 'P0 Critical / Red arc = Cluster') }),
            el('span', { className: 'sp-dot-lbl is-p1', text: tr('P1 重点 / 琥珀弧=实体时序(非因果)', 'P1 Priority / Amber = Entity sequence') }),
            el('span', { className: 'sp-dot-lbl is-p2', text: tr('P2 常规', 'P2 Regular') }),
          ])
        );
      }
    }

    if (scrubber && pano) {
      const val = Math.round(pano.timeCursor * 1000);
      if (Number(scrubber.value) !== val) scrubber.value = String(val);
    }
    if (playBtn) {
      playBtn.textContent = state.spatialTimePlaying ? t('holo.tlPause') : t('holo.tlPlay');
      playBtn.setAttribute('aria-pressed', String(state.spatialTimePlaying));
    }
    if (speedBtn) {
      speedBtn.textContent = `${state.spatialTimeSpeed}×`;
    }
    if (readout && pano) {
      const curStr = pano.timeMode === 'slice'
        ? `${tr('[切片]', '[Slice]')} ${spatialFormatShortTs(pano.cursorTs)}`
        : (pano.timeCursor >= 0.996 ? t('holo.tlLatestReadout') : spatialFormatShortTs(pano.cursorTs));
      const missStr = pano.missingTimeCount > 0 ? tr(` · 无发布时间 ${pano.missingTimeCount}`, ` · Undated ${pano.missingTimeCount}`) : '';
      readout.textContent = tr(
        `${curStr} · 显现 ${pano.stats.visibleCount}/${pano.stats.totalCorpus}${missStr}`,
        `${curStr} · Showing ${pano.stats.visibleCount}/${pano.stats.totalCorpus}${missStr}`
      );
    }

    if (sparkEl && pano) {
      const sparkSig = `${pano.sparkBuckets.join(',')}|${pano.sparkP0Buckets.join(',')}`;
      const rebuildSpark = sparkSig !== state.spatial4dSparkSig || sparkEl.children.length !== pano.sparkBuckets.length;
      if (rebuildSpark) {
        state.spatial4dSparkSig = sparkSig;
        clearEl(sparkEl);
        const maxB = Math.max(1, ...pano.sparkBuckets);
        const frag = document.createDocumentFragment();
        pano.sparkBuckets.forEach((cnt, idx) => {
          const bNorm = (idx + 0.5) / pano.sparkBuckets.length;
          const active = pano.timeMode === 'slice'
            ? (bNorm <= pano.timeCursor + 0.02 && bNorm >= Math.max(0, pano.timeCursor - SPATIAL_SLICE_WIDTH))
            : (bNorm <= pano.timeCursor + 0.02);
          const hPct = cnt > 0 ? Math.max(14, Math.round((cnt / maxB) * 100)) : 6;
          const hasP0 = pano.sparkP0Buckets[idx] > 0;
          const bar = el('span', {
            className: `spatial-spark-bar ${active ? 'is-active' : ''} ${hasP0 ? 'has-p0' : ''}`.trim(),
          });
          bar.style.height = `${hPct}%`;
          frag.appendChild(bar);
        });
        sparkEl.appendChild(frag);
      } else {
        const bars = sparkEl.children;
        for (let idx = 0; idx < bars.length; idx++) {
          const bNorm = (idx + 0.5) / pano.sparkBuckets.length;
          const active = pano.timeMode === 'slice'
            ? (bNorm <= pano.timeCursor + 0.02 && bNorm >= Math.max(0, pano.timeCursor - SPATIAL_SLICE_WIDTH))
            : (bNorm <= pano.timeCursor + 0.02);
          bars[idx].classList.toggle('is-active', active);
        }
      }
    }

    if (ticksEl && pano) {
      const ticksSig = `${I18N.getLang()}|${pano.timeTicks.map((tk) => tk.label).join('|')}`;
      if (ticksSig !== state.spatial4dTicksSig) {
        state.spatial4dTicksSig = ticksSig;
        clearEl(ticksEl);
        const frag = document.createDocumentFragment();
        for (const tk of pano.timeTicks) {
          frag.appendChild(el('span', { className: 'spatial-4d-tick', text: tk.label }));
        }
        ticksEl.appendChild(frag);
      }
    }

    // Sync basis & timeMode buttons
    document.querySelectorAll('[data-4d-basis]').forEach((btn) => {
      const act = btn.dataset['4dBasis'] === state.spatialTimeBasis;
      btn.classList.toggle('is-active', act);
      btn.setAttribute('aria-pressed', String(act));
    });
    document.querySelectorAll('[data-4d-timemode]').forEach((btn) => {
      const act = btn.dataset['4dTimemode'] === state.spatialTimeMode;
      btn.classList.toggle('is-active', act);
      btn.setAttribute('aria-pressed', String(act));
    });
  }

  function isSpatialRailVisible() {
    return (
      state.workspace === 'holo' &&
      !state.holoTableMode &&
      state.spatialMode === 'panorama' &&
      !state.spatialRailCollapsed &&
      window.innerWidth >= 1280
    );
  }

  function renderSpatialIntelRail(forceList, focusOnly) {
    const rail = $('spatialIntelRail');
    const focusBox = $('spatialRailFocus');
    const listBox = $('spatialRailList');
    const countEl = $('spatialRailCount');
    const prioBtn = $('spatialRailPriorityBtn');
    const toggleBtn = $('spatialRailToggleBtn');
    const toggleLbl = $('spatialRailToggleLabel');
    const isPano = !state.holoTableMode && state.spatialMode === 'panorama';

    if (toggleBtn) {
      toggleBtn.classList.toggle('is-hidden', !isPano);
      toggleBtn.setAttribute('aria-expanded', String(!state.spatialRailCollapsed));
      if (toggleLbl) toggleLbl.textContent = state.spatialRailCollapsed ? t('holo.railExpand') : t('holo.railCollapse');
    }
    if (!rail) return;
    const showRail = isPano && !state.spatialRailCollapsed;
    rail.classList.toggle('is-hidden', !showRail);
    // Strict early-return when hidden (collapsed or <1280px): zero sorting / DOM work during 4D playback!
    if (!isSpatialRailVisible()) return;

    const pano = state.spatialPanoCache;
    if (!pano) return;

    if (prioBtn) {
      prioBtn.setAttribute('aria-pressed', String(state.spatialRailPriorityOnly));
      prioBtn.classList.toggle('is-accent', state.spatialRailPriorityOnly);
      prioBtn.textContent = state.spatialRailPriorityOnly ? t('holo.railShowAll') : t('holo.railPriorityOnly');
    }

    // Single pass: pick top visible spotlight without sorting twice, and sort visible queue once
    const visibleAll = pano.visibleItems || [];
    const tierRank = { P0: 0, P1: 1, P2: 2 };
    const rankCompare = (a, b) => {
      if (pano.highlightFilterActive && a.matched !== b.matched) return a.matched ? -1 : 1;
      const ra = tierRank[a.tier] ?? 3;
      const rb = tierRank[b.tier] ?? 3;
      if (ra !== rb) return ra - rb;
      if (Math.abs((b.score || 0) - (a.score || 0)) > 0.01) return (b.score || 0) - (a.score || 0);
      return (b.tMs || 0) - (a.tMs || 0);
    };

    const hovered = state.spatialHoveredId ? pano.itemById.get(state.spatialHoveredId) : null;
    let topSpotlight = null;
    if (!(hovered && hovered.visibleAtT)) {
      for (const it of visibleAll) {
        if (!topSpotlight || rankCompare(it, topSpotlight) < 0) topSpotlight = it;
      }
    }
    const focusItem = (hovered && hovered.visibleAtT) ? hovered : topSpotlight;

    // 1. Focus Preview Card — signature-guarded so 4D playback NEVER destroys focus/clicks on unchanged card!
    if (focusBox) {
      const isHovering = Boolean(focusItem && hovered && hovered.id === focusItem.id);
      const cands = isHovering
        ? (state.spatialHoveredCandidates || []).map((cid) => pano.itemById.get(cid)).filter((x) => x && x.visibleAtT)
        : [];
      const tsStr = focusItem ? (focusItem.missingTime ? tr('未标注发布时间', 'Undated') : spatialFormatShortTs(focusItem.tMs)) : '';
      const whyStr = (focusItem && focusItem.node && (itemDisplaySummary(focusItem.node, 220) || focusItem.node.why_it_matters)) || '';
      const focusSig = focusItem
        ? [
            I18N.getLang(),
            focusItem.id,
            isHovering ? 1 : 0,
            focusItem.tier,
            focusItem.score,
            focusItem.title,
            focusItem.topicName,
            focusItem.source,
            tsStr,
            whyStr,
            cands.slice(0, 4).map((c) => c.id).join(','),
          ].join('|')
        : `EMPTY|${I18N.getLang()}`;
      if (forceList || focusSig !== state.spatialRailFocusSig) {
        state.spatialRailFocusSig = focusSig;
        focusBox.scrollTop = 0;
        clearEl(focusBox);
        if (!focusItem) {
          focusBox.appendChild(el('span', { className: 'spatial-rail-focus-tag', text: tr('当前视野焦点', 'Current Focus') }));
          focusBox.appendChild(el('p', {
            className: 'spatial-wing-sub',
            text: tr(
              '当前时间片或筛选条件下暂无显现信号。拖动下方 4D 时间轴或清除筛选恢复全景。',
              'No signals visible in the current time slice or filter. Scrub the 4D timeline or clear filters.'
            ),
          }));
        } else {
          const tierCls = focusItem.tier === 'P0' ? 'is-p0' : (focusItem.tier === 'P1' ? 'is-p1' : 'is-p2');
          focusBox.appendChild(
            el('div', { className: 'spatial-card-head' }, [
              el('span', {
                className: 'spatial-rail-focus-tag',
                text: isHovering ? tr('悬停实时检视', 'Live Hover Inspect') : tr('当前视野头条', 'Top Signal in View'),
              }),
              el('span', { className: 'spatial-card-time', text: tsStr }),
            ])
          );
          focusBox.appendChild(
            el('div', { className: 'spatial-card-badges' }, [
              el('span', { className: `sp-badge ${tierCls}`, text: `${focusItem.tier} · ${focusItem.score.toFixed(1)}` }),
              el('span', { className: 'sp-badge', text: focusItem.topicName }),
            ])
          );
          focusBox.appendChild(el('h4', { className: 'spatial-hud-card-title', title: focusItem.title, text: focusItem.title }));
          const railReasons = renderMatchReasonsRow(
            focusItem.match_reasons || (focusItem.node && focusItem.node.match_reasons),
            'spatial-rail-reasons'
          );
          if (railReasons) focusBox.appendChild(railReasons);
          if (whyStr) {
            focusBox.appendChild(el('p', { className: 'spatial-hud-card-why', text: whyStr }));
          }
          focusBox.appendChild(el('div', { className: 'spatial-wing-sub', text: tr(`信源：${focusItem.source}`, `Source: ${focusItem.source}`) }));

          if (cands.length > 1) {
            focusBox.appendChild(
              el('div', { className: 'spatial-hud-cands' }, [
                el('span', { className: 'spatial-wing-sub', text: tr(`相邻 ${cands.length} 条：`, `${cands.length} nearby:`) }),
                ...cands.slice(0, 4).map((c) =>
                  el('button', {
                    type: 'button',
                    className: `spatial-mini-btn ${c.id === focusItem.id ? 'is-active' : ''}`.trim(),
                    text: `${c.tier} ${c.title.slice(0, 9)}…`,
                    onClick: () => openSpatialInspect(c.id),
                  })
                ),
              ])
            );
          }

          focusBox.appendChild(
            el('div', { className: 'spatial-hud-card-actions' }, [
              el('button', {
                type: 'button',
                className: 'spatial-mini-btn is-accent',
                text: tr('三翼解剖', 'Dissect'),
                onClick: () => openSpatialInspect(focusItem.id),
              }),
              !state.publicShowcase
                ? el('button', {
                    type: 'button',
                    className: 'spatial-mini-btn',
                    text: tr('语音播报', 'Speak'),
                    onClick: () => speakVoiceTarget({ item_id: focusItem.id }, true),
                  })
                : null,
              el('button', {
                type: 'button',
                className: 'spatial-mini-btn',
                text: tr('证据抽屉', 'Evidence'),
                onClick: (ev) => openEvidenceDrawer(focusItem.id, ev.currentTarget),
              }),
            ])
          );

          if (!state.publicShowcase) {
            focusBox.appendChild(
              el('div', { className: 'spatial-rail-triage' }, [
                el('button', {
                  type: 'button',
                  className: 'spatial-mini-btn',
                  text: tr('👍 有用', '👍 Useful'),
                  onClick: () => submitFeedback(focusItem.id, 'saved'),
                }),
                el('button', {
                  type: 'button',
                  className: 'spatial-mini-btn',
                  text: tr('👎 少看', '👎 Less'),
                  onClick: () => submitFeedback(focusItem.id, 'not_interested'),
                }),
                el('button', {
                  type: 'button',
                  className: 'spatial-mini-btn',
                  text: tr('🔇 静音源', '🔇 Mute src'),
                  onClick: () => muteSourceAction(focusItem.source, true),
                }),
                el('button', {
                  type: 'button',
                  className: 'spatial-mini-btn',
                  text: tr('🚫 屏蔽词', '🚫 Mute kw'),
                  onClick: (ev) => openMuteKeywordModal({ chinese_title: focusItem.title, title: focusItem.title }, ev.currentTarget),
                }),
              ])
            );
          }
        }
      }
    }

    // 2. Synchronized Visible Signal Queue (skipped on hover-only updates; throttled during 4D playback/scrubbing!)
    if (focusOnly && !forceList) return;
    if (!listBox) return;
    if (!forceList && (state.spatialTimePlaying || state.spatialScrubbing)) {
      const nowMs = performance.now();
      const waitMs = 120 - (nowMs - state.spatialRailListLastPaintMs);
      if (waitMs > 0) {
        if (!state.spatialRailListPendingTimer) {
          state.spatialRailListPendingTimer = setTimeout(() => {
            state.spatialRailListPendingTimer = 0;
            renderSpatialIntelRail(false, false);
          }, waitMs);
        }
        return;
      }
    }
    if (state.spatialRailListPendingTimer) {
      clearTimeout(state.spatialRailListPendingTimer);
      state.spatialRailListPendingTimer = 0;
    }
    let items = visibleAll;
    if (pano.highlightFilterActive || state.spatialRailPriorityOnly) {
      items = visibleAll.filter((x) => {
        if (pano.highlightFilterActive && !x.matched) return false;
        if (state.spatialRailPriorityOnly && x.tier !== 'P0' && x.tier !== 'P1') return false;
        return true;
      });
    }
    const fastKey = [
      I18N.getLang(),
      state.spatialRailPriorityOnly ? 1 : 0,
      pano.highlightFilterActive ? 1 : 0,
      state.spatialChipId,
      state.spatialSectorFilterId,
      state.spatialHours,
      state.spatialQuery,
      state.spatialTimeBasis,
      state.spatialTimeMode,
      items.length,
      pano.timeCursor >= 0.996 ? 'L' : Math.round(pano.timeCursor * 200),
    ].join('|');
    if (!forceList && fastKey === state.spatialRailFastKey) {
      syncSpatialHoverActiveClasses();
      return;
    }
    state.spatialRailFastKey = fastKey;

    const sorted = items.slice().sort(rankCompare);
    if (countEl) {
      const nextCountText = tr(`显现 ${sorted.length} 条`, `${sorted.length} visible`);
      if (countEl.textContent !== nextCountText) countEl.textContent = nextCountText;
    }
    const topSlice = sorted.slice(0, 60);
    const sig = `${I18N.getLang()}|${sorted.length}|${topSlice.map((x) => x.id).join(',')}`;
    if (forceList || sig !== state.spatialRailListSig) {
      state.spatialRailListLastPaintMs = performance.now();
      const prevFocusedId = (document.activeElement && listBox.contains(document.activeElement) && document.activeElement.dataset)
        ? (document.activeElement.dataset.railId || '')
        : '';
      const prevScrollTop = listBox.scrollTop;
      state.spatialRailListSig = sig;
      state.spatialRailRowById.clear();
      state.spatialRailActiveRowEl = null;
      clearEl(listBox);
      if (!topSlice.length) {
        listBox.appendChild(el('p', { className: 'empty-hint', text: tr('当前筛选或时间片内暂无匹配信号。', 'No matching signals in this slice or filter.') }));
      } else {
        const frag = document.createDocumentFragment();
        let restoreEl = null;
        for (const it of topSlice) {
          const tierCls = it.tier === 'P0' ? 'is-p0' : (it.tier === 'P1' ? 'is-p1' : 'is-p2');
          const tsStr = it.missingTime ? '--' : spatialFormatShortTs(it.tMs);
          const isAct = state.spatialHoveredId === it.id;
          const row = el(
            'button',
            {
              type: 'button',
              className: `spatial-rail-row ${isAct ? 'is-active' : ''}`.trim(),
              dataset: { railId: it.id },
              onMouseenter: () => {
                if (performance.now() < state.spatialRailScrollingUntil) return;
                if (state.holoEngine) state.holoEngine.setHoveredNode(it.id);
              },
              onFocus: () => {
                if (state.holoEngine) state.holoEngine.setHoveredNode(it.id);
              },
              onClick: () => openSpatialInspect(it.id),
            },
            [
              el('div', { className: 'spatial-rail-row-top' }, [
                el('div', { className: 'spatial-card-badges' }, [
                  el('span', { className: `sp-badge ${tierCls}`, text: `${it.tier} · ${it.score.toFixed(1)}` }),
                  el('span', { className: 'sp-badge', text: it.topicName }),
                ]),
                el('span', { className: 'spatial-card-time', text: tsStr }),
              ]),
              el('span', { className: 'spatial-rail-row-title', text: it.title }),
              el('div', { className: 'spatial-rail-row-meta' }, [
                el('span', { className: 'spatial-rail-row-source', text: it.source }),
              ]),
            ]
          );
          if (isAct) {
            row.setAttribute('aria-current', 'true');
            state.spatialRailActiveRowEl = row;
          }
          state.spatialRailRowById.set(it.id, row);
          if (prevFocusedId && it.id === prevFocusedId) restoreEl = row;
          frag.appendChild(row);
        }
        listBox.appendChild(frag);
        if (prevScrollTop > 0 && !forceList) {
          listBox.scrollTop = Math.min(prevScrollTop, Math.max(0, listBox.scrollHeight - listBox.clientHeight));
        }
        if (restoreEl) restoreEl.focus({ preventScroll: true });
      }
    }
  }

  function syncSpatialHoverActiveClasses() {
    const activeId = state.spatialHoveredId || '';
    const nextRow = activeId ? (state.spatialRailRowById.get(activeId) || null) : null;
    if (state.spatialRailActiveRowEl && state.spatialRailActiveRowEl !== nextRow) {
      state.spatialRailActiveRowEl.classList.remove('is-active');
      state.spatialRailActiveRowEl.removeAttribute('aria-current');
    }
    if (nextRow && nextRow !== state.spatialRailActiveRowEl) {
      nextRow.classList.add('is-active');
      nextRow.setAttribute('aria-current', 'true');
    }
    state.spatialRailActiveRowEl = nextRow;

    const calloutLayer = $('spatialCalloutsLayer');
    let nextPin = null;
    if (calloutLayer && activeId) {
      for (const child of calloutLayer.children) {
        if (child.dataset && child.dataset.pinId === activeId) {
          nextPin = child;
          break;
        }
      }
    }
    if (state.spatialPinActiveEl && state.spatialPinActiveEl !== nextPin) {
      state.spatialPinActiveEl.classList.remove('is-hovered');
    }
    if (nextPin && nextPin !== state.spatialPinActiveEl) {
      nextPin.classList.add('is-hovered');
    }
    state.spatialPinActiveEl = nextPin;
  }

  const SPATIAL_HOVER_THROTTLE_MS = 55;

  function scheduleSpatialHoverHudUpdate() {
    syncSpatialHoverActiveClasses();
    const now = performance.now();
    const elapsed = now - state.spatialLastFocusPaintMs;
    const flush = () => {
      state.spatialHoverSyncTimer = 0;
      if (state.spatialHoverSyncRaf) return;
      state.spatialHoverSyncRaf = requestAnimationFrame(() => {
        state.spatialHoverSyncRaf = 0;
        state.spatialLastFocusPaintMs = performance.now();
        renderSpatial4dHoverHud(true);
      });
    };
    if (elapsed >= SPATIAL_HOVER_THROTTLE_MS) {
      if (state.spatialHoverSyncTimer) {
        clearTimeout(state.spatialHoverSyncTimer);
        state.spatialHoverSyncTimer = 0;
      }
      flush();
    } else if (!state.spatialHoverSyncTimer) {
      state.spatialHoverSyncTimer = setTimeout(flush, Math.max(12, SPATIAL_HOVER_THROTTLE_MS - elapsed));
    }
  }

  function renderSpatial4dHoverHud(focusOnly) {
    renderSpatialIntelRail(false, Boolean(focusOnly));
    const hud = $('spatial4dHoverHud');
    const pano = state.spatialPanoCache;
    if (!hud) return;
    const activeId = state.spatialHoveredId || '';
    const item = pano && activeId ? pano.itemById.get(activeId) : null;
    if (isSpatialRailVisible() || !item || !item.visibleAtT || state.spatialMode !== 'panorama') {
      if (!hud.classList.contains('is-hidden')) hud.classList.add('is-hidden');
      if (hud.firstChild) clearEl(hud);
      return;
    }
    clearEl(hud);
    hud.classList.remove('is-hidden');
    const n = item.node;
    const tierCls = item.tier === 'P0' ? 'is-p0' : (item.tier === 'P1' ? 'is-p1' : 'is-p2');
    const tsStr = item.missingTime ? tr('未标注发布时间', 'Undated') : spatialFormatShortTs(item.tMs);

    hud.appendChild(
      el('div', { className: 'spatial-card-head' }, [
        el('div', { className: 'spatial-card-badges' }, [
          el('span', { className: `sp-badge ${tierCls}`, text: `${item.tier} · ${item.score.toFixed(1)}` }),
          el('span', { className: 'sp-badge', text: item.topicName }),
        ]),
        el('span', { className: 'spatial-card-time', text: tsStr }),
      ])
    );
    hud.appendChild(el('h4', { className: 'spatial-hud-card-title', text: item.title }));
    const whyHud = itemDisplaySummary(n, 220) || n.why_it_matters;
    if (whyHud) {
      hud.appendChild(el('p', { className: 'spatial-hud-card-why', text: whyHud }));
    }
    hud.appendChild(el('div', { className: 'spatial-wing-sub', text: tr(`信源：${item.source}`, `Source: ${item.source}`) }));

    // Dense-cluster candidate switcher (Codex P1: zero unreachable buried pillars!)
    const cands = (state.spatialHoveredCandidates || [])
      .map((cid) => pano.itemById.get(cid))
      .filter((x) => x && x.visibleAtT);
    if (cands.length > 1) {
      hud.appendChild(
        el('div', { className: 'spatial-hud-cands' }, [
          el('span', { className: 'spatial-wing-sub', text: tr(`同区域相邻 ${cands.length} 条：`, `${cands.length} nearby in zone:`) }),
          ...cands.slice(0, 4).map((c) =>
            el('button', {
              type: 'button',
              className: `spatial-mini-btn ${c.id === item.id ? 'is-active' : ''}`.trim(),
              text: `${c.tier} ${c.title.slice(0, 10)}…`,
              onClick: () => openSpatialInspect(c.id),
            })
          ),
        ])
      );
    }

    hud.appendChild(
      el('div', { className: 'spatial-hud-card-actions' }, [
        el('button', {
          type: 'button',
          className: 'spatial-mini-btn is-accent',
          text: tr('三翼解剖', 'Dissect'),
          onClick: () => openSpatialInspect(item.id),
        }),
        !state.publicShowcase
          ? el('button', {
              type: 'button',
              className: 'spatial-mini-btn',
              text: tr('语音播报', 'Speak'),
              onClick: () => speakVoiceTarget({ item_id: item.id }, true),
            })
          : null,
      ])
    );
  }

  function renderSpatial4dOverlay(payload) {
    const svg = $('spatialLeaderSvg');
    const wpLayer = $('spatialWaypointsLayer');
    const calloutLayer = $('spatialCalloutsLayer');
    const pano = state.spatialPanoCache;
    if (!svg || !wpLayer || !calloutLayer) return;

    if (!payload || !pano || state.spatialMode !== 'panorama') {
      clearEl(svg);
      clearEl(wpLayer);
      clearEl(calloutLayer);
      return;
    }

    const W = payload.width || 1200;
    const H = payload.height || 420;
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);

    const hudCard = $('spatial4dHoverHud');
    const hudOpen = hudCard && !hudCard.classList.contains('is-hidden');
    const placedBoxes = [
      { x1: 6, y1: 6, x2: 432, y2: 62 }, // Top-left minimal 4D telemetry legend exclusion
      { x1: 6, y1: H - 54, x2: W - 6, y2: H - 2 }, // Bottom frosted gimbal dock exclusion
    ];
    if (hudOpen) {
      placedBoxes.push({ x1: W - 336, y1: 6, x2: W - 6, y2: 264 }); // Top-right Hover HUD exclusion
    }

    // 1. Keyed DOM Reconciliation for Floor Sector & Time-Tick Waypoints (ZERO DOM detach churn!)
    const existingWps = new Map();
    for (const child of Array.from(wpLayer.children)) {
      if (child.dataset && child.dataset.wpKey) existingWps.set(child.dataset.wpKey, child);
    }
    const activeWpKeys = new Set();

    const placedWpBoxes = [];
    for (const wp of payload.waypoints || []) {
      if (wp.sx < 24 || wp.sx > W - 24 || wp.sy < 26 || wp.sy > H - 52) continue;
      const wpKey = wp.isTimeTick ? `tick:${wp.id}` : `sec:${wp.id}`;
      activeWpKeys.add(wpKey);
      const labelText = wp.isTimeTick ? wp.label : (wp.isBlindGroup ? wp.label : `${wp.label} · ${wp.count}`);
      const estW = Math.max(76, Math.min(184, labelText.length * 10 + 26));
      const estH = 24;

      // Deterministic 2D AABB collision nudge so waypoints NEVER graze each other!
      let wx = wp.sx;
      let wy = wp.sy;
      for (let pass = 0; pass < 4; pass++) {
        let nudged = false;
        for (const pb of placedWpBoxes) {
          const ox = Math.min(wx + estW * 0.5, pb.x2) - Math.max(wx - estW * 0.5, pb.x1);
          const oy = Math.min(wy + estH * 0.5, pb.y2) - Math.max(wy - estH * 0.5, pb.y1);
          if (ox > -4 && oy > -4) {
            if (oy <= ox) {
              wy += (wy >= (pb.y1 + pb.y2) * 0.5 ? (oy + 6) : -(oy + 6));
            } else {
              wx += (wx >= (pb.x1 + pb.x2) * 0.5 ? (ox + 6) : -(ox + 6));
            }
            wy = Math.max(24, Math.min(H - 54, wy));
            wx = Math.max(estW * 0.5 + 8, Math.min(W - estW * 0.5 - 8, wx));
            nudged = true;
          }
        }
        if (!nudged) break;
      }
      const wpBox = {
        x1: wx - estW * 0.5,
        y1: wy - estH * 0.5,
        x2: wx + estW * 0.5,
        y2: wy + estH * 0.5,
      };
      placedWpBoxes.push(wpBox);
      placedBoxes.push(wpBox);

      let node = existingWps.get(wpKey);
      if (wp.isTimeTick) {
        if (!node) {
          node = el('span', { className: 'spatial-4d-wp-tick', dataset: { wpKey } });
          wpLayer.appendChild(node);
        }
        if (node.textContent !== labelText) node.textContent = labelText;
        node.style.transform = `translate(${wx.toFixed(1)}px, ${wy.toFixed(1)}px) translate(-50%, -50%)`;
        continue;
      }

      const isAct = state.spatialSectorFilterId && state.spatialSectorFilterId === wp.id;
      const cls = `spatial-4d-waypoint ${wp.isBlindGroup ? 'is-blind' : ''} ${isAct ? 'is-active' : ''}`.trim();
      if (!node) {
        node = el('button', {
          type: 'button',
          className: cls,
          dataset: { wpKey, wpId: wp.id, isBlind: wp.isBlindGroup ? '1' : '0' },
          onClick: (ev) => {
            const b = ev.currentTarget;
            if (b.dataset.isBlind === '1') {
              state.spatialBlindspotsOpen = !state.spatialBlindspotsOpen;
              renderSpatial4dSummaryAndTimeline(state.spatialPanoCache);
              return;
            }
            const id = b.dataset.wpId || '';
            state.spatialSectorFilterId = state.spatialSectorFilterId === id ? '' : id;
            renderSpatialCockpit();
          },
        });
        wpLayer.appendChild(node);
      }
      if (node.className !== cls) node.className = cls;
      if (node.textContent !== labelText) node.textContent = labelText;
      node.style.transform = `translate(${wx.toFixed(1)}px, ${wy.toFixed(1)}px) translate(-50%, -50%)`;
    }
    for (const [k, node] of existingWps.entries()) {
      if (!activeWpKeys.has(k)) node.remove();
    }

    // 2. Anti-Jitter, Zero-Overlap, Architectural Wing-Flanked Top-N Callouts + 45° Elbow Leaders!
    const existingPins = new Map();
    for (const child of Array.from(calloutLayer.children)) {
      if (child.dataset && child.dataset.pinId) existingPins.set(child.dataset.pinId, child);
    }
    const activePinIds = new Set();

    const tierRank = { P0: 0, P1: 1, P2: 2 };
    const candidates = (payload.beacons || [])
      .filter((b) => b.sx >= 30 && b.sx <= W - 30 && b.sy >= 36 && b.sy <= H - 58)
      .sort((a, b) => {
        if (a.matched !== b.matched) return a.matched ? -1 : 1;
        const ra = tierRank[a.tier] ?? 3;
        const rb = tierRank[b.tier] ?? 3;
        if (ra !== rb) return ra - rb;
        if (Math.abs(b.score - a.score) > 0.01) return b.score - a.score;
        return String(a.id).localeCompare(String(b.id));
      })
      .slice(0, 14);

    const PIN_W = 206;
    const PIN_H = 28;
    const MAX_PINS = (W >= 1500 && H >= 740) ? 7 : ((W >= 1120 && H >= 580) ? 6 : (W < 1040 ? 3 : 4));
    let shown = 0;

    function overlapsAny(box) {
      if (box.x1 < 12 || box.x2 > W - 12 || box.y1 < 12 || box.y2 > H - 56) return true;
      for (const o of placedBoxes) {
        if (box.x1 < o.x2 + 8 && box.x2 + 8 > o.x1 && box.y1 < o.y2 + 8 && box.y2 + 8 > o.y1) {
          return true;
        }
      }
      return false;
    }

    const svgNS = 'http://www.w3.org/2000/svg';
    const existingLeaders = new Map();
    for (const child of Array.from(svg.children)) {
      const lid = child.getAttribute && child.getAttribute('data-leader-id');
      if (lid) existingLeaders.set(lid, child);
      else child.remove();
    }

    const stageMidX = W * 0.5;
    const MIDLINE_HYSTERESIS_PX = 48;
    for (const b of candidates) {
      if (shown >= MAX_PINS) break;
      const item = pano.itemById.get(b.id);
      if (!item) continue;

      // Push callouts gracefully outward toward the clean flanking wings with ±48px midline hysteresis!
      const prevRec = state.spatialPinOffsets.get(b.id);
      let dirX = b.sx >= stageMidX ? 1 : -1;
      if (prevRec && typeof prevRec === 'object' && (prevRec.side === 1 || prevRec.side === -1)) {
        if (Math.abs(b.sx - stageMidX) < MIDLINE_HYSTERESIS_PX) {
          dirX = prevRec.side;
        }
      }
      const offsets = [
        [dirX * 176, -24],
        [dirX * 204, 10],
        [dirX * 148, -50],
        [dirX * 184, 42],
        [dirX * 124, -18],
        [-dirX * 172, -26],
        [0, -44],
      ];
      const rawPrevIdx = prevRec && typeof prevRec === 'object' ? prevRec.idx : (Number.isFinite(prevRec) ? prevRec : 0);
      const prevIdx = ((rawPrevIdx % offsets.length) + offsets.length) % offsets.length;
      const tryOrder = [prevIdx, ...offsets.map((_, i) => i).filter((i) => i !== prevIdx)];
      let chosenBox = null;
      let chosenIdx = prevIdx;

      for (const oi of tryOrder) {
        const [ox, oy] = offsets[oi];
        const cx = b.sx + ox;
        const cy = b.sy + oy;
        const box = {
          x1: cx - PIN_W * 0.5,
          y1: cy - PIN_H * 0.5,
          x2: cx + PIN_W * 0.5,
          y2: cy + PIN_H * 0.5,
          cx,
          cy,
        };
        if (!overlapsAny(box)) {
          chosenBox = box;
          chosenIdx = oi;
          break;
        }
      }
      if (!chosenBox) continue;

      const resolvedSide = chosenBox.cx >= b.sx ? 1 : -1;
      state.spatialPinOffsets.set(b.id, { side: resolvedSide, idx: chosenIdx });
      placedBoxes.push(chosenBox);
      activePinIds.add(item.id);
      shown += 1;

      const strokeCol = b.tier === 'P0'
        ? 'rgba(255, 108, 136, 0.78)'
        : (b.tier === 'P1' ? 'rgba(235, 190, 112, 0.72)' : 'rgba(125, 211, 252, 0.62)');
      const solidCol = b.tier === 'P0' ? '#ff6b86' : (b.tier === 'P1' ? '#e5b769' : '#7dd3fc');

      const attachX = chosenBox.cx >= b.sx ? chosenBox.x1 : chosenBox.x2;
      const attachY = chosenBox.cy;
      const dxSpan = attachX - b.sx;
      const dySpan = attachY - b.sy;
      // True 45° architectural chamfer elbow (|dx| === |dy| when horizontal span permits)
      const diag = Math.min(Math.abs(dxSpan), Math.abs(dySpan));
      const elbowX = b.sx + (dxSpan >= 0 ? diag : -diag);
      const elbowY = b.sy + (dySpan >= 0 ? diag : -diag);

      // Keyed SVG <g> reuse (ZERO per-frame SVG node allocation or GC churn!)
      let g = existingLeaders.get(item.id);
      if (!g) {
        g = document.createElementNS(svgNS, 'g');
        g.setAttribute('data-leader-id', item.id);
        const poly = document.createElementNS(svgNS, 'polyline');
        poly.setAttribute('fill', 'none');
        poly.setAttribute('stroke-width', '1.1');
        poly.setAttribute('stroke-linejoin', 'round');
        const ring = document.createElementNS(svgNS, 'circle');
        ring.setAttribute('r', '5.2');
        ring.setAttribute('fill', 'none');
        ring.setAttribute('stroke-opacity', '0.42');
        ring.setAttribute('stroke-width', '1');
        const dot = document.createElementNS(svgNS, 'circle');
        dot.setAttribute('r', '2.3');
        const term = document.createElementNS(svgNS, 'circle');
        term.setAttribute('r', '1.8');
        g.appendChild(poly);
        g.appendChild(ring);
        g.appendChild(dot);
        g.appendChild(term);
        svg.appendChild(g);
      }
      const [poly, ring, dot, term] = g.children;
      const sxStr = b.sx.toFixed(1);
      const syStr = b.sy.toFixed(1);
      const axStr = attachX.toFixed(1);
      const ayStr = attachY.toFixed(1);
      poly.setAttribute('points', `${sxStr},${syStr} ${elbowX.toFixed(1)},${elbowY.toFixed(1)} ${axStr},${ayStr}`);
      poly.setAttribute('stroke', strokeCol);
      ring.setAttribute('cx', sxStr);
      ring.setAttribute('cy', syStr);
      ring.setAttribute('stroke', solidCol);
      dot.setAttribute('cx', sxStr);
      dot.setAttribute('cy', syStr);
      dot.setAttribute('fill', solidCol);
      term.setAttribute('cx', axStr);
      term.setAttribute('cy', ayStr);
      term.setAttribute('fill', solidCol);

      const shortTitle = item.title.length > 13 ? `${item.title.slice(0, 13)}…` : item.title;
      const isHoveredPin = state.spatialHoveredId === b.id;
      const pinCls = `spatial-4d-pin ${b.tier === 'P0' ? 'is-p0' : (b.tier === 'P1' ? 'is-p1' : 'is-p2')} ${isHoveredPin ? 'is-hovered' : ''}`.trim();
      let pinBtn = existingPins.get(item.id);
      if (!pinBtn) {
        pinBtn = el(
          'button',
          {
            type: 'button',
            className: pinCls,
            title: `${item.tier} ${item.score.toFixed(1)} · ${item.title}`,
            dataset: { pinId: item.id },
            onClick: (ev) => openSpatialInspect(ev.currentTarget.dataset.pinId),
            onMouseenter: (ev) => state.holoEngine && state.holoEngine.setHoveredNode(ev.currentTarget.dataset.pinId),
          },
          [
            el('span', { className: 'spatial-4d-pin-dot', 'aria-hidden': 'true' }),
            el('span', { className: 'spatial-4d-pin-score', text: `${item.tier} ${item.score.toFixed(1)}` }),
            el('span', { className: 'spatial-4d-pin-text', text: shortTitle }),
          ]
        );
        pinBtn.style.width = `${PIN_W}px`;
        calloutLayer.appendChild(pinBtn);
      } else {
        if (pinBtn.className !== pinCls) pinBtn.className = pinCls;
      }
      if (isHoveredPin) state.spatialPinActiveEl = pinBtn;
      pinBtn.style.transform = `translate(${chosenBox.x1.toFixed(1)}px, ${chosenBox.y1.toFixed(1)}px)`;
    }
    for (const [id, node] of existingPins.entries()) {
      if (!activePinIds.has(id)) {
        if (node === state.spatialPinActiveEl) state.spatialPinActiveEl = null;
        node.remove();
      }
    }
    for (const [id, gNode] of existingLeaders.entries()) {
      if (!activePinIds.has(id)) gNode.remove();
    }
  }

  function stopSpatial4dPlayback() {
    const wasPlaying = state.spatialTimePlaying;
    state.spatialTimePlaying = false;
    if (state.spatialPlayRaf) {
      cancelAnimationFrame(state.spatialPlayRaf);
      state.spatialPlayRaf = 0;
    }
    const playBtn = $('spatial4dPlayBtn');
    if (playBtn) {
      playBtn.textContent = t('holo.tlPlay');
      playBtn.setAttribute('aria-pressed', 'false');
    }
    if (wasPlaying && state.spatialPanoCache && state.spatialMode === 'panorama') {
      renderSpatialIntelRail(false, false);
    }
  }

  function startSpatial4dPlayback() {
    if (state.spatialMode !== 'panorama') return;
    if (state.spatialTimeCursor >= 0.99) {
      state.spatialTimeCursor = 0.01;
    }
    state.spatialTimePlaying = true;
    state.spatialPlayLastTs = performance.now();
    const playBtn = $('spatial4dPlayBtn');
    if (playBtn) {
      playBtn.textContent = t('holo.tlPause');
      playBtn.setAttribute('aria-pressed', 'true');
    }

    function step4D(now) {
      if (!state.spatialTimePlaying || state.spatialMode !== 'panorama' || state.workspace !== 'holo') {
        stopSpatial4dPlayback();
        return;
      }
      const dt = Math.min(0.08, Math.max(0.004, (now - state.spatialPlayLastTs) / 1000));
      state.spatialPlayLastTs = now;
      state.spatialTimeCursor = Math.min(1.0, state.spatialTimeCursor + dt * 0.075 * state.spatialTimeSpeed);

      const pano = spatialBuild4DLayout();
      state.spatialPanoCache = pano;
      if (state.holoEngine && state.holoEngine.isActive3D()) {
        state.holoEngine.updatePanoramaTime(pano.timeCursor, pano.items, pano.sectors, pano.prismLanes);
      } else {
        // Mobile flat mode: update filtered card list smoothly at discrete milestones
        renderSpatialPanoramaFlatMobile($('spatialViewport'), pano);
      }
      renderSpatial4dSummaryAndTimeline(pano);
      renderSpatial4dHoverHud();

      if (state.spatialTimeCursor >= 1.0) {
        stopSpatial4dPlayback();
        return;
      }
      state.spatialPlayRaf = requestAnimationFrame(step4D);
    }

    state.spatialPlayRaf = requestAnimationFrame(step4D);
  }

  function renderSpatialPanoramaFlatMobile(viewport, pano) {
    if (!viewport || !pano) return;
    clearEl(viewport);
    const list = pano.visibleItems
      .filter((x) => !pano.highlightFilterActive || x.matched)
      .sort((a, b) => {
        const tierRank = { P0: 0, P1: 1, P2: 2 };
        if ((tierRank[a.tier] ?? 3) !== (tierRank[b.tier] ?? 3)) return (tierRank[a.tier] ?? 3) - (tierRank[b.tier] ?? 3);
        return b.score - a.score;
      });
    if (!list.length) {
      viewport.appendChild(
        el('div', { className: 'spatial-3d-panel spatial-empty-stage' }, [
          el('h3', { text: tr('当前 4D 时间刻面暂无命中情报', 'No signals matched at this 4D time slice') }),
          el('p', { text: tr('拖动上方 4D 时间轴或点击“回到最新”查看完整演进。', 'Scrub the 4D timeline above or click "Latest" to restore the full view.') }),
        ])
      );
      return;
    }
    for (const item of list.slice(0, 12)) {
      viewport.appendChild(makeSpatialCard(item.node, item.tier === 'P0' ? 'is-hero' : 'is-lower', null));
    }
  }

  function renderSpatialQuickChips() {
    const wrap = $('spatialQuickChips');
    if (!wrap) return;
    clearEl(wrap);
    const baseEvents = spatialDedupeByCluster(((state.holoData && state.holoData.nodes) || []).filter((n) => (
      state.spatialHours <= 0 || spatialNodeAgeHours(n) <= state.spatialHours
    )));
    for (const preset of SPATIAL_QUICK_PRESETS) {
      const cnt = preset.id === 'all'
        ? baseEvents.length
        : baseEvents.filter((n) => spatialMatchesPreset(n, preset)).length;
      const isActive = state.spatialMode !== 'compare' && state.spatialChipId === preset.id && !state.spatialQuery;
      wrap.appendChild(
        el(
          'button',
          {
            type: 'button',
            className: `spatial-chip ${isActive ? 'is-active' : ''}`.trim(),
            'aria-pressed': String(isActive),
            onClick: () => {
              state.spatialChipId = preset.id;
              state.spatialSectorFilterId = '';
              state.spatialHoveredId = '';
              state.spatialHoveredCandidates = [];
              if (state.holoEngine) state.holoEngine.setHoveredNode('');
              state.spatialQuery = '';
              state.spatialParsedCriteria = null;
              state.spatialParsedExplain = '';
              state.spatialPage = 0;
              state.holoTableMode = false;
              const inp = $('spatialIntentInput');
              if (inp) inp.value = '';
              if (state.spatialMode !== 'panorama') {
                state.spatialMode = (preset.id === 'all' && state.spatialHours === 0) ? 'hall' : 'focus';
              }
              renderSpatialCockpit();
            },
          },
          [
            el('span', { text: spatialPresetLabel(preset) }),
            el('span', { className: 'spatial-chip-count', text: String(cnt) }),
          ]
        )
      );
    }
  }

  function renderSpatialActiveStrip(eventsCount, rawCount) {
    const strip = $('spatialActiveStrip');
    const clearBtn = $('spatialClearIntentBtn');
    const hasFilter = (
      state.spatialChipId !== 'all' ||
      Boolean(state.spatialSectorFilterId) ||
      state.spatialHours > 0 ||
      Boolean(state.spatialQuery) ||
      state.spatialMode === 'compare'
    );
    if (clearBtn) {
      const showClear = state.spatialMode !== 'inspect' && hasFilter;
      clearBtn.classList.toggle('is-hidden', !showClear);
    }
    if (!strip) return;
    clearEl(strip);
    if (!hasFilter || state.spatialMode === 'compare' || state.spatialMode === 'inspect') {
      strip.classList.add('is-hidden');
      return;
    }
    strip.classList.remove('is-hidden');
    const tags = [];
    if (state.spatialSectorFilterId) {
      const secObj = ((state.holoData && state.holoData.sectors) || []).find(
        (s) => String(s.id || '').toLowerCase() === state.spatialSectorFilterId.toLowerCase()
      );
      const secLabel = secObj ? topicDisplayName(secObj.id, secObj.short_name || secObj.name, true) : state.spatialSectorFilterId;
      tags.push(
        el('button', {
          type: 'button',
          className: 'spatial-filter-tag',
          text: tr(`板块：${secLabel} ×`, `Sector: ${secLabel} ×`),
          onClick: () => {
            state.spatialSectorFilterId = '';
            renderSpatialCockpit();
          },
        })
      );
    }
    if (state.spatialChipId !== 'all') {
      const p = SPATIAL_QUICK_PRESETS.find((x) => x.id === state.spatialChipId);
      const pLabel = p ? spatialPresetLabel(p) : state.spatialChipId;
      tags.push(
        el('button', {
          type: 'button',
          className: 'spatial-filter-tag',
          text: tr(`焦点：${pLabel} ×`, `Focus: ${pLabel} ×`),
          onClick: () => {
            state.spatialChipId = 'all';
            state.spatialPage = 0;
            if (!state.spatialQuery && state.spatialHours === 0) state.spatialMode = 'hall';
            renderSpatialCockpit();
          },
        })
      );
    }
    if (state.spatialHours > 0) {
      const hMap = isEn()
        ? { 24: 'Today (24h)', 72: 'Last 3d', 168: 'Last 7d', 720: 'Last 30d' }
        : { 24: '今天 (24h)', 72: '近 3 天', 168: '近 7 天', 720: '近 30 天' };
      tags.push(
        el('button', {
          type: 'button',
          className: 'spatial-filter-tag',
          text: tr(`时间：${hMap[state.spatialHours] || `${state.spatialHours}h`} ×`, `Time: ${hMap[state.spatialHours] || `${state.spatialHours}h`} ×`),
          onClick: () => {
            state.spatialHours = 0;
            state.spatialPage = 0;
            if (state.spatialChipId === 'all' && !state.spatialQuery) state.spatialMode = 'hall';
            renderSpatialCockpit();
          },
        })
      );
    }
    if (state.spatialQuery) {
      tags.push(
        el('button', {
          type: 'button',
          className: 'spatial-filter-tag',
          text: tr(`意图：「${state.spatialQuery}」 ×`, `Query: "${state.spatialQuery}" ×`),
          onClick: () => {
            state.spatialQuery = '';
            state.spatialParsedCriteria = null;
            state.spatialParsedExplain = '';
            state.spatialPage = 0;
            const inp = $('spatialIntentInput');
            if (inp) inp.value = '';
            if (state.spatialChipId === 'all' && state.spatialHours === 0) state.spatialMode = 'hall';
            renderSpatialCockpit();
          },
        })
      );
    }
    strip.appendChild(el('div', { className: 'spatial-active-tags' }, tags));
    strip.appendChild(
      el('span', {
        className: 'spatial-active-summary',
        text: tr(
          `${state.spatialParsedExplain ? `${state.spatialParsedExplain} · ` : ''}命中 ${eventsCount} 组独立事件（共 ${rawCount} 条报道）`,
          `${state.spatialParsedExplain ? `${state.spatialParsedExplain} · ` : ''}${eventsCount} unique events (${rawCount} reports)`
        ),
      })
    );
  }

  function makeSpatialCard(node, roleClass, dims) {
    const tierCls = node.tier === 'P0' ? 'is-p0' : (node.tier === 'P1' ? 'is-p1' : 'is-p2');
    const isHero = roleClass === 'is-hero';
    const isRear = roleClass === 'is-rear';
    const isLower = roleClass === 'is-lower';
    const isFlatMobile = state.holoEngine ? !state.holoEngine.isActive3D() : window.innerWidth <= 980;
    const displayTitle = stripLeadingEmoji(
      isEn()
        ? (node.english_title || (!I18N.hasCjk(node.orig_title) && node.orig_title) || node.title || node.orig_title)
        : (node.title || node.orig_title)
    );
    const displaySource = stripLeadingEmoji(node.source || tr('未知信源', 'Unknown Source'));
    const displayTopic = topicDisplayName(node.topic_id || node.topic_name, node.topic_name || tr('综合态势', 'General'), true);
    const badges = [
      el('span', { className: `sp-badge ${tierCls}`, text: `${node.tier} · ${Number(node.score || 0).toFixed(1)}` }),
      el('span', { className: 'sp-badge', text: String(displayTopic).split(' / ')[0] }),
    ];
    if (node.cluster_size > 1 && !isRear) {
      badges.push(el('span', { className: 'sp-badge is-ok', text: tr(`同事件 ${node.cluster_size} 源`, `${node.cluster_size} sources`) }));
    }
    const whyNode = itemDisplaySummary(node, 220) || node.why_it_matters;
    const sumNode = isEn() ? (node.summary_en || node.summary_zh) : node.summary_zh;
    const card = el(
      'article',
      {
        className: `spatial-3d-panel spatial-card ${roleClass} ${node.tier === 'P0' ? 'is-p0' : ''}`.trim(),
        onClick: (ev) => {
          if (state.holoEngine && state.holoEngine.wasDragged()) return;
          if (ev.target && ev.target.closest('button, a')) return;
          openSpatialInspect(node.item_id);
        },
      },
      [
        el('div', { className: 'spatial-card-head' }, [
          el('div', { className: 'spatial-card-badges' }, badges),
          el('span', { className: 'spatial-card-time', text: fmtTime(node.collected_at).slice(5, 16) }),
        ]),
        el('h3', { className: 'spatial-card-title' }, [
          el('button', {
            type: 'button',
            className: 'spatial-card-title-btn',
            text: displayTitle,
            onClick: () => openSpatialInspect(node.item_id),
          }),
        ]),
        ((!isRear && !isLower) || isFlatMobile) && whyNode
          ? el('p', { className: 'spatial-card-why', text: whyNode })
          : null,
        (isHero && sumNode && sumNode !== whyNode) ? el('p', { className: 'spatial-card-summary', text: sumNode }) : null,
        el('div', { className: 'spatial-card-foot' }, [
          el('span', { className: 'spatial-card-source', text: displaySource }),
          el('div', { className: 'spatial-card-cta' }, [
            (!state.publicShowcase && (!isRear || isFlatMobile))
              ? el('button', {
                  type: 'button',
                  className: 'spatial-mini-btn',
                  text: tr('播报', 'Speak'),
                  onClick: () => speakVoiceTarget({ item_id: node.item_id }, true),
                })
              : null,
            el('button', {
              type: 'button',
              className: 'spatial-mini-btn',
              text: tr('三翼解剖', 'Dissect'),
              onClick: () => openSpatialInspect(node.item_id),
            }),
          ]),
        ]),
      ]
    );
    if (dims && dims.wPx) card.style.width = `${dims.wPx}px`;
    if (dims && dims.hPx) card.style.height = `${dims.hPx}px`;
    if (isLower) card.dataset.slot = 'lower';
    return card;
  }

  function renderSpatialArcView(viewport, hudTop, events) {
    if (hudTop) {
      clearEl(hudTop);
      hudTop.classList.add('is-hidden');
    }
    if (!events.length) {
      const emptyCard = el('div', { className: 'spatial-3d-panel spatial-empty-stage' }, [
        el('h3', { text: tr('当前意图条件下暂无命中情报', 'No signals matched the current intent') }),
        el('p', { text: tr('可以放宽时间窗口到全部，或点击下方按钮一键回到今日情报大厅。', 'Widen the time window to All or return to the Focal Theater below.') }),
        el('div', { className: 'spatial-header-actions' }, [
          state.spatialHours > 0
            ? el('button', {
                type: 'button',
                className: 'spatial-action-btn',
                text: tr('放宽时间到全部', 'Expand Window to All'),
                onClick: () => {
                  state.spatialHours = 0;
                  state.spatialPage = 0;
                  renderSpatialCockpit();
                },
              })
            : null,
          el('button', {
            type: 'button',
            className: 'spatial-action-btn is-accent',
            text: tr('回到今日大厅', 'Back to Focal Hall'),
            onClick: resetSpatialToHall,
          }),
        ]),
      ]);
      emptyCard.style.width = '480px';
      viewport.appendChild(emptyCard);
      return [{ el: emptyCard, x: 0, y: 0.2, z: 1.2, rx: 0, ry: 0, rz: 0, wPx: 480, hPx: 200, tier: 'P2', role: 'hero' }];
    }

    const pageSize = 5;
    const totalPages = Math.max(1, Math.ceil(events.length / pageSize));
    state.spatialPage = Math.max(0, Math.min(state.spatialPage, totalPages - 1));
    const startIdx = state.spatialPage * pageSize;
    const slice = events.slice(startIdx, startIdx + pageSize);
    const rearSlice = events.slice(startIdx + pageSize, startIdx + pageSize + 2);

    // Mathematically verified 0px-overlap / 0px-clip 3D spatial layouts across 1280/1440/1920 & Sandtable!
    const arcSlots = [
      { roleCls: 'is-hero',       role: 'hero',       x:  0.0,  y:  1.32, z:  0.7, rx:  0.00, ry:  0.00, wPx: 376, hPx: 256 },
      { roleCls: 'is-wing-left',  role: 'wing-left',  x: -7.15, y:  1.08, z: -0.6, rx:  0.00, ry:  0.48, wPx: 318, hPx: 230 },
      { roleCls: 'is-wing-right', role: 'wing-right', x:  7.15, y:  1.08, z: -0.6, rx:  0.00, ry: -0.48, wPx: 318, hPx: 230 },
      { roleCls: 'is-lower',      role: 'lower',      x: -5.05, y: -2.52, z:  1.6, rx: -0.14, ry:  0.22, wPx: 336, hPx: 158 },
      { roleCls: 'is-lower',      role: 'lower',      x:  5.05, y: -2.52, z:  1.6, rx: -0.14, ry: -0.22, wPx: 336, hPx: 158 },
    ];
    const corridorSlots = [
      { roleCls: 'is-hero',       role: 'hero',       x:  0.0,  y: -0.85, z:  2.2, rx: -0.06, ry:  0.00, wPx: 372, hPx: 248 },
      { roleCls: 'is-wing-left',  role: 'wing-left',  x: -6.9,  y:  0.25, z: -0.8, rx:  0.00, ry:  0.46, wPx: 316, hPx: 226 },
      { roleCls: 'is-wing-right', role: 'wing-right', x:  6.9,  y:  0.25, z: -0.8, rx:  0.00, ry: -0.46, wPx: 316, hPx: 226 },
      { roleCls: 'is-lower',      role: 'wing-left',  x: -8.6,  y:  3.65, z: -6.2, rx:  0.00, ry:  0.34, wPx: 314, hPx: 158 },
      { roleCls: 'is-lower',      role: 'wing-right', x:  8.6,  y:  3.65, z: -6.2, rx:  0.00, ry: -0.34, wPx: 314, hPx: 158 },
    ];
    const activeSlots = state.spatialFormation === 'corridor' ? corridorSlots : arcSlots;
    const panelSpecs = [];

    for (let i = 0; i < slice.length; i++) {
      const slot = activeSlots[i];
      const card = makeSpatialCard(slice[i], slot.roleCls, slot);
      viewport.appendChild(card);
      panelSpecs.push({
        el: card,
        x: slot.x,
        y: slot.y,
        z: slot.z,
        rx: slot.rx,
        ry: slot.ry,
        rz: 0,
        wPx: slot.wPx,
        hPx: slot.hPx,
        tier: slice[i].tier,
        role: slot.role,
      });
    }

    // Rear Z-depth holographic preview cards (mathematically verified 0px occlusion above foreground screens!)
    const rearSlots = state.spatialFormation === 'corridor'
      ? [
          { x: 0.0, y: 4.35, z: -7.8, rx: 0.0, ry: 0.0, wPx: 314, hPx: 126 },
        ]
      : [
          { x: -6.15, y: 4.85, z: -5.6, rx: 0.0, ry:  0.24, wPx: 296, hPx: 126 },
          { x:  6.15, y: 4.85, z: -5.6, rx: 0.0, ry: -0.24, wPx: 296, hPx: 126 },
        ];
    for (let j = 0; j < Math.min(rearSlice.length, rearSlots.length); j++) {
      const rs = rearSlots[j];
      const rearCard = makeSpatialCard(rearSlice[j], 'is-rear', rs);
      viewport.appendChild(rearCard);
      panelSpecs.push({
        el: rearCard,
        x: rs.x,
        y: rs.y,
        z: rs.z,
        rx: rs.rx,
        ry: rs.ry,
        rz: 0,
        wPx: rs.wPx,
        hPx: rs.hPx,
        tier: rearSlice[j].tier,
        role: 'rear',
      });
    }

    return panelSpecs;
  }

  async function openSpatialInspect(itemId) {
    if (!itemId) return;
    dismissToast();
    if (state.spatialMode !== 'inspect') {
      const wasPlaying = state.spatialTimePlaying;
      stopSpatial4dPlayback();
      state.spatialPrevMode = state.spatialMode;
      state.spatialCameraSnapshot = {
        mode: state.spatialMode,
        projection: state.spatial4DProjection,
        timeBasis: state.spatialTimeBasis,
        timeMode: state.spatialTimeMode,
        timeCursor: state.spatialTimeCursor,
        wasPlaying,
        camera: state.holoEngine ? state.holoEngine.getCameraSnapshot() : null,
      };
    }
    state.spatialMode = 'inspect';
    state.spatialInspectId = itemId;
    state.spatialInspectDetail = null;
    state.spatialInspectError = '';
    state.holoTableMode = false;
    const seq = ++state.spatialInspectSeq;
    renderSpatialCockpit();

    try {
      const detail = await apiJson(`/api/items/${encodeURIComponent(itemId)}`);
      if (seq !== state.spatialInspectSeq || state.spatialMode !== 'inspect' || state.spatialInspectId !== itemId) {
        return;
      }
      state.spatialInspectDetail = detail;
      state.spatialInspectError = '';
      renderSpatialCockpit();
    } catch (err) {
      if (seq !== state.spatialInspectSeq) return;
      state.spatialInspectError = err.message || tr('加载失败', 'Load failed');
      renderSpatialCockpit();
      showToast(tr(`加载完整证据链失败：${err.message}`, `Failed to load evidence chain: ${err.message}`));
    }
  }

  function exitSpatialInspect() {
    if (state.spatialMode !== 'inspect') return;
    const snap = state.spatialCameraSnapshot;
    state.spatialMode = (snap && snap.mode) || state.spatialPrevMode || 'panorama';
    if (snap) {
      state.spatial4DProjection = snap.projection || state.spatial4DProjection;
      state.spatialTimeBasis = snap.timeBasis || state.spatialTimeBasis;
      state.spatialTimeMode = snap.timeMode || state.spatialTimeMode;
      if (Number.isFinite(snap.timeCursor)) state.spatialTimeCursor = snap.timeCursor;
    }
    state.spatialInspectSeq += 1;
    renderSpatialCockpit();
    if (snap && snap.camera && state.holoEngine) {
      state.holoEngine.restoreCameraSnapshot(snap.camera, true);
    }
    if (snap && snap.wasPlaying && state.spatialMode === 'panorama') {
      startSpatial4dPlayback();
    }
  }

  function renderSpatialInspectView(viewport, hudTop) {
    const allNodes = (state.holoData && state.holoData.nodes) || [];
    const targetId = state.spatialInspectId;
    const matchedNode = allNodes.find((n) => n.item_id === targetId) || null;
    const detail = (state.spatialInspectDetail && state.spatialInspectDetail.item_id === targetId)
      ? state.spatialInspectDetail
      : null;
    const prevLabels = isEn()
      ? { panorama: '4D Panorama', hall: 'Focal Theater', focus: 'Focus View', compare: 'Dual Compare' }
      : { panorama: '4D 全局全景', hall: '焦点剧场', focus: '意图聚焦', compare: '双实体对照' };
    const returnLabel = prevLabels[state.spatialPrevMode] || prevLabels.panorama;

    if (hudTop) {
      clearEl(hudTop);
      hudTop.classList.remove('is-hidden');
    }

    if (!matchedNode && !detail) {
      const loadingCard = el('div', { className: 'spatial-3d-panel spatial-empty-stage' }, [
        el('h3', {
          text: state.spatialInspectError
            ? tr('无法加载目标情报详情', 'Unable to load signal details')
            : tr('正在加载目标情报与完整证据链...', 'Loading signal details & evidence chain...'),
        }),
        el('p', {
          text: state.spatialInspectError || tr(
            `目标条目 ${targetId} 不在当前缓存页，正在向 SQLite 记忆库直读...`,
            `Item ${targetId} is not in current cache; reading directly from SQLite memory...`
          ),
        }),
        el('button', {
          type: 'button',
          className: 'spatial-action-btn is-accent',
          text: tr(`← 返回${returnLabel} (Esc)`, `← Back to ${returnLabel} (Esc)`),
          onClick: exitSpatialInspect,
        }),
      ]);
      loadingCard.style.width = '480px';
      viewport.appendChild(loadingCard);
      return [{ el: loadingCard, x: 0, y: 0.2, z: 1.4, rx: 0, ry: 0, rz: 0, wPx: 480, hPx: 200, tier: 'P2', role: 'inspect-center' }];
    }

    // Build unified single-article view model strictly for targetId (NEVER mix another article's fields)
    const baseNode = detail
      ? {
          item_id: detail.item_id,
          title: itemDisplayTitle(detail) || detail.chinese_title || detail.title,
          orig_title: detail.title,
          summary_zh: detail.summary_zh || (detail.analysis && detail.analysis.summary_zh) || '',
          summary_en: detail.summary_en || (detail.analysis && detail.analysis.summary_en) || '',
          why_it_matters: detail.why_it_matters || (detail.analysis && detail.analysis.why_it_matters) || '',
          action_items: detail.action_items || (detail.analysis && detail.analysis.action_items) || [],
          facts_preview: matchedNode ? matchedNode.facts_preview : [],
          model_judgment: (detail.analysis && detail.analysis.model_judgment) || '',
          source: detail.source,
          tier: detail.priority_tier || (matchedNode && matchedNode.tier) || 'P2',
          score: detail.score,
          credibility: detail.credibility,
          analysis_mode: detail.analysis_mode,
          topic_id: (matchedNode && matchedNode.topic_id) || '',
          topic_name: topicDisplayName(
            (matchedNode && matchedNode.topic_id) || '',
            (matchedNode && matchedNode.topic_name) || tr('综合态势', 'General'),
            true
          ),
          collected_at: detail.collected_at,
          url: detail.url,
        }
      : matchedNode;

    if (hudTop) {
      hudTop.appendChild(
        el('div', { className: 'spatial-inspect-bar' }, [
          el('button', {
            type: 'button',
            className: 'spatial-action-btn',
            text: tr(`← 返回${returnLabel} (Esc)`, `← Back to ${returnLabel} (Esc)`),
            onClick: exitSpatialInspect,
          }),
          el('div', { className: 'spatial-header-actions' }, [
            el('span', {
              className: 'spatial-mode-meta',
              text: tr(
                `三维三翼解剖台 · 0° 平面高清阅读 · ${baseNode.tier} ${Number(baseNode.score || 0).toFixed(2)}/10`,
                `3-Wing Dissection Desk · 0° Flat Reading · ${baseNode.tier} ${Number(baseNode.score || 0).toFixed(2)}/10`
              ),
            }),
            el('button', {
              type: 'button',
              className: 'spatial-action-btn',
              text: tr('打开完整证据抽屉', 'Open Evidence Drawer'),
              onClick: (ev) => openEvidenceDrawer(baseNode.item_id, ev.currentTarget),
            }),
          ]),
        ])
      );
    }

    // LEFT WING: Cluster Siblings + Same-Topic / Linked Related Events (Sticky Head + Scroll Body)
    const leftWing = el('aside', { className: 'spatial-3d-panel spatial-wing-panel is-left', 'aria-label': tr('关联事件与同簇演化', 'Related Events & Cluster Evolution') });
    leftWing.style.width = '306px';
    leftWing.style.height = '394px';
    const sibs = (detail && Array.isArray(detail.cluster_siblings)) ? detail.cluster_siblings : [];
    const relatedNodes = [];
    const seenRel = new Set([baseNode.item_id]);
    for (const s of sibs) {
      if (!seenRel.has(s.item_id)) {
        seenRel.add(s.item_id);
        relatedNodes.push({
          item_id: s.item_id,
          title: stripLeadingEmoji(itemDisplayTitle(s) || s.chinese_title || s.title),
          tier: s.priority_tier || 'P2',
          score: s.score,
          source: stripLeadingEmoji(s.source),
          collected_at: s.collected_at,
          relTag: tr('同事件簇', 'Same Cluster'),
        });
      }
    }
    const links = (state.holoData && state.holoData.links) || [];
    for (const lk of links) {
      const peerId = lk.source === baseNode.item_id ? lk.target : (lk.target === baseNode.item_id ? lk.source : '');
      if (!peerId || seenRel.has(peerId)) continue;
      const peer = allNodes.find((x) => x.item_id === peerId);
      if (peer) {
        seenRel.add(peerId);
        const peerTopic = topicDisplayName(peer.topic_id || peer.topic_name, lk.label || peer.topic_name || '', true);
        relatedNodes.push({
          item_id: peer.item_id,
          title: stripLeadingEmoji(isEn() ? (peer.english_title || (!I18N.hasCjk(peer.orig_title) && peer.orig_title) || peer.title) : (peer.title || peer.orig_title)),
          tier: peer.tier,
          score: peer.score,
          source: stripLeadingEmoji(peer.source),
          collected_at: peer.collected_at,
          relTag: lk.kind === 'cluster' ? tr('同事件簇', 'Same Cluster') : tr(`同主题·${String(peerTopic).split(' / ')[0]}`, `Topic · ${String(peerTopic).split(' / ')[0]}`),
        });
      }
    }
    for (const n of allNodes) {
      if (relatedNodes.length >= 6) break;
      if (seenRel.has(n.item_id)) continue;
      if (n.topic_id && n.topic_id === baseNode.topic_id) {
        seenRel.add(n.item_id);
        relatedNodes.push({
          item_id: n.item_id,
          title: stripLeadingEmoji(isEn() ? (n.english_title || (!I18N.hasCjk(n.orig_title) && n.orig_title) || n.title) : (n.title || n.orig_title)),
          tier: n.tier,
          score: n.score,
          source: stripLeadingEmoji(n.source),
          collected_at: n.collected_at,
          relTag: String(topicDisplayName(n.topic_id || n.topic_name, n.topic_name || tr('同关注方向', 'Same Direction'), true)).split(' / ')[0],
        });
      }
    }
    leftWing.appendChild(
      el('div', { className: 'spatial-panel-head' }, [
        el('h3', { className: 'spatial-wing-title', text: tr('左翼 · 关联事件与同簇演化', 'Left Wing · Related & Cluster') }),
        el('div', {
          className: 'spatial-wing-sub',
          text: relatedNodes.length
            ? tr(`已定位 ${relatedNodes.length} 条真实关联报道 · 点击切换聚焦`, `${relatedNodes.length} linked reports · click to pivot`)
            : tr('当前暂无同簇或同方向关联报道', 'No same-cluster or same-direction reports yet'),
        }),
      ])
    );
    const leftScroll = el('div', { className: 'spatial-panel-scroll' });
    for (const rel of relatedNodes.slice(0, 6)) {
      leftScroll.appendChild(
        el(
          'button',
          {
            type: 'button',
            className: 'spatial-rel-item',
            onClick: () => openSpatialInspect(rel.item_id),
          },
          [
            el('div', { className: 'spatial-card-badges' }, [
              el('span', { className: `sp-badge ${rel.tier === 'P0' ? 'is-p0' : (rel.tier === 'P1' ? 'is-p1' : 'is-p2')}`, text: `${rel.tier} · ${Number(rel.score || 0).toFixed(1)}` }),
              el('span', { className: 'sp-badge', text: rel.relTag }),
            ]),
            el('span', { className: 'spatial-rel-title', text: rel.title }),
            el('span', { className: 'spatial-wing-sub', text: `${rel.source} · ${fmtTime(rel.collected_at).slice(5, 16)}` }),
          ]
        )
      );
    }
    leftWing.appendChild(leftScroll);
    leftWing.appendChild(
      el('div', { className: 'spatial-panel-foot' }, [
        el('span', {
          className: 'spatial-wing-sub',
          text: relatedNodes.length > 2
            ? tr(`共 ${relatedNodes.length} 条关联 · 列表可滚轮浏览`, `${relatedNodes.length} related · scroll to view all`)
            : tr(`共 ${relatedNodes.length} 条关联`, `${relatedNodes.length} related`),
        }),
      ])
    );

    // CENTER PANEL: 0°-Flat Razor-Sharp Reading (Sticky Head + Scroll Body + Pinned Action Footer!)
    const center = el('article', { className: 'spatial-3d-panel spatial-center-reader', 'aria-label': tr('情报核心正文与研判', 'Core Signal Analysis') });
    center.style.width = '492px';
    center.style.height = '414px';
    const tierCls = baseNode.tier === 'P0' ? 'is-p0' : (baseNode.tier === 'P1' ? 'is-p1' : 'is-p2');
    const cleanTitle = stripLeadingEmoji(detail ? itemDisplayTitle(detail) : (isEn() ? (baseNode.english_title || (!I18N.hasCjk(baseNode.orig_title) && baseNode.orig_title) || baseNode.title) : (baseNode.title || baseNode.orig_title)));
    const cleanOrigTitle = stripLeadingEmoji(isEn() ? ((detail && detail.chinese_title) || baseNode.title || '') : (baseNode.orig_title || ''));
    const cleanSource = stripLeadingEmoji(baseNode.source || '');

    const centerHead = el('div', { className: 'spatial-panel-head' }, [
      el('div', { className: 'spatial-card-head' }, [
        el('div', { className: 'spatial-card-badges' }, [
          el('span', { className: `sp-badge ${tierCls}`, text: `${baseNode.tier} · ${Number(baseNode.score || 0).toFixed(2)}/10` }),
          el('span', { className: 'sp-badge', text: String(topicDisplayName(baseNode.topic_id || baseNode.topic_name, baseNode.topic_name || tr('综合态势', 'General'), true)).split(' / ')[0] }),
          el('span', { className: 'sp-badge', text: modeLabel(baseNode.analysis_mode) }),
          el('span', { className: 'sp-badge is-ok', text: tr(`可信度 ${Math.round(Number(baseNode.credibility || 0) * 100)}%`, `Cred ${Math.round(Number(baseNode.credibility || 0) * 100)}%`) }),
        ]),
        el('span', { className: 'spatial-card-time', text: `${cleanSource} · ${fmtTime(baseNode.collected_at).slice(5, 16)}` }),
      ]),
      el('h3', { className: 'spatial-reader-title', text: cleanTitle }),
      (cleanOrigTitle && cleanOrigTitle !== cleanTitle)
        ? el('p', { className: 'spatial-reader-orig', text: cleanOrigTitle })
        : null,
    ]);
    center.appendChild(centerHead);

    const centerScroll = el('div', { className: 'spatial-panel-scroll' });
    const a = (detail && detail.analysis) || {};
    const audit = (detail && detail.evidence_audit) || { resolved_sources: {}, missing_ids: [] };
    const whyText = a.why_it_matters || (detail && detail.why_it_matters) || baseNode.why_it_matters;
    if (whyText) {
      centerScroll.appendChild(el('p', { className: 'spatial-reader-lead', text: tr(`核心判断：${whyText}`, `Key Takeaway: ${whyText}`) }));
    }
    const summaryText = itemDisplaySummary(detail || baseNode, 1000) || a.summary_zh || (detail && detail.summary_zh) || baseNode.summary_zh;
    if (summaryText && summaryText !== whyText) {
      centerScroll.appendChild(el('p', { className: 'spatial-reader-body', text: summaryText }));
    }

    const rawFacts = (Array.isArray(a.facts) && a.facts.length) ? a.facts : (baseNode.facts_preview || []);
    const facts = rawFacts
      .map((f) => {
        if (f && typeof f === 'object') {
          const sids = Array.isArray(f.source_ids) && f.source_ids.length ? ` [${f.source_ids.join(', ')}]` : '';
          return `${f.statement || ''}${sids}`.trim();
        }
        return String(f || '').trim();
      })
      .filter(Boolean);
    const inferences = Array.isArray(a.inferences) ? a.inferences : [];
    const rumors = Array.isArray(a.rumors) ? a.rumors : [];
    const actions = (Array.isArray(a.action_items) && a.action_items.length)
      ? a.action_items
      : (baseNode.action_items || []);
    const judgment = a.model_judgment || baseNode.model_judgment || '';

    const epGrid = el('div', { className: 'spatial-epistemic-grid' });
    const factCol = el('div', { className: 'spatial-epistemic-col' }, [
      el('h4', { className: 'spatial-sec-label is-fact', text: tr('已核查事实 (Facts)', 'Verified Facts') }),
      facts.length
        ? el('ul', { className: 'spatial-bullet-list' }, facts.slice(0, 4).map((f) => el('li', { text: f })))
        : el('span', { className: 'spatial-wing-sub', text: detail ? tr('规则初筛条目，暂无结构化事实清单', 'Rule-screened item; no structured fact list') : tr('正在加载结构化事实...', 'Loading structured facts...') }),
    ]);
    const judgeCol = el('div', { className: 'spatial-epistemic-col' }, [
      el('h4', { className: 'spatial-sec-label is-warn', text: tr('推测 / 传闻与模型判断', 'Inferences, Rumors & Judgment') }),
      (inferences.length || rumors.length || judgment)
        ? el('ul', { className: 'spatial-bullet-list' }, [
            ...inferences.slice(0, 2).map((x) => el('li', { text: tr(`推测：${x}`, `Inference: ${x}`) })),
            ...rumors.slice(0, 1).map((x) => el('li', { text: tr(`传闻：${x}`, `Rumor: ${x}`) })),
            judgment ? el('li', { text: tr(`模型判断：${judgment}`, `Judgment: ${judgment}`) }) : null,
          ])
        : el('span', { className: 'spatial-wing-sub', text: detail ? tr('无额外推测或传闻项', 'No additional inferences or rumors') : tr('正在加载模型研判...', 'Loading model judgment...') }),
    ]);
    epGrid.appendChild(factCol);
    epGrid.appendChild(judgeCol);
    centerScroll.appendChild(epGrid);

    if (actions.length) {
      centerScroll.appendChild(
        el('div', { className: 'spatial-epistemic-col' }, [
          el('h4', { className: 'spatial-sec-label', text: tr('建议行动 (Action Items)', 'Action Items') }),
          el('ul', { className: 'spatial-bullet-list' }, actions.slice(0, 3).map((aItem) => el('li', { text: String(aItem) }))),
        ])
      );
    }
    center.appendChild(centerScroll);

    const safeHref = safeHttpUrl((detail && detail.url) || baseNode.url);
    center.appendChild(
      el('div', { className: 'spatial-panel-foot' }, [
        ...(!state.publicShowcase
          ? [
              el('button', {
                type: 'button',
                className: 'spatial-action-btn is-accent',
                text: tr('语音播报', 'Speak'),
                onClick: () => speakVoiceTarget({ item_id: baseNode.item_id }, true),
              }),
              el('button', {
                type: 'button',
                className: 'spatial-action-btn',
                text: tr('推送手机', 'Send to Phone'),
                onClick: () => speakVoiceTarget({ item_id: baseNode.item_id }, false),
              }),
              el('button', {
                type: 'button',
                className: 'spatial-action-btn',
                text: tr('收藏', 'Save'),
                onClick: () => submitFeedback(baseNode.item_id, 'saved'),
              }),
              el('button', {
                type: 'button',
                className: 'spatial-action-btn',
                text: tr('深度研究', 'Research'),
                onClick: (ev) => runItemResearch(baseNode.item_id, ev.currentTarget),
              }),
            ]
          : []),
        safeHref
          ? el('a', {
              className: 'spatial-action-btn is-accent',
              href: safeHref,
              target: '_blank',
              rel: 'noopener noreferrer',
              text: tr('查看原文', 'Original Source'),
            })
          : null,
      ])
    );

    // RIGHT WING: Live Verifiable Source & Evidence Chain [S1..Sn] + Score Breakdown
    const rightWing = el('aside', { className: 'spatial-3d-panel spatial-wing-panel is-right', 'aria-label': tr('来源与可核查证据链', 'Sources & Evidence Chain') });
    rightWing.style.width = '306px';
    rightWing.style.height = '394px';
    const resolvedEntries = detail ? Object.entries(audit.resolved_sources || {}) : [];
    rightWing.appendChild(
      el('div', { className: 'spatial-panel-head' }, [
        el('h3', { className: 'spatial-wing-title', text: tr('右翼 · 来源与证据链 [S1..Sn]', 'Right Wing · Sources [S1..Sn]') }),
        el('div', {
          className: 'spatial-wing-sub',
          text: !detail
            ? tr('正在向 SQLite 记忆库核验完整来源映射...', 'Verifying source provenance map from SQLite...')
            : tr(
                `证据映射：${evidenceLabel(detail.evidence_status) || '已核验'} · 可核查来源 ${resolvedEntries.length} 条`,
                `Evidence: ${evidenceLabel(detail.evidence_status) || 'Verified'} · ${resolvedEntries.length} traceable sources`
              ),
        }),
      ])
    );
    const rightScroll = el('div', { className: 'spatial-panel-scroll' });
    if (detail) {
      if (resolvedEntries.length) {
        for (const [sid, meta] of resolvedEntries.slice(0, 6)) {
          const href = meta && safeHttpUrl(meta.url);
          rightScroll.appendChild(
            el('div', { className: 'spatial-ev-item' }, [
              el('div', { className: 'spatial-card-badges' }, [
                el('span', { className: 'sp-badge is-ok', text: sid }),
                el('span', { className: 'spatial-wing-sub', text: stripLeadingEmoji((meta && meta.source) || '') }),
              ]),
              href
                ? el('a', {
                    className: 'spatial-ev-link',
                    href,
                    target: '_blank',
                    rel: 'noopener noreferrer',
                    text: stripLeadingEmoji((meta && (meta.title || meta.url)) || sid),
                  })
                : el('span', { className: 'spatial-rel-title', text: stripLeadingEmoji((meta && meta.title) || tr('原始来源（无外链）', 'Primary source (no external URL)')) }),
            ])
          );
        }
      } else {
        const primaryUrl = safeHttpUrl(detail.url);
        rightScroll.appendChild(
          el('div', { className: 'spatial-ev-item' }, [
            el('span', { className: 'sp-badge is-ok', text: tr('S1 主来源', 'S1 Primary') }),
            primaryUrl
              ? el('a', {
                  className: 'spatial-ev-link',
                  href: primaryUrl,
                  target: '_blank',
                  rel: 'noopener noreferrer',
                  text: stripLeadingEmoji(detail.source || detail.url),
                })
              : el('span', { className: 'spatial-wing-sub', text: stripLeadingEmoji(detail.source || tr('主来源', 'Primary Source')) }),
          ])
        );
      }
      if (Array.isArray(audit.missing_ids) && audit.missing_ids.length) {
        rightScroll.appendChild(
          el('div', {
            className: 'spatial-wing-sub',
            text: tr(
              `诚实提示：历史引用 ${audit.missing_ids.join(', ')} 缺少原始映射，系统不猜测链接。`,
              `Notice: Legacy refs ${audit.missing_ids.join(', ')} lack stored source maps; URLs are never guessed.`
            ),
          })
        );
      }
      const sb = detail.score_breakdown;
      if (sb && typeof sb === 'object') {
        rightScroll.appendChild(el('h4', { className: 'spatial-sec-label', text: tr('综合分透明拆解', 'Transparent Score Breakdown') }));
        if (sb.formula) {
          rightScroll.appendChild(el('div', { className: 'spatial-wing-sub', text: sb.formula }));
        }
        rightScroll.appendChild(
          el('div', { className: 'spatial-score-row' }, [
            el('span', { text: tr('规则基础分', 'Rule Base Score') }),
            el('strong', { text: Number(sb.base ?? 0).toFixed(2) }),
          ])
        );
        rightScroll.appendChild(
          el('div', { className: 'spatial-score-row' }, [
            el('span', { text: tr('LLM 原始价值分', 'LLM Raw Value') }),
            el('strong', { text: sb.llm_score != null ? Number(sb.llm_score).toFixed(2) : modeLabel('fallback') }),
          ])
        );
        rightScroll.appendChild(
          el('div', { className: 'spatial-score-row' }, [
            el('span', { text: tr('最终综合分', 'Final Composite') }),
            el('strong', { text: `${Number(detail.score || 0).toFixed(2)} / 10` }),
          ])
        );
      }
    }
    rightWing.appendChild(rightScroll);
    rightWing.appendChild(
      el('div', { className: 'spatial-panel-foot' }, [
        el('span', { className: 'spatial-wing-sub', text: tr('所有外部链接经 SSRF 白名单校验', 'All external URLs verified via SSRF allowlist') }),
      ])
    );

    viewport.appendChild(leftWing);
    viewport.appendChild(center);
    viewport.appendChild(rightWing);
    return [
      { el: center,    x:  0.0,  y: 0.06, z:  1.2, rx: 0, ry:  0.00, rz: 0, wPx: 492, hPx: 414, tier: baseNode.tier, role: 'inspect-center' },
      { el: leftWing,  x: -6.75, y: 0.06, z: -0.1, rx: 0, ry:  0.46, rz: 0, wPx: 306, hPx: 394, tier: 'P2', role: 'wing-left' },
      { el: rightWing, x:  6.75, y: 0.06, z: -0.1, rx: 0, ry: -0.46, rz: 0, wPx: 306, hPx: 394, tier: 'P2', role: 'wing-right' },
    ];
  }

  function renderSpatialCompareView(viewport, hudTop) {
    const rawNodes = ((state.holoData && state.holoData.nodes) || []).filter((n) => (
      state.spatialHours <= 0 || spatialNodeAgeHours(n) <= state.spatialHours
    ));
    const deduped = spatialDedupeByCluster(rawNodes);
    const entA = (state.spatialCompareA || 'Claude').trim();
    const entB = (state.spatialCompareB || 'Codex').trim();
    const listA = deduped.filter((n) => spatialMatchesEntityQuery(n, entA));
    const listB = deduped.filter((n) => spatialMatchesEntityQuery(n, entB));
    const setB = new Set(listB.map((n) => n.item_id));
    const overlap = listA.filter((n) => setB.has(n.item_id));

    // Comparison Entity Selector & Presets Bar pinned in fixed top 2D HUD strip
    if (hudTop) {
      clearEl(hudTop);
      hudTop.classList.remove('is-hidden');
      const inputA = el('input', { type: 'text', value: entA, 'aria-label': tr('左侧对比实体 A', 'Left compare entity A'), placeholder: tr('实体 A，如 Claude', 'Entity A, e.g. Claude') });
      const inputB = el('input', { type: 'text', value: entB, 'aria-label': tr('右侧对比实体 B', 'Right compare entity B'), placeholder: tr('实体 B，如 Codex', 'Entity B, e.g. Codex') });
      const cmpForm = el(
        'form',
        {
          className: 'spatial-compare-form',
          onSubmit: (ev) => {
            ev.preventDefault();
            const aVal = inputA.value.trim();
            const bVal = inputB.value.trim();
            if (aVal && bVal) {
              state.spatialCompareA = aVal;
              state.spatialCompareB = bVal;
              renderSpatialCockpit();
            }
          },
        },
        [
          inputA,
          el('span', { className: 'spatial-vs-label', text: 'VS' }),
          inputB,
          el('button', { type: 'submit', className: 'spatial-action-btn is-accent', text: tr('开始对照', 'Compare') }),
        ]
      );
      const presetBar = el(
        'div',
        { className: 'spatial-compare-presets' },
        SPATIAL_COMPARE_PRESETS.map((pr) => {
          const active = pr.a.toLowerCase() === entA.toLowerCase() && pr.b.toLowerCase() === entB.toLowerCase();
          return el('button', {
            type: 'button',
            className: `spatial-chip ${active ? 'is-active' : ''}`.trim(),
            text: pr.label,
            onClick: () => {
              state.spatialCompareA = pr.a;
              state.spatialCompareB = pr.b;
              renderSpatialCockpit();
            },
          });
        })
      );
      hudTop.appendChild(el('div', { className: 'spatial-compare-controls' }, [cmpForm, presetBar]));
    }

    const buildWing = (label, list, sideCls) => {
      const p01 = list.filter((n) => n.tier === 'P0' || n.tier === 'P1').length;
      const avg = list.length ? (list.reduce((acc, x) => acc + Number(x.score || 0), 0) / list.length).toFixed(2) : '--';
      const srcCount = new Set(list.map((n) => n.source)).size;
      let latestIso = '';
      let latestMs = -1;
      for (const x of list) {
        const iso = x.collected_at || x.published_at || '';
        const ms = Date.parse(iso);
        if (Number.isFinite(ms) && ms > latestMs) {
          latestMs = ms;
          latestIso = iso;
        }
      }
      const latest = latestIso ? fmtTime(latestIso).slice(5, 16) : '--';
      const wing = el('section', { className: `spatial-3d-panel spatial-compare-wing ${sideCls}`, 'aria-label': tr(`${label} 对比侧翼`, `${label} comparison wing`) });
      wing.style.width = '432px';
      wing.style.height = '320px';
      wing.appendChild(
        el('div', { className: 'spatial-panel-head' }, [
          el('div', { className: 'spatial-compare-head' }, [
            el('h3', { className: 'spatial-wing-title', text: label }),
            el('span', { className: 'spatial-wing-sub', text: tr(`命中 ${list.length} 组事件 · ${srcCount} 个信源`, `${list.length} events · ${srcCount} sources`) }),
          ]),
          el('div', { className: 'spatial-compare-metrics' }, [
            el('span', { text: `P0/P1: ${p01}` }),
            el('span', { text: tr(`均分：${avg}`, `Avg: ${avg}`) }),
            el('span', { text: tr(`最新：${latest}`, `Latest: ${latest}`) }),
          ]),
        ])
      );
      const listEl = el('div', { className: 'spatial-compare-list' });
      if (!list.length) {
        listEl.appendChild(el('p', { className: 'spatial-wing-sub', text: tr(`当前时间窗内暂无命中「${label}」的情报事件。`, `No matching events for "${label}" in this time window.`) }));
      } else {
        for (const n of list.slice(0, 8)) {
          const tCls = n.tier === 'P0' ? 'is-p0' : (n.tier === 'P1' ? 'is-p1' : 'is-p2');
          const cmpTitle = stripLeadingEmoji(isEn() ? (n.english_title || (!I18N.hasCjk(n.orig_title) && n.orig_title) || n.title) : (n.title || n.orig_title));
          listEl.appendChild(
            el(
              'button',
              {
                type: 'button',
                className: 'spatial-rel-item',
                onClick: () => openSpatialInspect(n.item_id),
              },
              [
                el('div', { className: 'spatial-card-badges' }, [
                  el('span', { className: `sp-badge ${tCls}`, text: `${n.tier} · ${Number(n.score || 0).toFixed(1)}` }),
                  el('span', { className: 'spatial-wing-sub', text: `${stripLeadingEmoji(n.source)} · ${fmtTime(n.collected_at).slice(5, 16)}` }),
                ]),
                el('span', { className: 'spatial-rel-title', text: cmpTitle }),
                n.why_it_matters ? el('span', { className: 'spatial-compare-why', text: itemDisplaySummary(n, 160) || n.why_it_matters }) : null,
              ]
            )
          );
        }
      }
      wing.appendChild(listEl);
      wing.appendChild(
        el('div', { className: 'spatial-panel-foot' }, [
          el('span', {
            className: 'spatial-wing-sub',
            text: list.length > 2
              ? tr(`共 ${list.length} 组 · 列表可滚轮查看全部`, `${list.length} total · scroll to view all`)
              : tr(`共 ${list.length} 组`, `${list.length} total`),
          }),
        ])
      );
      return wing;
    };

    const leftWall = buildWing(entA, listA, 'is-left');
    const rightWall = buildWing(entB, listB, 'is-right');

    const overlapBox = el('div', { className: 'spatial-3d-panel spatial-compare-overlap' }, [
      el('div', { className: 'spatial-panel-head' }, [
        el('div', { className: 'spatial-compare-head' }, [
          el('h4', { className: 'spatial-sec-label', text: tr(`交叉关联事件（同时提及「${entA}」与「${entB}」）`, `Co-Mentioned Overlap ("${entA}" & "${entB}")`) }),
          el('span', {
            className: 'spatial-wing-sub',
            text: overlap.length > 2
              ? tr(`共 ${overlap.length} 组 · 滚轮查看全部`, `${overlap.length} total · scroll`)
              : tr(`共 ${overlap.length} 组`, `${overlap.length} total`),
          }),
        ]),
      ]),
    ]);
    overlapBox.style.width = '660px';
    overlapBox.style.height = '108px';
    const ovScroll = el('div', { className: 'spatial-panel-scroll' });
    if (!overlap.length) {
      ovScroll.appendChild(el('span', {
        className: 'spatial-wing-sub',
        text: tr(
          '当前时间窗内暂无同时提及两者的交叉事件（点击左右任意事件均可飞镜解剖，按 Esc 返回对照台）。',
          'No co-mentioned overlap events in this window (click any event on either wing to inspect; Esc returns).'
        ),
      }));
    } else {
      for (const ov of overlap.slice(0, 6)) {
        const ovTitle = stripLeadingEmoji(isEn() ? (ov.english_title || (!I18N.hasCjk(ov.orig_title) && ov.orig_title) || ov.title) : (ov.title || ov.orig_title));
        ovScroll.appendChild(
          el(
            'button',
            {
              type: 'button',
              className: 'spatial-rel-item',
              onClick: () => openSpatialInspect(ov.item_id),
            },
            [
              el('span', { className: 'spatial-rel-title', text: `[${ov.tier} · ${Number(ov.score || 0).toFixed(1)}] ${ovTitle}` }),
            ]
          )
        );
      }
    }
    overlapBox.appendChild(ovScroll);

    viewport.appendChild(leftWall);
    viewport.appendChild(rightWall);
    viewport.appendChild(overlapBox);
    return [
      { el: leftWall,   x: -4.85, y:  0.76, z: 0.2, rx:  0.00, ry:  0.34, rz: 0, wPx: 432, hPx: 320, tier: 'P2', role: 'compare-left' },
      { el: rightWall,  x:  4.85, y:  0.76, z: 0.2, rx:  0.00, ry: -0.34, rz: 0, wPx: 432, hPx: 320, tier: 'P1', role: 'compare-right' },
      { el: overlapBox, x:  0.00, y: -2.84, z: 1.4, rx: -0.16, ry:  0.00, rz: 0, wPx: 660, hPx: 108, tier: 'P2', role: 'lower' },
    ];
  }

  function resetSpatialToHall(targetMode) {
    dismissToast();
    stopSpatial4dPlayback();
    state.spatialMode = targetMode || (state.spatialMode === 'hall' || state.spatialMode === 'focus' ? 'hall' : 'panorama');
    state.spatialChipId = 'all';
    state.spatialSectorFilterId = '';
    state.spatialHoveredId = '';
    state.spatialHoveredCandidates = [];
    if (state.holoEngine) state.holoEngine.setHoveredNode('');
    state.spatialHours = 0;
    state.spatialQuery = '';
    state.spatialParsedCriteria = null;
    state.spatialParsedExplain = '';
    state.spatialPage = 0;
    state.holoTableMode = false;
    const inp = $('spatialIntentInput');
    if (inp) inp.value = '';
    renderSpatialCockpit();
  }

  async function submitSpatialIntent(rawQuery) {
    const q = String(rawQuery || '').trim();
    if (!q) {
      resetSpatialToHall(state.spatialMode === 'panorama' ? 'panorama' : 'hall');
      return;
    }
    dismissToast();
    state.holoTableMode = false;
    // 1. Zero-latency local dual-entity compare detection ("对比 Claude 和 Codex" / "OpenAI vs DeepSeek")
    const cmpPair = spatialExtractComparePair(q);
    if (cmpPair) {
      stopSpatial4dPlayback();
      state.spatialCompareA = cmpPair[0];
      state.spatialCompareB = cmpPair[1];
      state.spatialQuery = q;
      state.spatialMode = 'compare';
      renderSpatialCockpit();
      showToast(tr(`已切换双实体对照台：${cmpPair[0]} vs ${cmpPair[1]}`, `Switched to Dual Compare: ${cmpPair[0]} vs ${cmpPair[1]}`));
      return;
    }

    // 2. Immediate local feedback (in 4D Panorama stays in-place highlighting matching pillars + entity timeline!)
    state.spatialQuery = q;
    state.spatialChipId = 'all';
    state.spatialSectorFilterId = '';
    state.spatialParsedCriteria = null;
    state.spatialParsedExplain = '';
    state.spatialPage = 0;
    if (state.spatialMode !== 'panorama') {
      state.spatialMode = 'focus';
    }
    renderSpatialCockpit();

    if (state.publicShowcase) {
      const parsed = parseLocalPublicFilterQuery(q);
      if (Array.isArray(parsed.compare_entities) && parsed.compare_entities.length === 2) {
        stopSpatial4dPlayback();
        state.spatialCompareA = parsed.compare_entities[0];
        state.spatialCompareB = parsed.compare_entities[1];
        state.spatialMode = 'compare';
      } else {
        state.spatialParsedCriteria = parsed.criteria || null;
        state.spatialParsedExplain = parsed.explanation || '';
        if (state.spatialMode !== 'panorama') state.spatialMode = 'focus';
      }
      renderSpatialCockpit();
      return;
    }

    try {
      const parsed = await apiJson('/api/lenses/parse', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: q, lang: I18N.getLang() }),
      });
      if (state.spatialQuery !== q) return;
      if (Array.isArray(parsed.compare_entities) && parsed.compare_entities.length === 2) {
        stopSpatial4dPlayback();
        state.spatialCompareA = parsed.compare_entities[0];
        state.spatialCompareB = parsed.compare_entities[1];
        state.spatialMode = 'compare';
      } else {
        state.spatialParsedCriteria = parsed.criteria || null;
        state.spatialParsedExplain = parsed.explanation || '';
        if (state.spatialMode !== 'panorama') state.spatialMode = 'focus';
      }
      renderSpatialCockpit();
    } catch (_) {
      // Keep instant local keyword filter active gracefully
    }
  }

  function renderSpatialCockpit() {
    const stage = $('spatialStage');
    const viewport = $('spatialViewport');
    const deckBar = $('spatialDeckBar');
    const tlBar = $('spatial4dTimelineBar');
    const sumBar = $('spatial4dSummaryBar');
    const blindDrawer = $('spatialBlindspotDrawer');
    const overlayLayer = $('spatialOverlayLayer');
    const modeSummary = $('spatialModeSummary');
    const tel = $('holoTelemetry');
    if (!viewport) return;

    // Sync top mode tabs & time pills (clear mode tab highlight while inside State 3 Inspect!)
    const activeTabMode = state.spatialMode === 'inspect'
      ? ''
      : (state.spatialMode === 'focus' ? 'hall' : state.spatialMode);
    document.querySelectorAll('[data-spatial-mode]').forEach((btn) => {
      const isAct = !state.holoTableMode && Boolean(activeTabMode) && btn.dataset.spatialMode === activeTabMode;
      btn.classList.toggle('is-active', isAct);
      btn.setAttribute('aria-selected', String(isAct));
    });
    document.querySelectorAll('[data-spatial-hours]').forEach((btn) => {
      const isAct = Number(btn.dataset.spatialHours || 0) === state.spatialHours;
      btn.classList.toggle('is-active', isAct);
      btn.setAttribute('aria-pressed', String(isAct));
    });
    const tblBtn = $('holoTableToggleBtn');
    if (tblBtn) {
      tblBtn.classList.toggle('is-active', state.holoTableMode);
      tblBtn.setAttribute('aria-pressed', String(state.holoTableMode));
    }

    renderSpatialQuickChips();
    const { rawMatched, events } = getSpatialFilteredEvents();
    renderSpatialActiveStrip(events.length, rawMatched.length);

    const isPanorama = !state.holoTableMode && state.spatialMode === 'panorama';
    const isCardStage = !state.holoTableMode && state.spatialMode !== 'panorama';
    document.body.classList.toggle('is-holo-table', Boolean(state.holoTableMode));
    const wsBody = $('spatialWorkspaceBody');
    if (wsBody) {
      wsBody.classList.toggle('is-hidden', state.holoTableMode);
    }
    if (stage) {
      stage.dataset.mode = state.spatialMode;
      stage.classList.toggle('is-hidden', state.holoTableMode);
    }
    if (tlBar) tlBar.classList.toggle('is-hidden', !isPanorama);
    if (sumBar) sumBar.classList.toggle('is-hidden', !isPanorama);
    if (blindDrawer && !isPanorama) blindDrawer.classList.add('is-hidden');
    if (deckBar) deckBar.classList.toggle('is-hidden', !isCardStage);
    if (overlayLayer) overlayLayer.classList.toggle('is-hidden', !isPanorama);
    if (!isPanorama) {
      const rail = $('spatialIntelRail');
      if (rail) rail.classList.add('is-hidden');
      const rBtn = $('spatialRailToggleBtn');
      if (rBtn) rBtn.classList.add('is-hidden');
    }

    if (state.holoTableMode) {
      stopSpatial4dPlayback();
      if (modeSummary) {
        modeSummary.textContent = tr(
          `同步无障碍数据表 · 共 ${events.length} 组独立事件（与 4D 舞台实时联动）`,
          `Synchronized accessible table · ${events.length} unique events (live-linked to 4D stage)`
        );
      }
      renderHoloTable(events);
      return;
    }
    const tblWrap = $('holoTableWrap');
    if (tblWrap) tblWrap.classList.add('is-hidden');

    if (state.holoEngine) {
      state.holoEngine.setMode(state.spatialMode, state.spatialFormation, state.spatial4DProjection);
      requestAnimationFrame(() => state.holoEngine && state.holoEngine.resize());
    }

    const is3D = state.holoEngine ? state.holoEngine.isActive3D() : window.innerWidth > 980;
    const isArcOrFocus = state.spatialMode === 'hall' || state.spatialMode === 'focus';
    const projBtn = $('spatial4dProjBtn');
    if (projBtn) {
      const isPrism = state.spatial4DProjection === 'prism';
      projBtn.textContent = isPrism ? t('holo.toAstrolabe') : t('holo.toPrism');
      projBtn.setAttribute('aria-pressed', String(isPrism));
      projBtn.classList.toggle('is-active', isPrism);
      projBtn.classList.toggle('is-hidden', !isPanorama);
    }
    const fmtBtn = $('spatialFormationBtn');
    if (fmtBtn) {
      const isCorr = state.spatialFormation === 'corridor';
      fmtBtn.textContent = isCorr ? t('holo.toArc') : t('holo.toCorridor');
      fmtBtn.setAttribute('aria-pressed', String(isCorr));
      fmtBtn.classList.toggle('is-active', isCorr);
      fmtBtn.classList.toggle('is-hidden', !isArcOrFocus);
    }
    const sandBtn = $('spatialSandtableBtn');
    if (sandBtn) {
      sandBtn.textContent = isPanorama ? t('holo.topDown') : tr('俯视沙盘', 'Sandtable');
      sandBtn.classList.toggle('is-hidden', !isPanorama && !isArcOrFocus);
    }
    const hudHint = $('spatialHudHint');
    if (hudHint) {
      if (isPanorama) {
        hudHint.textContent = tr(
          '拖动 360° 环视全局 · 悬停光柱秒显详情 · 点击光柱或标签飞镜解剖 · 下方拖动 4D 时间回放',
          'Drag to orbit 360° · Hover spires for details · Click to dissect · Scrub 4D playback below'
        );
      } else if (state.spatialMode === 'inspect') {
        hudHint.textContent = tr(
          '拖动可微调三翼视角 · 滚轮滚动正文与侧翼 · 按 Esc 无损返回原 4D 视角',
          'Drag to tilt wings · Scroll center & wings · Press Esc to restore 4D camera'
        );
      } else if (state.spatialMode === 'compare') {
        hudHint.textContent = tr(
          '拖动旋转双墙视角 · 滚轮浏览对比列表 · 点击事件飞镜解剖',
          'Drag to orbit compare walls · Scroll event lists · Click any card to inspect'
        );
      } else {
        hudHint.textContent = tr(
          '拖动画布自由旋转三维视角 · 滚轮拉近拉远 · 点击任意全息屏飞镜解剖',
          'Drag canvas to orbit · Scroll to zoom · Click any hologram card to dissect'
        );
      }
    }

    const modeDescMap = is3D
      ? {
          panorama: state.spatial4DProjection === 'prism'
            ? tr('4D 时空棱镜（X=板块 · Y=分值高度 · Z=真实时间轴 · 滑动切面回放）', '4D Space-Time Prism (X=Domains · Y=Score · Z=Timeline · Sliding slice)')
            : tr('4D 全局星盘（全量情报全景纵览 · 外扩环=时间演化 · 柱高=情报价值）', '4D Global Astrolabe (Full corpus · Outward rings=Time · Height=Score)'),
          hall: tr(
            `焦点剧场（${state.spatialFormation === 'corridor' ? '三维纵深走廊' : '120° 弧形全息剧场'} · 卡片精读）`,
            `Focal Theater (${state.spatialFormation === 'corridor' ? '3D Depth Corridor' : '120° Holographic Arc'} · Card Reader)`
          ),
          focus: tr(
            `焦点聚焦（已筛选出 ${events.length} 组相关事件 · 可拖动旋转视角）`,
            `Focus Mode (${events.length} matched events · Drag to orbit)`
          ),
          inspect: tr('三维三翼解剖台（0° 平面高清阅读 · 光束直连证据链 · 按 Esc 返回）', '3-Wing Dissection Desk (0° Flat Reading · Live Evidence · Esc to Return)'),
          compare: tr(`三维双实体对照墙（${state.spatialCompareA} vs ${state.spatialCompareB}）`, `3D Dual-Entity Compare Wall (${state.spatialCompareA} vs ${state.spatialCompareB})`),
        }
      : {
          panorama: tr('4D 全局态势（移动端自适应平面视图 · 保留 4D 时间轴与盲区摘要）', '4D Global Situation (Mobile flat stack with 4D timeline & blind spots)'),
          hall: tr('今日焦点列表（移动端自适应平面视图）', "Today's Focus List (Mobile flat view)"),
          focus: tr(`意图聚焦（已筛选出 ${events.length} 组相关事件 · 平面视图）`, `Intent Focus (${events.length} matched events · Flat view)`),
          inspect: tr('三翼证据解剖（移动端高清阅读 · 按 Esc 返回）', '3-Wing Evidence Dissection (Mobile reader · Esc to return)'),
          compare: tr(`双实体对照（${state.spatialCompareA} vs ${state.spatialCompareB}）`, `Dual Compare (${state.spatialCompareA} vs ${state.spatialCompareB})`),
        };
    if (modeSummary) modeSummary.textContent = modeDescMap[state.spatialMode] || modeDescMap.panorama;

    const telData = (state.holoData && state.holoData.telemetry) || {};
    if (tel) {
      tel.textContent = tr(
        `独立事件 ${events.length} 组 · 匹配报道 ${rawMatched.length} / 总入库 ${telData.total_nodes ?? 0} 条 · P0 ${telData.p0_count ?? 0} · P1 ${telData.p1_count ?? 0}`,
        `${events.length} unique events · ${rawMatched.length} matched / ${telData.total_nodes ?? 0} stored · P0 ${telData.p0_count ?? 0} · P1 ${telData.p1_count ?? 0}`
      );
    }

    clearEl(viewport);
    const hudTop = $('spatialStageHudTop');
    const pagWrap = $('spatialPagination');

    if (isPanorama) {
      if (hudTop) {
        clearEl(hudTop);
        hudTop.classList.add('is-hidden');
      }
      const pano = spatialBuild4DLayout();
      state.spatialPanoCache = pano;
      renderSpatial4dSummaryAndTimeline(pano);
      renderSpatial4dHoverHud();
      renderSpatialIntelRail(true);
      if (state.holoEngine) {
        state.holoEngine.setPanels([]);
        state.holoEngine.setPanorama(pano);
        requestAnimationFrame(() => state.holoEngine && state.holoEngine.resize());
      }
      if (!is3D) {
        renderSpatialPanoramaFlatMobile(viewport, pano);
      }
      return;
    }

    // Card-based modes (Focal Theater, 3-Wing Inspect, Twin Compare Walls)
    renderSpatial4dOverlay(null);
    renderSpatial4dHoverHud();
    let panelSpecs = [];
    if (state.spatialMode === 'inspect') {
      if (pagWrap) pagWrap.classList.add('is-hidden');
      panelSpecs = renderSpatialInspectView(viewport, hudTop);
    } else if (state.spatialMode === 'compare') {
      if (pagWrap) pagWrap.classList.add('is-hidden');
      panelSpecs = renderSpatialCompareView(viewport, hudTop);
    } else {
      panelSpecs = renderSpatialArcView(viewport, hudTop, events);
      const totalPages = Math.max(1, Math.ceil(events.length / 5));
      if (pagWrap) pagWrap.classList.toggle('is-hidden', events.length === 0);
      if ($('spatialPageIndicator')) {
        $('spatialPageIndicator').textContent = tr(`第 ${state.spatialPage + 1} / ${totalPages} 组`, `Group ${state.spatialPage + 1} / ${totalPages}`);
      }
      if ($('spatialPrevPageBtn')) $('spatialPrevPageBtn').disabled = state.spatialPage <= 0;
      if ($('spatialNextPageBtn')) $('spatialNextPageBtn').disabled = state.spatialPage >= totalPages - 1;
    }

    if (state.holoEngine) {
      state.holoEngine.setPanels(panelSpecs);
    }
  }

  async function loadHoloWorkspace() {
    const seq = ++state.holoSeq;
    const p = new URLSearchParams({ scope: state.scope });
    if (state.tier) p.set('tiers', state.tier);
    if (state.topic) p.set('topics', state.topic);
    if (state.source) p.set('sources', state.source);
    if (state.analysisMode) p.set('analysis_mode', state.analysisMode);
    if (state.unreadOnly && !state.publicShowcase) p.set('unread_only', 'true');
    if (state.hoursAgo) p.set('hours_ago', String(state.hoursAgo));
    appendLensQueryParams(p);

    try {
      const data = await apiJson(`/api/analytics/holo?${p.toString()}`);
      if (seq !== state.holoSeq) return;
      state.holoData = data;
      try {
        const engine = ensureHoloEngine();
        if (engine) {
          engine.resize();
          engine.setMode(state.spatialMode, state.spatialFormation, state.spatial4DProjection);
        }
      } catch (engErr) {
        const notice = $('holoFallbackNotice');
        if (notice) {
          notice.className = 'inline-notice';
          notice.textContent = tr(
            `三维光栅背景已降级（${engErr.message || engErr}），4D 时间轴与情报交互不受影响。`,
            `3D WebGL background fell back (${engErr.message || engErr}); 4D timeline and controls remain active.`
          );
        }
      }
      renderSpatialCockpit();
    } catch (err) {
      if (seq !== state.holoSeq) return;
      showToast(tr(`空间情报数据加载失败：${err.message}`, `Failed to load spatial data: ${err.message}`));
    }
  }

  function renderHoloTable(events) {
    const wrap = $('holoTableWrap');
    if (!wrap) return;
    wrap.classList.remove('is-hidden');
    const rows = Array.isArray(events) ? events : [];
    renderDataTable(
      wrap,
      isEn()
        ? ['Priority', 'Title', 'Direction', 'Source', 'Score', 'Time', 'Action']
        : ['优先级', '情报标题', '关注方向', '信源', '评分', '时间', '操作'],
      rows.slice(0, 60).map((n) => [
        makePill(n.tier, tierPillClass(n.tier)),
        el('span', { text: isEn() ? (n.english_title || (!I18N.hasCjk(n.orig_title) && n.orig_title) || n.title) : (n.title || n.orig_title) }),
        el('span', { text: topicDisplayName(n.topic_id || n.topic_name, n.topic_name || tr('综合态势', 'General'), true) }),
        el('span', { text: n.source || '' }),
        el('span', { className: 'tabular', text: Number(n.score || 0).toFixed(2) }),
        el('span', { className: 'meta-mono', text: fmtTime(n.collected_at).slice(5, 16) }),
        el('button', {
          type: 'button',
          className: 'table-action-btn',
          text: tr('三翼解剖', 'Dissect'),
          onClick: () => openSpatialInspect(n.item_id),
        }),
      ]),
      [4]
    );
  }

  /* ===================== DESKTOP VOICE PLAYBACK & MOBILE PAIRING ===================== */

  function stopDesktopVoice() {
    const audio = $('desktopVoiceAudio');
    if (audio) {
      audio.pause();
      audio.currentTime = 0;
    }
    if ('speechSynthesis' in window) window.speechSynthesis.cancel();
    state.voiceSpeaking = false;
    if (state.holoEngine) state.holoEngine.setVoiceSpeaking(false, '');
    const bar = $('desktopVoiceBar');
    if (bar) bar.classList.add('is-hidden');
  }

  async function playBroadcastOnDesktop(rec) {
    if (!rec) return;
    const bar = $('desktopVoiceBar');
    if (bar) bar.classList.remove('is-hidden');
    if ($('desktopVoiceTitle')) $('desktopVoiceTitle').textContent = rec.title || tr('ARGUS 语音播报', 'ARGUS Voice Briefing');
    if ($('desktopVoiceScript')) $('desktopVoiceScript').textContent = rec.script_text || '';
    const firstItemId = Array.isArray(rec.item_ids) && rec.item_ids.length ? rec.item_ids[0] : '';
    state.voiceSpeaking = true;
    if (state.holoEngine) state.holoEngine.setVoiceSpeaking(true, firstItemId);

    const audio = $('desktopVoiceAudio');
    if (rec.audio_ready && rec.audio_url && audio) {
      audio.src = rec.audio_url;
      audio.onended = () => {
        state.voiceSpeaking = false;
        if (state.holoEngine) state.holoEngine.setVoiceSpeaking(false, '');
      };
      try {
        await audio.play();
        return;
      } catch (_) {}
    }
    if ('speechSynthesis' in window && rec.script_text) {
      window.speechSynthesis.cancel();
      const u = new SpeechSynthesisUtterance(rec.script_text);
      u.lang = I18N.speechLang(rec.script_text);
      u.rate = 1.06;
      u.onend = () => {
        state.voiceSpeaking = false;
        if (state.holoEngine) state.holoEngine.setVoiceSpeaking(false, '');
      };
      window.speechSynthesis.speak(u);
    }
  }

  async function speakVoiceTarget(payload, playLocally) {
    if (state.inFlight.has('voice_speak')) return;
    state.inFlight.add('voice_speak');
    try {
      const reqBody = Object.assign({ max_items: 5, lang: I18N.getLang() }, payload || {});
      if (!reqBody.item_id && !reqBody.brief_id && !reqBody.lens_id && !reqBody.criteria) {
        if (state.activeLensId) reqBody.lens_id = state.activeLensId;
        else if (state.customCriteria) reqBody.criteria = state.customCriteria;
      }
      showToast(tr('正在合成语音播报...', 'Synthesizing voice briefing...'));
      const rec = await apiJson('/api/voice/speak', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(reqBody),
      });
      if (playLocally) {
        await playBroadcastOnDesktop(rec);
        showToast(rec.audio_ready
          ? tr('正在播报高清神经语音（已同步推至在线手机）', 'Playing HD neural voice (synced to connected phones)')
          : tr('已切换本地浏览器语音播报', 'Playing via local browser speech synthesis'));
      } else {
        showToast(tr(`已将语音播报推送至在线手机队列：${rec.title}`, `Sent voice briefing to phone queue: ${rec.title}`));
      }
      if (state.workspace === 'memory') loadMemoryWorkspace();
    } catch (err) {
      showToast(tr(`语音播报失败：${err.message}`, `Voice briefing failed: ${err.message}`));
    } finally {
      state.inFlight.delete('voice_speak');
    }
  }

  function closeQrModal() {
    state.qrModalOpen = false;
    state.qrModalSeq += 1;
    state.qrModalCopyUrl = '';
    const modal = $('mobileQrModal');
    const bd = $('qrModalBackdrop');
    if (modal) modal.classList.add('is-hidden');
    if (bd) bd.classList.add('is-hidden');
    syncOverlayScrollLock();
    if (state.qrModalTimer) {
      clearInterval(state.qrModalTimer);
      state.qrModalTimer = null;
    }
    const slot = $('qrModalSlot');
    if (slot) clearEl(slot);
    if ($('qrModalModeTabs')) clearEl($('qrModalModeTabs'));
    if ($('qrModalUrlDisplay')) $('qrModalUrlDisplay').textContent = '';
    if ($('qrModalModeNote')) $('qrModalModeNote').textContent = '';
    if ($('qrModalCountdown')) $('qrModalCountdown').textContent = '';
    if ($('qrModalDevicesList')) clearEl($('qrModalDevicesList'));
    if (state.lastFocusBeforeQrModal && typeof state.lastFocusBeforeQrModal.focus === 'function') {
      state.lastFocusBeforeQrModal.focus();
      state.lastFocusBeforeQrModal = null;
    }
  }

  async function refreshQrModalContent(requestedEndpointId) {
    if (!state.qrModalOpen) return;
    if (typeof requestedEndpointId === 'string') {
      state.qrModalEndpointId = requestedEndpointId;
    }
    const seq = ++state.qrModalSeq;
    if (state.qrModalTimer) {
      clearInterval(state.qrModalTimer);
      state.qrModalTimer = null;
    }
    const slot = $('qrModalSlot');
    const epMeta = $('qrModalEndpointMeta');
    const modeTabs = $('qrModalModeTabs');
    const urlEl = $('qrModalUrlDisplay');
    const noteEl = $('qrModalModeNote');
    const cdEl = $('qrModalCountdown');
    const devBox = $('qrModalDevicesList');
    const refreshBtn = $('qrModalRefreshBtn');
    if (refreshBtn) refreshBtn.disabled = true;
    if (slot) slot.textContent = tr('正在生成安全一次性二维码...', 'Generating secure one-time QR code...');
    if (urlEl) urlEl.textContent = '';
    if (noteEl) noteEl.textContent = '';
    if (cdEl) cdEl.textContent = '';
    try {
      const data = await apiJson('/api/mobile/pairing/issue', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          device_label: tr('手机语音伴侣', 'Mobile Voice Companion'),
          ttl_seconds: 180,
          endpoint_id: state.qrModalEndpointId || '',
          lang: I18N.getLang(),
        }),
      });
      if (seq !== state.qrModalSeq || !state.qrModalOpen) return;
      state.qrModalEndpointId = data.selected_endpoint_id || '';
      state.qrModalCopyUrl = data.pair_url_copy || '';
      const ep = data.endpoints || {};
      const options = Array.isArray(ep.options) ? ep.options : [];
      if (modeTabs) {
        clearEl(modeTabs);
        for (const opt of options) {
          const active = opt.id === data.selected_endpoint_id;
          modeTabs.appendChild(
            el('button', {
              type: 'button',
              className: `qr-mode-tab ${active ? 'is-active' : ''}`.trim(),
              'aria-pressed': String(active),
              text: opt.label,
              onClick: () => refreshQrModalContent(opt.id),
            })
          );
        }
      }
      if (slot) {
        clearEl(slot);
        slot.appendChild(
          el('img', {
            className: 'qr-modal-img',
            src: data.qr_svg_data_uri,
            alt: tr('ARGUS 手机安全配对二维码', 'ARGUS Secure Mobile Pairing QR Code'),
            width: 224,
            height: 224,
          })
        );
      }
      const isHttps = String(data.pair_url_display || '').startsWith('https://');
      const isLan = data.selected_mode === 'lan_wifi' || data.selected_mode === 'lan_eth';
      if (epMeta) {
        epMeta.textContent = isLan
          ? tr(
              `同局域网 Wi-Fi 免 VPN 直连已就绪 · 在线手机 ${data.voice_clients_connected ?? 0} · 已配对 ${(data.active_sessions || []).length}`,
              `Home LAN Wi-Fi Ready (No VPN) · Connected ${data.voice_clients_connected ?? 0} · Paired ${(data.active_sessions || []).length}`
            )
          : (isHttps && ep.tailscale_https_ready
            ? tr(
                `Tailscale HTTPS 加密已就绪 · 在线手机 ${data.voice_clients_connected ?? 0} · 已配对 ${(data.active_sessions || []).length}`,
                `Tailscale HTTPS Ready · Connected ${data.voice_clients_connected ?? 0} · Paired ${(data.active_sessions || []).length}`
              )
            : tr(
                `手机播报伴侣 · 在线手机 ${data.voice_clients_connected ?? 0} · 已配对 ${(data.active_sessions || []).length}`,
                `Mobile Voice Companion · Connected ${data.voice_clients_connected ?? 0} · Paired ${(data.active_sessions || []).length}`
              ));
      }
      if (urlEl) urlEl.textContent = data.pair_url_display || '';
      if (noteEl) noteEl.textContent = data.selected_note || '';
      if (state.qrModalTimer) clearInterval(state.qrModalTimer);
      const expMs = Date.parse(data.expires_at || '') || (Date.now() + Number(data.ttl_seconds || 180) * 1000);
      const updateCd = () => {
        if (!cdEl || !state.qrModalOpen || seq !== state.qrModalSeq) return false;
        const rem = Math.max(0, Math.round((expMs - Date.now()) / 1000));
        if (rem <= 0) {
          if (state.qrModalTimer) {
            clearInterval(state.qrModalTimer);
            state.qrModalTimer = null;
          }
          state.qrModalCopyUrl = '';
          if (slot) {
            clearEl(slot);
            slot.textContent = tr('二维码已过期，请点击下方「刷新二维码」重新生成。', 'QR code expired. Click "Refresh QR" below to issue a new one.');
          }
          cdEl.textContent = tr('当前二维码已过期，请点击下方「刷新二维码」重新生成。', 'QR code expired. Click "Refresh QR" below to issue a new one.');
          return false;
        }
        cdEl.textContent = isLan
          ? tr(
              `一次性配对码剩余 ${rem} 秒有效（用 iPhone 原生相机扫码，同 Wi-Fi 秒开 Safari，扫码后自动失效）`,
              `One-time code expires in ${rem}s (scan with phone camera on home Wi-Fi; single-use)`
            )
          : tr(
              `一次性配对码剩余 ${rem} 秒有效（手机开启 Tailscale / 小火箭内置 Tailscale 后用原生相机扫码）`,
              `One-time code expires in ${rem}s (enable Tailscale on phone and scan with camera)`
            );
        return true;
      };
      if (updateCd()) {
        state.qrModalTimer = setInterval(updateCd, 1000);
      }

      if (devBox) {
        clearEl(devBox);
        const sessions = data.active_sessions || [];
        if (!sessions.length) {
          devBox.appendChild(el('p', {
            className: 'empty-hint',
            text: tr('当前尚未绑定手机，用 iPhone 系统相机扫上方二维码即可完成配对。', 'No paired phones yet. Scan the QR code above with your phone camera.'),
          }));
        } else {
          for (const s of sessions) {
            devBox.appendChild(
              el('div', { className: 'compact-row' }, [
                el('div', { className: 'compact-row-main' }, [
                  el('strong', { text: `${s.device_label} (${s.session_id})` }),
                  el('span', { className: 'meta-caption', text: tr(`最近活跃 ${fmtTime(s.last_seen_at).slice(5, 16)}`, `Last active ${fmtTime(s.last_seen_at).slice(5, 16)}`) }),
                ]),
                el('button', {
                  type: 'button',
                  className: 'btn-ghost btn-sm',
                  text: tr('吊销', 'Revoke'),
                  onClick: async () => {
                    await apiJson(`/api/mobile/sessions/${encodeURIComponent(s.session_id)}`, { method: 'DELETE' });
                    showToast(tr(`已吊销手机会话 ${s.session_id}`, `Revoked mobile session ${s.session_id}`));
                    refreshQrModalContent();
                  },
                }),
              ])
            );
          }
        }
      }
    } catch (err) {
      if (seq !== state.qrModalSeq || !state.qrModalOpen) return;
      if (slot) slot.textContent = tr(`二维码生成失败：${err.message}`, `Failed to generate QR: ${err.message}`);
    } finally {
      if (refreshBtn && seq === state.qrModalSeq) refreshBtn.disabled = false;
    }
  }

  function openMobileQrModal(triggerEl) {
    setMobileToolsOpen(false);
    state.lastFocusBeforeQrModal = triggerEl || document.activeElement;
    state.qrModalOpen = true;
    const modal = $('mobileQrModal');
    const bd = $('qrModalBackdrop');
    if (bd) bd.classList.remove('is-hidden');
    if (modal) {
      modal.classList.remove('is-hidden');
      syncOverlayScrollLock();
      modal.focus();
    }
    refreshQrModalContent();
  }

  function renderVoiceAndMobilePanel(ops, mobSess, voiceHist) {
    const pol = (ops && ops.delivery_policy) || {};
    const setVal = (id, v) => {
      const n = $(id);
      if (n && v !== undefined && v !== null) n.value = String(v);
    };
    setVal('setSystemLangSelect', pol.language || I18N.getLang());
    setVal('setVoiceEngineSelect', pol.voice_engine || 'edge_tts');
    setVal('setVoiceNameSelect', pol.voice_name || 'zh-CN-YunxiNeural');
    setVal('setVoiceRateSelect', pol.voice_rate || '+6%');
    setVal('setVoiceTitleInput', pol.voice_address_title || tr('指挥官', 'Commander'));
    setVal('setVoiceAutoSelect', String(pol.voice_auto_on_collect !== false));
    setVal('setVoiceMinTierSelect', pol.voice_min_tier || 'P1');
    setVal('setMobileBaseUrlInput', pol.mobile_public_base_url || '');
    setVal('setTailscaleLoginInput', pol.tailscale_allowed_login || '');

    const histWrap = $('voiceHistoryList');
    if (histWrap) {
      clearEl(histWrap);
      const rows = Array.isArray(voiceHist) ? voiceHist : [];
      if (!rows.length) {
        histWrap.appendChild(el('p', {
          className: 'empty-hint',
          text: tr('尚无语音播报历史，点击右上角「本机试听播报」生成首条。', 'No voice broadcasts yet. Click "Test Voice Here" above to synthesize the first briefing.'),
        }));
      } else {
        for (const b of rows.slice(0, 6)) {
          histWrap.appendChild(
            el('div', { className: 'compact-row' }, [
              el('div', { className: 'compact-row-main' }, [
                el('strong', { text: b.title }),
                el('span', {
                  className: 'meta-caption',
                  text: tr(
                    `${b.priority_tier} · ${fmtTime(b.created_at).slice(5, 16)} · ${b.audio_ready ? '高清 MP3' : '本地朗读'} · 约 ${b.duration_est_sec}s`,
                    `${b.priority_tier} · ${fmtTime(b.created_at).slice(5, 16)} · ${b.audio_ready ? 'HD MP3' : 'Local TTS'} · ~${b.duration_est_sec}s`
                  ),
                }),
              ]),
              el('button', {
                type: 'button',
                className: 'btn-secondary btn-sm',
                text: tr('播放', 'Play'),
                onClick: () => playBroadcastOnDesktop(b),
              }),
            ])
          );
        }
      }
    }

    if (mobSess) {
      const ep = mobSess.endpoints || {};
      const epMeta = $('mobileEndpointMeta');
      if (epMeta) {
        epMeta.textContent = ep.tailscale_https_ready
          ? tr(
              `Tailscale HTTPS 就绪 · ${ep.recommended_base_url} · 在线客户端 ${mobSess.voice_clients_connected ?? 0}`,
              `Tailscale HTTPS Ready · ${ep.recommended_base_url} · Connected ${mobSess.voice_clients_connected ?? 0}`
            )
          : tr(
              `推荐地址 ${ep.recommended_base_url || '127.0.0.1:18520'} · 在线客户端 ${mobSess.voice_clients_connected ?? 0}`,
              `Recommended ${ep.recommended_base_url || '127.0.0.1:18520'} · Connected ${mobSess.voice_clients_connected ?? 0}`
            );
      }
      const devList = $('mobileDevicesList');
      if (devList) {
        clearEl(devList);
        const sessions = mobSess.sessions || [];
        if (!sessions.length) {
          devList.appendChild(el('p', {
            className: 'empty-hint',
            text: tr('当前无已配对手机设备。点击上方「生成一次性扫码配对码」绑定手机。', 'No paired mobile devices. Click "Generate One-Time QR Code" above to pair a phone.'),
          }));
        } else {
          for (const s of sessions) {
            devList.appendChild(
              el('div', { className: 'compact-row' }, [
                el('div', { className: 'compact-row-main' }, [
                  el('strong', { text: `${s.device_label} (${s.session_id})` }),
                  el('span', {
                    className: 'meta-caption',
                    text: tr(
                      `${s.tailscale_user ? `Tailscale: ${s.tailscale_user} · ` : ''}最近活跃 ${fmtTime(s.last_seen_at).slice(5, 16)} · 有效期至 ${fmtTime(s.expires_at).slice(5, 16)}`,
                      `${s.tailscale_user ? `Tailscale: ${s.tailscale_user} · ` : ''}Last active ${fmtTime(s.last_seen_at).slice(5, 16)} · Expires ${fmtTime(s.expires_at).slice(5, 16)}`
                    ),
                  }),
                ]),
                el('button', {
                  type: 'button',
                  className: 'btn-ghost btn-sm',
                  text: tr('吊销', 'Revoke'),
                  onClick: async () => {
                    await apiJson(`/api/mobile/sessions/${encodeURIComponent(s.session_id)}`, { method: 'DELETE' });
                    showToast(tr(`已吊销手机会话 ${s.session_id}`, `Revoked mobile session ${s.session_id}`));
                    loadMemoryWorkspace();
                  },
                }),
              ])
            );
          }
        }
      }
    }
  }

  function renderOpsPanel(ops) {
    if (!ops) return;
    const pol = ops.delivery_policy || {};
    const ch = ops.channels || {};
    const badges = $('channelStatusBadges');
    if (badges) {
      clearEl(badges);
      badges.appendChild(
        makePill(
          ch.ntfy && ch.ntfy.enabled
            ? (ch.ntfy.local_only ? tr('ntfy: 仅本机 127.0.0.1', 'ntfy: Loopback 127.0.0.1 only') : tr('ntfy: 已启用', 'ntfy: Enabled'))
            : tr('ntfy: 未启用', 'ntfy: Disabled'),
          ch.ntfy && ch.ntfy.enabled ? (ch.ntfy.local_only ? 'pill-warn' : 'pill-ok') : ''
        )
      );
      badges.appendChild(
        makePill(
          ch.webhook && ch.webhook.enabled ? `Webhook: ${ch.webhook.host_masked}` : tr('Webhook: 未配置', 'Webhook: Not configured'),
          ch.webhook && ch.webhook.enabled ? 'pill-ok' : ''
        )
      );
      badges.appendChild(
        makePill(
          ch.apprise && ch.apprise.enabled
            ? `Apprise: ${(ch.apprise.schemes || []).join(', ') || tr(`${ch.apprise.count}条`, `${ch.apprise.count} channels`)}`
            : tr('Apprise(手机通道): 未配置', 'Apprise (Mobile): Not configured'),
          ch.apprise && ch.apprise.enabled && !(ch.apprise.errors || []).length ? 'pill-ok' : ''
        )
      );
      ((ch.apprise && ch.apprise.errors) || []).forEach((msg) => {
        badges.appendChild(makePill(tr(`Apprise 无法投递 ${msg}`, `Apprise cannot deliver: ${msg}`), 'pill-danger'));
      });
      badges.appendChild(
        makePill(
          ops.reddit_oauth_configured ? tr('Reddit OAuth: 已配置', 'Reddit OAuth: Configured') : tr('Reddit OAuth: 未配置', 'Reddit OAuth: Not configured'),
          ops.reddit_oauth_configured ? 'pill-ok' : ''
        )
      );
    }

    const setVal = (id, v) => {
      const n = $(id);
      if (n && v !== undefined && v !== null) n.value = String(v);
    };
    setVal('setP0Input', pol.p0_threshold);
    setVal('setP1Input', pol.p1_threshold);
    setVal('setP2Input', pol.p2_threshold);
    setVal('setDndStartInput', pol.quiet_hours_start);
    setVal('setDndEndInput', pol.quiet_hours_end);
    setVal('setMaxHourInput', pol.max_pushes_per_hour);
    setVal('setMaxDayInput', pol.max_pushes_per_day);
    setVal('setNtfyUrlInput', pol.ntfy_base_url);
    setVal('setNtfyTopicInput', pol.ntfy_topic);
    const whIn = $('setWebhookInput');
    if (whIn) {
      whIn.value = '';
      whIn.placeholder = ch.webhook && ch.webhook.enabled
        ? tr(`已配置 (${ch.webhook.host_masked}) — 留空保持现有 0600 密钥`, `Configured (${ch.webhook.host_masked}) — leave blank to keep 0600 secret`)
        : 'https://open.feishu.cn/open-apis/bot/v2/hook/...';
    }

    const legBtn = $('archiveLegacyBtn');
    if (legBtn) {
      const cnt = Number(ops.legacy_count || 0);
      legBtn.textContent = cnt > 0
        ? tr(`归档历史空壳 (${cnt})`, `Archive Legacy (${cnt})`)
        : tr('历史空壳已清空', 'No Legacy Shells');
      legBtn.disabled = cnt <= 0;
    }

    const jobs = ops.scheduler_jobs || [];
    const jobNames = {
      collect: tr('定时采集 (30m)', 'Scheduled Collect (30m)'),
      daily_brief: tr(`每日简报 (${(pol.daily_brief_hours || [8, 20]).join(':00 / ')}:00)`, `Daily Brief (${(pol.daily_brief_hours || [8, 20]).join(':00 / ')}:00)`),
      weekly_brief: tr('周期周报', 'Weekly Brief'),
      monthly_brief: tr('月度复盘', 'Monthly Review'),
      hunter: tr(`每日 Hunter (${pol.hunter_daily_hour ?? 6}:00)`, `Daily Hunter (${pol.hunter_daily_hour ?? 6}:00)`),
      backup_verify: tr(`每日备份恢复校验 (${pol.backup_daily_hour ?? 3}:00)`, `Daily Backup Verify (${pol.backup_daily_hour ?? 3}:00)`),
    };
    const jobMap = new Map(jobs.map((j) => [j.job_name, j]));
    renderDataTable(
      $('schedulerTableWrap'),
      isEn() ? ['Scheduled Job', 'Status', 'Last Run', 'Summary'] : ['调度任务', '状态', '最近运行', '执行摘要'],
      Object.entries(jobNames).map(([k, label]) => {
        const j = jobMap.get(k);
        const st = j ? j.status : 'scheduled';
        const pillCls = st === 'ok' ? 'pill-ok' : st === 'error' ? 'pill-danger' : st === 'degraded' ? 'pill-warn' : '';
        const stLabel = st === 'ok'
          ? tr('正常', 'OK')
          : st === 'error'
            ? tr('失败', 'Error')
            : st === 'degraded'
              ? tr('部分异常', 'Degraded')
              : tr('待触发', 'Scheduled');
        return [
          el('span', { text: label }),
          makePill(stLabel, pillCls),
          el('span', { className: 'tabular runs-time-cell', text: j && j.last_run_at ? fmtTime(j.last_run_at).slice(5, 16) : tr('等待周期', 'Pending') }),
          el('span', { className: 'meta-caption', text: (j && (j.last_error || j.summary)) || tr('按 Asia/Shanghai 定时自动执行', `Runs on ${pol.timezone || 'Asia/Shanghai'} schedule`) }),
        ];
      })
    );

    const audits = ops.backup_audits || [];
    $('opsBackupMeta').textContent = audits.length
      ? tr(
          `最近校验：${audits[0].integrity_ok ? '通过' : '失败'} (${audits[0].verified_items} 条 · ${Math.round((audits[0].size_bytes || 0) / 1024)} KB)`,
          `Latest Audit: ${audits[0].integrity_ok ? 'PASS' : 'FAIL'} (${audits[0].verified_items} items · ${Math.round((audits[0].size_bytes || 0) / 1024)} KB)`
        )
      : tr('尚未执行恢复校验', 'No recovery audit run yet');
    renderDataTable(
      $('backupAuditWrap'),
      isEn() ? ['Audited At', 'Integrity', 'Verified Rows', 'Size', 'Notes'] : ['校验时间', '完整性', '验证条数', '大小', '备注'],
      audits.slice(0, 6).map((a) => [
        el('span', { className: 'tabular runs-time-cell', text: fmtTime(a.created_at).slice(5, 16) }),
        makePill(a.integrity_ok ? 'PRAGMA OK' : tr('校验失败', 'Integrity Fail'), a.integrity_ok ? 'pill-ok' : 'pill-danger'),
        el('span', { className: 'tabular', text: tr(`${a.verified_items} 条 / ${a.verified_clusters} 聚类`, `${a.verified_items} items / ${a.verified_clusters} clusters`) }),
        el('span', { className: 'tabular', text: `${Math.round((a.size_bytes || 0) / 1024)} KB` }),
        el('span', { className: 'meta-caption', text: a.error || String(a.backup_path || '').split('/').pop() }),
      ])
    );
  }

  function renderQaChatLog() {
    const box = $('askChatLog');
    if (!box) return;
    clearEl(box);
    if (!state.qaHistory.length) {
      box.appendChild(el('p', { className: 'empty-hint', text: t('memory.qaEmptyHint') }));
      return;
    }
    for (const turn of state.qaHistory) {
      const children = [
        el('span', { className: 'qa-turn-role', text: turn.role === 'user' ? tr('你的提问', 'Your Question') : tr('ARGUS 可追溯回答', 'ARGUS Traceable Answer') }),
        el('pre', { className: 'qa-answer-pre', text: turn.content || '' }),
      ];
      if (turn.citations && turn.citations.length) {
        children.push(
          el(
            'ul',
            { className: 'cite-list' },
            turn.citations.map((c) => {
              const safeUrl = safeHttpUrl(c.url);
              return el('li', { className: 'cite-row' }, [
                c.item_id
                  ? el('button', {
                      type: 'button',
                      className: 'ev-link',
                      text: tr(`[${c.id}] 审查`, `[${c.id}] Inspect`),
                      onClick: (e) => openEvidenceDrawer(c.item_id, e.currentTarget),
                    })
                  : makePill(c.id, ''),
                el('span', { text: `${c.title} (${c.source})` }),
                safeUrl
                  ? el('a', { href: safeUrl, target: '_blank', rel: 'noopener noreferrer', text: tr('原文', 'Source') })
                  : null,
              ]);
            })
          )
        );
      }
      box.appendChild(el('div', { className: `qa-turn ${turn.role === 'user' ? 'is-user' : ''}`.trim() }, children));
    }
    box.scrollTop = box.scrollHeight;
  }

  function renderResearchList(list) {
    $('researchCountMeta').textContent = tr(`已归档 ${list.length} 份`, `${list.length} archived`);
    const wrap = $('researchListWrap');
    clearEl(wrap);
    if (!list.length) {
      wrap.appendChild(el('p', {
        className: 'empty-hint',
        text: tr('尚无深度研究报告。点击任意情报的「深度研究」即可生成并归档。', 'No deep research reports yet. Click "Deep Research" on any item to generate one.'),
      }));
      return;
    }
    for (const r of list) {
      wrap.appendChild(
        el('details', { className: 'compact-row' }, [
          el('summary', { className: 'compact-title', text: `${r.topic} · ${fmtTime(r.created_at).slice(5, 16)}` }),
          el('pre', { className: 'qa-answer-pre', text: r.report_markdown }),
        ])
      );
    }
  }

  function renderOutboxTable(rows) {
    renderDataTable(
      $('outboxTableWrap'),
      isEn() ? ['Channel', 'Tier', 'Status', 'Attempts', 'Updated', 'Error'] : ['通道', '分级', '状态', '尝试', '更新时间', '错误摘要'],
      rows.slice(0, 30).map((o) => {
        const isArchive = o.channel === 'obsidian' || o.channel === 'obsidian_brief';
        const statusLabel = isArchive && o.status === 'sent' ? deliveryLabel('archived') : deliveryLabel(o.status);
        const pillCls = isArchive && o.status === 'sent' ? '' : deliveryPillClass(o.status);
        return [
          makePill(o.channel, ''),
          makePill(o.priority_tier, tierPillClass(o.priority_tier)),
          makePill(statusLabel, pillCls),
          el('span', { className: 'tabular', text: `${o.attempts}/${o.max_attempts}` }),
          el('span', { className: 'tabular', text: fmtTime(o.delivered_at || o.updated_at).slice(5, 16) }),
          el('span', { className: 'meta-caption', text: o.last_error || '-' }),
        ];
      })
    );
  }

  function renderRunsTable(rows) {
    $('runsMeta').textContent = tr(`最近 ${rows.length} 轮`, `Last ${rows.length} runs`);
    renderDataTable(
      $('runsTableWrap'),
      isEn() ? ['Started', 'Fetched', 'New Items', 'Delivered', 'Errors'] : ['开始时间', '原始抓取', '新增入库', '已投递', '异常明细'],
      rows.slice(0, 15).map((r) => {
        const errs = Array.isArray(r.errors) ? r.errors : [];
        const errCell = errs.length
          ? el('details', { className: 'run-err-details' }, [
              el('summary', { text: tr(`${errs.length} 项异常（展开）`, `${errs.length} errors (expand)`) }),
              el('ul', { className: 'run-err-list' }, errs.map((e) => el('li', { text: String(e) }))),
            ])
          : el('span', { className: 'tabular', text: '0' });
        return [
          el('span', { className: 'tabular runs-time-cell', text: fmtTime(r.started_at).slice(5, 16) }),
          String(r.fetched),
          String(r.new_items),
          String(r.delivered),
          errCell,
        ];
      }),
      [1, 2, 3]
    );
  }

  /* ===================== CHART LIFECYCLE ===================== */

  function resizeCharts() {
    for (const chart of Object.values(state.charts)) {
      if (chart && !chart.isDisposed()) chart.resize();
    }
  }

  function rerenderCharts() {
    if (!state.overview) return;
    renderQuadrant(state.overview);
    renderCoverage(state.overview);
    renderTimeline(state.overview);
    if (state.exploreVisible) renderExploreTab(state.overview);
  }

  /* ===================== EVENT WIRING ===================== */

  function wireEvents() {
    $('brandHome').addEventListener('click', (ev) => {
      ev.preventDefault();
      switchWorkspace('overview');
    });

    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchWorkspace(btn.dataset.workspace));
    });

    $('corpusScopeSelect').addEventListener('change', (ev) => {
      state.scope = ev.target.value;
      syncMobileToolsBadge();
      setMobileToolsOpen(false);
      loadOverview();
    });

    const mobileToolsBtn = $('mobileToolsToggleBtn');
    if (mobileToolsBtn) {
      mobileToolsBtn.addEventListener('click', () => {
        const topbar = document.querySelector('.topbar');
        const isOpen = Boolean(topbar && topbar.classList.contains('is-tools-open'));
        setMobileToolsOpen(!isOpen);
      });
    }
    document.addEventListener('click', (ev) => {
      const topbar = document.querySelector('.topbar');
      if (topbar && topbar.classList.contains('is-tools-open') && !topbar.contains(ev.target)) {
        setMobileToolsOpen(false);
      }
    });

    $('themeToggleBtn').addEventListener('click', toggleTheme);
    const langBtn = $('langToggleBtn');
    if (langBtn) {
      langBtn.addEventListener('click', () => {
        const nextLang = I18N.toggleLang();
        if (!state.publicShowcase) {
          apiJson('/api/delivery/settings', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ language: nextLang }),
          }).catch(() => {});
        }
        showToast(nextLang === 'en' ? 'Switched to English (UI + bilingual output)' : '已切换为简体中文界面与输出');
      });
    }
    $('retryConnectBtn').addEventListener('click', () => loadOverview());

    // Primary Action: Collect Now (fixed-width locked mutation)
    $('collectBtn').addEventListener('click', async () => {
      if (state.inFlight.has('collect')) return;
      state.inFlight.add('collect');
      const btn = $('collectBtn');
      const lbl = btn.querySelector('.btn-label');
      btn.disabled = true;
      lbl.textContent = t('topbar.collecting');
      try {
        const rep = await apiJson(`/api/collect?lang=${encodeURIComponent(I18N.getLang())}`, { method: 'POST' });
        showToast(tr(
          `采集完成：抓取 ${rep.fetched}，新增 ${rep.new_items}，LLM 精析 ${rep.analyzed_llm}，推送 ${rep.delivered}`,
          `Collection done: fetched ${rep.fetched}, new ${rep.new_items}, LLM ${rep.analyzed_llm}, delivered ${rep.delivered}`
        ));
        await loadOverview();
      } catch (err) {
        showToast(tr(`采集失败：${err.message}`, `Collection failed: ${err.message}`));
      } finally {
        state.inFlight.delete('collect');
        btn.disabled = false;
        lbl.textContent = t('topbar.collect');
      }
    });

    // Quick Search -> routes cleanly to Stream with FTS5
    $('quickSearchInput').addEventListener('input', () => syncMobileToolsBadge());
    $('quickSearchInput').addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        const val = ev.target.value.trim();
        $('facetQuery').value = val;
        $('facetScope').value = state.scope;
        setMobileToolsOpen(false);
        switchWorkspace('stream');
      }
    });

    // Quick Tier buttons on Queue
    document.querySelectorAll('[data-tier-quick]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.tier = btn.dataset.tierQuick || '';
        syncQuickTierButtons();
        loadOverview();
      });
    });

    // Triage bar: Top 5+10 Funnel, Unread, Recency (6h/24h), Event Folding, Mark Page Read
    const funnelBtn = $('funnelLimitBtn');
    if (funnelBtn) {
      funnelBtn.addEventListener('click', () => {
        state.funnelMode = !state.funnelMode;
        state.funnelExpanded = false;
        syncTriageButtons();
        if (state.overview) renderDecisionQueue(state.overview);
      });
    }
    const topbarChBtn = $('topbarChannelsBtn');
    if (topbarChBtn) {
      topbarChBtn.addEventListener('click', (ev) => openChannelDrawer(ev.currentTarget));
    }
    const ovEditWorkBtn = $('overviewEditWorkCtxBtn');
    if (ovEditWorkBtn) {
      ovEditWorkBtn.addEventListener('click', (ev) => openChannelDrawer(ev.currentTarget));
    }
    const ovRefreshSynBtn = $('overviewRefreshSynthesisBtn');
    if (ovRefreshSynBtn) {
      ovRefreshSynBtn.addEventListener('click', () => {
        triggerOverviewAiSynthesis({ silent: false, hoursAgo: state.hoursAgo });
      });
    }
    if ($('channelDrawerCloseBtn')) $('channelDrawerCloseBtn').addEventListener('click', closeChannelDrawer);
    if ($('channelBackdrop')) $('channelBackdrop').addEventListener('click', closeChannelDrawer);
    if ($('muteKwCloseBtn')) $('muteKwCloseBtn').addEventListener('click', closeMuteKeywordModal);
    if ($('muteKwBackdrop')) $('muteKwBackdrop').addEventListener('click', closeMuteKeywordModal);

    const unreadBtn = $('unreadFilterBtn');
    if (unreadBtn) {
      unreadBtn.addEventListener('click', () => {
        state.unreadOnly = !state.unreadOnly;
        syncTriageButtons();
        loadOverview();
      });
    }
    document.querySelectorAll('[data-hours-quick]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const hrs = Number(btn.dataset.hoursQuick || 0);
        state.hoursAgo = state.hoursAgo === hrs ? 0 : hrs;
        syncTriageButtons();
        loadOverview();
      });
    });
    const foldBtn = $('foldClusterBtn');
    if (foldBtn) {
      foldBtn.addEventListener('click', () => {
        state.foldClusters = !state.foldClusters;
        syncTriageButtons();
        if (state.overview) renderDecisionQueue(state.overview);
      });
    }
    const markAllBtn = $('markVisibleReadBtn');
    if (markAllBtn) {
      markAllBtn.addEventListener('click', async () => {
        const ids = [...document.querySelectorAll('#decisionQueueList .event-row')]
          .map((r) => r.dataset.itemId)
          .filter(Boolean);
        if (!ids.length) return;
        if (state.publicShowcase) {
          ids.forEach((id) => setLocalItemRead(id, true));
          showToast(tr(`已在本机将当前 ${ids.length} 条标为已读`, `Marked ${ids.length} items read locally`));
          if (state.overview) renderDecisionQueue(state.overview);
          return;
        }
        try {
          await apiJson('/api/items/mark-read', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ item_ids: ids, read: true }),
          });
          showToast(tr(`已将当前 ${ids.length} 条标为已读`, `Marked ${ids.length} items as read`));
          loadOverview();
        } catch (err) {
          showToast(tr(`批量标记已读失败：${err.message}`, `Failed to mark items read: ${err.message}`));
        }
      });
    }

    // Manual Radar Source / Webpage Watch Form
    const manualForm = $('manualSourceForm');
    if (manualForm) {
      manualForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        if (state.inFlight.has('manual_source')) return;
        state.inFlight.add('manual_source');
        const btn = $('manualSourceBtn');
        const msg = $('manualSourceMsg');
        btn.disabled = true;
        btn.textContent = tr('SSRF 校验中...', 'Verifying SSRF...');
        msg.classList.add('is-hidden');
        try {
          const res = await apiJson('/api/sources/manual', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              kind: $('manualKindSelect').value,
              name: $('manualNameInput').value.trim(),
              target: $('manualTargetInput').value.trim(),
              tags: ['manual'],
            }),
          });
          msg.className = 'inline-notice is-ok';
          msg.textContent = res.verification || tr('监控源已通过 SSRF 校验并启用。', 'Source passed SSRF verification and is now active.');
          manualForm.reset();
          showToast(msg.textContent);
          await loadHunterWorkspace();
          loadOverview();
        } catch (err) {
          msg.className = 'inline-notice is-error';
          msg.textContent = tr(`添加失败：${err.message}`, `Failed to add source: ${err.message}`);
          showToast(msg.textContent);
        } finally {
          state.inFlight.delete('manual_source');
          btn.disabled = false;
          btn.textContent = t('hunter.manualSubmit');
        }
      });
    }

    // Quadrant formula explainability disclosure toggle
    const qFormulaBtn = $('quadrantFormulaBtn');
    const qFormulaNote = $('quadrantFormulaNote');
    if (qFormulaBtn && qFormulaNote) {
      qFormulaBtn.addEventListener('click', () => {
        const nextOpen = qFormulaNote.classList.contains('is-hidden');
        qFormulaNote.classList.toggle('is-hidden', !nextOpen);
        qFormulaBtn.setAttribute('aria-expanded', String(nextOpen));
        qFormulaBtn.classList.toggle('is-active', nextOpen);
      });
    }

    // Quadrant fallback overlay toggle
    $('quadrantFallbackToggle').addEventListener('click', (ev) => {
      state.showFallbackOnQuadrant = !state.showFallbackOnQuadrant;
      ev.currentTarget.setAttribute('aria-pressed', String(state.showFallbackOnQuadrant));
      if (state.overview) renderQuadrant(state.overview);
    });

    // Coverage mode switcher
    document.querySelectorAll('[data-coverage-mode]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.coverageMode = btn.dataset.coverageMode;
        document.querySelectorAll('[data-coverage-mode]').forEach((b) => b.classList.toggle('is-active', b === btn));
        if (state.overview) renderCoverage(state.overview);
      });
    });

    // Timeline axis switcher
    document.querySelectorAll('[data-timeline-axis]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.timelineAxis = btn.dataset.timelineAxis;
        document.querySelectorAll('[data-timeline-axis]').forEach((b) => b.classList.toggle('is-active', b === btn));
        if (state.overview) renderTimeline(state.overview);
      });
    });

    // Chart/Table accessibility toggles
    document.querySelectorAll('[data-table-toggle]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.tableToggle;
        state.tableView[key] = !state.tableView[key];
        btn.setAttribute('aria-pressed', String(state.tableView[key]));
        rerenderCharts();
      });
    });

    // Explore tabs
    document.querySelectorAll('[data-explore-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.exploreTab = btn.dataset.exploreTab;
        state.exploreVisible = true;
        document.querySelectorAll('[data-explore-tab]').forEach((b) => {
          const active = b === btn;
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-selected', String(active));
        });
        if (state.overview) renderExploreTab(state.overview);
      });
    });

    $('graphResetFocusBtn').addEventListener('click', () => {
      state.focusItemId = '';
      loadOverview();
    });

    // Lazy-init Row 4 Exploration on scroll OR short idle after first paint
    const explorePanel = $('explorePanel');
    const activateExplore = () => {
      if (state.exploreVisible) return;
      state.exploreVisible = true;
      if (state.overview) renderExploreTab(state.overview);
    };
    if (explorePanel && 'IntersectionObserver' in window) {
      const obs = new IntersectionObserver(
        (entries) => {
          if (entries.some((e) => e.isIntersecting)) {
            activateExplore();
            obs.disconnect();
          }
        },
        { rootMargin: '160px' }
      );
      obs.observe(explorePanel);
    }
    setTimeout(activateExplore, 350);

    // Stream workspace controls
    $('streamApplyBtn').addEventListener('click', loadStream);
    $('streamResetBtn').addEventListener('click', () => {
      $('facetScope').value = 'signal';
      $('facetMode').value = '';
      $('facetTier').value = '';
      $('facetEvidence').value = '';
      $('facetDelivery').value = '';
      $('facetQuery').value = '';
      loadStream();
    });
    ['facetScope', 'facetMode', 'facetTier', 'facetEvidence', 'facetDelivery'].forEach((id) => {
      $(id).addEventListener('change', loadStream);
    });
    $('facetQuery').addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') loadStream();
    });

    // Hunter form
    $('hunterRunForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (state.inFlight.has('hunt')) return;
      state.inFlight.add('hunt');
      const btn = $('hunterRunBtn');
      btn.disabled = true;
      btn.textContent = tr('探索中...', 'Hunting...');
      try {
        const res = await apiJson('/api/hunter/run', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ query: $('hunterQueryInput').value.trim(), lang: I18N.getLang() }),
        });
        const notice = $('hunterFeedbackMsg');
        notice.className = 'inline-notice is-ok';
        notice.textContent = tr(
          `Hunter 完成：预算 ${res.queries_used}/${res.budget_max}，新增候选 ${res.candidates_added} 个 (${res.stop_reason})`,
          `Hunter done: budget ${res.queries_used}/${res.budget_max}, added ${res.candidates_added} candidates (${res.stop_reason})`
        );
        showToast(notice.textContent);
        await loadHunterWorkspace();
        loadOverview();
      } catch (err) {
        showToast(tr(`Hunter 运行失败：${err.message}`, `Hunter run failed: ${err.message}`));
      } finally {
        state.inFlight.delete('hunt');
        btn.disabled = false;
        btn.textContent = t('hunter.runBtn');
      }
    });

    // Profile topic form
    $('topicForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const payload = {
        id: $('topicIdInput').value.trim(),
        name: $('topicNameInput').value.trim(),
        keywords: $('topicKeywordsInput').value.split(/[,，]/).map((s) => s.trim()).filter(Boolean),
        weight: parseFloat($('topicWeightInput').value) || 1.2,
        enabled: true,
      };
      try {
        await apiJson('/api/profile/topics', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        $('topicForm').reset();
        $('topicWeightInput').value = '1.5';
        showToast(tr(`已保存关注方向：${payload.name}`, `Saved profile direction: ${payload.name}`));
        loadHunterWorkspace();
        loadOverview();
      } catch (err) {
        showToast(tr(`保存失败：${err.message}`, `Save failed: ${err.message}`));
      }
    });

    // Briefing Reader & Entity Timeline wiring
    const briefSel = $('briefHistorySelect');
    if (briefSel) {
      briefSel.addEventListener('change', (ev) => {
        state.activeBriefId = ev.target.value;
        renderActiveBriefing();
      });
    }
    const wireBriefGen = (btnId, kind, days, labelZh, labelEn, i18nKey) => {
      const btn = $(btnId);
      if (!btn) return;
      btn.addEventListener('click', async () => {
        if (state.inFlight.has(`brief:${kind}`)) return;
        state.inFlight.add(`brief:${kind}`);
        btn.disabled = true;
        btn.textContent = tr('生成中...', 'Generating...');
        try {
          const created = await apiJson('/api/briefs/generate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ kind, days, enqueue_delivery: false, lang: I18N.getLang() }),
          });
          state.activeBriefId = created.brief_id;
          showToast(tr(`已生成并归档：${labelZh}`, `Generated & archived: ${labelEn}`));
          await loadBriefingWorkspace();
        } catch (err) {
          showToast(tr(`简报生成失败：${err.message}`, `Briefing generation failed: ${err.message}`));
        } finally {
          state.inFlight.delete(`brief:${kind}`);
          btn.disabled = false;
          btn.textContent = t(i18nKey);
        }
      });
    };
    wireBriefGen('genDailyBriefBtn', 'daily', 1, '今日核心简报', 'Daily Core Brief', 'briefing.genDaily');
    wireBriefGen('genWeeklyBriefBtn', 'weekly', 7, '7 天周报', '7-Day Weekly Brief', 'briefing.genWeekly');
    wireBriefGen('genMonthlyBriefBtn', 'monthly', 30, '30 天月报', '30-Day Monthly Review', 'briefing.genMonthly');

    document.querySelectorAll('[data-entity-days]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const d = Number(btn.dataset.entityDays || 30);
        document.querySelectorAll('[data-entity-days]').forEach((b) => b.classList.toggle('is-active', b === btn));
        loadEntityTimeline(state.activeEntity, d);
      });
    });
    const entityForm = $('entitySearchForm');
    if (entityForm) {
      entityForm.addEventListener('submit', (ev) => {
        ev.preventDefault();
        const val = $('entitySearchInput').value.trim();
        if (val) loadEntityTimeline(val, state.entityDays);
      });
    }

    // Multi-Turn Memory Q&A & Weekly Brief
    const askClearBtn = $('askClearBtn');
    if (askClearBtn) {
      askClearBtn.addEventListener('click', () => {
        state.qaHistory = [];
        renderQaChatLog();
      });
    }
    $('askForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const q = $('askQuestionInput').value.trim();
      if (!q || state.inFlight.has('ask')) return;
      state.inFlight.add('ask');
      const btn = $('askSubmitBtn');
      btn.disabled = true;
      btn.textContent = tr('检索中...', 'Searching...');
      const priorHistory = state.qaHistory.slice(-6).map((turn) => ({ role: turn.role, content: turn.content }));
      state.qaHistory.push({ role: 'user', content: q });
      $('askQuestionInput').value = '';
      renderQaChatLog();
      try {
        const res = await apiJson('/api/ask', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ question: q, history: priorHistory, lang: I18N.getLang() }),
        });
        state.qaHistory.push({ role: 'assistant', content: res.answer || '', citations: res.citations || [] });
        renderQaChatLog();
      } catch (err) {
        state.qaHistory.push({ role: 'assistant', content: tr(`历史问答失败：${err.message}`, `Memory Q&A failed: ${err.message}`), citations: [] });
        renderQaChatLog();
      } finally {
        state.inFlight.delete('ask');
        btn.disabled = false;
        btn.textContent = t('memory.qaSubmit');
      }
    });

    $('weeklyBriefBtn').addEventListener('click', async () => {
      switchWorkspace('briefing');
      const btn = $('genWeeklyBriefBtn');
      if (btn) btn.click();
    });

    // Delivery & Alert Settings + One-Click Test Notification + Backup Verify + Legacy Archive
    const delivForm = $('deliverySettingsForm');
    if (delivForm) {
      delivForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        if (state.inFlight.has('save_delivery')) return;
        state.inFlight.add('save_delivery');
        const btn = $('saveDeliveryBtn');
        const resBox = $('deliveryTestResult');
        btn.disabled = true;
        btn.textContent = tr('保存中...', 'Saving...');
        try {
          const payload = {
            p0_threshold: parseFloat($('setP0Input').value),
            p1_threshold: parseFloat($('setP1Input').value),
            p2_threshold: parseFloat($('setP2Input').value),
            quiet_hours_start: $('setDndStartInput').value.trim(),
            quiet_hours_end: $('setDndEndInput').value.trim(),
            max_pushes_per_hour: parseInt($('setMaxHourInput').value, 10),
            max_pushes_per_day: parseInt($('setMaxDayInput').value, 10),
            ntfy_base_url: $('setNtfyUrlInput').value.trim(),
            ntfy_topic: $('setNtfyTopicInput').value.trim(),
          };
          const ntfyAuth = $('setNtfyAuthInput').value.trim();
          if (ntfyAuth) payload.ntfy_auth = ntfyAuth;
          const whTxt = $('setWebhookInput').value.trim();
          if (whTxt) payload.webhook_url = whTxt;
          const appTxt = $('setAppriseInput').value.trim();
          if (appTxt) payload.apprise_urls_text = appTxt;
          const rid = $('setRedditIdInput').value.trim();
          const rsec = $('setRedditSecretInput').value.trim();
          if (rid && rsec) {
            payload.reddit_client_id = rid;
            payload.reddit_client_secret = rsec;
          }
          const updatedOps = await apiJson('/api/delivery/settings', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
          $('setNtfyAuthInput').value = '';
          $('setAppriseInput').value = '';
          $('setRedditIdInput').value = '';
          $('setRedditSecretInput').value = '';
          renderOpsPanel(updatedOps);
          resBox.className = 'inline-notice is-ok';
          resBox.textContent = tr('推送策略、阈值与 0600 加密凭据已热更新保存。', 'Delivery policy, thresholds, and 0600 credentials saved.');
          if (updatedOps.channels.ntfy.auth_hint) {
            resBox.className = 'inline-notice is-error';
            resBox.textContent += tr(
              ` 注意：${updatedOps.channels.ntfy.auth_hint}。`,
              ' Note: the ntfy token belongs to the previous address and is not sent to the new one. Enter the token again.'
            );
          }
          showToast(resBox.textContent);
        } catch (err) {
          resBox.className = 'inline-notice is-error';
          resBox.textContent = tr(`保存失败：${err.message}`, `Save failed: ${err.message}`);
          showToast(resBox.textContent);
        } finally {
          state.inFlight.delete('save_delivery');
          btn.disabled = false;
          btn.textContent = t('memory.saveDelivery');
        }
      });
    }

    const testDelivBtn = $('testDeliveryBtn');
    if (testDelivBtn) {
      testDelivBtn.addEventListener('click', async () => {
        if (state.inFlight.has('test_delivery')) return;
        state.inFlight.add('test_delivery');
        const resBox = $('deliveryTestResult');
        testDelivBtn.disabled = true;
        testDelivBtn.textContent = tr('发送测试中...', 'Sending Test...');
        try {
          const r = await apiJson(`/api/delivery/test?lang=${encodeURIComponent(I18N.getLang())}`, { method: 'POST' });
          const summary = (r.results || [])
            .map((x) => `${x.channel}: ${x.ok ? tr('成功', 'OK') : tr('失败', 'Failed')} (${x.latency_ms}ms · ${x.detail})`)
            .join(' | ');
          resBox.className = `inline-notice ${r.any_ok ? 'is-ok' : 'is-error'}`;
          resBox.textContent = summary || tr('未启用任何外部推送通道', 'No external push channels configured');
          showToast(r.any_ok ? tr('测试通知已发送', 'Test alert sent') : tr('测试通知投递失败', 'Test alert delivery failed'));
        } catch (err) {
          resBox.className = 'inline-notice is-error';
          resBox.textContent = tr(`测试失败：${err.message}`, `Test failed: ${err.message}`);
        } finally {
          state.inFlight.delete('test_delivery');
          testDelivBtn.disabled = false;
          testDelivBtn.textContent = t('memory.testDelivery');
        }
      });
    }

    const backupBtn = $('runBackupVerifyBtn');
    if (backupBtn) {
      backupBtn.addEventListener('click', async () => {
        if (state.inFlight.has('backup_verify')) return;
        state.inFlight.add('backup_verify');
        backupBtn.disabled = true;
        backupBtn.textContent = tr('校验中...', 'Verifying...');
        try {
          const r = await apiJson('/api/ops/backup-verify', { method: 'POST' });
          showToast(
            r.integrity_ok
              ? tr(`备份与恢复校验通过：${r.verified_items} 条情报 (${Math.round(r.size_bytes / 1024)} KB)`, `Backup & recovery verified: ${r.verified_items} items (${Math.round(r.size_bytes / 1024)} KB)`)
              : tr(`备份校验失败：${r.error}`, `Backup verification failed: ${r.error}`)
          );
          await loadMemoryWorkspace();
          loadOverview();
        } catch (err) {
          showToast(tr(`备份校验失败：${err.message}`, `Backup verification failed: ${err.message}`));
        } finally {
          state.inFlight.delete('backup_verify');
          backupBtn.disabled = false;
          backupBtn.textContent = t('memory.runBackup');
        }
      });
    }

    const legacyBtn = $('archiveLegacyBtn');
    if (legacyBtn) {
      legacyBtn.addEventListener('click', async () => {
        if (state.inFlight.has('archive_legacy')) return;
        state.inFlight.add('archive_legacy');
        legacyBtn.disabled = true;
        try {
          const r = await apiJson('/api/ops/legacy/archive', { method: 'POST' });
          showToast(tr(`已导出归档并清理 ${r.archived_count} 条历史空壳记录`, `Archived and cleaned ${r.archived_count} legacy shell records`));
          await loadMemoryWorkspace();
          loadOverview();
        } catch (err) {
          showToast(tr(`归档清理失败：${err.message}`, `Archive failed: ${err.message}`));
        } finally {
          state.inFlight.delete('archive_legacy');
        }
      });
    }

    $('flushOutboxBtn').addEventListener('click', async () => {
      try {
        const r = await apiJson('/api/outbox/flush', { method: 'POST' });
        showToast(tr(
          `Outbox 刷新完成：发送 ${r.sent}，频控延迟 ${r.deferred_rate_limit}，免打扰 ${r.deferred_dnd}，重试 ${r.retried}`,
          `Outbox flushed: sent ${r.sent}, rate-limited ${r.deferred_rate_limit}, quiet ${r.deferred_dnd}, retried ${r.retried}`
        ));
        loadMemoryWorkspace();
        loadOverview();
      } catch (err) {
        showToast(tr(`Outbox 刷新失败：${err.message}`, `Outbox flush failed: ${err.message}`));
      }
    });

    // Smart Intent Filter Form & Custom Lens Actions
    const smartForm = $('smartFilterForm');
    if (smartForm) {
      smartForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const q = $('smartFilterInput').value.trim();
        if (!q) {
          state.customCriteria = null;
          state.customCriteriaExplanation = '';
          applyActiveLensOrCriteria();
          return;
        }
        if (state.publicShowcase) {
          const parsed = parseLocalPublicFilterQuery(q);
          state.activeLensId = '';
          state.customCriteria = parsed.criteria;
          state.customCriteriaExplanation = parsed.explanation;
          showToast(state.customCriteriaExplanation);
          applyActiveLensOrCriteria();
          return;
        }
        const btn = $('smartFilterRunBtn');
        btn.disabled = true;
        btn.textContent = tr('解析中...', 'Parsing...');
        try {
          const parsed = await apiJson('/api/lenses/parse', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ query: q, lang: I18N.getLang() }),
          });
          state.activeLensId = '';
          state.customCriteria = parsed.criteria;
          state.customCriteriaExplanation = tr(
            `${parsed.explanation}（命中 ${parsed.preview_count} 条）`,
            `${parsed.explanation} (${parsed.preview_count} matched)`
          );
          showToast(state.customCriteriaExplanation);
          applyActiveLensOrCriteria();
        } catch (err) {
          showToast(tr(`智能筛选解析失败：${err.message}`, `Smart filter parse failed: ${err.message}`));
        } finally {
          btn.disabled = false;
          btn.textContent = t('smart.run');
        }
      });
    }

    const saveLensBtn = $('smartLensSaveBtn');
    if (saveLensBtn) {
      saveLensBtn.addEventListener('click', async () => {
        const q = $('smartFilterInput').value.trim();
        let crit = state.customCriteria;
        if (!crit && q) {
          const parsed = await apiJson('/api/lenses/parse', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ query: q, lang: I18N.getLang() }),
          });
          crit = parsed.criteria;
          state.customCriteria = crit;
        }
        if (!crit) {
          showToast(tr('请先输入筛选条件并点击“智能筛选”，再存为自定义镜头', 'Run a Smart Filter query first before saving it as a custom lens'));
          return;
        }
        const defaultName = (q || (crit.include_keywords || []).join(' / ') || tr('我的自定义镜头', 'My Custom Lens')).slice(0, 22);
        const name = window.prompt(tr('给这个自定义情报镜头起个名字：', 'Name this custom intelligence lens:'), defaultName);
        if (!name || !name.trim()) return;
        try {
          const saved = await apiJson('/api/lenses', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              name: name.trim(),
              description: state.customCriteriaExplanation || q,
              criteria: crit,
              voice_auto_broadcast: false,
            }),
          });
          state.activeLensId = saved.lens_id;
          state.customCriteria = null;
          showToast(tr(`已保存自定义镜头：${saved.name}`, `Saved custom lens: ${saved.name}`));
          await loadSavedLenses();
          applyActiveLensOrCriteria();
        } catch (err) {
          showToast(tr(`保存镜头失败：${err.message}`, `Failed to save lens: ${err.message}`));
        }
      });
    }

    const smartSpeakBtn = $('smartVoiceSpeakBtn');
    if (smartSpeakBtn) {
      smartSpeakBtn.addEventListener('click', () => speakVoiceTarget({}, true));
    }
    const stopVoiceBtn = $('desktopVoiceStopBtn');
    if (stopVoiceBtn) stopVoiceBtn.addEventListener('click', stopDesktopVoice);

    // Adaptive Spatial Intelligence Cockpit & 4D Timeline Controls
    document.querySelectorAll('[data-spatial-mode]').forEach((btn) => {
      btn.addEventListener('click', () => {
        dismissToast();
        stopSpatial4dPlayback();
        const mode = btn.dataset.spatialMode;
        state.holoTableMode = false;
        state.spatialMode = mode;
        renderSpatialCockpit();
      });
    });
    document.querySelectorAll('[data-spatial-hours]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.spatialHours = Number(btn.dataset.spatialHours || 0);
        state.spatialPage = 0;
        if (state.spatialMode === 'hall' && state.spatialHours > 0) {
          state.spatialMode = 'focus';
        } else if (state.spatialMode === 'focus' && state.spatialHours === 0 && state.spatialChipId === 'all' && !state.spatialQuery) {
          state.spatialMode = 'hall';
        }
        renderSpatialCockpit();
      });
    });
    const spForm = $('spatialIntentForm');
    if (spForm) {
      spForm.addEventListener('submit', (ev) => {
        ev.preventDefault();
        const inp = $('spatialIntentInput');
        submitSpatialIntent(inp ? inp.value : '');
      });
    }
    if ($('spatialClearIntentBtn')) {
      $('spatialClearIntentBtn').addEventListener('click', () => resetSpatialToHall(state.spatialMode === 'panorama' ? 'panorama' : 'hall'));
    }
    if ($('spatial4dProjBtn')) {
      $('spatial4dProjBtn').addEventListener('click', () => {
        state.spatial4DProjection = state.spatial4DProjection === 'prism' ? 'radial' : 'prism';
        state.spatialPinOffsets.clear();
        renderSpatialCockpit();
      });
    }
    if ($('spatial4dPlayBtn')) {
      $('spatial4dPlayBtn').addEventListener('click', () => {
        if (state.spatialTimePlaying) stopSpatial4dPlayback();
        else startSpatial4dPlayback();
      });
    }
    if ($('spatial4dSpeedBtn')) {
      $('spatial4dSpeedBtn').addEventListener('click', () => {
        const order = [1, 2, 4];
        state.spatialTimeSpeed = order[(order.indexOf(state.spatialTimeSpeed) + 1) % order.length];
        $('spatial4dSpeedBtn').textContent = `${state.spatialTimeSpeed}×`;
      });
    }
    document.querySelectorAll('[data-4d-basis]').forEach((btn) => {
      btn.addEventListener('click', () => {
        stopSpatial4dPlayback();
        state.spatialTimeBasis = btn.dataset['4dBasis'] === 'collected' ? 'collected' : 'published';
        state.spatialTimeCursor = 1.0;
        state.spatialPinOffsets.clear();
        renderSpatialCockpit();
      });
    });
    document.querySelectorAll('[data-4d-timemode]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.spatialTimeMode = btn.dataset['4dTimemode'] === 'slice' ? 'slice' : 'cumulative';
        const pano = spatialBuild4DLayout();
        state.spatialPanoCache = pano;
        if (state.holoEngine && state.holoEngine.isActive3D()) {
          state.holoEngine.updatePanoramaTime(pano.timeCursor, pano.items, pano.sectors, pano.prismLanes);
        } else {
          renderSpatialPanoramaFlatMobile($('spatialViewport'), pano);
        }
        renderSpatial4dSummaryAndTimeline(pano);
        renderSpatial4dHoverHud();
      });
    });
    const scrubber = $('spatial4dScrubber');
    if (scrubber) {
      const applyScrubFrame = (isLiveScrub) => {
        state.spatialScrubRaf = 0;
        state.spatialScrubbing = Boolean(isLiveScrub);
        const pano = spatialBuild4DLayout();
        state.spatialPanoCache = pano;
        if (state.holoEngine && state.holoEngine.isActive3D()) {
          state.holoEngine.updatePanoramaTime(pano.timeCursor, pano.items, pano.sectors, pano.prismLanes);
        } else {
          renderSpatialPanoramaFlatMobile($('spatialViewport'), pano);
        }
        renderSpatial4dSummaryAndTimeline(pano);
        renderSpatial4dHoverHud(false);
        state.spatialScrubbing = false;
      };
      scrubber.addEventListener('input', () => {
        stopSpatial4dPlayback();
        state.spatialTimeCursor = Math.max(0, Math.min(1, Number(scrubber.value || 1000) / 1000));
        if (!state.spatialScrubRaf) {
          state.spatialScrubRaf = requestAnimationFrame(() => applyScrubFrame(true));
        }
      });
      scrubber.addEventListener('change', () => {
        if (state.spatialScrubRaf) {
          cancelAnimationFrame(state.spatialScrubRaf);
          state.spatialScrubRaf = 0;
        }
        state.spatialTimeCursor = Math.max(0, Math.min(1, Number(scrubber.value || 1000) / 1000));
        applyScrubFrame(false);
      });
    }
    if ($('spatial4dLatestBtn')) {
      $('spatial4dLatestBtn').addEventListener('click', () => {
        stopSpatial4dPlayback();
        state.spatialTimeCursor = 1.0;
        state.spatialTimeMode = 'cumulative';
        const pano = spatialBuild4DLayout();
        state.spatialPanoCache = pano;
        if (state.holoEngine && state.holoEngine.isActive3D()) {
          state.holoEngine.updatePanoramaTime(pano.timeCursor, pano.items, pano.sectors, pano.prismLanes);
        } else {
          renderSpatialPanoramaFlatMobile($('spatialViewport'), pano);
        }
        renderSpatial4dSummaryAndTimeline(pano);
        renderSpatial4dHoverHud();
      });
    }
    if ($('spatialPrevPageBtn')) {
      $('spatialPrevPageBtn').addEventListener('click', () => {
        if (state.spatialPage > 0) {
          state.spatialPage -= 1;
          renderSpatialCockpit();
        }
      });
    }
    if ($('spatialNextPageBtn')) {
      $('spatialNextPageBtn').addEventListener('click', () => {
        state.spatialPage += 1;
        renderSpatialCockpit();
      });
    }
    const holoTblBtn = $('holoTableToggleBtn');
    if (holoTblBtn) {
      holoTblBtn.addEventListener('click', () => {
        state.holoTableMode = !state.holoTableMode;
        renderSpatialCockpit();
      });
    }
    if ($('spatialOrbitLeftBtn')) $('spatialOrbitLeftBtn').addEventListener('click', () => state.holoEngine && state.holoEngine.orbitStep(-0.44, 0));
    if ($('spatialOrbitRightBtn')) $('spatialOrbitRightBtn').addEventListener('click', () => state.holoEngine && state.holoEngine.orbitStep(0.44, 0));
    if ($('spatialSandtableBtn')) $('spatialSandtableBtn').addEventListener('click', () => state.holoEngine && state.holoEngine.setSandtableView());
    if ($('spatialZoomInBtn')) $('spatialZoomInBtn').addEventListener('click', () => state.holoEngine && state.holoEngine.zoomStep(-2.2));
    if ($('spatialZoomOutBtn')) $('spatialZoomOutBtn').addEventListener('click', () => state.holoEngine && state.holoEngine.zoomStep(2.2));
    if ($('spatialResetCamBtn')) $('spatialResetCamBtn').addEventListener('click', () => state.holoEngine && state.holoEngine.resetCamera());
    if ($('spatialFormationBtn')) {
      $('spatialFormationBtn').addEventListener('click', () => {
        state.spatialFormation = state.spatialFormation === 'corridor' ? 'arc' : 'corridor';
        if (state.spatialMode === 'inspect' || state.spatialMode === 'compare') {
          state.spatialMode = 'hall';
        }
        renderSpatialCockpit();
      });
    }
    if ($('holoSpeakCurrentBtn')) {
      $('holoSpeakCurrentBtn').addEventListener('click', () => {
        if (state.spatialMode === 'inspect' && state.spatialInspectId) {
          speakVoiceTarget({ item_id: state.spatialInspectId }, true);
        } else if (state.spatialParsedCriteria) {
          speakVoiceTarget({ criteria: state.spatialParsedCriteria, max_items: 5 }, true);
        } else {
          speakVoiceTarget({}, true);
        }
      });
    }
    if ($('topbarMobileQrBtn')) $('topbarMobileQrBtn').addEventListener('click', (ev) => openMobileQrModal(ev.currentTarget));
    if ($('holoOpenPairingBtn')) $('holoOpenPairingBtn').addEventListener('click', (ev) => openMobileQrModal(ev.currentTarget));
    if ($('spatialRailToggleBtn')) {
      $('spatialRailToggleBtn').addEventListener('click', () => {
        state.spatialRailCollapsed = !state.spatialRailCollapsed;
        state.spatialPinOffsets.clear();
        renderSpatialIntelRail(true);
        renderSpatial4dHoverHud();
        requestAnimationFrame(() => state.holoEngine && state.holoEngine.resize());
      });
    }
    if ($('spatialRailPriorityBtn')) {
      $('spatialRailPriorityBtn').addEventListener('click', () => {
        state.spatialRailPriorityOnly = !state.spatialRailPriorityOnly;
        renderSpatialIntelRail(true);
      });
    }
    if ($('spatialRailList')) {
      const railListEl = $('spatialRailList');
      const railEl = $('spatialIntelRail');
      const markRailScrolling = () => {
        state.spatialRailScrollingUntil = performance.now() + 180;
      };
      railListEl.addEventListener('wheel', markRailScrolling, { passive: true });
      railListEl.addEventListener('scroll', markRailScrolling, { passive: true });
      if (railEl) {
        railEl.addEventListener('mouseleave', () => {
          if (state.holoEngine && state.spatialMode === 'panorama') {
            state.holoEngine.setHoveredNode('');
          }
        });
      }
      railListEl.addEventListener('focusout', (ev) => {
        if (state.holoEngine && state.spatialMode === 'panorama' && !railListEl.contains(ev.relatedTarget)) {
          state.holoEngine.setHoveredNode('');
        }
      });
    }
    if ($('qrModalCloseBtn')) $('qrModalCloseBtn').addEventListener('click', closeQrModal);
    if ($('qrModalBackdrop')) $('qrModalBackdrop').addEventListener('click', closeQrModal);
    if ($('qrModalRefreshBtn')) $('qrModalRefreshBtn').addEventListener('click', () => refreshQrModalContent());
    if ($('qrModalCopyLinkBtn')) {
      $('qrModalCopyLinkBtn').addEventListener('click', async () => {
        if (!state.qrModalCopyUrl) {
          showToast(tr('请先等待二维码生成完成', 'Please wait for QR generation to finish'));
          return;
        }
        try {
          await navigator.clipboard.writeText(state.qrModalCopyUrl);
          showToast(tr('已复制 180 秒一次性配对链接（可在手机 Safari 直接打开）', 'Copied 180s one-time pairing link (open directly in phone browser)'));
        } catch (_) {
          showToast(tr('当前浏览器未开放剪贴板写入，请直接用手机相机扫码', 'Clipboard write unavailable; scan the QR code directly with your phone camera'));
        }
      });
    }
    if ($('qrModalTestSpeakBtn')) $('qrModalTestSpeakBtn').addEventListener('click', () => speakVoiceTarget({}, false));
    if ($('qrModalSettingsBtn')) {
      $('qrModalSettingsBtn').addEventListener('click', () => {
        closeQrModal();
        switchWorkspace('memory');
        setTimeout(() => {
          const sec = $('mobileVoiceSection');
          if (sec) sec.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }, 150);
      });
    }
    if ($('qrModalRevokeAllBtn')) {
      $('qrModalRevokeAllBtn').addEventListener('click', async () => {
        const r = await apiJson('/api/mobile/sessions/revoke-all', { method: 'POST' });
        showToast(tr(`已吊销全部 ${r.count} 个手机配对会话`, `Revoked all ${r.count} paired mobile sessions`));
        refreshQrModalContent();
      });
    }

    // Voice Settings & Secure Mobile QR Pairing Controls
    const voiceForm = $('voiceSettingsForm');
    if (voiceForm) {
      voiceForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const btn = $('saveVoiceSettingsBtn');
        const notice = $('voiceSettingsNotice');
        btn.disabled = true;
        btn.textContent = tr('保存中...', 'Saving...');
        try {
          const chosenLang = $('setSystemLangSelect') ? $('setSystemLangSelect').value : I18N.getLang();
          const updated = await apiJson('/api/delivery/settings', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              language: chosenLang,
              voice_engine: $('setVoiceEngineSelect').value,
              voice_name: $('setVoiceNameSelect').value,
              voice_rate: $('setVoiceRateSelect').value,
              voice_address_title: $('setVoiceTitleInput').value.trim() || tr('指挥官', 'Commander'),
              voice_auto_on_collect: $('setVoiceAutoSelect').value === 'true',
              voice_min_tier: $('setVoiceMinTierSelect').value,
              mobile_public_base_url: $('setMobileBaseUrlInput').value.trim(),
              tailscale_allowed_login: $('setTailscaleLoginInput').value.trim(),
            }),
          });
          if (chosenLang && chosenLang !== I18N.getLang()) {
            I18N.setLang(chosenLang);
          }
          renderOpsPanel(updated);
          notice.className = 'inline-notice is-ok';
          notice.textContent = tr('语言、语音引擎、音色与手机互联安全策略已保存。', 'Language, voice engine, persona, and mobile pairing settings saved.');
          showToast(notice.textContent);
        } catch (err) {
          notice.className = 'inline-notice is-error';
          notice.textContent = tr(`保存失败：${err.message}`, `Save failed: ${err.message}`);
        } finally {
          btn.disabled = false;
          btn.textContent = t('memory.saveVoice');
        }
      });
    }
    if ($('testVoiceSpeakBtn')) $('testVoiceSpeakBtn').addEventListener('click', () => speakVoiceTarget({}, true));

    const qrBtn = $('issueMobileQrBtn');
    if (qrBtn) {
      qrBtn.addEventListener('click', async () => {
        qrBtn.disabled = true;
        qrBtn.textContent = tr('生成安全二维码...', 'Generating QR...');
        try {
          const data = await apiJson('/api/mobile/pairing/issue', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ device_label: tr('手机语音伴侣', 'Mobile Voice Companion'), ttl_seconds: 120, lang: I18N.getLang() }),
          });
          const qrSlot = $('mobileQrSlot');
          if (qrSlot) {
            clearEl(qrSlot);
            qrSlot.appendChild(
              el('img', {
                className: 'mobile-qr-img',
                src: data.qr_svg_data_uri,
                alt: tr('ARGUS 手机安全配对二维码', 'ARGUS Secure Mobile Pairing QR Code'),
                width: 168,
                height: 168,
              })
            );
          }
          $('mobileQrUrlText').textContent = data.pair_url_display;
          $('mobileQrContainer').classList.remove('is-hidden');
          if (state.mobileQrTimer) clearInterval(state.mobileQrTimer);
          let rem = Number(data.ttl_seconds || 120);
          const cdEl = $('mobileQrCountdown');
          const fmtCd = (sec) => tr(
            `一次性配对码剩余 ${sec} 秒有效（扫码兑换后自动失效，绝不走日志）`,
            `One-time pairing code expires in ${sec}s (single-use, never logged)`
          );
          cdEl.textContent = fmtCd(rem);
          state.mobileQrTimer = setInterval(() => {
            rem -= 1;
            if (rem <= 0) {
              clearInterval(state.mobileQrTimer);
              cdEl.textContent = tr('当前一次性配对码已过期，请点击右上角重新生成。', 'Pairing code expired. Click above to generate a new one.');
            } else {
              cdEl.textContent = fmtCd(rem);
            }
          }, 1000);
          showToast(tr('已生成 120 秒一次性安全扫码配对码', 'Generated 120s one-time QR pairing code'));
        } catch (err) {
          showToast(tr(`生成配对码失败：${err.message}`, `Failed to issue pairing code: ${err.message}`));
        } finally {
          qrBtn.disabled = false;
          qrBtn.textContent = t('memory.issueQr');
        }
      });
    }

    const scBtn = $('rotateShortcutTokenBtn');
    if (scBtn) {
      scBtn.addEventListener('click', async () => {
        const box = $('shortcutTokenBox');
        try {
          const res = await apiJson('/api/mobile/shortcut-token/rotate', { method: 'POST' });
          box.className = 'inline-notice is-ok';
          box.textContent = tr(
            `只读快捷指令令牌（仅此一次显示）：${res.shortcut_token} | 请求头：${res.header_name} | JSON：${res.latest_json_url} | MP3：${res.latest_mp3_url}`,
            `Read-Only Shortcut Token (shown once): ${res.shortcut_token} | Header: ${res.header_name} | JSON: ${res.latest_json_url} | MP3: ${res.latest_mp3_url}`
          );
          showToast(tr('已轮换锁屏快捷指令只读令牌', 'Rotated read-only lock-screen shortcut token'));
        } catch (err) {
          box.className = 'inline-notice is-error';
          box.textContent = tr(`生成失败：${err.message}`, `Generation failed: ${err.message}`);
        }
      });
    }

    const revAllBtn = $('revokeAllMobileBtn');
    if (revAllBtn) {
      revAllBtn.addEventListener('click', async () => {
        try {
          const r = await apiJson('/api/mobile/sessions/revoke-all', { method: 'POST' });
          showToast(tr(`已吊销全部 ${r.count} 个手机配对会话与未用配对码`, `Revoked all ${r.count} mobile sessions & unused pairing codes`));
          loadMemoryWorkspace();
        } catch (err) {
          showToast(tr(`吊销失败：${err.message}`, `Revoke failed: ${err.message}`));
        }
      });
    }

    // Drawer close
    $('drawerCloseBtn').addEventListener('click', closeDrawer);
    $('drawerBackdrop').addEventListener('click', closeDrawer);

    // Keyboard Shortcuts: /, Esc, Tab focus trap inside modal drawer, ArrowUp/ArrowDown in queue
    document.addEventListener('keydown', (ev) => {
      const drawerEl = $('evidenceDrawer');
      const drawerOpen = drawerEl && !drawerEl.classList.contains('is-hidden');
      const qrModalEl = $('mobileQrModal');
      const qrModalOpen = qrModalEl && !qrModalEl.classList.contains('is-hidden');
      const tag = (ev.target && ev.target.tagName) || '';
      const inInput = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';

      if (ev.key === 'Tab' && (qrModalOpen || drawerOpen)) {
        const activeModal = qrModalOpen ? qrModalEl : drawerEl;
        const focusables = [...activeModal.querySelectorAll('a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])')]
          .filter((n) => n.offsetParent !== null);
        if (!focusables.length) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (ev.shiftKey && (document.activeElement === first || !activeModal.contains(document.activeElement))) {
          ev.preventDefault();
          last.focus();
        } else if (!ev.shiftKey && document.activeElement === last) {
          ev.preventDefault();
          first.focus();
        }
        return;
      }

      if (ev.key === 'Escape') {
        const mkEl = $('muteKwModal');
        if (mkEl && !mkEl.classList.contains('is-hidden')) {
          ev.preventDefault();
          closeMuteKeywordModal();
          return;
        }
        const chEl = $('channelDrawer');
        if (chEl && !chEl.classList.contains('is-hidden')) {
          ev.preventDefault();
          closeChannelDrawer();
          return;
        }
        const qrEl = $('mobileQrModal');
        if (qrEl && !qrEl.classList.contains('is-hidden')) {
          ev.preventDefault();
          closeQrModal();
          return;
        }
        if (drawerOpen) {
          ev.preventDefault();
          closeDrawer();
          return;
        }
        const topbarEl = document.querySelector('.topbar');
        if (topbarEl && topbarEl.classList.contains('is-tools-open')) {
          ev.preventDefault();
          setMobileToolsOpen(false);
          if ($('mobileToolsToggleBtn')) $('mobileToolsToggleBtn').focus();
          return;
        }
        if (state.workspace === 'holo' && state.spatialMode === 'inspect') {
          ev.preventDefault();
          exitSpatialInspect();
          return;
        }
        const searchEl = $('quickSearchInput');
        if (searchEl && document.activeElement === searchEl) {
          ev.preventDefault();
          searchEl.value = '';
          searchEl.blur();
        }
        return;
      }
      if (ev.key === '/' && !inInput && !drawerOpen && !qrModalOpen) {
        ev.preventDefault();
        $('quickSearchInput').focus();
        return;
      }
      if (!inInput && !drawerOpen && !qrModalOpen && state.workspace === 'overview' && (ev.key === 'ArrowDown' || ev.key === 'ArrowUp')) {
        const rows = [...document.querySelectorAll('#decisionQueueList .event-row')];
        if (!rows.length) return;
        const curIdx = rows.findIndex((r) => r.dataset.itemId === state.selectedItemId);
        const nextIdx = ev.key === 'ArrowDown'
          ? Math.min(rows.length - 1, curIdx + 1)
          : Math.max(0, curIdx <= 0 ? 0 : curIdx - 1);
        ev.preventDefault();
        rows[nextIdx].focus();
        openEvidenceDrawer(rows[nextIdx].dataset.itemId, rows[nextIdx]);
      }
    });

    window.addEventListener('resize', () => {
      clearTimeout(wireEvents._resizeTimer);
      wireEvents._resizeTimer = setTimeout(() => {
        if (window.innerWidth > 768) {
          setMobileToolsOpen(false);
        }
        resizeCharts();
        if (state.workspace === 'holo') {
          if (state.holoEngine) state.holoEngine.resize();
          if (state.spatialMode === 'panorama') renderSpatial4dHoverHud();
        }
        if (state.overview && state.exploreVisible && state.exploreTab === 'graph') {
          renderGraph(state.overview);
        }
      }, 140);
    });
  }

  function registerServiceWorker() {
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    }
  }

  function handleLanguageChanged() {
    I18N.applyDom(document);
    applyPublicShowcaseChrome();
    const chLbl = $('topbarChannelsLabel');
    if (chLbl) chLbl.textContent = tr('定制关注', 'Channels');
    syncTriageButtons();
    updateThemeIcon();
    $('workspaceTitle').textContent = workspaceTitle(state.workspace);
    renderSavedLensesBar();
    renderSmartCriteriaStrip();
    if (state.overview) {
      renderOverviewMeta(state.overview);
      renderActiveFilters();
      renderKpiStrip(state.overview);
      renderDecisionQueue(state.overview);
      renderQuadrant(state.overview);
      renderSentinel(state.overview);
      renderCoverage(state.overview);
      renderTimeline(state.overview);
      if (state.exploreVisible) renderExploreTab(state.overview);
    }
    if (state.workspace === 'holo' && state.holoData) {
      state.spatialPinOffsets.clear();
      renderSpatialCockpit();
    } else if (state.workspace === 'briefing') {
      renderBriefingSelector();
      renderActiveBriefing();
    } else if (state.workspace === 'stream') {
      loadStream();
    } else if (state.workspace === 'hunter') {
      loadHunterWorkspace();
    } else if (state.workspace === 'memory') {
      renderQaChatLog();
      loadMemoryWorkspace();
    }
    const drawerEl = $('evidenceDrawer');
    if (drawerEl && !drawerEl.classList.contains('is-hidden') && state.selectedItemDetail) {
      renderEvidenceDetail(state.selectedItemDetail);
    }
    if (state.qrModalOpen) {
      refreshQrModalContent();
    }
  }

  document.addEventListener('DOMContentLoaded', async () => {
    I18N.applyDom(document);
    initTheme();
    const metaMode = document.querySelector('meta[name="argus-mode"]');
    const isMetaPublic = Boolean(metaMode && metaMode.getAttribute('content') === 'public-showcase');
    const isLoopbackHost = ['127.0.0.1', 'localhost', '::1'].includes(window.location.hostname);
    if (isMetaPublic) {
      state.publicShowcase = true;
      state.unreadOnly = false;
      state.hoursAgo = 72;
      loadLocalReadIds();
      applyPublicShowcaseChrome();
    }
    try {
      const pubCfg = await apiJson('/api/public/config');
      if (pubCfg && pubCfg.public_showcase) {
        state.publicShowcase = true;
        state.publicSiteTitle = String(pubCfg.site_title || '');
        state.unreadOnly = false;
        state.hoursAgo = 72;
        loadLocalReadIds();
        applyPublicShowcaseChrome();
      }
    } catch (_) {
      // Fail-closed into public read-only showcase UI on non-loopback origins or when meta declares public mode
      if (isMetaPublic || !isLoopbackHost) {
        state.publicShowcase = true;
        state.unreadOnly = false;
        state.hoursAgo = 72;
        loadLocalReadIds();
        applyPublicShowcaseChrome();
      }
    }
    syncTriageButtons();
    wireEvents();
    I18N.onChange(handleLanguageChanged);
    registerServiceWorker();
    loadSavedLenses();
    loadOverview();

    // Expose safe read-only deep-link navigation API for SSR SEO pages & SearchAction
    window.__argusDeepLink = {
      switchTab(tab) {
        if (['overview', 'holo', 'briefing', 'stream'].includes(tab)) {
          switchWorkspace(tab);
        }
      },
      applyTopic(topicId) {
        const tid = String(topicId || '').trim();
        if (!tid) return;
        state.topic = tid;
        state.hoursAgo = 0;
        syncTriageButtons();
        if (state.workspace !== 'overview' && state.workspace !== 'stream') {
          switchWorkspace('overview');
        }
        loadOverview();
      },
      openItem(itemId) {
        const iid = String(itemId || '').trim();
        if (!iid) return;
        openEvidenceDrawer(iid, null).catch(() => {
          showToast(tr('未能加载该情报条目或已被移除', 'Unable to load this intelligence item'));
        });
      },
      search(query) {
        const q = String(query || '').trim();
        if (!q) return;
        const quick = $('quickSearchInput');
        if (quick) quick.value = q;
        const facet = $('facetQuery');
        if (facet) facet.value = q;
        switchWorkspace('stream');
      },
    };
    window.dispatchEvent(new CustomEvent('argus:ready'));

    const curUrl = new URL(window.location.href);
    if (!state.publicShowcase && curUrl.searchParams.get('pair') === '1') {
      curUrl.searchParams.delete('pair');
      window.history.replaceState(null, '', `${curUrl.pathname}${curUrl.search}${curUrl.hash}`);
      openMobileQrModal(null);
    }
  });
})();
