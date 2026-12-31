/* ARGUS Route B × AURELIS Multi-Tenant Frontend Client
 *
 * Interoperates natively with AURELIS same-origin session protocol:
 *  - Reads `new_api_has_session=1` cookie ONLY as a UI hint (anonymous visitors
 *    never call `/api/user/auth/refresh`, protecting CriticalRateLimit).
 *  - Coordinates single-flight refresh & sign-out across tabs using the exact
 *    `new-api:auth-session` BroadcastChannel used by `newapi-web`.
 *  - Sends `Authorization: Bearer <access_token>` to `/api/intel/*`.
 */
(() => {
  "use strict";

  const SESSION_HINT_COOKIE = "new_api_has_session";
  const AUTH_SYNC_CHANNEL = "new-api:auth-session";
  const AURELIS_CANONICAL_BASE_URL = "https://aurelisapi.com/v1";

  const mtState = {
    sessionEpoch: 0,
    accessToken: "",
    accessExpiresAt: 0,
    refreshInFlight: null,
    identity: null,
    quotaPolicy: null,
    quotaUsage: {},
    radars: [],
    activeRadarId: "",
    packs: [],
    selectedPackId: "commodities-fundamentals",
    selectedFacets: {},
    perspective: "trader",
    signal_threshold: "breakthrough",
    language_pref: "global_zh",
    currentDraft: null,
    activeBriefings: [],
    activeBriefingId: "",
    activeBriefingDetail: null,
    llmConfig: null,
    selectedLlmMode: "aurelis_managed",
    customBaseUrl: "",
    userKeyModel: "",
    customModel: "",
    llmReqSeq: 0,
    llmBusy: false,
    llmSettingsExpanded: false,
    ctxProfileExpanded: false,
    contextProfile: null,
    devLocalAuth: false,
    portalSigninUrl: "https://aurelisapi.com/sign-in?redirect=/intel/onboarding",
    authSource: "", // "aurelis_cookie" | "manual_token" | "dev_local"
  };

  function isAurelisPortalOrigin() {
    const h = (window.location.hostname || "").toLowerCase();
    return h === "aurelisapi.com";
  }

  function resetPrivateUiState() {
    mtState.sessionEpoch += 1;
    mtState.accessToken = "";
    mtState.accessExpiresAt = 0;
    mtState.refreshInFlight = null;
    mtState.identity = null;
    mtState.quotaPolicy = null;
    mtState.quotaUsage = {};
    mtState.radars = [];
    mtState.activeRadarId = "";
    mtState.currentDraft = null;
    mtState.activeBriefings = [];
    mtState.activeBriefingId = "";
    mtState.activeBriefingDetail = null;
    mtState.llmConfig = null;
    mtState.selectedLlmMode = "aurelis_managed";
    mtState.customBaseUrl = "";
    mtState.userKeyModel = "";
    mtState.customModel = "";
    mtState.llmReqSeq += 1;
    mtState.llmBusy = false;
    mtState.llmSettingsExpanded = false;
    mtState.ctxProfileExpanded = false;
    mtState.contextProfile = null;
    mtState.authSource = "";
    try {
      window.sessionStorage.removeItem("argus_mt_local_token");
    } catch (_e) {
      // ignore
    }

    ["personalFeed", "suggestionsBox", "radarTabs", "draftTopics", "draftSources", "trendsGrid", "briefingHistoryBar", "briefReaderBody"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.innerHTML = "";
    });
    [
      "radarNameInput", "intentInput", "antiNoiseInput", "customUrlsInput",
      "llmModelInput", "llmApiKeyInput",
      "ctxRoleInput", "ctxEntitiesInput", "ctxProjectsInput", "ctxGoalsInput", "ctxRisksInput",
    ].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.value = "";
    });
    const baseUrlResetEl = document.getElementById("llmBaseUrlInput");
    if (baseUrlResetEl) {
      baseUrlResetEl.value = AURELIS_CANONICAL_BASE_URL;
      baseUrlResetEl.readOnly = true;
    }
    [
      "draftStatusMsg", "llmStatusMsg", "llmKeyMaskedHint", "ctxStatusMsg", "trendStatusMsg",
      "trendHeadline", "trendExecBrief", "trendModeBadge", "trendOverallJudgment", "trendOverallRecommendation", "ctxProfileBadge",
      "briefStatusMsg", "briefReaderTitle", "briefReaderMeta", "briefReaderAudit",
    ].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.textContent = "";
    });
    const localOnlyEl = document.getElementById("trendLocalOnlyInput");
    if (localOnlyEl) localOnlyEl.checked = false;
    const clearKeyCb = document.getElementById("confirmClearSavedKey");
    if (clearKeyCb) clearKeyCb.checked = false;
    ["workspaceSection", "wizardSection", "draftPreview", "suggestionsBox", "llmGatewaySection", "llmGatewayBody", "contextProfileSection", "contextProfileBody", "trendsPanel", "trendOverallBox", "briefingReader", "marketAutomationSection", "postSaveGoWizardBtn"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.hidden = true;
    });
    if (window.ArgusIntelMarket && typeof window.ArgusIntelMarket.reset === "function") {
      window.ArgusIntelMarket.reset();
    }
    renderAuthHeader();
    renderShowcaseAuthCopy();
  }

  function hasAurelisSessionHint() {
    return document.cookie.split(";").some((c) => c.trim() === `${SESSION_HINT_COOKIE}=1`);
  }

  function makeIdempotencyKey(prefix) {
    if (window.crypto && typeof window.crypto.randomUUID === "function") {
      return `${prefix}-${window.crypto.randomUUID()}`;
    }
    return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  }

  function intelEsc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeHttpUrl(raw) {
    const s = String(raw || "").trim();
    if (!s) return "";
    try {
      const u = new URL(s, window.location.origin);
      if (u.protocol === "https:" || u.protocol === "http:") {
        return u.href;
      }
    } catch (_e) {
      return "";
    }
    return "";
  }

  function renderSafeExternalLink(url, text, className = "") {
    const safe = safeHttpUrl(url);
    const cls = className ? ` class="${className}"` : "";
    if (!safe) {
      return `<span${cls}>${intelEsc(text)}</span>`;
    }
    return `<a${cls} href="${intelEsc(safe)}" target="_blank" rel="noopener noreferrer">${intelEsc(text)}</a>`;
  }

  async function refreshAurelisAccessToken() {
    if (mtState.accessToken && (mtState.authSource === "manual_token" || mtState.authSource === "dev_local")) {
      return mtState.accessToken;
    }
    if (!hasAurelisSessionHint()) {
      mtState.accessToken = "";
      return "";
    }
    const reqEpoch = mtState.sessionEpoch;
    const nowSec = Math.floor(Date.now() / 1000);
    if (mtState.accessToken && mtState.accessExpiresAt - nowSec > 45) {
      return mtState.accessToken;
    }
    if (mtState.refreshInFlight) {
      return mtState.refreshInFlight;
    }
    const inflightPromise = (async () => {
      try {
        const res = await fetch("/api/user/auth/refresh", {
          method: "POST",
          credentials: "same-origin",
          headers: { Accept: "application/json" },
        });
        if (reqEpoch !== mtState.sessionEpoch) {
          return "";
        }
        if (res.status === 401 || res.status === 403) {
          resetPrivateUiState();
          return "";
        }
        if (!res.ok) {
          mtState.accessToken = "";
          mtState.accessExpiresAt = 0;
          return "";
        }
        const body = await res.json();
        if (reqEpoch !== mtState.sessionEpoch) {
          return "";
        }
        const data = body && body.data ? body.data : {};
        mtState.accessToken = data.access_token || "";
        mtState.accessExpiresAt = Number(data.access_expires_at || 0);
        if (mtState.accessToken) {
          mtState.authSource = "aurelis_cookie";
        }
        return mtState.accessToken;
      } catch (_err) {
        if (reqEpoch === mtState.sessionEpoch) {
          mtState.accessToken = "";
        }
        return "";
      } finally {
        if (mtState.refreshInFlight === inflightPromise) {
          mtState.refreshInFlight = null;
        }
      }
    })();
    mtState.refreshInFlight = inflightPromise;
    return inflightPromise;
  }

  async function intelApiFetch(path, options = {}) {
    const reqEpoch = mtState.sessionEpoch;
    const opts = Object.assign({ headers: {} }, options);
    if (!path.startsWith("/api/intel/public/")) {
      const token = await refreshAurelisAccessToken();
      if (!token || reqEpoch !== mtState.sessionEpoch) {
        throw new Error("AUTH_REQUIRED");
      }
      opts.headers = Object.assign(
        { Authorization: `Bearer ${token}`, Accept: "application/json" },
        opts.headers
      );
    }
    if (opts.body && typeof opts.body !== "string" && !(opts.body instanceof FormData)) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, opts);
    if (!path.startsWith("/api/intel/public/") && reqEpoch !== mtState.sessionEpoch) {
      throw new Error("SESSION_SWITCHED");
    }
    if (res.status === 401 || res.status === 403) {
      resetPrivateUiState();
      throw new Error("AUTH_REQUIRED");
    }
    const body = await res.json().catch(() => ({}));
    if (!path.startsWith("/api/intel/public/") && reqEpoch !== mtState.sessionEpoch) {
      throw new Error("SESSION_SWITCHED");
    }
    if (!res.ok) {
      throw new Error(body.detail || `HTTP ${res.status}`);
    }
    return body;
  }

  function setupCrossTabAuthSync() {
    if (typeof BroadcastChannel === "undefined") return;
    const channel = new BroadcastChannel(AUTH_SYNC_CHANNEL);
    channel.addEventListener("message", (ev) => {
      const msg = ev && ev.data ? ev.data : {};
      if (msg.kind === "signed_out") {
        resetPrivateUiState();
      } else if (msg.kind === "authenticated") {
        resetPrivateUiState();
        bootAuthenticatedState();
      }
    });
  }

  function renderAuthHeader() {
    const statusEl = document.getElementById("authStatus");
    const signInBtn = document.getElementById("signInBtn");
    const newRadarBtn = document.getElementById("newRadarBtn");
    const signOutBtn = document.getElementById("signOutBtn");
    const metricsEl = document.getElementById("quotaMetrics");

    if (mtState.identity) {
      statusEl.textContent = `已接入 AURELIS · ${mtState.identity.display_name}`;
      statusEl.className = "pill pill-ok";
      signInBtn.hidden = true;
      newRadarBtn.hidden = false;
      if (signOutBtn) signOutBtn.hidden = false;
      metricsEl.hidden = false;

      const activeCount = mtState.radars.filter((r) => r.status === "active").length;
      const maxRadars = mtState.quotaPolicy?.max_active_radars;
      const maxDrafts = mtState.quotaPolicy?.daily_draft_limit;
      const radarCapTxt = maxRadars === 0 ? "不限" : String(maxRadars ?? 10);
      const draftCapTxt =
        maxDrafts === 0
          ? mtState.quotaPolicy?.unlimited_by_own_gateway
            ? "不限（自带网关）"
            : "不限"
          : String(maxDrafts ?? 30);
      document.getElementById("metricUser").textContent = mtState.identity.display_name;
      document.getElementById("metricPlan").textContent = String(mtState.identity.plan_tier || "standard").toUpperCase();
      document.getElementById("metricRadars").textContent = `${activeCount} / ${radarCapTxt}`;
      document.getElementById("metricDrafts").textContent = `${mtState.quotaUsage?.draft_create ?? 0} / ${draftCapTxt}`;
    } else {
      statusEl.textContent = "未登录 · 正在浏览公开样板";
      statusEl.className = "pill pill-muted";
      signInBtn.hidden = false;
      newRadarBtn.hidden = true;
      if (signOutBtn) signOutBtn.hidden = true;
      metricsEl.hidden = true;
    }
  }

  function applyPackContextHints(pack) {
    if (!pack || !pack.context_profile_hints) return;
    const h = pack.context_profile_hints;
    const map = [
      ["ctxRoleInput", h.role_title],
      ["ctxEntitiesInput", h.focus_entities],
      ["ctxProjectsInput", h.current_projects],
      ["ctxGoalsInput", h.current_goals],
      ["ctxRisksInput", h.constraints_or_risks],
    ];
    map.forEach(([id, hint]) => {
      const el = document.getElementById(id);
      if (el && hint) el.placeholder = hint;
    });
  }

  function syncPerspectiveChip(val) {
    const group = document.querySelector('.chips[data-group="perspective"]');
    if (!group || !val) return;
    const target = group.querySelector(`.chip[data-value="${val}"]`);
    if (!target) return;
    group.querySelectorAll(".chip").forEach((b) => b.classList.remove("active"));
    target.classList.add("active");
    mtState.perspective = val;
  }

  function initDefaultFacetsForPack(pack) {
    const next = {};
    if (pack && Array.isArray(pack.facets)) {
      pack.facets.forEach((f) => {
        if (Array.isArray(f.default_option_ids) && f.default_option_ids.length) {
          next[f.facet_id] = f.default_option_ids.slice();
        }
      });
    }
    mtState.selectedFacets = next;
  }

  function renderPackFacets(pack) {
    const noticeEl = document.getElementById("packScopeNotice");
    const box = document.getElementById("packFacetsContainer");
    if (noticeEl) {
      if (pack && pack.honest_scope_notice_zh) {
        noticeEl.textContent = pack.honest_scope_notice_zh;
        noticeEl.hidden = false;
      } else {
        noticeEl.textContent = "";
        noticeEl.hidden = true;
      }
    }
    if (!box) return;
    const facets = (pack && Array.isArray(pack.facets)) ? pack.facets : [];
    if (!facets.length) {
      box.innerHTML = "";
      box.hidden = true;
      return;
    }
    box.hidden = false;
    const covLabelMap = {
      live_ready: { text: "实时可用", cls: "pill-ok" },
      macro_ready: { text: "宏观驱动", cls: "pill-ok" },
      limited: { text: "部分覆盖", cls: "pill-warn" },
      coming_soon: { text: "Phase 2A", cls: "pill-muted" },
    };
    box.innerHTML = facets
      .map((f) => {
        const chosen = mtState.selectedFacets[f.facet_id] || [];
        const optsHtml = (f.options || [])
          .map((o) => {
            const active = chosen.includes(o.option_id) ? "active" : "";
            const cov = covLabelMap[o.coverage_status] || { text: o.coverage_status, cls: "pill-muted" };
            const titleAttr = o.coverage_note_zh ? ` title="${intelEsc(o.coverage_note_zh)}"` : "";
            return `<button type="button" class="chip facet-chip ${active}" data-facet="${intelEsc(f.facet_id)}" data-option="${intelEsc(o.option_id)}" data-multi="${f.multi_select ? "1" : "0"}"${titleAttr}>${intelEsc(o.label_zh)} <span class="pill ${cov.cls} facet-cov-pill">${intelEsc(cov.text)}</span></button>`;
          })
          .join("");
        return `<div class="chip-group"><div class="chip-title">${intelEsc(f.label_zh)}</div><div class="chips">${optsHtml}</div></div>`;
      })
      .join("");

    box.querySelectorAll(".facet-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const fid = btn.dataset.facet;
        const oid = btn.dataset.option;
        const isMulti = btn.dataset.multi === "1";
        const cur = Array.isArray(mtState.selectedFacets[fid]) ? mtState.selectedFacets[fid].slice() : [];
        if (isMulti) {
          const idx = cur.indexOf(oid);
          if (idx >= 0 && cur.length > 1) {
            cur.splice(idx, 1);
          } else if (idx < 0) {
            cur.push(oid);
          }
          mtState.selectedFacets[fid] = cur;
        } else {
          mtState.selectedFacets[fid] = [oid];
        }
        renderPackFacets(pack);
      });
    });
  }

  function renderStarterPacks() {
    const grid = document.getElementById("packGrid");
    if (!mtState.packs.some((p) => p.pack_id === mtState.selectedPackId) && mtState.packs.length) {
      mtState.selectedPackId = mtState.packs[0].pack_id;
    }
    const activePack = mtState.packs.find((x) => x.pack_id === mtState.selectedPackId) || null;
    if (activePack && !Object.keys(mtState.selectedFacets || {}).length) {
      initDefaultFacetsForPack(activePack);
      if (activePack.default_perspective) {
        syncPerspectiveChip(activePack.default_perspective);
      }
    }
    grid.innerHTML = mtState.packs
      .map(
        (p) => `
      <button type="button" class="pack-card ${p.pack_id === mtState.selectedPackId ? "active" : ""}" data-pack="${intelEsc(p.pack_id)}">
        <div class="pack-name">${intelEsc(p.name_zh)}</div>
        <div class="pack-desc">${intelEsc(p.tagline_zh)}</div>
      </button>`
      )
      .join("");

    grid.querySelectorAll(".pack-card").forEach((btn) => {
      btn.addEventListener("click", () => {
        mtState.selectedPackId = btn.dataset.pack;
        const pack = mtState.packs.find((x) => x.pack_id === mtState.selectedPackId);
        initDefaultFacetsForPack(pack);
        if (pack && pack.default_perspective) {
          syncPerspectiveChip(pack.default_perspective);
        }
        applyPackContextHints(pack);
        const intentInput = document.getElementById("intentInput");
        if (pack && !intentInput.value.trim()) {
          intentInput.value = pack.example_intent_zh;
        }
        renderStarterPacks();
      });
    });

    renderPackFacets(activePack);
    applyPackContextHints(activePack);
  }

  function bindChipGroups() {
    document.querySelectorAll(".chips").forEach((group) => {
      const key = group.dataset.group;
      group.querySelectorAll(".chip").forEach((btn) => {
        btn.addEventListener("click", () => {
          group.querySelectorAll(".chip").forEach((b) => b.classList.remove("active"));
          btn.classList.add("active");
          mtState[key] = btn.dataset.value;
        });
      });
    });
  }

  function renderDraftPreview(draft) {
    mtState.currentDraft = draft;
    const box = document.getElementById("draftPreview");
    box.hidden = false;
    const bp = draft.blueprint || {};
    const preview = draft.preview || {};

    document.getElementById("draftTitle").textContent = bp.radar_name || draft.name;
    document.getElementById("draftSummary").textContent = bp.summary_zh || "";

    const badge = document.getElementById("coverageBadge");
    const cov = preview.coverage_assessment || bp.coverage_assessment || "moderate";
    if (cov === "strong") {
      badge.className = "pill pill-ok";
      badge.textContent = "覆盖充足 · 可立即激活";
    } else if (cov === "moderate") {
      badge.className = "pill pill-warn";
      badge.textContent = "中等覆盖 · 后台持续扩源";
    } else {
      badge.className = "pill pill-danger";
      badge.textContent = "覆盖不足 · 建议补自定义源";
    }
    document.getElementById("coverageNote").textContent = preview.coverage_note || bp.coverage_note || "";

    const topicsEl = document.getElementById("draftTopics");
    topicsEl.innerHTML = (bp.topics || [])
      .map(
        (t) => `
      <div class="topic-row">
        <div><strong>${intelEsc(t.name)}</strong> <span class="pill pill-muted">权重 ${Number(t.weight).toFixed(1)}</span></div>
        <div class="source-meta">关键词：${intelEsc((t.keywords || []).join(" · "))}</div>
      </div>`
      )
      .join("");

    const sourcesEl = document.getElementById("draftSources");
    const verifications = preview.verifications || [];
    sourcesEl.innerHTML = verifications
      .map((v) => {
        const disabled = v.status === "rejected" ? "disabled" : "";
        const checked = v.status === "verified" || v.status === "verifying" ? "checked" : "";
        const statusClass = v.status === "verified" ? "pill-ok" : v.status === "rejected" ? "pill-danger" : "pill-warn";
        const statusText = v.status === "verified" ? "已验证" : v.status === "rejected" ? "安全拦截" : "验活中";
        const scopeText = v.scope === "shared_catalog" ? "共享目录" : "租户私有";
        const samplesHtml = (v.sample_items || [])
          .slice(0, 2)
          .map((s) => `<div class="sample-mini">• ${intelEsc(s.title)} — <em>${intelEsc(s.reason)}</em></div>`)
          .join("");
        return `
      <div class="source-row">
        <label>
          <input type="checkbox" class="draft-source-cb" value="${intelEsc(v.binding_id)}" ${checked} ${disabled} />
          <div>
            <strong>${intelEsc(v.name)}</strong>
            <span class="pill ${statusClass}">${statusText}</span>
            <span class="pill pill-muted">${scopeText}</span>
            <div class="source-meta">${intelEsc(v.note)}</div>
            ${samplesHtml}
          </div>
        </label>
      </div>`;
      })
      .join("");
  }

  function renderPublicShowcase(data) {
    document.getElementById("showcaseTitle").textContent = data.showcase_title || "AI 最前沿 · 公开样板雷达";
    const synBox = document.getElementById("showcaseSynthesisBox");
    const syn = data.overall_synthesis;
    if (synBox) {
      synBox.textContent = "";
      if (syn && (syn.overall_judgment || (syn.trends || []).length)) {
        synBox.hidden = false;
        const head = document.createElement("div");
        head.className = "trends-header";
        const h3 = document.createElement("h3");
        h3.textContent = syn.headline || "公开样板总体态势";
        const badge = document.createElement("span");
        badge.className = "pill pill-muted";
        badge.textContent = "公开样板 · 态势汇总";
        head.append(h3, badge);
        synBox.appendChild(head);

        const ovBox = document.createElement("div");
        ovBox.className = "trend-overall-box";
        const ovP = document.createElement("p");
        ovP.className = "trend-overall-text";
        ovP.textContent = syn.overall_judgment || "";
        ovBox.appendChild(ovP);
        synBox.appendChild(ovBox);

        const trendsArr = syn.trends || [];
        if (trendsArr.length) {
          const gridEl = document.createElement("div");
          gridEl.className = "trends-grid";
          for (const t of trendsArr) {
            const momCls = t.momentum === "breakthrough" ? "pill-danger" : t.momentum === "rising" ? "pill-ok" : "pill-muted";
            const momTxt = t.momentum === "breakthrough" ? "突破加速" : t.momentum === "rising" ? "持续升温" : "值得观察";
            const card = document.createElement("article");
            card.className = "trend-card";
            const top = document.createElement("div");
            top.className = "intel-card-top";
            const st = document.createElement("strong");
            st.textContent = t.trend_title || "";
            const pill = document.createElement("span");
            pill.className = `pill ${momCls}`;
            pill.textContent = `${momTxt} · ${Number(t.signal_count || 1)} 条`;
            top.append(st, pill);
            const sum = document.createElement("p");
            sum.className = "intel-summary";
            sum.textContent = t.trend_summary || "";
            card.append(top, sum);
            gridEl.appendChild(card);
          }
          synBox.appendChild(gridEl);
        }
      } else {
        synBox.hidden = true;
      }
    }
    const grid = document.getElementById("showcaseFeed");
    const items = data.items || [];
    if (!items.length) {
      grid.innerHTML = `<p class="muted">暂无公开样板数据。</p>`;
      return;
    }
    grid.innerHTML = items
      .map(
        (it) => `
      <article class="intel-card">
        <div class="intel-card-top">
          <span>${intelEsc(it.source_name)}</span>
          <span class="pill pill-muted">公开样板</span>
        </div>
        ${renderSafeExternalLink(it.url, it.title, "intel-title")}
        <p class="intel-summary">${intelEsc(it.summary_zh || it.summary_en || "")}</p>
        <div class="reason-row">
          ${(it.entities || []).slice(0, 4).map((e) => `<span class="reason-pill">${intelEsc(e)}</span>`).join("")}
        </div>
      </article>`
      )
      .join("");
  }

  function renderTrendReport(report, opts = {}) {
    const panel = document.getElementById("trendsPanel");
    const grid = document.getElementById("trendsGrid");
    const ovBox = document.getElementById("trendOverallBox");
    const ovJud = document.getElementById("trendOverallJudgment");
    const ovRec = document.getElementById("trendOverallRecommendation");
    if (!report || (!(report.trends || []).length && !report.overall_judgment)) {
      if (opts.showEmptyNotice) {
        panel.hidden = false;
        document.getElementById("trendHeadline").textContent = "当前暂无最新有效趋势判断";
        document.getElementById("trendExecBrief").textContent = opts.stale
          ? "你已更新或清空个人档案，原有旧研判已失效；当前雷达暂缺可聚合的新信号，待信号入库后将自动生成最新研判。"
          : "当前雷达暂未聚合到足够信号，待共享采集池更新后将自动展示总体判断与核心趋势。";
        const modeBadge = document.getElementById("trendModeBadge");
        modeBadge.textContent = "暂无有效判断";
        modeBadge.className = "pill pill-muted";
        if (ovBox) ovBox.hidden = true;
        if (grid) grid.innerHTML = "";
      } else {
        panel.hidden = true;
      }
      return;
    }
    panel.hidden = false;
    document.getElementById("trendHeadline").textContent = report.headline || "本期专属趋势研判";
    document.getElementById("trendExecBrief").textContent = report.executive_brief || "";
    const modeBadge = document.getElementById("trendModeBadge");
    const modeStr = String(report.synthesis_mode || "");
    const isLlm = modeStr.startsWith("llm:");
    const isPreview = Boolean(report.is_preview) || modeStr === "deterministic_live";
    modeBadge.textContent = isLlm
      ? `AI 深度研判 (${modeStr.replace("llm:", "")})`
      : isPreview
        ? "实时总体研判（可点右上角升级 AI 深度版）"
        : "结构化趋势聚合";
    modeBadge.className = isLlm ? "pill pill-ok" : "pill pill-muted";

    const ojText = String(report.overall_judgment || "").trim();
    const recText = String(report.overall_recommendation || "").trim();
    if (ovBox) {
      if (ojText || recText) {
        ovBox.hidden = false;
        if (ovJud) ovJud.textContent = ojText;
        if (ovRec) {
          ovRec.textContent = recText;
          ovRec.hidden = !recText;
        }
      } else {
        ovBox.hidden = true;
      }
    }

    grid.innerHTML = (report.trends || [])
      .map((t) => {
        const momClass = t.momentum === "breakthrough" ? "pill-danger" : t.momentum === "rising" ? "pill-ok" : "pill-muted";
        const momText = t.momentum === "breakthrough" ? "突破加速" : t.momentum === "rising" ? "持续升温" : "值得观察";
        const hooksHtml = (t.matched_profile_hooks || [])
          .map((h) => `<span class="reason-pill">命中背景：${intelEsc(h)}</span>`)
          .join("");
        const actionsHtml = (t.action_items || [])
          .map((a) => `<li>${intelEsc(a)}</li>`)
          .join("");
        const evHtml = (t.evidence_items || [])
          .map((e) => renderSafeExternalLink(e.url, `↗ [${e.source_name || ""}] ${e.title || ""}`))
          .join("");
        return `
      <article class="trend-card">
        <div class="intel-card-top">
          <strong>${intelEsc(t.trend_title)}</strong>
          <span class="pill ${momClass}">${momText} · ${Number(t.signal_count || 1)} 条证据</span>
        </div>
        <p class="intel-summary">${intelEsc(t.trend_summary)}</p>
        <div class="trend-rel-box">
          <strong>对你的意义：</strong>${intelEsc(t.relevance_to_you)}
        </div>
        ${hooksHtml ? `<div class="reason-row">${hooksHtml}</div>` : ""}
        ${actionsHtml ? `<ul class="trend-actions-list">${actionsHtml}</ul>` : ""}
        <div class="trend-evidence-list">${evHtml}</div>
      </article>`;
      })
      .join("");
  }

  function renderBriefingScheduleControls(schedules) {
    const map = {};
    (schedules || []).forEach((s) => {
      map[s.kind] = s;
    });
    const d = map.daily || {};
    const w = map.weekly || {};
    const dEn = document.getElementById("schedDailyEnabled");
    const dHr = document.getElementById("schedDailyHour");
    const wEn = document.getElementById("schedWeeklyEnabled");
    const wDay = document.getElementById("schedWeeklyDay");
    const wHr = document.getElementById("schedWeeklyHour");
    const tzEl = document.getElementById("schedTimezone");
    const llmEl = document.getElementById("schedUseLlm");
    if (dEn) dEn.checked = Boolean(d.enabled);
    if (dHr && d.run_hour !== undefined) dHr.value = String(d.run_hour);
    if (wEn) wEn.checked = Boolean(w.enabled);
    if (wDay && w.run_weekday !== undefined) wDay.value = String(w.run_weekday);
    if (wHr && w.run_hour !== undefined) wHr.value = String(w.run_hour);
    const effTz = d.timezone || w.timezone || "Asia/Shanghai";
    if (tzEl && Array.from(tzEl.options).some((o) => o.value === effTz)) {
      tzEl.value = effTz;
    }
    if (llmEl) llmEl.checked = d.use_llm !== undefined ? Boolean(d.use_llm) : w.use_llm !== undefined ? Boolean(w.use_llm) : true;
  }

  function renderBriefingHistoryBar(briefings) {
    mtState.activeBriefings = briefings || [];
    const bar = document.getElementById("briefingHistoryBar");
    if (!bar) return;
    if (!mtState.activeBriefings.length) {
      bar.innerHTML = `<span class="muted">暂无历史周期报告，点击右上角可按严格时间窗生成当期日报或周报。</span>`;
      const reader = document.getElementById("briefingReader");
      if (reader) reader.hidden = true;
      return;
    }
    bar.innerHTML = mtState.activeBriefings
      .map((b) => {
        const active = b.briefing_id === mtState.activeBriefingId ? "active" : "";
        const kLbl = b.kind === "weekly" ? "周报" : "日报";
        const stLbl = b.status === "ready" ? "已生成" : b.status === "empty_window" ? "空窗" : b.status;
        return `<button type="button" class="chip brief-hist-chip ${active}" data-bid="${intelEsc(b.briefing_id)}">${kLbl} · ${intelEsc((b.window_key || "").split(":")[1] || b.created_at.slice(0, 10))} (${intelEsc(stLbl)})</button>`;
      })
      .join("");
    bar.querySelectorAll(".brief-hist-chip").forEach((btn) => {
      btn.addEventListener("click", () => loadBriefingDetail(mtState.activeRadarId, btn.dataset.bid));
    });
  }

  function renderBriefingDetail(briefing) {
    mtState.activeBriefingDetail = briefing;
    mtState.activeBriefingId = briefing ? briefing.briefing_id : "";
    const reader = document.getElementById("briefingReader");
    if (!reader || !briefing) {
      if (reader) reader.hidden = true;
      return;
    }
    reader.hidden = false;
    document.getElementById("briefReaderTitle").textContent = briefing.title || "周期报告";
    document.getElementById("briefReaderMeta").textContent =
      `${briefing.kind === "weekly" ? "周报" : "日报"} · 严格时间窗 [${briefing.window_start_utc}, ${briefing.window_end_utc}) · 时区 ${briefing.timezone} · 模式 ${briefing.synthesis_mode}`;
    const audit = briefing.citation_audit || {};
    const auditEl = document.getElementById("briefReaderAudit");
    if (briefing.status === "ready") {
      auditEl.textContent = `已核验事实 ${Number(audit.total_verified_facts || 0)} 条`;
      auditEl.className = "pill pill-ok";
    } else if (briefing.status === "empty_window") {
      auditEl.textContent = "空窗（未回填旧闻）";
      auditEl.className = "pill pill-muted";
    } else {
      auditEl.textContent = briefing.status;
      auditEl.className = "pill pill-warn";
    }

    const bodyEl = document.getElementById("briefReaderBody");
    const st = briefing.structured || {};
    const evList = briefing.evidence || [];
    const blocks = [];

    if (briefing.status !== "ready") {
      blocks.push(`<div class="scope-notice-box">${intelEsc(briefing.status === "empty_window" ? "本严格时间窗内无新增已验证实时信号，系统已禁止回填历史旧闻或样板条目。" : `当前状态：${briefing.status}`)}</div>`);
    } else {
      if (st.executive_summary) {
        blocks.push(`<div class="brief-sec"><h5>核心摘要</h5><p>${intelEsc(st.executive_summary)}</p></div>`);
      }
      if (st.overall_judgment || (st.key_trends || []).length) {
        const ojEids = (st.overall_judgment_evidence_ids || [])
          .map((eid) => `<span class="reason-pill">${intelEsc(eid)}</span>`)
          .join(" ");
        const ktItems = (st.key_trends || [])
          .map((t) => {
            const teids = (t.evidence_ids || []).map((eid) => `<span class="reason-pill">${intelEsc(eid)}</span>`).join(" ");
            return `<li><strong>${intelEsc(t.trend_title)}</strong>：${intelEsc(t.summary)} ${teids}</li>`;
          })
          .join("");
        blocks.push(
          `<div class="brief-sec trend-overall-box">` +
            `<h5>总体判断与核心趋势</h5>` +
            (st.overall_judgment ? `<p>${intelEsc(st.overall_judgment)} ${ojEids}</p>` : "") +
            (ktItems ? `<ul>${ktItems}</ul>` : "") +
            `</div>`
        );
      }
      if (st.relevance_to_your_work) {
        const relEids = (st.relevance_evidence_ids || [])
          .map((eid) => `<span class="reason-pill">${intelEsc(eid)}</span>`)
          .join(" ");
        blocks.push(
          `<div class="brief-sec"><h5>结合你正在做的事情</h5><p>${intelEsc(st.relevance_to_your_work)} ${relEids}</p></div>`
        );
      }
      const cats = st.verified_catalysts || [];
      if (cats.length) {
        blocks.push(
          `<div class="brief-sec"><h5>已证实催化与一手事实</h5><ul>${cats
            .map(
              (c) =>
                `<li>${intelEsc(c.statement)} ${(c.evidence_ids || [])
                  .map((eid) => `<span class="reason-pill">${intelEsc(eid)}</span>`)
                  .join(" ")}</li>`
            )
            .join("")}</ul></div>`
        );
      }
      const bulls = st.bullish_drivers || [];
      const bears = st.bearish_drivers || [];
      const fals = st.falsification_triggers || [];
      if (bulls.length || bears.length || fals.length) {
        blocks.push(
          `<div class="brief-sec"><h5>多空驱动与证伪条件</h5>` +
            `<p><strong>偏多：</strong>${intelEsc(bulls.join("；") || "暂无明确单边偏多驱动")}</p>` +
            `<p><strong>偏空：</strong>${intelEsc(bears.join("；") || "暂无明确单边偏空驱动")}</p>` +
            (fals.length ? `<p><strong>证伪观察：</strong>${intelEsc(fals.join("；"))}</p>` : "") +
            `</div>`
        );
      }
      const infs = st.inferences_and_rumors || [];
      if (infs.length) {
        blocks.push(
          `<div class="brief-sec"><h5>推演与待核实隔离区</h5><ul>${infs
            .map((x) => `<li>${intelEsc(x)}</li>`)
            .join("")}</ul></div>`
        );
      }
    }

    if (evList.length) {
      blocks.push(
        `<div class="brief-sec"><h5>冻结原始证据（${evList.length} 条）</h5><div class="trend-evidence-list">${evList
          .map((e) =>
            e.redacted
              ? `<span class="muted">[${intelEsc(e.evidence_id)}] 该来源许可已限制展示 — ${intelEsc(e.source_name)}</span>`
              : renderSafeExternalLink(
                  e.url,
                  `[${e.evidence_id}] ${e.title} — ${e.source_name} (${String(e.published_at || "").slice(0, 16)})`
                )
          )
          .join("")}</div></div>`
      );
    }
    blocks.push(
      `<div class="muted mt-sm">研究免责声明：本报告基于公开一手官方信息自动汇总并经引用核验，仅供内部研究参考，不构成个性化买卖指令或仓位建议。</div>`
    );
    bodyEl.innerHTML = blocks.join("");
    renderBriefingHistoryBar(mtState.activeBriefings);
    if (window.ArgusIntelMarket && typeof window.ArgusIntelMarket.setActiveBriefing === "function") {
      window.ArgusIntelMarket.setActiveBriefing(briefing);
    }
  }

  async function loadBriefingDetail(radarId, briefingId) {
    if (!radarId || !briefingId) return;
    const reqEpoch = mtState.sessionEpoch;
    const res = await intelApiFetch(
      `/api/intel/radars/${encodeURIComponent(radarId)}/briefings/${encodeURIComponent(briefingId)}`
    );
    if (reqEpoch !== mtState.sessionEpoch || mtState.activeRadarId !== radarId) return;
    renderBriefingDetail(res.briefing);
  }

  async function loadRadarFeed(radarId, refreshScores = false) {
    const reqEpoch = mtState.sessionEpoch;
    mtState.activeRadarId = radarId;
    mtState.activeBriefingId = "";
    mtState.activeBriefingDetail = null;
    if (window.ArgusIntelMarket && typeof window.ArgusIntelMarket.beginSwitch === "function") {
      window.ArgusIntelMarket.beginSwitch();
    }
    renderRadarTabs();
    const data = await intelApiFetch(
      `/api/intel/radars/${encodeURIComponent(radarId)}/feed?limit=30&refresh_scores=${refreshScores ? "true" : "false"}`
    );
    if (reqEpoch !== mtState.sessionEpoch || mtState.activeRadarId !== radarId) return;
    renderBriefingScheduleControls(data.briefing_schedules || []);
    renderBriefingHistoryBar(data.recent_briefings || []);
    if (window.ArgusIntelMarket && typeof window.ArgusIntelMarket.syncRadar === "function") {
      const activeRadarObj = mtState.radars.find((r) => r.radar_id === radarId) || { radar_id: radarId };
      window.ArgusIntelMarket.syncRadar(activeRadarObj, data.recent_briefings || []).catch(() => {});
    }
    if (data.recent_briefings && data.recent_briefings.length) {
      loadBriefingDetail(radarId, data.recent_briefings[0].briefing_id).catch(() => {});
    }
    // Strictly NEVER fall back to a stale trend report when profile changed/cleared!
    const activeTrend = data.trend_report_stale
      ? (data.live_trend_preview || null)
      : (data.latest_trend_report || data.live_trend_preview || null);
    renderTrendReport(activeTrend, { showEmptyNotice: true, stale: Boolean(data.trend_report_stale) });
    renderSuggestions(data.suggestions || []);
    const grid = document.getElementById("personalFeed");
    const items = data.items || [];
    if (!items.length) {
      grid.innerHTML = `<p class="muted">本雷达已激活，共享采集池正在为你匹配首批一手信号。</p>`;
      return;
    }
    grid.innerHTML = items
      .map(
        (it) => `
      <article class="intel-card">
        <div class="intel-card-top">
          <span>${intelEsc(it.source_name)}</span>
          <span class="pill ${it.priority_tier === "P0" ? "pill-danger" : it.priority_tier === "P1" ? "pill-ok" : "pill-muted"}">${intelEsc(it.priority_tier)} · ${Number(it.score).toFixed(1)}</span>
        </div>
        ${renderSafeExternalLink(it.url, it.title, "intel-title")}
        <p class="intel-summary">${intelEsc(it.summary_zh || it.summary_en || "")}</p>
        <div class="reason-row">
          ${(it.match_reasons || []).map((r) => `<span class="reason-pill">${intelEsc(r.label)}</span>`).join("")}
        </div>
        <div class="feedback-row">
          <button class="btn btn-ghost btn-sm fb-btn" data-item="${intelEsc(it.item_id)}" data-label="saved">⭐ 收藏加权</button>
          <button class="btn btn-ghost btn-sm fb-btn" data-item="${intelEsc(it.item_id)}" data-label="not_interested">✕ 不感兴趣</button>
        </div>
      </article>`
      )
      .join("");

    grid.querySelectorAll(".fb-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          await intelApiFetch(
            `/api/intel/radars/${encodeURIComponent(mtState.activeRadarId)}/items/${encodeURIComponent(btn.dataset.item)}/feedback`,
            { method: "POST", body: { label: btn.dataset.label } }
          );
          await loadRadarFeed(mtState.activeRadarId, true);
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  function renderSuggestions(suggestions) {
    const box = document.getElementById("suggestionsBox");
    const visible = suggestions.filter((s) => s.status === "pending" || s.status === "applied");
    if (!visible.length) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    box.innerHTML = visible
      .map(
        (s) => `
      <div class="suggestion-card">
        <div>
          <strong>${intelEsc(s.title)}</strong>
          <div class="muted">${intelEsc(s.reason)}</div>
        </div>
        <div class="suggestion-actions">
          ${
            s.status === "pending"
              ? `<button class="btn btn-primary btn-sm sug-btn" data-id="${intelEsc(s.suggestion_id)}" data-act="apply">一键采纳</button>
                 <button class="btn btn-ghost btn-sm sug-btn" data-id="${intelEsc(s.suggestion_id)}" data-act="dismiss">忽略</button>`
              : `<button class="btn btn-ghost btn-sm sug-btn" data-id="${intelEsc(s.suggestion_id)}" data-act="revert">撤销变更</button>`
          }
        </div>
      </div>`
      )
      .join("");

    box.querySelectorAll(".sug-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await intelApiFetch(
          `/api/intel/radars/${encodeURIComponent(mtState.activeRadarId)}/suggestions/${encodeURIComponent(btn.dataset.id)}`,
          { method: "POST", body: { action: btn.dataset.act } }
        );
        await loadRadarFeed(mtState.activeRadarId, true);
      });
    });
  }

  function renderRadarTabs() {
    const activeRadars = mtState.radars.filter((r) => r.status === "active");
    const ws = document.getElementById("workspaceSection");
    if (!activeRadars.length) {
      ws.hidden = true;
      return;
    }
    ws.hidden = false;
    const tabs = document.getElementById("radarTabs");
    tabs.innerHTML = activeRadars
      .map(
        (r) =>
          `<button type="button" class="radar-tab ${r.radar_id === mtState.activeRadarId ? "active" : ""}" data-id="${intelEsc(r.radar_id)}">${intelEsc(r.name)}</button>`
      )
      .join("");
    tabs.querySelectorAll(".radar-tab").forEach((b) => {
      b.addEventListener("click", () => loadRadarFeed(b.dataset.id, false));
    });
  }

  function renderShowcaseAuthCopy() {
    const subEl = document.getElementById("showcaseSubtitle");
    const ctaBtn = document.getElementById("showcaseStartRadarBtn");
    const activeCount = mtState.radars.filter((r) => r.status === "active").length;
    if (!mtState.identity) {
      if (subEl) {
        subEl.textContent = "这是站长定制的「AI 最前沿」运行样板。登录后可按你的任意方向自动生成独立专属雷达。";
      }
      if (ctaBtn) ctaBtn.hidden = true;
      return;
    }
    if (activeCount === 0) {
      if (subEl) {
        subEl.textContent = "这是站长定制的「AI 最前沿」运行样板。你已登录，无需充值或填写 Key，点击右侧即可自动生成专属雷达。";
      }
      if (ctaBtn) {
        ctaBtn.textContent = "立即打造我的专属雷达";
        ctaBtn.hidden = false;
      }
    } else {
      if (subEl) {
        subEl.textContent = "这是站长定制的「AI 最前沿」运行样板，供参考对比。你也可以随时再建新的专属雷达。";
      }
      if (ctaBtn) {
        ctaBtn.textContent = "+ 新建专属雷达";
        ctaBtn.hidden = false;
      }
    }
  }

  function renderContextProfilePanel() {
    const sec = document.getElementById("contextProfileSection");
    if (!mtState.identity) {
      sec.hidden = true;
      return;
    }
    sec.hidden = false;
    const p = mtState.contextProfile || {};
    const badge = document.getElementById("ctxProfileBadge");
    if (p.is_filled) {
      badge.textContent = "已填写 · 趋势研判将结合你的背景";
      badge.className = "pill pill-ok";
    } else {
      badge.textContent = "尚未填写 · 可随时补充";
      badge.className = "pill pill-muted";
    }
    const body = document.getElementById("contextProfileBody");
    const header = document.getElementById("contextProfileHeader");
    const toggleBtn = document.getElementById("toggleContextProfileBtn");
    const expanded = Boolean(mtState.ctxProfileExpanded);
    if (body) body.hidden = !expanded;
    if (header) header.classList.toggle("is-collapsed", !expanded);
    if (toggleBtn) {
      toggleBtn.setAttribute("aria-expanded", expanded ? "true" : "false");
      toggleBtn.textContent = expanded ? "收起" : (p.is_filled ? "查看 / 修改" : "展开填写");
    }
  }

  function renderLlmGatewayPanel() {
    const sec = document.getElementById("llmGatewaySection");
    if (!mtState.identity) {
      sec.hidden = true;
      return;
    }
    sec.hidden = false;
    const cfg = mtState.llmConfig || {};
    const savedMode = cfg.mode || "aurelis_managed";
    const mode = mtState.selectedLlmMode || savedMode;
    const activeCount = mtState.radars.filter((r) => r.status === "active").length;
    const managedUnavailable = cfg.managed_available === false;
    const switchingFromSavedKey =
      mode === "aurelis_managed" && Boolean(cfg.has_api_key) && savedMode !== "aurelis_managed";

    const body = document.getElementById("llmGatewayBody");
    const header = document.getElementById("llmGatewayHeader");
    const toggleBtn = document.getElementById("toggleLlmSettingsBtn");
    const expanded = Boolean(mtState.llmSettingsExpanded);
    if (body) body.hidden = !expanded;
    if (header) header.classList.toggle("is-collapsed", !expanded);
    if (toggleBtn) {
      toggleBtn.setAttribute("aria-expanded", expanded ? "true" : "false");
      toggleBtn.textContent = expanded ? "收起" : "修改配置";
    }

    document.querySelectorAll("#llmModeTabs .pack-card").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mode === mode);
      btn.disabled = Boolean(mtState.llmBusy);
    });

    const badge = document.getElementById("llmModeBadge");
    const summaryEl = document.getElementById("llmGatewaySummary");
    if (savedMode === "custom_byok") {
      badge.textContent = "自带 API 网关 (BYOK)";
      badge.className = "pill pill-ok";
      if (summaryEl) {
        summaryEl.textContent = `当前使用自带网关（${cfg.model || "自定义模型"}），API Key 已加密保存。`;
      }
    } else if (savedMode === "aurelis_user_key") {
      badge.textContent = "我的 AURELIS API Key";
      badge.className = "pill pill-ok";
      if (summaryEl) {
        summaryEl.textContent = `当前使用你的 AURELIS API Key（${cfg.model || "默认模型"}），模型与费率以平台为准。`;
      }
    } else {
      badge.textContent = managedUnavailable ? "基础聚合模式（免填 Key）" : "AURELIS 平台体验额度";
      badge.className = "pill pill-muted";
      if (summaryEl) {
        summaryEl.textContent = managedUnavailable
          ? "当前使用基础聚合模式，仍可创建雷达（如需启用 AI 深度研判，可展开切换自有 Key）。"
          : "无需充值或填写 API Key，即可创建专属雷达。";
      }
    }

    const baseUrlWrap = document.getElementById("llmBaseUrlWrap");
    const baseUrlInput = document.getElementById("llmBaseUrlInput");
    if (baseUrlWrap) baseUrlWrap.hidden = false;
    if (baseUrlInput) {
      baseUrlInput.disabled = Boolean(mtState.llmBusy);
      if (mode === "custom_byok") {
        baseUrlInput.readOnly = false;
        baseUrlInput.placeholder = "https://api.tokenplus.cn/v1";
        baseUrlInput.value =
          mtState.customBaseUrl || (cfg.mode === "custom_byok" ? cfg.base_url || "" : "");
      } else {
        baseUrlInput.readOnly = true;
        baseUrlInput.placeholder = AURELIS_CANONICAL_BASE_URL;
        baseUrlInput.value = AURELIS_CANONICAL_BASE_URL;
      }
    }
    const modelInput = document.getElementById("llmModelInput");
    if (modelInput) {
      modelInput.disabled = Boolean(mtState.llmBusy);
      if (mode === "aurelis_user_key") {
        modelInput.placeholder = "minimax/m4";
        modelInput.value = mtState.userKeyModel;
      } else if (mode === "custom_byok") {
        modelInput.placeholder = "deepseek/deepseek-v4.1-flash-1017";
        modelInput.value = mtState.customModel;
      }
    }
    const apiKeyInputEl = document.getElementById("llmApiKeyInput");
    if (apiKeyInputEl) apiKeyInputEl.disabled = Boolean(mtState.llmBusy);
    document.getElementById("llmApiKeyWrap").hidden = mode === "aurelis_managed";

    const isManaged = mode === "aurelis_managed";
    const isAurelisUserKey = mode === "aurelis_user_key";
    const isCustomByok = mode === "custom_byok";

    const managedNotice = document.getElementById("llmManagedNotice");
    const managedNoticeText = document.getElementById("llmManagedNoticeText");
    const managedGoWizardBtn = document.getElementById("managedGoWizardBtn");
    if (managedNotice) managedNotice.hidden = !isManaged;
    if (managedNoticeText) {
      managedNoticeText.textContent = managedUnavailable
        ? "当前使用基础聚合模式，仍可创建专属雷达；如需启用 AI 深度研判，可切换至「我的 AURELIS API Key」或「自带第三方 / 私有 API 网关」。"
        : "无需充值或填写 API Key，即可创建专属雷达。如后续希望使用自己的模型配额或第三方网关，可随时切换到右侧模式。";
    }
    if (managedGoWizardBtn) {
      managedGoWizardBtn.hidden = !isManaged || switchingFromSavedKey || activeCount > 0;
    }

    const switchWarn = document.getElementById("llmManagedSwitchWarn");
    const switchWarnText = document.getElementById("llmManagedSwitchWarnText");
    const confirmCb = document.getElementById("confirmClearSavedKey");
    if (switchWarn) switchWarn.hidden = !switchingFromSavedKey;
    if (switchWarnText && switchingFromSavedKey) {
      const maskedLabel = cfg.api_key_masked ? `（${cfg.api_key_masked}）` : "";
      switchWarnText.textContent = `注意：当前已加密保存自有 API Key${maskedLabel}。切回并保存为平台托管模式将清除已保存的 Key。`;
    }
    if (confirmCb) {
      confirmCb.disabled = Boolean(mtState.llmBusy);
      if (!switchingFromSavedKey) {
        confirmCb.checked = false;
      }
    }

    const byokNotice = document.getElementById("llmByokNotice");
    if (byokNotice) byokNotice.hidden = !isCustomByok;

    const portalBar = document.getElementById("aurelisPortalBar");
    if (portalBar) {
      portalBar.hidden = !isAurelisUserKey;
      portalBar.classList.toggle("is-aurelis-key", isAurelisUserKey);
    }
    const portalDesc = document.getElementById("aurelisPortalDesc");
    if (portalDesc && isAurelisUserKey) {
      portalDesc.textContent =
        "先去 AURELIS 钱包充值 Token 或创建 API Key，再填回下方「API Key」保存即可；可用模型与费率以 AURELIS 平台为准。";
    }

    const gatewayForm = document.getElementById("llmGatewayForm");
    if (gatewayForm) gatewayForm.hidden = isManaged;

    const gatewayActions = document.getElementById("llmGatewayActions");
    const testBtn = document.getElementById("testLlmBtn");
    const saveBtn = document.getElementById("saveLlmBtn");
    const showActions = !isManaged || switchingFromSavedKey;
    if (gatewayActions) gatewayActions.hidden = !showActions;
    if (testBtn) {
      testBtn.hidden = isManaged;
      testBtn.disabled = Boolean(mtState.llmBusy);
    }
    if (saveBtn) {
      saveBtn.hidden = !showActions;
      if (switchingFromSavedKey) {
        saveBtn.textContent = "确认切回托管模式（将清除已保存 Key）";
        saveBtn.disabled = Boolean(mtState.llmBusy) || !(confirmCb && confirmCb.checked);
      } else {
        saveBtn.textContent = "保存模型网关配置";
        saveBtn.disabled = Boolean(mtState.llmBusy);
      }
    }

    const baseUrlPortalLink = document.getElementById("llmBaseUrlPortalLink");
    if (baseUrlPortalLink) baseUrlPortalLink.hidden = !isAurelisUserKey;
    const modelPricingLink = document.getElementById("llmModelPricingLink");
    if (modelPricingLink) modelPricingLink.hidden = !isAurelisUserKey;
    const apiKeyAurelisLinks = document.getElementById("llmApiKeyAurelisLinks");
    if (apiKeyAurelisLinks) apiKeyAurelisLinks.hidden = !isAurelisUserKey;

    const hint = document.getElementById("llmKeyMaskedHint");
    if (cfg.has_api_key && cfg.mode === mode && cfg.api_key_masked) {
      hint.textContent = `（已加密保存：${cfg.api_key_masked}）`;
    } else {
      hint.textContent = "";
    }
  }

  async function bootAuthenticatedState() {
    if (!mtState.accessToken && !hasAurelisSessionHint()) {
      try {
        const saved = window.sessionStorage.getItem("argus_mt_local_token") || "";
        if (saved) {
          mtState.accessToken = saved;
          mtState.authSource = saved.startsWith("dev-local-") ? "dev_local" : "manual_token";
        }
      } catch (_e) {
        // ignore
      }
    }
    if (!mtState.accessToken && !hasAurelisSessionHint()) {
      renderAuthHeader();
      renderLlmGatewayPanel();
      return;
    }
    try {
      const me = await intelApiFetch("/api/intel/me");
      mtState.identity = me.identity;
      mtState.quotaPolicy = me.quota_policy;
      mtState.quotaUsage = me.quota_usage_today || {};
      mtState.radars = me.radars || [];
      mtState.llmConfig = me.llm_config || null;
      mtState.contextProfile = me.context_profile || null;
      mtState.selectedLlmMode = (mtState.llmConfig && mtState.llmConfig.mode) || "aurelis_managed";
      if (mtState.llmConfig) {
        mtState.userKeyModel =
          mtState.llmConfig.mode === "aurelis_user_key" ? mtState.llmConfig.model || "" : "";
        mtState.customModel =
          mtState.llmConfig.mode === "custom_byok" ? mtState.llmConfig.model || "" : "";
        mtState.customBaseUrl =
          mtState.llmConfig.mode === "custom_byok" ? mtState.llmConfig.base_url || "" : "";
      }
      if (mtState.contextProfile) {
        document.getElementById("ctxRoleInput").value = mtState.contextProfile.role_title || "";
        document.getElementById("ctxEntitiesInput").value = (mtState.contextProfile.focus_entities || []).join(", ");
        document.getElementById("ctxProjectsInput").value = mtState.contextProfile.current_projects || "";
        document.getElementById("ctxGoalsInput").value = mtState.contextProfile.current_goals || "";
        document.getElementById("ctxRisksInput").value = mtState.contextProfile.constraints_or_risks || "";
      }
      renderAuthHeader();
      renderContextProfilePanel();
      renderLlmGatewayPanel();
      renderShowcaseAuthCopy();

      const activeRadars = mtState.radars.filter((r) => r.status === "active");
      if (activeRadars.length) {
        document.getElementById("wizardSection").hidden = true;
        let initialRadarId = activeRadars[0].radar_id;
        try {
          const focusId = window.sessionStorage.getItem("argus_mt_focus_radar_id") || "";
          if (focusId) {
            window.sessionStorage.removeItem("argus_mt_focus_radar_id");
            if (activeRadars.some((r) => r.radar_id === focusId)) {
              initialRadarId = focusId;
            }
          }
        } catch (_e) {
          // ignore storage restrictions
        }
        await loadRadarFeed(initialRadarId, false);
      } else {
        document.getElementById("wizardSection").hidden = false;
      }
    } catch (_err) {
      mtState.identity = null;
      renderAuthHeader();
      renderShowcaseAuthCopy();
    }
  }

  function setIntelMobileMenuOpen(isOpen) {
    const topbar = document.querySelector("header.topbar");
    const btn = document.getElementById("intelMobileMenuBtn");
    if (!topbar || !btn) return;
    const open = Boolean(isOpen);
    topbar.classList.toggle("is-menu-open", open);
    btn.setAttribute("aria-expanded", open ? "true" : "false");
    btn.setAttribute("aria-label", open ? "收起导航与账号菜单" : "展开导航与账号菜单");
  }

  function openLoginEntry() {
    setIntelMobileMenuOpen(false);
    if (isAurelisPortalOrigin() && !mtState.devLocalAuth) {
      window.location.href = "/sign-in?redirect=/intel/onboarding";
      return;
    }
    const modal = document.getElementById("loginModal");
    const devBox = document.getElementById("devLocalLoginBox");
    const link = document.getElementById("aurelisPortalSignInLink");
    if (link) link.href = isAurelisPortalOrigin() ? "/sign-in?redirect=/intel/onboarding" : mtState.portalSigninUrl;
    if (devBox) devBox.hidden = !mtState.devLocalAuth;
    document.getElementById("loginModalMsg").textContent = "";
    if (modal) {
      modal.hidden = false;
      document.body.classList.add("has-open-modal");
    }
  }

  function closeLoginModal() {
    const modal = document.getElementById("loginModal");
    if (modal) modal.hidden = true;
    document.body.classList.remove("has-open-modal");
  }

  async function doDevLocalLogin(account) {
    const msg = document.getElementById("loginModalMsg");
    msg.textContent = `正在以 ${account} 登录本机体验账号...`;
    try {
      const res = await fetch("/api/intel/dev/login", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ account }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.access_token) {
        msg.textContent = `登录失败：${body.detail || res.status}`;
        return;
      }
      resetPrivateUiState();
      mtState.accessToken = body.access_token;
      mtState.authSource = "dev_local";
      try {
        window.sessionStorage.setItem("argus_mt_local_token", body.access_token);
      } catch (_e) {
        // ignore
      }
      closeLoginModal();
      await bootAuthenticatedState();
      document.getElementById("wizardSection").hidden = false;
    } catch (err) {
      msg.textContent = `登录失败：${err.message}`;
    }
  }

  function bindUiEvents() {
    const openWizard = () => {
      setIntelMobileMenuOpen(false);
      if (!mtState.identity) {
        openLoginEntry();
        return;
      }
      document.getElementById("wizardSection").hidden = false;
      document.getElementById("wizardSection").scrollIntoView({ behavior: "smooth" });
    };

    const mobileMenuBtn = document.getElementById("intelMobileMenuBtn");
    if (mobileMenuBtn) {
      mobileMenuBtn.addEventListener("click", () => {
        const topbar = document.querySelector("header.topbar");
        const isOpen = Boolean(topbar && topbar.classList.contains("is-menu-open"));
        setIntelMobileMenuOpen(!isOpen);
      });
    }
    document.addEventListener("click", (ev) => {
      const topbar = document.querySelector("header.topbar");
      if (topbar && topbar.classList.contains("is-menu-open") && !topbar.contains(ev.target)) {
        setIntelMobileMenuOpen(false);
      }
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key !== "Escape") return;
      const modal = document.getElementById("loginModal");
      if (modal && !modal.hidden) {
        ev.preventDefault();
        closeLoginModal();
        return;
      }
      const topbar = document.querySelector("header.topbar");
      if (topbar && topbar.classList.contains("is-menu-open")) {
        ev.preventDefault();
        setIntelMobileMenuOpen(false);
        if (mobileMenuBtn) mobileMenuBtn.focus();
      }
    });
    window.addEventListener("resize", () => {
      if (window.innerWidth > 768) {
        setIntelMobileMenuOpen(false);
      }
    });

    document.getElementById("signInBtn").addEventListener("click", openLoginEntry);
    document.getElementById("closeLoginModalBtn").addEventListener("click", closeLoginModal);
    document.getElementById("loginModal").addEventListener("click", (ev) => {
      if (ev.target && ev.target.id === "loginModal") closeLoginModal();
    });
    document.getElementById("devLoginAliceBtn").addEventListener("click", () => doDevLocalLogin("alice"));
    document.getElementById("devLoginBobBtn").addEventListener("click", () => doDevLocalLogin("bob"));
    document.getElementById("manualTokenLoginBtn").addEventListener("click", async () => {
      const tok = document.getElementById("manualTokenInput").value.trim();
      const msg = document.getElementById("loginModalMsg");
      if (!tok) {
        msg.textContent = "请先粘贴 AURELIS Bearer Session Token。";
        return;
      }
      resetPrivateUiState();
      mtState.accessToken = tok;
      mtState.authSource = "manual_token";
      try {
        const me = await intelApiFetch("/api/intel/me");
        if (me && me.identity) {
          try {
            window.sessionStorage.setItem("argus_mt_local_token", tok);
          } catch (_e) {
            // ignore
          }
          document.getElementById("manualTokenInput").value = "";
          closeLoginModal();
          await bootAuthenticatedState();
        }
      } catch (err) {
        msg.textContent = `验证失败：${err.message}`;
      }
    });
    document.getElementById("signOutBtn").addEventListener("click", async () => {
      const prevTok = mtState.accessToken;
      const prevSource = mtState.authSource;
      const shouldCallPortalLogout = isAurelisPortalOrigin() && (prevSource === "aurelis_cookie" || hasAurelisSessionHint());
      resetPrivateUiState();
      if (prevSource === "dev_local" && prevTok) {
        fetch("/api/intel/dev/logout", {
          method: "POST",
          headers: { Authorization: `Bearer ${prevTok}` },
        }).catch(() => {});
      } else if (shouldCallPortalLogout) {
        let serverOk = false;
        try {
          const res = await fetch("/api/user/auth/logout", {
            method: "POST",
            credentials: "same-origin",
            headers: {
              Accept: "application/json",
              ...(prevTok ? { Authorization: `Bearer ${prevTok}` } : {}),
            },
          });
          const body = await res.json().catch(() => ({}));
          serverOk = res.ok && body.success !== false;
        } catch (_e) {
          serverOk = false;
        }
        try {
          if (typeof BroadcastChannel !== "undefined") {
            const ch = new BroadcastChannel(AUTH_SYNC_CHANNEL);
            ch.postMessage({ kind: "signed_out" });
            ch.close();
          }
        } catch (_e) {
          // ignore
        }
        if (!serverOk) {
          const statusEl = document.getElementById("authStatus");
          const signOutBtn = document.getElementById("signOutBtn");
          if (statusEl) {
            statusEl.textContent = "本地已隐藏私人数据，但服务端退出未确认，请重试退出";
            statusEl.className = "pill pill-danger";
          }
          if (signOutBtn) signOutBtn.hidden = false;
        }
      }
    });

    document.getElementById("heroStartBtn").addEventListener("click", openWizard);
    document.getElementById("newRadarBtn").addEventListener("click", openWizard);
    document.getElementById("closeWizardBtn").addEventListener("click", () => {
      document.getElementById("wizardSection").hidden = true;
    });

    document.getElementById("generateDraftBtn").addEventListener("click", async () => {
      const msg = document.getElementById("draftStatusMsg");
      msg.textContent = "正在编译专属蓝图并执行四重验活...";
      try {
        const customUrls = document
          .getElementById("customUrlsInput")
          .value.split(/\n+/)
          .map((s) => s.trim())
          .filter(Boolean);
        const res = await intelApiFetch("/api/intel/radars/draft", {
          method: "POST",
          body: {
            radar_name: document.getElementById("radarNameInput").value.trim(),
            intent_text: document.getElementById("intentInput").value.trim(),
            starter_pack_id: mtState.selectedPackId,
            selected_facets: mtState.selectedFacets,
            perspective: mtState.perspective,
            signal_threshold: mtState.signal_threshold,
            language_pref: mtState.language_pref,
            anti_noise: document.getElementById("antiNoiseInput").value.trim(),
            custom_urls: customUrls,
            idempotency_key: makeIdempotencyKey("draft"),
          },
        });
        mtState.quotaUsage = res.quota_usage_today || mtState.quotaUsage;
        renderAuthHeader();
        renderDraftPreview(res.draft);
        msg.textContent = "草稿预览已就绪（确认激活前无任何正式订阅写入）。";
      } catch (err) {
        msg.textContent = `生成失败：${err.message}`;
      }
    });

    document.getElementById("cancelDraftBtn").addEventListener("click", async () => {
      if (!mtState.currentDraft) return;
      await intelApiFetch(`/api/intel/radars/${encodeURIComponent(mtState.currentDraft.radar_id)}/draft`, {
        method: "DELETE",
      });
      mtState.currentDraft = null;
      document.getElementById("draftPreview").hidden = true;
      document.getElementById("draftStatusMsg").textContent = "已清除草稿（零残留）。";
    });

    document.getElementById("activateDraftBtn").addEventListener("click", async () => {
      if (!mtState.currentDraft) return;
      const selectedIds = Array.from(document.querySelectorAll(".draft-source-cb:checked")).map((el) => el.value);
      const res = await intelApiFetch(
        `/api/intel/radars/${encodeURIComponent(mtState.currentDraft.radar_id)}/activate`,
        {
          method: "POST",
          body: {
            selected_binding_ids: selectedIds,
            idempotency_key: makeIdempotencyKey("activate"),
          },
        }
      );
      mtState.currentDraft = null;
      document.getElementById("draftPreview").hidden = true;
      document.getElementById("wizardSection").hidden = true;
      await bootAuthenticatedState();
      if (res.radar && res.radar.radar_id) {
        await loadRadarFeed(res.radar.radar_id, false);
      }
    });

    document.getElementById("refreshFeedBtn").addEventListener("click", () => {
      if (mtState.activeRadarId) {
        loadRadarFeed(mtState.activeRadarId, true);
      }
    });

    const saveSchedBtn = document.getElementById("saveBriefScheduleBtn");
    if (saveSchedBtn) {
      saveSchedBtn.addEventListener("click", async () => {
        if (!mtState.activeRadarId) return;
        const msg = document.getElementById("briefStatusMsg");
        msg.textContent = "正在保存定时订阅计划...";
        try {
          const tz = document.getElementById("schedTimezone").value;
          const useLlm = Boolean(document.getElementById("schedUseLlm").checked);
          const res = await intelApiFetch(
            `/api/intel/radars/${encodeURIComponent(mtState.activeRadarId)}/briefing-schedule`,
            {
              method: "PUT",
              body: {
                schedules: [
                  {
                    kind: "daily",
                    enabled: Boolean(document.getElementById("schedDailyEnabled").checked),
                    timezone: tz,
                    run_hour: Number(document.getElementById("schedDailyHour").value || 8),
                    run_weekday: 0,
                    use_llm: useLlm,
                  },
                  {
                    kind: "weekly",
                    enabled: Boolean(document.getElementById("schedWeeklyEnabled").checked),
                    timezone: tz,
                    run_hour: Number(document.getElementById("schedWeeklyHour").value || 20),
                    run_weekday: Number(document.getElementById("schedWeeklyDay").value || 6),
                    use_llm: useLlm,
                  },
                ],
              },
            }
          );
          renderBriefingScheduleControls(res.schedules || []);
          msg.textContent = "✓ 定时日报/周报计划已保存，后台将按设定时间自动生成并按本方向路由推送。";
          if (window.ArgusIntelMarket && typeof window.ArgusIntelMarket.refreshHub === "function") {
            window.ArgusIntelMarket.refreshHub().catch(() => {});
          }
        } catch (err) {
          msg.textContent = `保存失败：${err.message}`;
        }
      });
    }

    async function triggerBriefingGeneration(kind) {
      if (!mtState.activeRadarId) return;
      const targetRadarId = mtState.activeRadarId;
      const reqEpoch = mtState.sessionEpoch;
      const msg = document.getElementById("briefStatusMsg");
      msg.textContent = `正在按严格时间窗生成${kind === "weekly" ? "周报" : "日报"}并执行引用核验...`;
      try {
        const tz = document.getElementById("schedTimezone")?.value || "Asia/Shanghai";
        const useLlm = Boolean(document.getElementById("schedUseLlm")?.checked);
        const res = await intelApiFetch(
          `/api/intel/radars/${encodeURIComponent(targetRadarId)}/briefings/generate`,
          {
            method: "POST",
            body: {
              kind,
              timezone: tz,
              use_llm: useLlm,
              window_mode: "latest_complete",
              idempotency_key: makeIdempotencyKey(`brief-${kind}`),
            },
          }
        );
        if (reqEpoch !== mtState.sessionEpoch || mtState.activeRadarId !== targetRadarId) return;
        const listRes = await intelApiFetch(
          `/api/intel/radars/${encodeURIComponent(targetRadarId)}/briefings?limit=10`
        );
        renderBriefingHistoryBar(listRes.briefings || []);
        renderBriefingDetail(res.briefing);
        msg.textContent = res.replayed
          ? "✓ 当期窗口报告已存在（幂等命中，未重复扣配额）。"
          : "✓ 严格时间窗报告已生成并归档。";
      } catch (err) {
        if (reqEpoch !== mtState.sessionEpoch) return;
        msg.textContent = `生成失败：${err.message}`;
      }
    }

    const genDailyBtn = document.getElementById("genDailyBriefBtn");
    if (genDailyBtn) genDailyBtn.addEventListener("click", () => triggerBriefingGeneration("daily"));
    const genWeeklyBtn = document.getElementById("genWeeklyBriefBtn");
    if (genWeeklyBtn) genWeeklyBtn.addEventListener("click", () => triggerBriefingGeneration("weekly"));

    const exportMdBtn = document.getElementById("exportBriefMdBtn");
    if (exportMdBtn) {
      exportMdBtn.addEventListener("click", async () => {
        if (!mtState.activeRadarId || !mtState.activeBriefingId) return;
        const token = await refreshAurelisAccessToken();
        if (!token) return;
        const res = await fetch(
          `/api/intel/radars/${encodeURIComponent(mtState.activeRadarId)}/briefings/${encodeURIComponent(mtState.activeBriefingId)}/export?format=md`,
          { headers: { Authorization: `Bearer ${token}` } }
        );
        if (!res.ok) return;
        const text = await res.text();
        const blob = new Blob([text], { type: "text/markdown;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `argus-briefing-${mtState.activeBriefingId}.md`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      });
    }

    const printBriefBtn = document.getElementById("printBriefBtn");
    if (printBriefBtn) {
      printBriefBtn.addEventListener("click", async () => {
        if (!mtState.activeRadarId || !mtState.activeBriefingId) return;
        const msg = document.getElementById("briefStatusMsg");
        try {
          const token = await refreshAurelisAccessToken();
          if (!token) return;
          // Enforce live export license gate before printing/PDF export
          const res = await fetch(
            `/api/intel/radars/${encodeURIComponent(mtState.activeRadarId)}/briefings/${encodeURIComponent(mtState.activeBriefingId)}/export?format=md`,
            { headers: { Authorization: `Bearer ${token}` } }
          );
          if (!res.ok) {
            if (msg) msg.textContent = "导出/打印前许可校验未通过，请稍后重试。";
            return;
          }
          const exportMd = await res.text();
          if (exportMd.includes("许可已限制导出")) {
            if (msg) msg.textContent = "该报告包含已限制导出的来源，已阻止直接打印，请使用「下载 Markdown」获取脱敏导出版本。";
            return;
          }
          window.print();
        } catch (_err) {
          if (msg) msg.textContent = "打印前许可校验失败，已取消打印。";
        }
      });
    }

    const ctxDocDropzone = document.getElementById("ctxDocDropzone");
    const ctxDocPickBtn = document.getElementById("ctxDocPickBtn");
    const ctxDocFileInput = document.getElementById("ctxDocFileInput");
    const ctxDocLocalOnly = document.getElementById("ctxDocLocalOnlyInput");
    const ctxDocStatus = document.getElementById("ctxDocStatus");
    let docUploadBusy = false;
    let docUploadSeq = 0;
    let autoTrendSeq = 0;

    async function handleIntelDocUpload(file) {
      if (!file || !ctxDocStatus || !ctxDocPickBtn || docUploadBusy) return;
      if (file.size > 2 * 1024 * 1024) {
        ctxDocStatus.className = "ctx-doc-status is-err";
        ctxDocStatus.textContent = "文件超过 2 MB 上限，请精简后重新上传。";
        return;
      }
      const reqEpoch = mtState.sessionEpoch;
      const mySeq = ++docUploadSeq;
      const localOnly = Boolean(ctxDocLocalOnly && ctxDocLocalOnly.checked);
      docUploadBusy = true;
      ctxDocPickBtn.disabled = true;
      ctxDocStatus.className = "ctx-doc-status";
      ctxDocStatus.textContent = localOnly
        ? `正在本地规则解析《${file.name}》并填入下方表格...`
        : `正在用 AI 解析《${file.name}》并自动填入下方表格...`;
      try {
        const fd = new FormData();
        fd.append("file", file);
        fd.append("lang", "zh-CN");
        fd.append("use_llm", localOnly ? "false" : "true");
        const parsed = await intelApiFetch("/api/intel/profile/parse-document", {
          method: "POST",
          body: fd,
        });
        if (reqEpoch !== mtState.sessionEpoch || mySeq !== docUploadSeq) return;
        const wc = (parsed && parsed.work_context) || {};
        if (wc.role_title) document.getElementById("ctxRoleInput").value = wc.role_title;
        if (Array.isArray(wc.focus_entities) && wc.focus_entities.length) {
          document.getElementById("ctxEntitiesInput").value = wc.focus_entities.join(", ");
        }
        if (wc.current_projects) document.getElementById("ctxProjectsInput").value = wc.current_projects;
        const mergedGoals = [wc.specific_focus, wc.current_goals].filter(Boolean).join("\n").slice(0, 1200);
        if (mergedGoals) document.getElementById("ctxGoalsInput").value = mergedGoals;
        if (wc.constraints_or_risks) document.getElementById("ctxRisksInput").value = wc.constraints_or_risks;
        const modeTxt = parsed.extraction_mode === "llm" ? "AI 识别填表" : "结构化规则解析";
        ctxDocStatus.className = "ctx-doc-status is-ok";
        ctxDocStatus.textContent = `${modeTxt} · ${parsed.extraction_summary || "已自动填入下方表格，可微调后点击保存。"}`;
      } catch (err) {
        if (reqEpoch !== mtState.sessionEpoch || mySeq !== docUploadSeq) return;
        ctxDocStatus.className = "ctx-doc-status is-err";
        ctxDocStatus.textContent = `文档解析失败：${err.message}`;
      } finally {
        if (mySeq === docUploadSeq) {
          docUploadBusy = false;
          ctxDocPickBtn.disabled = false;
        }
        if (ctxDocFileInput) ctxDocFileInput.value = "";
      }
    }
    if (ctxDocPickBtn && ctxDocFileInput) {
      ctxDocPickBtn.addEventListener("click", () => {
        if (!docUploadBusy) ctxDocFileInput.click();
      });
      ctxDocFileInput.addEventListener("change", () => {
        const f = ctxDocFileInput.files && ctxDocFileInput.files[0];
        if (f) handleIntelDocUpload(f);
      });
    }
    if (ctxDocDropzone) {
      ctxDocDropzone.addEventListener("dragover", (ev) => {
        ev.preventDefault();
        if (!docUploadBusy) ctxDocDropzone.classList.add("is-dragover");
      });
      ctxDocDropzone.addEventListener("dragleave", () => {
        ctxDocDropzone.classList.remove("is-dragover");
      });
      ctxDocDropzone.addEventListener("drop", (ev) => {
        ev.preventDefault();
        ctxDocDropzone.classList.remove("is-dragover");
        if (docUploadBusy) return;
        const f = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
        if (f) handleIntelDocUpload(f);
      });
    }

    document.getElementById("saveContextProfileBtn").addEventListener("click", async () => {
      const reqEpoch = mtState.sessionEpoch;
      const msg = document.getElementById("ctxStatusMsg");
      msg.textContent = "正在保存你的个人档案...";
      try {
        const res = await intelApiFetch("/api/intel/profile", {
          method: "PUT",
          body: {
            role_title: document.getElementById("ctxRoleInput").value.trim(),
            focus_entities: document.getElementById("ctxEntitiesInput").value.trim(),
            current_projects: document.getElementById("ctxProjectsInput").value.trim(),
            current_goals: document.getElementById("ctxGoalsInput").value.trim(),
            constraints_or_risks: document.getElementById("ctxRisksInput").value.trim(),
          },
        });
        if (reqEpoch !== mtState.sessionEpoch) return;
        mtState.contextProfile = res.context_profile;
        renderContextProfilePanel();
        if (mtState.activeRadarId && res.context_profile && res.context_profile.is_filled) {
          msg.textContent = "✓ 个人档案已保存，正在结合你的个人关注生成 AI 具体决策建议...";
          const targetRadarId = mtState.activeRadarId;
          const myTrendSeq = ++autoTrendSeq;
          const localOnly = Boolean(document.getElementById("trendLocalOnlyInput")?.checked);
          intelApiFetch(`/api/intel/radars/${encodeURIComponent(targetRadarId)}/trends/synthesize`, {
            method: "POST",
            body: { window_hours: 72, max_trends: 4, use_llm: !localOnly },
          })
            .then((synRes) => {
              if (
                reqEpoch !== mtState.sessionEpoch ||
                myTrendSeq !== autoTrendSeq ||
                mtState.activeRadarId !== targetRadarId
              ) {
                return;
              }
              if (synRes && synRes.report) renderTrendReport(synRes.report);
              msg.textContent = "✓ 个人档案已保存，已更新专属 AI 具体决策建议。";
            })
            .catch(() => {
              if (reqEpoch === mtState.sessionEpoch && myTrendSeq === autoTrendSeq) {
                msg.textContent = "✓ 个人档案已保存，可点击「结合我的背景生成趋势研判」手动刷新。";
              }
            });
        } else if (mtState.activeRadarId) {
          msg.textContent = "✓ 个人档案已保存，已刷新当前雷达的中性研判视图。";
          loadRadarFeed(mtState.activeRadarId, false).catch(() => {});
        } else {
          msg.textContent = "✓ 个人档案已保存，选中雷达后即可生成专属 AI 具体决策建议。";
        }
      } catch (err) {
        if (reqEpoch !== mtState.sessionEpoch) return;
        msg.textContent = `保存失败：${err.message}`;
      }
    });

    document.getElementById("synthesizeTrendsBtn").addEventListener("click", async () => {
      if (!mtState.activeRadarId) return;
      const reqEpoch = mtState.sessionEpoch;
      const targetRadarId = mtState.activeRadarId;
      const localOnly = Boolean(document.getElementById("trendLocalOnlyInput")?.checked);
      const msg = document.getElementById("trendStatusMsg");
      const btn = document.getElementById("synthesizeTrendsBtn");
      btn.disabled = true;
      msg.textContent = localOnly
        ? "正在本地离线聚合近期情报并结合你的背景生成趋势研判..."
        : "正在聚合近期情报并结合你的个人背景生成专属趋势研判...";
      try {
        const res = await intelApiFetch(
          `/api/intel/radars/${encodeURIComponent(targetRadarId)}/trends/synthesize`,
          { method: "POST", body: { window_hours: 72, max_trends: 4, use_llm: !localOnly } }
        );
        if (reqEpoch !== mtState.sessionEpoch || mtState.activeRadarId !== targetRadarId) return;
        renderTrendReport(res.report);
        msg.textContent = "✓ 已生成最新趋势研判（所有结论均可点击底部链接溯源原文）。";
      } catch (err) {
        if (reqEpoch !== mtState.sessionEpoch || mtState.activeRadarId !== targetRadarId) return;
        msg.textContent = `生成失败：${err.message}`;
      } finally {
        btn.disabled = false;
      }
    });

    const toggleCtxBtn = document.getElementById("toggleContextProfileBtn");
    if (toggleCtxBtn) {
      toggleCtxBtn.addEventListener("click", () => {
        mtState.ctxProfileExpanded = !mtState.ctxProfileExpanded;
        renderContextProfilePanel();
      });
    }

    const toggleLlmBtn = document.getElementById("toggleLlmSettingsBtn");
    if (toggleLlmBtn) {
      toggleLlmBtn.addEventListener("click", () => {
        mtState.llmSettingsExpanded = !mtState.llmSettingsExpanded;
        renderLlmGatewayPanel();
      });
    }

    ["managedGoWizardBtn", "postSaveGoWizardBtn", "showcaseStartRadarBtn"].forEach((id) => {
      const btn = document.getElementById(id);
      if (btn) btn.addEventListener("click", openWizard);
    });

    const confirmClearCb = document.getElementById("confirmClearSavedKey");
    if (confirmClearCb) {
      confirmClearCb.addEventListener("change", () => {
        renderLlmGatewayPanel();
      });
    }

    const llmBaseUrlInput = document.getElementById("llmBaseUrlInput");
    if (llmBaseUrlInput) {
      llmBaseUrlInput.addEventListener("input", () => {
        if (mtState.selectedLlmMode === "custom_byok") {
          mtState.customBaseUrl = llmBaseUrlInput.value;
        }
      });
    }

    const llmModelInput = document.getElementById("llmModelInput");
    if (llmModelInput) {
      llmModelInput.addEventListener("input", () => {
        if (mtState.selectedLlmMode === "aurelis_user_key") {
          mtState.userKeyModel = llmModelInput.value;
        } else if (mtState.selectedLlmMode === "custom_byok") {
          mtState.customModel = llmModelInput.value;
        }
      });
    }

    document.querySelectorAll("#llmModeTabs .pack-card").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (mtState.llmBusy) return;
        if (mtState.selectedLlmMode === "custom_byok" && llmBaseUrlInput) {
          mtState.customBaseUrl = llmBaseUrlInput.value;
        }
        if (llmModelInput) {
          if (mtState.selectedLlmMode === "aurelis_user_key") mtState.userKeyModel = llmModelInput.value;
          if (mtState.selectedLlmMode === "custom_byok") mtState.customModel = llmModelInput.value;
        }
        mtState.llmReqSeq += 1;
        mtState.selectedLlmMode = btn.dataset.mode;
        document.getElementById("llmApiKeyInput").value = "";
        document.getElementById("llmStatusMsg").textContent = "";
        const postSaveBtn = document.getElementById("postSaveGoWizardBtn");
        if (postSaveBtn) postSaveBtn.hidden = true;
        renderLlmGatewayPanel();
      });
    });

    document.getElementById("saveLlmBtn").addEventListener("click", async () => {
      if (mtState.llmBusy) return;
      const msg = document.getElementById("llmStatusMsg");
      const postSaveBtn = document.getElementById("postSaveGoWizardBtn");
      const prevCfg = mtState.llmConfig || {};
      const reqEpoch = mtState.sessionEpoch;
      const reqMode = mtState.selectedLlmMode;
      const clearingOwnKey =
        reqMode === "aurelis_managed" &&
        Boolean(prevCfg.has_api_key) &&
        prevCfg.mode !== "aurelis_managed";
      if (clearingOwnKey && !document.getElementById("confirmClearSavedKey")?.checked) {
        msg.textContent = "请先勾选确认清除已保存的自有 API Key。";
        return;
      }
      const reqSeq = ++mtState.llmReqSeq;
      mtState.llmBusy = true;
      renderLlmGatewayPanel();
      msg.textContent = clearingOwnKey ? "正在切回平台托管模式..." : "正在加密保存模型网关配置...";
      try {
        const apiKeyVal = document.getElementById("llmApiKeyInput").value.trim();
        const body = {
          mode: reqMode,
          base_url: document.getElementById("llmBaseUrlInput").value.trim(),
          model: document.getElementById("llmModelInput").value.trim(),
          confirm_clear_saved_key: Boolean(clearingOwnKey),
        };
        if (prevCfg.updated_at !== undefined) {
          body.expected_updated_at = String(prevCfg.updated_at || "");
        }
        if (apiKeyVal) body.api_key = apiKeyVal;
        const res = await intelApiFetch("/api/intel/llm-config", { method: "PUT", body });
        if (reqEpoch !== mtState.sessionEpoch || reqSeq !== mtState.llmReqSeq || reqMode !== mtState.selectedLlmMode) {
          return;
        }
        mtState.llmConfig = res.llm_config;
        if (mtState.llmConfig && mtState.llmConfig.mode === "custom_byok") {
          mtState.customBaseUrl = mtState.llmConfig.base_url || "";
          mtState.customModel = mtState.llmConfig.model || "";
        } else if (mtState.llmConfig && mtState.llmConfig.mode === "aurelis_user_key") {
          mtState.userKeyModel = mtState.llmConfig.model || "";
        }
        if (res.quota_policy) {
          mtState.quotaPolicy = res.quota_policy;
          renderAuthHeader();
        }
        document.getElementById("llmApiKeyInput").value = "";
        const clearCb = document.getElementById("confirmClearSavedKey");
        if (clearCb) clearCb.checked = false;
        mtState.llmBusy = false;
        renderLlmGatewayPanel();
        if (clearingOwnKey) {
          const actionsEl = document.getElementById("llmGatewayActions");
          if (actionsEl) actionsEl.hidden = false;
          msg.textContent = "已切回平台托管模式，原自有 API Key 已清除。";
        } else {
          msg.textContent = "模型网关配置已安全保存。";
        }
        const activeCount = mtState.radars.filter((r) => r.status === "active").length;
        if (postSaveBtn) postSaveBtn.hidden = activeCount > 0;
      } catch (err) {
        if (reqEpoch === mtState.sessionEpoch && reqSeq === mtState.llmReqSeq) {
          msg.textContent = `保存失败：${err.message}`;
        }
      } finally {
        if (reqEpoch === mtState.sessionEpoch && reqSeq === mtState.llmReqSeq) {
          mtState.llmBusy = false;
          renderLlmGatewayPanel();
        }
      }
    });

    document.getElementById("testLlmBtn").addEventListener("click", async () => {
      if (mtState.llmBusy) return;
      const msg = document.getElementById("llmStatusMsg");
      const reqEpoch = mtState.sessionEpoch;
      const reqMode = mtState.selectedLlmMode;
      const reqSeq = ++mtState.llmReqSeq;
      mtState.llmBusy = true;
      renderLlmGatewayPanel();
      msg.textContent = "正在通过 SSRF 安全链路探测网关连通性...";
      try {
        const apiKeyVal = document.getElementById("llmApiKeyInput").value.trim();
        const body = {
          mode: reqMode,
          base_url: document.getElementById("llmBaseUrlInput").value.trim(),
          model: document.getElementById("llmModelInput").value.trim(),
        };
        if (apiKeyVal) body.api_key = apiKeyVal;
        const res = await intelApiFetch("/api/intel/llm-config/test", { method: "POST", body });
        if (reqEpoch !== mtState.sessionEpoch || reqSeq !== mtState.llmReqSeq || reqMode !== mtState.selectedLlmMode) {
          return;
        }
        const tr = res.test_result || {};
        msg.textContent = tr.ok ? `✓ ${tr.message}` : `✕ ${tr.message || "连通性测试未通过"}`;
      } catch (err) {
        if (reqEpoch === mtState.sessionEpoch && reqSeq === mtState.llmReqSeq) {
          msg.textContent = `测试失败：${err.message}`;
        }
      } finally {
        if (reqEpoch === mtState.sessionEpoch && reqSeq === mtState.llmReqSeq) {
          mtState.llmBusy = false;
          renderLlmGatewayPanel();
        }
      }
    });
  }

  function readSharedThemeCookie() {
    try {
      const m = document.cookie.match(/(?:^|;\s*)argus_theme=(light|dark)(?:;|$)/);
      return m ? m[1] : "";
    } catch (_e) {
      return "";
    }
  }

  function writeSharedThemeCookie(theme) {
    try {
      const h = (window.location.hostname || "").toLowerCase();
      const domainAttr = h === "aurelisapi.com" || h.endsWith(".aurelisapi.com")
        ? "; Domain=.aurelisapi.com"
        : "";
      const secureAttr = window.location.protocol === "https:" ? "; Secure" : "";
      document.cookie = `argus_theme=${theme}${domainAttr}; Path=/; Max-Age=31536000; SameSite=Lax${secureAttr}`;
    } catch (_e) {
      // ignore cookie restrictions
    }
  }

  function applyIntelTheme(theme) {
    const resolved = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", resolved);
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute("content", resolved === "dark" ? "#080B10" : "#0D1118");
    }
    const sun = document.getElementById("intelThemeIconSun");
    const moon = document.getElementById("intelThemeIconMoon");
    const btn = document.getElementById("intelThemeToggleBtn");
    if (sun) sun.classList.toggle("is-hidden", resolved === "light");
    if (moon) moon.classList.toggle("is-hidden", resolved !== "light");
    if (btn) {
      const label = resolved === "light" ? "切换到暗色黑曜石战情室" : "切换到暖石指挥台模式";
      btn.setAttribute("aria-label", label);
      btn.setAttribute("title", label);
    }
  }

  function initIntelTheme() {
    let saved = "";
    try {
      const qTheme = new URLSearchParams(window.location.search).get("theme") || "";
      if (qTheme === "light" || qTheme === "dark") {
        saved = qTheme;
      }
    } catch (_e) {
      // ignore
    }
    if (!saved) {
      try {
        saved = window.localStorage.getItem("argus-theme") || "";
      } catch (_e) {
        saved = "";
      }
    }
    if (!saved) {
      saved = readSharedThemeCookie();
    }
    if (!saved && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      saved = "dark";
    }
    applyIntelTheme(saved === "dark" ? "dark" : "light");
    const btn = document.getElementById("intelThemeToggleBtn");
    if (btn) {
      btn.addEventListener("click", () => {
        const cur = document.documentElement.getAttribute("data-theme");
        const next = cur === "dark" ? "light" : "dark";
        applyIntelTheme(next);
        writeSharedThemeCookie(next);
        try {
          window.localStorage.setItem("argus-theme", next);
        } catch (_e) {
          // ignore storage restrictions
        }
      });
    }
  }

  async function bootIntelApp() {
    initIntelTheme();
    const backLink = document.getElementById("backToShowcaseLink");
    if (backLink && isAurelisPortalOrigin()) {
      backLink.href = "https://argus.aurelisapi.com/";
    }
    bindChipGroups();
    bindUiEvents();
    if (window.ArgusIntelMarket && typeof window.ArgusIntelMarket.mount === "function") {
      window.ArgusIntelMarket.mount(document.getElementById("marketAutomationSection"), {
        apiFetch: intelApiFetch,
      });
    }
    setupCrossTabAuthSync();
    try {
      const [packsRes, showcaseRes] = await Promise.all([
        intelApiFetch("/api/intel/public/packs"),
        intelApiFetch("/api/intel/public/showcase?limit=6"),
      ]);
      mtState.packs = packsRes.packs || [];
      mtState.devLocalAuth = Boolean(packsRes.dev_local_auth);
      if (packsRes.aurelis_portal_signin_url) {
        mtState.portalSigninUrl = packsRes.aurelis_portal_signin_url;
      }
      renderStarterPacks();
      renderPublicShowcase(showcaseRes);
    } catch (_err) {
      // Keep page resilient
    }
    await bootAuthenticatedState();
  }

  bootIntelApp();
})();
