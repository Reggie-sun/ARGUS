/* ARGUS /intel Phase 2C-1 / 2D: Self-Service Domestic Futures Automation,
 * Natural-Language Demand Compiler, Multi-Horizon Strength & Sector Ranking Config
 * + Feishu Group Bot / Email / WxPusher Delivery Panel.
 *
 * Security invariants:
 * - Zero innerHTML on untrusted/dynamic text (uses DOM createElement + textContent exclusively).
 * - Copy-to-WeChat button is enabled ONLY when server DTO reports `allow_copy_export === true`.
 * - Strictly CSP-compliant (script-src 'self', no inline event handlers).
 */
(function () {
  "use strict";

  const state = {
    container: null,
    apiFetch: null,
    syncEpoch: 0,
    intentRevision: 0,
    radarId: "",
    radarPackId: "",
    catalog: null,
    config: null,
    targets: [],
    routeMode: "all_verified",
    routedTargetIds: new Set(),
    routesLoaded: false,
    hubRadars: [],
    hubPacks: [],
    selectedDomainPackId: "ai-frontier",
    newQuickTargetIds: new Set(),
    activeBriefing: null,
    sublibraries: [],
    presets: [],
    activeRadarCount: 0,
    maxActiveRadars: 10,
    selectedPresetId: "precious-and-macro",
    newSublibTargetIds: new Set(),
    reports: [],
    activeReport: null,
    pendingIntent: null,
    selectedCustom: new Set(),
  };

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(([k, v]) => {
        if (k === "class") node.className = v;
        else if (v !== undefined && v !== null && v !== false) node.setAttribute(k, v === true ? "" : String(v));
      });
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function setStatus(id, msg, isErr) {
    const node = state.container ? state.container.querySelector(`#${id}`) : null;
    if (!node) return;
    node.textContent = msg || "";
    node.classList.toggle("mkt-err", Boolean(isErr));
  }

  async function ensureCatalog() {
    if (state.catalog) return state.catalog;
    const res = await fetch("/api/intel/public/futures-catalog");
    if (!res.ok) throw new Error("无法加载内盘期货目录");
    state.catalog = await res.json();
    return state.catalog;
  }

  function renderSymbolPicker() {
    const box = state.container.querySelector("#mktCustomSymbolsBox");
    const scopeSel = state.container.querySelector("#mktScopeSelect");
    if (!box || !scopeSel) return;
    const isCustom = scopeSel.value === "custom";
    box.hidden = !isCustom;
    if (!isCustom || !state.catalog) return;

    box.textContent = "";
    const bySec = {};
    (state.catalog.instruments || []).forEach((inst) => {
      if (!bySec[inst.sector]) bySec[inst.sector] = { zh: inst.sector_zh, items: [] };
      bySec[inst.sector].items.push(inst);
    });

    Object.values(bySec).forEach((sec) => {
      const grp = el("div", { class: "mkt-sec-group" });
      grp.appendChild(el("div", { class: "muted mkt-sec-title" }, sec.zh));
      const row = el("div", { class: "mkt-flex-row-tight" });
      sec.items.forEach((inst) => {
        const lbl = el("label", { class: "mkt-chip-label" });
        const cb = el("input", { type: "checkbox", value: inst.symbol });
        cb.checked = state.selectedCustom.has(inst.symbol);
        cb.addEventListener("change", () => {
          if (cb.checked) state.selectedCustom.add(inst.symbol);
          else state.selectedCustom.delete(inst.symbol);
        });
        lbl.appendChild(cb);
        lbl.appendChild(document.createTextNode(`${inst.name_zh}(${inst.symbol})`));
        row.appendChild(lbl);
      });
      grp.appendChild(row);
      box.appendChild(grp);
    });
  }

  function renderBriefingPushBar() {
    const lbl = state.container ? state.container.querySelector("#mktLatestBriefingLabel") : null;
    const btn = state.container ? state.container.querySelector("#mktDeliverBriefingBtn") : null;
    if (!lbl || !btn) return;
    const b = state.activeBriefing;
    if (!b || !b.briefing_id) {
      lbl.textContent = "本方向尚无已生成的每日/周度简报：点击上方「立即生成日报」后，即可一键推送到已绑定飞书群或邮箱。";
      btn.disabled = true;
      return;
    }
    const kindZh = b.kind === "weekly" ? "周报" : "日报";
    const statusZh =
      b.status === "ready"
        ? "已就绪"
        : b.status === "empty_window"
          ? "空窗（无新增实时信号）"
          : b.status === "license_filtered"
            ? "许可受限"
            : String(b.status || "");
    const titleShort = (b.title || `${kindZh} ${b.window_key || ""}`).slice(0, 48);
    lbl.textContent = `当前可推送${kindZh}：「${titleShort}」· 状态：${statusZh}`;
    btn.disabled = b.status !== "ready";
  }

  function renderDomainHubPanel() {
    const grid = state.container ? state.container.querySelector("#mktDomainHubGrid") : null;
    const badge = state.container ? state.container.querySelector("#mktDomainHubBadge") : null;
    if (!grid) return;
    const packSet = new Set(state.hubRadars.map((r) => r.starter_pack_id || "custom"));
    if (badge) {
      const cap = state.maxActiveRadars === 0 ? "不限" : String(state.maxActiveRadars || 10);
      badge.textContent = `共 ${state.hubRadars.length} 个关注方向（覆盖 ${packSet.size} 个领域）｜ 账号上限 ${state.activeRadarCount} / ${cap}`;
    }
    grid.textContent = "";
    if (!state.hubRadars.length) {
      grid.appendChild(
        el("div", { class: "muted mkt-note-sm" }, "暂无激活方向，点击右上角「+ 新增任意行业/方向」即可同时关注 AI、科技、芯片、大宗商品或自定义专题。")
      );
      return;
    }
    state.hubRadars.forEach((r) => {
      const isCur = r.radar_id === state.radarId;
      const card = el("div", { class: isCur ? "mkt-sub-card is-current" : "mkt-sub-card" });
      const top = el("div", { class: "mkt-sub-card-top" });
      const nameWrap = el("div", { class: "mkt-flex-row-tight" });
      nameWrap.appendChild(el("span", { class: "pill pill-muted mkt-domain-pill" }, r.pack_name_zh || "自定义方向"));
      nameWrap.appendChild(el("strong", { class: "mkt-sub-card-name" }, r.name));
      top.appendChild(nameWrap);
      if (isCur) {
        top.appendChild(el("span", { class: "pill pill-ok mkt-pill-xs" }, "当前查看"));
      } else {
        const swBtn = el("button", { type: "button", class: "btn btn-ghost btn-sm", "data-hub-radar-id": r.radar_id }, "切换查看");
        swBtn.addEventListener("click", () => {
          const tab = document.querySelector(`#radarTabs .radar-tab[data-id="${CSS.escape(r.radar_id)}"]`);
          if (tab) tab.click();
          else window.location.reload();
        });
        top.appendChild(swBtn);
      }
      card.appendChild(top);

      const schedParts = [];
      if (r.daily_schedule_enabled) schedParts.push(`每日 ${String(r.daily_run_hour ?? 8).padStart(2, "0")}:00 简报`);
      if (r.weekly_schedule_enabled) schedParts.push("每周复盘");
      if (r.market_schedule_enabled) schedParts.push("15:30 期货榜单");
      const schedTxt = schedParts.length ? schedParts.join(" · ") : "手动按需生成";
      card.appendChild(el("div", { class: "mkt-sub-card-meta" }, `定时：${schedTxt}`));

      let routeLabel = "";
      if (r.delivery_route_mode === "all_verified") {
        routeLabel = "推送：账号全部已验证通道";
      } else if (!r.routed_targets || !r.routed_targets.length) {
        routeLabel = "推送：仅页面查看（未绑群）";
      } else {
        routeLabel =
          "推送：" +
          r.routed_targets
            .map((t) => t.label || t.destination_masked)
            .slice(0, 3)
            .join("、") +
          (r.routed_targets.length > 3 ? ` 等${r.routed_targets.length}个` : "");
      }
      const metaRow = el("div", { class: "mkt-sub-card-badges" });
      metaRow.appendChild(el("span", { class: "pill pill-muted mkt-pill-xs" }, routeLabel));
      if (r.latest_briefing_id) {
        metaRow.appendChild(
          el("span", { class: "muted" }, `最新简报：${r.latest_briefing_kind === "weekly" ? "周报" : "日报"}`)
        );
      } else if (r.latest_market_report_date) {
        metaRow.appendChild(el("span", { class: "muted" }, `期货归档：${r.latest_market_report_date}`));
      }
      card.appendChild(metaRow);
      grid.appendChild(card);
    });
  }

  function renderQuickDomainCreator() {
    const packList = state.container ? state.container.querySelector("#mktQuickDomainPackList") : null;
    const hintEl = state.container ? state.container.querySelector("#mktQuickDomainHint") : null;
    const tgtBox = state.container ? state.container.querySelector("#mktQuickTargetsBox") : null;
    if (!packList) return;

    const fallbackPacks = [
      { pack_id: "ai-frontier", name_zh: "AI 最前沿与 Coding Agent", tagline_zh: "追踪 OpenAI / Anthropic / DeepSeek / 开源推理与 Agent 框架一手动态" },
      { pack_id: "tech-markets", name_zh: "美股科技与芯片半导体", tagline_zh: "追踪英伟达 / 台积电 / 算力资本开支 / 云厂商与芯片政策变化" },
      { pack_id: "embodied-robotics", name_zh: "具身智能与机器人", tagline_zh: "追踪人形机器人、VLA 大模型、开源机械臂与核心供应链进展" },
      { pack_id: "indie-saas", name_zh: "出海 SaaS 与独立开发", tagline_zh: "追踪 AI SaaS 变现增长、Stripe 计费与海外新品冷启动案例" },
      { pack_id: "commodities-fundamentals", name_zh: "大宗商品与基本面", tagline_zh: "追踪全球官方能源/金属/宏观报告 + 63 个内盘期货多周期强弱榜单" },
    ];
    const basePacks = state.hubPacks && state.hubPacks.length ? state.hubPacks : fallbackPacks;
    const allChoices = basePacks.concat([
      {
        pack_id: "custom",
        name_zh: "自定义任意行业/方向",
        tagline_zh: "自由输入任何想追踪的行业或专题（如量子计算、生物医药、商业航天、新能源储能、跨境电商）",
      },
    ]);

    packList.textContent = "";
    allChoices.forEach((p) => {
      const active = state.selectedDomainPackId === p.pack_id;
      const btn = el(
        "button",
        {
          type: "button",
          class: active ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm",
          "data-domain-pack": p.pack_id,
        },
        p.name_zh
      );
      btn.addEventListener("click", () => {
        state.selectedDomainPackId = p.pack_id;
        renderQuickDomainCreator();
      });
      packList.appendChild(btn);
    });

    if (hintEl) {
      const cur = allChoices.find((p) => p.pack_id === state.selectedDomainPackId) || allChoices[0];
      hintEl.textContent = cur ? cur.tagline_zh : "";
    }

    if (tgtBox) {
      tgtBox.textContent = "";
      if (!state.targets.length) {
        tgtBox.appendChild(
          el("span", { class: "muted mkt-note-sm" }, "当前尚未添加飞书群/邮箱（新方向默认仅页面查看，创建后可随时在下方绑定专属推送群）。")
        );
      } else {
        tgtBox.appendChild(el("span", { class: "muted mkt-note-sm" }, "此方向专属推送群/通道（可选，互不串群）："));
        state.targets.forEach((t) => {
          const lbl = el("label", { class: "mkt-chip-label" });
          const cb = el("input", { type: "checkbox", value: t.target_id });
          cb.checked = state.newQuickTargetIds.has(t.target_id);
          cb.addEventListener("change", () => {
            if (cb.checked) state.newQuickTargetIds.add(t.target_id);
            else state.newQuickTargetIds.delete(t.target_id);
          });
          lbl.appendChild(cb);
          lbl.appendChild(document.createTextNode(`${t.label || t.destination_masked}${t.verified ? "" : "(待验证)"}`));
          tgtBox.appendChild(lbl);
        });
      }
    }
  }

  function renderSublibrariesPanel() {
    const grid = state.container ? state.container.querySelector("#mktSublibGrid") : null;
    const badge = state.container ? state.container.querySelector("#mktSublibCountBadge") : null;
    if (!grid) return;
    if (badge) {
      const cap = state.maxActiveRadars === 0 ? "不限" : String(state.maxActiveRadars || 10);
      badge.textContent = `大宗关注方向 ${state.sublibraries.length} 个 ｜ 账号总雷达 ${state.activeRadarCount} / ${cap}`;
    }
    grid.textContent = "";
    if (!state.sublibraries.length) {
      grid.appendChild(el("div", { class: "muted mkt-note-sm" }, "暂无大宗商品关注方向，可点击右侧按钮一键新增不同板块或品种专题。"));
      return;
    }
    state.sublibraries.forEach((s) => {
      const isCur = s.radar_id === state.radarId;
      const card = el("div", { class: isCur ? "mkt-sub-card is-current" : "mkt-sub-card" });
      const top = el("div", { class: "mkt-sub-card-top" });
      top.appendChild(el("strong", { class: "mkt-sub-card-name" }, s.name));
      if (isCur) {
        top.appendChild(el("span", { class: "pill pill-ok mkt-pill-xs" }, "当前查看"));
      } else {
        const swBtn = el("button", { type: "button", class: "btn btn-ghost btn-sm", "data-sublib-id": s.radar_id }, "切换查看");
        swBtn.addEventListener("click", () => {
          const tab = document.querySelector(`#radarTabs .radar-tab[data-id="${CSS.escape(s.radar_id)}"]`);
          if (tab) tab.click();
          else window.location.reload();
        });
        top.appendChild(swBtn);
      }
      card.appendChild(top);

      const scopeTxt =
        s.scope === "all_domestic"
          ? "全市场 63 品种"
          : s.scope === "watchlist_14"
            ? "核心 14 品种"
            : `自定义 ${s.symbol_count} 品种`;
      const schedTxt = s.enabled_schedule ? "15:30自动" : "手动";
      card.appendChild(
        el(
          "div",
          { class: "mkt-sub-card-meta" },
          `${scopeTxt} · MA${s.ma_window} · 短${Math.round(s.short_weight * 100)}%/中${Math.round(s.medium_weight * 100)}%/长${Math.round(s.long_weight * 100)}% · ${schedTxt}`
        )
      );

      let routeLabel = "";
      if (s.delivery_route_mode === "all_verified") {
        routeLabel = "推送：账号全部已验证通道";
      } else if (!s.routed_targets || !s.routed_targets.length) {
        routeLabel = "推送：仅页面查看（未绑群）";
      } else {
        routeLabel =
          "推送：" +
          s.routed_targets
            .map((t) => t.label || t.destination_masked)
            .slice(0, 3)
            .join("、") +
          (s.routed_targets.length > 3 ? ` 等${s.routed_targets.length}个` : "");
      }
      const metaRow = el("div", { class: "mkt-sub-card-badges" });
      metaRow.appendChild(el("span", { class: "pill pill-muted mkt-pill-xs" }, routeLabel));
      if (s.latest_report_trade_date) {
        metaRow.appendChild(el("span", { class: "muted" }, `最新归档：${s.latest_report_trade_date}`));
      }
      card.appendChild(metaRow);
      grid.appendChild(card);
    });
  }

  function renderSublibraryCreator() {
    const presetBox = state.container ? state.container.querySelector("#mktSublibPresetList") : null;
    const presetHint = state.container ? state.container.querySelector("#mktSublibPresetHint") : null;
    const tgtBox = state.container ? state.container.querySelector("#mktSublibTargetsBox") : null;
    if (!presetBox) return;

    presetBox.textContent = "";
    const allChoices = (state.presets || []).concat([
      {
        preset_id: "",
        name_zh: "自定义一句话方向",
        tagline_zh: "自由输入关注的品种、板块与均线风格，创建独立专题方向",
        sample_symbols: [],
      },
    ]);
    allChoices.forEach((p) => {
      const active = state.selectedPresetId === p.preset_id;
      const btn = el(
        "button",
        {
          type: "button",
          class: active ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm",
          "data-preset-id": p.preset_id,
        },
        p.preset_id ? `${p.name_zh} (${p.symbol_count})` : p.name_zh
      );
      btn.addEventListener("click", () => {
        state.selectedPresetId = p.preset_id;
        renderSublibraryCreator();
      });
      presetBox.appendChild(btn);
    });

    if (presetHint) {
      const cur = allChoices.find((p) => p.preset_id === state.selectedPresetId) || allChoices[0];
      const symStr = cur && cur.sample_symbols && cur.sample_symbols.length ? ` ｜ 代表品种：${cur.sample_symbols.join("、")}` : "";
      presetHint.textContent = cur ? `${cur.tagline_zh}${symStr}` : "";
    }

    if (tgtBox) {
      tgtBox.textContent = "";
      if (!state.targets.length) {
        tgtBox.appendChild(el("span", { class: "muted mkt-note-sm" }, "当前尚未添加飞书群/邮箱（新方向默认仅页面查看，创建后可随时绑定专属群）。"));
      } else {
        tgtBox.appendChild(el("span", { class: "muted mkt-note-sm" }, "此方向专属推送群/通道（可选，不选则仅页面查看）："));
        state.targets.forEach((t) => {
          const lbl = el("label", { class: "mkt-chip-label" });
          const cb = el("input", { type: "checkbox", value: t.target_id });
          cb.checked = state.newSublibTargetIds.has(t.target_id);
          cb.addEventListener("change", () => {
            if (cb.checked) state.newSublibTargetIds.add(t.target_id);
            else state.newSublibTargetIds.delete(t.target_id);
          });
          lbl.appendChild(cb);
          lbl.appendChild(document.createTextNode(`${t.label || t.destination_masked}${t.verified ? "" : "(待验证)"}`));
          tgtBox.appendChild(lbl);
        });
      }
    }
  }

  function renderTargets() {
    const listEl = state.container.querySelector("#mktTargetsList");
    const modeSel = state.container.querySelector("#mktRouteModeSelect");
    if (modeSel) modeSel.value = state.routeMode || "all_verified";
    if (!listEl) return;
    listEl.textContent = "";
    if (!state.targets.length) {
      listEl.appendChild(
        el(
          "div",
          { class: "muted mkt-note-sm" },
          "尚未绑定自动推送通道（推荐绑定飞书群机器人自动发卡片到群，也支持 Email 邮件或 WxPusher 微信提醒）。"
        )
      );
      return;
    }

    const isPerRadar = state.routeMode === "selected_targets";
    state.targets.forEach((t) => {
      const card = el("div", { class: "mkt-target-card" });
      const left = el("div", { class: "mkt-flex-row-tight" });
      if (isPerRadar) {
        const rLbl = el("label", { class: "mkt-chip-label-strong" });
        const rCb = el("input", { type: "checkbox", class: "mkt-route-cb", value: t.target_id });
        rCb.checked = state.routedTargetIds.has(t.target_id);
        rCb.addEventListener("change", () => {
          if (rCb.checked) state.routedTargetIds.add(t.target_id);
          else state.routedTargetIds.delete(t.target_id);
        });
        rLbl.appendChild(rCb);
        rLbl.appendChild(document.createTextNode("推送本方向"));
        left.appendChild(rLbl);
      }
      const chName =
        t.channel === "feishu"
          ? "飞书群机器人"
          : t.channel === "email"
            ? "Email 邮件"
            : "WxPusher 微信提醒";
      const badge = el(
        "span",
        { class: t.verified ? "pill pill-ok mkt-pill-xs" : "pill pill-muted mkt-pill-xs" },
        t.verified ? "已验证" : "待验证"
      );
      left.appendChild(badge);
      left.appendChild(el("strong", { class: "mkt-target-title" }, `${chName} · ${t.destination_masked}`));
      if (t.label) left.appendChild(el("span", { class: "muted mkt-note-sm" }, `(${t.label})`));
      if (!isPerRadar && t.verified) {
        left.appendChild(el("span", { class: "pill pill-muted mkt-pill-xs" }, "随全通道发送"));
      }
      card.appendChild(left);

      const actions = el("div", { class: "mkt-flex-row-tight" });
      if (!t.verified) {
        const sendBtn = el("button", { type: "button", class: "btn btn-ghost btn-sm" }, "发验证码");
        const codeIn = el("input", { type: "text", maxlength: "6", placeholder: "6位验证码", class: "mkt-input-code" });
        const verifyBtn = el("button", { type: "button", class: "btn btn-primary btn-sm" }, "确认绑定");
        sendBtn.addEventListener("click", async () => {
          try {
            setStatus("mktTargetMsg", "正在发送验证码...");
            await state.apiFetch(`/api/intel/delivery-targets/${encodeURIComponent(t.target_id)}/send-code`, { method: "POST" });
            setStatus("mktTargetMsg", `验证码已发往 ${t.destination_masked}（10 分钟内有效，60 秒冷却）。`);
          } catch (err) {
            setStatus("mktTargetMsg", err.message || "发送失败", true);
          }
        });
        verifyBtn.addEventListener("click", async () => {
          const code = (codeIn.value || "").trim();
          if (!/^\d{6}$/.test(code)) {
            setStatus("mktTargetMsg", "请输入 6 位数字验证码", true);
            return;
          }
          try {
            await state.apiFetch(`/api/intel/delivery-targets/${encodeURIComponent(t.target_id)}/verify`, {
              method: "POST",
              body: { code },
            });
            setStatus("mktTargetMsg", "验证成功，通道已激活！");
            await refreshTargets();
          } catch (err) {
            setStatus("mktTargetMsg", err.message || "验证失败", true);
          }
        });
        actions.appendChild(sendBtn);
        actions.appendChild(codeIn);
        actions.appendChild(verifyBtn);
      } else {
        const testBtn = el("button", { type: "button", class: "btn btn-ghost btn-sm" }, "发测试通知");
        testBtn.addEventListener("click", async () => {
          try {
            const res = await state.apiFetch(`/api/intel/delivery-targets/${encodeURIComponent(t.target_id)}/test-push`, { method: "POST" });
            setStatus("mktTargetMsg", `测试通知已发往 ${t.destination_masked}（今日剩余 ${res.remaining_today} 次）。`);
          } catch (err) {
            setStatus("mktTargetMsg", err.message || "测试推送失败", true);
          }
        });
        actions.appendChild(testBtn);
      }
      const delBtn = el("button", { type: "button", class: "btn btn-ghost btn-sm" }, "删除");
      delBtn.addEventListener("click", async () => {
        try {
          await state.apiFetch(`/api/intel/delivery-targets/${encodeURIComponent(t.target_id)}`, { method: "DELETE" });
          setStatus("mktTargetMsg", "已删除推送目标。");
          const tasks = [refreshTargets(), refreshHub()];
          if (state.radarPackId === "commodities-fundamentals") tasks.push(refreshSublibraries());
          await Promise.all(tasks);
        } catch (err) {
          setStatus("mktTargetMsg", err.message || "删除失败", true);
        }
      });
      actions.appendChild(delBtn);
      card.appendChild(actions);
      listEl.appendChild(card);
    });
  }

  function renderReportHistory() {
    const bar = state.container.querySelector("#mktReportHistory");
    if (!bar) return;
    bar.textContent = "";
    if (!state.reports.length) {
      bar.appendChild(el("span", { class: "muted mkt-note-sm" }, "暂无已归档的内盘期货日报，开启自动调度后将在每个交易日 15:30 自动生成。"));
      return;
    }
    state.reports.forEach((r) => {
      const btn = el(
        "button",
        {
          type: "button",
          class: state.activeReport && state.activeReport.report_id === r.report_id ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm",
        },
        `${r.trade_date} · ${r.report_kind === "daily_combined" ? "综合强弱日报" : r.report_kind}`
      );
      btn.addEventListener("click", () => loadReportDetail(r.report_id));
      bar.appendChild(btn);
    });
  }

  function renderStructuredTable(title, headers, rows, isBull) {
    const wrap = el("div", { class: "mkt-table-wrap" });
    wrap.appendChild(el("h5", { class: isBull ? "mkt-table-title is-bull" : "mkt-table-title is-bear" }, title));
    const tbl = el("table", { class: "mkt-table" });
    const thead = el("thead");
    const htr = el("tr");
    headers.forEach((h) => htr.appendChild(el("th", null, h)));
    thead.appendChild(htr);
    tbl.appendChild(thead);

    const tbody = el("tbody");
    if (!rows || !rows.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: String(headers.length), class: "muted" }, "今日无达标项"));
      tbody.appendChild(tr);
    } else {
      rows.forEach((cols) => {
        const tr = el("tr");
        cols.forEach((c) => tr.appendChild(el("td", null, c)));
        tbody.appendChild(tr);
      });
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    return wrap;
  }

  function renderActiveReport() {
    const reader = state.container.querySelector("#mktReportReader");
    const body = state.container.querySelector("#mktReportBody");
    const copyBtn = state.container.querySelector("#mktCopyWechatBtn");
    const meta = state.container.querySelector("#mktReportMeta");
    if (!reader || !body || !copyBtn || !meta) return;

    const rpt = state.activeReport;
    if (!rpt) {
      reader.hidden = true;
      return;
    }
    reader.hidden = false;
    meta.textContent = `交易日 ${rpt.trade_date} ｜ 许可口径：${rpt.license_class} ｜ 快照：${rpt.snapshot_version || "实时计算"}`;
    copyBtn.hidden = !(rpt.allow_copy_export && rpt.wechat_text);

    body.textContent = "";
    const sum = rpt.summary || {};
    const secBull = (sum.sector_bull_top || []).map((s) => [
      `#${s.direction_rank} ${s.sector_zh}`,
      `${Number(s.composite_strength).toFixed(1)}`,
      `${s.short_strength} / ${s.medium_strength} / ${s.long_strength ?? "—"}`,
      `${s.breadth_pct}%`,
      s.leader_bull ? `${s.leader_bull.name_zh}(${s.leader_bull.strength_score})` : "—",
    ]);
    const secBear = (sum.sector_bear_top || []).map((s) => [
      `#${s.direction_rank} ${s.sector_zh}`,
      `${Number(s.composite_strength).toFixed(1)}`,
      `${s.short_strength} / ${s.medium_strength} / ${s.long_strength ?? "—"}`,
      `${s.breadth_pct}%`,
      s.leader_bear ? `${s.leader_bear.name_zh}(${s.leader_bear.strength_score})` : "—",
    ]);
    const varBull = (sum.variety_bull_top || []).map((v) => [
      `#${v.direction_rank} ${v.name_zh}(${v.symbol})`,
      v.sector_zh,
      `${v.strength_score}`,
      `${v.short_strength} / ${v.medium_strength} / ${v.long_strength ?? "—"}`,
      v.resonance_zh || "",
    ]);
    const varBear = (sum.variety_bear_top || []).map((v) => [
      `#${v.direction_rank} ${v.name_zh}(${v.symbol})`,
      v.sector_zh,
      `${v.strength_score}`,
      `${v.short_strength} / ${v.medium_strength} / ${v.long_strength ?? "—"}`,
      v.resonance_zh || "",
    ]);

    const briefTop = (sum.brief_top || []).map((b, idx) => [
      `#${idx + 1} ${b.direction_zh || ""} · ${b.name_zh}(${b.symbol})`,
      `${b.composite_score}/100`,
      `${Number(b.dist_ma_pct || 0) >= 0 ? "+" : ""}${Number(b.dist_ma_pct || 0).toFixed(2)}%`,
      b.flow_label || "—",
    ]);

    body.appendChild(renderStructuredTable("板块多头强势榜 ↑", ["板块", "综合", "短/中/长", "广度", "龙头"], secBull, true));
    body.appendChild(renderStructuredTable("板块空头强势榜 ↓", ["板块", "综合", "短/中/长", "广度", "领跌"], secBear, false));
    body.appendChild(renderStructuredTable("品种多头强势榜 ↑", ["品种", "板块", "综合", "短/中/长", "周期状态"], varBull, true));
    body.appendChild(renderStructuredTable("品种空头强势榜 ↓", ["品种", "板块", "综合", "短/中/长", "周期状态"], varBear, false));
    if (briefTop.length) {
      body.appendChild(renderStructuredTable("关注池 MA 趋势热度 Top 5", ["方向/品种", "综合热度", "偏MA均线", "量仓/热度"], briefTop, true));
    }
    body.appendChild(
      el(
        "p",
        { class: "muted mkt-disclaimer" },
        "注：全部指标基于历史日K确定性计算并经 20 日 ATR 标准化，仅作客观行情统计与信息整理参考，不构成买卖、点位或仓位建议。"
      )
    );
  }

  async function loadReportDetail(reportId, epoch) {
    const reqEpoch = epoch !== undefined ? epoch : state.syncEpoch;
    try {
      const res = await state.apiFetch(
        `/api/intel/radars/${encodeURIComponent(state.radarId)}/market-reports/${encodeURIComponent(reportId)}`
      );
      if (reqEpoch !== state.syncEpoch) return;
      state.activeReport = res.report;
      renderReportHistory();
      renderActiveReport();
    } catch (err) {
      if (reqEpoch === state.syncEpoch) {
        setStatus("mktConfigMsg", err.message || "无法打开历史报告", true);
      }
    }
  }

  function setRouteControlsLocked(locked) {
    if (!state.container) return;
    const modeSel = state.container.querySelector("#mktRouteModeSelect");
    const saveBtn = state.container.querySelector("#mktSaveRoutesBtn");
    if (modeSel) modeSel.disabled = Boolean(locked);
    if (saveBtn) saveBtn.disabled = Boolean(locked);
  }

  async function refreshTargets(epoch) {
    const reqEpoch = epoch !== undefined ? epoch : state.syncEpoch;
    const reqRadarId = state.radarId;
    if (!reqRadarId) return;
    state.routesLoaded = false;
    setRouteControlsLocked(true);
    try {
      const [tgtRes, routeRes] = await Promise.all([
        state.apiFetch("/api/intel/delivery-targets"),
        state.apiFetch(`/api/intel/radars/${encodeURIComponent(reqRadarId)}/delivery-routes`),
      ]);
      if (reqEpoch !== state.syncEpoch || reqRadarId !== state.radarId) return;
      state.targets = tgtRes.targets || [];
      state.routeMode = routeRes.mode || "all_verified";
      state.routedTargetIds = new Set(routeRes.target_ids || []);
      state.routesLoaded = true;
      setRouteControlsLocked(false);
      renderTargets();
      renderQuickDomainCreator();
      if (state.radarPackId === "commodities-fundamentals") renderSublibraryCreator();
    } catch (err) {
      if (reqEpoch === state.syncEpoch && reqRadarId === state.radarId) {
        state.routesLoaded = false;
        setRouteControlsLocked(true);
        setStatus("mktTargetMsg", `加载本方向推送路由失败（已锁定保存防误覆盖）：${err.message || "未知错误"}`, true);
      }
      throw err;
    }
  }

  async function refreshHub(epoch) {
    const reqEpoch = epoch !== undefined ? epoch : state.syncEpoch;
    const res = await state.apiFetch("/api/intel/radar-hub");
    if (reqEpoch !== state.syncEpoch) return;
    state.hubRadars = res.radars || [];
    state.hubPacks = res.packs || [];
    state.activeRadarCount = Number(res.active_radar_count || 0);
    state.maxActiveRadars = Number(res.max_active_radars ?? 10);
    renderDomainHubPanel();
    renderQuickDomainCreator();
    const cur = state.hubRadars.find((r) => r.radar_id === state.radarId);
    if (cur && cur.latest_briefing_id && (!state.activeBriefing || !state.activeBriefing.briefing_id)) {
      state.activeBriefing = {
        briefing_id: cur.latest_briefing_id,
        title: cur.latest_briefing_title,
        status: cur.latest_briefing_status,
        kind: cur.latest_briefing_kind,
        window_key: cur.latest_briefing_window_key,
      };
      renderBriefingPushBar();
    }
  }

  async function refreshSublibraries(epoch) {
    const reqEpoch = epoch !== undefined ? epoch : state.syncEpoch;
    const res = await state.apiFetch("/api/intel/commodities-sublibraries");
    if (reqEpoch !== state.syncEpoch) return;
    state.sublibraries = res.sublibraries || [];
    state.presets = res.presets || [];
    state.activeRadarCount = Number(res.active_radar_count || 0);
    state.maxActiveRadars = Number(res.max_active_radars ?? 10);
    renderSublibrariesPanel();
    renderSublibraryCreator();
  }

  async function refreshConfigAndReports(epoch) {
    if (!state.radarId) return;
    await ensureCatalog();
    const [cfgRes, rptRes] = await Promise.all([
      state.apiFetch(`/api/intel/radars/${encodeURIComponent(state.radarId)}/market-config`),
      state.apiFetch(`/api/intel/radars/${encodeURIComponent(state.radarId)}/market-reports?limit=14`),
    ]);
    if (epoch !== undefined && epoch !== state.syncEpoch) return;
    state.config = cfgRes.config || {};
    state.reports = rptRes.reports || [];
    state.selectedCustom = new Set(state.config.custom_symbols || []);

    const enabledCb = state.container.querySelector("#mktEnabledCb");
    const scopeSel = state.container.querySelector("#mktScopeSelect");
    const maIn = state.container.querySelector("#mktMaWindowInput");
    const presetSel = state.container.querySelector("#mktWeightPreset");
    const nextLbl = state.container.querySelector("#mktNextRunLabel");

    if (enabledCb) enabledCb.checked = Boolean(state.config.enabled);
    if (scopeSel) scopeSel.value = state.config.scope || "all_domestic";
    if (maIn) maIn.value = String(state.config.ma_window || 20);
    if (presetSel) {
      const key = `${state.config.short_weight}/${state.config.medium_weight}/${state.config.long_weight}`;
      presetSel.value = ["0.25/0.45/0.3", "0.2/0.5/0.3", "0.4/0.4/0.2"].includes(key) ? key : "0.25/0.45/0.3";
    }
    if (nextLbl) {
      nextLbl.textContent = state.config.next_run_at
        ? `下次计划运行：${state.config.next_run_at}（每个交易日 15:30，非交易日自动跳过）`
        : "未启用自动定时调度";
    }

    renderSymbolPicker();
    renderReportHistory();
    if (state.reports.length) {
      await loadReportDetail(state.reports[0].report_id, epoch);
    } else {
      state.activeReport = null;
      renderActiveReport();
    }
  }

  function renderIntentPreview() {
    const box = state.container ? state.container.querySelector("#mktIntentPreview") : null;
    if (!box) return;
    box.textContent = "";
    const parsed = state.pendingIntent;
    if (!parsed) {
      box.hidden = true;
      return;
    }
    box.hidden = false;

    box.appendChild(el("div", { class: "mkt-section-label" }, "解析预览（确认后才会写入配置）"));
    box.appendChild(el("div", { class: "mkt-hint" }, parsed.explanation_zh || ""));

    const sectors = parsed.matched_sectors || [];
    const symbols = parsed.matched_symbols || [];
    if (sectors.length || symbols.length) {
      const chips = el("div", { class: "mkt-flex-row" });
      sectors.forEach((s) => {
        chips.appendChild(el("span", { class: "pill pill-ok mkt-pill-xs" }, `板块：${s.sector_zh}`));
      });
      symbols.slice(0, 16).forEach((m) => {
        chips.appendChild(el("span", { class: "pill pill-muted mkt-pill-xs" }, `${m.name_zh}(${m.symbol})`));
      });
      if (symbols.length > 16) {
        chips.appendChild(el("span", { class: "muted mkt-pill-xs" }, `等共 ${symbols.length} 个品种`));
      }
      box.appendChild(chips);
    }

    (parsed.warnings || []).forEach((w) => {
      box.appendChild(el("div", { class: "mkt-warn-line" }, `提示：${w}`));
    });

    const actRow = el("div", { class: "mkt-actions-row" });
    const applyBtn = el(
      "button",
      { id: "mktApplyIntentBtn", type: "button", class: "btn btn-primary btn-sm" },
      "确认应用并立即生成日报"
    );
    const cancelBtn = el(
      "button",
      { id: "mktCancelIntentBtn", type: "button", class: "btn btn-ghost btn-sm" },
      "取消预览"
    );
    applyBtn.addEventListener("click", async () => {
      const reqEpoch = state.syncEpoch;
      const reqRadarId = state.radarId;
      const lockedRev = state.intentRevision;
      if (!reqRadarId || !state.pendingIntent || !state.pendingIntent.proposed_config) return;
      const lockedConfig = state.pendingIntent.proposed_config;
      applyBtn.disabled = true;
      let savedOk = false;
      try {
        setStatus("mktIntentMsg", "正在保存解析后的期货配置...");
        await state.apiFetch(`/api/intel/radars/${encodeURIComponent(reqRadarId)}/market-config`, {
          method: "PUT",
          body: lockedConfig,
        });
        if (reqEpoch !== state.syncEpoch || reqRadarId !== state.radarId) return;
        savedOk = true;
        if (lockedRev === state.intentRevision) {
          state.pendingIntent = null;
          renderIntentPreview();
        }
      } catch (err) {
        if (reqEpoch === state.syncEpoch && reqRadarId === state.radarId) {
          setStatus("mktIntentMsg", err.message || "保存配置失败", true);
        }
        applyBtn.disabled = false;
        return;
      }

      try {
        setStatus("mktIntentMsg", "配置已保存，正在生成今日强弱日报（仅页面查看，不会自动群推）...");
        const runRes = await state.apiFetch(
          `/api/intel/radars/${encodeURIComponent(reqRadarId)}/market-reports/run-now`,
          { method: "POST" }
        );
        if (reqEpoch !== state.syncEpoch || reqRadarId !== state.radarId) return;
        setStatus(
          "mktIntentMsg",
          runRes.replayed
            ? "配置已应用，已加载今日最新归档日报！"
            : "配置已应用并成功生成今日内盘期货强弱与板块日报！"
        );
        await refreshConfigAndReports(reqEpoch);
        if (reqEpoch === state.syncEpoch && runRes.report) {
          state.activeReport = runRes.report;
          renderReportHistory();
          renderActiveReport();
        }
      } catch (err) {
        if (reqEpoch === state.syncEpoch && reqRadarId === state.radarId) {
          if (savedOk) {
            await refreshConfigAndReports(reqEpoch).catch(() => {});
            setStatus(
              "mktIntentMsg",
              `期货配置已保存成功，但生成今日日报失败：${err.message || "未知错误"}（可直接点下方「立即生成今日强弱日报」重试）。`,
              true
            );
          } else {
            setStatus("mktIntentMsg", err.message || "生成报告失败", true);
          }
        }
      } finally {
        applyBtn.disabled = false;
      }
    });
    cancelBtn.addEventListener("click", () => {
      state.pendingIntent = null;
      renderIntentPreview();
      setStatus("mktIntentMsg", "");
    });
    actRow.appendChild(applyBtn);
    actRow.appendChild(cancelBtn);
    box.appendChild(actRow);
  }

  function buildSkeleton(container) {
    container.textContent = "";
    const wrap = el("div", { class: "briefings-panel mkt-panel" });

    // Phase 3: Universal All-Domain Focus Hub (Visible on EVERY active radar: AI / Tech / Robotics / SaaS / Commodities / Custom)
    const hubCard = el("div", { id: "mktDomainHubCard", class: "mkt-box" });
    const hubHead = el("div", { class: "mkt-box-head" });
    const hubTitleWrap = el("div", { class: "mkt-title-row" });
    hubTitleWrap.appendChild(
      el("strong", { class: "mkt-title" }, "我的全领域关注方向总览（大宗商品 · AI 前沿 · 科技芯片 · 具身智能 · 出海 SaaS · 自定义行业）")
    );
    hubTitleWrap.appendChild(el("span", { id: "mktDomainHubBadge", class: "pill pill-muted mkt-pill-xs" }));
    hubHead.appendChild(hubTitleWrap);
    const toggleQuickBtn = el("button", { id: "mktToggleQuickDomainBtn", type: "button", class: "btn btn-primary btn-sm" }, "+ 新增任意行业/方向");
    hubHead.appendChild(toggleQuickBtn);
    hubCard.appendChild(hubHead);
    hubCard.appendChild(el("div", { id: "mktDomainHubGrid", class: "mkt-sub-grid" }));

    const quickForm = el("div", { id: "mktQuickDomainForm", class: "mkt-dashed-box", hidden: true });
    quickForm.appendChild(
      el("div", { class: "mkt-section-label" }, "一键新增任意行业的独立关注方向（每个方向独立追踪一手源、独立生成日报/周报、可绑定各自专属飞书群）")
    );
    quickForm.appendChild(el("div", { id: "mktQuickDomainPackList", class: "mkt-flex-row" }));
    quickForm.appendChild(el("div", { id: "mktQuickDomainHint", class: "mkt-hint" }));

    const quickInputRow = el("div", { class: "mkt-flex-row" });
    const quickNameIn = el("input", {
      id: "mktQuickNameInput",
      type: "text",
      class: "mkt-input-name",
      placeholder: "可选：方向名称（如：AI Agent 与算力芯片）",
    });
    const quickIntentIn = el("input", {
      id: "mktQuickIntentInput",
      type: "text",
      class: "mkt-input-grow",
      placeholder: "可选：一句话细化关注点（选「自定义任意行业/方向」时必填）",
    });
    quickInputRow.appendChild(quickNameIn);
    quickInputRow.appendChild(quickIntentIn);
    quickForm.appendChild(quickInputRow);
    quickForm.appendChild(el("div", { id: "mktQuickTargetsBox", class: "mkt-flex-row" }));

    const quickActRow = el("div", { class: "mkt-actions-row" });
    const quickDailyLbl = el("label", { class: "sched-toggle mkt-note-sm" });
    const quickDailyCb = el("input", { id: "mktQuickDailyCb", type: "checkbox", checked: true });
    quickDailyLbl.appendChild(quickDailyCb);
    quickDailyLbl.appendChild(el("span", null, "每日 08:00 自动生成并推群"));
    quickActRow.appendChild(quickDailyLbl);

    const quickWeeklyLbl = el("label", { class: "sched-toggle mkt-note-sm" });
    const quickWeeklyCb = el("input", { id: "mktQuickWeeklyCb", type: "checkbox" });
    quickWeeklyLbl.appendChild(quickWeeklyCb);
    quickWeeklyLbl.appendChild(el("span", null, "每周日 20:00 周报复盘"));
    quickActRow.appendChild(quickWeeklyLbl);

    const quickCreateBtn = el("button", { id: "mktQuickCreateBtn", type: "button", class: "btn btn-primary btn-sm" }, "一键创建该方向");
    const quickCancelBtn = el("button", { id: "mktQuickCancelBtn", type: "button", class: "btn btn-ghost btn-sm" }, "收起");
    quickCreateBtn.addEventListener("click", async () => {
      const reqEpoch = state.syncEpoch;
      const packId = state.selectedDomainPackId || "ai-frontier";
      const nameVal = (quickNameIn.value || "").trim();
      const intentVal = (quickIntentIn.value || "").trim();
      if (packId === "custom" && intentVal.length < 2) {
        setStatus("mktQuickDomainMsg", "选择「自定义任意行业/方向」时请填写至少 2 个字的关注方向描述", true);
        return;
      }
      quickCreateBtn.disabled = true;
      try {
        setStatus("mktQuickDomainMsg", "正在创建新行业关注方向并匹配一手源...");
        const payload = {
          starter_pack_id: packId,
          name: nameVal,
          intent_text: intentVal,
          enable_daily_briefing: Boolean(quickDailyCb.checked),
          daily_hour: 8,
          enable_weekly_briefing: Boolean(quickWeeklyCb.checked),
          timezone: "Asia/Shanghai",
          delivery_route_mode: "selected_targets",
          target_ids: Array.from(state.newQuickTargetIds),
        };
        const res = await state.apiFetch("/api/intel/radar-hub/quick-create", {
          method: "POST",
          body: payload,
        });
        if (reqEpoch !== state.syncEpoch) return;
        quickNameIn.value = "";
        quickIntentIn.value = "";
        state.newQuickTargetIds = new Set();
        const createdId = res.radar && res.radar.radar_id ? String(res.radar.radar_id) : "";
        const createdName = res.radar && res.radar.name ? String(res.radar.name) : "";
        const warns = Array.isArray(res.warnings) ? res.warnings.filter(Boolean) : [];
        const noticeMsg = warns.length
          ? `已创建关注方向「${createdName}」（提示：${warns.join("；")}）`
          : `已成功创建并切换到新关注方向「${createdName}」！`;
        try {
          if (createdId) window.sessionStorage.setItem("argus_mt_focus_radar_id", createdId);
          window.sessionStorage.setItem("argus_mt_hub_notice", noticeMsg);
        } catch (_e) {
          // ignore storage restrictions
        }
        setStatus("mktQuickDomainMsg", `${noticeMsg} 正在切换...`);
        window.location.reload();
      } catch (err) {
        if (reqEpoch === state.syncEpoch) {
          setStatus("mktQuickDomainMsg", err.message || "创建方向失败", true);
        }
      } finally {
        quickCreateBtn.disabled = false;
      }
    });
    quickCancelBtn.addEventListener("click", () => {
      quickForm.hidden = true;
    });
    toggleQuickBtn.addEventListener("click", () => {
      quickForm.hidden = !quickForm.hidden;
      if (!quickForm.hidden) renderQuickDomainCreator();
    });
    quickActRow.appendChild(quickCreateBtn);
    quickActRow.appendChild(quickCancelBtn);
    quickActRow.appendChild(el("span", { id: "mktQuickDomainMsg", class: "muted mkt-note-sm" }));
    quickForm.appendChild(quickActRow);
    hubCard.appendChild(quickForm);
    hubCard.appendChild(el("div", { id: "mktHubStatusMsg", class: "muted mkt-note-sm" }));
    wrap.appendChild(hubCard);

    // Commodities-Only Futures Wrap (Hidden automatically on AI / Tech / Robotics / SaaS / Custom radars)
    const commWrap = el("div", { id: "mktCommoditiesOnlyWrap" });

    const head = el("div", { class: "briefings-head" });
    const hLeft = el("div");
    hLeft.appendChild(el("h3", { class: "mkt-sub-heading" }, "内盘期货多周期强弱与板块排名 · 自助配置"));
    hLeft.appendChild(
      el("p", { class: "muted" }, "支持直接发一句话描述关注品种与周期，自动编译配置并生成日报；覆盖内置 63 个内盘活跃品种 / 10 大板块（短5日/中20日/长60日 ATR 标准化），每个交易日 15:30 自动推送到已绑定的飞书群或邮箱。")
    );
    head.appendChild(hLeft);
    commWrap.appendChild(head);

    // Phase 2E: Commodities Multi-Direction Strip & 1-Click Creator
    const subCard = el("div", { id: "mktSublibCard", class: "mkt-box" });
    const subHead = el("div", { class: "mkt-box-head" });
    const subTitleWrap = el("div", { class: "mkt-title-row" });
    subTitleWrap.appendChild(el("strong", { class: "mkt-title" }, "大宗商品细分板块方向（快速拆出贵金属 / 黑色 / 能化 / 有色 / 油脂 / 股指专题）"));
    subTitleWrap.appendChild(el("span", { id: "mktSublibCountBadge", class: "pill pill-muted mkt-pill-xs" }));
    subHead.appendChild(subTitleWrap);
    const toggleNewBtn = el("button", { id: "mktToggleNewSublibBtn", type: "button", class: "btn btn-ghost btn-sm" }, "+ 新增期货细分方向");
    subHead.appendChild(toggleNewBtn);
    subCard.appendChild(subHead);
    subCard.appendChild(el("div", { id: "mktSublibGrid", class: "mkt-sub-grid" }));

    const newForm = el("div", { id: "mktNewSublibForm", class: "mkt-dashed-box", hidden: true });
    newForm.appendChild(el("div", { class: "mkt-section-label" }, "选择常用板块方向或用一句话自定义新方向（每个方向可单独绑定不同飞书群，互不串群）"));
    newForm.appendChild(el("div", { id: "mktSublibPresetList", class: "mkt-flex-row" }));
    newForm.appendChild(el("div", { id: "mktSublibPresetHint", class: "mkt-hint" }));

    const subInputRow = el("div", { class: "mkt-flex-row" });
    const subNameIn = el("input", {
      id: "mktSublibNameInput",
      type: "text",
      class: "mkt-input-name",
      placeholder: "可选：自定义方向名称（如：贵金属与宏观）",
    });
    const subIntentIn = el("input", {
      id: "mktSublibIntentInput",
      type: "text",
      class: "mkt-input-grow",
      placeholder: "可选：一句话描述此方向关注的品种与风格（选「自定义一句话方向」时必填）",
    });
    subInputRow.appendChild(subNameIn);
    subInputRow.appendChild(subIntentIn);
    newForm.appendChild(subInputRow);

    newForm.appendChild(el("div", { id: "mktSublibTargetsBox", class: "mkt-flex-row" }));

    const subActRow = el("div", { class: "mkt-actions-row" });
    const subSchedLbl = el("label", { class: "sched-toggle mkt-note-sm" });
    const subSchedCb = el("input", { id: "mktSublibAutoSchedCb", type: "checkbox", checked: true });
    subSchedLbl.appendChild(subSchedCb);
    subSchedLbl.appendChild(el("span", null, "开启每日 15:30 自动生成"));
    subActRow.appendChild(subSchedLbl);

    const createSubBtn = el("button", { id: "mktCreateSublibBtn", type: "button", class: "btn btn-primary btn-sm" }, "一键创建关注方向");
    const cancelSubBtn = el("button", { id: "mktCancelSublibBtn", type: "button", class: "btn btn-ghost btn-sm" }, "收起");
    createSubBtn.addEventListener("click", async () => {
      const reqEpoch = state.syncEpoch;
      const presetId = state.selectedPresetId || "";
      const nameVal = (subNameIn.value || "").trim();
      const intentVal = (subIntentIn.value || "").trim();
      if (!presetId && intentVal.length < 2) {
        setStatus("mktSublibMsg", "选择「自定义一句话方向」时请填写关注品种或板块描述", true);
        return;
      }
      createSubBtn.disabled = true;
      try {
        setStatus("mktSublibMsg", "正在创建新的关注方向并初始化配置...");
        const payload = {
          preset_id: presetId,
          name: nameVal,
          intent_text: intentVal,
          enable_daily_schedule: Boolean(subSchedCb.checked),
          delivery_route_mode: "selected_targets",
          target_ids: Array.from(state.newSublibTargetIds),
        };
        const res = await state.apiFetch("/api/intel/commodities-sublibraries", {
          method: "POST",
          body: payload,
        });
        if (reqEpoch !== state.syncEpoch) return;
        subNameIn.value = "";
        subIntentIn.value = "";
        state.newSublibTargetIds = new Set();
        const createdId = res.radar && res.radar.radar_id ? String(res.radar.radar_id) : "";
        const createdName = res.radar && res.radar.name ? String(res.radar.name) : "";
        const warns = (res.meta && Array.isArray(res.meta.warnings) ? res.meta.warnings : []).filter(Boolean);
        const noticeMsg = warns.length
          ? `已创建关注方向「${createdName}」（提示：${warns.join("；")}）`
          : `已成功创建并切换到关注方向「${createdName}」！`;
        try {
          if (createdId) window.sessionStorage.setItem("argus_mt_focus_radar_id", createdId);
          window.sessionStorage.setItem("argus_mt_sublib_notice", noticeMsg);
        } catch (_e) {
          // ignore storage restrictions
        }
        setStatus("mktSublibMsg", `${noticeMsg} 正在切换...`);
        window.location.reload();
      } catch (err) {
        if (reqEpoch === state.syncEpoch) {
          setStatus("mktSublibMsg", err.message || "创建关注方向失败", true);
        }
      } finally {
        createSubBtn.disabled = false;
      }
    });
    cancelSubBtn.addEventListener("click", () => {
      newForm.hidden = true;
    });
    toggleNewBtn.addEventListener("click", () => {
      newForm.hidden = !newForm.hidden;
      if (!newForm.hidden) renderSublibraryCreator();
    });
    subActRow.appendChild(createSubBtn);
    subActRow.appendChild(cancelSubBtn);
    subActRow.appendChild(el("span", { id: "mktSublibMsg", class: "muted mkt-note-sm" }));
    newForm.appendChild(subActRow);
    subCard.appendChild(newForm);
    commWrap.appendChild(subCard);

    // Phase 2D: Natural-Language Self-Service Demand Card
    const nlCard = el("div", { id: "mktIntentCard", class: "mkt-box" });
    nlCard.appendChild(
      el("div", { class: "mkt-section-label" }, "一句话描述你的期货监控需求（自动识别品种、板块、均线与周期风格）")
    );
    const nlInput = el("textarea", {
      id: "mktIntentInput",
      rows: "2",
      class: "mkt-textarea",
      placeholder: "例：关注黄金、白银、碳酸锂、多晶硅、焦煤、棕榈油、纯碱，20日线中长线趋势，每天15:30做全市场板块和品种强弱排名并推到飞书群",
    });
    nlInput.addEventListener("input", () => {
      state.intentRevision += 1;
      if (state.pendingIntent) {
        state.pendingIntent = null;
        renderIntentPreview();
        setStatus("mktIntentMsg", "输入已变更，请重新点击「智能解析需求」生成最新预览。");
      }
    });
    nlCard.appendChild(nlInput);
    const nlBar = el("div", { class: "mkt-actions-row" });
    const parseBtn = el("button", { id: "mktParseIntentBtn", type: "button", class: "btn btn-primary btn-sm" }, "智能解析需求");
    parseBtn.addEventListener("click", async () => {
      const reqEpoch = state.syncEpoch;
      const reqRadarId = state.radarId;
      const reqRev = state.intentRevision;
      const text = (nlInput.value || "").trim();
      if (!reqRadarId) return;
      if (text.length < 2) {
        setStatus("mktIntentMsg", "请先输入至少 2 个字的监控需求", true);
        return;
      }
      parseBtn.disabled = true;
      try {
        setStatus("mktIntentMsg", "正在解析您的自然语言需求...");
        const res = await state.apiFetch(
          `/api/intel/radars/${encodeURIComponent(reqRadarId)}/market-config/parse-intent`,
          { method: "POST", body: { intent_text: text } }
        );
        if (reqEpoch !== state.syncEpoch || reqRadarId !== state.radarId || reqRev !== state.intentRevision) return;
        state.pendingIntent = res;
        renderIntentPreview();
        setStatus("mktIntentMsg", "已解析完成，请核对下方预览后一键确认应用。");
      } catch (err) {
        if (reqEpoch === state.syncEpoch && reqRadarId === state.radarId && reqRev === state.intentRevision) {
          setStatus("mktIntentMsg", err.message || "需求解析失败", true);
        }
      } finally {
        parseBtn.disabled = false;
      }
    });
    nlBar.appendChild(parseBtn);
    nlBar.appendChild(el("span", { id: "mktIntentMsg", class: "muted mkt-note-sm" }));
    nlCard.appendChild(nlBar);
    nlCard.appendChild(el("div", { id: "mktIntentPreview", class: "mkt-dashed-box", hidden: true }));
    commWrap.appendChild(nlCard);

    // Config Controls
    const bar = el("div", { class: "schedule-bar" });
    const enLbl = el("label", { class: "sched-toggle" });
    enLbl.appendChild(el("input", { type: "checkbox", id: "mktEnabledCb" }));
    enLbl.appendChild(el("span", null, "开启每个交易日 15:30 自动生成"));
    bar.appendChild(enLbl);

    const scopeSel = el("select", { id: "mktScopeSelect", class: "sched-select", "aria-label": "监控范围" });
    scopeSel.appendChild(el("option", { value: "all_domestic" }, "全市场 63 品种 / 10 板块"));
    scopeSel.appendChild(el("option", { value: "watchlist_14" }, "核心 14 关注品种"));
    scopeSel.appendChild(el("option", { value: "custom" }, "自定义勾选品种"));
    scopeSel.addEventListener("change", renderSymbolPicker);
    bar.appendChild(scopeSel);

    const presetSel = el("select", { id: "mktWeightPreset", class: "sched-select", "aria-label": "短中长周期权重" });
    presetSel.appendChild(el("option", { value: "0.25/0.45/0.3" }, "均衡趋势：短25% / 中45% / 长30%"));
    presetSel.appendChild(el("option", { value: "0.2/0.5/0.3" }, "稳健中长线：短20% / 中50% / 长30%"));
    presetSel.appendChild(el("option", { value: "0.4/0.4/0.2" }, "灵敏动量：短40% / 中40% / 长20%"));
    bar.appendChild(presetSel);

    const maWrap = el("label", { class: "sched-toggle" });
    maWrap.appendChild(el("span", null, "核心均线 MA"));
    maWrap.appendChild(el("input", { id: "mktMaWindowInput", type: "number", min: "5", max: "40", value: "20", class: "mkt-input-ma" }));
    bar.appendChild(maWrap);

    const saveBtn = el("button", { id: "mktSaveConfigBtn", type: "button", class: "btn btn-primary btn-sm" }, "保存期货配置");
    saveBtn.addEventListener("click", async () => {
      const reqEpoch = state.syncEpoch;
      const reqRadarId = state.radarId;
      if (!reqRadarId) return;
      const [sw, mw, lw] = (presetSel.value || "0.25/0.45/0.3").split("/").map(Number);
      const scope = scopeSel.value;
      const payload = {
        enabled: Boolean(container.querySelector("#mktEnabledCb").checked),
        scope,
        ma_window: Math.max(5, Math.min(40, parseInt(container.querySelector("#mktMaWindowInput").value || "20", 10))),
        short_weight: sw,
        medium_weight: mw,
        long_weight: lw,
        schedule_hour: 15,
        schedule_minute: 30,
        timezone: "Asia/Shanghai",
      };
      if (scope === "custom") {
        if (!state.selectedCustom.size) {
          setStatus("mktConfigMsg", "自定义范围至少需要勾选 1 个内盘期货品种", true);
          return;
        }
        payload.custom_symbols = Array.from(state.selectedCustom);
      }
      try {
        setStatus("mktConfigMsg", "正在保存配置...");
        const res = await state.apiFetch(`/api/intel/radars/${encodeURIComponent(reqRadarId)}/market-config`, {
          method: "PUT",
          body: payload,
        });
        if (reqEpoch !== state.syncEpoch || reqRadarId !== state.radarId) return;
        state.config = res.config;
        setStatus("mktConfigMsg", "已保存！系统将按交易日历自动执行。");
        await Promise.all([refreshConfigAndReports(reqEpoch), refreshSublibraries(reqEpoch)]);
      } catch (err) {
        if (reqEpoch === state.syncEpoch && reqRadarId === state.radarId) {
          setStatus("mktConfigMsg", err.message || "保存失败", true);
        }
      }
    });
    bar.appendChild(saveBtn);

    const runNowBtn = el("button", { id: "mktRunNowBtn", type: "button", class: "btn btn-accent-outline btn-sm" }, "立即生成今日强弱日报");
    const runAndDeliverBtn = el("button", { id: "mktRunAndDeliverBtn", type: "button", class: "btn btn-primary btn-sm" }, "生成并推送到已验证群");

    async function triggerRunNow(deliverNow) {
      const reqEpoch = state.syncEpoch;
      const reqRadarId = state.radarId;
      if (!reqRadarId) return;
      runNowBtn.disabled = true;
      runAndDeliverBtn.disabled = true;
      try {
        setStatus(
          "mktConfigMsg",
          deliverNow
            ? "正在生成今日强弱日报并推送到已验证群/通道，请稍候..."
            : "正在抓取最新内盘期货日K并计算短/中/长周期与板块排名，请稍候..."
        );
        const qs = deliverNow ? "?deliver_now=true" : "";
        const res = await state.apiFetch(
          `/api/intel/radars/${encodeURIComponent(reqRadarId)}/market-reports/run-now${qs}`,
          { method: "POST" }
        );
        if (reqEpoch !== state.syncEpoch || reqRadarId !== state.radarId) return;
        state.activeReport = res.report || null;
        if (deliverNow && res.delivery_result) {
          const dr = res.delivery_result;
          const acc = Number(dr.accepted || 0);
          const unk = Number(dr.unknown_outcome || 0) + Number(dr.recovered_unknown || 0);
          const retry = Number(dr.retryable_failed || 0);
          const term = Number(dr.terminal_failed || 0);
          const canc = Number(dr.cancelled || 0);
          const parts = [];
          if (acc > 0) parts.push(`已送达 ${acc} 条`);
          if (unk > 0) parts.push(`状态未知 ${unk} 条（系统不盲目重发，请在群内核对）`);
          if (retry > 0) parts.push(`待重试 ${retry} 条`);
          if (term > 0) parts.push(`失败 ${term} 条（请检查 Webhook/密钥）`);
          if (canc > 0) parts.push(`已取消 ${canc} 条（请检查通道验证、退订状态或授权策略）`);
          const hasIssue = unk > 0 || retry > 0 || term > 0 || canc > 0;
          if (parts.length) {
            setStatus("mktConfigMsg", `日报已就绪，推送结果：${parts.join("；")}。`, hasIssue);
          } else {
            setStatus("mktConfigMsg", "日报已就绪（当前无待发送的新验证通道，或今日已推送过）。");
          }
        } else {
          setStatus(
            "mktConfigMsg",
            res.replayed
              ? "今日强弱日报已归档，已直接加载最新结果（未重复扣减配额）。"
              : res.updated_for_config
                ? "已按最新期货配置重新计算并更新今日强弱与板块日报！"
                : "今日内盘期货多周期强弱与板块日报已生成并归档！"
          );
        }
        await refreshConfigAndReports(reqEpoch);
        if (reqEpoch === state.syncEpoch && res.report) {
          state.activeReport = res.report;
          renderReportHistory();
          renderActiveReport();
        }
      } catch (err) {
        if (reqEpoch === state.syncEpoch && reqRadarId === state.radarId) {
          setStatus("mktConfigMsg", err.message || "生成失败", true);
        }
      } finally {
        runNowBtn.disabled = false;
        runAndDeliverBtn.disabled = false;
      }
    }

    runNowBtn.addEventListener("click", () => triggerRunNow(false));
    runAndDeliverBtn.addEventListener("click", () => triggerRunNow(true));
    bar.appendChild(runNowBtn);
    bar.appendChild(runAndDeliverBtn);
    bar.appendChild(el("span", { id: "mktConfigMsg", class: "muted" }));
    commWrap.appendChild(bar);
    commWrap.appendChild(el("div", { id: "mktNextRunLabel", class: "muted mkt-next-run" }));
    commWrap.appendChild(el("div", { id: "mktCustomSymbolsBox", class: "mkt-dashed-box", hidden: true }));

    // Futures Report Archive & H5 Reader (inside commodities-only wrap)
    const rptBox = el("div", { class: "mkt-divider-sec" });
    rptBox.appendChild(el("h4", null, "历史每日强弱与板块报告归档（手机自适应）"));
    rptBox.appendChild(el("div", { id: "mktReportHistory", class: "briefing-history-bar" }));

    const reader = el("article", { id: "mktReportReader", class: "briefing-reader", hidden: true });
    const rTop = el("div", { class: "briefing-reader-top" });
    rTop.appendChild(el("div", { id: "mktReportMeta", class: "muted mkt-note-sm" }));
    const copyBtn = el("button", { id: "mktCopyWechatBtn", type: "button", class: "btn btn-ghost btn-sm", hidden: true }, "一键复制微信版式");
    copyBtn.addEventListener("click", async () => {
      if (!state.activeReport || !state.activeReport.wechat_text) return;
      try {
        await navigator.clipboard.writeText(state.activeReport.wechat_text);
        setStatus("mktConfigMsg", "已复制微信版式纯文本！");
      } catch (_) {
        setStatus("mktConfigMsg", "浏览器限制了剪贴板访问，请手动复制", true);
      }
    });
    rTop.appendChild(copyBtn);
    reader.appendChild(rTop);
    reader.appendChild(el("div", { id: "mktReportBody" }));
    rptBox.appendChild(reader);
    commWrap.appendChild(rptBox);

    wrap.appendChild(commWrap);

    // Universal Delivery Target, Per-Radar Group Routing & General Briefing Push (VISIBLE ON ALL DOMAINS!)
    const tgtBox = el("div", { id: "mktUniversalDeliveryBox", class: "mkt-divider-sec" });
    tgtBox.appendChild(el("h4", null, "本方向自动推送与分群路由（全领域通用：飞书群机器人 / Email / WxPusher）"));
    tgtBox.appendChild(
      el(
        "p",
        { class: "mkt-hint" },
        "无论当前是 AI 前沿、科技芯片、具身智能、出海 SaaS、大宗商品还是自定义方向，均可绑定专属飞书群或邮箱；定时简报与手动推送均严格按本方向所选通道投递，互不串群。"
      )
    );

    const briefPushBar = el("div", { id: "mktBriefingPushBar", class: "mkt-brief-push-bar" });
    briefPushBar.appendChild(el("span", { id: "mktLatestBriefingLabel", class: "mkt-note-sm" }, "正在检查本方向最新情报简报..."));
    const deliverBriefBtn = el(
      "button",
      { id: "mktDeliverBriefingBtn", type: "button", class: "btn btn-primary btn-sm", disabled: true },
      "一键推送最新情报简报到已绑定群"
    );
    deliverBriefBtn.addEventListener("click", async () => {
      const reqEpoch = state.syncEpoch;
      const reqRadarId = state.radarId;
      const b = state.activeBriefing;
      if (!reqRadarId || !b || !b.briefing_id) return;
      deliverBriefBtn.disabled = true;
      try {
        setStatus("mktTargetMsg", "正在将本方向最新情报简报推送至已绑定飞书群/通道...");
        const res = await state.apiFetch(
          `/api/intel/radars/${encodeURIComponent(reqRadarId)}/briefings/${encodeURIComponent(b.briefing_id)}/deliver`,
          { method: "POST" }
        );
        if (reqEpoch !== state.syncEpoch || reqRadarId !== state.radarId) return;
        if (res.skipped_status) {
          setStatus("mktTargetMsg", `该简报当前状态为 ${res.skipped_status}（非就绪状态），未执行推送。`);
        } else {
          const acc = Number(res.accepted || 0);
          const dup = Number(res.skipped_already_sent || 0);
          const unk = Number(res.unknown_outcome || 0) + Number(res.recovered_unknown || 0);
          const bko = Number(res.skipped_backoff_or_exhausted || 0);
          const fail = Number(res.terminal_failed || 0) + Number(res.retryable_failed || 0);
          const elig = Number(res.eligible_targets || 0);
          if (elig === 0) {
            setStatus("mktTargetMsg", "当前方向未绑定任何已验证推送群/邮箱，请先在下方添加并验证后再推送。", true);
          } else {
            const parts = [];
            if (acc > 0) parts.push(`通道已受理 ${acc} 个群/通道`);
            if (dup > 0) parts.push(`已跳过 ${dup} 个先前推送过的通道（幂等防重）`);
            if (bko > 0) parts.push(`退避冷却或已达重试上限 ${bko} 条`);
            if (unk > 0) parts.push(`状态未知 ${unk} 条（系统不盲目重发，请在群内核对）`);
            if (fail > 0) parts.push(`失败 ${fail} 条（请检查 Webhook/密钥）`);
            setStatus("mktTargetMsg", `简报推送完成：${parts.join("；") || "无新发送任务"}。`, fail > 0 || unk > 0);
          }
        }
      } catch (err) {
        if (reqEpoch === state.syncEpoch && reqRadarId === state.radarId) {
          setStatus("mktTargetMsg", err.message || "推送情报简报失败", true);
        }
      } finally {
        if (reqEpoch === state.syncEpoch && reqRadarId === state.radarId) {
          renderBriefingPushBar();
        }
      }
    });
    briefPushBar.appendChild(deliverBriefBtn);
    tgtBox.appendChild(briefPushBar);

    const routeBar = el("div", { id: "mktRouteBar", class: "mkt-route-bar" });
    routeBar.appendChild(el("span", { class: "mkt-title" }, "本方向推送策略："));
    const routeSel = el("select", { id: "mktRouteModeSelect", class: "sched-select" });
    routeSel.appendChild(el("option", { value: "selected_targets" }, "仅推送下方勾选的群/通道（按方向分群，推荐）"));
    routeSel.appendChild(el("option", { value: "all_verified" }, "推送账号下全部已验证通道（全通道广播）"));
    routeSel.addEventListener("change", () => {
      state.routeMode = routeSel.value;
      renderTargets();
    });
    const saveRouteBtn = el("button", { id: "mktSaveRoutesBtn", type: "button", class: "btn btn-primary btn-sm" }, "保存本方向推送路由");
    saveRouteBtn.addEventListener("click", async () => {
      const reqEpoch = state.syncEpoch;
      const reqRadarId = state.radarId;
      if (!reqRadarId || !state.routesLoaded) return;
      saveRouteBtn.disabled = true;
      try {
        setStatus("mktTargetMsg", "正在保存本方向推送路由...");
        const payload = {
          mode: state.routeMode,
          target_ids: state.routeMode === "selected_targets" ? Array.from(state.routedTargetIds) : [],
        };
        const res = await state.apiFetch(`/api/intel/radars/${encodeURIComponent(reqRadarId)}/delivery-routes`, {
          method: "PUT",
          body: payload,
        });
        if (reqEpoch !== state.syncEpoch || reqRadarId !== state.radarId) return;
        state.routeMode = res.mode || state.routeMode;
        state.routedTargetIds = new Set(res.target_ids || []);
        const cancelNote = res.cancelled_outbox ? `，已同步取消 ${res.cancelled_outbox} 条解绑通道的待发任务` : "";
        const inFlightNote = res.in_flight_sending
          ? `（注：有 ${res.in_flight_sending} 条任务已进入发送流程，可能仍会送达一次，之后不再发送）`
          : "";
        setStatus(
          "mktTargetMsg",
          state.routeMode === "all_verified"
            ? "已保存：本方向将推送至账号下全部已验证通道。"
            : state.routedTargetIds.size
              ? `已保存：本方向仅推送已勾选的 ${state.routedTargetIds.size} 个专属通道${cancelNote}${inFlightNote}。`
              : `已保存：本方向设为仅页面查看（0 个推送通道）${cancelNote}${inFlightNote}。`
        );
        renderTargets();
        const postSaveTasks = [refreshHub(reqEpoch)];
        if (state.radarPackId === "commodities-fundamentals") postSaveTasks.push(refreshSublibraries(reqEpoch));
        await Promise.all(postSaveTasks);
      } catch (err) {
        if (reqEpoch === state.syncEpoch && reqRadarId === state.radarId) {
          setStatus("mktTargetMsg", err.message || "保存推送路由失败", true);
        }
      } finally {
        if (reqEpoch === state.syncEpoch && reqRadarId === state.radarId && state.routesLoaded) {
          saveRouteBtn.disabled = false;
        }
      }
    });
    routeBar.appendChild(routeSel);
    routeBar.appendChild(saveRouteBtn);
    tgtBox.appendChild(routeBar);
    const addRow = el("div", { class: "mkt-flex-row" });
    const chSel = el("select", { id: "mktNewChannel", class: "sched-select" });
    chSel.appendChild(el("option", { value: "feishu" }, "飞书群机器人（推荐，个人可建群）"));
    chSel.appendChild(el("option", { value: "email" }, "Email 邮箱"));
    chSel.appendChild(el("option", { value: "wxpusher" }, "WxPusher 个人微信 UID（可选）"));
    const destIn = el("input", {
      id: "mktNewDest",
      type: "text",
      class: "mkt-input-grow",
      placeholder: "粘贴飞书群机器人 Webhook 地址或 Token",
    });
    const secIn = el("input", {
      id: "mktNewSecret",
      type: "password",
      class: "mkt-input-secret",
      placeholder: "可选：飞书签名密钥 Secret",
      autocomplete: "new-password",
    });
    const lblIn = el("input", {
      id: "mktNewLabel",
      type: "text",
      class: "mkt-input-label",
      placeholder: "群备注（如：期货研究群）",
    });
    function syncChannelInputs() {
      const ch = chSel.value;
      if (ch === "feishu") {
        destIn.placeholder = "粘贴飞书群机器人 Webhook 地址或 Token";
        lblIn.placeholder = "群备注（如：期货研究群）";
        secIn.hidden = false;
      } else if (ch === "email") {
        destIn.placeholder = "输入邮箱地址（如 name@qq.com）";
        lblIn.placeholder = "备注（如：QQ邮箱）";
        secIn.hidden = true;
        secIn.value = "";
      } else {
        destIn.placeholder = "输入个人 WxPusher UID（UID_...）";
        lblIn.placeholder = "备注（如：微信提醒）";
        secIn.hidden = true;
        secIn.value = "";
      }
    }
    chSel.addEventListener("change", syncChannelInputs);
    syncChannelInputs();

    const addBtn = el("button", { id: "mktAddTargetBtn", type: "button", class: "btn btn-accent-outline btn-sm" }, "添加推送目标");
    addBtn.addEventListener("click", async () => {
      const dest = (destIn.value || "").trim();
      if (!dest) {
        setStatus("mktTargetMsg", "请填写飞书 Webhook 地址、邮箱或 WxPusher UID", true);
        return;
      }
      const body = {
        channel: chSel.value,
        destination: dest,
        label: (lblIn.value || "").trim(),
        enabled: true,
      };
      if (chSel.value === "feishu") {
        body.signing_secret = (secIn.value || "").trim();
      }
      try {
        await state.apiFetch("/api/intel/delivery-targets", {
          method: "POST",
          body,
        });
        destIn.value = "";
        secIn.value = "";
        lblIn.value = "";
        setStatus(
          "mktTargetMsg",
          chSel.value === "feishu"
            ? "已添加飞书群机器人，请点击「发验证码」并将群内收到的 6 位验证码填回完成绑定。"
            : "已添加，请点击「发验证码」完成验证后启用自动推送。"
        );
        await refreshTargets();
      } catch (err) {
        setStatus("mktTargetMsg", err.message || "添加失败", true);
      }
    });
    addRow.appendChild(chSel);
    addRow.appendChild(destIn);
    addRow.appendChild(secIn);
    addRow.appendChild(lblIn);
    addRow.appendChild(addBtn);
    tgtBox.appendChild(addRow);
    tgtBox.appendChild(el("div", { id: "mktTargetMsg", class: "muted mkt-hint" }));
    tgtBox.appendChild(el("div", { id: "mktTargetsList" }));
    wrap.appendChild(tgtBox);

    container.appendChild(wrap);
  }

  function clearReportView() {
    state.reports = [];
    state.activeReport = null;
    if (!state.container) return;
    const body = state.container.querySelector("#mktReportBody");
    const hist = state.container.querySelector("#mktReportHistory");
    const reader = state.container.querySelector("#mktReportReader");
    const meta = state.container.querySelector("#mktReportMeta");
    const copyBtn = state.container.querySelector("#mktCopyWechatBtn");
    if (body) body.textContent = "";
    if (hist) hist.textContent = "";
    if (meta) meta.textContent = "";
    if (copyBtn) copyBtn.hidden = true;
    if (reader) reader.hidden = true;
  }

  window.ArgusIntelMarket = {
    mount(containerEl, opts) {
      state.container = containerEl;
      state.apiFetch = opts && opts.apiFetch ? opts.apiFetch : null;
      if (containerEl) buildSkeleton(containerEl);
    },
    beginSwitch() {
      // Immediately lock route & config controls before async /feed fetch starts (zero stale-radar click window!)
      state.syncEpoch += 1;
      state.intentRevision += 1;
      state.routesLoaded = false;
      state.targets = [];
      state.routedTargetIds = new Set();
      setRouteControlsLocked(true);
    },
    setActiveBriefing(briefing) {
      state.activeBriefing = briefing || null;
      renderBriefingPushBar();
    },
    async refreshHub() {
      if (!state.container || !state.apiFetch || !state.radarId) return;
      await refreshHub(state.syncEpoch);
    },
    reset() {
      state.syncEpoch += 1;
      state.intentRevision += 1;
      state.radarId = "";
      state.radarPackId = "";
      state.config = null;
      state.targets = [];
      state.routeMode = "all_verified";
      state.routedTargetIds = new Set();
      state.routesLoaded = false;
      state.hubRadars = [];
      state.newQuickTargetIds = new Set();
      state.activeBriefing = null;
      state.sublibraries = [];
      state.newSublibTargetIds = new Set();
      state.pendingIntent = null;
      state.selectedCustom = new Set();
      clearReportView();
      renderIntentPreview();
      renderBriefingPushBar();
      setRouteControlsLocked(true);
      if (state.container) {
        state.container.hidden = true;
        const tgts = state.container.querySelector("#mktTargetsList");
        const hGrid = state.container.querySelector("#mktDomainHubGrid");
        const qForm = state.container.querySelector("#mktQuickDomainForm");
        const sGrid = state.container.querySelector("#mktSublibGrid");
        const sForm = state.container.querySelector("#mktNewSublibForm");
        const destIn = state.container.querySelector("#mktNewDest");
        const secIn = state.container.querySelector("#mktNewSecret");
        const lblIn = state.container.querySelector("#mktNewLabel");
        const nlIn = state.container.querySelector("#mktIntentInput");
        if (tgts) tgts.textContent = "";
        if (hGrid) hGrid.textContent = "";
        if (qForm) qForm.hidden = true;
        if (sGrid) sGrid.textContent = "";
        if (sForm) sForm.hidden = true;
        if (destIn) destIn.value = "";
        if (secIn) secIn.value = "";
        if (lblIn) lblIn.value = "";
        if (nlIn) nlIn.value = "";
        setStatus("mktConfigMsg", "");
        setStatus("mktTargetMsg", "");
        setStatus("mktIntentMsg", "");
        setStatus("mktSublibMsg", "");
        setStatus("mktQuickDomainMsg", "");
        setStatus("mktHubStatusMsg", "");
      }
    },
    async syncRadar(radarDetail, recentBriefings) {
      if (!state.container || !state.apiFetch) return;
      state.syncEpoch += 1;
      state.intentRevision += 1;
      const myEpoch = state.syncEpoch;
      state.pendingIntent = null;
      state.targets = [];
      state.routedTargetIds = new Set();
      state.routesLoaded = false;
      state.activeBriefing = Array.isArray(recentBriefings) && recentBriefings.length ? recentBriefings[0] : null;
      setRouteControlsLocked(true);
      clearReportView();
      renderIntentPreview();
      renderBriefingPushBar();
      setStatus("mktConfigMsg", "");
      setStatus("mktIntentMsg", "");
      setStatus("mktTargetMsg", "");
      setStatus("mktSublibMsg", "");
      setStatus("mktQuickDomainMsg", "");
      setStatus("mktHubStatusMsg", "");
      const tgtsList = state.container.querySelector("#mktTargetsList");
      if (tgtsList) {
        tgtsList.textContent = "";
        tgtsList.appendChild(el("div", { class: "muted mkt-note-sm" }, "正在加载本方向推送通道与路由..."));
      }
      const nlIn = state.container.querySelector("#mktIntentInput");
      if (nlIn) nlIn.value = "";

      const isActive = Boolean(radarDetail && radarDetail.status === "active");
      state.container.hidden = !isActive;
      if (!isActive) {
        state.radarId = "";
        state.radarPackId = "";
        return;
      }

      const isComm = radarDetail.starter_pack_id === "commodities-fundamentals";
      const commWrap = state.container.querySelector("#mktCommoditiesOnlyWrap");
      if (commWrap) commWrap.hidden = !isComm;

      // Deterministically focus newly created radar after reload if requested
      try {
        const focusId = window.sessionStorage.getItem("argus_mt_focus_radar_id") || "";
        if (focusId) {
          window.sessionStorage.removeItem("argus_mt_focus_radar_id");
          if (focusId !== radarDetail.radar_id) {
            const tab = document.querySelector(`#radarTabs .radar-tab[data-id="${CSS.escape(focusId)}"]`);
            if (tab) {
              tab.click();
              return;
            }
          }
        }
        const hubNotice = window.sessionStorage.getItem("argus_mt_hub_notice") || "";
        if (hubNotice) {
          window.sessionStorage.removeItem("argus_mt_hub_notice");
          setStatus("mktHubStatusMsg", hubNotice);
        }
        const savedNotice = window.sessionStorage.getItem("argus_mt_sublib_notice") || "";
        if (savedNotice) {
          window.sessionStorage.removeItem("argus_mt_sublib_notice");
          setStatus("mktSublibMsg", savedNotice);
        }
      } catch (_e) {
        // ignore storage restrictions
      }

      state.radarId = radarDetail.radar_id;
      state.radarPackId = radarDetail.starter_pack_id || "custom";

      const tasks = [refreshHub(myEpoch), refreshTargets(myEpoch)];
      if (isComm) {
        tasks.push(refreshConfigAndReports(myEpoch), refreshSublibraries(myEpoch));
      }
      const results = await Promise.allSettled(tasks);
      if (myEpoch === state.syncEpoch && isComm) {
        const cfgErr = results[2] && results[2].status === "rejected" ? results[2].reason : null;
        if (cfgErr) {
          setStatus("mktConfigMsg", cfgErr.message || "加载期货配置失败", true);
        }
      }
    },
  };
})();
