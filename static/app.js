(() => {
  "use strict";

  const GB = 1024 ** 3;
  const MB = 1024 ** 2;

  const PRESETS = {
    magpie_ember: { provider: "openai_compatible", base_url: "http://127.0.0.1:3430/v1", model: "group/ember", effort: "medium" },
    deepseek: { provider: "openai_compatible", base_url: "https://api.deepseek.com/v1", model: "deepseek-chat", effort: "" },
    openai: { provider: "openai_compatible", base_url: "https://api.openai.com/v1", model: "gpt-4o-mini", effort: "medium" },
    openrouter: { provider: "openai_compatible", base_url: "https://openrouter.ai/api/v1", model: "openai/gpt-4o-mini", effort: "medium" },
    siliconflow: { provider: "openai_compatible", base_url: "https://api.siliconflow.cn/v1", model: "Qwen/Qwen2.5-72B-Instruct", effort: "" },
    ollama: { provider: "openai_compatible", base_url: "http://127.0.0.1:11434/v1", model: "qwen2.5:7b", effort: "" },
    anthropic: { provider: "anthropic", base_url: "https://api.anthropic.com/v1", model: "claude-3-5-haiku-latest", effort: "medium" },
  };

  function normalizeModelInput(raw) {
    const s = String(raw || "").trim();
    if (!s) return "";
    const low = s.toLowerCase();
    for (const sep of ["·", "•", "|", "-", "—"]) {
      if (s.includes(sep) && low.includes("routing group")) {
        const head = s.split(sep, 1)[0].trim();
        if (head) return head.startsWith("group/") ? head : `group/${head}`;
      }
    }
    if (low.endsWith("routing group")) {
      const head = s.slice(0, -"routing group".length).replace(/[\s·•|\-—]+$/g, "").trim();
      if (head) return head.startsWith("group/") ? head : `group/${head}`;
    }
    return s;
  }

  function isKeylessLocalUrl(url) {
    const u = String(url || "").toLowerCase();
    return ["127.0.0.1:11434", "localhost:11434", "127.0.0.1:1234", "localhost:1234"].some((t) => u.includes(t));
  }

  const state = {
    snapshot: null,
    history: [],
    historyMinutes: 30,
    config: null,
    reports: [],
    selectedReportId: null,
    treemapMetric: "private_ws_bytes",
    categoryFilter: "all",
    groupFilter: "",
    searchText: "",
    sortBy: "private_ws_bytes",
    onlyGrowing: false,
    expandedGroups: new Set(),
    paused: false,
    clearKeyPending: false,
    pendingConfirm: null,
    pollTimer: null,
    historyTick: 0,
    categoryColorMap: {},
    fetchedModels: [],
    fetchedGroups: [],
  };

  const $ = (id) => document.getElementById(id);

  function fmtBytes(bytes) {
    const abs = Math.abs(bytes || 0);
    const sign = bytes < 0 ? "-" : "";
    if (abs >= GB) return `${sign}${(abs / GB).toFixed(2)} GB`;
    if (abs >= MB) return `${sign}${(abs / MB).toFixed(0)} MB`;
    return `${sign}${(abs / 1024).toFixed(0)} KB`;
  }

  function fmtDelta(bytes) {
    if (!bytes || Math.abs(bytes) < 1024 * 1024) return "0 MB";
    const sign = bytes > 0 ? "+" : "-";
    const abs = Math.abs(bytes);
    if (abs >= GB) return `${sign}${(abs / GB).toFixed(2)} GB`;
    return `${sign}${(abs / MB).toFixed(0)} MB`;
  }

  function fmtTime(ts) {
    if (!ts) return "--:--:--";
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString("zh-CN", { hour12: false });
  }

  function escHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function toast(msg, kind = "ok") {
    const el = document.createElement("div");
    el.className = `toast is-${kind}`;
    el.textContent = msg;
    $("toastStack").appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 3600);
  }

  async function apiGet(path) {
    const resp = await fetch(path, { cache: "no-store" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return resp.json();
  }

  async function apiPost(path, payload = {}) {
    const resp = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok && !data.error) throw new Error(`HTTP ${resp.status}`);
    return data;
  }

  // 安全极简 Markdown 渲染（零 XSS 风险）
  function renderMarkdown(md) {
    const safe = escHtml(md || "");
    const lines = safe.split(/\r?\n/);
    const html = [];
    let inList = false;

    const inline = (t) =>
      t
        .replace(/`([^`]+)`/g, "<code>$1</code>")
        .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");

    for (const raw of lines) {
      const line = raw.trim();
      if (!line) {
        if (inList) {
          html.push("</ul>");
          inList = false;
        }
        continue;
      }
      if (line.startsWith("### ")) {
        if (inList) { html.push("</ul>"); inList = false; }
        html.push(`<h3>${inline(line.slice(4))}</h3>`);
      } else if (line.startsWith("## ")) {
        if (inList) { html.push("</ul>"); inList = false; }
        html.push(`<h3>${inline(line.slice(3))}</h3>`);
      } else if (/^[-*•]\s+/.test(line) || /^\d+\.\s+/.test(line)) {
        if (!inList) { html.push("<ul>"); inList = true; }
        html.push(`<li>${inline(line.replace(/^([-*•]|\d+\.)\s+/, ""))}</li>`);
      } else {
        if (inList) { html.push("</ul>"); inList = false; }
        html.push(`<p>${inline(line)}</p>`);
      }
    }
    if (inList) html.push("</ul>");
    return `<div class="ai-md">${html.join("")}</div>`;
  }

  // ---- Squarified Treemap 布局算法 ----
  function layoutTreemap(items, x, y, w, h) {
    const valid = items.filter((d) => d.value > 0).sort((a, b) => b.value - a.value);
    if (!valid.length || w <= 0 || h <= 0) return [];
    const total = valid.reduce((s, d) => s + d.value, 0);
    const totalArea = w * h;
    const scaled = valid.map((d) => ({ ...d, area: (d.value / total) * totalArea }));
    const rects = [];

    function worstAspect(row, side) {
      if (!row.length || side <= 0) return Infinity;
      const sum = row.reduce((s, d) => s + d.area, 0);
      const maxA = Math.max(...row.map((d) => d.area));
      const minA = Math.min(...row.map((d) => d.area));
      if (minA <= 0) return Infinity;
      const s2 = side * side;
      return Math.max((s2 * maxA) / (sum * sum), (sum * sum) / (s2 * minA));
    }

    let rx = x, ry = y, rw = w, rh = h;
    let i = 0;
    while (i < scaled.length) {
      const horiz = rw >= rh;
      const side = horiz ? rh : rw;
      const row = [scaled[i]];
      i += 1;
      while (i < scaled.length) {
        const nextRow = row.concat(scaled[i]);
        if (worstAspect(nextRow, side) <= worstAspect(row, side)) {
          row.push(scaled[i]);
          i += 1;
        } else {
          break;
        }
      }
      const rowSum = row.reduce((s, d) => s + d.area, 0);
      const thick = side > 0 ? rowSum / side : 0;
      let cursor = horiz ? ry : rx;
      for (const item of row) {
        const len = thick > 0 ? item.area / thick : 0;
        if (horiz) {
          rects.push({ ...item, x: rx, y: cursor, w: thick, h: len });
          cursor += len;
        } else {
          rects.push({ ...item, x: cursor, y: ry, w: len, h: thick });
          cursor += len;
        }
      }
      if (horiz) {
        rx += thick;
        rw = Math.max(0, rw - thick);
      } else {
        ry += thick;
        rh = Math.max(0, rh - thick);
      }
    }
    return rects;
  }

  function isDarkHex(hex) {
    const h = (hex || "#64748b").replace("#", "");
    const r = parseInt(h.slice(0, 2), 16) || 0;
    const g = parseInt(h.slice(2, 4), 16) || 0;
    const b = parseInt(h.slice(4, 6), 16) || 0;
    return (0.299 * r + 0.587 * g + 0.114 * b) < 135;
  }

  function renderTopbar(snap) {
    const s = snap.system;
    const r = snap.reconciliation;
    const ai = snap.ai_status || {};

    const kpiPhys = $("kpiPhys");
    kpiPhys.textContent = `${fmtBytes(r.used_phys_bytes)} / ${fmtBytes(r.total_phys_bytes)} (${s.memory_load_pct.toFixed(1)}%)`;
    kpiPhys.className = "kpi-val mono" + (s.memory_load_pct >= 88 ? " is-danger" : s.memory_load_pct >= 78 ? " is-warn" : "");

    const kpiCommit = $("kpiCommit");
    kpiCommit.textContent = `${fmtBytes(r.commit_total_bytes)} / ${fmtBytes(r.commit_limit_bytes)} (${s.commit_pct.toFixed(1)}%)`;
    kpiCommit.className = "kpi-val mono" + (s.commit_pct >= 90 ? " is-danger" : s.commit_pct >= 80 ? " is-warn" : "");

    const kpiNP = $("kpiNonPaged");
    kpiNP.textContent = fmtBytes(r.kernel_nonpaged_bytes);
    kpiNP.className = "kpi-val mono" + (r.kernel_nonpaged_bytes >= 2.2 * GB ? " is-danger" : r.kernel_nonpaged_bytes >= 1.5 * GB ? " is-warn" : "");

    $("kpiHidden").textContent = fmtBytes(r.hidden_shared_driver_bytes);

    const adminBadge = $("adminBadge");
    adminBadge.textContent = s.is_admin ? "管理员模式" : "标准权限";
    adminBadge.className = "status-pill" + (s.is_admin ? " is-admin" : " is-muted");

    const liveBadge = $("liveBadge");
    const interval = state.config ? state.config.sample_interval_sec : 3;
    if (state.paused) {
      liveBadge.className = "status-pill is-paused";
      $("liveBadgeText").textContent = "已暂停";
    } else {
      liveBadge.className = "status-pill is-live";
      $("liveBadgeText").textContent = `实时 ${interval}s`;
    }

    const dot = $("apiDot");
    if (ai.in_flight) dot.className = "api-dot is-busy";
    else if (ai.last_error) dot.className = "api-dot is-err";
    else if (ai.configured) dot.className = "api-dot is-ready";
    else dot.className = "api-dot";
  }

  function renderLedger(snap) {
    const s = snap.system;
    const r = snap.reconciliation;
    $("ledgerSummary").textContent =
      `已用 ${fmtBytes(r.used_phys_bytes)} = 进程独占 ${fmtBytes(r.process_private_ws_sum_bytes)} + 内核池 ${fmtBytes(r.kernel_total_bytes)} + 共享/驱动/缓存 ${fmtBytes(r.hidden_shared_driver_bytes)} | 可用 ${fmtBytes(r.avail_phys_bytes)}`;
    $("metaCounts").textContent = `${s.process_count} 进程 · ${s.thread_count} 线程 · ${s.handle_count.toLocaleString()} 句柄`;
    $("metaTime").textContent = `更新 ${fmtTime(s.timestamp)}`;

    const bar = $("physStackedBar");
    const legend = $("physLegend");
    bar.innerHTML = "";
    legend.innerHTML = "";

    const total = Math.max(1, r.total_phys_bytes);
    for (const seg of snap.phys_segments) {
      if (seg.bytes <= 0) continue;
      const pct = (seg.bytes / total) * 100;
      const el = document.createElement("div");
      el.className = `stacked-seg ${isDarkHex(seg.color) ? "is-light-text" : "is-dark-text"}`;
      el.style.width = `${pct.toFixed(3)}%`;
      el.style.backgroundColor = seg.color;
      const barLabel = seg.short_bar || seg.label;
      if (pct >= 8.5) {
        el.textContent = `${barLabel} ${pct.toFixed(0)}%`;
      } else if (pct >= 5.5) {
        el.textContent = `${pct.toFixed(0)}%`;
      }
      el.addEventListener("mousemove", (e) => {
        showTooltip(
          e,
          `<strong>${escHtml(seg.label)}</strong><div class="mono">${fmtBytes(seg.bytes)} (${pct.toFixed(1)}%)</div>` +
          (seg.category_id ? `<div class="muted">点击筛选该用途进程</div>` : "")
        );
      });
      el.addEventListener("mouseleave", hideTooltip);
      if (seg.category_id) {
        el.addEventListener("click", () => toggleCategoryFilter(seg.category_id));
      }
      bar.appendChild(el);

      if (pct >= 0.4) {
        const pill = document.createElement("span");
        pill.className = "legend-pill";
        pill.innerHTML = `<span class="legend-swatch" style="background:${seg.color}"></span><span>${escHtml(seg.label)}</span><span class="legend-val mono">${fmtBytes(seg.bytes)}</span>`;
        if (seg.category_id) {
          pill.addEventListener("click", () => toggleCategoryFilter(seg.category_id));
        }
        legend.appendChild(pill);
      }
    }

    // Commit 条
    const limit = Math.max(1, r.commit_limit_bytes);
    const procsPct = Math.min(100, (r.commit_procs_sum_bytes / limit) * 100);
    const kernelPct = Math.min(100 - procsPct, (r.commit_kernel_other_bytes / limit) * 100);
    const physMarkPct = Math.min(99, (r.total_phys_bytes / limit) * 100);
    $("commitProcsFill").style.width = `${procsPct.toFixed(2)}%`;
    $("commitKernelFill").style.width = `${kernelPct.toFixed(2)}%`;
    $("commitPhysMarker").style.left = `${physMarkPct.toFixed(2)}%`;
    $("commitDetail").textContent =
      `${fmtBytes(r.commit_total_bytes)} / ${fmtBytes(r.commit_limit_bytes)} (${s.commit_pct.toFixed(1)}%) · 峰值 ${fmtBytes(s.commit_peak_bytes)} · 蓝线为物理总量 ${fmtBytes(r.total_phys_bytes)}`;

    // 本地哨兵告警
    const alertsBox = $("alertsStrip");
    const alerts = snap.alerts || [];
    if (!alerts.length) {
      alertsBox.innerHTML = `<div class="alert-pill is-ok"><span>本地哨兵正常：当前物理水位、Commit、内核非分页池及进程增速均在安全阈值内。</span></div>`;
    } else {
      const labels = { critical: "危急", warning: "预警", info: "提示" };
      alertsBox.innerHTML = alerts
        .map(
          (a) =>
            `<div class="alert-pill is-${escHtml(a.severity)}">
              <span class="alert-tag">${labels[a.severity] || "提示"}</span>
              <div class="alert-body">
                <span class="alert-title">${escHtml(a.title)}</span>
                <span class="alert-desc">${escHtml(a.detail)}</span>
              </div>
            </div>`
        )
        .join("");
    }

    // G21 主动弹性护航条
    renderG21GuardBar(snap.guard_status);
  }

  function renderG21GuardBar(gs) {
    if (!gs || !gs.g21) return;
    const g = gs.g21;
    $("chkElasticGuard").checked = Boolean(gs.enabled);
    $("btnGuardRescue").disabled = Boolean(gs.in_progress);
    if ($("trainingModeSelect") && gs.training_safe_mode) {
      $("trainingModeSelect").value = gs.training_safe_mode;
    }

    const tBadge = $("trainingModeBadge");
    if (tBadge) {
      if (gs.training_active) {
        tBadge.classList.remove("hidden");
        const coop = gs.external_keeper_active ? " · 协同避让Harbor" : "";
        tBadge.textContent = `训练保护中 · 禁清WSL${coop}`;
        tBadge.title = `检测到活跃训练/容器（${(gs.training_reasons || []).join(" / ")}）：已锁定严禁清 WSL 缓存、严禁触碰 python/docker/ssh，仅在危急水位温和瘦身纯桌面浏览器进程。`;
      } else {
        tBadge.classList.add("hidden");
      }
    }

    const light = $("g21Light");
    if (gs.in_progress) {
      light.className = "g21-light is-warn";
      light.textContent = "弹性自愈执行中...";
    } else if (g.state === "blocked") {
      light.className = "g21-light is-blocked";
      light.textContent = "G21 红灯阻断";
    } else if (g.state === "rescue" || g.state === "warning") {
      light.className = "g21-light is-warn";
      light.textContent = g.state === "rescue" ? "G21 逼近红线" : "G21 预警监控";
    } else {
      light.className = "g21-light is-ok";
      light.textContent = "G21 绿灯放行";
    }

    const wslPart = g.wsl_running
      ? (g.wsl_probed ? `WSL可用 ${g.wsl_avail_gib.toFixed(1)} / ${g.min_wsl_gib}G (缓存 ${g.wsl_cache_gib.toFixed(1)}G)` : "WSL 运行中")
      : "WSL 已休眠 (0G)";
    $("g21Metrics").textContent =
      `Win可用 ${g.win_avail_gib.toFixed(2)} / ${g.min_win_gib}G · Commit余量 ${g.commit_avail_gib.toFixed(2)} / ${g.min_commit_gib}G · ${wslPart}`;

    const recTxt = gs.reclaimed_bytes_24h > 0 ? ` · 累计净增 ${fmtBytes(gs.reclaimed_bytes_24h)}` : "";
    const warmTxt = gs.kiri_warmup_active ? " · Kiri预热避让中" : "";
    const lastTxt = gs.last_event ? ` · 最近: ${gs.last_event.level} ${fmtTime(gs.last_event.ts)}` : "";
    $("g21Stats").textContent = `24h 弹性护航 ${gs.count_24h || 0} 次${recTxt}${warmTxt}${lastTxt}`;

    const blockersEl = $("g21BlockersRow");
    const blockers = g.hard_blockers || [];
    if (!blockers.length) {
      blockersEl.classList.add("hidden");
      blockersEl.innerHTML = "";
    } else {
      blockersEl.classList.remove("hidden");
      blockersEl.innerHTML = blockers
        .map(
          (b) =>
            `<span class="blocker-chip" title="${escHtml(b.advice)}"><strong>${escHtml(b.name)}</strong><span class="mono">${escHtml(b.metric)}</span><span>${escHtml(b.advice)}</span></span>`
        )
        .join("");
    }
  }

  function renderTreemapAndCategories(snap) {
    state.categoryColorMap = {};
    for (const c of snap.categories) {
      state.categoryColorMap[c.id] = c.color;
    }

    const container = $("treemapContainer");
    const w = container.clientWidth || 700;
    const h = container.clientHeight || 310;
    const metric = state.treemapMetric;

    // 选取前 26 个应用组 + 内核池 + 隐藏内存（仅独占物理模式展示系统隐藏块）
    let items = snap.app_groups
      .map((g) => ({
        id: g.group_key,
        name: g.name,
        category: g.category,
        categoryLabel: g.category_label,
        color: state.categoryColorMap[g.category] || "#64748b",
        value: metric === "delta_5m_bytes" ? Math.max(0, g.delta_5m_bytes) : Math.max(0, g[metric] || 0),
        private_ws_bytes: g.private_ws_bytes,
        commit_bytes: g.commit_bytes,
        commit_gap_bytes: g.commit_gap_bytes,
        delta_5m_bytes: g.delta_5m_bytes,
        count: g.count,
        isSystemBlock: false,
      }))
      .filter((x) => x.value > 0)
      .sort((a, b) => b.value - a.value)
      .slice(0, 26);

    if (metric === "private_ws_bytes") {
      const r = snap.reconciliation;
      if (r.kernel_nonpaged_bytes > 50 * MB) {
        items.push({
          id: "__kernel_nonpaged",
          name: "内核非分页池",
          category: null,
          categoryLabel: "Windows 内核",
          color: "#D45252",
          value: r.kernel_nonpaged_bytes,
          private_ws_bytes: r.kernel_nonpaged_bytes,
          commit_bytes: r.kernel_nonpaged_bytes,
          commit_gap_bytes: 0,
          delta_5m_bytes: 0,
          count: 1,
          isSystemBlock: true,
        });
      }
      if (r.kernel_paged_bytes > 50 * MB) {
        items.push({
          id: "__kernel_paged",
          name: "内核分页池",
          category: null,
          categoryLabel: "Windows 内核",
          color: "#D97538",
          value: r.kernel_paged_bytes,
          private_ws_bytes: r.kernel_paged_bytes,
          commit_bytes: r.kernel_paged_bytes,
          commit_gap_bytes: 0,
          delta_5m_bytes: 0,
          count: 1,
          isSystemBlock: true,
        });
      }
      if (r.hidden_shared_driver_bytes > 100 * MB) {
        items.push({
          id: "__hidden_shared",
          name: "共享页/驱动锁定/页表",
          category: null,
          categoryLabel: "系统非独占内存",
          color: "#8B63C7",
          value: r.hidden_shared_driver_bytes,
          private_ws_bytes: r.hidden_shared_driver_bytes,
          commit_bytes: 0,
          commit_gap_bytes: 0,
          delta_5m_bytes: 0,
          count: 1,
          isSystemBlock: true,
        });
      }
    }

    container.innerHTML = "";
    if (!items.length) {
      container.innerHTML = `<div class="ai-empty" style="padding:24px;">当前时间窗内暂无显著正增长进程（持续运行 15 秒以上将自动捕捉 5m 净增量）。</div>`;
    } else {
      const rects = layoutTreemap(items, 0, 0, w, h);
      for (const rc of rects) {
        if (rc.w < 2 || rc.h < 2) continue;
        const tile = document.createElement("div");
        const dark = isDarkHex(rc.color);
        const isSel =
          (!rc.isSystemBlock && state.groupFilter === rc.id) ||
          (state.categoryFilter !== "all" && rc.category === state.categoryFilter && !state.groupFilter);
        tile.className = `tm-tile${dark ? " is-light" : ""}${isSel ? " is-selected" : ""}`;
        tile.style.left = `${rc.x.toFixed(1)}px`;
        tile.style.top = `${rc.y.toFixed(1)}px`;
        tile.style.width = `${rc.w.toFixed(1)}px`;
        tile.style.height = `${rc.h.toFixed(1)}px`;
        tile.style.backgroundColor = rc.color;

        const valStr = metric === "delta_5m_bytes" ? fmtDelta(rc.value) : fmtBytes(rc.value);
        if (rc.w >= 68 && rc.h >= 38) {
          tile.innerHTML = `<div class="tm-name">${escHtml(rc.name)}</div><div class="tm-sub mono">${valStr}${rc.count > 1 ? ` · ${rc.count}` : ""}</div>`;
        } else if (rc.w >= 46 && rc.h >= 22) {
          tile.innerHTML = `<div class="tm-name">${escHtml(rc.name)}</div>`;
        }

        tile.addEventListener("mousemove", (e) => {
          showTooltip(
            e,
            `<strong>${escHtml(rc.name)}</strong> <span class="muted">[${escHtml(rc.categoryLabel)}]</span>` +
              `<div class="mono" style="margin-top:4px;">独占物理: ${fmtBytes(rc.private_ws_bytes)}</div>` +
              `<div class="mono">Commit 提交: ${fmtBytes(rc.commit_bytes)}</div>` +
              (rc.commit_gap_bytes >= 100 * MB ? `<div class="mono" style="color:#fbbf24;">提交膨胀差: +${fmtBytes(rc.commit_gap_bytes)}</div>` : "") +
              (!rc.isSystemBlock ? `<div class="mono">5m 增量: ${fmtDelta(rc.delta_5m_bytes)} · 实例: ${rc.count}</div>` : "")
          );
        });
        tile.addEventListener("mouseleave", hideTooltip);
        if (!rc.isSystemBlock) {
          tile.addEventListener("click", () => {
            state.groupFilter = state.groupFilter === rc.id ? "" : rc.id;
            state.categoryFilter = "all";
            syncFilterControls();
            renderTreemapAndCategories(state.snapshot);
            renderProcessTable(state.snapshot);
          });
        }
        container.appendChild(tile);
      }
    }

    // 7 大用途分类横条
    const catBox = $("categoryBars");
    const maxCatVal = Math.max(
      1,
      ...snap.categories.map((c) => (metric === "commit_bytes" ? c.commit_bytes : c.private_ws_bytes))
    );
    catBox.innerHTML = "";
    for (const c of snap.categories) {
      const val = metric === "commit_bytes" ? c.commit_bytes : c.private_ws_bytes;
      const pct = Math.min(100, (val / maxCatVal) * 100);
      const row = document.createElement("div");
      row.className = `cat-row${state.categoryFilter === c.id ? " is-active" : ""}${val === 0 ? " is-zero" : ""}`;
      row.innerHTML = `
        <span class="cat-dot" style="background:${c.color}"></span>
        <div class="cat-mid">
          <div class="cat-top-line">
            <span class="cat-name">${escHtml(c.label)}</span>
            <span class="cat-procs mono">${c.process_count} 进程</span>
          </div>
          <div class="cat-track"><div class="cat-fill" style="width:${pct.toFixed(1)}%;background:${c.color}"></div></div>
        </div>
        <span class="cat-num mono">${fmtBytes(val)}</span>
      `;
      row.addEventListener("click", () => toggleCategoryFilter(c.id));
      catBox.appendChild(row);
    }

    // 更新筛选下拉选项（仅首次）
    const catSel = $("categoryFilter");
    if (catSel.options.length <= 1) {
      for (const c of snap.categories) {
        const opt = document.createElement("option");
        opt.value = c.id;
        opt.textContent = c.label;
        catSel.appendChild(opt);
      }
    }
  }

  function toggleCategoryFilter(catId) {
    state.groupFilter = "";
    state.categoryFilter = state.categoryFilter === catId ? "all" : catId;
    syncFilterControls();
    if (state.snapshot) {
      renderTreemapAndCategories(state.snapshot);
      renderProcessTable(state.snapshot);
    }
  }

  function syncFilterControls() {
    $("categoryFilter").value = state.categoryFilter;
    const active = state.categoryFilter !== "all" || Boolean(state.groupFilter) || Boolean(state.searchText) || state.onlyGrowing;
    $("btnClearFilter").classList.toggle("hidden", !active);
    if (state.groupFilter) {
      $("treemapFilterHint").textContent = `已锁定应用：${state.groupFilter}（再次点击取消）`;
    } else if (state.categoryFilter !== "all") {
      const cat = state.snapshot?.categories.find((c) => c.id === state.categoryFilter);
      $("treemapFilterHint").textContent = `已筛选用途：${cat ? cat.label : state.categoryFilter}`;
    } else {
      $("treemapFilterHint").textContent = "点击任意区块筛选下方进程明细";
    }
  }

  function renderInspectPanel(snap) {
    const r = snap.reconciliation;
    const items = [
      { label: "所有进程独占 WS 合计", val: fmtBytes(r.process_private_ws_sum_bytes) },
      { label: "共享页 / 驱动锁定 / 页表", val: fmtBytes(r.hidden_shared_driver_bytes) },
      { label: "内核非分页池 / 分页池", val: `${fmtBytes(r.kernel_nonpaged_bytes)} / ${fmtBytes(r.kernel_paged_bytes)}` },
      { label: "内存压缩进程 (Compression)", val: fmtBytes(r.memory_compression_bytes) },
      { label: "Standby 备用文件缓存", val: fmtBytes(r.standby_bytes) },
      { label: "完全空闲 (Zero/Free) / Modified", val: `${fmtBytes(r.true_free_bytes)} / ${fmtBytes(r.modified_bytes)}` },
    ];
    $("reconcileGrid").innerHTML = items
      .map(
        (it) => `<div class="rec-box"><span class="rec-label">${escHtml(it.label)}</span><span class="rec-val mono">${escHtml(it.val)}</span></div>`
      )
      .join("");

    // Commit 膨胀黑洞
    const gaps = snap.top_commit_gaps || [];
    const gapsEl = $("commitGapsList");
    if (!gaps.length) {
      gapsEl.innerHTML = `<div class="muted" style="font-size:12px;">当前无显著虚拟提交膨胀项（阈值 &gt; 512 MB）。</div>`;
    } else {
      gapsEl.innerHTML = gaps
        .slice(0, 4)
        .map(
          (g) =>
            `<div class="mini-row">
              <span><strong>${escHtml(g.name)}</strong> <span class="muted">[${escHtml(g.category_label)}]</span></span>
              <span class="mono">WS ${fmtBytes(g.private_ws_bytes)} / Commit ${fmtBytes(g.commit_bytes)} <strong style="color:#fbbf24;">(+${fmtBytes(g.commit_gap_bytes)})</strong></span>
            </div>`
        )
        .join("");
    }

    // WSL2 内部透视
    const wsl = snap.wsl || {};
    const wslEl = $("wslBody");
    if (!wsl.running) {
      $("wslMetaHint").textContent = "未运行";
      wslEl.innerHTML = `<div class="muted">当前未检测到 vmmemWSL 进程。</div>`;
    } else if (!wsl.available) {
      $("wslMetaHint").textContent = `宿主机 ${fmtBytes(r.vmmem_private_ws_bytes)}`;
      wslEl.innerHTML = `<div class="muted">检测到 vmmemWSL 正在运行，正在后台异步探测 Linux /proc/meminfo...</div>`;
    } else {
      const linuxCache = (wsl.buffers_bytes || 0) + (wsl.cached_bytes || 0);
      $("wslMetaHint").textContent = `宿主机 vmmemWSL ${fmtBytes(r.vmmem_private_ws_bytes)} · 更新 ${fmtTime(wsl.updated_at)}`;
      const procsHtml = (wsl.top_processes || [])
        .slice(0, 4)
        .map(
          (p) => `<div class="mini-row"><span>${escHtml(p.name)} <span class="muted mono">PID ${p.pid}</span></span><span class="mono">${fmtBytes(p.rss_bytes)}</span></div>`
        )
        .join("");
      wslEl.innerHTML = `
        <div class="wsl-kv">
          <div class="wsl-cell"><span>Linux 匿名进程</span><strong class="mono">${fmtBytes(wsl.anon_pages_bytes)}</strong></div>
          <div class="wsl-cell"><span>Buffers + Cached</span><strong class="mono">${fmtBytes(linuxCache)}</strong></div>
          <div class="wsl-cell"><span>Linux 可用 / 总限额</span><strong class="mono">${fmtBytes(wsl.mem_available_bytes)} / ${fmtBytes(wsl.mem_total_bytes)}</strong></div>
        </div>
        ${procsHtml || '<div class="muted">无显著高内存 Linux 进程</div>'}
      `;
    }
  }

  function renderProcessTable(snap) {
    let groups = snap.app_groups.slice();
    if (state.groupFilter) {
      groups = groups.filter((g) => g.group_key === state.groupFilter);
    } else if (state.categoryFilter !== "all") {
      groups = groups.filter((g) => g.category === state.categoryFilter);
    }
    if (state.onlyGrowing) {
      groups = groups.filter((g) => g.delta_5m_bytes >= 10 * MB);
    }
    if (state.searchText) {
      const q = state.searchText.toLowerCase();
      groups = groups.filter(
        (g) => g.name.toLowerCase().includes(q) || (g.sample_exe_path || "").toLowerCase().includes(q)
      );
    }

    const sortKey = state.sortBy;
    groups.sort((a, b) => (b[sortKey] || 0) - (a[sortKey] || 0));

    const visible = groups.slice(0, 80);
    $("tableCountHint").textContent = `显示 ${visible.length} / ${groups.length} 个应用组（共 ${snap.system.process_count} 进程）`;

    const tbody = $("procTableBody");
    tbody.innerHTML = "";

    for (const g of visible) {
      const isExpanded = state.expandedGroups.has(g.group_key);
      const catColor = state.categoryColorMap[g.category] || "#64748b";
      const deltaCls =
        g.delta_5m_bytes >= 300 * MB
          ? "delta-high"
          : g.delta_5m_bytes >= 20 * MB
          ? "delta-pos"
          : g.delta_5m_bytes <= -20 * MB
          ? "delta-neg"
          : "muted";

      const tr = document.createElement("tr");
      tr.className = "proc-row";
      tr.innerHTML = `
        <td>
          <div class="proc-name-cell" title="${escHtml(g.sample_exe_path || g.name)}">
            <span class="expand-caret">${isExpanded ? "▼" : "▶"}</span>
            <span class="proc-name-text">${escHtml(g.name)}</span>
            ${g.protected ? '<span class="lock-tag">保护</span>' : ""}
          </div>
        </td>
        <td><span class="cat-badge"><i style="background:${catColor}"></i>${escHtml(g.category_label)}</span></td>
        <td class="col-num">${g.count}</td>
        <td class="col-num"><strong>${fmtBytes(g.private_ws_bytes)}</strong></td>
        <td class="col-num">${fmtBytes(g.commit_bytes)}</td>
        <td class="col-num ${g.commit_gap_bytes >= 2 * GB ? "delta-high" : g.commit_gap_bytes >= 512 * MB ? "delta-pos" : "muted"}">${g.commit_gap_bytes >= 10 * MB ? "+" + fmtBytes(g.commit_gap_bytes) : "-"}</td>
        <td class="col-num ${deltaCls}">${fmtDelta(g.delta_5m_bytes)}</td>
        <td class="col-num">${g.handles.toLocaleString()}</td>
        <td class="col-act">
          <button class="act-btn" data-trim-group="${escHtml(g.group_key)}" ${g.protected ? "disabled" : ""} title="无损瘦身该应用所有进程工作集">瘦身</button>
        </td>
      `;
      tr.addEventListener("click", (e) => {
        if (e.target.closest("button")) return;
        if (state.expandedGroups.has(g.group_key)) state.expandedGroups.delete(g.group_key);
        else state.expandedGroups.add(g.group_key);
        renderProcessTable(state.snapshot);
      });
      tbody.appendChild(tr);

      const trimBtn = tr.querySelector("[data-trim-group]");
      if (trimBtn && !g.protected) {
        trimBtn.addEventListener("click", async (e) => {
          e.stopPropagation();
          const res = await apiPost("/api/action/trim-group", { group_key: g.group_key });
          toast(res.message || "已完成瘦身", res.ok ? "ok" : "err");
          await refreshSnapshot(true);
        });
      }

      if (isExpanded) {
        for (const ch of g.children) {
          const ctr = document.createElement("tr");
          ctr.className = "child-row";
          ctr.innerHTML = `
            <td colspan="2" style="padding-left:30px;">
              <div class="mono">PID ${ch.pid} <span class="muted">PPID ${ch.ppid} · ${ch.threads} 线程</span></div>
              ${ch.exe_path ? `<div class="child-path" title="${escHtml(ch.exe_path)}">${escHtml(ch.exe_path)}</div>` : ""}
            </td>
            <td class="col-num muted">1</td>
            <td class="col-num">${fmtBytes(ch.private_ws_bytes)}</td>
            <td class="col-num">${fmtBytes(ch.commit_bytes)}</td>
            <td class="col-num muted">${fmtBytes(Math.max(0, ch.commit_bytes - ch.private_ws_bytes))}</td>
            <td class="col-num muted">-</td>
            <td class="col-num">${ch.handles}</td>
            <td class="col-act">
              <button class="act-btn" data-trim-pid="${ch.pid}" ${ch.protected ? "disabled" : ""}>瘦身</button>
              <button class="act-btn is-kill" data-kill-pid="${ch.pid}" data-kill-name="${escHtml(g.name)}" ${ch.protected ? "disabled" : ""}>结束</button>
            </td>
          `;
          tbody.appendChild(ctr);

          const btnTrimPid = ctr.querySelector("[data-trim-pid]");
          if (btnTrimPid && !ch.protected) {
            btnTrimPid.addEventListener("click", async () => {
              const res = await apiPost("/api/action/trim-pid", { pid: ch.pid });
              toast(res.message || "操作完成", res.ok ? "ok" : "err");
              await refreshSnapshot(true);
            });
          }
          const btnKill = ctr.querySelector("[data-kill-pid]");
          if (btnKill && !ch.protected) {
            btnKill.addEventListener("click", () => {
              openConfirm(
                "确认结束进程",
                `确定要结束进程 ${g.name} (PID ${ch.pid}，独占 ${fmtBytes(ch.private_ws_bytes)}) 吗？未保存的数据可能会丢失。`,
                async () => {
                  const res = await apiPost("/api/action/terminate-pid", { pid: ch.pid, name: g.name });
                  toast(res.message || "已执行", res.ok ? "ok" : "err");
                  await refreshSnapshot(true);
                }
              );
            });
          }
        }
      }
    }
  }

  // ---- 实时多线趋势 Canvas 绘制 ----
  function renderTrendChart() {
    const canvas = $("trendCanvas");
    const wrap = canvas.parentElement;
    const dpr = window.devicePixelRatio || 1;
    const w = wrap.clientWidth || 600;
    const h = wrap.clientHeight || 248;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);

    const pts = state.history || [];
    if (pts.length < 2) {
      ctx.fillStyle = "#6e7d91";
      ctx.font = '12px "Segoe UI", sans-serif';
      ctx.fillText("采样点积累中（每 3 秒自动写入 SQLite）...", 16, h / 2);
      return;
    }

    const first = pts[0];
    const last = pts[pts.length - 1];
    const deltaPhys = last.used_phys - first.used_phys;
    const spanMin = Math.max(0.1, (last.ts - first.ts) / 60);
    $("trendDeltaHint").textContent = `窗口跨度 ${spanMin.toFixed(1)}m · 物理净变化 ${fmtDelta(deltaPhys)} · ${pts.length} 点`;

    const pad = { top: 14, right: 14, bottom: 26, left: 54 };
    const cw = w - pad.left - pad.right;
    const ch = h - pad.top - pad.bottom;

    const totalPhys = last.total_phys || 1;
    const maxVal = Math.max(
      totalPhys * 1.08,
      ...pts.map((p) => Math.max(p.used_phys, p.commit_total))
    ) * 1.05;

    const xOf = (i) => pad.left + (i / (pts.length - 1)) * cw;
    const yOf = (val) => pad.top + ch - (val / maxVal) * ch;

    // 水平网格线
    ctx.strokeStyle = "rgba(255,255,255,0.06)";
    ctx.lineWidth = 1;
    ctx.fillStyle = "#6e7d91";
    ctx.font = '11px "Cascadia Mono", Consolas, monospace';
    ctx.textAlign = "right";
    for (let g = 0; g <= 4; g += 1) {
      const val = (maxVal / 4) * g;
      const y = yOf(val);
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(w - pad.right, y);
      ctx.stroke();
      ctx.fillText(`${(val / GB).toFixed(0)}G`, pad.left - 8, y + 3.5);
    }

    // 物理总容量虚线
    const physY = yOf(totalPhys);
    ctx.save();
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = "#64748b";
    ctx.beginPath();
    ctx.moveTo(pad.left, physY);
    ctx.lineTo(w - pad.right, physY);
    ctx.stroke();
    ctx.restore();

    const series = [
      { key: "commit_total", color: "#F59E0B", width: 1.7 },
      { key: "used_phys", color: "#38BDF8", width: 2.0 },
      { key: "vmmem_bytes", color: "#2DD4BF", width: 1.5 },
      { key: "kernel_nonpaged", color: "#EF4444", width: 1.4 },
    ];

    for (const s of series) {
      ctx.strokeStyle = s.color;
      ctx.lineWidth = s.width;
      ctx.beginPath();
      pts.forEach((p, idx) => {
        const x = xOf(idx);
        const y = yOf(p[s.key] || 0);
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.stroke();
    }

    // 时间刻度（左右贴边对齐防边缘裁切）
    ctx.fillStyle = "#6e7d91";
    const midIdx = Math.floor(pts.length / 2);
    ctx.textAlign = "left";
    ctx.fillText(fmtTime(pts[0].ts), pad.left, h - 8);
    ctx.textAlign = "center";
    ctx.fillText(fmtTime(pts[midIdx].ts), xOf(midIdx), h - 8);
    ctx.textAlign = "right";
    ctx.fillText(fmtTime(pts[pts.length - 1].ts), w - pad.right, h - 8);

    canvas._chartMeta = { pts, pad, cw, ch, xOf };
  }

  function setupChartHover() {
    const canvas = $("trendCanvas");
    const tip = $("chartTooltip");
    canvas.addEventListener("mousemove", (e) => {
      const meta = canvas._chartMeta;
      if (!meta || meta.pts.length < 2) return;
      const rect = canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const ratio = Math.max(0, Math.min(1, (mx - meta.pad.left) / meta.cw));
      const idx = Math.round(ratio * (meta.pts.length - 1));
      const p = meta.pts[idx];
      if (!p) return;
      tip.innerHTML =
        `<div class="mono muted">${fmtTime(p.ts)}</div>` +
        `<div class="mono" style="color:#38BDF8">物理已用: ${fmtBytes(p.used_phys)} (${p.mem_pct.toFixed(1)}%)</div>` +
        `<div class="mono" style="color:#F59E0B">Commit: ${fmtBytes(p.commit_total)} (${p.commit_pct.toFixed(1)}%)</div>` +
        `<div class="mono" style="color:#2DD4BF">WSL vmmem: ${fmtBytes(p.vmmem_bytes)}</div>` +
        `<div class="mono" style="color:#EF4444">内核非分页池: ${fmtBytes(p.kernel_nonpaged)}</div>`;
      tip.classList.remove("hidden");
      const left = Math.min(rect.width - tip.offsetWidth - 10, Math.max(10, mx + 12));
      tip.style.left = `${left}px`;
      tip.style.top = "10px";
    });
    canvas.addEventListener("mouseleave", () => tip.classList.add("hidden"));
  }

  // ---- AI 报告与智能清理方案渲染 ----
  function renderAiPanel(aiStatus, reports) {
    if (aiStatus) {
      const eff = aiStatus.reasoning_effort || "";
      $("aiModelBadge").textContent = aiStatus.configured
        ? `${aiStatus.model || "已配置"}`
        : `${aiStatus.model || "未配置"} (待填Key)`;
      $("quickEffortSelect").value = eff;
      $("chkAutoAi").checked = Boolean(aiStatus.auto_ai_enabled);
      $("chkScheduledPatrol").checked = Boolean(aiStatus.scheduled_patrol_enabled);
      $("chkAutoCleanup").checked = Boolean(aiStatus.auto_cleanup_enabled);
      const pMin = String(aiStatus.patrol_interval_min || 15);
      const pSel = $("quickPatrolMin");
      if (!Array.from(pSel.options).some((o) => o.value === pMin)) {
        const opt = document.createElement("option");
        opt.value = pMin;
        opt.textContent = `每 ${pMin}m`;
        pSel.appendChild(opt);
      }
      pSel.value = pMin;

      $("btnDiagnoseNow").disabled = Boolean(aiStatus.in_flight);
      $("btnAiAsk").disabled = Boolean(aiStatus.in_flight);

      if (aiStatus.in_flight) {
        $("aiStatusText").textContent = "正在将实时内存账本发送至外部模型生成中文方案...";
      } else if (aiStatus.last_error) {
        $("aiStatusText").textContent = `上次调用异常：${aiStatus.last_error.slice(0, 65)}`;
      } else if (!aiStatus.configured) {
        $("aiStatusText").textContent = "请先在「API 配置」填入外部模型接口";
      } else if (aiStatus.scheduled_patrol_enabled) {
        const nextSec = aiStatus.next_patrol_in_sec || 0;
        const mm = Math.floor(nextSec / 60);
        const ss = nextSec % 60;
        $("aiStatusText").textContent =
          `定期巡检已开（下次 ${mm}m${String(ss).padStart(2, "0")}s）` +
          (aiStatus.auto_cleanup_enabled ? " · 方案免批自动执行" : " · 仅出方案需手动点执行");
      } else {
        $("aiStatusText").textContent = aiStatus.auto_ai_enabled
          ? (aiStatus.auto_cleanup_enabled ? "异常哨兵已开 · 方案免批自动执行" : "异常哨兵已开 · 仅出方案")
          : "就绪 · 可手动体检或开启定期巡检";
      }

      $("aiCooldownText").textContent =
        aiStatus.cooldown_remaining_sec > 0 ? `冷却 ${aiStatus.cooldown_remaining_sec}s` : "";
    }

    if (Array.isArray(reports)) {
      state.reports = reports;
      const sel = $("aiHistorySelect");
      if (!reports.length) {
        sel.innerHTML = `<option value="">暂无历史诊断</option>`;
        return;
      }
      if (!state.selectedReportId || !reports.some((r) => r.id === state.selectedReportId)) {
        state.selectedReportId = reports[0].id;
      }
      const triggerMap = { auto: "异常触发", scheduled: "定期巡检", manual: "手动诊断" };
      sel.innerHTML = reports
        .map(
          (r) =>
            `<option value="${r.id}" ${r.id === state.selectedReportId ? "selected" : ""}>[${fmtTime(r.ts)}] ${triggerMap[r.trigger_type] || "诊断"} · ${escHtml(r.summary.slice(0, 34))}</option>`
        )
        .join("");

      const active = reports.find((r) => r.id === state.selectedReportId) || reports[0];
      if (active) {
        const sevLabel = { normal: "正常", warning: "需关注", critical: "高危异常" }[active.severity] || "诊断";
        const plan = active.plan || { plan_title: "", actions: [] };
        const actions = Array.isArray(plan.actions) ? plan.actions : [];
        const safeCount = actions.filter((a) => a.risk === "safe" && !a.requires_admin).length;

        const execs = Array.isArray(active.executions) ? active.executions : [];
        const hasExecuted = execs.length > 0;

        let planHtml = "";
        if (actions.length) {
          const rowsHtml = actions
            .map((act) => {
              const isSafe = act.risk === "safe";
              const targetTxt = act.args?.group_key
                ? ` · ${act.args.group_key}`
                : act.args?.min_mb
                ? ` (>${act.args.min_mb}MB)`
                : "";
              const expTxt = act.expected_reclaim_mb ? `预计回收 ~${act.expected_reclaim_mb} MB` : "";
              const btnHtml = isSafe
                ? `<button type="button" class="btn btn-outline btn-xs" data-exec-report="${active.id}" data-exec-idx="${act.index}" ${act.requires_admin ? "disabled title='需管理员权限'" : ""}>${act.requires_admin ? "需管理员" : (hasExecuted ? "重跑" : "执行")}</button>`
                : `<button type="button" class="btn btn-ghost btn-xs" data-locate-group="${escHtml(act.args?.group_key || "")}">定位进程</button>`;
              return `
                <div class="plan-action-row">
                  <div class="plan-action-main">
                    <div class="plan-action-top">
                      <span class="risk-tag ${isSafe ? "is-safe" : "is-manual"}">${isSafe ? "无损安全" : "人工确认"}</span>
                      <span>${escHtml(act.label || act.tool)}${escHtml(targetTxt)}</span>
                      ${expTxt ? `<span class="mono muted">${escHtml(expTxt)}</span>` : ""}
                    </div>
                    <div class="plan-action-reason">${escHtml(act.reason || "")}</div>
                  </div>
                  ${btnHtml}
                </div>
              `;
            })
            .join("");

          planHtml = `
            <div class="plan-card">
              <div class="plan-head">
                <span class="plan-title">智能清理方案：${escHtml(plan.plan_title || "模型推荐动作")}</span>
                ${safeCount > 0 ? `<button type="button" class="btn ${hasExecuted ? "btn-outline" : "btn-primary"} btn-xs" data-exec-all="${active.id}">${hasExecuted ? `再次执行全部无损 (${safeCount})` : `一键执行全部无损 (${safeCount})`}</button>` : ""}
              </div>
              ${rowsHtml}
            </div>
          `;
        }
        const execHtml = execs
          .slice()
          .reverse()
          .map(
            (ex) => `
              <div class="exec-log">
                <div class="exec-log-head">[${fmtTime(ex.executed_at)}] ${escHtml(ex.summary || "已执行清理")}</div>
                ${(ex.steps || [])
                  .map((st) => `<div class="exec-step">• ${escHtml(st.label || st.tool)}: ${escHtml(st.message || "")}</div>`)
                  .join("")}
              </div>
            `
          )
          .join("");

        $("aiReportBody").innerHTML = `
          <div class="ai-report-meta">
            <span class="sev-badge is-${escHtml(active.severity)}">${sevLabel}</span>
            <span class="mono">${fmtTime(active.ts)}</span>
            <span class="mono">${escHtml(active.model)}</span>
            <span>${triggerMap[active.trigger_type] || "诊断"}</span>
            ${active.latency_ms ? `<span class="mono">${active.latency_ms} ms</span>` : ""}
          </div>
          ${active.question ? `<div class="muted" style="margin-bottom:6px;">请求：${escHtml(active.question)}</div>` : ""}
          ${execHtml}
          ${planHtml}
          ${renderMarkdown(active.analysis_md)}
        `;

        // 绑定方案执行按钮事件
        const btnAll = $("aiReportBody").querySelector("[data-exec-all]");
        if (btnAll) {
          btnAll.addEventListener("click", () => executeAiPlan(active.id, null, btnAll));
        }
        $("aiReportBody").querySelectorAll("[data-exec-idx]").forEach((btn) => {
          btn.addEventListener("click", () =>
            executeAiPlan(active.id, parseInt(btn.dataset.execIdx, 10), btn)
          );
        });
        $("aiReportBody").querySelectorAll("[data-locate-group]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const gk = btn.dataset.locateGroup;
            if (!gk) return;
            state.groupFilter = gk;
            state.categoryFilter = "all";
            state.expandedGroups.add(gk);
            syncFilterControls();
            if (state.snapshot) {
              renderTreemapAndCategories(state.snapshot);
              renderProcessTable(state.snapshot);
            }
            document.querySelector(".table-panel")?.scrollIntoView({ behavior: "smooth", block: "start" });
            toast(`已定位到 ${gk}，可展开手动确认处理`, "ok");
          });
        });
      }
    }
  }

  async function executeAiPlan(reportId, actionIndex, btnEl) {
    if (btnEl) btnEl.disabled = true;
    try {
      const payload = { report_id: reportId };
      if (actionIndex !== null && actionIndex !== undefined) payload.action_index = actionIndex;
      const res = await apiPost("/api/ai/execute-plan", payload);
      toast(res.summary || res.error || "执行完成", res.ok ? "ok" : "err");
      await Promise.all([refreshSnapshot(true), refreshAiReports()]);
    } catch (err) {
      toast(`执行清理失败: ${err.message}`, "err");
    } finally {
      if (btnEl) btnEl.disabled = false;
    }
  }

  async function runAiDiagnose(question = "", autoExecuteSafe = false) {
    if (!state.config?.has_api_key && !isKeylessLocalUrl(state.config?.api_base_url)) {
      toast("请先配置 API Key（如 Magpie gateway key）", "err");
      openConfigModal();
      return;
    }
    $("btnDiagnoseNow").disabled = true;
    $("btnAiAsk").disabled = true;
    $("aiStatusText").textContent = autoExecuteSafe
      ? "正在调用外部模型中文诊断并自动执行无损清理..."
      : "正在调用外部模型深度诊断并生成中文清理方案...";
    try {
      const res = await apiPost("/api/ai/diagnose", {
        question,
        auto_execute_safe: Boolean(autoExecuteSafe),
      });
      if (res.report) {
        state.selectedReportId = res.report.id;
      }
      await Promise.all([refreshSnapshot(true), refreshAiReports()]);
      if (res.ok) {
        const autoSum = res.auto_execution?.summary;
        toast(autoSum || "AI 中文诊断与方案已生成", "ok");
      } else {
        toast(res.error || "外部 API 请求失败", "err");
      }
    } catch (err) {
      toast(`诊断请求异常: ${err.message}`, "err");
    } finally {
      $("btnDiagnoseNow").disabled = false;
      $("btnAiAsk").disabled = false;
    }
  }

  // ---- 悬浮 Tooltip ----
  function showTooltip(e, html) {
    const tip = $("treemapTooltip");
    tip.innerHTML = html;
    tip.classList.remove("hidden");
    const pad = 14;
    let x = e.clientX + pad;
    let y = e.clientY + pad;
    if (x + tip.offsetWidth > window.innerWidth - 10) x = e.clientX - tip.offsetWidth - pad;
    if (y + tip.offsetHeight > window.innerHeight - 10) y = e.clientY - tip.offsetHeight - pad;
    tip.style.left = `${Math.max(8, x)}px`;
    tip.style.top = `${Math.max(8, y)}px`;
  }

  function hideTooltip() {
    $("treemapTooltip").classList.add("hidden");
  }

  // ---- 配置弹窗 ----
  async function openConfigModal() {
    const cfg = await apiGet("/api/config");
    state.config = cfg;
    state.clearKeyPending = false;
    $("cfgProvider").value = cfg.api_provider || "openai_compatible";
    $("cfgBaseUrl").value = cfg.api_base_url || "";
    $("cfgModel").value = cfg.api_model || "";
    $("cfgEffort").value = cfg.api_reasoning_effort ?? "";
    $("cfgApiKey").value = "";
    $("cfgKeyHint").textContent = cfg.has_api_key
      ? `(当前已保存: ${cfg.api_key_masked}${cfg.api_key_source === "env" ? " · 来自环境变量" : ""})`
      : "(尚未配置)";
    $("cfgRamPct").value = cfg.alert_ram_pct;
    $("cfgCommitPct").value = cfg.alert_commit_pct;
    $("cfgNonPagedMb").value = cfg.alert_nonpaged_mb;
    $("cfgGrowthMb").value = cfg.alert_growth_5m_mb;
    $("cfgCooldown").value = cfg.ai_cooldown_sec;
    $("cfgInterval").value = cfg.sample_interval_sec;
    $("cfgPatrolMin").value = cfg.patrol_interval_min ?? 15;
    $("cfgAutoCleanRam").value = cfg.auto_cleanup_min_ram_pct ?? 75;
    $("cfgAutoCleanCooldown").value = cfg.auto_cleanup_cooldown_sec ?? 600;
    $("cfgAutoAi").checked = Boolean(cfg.auto_ai_enabled);
    $("cfgScheduledPatrol").checked = Boolean(cfg.scheduled_patrol_enabled);
    $("cfgAutoCleanup").checked = Boolean(cfg.auto_cleanup_enabled);
    $("testResultBox").classList.add("hidden");
    $("modelPickerStatus").classList.add("hidden");
    $("modelPickerBox").classList.add("hidden");
    $("modelPickerFilter").value = "";
    $("configModal").classList.remove("hidden");
    if (cfg.has_api_key || isKeylessLocalUrl(cfg.api_base_url)) {
      fetchModelsFromGateway(true);
    }
  }

  function renderModelPicker(filterText = "") {
    const q = filterText.trim().toLowerCase();
    const current = normalizeModelInput($("cfgModel").value.trim());
    const groups = state.fetchedGroups.filter((m) => !q || m.toLowerCase().includes(q));
    const others = state.fetchedModels.filter((m) => !m.startsWith("group/") && (!q || m.toLowerCase().includes(q)));

    const grpEl = $("modelPickerGroups");
    grpEl.innerHTML = groups
      .map(
        (m) =>
          `<button type="button" class="model-chip${m === current ? " is-selected" : ""}" data-pick-model="${escHtml(m)}">${escHtml(m)}</button>`
      )
      .join("");

    const listEl = $("modelPickerList");
    if (!others.length && !groups.length) {
      listEl.innerHTML = `<div class="muted" style="font-size:11.5px;padding:4px;">无匹配模型</div>`;
    } else {
      listEl.innerHTML = others
        .map(
          (m) =>
            `<button type="button" class="model-opt-btn${m === current ? " is-selected" : ""}" data-pick-model="${escHtml(m)}">${escHtml(m)}</button>`
        )
        .join("");
    }

    $("modelPickerBox").querySelectorAll("[data-pick-model]").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("cfgModel").value = btn.dataset.pickModel;
        renderModelPicker($("modelPickerFilter").value);
      });
    });
  }

  async function fetchModelsFromGateway(silent = false) {
    const statusBox = $("modelPickerStatus");
    if (!silent) {
      statusBox.className = "model-picker-status";
      statusBox.textContent = "正在从网关拉取 /v1/models 列表...";
      statusBox.classList.remove("hidden");
    }
    $("btnFetchModels").disabled = true;
    try {
      const res = await apiPost("/api/ai/models", {
        api_base_url: $("cfgBaseUrl").value.trim(),
        api_key: $("cfgApiKey").value.trim(),
      });
      if (res.ok && Array.isArray(res.models) && res.models.length) {
        state.fetchedModels = res.models;
        state.fetchedGroups = Array.isArray(res.groups) && res.groups.length
          ? res.groups
          : res.models.filter((m) => m.startsWith("group/"));
        statusBox.className = "model-picker-status is-ok";
        statusBox.textContent = `已从网关拉取 ${res.models.length} 个模型（含 ${state.fetchedGroups.length} 个路由组），点击下方名称即可选用：`;
        statusBox.classList.remove("hidden");
        renderModelPicker($("modelPickerFilter").value);
        $("modelPickerBox").classList.remove("hidden");
      } else if (!silent) {
        statusBox.className = "model-picker-status is-err";
        statusBox.textContent = `拉取模型失败：${res.error || "列表为空"}`;
        statusBox.classList.remove("hidden");
      }
    } catch (err) {
      if (!silent) {
        statusBox.className = "model-picker-status is-err";
        statusBox.textContent = `拉取异常：${err.message}`;
        statusBox.classList.remove("hidden");
      }
    } finally {
      $("btnFetchModels").disabled = false;
    }
  }

  function closeConfigModal() {
    $("configModal").classList.add("hidden");
  }

  function openConfirm(title, message, onOk) {
    $("confirmTitle").textContent = title;
    $("confirmMessage").textContent = message;
    state.pendingConfirm = onOk;
    $("confirmModal").classList.remove("hidden");
  }

  function closeConfirm() {
    $("confirmModal").classList.add("hidden");
    state.pendingConfirm = null;
  }

  // ---- 数据刷新循环 ----
  async function refreshSnapshot(fresh = false) {
    const snap = await apiGet(fresh ? "/api/snapshot?fresh=1" : "/api/snapshot");
    state.snapshot = snap;
    renderTopbar(snap);
    renderLedger(snap);
    renderTreemapAndCategories(snap);
    renderInspectPanel(snap);
    renderProcessTable(snap);
    renderAiPanel(snap.ai_status, null);
  }

  async function refreshHistory() {
    const data = await apiGet(`/api/history?minutes=${state.historyMinutes}`);
    state.history = data.points || [];
    renderTrendChart();
  }

  async function refreshAiReports() {
    const data = await apiGet("/api/ai/reports?limit=20");
    renderAiPanel(data.status, data.reports || []);
  }

  async function tick() {
    if (state.paused) return;
    try {
      await refreshSnapshot(false);
      state.historyTick += 1;
      if (state.historyTick % 2 === 0) {
        await refreshHistory();
      }
      if (state.historyTick % 3 === 0) {
        await refreshAiReports();
      }
    } catch (err) {
      $("liveBadgeText").textContent = "连接断开";
    }
  }

  function schedulePoll() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    const ms = Math.max(2000, (state.config?.sample_interval_sec || 3) * 1000);
    state.pollTimer = setInterval(tick, ms);
  }

  function bindEvents() {
    $("btnPause").addEventListener("click", () => {
      state.paused = !state.paused;
      $("btnPause").textContent = state.paused ? "恢复" : "暂停";
      if (state.snapshot) renderTopbar(state.snapshot);
      if (!state.paused) tick();
    });

    $("btnTrimAll").addEventListener("click", async () => {
      $("btnTrimAll").disabled = true;
      try {
        const res = await apiPost("/api/action/trim-all", { min_mb: 30 });
        toast(res.message || "安全瘦身完成", res.ok ? "ok" : "err");
        await refreshSnapshot(true);
      } finally {
        $("btnTrimAll").disabled = false;
      }
    });

    $("btnPurgeStandby").addEventListener("click", async () => {
      const res = await apiPost("/api/action/purge-standby", {});
      toast(res.message || "操作完成", res.ok ? "ok" : "err");
      if (res.ok) await refreshSnapshot(true);
    });

    $("btnDropWslCache").addEventListener("click", async () => {
      $("btnDropWslCache").disabled = true;
      try {
        const res = await apiPost("/api/action/drop-wsl-cache", {});
        toast(res.message || "WSL 缓存回收完成", res.ok ? "ok" : "err");
        await refreshSnapshot(true);
      } finally {
        $("btnDropWslCache").disabled = false;
      }
    });

    $("btnRefreshWsl").addEventListener("click", async () => {
      $("btnRefreshWsl").disabled = true;
      try {
        await apiPost("/api/action/refresh-wsl", {});
        toast("已刷新 WSL 内部内存透视", "ok");
        await refreshSnapshot(false);
      } finally {
        $("btnRefreshWsl").disabled = false;
      }
    });

    $("chkElasticGuard").addEventListener("change", async (e) => {
      const res = await apiPost("/api/config", { elastic_guard_enabled: e.target.checked });
      if (res.ok) {
        state.config = res.config;
        toast(
          e.target.checked
            ? "已开启 G21 主动弹性护航（训练期禁清 WSL、仅在低水位温和瘦身纯桌面进程）"
            : "已暂停 G21 自动弹性护航",
          "ok"
        );
        await refreshSnapshot(false);
      }
    });

    $("trainingModeSelect").addEventListener("change", async (e) => {
      const mode = e.target.value;
      const res = await apiPost("/api/config", { training_safe_mode: mode });
      if (res.ok) {
        state.config = res.config;
        const labels = { auto: "自动感知训练期", always: "常驻锁定训练保护", off: "日常模式" };
        toast(`训练保护模式已切换为：${labels[mode] || mode}`, "ok");
        await refreshSnapshot(false);
      }
    });

    $("btnGuardRescue").addEventListener("click", async () => {
      $("btnGuardRescue").disabled = true;
      try {
        const res = await apiPost("/api/guard/ensure-headroom", {
          force: true,
          source: "manual_ui_rescue",
        });
        toast(res.summary || res.message || res.error || "弹性抢救完成", res.ready ? "ok" : "err");
        await refreshSnapshot(false);
      } finally {
        $("btnGuardRescue").disabled = false;
      }
    });

    $("btnDiagnoseNow").addEventListener("click", () => runAiDiagnose(""));
    $("btnConfig").addEventListener("click", openConfigModal);
    $("btnCloseConfig").addEventListener("click", closeConfigModal);
    $("btnCancelConfig").addEventListener("click", closeConfigModal);

    $("btnCloseConfirm").addEventListener("click", closeConfirm);
    $("btnCancelConfirm").addEventListener("click", closeConfirm);
    $("btnOkConfirm").addEventListener("click", async () => {
      const fn = state.pendingConfirm;
      closeConfirm();
      if (fn) await fn();
    });

    // Treemap 指标切换
    document.querySelectorAll(".treemap-panel .seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".treemap-panel .seg-btn").forEach((b) => b.classList.remove("is-active"));
        btn.classList.add("is-active");
        state.treemapMetric = btn.dataset.metric;
        if (state.snapshot) renderTreemapAndCategories(state.snapshot);
      });
    });

    // 趋势图窗口切换
    document.querySelectorAll("#historyRangeSeg .seg-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        document.querySelectorAll("#historyRangeSeg .seg-btn").forEach((b) => b.classList.remove("is-active"));
        btn.classList.add("is-active");
        state.historyMinutes = parseInt(btn.dataset.mins, 10) || 30;
        await refreshHistory();
      });
    });

    // 表格过滤与排序
    $("searchInput").addEventListener("input", (e) => {
      state.searchText = e.target.value.trim();
      syncFilterControls();
      if (state.snapshot) renderProcessTable(state.snapshot);
    });
    $("categoryFilter").addEventListener("change", (e) => {
      state.categoryFilter = e.target.value;
      state.groupFilter = "";
      syncFilterControls();
      if (state.snapshot) {
        renderTreemapAndCategories(state.snapshot);
        renderProcessTable(state.snapshot);
      }
    });
    $("sortSelect").addEventListener("change", (e) => {
      state.sortBy = e.target.value;
      if (state.snapshot) renderProcessTable(state.snapshot);
    });
    $("chkOnlyGrowing").addEventListener("change", (e) => {
      state.onlyGrowing = e.target.checked;
      syncFilterControls();
      if (state.snapshot) renderProcessTable(state.snapshot);
    });
    $("btnClearFilter").addEventListener("click", () => {
      state.categoryFilter = "all";
      state.groupFilter = "";
      state.searchText = "";
      state.onlyGrowing = false;
      $("searchInput").value = "";
      $("chkOnlyGrowing").checked = false;
      syncFilterControls();
      if (state.snapshot) {
        renderTreemapAndCategories(state.snapshot);
        renderProcessTable(state.snapshot);
      }
    });

    // AI 面板快捷提问、定期巡检与自动安全清理开关
    document.querySelectorAll(".ai-quick-row .chip-btn").forEach((btn) => {
      btn.addEventListener("click", () =>
        runAiDiagnose(btn.dataset.prompt || "", btn.dataset.autoExec === "1")
      );
    });
    $("aiAskForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const q = $("aiQuestionInput").value.trim();
      $("aiQuestionInput").value = "";
      runAiDiagnose(q, false);
    });
    $("chkAutoAi").addEventListener("change", async (e) => {
      const res = await apiPost("/api/config", { auto_ai_enabled: e.target.checked });
      if (res.ok) {
        state.config = res.config;
        toast(e.target.checked ? "已开启异常哨兵自动诊断" : "已关闭异常自动诊断", "ok");
        await refreshAiReports();
      }
    });
    $("chkScheduledPatrol").addEventListener("change", async (e) => {
      const res = await apiPost("/api/config", { scheduled_patrol_enabled: e.target.checked });
      if (res.ok) {
        state.config = res.config;
        toast(e.target.checked ? `已开启定期模型巡检（每 ${res.config.patrol_interval_min} 分钟）` : "已关闭定期模型巡检", "ok");
        await refreshAiReports();
      }
    });
    $("quickPatrolMin").addEventListener("change", async (e) => {
      const mins = parseInt(e.target.value, 10) || 15;
      const res = await apiPost("/api/config", { patrol_interval_min: mins });
      if (res.ok) {
        state.config = res.config;
        toast(`定期巡检周期已设为每 ${mins} 分钟`, "ok");
        await refreshAiReports();
      }
    });
    $("chkAutoCleanup").addEventListener("change", async (e) => {
      const res = await apiPost("/api/config", { auto_cleanup_enabled: e.target.checked });
      if (res.ok) {
        state.config = res.config;
        toast(
          e.target.checked
            ? "已开启方案免批自动执行（模型产出无损方案后立即自动清理，无需批准）"
            : "已关闭免批自动执行（改为生成方案后手动点击执行）",
          "ok"
        );
        await refreshAiReports();
      }
    });
    $("quickEffortSelect").addEventListener("change", async (e) => {
      const eff = e.target.value;
      const res = await apiPost("/api/config", { api_reasoning_effort: eff });
      if (res.ok) {
        state.config = res.config;
        toast(`推理强度已切换为 ${eff || "默认"}`, "ok");
        await refreshAiReports();
      }
    });
    $("aiHistorySelect").addEventListener("change", (e) => {
      state.selectedReportId = parseInt(e.target.value, 10) || null;
      renderAiPanel(null, state.reports);
    });

    // 配置弹窗预设、模型拉取与测试
    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const p = PRESETS[btn.dataset.preset];
        if (!p) return;
        $("cfgProvider").value = p.provider;
        $("cfgBaseUrl").value = p.base_url;
        $("cfgModel").value = p.model;
        if (typeof p.effort === "string") $("cfgEffort").value = p.effort;
      });
    });
    $("cfgModel").addEventListener("blur", () => {
      const orig = $("cfgModel").value.trim();
      const norm = normalizeModelInput(orig);
      if (norm && norm !== orig) {
        $("cfgModel").value = norm;
        toast(`已自动将路由组名称规范为 ${norm}`, "ok");
      }
    });
    $("btnFetchModels").addEventListener("click", () => fetchModelsFromGateway(false));
    $("btnClosePicker").addEventListener("click", () => {
      $("modelPickerBox").classList.add("hidden");
    });
    $("modelPickerFilter").addEventListener("input", (e) => {
      renderModelPicker(e.target.value);
    });
    $("btnClearKey").addEventListener("click", () => {
      state.clearKeyPending = true;
      $("cfgApiKey").value = "";
      $("cfgKeyHint").textContent = "(将在保存后清空密钥)";
    });
    $("btnTestApi").addEventListener("click", async () => {
      const rawModel = $("cfgModel").value.trim();
      const normModel = normalizeModelInput(rawModel);
      if (normModel && normModel !== rawModel) $("cfgModel").value = normModel;

      const box = $("testResultBox");
      box.className = "test-result";
      box.textContent = `正在测试 ${normModel || "模型"}（effort: ${$("cfgEffort").value || "默认"}）...`;
      box.classList.remove("hidden");
      $("btnTestApi").disabled = true;
      try {
        const res = await apiPost("/api/ai/test", {
          api_provider: $("cfgProvider").value,
          api_base_url: $("cfgBaseUrl").value.trim(),
          api_model: normModel,
          api_reasoning_effort: $("cfgEffort").value,
          api_key: $("cfgApiKey").value.trim(),
        });
        if (res.ok) {
          box.className = "test-result is-ok";
          const effStr = res.reasoning_effort ? ` · effort=${res.reasoning_effort}` : "";
          box.textContent = `连接成功！模型 ${res.model}${effStr} 响应 "${res.reply}"（耗时 ${res.latency_ms} ms）`;
        } else {
          box.className = "test-result is-err";
          box.textContent = `连接失败：${res.error}`;
        }
      } catch (err) {
        box.className = "test-result is-err";
        box.textContent = `测试异常：${err.message}`;
      } finally {
        $("btnTestApi").disabled = false;
      }
    });

    $("configForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const normModel = normalizeModelInput($("cfgModel").value.trim());
      $("cfgModel").value = normModel;
      const payload = {
        api_provider: $("cfgProvider").value,
        api_base_url: $("cfgBaseUrl").value.trim(),
        api_model: normModel,
        api_reasoning_effort: $("cfgEffort").value,
        alert_ram_pct: parseFloat($("cfgRamPct").value),
        alert_commit_pct: parseFloat($("cfgCommitPct").value),
        alert_nonpaged_mb: parseInt($("cfgNonPagedMb").value, 10),
        alert_growth_5m_mb: parseInt($("cfgGrowthMb").value, 10),
        ai_cooldown_sec: parseInt($("cfgCooldown").value, 10),
        sample_interval_sec: parseInt($("cfgInterval").value, 10),
        patrol_interval_min: parseInt($("cfgPatrolMin").value, 10),
        auto_cleanup_min_ram_pct: parseFloat($("cfgAutoCleanRam").value),
        auto_cleanup_cooldown_sec: parseInt($("cfgAutoCleanCooldown").value, 10),
        auto_ai_enabled: $("cfgAutoAi").checked,
        scheduled_patrol_enabled: $("cfgScheduledPatrol").checked,
        auto_cleanup_enabled: $("cfgAutoCleanup").checked,
      };
      const typedKey = $("cfgApiKey").value.trim();
      if (state.clearKeyPending && !typedKey) payload.api_key = "__CLEAR__";
      else if (typedKey) payload.api_key = typedKey;

      const res = await apiPost("/api/config", payload);
      if (res.ok) {
        state.config = res.config;
        closeConfigModal();
        schedulePoll();
        toast("配置已保存", "ok");
        await refreshSnapshot(true);
        await refreshAiReports();
      } else {
        toast("保存失败", "err");
      }
    });

    window.addEventListener("resize", () => {
      if (state.snapshot) renderTreemapAndCategories(state.snapshot);
      renderTrendChart();
    });
  }

  async function init() {
    bindEvents();
    setupChartHover();
    try {
      state.config = await apiGet("/api/config");
      await Promise.all([refreshSnapshot(false), refreshHistory(), refreshAiReports()]);
      schedulePoll();
    } catch (err) {
      toast(`初始化失败: ${err.message}`, "err");
    }
  }

  init();
})();
