const state = {
  toolsMeta: {},
  session: null,
  aiConfig: {
    provider: "builtin",
    model: "",
    api_key: "",
    base_url: "",
  },
  report: null,
  confFilter: "ALL",
  searchQuery: "",
  autoPivotUsed: false,
  setupInstalling: false,
};

const el = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function api(url, opts = {}) {
  const res = await fetch(url, opts);
  if (!res.ok) {
    const err = await res.text();
    throw new Error(err || `HTTP ${res.status}`);
  }
  return res.json();
}

async function loadTools() {
  const data = await api("/api/tools");
  state.toolsMeta = data.tools || {};
  el("tools-count").textContent = `${data.installed_count}/${data.total_count}`;
  const banner = el("setup-banner");
  const bannerText = el("setup-banner-text");
  if (banner && bannerText) {
    const missingCount = Math.max(0, (data.total_count || 0) - (data.installed_count || 0));
    if (!window.AndroidBridge && missingCount > 0) {
      bannerText.textContent = `${missingCount} optional external CLI tool${missingCount === 1 ? "" : "s"} ${missingCount === 1 ? "is" : "are"} missing (built-in scanners work right away). Click below to download and install them automatically.`;
      banner.classList.remove("hidden");
    } else if (!state.setupInstalling) {
      banner.classList.add("hidden");
    }
  }
  renderToolsGrid();
}

async function loadHistory() {
  try {
    const list = await api("/api/sessions");
    const sel = el("history-select");
    if (!sel) return;
    const cur = sel.value;
    sel.innerHTML = `<option value="">Past Sessions (${list.length})...</option>` +
      list.map((s) => `<option value="${escapeHtml(s.session_id)}">${escapeHtml(s.seed_type)}: ${escapeHtml(s.seed_value)} (${escapeHtml(s.session_id)})</option>`).join("");
    if (cur) sel.value = cur;
  } catch (_) {}
}

async function openSavedSession(sessionId) {
  if (!sessionId) return;
  const session = await api(`/api/sessions/${sessionId}`);
  state.session = session;
  el("session-badge").textContent = `Session ${session.session_id} · ${session.seed_type}: ${session.seed_value}`;
  el("btn-analyze").disabled = false;
  renderToolsGrid();
  if (session.report) {
    renderReport(session.report);
  } else {
    el("report-panel").classList.add("hidden");
  }
}

function getEnteredSeedTypes() {
  const types = [];
  if (el("seed-email")?.value.trim()) types.push("email");
  if (el("seed-username")?.value.trim()) types.push("username");
  if (el("seed-full_name")?.value.trim()) types.push("full_name");
  if (el("seed-location")?.value.trim()) types.push("location");
  if (el("seed-phone")?.value.trim()) types.push("phone");
  if (el("seed-url")?.value.trim()) types.push("url");
  if (el("seed-file")?.files?.length) types.push("image");
  return types;
}

function isToolApplicable(toolMeta) {
  const entered = getEnteredSeedTypes();
  return Array.isArray(toolMeta.seeds) && toolMeta.seeds.some((s) => entered.includes(s));
}

function renderToolsGrid() {
  const grid = el("tools-grid");
  const sessionTools = state.session?.tools || {};
  const cards = Object.values(state.toolsMeta).map((meta) => {
    const run = sessionTools[meta.id] || {
      tool_id: meta.id,
      status: "idle",
      elapsed_sec: 0,
      logs: [],
    };
    const applicable = isToolApplicable(meta);
    const canRun = Boolean(state.session) && meta.installed && run.status !== "running";
    const isRunning = run.status === "running";
    const logsText = (run.logs || []).slice(-40).join("\n") || (meta.installed ? "Ready." : "Binary not found on PATH.");

    return `
      <article class="tool-card ${applicable ? "applicable" : ""}" id="card-${meta.id}">
        <div class="tool-top">
          <div>
            <div class="tool-name">${escapeHtml(meta.name)}</div>
            <p class="tool-purpose">${escapeHtml(meta.purpose)}</p>
          </div>
          <span class="badge status-${escapeHtml(run.status)}" id="badge-${meta.id}">${escapeHtml(run.status)}</span>
        </div>

        <div class="tool-meta">
          <span>Seeds: ${escapeHtml(meta.seeds.join(", "))}</span>
          <span id="timer-${meta.id}">${Number(run.elapsed_sec || 0).toFixed(1)}s</span>
        </div>

        <div class="tool-controls">
          <div class="actions">
            <button type="button" class="btn btn-primary btn-sm" data-run="${meta.id}" ${canRun ? "" : "disabled"}>
              Run
            </button>
            <button type="button" class="btn btn-danger btn-sm" data-stop="${meta.id}" ${isRunning ? "" : "disabled"}>
              Stop
            </button>
          </div>
          <span class="mono muted">${applicable ? "MATCHES SEED" : "STANDBY"}</span>
        </div>

        <details id="details-${meta.id}" ${isRunning || (run.logs && run.logs.length > 0) ? "open" : ""}>
          <summary id="summary-${meta.id}" class="mono muted" style="cursor:pointer;font-size:0.76rem;">Live Output (${(run.logs || []).length} lines)</summary>
          <pre class="log-box" id="log-${meta.id}">${escapeHtml(logsText)}</pre>
        </details>
      </article>
    `;
  });

  grid.innerHTML = cards.join("");

  grid.querySelectorAll("[data-run]").forEach((btn) => {
    btn.addEventListener("click", () => runSingleTool(btn.dataset.run));
  });
  grid.querySelectorAll("[data-stop]").forEach((btn) => {
    btn.addEventListener("click", () => stopSingleTool(btn.dataset.stop));
  });

  const matchCount = Object.values(state.toolsMeta).filter((m) => m.installed && isToolApplicable(m)).length;
  const mc = el("matched-count");
  if (mc) {
    mc.textContent = matchCount > 0
      ? `${matchCount} tool(s) matched for active inputs`
      : "Fill one or more fields — matching tools highlight automatically.";
  }
}

async function resolveSeedsMap() {
  const seeds = {};
  const email = el("seed-email")?.value.trim() || "";
  const username = el("seed-username")?.value.trim() || "";
  const fullName = el("seed-full_name")?.value.trim() || "";
  const location = el("seed-location")?.value.trim() || "";
  const phone = el("seed-phone")?.value.trim() || "";
  const url = el("seed-url")?.value.trim() || "";
  if (email) seeds.email = email;
  if (username) seeds.username = username;
  if (fullName) seeds.full_name = fullName;
  if (location) seeds.location = location;
  if (phone) seeds.phone = phone;
  if (url) seeds.url = url;

  const fileInput = el("seed-file");
  if (fileInput.files && fileInput.files[0]) {
    const fd = new FormData();
    fd.append("file", fileInput.files[0]);
    const uploaded = await api("/api/upload", { method: "POST", body: fd });
    seeds.image = uploaded.path;
  }

  if (Object.keys(seeds).length === 0) {
    throw new Error("Please fill at least one target field.");
  }
  return seeds;
}

async function createSession() {
  const seeds = await resolveSeedsMap();
  const session = await api("/api/sessions", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ seeds }),
  });
  state.session = session;
  state.report = null;
  el("report-panel").classList.add("hidden");
  const summary = Object.entries(seeds).map(([k, v]) => `${k}: ${v}`).join(" | ");
  el("session-badge").textContent = `Session ${session.session_id} · ${summary}`;
  el("btn-analyze").disabled = false;
  renderToolsGrid();
  loadHistory();
  return session;
}

async function runAllApplicable(e) {
  e.preventDefault();
  state.autoPivotUsed = false;
  try {
    const session = await createSession();
    await api(`/api/sessions/${session.session_id}/run-all`, { method: "POST" });
  } catch (err) {
    alert(err.message);
  }
}

async function runSingleTool(toolId) {
  if (!state.session) return;
  await api(`/api/sessions/${state.session.session_id}/tools/${toolId}/run`, { method: "POST" });
}

async function stopSingleTool(toolId) {
  if (!state.session) return;
  await api(`/api/sessions/${state.session.session_id}/tools/${toolId}/stop`, { method: "POST" });
}

async function analyzeSession() {
  if (!state.session) return;
  const btn = el("btn-analyze");
  btn.disabled = true;
  btn.textContent = "Analyzing...";
  try {
    const report = await api(`/api/sessions/${state.session.session_id}/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(state.aiConfig),
    });
    renderReport(report);
  } catch (err) {
    alert(`Analysis failed: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Analyze & Build Report";
  }
}

function renderDonutChart(counts) {
  const items = [
    { label: "Confirmed", val: counts.Confirmed || 0, color: "#10b981" },
    { label: "Corroborated", val: counts.Corroborated || 0, color: "#00e5ff" },
    { label: "Unverified", val: counts.Unverified || 0, color: "#f59e0b" },
  ];
  const total = items.reduce((s, i) => s + i.val, 0);
  if (total === 0) {
    el("chart-confidence").innerHTML = `<span class="muted">No findings to chart yet.</span>`;
    return;
  }

  const r = 56;
  const circ = 2 * Math.PI * r;
  let offset = 0;
  const circles = items
    .filter((i) => i.val > 0)
    .map((i) => {
      const dash = (i.val / total) * circ;
      const seg = `<circle cx="80" cy="80" r="${r}" fill="none" stroke="${i.color}" stroke-width="18"
        stroke-dasharray="${dash} ${circ - dash}" stroke-dashoffset="${-offset}" transform="rotate(-90 80 80)" />`;
      offset += dash;
      return seg;
    })
    .join("");

  const legend = items
    .map(
      (i) => `
      <div style="display:flex;align-items:center;gap:8px;font-size:0.82rem;">
        <span style="width:10px;height:10px;border-radius:2px;background:${i.color};display:inline-block;"></span>
        <span>${i.label}: <strong class="mono">${i.val}</strong></span>
      </div>`
    )
    .join("");

  el("chart-confidence").innerHTML = `
    <div style="display:flex;align-items:center;gap:1.5rem;flex-wrap:wrap;">
      <svg width="160" height="160" viewBox="0 0 160 160" role="img" aria-label="Confidence breakdown">
        <circle cx="80" cy="80" r="${r}" fill="none" stroke="#1e2d44" stroke-width="18" />
        ${circles}
        <text x="80" y="77" text-anchor="middle" fill="#e6edf7" font-size="22" font-weight="700" font-family="monospace">${total}</text>
        <text x="80" y="96" text-anchor="middle" fill="#8b9bb4" font-size="10" font-family="monospace">HITS</text>
      </svg>
      <div style="display:grid;gap:0.45rem;">${legend}</div>
    </div>
  `;
}

function renderCategoryChart(cats) {
  const entries = Object.entries(cats || {}).sort((a, b) => b[1] - a[1]);
  if (entries.length === 0) {
    el("chart-categories").innerHTML = `<span class="muted">No categories recorded.</span>`;
    return;
  }
  const maxVal = Math.max(...entries.map((e) => e[1]), 1);
  const bars = entries
    .map(([name, val]) => {
      const pct = Math.round((val / maxVal) * 100);
      return `
        <div style="display:grid;grid-template-columns:110px 1fr 34px;align-items:center;gap:0.6rem;font-size:0.8rem;">
          <span class="mono" style="color:#cbd5e1;">${escapeHtml(name)}</span>
          <div style="background:#05080e;border:1px solid #1e2d44;border-radius:4px;height:12px;overflow:hidden;">
            <div style="width:${pct}%;height:100%;background:linear-gradient(90deg,#00e5ff,#10b981);"></div>
          </div>
          <span class="mono" style="text-align:right;">${val}</span>
        </div>`;
    })
    .join("");
  el("chart-categories").innerHTML = `<div style="width:100%;display:grid;gap:0.5rem;">${bars}</div>`;
}

function renderEntityGraph(graph) {
  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];
  if (nodes.length <= 1) {
    el("chart-graph").innerHTML = `<span class="muted">Run tools to populate entity correlation graph.</span>`;
    return;
  }

  const W = 920;
  const H = 340;
  const cx = W / 2;
  const cy = H / 2;

  const pos = { seed: { x: cx, y: cy } };
  const confirmed = nodes.filter((n) => n.type === "finding" && (n.confidence === "Confirmed" || n.confidence === "Corroborated"));
  const unverified = nodes.filter((n) => n.type === "finding" && n.confidence === "Unverified");
  const pivots = nodes.filter((n) => n.type === "pivot");

  confirmed.forEach((n, i) => {
    const angle = (i / Math.max(confirmed.length, 1)) * Math.PI * 2 - Math.PI / 2;
    pos[n.id] = { x: cx + Math.cos(angle) * 145, y: cy + Math.sin(angle) * 85 };
  });

  unverified.forEach((n, i) => {
    const angle = (i / Math.max(unverified.length, 1)) * Math.PI * 2 - Math.PI / 4;
    pos[n.id] = { x: cx + Math.cos(angle) * 265, y: cy + Math.sin(angle) * 125 };
  });

  pivots.forEach((n, i) => {
    const side = i % 2 === 0 ? -1 : 1;
    const yOff = (Math.floor(i / 2) - 0.5) * 90;
    pos[n.id] = { x: cx + side * 380, y: cy + yOff };
  });

  const edgeSvg = edges
    .map((e) => {
      const a = pos[e.from];
      const b = pos[e.to];
      if (!a || !b) return "";
      const isPivot = e.to.startsWith("p_");
      return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"
        stroke="${isPivot ? "#8b5cf6" : "#1e2d44"}" stroke-width="1.3"
        ${isPivot ? 'stroke-dasharray="4 4"' : ""} />`;
    })
    .join("");

  const colorFor = (n) => {
    if (n.type === "seed") return "#00e5ff";
    if (n.type === "pivot") return "#8b5cf6";
    if (n.confidence === "Confirmed") return "#10b981";
    if (n.confidence === "Corroborated") return "#00e5ff";
    return "#f59e0b";
  };

  const nodeSvg = nodes
    .map((n) => {
      const p = pos[n.id];
      if (!p) return "";
      const col = colorFor(n);
      const r = n.type === "seed" ? 18 : n.type === "pivot" ? 10 : n.confidence === "Unverified" ? 7 : 10;
      const showLabel = n.type !== "finding" || n.confidence !== "Unverified" || unverified.length <= 6;
      const tip = `${n.label}${n.confidence ? " (" + n.confidence + ")" : ""}${n.url ? "\n" + n.url : ""}`;
      return `
        <g style="cursor:pointer;">
          <title>${escapeHtml(tip)}</title>
          <circle cx="${p.x}" cy="${p.y}" r="${r}" fill="#0d1420" stroke="${col}" stroke-width="2.2" />
          ${showLabel ? `<text x="${p.x}" y="${p.y + r + 12}" text-anchor="middle" fill="#e6edf7" font-size="10" font-family="monospace">${escapeHtml(String(n.label).slice(0, 18))}</text>` : ""}
        </g>`;
    })
    .join("");

  el("chart-graph").innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" style="width:100%;max-height:240px;" role="img" aria-label="Entity correlation graph">
      ${edgeSvg}
      ${nodeSvg}
    </svg>`;
}

function renderTargetProfile(report) {
  const tp = report.target_profile || {};
  const card = el("target-profile-card");
  if (!card) return;

  const primaryName = (tp.display_names && tp.display_names[0]) || report.seed_value || "Unknown Subject";
  const initials = primaryName.slice(0, 2).toUpperCase();
  const avatarUrl = tp.avatars && tp.avatars[0];
  const avatarHtml = avatarUrl
    ? `<img class="profile-avatar" src="${escapeHtml(avatarUrl)}" alt="${escapeHtml(primaryName)}" onerror="this.outerHTML='<div class=profile-avatar>${escapeHtml(initials)}</div>'" />`
    : `<div class="profile-avatar">${escapeHtml(initials)}</div>`;

  const fmtList = (arr, fallback = "—") => (arr && arr.length ? escapeHtml(arr.join(", ")) : `<span class="muted">${fallback}</span>`);
  const tagsHtml = (tp.interests || []).slice(0, 14).map((t) => `<span class="chip">${escapeHtml(t)}</span>`).join("");

  card.innerHTML = `
    ${avatarHtml}
    <div>
      <div class="brief-label" style="color:var(--emerald);">TARGET PROFILE // UNIFIED SUBJECT</div>
      <div style="font-size:1.15rem;font-weight:700;">${escapeHtml(primaryName)}</div>
      <div class="profile-grid">
        <div class="profile-kv"><span class="k">Known Names</span>${fmtList(tp.display_names, "Not resolved")}</div>
        <div class="profile-kv"><span class="k">Handles</span>${fmtList(tp.handles)}</div>
        <div class="profile-kv"><span class="k">Emails</span>${fmtList(tp.emails)}</div>
        <div class="profile-kv"><span class="k">Phones</span>${fmtList(tp.phones)}</div>
        <div class="profile-kv"><span class="k">Locations</span>${fmtList(tp.locations, "Unknown")}</div>
        <div class="profile-kv"><span class="k">Key Confirmed Platforms</span>${fmtList(tp.top_platforms, "None yet")}</div>
      </div>
      ${tp.bios && tp.bios.length ? `<div class="profile-kv" style="margin-top:0.65rem;"><span class="k">Bio / Profile Snippets</span>${escapeHtml(tp.bios.join(" · "))}</div>` : ""}
      ${tagsHtml ? `<div class="tag-row">${tagsHtml}</div>` : ""}
    </div>
  `;
}

function formatFindingUrlLabel(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const host = u.hostname.replace(/^www\./, "");
    const path = u.pathname === "/" ? "" : u.pathname;
    const query = u.search || "";
    const isSearchQuery =
      query.length > 30 ||
      /(?:^|\/)search(?:$|\/)/i.test(path) ||
      /[?&](?:q|p|query|s|text)=/i.test(query);
    if (isSearchQuery && (rawUrl.length > 55 || query.length > 30)) {
      return "Open Search Link ↗";
    }
    const compact = `${host}${path}${query.length > 0 && query.length <= 16 ? query : ""}`;
    return compact.length > 42 ? `${compact.slice(0, 41)}…` : compact;
  } catch (_) {
    return rawUrl.length > 42 ? `${rawUrl.slice(0, 41)}…` : rawUrl;
  }
}

function renderFindingsTable() {
  const tbody = el("findings-tbody");
  const all = state.report?.findings || [];
  const q = state.searchQuery.toLowerCase();
  const filtered = all.filter((f) => {
    if (state.confFilter === "VERIFIED") {
      if (f.confidence !== "Confirmed" && f.confidence !== "Corroborated") return false;
    } else if (state.confFilter !== "ALL" && f.confidence !== state.confFilter) {
      return false;
    }
    if (q) {
      const hay = `${f.platform} ${f.category} ${f.handle} ${f.url} ${f.metadata} ${f.source} ${f.match_reason || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted empty-row">No matching account registrations or artifacts.</td></tr>`;
    return;
  }
  tbody.innerHTML = filtered
    .map((f) => {
      const link = f.url
        ? `<a href="${escapeHtml(f.url)}" target="_blank" rel="noopener noreferrer" title="${escapeHtml(f.url)}">${escapeHtml(formatFindingUrlLabel(f.url))}</a>`
        : `<span class="mono">${escapeHtml(f.handle)}</span>`;
      const score = Number.isFinite(Number(f.match_score)) ? Math.round(Number(f.match_score)) : null;
      const scoreCls = score === null ? "" : score >= 75 ? "score-high" : score >= 40 ? "score-mid" : "score-low";
      const scoreBadge = score !== null
        ? `<span class="score-badge ${scoreCls}" title="${escapeHtml(f.match_reason || "Identity match score")}">${score}/100</span>`
        : "";
      const reasonHtml = f.match_reason
        ? `<span class="match-reason">${escapeHtml(f.match_reason)}</span>`
        : "";
      return `
        <tr>
          <td data-label="Platform"><strong>${escapeHtml(f.platform)}</strong></td>
          <td data-label="Category" class="mono">${escapeHtml(f.category)}</td>
          <td data-label="Link / Handle">${link}</td>
          <td data-label="Metadata">${escapeHtml(f.metadata)}</td>
          <td data-label="Confidence">
            <div class="conf-cell">
              <div class="conf-row">
                <span class="conf-${escapeHtml(f.confidence)}">${escapeHtml(f.confidence)}</span>
                ${scoreBadge}
              </div>
              ${reasonHtml}
            </div>
          </td>
          <td data-label="Source" class="mono">${escapeHtml(f.source)}</td>
        </tr>`;
    })
    .join("");
}

function renderReport(report) {
  state.report = report;
  el("report-panel").classList.remove("hidden");
  el("report-engine").textContent = `Engine: ${report.engine}`;
  const covEl = el("report-coverage");
  if (covEl) {
    const cov = report.source_coverage;
    if (cov) {
      const failedPart = cov.failed && cov.failed.length ? ` · Failed: ${cov.failed.join(", ")}` : "";
      covEl.textContent = `Coverage: ${cov.completed.length}/${cov.total_tools} completed (${cov.completed.join(", ") || "none"})${failedPart}`;
    } else {
      covEl.textContent = "";
    }
  }
  renderTargetProfile(report);
  el("report-summary").textContent = report.ai_summary;

  const dcBadge = el("dossier-confidence-badge");
  if (dcBadge) {
    const dc = report.dossier_confidence;
    if (dc && Number.isFinite(Number(dc.score))) {
      const grade = String(dc.grade || "Speculative");
      const signalsTitle = Array.isArray(dc.signals) && dc.signals.length ? dc.signals.join(" · ") : "Dossier confidence score";
      dcBadge.className = `dossier-conf-badge conf-grade-${grade}`;
      dcBadge.title = signalsTitle;
      dcBadge.innerHTML = `<span class="mono">Dossier Confidence: <strong>${Math.round(dc.score)}/100</strong> (${escapeHtml(grade)})</span> · <span class="mono">${dc.verified_count ?? 0} Verified / ${dc.unverified_count ?? 0} Unverified</span>`;
    } else {
      dcBadge.className = "dossier-conf-badge hidden";
      dcBadge.textContent = "";
    }
  }

  const verifiedBtn = el("btn-filter-verified");
  if (verifiedBtn) {
    const vCount = (report.confidence_counts?.Confirmed || 0) + (report.confidence_counts?.Corroborated || 0);
    verifiedBtn.textContent = `Verified Only (${vCount})`;
  }

  const clCard = el("attribute-clusters-card");
  const clList = el("attribute-clusters-list");
  if (clCard && clList) {
    const clusters = Array.isArray(report.attribute_clusters) ? report.attribute_clusters : [];
    if (clusters.length > 0) {
      clCard.classList.remove("hidden");
      clList.innerHTML = clusters
        .map((cl) => {
          const strength = String(cl.strength || "Moderate");
          const plats = (cl.platforms || []).map((p) => `<span class="chip">${escapeHtml(p)}</span>`).join("");
          return `
            <div class="cluster-item">
              <div class="cluster-meta">
                <span class="badge cluster-strength-${escapeHtml(strength)}">${escapeHtml(strength)}</span>
                <strong class="mono">${escapeHtml(cl.type)}</strong>
                <span class="muted">·</span>
                <span class="mono">${escapeHtml(cl.value)}</span>
              </div>
              <div class="tag-row" style="margin-top:0.35rem;">${plats}</div>
            </div>`;
        })
        .join("");
    } else {
      clCard.classList.add("hidden");
      clList.innerHTML = "";
    }
  }

  const notesEl = el("report-notes");
  if (report.notes && report.notes.length > 0) {
    notesEl.classList.remove("hidden");
    notesEl.innerHTML = report.notes.map((n) => `<li>${escapeHtml(n)}</li>`).join("");
  } else {
    notesEl.classList.add("hidden");
  }

  renderDonutChart(report.confidence_counts || {});
  renderCategoryChart(report.category_counts || {});
  renderEntityGraph(report.graph || {});
  const filteredPill = el("filtered-links-pill");
  if (filteredPill) {
    const fc = Number(report.filtered_links_count || 0);
    if (fc > 0) {
      filteredPill.textContent = `Filtered ${fc} dead/soft-404 links`;
      filteredPill.classList.remove("hidden");
    } else {
      filteredPill.textContent = "";
      filteredPill.classList.add("hidden");
    }
  }
  renderFindingsTable();

  const tl = el("timeline-list");
  if (report.timeline && report.timeline.length > 0) {
    tl.innerHTML = report.timeline
      .map((t) => `<li><strong class="mono">${escapeHtml(t.date)}</strong> — ${escapeHtml(t.event)}</li>`)
      .join("");
  } else {
    tl.innerHTML = `<li class="muted">No explicit timestamps extracted in this run.</li>`;
  }

  const pivEl = el("pivots-list");
  pivEl.innerHTML = (report.next_pivots || [])
    .map((p, idx) => {
      if (p.action_type === "rescan") {
        return `
          <div class="pivot-item">
            <div>
              <strong>${escapeHtml(p.title)}</strong>
              <p>${escapeHtml(p.reason)}</p>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-pivot-idx="${idx}">Run Pivot Scan</button>
          </div>`;
      }
      const ddg = `https://duckduckgo.com/?q=${encodeURIComponent(p.dork_query || "")}`;
      return `
        <div class="pivot-item">
          <div>
            <strong>${escapeHtml(p.title)}</strong>
            <p>${escapeHtml(p.reason)}</p>
          </div>
          <div class="actions">
            <a class="btn btn-primary btn-sm" href="${ddg}" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">Search Web</a>
            <button type="button" class="btn btn-secondary btn-sm" data-pivot-idx="${idx}">Copy Dork</button>
          </div>
        </div>`;
    })
    .join("");

  pivEl.querySelectorAll("[data-pivot-idx]").forEach((btn) => {
    btn.addEventListener("click", () => executePivot(report.next_pivots[Number(btn.dataset.pivotIdx)]));
  });
}

async function executePivot(pivot) {
  if (!pivot) return;
  if (pivot.action_type === "rescan") {
    const fieldMap = {
      email: "seed-email",
      username: "seed-username",
      full_name: "seed-full_name",
      location: "seed-location",
      phone: "seed-phone",
      url: "seed-url",
    };
    const targetId = fieldMap[pivot.seed_type];
    if (targetId && el(targetId)) {
      el(targetId).value = pivot.seed_value;
    }
    renderToolsGrid();
    const session = await createSession();
    await api(`/api/sessions/${session.session_id}/run-all`, { method: "POST" });
  } else if (pivot.action_type === "dork") {
    await navigator.clipboard.writeText(pivot.dork_query || "");
    alert(`Copied dork query to clipboard:\n\n${pivot.dork_query}`);
  }
}

function downloadText(filename, content, mime) {
  if (window.AndroidBridge && typeof window.AndroidBridge.shareFile === "function") {
    window.AndroidBridge.shareFile(filename, content, mime);
    return;
  }
  const blob = new Blob([content], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

function appendSetupLog(line) {
  const logEl = el("setup-install-log");
  if (!logEl) return;
  logEl.classList.remove("hidden");
  const lines = logEl.textContent ? logEl.textContent.split("\n") : [];
  lines.push(line);
  logEl.textContent = lines.slice(-200).join("\n");
  logEl.scrollTop = logEl.scrollHeight;
}

function appendGlobalFeed(prefix, text) {
  const feed = el("global-live-feed");
  if (!feed) return;
  if (feed.textContent === "Waiting for scan...") feed.textContent = "";
  const lines = feed.textContent ? feed.textContent.split("\n") : [];
  lines.push(`[${prefix}] ${text}`);
  feed.textContent = lines.slice(-120).join("\n");
  feed.scrollTop = feed.scrollHeight;
}

function connectSSE() {
  const es = new EventSource("/api/events");
  es.addEventListener("connected", () => {
    el("sse-status").classList.add("online");
    el("sse-label").textContent = "Live Telemetry";
  });
  es.addEventListener("tool_update", (ev) => {
    const data = JSON.parse(ev.data);
    if (!state.session || data.session_id !== state.session.session_id) return;
    state.session.tools[data.tool.tool_id] = data.tool;
    appendGlobalFeed(data.tool.tool_id, `STATUS -> ${data.tool.status}${data.tool.error ? " (" + data.tool.error + ")" : ""}`);
    renderToolsGrid();
  });
  es.addEventListener("tool_log", (ev) => {
    const data = JSON.parse(ev.data);
    if (!state.session || data.session_id !== state.session.session_id) return;
    appendGlobalFeed(data.tool_id, data.line);
    const t = state.session.tools[data.tool_id];
    if (t) {
      t.logs = t.logs || [];
      t.logs.push(data.line);
      const det = el(`details-${data.tool_id}`);
      if (det) det.open = true;
      const sum = el(`summary-${data.tool_id}`);
      if (sum) sum.textContent = `Live Output (${t.logs.length} lines)`;
      const box = el(`log-${data.tool_id}`);
      if (box) {
        box.textContent = t.logs.slice(-40).join("\n");
        box.scrollTop = box.scrollHeight;
      }
    }
  });
  es.addEventListener("batch_complete", async (ev) => {
    const data = JSON.parse(ev.data);
    if (state.session && data.session_id === state.session.session_id) {
      await analyzeSession();
      if (el("auto-pivot-toggle")?.checked && !state.autoPivotUsed && state.report?.next_pivots?.length) {
        const nextRescan = state.report.next_pivots.find((p) => p.action_type === "rescan");
        if (nextRescan) {
          state.autoPivotUsed = true;
          appendGlobalFeed("auto-pivot", `Launching Depth-1 pivot: ${nextRescan.title}`);
          await executePivot(nextRescan);
        }
      }
    }
  });
  es.addEventListener("setup_log", (ev) => {
    const data = JSON.parse(ev.data || "{}");
    if (data && data.line) {
      appendSetupLog(data.line);
    }
  });
  es.addEventListener("setup_done", async (ev) => {
    const data = JSON.parse(ev.data || "{}");
    state.setupInstalling = false;
    const st = data.status || data;
    const stillMissing = Array.isArray(st?.still_missing) ? st.still_missing : [];
    if (stillMissing.length > 0) {
      appendSetupLog(`Finished. Still missing (${stillMissing.length}): ${stillMissing.join(", ")}`);
    } else {
      appendSetupLog("All external prerequisites installed successfully!");
    }
    const btn = el("btn-install-prereqs");
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Install Missing Prerequisites";
    }
    await loadTools();
  });
  es.onerror = () => {
    el("sse-status").classList.remove("online");
    el("sse-label").textContent = "Reconnecting...";
  };
}

setInterval(() => {
  if (!state.session) return;
  const now = Date.now() / 1000;
  Object.values(state.session.tools).forEach((t) => {
    if (t.status === "running" && t.started_at) {
      const timer = el(`timer-${t.tool_id}`);
      if (timer) timer.textContent = `${(now - t.started_at).toFixed(1)}s`;
    }
  });
}, 500);

["seed-email", "seed-username", "seed-full_name", "seed-location", "seed-phone", "seed-url", "seed-file"].forEach((id) => {
  const node = el(id);
  if (node) node.addEventListener(id === "seed-file" ? "change" : "input", renderToolsGrid);
});
el("seed-form").addEventListener("submit", runAllApplicable);
el("btn-init-only").addEventListener("click", () => createSession().catch((e) => alert(e.message)));
el("btn-analyze").addEventListener("click", analyzeSession);
el("btn-clear-feed").addEventListener("click", () => {
  el("global-live-feed").textContent = "Waiting for scan...";
});

const DEFAULT_MODELS = {
  builtin: "",
  ollama: "auto (first installed in Ollama)",
  openrouter: "deepseek/deepseek-chat",
  openai: "gpt-4o-mini",
  anthropic: "claude-3-5-haiku-latest",
  gemini: "gemini-2.5-flash",
};

el("ai-provider").addEventListener("change", (e) => {
  const p = e.target.value;
  el("ai-model").placeholder = DEFAULT_MODELS[p] || "default";
  el("ai-key-wrap").classList.toggle("hidden", p === "builtin" || p === "ollama");
  el("ai-url-wrap").classList.toggle("hidden", p === "builtin" || p === "gemini");
});

el("btn-settings").addEventListener("click", () => {
  el("ai-provider").value = state.aiConfig.provider;
  el("ai-model").value = state.aiConfig.model;
  el("ai-key-input").value = state.aiConfig.api_key;
  el("ai-base-url").value = state.aiConfig.base_url;
  el("ai-provider").dispatchEvent(new Event("change"));
  el("settings-dialog").showModal();
});
el("btn-save-key").addEventListener("click", () => {
  state.aiConfig = {
    provider: el("ai-provider").value,
    model: el("ai-model").value.trim(),
    api_key: el("ai-key-input").value.trim(),
    base_url: el("ai-base-url").value.trim(),
  };
  el("settings-dialog").close();
});
el("btn-clear-key").addEventListener("click", () => {
  state.aiConfig = { provider: "builtin", model: "", api_key: "", base_url: "" };
  el("ai-provider").value = "builtin";
  el("ai-model").value = "";
  el("ai-key-input").value = "";
  el("ai-base-url").value = "";
  el("settings-dialog").close();
});

function clearAllTargetFields() {
  ["seed-email", "seed-username", "seed-full_name", "seed-location", "seed-phone", "seed-url"].forEach((id) => {
    const node = el(id);
    if (node) node.value = "";
  });
  const fileNode = el("seed-file");
  if (fileNode) fileNode.value = "";
  const hist = el("history-select");
  if (hist) hist.value = "";
  state.session = null;
  state.report = null;
  state.confFilter = "ALL";
  state.searchQuery = "";
  const filterBar = el("conf-filter-bar");
  if (filterBar) {
    filterBar.querySelectorAll("[data-conf-filter]").forEach((b) => {
      b.className = b.dataset.confFilter === "ALL" ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm";
    });
  }
  const verifiedBtn = el("btn-filter-verified");
  if (verifiedBtn) verifiedBtn.textContent = "Verified Only";
  const searchEl = el("findings-search");
  if (searchEl) searchEl.value = "";
  el("report-panel").classList.add("hidden");
  el("session-badge").textContent = "No active session";
  el("btn-analyze").disabled = true;
  el("global-live-feed").textContent = "Waiting for scan...";
  renderToolsGrid();
}

function buildStandaloneHtmlReport() {
  if (!state.report) return "";
  const r = state.report;
  const profileHtml = el("target-profile-card")?.innerHTML || "";
  const clustersHtml = el("attribute-clusters-list")?.innerHTML || "";
  const dc = r.dossier_confidence;
  const dcLine = dc
    ? `<p style="color:#10b981;font-family:monospace;font-weight:700">Dossier Confidence: ${Math.round(dc.score)}/100 (${escapeHtml(dc.grade)}) · ${dc.verified_count ?? 0} Verified / ${dc.unverified_count ?? 0} Unverified</p>`
    : "";
  const chartsHtml = document.querySelector(".charts-grid")?.innerHTML || "";
  const rowsHtml = el("findings-tbody")?.innerHTML || "";
  const timelineHtml = el("timeline-list")?.innerHTML || "";
  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>OSINT Dossier: ${escapeHtml(r.seed_value)}</title>
<style>body{background:#070b12;color:#e6edf7;font-family:system-ui,sans-serif;max-width:1100px;margin:24px auto;padding:0 16px;line-height:1.5}
.card{background:#111a29;border:1px solid #1e2d44;border-radius:10px;padding:16px;margin-bottom:16px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:8px;border-bottom:1px solid #1e2d44;text-align:left;word-break:break-word}
a{color:#00e5ff}.conf-Confirmed{color:#10b981;font-weight:700}.conf-Corroborated{color:#00e5ff;font-weight:700}.conf-Unverified{color:#f59e0b;font-weight:700}
.profile-avatar{width:64px;height:64px;border-radius:50%;object-fit:cover;border:2px solid #00e5ff}
.chip{display:inline-block;padding:2px 6px;margin:2px;border-radius:4px;font-size:11px;font-family:monospace;background:rgba(0,229,255,0.1);border:1px solid rgba(0,229,255,0.3);color:#bae6fd}
.cluster-item{padding:8px 10px;border:1px solid #1e2d44;border-radius:8px;margin-bottom:8px;background:#0d1420}
.charts-grid{display:grid;grid-template-columns:repeat(2,minmax(240px,1fr));gap:12px}.chart-wide{grid-column:1/-1}</style></head>
<body><h1>People OSINT Dossier: ${escapeHtml(r.seed_value)}</h1><p style="color:#8b9bb4">${escapeHtml(r.engine)}</p>${dcLine}
<div class="card">${profileHtml}</div>
<div class="card"><h3>Agent Synthesis</h3><p style="white-space:pre-line">${escapeHtml(r.ai_summary)}</p></div>
${clustersHtml ? `<div class="card"><h3>Cross-Account Attribute Clusters</h3>${clustersHtml}</div>` : ""}
<div class="charts-grid">${chartsHtml}</div>
<div class="card"><h3>Accounts &amp; Artifacts (${r.total_findings})</h3><table><thead><tr><th>Platform</th><th>Category</th><th>Handle / URL</th><th>Metadata</th><th>Confidence</th><th>Source</th></tr></thead><tbody>${rowsHtml}</tbody></table></div>
<div class="card"><h3>Timeline</h3><ul>${timelineHtml}</ul></div></body></html>`;
}

const btnShareReport = el("btn-share-report");
if (btnShareReport) {
  btnShareReport.addEventListener("click", () => {
    if (!state.report) return;
    if (window.AndroidBridge && typeof window.AndroidBridge.shareText === "function") {
      window.AndroidBridge.shareText(`OSINT Dossier: ${state.report.seed_value}`, state.report.markdown);
    } else if (navigator.share) {
      navigator.share({ title: `OSINT Dossier: ${state.report.seed_value}`, text: state.report.markdown });
    } else {
      navigator.clipboard.writeText(state.report.markdown);
      alert("Copied dossier Markdown to clipboard.");
    }
  });
}

const btnWipe = el("btn-wipe");
if (btnWipe) {
  btnWipe.addEventListener("click", async () => {
    if (!confirm("Wipe all saved OSINT sessions and uploaded files from this device?")) return;
    await api("/api/sessions/wipe", { method: "POST" });
    clearAllTargetFields();
    el("session-badge").textContent = "All sessions wiped";
    loadHistory();
  });
}

el("btn-clear-fields").addEventListener("click", clearAllTargetFields);
el("btn-print-pdf").addEventListener("click", () => window.print());
el("btn-export-html").addEventListener("click", () => {
  if (state.report) downloadText(`osint-dossier-${state.session.session_id}.html`, buildStandaloneHtmlReport(), "text/html");
});
el("btn-export-md").addEventListener("click", () => {
  if (state.report) downloadText(`osint-dossier-${state.session.session_id}.md`, state.report.markdown, "text/markdown");
});
el("btn-export-json").addEventListener("click", () => {
  if (state.report) downloadText(`osint-dossier-${state.session.session_id}.json`, JSON.stringify(state.report, null, 2), "application/json");
});

el("conf-filter-bar").querySelectorAll("[data-conf-filter]").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.confFilter = btn.dataset.confFilter;
    el("conf-filter-bar").querySelectorAll("[data-conf-filter]").forEach((b) => {
      b.className = b === btn ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm";
    });
    renderFindingsTable();
  });
});
el("findings-search").addEventListener("input", (e) => {
  state.searchQuery = e.target.value.trim();
  renderFindingsTable();
});

const btnInstallPrereqs = el("btn-install-prereqs");
if (btnInstallPrereqs) {
  btnInstallPrereqs.addEventListener("click", async () => {
    if (window.AndroidBridge) return;
    state.setupInstalling = true;
    btnInstallPrereqs.disabled = true;
    btnInstallPrereqs.textContent = "Installing...";
    const logEl = el("setup-install-log");
    if (logEl) {
      logEl.textContent = "Starting automatic prerequisite installer...";
      logEl.classList.remove("hidden");
    }
    try {
      const res = await api("/api/setup/install", { method: "POST" });
      if (res && res.message) appendSetupLog(res.message);
    } catch (err) {
      state.setupInstalling = false;
      btnInstallPrereqs.disabled = false;
      btnInstallPrereqs.textContent = "Install Missing Prerequisites";
      appendSetupLog(`Error: ${err.message}`);
    }
  });
}

el("history-select").addEventListener("change", (e) => openSavedSession(e.target.value));
loadTools();
loadHistory();
connectSSE();
