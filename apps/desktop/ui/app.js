const invoke = window.__TAURI__?.core?.invoke;

const state = {
  items: [],
  enabled: new Set(),
  completedSuggestions: new Set(),
  model: "Keenetic Start (KN-1111)",
  budget: 300,
  dnsBudget: 150,
  connected: false,
  liveSnapshot: null,
  lastAudit: null,
  search: "",
  category: "all",
};

function setupTabs() {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });
}

function populateCategoryFilter() {
  const sel = document.getElementById("cat-filter");
  const groups = [...new Set(state.items.map((i) => i.group))].sort();
  sel.innerHTML = `<option value="all">Все категории (${state.items.length})</option>`;
  for (const g of groups) {
    const opt = document.createElement("option");
    opt.value = g;
    opt.textContent = g;
    sel.appendChild(opt);
  }
}

function renderCatalog() {
  const root = document.getElementById("catalog-list");
  root.innerHTML = "";
  const q = state.search.trim().toLowerCase();

  const filtered = state.items.filter((item) => {
    if (state.category !== "all" && item.group !== state.category) return false;
    if (!q) return true;
    return (
      item.name.toLowerCase().includes(q) ||
      item.id.toLowerCase().includes(q) ||
      item.group.toLowerCase().includes(q) ||
      item.domains.some((d) => d.toLowerCase().includes(q))
    );
  });

  const maxShown = 120;
  for (const item of filtered.slice(0, maxShown)) {
    const checked = state.enabled.has(item.id);
    const el = document.createElement("div");
    el.className = "card group-card";
    const typeBadge = item.has_ip
      ? `<span class="pill pill-low">IP (${item.cidrs.length}) + DNS (${item.domains.length})</span>`
      : `<span class="pill pill-medium">Только DNS (${item.domains.length})</span>`;

    el.innerHTML = `
      <div>
        <div class="row-gap">
          <strong>${item.name}</strong>
          ${typeBadge}
          <span class="muted small">${item.group}</span>
        </div>
        <p class="muted small mt-12">${item.description || item.domains.slice(0, 6).join(", ")}</p>
      </div>
      <label class="row-gap" style="cursor:pointer;">
        <input type="checkbox" style="width:auto;" ${checked ? "checked" : ""} />
        <span>${checked ? "Вкл" : "Выкл"}</span>
      </label>
    `;
    el.querySelector("input").addEventListener("change", (e) => {
      if (e.target.checked) state.enabled.add(item.id);
      else state.enabled.delete(item.id);
      renderCatalog();
      updateStats();
    });
    root.appendChild(el);
  }

  if (filtered.length > maxShown) {
    const note = document.createElement("div");
    note.className = "muted small";
    note.textContent = `Показано первых ${maxShown} из ${filtered.length} сервисов — уточните поиск.`;
    root.appendChild(note);
  }
}

function updateStats() {
  const selectedIds = [...state.enabled];
  let plannedEntries = 0;
  const mode = document.getElementById("cat-mode").value;
  for (const item of state.items) {
    if (state.enabled.has(item.id)) {
      plannedEntries += mode === "dns" ? item.domains.length : item.cidrs.length;
    }
  }

  const activeCount = state.liveSnapshot ? state.liveSnapshot.route_count : plannedEntries;
  document.getElementById("stat-routes").textContent = state.liveSnapshot
    ? `${state.liveSnapshot.route_count} / +${selectedIds.length} серв.`
    : `${plannedEntries} (${selectedIds.length} серв.)`;
  document.getElementById("stat-budget").textContent = `Бюджет статики: ${state.budget}`;

  const loadEl = document.getElementById("stat-load");
  if (activeCount > state.budget) {
    loadEl.textContent = "Превышен";
    loadEl.className = "stat-value danger";
  } else if (activeCount > state.budget * 0.7) {
    loadEl.textContent = "Средняя";
    loadEl.className = "stat-value warn";
  } else {
    loadEl.textContent = "В норме";
    loadEl.className = "stat-value ok";
  }

  document.getElementById("btn-apply-selection").disabled = !state.connected || selectedIds.length === 0;
}

function renderSuggestions(snap) {
  const card = document.getElementById("actions-card");
  const list = document.getElementById("suggestions-list");
  list.innerHTML = "";
  const pending = snap.suggestions.filter((s) => !state.completedSuggestions.has(s.id));
  if (!pending.length) {
    card.classList.add("hidden");
    return;
  }
  card.classList.remove("hidden");

  for (const s of pending) {
    const row = document.createElement("div");
    row.className = "card group-card";
    const sevClass = s.severity === "high" ? "pill-high" : "pill-medium";
    const btnLabel = s.action_kind === "compress_routes"
      ? `Сжать (${s.before_count} → ${s.after_count})`
      : s.action_kind === "open_wizard"
      ? "Запустить мастер оптимизации"
      : `Очистить статику ${s.target_interface || ""}`;

    row.innerHTML = `
      <div>
        <div class="row-gap">
          <strong>${s.title}</strong>
          <span class="pill ${sevClass}">${s.severity === "high" ? "Важно" : "Совет"}</span>
        </div>
        <p class="muted mt-12">${s.description}</p>
      </div>
      <button class="btn btn-primary">${btnLabel}</button>
    `;
    row.querySelector("button").addEventListener("click", async () => {
      if (s.action_kind === "open_wizard") {
        document.getElementById("audit-card").scrollIntoView({ behavior: "smooth" });
        document.getElementById("btn-run-audit").click();
        return;
      }
      const statusEl = document.getElementById("action-status");
      statusEl.textContent = "Создаю автобэкап и применяю изменения на роутер...";
      try {
        const cmd = s.action_kind === "compress_routes" ? "compress_router_routes" : "clear_router_routes";
        const rep = await invoke(cmd, { iface: s.target_interface || "Wireguard0" });
        state.completedSuggestions.add(s.id);
        row.remove();
        if (!list.children.length) card.classList.add("hidden");
        statusEl.textContent = `${rep.summary} (бэкап: ${rep.backup_id || "ок"})`;
        await refreshLiveRouter();
        await reloadBackups();
      } catch (err) {
        statusEl.textContent = `Ошибка: ${err}`;
      }
    });
    list.appendChild(row);
  }
}

function populateInterfaces(snap) {
  const vpns = snap.interfaces.filter((i) => i.is_vpn);
  const items = vpns.length ? vpns : snap.interfaces;
  if (!items.length) return;
  for (const id of ["cat-iface", "audit-iface"]) {
    const sel = document.getElementById(id);
    if (!sel) continue;
    sel.innerHTML = "";
    for (const iface of items) {
      const opt = document.createElement("option");
      opt.value = iface.id;
      opt.textContent = `${iface.id} (${iface.up ? "up" : "down"})`;
      sel.appendChild(opt);
    }
  }
}

function renderAuditStep1(audit) {
  state.lastAudit = audit;
  document.getElementById("wizard-step-1").classList.remove("hidden");
  document.getElementById("wizard-step-2").classList.add("hidden");

  document.getElementById("audit-matched-count").textContent = String(audit.matched_routes.length);
  document.getElementById("audit-matched-services").textContent =
    audit.matched_services.slice(0, 6).join(", ") || "Нет совпадений с базой";
  document.getElementById("audit-custom-count").textContent = String(audit.unmatched_routes.length);
  document.getElementById("audit-dns-count").textContent = String(audit.matched_domains.length);
  document.getElementById("audit-dns-chunks").textContent =
    audit.matched_domain_chunks > 0
      ? `${audit.matched_domain_chunks} списк(а/ов) DNS по ≤300 доменов`
      : "Нет доменов для замены";

  document.getElementById("audit-custom-preview").textContent =
    audit.unmatched_routes.join("\n") || "Неизвестных личных IP нет — все маршруты есть в базе.";
  document.getElementById("audit-warnings").innerHTML =
    audit.unmatched_warnings.map((w) => `<div>⚠ ${w}</div>`).join("");

  document.getElementById("btn-wizard-next").disabled = audit.matched_routes.length === 0;
  document.getElementById("btn-audit-compress-custom").disabled =
    audit.unmatched_routes.length === 0 ||
    audit.unmatched_compressed.length >= audit.unmatched_routes.length;
}

function renderWizardStep2() {
  const audit = state.lastAudit;
  if (!audit) return;

  const modeSel = document.getElementById("wizard-replace-mode");
  if (audit.matched_domains.length === 0) {
    modeSel.value = "compress";
  }
  const mode = modeSel.value;

  const details = document.getElementById("wizard-plan-details");
  const warns = document.getElementById("wizard-plan-warnings");
  const preview = document.getElementById("wizard-plan-preview");

  if (mode === "dns") {
    details.innerHTML = [
      `<li><strong>Удалить тяжёлые статические IP из базы:</strong> ${audit.matched_routes.length} шт. на интерфейсе <code>${audit.interface}</code></li>`,
      `<li><strong>Сохранить ваши личные IP (нет в базе):</strong> ${audit.unmatched_routes.length} шт. (останутся без изменений)</li>`,
      `<li><strong>Добавить маршруты DNS (KeeneticOS 5.x):</strong> ${audit.matched_domains.length} доменов (${audit.matched_domain_chunks} групп по ≤300) → <code>${audit.interface}</code></li>`,
      `<li><strong>Сервисы, переводимые на DNS:</strong> ${audit.matched_services.join(", ") || "—"}</li>`,
    ].join("");
    const wList = [];
    if (audit.matched_domains.length > state.dnsBudget) {
      wList.push(
        `Слишком много доменов (${audit.matched_domains.length} при лимите ${state.dnsBudget} для ${state.model}). Для слабой модели выберите режим сжатия IP или настройте 2–5 сервисов вручную во вкладке «База маршрутов».`
      );
    }
    if (audit.has_telegram) {
      wList.push("Telegram часто работает напрямую по IP без DNS — для него при необходимости можно оставить IP-маршруты во вкладке «База маршрутов».");
    }
    warns.innerHTML = wList.map((w) => `<div>⚠ ${w}</div>`).join("");
    preview.textContent = audit.matched_domains.slice(0, 120).join("\n");
  } else {
    details.innerHTML = [
      `<li><strong>Сжать старые IP-маршруты на <code>${audit.interface}</code>:</strong> ${audit.matched_routes.length} записей</li>`,
      `<li><strong>Сохранить ваши личные IP:</strong> ${audit.unmatched_routes.length} шт. (не будут удалены)</li>`,
    ].join("");
    warns.innerHTML = "";
    preview.textContent = "Будет выполнено безопасное сжатие без потери адресов.";
  }

  document.getElementById("wizard-step-2").classList.remove("hidden");
}

function applyLiveSnapshot(snap) {
  state.connected = true;
  state.liveSnapshot = snap;
  state.model = snap.device.model;

  const pill = document.getElementById("conn-pill");
  pill.textContent = `Онлайн: ${snap.device.model}`;
  pill.className = "pill pill-low";

  document.getElementById("btn-refresh-live").classList.remove("hidden");
  document.getElementById("btn-cleanup-dns").classList.remove("hidden");
  document.getElementById("btn-disconnect").classList.remove("hidden");
  document.getElementById("btn-backup-now").classList.remove("hidden");
  document.getElementById("audit-card").classList.remove("hidden");

  const cpu = snap.cpu_load_pct !== null ? `${snap.cpu_load_pct}%` : "—";
  const ram = snap.memory_used_pct !== null ? `${snap.memory_used_pct}%` : "—";
  const hwEl = document.getElementById("stat-hw");
  hwEl.textContent = `${cpu} / ${ram}`;
  hwEl.className = (snap.cpu_load_pct ?? 0) >= 80 ? "stat-value danger" : "stat-value ok";
  document.getElementById("stat-hw-sub").textContent = `KeeneticOS ${snap.device.os_version}`;
  document.getElementById("stat-os-badge").textContent = snap.supports_dns_routing
    ? "Доступны DNS-маршруты 5.x"
    : "Только статические IP";

  if (snap.supports_dns_routing) {
    document.getElementById("cat-mode").value = "dns";
    document.getElementById("wizard-replace-mode").value = "dns";
  } else {
    document.getElementById("wizard-replace-mode").value = "compress";
  }

  const diagList = document.getElementById("diagnostics-list");
  diagList.innerHTML = snap.diagnostics.map((d) => `<li>${d}</li>`).join("");

  renderSuggestions(snap);
  populateInterfaces(snap);

  const routesCard = document.getElementById("live-routes-card");
  const routesBody = document.getElementById("live-routes-body");
  routesCard.classList.remove("hidden");
  routesBody.innerHTML = snap.routes_preview
    .map(
      (r) =>
        `<tr><td>${r.destination}</td><td>${r.gateway}</td><td>${r.interface}</td><td>${r.metric ?? "-"}</td></tr>`
    )
    .join("");

  refreshModelProfile();
}

function clearLiveSnapshot() {
  state.connected = false;
  state.liveSnapshot = null;
  state.completedSuggestions.clear();
  const pill = document.getElementById("conn-pill");
  pill.textContent = "Демо-режим";
  pill.className = "pill pill-demo";
  document.getElementById("btn-refresh-live").classList.add("hidden");
  document.getElementById("btn-cleanup-dns").classList.add("hidden");
  document.getElementById("btn-disconnect").classList.add("hidden");
  document.getElementById("btn-backup-now").classList.add("hidden");
  document.getElementById("actions-card").classList.add("hidden");
  document.getElementById("audit-card").classList.add("hidden");
  document.getElementById("wizard-step-1").classList.add("hidden");
  document.getElementById("wizard-step-2").classList.add("hidden");
  state.lastAudit = null;
  document.getElementById("live-routes-card").classList.add("hidden");
  document.getElementById("diagnostics-list").innerHTML = "";
  document.getElementById("stat-hw").textContent = "—";
  document.getElementById("stat-hw").className = "stat-value muted";
  document.getElementById("stat-hw-sub").textContent = "Подключите роутер во вкладке ниже";
  state.model = document.getElementById("model-select").value;
  refreshModelProfile();
}

async function refreshLiveRouter() {
  if (!invoke || !state.connected) return;
  const snap = await invoke("refresh_router");
  applyLiveSnapshot(snap);
}

async function reloadBackups() {
  if (!invoke) return;
  const items = await invoke("list_backups");
  renderBackups(items);
}

async function refreshModelProfile() {
  if (!invoke) return;
  const profile = await invoke("inspect_model", { model: state.model });
  state.budget = profile.route_budget;
  state.dnsBudget = profile.dns_budget;
  document.getElementById("stat-tier").textContent = profile.tier;
  document.getElementById("stat-model").textContent = profile.model;
  document.getElementById("model-recommendation").textContent = profile.recommendation;
  updateStats();
}

function renderBackups(items) {
  const emptyEl = document.getElementById("backups-empty");
  const listEl = document.getElementById("backups-list");
  const previewEl = document.getElementById("backup-preview");
  const statusEl = document.getElementById("backup-action-status");
  if (!items.length) {
    emptyEl.classList.remove("hidden");
    listEl.innerHTML = "";
    previewEl.classList.add("hidden");
    return;
  }
  emptyEl.classList.add("hidden");
  listEl.innerHTML = "";
  for (const b of items) {
    const row = document.createElement("div");
    row.className = "card group-card";
    row.innerHTML = `
      <div>
        <strong>${b.id}</strong>
        <div class="muted small">${b.device_model} · ${b.raw_config.length} байт</div>
      </div>
      <div class="row-gap">
        <button class="btn btn-primary btn-restore">Восстановить маршруты</button>
        <button class="btn btn-bat">Показать .bat</button>
        <button class="btn btn-show">Показать конфиг</button>
      </div>
    `;
    row.querySelector(".btn-restore").addEventListener("click", async () => {
      statusEl.textContent = `Восстанавливаю маршруты из ${b.id} на роутер...`;
      try {
        const rep = await invoke("restore_routes_from_backup", { backupId: b.id });
        statusEl.textContent = rep.summary;
        await refreshLiveRouter();
      } catch (err) {
        statusEl.textContent = `Ошибка восстановления: ${err}`;
      }
    });
    row.querySelector(".btn-bat").addEventListener("click", async () => {
      try {
        const bat = await invoke("export_backup_bat", { backupId: b.id });
        previewEl.classList.remove("hidden");
        previewEl.textContent = bat;
      } catch (err) {
        statusEl.textContent = `Ошибка .bat: ${err}`;
      }
    });
    row.querySelector(".btn-show").addEventListener("click", () => {
      previewEl.classList.remove("hidden");
      previewEl.textContent = b.raw_config;
    });
    listEl.appendChild(row);
  }
}

async function init() {
  setupTabs();

  document.getElementById("model-select").addEventListener("change", async (e) => {
    if (!state.connected) {
      state.model = e.target.value;
      await refreshModelProfile();
    }
  });

  document.getElementById("cat-search").addEventListener("input", (e) => {
    state.search = e.target.value;
    renderCatalog();
  });

  document.getElementById("cat-filter").addEventListener("change", (e) => {
    state.category = e.target.value;
    renderCatalog();
  });

  document.getElementById("cat-mode").addEventListener("change", updateStats);
  document.getElementById("wizard-replace-mode").addEventListener("change", renderWizardStep2);

  document.getElementById("btn-load-full-catalog").addEventListener("click", async () => {
    if (!invoke) return;
    const statusEl = document.getElementById("catalog-status");
    statusEl.textContent = "Обновляю базу сервисов...";
    try {
      const snap = await invoke("fetch_full_catalog");
      state.items = snap.services.map((s) => ({ ...s, description: "" }));
      state.enabled.clear();
      populateCategoryFilter();
      renderCatalog();
      updateStats();
      statusEl.textContent = `База обновлена: ${snap.total_services} сервисов (IP+DNS: ${snap.iplist_count}, только DNS: ${snap.v2fly_count}).`;
    } catch (err) {
      statusEl.textContent = `Ошибка обновления базы: ${err}`;
    }
  });

  document.getElementById("btn-preview-selection").addEventListener("click", async () => {
    if (!invoke) return;
    const mode = document.getElementById("cat-mode").value;
    const card = document.getElementById("preview-card");
    const title = document.getElementById("preview-title");
    const warns = document.getElementById("preview-warnings");
    const out = document.getElementById("preview-output");
    card.classList.remove("hidden");
    try {
      const rep = await invoke("preview_selection", {
        model: state.model,
        serviceIds: [...state.enabled],
        mode,
      });
      title.textContent = mode === "dns"
        ? `DNS-список: ${rep.output_count} доменов (разбито на ${rep.chunk_count} групп по ≤300, поглощено поддоменов: ${rep.trimmed_or_absorbed})`
        : `Безопасные IPv4 CIDR: ${rep.input_count} → ${rep.output_count} (бюджет модели: ${rep.budget})`;
      warns.innerHTML = rep.warnings.map((w) => `<div>⚠ ${w}</div>`).join("");
      out.textContent = rep.entries_preview.join("\n");
    } catch (err) {
      title.textContent = "Ошибка предпросмотра";
      warns.textContent = String(err);
      out.textContent = "";
    }
  });

  document.getElementById("btn-run-audit").addEventListener("click", async () => {
    if (!invoke) return;
    const iface = document.getElementById("audit-iface").value || "Wireguard0";
    const statusEl = document.getElementById("audit-status");
    statusEl.textContent = "Проверяю маршруты роутера по встроенной базе...";
    try {
      const rep = await invoke("audit_router_routes", { iface });
      renderAuditStep1(rep);
      statusEl.textContent = `Проверено ${rep.total_routes} маршрутов на ${rep.interface}.`;
    } catch (err) {
      statusEl.textContent = `Ошибка проверки: ${err}`;
    }
  });

  document.getElementById("btn-wizard-next").addEventListener("click", renderWizardStep2);
  document.getElementById("btn-wizard-back").addEventListener("click", () => {
    document.getElementById("wizard-step-2").classList.add("hidden");
  });

  document.getElementById("btn-wizard-execute").addEventListener("click", async () => {
    if (!invoke || !state.lastAudit) return;
    const audit = state.lastAudit;
    const mode = document.getElementById("wizard-replace-mode").value;
    const statusEl = document.getElementById("audit-status");
    statusEl.textContent = "Создаю автобэкап, сохраняю ваши личные IP и выполняю замену...";
    try {
      const rep = await invoke("execute_optimization_plan", {
        iface: audit.interface,
        removeCidrs: mode === "dns" ? audit.matched_routes : audit.matched_routes,
        replaceMode: mode,
        dnsDomains: audit.matched_domains,
        compressedCidrs: [],
      });
      // Mark related recommendations done & hide completed wizard steps
      state.completedSuggestions.add(`dns-mode-${audit.interface}`);
      state.completedSuggestions.add(`compress-${audit.interface}`);
      document.getElementById("wizard-step-1").classList.add("hidden");
      document.getElementById("wizard-step-2").classList.add("hidden");
      state.lastAudit = null;
      statusEl.textContent = `Готово: ${rep.summary} (бэкап: ${rep.backup_id || "ок"}). Ваши личные IP сохранены.`;
      await refreshLiveRouter();
      await reloadBackups();
    } catch (err) {
      statusEl.textContent = `Ошибка выполнения: ${err}`;
    }
  });

  document.getElementById("btn-audit-compress-custom").addEventListener("click", async () => {
    if (!invoke || !state.lastAudit) return;
    const statusEl = document.getElementById("audit-status");
    statusEl.textContent = "Делаю автобэкап и сжимаю только личные IP...";
    try {
      const rep = await invoke("apply_audit_action", {
        iface: state.lastAudit.interface,
        removeCidrs: state.lastAudit.unmatched_routes,
        addCidrs: state.lastAudit.unmatched_compressed,
      });
      document.getElementById("wizard-step-1").classList.add("hidden");
      document.getElementById("wizard-step-2").classList.add("hidden");
      statusEl.textContent = `${rep.summary} (бэкап: ${rep.backup_id || "ок"})`;
      await refreshLiveRouter();
      await reloadBackups();
    } catch (err) {
      statusEl.textContent = `Ошибка: ${err}`;
    }
  });

  document.getElementById("btn-apply-selection").addEventListener("click", async () => {
    if (!invoke) return;
    const mode = document.getElementById("cat-mode").value;
    const iface = document.getElementById("cat-iface").value || "Wireguard0";
    const cleanKnownFirst = document.getElementById("cat-clean-known").checked;
    const statusEl = document.getElementById("catalog-status");
    statusEl.textContent = "Делаю автобэкап и применяю правила на роутер...";
    try {
      const rep = await invoke("apply_selection_to_router", {
        serviceIds: [...state.enabled],
        mode,
        iface,
        cleanKnownFirst,
      });
      document.getElementById("preview-card").classList.add("hidden");
      statusEl.textContent = `${rep.summary} (бэкап: ${rep.backup_id || "ок"})`;
      await refreshLiveRouter();
      await reloadBackups();
    } catch (err) {
      statusEl.textContent = `Ошибка применения: ${err}`;
    }
  });

  document.getElementById("btn-plan-awg").addEventListener("click", async () => {
    if (!invoke) return;
    const iface = document.getElementById("awg-iface").value.trim() || "Wireguard0";
    const rawConf = document.getElementById("awg-input").value;
    const card = document.getElementById("awg-plan-card");
    const warningsEl = document.getElementById("awg-plan-warnings");
    const outputEl = document.getElementById("awg-plan-output");
    card.classList.remove("hidden");
    try {
      const plan = await invoke("plan_amnezia_config", {
        model: state.model,
        iface,
        rawConf,
      });
      document.getElementById("awg-plan-title").textContent = plan.description;
      warningsEl.innerHTML = plan.warnings.map((w) => `<div>⚠ ${w}</div>`).join("");
      outputEl.textContent = plan.commands.join("\n");
    } catch (err) {
      document.getElementById("awg-plan-title").textContent = "Ошибка разбора конфига";
      warningsEl.textContent = String(err);
      outputEl.textContent = "";
    }
  });

  document.getElementById("btn-apply-awg").addEventListener("click", async () => {
    if (!invoke) return;
    const iface = document.getElementById("awg-iface").value.trim() || "Wireguard0";
    const rawConf = document.getElementById("awg-input").value;
    const statusEl = document.getElementById("awg-status");
    statusEl.textContent = "Создаю автобэкап и устанавливаю AmneziaWG...";
    try {
      const rep = await invoke("apply_amnezia_to_router", { iface, rawConf });
      document.getElementById("awg-plan-card").classList.add("hidden");
      statusEl.textContent = `${rep.summary} (бэкап: ${rep.backup_id || "ок"})`;
      await refreshLiveRouter();
      await reloadBackups();
    } catch (err) {
      statusEl.textContent = `Ошибка установки: ${err}`;
    }
  });

  document.getElementById("btn-connect").addEventListener("click", async () => {
    if (!invoke) return;
    const host = document.getElementById("rci-host").value.trim();
    const login = document.getElementById("rci-login").value.trim();
    const password = document.getElementById("rci-password").value;
    const statusEl = document.getElementById("connect-status");
    statusEl.textContent = "Подключение...";
    try {
      const snap = await invoke("connect_keenetic", { host, login, password });
      statusEl.textContent = `Подключён к ${snap.device.model} (KeeneticOS ${snap.device.os_version})`;
      applyLiveSnapshot(snap);
    } catch (err) {
      statusEl.textContent = `Ошибка: ${err}`;
    }
  });

  document.getElementById("btn-cleanup-dns").addEventListener("click", async () => {
    if (!invoke) return;
    const statusEl = document.getElementById("audit-status");
    statusEl.textContent = "Удаляю все DNS-группы rtctl-* с роутера...";
    try {
      const rep = await invoke("cleanup_dns_rules");
      statusEl.textContent = rep.summary;
      await refreshLiveRouter();
    } catch (err) {
      statusEl.textContent = `Ошибка очистки DNS: ${err}`;
    }
  });

  document.getElementById("btn-refresh-live").addEventListener("click", async () => {
    try {
      await refreshLiveRouter();
    } catch (err) {
      document.getElementById("action-status").textContent = `Ошибка: ${err}`;
    }
  });

  document.getElementById("btn-disconnect").addEventListener("click", async () => {
    if (!invoke) return;
    await invoke("disconnect_keenetic");
    document.getElementById("connect-status").textContent = "Отключён";
    clearLiveSnapshot();
  });

  document.getElementById("btn-backup-now").addEventListener("click", async () => {
    if (!invoke) return;
    const statusEl = document.getElementById("connect-status");
    statusEl.textContent = "Снимаю бэкап...";
    try {
      await invoke("create_backup");
      await reloadBackups();
      statusEl.textContent = "Бэкап сохранён";
    } catch (err) {
      statusEl.textContent = `Ошибка бэкапа: ${err}`;
    }
  });

  if (invoke) {
    const groups = await invoke("get_catalog");
    state.items = groups.map((g) => ({
      id: g.id,
      name: g.name,
      group: g.category,
      source: "builtin",
      has_ip: g.cidrs.length > 0,
      has_domains: g.domains.length > 0,
      cidrs: g.cidrs,
      domains: g.domains,
      description: g.description,
    }));
    for (const g of groups) {
      if (g.default_enabled) state.enabled.add(g.id);
    }
    populateCategoryFilter();
    renderCatalog();
    await refreshModelProfile();
    await reloadBackups();
    const bpath = await invoke("get_backups_path");
    if (bpath) {
      document.getElementById("backups-dir-path").textContent = `Папка на диске: ${bpath}`;
    }
  }
}

init();
