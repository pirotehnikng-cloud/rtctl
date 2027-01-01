const invoke = window.__TAURI__?.core?.invoke;

const state = {
  catalog: [],
  enabled: new Set(),
  model: "Keenetic Start (KN-1111)",
  budget: 300,
  connected: false,
  liveSnapshot: null,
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

function getSelectedCidrs() {
  const cidrs = [];
  for (const g of state.catalog) {
    if (state.enabled.has(g.id)) {
      cidrs.push(...g.cidrs);
    }
  }
  return cidrs;
}

function renderCatalog() {
  const root = document.getElementById("catalog-list");
  root.innerHTML = "";
  for (const g of state.catalog) {
    const checked = state.enabled.has(g.id);
    const el = document.createElement("div");
    el.className = "card group-card";
    el.innerHTML = `
      <div>
        <div class="row-gap">
          <strong>${g.name}</strong>
          <span class="pill pill-${g.load_impact}">Нагрузка: ${g.load_impact}</span>
          <span class="muted small">${g.category}</span>
        </div>
        <p class="muted mt-12">${g.description}</p>
        <div class="group-meta">
          <span class="pill pill-demo">${g.cidrs.length} подсетей</span>
          <span class="pill pill-demo">${g.domains.length} доменов</span>
        </div>
      </div>
      <label class="row-gap" style="cursor:pointer;">
        <input type="checkbox" style="width:auto;" ${checked ? "checked" : ""} data-id="${g.id}" />
        <span>${checked ? "Вкл" : "Выкл"}</span>
      </label>
    `;
    el.querySelector("input").addEventListener("change", (e) => {
      if (e.target.checked) state.enabled.add(g.id);
      else state.enabled.delete(g.id);
      renderCatalog();
      updateStats();
    });
    root.appendChild(el);
  }
}

function updateStats() {
  const planned = getSelectedCidrs().length;
  const activeCount = state.liveSnapshot ? state.liveSnapshot.route_count : planned;
  document.getElementById("stat-routes").textContent = state.liveSnapshot
    ? `${state.liveSnapshot.route_count} / +${planned}`
    : String(planned);
  document.getElementById("stat-budget").textContent = `Бюджет модели: ${state.budget}`;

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
}

function applyLiveSnapshot(snap) {
  state.connected = true;
  state.liveSnapshot = snap;
  state.model = snap.device.model;

  const pill = document.getElementById("conn-pill");
  pill.textContent = `Онлайн: ${snap.device.model}`;
  pill.className = "pill pill-low";

  document.getElementById("btn-refresh-live").classList.remove("hidden");
  document.getElementById("btn-disconnect").classList.remove("hidden");
  document.getElementById("btn-backup-now").classList.remove("hidden");

  const cpu = snap.cpu_load_pct !== null ? `${snap.cpu_load_pct}%` : "—";
  const ram = snap.memory_used_pct !== null ? `${snap.memory_used_pct}%` : "—";
  const hwEl = document.getElementById("stat-hw");
  hwEl.textContent = `${cpu} / ${ram}`;
  hwEl.className = (snap.cpu_load_pct ?? 0) >= 80 ? "stat-value danger" : "stat-value ok";
  document.getElementById("stat-hw-sub").textContent = `KeeneticOS ${snap.device.os_version}`;

  const diagList = document.getElementById("diagnostics-list");
  diagList.innerHTML = snap.diagnostics.map((d) => `<li>${d}</li>`).join("");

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
  const pill = document.getElementById("conn-pill");
  pill.textContent = "Демо-режим";
  pill.className = "pill pill-demo";
  document.getElementById("btn-refresh-live").classList.add("hidden");
  document.getElementById("btn-disconnect").classList.add("hidden");
  document.getElementById("btn-backup-now").classList.add("hidden");
  document.getElementById("live-routes-card").classList.add("hidden");
  document.getElementById("diagnostics-list").innerHTML = "";
  document.getElementById("stat-hw").textContent = "—";
  document.getElementById("stat-hw").className = "stat-value muted";
  document.getElementById("stat-hw-sub").textContent = "Подключите роутер во вкладке ниже";
  state.model = document.getElementById("model-select").value;
  refreshModelProfile();
}

async function refreshModelProfile() {
  if (!invoke) return;
  const profile = await invoke("inspect_model", { model: state.model });
  state.budget = profile.route_budget;
  document.getElementById("stat-tier").textContent = profile.tier;
  document.getElementById("stat-model").textContent = profile.model;
  document.getElementById("model-recommendation").textContent = profile.recommendation;
  updateStats();
}

function renderBackups(items) {
  const emptyEl = document.getElementById("backups-empty");
  const listEl = document.getElementById("backups-list");
  const previewEl = document.getElementById("backup-preview");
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
      <button class="btn">Показать конфиг</button>
    `;
    row.querySelector("button").addEventListener("click", () => {
      previewEl.classList.remove("hidden");
      previewEl.textContent = b.raw_config;
    });
    listEl.appendChild(row);
  }
}

async function init() {
  setupTabs();

  const modelSelect = document.getElementById("model-select");
  modelSelect.addEventListener("change", async () => {
    if (!state.connected) {
      state.model = modelSelect.value;
      await refreshModelProfile();
    }
  });

  document.getElementById("btn-optimize-selected").addEventListener("click", async () => {
    if (!invoke) return;
    const cidrs = getSelectedCidrs();
    const res = await invoke("optimize_routes", { model: state.model, cidrs });
    document.getElementById("optimize-result").classList.remove("hidden");
    document.getElementById("optimize-summary").textContent =
      `Маршрутов: ${res.before} → ${res.after} (бюджет модели: ${res.budget}).`;
    document.getElementById("optimize-output").textContent = res.cidrs.join("\n") || "Нет выбранных маршрутов.";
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

  document.getElementById("btn-connect").addEventListener("click", async () => {
    if (!invoke) return;
    const host = document.getElementById("rci-host").value.trim();
    const login = document.getElementById("rci-login").value.trim();
    const password = document.getElementById("rci-password").value;
    const statusEl = document.getElementById("connect-status");
    statusEl.textContent = "Подключение...";
    try {
      const snap = await invoke("connect_keenetic", { host, login, password });
      statusEl.textContent = `Подключён к ${snap.device.model}`;
      applyLiveSnapshot(snap);
    } catch (err) {
      statusEl.textContent = `Ошибка: ${err}`;
    }
  });

  document.getElementById("btn-refresh-live").addEventListener("click", async () => {
    if (!invoke) return;
    try {
      const snap = await invoke("refresh_router");
      applyLiveSnapshot(snap);
    } catch (err) {
      document.getElementById("connect-status").textContent = `Ошибка: ${err}`;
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
      const items = await invoke("list_backups");
      renderBackups(items);
      statusEl.textContent = "Бэкап сохранён";
    } catch (err) {
      statusEl.textContent = `Ошибка бэкапа: ${err}`;
    }
  });

  if (invoke) {
    state.catalog = await invoke("get_catalog");
    for (const g of state.catalog) {
      if (g.default_enabled) state.enabled.add(g.id);
    }
    renderCatalog();
    await refreshModelProfile();
  }
}

init();
