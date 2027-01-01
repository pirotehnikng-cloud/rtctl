const invoke = window.__TAURI__?.core?.invoke;

const state = {
  catalog: [],
  enabled: new Set(),
  model: "Keenetic Start (KN-1111)",
  budget: 300,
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
  const count = getSelectedCidrs().length;
  document.getElementById("stat-routes").textContent = String(count);
  document.getElementById("stat-budget").textContent = `Бюджет модели: ${state.budget}`;
  const loadEl = document.getElementById("stat-load");
  if (count > state.budget) {
    loadEl.textContent = "Превышен";
    loadEl.className = "stat-value danger";
  } else if (count > state.budget * 0.7) {
    loadEl.textContent = "Средняя";
    loadEl.className = "stat-value warn";
  } else {
    loadEl.textContent = "В норме";
    loadEl.className = "stat-value ok";
  }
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

async function init() {
  setupTabs();

  const modelSelect = document.getElementById("model-select");
  modelSelect.addEventListener("change", async () => {
    state.model = modelSelect.value;
    await refreshModelProfile();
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
