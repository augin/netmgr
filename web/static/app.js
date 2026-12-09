"use strict";

/* ---------------- состояние ---------------- */

const state = {
  user: null,
  csrf: null,
  activeJob: null,   // незавершённое применение сетевых настроек
  timer: null,
};

/* ---------------- API ---------------- */

async function api(path, options = {}) {
  const method = options.method || "GET";
  const opts = {
    method,
    headers: { Accept: "application/json" },
    credentials: "same-origin",
  };
  if (options.body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(options.body);
  }
  if (method !== "GET" && method !== "HEAD" && state.csrf) {
    opts.headers["X-CSRF-Token"] = state.csrf;
  }

  let res;
  try {
    res = await fetch(path, opts);
  } catch (e) {
    throw new Error("нет связи с сервером");
  }
  const text = await res.text();
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch { data = { error: text }; }
  }
  if (res.status === 401) {
    state.user = null;
    state.csrf = null;
    showLogin();
    throw new Error((data && data.error) || "требуется вход в систему");
  }
  if (!res.ok) {
    throw new Error((data && data.error) || ("ошибка сервера: " + res.status));
  }
  return data;
}

/* ---------------- утилиты ---------------- */

const ESC_MAP = {
  "&": "\x26amp;",
  "<": "\x26lt;",
  ">": "\x26gt;",
  '"': "\x26quot;",
  "'": "\x26#39;",
};

function esc(value) {
  return String(value == null ? "" : value).replace(/[&<>"']/g, (ch) => ESC_MAP[ch]);
}

function el(html) {
  const tpl = document.createElement("template");
  tpl.innerHTML = html.trim();
  return tpl.content.firstElementChild;
}

function $(sel, root) { return (root || document).querySelector(sel); }
function $$(sel, root) { return Array.from((root || document).querySelectorAll(sel)); }

function toast(message, kind) {
  const node = $("#toast");
  node.textContent = message;
  node.className = "toast " + (kind === "err" ? "toast-err" : "toast-ok");
  clearTimeout(node._hideTimer);
  node._hideTimer = setTimeout(() => node.classList.add("hidden"), 5000);
}

function fmtUptime(seconds) {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d} д ${h} ч`;
  if (h > 0) return `${h} ч ${m} мин`;
  return `${m} мин`;
}

function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(d) ? "—" : d.toLocaleString("ru-RU");
}

/* ---------------- модальное окно ---------------- */

function openModal(title, bodyNode, actions) {
  const modal = $("#modal");
  $("#modal-title").textContent = title;
  const body = $("#modal-body");
  body.innerHTML = "";
  if (bodyNode) body.appendChild(bodyNode);

  const foot = $("#modal-foot");
  foot.innerHTML = "";
  (actions || []).forEach((action) => {
    const btn = el(`<button class="btn ${action.primary ? "btn-primary" : ""} ${action.danger ? "btn-danger" : ""}" type="button">${esc(action.label)}</button>`);
    btn.addEventListener("click", () => action.onClick && action.onClick(body, btn));
    foot.appendChild(btn);
  });
  modal.classList.remove("hidden");
}

function closeModal() {
  $("#modal").classList.add("hidden");
  $("#modal-body").innerHTML = "";
  $("#modal-foot").innerHTML = "";
}

$("#modal-close").addEventListener("click", closeModal);
$("#modal").addEventListener("click", (e) => {
  if (e.target === $("#modal")) closeModal();
});

function confirmDialog(title, text, onConfirm) {
  openModal(title, el(`<div><p>${esc(text)}</p></div>`), [
    { label: "Отмена", onClick: closeModal },
    { label: "Продолжить", danger: true, onClick: () => { closeModal(); onConfirm(); } },
  ]);
}

/* ---------------- вёрстка страниц ---------------- */

function setChrome(authed) {
  $("#nav").classList.toggle("hidden", !authed);
  $("#userbox").classList.toggle("hidden", !authed);
  $("#username").textContent = authed ? state.user : "";
}

function showLogin() {
  closeModal();
  setChrome(false);
  const view = $("#view");
  view.innerHTML = "";
  const card = el(`
    <div class="login-wrap">
      <div class="login-card">
        <span class="brand"><span class="brand-mark">net</span>mgr</span>
        <h1>Вход в систему</h1>
        <p class="subtitle">Управление сетью Debian</p>
        <form id="login-form">
          <div class="field">
            <label for="login-user">Пользователь</label>
            <input id="login-user" name="username" autocomplete="username" required autofocus>
          </div>
          <div class="field">
            <label for="login-pass">Пароль</label>
            <input id="login-pass" name="password" type="password" autocomplete="current-password" required>
          </div>
          <div id="login-error"></div>
          <button class="btn btn-primary" type="submit" style="width:100%">Войти</button>
        </form>
      </div>
    </div>`);
  view.appendChild(card);

  $("#login-form", card).addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("button[type=submit]", card);
    btn.disabled = true;
    try {
      const data = await api("/api/login", {
        method: "POST",
        body: {
          username: $("#login-user", card).value.trim(),
          password: $("#login-pass", card).value,
        },
      });
      state.user = data.user;
      state.csrf = data.csrf_token;
      setChrome(true);
      location.hash = "#/overview";
      render();
      toast("Вход выполнен");
    } catch (err) {
      $("#login-error", card).innerHTML = `<div class="alert alert-err">${esc(err.message)}</div>`;
      btn.disabled = false;
    }
  });
}

/* ---------------- обзор ---------------- */

async function renderOverview() {
  const data = await api("/api/overview");
  const view = $("#view");
  view.innerHTML = `
    <h1>Обзор</h1>
    <p class="subtitle">Состояние сети и маршрутизации</p>
    <div id="job-slot"></div>
    <div class="cards">
      <div class="card">
        <div class="label">Хост</div>
        <div class="value">${esc(data.hostname)}</div>
        <div class="hint">служба работает ${esc(fmtUptime(data.uptime_seconds))}</div>
      </div>
      <div class="card">
        <div class="label">Интерфейсы</div>
        <div class="value">${data.interfaces_up} / ${data.interfaces_all}</div>
        <div class="hint">активных / всего</div>
      </div>
      <div class="card">
        <div class="label">IP-форвардинг</div>
        <div class="value">${data.forwarding ? '<span class="badge badge-up">включён</span>' : '<span class="badge badge-down">выключен</span>'}</div>
        <div class="hint">net.ipv4.ip_forward</div>
      </div>
      <div class="card">
        <div class="label">NAT</div>
        <div class="value">${data.nat_enabled ? '<span class="badge badge-up">включён</span>' : '<span class="badge badge-down">выключен</span>'}</div>
        <div class="hint">${data.nat_interfaces && data.nat_interfaces.length ? esc(data.nat_interfaces.join(", ")) : "интерфейсы не выбраны"}</div>
      </div>
      <div class="card">
        <div class="label">Проброс портов</div>
        <div class="value">${data.forwards_active} / ${data.port_forwards}</div>
        <div class="hint">активных правил / всего</div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Интерфейсы</h2>
          <p>Физические и виртуальные устройства</p>
        </div>
        <a class="btn btn-sm" href="#/interfaces">Настроить</a>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Имя</th><th>Состояние</th><th>MAC</th><th>MTU</th><th>Адреса</th></tr></thead>
          <tbody>
            ${data.interfaces.map((i) => `
              <tr>
                <td class="mono">${esc(i.name)}</td>
                <td>${i.up ? '<span class="badge badge-up">UP</span>' : '<span class="badge badge-down">DOWN</span>'}</td>
                <td class="mono">${esc(i.mac || "—")}</td>
                <td>${esc(i.mtu)}</td>
                <td class="mono">${i.addresses && i.addresses.length ? esc(i.addresses.join(", ")) : "—"}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Маршруты</h2>
          <p>Таблица маршрутизации IPv4 и IPv6</p>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Назначение</th><th>Шлюз</th><th>Устройство</th><th>Источник</th><th>Протокол</th><th>Метрика</th></tr></thead>
          <tbody>
            ${(data.routes || []).map((r) => `
              <tr>
                <td class="mono">${esc(r.dst || "default")}</td>
                <td class="mono">${esc(r.gateway || "—")}</td>
                <td class="mono">${esc(r.dev || "—")}</td>
                <td class="mono">${esc(r.prefsrc || "—")}</td>
                <td>${esc(r.protocol || "—")}</td>
                <td>${r.metric || 0}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>`;
  mountJobNotice(data.pending_jobs || []);
}

/* ---------------- интерфейсы ---------------- */

function ifaceForm(cfg, exists) {
  const extras = (cfg.extra || [])
    .map((o) => (o.value ? `${o.key} ${o.value}` : o.key))
    .join("\n");
  const node = el(`
    <div>
      <div class="form-grid">
        <div class="field">
          <label for="f-name">Имя интерфейса</label>
          <input id="f-name" value="${esc(cfg.name || "")}" ${exists ? "readonly" : ""} placeholder="eth0">
          <div class="help">Имя устройства в Linux, например eth0 или ens224</div>
        </div>
        <div class="field">
          <label for="f-family">Семейство протоколов</label>
          <select id="f-family">
            <option value="inet" ${cfg.family !== "inet6" ? "selected" : ""}>inet (IPv4)</option>
            <option value="inet6" ${cfg.family === "inet6" ? "selected" : ""}>inet6 (IPv6)</option>
          </select>
        </div>
        <div class="field">
          <label for="f-method">Метод настройки</label>
          <select id="f-method">
            ${["static", "dhcp", "manual", "loopback"].map((m) =>
              `<option value="${m}" ${cfg.method === m ? "selected" : ""}>${m}</option>`).join("")}
          </select>
        </div>
        <div class="field">
          <label for="f-address">Адрес и префикс (CIDR)</label>
          <input id="f-address" value="${esc(cfg.address || "")}" placeholder="192.0.2.10/24">
        </div>
        <div class="field">
          <label for="f-gateway">Шлюз по умолчанию</label>
          <input id="f-gateway" value="${esc(cfg.gateway || "")}" placeholder="192.0.2.1">
        </div>
        <div class="field">
          <label for="f-dns">DNS-серверы</label>
          <input id="f-dns" value="${esc((cfg.dns || []).join(" "))}" placeholder="1.1.1.1 8.8.8.8">
        </div>
      </div>

      <div class="field">
        <label>Включение при загрузке</label>
        <div class="checks">
          <label class="check"><input type="checkbox" id="f-auto" ${cfg.auto ? "checked" : ""}> auto (поднимать автоматически)</label>
          <label class="check"><input type="checkbox" id="f-hotplug" ${cfg.allow_hotplug ? "checked" : ""}> allow-hotplug (при подключении кабеля)</label>
        </div>
      </div>

      <div class="field">
        <label for="f-extra">Дополнительные опции</label>
        <textarea id="f-extra" placeholder="mtu 1500
hwaddress ether 00:11:22:33:44:55">${esc(extras)}</textarea>
        <div class="help">По одной опции на строку: «имя значение». Строки без отступов, формат interfaces(5).</div>
      </div>
    </div>`);
  return node;
}

function readIfaceForm(body, name) {
  const extras = $("#f-extra", body).value
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .map((line) => {
      const idx = line.search(/[\s]/);
      if (idx < 0) return { key: line, value: "" };
      return { key: line.slice(0, idx).trim(), value: line.slice(idx + 1).trim() };
    });

  return {
    name: ($("#f-name", body).value || name || "").trim(),
    family: $("#f-family", body).value,
    method: $("#f-method", body).value,
    auto: $("#f-auto", body).checked,
    allow_hotplug: $("#f-hotplug", body).checked,
    address: $("#f-address", body).value.trim(),
    gateway: $("#f-gateway", body).value.trim(),
    dns: $("#f-dns", body).value.split(/[\s,]+/).filter(Boolean),
    extra: extras,
  };
}

async function renderInterfaces() {
  const data = await api("/api/interfaces");
  const view = $("#view");
  view.innerHTML = `
    <h1>Сетевые интерфейсы</h1>
    <p class="subtitle">${esc(data.file_path)} — сохранение в файл, применение с защитой от потери доступа</p>
    <div id="job-slot"></div>
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Устройства</h2>
          <p>Изменения вступают в силу после нажатия «Применить». Если подтвердить работу не вовремя, настройки будут автоматически откачены.</p>
        </div>
        <button class="btn btn-primary" id="iface-add" type="button">Добавить конфигурацию</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Имя</th><th>Состояние</th><th>Адреса</th><th>Конфигурация</th><th>MAC</th><th></th></tr>
          </thead>
          <tbody>
            ${data.interfaces.map((i) => {
              const cfg = i.config;
              return `
              <tr>
                <td class="mono">${esc(i.name)}${i.alt_names && i.alt_names.length ? `<div class="muted" style="font-size:12px">${esc(i.alt_names.join(", "))}</div>` : ""}</td>
                <td>${i.up ? '<span class="badge badge-up">UP</span>' : '<span class="badge badge-down">DOWN</span>'}
                  <div class="muted" style="font-size:12px">${esc(i.state || "")}</div></td>
                <td class="mono">${i.addresses && i.addresses.length ? esc(i.addresses.join(", ")) : "—"}</td>
                <td class="mono">${cfg ? `${esc(cfg.method)}${cfg.address ? " · " + esc(cfg.address) : ""}${cfg.gateway ? " · gw " + esc(cfg.gateway) : ""}` : '<span class="muted">не описан</span>'}</td>
                <td class="mono">${esc(i.mac || "—")}</td>
                <td>
                  <div class="row">
                    <button class="btn btn-sm" data-edit="${esc(i.name)}" type="button">Настроить</button>
                    ${cfg ? `<button class="btn btn-sm" data-apply="${esc(i.name)}" type="button">Применить</button>` : ""}
                  </div>
                </td>
              </tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>
    </div>

    ${(data.orphan_configs || []).length ? `
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Конфигурации без устройства</h2>
          <p>Описаны в файле, но отсутствуют в системе</p>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Имя</th><th>Метод</th><th>Адрес</th><th></th></tr></thead>
          <tbody>
            ${data.orphan_configs.map((c) => `
              <tr>
                <td class="mono">${esc(c.name)}</td>
                <td class="mono">${esc(c.method)}</td>
                <td class="mono">${esc(c.address || "—")}</td>
                <td><button class="btn btn-sm btn-danger" data-del="${esc(c.name)}|${esc(c.family)}" type="button">Удалить</button></td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>` : ""}

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>${esc(data.file_path)}</h2>
          <p>Текущее содержимое файла конфигурации</p>
        </div>
      </div>
      <pre class="code">${esc(data.file)}</pre>
    </div>`;

  mountJobNotice(data.pending_jobs || []);

  $("#iface-add").addEventListener("click", () => {
    openIfaceModal({ family: "inet", method: "static", auto: true, dns: [], extra: [] }, false);
  });

  $$("[data-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const name = btn.getAttribute("data-edit");
      const iface = data.interfaces.find((i) => i.name === name);
      openIfaceModal(iface.config || { name, family: "inet", method: "static", auto: true, dns: [], extra: [] }, true);
    });
  });

  $$("[data-apply]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const name = btn.getAttribute("data-apply");
      const iface = data.interfaces.find((i) => i.name === name);
      confirmDialog(
        "Применение настроек",
        `Перезапустить интерфейс ${name}? Соединение с сервером может прерваться на несколько секунд.`,
        async () => {
          try {
            const res = await api(`/api/interfaces/${encodeURIComponent(name)}/apply`, {
              method: "POST",
              body: iface.config || {},
            });
            afterApply(res);
            render();
          } catch (err) {
            toast(err.message, "err");
            render();
          }
        });
    });
  });

  $$("[data-del]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const [name, family] = btn.getAttribute("data-del").split("|");
      confirmDialog("Удаление конфигурации",
        `Удалить описание интерфейса ${name} (${family}) из файла конфигурации?`,
        async () => {
          try {
            await api(`/api/interfaces/${encodeURIComponent(name)}/${encodeURIComponent(family)}`, { method: "DELETE" });
            toast("Конфигурация удалена");
            render();
          } catch (err) {
            toast(err.message, "err");
          }
        });
    });
  });
}

function openIfaceModal(cfg, exists) {
  const body = ifaceForm(cfg, exists);
  const name = cfg.name || "";
  openModal(exists ? `Интерфейс ${name}` : "Новая конфигурация", body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Сохранить",
      onClick: async (root) => {
        const form = readIfaceForm(root, name);
        if (!form.name) { toast("Укажите имя интерфейса", "err"); return; }
        try {
          await api(`/api/interfaces/${encodeURIComponent(form.name)}`, { method: "PUT", body: form });
          closeModal();
          toast("Конфигурация сохранена (не применена)");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
    {
      label: "Сохранить и применить",
      primary: true,
      onClick: async (root) => {
        const form = readIfaceForm(root, name);
        if (!form.name) { toast("Укажите имя интерфейса", "err"); return; }
        confirmDialog("Применение настроек",
          `Перезапустить интерфейс ${form.name}? Соединение с сервером может прерваться. ` +
          "Если работа не будет подтверждена, настройки автоматически вернутся в исходное состояние.",
          async () => {
            try {
              const res = await api(`/api/interfaces/${encodeURIComponent(form.name)}/apply`, {
                method: "POST",
                body: form,
              });
              closeModal();
              afterApply(res);
              render();
            } catch (err) {
              toast(err.message, "err");
              render();
            }
          });
      },
    },
  ]);
}

function afterApply(res) {
  if (res && res.job) {
    state.activeJob = {
      id: res.job.id,
      kind: res.job.kind || "interface",
      target: res.job.target || res.job.iface || "",
      expiresAt: res.job.expires_at,
      seconds: res.revert_seconds,
    };
    toast("Настройки применены. Подтвердите работу, иначе они будут отменены");
  } else if (res && res.output) {
    toast("Применение завершилось с ошибкой, выполнен откат", "err");
  }
}

/* ---------------- блок подтверждения применения ---------------- */

function mountJobNotice(pendingJobs) {
  if (!state.activeJob && pendingJobs && pendingJobs.length) {
    const job = pendingJobs.find((j) => j.status === "pending");
    if (job) {
      state.activeJob = {
        id: job.id,
        kind: job.kind || "interface",
        target: job.target || job.iface || "",
        expiresAt: job.expires_at,
      };
    }
  }
  const slot = $("#job-slot");
  if (!slot || !state.activeJob) return;
  const isFirewall = state.activeJob.kind === "firewall";
  const title = isFirewall
    ? "Правила межсетевого экрана применены"
    : `Интерфейс ${esc(state.activeJob.target)} перезапущен`;
  slot.innerHTML = `
    <div class="notice">
      <div class="grow">
        <strong>${title}.</strong>
        <div class="muted">Если доступ к серверу станет недоступен, изменения будут автоматически отменены через <span class="countdown" data-countdown>—</span></div>
      </div>
      <button class="btn btn-primary" id="job-confirm" type="button">Настройки работают — подтвердить</button>
      <button class="btn btn-danger" id="job-revert" type="button">Вернуть прежние</button>
    </div>`;
  updateCountdown();

  const job = state.activeJob;
  $("#job-confirm").addEventListener("click", async () => {
    try {
      await api(`/api/jobs/${encodeURIComponent(job.id)}/confirm`, { method: "POST" });
      state.activeJob = null;
      toast("Настройки подтверждены");
      render();
    } catch (err) {
      toast(err.message, "err");
    }
  });
  $("#job-revert").addEventListener("click", async () => {
    try {
      await api(`/api/jobs/${encodeURIComponent(job.id)}/revert`, { method: "POST" });
      state.activeJob = null;
      toast("Настройки откачены");
      render();
    } catch (err) {
      toast(err.message, "err");
    }
  });
}

function updateCountdown() {
  const node = $("[data-countdown]");
  if (!node || !state.activeJob) return;
  const left = Math.max(0, Math.round((new Date(state.activeJob.expiresAt) - new Date()) / 1000));
  node.textContent = left + " с";
}

/* ---------------- файрвол ---------------- */

async function renderFirewall() {
  const [fw, ifacesData] = await Promise.all([
    api("/api/firewall"),
    api("/api/interfaces"),
  ]);
  const names = ifacesData.interfaces.map((i) => i.name).filter((n) => n !== "lo");
  const view = $("#view");
  view.innerHTML = `
    <h1>NAT и проброс портов</h1>
    <p class="subtitle">Правила nftables в таблице ${esc(fw.table)}</p>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>IP-форвардинг</h2>
          <p>Пересылка пакетов между интерфейсами (net.ipv4.ip_forward), значение сохраняется в ${esc(fw.sysctl_file)}</p>
        </div>
        <label class="switch">
          <input type="checkbox" id="fw-forwarding" ${fw.forwarding ? "checked" : ""}>
          <span class="slider"></span>
        </label>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>NAT (маскарад)</h2>
          <p>Исходящий трафик подставляет адрес выбранного интерфейса. Выберите интерфейсы, через которые выходят в сеть (WAN).</p>
        </div>
        <label class="switch">
          <input type="checkbox" id="fw-nat" ${fw.nat_enabled ? "checked" : ""}>
          <span class="slider"></span>
        </label>
      </div>
      <div class="iface-picker" id="nat-interfaces">
        ${names.map((n) => `
          <label class="iface-option">
            <input type="checkbox" value="${esc(n)}" ${(fw.nat_interfaces || []).includes(n) ? "checked" : ""}>
            <span class="mono">${esc(n)}</span>
          </label>`).join("")}
      </div>
      <div class="row" style="margin-top:16px">
        <button class="btn btn-primary" id="nat-save" type="button">Применить NAT</button>
        <span class="muted">Изменения применяются сразу и сохраняются после перезагрузки</span>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Проброс портов</h2>
          <p>DNAT: входящее соединение на внешний порт перенаправляется на внутренний хост</p>
        </div>
        <button class="btn btn-primary" id="pf-add" type="button">Добавить правило</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Имя</th><th>Протокол</th><th>Внешний порт</th><th>Вход</th><th>Цель</th><th>Состояние</th><th></th></tr>
          </thead>
          <tbody>
            ${(fw.port_forwards || []).length ? fw.port_forwards.map((p) => `
              <tr>
                <td>${esc(p.name)}</td>
                <td class="mono">${esc(p.protocol)}</td>
                <td class="mono">${esc(p.external_port)}</td>
                <td class="mono">${esc(p.interface || "любой")}</td>
                <td class="mono">${esc(p.target_ip)}:${esc(p.target_port)}</td>
                <td>${p.enabled ? '<span class="badge badge-up">включено</span>' : '<span class="badge badge-down">выключено</span>'}</td>
                <td>
                  <div class="row">
                    <button class="btn btn-sm" data-pf-edit="${esc(p.id)}" type="button">Изменить</button>
                    <button class="btn btn-sm btn-danger" data-pf-del="${esc(p.id)}" type="button">Удалить</button>
                  </div>
                </td>
              </tr>`).join("") : '<tr><td colspan="7" class="muted">Правил пока нет</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Правила nftables</h2>
          <p>Текущая генерация, применяемая к таблице ${esc(fw.table)}</p>
        </div>
        <button class="btn btn-sm" id="nft-refresh" type="button">Показать активные правила</button>
      </div>
      <pre class="code" id="nft-rules">${esc(fw.rendered_rules)}</pre>
    </div>`;

  $("#fw-forwarding").addEventListener("change", async (e) => {
    try {
      await api("/api/firewall/forwarding", { method: "PUT", body: { enabled: e.target.checked } });
      toast(e.target.checked ? "IP-форвардинг включён" : "IP-форвардинг выключен");
    } catch (err) {
      e.target.checked = !e.target.checked;
      toast(err.message, "err");
    }
  });

  $("#nat-save").addEventListener("click", async () => {
    const enabled = $("#fw-nat").checked;
    const selected = $$("#nat-interfaces input:checked").map((i) => i.value);
    if (enabled && selected.length === 0) {
      toast("Выберите хотя бы один интерфейс для NAT", "err");
      return;
    }
    try {
      await api("/api/firewall/nat", { method: "PUT", body: { enabled, interfaces: selected } });
      toast("Настройки NAT применены");
      render();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  $("#pf-add").addEventListener("click", () => openPfModal(null, names));
  $$("[data-pf-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const pf = (fw.port_forwards || []).find((p) => p.id === btn.getAttribute("data-pf-edit"));
      if (pf) openPfModal(pf, names);
    });
  });
  $$("[data-pf-del]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.getAttribute("data-pf-del");
      const pf = (fw.port_forwards || []).find((p) => p.id === id);
      confirmDialog("Удаление правила",
        `Удалить правило проброса «${pf ? pf.name : id}»?`,
        async () => {
          try {
            await api(`/api/portforwards/${encodeURIComponent(id)}`, { method: "DELETE" });
            toast("Правило удалено");
            render();
          } catch (err) {
            toast(err.message, "err");
          }
        });
    });
  });

  $("#nft-refresh").addEventListener("click", async () => {
    try {
      const data = await api("/api/nft");
      $("#nft-rules").textContent = data.live || data.rendered;
    } catch (err) {
      toast(err.message, "err");
    }
  });
}

function openPfModal(pf, names) {
  const isNew = !pf;
  const body = el(`
    <div>
      <div class="form-grid">
        <div class="field">
          <label for="p-name">Название правила</label>
          <input id="p-name" value="${esc(pf ? pf.name : "")}" placeholder="Веб-сервер">
        </div>
        <div class="field">
          <label for="p-proto">Протокол</label>
          <select id="p-proto">
            <option value="tcp" ${!pf || pf.protocol === "tcp" ? "selected" : ""}>tcp</option>
            <option value="udp" ${pf && pf.protocol === "udp" ? "selected" : ""}>udp</option>
          </select>
        </div>
        <div class="field">
          <label for="p-ext">Внешний порт</label>
          <input id="p-ext" type="number" min="1" max="65535" value="${pf ? esc(pf.external_port) : ""}" placeholder="443">
        </div>
        <div class="field">
          <label for="p-iface">Входящий интерфейс</label>
          <select id="p-iface">
            <option value="">любой</option>
            ${names.map((n) => `<option value="${esc(n)}" ${pf && pf.interface === n ? "selected" : ""}>${esc(n)}</option>`).join("")}
          </select>
          <div class="help">Обычно это интерфейс с «белым» адресом (WAN)</div>
        </div>
        <div class="field">
          <label for="p-target-ip">Целевой адрес (внутренний хост)</label>
          <input id="p-target-ip" value="${pf ? esc(pf.target_ip) : ""}" placeholder="192.168.1.10">
        </div>
        <div class="field">
          <label for="p-target-port">Целевой порт</label>
          <input id="p-target-port" type="number" min="1" max="65535" value="${pf ? esc(pf.target_port) : ""}" placeholder="80">
        </div>
      </div>
      <label class="check"><input type="checkbox" id="p-enabled" ${!pf || pf.enabled ? "checked" : ""}> Правило включено</label>
    </div>`);

  openModal(isNew ? "Новое правило проброса" : `Правило «${pf.name}»`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Сохранить",
      primary: true,
      onClick: async (root) => {
        const payload = {
          name: $("#p-name", root).value.trim(),
          protocol: $("#p-proto", root).value,
          external_port: parseInt($("#p-ext", root).value, 10),
          interface: $("#p-iface", root).value,
          target_ip: $("#p-target-ip", root).value.trim(),
          target_port: parseInt($("#p-target-port", root).value, 10),
          enabled: $("#p-enabled", root).checked,
        };
        try {
          if (isNew) {
            await api("/api/portforwards", { method: "POST", body: payload });
          } else {
            await api(`/api/portforwards/${encodeURIComponent(pf.id)}`, { method: "PUT", body: payload });
          }
          closeModal();
          toast("Правило сохранено и применено");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
}

/* ---------------- межсетевой экран ---------------- */

const DIR_LABELS = {
  input: "к серверу",
  forward: "транзит",
  output: "от сервера",
};

const ACTION_LABELS = {
  accept: "разрешить",
  drop: "отбросить",
  reject: "отклонить",
};

async function renderFilter() {
  const [data, ifacesData] = await Promise.all([
    api("/api/firewall/filter"),
    api("/api/interfaces"),
  ]);
  const names = ifacesData.interfaces.map((i) => i.name);

  // Рабочая копия: правки вносятся локально и применяются кнопкой «Применить».
  const work = {
    input_policy: data.filter.input_policy || "accept",
    forward_policy: data.filter.forward_policy || "accept",
    output_policy: data.filter.output_policy || "accept",
    rules: (data.filter.rules || []).map((r) => Object.assign({}, r)),
  };
  state.filterWork = work;

  const rulesRow = (r, idx) => `
    <tr>
      <td class="muted">${idx + 1}</td>
      <td>${esc(r.name)}
        ${r.enabled ? "" : '<div class="muted" style="font-size:12px">выключено</div>'}</td>
      <td>${esc(DIR_LABELS[r.direction] || r.direction)}</td>
      <td><span class="badge ${r.action === "accept" ? "badge-up" : r.action === "drop" ? "badge-err" : "badge-warn"}">${esc(ACTION_LABELS[r.action] || r.action)}</span></td>
      <td class="mono">${esc(r.protocol || "любой")}</td>
      <td class="mono">${esc(r.src_address || "везде")}${r.src_port ? ":" + esc(r.src_port) : ""}</td>
      <td class="mono">${esc(r.dst_address || "везде")}${r.dst_port ? ":" + esc(r.dst_port) : ""}</td>
      <td class="mono">${esc(r.interface || "любой")}</td>
      <td>
        <div class="row">
          <button class="btn btn-sm" data-fr-up="${idx}" type="button" title="Выше">↑</button>
          <button class="btn btn-sm" data-fr-down="${idx}" type="button" title="Ниже">↓</button>
          <button class="btn btn-sm" data-fr-edit="${idx}" type="button">Изменить</button>
          <button class="btn btn-sm btn-danger" data-fr-del="${idx}" type="button">Удалить</button>
        </div>
      </td>
    </tr>`;

  $("#view").innerHTML = `
    <h1>Межсетевой экран</h1>
    <p class="subtitle">Фильтрация пакетов (nftables, таблица inet netmgr): политики по умолчанию и правила</p>
    <div id="job-slot"></div>

    <div class="alert alert-warn">
      Правила применяются с защитой от блокировки: если вовремя не подтвердить работу,
      изменения автоматически отменяются и доступ к серверу восстанавливается.
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Политики по умолчанию</h2>
          <p>Что делать с пакетами, не подошедшим ни под одно правило. Внимание: политика «отбросить» для «к серверу» закрывает доступ ко всему, что не разрешено явно (панель, SSH).</p>
        </div>
      </div>
      <div class="form-grid">
        <div class="field">
          <label for="pol-input">Входящий трафик (к серверу)</label>
          <select id="pol-input">
            <option value="accept" ${work.input_policy === "accept" ? "selected" : ""}>разрешить</option>
            <option value="drop" ${work.input_policy === "drop" ? "selected" : ""}>отбросить</option>
          </select>
          <div class="help">input: запросы к самому серверу (панель, SSH, DNS и т.п.)</div>
        </div>
        <div class="field">
          <label for="pol-forward">Транзитный трафик</label>
          <select id="pol-forward">
            <option value="accept" ${work.forward_policy === "accept" ? "selected" : ""}>разрешить</option>
            <option value="drop" ${work.forward_policy === "drop" ? "selected" : ""}>отбросить</option>
          </select>
          <div class="help">forward: пакеты, идущие через сервер между сетями (маршрутизация)</div>
        </div>
        <div class="field">
          <label for="pol-output">Исходящий трафик (от сервера)</label>
          <select id="pol-output">
            <option value="accept" ${work.output_policy === "accept" ? "selected" : ""}>разрешить</option>
            <option value="drop" ${work.output_policy === "drop" ? "selected" : ""}>отбросить</option>
          </select>
          <div class="help">output: соединения, инициированные самим сервером</div>
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Правила</h2>
          <p>Проверяются сверху вниз, первое подошедшее правило решает судьбу пакета</p>
        </div>
        <div class="row">
          <button class="btn" id="filter-reset" type="button">Сбросить правки</button>
          <button class="btn" id="fr-add" type="button">Добавить правило</button>
          <button class="btn btn-primary" id="filter-apply" type="button">Применить</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>№</th><th>Имя</th><th>Направление</th><th>Действие</th><th>Протокол</th><th>Источник</th><th>Назначение</th><th>Интерфейс</th><th></th></tr>
          </thead>
          <tbody>
            ${work.rules.length ? work.rules.map(rulesRow).join("") : '<tr><td colspan="9" class="muted">Правил нет — работает только политика по умолчанию</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Базовые правила</h2>
          <p>Всегда присутствуют в цепочках и не отключаются</p>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Правило</th><th>Что делает</th></tr></thead>
          <tbody>
            ${(data.base_rules || []).map((b) => `<tr><td><strong>${esc(b.title)}</strong></td><td class="muted">${esc(b.detail)}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Правила nftables</h2>
          <p>Как набор выглядит в синтаксисе nftables (текущее применённое состояние)</p>
        </div>
      </div>
      <pre class="code">${esc(data.rendered_rules)}</pre>
    </div>`;

  mountJobNotice();

  const collect = () => {
    work.input_policy = $("#pol-input").value;
    work.forward_policy = $("#pol-forward").value;
    work.output_policy = $("#pol-output").value;
    return work;
  };

  $("#filter-apply").addEventListener("click", async () => {
    try {
      const res = await api("/api/firewall/filter", { method: "PUT", body: collect() });
      afterApply(res);
      render();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  $("#filter-reset").addEventListener("click", () => {
    toast("Правки сброшены");
    render();
  });

  $("#fr-add").addEventListener("click", () => {
    openRuleModal({ direction: "input", action: "accept", protocol: "tcp", enabled: true }, names, (rule) => {
      work.rules.push(rule);
      render();
    });
  });

  $$("[data-fr-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = parseInt(btn.getAttribute("data-fr-edit"), 10);
      openRuleModal(work.rules[idx], names, (rule) => {
        rule.id = work.rules[idx].id;
        work.rules[idx] = rule;
        render();
      });
    });
  });

  $$("[data-fr-del]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = parseInt(btn.getAttribute("data-fr-del"), 10);
      confirmDialog("Удаление правила",
        `Удалить правило «${work.rules[idx].name}»? Не забудьте применить изменения.`,
        () => {
          work.rules.splice(idx, 1);
          render();
        });
    });
  });

  $$("[data-fr-up]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = parseInt(btn.getAttribute("data-fr-up"), 10);
      if (idx > 0) {
        const tmp = work.rules[idx - 1];
        work.rules[idx - 1] = work.rules[idx];
        work.rules[idx] = tmp;
        render();
      }
    });
  });

  $$("[data-fr-down]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = parseInt(btn.getAttribute("data-fr-down"), 10);
      if (idx < work.rules.length - 1) {
        const tmp = work.rules[idx + 1];
        work.rules[idx + 1] = work.rules[idx];
        work.rules[idx] = tmp;
        render();
      }
    });
  });
}

function openRuleModal(rule, names, onSave) {
  const isNew = !rule.id;
  const body = el(`
    <div>
      <div class="form-grid">
        <div class="field">
          <label for="r-name">Название правила</label>
          <input id="r-name" value="${esc(rule.name || "")}" placeholder="Разрешить SSH из офиса">
        </div>
        <div class="field">
          <label for="r-direction">Направление</label>
          <select id="r-direction">
            <option value="input" ${rule.direction === "input" ? "selected" : ""}>к серверу (input)</option>
            <option value="forward" ${rule.direction === "forward" ? "selected" : ""}>транзит (forward)</option>
            <option value="output" ${rule.direction === "output" ? "selected" : ""}>от сервера (output)</option>
          </select>
        </div>
        <div class="field">
          <label for="r-action">Действие</label>
          <select id="r-action">
            <option value="accept" ${rule.action === "accept" ? "selected" : ""}>разрешить</option>
            <option value="drop" ${rule.action === "drop" ? "selected" : ""}>отбросить (молча)</option>
            <option value="reject" ${rule.action === "reject" ? "selected" : ""}>отклонить (с ответом)</option>
          </select>
        </div>
        <div class="field">
          <label for="r-proto">Протокол</label>
          <select id="r-proto">
            <option value="" ${!rule.protocol ? "selected" : ""}>любой</option>
            <option value="tcp" ${rule.protocol === "tcp" ? "selected" : ""}>tcp</option>
            <option value="udp" ${rule.protocol === "udp" ? "selected" : ""}>udp</option>
            <option value="icmp" ${rule.protocol === "icmp" ? "selected" : ""}>icmp (ping, IPv4)</option>
            <option value="icmpv6" ${rule.protocol === "icmpv6" ? "selected" : ""}>icmpv6 (IPv6)</option>
          </select>
        </div>
        <div class="field">
          <label for="r-src">Адрес источника</label>
          <input id="r-src" value="${esc(rule.src_address || "")}" placeholder="192.168.1.0/24 — пусто, если любой">
        </div>
        <div class="field">
          <label for="r-dst">Адрес назначения</label>
          <input id="r-dst" value="${esc(rule.dst_address || "")}" placeholder="— пусто, если любой">
        </div>
        <div class="field">
          <label for="r-sport">Порты источника</label>
          <input id="r-sport" value="${esc(rule.src_port || "")}" placeholder="1024-65535 или 80,443">
        </div>
        <div class="field">
          <label for="r-dport">Порты назначения</label>
          <input id="r-dport" value="${esc(rule.dst_port || "")}" placeholder="22 или 80,443,8000-8010">
        </div>
        <div class="field">
          <label for="r-iface">Интерфейс</label>
          <select id="r-iface">
            <option value="">любой</option>
            ${names.map((n) => `<option value="${esc(n)}" ${rule.interface === n ? "selected" : ""}>${esc(n)}</option>`).join("")}
          </select>
          <div class="help">Для направления «к серверу» — входящий, для «от сервера» — исходящий</div>
        </div>
      </div>
      <label class="check"><input type="checkbox" id="r-enabled" ${rule.enabled ? "checked" : ""}> Правило включено</label>
    </div>`);

  openModal(isNew ? "Новое правило" : `Правило «${rule.name}»`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Сохранить",
      primary: true,
      onClick: (root) => {
        const payload = {
          id: rule.id || "",
          name: $("#r-name", root).value.trim(),
          enabled: $("#r-enabled", root).checked,
          direction: $("#r-direction", root).value,
          action: $("#r-action", root).value,
          protocol: $("#r-proto", root).value,
          src_address: $("#r-src", root).value.trim(),
          dst_address: $("#r-dst", root).value.trim(),
          src_port: $("#r-sport", root).value.trim(),
          dst_port: $("#r-dport", root).value.trim(),
          interface: $("#r-iface", root).value,
        };
        if (!payload.name) {
          toast("Укажите название правила", "err");
          return;
        }
        closeModal();
        onSave(payload);
      },
    },
  ]);
}

/* ---------------- журнал ---------------- */

async function renderLog() {
  const data = await api("/api/audit");
  const rows = (data.entries || []).map((line) => {
    const parts = line.split("\t");
    const fields = {};
    parts.slice(1).forEach((p) => {
      const idx = p.indexOf("=");
      if (idx > 0) fields[p.slice(0, idx)] = p.slice(idx + 1);
    });
    return { ts: parts[0], user: fields.user, ip: fields.ip, action: fields.action, detail: fields.detail };
  });

  $("#view").innerHTML = `
    <h1>Журнал действий</h1>
    <p class="subtitle">Аудит изменений конфигурации, последние ${rows.length} записей</p>
    <div class="panel">
      <div class="table-wrap">
        <table>
          <thead><tr><th>Время (UTC)</th><th>Пользователь</th><th>IP</th><th>Действие</th><th>Детали</th></tr></thead>
          <tbody>
            ${rows.length ? rows.map((r) => `
              <tr>
                <td class="mono">${esc(r.ts)}</td>
                <td>${esc(r.user)}</td>
                <td class="mono">${esc(r.ip)}</td>
                <td><span class="badge badge-accent">${esc(r.action)}</span></td>
                <td>${esc(r.detail)}</td>
              </tr>`).join("") : '<tr><td colspan="5" class="muted">Журнал пуст</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>`;
}

/* ---------------- пароль ---------------- */

async function renderPassword() {
  const view = $("#view");
  view.innerHTML = `
    <h1>Смена пароля</h1>
    <p class="subtitle">Пароль администратора ${esc(state.user)}</p>
    <div class="panel" style="max-width:520px">
      <form id="pw-form">
        <div class="field">
          <label for="pw-current">Текущий пароль</label>
          <input id="pw-current" type="password" autocomplete="current-password" required>
        </div>
        <div class="field">
          <label for="pw-new">Новый пароль</label>
          <input id="pw-new" type="password" autocomplete="new-password" required>
          <div class="help">Не менее 12 символов</div>
        </div>
        <div class="field">
          <label for="pw-repeat">Повторите новый пароль</label>
          <input id="pw-repeat" type="password" autocomplete="new-password" required>
        </div>
        <div id="pw-error"></div>
        <button class="btn btn-primary" type="submit">Сменить пароль</button>
      </form>
    </div>`;

  $("#pw-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const current = $("#pw-current").value;
    const next = $("#pw-new").value;
    const repeat = $("#pw-repeat").value;
    const errBox = $("#pw-error");
    errBox.innerHTML = "";
    if (next.length < 12) {
      errBox.innerHTML = '<div class="alert alert-err">Новый пароль должен содержать не менее 12 символов</div>';
      return;
    }
    if (next !== repeat) {
      errBox.innerHTML = '<div class="alert alert-err">Пароли не совпадают</div>';
      return;
    }
    try {
      await api("/api/password", { method: "POST", body: { current, new: next } });
      toast("Пароль изменён");
      e.target.reset();
    } catch (err) {
      errBox.innerHTML = `<div class="alert alert-err">${esc(err.message)}</div>`;
    }
  });
}

/* ---------------- маршрутизация страниц ---------------- */

const routes = {
  "/overview": renderOverview,
  "/interfaces": renderInterfaces,
  "/filter": renderFilter,
  "/firewall": renderFirewall,
  "/log": renderLog,
  "/password": renderPassword,
};

async function render() {
  if (!state.user) {
    showLogin();
    return;
  }
  setChrome(true);
  const path = (location.hash || "#/overview").slice(1);
  const handler = routes[path] || renderOverview;

  $$("#nav a").forEach((a) => {
    a.classList.toggle("active", a.getAttribute("href") === "#" + path);
  });

  try {
    await handler();
    mountJobNotice();
  } catch (err) {
    $("#view").innerHTML = `<div class="alert alert-err">${esc(err.message)}</div>`;
  }
}

window.addEventListener("hashchange", render);

/* ---------------- запуск ---------------- */

async function boot() {
  $("#logout-btn").addEventListener("click", async () => {
    try {
      await api("/api/logout", { method: "POST" });
    } catch (e) { /* сессия уже могла истечь */ }
    state.user = null;
    state.csrf = null;
    state.activeJob = null;
    showLogin();
  });

  state.timer = setInterval(() => {
    updateCountdown();
    if (state.activeJob && new Date(state.activeJob.expiresAt) < new Date()) {
      state.activeJob = null;
      toast("Настройки не подтверждены — выполнен автоматический откат");
      render();
    }
  }, 1000);

  try {
    const sess = await api("/api/session");
    state.user = sess.user;
    state.csrf = sess.csrf_token;
    $("#footer-version").textContent = sess.version ? "v" + sess.version : "";
    render();
  } catch (e) {
    showLogin();
  }
}

boot();
