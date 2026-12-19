"use strict";

/* ================= состояние ================= */

// Сохранение небольших UI-настроек (выбранные вкладки) между
// перезагрузками страницы.
function prefGet(key, def) {
  try {
    const v = localStorage.getItem(key);
    return v == null ? def : v;
  } catch (e) {
    return def;
  }
}

function prefSet(key, value) {
  try {
    if (value == null || value === "") localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch (e) { /* localStorage недоступен */ }
}

const state = {
  user: null,
  csrf: null,
  activeJob: null,
  fwTab: "rules",
  routingTab: "nat",
  vpnTab: (() => {
    const v = prefGet("netmgr.vpnTab", "wireguard");
    return v === "awg" || v === "warp" || v === "proton" ? v : "wireguard";
  })(),
  vpnServerTab: prefGet("netmgr.vpnServerTab", null),
  fircTab: "groups",
  fircSince: 0,
  fircLog: [],
  fircBoot: "",
  fircMonView: "overview",
  fircMonPaused: false,
  fircMonTimer: null,
  fircMon: null,
  timer: null,
};

/* ================= API ================= */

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

/* ================= утилиты ================= */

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

// Форматирование размера в байтах: 1.2 ГБ.
function fmtBytes(value) {
  const units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  let v = Number(value);
  if (!isFinite(v) || v < 0) return "—";
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

// Загрузка CPU: 1 / 5 / 15 минут.
function fmtLoad(sys) {
  const f = (v) => (Number(v) || 0).toFixed(2);
  return `${f(sys.load1)} / ${f(sys.load5)} / ${f(sys.load15)}`;
}

// Память: занято из общего объёма.
function fmtMem(sys) {
  const total = Number(sys.mem_total) || 0;
  const available = Number(sys.mem_available) || 0;
  return `${fmtBytes(total - available)} из ${fmtBytes(total)}`;
}

// Скорость в битах (как в Keenetic: «16,1 Мбит/с»).
function fmtBits(value) {
  const units = ["бит/с", "кбит/с", "Мбит/с", "Гбит/с"];
  let v = Number(value);
  if (!isFinite(v) || v < 0) return "—";
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  return `${v.toLocaleString("ru-RU", { maximumFractionDigits: i === 0 ? 0 : 1 })} ${units[i]}`;
}

// Время работы в формате Keenetic: «5 дн. 04:46:41».
function fmtUptimeFull(seconds) {
  const s = Math.max(0, Math.floor(Number(seconds) || 0));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const p = (n) => String(n).padStart(2, "0");
  return `${d} дн. ${p(h)}:${p(m)}:${p(s % 60)}`;
}

// Текущие дата и время: «09.12.2026 17:22:43».
function fmtNow() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, "0");
  return `${p(d.getDate())}.${p(d.getMonth() + 1)}.${d.getFullYear()} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

/* ================= трафик: опрос и графики ================= */

const traffic = {
  samples: [], // {t, ifaces: {name: {rxRate, txRate}}, cpuPct, memPct}
  last: null, // предыдущий снимок сырых счётчиков
  timer: null,
  limit: 120, // 120 замеров × 3 с ≈ 6 минут истории
};

function startTrafficPolling() {
  if (traffic.timer) return;
  sampleTraffic();
  traffic.timer = setInterval(sampleTraffic, 3000);
}

function stopTrafficPolling() {
  if (traffic.timer) {
    clearInterval(traffic.timer);
    traffic.timer = null;
  }
}

async function sampleTraffic() {
  try {
    const data = await api("/api/traffic");
    const now = Date.now() / 1000;
    const prev = traffic.last;

    let cpuPct = null;
    if (prev && prev.cpu && data.cpu) {
      const dTotal = data.cpu.total - prev.cpu.total;
      const dIdle = data.cpu.idle - prev.cpu.idle;
      if (dTotal > 0) cpuPct = Math.max(0, Math.min(100, (1 - dIdle / dTotal) * 100));
    }
    const memPct = data.mem && data.mem.total
      ? (1 - data.mem.available / data.mem.total) * 100
      : null;

    const raw = {};
    const ifaces = {};
    (data.interfaces || []).forEach((i) => {
      let rxRate = 0;
      let txRate = 0;
      const p = prev && prev.ifaces[i.name];
      if (p) {
        const dt = now - prev.t;
        if (dt > 0) {
          rxRate = Math.max(0, ((i.rx_bytes - p.rx) / dt) * 8);
          txRate = Math.max(0, ((i.tx_bytes - p.tx) / dt) * 8);
        }
      }
      raw[i.name] = { rx: i.rx_bytes, tx: i.tx_bytes };
      ifaces[i.name] = { rxRate, txRate, info: i };
    });

    traffic.last = { t: now, ifaces: raw, cpu: data.cpu };
    if (Array.isArray(data.samples) && data.samples.length) {
      // Историю ведёт служба — графики после перезагрузки страницы
      // продолжаются с прежней историей, а не с нуля.
      traffic.samples = data.samples.slice(-traffic.limit);
    } else {
      traffic.samples.push({ t: now, ifaces, cpuPct, memPct });
      while (traffic.samples.length > traffic.limit) traffic.samples.shift();
    }

    updateMonitoring(data);
  } catch (e) {
    /* панель обновится при следующем опросе */
  }
}

// Обновление динамических частей карточек (без перерисовки страницы).
function updateMonitoring(data) {
  if (!$("#inet-blocks")) return;

  (data.interfaces || []).forEach((i) => {
    const chartHost = document.getElementById("chart-" + i.name);
    if (chartHost) chartHost.innerHTML = speedChartSVG(i.name);

    const last = traffic.samples[traffic.samples.length - 1];
    const cur = last && last.ifaces[i.name];
    const rxEl = document.getElementById("rate-rx-" + i.name);
    const txEl = document.getElementById("rate-tx-" + i.name);
    if (rxEl) rxEl.textContent = fmtBits(cur ? cur.rxRate : 0);
    if (txEl) txEl.textContent = fmtBits(cur ? cur.txRate : 0);

    const trxEl = document.getElementById("tot-rx-" + i.name);
    const ttxEl = document.getElementById("tot-tx-" + i.name);
    if (trxEl) trxEl.textContent = fmtBytes(i.rx_bytes);
    if (ttxEl) ttxEl.textContent = fmtBytes(i.tx_bytes);

    const maxEl = document.getElementById("chartmax-" + i.name);
    if (maxEl) maxEl.textContent = fmtBits(chartMax(i.name));
  });

  // Графики перерисованы — вернуть полосу под курсор, если мышь
  // осталась над графиком.
  applyChartHover();

  const hist = (key) => traffic.samples.map((s) => (s[key] == null ? 0 : s[key]));
  const sparkCpu = $("#spark-cpu");
  if (sparkCpu) sparkCpu.innerHTML = sparklineSVG(hist("cpuPct"), 100);
  const sparkMem = $("#spark-mem");
  if (sparkMem) sparkMem.innerHTML = sparklineSVG(hist("memPct"), 100);

  const last = traffic.samples[traffic.samples.length - 1];
  const cpuVal = $("#val-cpu");
  if (cpuVal) cpuVal.textContent = last && last.cpuPct != null ? `${last.cpuPct.toFixed(0)}%` : "—";
  const memVal = $("#val-mem");
  if (memVal && data.mem) {
    memVal.textContent = `${(last && last.memPct != null ? last.memPct.toFixed(0) : "—")}% (${fmtBytes(data.mem.total - data.mem.available)} / ${fmtBytes(data.mem.total)})`;
  }
  const timeVal = $("#val-time");
  if (timeVal) timeVal.textContent = fmtNow();
  const connVal = $("#val-conn");
  if (connVal) {
    connVal.textContent = data.conntrack
      ? `${data.conntrack.count.toLocaleString("ru-RU")} / ${data.conntrack.max.toLocaleString("ru-RU")}`
      : "—";
  }
}

// Максимум шкалы графика интерфейса.
function chartMax(name) {
  let max = 0;
  traffic.samples.forEach((s) => {
    const it = s.ifaces[name];
    if (it) max = Math.max(max, it.rxRate, it.txRate);
  });
  return niceCeil(max || 1);
}

function niceCeil(v) {
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  return Math.ceil(v / p) * p;
}

// SVG-график скорости интерфейса (приём/передача) в духе Keenetic.
// Геометрия общая с наведением (bindChartTooltip), чтобы прицел
// попадал в ту же точку, что и нарисованная линия.
const CHART_GEO = { W: 600, H: 150, padL: 6, padR: 6, padT: 10, padB: 22 };

function speedChartSVG(name) {
  const series = traffic.samples.map((s) => {
    const it = s.ifaces[name];
    return { t: s.t, rx: it ? it.rxRate : 0, tx: it ? it.txRate : 0 };
  });
  if (series.length < 2) {
    return '<div class="chart-empty muted">Сбор данных…</div>';
  }

  const { W, H, padL, padR, padT, padB } = CHART_GEO;
  const max = chartMax(name);
  const x = (i) => padL + (i / (series.length - 1)) * (W - padL - padR);
  const y = (v) => padT + (1 - v / max) * (H - padT - padB);
  const line = (key) => series.map((p, i) => `${x(i).toFixed(1)},${y(p[key]).toFixed(1)}`).join(" ");
  const area = (key) =>
    `${padL},${(H - padB).toFixed(1)} ${line(key)} ${x(series.length - 1).toFixed(1)},${(H - padB).toFixed(1)}`;

  // Данные именно этой отрисовки: наведение сверяется с кривой
  // на экране, а не с живым массивом опроса.
  chartDrawn[name] = { series, max };

  const safe = name.replace(/[^a-zA-Z0-9]/g, "");
  const tFmt = (ts) => new Date(ts * 1000).toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit", second: "2-digit" });

  return `
    <svg class="chart-svg" viewBox="0 0 ${W} ${H}" data-iface="${esc(name)}">
      <defs>
        <linearGradient id="rxg${safe}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" class="chart-stop-rx-top"/>
          <stop offset="100%" class="chart-stop-rx-bottom"/>
        </linearGradient>
        <linearGradient id="txg${safe}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" class="chart-stop-tx-top"/>
          <stop offset="100%" class="chart-stop-tx-bottom"/>
        </linearGradient>
      </defs>
      <rect x="${padL}" y="${padT}" width="${W - padL - padR}" height="${H - padT - padB}" class="chart-frame"/>
      <polygon points="${area("tx")}" fill="url(#txg${safe})"/>
      <polygon points="${area("rx")}" fill="url(#rxg${safe})"/>
      <polyline points="${line("tx")}" class="chart-line-tx"/>
      <polyline points="${line("rx")}" class="chart-line-rx"/>
      <text x="${padL + 4}" y="${H - 6}" class="chart-label">${tFmt(series[0].t)}</text>
      <text x="${W - padR - 4}" y="${H - 6}" class="chart-label" text-anchor="end">${tFmt(series[series.length - 1].t)}</text>
      <g class="chart-hover" visibility="hidden">
        <rect class="chart-hover-band" x="0" y="${padT}" width="9" height="${H - padT - padB}"/>
        <line class="chart-hover-line" x1="0" y1="${padT}" x2="0" y2="${H - padB}"/>
        <circle class="chart-hover-dot dot-rx" r="3.5"/>
        <circle class="chart-hover-dot dot-tx" r="3.5"/>
      </g>
    </svg>`;
}

// Спарклайн загрузки (как ndw-load-chart в Keenetic).
function sparklineSVG(values, max) {
  const W = 160;
  const H = 20;
  const n = 60;
  const vals = values.slice(-n);
  const step = W / n;
  const bars = vals.map((v, i) => {
    const h = Math.max(1.5, (Math.max(0, v) / max) * H);
    return `<rect x="${(i * step).toFixed(1)}" y="${(H - h).toFixed(1)}" height="${h.toFixed(1)}" width="2" class="spark-bar"/>`;
  }).join("");
  return `<svg class="spark" width="${W}" height="${H}"><g>${bars}</g></svg>`;
}

// Наведение на график: плавная вертикальная полоса по курсору и
// значения, снятые с нарисованной кривой (делегирование — переживает
// перерисовку SVG).
const chartDrawn = {}; // данные последней отрисовки: {series, max}
let chartHover = null; // где мышь: {name, clientX, clientY}

function bindChartTooltip() {
  // Слушатель вешаем на корневой контейнер: графики живут в разных
  // карточках («Интернет» и «VPN»).
  const host = $("#view");
  if (!host || host._tooltipBound) return;
  host._tooltipBound = true;

  host.addEventListener("mousemove", (e) => {
    const svg = e.target.closest(".chart-svg");
    if (!svg) {
      hideChartTooltip();
      return;
    }
    chartHover = { name: svg.dataset.iface, clientX: e.clientX, clientY: e.clientY };
    applyChartHover();
  });

  host.addEventListener("mouseleave", hideChartTooltip);
}

// Рисует полосу и подсказку по сохранённой позиции мыши: вызывается
// при движении мыши и после каждой перерисовки графика.
function applyChartHover() {
  if (!chartHover) return;
  const svg = $$("#view .chart-svg").find((s) => s.dataset.iface === chartHover.name);
  const drawn = chartDrawn[chartHover.name];
  const tip = document.getElementById("tip-" + chartHover.name);
  const wrap = svg && svg.closest(".chart-wrap");
  if (!svg || !drawn || !tip || !wrap || drawn.series.length < 2) {
    hideChartTooltip();
    return;
  }
  const { series, max } = drawn;
  const { W, H, padL, padR, padT, padB } = CHART_GEO;

  // Точные координаты внутри viewBox: полоса идёт плавно по курсору,
  // без прыжков между замерами.
  const pt = svg.createSVGPoint();
  pt.x = chartHover.clientX;
  pt.y = chartHover.clientY;
  const user = pt.matrixTransform(svg.getScreenCTM().inverse());
  const px = Math.max(padL, Math.min(W - padR, user.x));

  // Значения снимаются с кривой под полосой: линейная вставка между
  // соседними замерами ровно повторяет нарисованную линию.
  const f = ((px - padL) / (W - padL - padR)) * (series.length - 1);
  const i0 = Math.max(0, Math.min(series.length - 1, Math.floor(f)));
  const i1 = Math.min(series.length - 1, i0 + 1);
  const w = Math.max(0, Math.min(1, f - i0));
  const mix = (key) => series[i0][key] * (1 - w) + series[i1][key] * w;
  const rx = mix("rx");
  const tx = mix("tx");
  const t = series[i0].t * (1 - w) + series[i1].t * w;
  const y = (v) => padT + (1 - v / max) * (H - padT - padB);

  const hover = svg.querySelector(".chart-hover");
  if (hover) {
    hover.setAttribute("visibility", "visible");
    hover.querySelector(".chart-hover-band").setAttribute("x", (px - 4.5).toFixed(1));
    const line = hover.querySelector(".chart-hover-line");
    line.setAttribute("x1", px.toFixed(1));
    line.setAttribute("x2", px.toFixed(1));
    const drx = hover.querySelector(".dot-rx");
    drx.setAttribute("cx", px.toFixed(1));
    drx.setAttribute("cy", y(rx).toFixed(1));
    const dtx = hover.querySelector(".dot-tx");
    dtx.setAttribute("cx", px.toFixed(1));
    dtx.setAttribute("cy", y(tx).toFixed(1));
  }

  tip.innerHTML = `
    <div class="tt-time">${esc(new Date(t * 1000).toLocaleTimeString("ru-RU"))}</div>
    <div class="tt-row"><span class="chart-dot dot-rx"></span><span>Прием</span><strong>${esc(fmtBits(rx))}</strong></div>
    <div class="tt-row"><span class="chart-dot dot-tx"></span><span>Передача</span><strong>${esc(fmtBits(tx))}</strong></div>`;
  tip.classList.remove("hidden");

  // Подсказка — у вертикальной полосы, а не у курсора.
  const at = svg.createSVGPoint();
  at.x = px;
  at.y = padT;
  const scr = at.matrixTransform(svg.getScreenCTM());
  const wrapRect = wrap.getBoundingClientRect();
  const lineX = scr.x - wrapRect.left;
  let left = lineX + 12;
  if (left + 170 > wrapRect.width) left = lineX - 182;
  tip.style.left = `${Math.max(0, left)}px`;
  tip.style.top = `${Math.max(0, scr.y - wrapRect.top + 4)}px`;
}

function hideChartTooltip() {
  chartHover = null;
  $$(".chart-tooltip").forEach((t) => t.classList.add("hidden"));
  $$(".chart-hover").forEach((g) => g.setAttribute("visibility", "hidden"));
}

/* ================= названия интерфейсов (WAN, LAN…) ================= */

const LABEL_PRESETS = ["WAN", "LAN", "DMZ", "VPN", "Wi-Fi", "Магистраль"];

// Отображение интерфейса: «WAN (ens224)», без названия — просто имя.
function ifaceTitle(name, labels) {
  if (!name) return "Любой";
  const map = labels || state.labels || {};
  const label = map[name];
  return label ? `${label} (${name})` : name;
}

function collectLabels(interfaces, extra) {
  const map = Object.assign({}, extra || {});
  (interfaces || []).forEach((i) => {
    if (i.label) map[i.name] = i.label;
  });
  return map;
}

function openLabelModal(name, labels, onSave) {
  const current = (labels || {})[name] || "";
  const body = el(`<div>
    <div class="form-grid">
      ${fld("lb-name", "Название интерфейса", current, { help: "Например: WAN, LAN, DMZ. Имя устройства: " + name })}
    </div>
    <div class="row mt-10">
      ${LABEL_PRESETS.map((p) => `<button class="btn btn-sm" data-preset="${esc(p)}" type="button">${esc(p)}</button>`).join("")}
    </div>
  </div>`);

  body.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-preset]");
    if (btn) $("#lb-name", body).value = btn.getAttribute("data-preset");
  });

  openModal(`Название: ${name}`, body, [
    { label: "Убрать название", danger: true, onClick: () => { closeModal(); onSave(""); } },
    { label: "Отмена", onClick: closeModal },
    {
      label: "Сохранить",
      primary: true,
      onClick: (root) => {
        // Значение читаем до закрытия: closeModal стирает форму.
        const value = $("#lb-name", root).value.trim();
        closeModal();
        onSave(value);
      },
    },
  ]);
}

async function saveLabels(labels) {
  try {
    const res = await api("/api/labels", { method: "PUT", body: { labels } });
    state.labels = res.labels || {};
    toast("Название сохранено");
    render();
  } catch (err) {
    toast(err.message, "err");
  }
}

/* ================= компоненты форм (стиль Keenetic) ================= */

function fld(id, label, value, opts = {}) {
  const type = opts.type || "text";
  const dis = opts.disabled ? "disabled" : "";
  const help = opts.help ? `<div class="help">${esc(opts.help)}</div>` : "";
  const cls = "field" + (opts.wide ? " wide" : "");
  return `<div class="${cls}">
    <input id="${id}" type="${type}" placeholder=" " value="${esc(value == null ? "" : value)}" ${dis}>
    <label for="${id}">${esc(label)}</label>${help}
  </div>`;
}

function sel(id, label, value, options, opts = {}) {
  const dis = opts.disabled ? "disabled" : "";
  const help = opts.help ? `<div class="help">${esc(opts.help)}</div>` : "";
  const cls = "field" + (opts.wide ? " wide" : "");
  const items = options.map((o) => {
    // Опция — пара [значение, подпись], объект {value, label}
    // или простая строка (тогда она и значение, и подпись).
    const pair = Array.isArray(o);
    const obj = !pair && o !== null && typeof o === "object";
    const v = pair ? o[0] : obj ? o.value : o;
    const l = pair ? o[1] : obj ? o.label : o;
    return `<option value="${esc(v)}" ${String(v) === String(value) ? "selected" : ""}>${esc(l)}</option>`;
  }).join("");
  return `<div class="${cls}">
    <select id="${id}" ${dis}>${items}</select>
    <label for="${id}">${esc(label)}</label>${help}
  </div>`;
}

function ta(id, label, value, opts = {}) {
  const help = opts.help ? `<div class="help">${esc(opts.help)}</div>` : "";
  return `<div class="field wide">
    <textarea id="${id}" placeholder=" ">${esc(value == null ? "" : value)}</textarea>
    <label for="${id}">${esc(label)}</label>${help}
  </div>`;
}

function chk(id, label, checked) {
  return `<label class="check"><input type="checkbox" id="${id}" ${checked ? "checked" : ""}> ${esc(label)}</label>`;
}

function switchRow(id, title, desc, checked) {
  return `<div class="switch-row">
    <div>
      <div class="title">${esc(title)}</div>
      <div class="desc">${esc(desc)}</div>
    </div>
    <label class="switch">
      <input type="checkbox" id="${id}" ${checked ? "checked" : ""}>
      <span class="slider"></span>
    </label>
  </div>`;
}

/* ================= модальное окно ================= */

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
  $("#modal").classList.remove("catalog-wide");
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

/* ================= вход ================= */

function setChrome(authed) {
  // Оболочка скрыта в разметке по умолчанию: до входа видна только форма.
  $("#sidebar").classList.toggle("hidden", !authed);
  $("#userbox").classList.toggle("hidden", !authed);
  $("#page-title").classList.toggle("hidden", !authed);
  if (authed && state.user) {
    $("#username").textContent = state.user;
    $("#avatar").textContent = (state.user[0] || "A").toUpperCase();
  }
}

function showLogin() {
  closeModal();
  setChrome(false);
  const view = $("#view");
  view.innerHTML = "";
  const card = el(`
    <div class="login-wrap">
      <div class="login-card">
        <div class="brand"><b>net</b>mgr</div>
        <h1>Вход в систему</h1>
        <p class="page-sub">Управление сетью</p>
        <form id="login-form">
          ${fld("login-user", "Пользователь", "")}
          ${fld("login-pass", "Пароль", "", { type: "password" })}
          <div id="login-error"></div>
          <button class="btn btn-primary btn-block" type="submit">Войти</button>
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
      location.hash = "#/dashboard";
      render();
      toast("Вход выполнен");
    } catch (err) {
      $("#login-error", card).innerHTML = `<div class="alert alert-err">${esc(err.message)}</div>`;
      btn.disabled = false;
    }
  });
}

/* ================= блок подтверждения изменений ================= */

function afterApply(res) {
  if (res && res.job) {
    state.activeJob = {
      id: res.job.id,
      kind: res.job.kind || "interface",
      target: res.job.target || "",
      expiresAt: res.job.expires_at,
    };
  }
}

function mountJobNotice(pendingJobs) {
  if (!state.activeJob && pendingJobs && pendingJobs.length) {
    const job = pendingJobs.find((j) => j.status === "pending");
    if (job) {
      state.activeJob = {
        id: job.id,
        kind: job.kind || "interface",
        target: job.target || "",
        expiresAt: job.expires_at,
      };
    }
  }
  const slot = $("#job-slot");
  if (!slot || !state.activeJob) return;
  const isFirewall = state.activeJob.kind === "firewall";
  const title = isFirewall
    ? "Изменения применены"
    : `Интерфейс ${esc(ifaceTitle(state.activeJob.target))} перезапущен`;
  slot.innerHTML = `
    <div class="notice">
      <div class="grow">
        <strong>${title}.</strong>
        <div class="muted">Если доступ к серверу станет недоступен, изменения будут автоматически отменены через <span class="countdown" data-countdown>—</span></div>
      </div>
      <button class="btn btn-primary" id="job-confirm" type="button">Всё работает — подтвердить</button>
      <button class="btn btn-danger" id="job-revert" type="button">Вернуть прежние</button>
    </div>`;
  updateCountdown();

  const job = state.activeJob;
  $("#job-confirm").addEventListener("click", async () => {
    try {
      await api(`/api/jobs/${encodeURIComponent(job.id)}/confirm`, { method: "POST" });
      state.activeJob = null;
      toast("Изменения подтверждены");
      render();
    } catch (err) {
      toast(err.message, "err");
    }
  });
  $("#job-revert").addEventListener("click", async () => {
    try {
      await api(`/api/jobs/${encodeURIComponent(job.id)}/revert`, { method: "POST" });
      state.activeJob = null;
      toast("Изменения отменены");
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

/* ================= Мониторинг ================= */

// Блок интерфейса в карточке «Интернет» (как wan-connection в Keenetic):
// статус, график скорости, легенда и свойства.
function wanBlockHTML(i, data) {
  const title = i.label ? `${i.label} (${i.name})` : i.name;
  const v4 = (i.addresses || []).find((a) => !String(a).includes(":"));
  const mask = v4 ? prefixToMask(String(v4).split("/")[1] || "32") : "";
  const isWAN = data.internet && data.internet.interface === i.name;
  const ether = i.mac && i.mac !== "00:00:00:00:00:00";
  return `
  <div class="wan-block">
    <div class="wan-head">
      <div class="wan-title">
        <strong>${esc(title)}</strong>
        <span class="muted">${ether ? "Ethernet" : "Виртуальный"}</span>
        ${i.up ? '<span class="badge badge-up"><span class="dot"></span>Подключено</span>' : '<span class="badge badge-down">Отключено</span>'}
      </div>
    </div>
    <div class="chart-wrap">
      <div class="chart-max" id="chartmax-${esc(i.name)}">—</div>
      <div id="chart-${esc(i.name)}"><div class="chart-empty muted">Сбор данных…</div></div>
      <div class="chart-tooltip hidden" id="tip-${esc(i.name)}"></div>
    </div>
    <div class="chart-legend">
      <span class="legend-item"><span class="chart-dot dot-rx"></span>Прием: <strong id="rate-rx-${esc(i.name)}">—</strong></span>
      <span class="legend-item"><span class="chart-dot dot-tx"></span>Передача: <strong id="rate-tx-${esc(i.name)}">—</strong></span>
    </div>
    <div class="kv">
      <div class="kv-row"><span class="k">IP-адрес</span><span class="v mono">${esc((i.addresses || []).join(", ") || "—")}</span></div>
      ${mask ? `<div class="kv-row"><span class="k">Маска подсети</span><span class="v mono">${esc(mask)}</span></div>` : ""}
      ${isWAN && data.internet.gateway ? `<div class="kv-row"><span class="k">Шлюз</span><span class="v mono">${esc(data.internet.gateway)}</span></div>` : ""}
      <div class="kv-row"><span class="k">MAC-адрес</span><span class="v mono">${esc(i.mac || "—")}</span></div>
      ${Number(i.speed) > 0 ? `<div class="kv-row"><span class="k">Скорость линии</span><span class="v">${esc(i.speed)} Мбит/с</span></div>` : ""}
      <div class="kv-row"><span class="k">Принято</span><span class="v" id="tot-rx-${esc(i.name)}">${esc(fmtBytes(i.rx_bytes))}</span></div>
      <div class="kv-row"><span class="k">Отправлено</span><span class="v" id="tot-tx-${esc(i.name)}">${esc(fmtBytes(i.tx_bytes))}</span></div>
    </div>
  </div>`;
}

// Строка таблицы интерфейсов на странице «Мониторинг».
function monitorIfaceRow(i) {
  return `
    <tr>
      <td>${i.label ? `<strong>${esc(i.label)}</strong> <span class="muted mono">(${esc(i.name)})</span>` : `<span class="mono">${esc(i.name)}</span>`}</td>
      <td>${i.up ? '<span class="badge badge-up"><span class="dot"></span>UP</span>' : '<span class="badge badge-down">DOWN</span>'}</td>
      <td class="mono">${esc(i.mac || "—")}</td>
      <td>${esc(i.mtu)}</td>
      <td class="mono">${i.addresses && i.addresses.length ? esc(i.addresses.join(", ")) : "—"}</td>
    </tr>`;
}

async function renderDashboard() {
  const [data, fw, tr] = await Promise.all([
    api("/api/overview"),
    api("/api/firewall/filter"),
    api("/api/traffic"),
  ]);
  state.labels = collectLabels(data.interfaces, state.labels);
  const rules = fw.filter.rules || [];
  const activeRules = rules.filter((r) => r.enabled).length;
  const sys = data.system || {};

  // Графики и таблицы: основные интерфейсы и VPN — в раздельных блоках.
  const vpnSet = new Set(data.vpn_interfaces || []);
  const mainIfaces = data.interfaces.filter((i) => !vpnSet.has(i.name));
  const vpnIfaces = data.interfaces.filter((i) => vpnSet.has(i.name));
  const mainUp = mainIfaces.filter((i) => i.up).length;
  const vpnUp = vpnIfaces.filter((i) => i.up).length;
  // В карточке «Интернет» интерфейсы с включённым NAT — наверху
  // (стабильная сортировка: остальные сохраняют порядок).
  const natSet = data.nat_enabled ? new Set(data.nat_interfaces || []) : new Set();
  const mainCharts = (tr.interfaces || [])
    .filter((i) => !vpnSet.has(i.name))
    .sort((a, b) => (natSet.has(b.name) ? 1 : 0) - (natSet.has(a.name) ? 1 : 0));
  const vpnCharts = (tr.interfaces || []).filter((i) => vpnSet.has(i.name));

  $("#view").innerHTML = `
    <div id="job-slot"></div>

    <div class="cards cards-wide">
      <div class="card card-lg">
        <div class="card-head">
          <div class="card-icon">
            <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="10" cy="10" r="7.5"/><path d="M2.5 10h15M10 2.5c2.5 2 2.5 13 0 15M10 2.5c-2.5 2-2.5 13 0 15"/></svg>
          </div>
          <h3>Интернет</h3>
        </div>
        <div id="inet-blocks">
          ${mainCharts.length ? mainCharts.map((i) => wanBlockHTML(i, data)).join("") : '<div class="muted">Нет интерфейсов</div>'}
        </div>
      </div>

      <div class="card card-lg" id="system-card">
        <div class="card-head">
          <div class="card-icon">
            <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="5" y="5" width="10" height="10" rx="2"/><path d="M8 2.5v2M12 2.5v2M8 15.5v2M12 15.5v2M2.5 8h2M2.5 12h2M15.5 8h2M15.5 12h2"/></svg>
          </div>
          <h3>О системе</h3>
        </div>
        <div class="sys-group-title">Система</div>
        <div class="kv">
          <div class="kv-row"><span class="k">ЦП</span><span class="v sys-chart"><span id="spark-cpu"></span><span id="val-cpu">—</span></span></div>
          <div class="kv-row"><span class="k">ОЗУ</span><span class="v sys-chart"><span id="spark-mem"></span><span id="val-mem">—</span></span></div>
          <div class="kv-row"><span class="k">Время работы</span><span class="v">${esc(fmtUptimeFull(sys.uptime_seconds || 0))}</span></div>
          <div class="kv-row"><span class="k">Текущее время</span><span class="v" id="val-time">${esc(fmtNow())}</span></div>
          <div class="kv-row"><span class="k">Активные соединения</span><span class="v" id="val-conn">—</span></div>
        </div>
        <div class="sys-group-title">Обновления системы</div>
        <div class="kv">
          <div class="kv-row"><span class="k">Версия ОС</span><span class="v">${esc(sys.os || "—")}</span></div>
          <div class="kv-row"><span class="k">Ядро</span><span class="v mono">${esc(sys.kernel || "—")}</span></div>
          <div class="kv-row"><span class="k">Версия ПО</span><span class="v mono">netmgr ${esc(sys.version || "")}</span></div>
        </div>
      </div>
    </div>

    ${vpnCharts.length ? `
    <div class="cards cards-wide">
      <div class="card card-lg">
        <div class="card-head">
          <div class="card-icon">
            <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M10 2.5l6 2.5v4.5c0 3.6-2.4 6.3-6 7.5-3.6-1.2-6-3.9-6-7.5V5l6-2.5z"/><path d="M7.5 10l1.8 1.8 3.2-3.6"/></svg>
          </div>
          <h3>VPN</h3>
        </div>
        <div id="vpn-blocks">
          ${vpnCharts.map((i) => wanBlockHTML(i, data)).join("")}
        </div>
      </div>
    </div>` : ""}

    <div class="cards">
      <div class="card">
        <div class="label">Интерфейсы</div>
        <div class="value">${mainUp} / ${mainIfaces.length}</div>
        <div class="hint">активных / всего</div>
      </div>
      <div class="card">
        <div class="label">IP-форвардинг</div>
        <div class="value small">${data.forwarding ? '<span class="badge badge-up"><span class="dot"></span>включён</span>' : '<span class="badge badge-down">выключен</span>'}</div>
        <div class="hint">net.ipv4.ip_forward</div>
      </div>
      <div class="card">
        <div class="label">NAT</div>
        <div class="value small">${data.nat_enabled ? '<span class="badge badge-up"><span class="dot"></span>включён</span>' : '<span class="badge badge-down">выключен</span>'}</div>
        <div class="hint">${data.nat_interfaces && data.nat_interfaces.length ? esc(data.nat_interfaces.map((n) => ifaceTitle(n)).join(", ")) : "интерфейсы не выбраны"}</div>
      </div>
      <div class="card">
        <div class="label">Межсетевой экран</div>
        <div class="value">${activeRules}</div>
        <div class="hint">активных правил из ${rules.length}</div>
      </div>
      <div class="card">
        <div class="label">Проброс портов</div>
        <div class="value">${data.forwards_active} / ${data.port_forwards}</div>
        <div class="hint">активных правил / всего</div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div><h2>Интерфейсы</h2><p>Состояние сетевых устройств</p></div>
        <a class="btn btn-sm" href="#/interfaces">Настроить</a>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Имя</th><th>Состояние</th><th>MAC</th><th>MTU</th><th>Адреса</th></tr></thead>
          <tbody>
            ${mainIfaces.length ? mainIfaces.map((i) => monitorIfaceRow(i)).join("") : '<tr><td colspan="5" class="muted">Нет интерфейсов</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    ${vpnIfaces.length ? `
    <div class="panel">
      <div class="panel-head">
        <div><h2>VPN</h2><p>Туннели WireGuard и AmneziaWG — поднято ${vpnUp} из ${vpnIfaces.length}</p></div>
        <a class="btn btn-sm" href="#/vpn">Настроить</a>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Имя</th><th>Состояние</th><th>MAC</th><th>MTU</th><th>Адреса</th></tr></thead>
          <tbody>
            ${vpnIfaces.map((i) => monitorIfaceRow(i)).join("")}
          </tbody>
        </table>
      </div>
    </div>` : ""}

    <div class="panel">
      <div class="panel-head">
        <div><h2>Маршруты</h2><p>Таблица маршрутизации IPv4 и IPv6</p></div>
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
  bindChartTooltip();
  startTrafficPolling();
}

/* ================= Интерфейсы ================= */

async function renderInterfaces() {
  const data = await api("/api/interfaces");
  state.labels = collectLabels(data.interfaces, data.labels);
  // VPN-интерфейсы (WireGuard, AmneziaWG) настраиваются на своей
  // вкладке — в общем списке их не показываем.
  const vpnIfaces = new Set(data.vpn_interfaces || []);
  const shown = data.interfaces.filter((i) => !vpnIfaces.has(i.name));
  $("#view").innerHTML = `
    <p class="page-sub">${esc(data.file_path)} — изменения применяются с защитой от потери доступа</p>
    <div id="job-slot"></div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Сетевые интерфейсы</h2>
          <p>Если после применения настроек не подтвердить работу, они будут автоматически отменены</p>
        </div>
        <button class="btn btn-primary" id="iface-add" type="button">Добавить конфигурацию</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Имя</th><th>Состояние</th><th>Адреса</th><th>Конфигурация</th><th>MAC</th><th></th></tr></thead>
          <tbody>
            ${shown.map((i) => {
              const cfg = i.config;
              return `
              <tr>
                <td>
                  <strong>${esc(i.label || i.name)}</strong>
                  ${i.label ? `<span class="muted mono">(${esc(i.name)})</span>` : ""}
                  ${i.alt_names && i.alt_names.length ? `<div class="muted small">${esc(i.alt_names.join(", "))}</div>` : ""}
                </td>
                <td>${i.up ? '<span class="badge badge-up"><span class="dot"></span>UP</span>' : '<span class="badge badge-down">DOWN</span>'}
                  <div class="muted small">${esc(i.state || "")}</div></td>
                <td class="mono">${i.addresses && i.addresses.length ? esc(i.addresses.join(", ")) : "—"}</td>
                <td class="mono">${cfg ? `${esc(cfg.method)}${cfg.address ? " · " + esc(cfg.address) : ""}${cfg.gateway ? " · gw " + esc(cfg.gateway) : ""}` : '<span class="muted">не описан</span>'}
                  ${cfg && cfg.extra_addresses && cfg.extra_addresses.length ? `<div class="muted small">+${cfg.extra_addresses.length} доп. IP: ${esc(cfg.extra_addresses.map((a) => a.address).join(", "))}</div>` : ""}</td>
                <td class="mono">${esc(i.mac || "—")}</td>
                <td>
                  <div class="row">
                    <button class="btn btn-sm" data-edit="${esc(i.name)}" type="button">Настроить</button>
                    ${cfg ? `<button class="btn btn-sm" data-addr="${esc(i.name)}" type="button">Дополнительные IP</button>` : ""}
                    ${cfg ? `<button class="btn btn-sm" data-apply="${esc(i.name)}" type="button">Применить</button>` : ""}
                    <button class="btn btn-sm btn-ghost" data-label="${esc(i.name)}" type="button" title="Задать название (WAN, LAN…)">✎ Название</button>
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
      <div class="panel-head"><div><h2>Конфигурации без устройства</h2><p>Описаны в файле, но отсутствуют в системе</p></div></div>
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
      <div class="panel-head"><div><h2>${esc(data.file_path)}</h2><p>Содержимое файла конфигурации</p></div></div>
      <pre class="code">${esc(data.file)}</pre>
    </div>`;

  mountJobNotice(data.pending_jobs || []);

  $("#iface-add").addEventListener("click", () => {
    openIfaceModal({ family: "inet", method: "static", auto: true, dns: [], extra: [] }, false);
  });

  $$("[data-addr]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const name = btn.getAttribute("data-addr");
      const iface = data.interfaces.find((i) => i.name === name);
      openExtraIpsModal(iface.config || { name, family: "inet", method: "static" }, name, null);
    });
  });

  $$("[data-label]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const name = btn.getAttribute("data-label");
      openLabelModal(name, state.labels, (value) => {
        const next = Object.assign({}, state.labels);
        if (value) {
          next[name] = value;
        } else {
          delete next[name];
        }
        saveLabels(next);
      });
    });
  });

  $$("[data-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const name = btn.getAttribute("data-edit");
      const iface = data.interfaces.find((i) => i.name === name);
      openIfaceModal(iface.config || { name, family: "inet", method: "static", auto: true, dns: [], extra: [] }, true);
    });
  });

  $$("[data-apply]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const name = btn.getAttribute("data-apply");
      const iface = data.interfaces.find((i) => i.name === name);
      confirmDialog("Применение настроек",
        `Перезапустить интерфейс ${name}? Соединение с сервером может прерваться на несколько секунд.`,
        async () => {
          try {
            const res = await api(`/api/interfaces/${encodeURIComponent(name)}/apply`, {
              method: "POST",
              body: iface.config || {},
            });
            afterApply(res);
            toast("Настройки применены");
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
  const extras = (cfg.extra || [])
    .map((o) => (o.value ? `${o.key} ${o.value}` : o.key))
    .join("\n");

  const body = el(`<div>
    <div class="form-grid">
      ${fld("f-name", "Имя интерфейса", cfg.name || "", { disabled: exists, help: exists ? "" : "Например: eth0, ens224" })}
      ${sel("f-family", "Семейство протоколов", cfg.family === "inet6" ? "inet6" : "inet", [["inet", "inet (IPv4)"], ["inet6", "inet6 (IPv6)"]])}
      ${fld("f-address", "Адрес и префикс (CIDR)", cfg.address || "", { help: "Например: 192.0.2.10/24. Пусто — адрес по DHCP" })}
      ${fld("f-gateway", "Шлюз по умолчанию", cfg.gateway || "")}
      ${fld("f-dns", "DNS-серверы", (cfg.dns || []).join(" "), { help: "Через пробел: 1.1.1.1 8.8.8.8" })}
    </div>
    <div class="checks my-14">
      ${chk("f-auto", "auto — поднимать интерфейс при загрузке", cfg.auto)}
      ${chk("f-hotplug", "allow-hotplug — поднимать при подключении кабеля", cfg.allow_hotplug)}
    </div>
    ${ta("f-extra", "Дополнительные опции", extras, { help: "По одной на строку: «имя значение», формат interfaces(5). Например: mtu 1500" })}
  </div>`);

  const name = cfg.name || "";
  openModal(exists ? `Интерфейс ${name}` : "Новая конфигурация интерфейса", body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Дополнительные IP-адреса",
      onClick: (root) => {
        const form = readIfaceForm(root, name, cfg);
        form.extra_addresses = cfg.extra_addresses || [];
        closeModal();
        openExtraIpsModal(form, form.name || name, (merged) => openIfaceModal(merged, exists));
      },
    },
    {
      label: "Сохранить",
      onClick: async (root) => {
        const form = readIfaceForm(root, name, cfg);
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
        const form = readIfaceForm(root, name, cfg);
        if (!form.name) { toast("Укажите имя интерфейса", "err"); return; }
        confirmDialog("Применение настроек",
          `Перезапустить интерфейс ${form.name}? Соединение с сервером может прерваться. Если работа не будет подтверждена, настройки автоматически вернутся в исходное состояние.`,
          async () => {
            try {
              const res = await api(`/api/interfaces/${encodeURIComponent(form.name)}/apply`, {
                method: "POST",
                body: form,
              });
              closeModal();
              afterApply(res);
              toast("Настройки применены");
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

// Редактор дополнительных IP-адресов: список ip/префикс, шлюз, комментарий.
function openExtraIpsModal(cfg, name, onBack) {
  const rowHtml = (a) => `
    <div class="addr-row extra-ip-row">
      <input class="x-ip" placeholder="IP-адрес/префикс (10.0.0.5/24)" value="${esc(a.address || "")}">
      <input class="x-gw" placeholder="Шлюз (необязательно)" value="${esc(a.gateway || "")}">
      <input class="x-comment" placeholder="Комментарий" value="${esc(a.comment || "")}">
      <button class="btn btn-sm btn-danger x-del" type="button" title="Удалить адрес">✕</button>
    </div>`;

  const body = el(`<div>
    <p class="muted small">Каждый адрес добавляется к интерфейсу при его поднятии. Если указан шлюз, добавляется маршрут сети этого адреса через него.</p>
    <div id="x-list">${(cfg.extra_addresses || []).map(rowHtml).join("")}</div>
    <button class="btn btn-sm" id="x-add" type="button">Добавить адрес</button>
  </div>`);

  body.addEventListener("click", (e) => {
    if (e.target.closest("#x-add")) {
      $("#x-list", body).insertAdjacentHTML("beforeend", rowHtml({}));
    }
    const del = e.target.closest(".x-del");
    if (del) del.closest(".extra-ip-row").remove();
  });

  const collect = () => $$(".extra-ip-row", body).map((row) => ({
    address: $(".x-ip", row).value.trim(),
    gateway: $(".x-gw", row).value.trim(),
    comment: $(".x-comment", row).value.trim(),
  })).filter((a) => a.address);

  const payload = () => Object.assign({}, cfg, {
    name,
    extra_addresses: collect(),
  });

  const save = async (apply) => {
    const bodyData = payload();
    try {
      const url = `/api/interfaces/${encodeURIComponent(name)}` + (apply ? "/apply" : "");
      const res = await api(url, {
        method: apply ? "POST" : "PUT",
        body: bodyData,
      });
      closeModal();
      if (apply) {
        afterApply(res);
        toast("Настройки применены");
      } else {
        toast("Дополнительные адреса сохранены (не применены)");
      }
      render();
    } catch (err) {
      toast(err.message, "err");
    }
  };

  const actions = [];
  if (onBack) {
    actions.push({
      label: "Назад",
      onClick: () => {
        const merged = payload();
        closeModal();
        onBack(merged);
      },
    });
  }
  actions.push({ label: "Отмена", onClick: closeModal });
  actions.push({ label: "Сохранить", onClick: () => save(false) });
  actions.push({ label: "Сохранить и применить", primary: true, onClick: () => save(true) });

  openModal(`Дополнительные IP-адреса: ${ifaceTitle(name)}`, body, actions);
}

function readIfaceForm(body, name, cfg) {
  const extras = $("#f-extra", body).value
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .map((line) => {
      const idx = line.search(/\s/);
      if (idx < 0) return { key: line, value: "" };
      return { key: line.slice(0, idx).trim(), value: line.slice(idx + 1).trim() };
    });

  const address = $("#f-address", body).value.trim();

  // Метод настройки (interfaces(5)) в форме не показывается — он
  // подбирается сам: адрес задан — static, иначе прежний не-static
  // метод (manual, dhcp, ppp, loopback) или dhcp для новой записи.
  let method = "dhcp";
  if (cfg && ["manual", "loopback", "ppp"].includes(cfg.method)) {
    method = cfg.method;
  } else if (address) {
    method = "static";
  }

  return {
    name: ($("#f-name", body).value || name || "").trim(),
    family: $("#f-family", body).value,
    method,
    auto: $("#f-auto", body).checked,
    allow_hotplug: $("#f-hotplug", body).checked,
    address,
    gateway: $("#f-gateway", body).value.trim(),
    dns: $("#f-dns", body).value.split(/[\s,]+/).filter(Boolean),
    extra: extras,
    // Дополнительные адреса редактируются отдельной формой и сохраняются.
    extra_addresses: (cfg && cfg.extra_addresses) || [],
  };
}

/* ================= Межсетевой экран ================= */

const SERVICES = [
  ["tcp/20", "TCP/20 - Передача файлов (FTP)"],
  ["tcp/21", "TCP/21 - Передача файлов (FTP)"],
  ["tcp/22", "TCP/22 - Secure Shell (SSH)"],
  ["tcp/23", "TCP/23 - Удаленный терминал (Telnet)"],
  ["tcp/25", "TCP/25 - Передача электронной почты (SMTP)"],
  ["tcp/53", "TCP/53 - Служба DNS"],
  ["udp/53", "UDP/53 - Domain name service (DNS)"],
  ["tcp/80", "TCP/80 - Протокол HTTP"],
  ["tcp/110", "TCP/110 - Получение электронной почты (POP)"],
  ["tcp/123", "TCP/123 - Настройка даты и времени (NTP)"],
  ["udp/123", "UDP/123 - Настройка даты и времени (NTP)"],
  ["udp/137", "UDP/137 - Сопоставление NetBIOS-имён (WINS)"],
  ["udp/138", "UDP/138 - Дейтаграммы NetBIOS (NBDS)"],
  ["tcp/139", "TCP/139 - Сессии NetBIOS (NBSS)"],
  ["tcp/143", "TCP/143 - Получение электронной почты (IMAP)"],
  ["tcp/443", "TCP/443 - Протокол HTTPS"],
  ["tcp/445", "TCP/445 - MS Active Directory Services"],
  ["udp/500", "UDP/500 - ISAKMP/IKE"],
  ["udp/514", "UDP/514 - Syslog server"],
  ["tcp/515", "TCP/515 - Сетевая печать (LPR, LPD)"],
  ["tcp/554", "TCP/554 - Интернет-телефония (RTSP)"],
  ["udp/554", "UDP/554 - Интернет-телефония (RTSP)"],
  ["tcp/631", "TCP/631 - Сетевая печать (IPP)"],
  ["tcp/853", "TCP/853 - DNS-over-TLS"],
  ["udp/853", "UDP/853 - DNS-over-TLS"],
  ["tcp/993", "TCP/993 - Защищенный IMAP (IMAPS)"],
  ["tcp/995", "TCP/995 - Защищенный POP (POP3S)"],
  ["udp/995", "UDP/995 - Защищенный POP (POP3S)"],
  ["tcp/1080", "TCP/1080 - SOCKS"],
  ["udp/1080", "UDP/1080 - SOCKS"],
  ["tcp/1194", "TCP/1194 - OpenVPN"],
  ["udp/1194", "UDP/1194 - OpenVPN"],
  ["udp/1701", "UDP/1701 - Туннелирование L2TP"],
  ["tcp/1723", "TCP/1723 - Туннелирование PPTP"],
  ["tcp/3306", "TCP/3306 - Сервер MySQL"],
  ["tcp/3389", "TCP/3389 - Удалённый рабочий стол (RDP)"],
  ["udp/5060", "UDP/5060 - Интернет-телефония (SIP)"],
  ["tcp/5222", "TCP/5222 - XMPP (Jabber)"],
  ["tcp/5432", "TCP/5432 - Сервер PostgreSQL"],
  ["tcp/5900", "TCP/5900 - Удаленный рабочий стол (VNC)"],
];

const ACTION_LABELS = { accept: "Разрешить", drop: "Запретить", reject: "Отклонить" };
const DIR_LABELS = { input: "К серверу", forward: "Транзит", output: "От сервера" };
const PROTO_LABELS = { any: "Любой", tcp: "TCP", udp: "UDP", icmp: "ICMP", icmpv6: "ICMPv6", esp: "ESP", gre: "GRE", ipip: "IPIP" };

async function renderFilter() {
  if (state.fwTab === "forward") {
    return renderPortForwards();
  }
  const [data, ifacesData] = await Promise.all([
    api("/api/firewall/filter"),
    api("/api/interfaces"),
  ]);
  const names = ifacesData.interfaces.map((i) => i.name);
  state.labels = collectLabels(ifacesData.interfaces, ifacesData.labels);
  const rules = data.filter.rules || [];

  $("#view").innerHTML = `
    ${filterTabs()}
    <div id="job-slot"></div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Политика пакетного фильтра</h2>
          <p>Что делать с пакетами, не подошедшими ни под одно правило</p>
        </div>
      </div>
      <div class="form-grid">
        ${sel("pol-input", "Входящий трафик (к серверу)", data.filter.input_policy, [["accept", "Разрешить"], ["drop", "Запретить"]], { help: "input: запросы к самому серверу" })}
        ${sel("pol-forward", "Транзитный трафик", data.filter.forward_policy, [["accept", "Разрешить"], ["drop", "Запретить"]], { help: "forward: пакеты через сервер между сетями" })}
        ${sel("pol-output", "Исходящий трафик (от сервера)", data.filter.output_policy, [["accept", "Разрешить"], ["drop", "Запретить"]], { help: "output: соединения самого сервера" })}
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Правила межсетевого экрана</h2>
          <p>Правила проверяются сверху вниз — первое подошедшее правило решает судьбу пакета</p>
        </div>
        <button class="btn btn-primary" id="rule-add" type="button">Добавить правило</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th class="col-switch"></th><th>№</th><th>Имя</th><th>Интерфейс</th><th>Действие</th><th>Источник</th><th>Назначение</th><th>Протокол</th><th></th></tr>
          </thead>
          <tbody>
            ${rules.length ? rules.map((r, idx) => ruleRow(r, idx)).join("") : '<tr><td colspan="9" class="muted">Правил нет — работает только политика пакетного фильтра</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><div><h2>Базовые правила</h2><p>Всегда присутствуют в цепочках и не отключаются</p></div></div>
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
      <div class="panel-head"><div><h2>Правила nftables</h2><p>Текущее применённое состояние</p></div></div>
      <pre class="code">${esc(data.rendered_rules)}</pre>
    </div>`;

  mountJobNotice();

  const applyRules = async (nextRules) => {
    try {
      const res = await api("/api/firewall/filter", {
        method: "PUT",
        body: {
          input_policy: $("#pol-input") ? $("#pol-input").value : data.filter.input_policy,
          forward_policy: $("#pol-forward") ? $("#pol-forward").value : data.filter.forward_policy,
          output_policy: $("#pol-output") ? $("#pol-output").value : data.filter.output_policy,
          rules: nextRules,
        },
      });
      afterApply(res);
      toast("Изменения применены");
      render();
    } catch (err) {
      toast(err.message, "err");
      render();
    }
  };

  // Политики — сразу при изменении.
  ["pol-input", "pol-forward", "pol-output"].forEach((id) => {
    const node = $("#" + id);
    if (node) node.addEventListener("change", () => applyRules(rules));
  });

  $("#rule-add").addEventListener("click", () => {
    openRuleModal(null, names, (rule, position) => {
      const next = rules.slice();
      if (position === "top") next.unshift(rule);
      else next.push(rule);
      applyRules(next);
    });
  });

  $$("[data-rule-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = parseInt(btn.getAttribute("data-rule-edit"), 10);
      openRuleModal(rules[idx], names, (rule) => {
        const next = rules.slice();
        rule.id = rules[idx].id;
        next[idx] = rule;
        applyRules(next);
      });
    });
  });

  $$("[data-rule-toggle]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = parseInt(btn.getAttribute("data-rule-toggle"), 10);
      const next = rules.slice();
      next[idx] = Object.assign({}, rules[idx], { enabled: !rules[idx].enabled });
      applyRules(next);
    });
  });

  $$("[data-rule-del]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = parseInt(btn.getAttribute("data-rule-del"), 10);
      confirmDialog("Удаление правила",
        `Удалить правило «${rules[idx].name}»?`,
        () => {
          const next = rules.slice();
          next.splice(idx, 1);
          applyRules(next);
        });
    });
  });

  $$("[data-rule-up]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = parseInt(btn.getAttribute("data-rule-up"), 10);
      if (idx <= 0) return;
      const next = rules.slice();
      [next[idx - 1], next[idx]] = [next[idx], next[idx - 1]];
      applyRules(next);
    });
  });

  $$("[data-rule-down]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = parseInt(btn.getAttribute("data-rule-down"), 10);
      if (idx >= rules.length - 1) return;
      const next = rules.slice();
      [next[idx + 1], next[idx]] = [next[idx], next[idx + 1]];
      applyRules(next);
    });
  });
}

function filterTabs() {
  return `<div class="tabs">
    <button class="${state.fwTab === "rules" ? "active" : ""}" data-fwtab="rules" type="button">Пакетный фильтр</button>
    <button class="${state.fwTab === "forward" ? "active" : ""}" data-fwtab="forward" type="button">Проброс портов</button>
  </div>`;
}

function bindTabs() {
  $$("[data-fwtab]").forEach((b) => {
    b.addEventListener("click", () => {
      location.hash = b.getAttribute("data-fwtab") === "forward" ? "#/portforwards" : "#/filter";
    });
  });
  $$("[data-admintab]").forEach((b) => {
    b.addEventListener("click", () => {
      const tab = b.getAttribute("data-admintab");
      state.adminTab = tab === "tls" ? "tls" : tab === "addons" ? "addons" : "main";
      render();
    });
  });
  $$("[data-vpntab]").forEach((b) => {
    b.addEventListener("click", () => {
      const t = b.getAttribute("data-vpntab");
      state.vpnTab = t === "awg" || t === "warp" || t === "proton" ? t : "wireguard";
      prefSet("netmgr.vpnTab", state.vpnTab);
      render();
    });
  });
  $$("[data-routingtab]").forEach((b) => {
    b.addEventListener("click", () => {
      const tab = b.getAttribute("data-routingtab");
      state.routingTab = ["nat", "routes", "egress"].includes(tab) ? tab : "nat";
      render();
    });
  });
}

// Вкладки страницы «Маршрутизация и NAT».
function routingTabs() {
  return `<div class="tabs">
    <button class="${state.routingTab === "nat" ? "active" : ""}" data-routingtab="nat" type="button">NAT и форвардинг</button>
    <button class="${state.routingTab === "routes" ? "active" : ""}" data-routingtab="routes" type="button">Маршруты</button>
    <button class="${state.routingTab === "egress" ? "active" : ""}" data-routingtab="egress" type="button">Выход</button>
  </div>`;
}

// Вкладки страницы «VPN».
function vpnTabs() {
  const wgActive = state.vpnTab !== "awg" && state.vpnTab !== "warp" && state.vpnTab !== "proton";
  return `<div class="tabs">
    <button class="${wgActive ? "active" : ""}" data-vpntab="wireguard" type="button">WireGuard</button>
    <button class="${state.vpnTab === "awg" ? "active" : ""}" data-vpntab="awg" type="button">AWG (AmneziaWG)</button>
    <button class="${state.vpnTab === "warp" ? "active" : ""}" data-vpntab="warp" type="button">WARP</button>
    <button class="${state.vpnTab === "proton" ? "active" : ""}" data-vpntab="proton" type="button">ProtonVPN</button>
  </div>`;
}

// Вкладки страницы «Управление».
function adminTabs() {
  return `<div class="tabs">
    <button class="${state.adminTab === "tls" || state.adminTab === "addons" ? "" : "active"}" data-admintab="main" type="button">Основные</button>
    <button class="${state.adminTab === "tls" ? "active" : ""}" data-admintab="tls" type="button">TLS и ACME</button>
    <button class="${state.adminTab === "addons" ? "active" : ""}" data-admintab="addons" type="button">Дополнения</button>
  </div>`;
}

function ruleRow(r, idx) {
  return `
    <tr>
      <td>
        <label class="switch" title="Включить/выключить правило">
          <input type="checkbox" data-rule-toggle="${idx}" ${r.enabled ? "checked" : ""}>
          <span class="slider"></span>
        </label>
      </td>
      <td class="muted">${idx + 1}</td>
      <td><strong>${esc(r.name)}</strong></td>
      <td>${esc(ifaceTitle(r.interface))}<div class="muted small">${esc(DIR_LABELS[r.direction] || r.direction)}</div></td>
      <td><span class="badge ${r.action === "accept" ? "badge-up" : r.action === "drop" ? "badge-err" : "badge-warn"}">${esc(ACTION_LABELS[r.action] || r.action)}</span></td>
      <td class="mono">${esc(addrText(r.src_type, r.src_ip, r.src_mask))}</td>
      <td class="mono">${esc(addrText(r.dst_type, r.dst_ip, r.dst_mask))}</td>
      <td class="mono">${esc(protoText(r))}</td>
      <td>
        <div class="row">
          <button class="btn btn-sm btn-ghost" data-rule-up="${idx}" type="button" title="Выше">↑</button>
          <button class="btn btn-sm btn-ghost" data-rule-down="${idx}" type="button" title="Ниже">↓</button>
          <button class="btn btn-sm" data-rule-edit="${idx}" type="button">Изменить</button>
          <button class="btn btn-sm btn-danger" data-rule-del="${idx}" type="button">Удалить</button>
        </div>
      </td>
    </tr>`;
}

function addrText(type, ip, mask) {
  if (!type || type === "any") return "Любой";
  if (type === "host") return ip;
  const prefix = maskToPrefix(mask);
  return prefix ? `${ip}/${prefix}` : ip;
}

function protoText(r) {
  const parts = [];
  const label = PROTO_LABELS[r.protocol] || r.protocol || "Любой";
  parts.push(r.protocol === "custom" ? `Протокол ${r.protocol_code}` : label);
  if (r.icmp_type && r.icmp_type !== "none") {
    parts.push(r.icmp_type === "manual" ? `тип ${r.icmp_type_code}` : r.icmp_type);
  }
  if (r.dst_port_op && r.dst_port_op !== "any") {
    parts.push("порт назн. " + portOpText(r.dst_port_op, r.dst_port_from, r.dst_port_to));
  } else if (r.dst_port_from || r.dst_port_to) {
    // Порт задан при операторе «Любой» (старые данные) — показываем значение.
    const useRange = r.dst_port_to && r.dst_port_to !== r.dst_port_from;
    parts.push(`порт назн. ${portOpText(useRange ? "range" : "eq", r.dst_port_from, r.dst_port_to)}`);
  }
  if (r.src_port_op && r.src_port_op !== "any") {
    parts.push("порт ист. " + portOpText(r.src_port_op, r.src_port_from, r.src_port_to));
  } else if (r.src_port_from || r.src_port_to) {
    const useRange = r.src_port_to && r.src_port_to !== r.src_port_from;
    parts.push(`порт ист. ${portOpText(useRange ? "range" : "eq", r.src_port_from, r.src_port_to)}`);
  }
  return parts.join(", ");
}

function portOpText(op, from, to) {
  switch (op) {
    case "eq": return `= ${from}`;
    case "lt": return `< ${from}`;
    case "gt": return `> ${from}`;
    case "range": return `${from}–${to}`;
    default: return "Любой";
  }
}

function maskToPrefix(mask) {
  if (!mask) return "";
  if (/^\d+$/.test(mask)) return mask;
  const parts = mask.split(".").map(Number);
  if (parts.length !== 4) return "";
  let bits = 0;
  for (const p of parts) {
    let b = p;
    while (b > 0) { bits += b & 1; b >>= 1; }
  }
  return String(bits);
}

function maskOptions(v6) {
  const opts = [];
  const max = v6 ? 128 : 32;
  for (let p = max; p >= 1; p--) {
    let value;
    let label;
    if (v6) {
      value = String(p);
      label = `/${p}`;
    } else {
      value = prefixToMask(p);
      label = `${prefixToMask(p)} (/${p})`;
    }
    opts.push([value, label]);
  }
  return opts;
}

function prefixToMask(p) {
  const bits = (p >= 32 ? 0xffffffff : (0xffffffff << (32 - p)) >>> 0);
  return [(bits >>> 24) & 255, (bits >>> 16) & 255, (bits >>> 8) & 255, bits & 255].join(".");
}

function addrGroup(idPrefix, label, type, ip, mask) {
  return `
    <div class="addr-group">
      <div class="group-label">${esc(label)}</div>
      <div class="addr-row">
        ${sel(idPrefix + "-type", "Тип", type || "any", [["any", "Любой"], ["subnet", "Подсеть"], ["host", "IP-адрес"]])}
        ${fld(idPrefix + "-ip", "IP-адрес", ip || "")}
        ${sel(idPrefix + "-mask", "Маска подсети", mask || "255.255.255.0", maskOptions(false))}
      </div>
    </div>`;
}

function portGroup(idPrefix, label, op, from, to) {
  return `
    <div class="addr-group">
      <div class="group-label">${esc(label)}</div>
      <div class="addr-row">
        ${sel(idPrefix + "-op", "Номер порта", op || "any", [["any", "Любой"], ["eq", "Равен"], ["lt", "Меньше, чем"], ["gt", "Больше, чем"], ["range", "Диапазон"]])}
        ${fld(idPrefix + "-1", "Порт", from || "")}
        ${fld(idPrefix + "-2", "По", to || "")}
      </div>
    </div>`;
}

function openRuleModal(rule, names, onSave) {
  const isNew = !rule;
  const r = rule || {
    enabled: true, direction: "input", action: "accept",
    src_type: "any", dst_type: "any", protocol: "tcp",
    src_port_op: "any", dst_port_op: "any",
    icmp_type: "none",
  };

  // Определение сервиса (протокол + порт назначения) для селекта протокола.
  let protoValue = r.protocol || "any";
  if (r.protocol === "tcp" || r.protocol === "udp") {
    if (r.dst_port_op === "eq" && r.dst_port_from) {
      const svc = `${r.protocol}/${r.dst_port_from}`;
      if (SERVICES.some((s) => s[0] === svc)) protoValue = "svc:" + svc;
    }
  }

  const servicesHtml = SERVICES.map(([v, l]) => `<option value="svc:${esc(v)}" ${"svc:" + v === protoValue ? "selected" : ""}>${esc(l)}</option>`).join("");

  const body = el(`<div>
    <div class="checks mb-12">
      ${chk("r-enabled", "Включить правило", r.enabled)}
    </div>
    <div class="form-grid">
      ${fld("r-name", "Имя", r.name || "", { help: "Описание правила, например «SSH из офиса»" })}
      ${sel("r-iface", "Интерфейс", r.interface || "", [["", "Любой"]].concat(names.map((n) => [n, ifaceTitle(n)])))}
      ${sel("r-direction", "Направление трафика", r.direction || "input", [["input", "К серверу (input)"], ["forward", "Транзит (forward)"], ["output", "От сервера (output)"]])}
      ${sel("r-action", "Действие", r.action || "accept", [["accept", "Разрешить"], ["drop", "Запретить"], ["reject", "Отклонить (с уведомлением)"]])}
    </div>

    ${addrGroup("r-src", "IP-адрес источника", r.src_type, r.src_ip, r.src_mask)}
    ${addrGroup("r-dst", "IP-адрес назначения", r.dst_type, r.dst_ip, r.dst_mask)}

    <div class="form-grid mt-16">
      <div class="field wide">
        <select id="r-proto">
          <option value="any" ${protoValue === "any" ? "selected" : ""}>Любой</option>
          <option value="tcp" ${protoValue === "tcp" ? "selected" : ""}>TCP</option>
          <option value="udp" ${protoValue === "udp" ? "selected" : ""}>UDP</option>
          <option value="icmp" ${protoValue === "icmp" ? "selected" : ""}>ICMP</option>
          <option value="icmpv6" ${protoValue === "icmpv6" ? "selected" : ""}>ICMPv6</option>
          <option value="esp" ${protoValue === "esp" ? "selected" : ""}>ESP</option>
          <option value="gre" ${protoValue === "gre" ? "selected" : ""}>GRE</option>
          <option value="ipip" ${protoValue === "ipip" ? "selected" : ""}>IPIP</option>
          <option value="custom" ${protoValue === "custom" ? "selected" : ""}>Другой</option>
          <optgroup label="Сервисы">${servicesHtml}</optgroup>
        </select>
        <label for="r-proto">Протокол</label>
        <div class="help" id="r-proto-help"></div>
      </div>
      ${fld("r-proto-code", "Код протокола (0—255)", r.protocol_code || "")}
      ${sel("r-icmp-type", "Тип ICMP", r.icmp_type || "none", [
        ["none", "Не использовать"],
        ["echo-request", "echo-request"],
        ["echo-reply", "echo-reply"],
        ["nd-ns", "nd-ns (запрос соседа, IPv6)"],
        ["nd-na", "nd-na (объявление соседа, IPv6)"],
        ["router-solicitation", "router-solicitation (IPv6)"],
        ["router-advertisement", "router-advertisement (IPv6)"],
        ["manual", "Ввести вручную"],
      ])}
      ${fld("r-icmp-type-code", "Тип (0—255)", r.icmp_type_code || "")}
      ${fld("r-icmp-code", "Код (0—255)", r.icmp_code == null ? "" : r.icmp_code)}
    </div>

    ${portGroup("r-sport", "Номер порта источника", r.src_port_op, r.src_port_from, r.src_port_to)}
    ${portGroup("r-dport", "Номер порта назначения", r.dst_port_op, r.dst_port_from, r.dst_port_to)}

    ${isNew ? `<div class="form-grid mt-16">
      ${sel("r-position", "Приоритет", "top", [["top", "Начало"], ["bottom", "Конец"]], { help: "Позиция правила в списке" })}
    </div>` : ""}
  </div>`);

  // Динамическая видимость полей — как в форме Keenetic.
  const sync = () => {
    const root = body;
    const proto = $("#r-proto", root).value;
    const isService = proto.startsWith("svc:");
    const base = isService ? proto.slice(4).split("/")[0] : proto;

    $("#r-proto-code", root).closest(".field").style.display = base === "custom" ? "" : "none";
    const icmpish = base === "icmp" || base === "icmpv6";
    $("#r-icmp-type", root).closest(".field").style.display = icmpish ? "" : "none";
    const manualType = icmpish && $("#r-icmp-type", root).value === "manual";
    $("#r-icmp-type-code", root).closest(".field").style.display = manualType ? "" : "none";
    $("#r-icmp-code", root).closest(".field").style.display = icmpish ? "" : "none";

    const portish = base === "tcp" || base === "udp";
    const hidePorts = !portish || isService;
    ["r-sport", "r-dport"].forEach((p) => {
      $(`[id="${p}-op"]`, root).closest(".addr-group").style.display = portish ? "" : "none";
      $(`[id="${p}-2"]`, root).closest(".field").style.display =
        $(`[id="${p}-op"]`, root).value === "range" ? "" : "none";
    });
    const help = $("#r-proto-help", root);
    if (isService) {
      const [p, port] = proto.slice(4).split("/");
      help.textContent = `Выбран сервис: будет установлен протокол ${p.toUpperCase()} и порт назначения ${port}`;
    } else if (hidePorts) {
      help.textContent = "";
    } else {
      help.textContent = "";
    }

    // Маска: видна только для типа «Подсеть», семейство — по адресу.
    [["r-src", "src"], ["r-dst", "dst"]].forEach(([p]) => {
      const type = $(`[id="${p}-type"]`, root).value;
      const ipVal = $(`[id="${p}-ip"]`, root).value.trim();
      const v6 = ipVal.includes(":");
      const maskSel = $(`[id="${p}-mask"]`, root);
      const cur = maskSel.value;
      const wantOpts = maskOptions(v6);
      if (maskSel.dataset.v6 !== String(v6)) {
        maskSel.innerHTML = wantOpts.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join("");
        maskSel.dataset.v6 = String(v6);
      }
      if (type === "subnet") {
        if (cur && Array.from(maskSel.options).some((o) => o.value === cur)) maskSel.value = cur;
        maskSel.closest(".field").style.display = "";
        $(`[id="${p}-ip"]`, root).closest(".field").style.display = "";
      } else if (type === "host") {
        maskSel.closest(".field").style.display = "none";
        $(`[id="${p}-ip"]`, root).closest(".field").style.display = "";
      } else {
        maskSel.closest(".field").style.display = "none";
        $(`[id="${p}-ip"]`, root).closest(".field").style.display = "none";
      }
    });
  };

  body.addEventListener("change", sync);
  body.addEventListener("input", (e) => {
    if (e.target.id === "r-src-ip" || e.target.id === "r-dst-ip") {
      sync();
      return;
    }
    // Ввод порта сам по себе означает «Равен» (и наоборот — очистка
    // возвращает «Любой»): пользователь не должен вспоминать про селект.
    if (e.target.id === "r-dport-1" || e.target.id === "r-sport-1") {
      const prefix = e.target.id.startsWith("r-sport") ? "r-sport" : "r-dport";
      const opSel = $(`#${prefix}-op`, body);
      const value = e.target.value.trim();
      if (value && opSel.value === "any") {
        opSel.value = "eq";
        sync();
      } else if (!value && opSel.value === "eq") {
        opSel.value = "any";
        sync();
      }
      return;
    }
    if (e.target.id === "r-dport-2" || e.target.id === "r-sport-2") {
      const prefix = e.target.id.startsWith("r-sport") ? "r-sport" : "r-dport";
      const opSel = $(`#${prefix}-op`, body);
      if (e.target.value.trim() && opSel.value !== "range") {
        opSel.value = "range";
        sync();
      }
      return;
    }
    sync();
  });

  openModal(isNew ? "Новое правило" : `Правило «${r.name}»`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: isNew ? "Добавить" : "Сохранить",
      primary: true,
      onClick: (root) => {
        const protoRaw = $("#r-proto", root).value;
        let protocol = protoRaw;
        let dstPortOp = $("#r-dport-op", root).value;
        let dstPortFrom = parseInt($("#r-dport-1", root).value, 10) || 0;
        if (protoRaw.startsWith("svc:")) {
          const [p, port] = protoRaw.slice(4).split("/");
          protocol = p;
          dstPortOp = "eq";
          dstPortFrom = parseInt(port, 10);
        }
        const icmpCodeRaw = $("#r-icmp-code", root).value.trim();
        const payload = {
          id: r.id || "",
          name: $("#r-name", root).value.trim(),
          enabled: $("#r-enabled", root).checked,
          direction: $("#r-direction", root).value,
          action: $("#r-action", root).value,
          interface: $("#r-iface", root).value,
          src_type: $("#r-src-type", root).value,
          src_ip: $("#r-src-ip", root).value.trim(),
          src_mask: $("#r-src-mask", root).value,
          dst_type: $("#r-dst-type", root).value,
          dst_ip: $("#r-dst-ip", root).value.trim(),
          dst_mask: $("#r-dst-mask", root).value,
          protocol,
          protocol_code: parseInt($("#r-proto-code", root).value, 10) || 0,
          icmp_type: $("#r-icmp-type", root).value,
          icmp_type_code: parseInt($("#r-icmp-type-code", root).value, 10) || 0,
          icmp_code: icmpCodeRaw === "" ? null : parseInt(icmpCodeRaw, 10),
          src_port_op: $("#r-sport-op", root).value,
          src_port_from: parseInt($("#r-sport-1", root).value, 10) || 0,
          src_port_to: parseInt($("#r-sport-2", root).value, 10) || 0,
          dst_port_op: dstPortOp,
          dst_port_from: dstPortFrom,
          dst_port_to: parseInt($("#r-dport-2", root).value, 10) || 0,
        };
        if (!payload.name) { toast("Укажите имя правила", "err"); return; }
        const position = isNew ? $("#r-position", root).value : "keep";
        closeModal();
        onSave(payload, position);
      },
    },
  ]);

  sync();
}

/* ================= Проброс портов ================= */

async function renderPortForwards() {
  const [fw, ifacesData] = await Promise.all([
    api("/api/firewall"),
    api("/api/interfaces"),
  ]);
  const names = ifacesData.interfaces.map((i) => i.name).filter((n) => n !== "lo");
  state.labels = collectLabels(ifacesData.interfaces, ifacesData.labels);

  $("#view").innerHTML = `
    ${filterTabs()}
    <div id="job-slot"></div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Проброс портов</h2>
          <p>Входящее соединение на внешний порт перенаправляется на хост внутренней сети</p>
        </div>
        <button class="btn btn-primary" id="pf-add" type="button">Добавить правило</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th class="col-switch"></th><th>Описание</th><th>Интерфейс</th><th>Протокол</th><th>Внешний порт</th><th>Внутренний адрес</th><th>Внутренний порт</th><th></th></tr>
          </thead>
          <tbody>
            ${(fw.port_forwards || []).length ? fw.port_forwards.map((p) => `
              <tr>
                <td>
                  <label class="switch">
                    <input type="checkbox" data-pf-toggle="${esc(p.id)}" ${p.enabled ? "checked" : ""}>
                    <span class="slider"></span>
                  </label>
                </td>
                <td><strong>${esc(p.name)}</strong></td>
                <td class="mono">${esc(ifaceTitle(p.interface))}</td>
                <td class="mono">${esc(p.protocol)}</td>
                <td class="mono">${esc(p.external_port)}</td>
                <td class="mono">${esc(p.target_ip)}</td>
                <td class="mono">${esc(p.target_port)}</td>
                <td>
                  <div class="row">
                    <button class="btn btn-sm" data-pf-edit="${esc(p.id)}" type="button">Изменить</button>
                    <button class="btn btn-sm btn-danger" data-pf-del="${esc(p.id)}" type="button">Удалить</button>
                  </div>
                </td>
              </tr>`).join("") : '<tr><td colspan="8" class="muted">Правил нет</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><div><h2>Правила nftables</h2><p>Текущее применённое состояние</p></div>
      <button class="btn btn-sm" id="nft-refresh" type="button">Показать активные правила</button></div>
      <pre class="code" id="nft-rules">${esc(fw.rendered_rules)}</pre>
    </div>`;

  mountJobNotice();

  $("#pf-add").addEventListener("click", () => openPfModal(null, names));
  $$("[data-pf-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const pf = (fw.port_forwards || []).find((p) => p.id === btn.getAttribute("data-pf-edit"));
      if (pf) openPfModal(pf, names);
    });
  });
  $$("[data-pf-toggle]").forEach((btn) => {
    btn.addEventListener("change", async () => {
      const pf = (fw.port_forwards || []).find((p) => p.id === btn.getAttribute("data-pf-toggle"));
      if (!pf) return;
      try {
        await api(`/api/portforwards/${encodeURIComponent(pf.id)}`, {
          method: "PUT",
          body: Object.assign({}, pf, { enabled: btn.checked }),
        });
        toast("Изменения применены");
        render();
      } catch (err) {
        toast(err.message, "err");
        render();
      }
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
  const p = pf || { enabled: true, protocol: "tcp" };
  const body = el(`<div>
    <div class="checks mb-12">
      ${chk("p-enabled", "Включить правило", p.enabled)}
    </div>
    <div class="form-grid">
      ${fld("p-name", "Описание", p.name || "", { help: "Например: «Веб-сервер»" })}
      ${sel("p-iface", "Интерфейс", p.interface || "", [["", "Любой"]].concat(names.map((n) => [n, ifaceTitle(n)])), { help: "Обычно интерфейс с «белым» адресом (WAN)" })}
      ${sel("p-proto", "Протокол", p.protocol || "tcp", [["tcp", "TCP"], ["udp", "UDP"]])}
      ${fld("p-ext", "Внешний порт", p.external_port || "", { type: "number" })}
      ${fld("p-target-ip", "IP-адрес внутреннего хоста", p.target_ip || "", { help: "Например: 192.168.1.10" })}
      ${fld("p-target-port", "Внутренний порт", p.target_port || "", { type: "number" })}
    </div>
  </div>`);

  openModal(isNew ? "Новое правило проброса" : `Правило «${p.name}»`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: isNew ? "Добавить" : "Сохранить",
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
        if (!payload.name) { toast("Укажите описание", "err"); return; }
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

/* ================= Серверы VPN ================= */

const VPN_KIND_TITLES = { wireguard: "WireGuard", awg: "AmneziaWG" };

// act выполняет действие: успех — сообщение, ошибка — уведомление
// с текстом сервера; в обоих случаях страница перерисовывается.
async function act(fn, okMsg) {
  try {
    await fn();
    if (okMsg) toast(okMsg);
  } catch (err) {
    toast(err.message, "err");
  }
  render();
}

// Иконки действий клиента.
const SVG_QR = '<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="3" y="3" width="5.5" height="5.5" rx="1"/><rect x="11.5" y="3" width="5.5" height="5.5" rx="1"/><rect x="3" y="11.5" width="5.5" height="5.5" rx="1"/><path d="M11.5 11.5h2.2v2.2h-2.2zM14.8 14.8h2.2v2.2h-2.2zM11.5 14.8h2.2v2.2h-2.2zM14.8 11.5h2.2v2.2h-2.2z" fill="currentColor" stroke="none"/></svg>';
const SVG_COPY = '<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M13 7V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h2"/></svg>';
const SVG_DOWNLOAD = '<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M10 3v9m0 0l-3.5-3.5M10 12l3.5-3.5"/><path d="M3.5 14.5v1a2 2 0 0 0 2 2h9a2 2 0 0 0 2-2v-1"/></svg>';

// Склонение русских существительных после числа.
function pluralRu(n, one, few, many) {
  const n10 = n % 10;
  const n100 = n % 100;
  if (n10 === 1 && n100 !== 11) return one;
  if (n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14)) return few;
  return many;
}

// Относительное время рукопожатия в формате awg-manager:
// «только что», «42 сек. назад», «3 минуты назад», «2 часа назад»,
// «5 дней назад».
function handshakeAgoText(ts) {
  if (!ts) return "—";
  const diff = Math.floor(Date.now() / 1000) - ts;
  if (diff < 10) return "только что";
  if (diff < 60) return `${diff} сек. назад`;
  if (diff < 3600) {
    const m = Math.floor(diff / 60);
    return `${m} ${pluralRu(m, "минуту", "минуты", "минут")} назад`;
  }
  if (diff < 86400) {
    const h = Math.floor(diff / 3600);
    return `${h} ${pluralRu(h, "час", "часа", "часов")} назад`;
  }
  const d = Math.floor(diff / 86400);
  return `${d} ${pluralRu(d, "день", "дня", "дней")} назад`;
}

// Текст последнего рукопожатия клиента.
function peerHandshakeText(ts) {
  return handshakeAgoText(ts);
}

// ipToSubnet — сеть из CIDR: "10.1.0.27/24" → "10.1.0.0/24".
function ipToSubnet(cidr) {
  const parts = String(cidr).split("/");
  if (parts.length !== 2 || !parts[0].includes(".")) return null;
  const bits = parseInt(parts[1], 10);
  const oct = parts[0].split(".").map(Number);
  if (isNaN(bits) || bits < 0 || bits > 32 || oct.length !== 4 ||
      oct.some((n) => n < 0 || n > 255)) return null;
  const val = ((oct[0] << 24) >>> 0) + (oct[1] << 16) + (oct[2] << 8) + oct[3];
  const mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
  const net = (val & mask) >>> 0;
  return `${(net >>> 24) & 255}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}/${bits}`;
}

// ipToNum — число для сортировки IP.
function ipToNum(ip) {
  const oct = String(ip || "").split(".").map(Number);
  if (oct.length !== 4 || oct.some((n) => isNaN(n))) return -1;
  return ((oct[0] << 24) >>> 0) + (oct[1] << 16) + (oct[2] << 8) + oct[3];
}

// Адрес ресурса клиента (conf | qr).
function peerURL(s, c, what) {
  return `/api/vpn-servers/${s.kind}/${encodeURIComponent(s.id)}/clients/${encodeURIComponent(c.seg)}/${what}`;
}

// copyText кладёт текст в буфер обмена (с откатом на execCommand).
async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  document.execCommand("copy");
  ta.remove();
}

// srvPayload — полный запрос настроек сервера (текущие значения + правки).
function srvPayload(s, over) {
  return Object.assign({
    name: s.name,
    address: s.address,
    listen_port: s.listen_port,
    mtu: s.mtu,
    endpoint_host: s.endpoint_host || "",
    nat_mode: s.nat_mode || "none",
    lan_access: (s.lan_access || []).slice(),
    domain_routing: s.domain_routing === true,
    amnezia: s.amnezia || null,
  }, over || {});
}

// Статус пира (используется и при отрисовке, и при фоновом обновлении).
function peerStatusHTML(c) {
  return c.disabled
    ? '<span class="badge badge-warn">выключен</span>'
    : c.online
      ? '<span class="badge badge-up"><span class="dot"></span>ONLINE</span>'
      : '<span class="badge badge-down">OFFLINE</span>';
}

// Строка таблицы клиентов сервера.
function peerRowHTML(c) {
  return `
    <tr data-peer-row="${esc(c.seg)}" data-search="${esc(((c.name || "") + " " + (c.ip || "") + " " + (c.endpoint || "")).toLowerCase())}">
      <td>
        <div class="name-cell">
          <label class="switch sm" title="${c.disabled ? "Включить клиента" : "Выключить клиента"}">
            <input type="checkbox" data-peer-toggle="${esc(c.seg)}" ${c.disabled ? "" : "checked"}>
            <span class="slider"></span>
          </label>
          <strong>${esc(c.name)}</strong>
        </div>
      </td>
      <td data-peer-status>${peerStatusHTML(c)}</td>
      <td>${c.ip
        ? `<button class="cell-copy mono" data-copy-ip="${esc(c.ip)}" title="Скопировать IP ${esc(c.ip)}">${esc(c.ip)}</button>`
        : '<span class="mono muted">—</span>'}</td>
      <td class="mono" data-peer-endpoint>${esc(c.endpoint || "—")}</td>
      <td class="mono" data-peer-rx>${esc(fmtBytes(c.rx))}</td>
      <td class="mono" data-peer-tx>${esc(fmtBytes(c.tx))}</td>
      <td data-peer-hs>${esc(peerHandshakeText(c.last_handshake))}</td>
      <td>
        <div class="row icon-actions">
          <button class="btn-icon" data-peer-qr="${esc(c.seg)}" type="button" title="${c.has_conf ? "QR-код конфигурации" : "Приватный ключ клиента неизвестен"}" ${c.has_conf ? "" : "disabled"}>${SVG_QR}</button>
          <button class="btn-icon" data-peer-copy="${esc(c.seg)}" type="button" title="${c.has_conf ? "Скопировать .conf" : "Приватный ключ клиента неизвестен"}" ${c.has_conf ? "" : "disabled"}>${SVG_COPY}</button>
          <button class="btn-icon" data-peer-conf="${esc(c.seg)}" type="button" title="${c.has_conf ? "Скачать .conf" : "Приватный ключ клиента неизвестен"}" ${c.has_conf ? "" : "disabled"}>${SVG_DOWNLOAD}</button>
          <button class="btn-icon" data-peer-edit="${esc(c.seg)}" type="button" title="Изменить">${SVG_PENCIL}</button>
          <button class="btn-icon btn-icon-danger" data-peer-del="${esc(c.seg)}" type="button" title="Удалить">${SVG_DELETE}</button>
        </div>
      </td>
    </tr>`;
}

// Карточка сервера VPN: заголовок со статусом, полоса статистики,
// настройки доступа и таблица клиентов.
function vpnServerCardHTML(s, ui) {
  const clients = ui.sorted;
  const total = (s.clients || []).length;
  const metaBits = [s.id, s.address, s.listen_port ? ":" + s.listen_port : "",
    s.mtu ? "MTU " + s.mtu : ""].filter(Boolean);
  const mode = s.nat_mode || "none";

  const sortTh = (key, label) => {
    const active = state.vpnPeerSort && state.vpnPeerSort.key === key;
    const arrow = active ? (state.vpnPeerSort.dir === 1 ? "↑" : "↓") : "↕";
    return `<th data-sort="${key}" class="sortable" title="Сортировать по «${label}»">${label} <span class="sort-ind">${arrow}</span></th>`;
  };

  const rows = clients.map(peerRowHTML).join("");

  // Доступ в LAN: доступные сегменты (ещё не выбранные).
  const selected = s.lan_access || [];
  const availLan = ui.lanSubnets.filter((sub) => !selected.includes(sub));

  return `
  <div class="panel">
    <div class="panel-head">
      <div>
        <div class="title-row">
          <label class="switch" title="Включить или выключить сервер">
            <input type="checkbox" id="vpnsrv-toggle" ${s.up ? "checked" : ""}>
            <span class="slider"></span>
          </label>
          <h2>${esc(s.name)}</h2>
          <span class="badge badge-accent">${esc(VPN_KIND_TITLES[s.kind] || s.kind)}</span>
          <span id="vpnsrv-state" class="badge ${s.up ? "badge-up" : "badge-down"}">${s.up ? '<span class="dot"></span>работает' : "остановлен"}</span>
          ${s.boot ? '<span class="badge badge-up">при загрузке</span>' : ""}
        </div>
        <p class="vpn-meta">${metaBits.map((m) => `<span class="mono">${esc(m)}</span>`).join('<span class="muted"> · </span>')}
          ${s.endpoint_host ? `<span class="muted"> · </span><a class="mono" href="https://${esc(s.endpoint_host)}" target="_blank" rel="noopener noreferrer">↗ ${esc(s.endpoint_host)}</a>` : ""}</p>
        ${s.message ? `<p class="muted">${esc(s.message)}</p>` : ""}
      </div>
      <div class="row">
        <button class="btn" id="vpnsrv-restart" type="button" ${s.up ? "" : "disabled"}>Рестарт</button>
        <button class="btn" id="vpnsrv-settings" type="button">Настройки</button>
        ${s.kind === "awg" ? '<button class="btn" id="vpnsrv-obf" type="button">Обфускация</button>' : ""}
        <button class="btn btn-danger" id="vpnsrv-del" type="button">Удалить</button>
      </div>
    </div>

    <div class="vpn-stats">
      <div class="vpn-stat"><span class="value mono" id="vpnsrv-rx">${esc(fmtBytes(s.rx))}</span><span class="label">RX</span></div>
      <div class="vpn-stat"><span class="value mono" id="vpnsrv-tx">${esc(fmtBytes(s.tx))}</span><span class="label">TX</span></div>
      <div class="vpn-stat"><span class="value" id="vpnsrv-clients">${s.online} / ${total}</span><span class="label">Клиенты</span>
        <span class="sub" id="vpnsrv-clients-sub">${s.online ? `${s.online} онлайн` : total ? "нет активных" : ""}</span></div>
      <div class="vpn-stat"><span class="value mono">UDP :${s.listen_port}</span><span class="label">Listen</span></div>
    </div>

    <div class="vpn-section">
      <div class="vpn-section-title">Настройки доступа</div>
      <div class="setting-row">
        <div class="setting-copy">
          <span class="setting-title">NAT</span>
          <span class="setting-description">Клиент выходит в интернет с внешним IP
            <button type="button" class="link-btn" id="wan-reveal" title="Показать внешний IP">${ui.wanIP ? esc(ui.wanIP) : "(показать)"}</button>.
            Режим «Интернет» не маскарадит обращения к сетям RFC1918.</span>
        </div>
        <div class="setting-control">
          <div class="seg" role="group" aria-label="Режим NAT">
            <button type="button" class="${mode === "full" ? "active" : ""}" data-nat-mode="full">Полный</button>
            <button type="button" class="${mode === "internet" ? "active" : ""}" data-nat-mode="internet">Интернет</button>
            <button type="button" class="${mode === "none" ? "active" : ""}" data-nat-mode="none">Без NAT</button>
          </div>
        </div>
      </div>
      <div class="setting-row">
        <div class="setting-copy">
          <span class="setting-title">Доступ в LAN</span>
          <span class="setting-description">Сегменты LAN, доступные клиентам этого сервера.</span>
        </div>
        <div class="setting-control">
          <div class="chips-row">
            ${selected.map((sub) => `<span class="chip">${esc(ui.lanLabels[sub] || sub)}
              <button type="button" class="chip-x" data-lan-del="${esc(sub)}" title="Убрать сегмент">×</button></span>`).join("")}
            <select id="lan-add" class="chip-add" ${availLan.length ? "" : "disabled"}>
              <option value="">+ Сегмент</option>
              ${availLan.map((sub) => `<option value="${esc(sub)}">${esc(ui.lanLabels[sub] || sub)}</option>`).join("")}
            </select>
          </div>
        </div>
      </div>
      <div class="setting-row">
        <div class="setting-copy">
          <span class="setting-title">Маршрутизация по доменам</span>
          <span class="setting-description">DNS клиентов уходит в прокси firc: домены маршрутизируются
            по группам (например, «Все AI сервисы» через туннель). Требуется firc.</span>
        </div>
        <div class="setting-control">
          <label class="switch" title="Включить маршрутизацию по доменам для клиентов">
            <input type="checkbox" id="vpnsrv-domains" ${s.domain_routing ? "checked" : ""}>
            <span class="slider"></span>
          </label>
        </div>
      </div>
      <div class="setting-row">
        <div class="setting-copy">
          <span class="setting-title">Endpoint клиентов</span>
          <span class="setting-description">Хост для подключения в .conf клиентов (без порта). Пусто — внешний IP сервера.</span>
        </div>
        <div class="setting-control endpoint-control">
          <input id="vpnsrv-endpoint" type="text" placeholder="vpn.example.com" value="${esc(s.endpoint_host || "")}" autocomplete="off" spellcheck="false">
          <button class="btn" id="vpnsrv-save" type="button">Сохранить</button>
        </div>
      </div>
    </div>

    <div class="vpn-section">
      <div class="vpn-section-head">
        <div class="vpn-section-title" id="vpnsrv-clients-title">Клиенты (${s.online} / ${total} онлайн)</div>
        <div class="row">
          <input id="peer-search" class="peer-search" type="text" placeholder="Поиск..." autocomplete="off">
          <button class="btn btn-primary" id="peer-add" type="button">Добавить клиента</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr>${sortTh("name", "Имя")}<th>Статус</th>${sortTh("ip", "IP")}<th>Endpoint</th>${sortTh("rx", "RX")}${sortTh("tx", "TX")}${sortTh("hs", "Handshake")}<th></th></tr></thead>
          <tbody id="peer-rows">${rows || '<tr><td colspan="8" class="muted">Клиентов нет — нажмите «Добавить клиента»</td></tr>'}</tbody>
        </table>
      </div>
    </div>
  </div>`;
}

// Сортировка клиентов по выбранной колонке (3 клика: ↑ ↓ исходный).
function sortPeersForView(clients) {
  const sort = state.vpnPeerSort;
  if (!sort || !sort.dir) return clients;
  const cmp = {
    name: (a, b) => String(a.name || "").localeCompare(String(b.name || ""), "ru"),
    ip: (a, b) => ipToNum(a.ip) - ipToNum(b.ip),
    rx: (a, b) => a.rx - b.rx,
    tx: (a, b) => a.tx - b.tx,
    hs: (a, b) => a.last_handshake - b.last_handshake,
  }[sort.key];
  if (!cmp) return clients;
  return clients.slice().sort((a, b) => sort.dir * cmp(a, b));
}

// Страница «Серверы VPN»: вкладки — конфигурации серверов, «+» — новый сервер.
async function renderVPNServers() {
  let data, ifacesData;
  try {
    [data, ifacesData] = await Promise.all([api("/api/vpn-servers"), api("/api/interfaces")]);
  } catch (err) {
    $("#view").innerHTML = `<div class="alert alert-err">${esc(err.message)}</div>`;
    return;
  }
  const servers = data.servers || [];
  const srvKey = (s) => s.kind + ":" + s.id;
  if (!state.vpnServerTab || !servers.some((s) => srvKey(s) === state.vpnServerTab)) {
    state.vpnServerTab = servers.length ? srvKey(servers[0]) : null;
    prefSet("netmgr.vpnServerTab", state.vpnServerTab);
  }
  const active = servers.find((s) => srvKey(s) === state.vpnServerTab) || null;

  // Подсети LAN для «Доступа в LAN» (без VPN-интерфейсов и lo).
  const vpnSet = new Set(ifacesData.vpn_interfaces || []);
  const lanLabels = {};
  const lanSubnets = [];
  ((ifacesData.interfaces || []).filter((i) => !vpnSet.has(i.name) && i.name !== "lo")).forEach((i) => {
    (i.addresses || []).forEach((a) => {
      const sub = ipToSubnet(a);
      if (sub && !lanLabels[sub]) {
        lanLabels[sub] = `${i.label || i.name} — ${sub}`;
        lanSubnets.push(sub);
      }
    });
  });

  const ui = {
    lanSubnets,
    lanLabels,
    wanIP: data.wan_ip || "",
    sorted: active ? sortPeersForView(active.clients || []) : [],
  };

  $("#view").innerHTML = `
    <div class="tabs vpn-tabs">
      ${servers.map((s) => `
        <button class="${active && srvKey(s) === state.vpnServerTab ? "active" : ""}"
          data-vpnsrv-tab="${esc(srvKey(s))}" type="button" title="${esc(s.name)}">
          <span class="vpn-dot ${s.up ? "on" : ""}" data-vpnsrv-dot="${esc(srvKey(s))}"></span>${esc(s.name || s.id)}
        </button>`).join("")}
      <button class="tab-plus" id="vpnsrv-add" type="button" title="Добавить сервер VPN">+</button>
    </div>
    <div id="job-slot"></div>
    ${(data.warnings || []).map((m) => `<div class="alert alert-warn">${esc(m)}</div>`).join("")}
    ${active ? vpnServerCardHTML(active, ui) : `
    <div class="panel">
      <div class="panel-head">
        <div><h2>Серверов VPN нет</h2><p>Создайте сервер WireGuard или AmneziaWG — клиенты будут подключаться к нему</p></div>
        <button class="btn btn-primary" id="vpnsrv-add-empty" type="button">Добавить сервер</button>
      </div>
      <div class="muted">Нажмите «+» рядом с вкладками, чтобы добавить сервер.</div>
    </div>`}
  `;

  const bind = (id, ev, fn) => {
    const el2 = document.getElementById(id);
    if (el2) el2.addEventListener(ev, fn);
  };
  bind("vpnsrv-add", "click", openVpnServerModal);
  bind("vpnsrv-add-empty", "click", openVpnServerModal);

  $$("[data-vpnsrv-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.vpnServerTab = btn.getAttribute("data-vpnsrv-tab");
      prefSet("netmgr.vpnServerTab", state.vpnServerTab);
      render();
    });
  });
  startVPNServersPolling();
  if (!active) return;

  const srvURL = `/api/vpn-servers/${active.kind}/${encodeURIComponent(active.id)}`;
  const put = (payload, okMsg) => act(() => api(srvURL, { method: "PUT", body: payload }), okMsg);

  const vpnURL = `/api/vpn/${active.kind}/${encodeURIComponent(active.id)}`;
  bind("vpnsrv-toggle", "change", (e) => act(
    () => api(`${vpnURL}/${e.target.checked ? "up" : "down"}`, { method: "POST", body: {} }),
    e.target.checked ? "Сервер запущен" : "Сервер остановлен"));

  bind("vpnsrv-restart", "click", () => act(async () => {
    await api(`${vpnURL}/down`, { method: "POST", body: {} });
    await api(`${vpnURL}/up`, { method: "POST", body: {} });
  }, "Сервер перезапущен"));

  bind("vpnsrv-settings", "click", () => openVpnServerSettings(active));
  bind("vpnsrv-obf", "click", () => openVpnObfuscation(active));

  bind("vpnsrv-del", "click", () => {
    confirmDialog("Удаление сервера",
      `Удалить сервер «${active.name}» (${active.id}) вместе со всеми клиентами? Конфигурация будет удалена безвозвратно.`,
      () => act(async () => {
        await api(vpnURL, { method: "DELETE" });
        state.vpnServerTab = null;
        prefSet("netmgr.vpnServerTab", null);
      }, "Сервер удалён"));
  });

  // Настройки доступа: режим NAT.
  $$("[data-nat-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.getAttribute("data-nat-mode");
      if (mode === (active.nat_mode || "none")) return;
      put(srvPayload(active, { nat_mode: mode }), "Режим NAT изменён");
    });
  });

  // Маршрутизация по доменам для клиентов.
  bind("vpnsrv-domains", "change", (e) => {
    put(srvPayload(active, { domain_routing: e.target.checked }),
      e.target.checked ? "Маршрутизация по доменам включена" : "Маршрутизация по доменам выключена");
  });

  // Внешний IP — по клику.
  bind("wan-reveal", "click", (e) => {
    e.target.textContent = ui.wanIP || "не определён";
    e.target.disabled = true;
  });

  // Доступ в LAN: добавление и удаление сегментов.
  bind("lan-add", "change", (e) => {
    const sub = e.target.value;
    if (!sub) return;
    const next = (active.lan_access || []).concat([sub]);
    put(srvPayload(active, { lan_access: next }), "Сегмент добавлен");
  });
  $$("[data-lan-del]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const sub = btn.getAttribute("data-lan-del");
      const next = (active.lan_access || []).filter((x) => x !== sub);
      put(srvPayload(active, { lan_access: next }), "Сегмент убран");
    });
  });

  // Endpoint клиентов.
  bind("vpnsrv-save", "click", () => {
    const endpoint = document.getElementById("vpnsrv-endpoint");
    put(srvPayload(active, { endpoint_host: endpoint ? endpoint.value.trim() : "" }),
      "Настройки сохранены");
  });

  // Клиенты.
  bind("peer-add", "click", () => openVpnClientModal(active, null));

  const search = document.getElementById("peer-search");
  if (search) {
    search.addEventListener("input", () => {
      const q = search.value.trim().toLowerCase();
      $$("#peer-rows tr").forEach((tr) => {
        const hay = tr.getAttribute("data-search");
        tr.style.display = !q || (hay && hay.includes(q)) ? "" : "none";
      });
    });
  }

  // Сортировка по колонкам.
  $$("[data-sort]").forEach((th) => {
    th.addEventListener("click", () => {
      const key = th.getAttribute("data-sort");
      const cur = state.vpnPeerSort;
      if (!cur || cur.key !== key) {
        state.vpnPeerSort = { key, dir: 1 };
      } else if (cur.dir === 1) {
        state.vpnPeerSort = { key, dir: -1 };
      } else {
        state.vpnPeerSort = null;
      }
      render();
    });
  });

  const findClient = (seg) => (active.clients || []).find((c) => c.seg === seg);
  const putClient = (c, body, okMsg) => act(
    () => api(`${srvURL}/clients/${encodeURIComponent(c.seg)}`, { method: "PUT", body }), okMsg);

  // Копирование IP.
  $$("[data-copy-ip]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await copyText(btn.getAttribute("data-copy-ip"));
        toast("IP скопирован");
      } catch (err) {
        toast(err.message, "err");
      }
    });
  });

  // Тумблер клиента: выключенный пир уходит в парковку.
  $$("[data-peer-toggle]").forEach((chk) => {
    chk.addEventListener("change", async () => {
      const c = findClient(chk.getAttribute("data-peer-toggle"));
      if (!c) return;
      await putClient(c, { name: c.name, ip: c.ip, disabled: !chk.checked },
        chk.checked ? "Клиент включён" : "Клиент выключен");
    });
  });

  // QR-код конфигурации.
  $$("[data-peer-qr]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const c = findClient(btn.getAttribute("data-peer-qr"));
      if (!c || !c.has_conf) return;
      let svg;
      try {
        const res = await fetch(peerURL(active, c, "qr"), { credentials: "same-origin" });
        if (!res.ok) {
          let msg = "Не удалось построить QR-код";
          try { msg = (await res.json()).error || msg; } catch (e) { /* не JSON */ }
          throw new Error(msg);
        }
        svg = await res.text();
      } catch (err) {
        toast(err.message, "err");
        return;
      }
      const body = el(`<div class="qr-box">
        ${svg}
        <div class="muted"><strong>${esc(c.name)}</strong>${c.ip ? " · " + esc(c.ip) : ""}</div>
        <div class="muted small">Отсканируйте камерой, чтобы импортировать конфигурацию</div>
      </div>`);
      openModal(`QR-конфигурация — ${c.name}`, body, [
        { label: "Закрыть", onClick: closeModal, primary: true },
      ]);
    });
  });

  // Копирование .conf в буфер обмена.
  $$("[data-peer-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const c = findClient(btn.getAttribute("data-peer-copy"));
      if (!c || !c.has_conf) return;
      try {
        const res = await fetch(peerURL(active, c, "conf"), { credentials: "same-origin" });
        if (!res.ok) {
          let msg = "Не удалось получить .conf";
          try { msg = (await res.json()).error || msg; } catch (e) { /* не JSON */ }
          throw new Error(msg);
        }
        await copyText(await res.text());
        toast(".conf скопирован в буфер обмена");
      } catch (err) {
        toast(err.message, "err");
      }
    });
  });

  // Скачивание .conf.
  $$("[data-peer-conf]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const c = findClient(btn.getAttribute("data-peer-conf"));
      if (!c || !c.has_conf) return;
      const a = document.createElement("a");
      a.href = peerURL(active, c, "conf");
      a.download = "";
      a.click();
    });
  });

  $$("[data-peer-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const c = findClient(btn.getAttribute("data-peer-edit"));
      if (c) openVpnClientModal(active, c);
    });
  });

  $$("[data-peer-del]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const c = findClient(btn.getAttribute("data-peer-del"));
      if (!c) return;
      confirmDialog("Удаление клиента",
        `Удалить клиента «${c.name}» (${c.ip || "без адреса"}) из сервера «${active.name}»?`,
        () => act(
          () => api(`${srvURL}/clients/${encodeURIComponent(c.seg)}`, { method: "DELETE" }),
          "Клиент удалён"));
    });
  });
}

// Фоновое обновление страницы «Серверы VPN»: статусы сервера и пиров,
// трафик и рукопожатия — раз в 5 с, без перерисовки страницы.
let vpnSrvPollTimer = null;
let vpnSrvPollBusy = false;

function stopVPNServersPolling() {
  if (vpnSrvPollTimer) {
    clearInterval(vpnSrvPollTimer);
    vpnSrvPollTimer = null;
  }
  vpnSrvPollBusy = false;
}

function startVPNServersPolling() {
  stopVPNServersPolling();
  vpnSrvPollTimer = setInterval(refreshVPNServersLive, 5000);
}

function setTextById(id, text) {
  const node = document.getElementById(id);
  if (node) node.textContent = text;
}

async function refreshVPNServersLive() {
  if (vpnSrvPollBusy || document.hidden || location.hash !== "#/vpn-servers") return;
  vpnSrvPollBusy = true;
  try {
    const data = await api("/api/vpn-servers");
    if (location.hash !== "#/vpn-servers") return;
    const servers = data.servers || [];

    // Точки статуса на вкладках серверов.
    $$("[data-vpnsrv-dot]").forEach((dot) => {
      const key = dot.getAttribute("data-vpnsrv-dot");
      const s = servers.find((x) => x.kind + ":" + x.id === key);
      if (s) dot.classList.toggle("on", !!s.up);
    });

    const active = servers.find((s) => s.kind + ":" + s.id === state.vpnServerTab);
    if (!active) return;

    const toggle = document.getElementById("vpnsrv-toggle");
    if (toggle && document.activeElement !== toggle) toggle.checked = !!active.up;
    const restart = document.getElementById("vpnsrv-restart");
    if (restart) restart.disabled = !active.up;
    const stateBadge = document.getElementById("vpnsrv-state");
    if (stateBadge) {
      stateBadge.className = "badge " + (active.up ? "badge-up" : "badge-down");
      stateBadge.innerHTML = active.up ? '<span class="dot"></span>работает' : "остановлен";
    }

    const total = (active.clients || []).length;
    setTextById("vpnsrv-rx", fmtBytes(active.rx));
    setTextById("vpnsrv-tx", fmtBytes(active.tx));
    setTextById("vpnsrv-clients", `${active.online} / ${total}`);
    setTextById("vpnsrv-clients-sub", active.online ? `${active.online} онлайн` : total ? "нет активных" : "");
    setTextById("vpnsrv-clients-title", `Клиенты (${active.online} / ${total} онлайн)`);

    const bySeg = new Map((active.clients || []).map((c) => [c.seg, c]));
    $$("#peer-rows tr[data-peer-row]").forEach((tr) => {
      const c = bySeg.get(tr.getAttribute("data-peer-row"));
      if (!c) return;
      const setCell = (sel, html) => {
        const cell = tr.querySelector(sel);
        if (cell) cell.innerHTML = html;
      };
      setCell("[data-peer-status]", peerStatusHTML(c));
      setCell("[data-peer-endpoint]", esc(c.endpoint || "—"));
      setCell("[data-peer-rx]", esc(fmtBytes(c.rx)));
      setCell("[data-peer-tx]", esc(fmtBytes(c.tx)));
      setCell("[data-peer-hs]", esc(peerHandshakeText(c.last_handshake)));
      const chk = tr.querySelector("[data-peer-toggle]");
      if (chk && document.activeElement !== chk) chk.checked = !c.disabled;
      tr.setAttribute("data-search", ((c.name || "") + " " + (c.ip || "") + " " + (c.endpoint || "")).toLowerCase());
    });

    // Сохраняем текущий фильтр поиска после обновления строк.
    const search = document.getElementById("peer-search");
    if (search) {
      const q = search.value.trim().toLowerCase();
      $$("#peer-rows tr").forEach((tr) => {
        const hay = tr.getAttribute("data-search");
        tr.style.display = !q || (hay && hay.includes(q)) ? "" : "none";
      });
    }
  } catch (e) {
    /* временная ошибка сети — повторим на следующем тике */
  } finally {
    vpnSrvPollBusy = false;
  }
}

// Форма настроек сервера (название, адрес, порт, MTU).
function openVpnServerSettings(s) {
  const body = el(`<div class="form-grid">
    ${fld("vss-name", "Название", s.name || "", { help: "Отображается во вкладке" })}
    ${fld("vss-address", "Адрес и подсеть", s.address || "", { help: "Адрес сервера в подсети клиентов" })}
    ${fld("vss-port", "UDP-порт", String(s.listen_port || ""), { type: "number", help: "Порт прослушивания сервера" })}
    ${fld("vss-mtu", "MTU", s.mtu ? String(s.mtu) : "", { type: "number", help: "Пусто — по умолчанию (1420)" })}
  </div>`);

  openModal(`Настройки — ${s.name}`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Сохранить",
      primary: true,
      onClick: async (root) => {
        const payload = srvPayload(s, {
          name: $("#vss-name", root).value.trim(),
          address: $("#vss-address", root).value.trim(),
          listen_port: parseInt($("#vss-port", root).value, 10) || 0,
          mtu: parseInt($("#vss-mtu", root).value, 10) || 0,
        });
        if (!payload.address) { toast("Укажите адрес сервера", "err"); return; }
        try {
          await api(`/api/vpn-servers/${s.kind}/${encodeURIComponent(s.id)}`,
            { method: "PUT", body: payload });
          closeModal();
          toast("Настройки сохранены — перезапустите сервер для применения порта");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
}

// Случайные параметры обфускации AWG — диапазоны как в awg-manager
// (asc-generator.ts): Jc 3–8, Jmin 64–128, Jmax 256–512, S1/S2 15–32,
// H1–H4 из разнесённых баз с отступом до 4 млн.
function genAmnezia() {
  const rnd = (a, b) => Math.floor(Math.random() * (b - a + 1)) + a;
  const bases = [100000000, 1200000000, 2400000000, 3600000000];
  const h = bases.map((b) => b + rnd(0, 4000000));
  return {
    jc: rnd(3, 8), jmin: rnd(64, 128), jmax: rnd(256, 512),
    s1: rnd(15, 32), s2: rnd(15, 32),
    h1: h[0], h2: h[1], h3: h[2], h4: h[3],
  };
}

// Заполнить поля формы параметров обфускации значениями.
// Версии параметров обфускации AWG (по умолчанию — последняя 3.1).
const AWG_VERSIONS = [
  ["3.1", "AWG 3.1 (новейшая)"], ["3.0", "AWG 3.0"], ["2.0", "AWG 2.0"],
  ["1.5", "AWG 1.5"], ["1.0", "AWG 1.0"],
];

// Поля параметров обфускации AWG (общие для диалога сервера и туннеля).
// prefix — «vob-» у сервера, «v-» у туннеля.
function awgObfsFieldsHTML(a, prefix) {
  const num = (id, label, val, help) => fld(prefix + id, label,
    String(val == null ? 0 : val), { type: "number", help });
  const hval = (n) => a["h" + n + "_range"] || (a["h" + n] != null ? a["h" + n] : "");
  const chk = (id, label, on) =>
    `<label class="check"><input type="checkbox" id="${prefix}${id}" ${on ? "checked" : ""}> ${label}</label>`;
  return `<div class="form-grid">
    ${num("jc", "Jc", a.jc, "Число подделываемых пакетов (0–255)")}
    ${num("jmin", "Jmin", a.jmin, "Минимальный размер junk-пакета")}
    ${num("jmax", "Jmax", a.jmax, "Максимальный размер junk-пакета")}
    ${num("s1", "S1", a.s1, "Смещение заголовка")}
    ${num("s2", "S2", a.s2, "Смещение заголовка")}
    ${num("s3", "S3 (AWG 3.0)", a.s3, "Cookie-паддинг, ≥ 12 при защите заголовков")}
    ${num("s4", "S4 (AWG 3.0)", a.s4, "Паддинг данных, ≥ 12 при защите заголовков")}
    ${fld(prefix + "h1", "H1", hval(1), { help: "Число или диапазон min-max (AWG 2.0)" })}
    ${fld(prefix + "h2", "H2", hval(2))}
    ${fld(prefix + "h3", "H3", hval(3))}
    ${fld(prefix + "h4", "H4", hval(4))}
    ${fld(prefix + "hp", "HeaderProtectionKey (AWG 3.0)", a.header_protection_key || "",
      { wide: true, help: "base64-ключ 32 байта; пусто — без защиты заголовков" })}
    ${fld(prefix + "cpa", "ContentPaddingAddition", a.content_padding_addition || "",
      { help: "AWG 3.0: число или диапазон min-max" })}
    ${fld(prefix + "rat", "RekeyAfterTime", a.rekey_after_time || "")}
    ${fld(prefix + "rtm", "RekeyTimeout", a.rekey_timeout || "")}
    ${fld(prefix + "rej", "RejectAfterTime", a.reject_after_time || "")}
    ${fld(prefix + "kat", "KeepaliveTimeout", a.keepalive_timeout || "")}
    ${fld(prefix + "mha", "MaxHandshakeAttempts", a.max_handshake_attempts || "")}
    ${fld(prefix + "i1", "I1 — маскировочный пакет (CPS)", a.i1 || "",
      { wide: true, help: "Например: <b 0x…><r 16><t>. Пусто — без пакета" })}
    ${fld(prefix + "i2", "I2", a.i2 || "", { wide: true })}
    ${fld(prefix + "i3", "I3", a.i3 || "", { wide: true })}
    ${fld(prefix + "i4", "I4", a.i4 || "", { wide: true })}
    ${fld(prefix + "i5", "I5", a.i5 || "", { wide: true })}
  </div>
  <div class="row mt-14">
    ${chk("rt", "RandomTrailers (AWG 3.1)", !!a.random_trailers)}
    ${chk("dc", "DisableCookies (AWG 3.1)", !!a.disable_cookies)}
  </div>`;
}

// Заполнить поля формы значениями параметров.
function fillObfsFields(root, prefix, p) {
  const set = (id, v) => {
    const el = $(`#${prefix}${id}`, root);
    if (el) el.value = v == null ? "" : v;
  };
  set("jc", p.jc); set("jmin", p.jmin); set("jmax", p.jmax);
  set("s1", p.s1); set("s2", p.s2); set("s3", p.s3); set("s4", p.s4);
  for (let n = 1; n <= 4; n++) {
    set("h" + n, p["h" + n + "_range"] || (p["h" + n] != null ? p["h" + n] : ""));
  }
  set("hp", p.header_protection_key || "");
  set("cpa", p.content_padding_addition || "");
  set("rat", p.rekey_after_time || ""); set("rtm", p.rekey_timeout || "");
  set("rej", p.reject_after_time || ""); set("kat", p.keepalive_timeout || "");
  set("mha", p.max_handshake_attempts || "");
  for (let n = 1; n <= 5; n++) set("i" + n, p["i" + n] || "");
  const rt = $(`#${prefix}rt`, root); if (rt) rt.checked = !!p.random_trailers;
  const dc = $(`#${prefix}dc`, root); if (dc) dc.checked = !!p.disable_cookies;
}

// Собрать параметры обфускации из полей формы в payload API.
function collectObfs(root, prefix) {
  const num = (id) => parseInt($(`#${prefix}${id}`, root).value, 10) || 0;
  const h = (n) => {
    const v = $(`#${prefix}h${n}`, root).value.trim();
    if (v.includes("-")) return { num: 0, range: v };
    return { num: v ? parseInt(v, 10) || 0 : 0, range: "" };
  };
  const str = (id) => ($(`#${prefix}${id}`, root).value || "").trim();
  const h1 = h(1), h2 = h(2), h3 = h(3), h4 = h(4);
  return {
    jc: num("jc"), jmin: num("jmin"), jmax: num("jmax"),
    s1: num("s1"), s2: num("s2"), s3: num("s3"), s4: num("s4"),
    h1: h1.num, h1_range: h1.range, h2: h2.num, h2_range: h2.range,
    h3: h3.num, h3_range: h3.range, h4: h4.num, h4_range: h4.range,
    header_protection_key: str("hp"),
    content_padding_addition: str("cpa"),
    rekey_after_time: str("rat"), rekey_timeout: str("rtm"),
    reject_after_time: str("rej"), keepalive_timeout: str("kat"),
    max_handshake_attempts: str("mha"),
    i1: str("i1"), i2: str("i2"), i3: str("i3"), i4: str("i4"), i5: str("i5"),
    random_trailers: $(`#${prefix}rt`, root).checked,
    disable_cookies: $(`#${prefix}dc`, root).checked,
  };
}

// Генерация параметров выбранной версии на сервере (с сигнатурой для 1.5).
async function generateAwgObfs(version) {
  const r = await api("/api/vpn/awg/obfs/generate", {
    method: "POST", body: { version },
  });
  return r.amnezia;
}

// Форма параметров обфускации AmneziaWG сервера.
async function openVpnObfuscation(s) {
  let a = s.amnezia;
  if (!a) {
    // Параметров ещё нет — сразу предлагаем последнюю версию.
    try {
      a = await generateAwgObfs("");
    } catch (err) {
      toast(err.message, "err");
      return;
    }
  }
  const body = el(`<div>
    <div class="row">
      <label class="small muted">Версия обфускации
        <select id="vob-ver" class="peer-search">
          ${AWG_VERSIONS.map(([v, l]) => `<option value="${v}">${l}</option>`).join("")}
        </select></label>
      <button class="btn btn-sm" id="vob-gen" type="button">Сгенерировать случайные</button>
    </div>
    <div class="mt-14">${awgObfsFieldsHTML(a, "vob-")}</div>
  </div>`);

  openModal(`Обфускация — ${s.name}`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Сохранить",
      primary: true,
      onClick: async (root) => {
        const amnezia = collectObfs(root, "vob-");
        if (amnezia.jmin > amnezia.jmax) { toast("Jmin не может быть больше Jmax", "err"); return; }
        try {
          await api(`/api/vpn-servers/${s.kind}/${encodeURIComponent(s.id)}`,
            { method: "PUT", body: srvPayload(s, { amnezia }) });
          closeModal();
          toast("Параметры сохранены — запущенный сервер перезапущен автоматически");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
  $("#vob-gen", body).addEventListener("click", async () => {
    try {
      const p = await generateAwgObfs($("#vob-ver", body).value);
      fillObfsFields(body, "vob-", p);
      toast("Параметры сгенерированы");
    } catch (err) {
      toast(err.message, "err");
    }
  });
}

// Форма нового сервера VPN.
function openVpnServerModal() {
  const defaultPort = String(20000 + Math.floor(Math.random() * 40000));
  const body = el(`<div class="form-grid">
    ${sel("vs-kind", "Тип", "wireguard", [["wireguard", "WireGuard"], ["awg", "AmneziaWG (обфускация)"]])}
    ${fld("vs-id", "Интерфейс", "", { help: "Имя интерфейса и файла конфигурации, например: nwg1" })}
    ${fld("vs-name", "Название", "", { help: "Отображается во вкладке, например: Wireguard VPN Server" })}
    ${fld("vs-address", "Адрес и подсеть", "172.16.6.1/24", { help: "Адрес сервера в подсети клиентов" })}
    ${fld("vs-port", "UDP-порт", defaultPort, { type: "number", help: "Порт прослушивания сервера" })}
    ${fld("vs-mtu", "MTU", "", { type: "number", help: "Пусто — по умолчанию (1420)" })}
    ${sel("vs-obfsver", "Версия обфускации (AmneziaWG)", "3.1", AWG_VERSIONS,
      { help: "Параметры обфускации генерируются выбранной версии; по умолчанию последняя" })}
  </div>`);

  openModal("Новый сервер VPN", body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Создать",
      primary: true,
      onClick: async (root) => {
        const payload = {
          kind: $("#vs-kind", root).value,
          id: $("#vs-id", root).value.trim(),
          name: $("#vs-name", root).value.trim(),
          address: $("#vs-address", root).value.trim(),
          listen_port: parseInt($("#vs-port", root).value, 10) || 0,
          mtu: parseInt($("#vs-mtu", root).value, 10) || 0,
          obfs_version: $("#vs-obfsver", root).value,
        };
        if (!payload.id) { toast("Укажите имя интерфейса", "err"); return; }
        if (!payload.address) { toast("Укажите адрес сервера", "err"); return; }
        try {
          const res = await api("/api/vpn-servers", { method: "POST", body: payload });
          closeModal();
          state.vpnServerTab = res.server.kind + ":" + res.server.id;
          prefSet("netmgr.vpnServerTab", state.vpnServerTab);
          toast("Сервер создан — запустите его тумблером");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
}

// Форма клиента сервера VPN (добавление и изменение).
function openVpnClientModal(s, client) {
  const isNew = !client;
  const body = el(`<div class="form-grid">
    ${fld("vc-name", "Имя", client ? client.name : "", { help: "Например: mi14pro" })}
    ${fld("vc-ip", "IP-адрес", client ? client.ip : "", {
      help: isNew ? "Пусто — первый свободный адрес подсети сервера" : "Адрес клиента в подсети сервера",
    })}
  </div>`);

  openModal(isNew ? `Новый клиент — ${s.name}` : `Клиент «${client.name}»`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: isNew ? "Добавить" : "Сохранить",
      primary: true,
      onClick: async (root) => {
        const payload = {
          name: $("#vc-name", root).value.trim(),
          ip: $("#vc-ip", root).value.trim(),
        };
        if (!payload.name) { toast("Укажите имя клиента", "err"); return; }
        const base = `/api/vpn-servers/${s.kind}/${encodeURIComponent(s.id)}/clients`;
        try {
          if (isNew) {
            await api(base, { method: "POST", body: payload });
          } else {
            await api(`${base}/${encodeURIComponent(client.seg)}`, { method: "PUT", body: payload });
          }
          closeModal();
          toast(isNew ? "Клиент добавлен — скачайте .conf" : "Клиент изменён");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
}


/* ================= Маршрутизация по доменам (firc) ================= */

const FIRC_RULE_TYPES = [
  ["domain", "Домен (точно)"],
  ["namespace", "Домен и поддомены"],
  ["wildcard", "Шаблон с * и ?"],
  ["regex", "Регулярное выражение"],
  ["subnet", "Подсеть IPv4"],
  ["subnet6", "Подсеть IPv6"],
];

function fircTabs() {
  const tabs = [["monitor", "Мониторинг"], ["groups", "Группы"], ["journal", "Журнал"], ["status", "Состояние"]];
  return `<div class="tabs">${tabs.map(([id, label]) =>
    `<button class="${state.fircTab === id ? "active" : ""}" data-fircTab="${id}" type="button">${label}</button>`).join("")}</div>`;
}

function fircIfaceTitle(iface) {
  const role = { tunnel: "туннель", wan: "WAN", lan: "LAN", other: "" }[iface.role] || "";
  return role ? `${iface.id} (${role})` : iface.id;
}

// Поля группы, которые можно отправить при изменении (без служебных полей).
function fircGroupPayload(g, over) {
  const keep = ["name", "interface", "enable", "cloudflare", "resolve", "devices", "icon", "block"];
  const out = {};
  keep.forEach((k) => { if (g[k] !== undefined) out[k] = g[k]; });
  return Object.assign(out, over || {});
}

async function renderFirc() {
  let st;
  try {
    st = await api("/api/firc/status");
  } catch (err) {
    $("#view").innerHTML = `<div class="alert alert-err">${esc(err.message)}</div>`;
    return;
  }
  if (!st.socket) {
    stopFircMonitorPolling();
    $("#view").innerHTML = `
      ${fircTabs()}
      <div class="alert alert-warn">Демон firc не запущен или не установлен.
        Установите его в разделе <a href="#/admin">Управление → Дополнения</a>.</div>`;
    bindFircTabs();
    return;
  }
  const body = state.fircTab === "monitor" ? await fircMonitorHTML()
    : state.fircTab === "journal" ? await fircJournalHTML()
    : state.fircTab === "status" ? fircStatusHTML(st)
    : await fircGroupsHTML();
  $("#view").innerHTML = `${fircTabs()}<div id="job-slot"></div>${body}`;
  bindFircTabs();
  bindFircActions();
  if (state.fircTab === "monitor") startFircMonitorPolling(); else stopFircMonitorPolling();
}

function bindFircTabs() {
  $$("[data-fircTab]").forEach((btn) => btn.addEventListener("click", () => {
    state.fircTab = btn.getAttribute("data-fircTab");
    render();
  }));
}

async function fircGroupsHTML() {
  const [groups, ifaces] = await Promise.all([api("/api/firc/groups"), api("/api/firc/interfaces")]);
  state.fircIfaces = ifaces.interfaces || [];
  state.fircGroups = groups.groups || [];
  const rows = (groups.groups || []).map((g) => {
    const rules = g.rules || [];
    const state_ = g.live ? '<span class="badge badge-up"><span class="dot"></span>работает</span>'
      : `<span class="badge badge-down">${esc(g.liveReason || "не активна")}</span>`;
    return `
      <tr>
        <td>
          <label class="switch sm" title="Включить или выключить группу">
            <input type="checkbox" data-firc-toggle="${esc(g.id)}" ${g.enable ? "checked" : ""}>
            <span class="slider"></span>
          </label>
        </td>
        <td><strong>${esc(g.name)}</strong><div class="muted small mono">${esc(g.id)}</div></td>
        <td class="mono">${esc(g.active || g.interface || "—")}</td>
        <td>${state_}</td>
        <td>${rules.length} <span class="muted small">(${rules.filter((r) => r.enable).length} вкл.)</span></td>
        <td>
          <div class="row icon-actions">
            <button class="btn btn-sm" data-firc-rules="${esc(g.id)}" type="button">Правила</button>
            <button class="btn btn-sm" data-firc-edit="${esc(g.id)}" type="button">Изменить</button>
            <button class="btn-icon btn-icon-danger" data-firc-del="${esc(g.id)}" type="button" title="Удалить">${SVG_DELETE}</button>
          </div>
        </td>
      </tr>`;
  }).join("");
  return `
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Группы маршрутизации</h2>
          <p>Домены группы направляются через выбранный интерфейс или туннель. Группы и правила хранятся в firc.</p>
        </div>
        <div class="row">
          <button class="btn" id="firc-catalog" type="button">Добавить из каталога</button>
          <button class="btn btn-primary" id="firc-add" type="button">Добавить группу</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th class="col-switch"></th><th>Название</th><th>Интерфейс</th><th>Состояние</th><th>Правил</th><th></th></tr></thead>
          <tbody>${rows || '<tr><td colspan="6" class="muted">Групп нет — нажмите «Добавить группу»</td></tr>'}</tbody>
        </table>
      </div>
    </div>`;
}

// Журнал firc копится в буфере: события не пропадают при обновлении.
async function fetchFircLog() {
  let data;
  try {
    data = await api(`/api/firc/events?since=${state.fircSince || 0}`);
  } catch (err) {
    return;
  }
  // После перезапуска демона нумерация начинается сначала.
  if (data.boot && state.fircBoot && data.boot !== state.fircBoot) {
    state.fircLog = [];
    state.fircSince = 0;
    try {
      data = await api("/api/firc/events?since=0");
    } catch (err) {
      return;
    }
  }
  if (data.boot) state.fircBoot = data.boot;
  state.fircLog = (state.fircLog || []).concat(data.events || []).slice(-500);
  if (data.next) state.fircSince = data.next;
}

async function fircJournalHTML() {
  await fetchFircLog();
  const events = (state.fircLog || []).slice(-200).reverse();
  const rows = events.map((e) => `
    <tr>
      <td class="mono small">${esc(new Date(e.at * 1000).toLocaleTimeString("ru-RU"))}</td>
      <td>${esc(e.kind)}</td>
      <td><span class="badge ${e.level === "error" ? "badge-err" : e.level === "warn" ? "badge-warn" : ""}">${esc(e.level)}</span></td>
      <td>${esc(e.message)}${e.name ? ` <span class="muted">· ${esc(e.name)}</span>` : ""}${e.client ? ` <span class="muted mono">· ${esc(e.client)}</span>` : ""}</td>
      <td class="mono small">${esc(e.decision || "")}</td>
    </tr>`).join("");
  return `
    <div class="panel">
      <div class="panel-head">
        <div><h2>Журнал firc</h2><p>События демона и решения по DNS-запросам</p></div>
        <button class="btn" id="firc-journal-reset" type="button">Очистить журнал</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Время</th><th>Тип</th><th>Уровень</th><th>Событие</th><th>Решение</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="5" class="muted">Событий пока нет</td></tr>'}</tbody>
        </table>
      </div>
    </div>`;
}

function fircStatusHTML(st) {
  const s = st.settings || {};
  const dns = st.dns_proxy || {};
  const nf = st.netfilter || {};
  const pending = (s.pendingRestart || []).length;
  return `
    <div class="panel">
      <div class="panel-head">
        <div><h2>Состояние firc</h2><p>Демон fircd, сокет /run/firc/firc.sock</p></div>
        <button class="btn btn-danger" id="firc-restart" type="button">Перезапустить firc</button>
      </div>
      <div class="kv">
        <div class="kv-row"><span class="k">DNS-прокси</span><span class="v">${dns.listening ? "слушает порт " + esc(dns.port) : esc(dns.error || "не слушает")}</span></div>
        <div class="kv-row"><span class="k">Правила netfilter</span><span class="v">${nf.ok ? "записаны" : esc(nf.error || "не записаны")}</span></div>
        <div class="kv-row"><span class="k">Ожидают перезапуска</span><span class="v">${pending ? esc((s.pendingRestart || []).join(", ")) : "нет"}</span></div>
      </div>
    </div>`;
}

function bindFircActions() {
  const bind = (id, fn) => { const b = document.getElementById(id); if (b) b.addEventListener("click", fn); };
  bind("firc-add", () => openFircGroupModal(null));
  bind("firc-catalog", openFircCatalogModal);
  if (state.fircTab === "monitor") {
    bindFircMonHead();
    bindFircMonBody();
  }
  bind("firc-restart", () => confirmDialog("Перезапуск firc",
    "Перезапустить демон firc? Маршрутизация доменов будет недоступна несколько секунд.",
    () => act(() => api("/api/firc/restart", { method: "POST", body: {} }), "firc перезапускается")));
  bindFircJournal();

  $$("[data-firc-toggle]").forEach((chk) => chk.addEventListener("change", () => {
    const id = chk.getAttribute("data-firc-toggle");
    const group = (state.fircGroups || []).find((x) => x.id === id);
    // firc принимает название и интерфейс как есть: без них группа
    // их теряет, поэтому переключатель шлёт полный состав полей.
    const body = group ? fircGroupPayload(group, { enable: chk.checked }) : { enable: chk.checked };
    act(() => api(`/api/firc/groups/${encodeURIComponent(id)}`, {
      method: "PUT", body,
    }), chk.checked ? "Группа включена" : "Группа выключена");
  }));
  $$("[data-firc-edit]").forEach((btn) => btn.addEventListener("click", async () => {
    const id = btn.getAttribute("data-firc-edit");
    const g = await fircFindGroup(id);
    if (g) openFircGroupModal(g);
  }));
  $$("[data-firc-rules]").forEach((btn) => btn.addEventListener("click", async () => {
    const id = btn.getAttribute("data-firc-rules");
    const g = await fircFindGroup(id);
    if (g) openFircRulesModal(g);
  }));
  $$("[data-firc-del]").forEach((btn) => btn.addEventListener("click", async () => {
    const id = btn.getAttribute("data-firc-del");
    const g = await fircFindGroup(id);
    confirmDialog("Удаление группы",
      `Удалить группу «${g ? g.name : id}» и все её правила из firc?`,
      () => act(() => api(`/api/firc/groups/${encodeURIComponent(id)}`, { method: "DELETE" }), "Группа удалена"));
  }));
}

async function fircFindGroup(id) {
  const data = await api("/api/firc/groups");
  return (data.groups || []).find((g) => g.id === id) || null;
}

// Форма группы: создание и изменение.
function openFircGroupModal(group) {
  const isNew = !group;
  const g = group || { name: "", interface: "", enable: true };
  const ifaces = state.fircIfaces || [];
  const options = ifaces.map((i) =>
    `<option value="${esc(i.id)}" ${i.id === g.interface ? "selected" : ""}>${esc(fircIfaceTitle(i))}</option>`).join("");
  const body = el(`<div class="form-grid">
    ${fld("fg-name", "Название", g.name || "", { help: "Например: AI-сервисы" })}
    <div class="field">
      <select id="fg-iface">${options || '<option value="">нет интерфейсов</option>'}</select>
      <label for="fg-iface">Интерфейс назначения</label>
      <div class="help">Туннель или интерфейс, через который пойдут домены группы</div>
    </div>
    ${chk("fg-enable", "Группа включена", g.enable)}
  </div>`);
  openModal(isNew ? "Новая группа" : `Группа «${g.name}»`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: isNew ? "Создать" : "Сохранить",
      primary: true,
      onClick: async (root) => {
        const payload = {
          name: $("#fg-name", root).value.trim(),
          interface: $("#fg-iface", root).value,
          enable: $("#fg-enable", root).checked,
        };
        if (!payload.name) { toast("Укажите название группы", "err"); return; }
        if (!payload.interface) { toast("Выберите интерфейс", "err"); return; }
        const body = isNew ? payload : fircGroupPayload(g, payload);
        try {
          if (isNew) {
            await api("/api/firc/groups", { method: "POST", body });
          } else {
            await api(`/api/firc/groups/${encodeURIComponent(g.id)}`, { method: "PUT", body });
          }
          closeModal();
          toast(isNew ? "Группа создана" : "Группа сохранена");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
}

// Правила группы: список, добавление, включение и удаление.
async function openFircRulesModal(group) {
  const fresh = (await fircFindGroup(group.id)) || group;
  const rules = fresh.rules || [];
  const rows = rules.map((r) => `
    <tr>
      <td>
        <label class="switch sm"><input type="checkbox" data-rule-on="${esc(r.id)}" ${r.enable ? "checked" : ""}><span class="slider"></span></label>
      </td>
      <td class="mono small">${esc(r.type)}</td>
      <td class="mono">${esc(r.rule)}</td>
      <td class="muted small">${esc(r.comment || "")}</td>
      <td><button class="btn-icon btn-icon-danger" data-rule-del="${esc(r.id)}" type="button" title="Удалить правило">${SVG_DELETE}</button></td>
    </tr>`).join("");
  const body = el(`<div>
    <div class="table-wrap">
      <table>
        <thead><tr><th class="col-switch"></th><th>Тип</th><th>Правило</th><th>Комментарий</th><th></th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" class="muted">Правил нет</td></tr>'}</tbody>
      </table>
    </div>
    <div class="form-grid mt-16">
      <div class="field">
        <select id="fr-type">${FIRC_RULE_TYPES.map(([v, l]) => `<option value="${v}">${esc(l)}</option>`).join("")}</select>
        <label for="fr-type">Тип</label>
      </div>
      ${fld("fr-rule", "Домен или шаблон", "", { help: "Например: example.com или 203.0.113.0/24" })}
      ${fld("fr-comment", "Комментарий", "", { help: "Необязательно" })}
    </div>
  </div>`);
  const base = `/api/firc/groups/${encodeURIComponent(group.id)}/rules`;
  openModal(`Правила — ${group.name}`, body, [
    { label: "Закрыть", onClick: closeModal },
    {
      label: "Добавить правило",
      primary: true,
      onClick: async (root) => {
        const rule = $("#fr-rule", root).value.trim();
        if (!rule) { toast("Укажите домен или шаблон", "err"); return; }
        try {
          await api(base, { method: "POST", body: {
            type: $("#fr-type", root).value, rule, enable: true,
            comment: $("#fr-comment", root).value.trim(),
          } });
          toast("Правило добавлено");
          await openFircRulesModal(fresh);
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
  const modalBody = $("#modal-body");
  if (modalBody) {
    modalBody.querySelectorAll("[data-rule-on]").forEach((chk) => chk.addEventListener("change", async () => {
      const r = rules.find((x) => x.id === chk.getAttribute("data-rule-on"));
      if (!r) return;
      try {
        await api(`${base}/${encodeURIComponent(r.id)}`, { method: "PUT", body: {
          type: r.type, rule: r.rule, comment: r.comment || "", enable: chk.checked,
        } });
        toast(chk.checked ? "Правило включено" : "Правило выключено");
      } catch (err) {
        toast(err.message, "err");
      }
      render();
    }));
    modalBody.querySelectorAll("[data-rule-del]").forEach((btn) => btn.addEventListener("click", async () => {
      try {
        await api(`${base}/${encodeURIComponent(btn.getAttribute("data-rule-del"))}`, { method: "DELETE" });
        toast("Правило удалено");
        await openFircRulesModal(fresh);
        render();
      } catch (err) {
        toast(err.message, "err");
      }
    }));
  }
}

/* ---------- каталог сервисов ---------- */

const FIRC_CATEGORIES = [
  ["", "Все"], ["social", "Соцсети"], ["media", "Медиа"], ["ai", "AI"],
  ["developer", "Разработка"], ["cloud", "Облако"], ["gaming", "Игры"], ["block", "Блок"],
];

// Цвет плитки сервиса по категории каталога.
function fircCatColor(cat) {
  return {
    ai: "#8b5cf6", social: "#1185fe", media: "#e8488f", developer: "#f38020",
    cloud: "#0b4680", gaming: "#14b8a6", block: "#d64545",
  }[cat] || "#6b7a8d";
}

// Буквы для плитки сервиса — запасной вариант без иконки.
function fircPresetMark(p) {
  return (p.name.replace(/[^A-Za-zА-Яа-я0-9]/g, "") || p.id).slice(0, 2).toUpperCase();
}

// Плитка сервиса: иконка из каталога, иначе буквы.
// Панель работает с CSP без «unsafe-inline», поэтому встроенных стилей
// нет: фон и рисунок заданы атрибутами SVG, их CSP не пропускает мимо.
function fircPresetIcon(p) {
  const icon = p.icon;
  const bg = (icon && icon.bg) || fircCatColor(p.category);
  const size = Math.round(40 * ((icon && icon.scale) || 0.56));
  const pad = Math.round((40 - size) / 2);
  const glyph = icon && icon.svg
    ? `<svg x="${pad}" y="${pad}" width="${size}" height="${size}" viewBox="${esc(icon.viewBox || "0 0 24 24")}">${icon.svg}</svg>`
    : `<text x="20" y="20" fill="#ffffff" font-size="15" font-weight="700" text-anchor="middle" dominant-baseline="central">${esc(fircPresetMark(p))}</text>`;
  return `<svg class="preset-tile" viewBox="0 0 40 40" width="40" height="40" aria-hidden="true">
    <rect width="40" height="40" rx="8" fill="${esc(bg)}"/>${glyph}</svg>`;
}

// Окно «Каталог сервисов»: поиск, категории, выбор сервисов и туннеля.
// Каждый выбранный сервис становится своей группой firc.
async function openFircCatalogModal() {
  let data;
  try {
    data = await api("/api/firc/catalog");
  } catch (err) {
    toast(err.message, "err");
    return;
  }
  if (!state.fircIfaces || !state.fircIfaces.length) {
    try {
      state.fircIfaces = (await api("/api/firc/interfaces")).interfaces || [];
    } catch (err) {
      state.fircIfaces = [];
    }
  }
  const presets = data.catalog || [];
  const addedNames = new Set((state.fircGroups || []).map((g) => g.name));
  // Составные списки каталога: какие сервисы они включают.
  const coveredBy = {};
  presets.forEach((p) => (p.covers || []).forEach((id) => {
    (coveredBy[id] = coveredBy[id] || []).push({ id: p.id, name: p.name });
  }));
  const selected = new Set();
  let query = "";
  let category = "";

  const ifaces = (state.fircIfaces || []).filter((i) => !["block", "dns", "blackhole"].includes(i.id));
  const body = el(`<div class="catalog">
    <div class="catalog-search">
      <input type="search" id="fc-search" placeholder="netflix, telegram, ai...">
      <span class="muted small" id="fc-count"></span>
    </div>
    <div class="chips-row" id="fc-chips"></div>
    <div class="preset-grid" id="fc-grid"></div>
    <div class="catalog-foot">
      <div class="field">
        <select id="fc-iface">
          ${ifaces.map((i) => `<option value="${esc(i.id)}">${esc(fircIfaceTitle(i))}</option>`).join("") || '<option value="">нет интерфейсов</option>'}
        </select>
        <label for="fc-iface">Туннель</label>
      </div>
      <div class="help">Выбранные сервисы будут направлены через выбранный интерфейс.<br>
        Сервисы с блокировкой (реклама и трекеры) идут в служебный интерфейс «block».</div>
    </div>
  </div>`);

  $("#modal").classList.add("catalog-wide");
  openModal("Каталог сервисов", body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Создать (0)", primary: true,
      onClick: async (root) => {
        const ids = Array.from(selected);
        if (!ids.length) { toast("Выберите сервисы", "err"); return; }
        const iface = $("#fc-iface", root).value;
        if (!iface) { toast("Выберите интерфейс назначения", "err"); return; }
        try {
          const out = await api("/api/firc/catalog/add", {
            method: "POST", body: { ids, interface: iface },
          });
          const results = out.results || [];
          const errs = results.filter((r) => r.error).map((r) => `${r.name}: ${r.error}`);
          closeModal();
          if (errs.length) toast(`Создано групп: ${out.created}. Ошибки: ${errs.join("; ")}`, "err");
          else toast(`Создано групп: ${out.created}`);
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
  const createBtn = $$("#modal-foot .btn")[1];

  const renderCatalog = () => {
    // Чипы категорий со счётчиками.
    $("#fc-chips", body).innerHTML = FIRC_CATEGORIES.map(([id, label]) => {
      const n = id ? presets.filter((p) => p.category === id).length : presets.length;
      return `<button type="button" class="cat-chip ${category === id ? "active" : ""}" data-cat="${id}" aria-pressed="${category === id}">${esc(label)} <b>${n}</b></button>`;
    }).join("");
    $$("#fc-chips [data-cat]", body).forEach((chip) => chip.addEventListener("click", () => {
      category = chip.getAttribute("data-cat");
      renderCatalog();
    }));

    // Сетка сервисов. Члены выбранных или добавленных списков затенены:
    // их домены уже входят в правила группы.
    const covered = {};
    Object.keys(coveredBy).forEach((id) => {
      for (const c of coveredBy[id]) {
        if (selected.has(c.id) || addedNames.has(c.name)) {
          covered[id] = { name: c.name, bySelected: selected.has(c.id) };
          break;
        }
      }
    });
    const q = query.trim().toLowerCase();
    const list = presets.filter((p) =>
      (!category || p.category === category) &&
      (!q || `${p.name} ${p.id} ${p.notice || ""}`.toLowerCase().includes(q)));
    // Составные списки — вверху сетки, крупные вперёд.
    list.sort((a, b) => (b.covers || []).length - (a.covers || []).length);
    $("#fc-count", body).textContent = `${list.length} сервисов`;
    $("#fc-grid", body).innerHTML = list.map((p) => {
      const added = addedNames.has(p.name);
      const sel = selected.has(p.id);
      const inGroup = covered[p.id];
      const dimmed = !added && !sel && inGroup;
      const badge = inGroup
        ? `в «${esc(inGroup.name)}»`
        : (coveredBy[p.id] ? `в «${esc(coveredBy[p.id][0].name)}»` : "");
      const badgeTitle = inGroup
        ? (inGroup.bySelected ? "Уже входит в выбранный список" : "Уже входит в добавленный список")
        : "Входит в составной список";
      return `<button type="button" class="preset-card ${added ? "added" : ""} ${sel ? "selected" : ""} ${dimmed ? "covered" : ""}"
        data-preset="${esc(p.id)}" ${added ? "disabled" : ""} title="${esc(p.notice || p.name)}">
        ${added ? '<span class="preset-badge">добавлено</span>' : ""}
        ${!added && badge ? `<span class="preset-badge preset-badge-help" title="${badgeTitle} «${esc(inGroup ? inGroup.name : coveredBy[p.id][0].name)}»">${badge}</span>` : ""}
        ${p.notice ? '<span class="preset-notice" aria-label="примечание">⚠</span>' : ""}
        ${fircPresetIcon(p)}
        <span class="preset-name">${esc(p.name)}</span>
      </button>`;
    }).join("") || '<div class="muted">Ничего не найдено</div>';
    $$("#fc-grid [data-preset]", body).forEach((card) => card.addEventListener("click", () => {
      const id = card.getAttribute("data-preset");
      if (selected.has(id)) {
        selected.delete(id);
      } else {
        selected.add(id);
        // Выбранный список включает своих членов — отдельно их не добавляем.
        const p = presets.find((x) => x.id === id);
        (p.covers || []).forEach((member) => selected.delete(member));
      }
      renderCatalog();
    }));

    if (createBtn) {
      createBtn.textContent = `Создать (${selected.size})`;
      createBtn.disabled = selected.size === 0;
    }
  };

  $("#fc-search", body).addEventListener("input", (e) => {
    query = e.target.value;
    renderCatalog();
  });
  renderCatalog();
}

/* ---------- мониторинг firc ---------- */

const FIRC_MON_VIEWS = [
  ["overview", "Обзор"],
  ["sources", "Источники"],
  ["events", "События"],
  ["counters", "Счётчики"],
];

// Коды ответов DNS для проверки домена.
const FIRC_RCODES = {
  0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
  4: "NOTIMP", 5: "REFUSED",
};

// Быстрые домены для проверки маршрута.
const FIRC_CHECK_CHIPS = ["youtube.com", "t.me", "chatgpt.com", "github.com", "gemini.google.com", "2ip.io"];

// Опрос мониторинга: пока вкладка открыта, снимки обновляются сами.
function startFircMonitorPolling() {
  if (state.fircMonTimer || state.fircMonPaused) return;
  state.fircMonTimer = setInterval(refreshFircMonitor, 5000);
}

function stopFircMonitorPolling() {
  if (state.fircMonTimer) {
    clearInterval(state.fircMonTimer);
    state.fircMonTimer = null;
  }
}

// Часы из unix-времени.
function fmtClock(at) {
  return new Date((at || Date.now() / 1000) * 1000).toLocaleTimeString("ru-RU");
}

// Шапка мониторинга: состояние опроса, соединения и кнопки.
function fircMonHeadHTML() {
  const ok = state.fircMon && state.fircMon.ok;
  return `
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Мониторинг <span class="dot ${state.fircMonPaused ? "" : "dot-pulse"}"></span></h2>
          <p>
            <span id="firc-mon-total">Активные соединения: ${ok ? state.fircMon.total : "—"}</span>
            · <span class="muted" id="firc-mon-updated">${ok ? "Обновлено " + fmtClock(state.fircMon.at) : "ещё не обновлялся"}</span>
          </p>
        </div>
        <div class="row">
          <button class="btn btn-sm" id="firc-mon-pause" type="button">${state.fircMonPaused ? "Продолжить" : "Пауза"}</button>
          <button class="btn btn-sm" id="firc-mon-refresh" type="button">Обновить</button>
        </div>
      </div>
      <div class="seg" id="firc-mon-views">
        ${FIRC_MON_VIEWS.map(([id, label]) =>
          `<button class="${state.fircMonView === id ? "active" : ""}" data-monview="${id}" type="button">${label}</button>`).join("")}
      </div>
    </div>`;
}

async function fircMonitorHTML() {
  try {
    state.fircMon = await api("/api/firc/monitor");
  } catch (err) {
    state.fircMon = null;
  }
  return `${fircMonHeadHTML()}<div id="firc-mon-body">${await fircMonViewHTML()}</div>`;
}

// Содержимое вкладки мониторинга по выбранному разделу.
async function fircMonViewHTML() {
  if (state.fircMonView === "events") return fircJournalHTML();
  if (state.fircMonView === "counters") return fircMonCountersHTML();
  const data = state.fircMon;
  if (!data || !data.ok) {
    return `<div class="panel"><div class="alert alert-warn">Потоки conntrack недоступны: ${esc((data && data.error) || "нет данных")}</div></div>`;
  }
  return state.fircMonView === "sources" ? fircMonSourcesHTML(data) : fircMonOverviewHTML(data);
}

// Обзор: соединения и трафик по группам маршрутизации.
function fircMonOverviewHTML(data) {
  const rows = (data.groups || []).map((g) => `
    <div class="mon-group">
      <span class="dot ${g.live ? "dot-ok" : ""}"></span>
      <strong>${esc(g.name)}</strong>
      <span class="muted small mono">${esc(g.active || g.interface || "—")}</span>
      <span class="mon-stat">Соединения: ${g.conns}</span>
      <span class="mono small">↓${fmtBytes(g.bytesIn)} ↑${fmtBytes(g.bytesOut)}</span>
    </div>`).join("");
  return `
    <div class="panel">
      <div class="panel-head">
        <div><h2>Группы маршрутизации</h2>
        <p>Соединения и трафик по группам firc — ↓ загрузка, ↑ выгрузка</p></div>
      </div>
      <div class="mon-groups">${rows || '<div class="muted">Групп нет</div>'}</div>
      ${data.counters === false ? '<p class="muted small">Учёт трафика потоков выключен (net.netfilter.nf_conntrack_acct) — видно только соединения. Служба netmgr включает его при старте.</p>' : ""}
      <p class="muted small">Соединения — по последнему снимку. Проверка домена показывает выбор маршрута,
        а не скорость или доступность сайта.</p>
    </div>
    ${fircCheckHTML()}`;
}

// Проверить маршрут домена: какой путь выбрал firc.
function fircCheckHTML() {
  return `
    <div class="panel">
      <div class="panel-head">
        <div><h2>Какой маршрут выбран для домена</h2>
        <p>Запрос идёт через DNS-прокси firc, ответ — из его журнала</p></div>
      </div>
      <div class="check-row">
        <input type="text" id="firc-check-name" placeholder="Например, youtube.com" aria-label="Домен для проверки маршрута">
        <button class="btn btn-primary btn-sm" id="firc-check-run" type="button">Проверить</button>
        ${FIRC_CHECK_CHIPS.map((d) => `<button class="btn btn-sm" data-check-domain="${esc(d)}" type="button">${esc(d)}</button>`).join("")}
      </div>
      <div class="check-result" id="firc-check-result"></div>
    </div>`;
}

// Источники: какие клиенты и в какие группы гонят трафик.
function fircMonSourcesHTML(data) {
  const byIp = {};
  (data.groups || []).forEach((g) => (g.sources || []).forEach((src) => {
    const row = byIp[src.ip] || (byIp[src.ip] = { ip: src.ip, conns: 0, bytesIn: 0, bytesOut: 0, groups: [] });
    row.conns += src.conns;
    row.bytesIn += src.bytesIn;
    row.bytesOut += src.bytesOut;
    row.groups.push(`${g.name}: ${src.conns}`);
  }));
  const rows = Object.values(byIp).sort((a, b) => b.conns - a.conns).map((src) => `
    <tr>
      <td class="mono">${esc(src.ip)}</td>
      <td>${src.conns}</td>
      <td class="mono small">↓${fmtBytes(src.bytesIn)} ↑${fmtBytes(src.bytesOut)}</td>
      <td class="small">${esc(src.groups.join(", "))}</td>
    </tr>`).join("");
  return `
    <div class="panel">
      <div class="panel-head">
        <div><h2>Источники</h2><p>Клиенты, чьи соединения идут через группы firc</p></div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Клиент</th><th>Соединения</th><th>Трафик</th><th>Группы</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="4" class="muted">Активных соединений через группы нет</td></tr>'}</tbody>
        </table>
      </div>
    </div>`;
}

// Счётчики: DNS-запросы за сутки из firc.
async function fircMonCountersHTML() {
  let d;
  try {
    d = await api("/api/firc/dnsstats?limit=50");
  } catch (err) {
    return `<div class="panel"><div class="alert alert-err">${esc(err.message)}</div></div>`;
  }
  if (!d.enabled) {
    return `<div class="panel"><div class="alert alert-warn">Счётчики DNS выключены в настройках firc (app.dnsProxy.disableStats).</div></div>`;
  }
  const rows = (d.rows || []).map((row) => `
    <tr>
      <td class="mono">${esc(row.name)}</td>
      <td>${row.queries}</td>
      <td>${row.blocked || 0}</td>
      <td>${row.owner ? esc(row.owner.name) + (row.owner.interface ? ` <span class="muted small">(${esc(row.owner.interface)})</span>` : "") : '<span class="muted">напрямую</span>'}</td>
      <td class="small">${(row.clients || []).map((c) => esc(c.address) + " — " + c.queries).join(", ")}</td>
      <td class="mono small">${fmtClock(row.last)}</td>
    </tr>`).join("");
  return `
    <div class="panel">
      <div class="panel-head">
        <div><h2>Счётчики DNS</h2>
        <p>Запросов: ${d.queries} · заблокировано: ${d.blocked || 0} · доменов: ${d.domains} · за сутки</p></div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Домен</th><th>Запросов</th><th>Блок</th><th>Маршрут</th><th>Клиенты</th><th>Последний</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="6" class="muted">Запросов пока нет</td></tr>'}</tbody>
        </table>
      </div>
    </div>`;
}

// Обновление мониторинга: новый снимок и перерисовка раздела.
async function refreshFircMonitor() {
  if (state.fircTab !== "monitor") {
    stopFircMonitorPolling();
    return;
  }
  const input = $("#firc-check-name");
  const keep = input ? input.value : "";
  const focused = input && document.activeElement === input;
  try {
    state.fircMon = await api("/api/firc/monitor");
  } catch (err) {
    return;
  }
  const total = $("#firc-mon-total");
  const updated = $("#firc-mon-updated");
  if (total && state.fircMon.ok) total.textContent = `Активные соединения: ${state.fircMon.total}`;
  if (updated && state.fircMon.ok) updated.textContent = `Обновлено ${fmtClock(state.fircMon.at)}`;
  const body = $("#firc-mon-body");
  if (body) {
    body.innerHTML = await fircMonViewHTML();
    bindFircMonBody();
  }
  const next = $("#firc-check-name");
  if (next && keep) next.value = keep;
  if (focused && next) next.focus();
}

// Проверка маршрута домена.
async function fircCheckSubmit() {
  const name = $("#firc-check-name").value.trim();
  const out = $("#firc-check-result");
  if (!name) {
    toast("Укажите домен", "err");
    return;
  }
  out.innerHTML = '<span class="muted">Проверяем…</span>';
  try {
    const d = await api("/api/firc/check", { method: "POST", body: { name } });
    out.innerHTML = fircCheckResultHTML(d);
  } catch (err) {
    out.innerHTML = `<span class="badge badge-err">${esc(err.message)}</span>`;
  }
}

// Результат проверки домена: решение демона и маршрут.
function fircCheckResultHTML(d) {
  const parts = [];
  if (d.rcode) {
    parts.push(`<span class="badge badge-warn">DNS: ${esc(FIRC_RCODES[d.rcode] || d.rcode)}</span>`);
  }
  if (d.decision === "issued" && d.group) {
    parts.push(`<span class="badge badge-up"><span class="dot"></span>Маршрут: ${esc(d.group.name)}${d.interface ? ` (${esc(d.interface)})` : ""}</span>`);
    if (d.fake) parts.push(`<span class="muted small mono">адрес ${esc(d.fake)}</span>`);
    if ((d.reals || []).length) parts.push(`<span class="muted small">реальные: ${d.reals.map(esc).join(", ")}</span>`);
  } else if (d.decision) {
    parts.push(d.decision === "no-match"
      ? '<span class="badge badge-down">Напрямую — группа не выбрана</span>'
      : `<span class="badge badge-down">${esc(d.decision)}</span>`);
  } else {
    parts.push(`<span class="muted">Демон не записал решение по домену ${esc(d.name)}</span>`);
  }
  return parts.join(" ");
}

// Привязка кнопок шапки мониторинга.
function bindFircMonHead() {
  const on = (id, fn) => {
    const b = document.getElementById(id);
    if (b) b.addEventListener("click", fn);
  };
  on("firc-mon-pause", () => {
    state.fircMonPaused = !state.fircMonPaused;
    if (state.fircMonPaused) stopFircMonitorPolling();
    else startFircMonitorPolling();
    render();
  });
  on("firc-mon-refresh", () => refreshFircMonitor());
  $$("#firc-mon-views [data-monview]").forEach((btn) => btn.addEventListener("click", () => {
    state.fircMonView = btn.getAttribute("data-monview");
    render();
  }));
}

// Очистка буфера журнала (работает и в мониторинге, и в «Журнале»).
function bindFircJournal() {
  const btn = $("#firc-journal-reset");
  if (btn) btn.addEventListener("click", () => {
    state.fircLog = [];
    state.fircSince = 0;
    render();
  });
}

// Привязка действий внутри раздела мониторинга.
function bindFircMonBody() {
  const run = $("#firc-check-run");
  if (run) run.addEventListener("click", fircCheckSubmit);
  const name = $("#firc-check-name");
  if (name) name.addEventListener("keydown", (e) => {
    if (e.key === "Enter") fircCheckSubmit();
  });
  $$("[data-check-domain]").forEach((btn) => btn.addEventListener("click", () => {
    const input = $("#firc-check-name");
    if (input) input.value = btn.getAttribute("data-check-domain");
    fircCheckSubmit();
  }));
  bindFircJournal();
}

/* ================= Маршрутизация и NAT ================= */

// «Маршрутизация и NAT» → вкладка «Маршруты»: статические маршруты
// и живая таблица маршрутизации ядра.
// Вкладка «Выход»: с какого адреса выходит трафик внутренних
// адресов и сетей (исходящий NAT).
async function renderEgress() {
  const [data, fw, ifacesData] = await Promise.all([
    api("/api/egress"),
    api("/api/firewall"),
    api("/api/interfaces"),
  ]);
  const rules = data.egress || [];
  const natIfaces = data.nat_interfaces || [];
  state.labels = collectLabels(ifacesData.interfaces, ifacesData.labels);
  // Адреса, настроенные на сервере, — для выбора адреса выхода.
  // У дополнительных адресов есть комментарий — показываем его.
  const serverAddrs = [];
  (ifacesData.interfaces || []).forEach((i) => {
    const comments = {};
    (((i.config || {}).extra_addresses) || []).forEach((ea) => {
      comments[String(ea.address).split("/")[0]] = String(ea.comment || "").trim();
    });
    (i.addresses || []).forEach((a) => {
      const ip = String(a).split("/")[0];
      if (!ip || !ip.includes(".")) return;
      const note = comments[ip];
      serverAddrs.push([ip, `${ip} — ${ifaceTitle(i.name)}${note ? `, «${note}»` : ""}`]);
    });
  });

  $("#view").innerHTML = `
    ${routingTabs()}
    <div id="job-slot"></div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Выход (исходящий NAT)</h2>
          <p>Трафик внутреннего адреса или сети выходит в интернет с подставленного адреса, а не с адреса интерфейса.
            Правило действует на интерфейсах NAT: ${natIfaces.length
              ? esc(natIfaces.map(ifaceTitle).join(", "))
              : '<span class="badge badge-warn">интерфейсы NAT не выбраны — вкладка «NAT и форвардинг»</span>'}</p>
        </div>
        <button class="btn btn-primary" id="egress-add" type="button">Добавить правило</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th class="col-switch"></th><th>Название</th><th>Внутренний адрес или сеть</th><th>Адрес выхода</th><th></th></tr>
          </thead>
          <tbody>
            ${rules.length ? rules.map((r) => `
              <tr>
                <td>
                  <label class="switch">
                    <input type="checkbox" data-egress-toggle="${esc(r.id)}" ${r.enabled ? "checked" : ""}>
                    <span class="slider"></span>
                  </label>
                </td>
                <td><strong>${esc(r.name)}</strong></td>
                <td class="mono">${esc(r.source)}</td>
                <td class="mono">${esc(r.address)}</td>
                <td>
                  <div class="row">
                    <button class="btn btn-sm" data-egress-edit="${esc(r.id)}" type="button">Изменить</button>
                    <button class="btn btn-sm btn-danger" data-egress-del="${esc(r.id)}" type="button">Удалить</button>
                  </div>
                </td>
              </tr>`).join("") : '<tr><td colspan="5" class="muted">Правил нет — весь трафик выходит с адреса интерфейса</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><div><h2>Правила nftables</h2><p>Текущее применённое состояние</p></div></div>
      <pre class="code">${esc(fw.rendered_rules || "")}</pre>
    </div>`;

  $("#egress-add").addEventListener("click", () => openEgressModal(null, serverAddrs));

  $$("[data-egress-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const rule = rules.find((x) => x.id === btn.getAttribute("data-egress-edit"));
      if (rule) openEgressModal(rule, serverAddrs);
    });
  });

  $$("[data-egress-toggle]").forEach((box) => {
    box.addEventListener("change", () => {
      const rule = rules.find((x) => x.id === box.getAttribute("data-egress-toggle"));
      if (!rule) return;
      rule.enabled = box.checked;
      act(() => api(`/api/egress/${rule.id}`, { method: "PUT", body: rule }),
        box.checked ? "Правило выхода включено" : "Правило выхода выключено");
    });
  });

  $$("[data-egress-del]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const rule = rules.find((x) => x.id === btn.getAttribute("data-egress-del"));
      confirmDialog("Удаление правила выхода",
        `Удалить правило «${rule ? rule.name : ""}»? Трафик снова выйдет с адреса интерфейса.`,
        () => act(() => api(`/api/egress/${btn.getAttribute("data-egress-del")}`, { method: "DELETE" }),
          "Правило выхода удалено"));
    });
  });
}

// Форма правила исходящего NAT: создание и изменение. Адрес выхода
// выбирается из настроенных на сервере или вводится вручную.
function openEgressModal(rule, serverAddrs) {
  const isNew = !rule;
  const r = rule || { enabled: true, name: "", source: "", address: "" };
  const addrs = serverAddrs || [];
  const known = addrs.some(([ip]) => ip === r.address);
  const body = el(`<div>
    <div class="checks mb-12">
      ${chk("eg-enabled", "Включить правило", r.enabled)}
    </div>
    <div class="form-grid">
      ${fld("eg-name", "Название", r.name || "", { help: "Например: «Сервер 1С»" })}
      ${fld("eg-source", "Внутренний адрес или сеть", r.source || "", { help: "10.1.0.5 или 10.1.0.0/24" })}
      ${sel("eg-address-sel", "Адрес выхода", known ? r.address : "",
        addrs.concat([["", "Другой адрес — вручную"]]),
        { help: "Адреса, настроенные на сервере" })}
    </div>
    <div class="form-grid" id="eg-address-row">
      ${fld("eg-address", "Адрес выхода вручную", known ? "" : (r.address || ""), { help: "Публичный адрес, с которого выходит трафик" })}
    </div>
    <p class="muted small mt-16">Правило подменяет адрес источника на выбранном интерфейсе NAT.
      Для VPN-туннелей оно не применяется.</p>
  </div>`);

  // Пока выбран адрес сервера, ручной ввод скрыт.
  const syncAddr = () => {
    const manual = $("#eg-address-sel", body).value === "";
    $("#eg-address-row", body).style.display = manual ? "" : "none";
    if (!manual) $("#eg-address", body).value = "";
  };
  $("#eg-address-sel", body).addEventListener("change", syncAddr);
  syncAddr();

  openModal(isNew ? "Новое правило выхода" : `Правило выхода «${r.name}»`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: isNew ? "Создать" : "Сохранить",
      primary: true,
      onClick: async (root) => {
        const payload = {
          name: $("#eg-name", root).value.trim(),
          source: $("#eg-source", root).value.trim(),
          address: $("#eg-address-sel", root).value || $("#eg-address", root).value.trim(),
          enabled: $("#eg-enabled", root).checked,
        };
        if (!payload.source || !payload.address) {
          toast("Заполните внутренний адрес и адрес выхода", "err");
          return;
        }
        try {
          if (isNew) {
            await api("/api/egress", { method: "POST", body: payload });
          } else {
            await api(`/api/egress/${rule.id}`, { method: "PUT", body: payload });
          }
          closeModal();
          toast(isNew ? "Правило выхода создано" : "Правило выхода сохранено");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
}

async function renderStaticRoutes() {
  const [data, ifacesData, live] = await Promise.all([
    api("/api/static-routes"),
    api("/api/interfaces"),
    api("/api/routing-table"),
  ]);
  state.labels = collectLabels(ifacesData.interfaces, ifacesData.labels);
  const names = ifacesData.interfaces.map((i) => i.name).filter((n) => n !== "lo");
  const routes = data.routes || [];
  const liveRoutes = live.routes || [];

  $("#view").innerHTML = `
    ${routingTabs()}
    <div id="job-slot"></div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Статические маршруты</h2>
          <p>Маршруты применяются сразу, сохраняются при перезагрузке и возвращаются при поднятии интерфейсов</p>
        </div>
        <button class="btn btn-primary" id="route-add" type="button">Добавить маршрут</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th class="col-switch"></th><th>Название</th><th>Сеть назначения</th><th>Шлюз</th><th>Интерфейс</th><th>Метрика</th><th></th></tr>
          </thead>
          <tbody>
            ${routes.length ? routes.map((rt) => `
              <tr>
                <td>
                  <label class="switch">
                    <input type="checkbox" data-route-toggle="${esc(rt.id)}" ${rt.enabled ? "checked" : ""}>
                    <span class="slider"></span>
                  </label>
                </td>
                <td><strong>${esc(rt.name)}</strong></td>
                <td class="mono">${esc(rt.destination)}</td>
                <td class="mono">${esc(rt.gateway || "—")}</td>
                <td class="mono">${rt.interface ? esc(ifaceTitle(rt.interface)) : "—"}</td>
                <td>${esc(rt.metric || 0)}</td>
                <td>
                  <div class="row">
                    <button class="btn btn-sm" data-route-edit="${esc(rt.id)}" type="button">Изменить</button>
                    <button class="btn btn-sm btn-danger" data-route-del="${esc(rt.id)}" type="button">Удалить</button>
                  </div>
                </td>
              </tr>`).join("") : '<tr><td colspan="7" class="muted">Маршрутов нет</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div><h2>Маршруты</h2><p>Таблица маршрутизации IPv4 и IPv6 — что реально действует в системе</p></div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Назначение</th><th>Шлюз</th><th>Устройство</th><th>Источник</th><th>Протокол</th><th>Метрика</th></tr></thead>
          <tbody>
            ${liveRoutes.length ? liveRoutes.map((r) => `
              <tr>
                <td class="mono">${esc(r.dst || "default")}</td>
                <td class="mono">${esc(r.gateway || "—")}</td>
                <td class="mono">${esc(r.dev || "—")}</td>
                <td class="mono">${esc(r.prefsrc || "—")}</td>
                <td>${esc(r.protocol || "—")}</td>
                <td>${r.metric || 0}</td>
              </tr>`).join("") : '<tr><td colspan="6" class="muted">Маршрутов нет</td></tr>'}
          </tbody>
        </table>
      </div>
      <div class="muted">Статические маршруты из списка выше появляются в этой таблице после применения; выключенный тумблером маршрут сразу удаляется из системы.</div>
    </div>`;

  mountJobNotice();

  $("#route-add").addEventListener("click", () => openRouteModal(null, names));

  $$("[data-route-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const rt = routes.find((x) => x.id === btn.getAttribute("data-route-edit"));
      if (rt) openRouteModal(rt, names);
    });
  });

  $$("[data-route-del]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.getAttribute("data-route-del");
      const rt = routes.find((x) => x.id === id);
      confirmDialog("Удаление маршрута",
        `Удалить маршрут «${rt ? rt.name : id}» (${rt ? rt.destination : ""})?`,
        async () => {
          try {
            await api(`/api/static-routes/${encodeURIComponent(id)}`, { method: "DELETE" });
            toast("Маршрут удалён");
            render();
          } catch (err) {
            toast(err.message, "err");
          }
        });
    });
  });

  $$("[data-route-toggle]").forEach((btn) => {
    btn.addEventListener("change", () => {
      const id = btn.getAttribute("data-route-toggle");
      const rt = routes.find((x) => x.id === id);
      if (!rt) return;
      api(`/api/static-routes/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: Object.assign({}, rt, { enabled: btn.checked }),
      }).then(() => {
        toast(btn.checked ? "Маршрут включён" : "Маршрут выключен");
        render();
      }).catch((err) => {
        toast(err.message, "err");
        render();
      });
    });
  });
}

// Форма статического маршрута (в стиле Keenetic).
function openRouteModal(route, names) {
  const isNew = !route;
  const rt = route || { enabled: true, name: "", destination: "default", gateway: "", interface: "", metric: 0 };

  // Тип назначения и разбор существующего маршрута.
  let destType = "subnet";
  let destIP = "";
  let destMask = "255.255.255.0";
  if (rt.destination === "default") {
    destType = "default";
  } else {
    const parts = String(rt.destination).split("/");
    destIP = parts[0] || "";
    const prefix = parts[1] || "32";
    destMask = prefixToMask(parseInt(prefix, 10));
    destType = (prefix === "32" || prefix === "128") ? "host" : "subnet";
  }

  const body = el(`<div>
    <div class="checks mb-12">
      ${chk("rt-enabled", "Включить маршрут", rt.enabled)}
    </div>
    <div class="form-grid">
      ${fld("rt-name", "Название", rt.name || "", { help: "Например: «Сервер 1С»" })}
      ${sel("rt-type", "Тип назначения", destType, [
        ["subnet", "Подсеть"],
        ["host", "IP-адрес"],
        ["default", "По умолчанию (default)"],
      ])}
    </div>

    <div class="addr-group" id="rt-dest">
      <div class="group-label">Сеть назначения</div>
      <div class="addr-row">
        ${fld("rt-ip", "IP-адрес назначения", destIP)}
        ${sel("rt-mask", "Маска подсети", destMask, maskOptions(false))}
      </div>
    </div>

    <div class="form-grid mt-16">
      ${fld("rt-gateway", "Шлюз", rt.gateway || "", { help: "Например: 10.1.0.1 — или оставьте пустым при маршруте через интерфейс" })}
      ${sel("rt-iface", "Интерфейс", rt.interface || "", [["", "Не указан"]].concat(names.map((n) => [n, ifaceTitle(n)])))}
      ${fld("rt-metric", "Метрика", rt.metric || 0, { type: "number", help: "Чем меньше, тем предпочтительнее маршрут" })}
    </div>
  </div>`);

  const sync = () => {
    const type = $("#rt-type", body).value;
    $("#rt-dest", body).style.display = type === "default" ? "none" : "";
    const ipVal = $("#rt-ip", body).value.trim();
    const v6 = ipVal.includes(":");
    const maskSel = $("#rt-mask", body);
    if (maskSel.dataset.v6 !== String(v6)) {
      maskSel.innerHTML = maskOptions(v6).map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join("");
      maskSel.dataset.v6 = String(v6);
    }
    // Для IP-адреса маска фиксируется максимальной.
    if (type === "host") {
      maskSel.value = v6 ? "128" : "255.255.255.255";
    }
    maskSel.disabled = type !== "subnet";
  };
  body.addEventListener("change", sync);
  body.addEventListener("input", sync);

  openModal(isNew ? "Новый маршрут" : `Маршрут «${rt.name}»`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: isNew ? "Добавить" : "Сохранить",
      primary: true,
      onClick: async (root) => {
        const type = $("#rt-type", root).value;
        let destination = "default";
        if (type !== "default") {
          const ip = $("#rt-ip", root).value.trim();
          const prefix = type === "host" ? ($("#rt-ip", root).value.includes(":") ? 128 : 32) : maskToPrefix($("#rt-mask", root).value);
          destination = `${ip}/${prefix}`;
        }
        const payload = {
          id: route ? route.id : "",
          name: $("#rt-name", root).value.trim(),
          enabled: $("#rt-enabled", root).checked,
          destination,
          gateway: $("#rt-gateway", root).value.trim(),
          interface: $("#rt-iface", root).value,
          metric: parseInt($("#rt-metric", root).value, 10) || 0,
        };
        if (!payload.name) {
          toast("Укажите название маршрута", "err");
          return;
        }
        try {
          if (isNew) {
            await api("/api/static-routes", { method: "POST", body: payload });
          } else {
            await api(`/api/static-routes/${encodeURIComponent(route.id)}`, { method: "PUT", body: payload });
          }
          closeModal();
          toast("Маршрут сохранён и применён");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);

  sync();
}

async function renderRouting() {
  if (state.routingTab === "routes") {
    return renderStaticRoutes();
  }
  if (state.routingTab === "egress") {
    return renderEgress();
  }
  const [fw, ifacesData] = await Promise.all([
    api("/api/firewall"),
    api("/api/interfaces"),
  ]);
  const names = ifacesData.interfaces.map((i) => i.name).filter((n) => n !== "lo");
  state.labels = collectLabels(ifacesData.interfaces, ifacesData.labels);

  $("#view").innerHTML = `
    ${routingTabs()}
    <div id="job-slot"></div>

    <div class="panel">
      ${switchRow("fw-forwarding", "IP-форвардинг",
        `Пересылка пакетов между сетями (net.ipv4.ip_forward). Значение сохраняется в ${fw.sysctl_file}`,
        fw.forwarding)}
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>NAT (маскарад)</h2>
          <p>Исходящий трафик подставляет адрес выбранного интерфейса. Выберите интерфейсы, через которые выходят в интернет (WAN).</p>
        </div>
        <label class="switch">
          <input type="checkbox" id="fw-nat" ${fw.nat_enabled ? "checked" : ""}>
          <span class="slider"></span>
        </label>
      </div>
      <div class="form-grid">
        ${names.map((n) => `
          <label class="check">
            <input type="checkbox" class="nat-iface" value="${esc(n)}" ${(fw.nat_interfaces || []).includes(n) ? "checked" : ""}>
            ${esc(ifaceTitle(n))}
          </label>`).join("")}
      </div>
      <div class="row mt-16">
        <button class="btn btn-primary" id="nat-save" type="button">Применить</button>
        <span class="muted small">Изменения применяются сразу и сохраняются после перезагрузки</span>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><div><h2>Правила nftables</h2><p>Текущее применённое состояние</p></div></div>
      <pre class="code">${esc(fw.rendered_rules)}</pre>
    </div>`;

  mountJobNotice();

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
    const selected = $$(".nat-iface:checked").map((i) => i.value);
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
}

/* ================= Управление ================= */

/* ================= DNS ================= */

const DNS_MODES = [
  ["system", "Как в системе — не управлять"],
  ["managed", "Управлять списком серверов"],
];

const DNS_TYPE_LABELS = { plain: "DNS", dot: "DoT" };

const SVG_LOCK_OPEN = '<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="4" y="9" width="12" height="8" rx="2"/><path d="M7 9V6.5a3 3 0 0 1 5.7-1.3"/></svg>';
const SVG_LOCK_CLOSED = '<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="4" y="9" width="12" height="8" rx="2"/><path d="M7 9V6.5a3 3 0 0 1 6 0V9"/></svg>';
const SVG_PENCIL = '<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M13.5 3.5l3 3L7 16H4v-3z"/></svg>';
const SVG_DELETE = '<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M4 6h12M8 6V4h4v2M6 6l1 10h6l1-10"/></svg>';
const SVG_PLUS = '<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M10 4v12M4 10h12"/></svg>';

// Карточка DNS-сервера (как в Keenetic).
function dnsServerCard(sv) {
  const dot = sv.type === "dot";
  const iface = sv.interface ? ifaceTitle(sv.interface) : "Любой интерфейс";
  return `
    <div class="dns-card">
      <div class="dns-card-left">
        <span class="dns-lock ${dot ? "dns-lock--closed" : ""}">${dot ? SVG_LOCK_CLOSED : SVG_LOCK_OPEN}</span>
        <span class="dns-type">${esc(DNS_TYPE_LABELS[sv.type] || "")}</span>
      </div>
      <div class="dns-card-right">
        <div class="dns-card-desc">${esc(iface)}${sv.domain ? ` · домен <span class="mono">${esc(sv.domain)}</span>` : ""}</div>
        <div class="dns-card-rows">
          <div class="dns-card-row"><span class="k">Адрес</span><span class="v mono">${esc(sv.address)}:${esc(sv.port || (dot ? 853 : 53))}</span></div>
          ${dot && sv.fqdn ? `<div class="dns-card-row"><span class="k">FQDN (TLS)</span><span class="v mono">${esc(sv.fqdn)}</span></div>` : ""}
        </div>
      </div>
      <div class="dns-card-tools">
        <button class="btn btn-sm btn-ghost" data-dns-edit="${esc(sv.id)}" type="button" title="Изменить">${SVG_PENCIL}</button>
        <button class="btn btn-sm btn-ghost" data-dns-del="${esc(sv.id)}" type="button" title="Удалить">${SVG_DELETE}</button>
      </div>
    </div>`;
}

async function renderDNS() {
  let data;
  try {
    data = await api("/api/dns");
  } catch (err) {
    $("#view").innerHTML = `<div class="alert alert-err">${esc(err.message)}</div>`;
    return;
  }
  const st = data.settings || { mode: "system", servers: [] };
  const status = data.status || {};
  const catalog = data.catalog || [];
  const servers = st.servers || [];

  $("#view").innerHTML = `
    <p class="page-sub">DNS-серверы системы — обычные и с шифрованием DoT, с привязкой к интерфейсам</p>
    <div id="job-slot"></div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>DNS-серверы</h2>
          <p>Запросы обрабатывает локальный форвардер панели; серверу и клиентам сети отвечает 127.0.0.1</p>
        </div>
        ${status.listener ? '<span class="badge badge-up"><span class="dot"></span>форвардер работает</span>' : '<span class="badge badge-down">форвардер остановлен</span>'}
      </div>

      <div class="form-grid">
        ${sel("dns-mode", "Режим работы", st.mode || "system", DNS_MODES, { help: "«Как в системе» — панель не трогает DNS" })}
      </div>

      <div class="dns-list">
        ${servers.length ? servers.map(dnsServerCard).join("") : '<div class="muted">Серверов нет — добавьте первый</div>'}
      </div>

      <div class="dns-list-footer">
        <button class="btn" id="dns-add" type="button">${SVG_PLUS} Добавить сервер</button>
        <div class="row">
          <input id="dns-test-name" class="dns-test-input" value="example.com" placeholder="example.com">
          <button class="btn" id="dns-test" type="button">Проверить разрешение</button>
        </div>
      </div>
      <div id="dns-test-result" class="mt-16"></div>
    </div>

    <div class="panel">
      <div class="panel-head"><div><h2>Текущее состояние</h2></div></div>
      <div class="kv">
        <div class="kv-row"><span class="k">Форвардер</span><span class="v">${status.listener ? "работает" : "остановлен"}</span></div>
        <div class="kv-row"><span class="k">Серверов в списке</span><span class="v">${servers.length}</span></div>
      </div>
      <pre class="code">${esc(status.resolv_conf || "(файл пуст)")}</pre>
    </div>`;

  // Применение настроек (список и режим) через PUT целиком.
  const apply = async (mode, list, message) => {
    try {
      await api("/api/dns", {
        method: "PUT",
        body: { mode, servers: mode === "system" ? [] : list },
      });
      toast(message || "Настройки DNS применены");
      render();
    } catch (err) {
      toast(err.message, "err");
      render();
    }
  };

  $("#dns-mode").addEventListener("change", (e) => {
    const mode = e.target.value;
    if (mode === "managed" && servers.length === 0) {
      // Список пуст: показываем форму добавления сервера, она же
      // включит управление DNS после сохранения.
      render();
      toast("Добавьте DNS-сервер — управление DNS включится автоматически");
      openDnsServerModal(null, catalog, (sv) => {
        apply("managed", [sv], "DNS-сервер добавлен, управление DNS включено");
      });
      return;
    }
    apply(mode, servers, mode === "system" ? "DNS переведён в режим «Как в системе»" : "Управление DNS-серверами включено");
  });

  $("#dns-add").addEventListener("click", () => {
    openDnsServerModal(null, catalog, (sv) => {
      apply("managed", servers.concat([sv]), "DNS-сервер добавлен");
    });
  });

  $$("[data-dns-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = servers.findIndex((x) => x.id === btn.getAttribute("data-dns-edit"));
      if (idx < 0) return;
      openDnsServerModal(servers[idx], catalog, (sv) => {
        const next = servers.slice();
        sv.id = servers[idx].id;
        next[idx] = sv;
        apply("managed", next, "DNS-сервер изменён");
      });
    });
  });

  $$("[data-dns-del]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.getAttribute("data-dns-del");
      const sv = servers.find((x) => x.id === id);
      confirmDialog("Удаление DNS-сервера",
        `Удалить сервер ${sv ? sv.address : id}?`,
        () => {
          const next = servers.filter((x) => x.id !== id);
          if (next.length === 0) {
            // Последний сервер: возвращаемся к системному DNS.
            apply("system", [], "DNS-сервер удалён; DNS переведён в режим «Как в системе»");
          } else {
            apply("managed", next, "DNS-сервер удалён");
          }
        });
    });
  });

  $("#dns-test").addEventListener("click", async () => {
    const name = $("#dns-test-name").value.trim() || "example.com";
    const out = $("#dns-test-result");
    out.innerHTML = '<div class="muted">Проверка…</div>';
    try {
      const res = await api("/api/dns/test", { method: "POST", body: { name } });
      if (res.error) {
        out.innerHTML = `<div class="alert alert-err">Не удалось разрешить ${esc(res.name)}: ${esc(res.error)}</div>`;
      } else {
        out.innerHTML = `<div class="alert alert-info">${esc(res.name)} → ${esc((res.addresses || []).join(", "))} (${esc(res.elapsed_ms)} мс)</div>`;
      }
    } catch (err) {
      out.innerHTML = `<div class="alert alert-err">${esc(err.message)}</div>`;
    }
  });
}

// Редактор DNS-сервера (как в Keenetic).
async function openDnsServerModal(sv, catalog, onSave) {
  const isNew = !sv;
  const s = sv || { type: "plain", address: "", port: 0, fqdn: "", interface: "", domain: "" };

  // Список интерфейсов для привязки.
  let names = state.dnsIfaceNames || [];
  if (!names.length) {
    try {
      const data = await api("/api/interfaces");
      names = (data.interfaces || []).map((i) => i.name).filter((n) => n !== "lo");
      state.dnsIfaceNames = names;
    } catch (e) { names = []; }
  }

  const body = el(`<div>
    <div class="form-grid">
      ${sel("d-provider", "Провайдер (быстрый выбор)", "custom",
        [["custom", "Свой сервер"]].concat(catalog.map((p) => [p.id, p.name])),
        { help: "Выбор заполнит адрес и имя TLS автоматически" })}
    </div>
    <div class="form-grid mt-16">
      ${sel("d-type", "Тип", s.type || "plain", [["plain", "Обычный DNS"], ["dot", "DoT — с шифрованием TLS"]])}
      ${fld("d-address", "Адрес сервера", s.address || "", { help: "IP-адрес, например 1.1.1.1" })}
      ${fld("d-port", "Порт", s.port || (s.type === "dot" ? 853 : 53), { type: "number" })}
      ${fld("d-fqdn", "FQDN (имя TLS)", s.fqdn || "", { help: "Имя из сертификата сервера, например cloudflare-dns.com" })}
      ${sel("d-iface", "Выход через интерфейс", s.interface || "", [["", "Любой интерфейс"]].concat(names.map((n) => [n, ifaceTitle(n)])),
        { help: "Запросы к серверу пойдут через выбранный интерфейс (VPN, WARP и пр.)" })}
      ${fld("d-domain", "Домен (необязательно)", s.domain || "", { help: "Направлять запросы этого домена на сервер, например ru" })}
    </div>
  </div>`);

  const sync = () => {
    const dot = $("#d-type", body).value === "dot";
    $("#d-fqdn", body).closest(".field").style.display = dot ? "" : "none";
    if (!$("#d-port", body).dataset.touched) {
      $("#d-port", body).value = dot ? 853 : 53;
    }
  };
  body.addEventListener("change", (e) => {
    if (e.target.id === "d-type") sync();
    if (e.target.id === "d-port") e.target.dataset.touched = "1";
    if (e.target.id === "d-provider") {
      const p = catalog.find((x) => x.id === e.target.value);
      if (!p) return;
      const dot = $("#d-type", body).value === "dot";
      const list = dot ? p.dot : p.plain;
      if (!list || !list.length) return;
      const spec = list[0];
      if (dot) {
        const [addr, fqdn] = spec.split("#");
        $("#d-address", body).value = addr.split("@")[0];
        $("#d-fqdn", body).value = fqdn || "";
        $("#d-port", body).value = 853;
      } else {
        $("#d-address", body).value = spec;
      }
    }
  });

  openModal(isNew ? "Добавление DNS-сервера" : `DNS-сервер ${s.address}`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: isNew ? "Добавить" : "Сохранить",
      primary: true,
      onClick: (root) => {
        const payload = {
          id: s.id || "",
          type: $("#d-type", root).value,
          address: $("#d-address", root).value.trim(),
          port: parseInt($("#d-port", root).value, 10) || 0,
          fqdn: $("#d-fqdn", root).value.trim(),
          interface: $("#d-iface", root).value,
          domain: $("#d-domain", root).value.trim(),
        };
        if (!payload.address) {
          toast("Укажите адрес сервера", "err");
          return;
        }
        closeModal();
        onSave(payload);
      },
    },
  ]);

  sync();
}

/* ================= VPN (WireGuard / AWG) ================= */

function isFullTunnel(tun) {
  return (tun.peers || []).some((p) => /(^|,\s*)(0\.0\.0\.0\/0|::\/0)(\s*,|$)/.test(p.allowed_ips || ""));
}

function handshakeText(status) {
  const hs = (status.peers || []).map((p) => p.last_handshake).filter((v) => v > 0);
  if (!hs.length) return "—";
  return handshakeAgoText(Math.max(...hs));
}

function trafficText(status) {
  let rx = 0;
  let tx = 0;
  (status.peers || []).forEach((p) => {
    rx += p.rx || 0;
    tx += p.tx || 0;
  });
  return `${fmtBytes(rx)} / ${fmtBytes(tx)}`;
}

// Опрос состояния скана WARP, пока он идёт.
let warpScanTimer = null;

// Настройки скана (обфускация): сохраняются между перерисовками.
const warpScanOpts = {
  protocol: "awg", profile: "quic_initial", domain: "",
  jc: 4, jmin: 40, jmax: 70, limit: 10, iface: "",
  // Фильтры скана (evaluate в awg-manager): дата-центры РФ
  // по умолчанию исключены — как в awg-manager.
  maxRtt: 0, exclColos: ["DME", "LED"], countries: [],
  probeTG: false, autopick: false,
};

// Флаг страны из ISO-кода (RU → 🇷🇺).
function flagOf(code) {
  if (!code || code.length !== 2) return "";
  const A = 0x1F1E6;
  return String.fromCodePoint(
    ...code.toUpperCase().split("").map((c) => A + c.charCodeAt(0) - 65));
}

// Чипы кодов внутри поля ввода (дата-центры, страны).
function warpChips(field, list) {
  return list.map((c) => `<span class="chip mono">${esc(c)}` +
    `<button class="chip-x" data-warp-chip="${field}:${esc(c)}" type="button" aria-label="Убрать">✕</button></span>`).join("");
}

// Профили сигнатур I1–I5 (как в awg-manager).
const WARP_PROFILES = [
  ["quic_initial", "QUIC Initial"], ["stun", "STUN"], ["dns", "DNS"],
  ["dtls", "DTLS"], ["sip", "SIP"], ["none", "без сигнатуры"],
];

// Действия с учётной записью — их выполняют карточка и чип сверху.
function warpRegisterAccount() {
  api("/api/warp/account", { method: "POST", body: {} })
    .then(() => { toast("Учётная запись зарегистрирована"); render(); })
    .catch((err) => toast(err.message, "err"));
}

function warpDownloadConf() {
  const link = document.createElement("a");
  link.href = "/api/warp/conf";
  link.download = "warp.conf";
  document.body.appendChild(link);
  link.click();
  link.remove();
}

function warpReregister() {
  confirmDialog("Перерегистрация WARP",
    "Текущая учётная запись будет заменена — существующие клиенты перестанут работать до выдачи нового конфига. Продолжить?",
    () => warpRegisterAccount());
}

function warpDeleteAccount() {
  confirmDialog("Удаление учётной записи WARP",
    "Учётная запись будет удалена, конфигурации клиентов перестанут работать. Продолжить?",
    async () => {
      try {
        await api("/api/warp/account", { method: "DELETE" });
        toast("Учётная запись удалена");
        render();
      } catch (err) {
        toast(err.message, "err");
      }
    });
}

// Метка интерфейса выхода для чипа «Маршрут»: «WAN · ens224».
function warpIfaceLabel(name) {
  if (!name) return "Авто";
  const list = state.warpIfaces || [];
  const i = list.find((x) => x.name === name);
  return i && i.label ? `${i.label} · ${name}` : name;
}

// Одноразовая подгрузка списка интерфейсов для чипа маршрута.
function loadWarpIfaces() {
  if (state.warpIfaces !== undefined) return;
  state.warpIfaces = [];
  api("/api/interfaces").then((d) => {
    state.warpIfaces = d.interfaces || [];
    if (["warp", "proton"].includes(state.vpnTab) && location.hash === "#/vpn") render();
  }).catch(() => { /* список доподтянется при открытии диалога */ });
}

// Короткий Device ID: 963e92e3…a970.
function shortId(id) {
  if (!id) return "—";
  return id.length > 16 ? `${id.slice(0, 8)}…${id.slice(-4)}` : id;
}

// Диалог учётной записи (чип «WARP Free · адрес») — по образцу
// awg-manager: сведения, IPv4 туннеля, лицензия WARP+, действия.
function openWarpAccountDialog(a) {
  const body = a ? el(`<div>
      <div class="row mb-12">
        <span class="badge ${a.warp_plus ? "badge-up" : "badge-accent"}">${a.warp_plus ? "WARP+" : "free"}</span>
        <span class="mono muted">${esc((a.address_v4 || "").split("/")[0])}</span>
      </div>
      <div class="kv">
        <div class="kv-row"><span class="k">Device ID</span><span class="v mono" title="${esc(a.id)}">${esc(shortId(a.id))}</span></div>
        <div class="kv-row"><span class="k">Создана</span><span class="v">${new Date(a.created_at).toLocaleString("ru-RU")}</span></div>
        <div class="kv-row"><span class="k">Ключи</span><span class="v">файл 0600, не в ответах API</span></div>
        <div class="kv-row"><span class="k">Endpoint</span><span class="v mono">${esc(a.endpoint || "engage.cloudflareclient.com:2408")}</span></div>
      </div>
      <form id="warp-addr-form" class="mt-14">
        <div class="row">
          <div class="grow">${fld("warp-addr", "IPv4 туннеля", (a.address_v4 || "").split("/")[0],
            { help: "Используется сканером и подставляется при создании туннелей" })}</div>
          <button class="btn btn-primary btn-sm" type="submit">Сохранить</button>
        </div>
      </form>
      <form id="warp-lic-form" class="mt-14">
        <div class="row">
          <div class="grow">${fld("warp-lic", "Лицензионный ключ WARP+", "",
            { type: "password", help: "xxxxxxxx-xxxxxxxx-xxxxxxxx" })}</div>
          <button class="btn btn-primary btn-sm" type="submit" ${a.warp_plus ? "disabled" : ""}>Привязать</button>
        </div>
      </form>
    </div>`)
    : el('<div class="alert alert-warn">Учётная запись не зарегистрирована.</div>');

  const btns = a ? [
    { label: "Скачать .conf", onClick: () => { closeModal(); warpDownloadConf(); } },
    { label: "Импорт…", onClick: () => { closeModal(); openWarpImport(); } },
    { label: "Перевыпустить", onClick: () => { closeModal(); warpRotate(); } },
    { label: "Перерегистрировать", onClick: () => { closeModal(); warpReregister(); } },
    { label: "Удалить", danger: true, onClick: () => { closeModal(); warpDeleteAccount(); } },
  ] : [
    { label: "Регистрация…", primary: true, onClick: () => { closeModal(); openWarpRegisterDialog(); } },
    { label: "Импорт…", onClick: () => { closeModal(); openWarpImport(); } },
  ];
  openModal("Учётная запись Cloudflare WARP", body, btns);

  if (a) {
    $("#warp-addr-form", body).addEventListener("submit", async (e) => {
      e.preventDefault();
      const addr = $("#warp-addr", body).value.trim();
      if (!addr) { toast("Укажите IPv4-адрес", "err"); return; }
      try {
        await api("/api/warp/account", { method: "PUT", body: { address: addr } });
        toast("Адрес туннеля сохранён");
        closeModal();
        render();
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("#warp-lic-form", body).addEventListener("submit", async (e) => {
      e.preventDefault();
      const lic = $("#warp-lic", body).value.trim();
      if (!lic) { toast("Введите ключ лицензии", "err"); return; }
      try {
        await api("/api/warp/account/license", { method: "POST", body: { license: lic } });
        toast("Ключ WARP+ привязан");
        closeModal();
        render();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }
}

// Перевыпуск ключа: клиентам понадобится новый .conf.
function warpRotate() {
  confirmDialog("Перевыпуск ключа WARP",
    "Приватный ключ учётной записи будет заменён — существующие клиенты перестанут работать до выдачи нового .conf. Продолжить?",
    async () => {
      try {
        await api("/api/warp/account/rotate", { method: "POST", body: {} });
        toast("Ключ перевыпущен — перекачайте .conf клиентам");
        render();
      } catch (err) {
        toast(err.message, "err");
      }
    });
}

// Регистрация с необязательным HTTP-прокси (для сетей, где API
// Cloudflare недоступен напрямую).
function openWarpRegisterDialog() {
  const body = el(`<div>${fld("wreg-proxy", "HTTP-прокси (необязательно)", "",
    { help: "Если API Cloudflare недоступен напрямую: http://хост:порт" })}</div>`);
  openModal("Регистрация WARP", body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Зарегистрировать",
      primary: true,
      onClick: async () => {
        const proxy = $("#wreg-proxy", body).value.trim();
        try {
          await api("/api/warp/account", { method: "POST", body: { proxy } });
          closeModal();
          toast("Учётная запись зарегистрирована");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
}

// Параметры обфускации: содержимое вкладки «Параметры».
function obfsParamsHTML() {
  // Предзаполняем АКТИВНОЙ обфускацией — её видят чип, .conf и туннели.
  const act = (state.warpAccount && state.warpAccount.obfs) || null;
  const o = act || warpScanOpts;
  // Сигнатура активной обфуски: раскрывается по клику (I1 — большой).
  const sig = act
    ? [act.i1, act.i2, act.i3, act.i4, act.i5]
        .map((v, i) => (v ? `I${i + 1} = ${v}` : ""))
        .filter(Boolean).join("\n")
    : "";
  return `<div class="form-grid">
    ${sel("wobs-prof", "Профиль сигнатуры", o.profile, WARP_PROFILES)}
    ${fld("wobs-dom", "Домен (пусто — авто)", o.domain, { help: "Домен, вшитый в пакеты I1–I5" })}
    ${fld("wobs-jc", "Jc — junk-пакетов", String(o.jc), { type: "number" })}
    ${fld("wobs-jmin", "Jmin — мин. размер, байт", String(o.jmin), { type: "number" })}
    ${fld("wobs-jmax", "Jmax — макс. размер, байт", String(o.jmax), { type: "number" })}
  </div>
  ${sig
    ? `<details class="sig-details mt-14">
        <summary class="small muted">Сигнатура I1–I5 (активная) — показать</summary>
        <pre class="code mt-10">${esc(sig)}</pre>
      </details>`
    : '<p class="small muted mt-14">Сигнатура I1–I5 будет сгенерирована при сохранении.</p>'}`;
}

// Строки попыток подбора (вкладка find-junk).
function fjAttemptsHTML() {
  const fj = state.warpFj;
  if (!fj || !fj.attempts || !fj.attempts.length) {
    return '<p class="muted small">Попыток ещё нет — нажмите «Подобрать».</p>';
  }
  const o = warpScanOpts;
  return `<div class="fj-rows">${fj.attempts.map((a, i) => {
    const applied = o.protocol === "awg" && o.profile === a.profile &&
      (o.domain || "") === (a.domain || "") &&
      o.jc === a.jc && o.jmin === a.jmin && o.jmax === a.jmax;
    const best = i === fj.best;
    return `<button type="button" class="fj-row ${best ? "best" : ""} ${applied ? "selected" : ""}"
      data-fj-idx="${i}">
      <span class="mono">#${a.n}</span>
      <span class="mono">${esc(a.profile)}</span>
      ${a.domain ? `<span class="mono muted">· ${esc(a.domain)}</span>` : ""}
      <span class="mono">Jc ${a.jc} (${a.jmin}–${a.jmax})</span>
      <span class="mono grow">${a.hits}/${a.total} (${a.pct}%)</span>
      ${applied ? '<span class="badge badge-up">Применено</span>' : ""}
      ${best && !applied ? '<span class="badge badge-accent">лучшая</span>' : ""}
    </button>`;
  }).join("")}</div>`;
}

// Подпись лучшей попытки под таблицей.
function fjFootHTML() {
  const fj = state.warpFj;
  if (!fj || fj.best == null || fj.best < 0 || !fj.attempts || !fj.attempts[fj.best]) {
    return "";
  }
  const a = fj.attempts[fj.best];
  return `<p class="mono small muted">Лучший: #${a.n} · ${esc(a.profile)}` +
    `${a.domain ? " · " + esc(a.domain) : ""}` +
    ` · Jc ${a.jc} (${a.jmin}–${a.jmax}) · ${a.hits}/${a.total} (${a.pct}%)</p>`;
}

// Содержимое вкладки «Подбор find-junk».
function fjPanelHTML() {
  const fj = state.warpFj || { running: false, attempts: [] };
  const running = !!fj.running;
  return `
    <div class="row">
      <button class="btn btn-primary btn-sm" id="fj-run" type="button" ${running ? "disabled" : ""}>Подобрать</button>
      <button class="btn btn-sm" id="fj-stop" type="button" ${running ? "" : "disabled"}>Остановить</button>
      <span class="small muted grow">Случайный перебор Jc/Jmin/Jmax и профиля I1–I5 по 15 подсетям WARP</span>
    </div>
    <div class="row mt-14">
      <label class="small muted">Профиль для перебора
        <select id="fj-prof" class="peer-search">
          <option value="random">случайный (random)</option>
          ${WARP_PROFILES.map(([v, l]) => `<option value="${v}">${l}</option>`).join("")}
        </select></label>
      <label class="small muted">Попыток
        <input id="fj-attempts" type="number" min="1" max="30" class="peer-search input-sm" value="10"></label>
      <label class="small muted">Порог, %
        <input id="fj-threshold" type="number" min="50" max="100" class="peer-search input-sm" value="95"></label>
      <label class="small muted">Пул доменов I1
        <select id="fj-preset" class="peer-search">
          <option value="">Стандартный</option>
          <option value="ru_whitelist">Белые списки РФ</option>
          <option value="cdn">CDN</option>
        </select></label>
    </div>
    ${fj.error ? `<p class="small err">${esc(fj.error)}</p>` : ""}
    <div id="fj-list" class="mt-14">${fjAttemptsHTML()}</div>
    <div id="fj-foot" class="mt-10">${fjFootHTML()}</div>
    <p class="small muted mt-10">Нажмите строку попытки, чтобы применить этот набор вместо лучшего.</p>`;
}

// Привязки строк подбора (вызывается после каждой отрисовки списка).
function bindFjRows() {
  $$("[data-fj-idx]").forEach((b) => {
    b.addEventListener("click", () => {
      applyFjAttempt(parseInt(b.getAttribute("data-fj-idx"), 10));
    });
  });
}

// Применить набор параметров из попытки — сразу активный.
async function applyFjAttempt(i) {
  const fj = state.warpFj;
  const a = fj && fj.attempts && fj.attempts[i];
  if (!a) return;
  warpScanOpts.protocol = "awg";
  warpScanOpts.profile = a.profile;
  warpScanOpts.domain = a.domain || "";
  warpScanOpts.jc = a.jc;
  warpScanOpts.jmin = a.jmin;
  warpScanOpts.jmax = a.jmax;
  try {
    // Сохраняем на сервер: активной становится для чипа, .conf
    // и туннелей (сервер дописывает сигнатуру I1–I5).
    await api("/api/warp/account", { method: "PUT", body: {
      obfs: { jc: a.jc, jmin: a.jmin, jmax: a.jmax,
        profile: a.profile, domain: a.domain || "" },
    } });
  } catch (err) {
    toast(err.message, "err");
    return;
  }
  toast(`Набор #${a.n} применён — для .conf и новых туннелей; в туннеле — через «Подменить»`);
  refreshObfsDialog();
  render();
}

// Обновление открытого диалога обфускации (вкладка find-junk).
function refreshObfsDialog() {
  // Внимание: id "fj-attempts" — у поля «Попыток», список живёт в fj-list.
  const box = document.getElementById("fj-list");
  if (!box) return;
  box.innerHTML = fjAttemptsHTML();
  const foot = document.getElementById("fj-foot");
  if (foot) foot.innerHTML = fjFootHTML();
  bindFjRows();
  const running = !!(state.warpFj && state.warpFj.running);
  const run = document.getElementById("fj-run");
  if (run) run.disabled = running;
  const stop = document.getElementById("fj-stop");
  if (stop) stop.disabled = !running;
}

// Запуск подбора с параметрами из формы.
async function fjStartFromForm() {
  const get = (id) => parseInt(document.getElementById(id).value, 10);
  try {
    await api("/api/warp/findjunk", { method: "POST", body: {
      profile: document.getElementById("fj-prof").value,
      preset: document.getElementById("fj-preset").value,
      attempts: get("fj-attempts"),
      threshold: get("fj-threshold"),
      ifname: warpScanOpts.iface || "",
    } });
    toast("Подбор запущен");
    const d = await api("/api/warp/findjunk");
    state.warpFj = d.findjunk || null;
    // render() запускает опрос: без него таймер, запущенный при
    // «не идёт», не поднимется и строки попыток не обновятся.
    render();
  } catch (err) {
    toast(err.message, "err");
  }
}

// Диалог параметров обфускации (чип «AWG: …»): вкладки «Параметры»
// и «Подбор find-junk» — как в awg-manager.
function openWarpObfsDialog(tab) {
  tab = tab === "fj" ? "fj" : "params";
  const body = el(`<div>
    <div class="seg">
      <button type="button" data-obfs-tab="params" class="${tab === "params" ? "active" : ""}">Параметры</button>
      <button type="button" data-obfs-tab="fj" class="${tab === "fj" ? "active" : ""}">Подбор find-junk</button>
    </div>
    <div id="obfs-body" class="mt-14">${tab === "params" ? obfsParamsHTML() : fjPanelHTML()}</div>
  </div>`);
  const buttons = [{ label: "Отмена", onClick: closeModal }];
  if (tab === "params") {
    buttons.push({
      label: "Сохранить",
      primary: true,
      onClick: async (root) => {
        const get = (id) => parseInt($(`#${id}`, root).value, 10);
        const jc = get("wobs-jc"), jmin = get("wobs-jmin"), jmax = get("wobs-jmax");
        if (!(jc >= 1 && jc <= 255)) { toast("Jc: 1–255", "err"); return; }
        if (!(jmin >= 1 && jmin <= 1280) || !(jmax >= 1 && jmax <= 1280)) {
          toast("Jmin/Jmax: 1–1280", "err"); return;
        }
        if (jmax < jmin) { toast("Jmax не может быть меньше Jmin", "err"); return; }
        const profile = $("#wobs-prof", root).value;
        const domain = $("#wobs-dom", root).value.trim();
        try {
          // Сохраняем сразу: активная обфускация обновляется для чипа,
          // .conf клиентов и создаваемых туннелей.
          await api("/api/warp/account", { method: "PUT", body: {
            obfs: { jc, jmin, jmax, profile, domain },
          } });
        } catch (err) {
          toast(err.message, "err");
          return;
        }
        warpScanOpts.profile = profile;
        warpScanOpts.domain = domain;
        warpScanOpts.jc = jc;
        warpScanOpts.jmin = jmin;
        warpScanOpts.jmax = jmax;
        closeModal();
        toast("Обфускация сохранена — для .conf и новых туннелей; в туннеле — через «Подменить»");
        render();
      },
    });
  }
  openModal("Параметры обфускации рукопожатия AmneziaWG", body, buttons);

  $$("[data-obfs-tab]").forEach((b) => {
    b.addEventListener("click", () => openWarpObfsDialog(b.getAttribute("data-obfs-tab")));
  });
  if (tab === "fj") {
    const run = $("#fj-run", body);
    if (run) run.addEventListener("click", fjStartFromForm);
    const stop = $("#fj-stop", body);
    if (stop) stop.addEventListener("click", async () => {
      try {
        await api("/api/warp/findjunk/stop", { method: "POST", body: {} });
        const d = await api("/api/warp/findjunk");
        state.warpFj = d.findjunk || null;
        render();
      } catch (err) {
        toast(err.message, "err");
      }
    });
    bindFjRows();
  }
}

// Подмена узла в существующем туннеле (кнопка в таблице попаданий).
async function openWarpReplaceDialog(endpoint) {
  const items = [];
  for (const kind of ["awg", "wireguard"]) {
    try {
      const d = await api("/api/vpn/" + kind);
      (d.tunnels || []).forEach((it) => items.push({ kind, t: it.tunnel }));
    } catch (err) { /* вида нет — пропускаем */ }
  }
  if (!items.length) {
    toast("Нет туннелей — сначала «Создать»", "err");
    return;
  }
  const opts = items.map((it, i) =>
    [String(i), `${it.t.name || it.t.id} (${it.kind})`]);
  // По умолчанию — туннель WARP (warp0), если он есть в списке.
  const warpIdx = items.findIndex((it) => it.t.id === "warp0");
  const defIdx = warpIdx >= 0 ? warpIdx : 0;
  const body = el(`<div>${sel("wrep-tun", "Туннель", String(defIdx), opts,
    { help: "Endpoint первого пира будет заменён на " + endpoint + ", а обфускация туннеля — на активную" })}</div>`);
  openModal("Подменить узел", body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Подменить",
      primary: true,
      onClick: async (root) => {
        const it = items[parseInt($("#wrep-tun", root).value, 10)];
        if (!it) return;
        try {
          // Подмена: endpoint + активная обфускация (только здесь она
          // применяется к туннелю — подбор параметры не меняет).
          await api("/api/warp/tunnel/swap", { method: "POST", body: {
            kind: it.kind, id: it.t.id, endpoint,
          } });
          closeModal();
          toast(`Узел туннеля ${it.t.id} заменён` +
            (it.kind === "awg" ? " — применена активная обфускация" : ""));
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
}

// Диалог маршрута сканера (чип «Маршрут»).
async function openWarpRouteDialog() {
  let ifaces = [];
  try {
    const d = await api("/api/interfaces");
    ifaces = (d.interfaces || []).filter((i) => i.name && i.up !== false);
    state.warpIfaces = d.interfaces || [];
  } catch (err) {
    toast(err.message, "err");
    return;
  }
  const opts = [["", "Авто — основной маршрут"]].concat(
    ifaces.map((i) => [i.name, i.label ? `${i.label} · ${i.name}` : i.name]));
  const body = el(`<div>${sel("wroute-iface", "Интерфейс выхода сканера",
    warpScanOpts.iface || "", opts,
    { help: "Проба пойдёт через выбранный интерфейс (SO_BINDTODEVICE)" })}</div>`);
  openModal("Маршрут сканера", body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Сохранить",
      primary: true,
      onClick: (root) => {
        warpScanOpts.iface = $("#wroute-iface", root).value;
        closeModal();
        render();
      },
    },
  ]);
}

// Импорт готовой конфигурации WARP (из приложения 1.1.1.1).
function openWarpImport() {
  const body = el(`<div class="field wide">
    <textarea id="warp-import-text" placeholder=" "></textarea>
    <label for="warp-import-text">Содержимое warp.conf</label>
    <div class="help">Вставьте текст конфигурации из приложения Cloudflare (1.1.1.1)</div>
  </div>`);
  openModal("Импорт конфигурации WARP", body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Импортировать",
      primary: true,
      onClick: async (root) => {
        const text = $("#warp-import-text", root).value.trim();
        if (!text) { toast("Конфигурация пуста", "err"); return; }
        try {
          await api("/api/warp/account", { method: "POST", body: { import: text } });
          closeModal();
          toast("Конфигурация импортирована");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
}

/* ===== автопилот WARP: профили контроля и автоподмен ===== */
const warpAp = {
  saved: null,
  draft: null,
  dirty: false,
  watch: [],
  stats: [],
  history: [],
  targets: [],
  expanded: {},
};
let warpApTimer = null;

function warpApClone(v) { return JSON.parse(JSON.stringify(v)); }

function warpApEmptyConfig() {
  return { profile_mode: "single", active_profile_id: "", auto_rename: true, profiles: [] };
}

function warpApTargetOf(kind, id) {
  return ((warpAp.targets || []).find((t) => t.kind === kind && t.id === id)) || null;
}

// Proton-профиль — профиль, привязанный к туннелю ProtonVPN (по метке
// сервера или по имени туннеля protonN, если туннель уже удалён).
function warpApIsProtonTarget(kind, id) {
  if (!id) return false;
  const t = warpApTargetOf(kind, id);
  if (t) return !!t.is_proton;
  return String(id).toLowerCase().startsWith("proton");
}

function warpApProfileIsProton(p) {
  return !!(p && warpApIsProtonTarget(p.target_kind, p.target_id));
}

function warpApNewProfile(index, provider) {
  const isProton = provider === "proton";
  const tgt = isProton ? ((warpAp.targets || []).find((t) => t.is_proton) || null) : null;
  let id = "p-";
  for (let i = 0; i < 12; i++) id += Math.floor(Math.random() * 16).toString(16);
  return {
    id,
    name: `Профиль ${index}`,
    enabled: false,
    target_kind: tgt ? tgt.kind : "awg",
    target_id: tgt ? tgt.id : "",
    check_interval_sec: 60,
    fail_threshold: 2,
    cooldown_sec: 120,
    filters: {
      protocol: "awg", exclude_colos: isProton ? [] : ["DME", "LED"],
      allowed_countries: [], max_rtt_ms: 250, require_telegram: false,
    },
  };
}

function syncWarpApData(data, forceDraft) {
  const cfg = (data && data.config) || warpApEmptyConfig();
  warpAp.saved = warpApClone(cfg);
  if (forceDraft || !warpAp.draft || !warpAp.dirty) warpAp.draft = warpApClone(cfg);
  warpAp.watch = (data && data.watch) || [];
  warpAp.stats = (data && data.stats) || [];
  warpAp.history = (data && data.history) || [];
  warpAp.targets = (data && data.targets) || [];
}

function markWarpApDirty() {
  warpAp.dirty = true;
  const bar = document.getElementById("wap-savebar");
  if (bar) bar.classList.remove("hidden");
}

const WARP_AP_STATES = {
  idle: ["выключен", "muted"],
  ok: ["работает", "ok"],
  degraded: ["деградация", "warn"],
  swapping: ["подмена…", "info"],
  backoff: ["пауза", "warn"],
  no_account: ["нет аккаунта", "err"],
  target_missing: ["туннель не найден", "err"],
  target_stopped: ["туннель выключен", "muted"],
  error: ["ошибка", "err"],
};

function warpApStateView(st) {
  const v = WARP_AP_STATES[st] || WARP_AP_STATES.idle;
  return { label: v[0], tone: v[1] };
}

function warpApFmtTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "";
  const now = new Date();
  const sameDay = d.toDateString() === now.toDateString();
  return sameDay
    ? d.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit", second: "2-digit" })
    : d.toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}

function warpApUptime(iso) {
  if (!iso) return "—";
  const start = new Date(iso).getTime();
  if (!isFinite(start)) return "—";
  let sec = Math.max(0, Math.floor((Date.now() - start) / 1000));
  const d = Math.floor(sec / 86400);
  sec -= d * 86400;
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d} д ${h} ч`;
  if (h > 0) return `${h} ч ${m} мин`;
  if (m > 0) return `${m} мин`;
  return `${sec} с`;
}

function warpApTargetOptions(p, provider) {
  const isProton = provider === "proton";
  const opts = [`<option value="">${isProton ? "Выберите туннель ProtonVPN…" : "Выберите туннель…"}</option>`];
  const cur = p.target_kind + ":" + p.target_id;
  let found = false;
  (warpAp.targets || []).forEach((t) => {
    if (isProton !== !!t.is_proton) return;
    const key = t.kind + ":" + t.id;
    if (key === cur) found = true;
    opts.push(`<option value="${esc(key)}"${key === cur ? " selected" : ""}>${esc(t.name || t.id)} — ${esc(t.id)}${t.up ? "" : " (выключен)"}</option>`);
  });
  if (p.target_id && !found) {
    opts.push(`<option value="${esc(cur)}" selected>${esc(p.target_id)} (не найден)</option>`);
  }
  return opts.join("");
}

function warpApChipListHTML(p, field, placeholder) {
  const list = (p.filters && p.filters[field]) || [];
  const chips = list.map((c) =>
    `<span class="chip">${esc(c)}<button type="button" class="chip-x" data-wap-chip-del="${esc(field)}:${esc(c)}" data-wap-id="${esc(p.id)}" title="Убрать">×</button></span>`).join("");
  return `<div class="wap-chips">${chips}<input class="chip-input" data-wap-chip-add="${esc(field)}" data-wap-id="${esc(p.id)}" placeholder="${esc(placeholder)}" aria-label="${esc(placeholder)}"></div>`;
}

// Высота столбика ленты проверок (0–100%): базовая шкала awg-manager
// (sampleBarHeight) плюс растяжка по разбросу задержек в окне, чтобы
// разница в несколько миллисекунд тоже была видна на глаз.
function warpApBarHeight(s, minMs, maxMs) {
  if (!s.ok) return 100;
  const ms = s.latency_ms || 0;
  if (ms <= 0) return 52;
  let abs;
  if (ms <= 20) abs = 42;
  else if (ms <= 300) abs = 42 + Math.round(((ms - 20) / 280) * 40);
  else abs = 82 + Math.round(Math.min(1, (ms - 300) / 1200) * 14);
  if (!(maxMs > minMs)) return abs;
  const rel = 38 + Math.round(((ms - minMs) / (maxMs - minMs)) * 58);
  return Math.max(12, Math.min(100, Math.round((abs + rel) / 2)));
}

function warpApStatsHTML(ps, interval) {
  if (!ps || !(ps.checks_total > 0 || ps.swaps_ok > 0 || ps.swaps_fail > 0 || (ps.samples || []).length)) {
    return `<div class="wap-stats-wait">Ожидание первой контрольной проверки (интервал ${interval} с)…</div>`;
  }
  const sla = ps.checks_total > 0 ? Math.round(ps.checks_ok * 100 / ps.checks_total) : 100;
  const slaTone = sla >= 97 ? "ok" : sla >= 85 ? "warn" : "err";
  const samples = ps.samples || [];
  const tail = samples.slice(-20);
  const okMs = tail.filter((s) => s && s.ok && s.latency_ms > 0).map((s) => s.latency_ms);
  const minMs = okMs.length ? Math.min(...okMs) : 0;
  const maxMs = okMs.length ? Math.max(...okMs) : 0;
  const pad = Array(Math.max(0, 20 - tail.length)).fill(null);
  const bars = pad.concat(tail).map((s) => {
    if (!s) return '<span class="wap-spark-slot"></span>';
    const h = warpApBarHeight(s, minMs, maxMs);
    const tone = !s.ok ? "fail" : (s.swapped ? "swap" : "");
    const title = `${warpApFmtTime(s.at)} · ${!s.ok ? (s.reason || "сбой") : ((s.latency_ms || 0) + " мс" + (s.colo ? " · " + s.colo : ""))}${s.swapped ? " · подмена" : ""}`;
    return `<span class="wap-spark-slot" title="${esc(title)}"><svg class="wap-bar-svg ${tone}" viewBox="0 0 10 100" preserveAspectRatio="none" aria-hidden="true"><rect x="0" y="${100 - h}" width="10" height="${h}"></rect></svg></span>`;
  }).join("");
  const coloEntries = Object.entries(ps.colos || {}).sort((a, b) => b[1] - a[1]).slice(0, 4);
  const coloTotal = Object.values(ps.colos || {}).reduce((a, b) => a + b, 0);
  const coloChips = coloEntries.length
    ? `<div class="wap-colo-dist"><span class="wap-muted-label">Дата-центры</span>${coloEntries.map(([c, n]) =>
        `<span class="wap-colo-chip" title="${esc(c)}: ${n} из ${coloTotal}"><b class="mono">${esc(c)}</b><span class="muted">${Math.round(n * 100 / coloTotal)}%</span></span>`).join("")}</div>`
    : "";
  return `<div class="wap-stats">
    <div class="wap-kpis">
      <div class="wap-kpi" title="Успешных проверок: ${ps.checks_ok || 0} из ${ps.checks_total || 0} (сбоев: ${ps.checks_fail || 0})">
        <span class="wap-kpi-label">Успешность</span>
        <span class="wap-kpi-val mono ${slaTone}">${sla}%</span>
        <span class="wap-kpi-sub">${ps.checks_ok || 0}/${ps.checks_total || 0} ок</span>
      </div>
      <div class="wap-kpi" title="Задержка HTTP trace внутри туннеля">
        <span class="wap-kpi-label">Ср. пинг</span>
        <span class="wap-kpi-val mono">${ps.avg_latency_ms ? ps.avg_latency_ms + " мс" : "—"}</span>
        <span class="wap-kpi-sub mono">${ps.min_latency_ms && ps.max_latency_ms ? ps.min_latency_ms + "–" + ps.max_latency_ms + " мс" : "нет замеров"}</span>
      </div>
      <div class="wap-kpi" title="Автоподмен: успешно ${ps.swaps_ok || 0}, ошибок ${ps.swaps_fail || 0}">
        <span class="wap-kpi-label">Подмен</span>
        <span class="wap-kpi-val mono">${ps.swaps_ok || 0}${ps.swaps_fail ? ` <span class="wap-kpi-err">+${ps.swaps_fail} ош.</span>` : ""}</span>
        <span class="wap-kpi-sub">${ps.checks_fail ? `сбоев: ${ps.checks_fail}` : "без сбоев"}</span>
      </div>
      <div class="wap-kpi" title="Время на текущем узле">
        <span class="wap-kpi-label">На узле</span>
        <span class="wap-kpi-val mono">${warpApUptime(ps.endpoint_since || ps.started_at)}</span>
        <span class="wap-kpi-sub">${ps.started_at ? "с " + warpApFmtTime(ps.started_at) : "сессия"}</span>
      </div>
    </div>
    <div class="wap-spark-block">
      <div class="wap-spark-head">
        <span class="wap-muted-label">Лента проверок${samples.length ? ` (${samples.length})` : ""}</span>
        <button class="btn btn-sm" type="button" data-wap-stats-reset="${esc(ps.profile_id || "")}" title="Сбросить статистику профиля">Сбросить</button>
      </div>
      <div class="wap-spark" role="img" aria-label="Лента проверок">${bars}</div>
      ${coloChips}
    </div>
  </div>`;
}

function warpApEditorHTML(p, provider) {
  const isProton = provider === "proton";
  const f = p.filters || {};
  // Колокейшны, протокол проверки и Telegram относятся только к WARP.
  const protoAndColos = isProton ? "" : `<div class="wap-fld">
        <span>Протокол проверки</span>
        <div class="seg">
          <button type="button" data-wap-proto="awg" data-wap-id="${esc(p.id)}" class="${(f.protocol || "awg") === "awg" ? "active" : ""}">AmneziaWG</button>
          <button type="button" data-wap-proto="wg" data-wap-id="${esc(p.id)}" class="${f.protocol === "wg" ? "active" : ""}">WireGuard</button>
        </div>
      </div>
      <div class="wap-fld wap-fld-wide">
        <span>Исключить дата-центры</span>
        ${warpApChipListHTML(p, "exclude_colos", "Код IATA, Enter…")}
      </div>`;
  const tgCheck = isProton ? "" : `<label class="check wap-tg-check"><input type="checkbox" data-wap-field="require_telegram" data-wap-id="${esc(p.id)}" ${f.require_telegram ? "checked" : ""}> Проверять Telegram</label>`;
  return `<div class="wap-editor">
    <div class="wap-editor-top">
      <label class="wap-fld wap-fld-wide"><span>Название</span>
        <input class="peer-search" data-wap-field="name" data-wap-id="${esc(p.id)}" value="${esc(p.name || "")}" maxlength="64" autocomplete="off"></label>
      <label class="wap-fld wap-fld-wide"><span>${isProton ? "Туннель ProtonVPN" : "Туннель WARP"}</span>
        <select class="peer-search" data-wap-field="target" data-wap-id="${esc(p.id)}">${warpApTargetOptions(p, provider)}</select></label>
      <label class="wap-fld"><span>Интервал, с</span>
        <input class="peer-search input-sm mono" type="number" min="15" max="86400" data-wap-field="check_interval_sec" data-wap-id="${esc(p.id)}" value="${p.check_interval_sec}"></label>
      <label class="wap-fld"><span>Порог сбоев</span>
        <input class="peer-search input-sm mono" type="number" min="1" max="100" data-wap-field="fail_threshold" data-wap-id="${esc(p.id)}" value="${p.fail_threshold}"></label>
      <label class="wap-fld"><span>Пауза, с</span>
        <input class="peer-search input-sm mono" type="number" min="1" max="86400" data-wap-field="cooldown_sec" data-wap-id="${esc(p.id)}" value="${p.cooldown_sec}" title="Минимум между автоподменами"></label>
    </div>
    <div class="wap-filters">
      ${protoAndColos}
      <div class="wap-fld wap-fld-wide">
        <span>${isProton ? "Страны серверов (ISO)" : "Страны выхода (ISO)"}</span>
        ${warpApChipListHTML(p, "allowed_countries", "DE, FI…")}
      </div>
      <label class="wap-fld"><span>Макс. пинг, мс</span>
        <input class="peer-search input-sm mono" type="number" min="0" max="10000" data-wap-field="max_rtt_ms" data-wap-id="${esc(p.id)}" value="${f.max_rtt_ms || 0}" title="0 — без ограничения"></label>
      ${tgCheck}
    </div>
  </div>`;
}

function warpApProfileHTML(p, idx, watchMap, statsMap, provider) {
  const isProton = provider === "proton";
  const w = watchMap.get(p.id) || { state: "idle" };
  const view = warpApStateView(w.state);
  const tgt = warpApTargetOf(p.target_kind, p.target_id);
  const targetPill = tgt
    ? `<span class="wap-target">${esc(tgt.name || tgt.id)} <span class="mono muted">${esc(tgt.iface || tgt.id)}</span></span>`
    : p.target_id
      ? `<span class="wap-target warn">${esc(p.target_id)} <span class="muted">не найден</span></span>`
      : '<span class="wap-target warn">туннель не выбран</span>';
  const trace = w.trace;
  const ep = w.endpoint || (tgt && tgt.endpoint) || "";
  let live;
  if (p.enabled && trace && trace.latency_ms > 0) {
    const tone = trace.latency_ms < 100 ? "ok" : trace.latency_ms < 150 ? "warn" : trace.latency_ms < 220 ? "high" : "err";
    live = `<span class="wap-ms ${tone} mono">${trace.latency_ms} мс</span>` +
      (trace.colo ? `<span class="wap-colo mono">${esc(trace.colo)}</span>` : "") +
      (trace.loc ? `<span class="wap-loc">${flagOf(trace.loc)} ${esc(trace.loc)}</span>` : "") +
      (trace.warp && !isProton ? `<span class="muted mono">warp=${esc(trace.warp)}</span>` : "");
  } else {
    const lbl = p.enabled && w.state === "idle" ? "ожидание" : view.label;
    live = `<span class="wap-state ${view.tone}"><span class="wap-led ${view.tone}"></span>${esc(lbl)}</span>`;
  }
  const facts = [
    `Проверка <strong>${p.check_interval_sec} с</strong>`,
    `Порог <strong>${p.fail_threshold}</strong>`,
    `Пауза <strong>${p.cooldown_sec} с</strong>`,
  ];
  const f = p.filters || {};
  if (!isProton && (f.exclude_colos || []).length) facts.push(`Искл.: <span class="mono">${esc(f.exclude_colos.join(", "))}</span>`);
  if ((f.allowed_countries || []).length) facts.push(`ISO: <span class="mono">${esc(f.allowed_countries.join(", "))}</span>`);
  if (w.fails > 0) facts.push(`<span class="wap-warn-text">сбоев подряд: ${w.fails}</span>`);
  if (w.message) facts.push(`<span class="wap-warn-text">${esc(w.message)}</span>`);
  if (w.next_swap_after && new Date(w.next_swap_after).getTime() > Date.now()) {
    facts.push(`<span class="muted">пауза до ${esc(warpApFmtTime(w.next_swap_after))}</span>`);
  }
  if (w.last_check) facts.push(`<span class="muted">проверен ${esc(warpApFmtTime(w.last_check))}</span>`);
  const expanded = warpAp.expanded[p.id] !== undefined ? warpAp.expanded[p.id] : !p.target_id;
  const ps = statsMap.get(p.id);
  const statsBlock = (p.enabled || (ps && (ps.checks_total || ps.swaps_ok || ps.swaps_fail)))
    ? warpApStatsHTML(ps, p.check_interval_sec) : "";
  return `<div class="wap-profile ${p.enabled ? "enabled" : ""}" data-wap-profile="${esc(p.id)}">
    <div class="wap-tel">
      <div class="wap-tel-left">
        <div class="wap-title-line">
          <span class="wap-led ${p.enabled ? view.tone : "muted"}" title="${esc(view.label)}"></span>
          <span class="wap-name">${esc(p.name || "Без имени")}</span>
          ${targetPill}
          ${ep ? `<span class="wap-ep mono">${esc(ep)}</span>` : ""}
        </div>
        <div class="wap-live-line">${p.enabled ? live : `<span class="wap-state muted"><span class="wap-led muted"></span>${esc(view.label)}</span>`}</div>
      </div>
      <div class="wap-controls">
        <label class="switch sm" title="${p.enabled ? "Выключить профиль" : "Включить профиль"}">
          <input type="checkbox" data-wap-en="${esc(p.id)}" ${p.enabled ? "checked" : ""}>
          <span class="slider"></span>
        </label>
        <button class="btn-icon btn-icon-danger" type="button" data-wap-del="${esc(p.id)}" title="Удалить профиль">${SVG_DELETE}</button>
      </div>
    </div>
    <div class="wap-summary">
      <div class="wap-facts">${facts.map((x) => `<span>${x}</span>`).join('<span class="wap-dot">·</span>')}</div>
      ${p.target_id ? `<button class="btn btn-sm" type="button" data-wap-cfg="${esc(p.id)}">${expanded ? "Свернуть" : "Настроить"} ▾</button>` : ""}
    </div>
    ${statsBlock}
    ${expanded ? warpApEditorHTML(p, provider) : ""}
  </div>`;
}

function warpApHistoryHTML(provider) {
  const isProton = provider === "proton";
  const hist = (warpAp.history || [])
    .filter((ev) => warpApIsProtonTarget(ev.target_kind, ev.target_id) === isProton)
    .slice().reverse();
  const items = hist.map((ev) => {
    const when = warpApFmtTime(ev.at);
    const okBadge = ev.ok
      ? '<span class="badge badge-up">ok</span>'
      : `<span class="badge badge-err" title="${esc(ev.error || "")}">ошибка</span>`;
    const meta = [
      ev.colo ? `<span class="mono">${esc(ev.colo)}</span>` : "",
      ev.loc ? `<span>${flagOf(ev.loc)} ${esc(ev.loc)}</span>` : "",
      ev.ping_ms > 0 ? `<span class="muted">${ev.ping_ms} мс</span>` : "",
    ].filter(Boolean).join(" ");
    return `<div class="wap-ev">
      <span class="wap-led ${ev.ok ? "ok" : "err"}"></span>
      <div class="wap-ev-main">
        <div class="wap-ev-top">
          <span class="wap-ev-prof">${esc(ev.profile_name || ev.profile_id || "—")}</span>
          <span class="wap-ev-reason">${esc(ev.reason || "")}</span>
          <span class="wap-ev-time mono">${esc(when)}</span>
        </div>
        <div class="wap-ev-bottom">
          <span class="wap-ev-ep mono"><span class="muted">${esc(ev.old_endpoint || "—")}</span> → <span>${esc(ev.new_endpoint || "—")}</span></span>
          <span class="wap-ev-meta">${meta} ${okBadge}</span>
        </div>
        ${!ev.ok && ev.error ? `<div class="wap-ev-err">${esc(ev.error)}</div>` : ""}
      </div>
    </div>`;
  }).join("");
  return `<div class="wap-history">
    <div class="wap-history-head">
      <div class="wap-history-title"><strong>Последние автоподмены</strong>${hist.length ? ` <span class="badge badge-down">${hist.length}</span>` : ""}</div>
      ${hist.length ? '<button class="btn btn-sm" type="button" data-wap-history-clear title="Очистить журнал всех профилей">Очистить</button>' : '<span class="muted small">Пока не было</span>'}
    </div>
    ${hist.length ? `<div class="wap-history-list">${items}</div>` : ""}
  </div>`;
}

function warpApCardHTML(provider = "warp") {
  const isProton = provider === "proton";
  const cfg = warpAp.draft || warpApEmptyConfig();
  const watchMap = new Map((warpAp.watch || []).map((w) => [w.profile_id, w]));
  const statsMap = new Map((warpAp.stats || []).map((s) => [s.profile_id, s]));
  const allProfiles = cfg.profiles || [];
  const profiles = allProfiles.filter((p) => warpApProfileIsProton(p) === isProton);
  const hasProtonTarget = (warpAp.targets || []).some((t) => t.is_proton);
  const addDisabled = isProton && !hasProtonTarget;
  const addAttrs = `data-wap-add${addDisabled ? " disabled" : ""}`;
  const emptyText = isProton
    ? (hasProtonTarget
      ? "Профилей автопилота ProtonVPN пока нет — добавьте профиль и привяжите туннель ProtonVPN."
      : "Сначала создайте туннель ProtonVPN: при создании с включённым автопилотом профиль появится здесь.")
    : "Профилей пока нет — добавьте профиль и привяжите WARP-туннель для автоматического контроля связи.";
  const list = profiles.length
    ? profiles.map((p, i) => warpApProfileHTML(p, i, watchMap, statsMap, provider)).join("")
    : `<div class="wap-empty">
        <p class="muted small">${emptyText}</p>
        ${addDisabled ? "" : `<button class="btn btn-primary btn-sm" type="button" ${addAttrs}>Создать профиль</button>`}
      </div>`;
  const cardId = isProton ? "proton-autopilot" : "warp-autopilot";
  const title = isProton ? "Автопилот ProtonVPN" : "Автопилот";
  const subtitle = isProton
    ? "Следит за туннелем ProtonVPN и сам меняет сервер при деградации"
    : "Следит за туннелями WARP и сам подменяет узел при деградации или смене локации";
  const prefs = isProton ? "" : `<div class="wap-prefs">
      <label class="check"><input type="checkbox" id="wap-autorename" ${cfg.auto_rename !== false ? "checked" : ""}>
        Переименовывать туннель под локацию (HEL, FRA…) при смене endpoint</label>
    </div>`;
  return `<div class="panel wap-panel" id="${cardId}">
    <div class="panel-head">
      <div><h2>${title}</h2>
        <p>${subtitle}</p></div>
      <div class="row">
        <div class="seg" role="group" aria-label="Режим профилей автопилота" title="Общий режим для профилей WARP и ProtonVPN">
          <button type="button" data-wap-mode="single" class="${cfg.profile_mode !== "multi" ? "active" : ""}">Один активный</button>
          <button type="button" data-wap-mode="multi" class="${cfg.profile_mode === "multi" ? "active" : ""}">Несколько</button>
        </div>
        <button class="btn btn-sm" type="button" ${addAttrs}>+ Профиль</button>
      </div>
    </div>
    ${prefs}
    <div class="wap-profiles">${list}</div>
    <div class="wap-savebar ${warpAp.dirty ? "" : "hidden"}" id="wap-savebar">
      <span class="wap-dirty">Есть несохранённые изменения</span>
      <div class="row">
        <button class="btn btn-sm" type="button" data-wap-discard>Сбросить</button>
        <button class="btn btn-primary btn-sm" type="button" data-wap-save>Сохранить</button>
      </div>
    </div>
    ${warpApHistoryHTML(provider)}
  </div>`;
}

function warpApFindProfile(id) {
  return ((warpAp.draft && warpAp.draft.profiles) || []).find((p) => p.id === id) || null;
}

function warpApApplySingleMode() {
  const cfg = warpAp.draft;
  if (!cfg || cfg.profile_mode !== "single") return;
  const active = (cfg.profiles || []).find((p) => p.id === cfg.active_profile_id && p.enabled) ||
    (cfg.profiles || []).find((p) => p.enabled);
  (cfg.profiles || []).forEach((p) => { p.enabled = active ? p === active : false; });
  cfg.active_profile_id = active ? active.id : "";
}

function bindWarpAutopilot(root, provider = "warp") {
  if (!root) return;

  root.querySelectorAll("[data-wap-add]").forEach((b) => b.addEventListener("click", () => {
    const cfg = warpAp.draft || warpApEmptyConfig();
    warpAp.draft = cfg;
    const isProton = provider === "proton";
    const sameCount = (cfg.profiles || []).filter((x) => warpApProfileIsProton(x) === isProton).length;
    const p = warpApNewProfile(sameCount + 1, provider);
    cfg.profiles = cfg.profiles || [];
    cfg.profiles.push(p);
    warpAp.expanded[p.id] = true;
    warpAp.dirty = true;
    render();
  }));

  root.querySelectorAll("[data-wap-mode]").forEach((b) => b.addEventListener("click", () => {
    const cfg = warpAp.draft;
    if (!cfg) return;
    cfg.profile_mode = b.getAttribute("data-wap-mode") === "multi" ? "multi" : "single";
    warpApApplySingleMode();
    warpAp.dirty = true;
    render();
  }));

  const auto = document.getElementById("wap-autorename");
  if (auto) auto.addEventListener("change", () => {
    if (!warpAp.draft) return;
    warpAp.draft.auto_rename = auto.checked;
    markWarpApDirty();
  });

  root.querySelectorAll("[data-wap-en]").forEach((chk) => chk.addEventListener("change", () => {
    const cfg = warpAp.draft;
    const p = cfg && cfg.profiles.find((x) => x.id === chk.getAttribute("data-wap-en"));
    if (!p) return;
    p.enabled = chk.checked;
    if (cfg.profile_mode !== "multi") {
      cfg.active_profile_id = p.enabled ? p.id : "";
      warpApApplySingleMode();
    }
    warpAp.dirty = true;
    render();
  }));

  root.querySelectorAll("[data-wap-del]").forEach((b) => b.addEventListener("click", () => {
    const id = b.getAttribute("data-wap-del");
    const p = warpApFindProfile(id);
    if (!p) return;
    confirmDialog("Удалить профиль?", `Профиль «${p.name || id}» будет удалён после сохранения.`, () => {
      const cfg = warpAp.draft;
      cfg.profiles = cfg.profiles.filter((x) => x.id !== id);
      if (cfg.active_profile_id === id) cfg.active_profile_id = "";
      delete warpAp.expanded[id];
      warpApApplySingleMode();
      warpAp.dirty = true;
      render();
    });
  }));

  root.querySelectorAll("[data-wap-cfg]").forEach((b) => b.addEventListener("click", () => {
    const id = b.getAttribute("data-wap-cfg");
    const p = warpApFindProfile(id);
    if (!p) return;
    const cur = warpAp.expanded[id] !== undefined ? warpAp.expanded[id] : !p.target_id;
    warpAp.expanded[id] = !cur;
    render();
  }));

  root.querySelectorAll("[data-wap-proto]").forEach((b) => b.addEventListener("click", () => {
    const p = warpApFindProfile(b.getAttribute("data-wap-id"));
    if (!p) return;
    p.filters = p.filters || {};
    p.filters.protocol = b.getAttribute("data-wap-proto") === "wg" ? "wg" : "awg";
    warpAp.dirty = true;
    render();
  }));

  root.querySelectorAll("[data-wap-chip-del]").forEach((b) => b.addEventListener("click", () => {
    const p = warpApFindProfile(b.getAttribute("data-wap-id"));
    if (!p) return;
    const raw = b.getAttribute("data-wap-chip-del") || "";
    const i = raw.indexOf(":");
    const field = raw.slice(0, i), val = raw.slice(i + 1);
    p.filters = p.filters || {};
    p.filters[field] = (p.filters[field] || []).filter((x) => x !== val);
    warpAp.dirty = true;
    render();
  }));

  root.querySelectorAll("[data-wap-chip-add]").forEach((inp) => inp.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== ",") return;
    e.preventDefault();
    const p = warpApFindProfile(inp.getAttribute("data-wap-id"));
    if (!p) return;
    const field = inp.getAttribute("data-wap-chip-add");
    const vals = inp.value.split(/[,\s]+/).map((x) => x.trim().toUpperCase()).filter(Boolean);
    if (!vals.length) return;
    p.filters = p.filters || {};
    const list = p.filters[field] || [];
    vals.forEach((v) => { if (!list.includes(v)) list.push(v); });
    p.filters[field] = list;
    inp.value = "";
    warpAp.dirty = true;
    render();
  }));

  root.querySelectorAll("[data-wap-field]").forEach((el) => {
    const evName = el.tagName === "SELECT" || el.type === "checkbox" ? "change" : "input";
    el.addEventListener(evName, () => {
      const p = warpApFindProfile(el.getAttribute("data-wap-id"));
      if (!p) return;
      const field = el.getAttribute("data-wap-field");
      p.filters = p.filters || {};
      if (field === "name") p.name = el.value;
      else if (field === "target") {
        const v = el.value;
        const i = v.indexOf(":");
        if (i > 0) {
          p.target_kind = v.slice(0, i);
          p.target_id = v.slice(i + 1);
        } else {
          p.target_id = "";
        }
      } else if (field === "check_interval_sec" || field === "fail_threshold" || field === "cooldown_sec") {
        p[field] = parseInt(el.value, 10) || 0;
      } else if (field === "max_rtt_ms") {
        p.filters.max_rtt_ms = parseInt(el.value, 10) || 0;
      } else if (field === "require_telegram") {
        p.filters.require_telegram = !!el.checked;
      }
      markWarpApDirty();
    });
  });

  root.querySelectorAll("[data-wap-stats-reset]").forEach((b) => b.addEventListener("click", async () => {
    try {
      const data = await api("/api/warp/autopilot/stats/reset", {
        method: "POST", body: { profile_id: b.getAttribute("data-wap-stats-reset") || "" },
      });
      syncWarpApData(data, false);
      render();
    } catch (err) {
      toast(err.message, "err");
    }
  }));

  const hc = root.querySelector("[data-wap-history-clear]");
  if (hc) hc.addEventListener("click", () => {
    confirmDialog("Очистить журнал автоподмен?",
      `Будут удалены все записи о прошлых автоподменах (${(warpAp.history || []).length}, включая профили WARP и ProtonVPN). Профили, статистика и текущие туннели не изменятся.`,
      async () => {
        try {
          const data = await api("/api/warp/autopilot/history", { method: "DELETE" });
          syncWarpApData(data, false);
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      });
  });

  const save = root.querySelector("[data-wap-save]");
  if (save) save.addEventListener("click", async () => {
    if (!warpAp.draft) return;
    try {
      const data = await api("/api/warp/autopilot", { method: "PUT", body: { config: warpAp.draft } });
      syncWarpApData(data, true);
      warpAp.dirty = false;
      toast("Настройки автопилота сохранены");
      render();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  const discard = root.querySelector("[data-wap-discard]");
  if (discard) discard.addEventListener("click", () => {
    warpAp.draft = warpApClone(warpAp.saved || warpApEmptyConfig());
    warpAp.dirty = false;
    render();
  });
}

function stopWarpAutopilotPolling() {
  if (warpApTimer) {
    clearInterval(warpApTimer);
    warpApTimer = null;
  }
}

function startWarpAutopilotPolling() {
  stopWarpAutopilotPolling();
  warpApTimer = setInterval(refreshWarpAutopilotLive, 5000);
}

function warpApActiveProvider() {
  if (location.hash !== "#/vpn") return null;
  if (state.vpnTab === "warp") return "warp";
  if (state.vpnTab === "proton") return "proton";
  return null;
}

async function refreshWarpAutopilotLive() {
  if (document.hidden) return;
  const provider = warpApActiveProvider();
  if (!provider) return;
  const cardId = provider === "proton" ? "proton-autopilot" : "warp-autopilot";
  const cur = document.getElementById(cardId);
  if (!cur) return;
  const ae = document.activeElement;
  if (ae && cur.contains(ae)) return; // не мешаем вводу в редакторе
  try {
    const data = await api("/api/warp/autopilot");
    if (document.hidden || warpApActiveProvider() !== provider) return;
    syncWarpApData(data, !warpAp.dirty);
    const holder = document.createElement("div");
    holder.innerHTML = warpApCardHTML(provider);
    const fresh = holder.firstElementChild;
    const old = document.getElementById(cardId);
    if (!fresh || !old) return;
    old.replaceWith(fresh);
    bindWarpAutopilot(fresh, provider);
  } catch (e) { /* повторим на следующем тике */ }
}

// Вкладка WARP: учётная запись Cloudflare WARP и конфигурация клиента.
async function renderWarpVPN() {
  let data, scanData, apData;
  try {
    let fjData;
    [data, scanData, fjData, apData] = await Promise.all([
      api("/api/warp/account"), api("/api/warp/scan"), api("/api/warp/findjunk"),
      api("/api/warp/autopilot"),
    ]);
    state.warpFj = (fjData && fjData.findjunk) || null;
  } catch (err) {
    $("#view").innerHTML = `${vpnTabs()}<div class="alert alert-err">${esc(err.message)}</div>`;
    return;
  }
  const a = data.account;
  state.warpAccount = a;
  syncWarpApData(apData, false);
  // Синхронизируем параметры скана с активной обфускацией учётной
  // записи (как в awg-manager: скан берёт Config.AWG с сервера).
  if (a && a.obfs) {
    const ob = a.obfs;
    if (ob.profile) warpScanOpts.profile = ob.profile;
    warpScanOpts.domain = ob.domain || "";
    if (ob.jc > 0) warpScanOpts.jc = ob.jc;
    if (ob.jmin > 0) warpScanOpts.jmin = ob.jmin;
    if (ob.jmax > 0) warpScanOpts.jmax = ob.jmax;
  }
  const st = (scanData && scanData.scan) || { hits: [] };
  const o = warpScanOpts;
  loadWarpIfaces();

  // Верхняя панель: учётная запись, обфускация, маршрут сканера —
  // три чипа, как в awg-manager. Чип показывает АКТИВНУЮ обфускацию
  // (сохранённую на сервере — её получают .conf и туннели).
  const act = (a && a.obfs) || null;
  const obfsChipText = act
    ? `<span class="muted">AWG:</span><strong class="mono">${esc(act.profile || "без сигнатуры")}</strong>` +
      (act.domain ? `<span class="muted mono">· ${esc(act.domain)}</span>` : "") +
      `<span class="muted mono">· Jc ${act.jc} · ${act.jmin}–${act.jmax}</span>`
    : o.protocol === "wg"
      ? '<span class="muted">WireGuard</span><strong>без обфускации</strong>'
      : `<span class="muted">AWG:</span><strong class="mono">${esc(o.profile)}</strong>` +
        `<span class="muted mono">· Jc ${o.jc} · ${o.jmin}–${o.jmax}</span>`;
  const topbar = `
    <div class="warp-topbar">
      <button class="warp-chip" id="warp-chip-acct" type="button" title="Учётная запись WARP">
        <span class="dot ${a ? "dot-ok" : ""}"></span>
        <strong>${a ? (a.warp_plus ? "WARP+" : "WARP Free") : "Нет аккаунта"}</strong>
        ${a ? `<span class="muted">·</span><span class="mono muted">${esc((a.address_v4 || "").split("/")[0])}</span>` : ""}
        <span class="muted">▾</span>
      </button>
      <button class="warp-chip" id="warp-chip-obfs" type="button" title="Параметры обфускации рукопожатия AmneziaWG">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>
        ${obfsChipText}
        <span class="muted">▾</span>
      </button>
      <span class="grow"></span>
      <button class="warp-chip" id="warp-chip-route" type="button" title="Маршрут сканера">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="6" cy="19" r="3"/><path d="M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15"/><circle cx="18" cy="5" r="3"/></svg>
        <span class="muted">Маршрут:</span><strong class="mono">${esc(warpIfaceLabel(o.iface))}</strong>
        <span class="muted">▾</span>
      </button>
    </div>`;
  const useBtn = (ep) => a && a.endpoint === ep
    ? '<span class="badge badge-up">активен</span>'
    : `<button class="btn btn-sm" data-warp-use="${esc(ep)}" type="button">Использовать</button>`;
  const locCell = (h) => {
    if (!h.colo && !h.loc) return '<span class="muted">—</span>';
    return `${flagOf(h.loc)} <span class="mono">${esc(h.colo || "—")}</span>` +
      (h.loc ? ` <span class="muted mono">· ${esc(h.loc)}</span>` : "");
  };
  const hitsTable = (st.hits || []).length ? `
      <div class="table-wrap mt-14"><table>
        <thead><tr><th>Эндпоинт</th><th>Локация</th><th>Задержка</th><th></th></tr></thead>
        <tbody>${st.hits.map((h, i) => `
          <tr class="${i === 0 ? "top-hit" : ""}">
            <td class="mono">${i === 0 ? '<span class="badge badge-up">TOP</span> ' : ""}${esc(h.endpoint)}
              <button class="btn btn-icon" data-warp-copy="${esc(h.endpoint)}" type="button" title="Копировать" aria-label="Копировать адрес">⧉</button></td>
            <td>${locCell(h)}</td>
            <td class="mono" title="Рукопожатие: ${h.rtt_ms} мс">${h.ping_ms != null ? h.ping_ms + " мс" : h.rtt_ms + " мс"}</td>
            <td class="row">
              <a class="btn btn-sm" href="/api/warp/conf?endpoint=${encodeURIComponent(h.endpoint)}" download>.conf</a>
              <button class="btn btn-sm" data-warp-create="${esc(h.endpoint)}"
                data-warp-loc="${esc(h.colo || h.loc || "")}" type="button">Создать</button>
              <button class="btn btn-sm" data-warp-replace="${esc(h.endpoint)}" type="button">Подменить</button>
              ${useBtn(h.endpoint)}
            </td>
          </tr>`).join("")}</tbody>
      </table></div>` : "";
  const scanner = `
    <div class="panel">
      <div class="panel-head">
        <div><h2>Радар узлов</h2>
        <p>Перебирает адреса пулов Cloudflare и проверяет их рукопожатием
        с ключами вашей учётной записи — попадание значит рабочий адрес</p></div>
        <div class="row">
          <div class="seg">
            <button type="button" data-warp-proto="awg"
              class="${o.protocol === "awg" ? "active" : ""}">AmneziaWG</button>
            <button type="button" data-warp-proto="wg"
              class="${o.protocol === "wg" ? "active" : ""}">WireGuard</button>
          </div>
          <label class="small muted">Лимит
            <input id="warp-limit" type="number" min="1" max="100" class="peer-search input-sm"
              value="${o.limit}"></label>
          <button class="btn btn-primary btn-sm" id="warp-scan" type="button"
            ${a && !st.running ? "" : "disabled"}>Сканировать</button>
          <button class="btn btn-sm" id="warp-scan-stop" type="button"
            ${st.running ? "" : "disabled"}>Остановить</button>
        </div>
      </div>
      <div class="row mt-14">
        <div class="chip-editor">
          <div class="ws-label-row">
            <span class="ws-label">Исключить дата-центры</span>
            <span class="quick">
              <button class="chip-add" data-warp-quick="exclColos:KJA" type="button">+KJA</button>
              <button class="chip-add" data-warp-quick="exclColos:OVB" type="button">+OVB</button>
              <button class="chip-add" data-warp-quick="exclColos:SVX" type="button">+SVX</button>
            </span>
          </div>
          <div class="chips">
            ${warpChips("exclColos", o.exclColos)}<input id="warp-excl" class="chip-input"
              type="text" placeholder="код IATA…" aria-label="Исключённые дата-центры: добавить код">
          </div>
        </div>
        <div class="chip-editor">
          <div class="ws-label-row"><span class="ws-label">Страны выхода (ISO)</span></div>
          <div class="chips">
            ${warpChips("countries", o.countries)}<input id="warp-ctry" class="chip-input"
              type="text" placeholder="RU, DE…" aria-label="Страны выхода: добавить код">
          </div>
        </div>
        <label class="small muted">Макс. пинг, мс
          <input id="warp-maxrtt" type="number" min="0" max="10000" class="peer-search input-sm"
            value="${o.maxRtt}" title="0 — без ограничения"></label>
        <label class="check"><input type="checkbox" id="warp-tg" ${o.probeTG ? "checked" : ""}>
          Telegram в туннеле</label>
        <label class="check"><input type="checkbox" id="warp-autopick" ${o.autopick ? "checked" : ""}>
          Автоподбор обфускации</label>
      </div>
      ${st.running
        ? `<p class="muted">Проверено ${st.done} из ${st.total} · Найдено: <strong>${(st.hits || []).length}</strong>…</p>`
        : (st.done ? `<p class="muted">Проверено ${st.done} из ${st.total} · Найдено: <strong>${(st.hits || []).length}</strong></p>` : "")}
      ${hitsTable}
      ${!st.running && !(st.hits || []).length ? '<p class="muted small">Попаданий пока нет.</p>' : ""}
      ${!a ? '<p class="muted small">Сканеру нужны ключи учётной записи — сначала зарегистрируйте её.</p>' : ""}
    </div>`;

  $("#view").innerHTML = `${vpnTabs()}<div id="job-slot"></div>${topbar}${scanner}${warpApCardHTML("warp")}`;

  // Пока скан идёт — обновляем картинку; при уходе со страницы опрос
  // останавливается сам.
  const polling = st.running || (state.warpFj && state.warpFj.running);
  if (polling) {
    if (!warpScanTimer) {
      warpScanTimer = setInterval(() => {
        if (state.vpnTab === "warp" && location.hash === "#/vpn") {
          render();
        } else {
          clearInterval(warpScanTimer);
          warpScanTimer = null;
        }
      }, 1500);
    }
  } else if (warpScanTimer) {
    clearInterval(warpScanTimer);
    warpScanTimer = null;
  }

  refreshObfsDialog();

  const on = (id, fn) => { const b = document.getElementById(id); if (b) b.addEventListener("click", fn); };
  on("warp-chip-acct", () => openWarpAccountDialog(a));
  on("warp-chip-obfs", () => openWarpObfsDialog("params"));
  on("warp-chip-route", openWarpRouteDialog);
  bindWarpAutopilot(document.getElementById("warp-autopilot"), "warp");
  startWarpAutopilotPolling();
  on("warp-scan", async () => {
    try {
      const q = warpScanOpts;
      const resp = await api("/api/warp/scan", { method: "POST", body: {
        // Jc/Jmin/Jmax, профиль и домен сервер берёт из активной
        // обфускации учётной записи (как awg-manager), не из JS-дефолтов.
        protocol: q.protocol, max_hits: q.limit,
        ifname: q.iface || "",
        max_rtt_ms: q.maxRtt || 0,
        exclude_colos: q.exclColos,
        allowed_countries: q.countries,
        probe_tg: !!q.probeTG,
        autopick: !!q.autopick,
      } });
      toast(resp && resp.findjunk && resp.findjunk.running
        ? "Подбор обфускации запущен — затем скан" : "Скан запущен");
      render();
    } catch (err) {
      toast(err.message, "err");
    }
  });
  // Переключатель протокола и поля обфускации.
  $$("[data-warp-proto]").forEach((b) => {
    b.addEventListener("click", () => {
      warpScanOpts.protocol = b.getAttribute("data-warp-proto");
      render();
    });
  });
  const opt = (id, key, min, max) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener("change", () => {
      let v = parseInt(el.value, 10);
      if (isNaN(v)) v = warpScanOpts[key];
      warpScanOpts[key] = Math.min(max, Math.max(min, v));
      el.value = warpScanOpts[key];
    });
  };
  opt("warp-limit", "limit", 1, 100);
  opt("warp-maxrtt", "maxRtt", 0, 10000);
  // Чипы фильтров: Enter добавляет, крестик убирает.
  const addChip = (inputId, field) => {
    const el = document.getElementById(inputId);
    if (!el) return;
    el.addEventListener("keydown", (e) => {
      if (e.key !== "Enter") return;
      e.preventDefault();
      const v = el.value.trim().toUpperCase();
      if (v && !warpScanOpts[field].includes(v)) warpScanOpts[field].push(v);
      el.value = "";
      render();
    });
  };
  addChip("warp-excl", "exclColos");
  addChip("warp-ctry", "countries");
  const chipToggle = (field, code) => {
    if (warpScanOpts[field].includes(code)) {
      warpScanOpts[field] = warpScanOpts[field].filter((c) => c !== code);
    } else {
      warpScanOpts[field].push(code);
    }
    render();
  };
  $$("[data-warp-chip]").forEach((b) => {
    b.addEventListener("click", () => {
      const i = b.getAttribute("data-warp-chip").indexOf(":");
      chipToggle(b.getAttribute("data-warp-chip").slice(0, i),
        b.getAttribute("data-warp-chip").slice(i + 1));
    });
  });
  $$("[data-warp-quick]").forEach((b) => {
    b.addEventListener("click", () => {
      const i = b.getAttribute("data-warp-quick").indexOf(":");
      chipToggle(b.getAttribute("data-warp-quick").slice(0, i),
        b.getAttribute("data-warp-quick").slice(i + 1));
    });
  });
  const tgEl = document.getElementById("warp-tg");
  if (tgEl) tgEl.addEventListener("change", () => { warpScanOpts.probeTG = tgEl.checked; });
  const apEl = document.getElementById("warp-autopick");
  if (apEl) apEl.addEventListener("change", () => { warpScanOpts.autopick = apEl.checked; });
  // Копирование и действия со строками попаданий.
  $$("[data-warp-copy]").forEach((b) => {
    b.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(b.getAttribute("data-warp-copy"));
        toast("Адрес скопирован");
      } catch (err) {
        toast("Не удалось скопировать", "err");
      }
    });
  });
  $$("[data-warp-create]").forEach((b) => {
    b.addEventListener("click", async () => {
      try {
        const res = await api("/api/warp/tunnel", {
          method: "POST",
          body: {
            endpoint: b.getAttribute("data-warp-create"),
            loc: b.getAttribute("data-warp-loc") || "",
          },
        });
        toast(`Туннель ${res.tunnel.id} создан — запустите его на странице VPN`);
      } catch (err) {
        toast(err.message, "err");
      }
    });
  });
  $$("[data-warp-replace]").forEach((b) => {
    b.addEventListener("click", () => openWarpReplaceDialog(b.getAttribute("data-warp-replace")));
  });
  on("warp-scan-stop", async () => {
    try {
      await api("/api/warp/scan/stop", { method: "POST", body: {} });
      render();
    } catch (err) {
      toast(err.message, "err");
    }
  });
  $$("[data-warp-use]").forEach((b) => {
    b.addEventListener("click", async () => {
      try {
        await api("/api/warp/account", {
          method: "PUT", body: { endpoint: b.getAttribute("data-warp-use") },
        });
        toast("Endpoint сохранён — перекачайте .conf клиентам");
        render();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  });
}

/* ===== вкладка ProtonVPN ===== */
let protonBusy = false;
const protonUI = { replacing: false };

function protonConfCount(raw) {
  return String(raw || "")
    .split(/(?=^\s*\[Interface\])/im)
    .map((c) => c.trim())
    .filter((c) => c.length > 0).length;
}

function protonFormsHTML() {
  return `<div class="proton-connect">
    <div class="proton-block">
      <h4>Бесплатный ProtonVPN через сторонний сервис</h4>
      <div class="proton-disclaimer">
        <p>Учётную запись выдаёт <span class="mono">warp-api.cfd</span> — сервер генератора proton-generation.github.io (Telegram: <a href="https://t.me/warp_1_1_1_1" target="_blank" rel="noopener noreferrer">t.me/warp_1_1_1_1</a>). Это не Proton AG и не netmgr. Исходный код сервиса закрыт, и кто им управляет, неизвестно.</p>
        <p>Сервис создаёт временную учётную запись ProtonVPN и передаёт её сессию на сервер. Ключи туннеля создаются на сервере, а сертификат и список серверов запрашиваются напрямую у Proton.</p>
        <p>Сервис видит, что с вашего адреса запросили учётную запись, и может в любой момент перестать работать. Такие учётные записи могут нарушать условия Proton, и Proton вправе их заблокировать.</p>
        <p>Надёжнее использовать свою учётную запись Proton — раздел «Свои конфиги».</p>
      </div>
      <label class="proton-accept"><input type="checkbox" id="proton-accept">
        <span>Понимаю и хочу использовать сторонний сервис</span></label>
      <div><button class="btn btn-primary" id="proton-connect" type="button" disabled>Подключить</button></div>
    </div>
    <div class="proton-block">
      <h4>Свои конфиги</h4>
      <div class="muted small">Конфиги WireGuard из своей учётной записи Proton. Ключ берётся из первого конфига, серверы — из всех.</div>
      <div class="proton-file-row">
        <label class="small muted" for="proton-confs">Тексты .conf</label>
        <span>
          <input id="proton-files" class="proton-file-input" type="file" accept=".conf,.txt" multiple>
          <label class="btn btn-sm" for="proton-files">Загрузить файлы</label>
        </span>
      </div>
      <textarea id="proton-confs" class="proton-confs" rows="7" spellcheck="false" placeholder="[Interface]&#10;PrivateKey = ...&#10;Address = 10.2.0.2/32&#10;&#10;[Peer]&#10;# NL-FREE#1&#10;PublicKey = ...&#10;Endpoint = ...:51820"></textarea>
      <div><button class="btn" id="proton-import" type="button" disabled ${protonBusy ? "disabled" : ""}>Импортировать (0)</button></div>
    </div>
  </div>`;
}

async function renderProtonVPN() {
  let data, apData;
  try {
    [data, apData] = await Promise.all([api("/api/proton"), api("/api/warp/autopilot")]);
  } catch (err) {
    $("#view").innerHTML = `${vpnTabs()}<div class="alert alert-err">${esc(err.message)}</div>`;
    return;
  }
  syncWarpApData(apData, false);
  const a = data.account;
  const tun = data.tunnel;
  const warpIfaces = data.warp_ifaces || [];
  loadWarpIfaces();
  const route = warpScanOpts.iface || "";

  const actions = a ? `<div class="row">
      ${a.source === "free" ? `<button class="btn btn-sm" id="proton-refresh" type="button" ${protonBusy ? "disabled" : ""}>Обновить</button>` : ""}
      <button class="btn btn-sm" id="proton-ping" type="button" ${protonBusy ? "disabled" : ""}>Пинг</button>
      <button class="btn btn-sm" id="proton-replace" type="button" ${protonBusy ? "disabled" : ""}>Заменить</button>
      <button class="btn btn-sm btn-danger" id="proton-del" type="button" ${protonBusy || tun ? "disabled" : ""}
        title="${tun ? "Сначала удалите туннель ProtonVPN" : "Удалить учётную запись ProtonVPN"}">Удалить</button>
    </div>` : "";

  const cert = a && a.source === "free" && a.cert_expires
    ? `<span>Сертификат до ${esc(a.cert_expires)}</span>` : "";
  const info = a ? `<div class="proton-info">
      <span>${a.source === "free" ? "Free (сторонний сервис)" : "Свои конфиги"}</span>
      <span class="mono" title="${esc(a.public_key || "")}">${esc((a.public_key || "").slice(0, 10))}…</span>
      ${cert}
      <span>Серверов: ${(a.servers || []).length}</span>
    </div>` : "";

  const forms = (!a || protonUI.replacing) ? protonFormsHTML() : "";

  let viaDefault = "";
  if (warpIfaces.some((w) => w.name === route)) viaDefault = route;
  else if (warpIfaces.find((w) => w.up)) viaDefault = warpIfaces.find((w) => w.up).name;

  const viaOpts = ['<option value="">Напрямую</option>'].concat(
    warpIfaces.map((w) => `<option value="${esc(w.name)}" ${w.name === viaDefault ? "selected" : ""}>${esc(w.label || w.name)}${w.up ? "" : " (выключен)"}</option>`));
  const createBar = !tun ? `<div class="proton-create-bar">
      <label class="small muted">Через туннель WARP
        <select id="proton-via" class="peer-search">${viaOpts.join("")}</select></label>
      <label class="check proton-auto"><input type="checkbox" id="proton-autopilot" checked>
        Включить автопилот</label>
    </div>
    <div class="muted small">Из России WireGuard к серверам Proton обычно режется — туннель через WARP обходит это.</div>`
    : `<div class="muted small">Туннель «${esc(tun.name || tun.id)}» (${tun.up ? "поднят" : "выключен"}) работает с сервером <span class="mono">${esc(tun.endpoint || "—")}</span>. Выберите сервер, чтобы переключиться.</div>`;

  const rows = ((a && a.servers) || []).map((srv) => {
    const current = !!(tun && tun.endpoint === srv.endpoint);
    const label = current ? "Текущий" : (tun ? "Переключить" : "Создать туннель");
    return `<tr class="${current ? "proton-row-current" : ""}">
      <td><div>${esc(srv.name)}</div><div class="mono muted small">${esc(srv.endpoint)}</div></td>
      <td>${srv.country ? flagOf(srv.country) + " " : ""}${esc(srv.country || "—")}${srv.city ? ` · ${esc(srv.city)}` : ""}</td>
      <td class="mono proton-num">${srv.load ? esc(srv.load) + "%" : "—"}</td>
      <td class="mono proton-num">${srv.ping_ms ? esc(srv.ping_ms) + " ms" : "—"}</td>
      <td class="proton-act"><button class="btn btn-sm" type="button" data-proton-use="${esc(srv.endpoint)}"
        ${current || protonBusy ? "disabled" : ""}>${label}</button></td>
    </tr>`;
  }).join("");

  const servers = a && !protonUI.replacing ? `
    ${createBar}
    <div class="table-wrap proton-table-wrap">
      <table>
        <thead><tr><th>Сервер</th><th>Страна</th><th class="proton-num">Нагрузка</th><th class="proton-num">Пинг</th><th></th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" class="muted">Серверов нет — нажмите «Обновить»</td></tr>'}</tbody>
      </table>
    </div>` : "";

  $("#view").innerHTML = `${vpnTabs()}
    <div id="job-slot"></div>
    <div class="panel">
      <div class="panel-head">
        <div><h2>ProtonVPN</h2>
          <p>Туннели ProtonVPN: учётная запись Free или свои конфиги, список серверов и переключение</p></div>
        ${actions}
      </div>
      <div class="proton-route-row">
        <span class="muted small">Запросы к Proton идут маршрутом сканера: <strong>${esc(warpIfaceLabel(route))}</strong>. С WAN в России API и серверы Proton обычно недоступны — выберите туннель WARP.</span>
        <button class="btn btn-sm" id="proton-route" type="button">Маршрут…</button>
      </div>
      ${info}
      ${forms}
      ${servers}
    </div>
    ${warpApCardHTML("proton")}`;

  const on = (id, fn) => { const el = document.getElementById(id); if (el) el.addEventListener("click", fn); };
  on("proton-route", openWarpRouteDialog);
  if (a) {
    on("proton-refresh", () => protonDo("/api/proton/refresh", { ifname: warpScanOpts.iface || "" }, "Серверы и сертификат обновлены"));
    on("proton-ping", () => protonDo("/api/proton/ping", { ifname: warpScanOpts.iface || "" }, "Пинг измерен"));
    on("proton-replace", () => { protonUI.replacing = !protonUI.replacing; render(); });
    on("proton-del", () => {
      confirmDialog("Удалить учётную запись ProtonVPN?", "Ключ и список серверов будут удалены с сервера.", () => {
        protonDo("/api/proton/delete", {}, "Учётная запись ProtonVPN удалена");
      });
    });
  }
  const accChk = document.getElementById("proton-accept");
  const connBtn = document.getElementById("proton-connect");
  if (accChk && connBtn) {
    accChk.addEventListener("change", () => { connBtn.disabled = !accChk.checked || protonBusy; });
    connBtn.addEventListener("click", () => {
      if (!accChk.checked) return;
      protonDo("/api/proton/connect", { accept_third_party: true, ifname: warpScanOpts.iface || "" }, "ProtonVPN подключён");
    });
  }
  const ta = document.getElementById("proton-confs");
  const impBtn = document.getElementById("proton-import");
  if (ta && impBtn) {
    const syncCount = () => {
      const n = protonConfCount(ta.value);
      impBtn.textContent = `Импортировать (${n})`;
      impBtn.disabled = n === 0 || protonBusy;
    };
    ta.addEventListener("input", syncCount);
    const files = document.getElementById("proton-files");
    if (files) files.addEventListener("change", async () => {
      const texts = await Promise.all([...files.files].map((f) => f.text()));
      ta.value = [ta.value.trim(), ...texts.map((t) => t.trim())].filter(Boolean).join("\n\n");
      files.value = "";
      syncCount();
    });
    impBtn.addEventListener("click", () => {
      const confs = ta.value.split(/(?=^\s*\[Interface\])/im).map((c) => c.trim()).filter(Boolean);
      if (!confs.length) return;
      protonDo("/api/proton/import", { confs }, "Конфиги ProtonVPN импортированы");
    });
  }
  $$("[data-proton-use]").forEach((btn) => btn.addEventListener("click", () => {
    const endpoint = btn.getAttribute("data-proton-use");
    const viaEl = document.getElementById("proton-via");
    const autoEl = document.getElementById("proton-autopilot");
    const body = { endpoint };
    if (!tun) {
      body.via_iface = viaEl ? viaEl.value : "";
      body.enable_autopilot = !!(autoEl && autoEl.checked);
    }
    protonDo("/api/proton/tunnel", body, tun ? "Сервер ProtonVPN сменён" : "Туннель ProtonVPN создан");
  }));
  bindWarpAutopilot(document.getElementById("proton-autopilot"), "proton");
  startWarpAutopilotPolling();
}

async function protonDo(path, body, okMsg) {
  if (protonBusy) return;
  protonBusy = true;
  render();
  try {
    await api(path, { method: "POST", body: body || {} });
    protonUI.replacing = false;
    toast(okMsg);
  } catch (err) {
    toast(err.message, "err");
  } finally {
    protonBusy = false;
    render();
  }
}

/* ===== проверка связи через туннель (как в awg-manager) ===== */
// vpnConn[id] = { state: "checking" | "ok" | "fail", ms, reason }
const vpnConn = {};
let vpnConnTimer = null;
let vpnConnPoll = null;

function stopVPNConnectivityPolling() {
  if (vpnConnTimer) {
    clearInterval(vpnConnTimer);
    vpnConnTimer = null;
  }
  vpnConnPoll = null;
}

// Ячейка «Связь»: кнопка-индикатор (задержка / нет связи / проверка).
function vpnConnCellHTML(kind, id) {
  const c = vpnConn[id];
  const attr = `data-vpn-check="${esc(kind)}:${esc(id)}"`;
  if (!c) {
    return `<button class="btn btn-sm" ${attr} type="button" title="Проверить связь через туннель">Проверить</button>`;
  }
  if (c.state === "checking") {
    return `<button type="button" class="ping-btn md is-checking" ${attr} title="Проверка…" disabled>... ${PING_REFRESH_SVG}</button>`;
  }
  if (c.state === "ok") {
    const tier = c.ms < 100 ? "good" : c.ms < 150 ? "warn" : c.ms < 220 ? "high" : "bad";
    return `<button type="button" class="ping-btn md tier-${tier}" ${attr} title="Проверить связь">${c.ms}ms ${PING_REFRESH_SVG}</button>`;
  }
  return `<button type="button" class="ping-btn md tier-bad" ${attr} title="${esc(c.reason || "нет связи")}">нет связи ${PING_REFRESH_SVG}</button>`;
}

// Значок обновления кнопки проверки связи (lucide refresh-cw).
const PING_REFRESH_SVG = '<span class="refresh-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="11" height="11"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg></span>';

function bindVpnConnCells(root) {
  (root || document).querySelectorAll("[data-vpn-check]").forEach((b) => {
    b.onclick = () => {
      const v = b.getAttribute("data-vpn-check");
      const i = v.indexOf(":");
      checkVPNConnectivity(v.slice(0, i), v.slice(i + 1));
    };
  });
}

function updateVpnConnCell(kind, id) {
  const el = document.getElementById("vpn-conn-" + id);
  if (!el) return;
  el.innerHTML = vpnConnCellHTML(kind, id);
  bindVpnConnCells(el);
}

async function checkVPNConnectivity(kind, id) {
  vpnConn[id] = { state: "checking" };
  updateVpnConnCell(kind, id);
  try {
    const res = await api(`/api/vpn/${kind}/${encodeURIComponent(id)}/check`,
      { method: "POST", body: {} });
    if (res.connected) {
      vpnConn[id] = { state: "ok", ms: res.latency_ms || 1 };
    } else {
      vpnConn[id] = { state: "fail", reason: res.reason || "нет связи" };
    }
  } catch (err) {
    vpnConn[id] = { state: "fail", reason: err.message };
  }
  updateVpnConnCell(kind, id);
  // Успешная проверка подняла рукопожатие — асинхронно обновим строки
  // (рукопожатие, трафик, статус) без полной перерисовки страницы.
  if (vpnConn[id] && vpnConn[id].state === "ok" &&
      vpnConnPoll && vpnConnPoll.kind === kind) {
    refreshVPNTunnelsLive();
  }
}

// Автопроверка поднятых туннелей: сразу после отрисовки (с разбежкой)
// и повторно раз в 60 с, пока открыта страница VPN (как в awg-manager).
function startVPNConnectivityPolling(kind, items) {
  const upIds = [];
  items.forEach((it, i) => {
    const t = it.tunnel;
    const up = !!(it.status && it.status.up);
    if (!up) {
      delete vpnConn[t.id];
      return;
    }
    upIds.push(t.id);
    if (!vpnConn[t.id]) {
      vpnConn[t.id] = { state: "checking" };
      updateVpnConnCell(kind, t.id);
      setTimeout(() => checkVPNConnectivity(kind, t.id), i * 180);
    }
  });
  vpnConnPoll = { kind, ids: upIds };
  vpnConnTimer = setInterval(() => {
    if (!vpnConnPoll) return;
    vpnConnPoll.ids.forEach((id) => {
      delete vpnConn[id]; // принудительная перепроверка
      checkVPNConnectivity(vpnConnPoll.kind, id);
    });
  }, 60000);
}

// Фоновое обновление таблицы туннелей (статус, рукопожатие, трафик)
// раз в 5 с, без перерисовки страницы.
let vpnTunnelsTimer = null;
let vpnTunnelsPoll = null;
let vpnTunnelsBusy = false;

function stopVPNTunnelsPolling() {
  if (vpnTunnelsTimer) {
    clearInterval(vpnTunnelsTimer);
    vpnTunnelsTimer = null;
  }
  vpnTunnelsPoll = null;
  vpnTunnelsBusy = false;
}

function startVPNTunnelsPolling(kind) {
  stopVPNTunnelsPolling();
  vpnTunnelsPoll = { kind };
  vpnTunnelsTimer = setInterval(refreshVPNTunnelsLive, 5000);
}

async function refreshVPNTunnelsLive() {
  const poll = vpnTunnelsPoll;
  if (!poll || vpnTunnelsBusy || document.hidden ||
      location.hash !== "#/vpn" || state.vpnTab === "warp") return;
  vpnTunnelsBusy = true;
  try {
    const [data, srvData] = await Promise.all([
      api("/api/vpn/" + poll.kind),
      api("/api/vpn-servers").catch(() => ({ servers: [] })),
    ]);
    if (!vpnTunnelsPoll || vpnTunnelsPoll.kind !== poll.kind ||
        location.hash !== "#/vpn" || state.vpnTab === "warp") return;
    const serverKeys = new Set((srvData.servers || []).map((s) => `${s.kind}:${s.id}`));
    const items = (data.tunnels || []).filter((it) => !serverKeys.has(`${poll.kind}:${it.tunnel.id}`));
    items.forEach((it, i) => {
      const t = it.tunnel;
      const st = it.status || {};
      const chk = document.getElementById("vpn-toggle-" + t.id);
      if (chk) {
        if (document.activeElement !== chk) chk.checked = !!st.up;
        chk.disabled = !data.available;
      }
      setTextById("vpn-hs-" + t.id, handshakeText(st));
      setTextById("vpn-traffic-" + t.id, trafficText(st));
      const cell = document.getElementById("vpn-conn-" + t.id);
      if (!st.up) {
        delete vpnConn[t.id];
        if (cell) cell.innerHTML = "";
        if (vpnConnPoll) vpnConnPoll.ids = vpnConnPoll.ids.filter((id) => id !== t.id);
      } else if (vpnConnPoll) {
        if (!vpnConnPoll.ids.includes(t.id)) vpnConnPoll.ids.push(t.id);
        if (!vpnConn[t.id]) {
          vpnConn[t.id] = { state: "checking" };
          updateVpnConnCell(poll.kind, t.id);
          setTimeout(() => checkVPNConnectivity(poll.kind, t.id), i * 180);
        } else if (cell && !cell.firstChild) {
          updateVpnConnCell(poll.kind, t.id);
        }
      }
    });
  } catch (e) {
    /* временная ошибка сети — повторим на следующем тике */
  } finally {
    vpnTunnelsBusy = false;
  }
}

async function renderVPN() {
  if (state.vpnTab === "warp") {
    await renderWarpVPN();
    return;
  }
  if (state.vpnTab === "proton") {
    await renderProtonVPN();
    return;
  }
  const kind = state.vpnTab === "awg" ? "awg" : "wireguard";
  let data, srvData;
  try {
    [data, srvData] = await Promise.all([
      api("/api/vpn/" + kind),
      api("/api/vpn-servers").catch(() => ({ servers: [] })),
    ]);
  } catch (err) {
    $("#view").innerHTML = `<div class="alert alert-err">${esc(err.message)}</div>`;
    return;
  }
  // Серверные конфиги лежат в тех же каталогах, что и клиентские
  // туннели, но управляются в разделе «Серверы VPN» — здесь их скрываем.
  const serverKeys = new Set((srvData.servers || []).map((s) => `${s.kind}:${s.id}`));
  const items = (data.tunnels || []).filter((it) => !serverKeys.has(`${kind}:${it.tunnel.id}`));

  $("#view").innerHTML = `
    ${vpnTabs()}
    <div id="job-slot"></div>
    ${data.available ? "" : `<div class="alert alert-warn">${esc(data.message || "Утилиты не найдены")}</div>`}

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Туннели ${kind === "awg" ? "AmneziaWG" : "WireGuard"}</h2>
          <p>Конфигурации ${kind === "awg" ? "/etc/amnezia/amneziawg" : "/etc/wireguard"} — совместимы с ${kind === "awg" ? "awg-quick" : "wg-quick"}</p>
        </div>
        <div class="row">
          <button class="btn" id="vpn-import" type="button">Загрузить из файла</button>
          <button class="btn btn-primary" id="vpn-add" type="button">Добавить туннель</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th class="col-switch"></th><th>Имя</th><th>Интерфейс</th><th>Адрес</th><th>Endpoint</th><th>Рукопожатие</th><th>Трафик RX / TX</th><th>Загрузка</th><th></th></tr>
          </thead>
          <tbody>
            ${items.length ? items.map((it) => {
              const t = it.tunnel;
              const st = it.status || {};
              const peers = t.peers || [];
              return `
              <tr data-vpn-row="${esc(t.id)}">
                <td>
                  <label class="switch">
                    <input type="checkbox" id="vpn-toggle-${esc(t.id)}" data-vpn-toggle="${esc(t.id)}" ${st.up ? "checked" : ""} ${data.available ? "" : "disabled"}>
                    <span class="slider"></span>
                  </label>
                </td>
                <td>
                  <strong>${esc(t.name || t.id)}</strong>
                  ${kind === "awg" ? ` <span class="vb ${(it.awg_version || "wg") !== "wg" ? "tone-accent" : "tone-dim"}">${esc(it.awg_version || "wg")}</span>` : ""}
                  <span id="vpn-conn-${esc(t.id)}">${st.up ? vpnConnCellHTML(kind, t.id) : ""}</span>
                </td>
                <td class="mono">${esc(t.id)}</td>
                <td class="mono">${esc(t.address || "—")}</td>
                <td class="mono">${esc(peers.length ? (peers[0].endpoint || "—") : "—")}</td>
                <td id="vpn-hs-${esc(t.id)}">${esc(handshakeText(st))}</td>
                <td class="mono" id="vpn-traffic-${esc(t.id)}">${esc(trafficText(st))}</td>
                <td>${it.boot ? '<span class="badge badge-up">при загрузке</span>' : '<span class="badge badge-down">вручную</span>'}</td>
                <td>
                  <div class="row icon-actions">
                    <button class="btn-icon" data-vpn-edit="${esc(t.id)}" type="button" title="Изменить" ${data.available ? "" : "disabled"}>${SVG_PENCIL}</button>
                    <button class="btn-icon btn-icon-danger" data-vpn-del="${esc(t.id)}" type="button" title="Удалить">${SVG_DELETE}</button>
                  </div>
                </td>
              </tr>`;
            }).join("") : '<tr><td colspan="9" class="muted">Туннелей нет</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><div><h2>Как это работает</h2></div></div>
      <div class="muted">
        ${kind === "awg"
          ? "AmneziaWG (AWG) — WireGuard с обфускацией: параметры Jc/Jmin/Jmax/S1/S2 и хеши H1–H4 должны совпадать с настройками пира. Конфигурации управляются через awg-quick."
          : "Конфигурации в формате wg-quick: приватный ключ хранится в файле (права 0600), при включении туннель также запускается при загрузке системы."}
        Туннель с AllowedIPs 0.0.0.0/0 перенаправляет через себя весь трафик — следите за маршрутом до этой панели.
      </div>
    </div>`;

  bindVpnConnCells($("#view"));
  startVPNConnectivityPolling(kind, items);
  startVPNTunnelsPolling(kind);

  const findTunnel = (id) => {
    const item = items.find((it) => it.tunnel.id === id);
    return item ? item.tunnel : null;
  };

  $("#vpn-add").addEventListener("click", () => openVpnModal(null, kind));
  $("#vpn-import").addEventListener("click", () => openVpnImport(kind));

  $$("[data-vpn-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const t = findTunnel(btn.getAttribute("data-vpn-edit"));
      if (t) openVpnModal(t, kind);
    });
  });

  $$("[data-vpn-del]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.getAttribute("data-vpn-del");
      confirmDialog("Удаление туннеля", `Удалить конфигурацию туннеля ${id}?`, async () => {
        try {
          await api(`/api/vpn/${kind}/${encodeURIComponent(id)}`, { method: "DELETE" });
          toast("Туннель удалён");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      });
    });
  });

  $$("[data-vpn-toggle]").forEach((btn) => {
    btn.addEventListener("change", () => {
      const id = btn.getAttribute("data-vpn-toggle");
      const up = btn.checked;
      const tun = findTunnel(id);
      const doIt = async () => {
        try {
          await api(`/api/vpn/${kind}/${encodeURIComponent(id)}/${up ? "up" : "down"}`, { method: "POST", body: {} });
          toast(up ? "Туннель поднят" : "Туннель опущен");
          render();
        } catch (err) {
          toast(err.message, "err");
          render();
        }
      };
      if (up && tun && isFullTunnel(tun)) {
        btn.checked = false;
        confirmDialog("Полный туннель",
          "Туннель перенаправляет через себя весь трафик (AllowedIPs 0.0.0.0/0). Убедитесь, что доступ к панели не пропадёт. Продолжить?",
          doIt);
      } else {
        doIt();
      }
    });
  });
}

// Импорт туннеля из файла конфигурации (wg-quick).
function openVpnImport(kind) {
  const body = el(`<div>
    <p class="muted small">Файл конфигурации в формате wg-quick (секции [Interface] и [Peer]). Имя интерфейса берётся из имени файла — перед сохранением его можно изменить.</p>
    <div class="import-file">
      <div class="muted small">Файл конфигурации (.conf)</div>
      <input id="vpn-file" class="file-input" type="file" accept=".conf,text/plain">
    </div>
    <div id="vpn-file-info" class="muted small mt-10"></div>
  </div>`);

  openModal(`Импорт туннеля ${kind === "awg" ? "AmneziaWG" : "WireGuard"}`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: "Загрузить",
      primary: true,
      onClick: async (root) => {
        const input = $("#vpn-file", root);
        const file = input.files && input.files[0];
        if (!file) {
          toast("Выберите файл конфигурации", "err");
          return;
        }
        let text;
        try {
          text = await file.text();
        } catch (e) {
          toast("Не удалось прочитать файл", "err");
          return;
        }
        let tun;
        try {
          const res = await api(`/api/vpn/${kind}/parse`, { method: "POST", body: { text } });
          tun = res.tunnel;
        } catch (err) {
          toast(err.message, "err");
          return;
        }
        const suggested = file.name.replace(/\.conf$/i, "").trim();
        if (suggested) tun.id = suggested;
        // Импорт безопаснее с Table = off: туннель не меняет маршрутизацию
        // и не уводит весь трафик (например, при AllowedIPs 0.0.0.0/0).
        let tableAdded = false;
        if (!tun.table) {
          tun.table = "off";
          tableAdded = true;
        }
        closeModal();
        openVpnModal(tun, kind, true);
        toast(tableAdded
          ? "Файл разобран, добавлен Table = off — проверьте данные и сохраните"
          : "Файл разобран — проверьте данные и сохраните");
      },
    },
  ]);
}

// Редактор туннеля WireGuard/AWG.
function openVpnModal(tun, kind, forceNew) {
  const isNew = forceNew === true ? true : !tun;
  const t = tun || {
    id: "", name: "", address: "", private_key: "", listen_port: "", dns: "", mtu: "",
    peers: [],
  };
  const a = t.amnezia || genAmnezia();

  const peerRow = (p) => `
    <div class="vpn-peer-row">
      <input class="p-pub" placeholder="Публичный ключ пира" value="${esc(p.public_key || "")}">
      <input class="p-psk" placeholder="Preshared key" value="${esc(p.preshared_key || "")}">
      <input class="p-allowed" placeholder="AllowedIPs: 0.0.0.0/0, ::/0" value="${esc(p.allowed_ips || "")}">
      <input class="p-endpoint" placeholder="Endpoint: host:port" value="${esc(p.endpoint || "")}">
      <input class="p-keep" placeholder="Keepalive" value="${esc(p.keepalive || "")}">
      <button class="btn btn-sm p-psk-gen" type="button" title="Сгенерировать preshared key">Ключ</button>
      <button class="btn btn-sm btn-danger p-del" type="button" title="Удалить пира">✕</button>
    </div>`;

  const body = el(`<div>
    <div class="form-grid">
      ${fld("v-name", "Описание", t.name || "")}
      ${fld("v-id", "Имя интерфейса", t.id || "", { disabled: !isNew, help: "Например: wg0" })}
      ${fld("v-address", "Адрес интерфейса", t.address || "", { help: "IP/префикс, можно несколько через запятую" })}
      ${fld("v-port", "Порт прослушивания", t.listen_port || "", { type: "number", help: "Для входящих соединений" })}
      ${fld("v-dns", "DNS-серверы", t.dns || "")}
      ${fld("v-mtu", "MTU", t.mtu || "", { type: "number" })}
      ${sel("v-table", "Таблица маршрутов", t.table || "", [
        ["", "Авто — маршрутами управляет wg-quick"],
        ["off", "off — маршруты настраиваются вручную"],
        ["main", "main — основная таблица"],
      ], { help: "Table = off: туннель не меняет маршрутизацию (безопасно для AllowedIPs 0.0.0.0/0)" })}
    </div>
    <div class="form-grid mt-16">
      <div class="field wide">
        <input id="v-privkey" placeholder=" " value="${esc(t.private_key || "")}">
        <label for="v-privkey">Приватный ключ</label>
        <div class="help" id="v-pubkey">Публичный ключ: ${esc(t.public_key || "вычисляется при сохранении")}</div>
      </div>
    </div>
    <div class="row mt-10">
      <button class="btn btn-sm" id="v-genkeys" type="button">Сгенерировать ключи</button>
    </div>

    ${kind === "awg" ? `
    <div class="addr-group mt-16">
      <div class="group-label">Обфускация (AmneziaWG)</div>
      <div class="mt-14">${awgObfsFieldsHTML(a, "v-")}</div>
    </div>` : ""}

    <div class="mt-16">
      <div class="panel-head">
        <div><h2>Пиры</h2><p>Кому разрешено подключаться и куда идёт трафик</p></div>
        <button class="btn btn-sm" id="v-peer-add" type="button">Добавить пира</button>
      </div>
      <div id="v-peers">${(t.peers || []).map(peerRow).join("")}</div>
    </div>
  </div>`);

  body.addEventListener("click", async (e) => {
    if (e.target.closest("#v-peer-add")) {
      $("#v-peers", body).insertAdjacentHTML("beforeend", peerRow({}));
    }
    const del = e.target.closest(".p-del");
    if (del) del.closest(".vpn-peer-row").remove();
    const gen = e.target.closest(".p-psk-gen");
    if (gen) {
      try {
        const keys = await api(`/api/vpn/${kind}/keygen`, { method: "POST", body: {} });
        gen.closest(".vpn-peer-row").querySelector(".p-psk").value = keys.preshared_key;
      } catch (err) {
        toast(err.message, "err");
      }
    }
  });

  $("#v-genkeys", body).addEventListener("click", async () => {
    try {
      const keys = await api(`/api/vpn/${kind}/keygen`, { method: "POST", body: {} });
      $("#v-privkey", body).value = keys.private_key;
      $("#v-pubkey", body).textContent = `Публичный ключ: ${keys.public_key}`;
      toast("Ключи сгенерированы");
    } catch (err) {
      toast(err.message, "err");
    }
  });

  const collect = () => {
    const amnezia = kind === "awg" ? collectObfs(body, "v-") : null;

    return {
      id: $("#v-id", body).value.trim(),
      name: $("#v-name", body).value.trim(),
      address: $("#v-address", body).value.trim(),
      private_key: $("#v-privkey", body).value.trim(),
      listen_port: parseInt($("#v-port", body).value, 10) || 0,
      dns: $("#v-dns", body).value.trim(),
      mtu: parseInt($("#v-mtu", body).value, 10) || 0,
      table: $("#v-table", body).value,
      amnezia,
      peers: $$(".vpn-peer-row", body).map((row) => ({
        public_key: $(".p-pub", row).value.trim(),
        preshared_key: $(".p-psk", row).value.trim(),
        allowed_ips: $(".p-allowed", row).value.trim(),
        endpoint: $(".p-endpoint", row).value.trim(),
        keepalive: parseInt($(".p-keep", row).value, 10) || 0,
        extra: [],
      })),
    };
  };

  openModal(isNew ? `Новый туннель ${kind === "awg" ? "AmneziaWG" : "WireGuard"}` : `Туннель ${t.id}`, body, [
    { label: "Отмена", onClick: closeModal },
    {
      label: isNew ? "Создать" : "Сохранить",
      primary: true,
      onClick: async () => {
        const payload = collect();
        if (!payload.id) {
          toast("Укажите имя интерфейса", "err");
          return;
        }
        try {
          if (isNew) {
            await api(`/api/vpn/${kind}`, { method: "POST", body: payload });
          } else {
            await api(`/api/vpn/${kind}/${encodeURIComponent(t.id)}`, { method: "PUT", body: payload });
          }
          closeModal();
          toast("Конфигурация туннеля сохранена");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
  ]);
}

// «Управление» → вкладка «Дополнения»: компоненты, которых нет в базовой
// установке Debian, с установкой, проверкой и установкой обновлений.
async function renderAdminAddons() {
  let data;
  try {
    data = await api("/api/addons");
  } catch (err) {
    $("#view").innerHTML = `<div class="alert alert-err">${esc(err.message)}</div>`;
    return;
  }
  const items = data.addons || [];
  const job = data.job;
  const anyBusy = !!(job && job.running);
  const checkedAt = data.updates_checked_at ? new Date(data.updates_checked_at) : null;
  const checkedText = checkedAt && !isNaN(checkedAt.getTime())
    ? ` · проверка обновлений: ${checkedAt.toLocaleString("ru-RU")}` : "";

  $("#view").innerHTML = `
    ${adminTabs()}

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Дополнения</h2>
          <p>Компоненты, которые использует панель, но которых нет в базовой установке Debian${esc(checkedText)}</p>
        </div>
        <div class="row">
          ${anyBusy && job.action === "check" ? '<span class="badge badge-accent">проверка обновлений…</span>' : ""}
          <button class="btn btn-sm" id="addons-check" type="button" ${anyBusy ? "disabled" : ""}>Проверить обновления</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Компонент</th><th>Статус</th><th>Обновление</th><th>Способ установки</th><th></th></tr></thead>
          <tbody>
            ${items.map((it) => {
              const a = it.addon;
              const st = it.status || {};
              const upd = it.update || {};
              const busy = anyBusy && job.addon_id === a.id;
              let updCell = '<span class="muted">—</span>';
              if (st.installed) {
                if (upd.error) {
                  updCell = `<span class="badge badge-err">ошибка проверки</span>
                    <div class="muted small">${esc(upd.error)}</div>`;
                } else if (upd.checked && upd.available) {
                  updCell = `<span class="badge badge-accent">доступно</span>
                    <div class="muted small mono">${esc(upd.current || "—")} → ${esc(upd.candidate || "—")}</div>`;
                } else if (upd.checked) {
                  updCell = '<span class="muted small">актуально</span>';
                } else {
                  updCell = '<span class="muted small">не проверено</span>';
                }
              }
              const jobLabel = job && job.action === "remove" ? "удаление…"
                : job && job.action === "update" ? "обновление…" : "установка…";
              let actions;
              if (busy) {
                actions = `<span class="badge badge-accent">${jobLabel}</span>`;
              } else if (!st.installed) {
                actions = `<button class="btn btn-sm btn-primary" data-addon-install="${esc(a.id)}" type="button" ${anyBusy ? "disabled" : ""}>Установить</button>`;
              } else {
                const updBtn = upd.checked && upd.available
                  ? `<button class="btn btn-sm btn-primary" data-addon-update="${esc(a.id)}" type="button" ${anyBusy ? "disabled" : ""}>Обновить</button>`
                  : "";
                const rmBtn = a.critical
                  ? (updBtn ? "" : '<span class="muted small">необходим для работы</span>')
                  : `<button class="btn btn-sm btn-danger" data-addon-remove="${esc(a.id)}" type="button" ${anyBusy ? "disabled" : ""}>Удалить</button>`;
                actions = `<div class="row">${updBtn}${rmBtn}</div>`;
              }
              return `
              <tr>
                <td>
                  <strong>${esc(a.name)}</strong>
                  <div class="muted small">${esc(a.description)}</div>
                  ${a.note ? `<div class="muted small">${esc(a.note)}</div>` : ""}
                </td>
                <td>
                  ${st.installed
                    ? `<span class="badge badge-up"><span class="dot"></span>установлен</span>${st.version ? `<div class="muted small mono">${esc(st.version)}</div>` : ""}`
                    : '<span class="badge badge-down">не установлен</span>'}
                  ${st.detail ? `<div class="muted small">${esc(st.detail)}</div>` : ""}
                </td>
                <td>${updCell}</td>
                <td>${a.method === "source" ? "из исходников" : "пакет Debian"}</td>
                <td>${actions}</td>
              </tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>
    </div>

    <div id="addon-job">${addonJobHTML(job)}</div>`;

  const checkBtn = document.getElementById("addons-check");
  if (checkBtn) checkBtn.addEventListener("click", async () => {
    try {
      await api("/api/addons/check-updates", { method: "POST", body: {} });
      toast("Проверка обновлений запущена");
      render();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  $$("[data-addon-install]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.getAttribute("data-addon-install");
      confirmDialog("Установка компонента",
        "Установка скачивает пакеты из интернета и может занять несколько минут. Продолжить?",
        async () => {
          try {
            await api(`/api/addons/${encodeURIComponent(id)}/install`, { method: "POST", body: {} });
            toast("Установка запущена");
            render();
          } catch (err) {
            toast(err.message, "err");
          }
        });
    });
  });

  $$("[data-addon-update]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.getAttribute("data-addon-update");
      confirmDialog("Обновление компонента",
        "Будет установлена доступная версия компонента из интернета. Продолжить?",
        async () => {
          try {
            await api(`/api/addons/${encodeURIComponent(id)}/update`, { method: "POST", body: {} });
            toast("Обновление запущено");
            render();
          } catch (err) {
            toast(err.message, "err");
          }
        });
    });
  });

  $$("[data-addon-remove]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.getAttribute("data-addon-remove");
      confirmDialog("Удаление компонента", "Удалить компонент и его пакеты?", async () => {
        try {
          await api(`/api/addons/${encodeURIComponent(id)}/remove`, { method: "POST", body: {} });
          toast("Удаление запущено");
          render();
        } catch (err) {
          toast(err.message, "err");
        }
      });
    });
  });

  stopAddonsPolling();
  if (job && job.running) {
    state.addonTimer = setInterval(updateAddonsJob, 2000);
  }
}

// Вывод выполняющейся операции.
function addonJobHTML(job) {
  if (!job) return "";
  const labels = { install: "Установка", remove: "Удаление", update: "Обновление", check: "Проверка обновлений" };
  const actionLabel = labels[job.action] || job.action;
  const title = job.action === "check" ? actionLabel : `${actionLabel}: ${job.addon_id}`;
  return `
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>${esc(title)}</h2>
          <p>${job.running ? "выполняется…" : (job.error ? "завершилось ошибкой" : "завершено")}</p>
        </div>
        ${job.running ? '<span class="badge badge-accent">подождите</span>' : (job.error ? '<span class="badge badge-err">ошибка</span>' : '<span class="badge badge-up">готово</span>')}
      </div>
      ${job.error ? `<div class="alert alert-err">${esc(job.error)}</div>` : ""}
      <pre class="code">${esc(job.output || "…")}</pre>
    </div>`;
}

// Обновление вывода операции без перерисовки страницы.
async function updateAddonsJob() {
  try {
    const data = await api("/api/addons");
    const host = $("#addon-job");
    if (!host) {
      stopAddonsPolling();
      return;
    }
    host.innerHTML = addonJobHTML(data.job);
    if (!data.job || !data.job.running) {
      stopAddonsPolling();
      render();
    }
  } catch (e) {
    stopAddonsPolling();
  }
}

function stopAddonsPolling() {
  if (state.addonTimer) {
    clearInterval(state.addonTimer);
    state.addonTimer = null;
  }
}

// «Управление» → вкладка «TLS и ACME».
async function renderAdminTLS() {
  let data;
  try {
    data = await api("/api/tls");
  } catch (err) {
    $("#view").innerHTML = `<div class="alert alert-err">${esc(err.message)}</div>`;
    return;
  }
  const cert = data.cert;
  const acme = data.acme || {};
  const statusBadge = !cert
    ? '<span class="badge badge-down">нет данных</span>'
    : cert.self_signed
      ? '<span class="badge badge-warn">самоподписанный</span>'
      : cert.days_left > 0
        ? '<span class="badge badge-up"><span class="dot"></span>действует</span>'
        : '<span class="badge badge-err">истёк</span>';

  $("#view").innerHTML = `
    ${adminTabs()}

    <div class="panel">
      <div class="panel-head">
        <div><h2>Сертификат</h2><p>Текущий сертификат, которым служба отвечает на HTTPS-запросы</p></div>
        ${statusBadge}
      </div>
      ${cert ? `
      <div class="kv">
        <div class="kv-row"><span class="k">Объект</span><span class="v mono">${esc(cert.subject)}</span></div>
        <div class="kv-row"><span class="k">Издатель</span><span class="v mono">${esc(cert.issuer)}</span></div>
        <div class="kv-row"><span class="k">Домены</span><span class="v mono">${esc((cert.dns_names || []).join(", ") || "—")}</span></div>
        <div class="kv-row"><span class="k">Действителен до</span><span class="v">${esc(new Date(cert.not_after).toLocaleString("ru-RU"))}</span></div>
        <div class="kv-row"><span class="k">Осталось дней</span><span class="v">${esc(cert.days_left)}</span></div>
      </div>` : '<div class="muted">Сертификат не прочитан</div>'}
    </div>

    <div class="panel">
      <div class="panel-head">
        <div><h2>Настройки TLS</h2><p>Самоподписанный сертификат, собственный файл или выпуск Let's Encrypt</p></div>
      </div>
      <div class="form-grid">
        ${sel("tls-mode", "Режим сертификата", data.mode || "self-signed", [
          ["self-signed", "Самоподписанный"],
          ["custom", "Свой сертификат (PEM)"],
          ["acme", "Let's Encrypt (ACME)"],
        ])}
      </div>

      <div id="tls-custom" class="form-grid mt-16">
        ${fld("tls-cert-file", "Файл сертификата (PEM)", data.tls_cert || "")}
        ${fld("tls-key-file", "Файл приватного ключа (PEM)", data.tls_key || "")}
      </div>

      <div id="tls-acme">
        <div class="form-grid mt-16">
          ${fld("acme-email", "Email", acme.email || "", { help: "Для уведомлений Let's Encrypt" })}
          ${fld("acme-domains", "Домены", (acme.domains || []).join(", "), { help: "Через запятую: router.example.com" })}
          ${sel("acme-directory", "Каталог ACME", acme.directory || "https://acme-v02.api.letsencrypt.org/directory", [
            ["https://acme-v02.api.letsencrypt.org/directory", "Let's Encrypt (продакшн)"],
            ["https://acme-staging-v02.api.letsencrypt.org/directory", "Let's Encrypt (тестовый)"],
            ["custom", "Свой каталог…"],
          ])}
          ${fld("acme-directory-custom", "URL каталога ACME", acme.directory || "")}
          ${sel("acme-keytype", "Тип ключа", acme.key_type || "ecdsa", [["ecdsa", "ECDSA P-256"], ["rsa", "RSA 2048"]])}
          ${fld("acme-renew-days", "Продлевать за, дней", acme.renew_days || 30, { type: "number", help: "Автопродление за указанное число дней до истечения" })}
        </div>
        <div class="checks my-14">
          ${chk("acme-autorenew", "Продлевать сертификат автоматически", acme.auto_renew)}
        </div>
        ${acme.last_issue ? `<div class="muted small">Последний выпуск: ${esc(new Date(acme.last_issue).toLocaleString("ru-RU"))}</div>` : ""}
        ${acme.last_error ? `<div class="alert alert-err mt-10">Последняя ошибка: ${esc(acme.last_error)}</div>` : ""}
      </div>

      <div class="row mt-16">
        <button class="btn btn-primary" id="tls-save" type="button">Сохранить настройки</button>
        <button class="btn" id="tls-issue" type="button">Получить сертификат сейчас</button>
      </div>
    </div>`;

  const syncTLS = () => {
    const mode = $("#tls-mode").value;
    $("#tls-custom").style.display = mode === "custom" ? "" : "none";
    $("#tls-acme").style.display = mode === "acme" ? "" : "none";
    const dirSel = $("#acme-directory");
    $("#acme-directory-custom").closest(".field").style.display = dirSel.value === "custom" ? "" : "none";
  };
  $("#tls-mode").addEventListener("change", syncTLS);
  $("#acme-directory").addEventListener("change", syncTLS);
  syncTLS();

  const collect = () => {
    const dirSel = $("#acme-directory").value;
    return {
      mode: $("#tls-mode").value,
      acme: {
        email: $("#acme-email").value.trim(),
        domains: $("#acme-domains").value.split(",").map((d) => d.trim()).filter(Boolean),
        directory: dirSel === "custom" ? $("#acme-directory-custom").value.trim() : dirSel,
        key_type: $("#acme-keytype").value,
        auto_renew: $("#acme-autorenew").checked,
        renew_days: parseInt($("#acme-renew-days").value, 10) || 30,
        account_key: acme.account_key || "",
        cert_file: acme.cert_file || "",
        key_file: acme.key_file || "",
        last_error: acme.last_error || "",
        last_issue: acme.last_issue || "",
      },
      tls_cert: $("#tls-cert-file").value.trim(),
      tls_key: $("#tls-key-file").value.trim(),
    };
  };

  $("#tls-save").addEventListener("click", async () => {
    try {
      await api("/api/tls", { method: "PUT", body: collect() });
      toast("Настройки TLS сохранены");
      render();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  $("#tls-issue").addEventListener("click", async () => {
    const btn = $("#tls-issue");
    btn.disabled = true;
    const old = btn.textContent;
    btn.textContent = "Выпуск сертификата…";
    try {
      await api("/api/tls/issue", { method: "POST", body: {} });
      toast("Сертификат выпущен и установлен");
      render();
    } catch (err) {
      toast(err.message, "err");
      btn.disabled = false;
      btn.textContent = old;
    }
  });
}

async function renderAdmin() {
  if (state.adminTab === "tls") {
    return renderAdminTLS();
  }
  if (state.adminTab === "addons") {
    return renderAdminAddons();
  }
  let ipv6 = { supported: false, enabled: false };
  try {
    ipv6 = await api("/api/ipv6");
  } catch (e) { /* покажем как недоступное */ }

  $("#view").innerHTML = `
    <div id="job-slot"></div>
    ${adminTabs()}

    <div class="panel panel-narrow">
      ${switchRow("ipv6-toggle", "IPv6",
        "Отключает IPv6 на всех интерфейсах (net.ipv6.conf.all.disable_ipv6). Значение сохраняется в /etc/sysctl.d и восстанавливается при загрузке.",
        ipv6.enabled)}
      ${ipv6.supported ? "" : '<div class="alert alert-warn mt-16">IPv6 не поддерживается ядром этой системы</div>'}
    </div>

    <div class="panel panel-narrow">
      <div class="panel-head"><div><h2>Пароль администратора</h2><p>Учётная запись ${esc(state.user)}</p></div></div>
      <form id="pw-form">
        <div class="form-grid">
          ${fld("pw-current", "Текущий пароль", "", { type: "password" })}
          ${fld("pw-new", "Новый пароль", "", { type: "password", help: "Не менее 12 символов" })}
          ${fld("pw-repeat", "Повторите новый пароль", "", { type: "password" })}
        </div>
        <div id="pw-error"></div>
        <button class="btn btn-primary mt-14" type="submit">Сменить пароль</button>
      </form>
    </div>

    <div class="panel panel-narrow">
      <div class="panel-head"><div><h2>Система</h2></div></div>
      <div class="table-wrap">
        <table>
          <tbody>
            <tr><td class="muted">Версия</td><td class="mono">${esc(state.version || "")}</td></tr>
            <tr><td class="muted">Конфигурация</td><td class="mono">/etc/netmgr/config.json</td></tr>
            <tr><td class="muted">Состояние файрвола</td><td class="mono">/var/lib/netmgr/state.json</td></tr>
            <tr><td class="muted">Журнал аудита</td><td class="mono">/var/log/netmgr/audit.log</td></tr>
          </tbody>
        </table>
      </div>
    </div>`;

  const ipv6Toggle = $("#ipv6-toggle");
  if (ipv6Toggle) {
    if (!ipv6.supported) ipv6Toggle.disabled = true;
    ipv6Toggle.addEventListener("change", async (e) => {
      try {
        await api("/api/ipv6", { method: "PUT", body: { enabled: e.target.checked } });
        toast(e.target.checked ? "IPv6 включён" : "IPv6 отключён");
      } catch (err) {
        e.target.checked = !e.target.checked;
        toast(err.message, "err");
      }
    });
  }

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

/* ================= Журнал ================= */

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
    <p class="page-sub">Аудит изменений конфигурации, последние ${rows.length} записей</p>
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

/* ================= маршрутизация страниц ================= */

const routes = {
  "/dashboard": { title: "Мониторинг", render: renderDashboard },
  "/interfaces": { title: "Интерфейсы", render: renderInterfaces },
  "/filter": { title: "Межсетевой экран", render: () => { state.fwTab = "rules"; return renderFilter(); } },
  "/portforwards": { title: "Проброс портов", render: () => { state.fwTab = "forward"; return renderPortForwards(); } },
  "/routing": { title: "Маршрутизация и NAT", render: renderRouting },
  "/firc": { title: "Маршрутизация по доменам (firc)", render: renderFirc },
  "/dns": { title: "DNS", render: renderDNS },
  "/vpn": { title: "VPN", render: renderVPN },
  "/vpn-servers": { title: "Серверы VPN", render: renderVPNServers },
  "/admin": { title: "Управление", render: renderAdmin },
  "/log": { title: "Журнал", render: renderLog },
};

async function render() {
  if (!state.user) {
    showLogin();
    return;
  }
  stopTrafficPolling();
  stopAddonsPolling();
  stopFircMonitorPolling();
  stopVPNConnectivityPolling();
  stopVPNTunnelsPolling();
  stopVPNServersPolling();
  stopWarpAutopilotPolling();
  setChrome(true);
  const path = (location.hash || "#/dashboard").slice(1);
  const page = routes[path] || routes["/dashboard"];
  $("#page-title").textContent = page.title;

  $$("#nav a").forEach((a) => {
    a.classList.toggle("active", a.getAttribute("href") === "#" + path);
  });

  try {
    await page.render();
    bindTabs();
    mountJobNotice();
  } catch (err) {
    $("#view").innerHTML = `<div class="alert alert-err">${esc(err.message)}</div>`;
  }
}

window.addEventListener("hashchange", render);

/* ================= запуск ================= */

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
      toast("Изменения не подтверждены — выполнен автоматический откат");
      render();
    }
  }, 1000);

  try {
    const sess = await api("/api/session");
    state.user = sess.user;
    state.csrf = sess.csrf_token;
    state.version = sess.version || "";
    $("#footer-version").textContent = sess.version ? "v" + sess.version : "";
    render();
  } catch (e) {
    showLogin();
  }
}

boot();
