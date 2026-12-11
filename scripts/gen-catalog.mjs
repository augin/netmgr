// Генератор каталога сервисов для netmgr.
//
// Берёт каталог пресетов AWG Manager (hoaxisr/awg-manager) и собирает
// internal/catalog/catalog.json: сервисы с правилами и иконками.
//
// Запуск:
//   node scripts/gen-catalog.mjs /путь/к/awg-manager
//
// Иконки: брендовые контуры — из simple-icons (CC0) через
// frontend/src/lib/generated/brandIcons.ts AWG Manager, встроенные
// рисунки — из frontend/src/lib/utils/service-icons.ts, контуры lucide
// (ISC) вшиты ниже. Цвета плиток и размеры повторяют PresetIcon.svelte.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = process.argv[2];
if (!root) {
  console.error("укажите путь к копии hoaxisr/awg-manager");
  process.exit(1);
}
const out = new URL("../internal/catalog/catalog.json", import.meta.url);

// ---------- извлечение объектов из TypeScript-исходников ----------

// Возвращает выражение справа от «=» до сбалансированных скобок.
function rhs(src, marker) {
  const at = src.indexOf(marker);
  if (at < 0) throw new Error("не найдено: " + marker);
  const eq = src.indexOf("=", at);
  const open = src.slice(eq + 1).search(/[{[]/);
  if (open < 0) throw new Error("нет скобок после: " + marker);
  const start = eq + 1 + open;
  const a = src[start];
  const b = a === "{" ? "}" : "]";
  let depth = 0;
  for (let i = start; i < src.length; i++) {
    if (src[i] === a) depth++;
    else if (src[i] === b) {
      depth--;
      if (depth === 0) return src.slice(start, i + 1);
    }
  }
  throw new Error("скобки не закрыты: " + marker);
}

const evalLit = (text) => new Function("return (" + text + ")")();

const brandSrc = readFileSync(join(root, "frontend/src/lib/generated/brandIcons.ts"), "utf8");
const brandIcons = evalLit(rhs(brandSrc, "brandIcons"));

const siSrc = readFileSync(join(root, "frontend/src/lib/utils/service-icons.ts"), "utf8");
const ICONS = evalLit(rhs(siSrc, "const ICONS"));
const DEFAULT_ICON = evalLit(rhs(siSrc, "DEFAULT_ICON"));
const INLINE_SLUGS = new Set(evalLit(rhs(siSrc, "PRESET_INLINE_SLUGS")));

// ---------- lucide-иконки (как в PresetIcon.svelte) ----------

const LUCIDE = {
	'lucide-circle-slash': { bg: '#dc2626', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10" /><line x1="9" x2="15" y1="15" y2="9" /></g>' },
	'lucide-globe': { bg: '#22c55e', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10" /><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20" /><path d="M2 12h20" /></g>' },
	'lucide-sparkles': { bg: '#8b5cf6', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M11.017 2.814a1 1 0 0 1 1.966 0l1.051 5.558a2 2 0 0 0 1.594 1.594l5.558 1.051a1 1 0 0 1 0 1.966l-5.558 1.051a2 2 0 0 0-1.594 1.594l-1.051 5.558a1 1 0 0 1-1.966 0l-1.051-5.558a2 2 0 0 0-1.594-1.594l-5.558-1.051a1 1 0 0 1 0-1.966l5.558-1.051a2 2 0 0 0 1.594-1.594z" /><path d="M20 2v4" /><path d="M22 4h-4" /><circle cx="4" cy="20" r="2" /></g>' },
	'lucide-film': { bg: '#ec4899', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="18" x="3" y="3" rx="2" /><path d="M7 3v18" /><path d="M3 7.5h4" /><path d="M3 12h18" /><path d="M3 16.5h4" /><path d="M17 3v18" /><path d="M17 7.5h4" /><path d="M17 16.5h4" /></g>' },
	'lucide-gamepad-2': { bg: '#14b8a6', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><line x1="6" x2="10" y1="11" y2="11" /><line x1="8" x2="8" y1="9" y2="13" /><line x1="15" x2="15.01" y1="12" y2="12" /><line x1="18" x2="18.01" y1="10" y2="10" /><path d="M17.32 5H6.68a4 4 0 0 0-3.978 3.59l-.017.152C2.604 9.416 2 14.456 2 16a3 3 0 0 0 3 3c1 0 1.5-.5 2-1l1.414-1.414A2 2 0 0 1 9.828 16h4.344a2 2 0 0 1 1.414.586L17 18c.5.5 1 1 2 1a3 3 0 0 0 3-3c0-1.545-.604-6.584-.685-7.258q-.01-.075-.017-.151A4 4 0 0 0 17.32 5" /></g>' },
	'lucide-shield-check': { bg: '#3b82f6', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" /><path d="m9 12 2 2 4-4" /></g>' },
	'lucide-shield-alert': { bg: '#dc2626', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" /><path d="M12 8v4" /><path d="M12 16h.01" /></g>' },
	'lucide-cpu': { bg: '#dc2626', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20v2" /><path d="M12 2v2" /><path d="M17 20v2" /><path d="M17 2v2" /><path d="M2 12h2" /><path d="M2 17h2" /><path d="M2 7h2" /><path d="M20 12h2" /><path d="M20 17h2" /><path d="M20 7h2" /><path d="M7 20v2" /><path d="M7 2v2" /><rect x="4" y="4" width="16" height="16" rx="2" /><rect x="8" y="8" width="8" height="8" rx="1" /></g>' },
	'lucide-eye-off': { bg: '#dc2626', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.8 10.8 0 0 1-1.444 2.49" /><path d="M14.084 14.158a3 3 0 0 1-4.242-4.242" /><path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143" /><path d="m2 2 20 20" /></g>' },
	'lucide-lock': { bg: '#64748b', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2" /><path d="M7 11V7a5 5 0 0 1 10 0v4" /></g>' },
	'lucide-briefcase-business': { bg: '#0a66c2', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 12h.01" /><path d="M16 6V4a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v2" /><path d="M22 13a18.15 18.15 0 0 1-20 0" /><rect width="20" height="14" x="2" y="6" rx="2" /></g>' },
	'lucide-shield-off': { bg: '#dc2626', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="m2 2 20 20" /><path d="M5 5a1 1 0 0 0-1 1v7c0 5 3.5 7.5 7.67 8.94a1 1 0 0 0 .67.01c2.35-.82 4.48-1.97 5.9-3.71" /><path d="M9.309 3.652A12.3 12.3 0 0 0 11.24 2.28a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1v7a10 10 0 0 1-.08 1.264" /></g>' },
	'lucide-globe-lock': { bg: '#64748b', svg: '<g fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M15.686 15A14.5 14.5 0 0 1 12 22a14.5 14.5 0 0 1 0-20 10 10 0 1 0 9.542 13" /><path d="M2 12h8.5" /><path d="M20 6V4a2 2 0 1 0-4 0v2" /><rect width="8" height="5" x="14" y="6" rx="1" /></g>' },
};

// ---------- разрешение иконки пресета (порядок PresetIcon.svelte) ----------

function inlineIcon(slug) {
  if (!INLINE_SLUGS.has(slug)) return undefined;
  const lower = slug.toLowerCase();
  const entry = ICONS.find((e) => e.keywords.some((kw) => lower.includes(kw)));
  return (entry || { config: DEFAULT_ICON }).config;
}

function resolveIcon(slug) {
  const inline = inlineIcon(slug);
  if (inline) {
    return {
      bg: inline.background,
      svg: inline.svg,
      viewBox: inline.viewBox || "0 0 24 24",
      scale: inline.scale ?? 0.56,
    };
  }
  const lucide = LUCIDE[slug];
  if (lucide) return { bg: lucide.bg, svg: lucide.svg, viewBox: "0 0 24 24", scale: 0.56 };
  const brand = brandIcons[slug];
  if (brand) {
    const viewBox = brand.viewBox || "0 0 24 24";
    return {
      bg: "#" + brand.hex,
      svg: '<path d="' + brand.path + '" fill="' + (brand.pathFill ? "#" + brand.pathFill : "#ffffff") +
        '" fill-rule="' + (brand.fillRule || "nonzero") + '"/>',
      viewBox,
      scale: brand.innerScale ?? (viewBox === "0 0 24 24" ? 0.56 : 0.88),
    };
  }
  return null;
}

// ---------- сборка каталога ----------

const presets = JSON.parse(readFileSync(join(root, "internal/presets/defaults.json"), "utf8"));
const catalog = presets.map((p) => {
  const dns = (p.engines && p.engines.dns) || {};
  const sb = (p.engines && p.engines.singbox) || {};
  const lists = [];
  if (dns.subscriptionUrl) lists.push(dns.subscriptionUrl);
  for (const r of sb.ruleSets || []) if (r.url) lists.push(r.url);
  const item = {
    id: p.id,
    name: p.name,
    category: p.category,
    notice: p.notice || "",
    sensitive: Boolean(p.sensitive),
    covers: p.covers || [],
    domains: dns.domains || [],
    subnets: dns.subnets || [],
    lists,
    action: sb.action || "",
  };
  const icon = resolveIcon(p.iconSlug || "");
  return icon ? { id: item.id, name: item.name, category: item.category, icon, ...rest(item) } : item;
});

// Поля после icon, чтобы порядок ключей был одинаковым.
function rest(item) {
  const { id, name, category, ...others } = item;
  return others;
}

const missing = catalog.filter((p) => !p.icon).map((p) => p.id);
if (missing.length) console.error("без иконки (буквенная плитка):", missing.join(", "));

writeFileSync(out, JSON.stringify(catalog, null, 1) + "\n");
console.log("пресетов:", catalog.length, "| с иконкой:", catalog.filter((p) => p.icon).length);
