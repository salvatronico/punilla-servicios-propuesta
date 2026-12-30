#!/usr/bin/env node
/**
 * Auditoría de seguridad estática automatizada (23 controles)
 * para Punilla Servicios Sociales. Sin dependencias externas.
 *
 * Uso: node scripts/security-audit.mjs
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const errors = [];
const checks = [];

function record(name, ok, detail = "") {
  checks.push({ name, ok, detail });
  if (!ok) {
    errors.push(`${name}${detail ? `: ${detail}` : ""}`);
  }
}

function read(relPath) {
  return fs.readFileSync(path.join(ROOT, relPath), "utf8");
}

function exists(relPath) {
  return fs.existsSync(path.join(ROOT, relPath));
}

function walkFiles(dir, ignoreDirs = new Set([".git", "node_modules"])) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ignoreDirs.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full, ignoreDirs));
    } else {
      out.push(path.relative(ROOT, full));
    }
  }
  return out;
}

// 1. Validación estricta de data/content.json contra data/content.schema.json
function validateContentSchema() {
  if (!exists("data/content.json") || !exists("data/content.schema.json")) {
    record("1. Schema JSON (content.json)", false, "Faltan data/content.json o data/content.schema.json");
    return;
  }
  const schema = JSON.parse(read("data/content.schema.json"));
  const content = JSON.parse(read("data/content.json"));
  const sErrs = [];

  function resolveRef(ref) {
    return ref
      .replace(/^#\//, "")
      .split("/")
      .reduce((acc, k) => acc[k], schema);
  }

  function validate(val, s, loc) {
    if (!s) return;
    if (s.$ref) return validate(val, resolveRef(s.$ref), loc);
    if (s.oneOf) {
      let matched = false;
      for (const sub of s.oneOf) {
        const before = sErrs.length;
        validate(val, sub, loc);
        const added = sErrs.splice(before);
        if (added.length === 0) {
          matched = true;
          break;
        }
      }
      if (!matched) sErrs.push(`${loc}: no coincide con oneOf`);
      return;
    }
    if (s.const !== undefined) {
      if (val !== s.const) sErrs.push(`${loc}: esperaba ${JSON.stringify(s.const)}`);
      return;
    }
    if (s.enum && !s.enum.includes(val)) {
      sErrs.push(`${loc}: valor fuera de enum (${JSON.stringify(val)})`);
      return;
    }
    if (s.type) {
      const t = Array.isArray(val)
        ? "array"
        : val === null
          ? "null"
          : Number.isInteger(val)
            ? "integer"
            : typeof val;
      const ok = s.type === t || (s.type === "number" && (t === "integer" || t === "number"));
      if (!ok) {
        sErrs.push(`${loc}: tipo esperado ${s.type}, recibido ${t}`);
        return;
      }
    }
    if (typeof val === "string") {
      if (s.minLength !== undefined && val.length < s.minLength) {
        sErrs.push(`${loc}: longitud < ${s.minLength}`);
      }
      if (s.pattern && !new RegExp(s.pattern).test(val)) {
        sErrs.push(`${loc}: no cumple patrón ${s.pattern}`);
      }
    }
    if (typeof val === "number" && s.minimum !== undefined && val < s.minimum) {
      sErrs.push(`${loc}: < mínimo ${s.minimum}`);
    }
    if (Array.isArray(val)) {
      if (s.minItems !== undefined && val.length < s.minItems) {
        sErrs.push(`${loc}: menos de ${s.minItems} ítems`);
      }
      if (s.items) val.forEach((it, i) => validate(it, s.items, `${loc}[${i}]`));
    }
    if (val && typeof val === "object" && !Array.isArray(val)) {
      for (const req of s.required || []) {
        if (!(req in val)) sErrs.push(`${loc}: falta clave obligatoria "${req}"`);
      }
      if (s.additionalProperties === false && s.properties) {
        for (const k of Object.keys(val)) {
          if (!(k in s.properties)) sErrs.push(`${loc}: clave extra no permitida "${k}"`);
        }
      }
      if (s.properties) {
        for (const [k, ps] of Object.entries(s.properties)) {
          if (k in val) validate(val[k], ps, `${loc}.${k}`);
        }
      }
    }
  }

  validate(content, schema, "$");
  record("1. Schema JSON (content.json)", sErrs.length === 0, sErrs.slice(0, 5).join("; "));
}

validateContentSchema();

// Controles HTML (2 a 8)
const html = exists("index.html") ? read("index.html") : "";
const cspMatch = html.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i);
const csp = cspMatch ? cspMatch[1] : "";

// 2. CSP estricta en index.html
record(
  "2. CSP estricta en <meta> index.html",
  Boolean(csp) &&
    /script-src\s+'self'/.test(csp) &&
    !/script-src[^;]*'unsafe-inline'/i.test(csp) &&
    !/script-src[^;]*'unsafe-eval'/i.test(csp) &&
    !/style-src[^;]*'unsafe-inline'/i.test(csp) &&
    !/frame-ancestors/i.test(csp),
  csp ? "verificada" : "CSP faltante"
);

// 3. Directivas CSP endurecidas
record(
  "3. Directivas CSP endurecidas",
  /object-src\s+'none'/i.test(csp) &&
    /base-uri\s+'self'/i.test(csp) &&
    /form-action\s+'self'/i.test(csp) &&
    !/img-src[^;]*\bdata:/i.test(csp) &&
    /connect-src\s+'self'/i.test(csp),
  "object-src/base-uri/form-action/img-src/connect-src"
);

// 4. Referrer-Policy meta
record(
  "4. Referrer-Policy en index.html",
  /<meta\s+name="referrer"\s+content="strict-origin-when-cross-origin"/i.test(html)
);

// 5. Sin JS / estilos / handlers inline
const inlineHandlers = html.match(/\son[a-z]+\s*=/gi) || [];
const inlineStyles = html.match(/\sstyle="/gi) || [];
const inlineScripts =
  html.match(/<script(?![^>]*type="application\/ld\+json")(?![^>]*src=)[^>]*>/gi) || [];
record(
  "5. Sin JS/estilos/handlers inline",
  inlineHandlers.length === 0 && inlineStyles.length === 0 && inlineScripts.length === 0,
  `handlers=${inlineHandlers.length}, styles=${inlineStyles.length}, scripts=${inlineScripts.length}`
);

// 6. Enlaces target="_blank" seguros
const blanks = [...html.matchAll(/<a\b[^>]*target="_blank"[^>]*>/gi)].map((m) => m[0]);
const badBlanks = blanks.filter((tag) => !/rel="[^"]*noopener[^"]*noreferrer[^"]*"/i.test(tag));
record(
  "6. Enlaces target=\"_blank\" seguros",
  blanks.length > 0 && badBlanks.length === 0,
  badBlanks.length ? `${badBlanks.length} sin rel="noopener noreferrer"` : `${blanks.length} OK`
);

// 7. Iframes con sandbox y referrerpolicy
const iframes = [...html.matchAll(/<iframe\b[^>]*>/gi)].map((m) => m[0]);
const badIframes = iframes.filter(
  (tag) => !/\bsandbox=/i.test(tag) || !/\breferrerpolicy=/i.test(tag)
);
record(
  "7. Iframes con sandbox y referrerpolicy",
  iframes.length > 0 && badIframes.length === 0,
  badIframes.length ? `${badIframes.length} sin sandbox o referrerpolicy` : `${iframes.length} OK`
);

// 8. Límites y honeypot en formulario
const hasFormBounds =
  /id="cb-nombre"[^>]*minlength="2"[^>]*maxlength="80"/i.test(html) &&
  /id="cb-telefono"[^>]*minlength="6"[^>]*maxlength="22"/i.test(html) &&
  /id="cb-website"/i.test(html);
record("8. Límites y honeypot en formulario", hasFormBounds);

// 9. Sin sinks XSS peligrosos en código activo
const codeFiles = ["app.js", "server.mjs", "index.html"].filter(exists);
const sinkRe = /\b(?:innerHTML|outerHTML|document\.write|eval\s*\(|new\s+Function\s*\()/g;
const sinkHits = [];
for (const file of codeFiles) {
  const withoutComments = read(file)
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/.*$/gm, "")
    .replace(/<!--[\s\S]*?-->/g, "");
  const m = withoutComments.match(sinkRe);
  if (m) sinkHits.push(`${file}: ${[...new Set(m)].join(", ")}`);
}
record("9. Sin sinks XSS peligrosos", sinkHits.length === 0, sinkHits.join("; "));

// 10. Sin URLs http:// inseguras en HTML / JSON / XML
const httpHits = [];
for (const file of ["index.html", "data/content.json", "sitemap.xml"].filter(exists)) {
  const txt = read(file);
  const matches = [...txt.matchAll(/http:\/\/[^\s"'<>]+/gi)].map((m) => m[0]);
  for (const url of matches) {
    if (/^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?/i.test(url)) continue;
    if (file === "sitemap.xml" && url === "http://www.sitemaps.org/schemas/sitemap/0.9") continue;
    httpHits.push(`${file}: ${url}`);
  }
}
record("10. Sin enlaces http:// inseguros", httpHits.length === 0, httpHits.slice(0, 5).join("; "));

// Controles app.js (11 a 14)
const appJs = exists("app.js") ? read("app.js") : "";

// 11. Blindaje postMessage
const allowsNull = /origin\s*===\s*["']null["']\s*\)\s*return\s+true/i.test(appJs);
const allowsAnyHttps = /origin\.startsWith\(\s*["']https:\/\/["']\s*\)\s*\)\s*return\s+true/i.test(appJs);
const hasWildcardPost = /postMessage\([^)]*["']\*["']\s*\)/.test(appJs);
record(
  "11. postMessage blindado en app.js",
  Boolean(appJs) && !allowsNull && !allowsAnyHttps && !hasWildcardPost,
  `allowsNull=${allowsNull}, allowsAnyHttps=${allowsAnyHttps}, wildcard=${hasWildcardPost}`
);

// 12. Límites de payload en modo preview
record(
  "12. Límites de payload preview en app.js",
  /MAX_PREVIEW_PAYLOAD_BYTES\s*=\s*150000/.test(appJs) &&
    /MAX_PREVIEW_VIEWS\s*=\s*50/.test(appJs) &&
    /normalizePreviewPayload/.test(appJs)
);

// 13. Sanitización cliente en app.js
const hasParentCheck = /event\.source\s*!==\s*window\.parent/.test(appJs);
const hasOwnProp = /Object\.prototype\.hasOwnProperty\.call/.test(appJs);
const hasSafeId = /SAFE_ID_RE/.test(appJs);
const hasEmailRe = /EMAIL_SAFE_RE/.test(appJs);
const hasNonGlobalCtrl = /const\s+HAS_CTRL_CHARS_RE\s*=\s*\/\[[^\]]+\]\/;/.test(appJs);
const hasCssColorRe = /isSafeCssColor/.test(appJs);
record(
  "13. Sanitización cliente en app.js",
  hasParentCheck && hasOwnProp && hasSafeId && hasEmailRe && hasNonGlobalCtrl && hasCssColorRe,
  `parent=${hasParentCheck}, hasOwn=${hasOwnProp}, safeId=${hasSafeId}, email=${hasEmailRe}, ctrl=${hasNonGlobalCtrl}, color=${hasCssColorRe}`
);

// 14. Anti-spam y cooldown en formulario
record(
  "14. Anti-spam y cooldown en app.js",
  /CB_MIN_FILL_MS\s*=\s*2500/.test(appJs) &&
    /CB_RL_COOLDOWNS_MS/.test(appJs) &&
    /HAS_TWO_LETTERS_RE/.test(appJs) &&
    /punilla_cb_rl_v1/.test(appJs)
);

// 15. Sin secretos/tokens filtrados
const allTextFiles = walkFiles(ROOT).filter((rel) =>
  /\.(html|css|js|mjs|cjs|json|md|txt|xml|yml|yaml)$/i.test(rel)
);
const secretPatterns = [
  { name: "GitHub classic token", re: /\bghp_[A-Za-z0-9]{20,}\b/ },
  { name: "GitHub fine-grained token", re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { name: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: "OpenAI/Sk secret", re: /\bsk-[A-Za-z0-9]{20,}\b/ },
  { name: "Private key block", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
];
const secretHits = [];
for (const rel of allTextFiles) {
  if (rel === path.join("scripts", "security-audit.mjs")) continue;
  const txt = read(rel);
  for (const pat of secretPatterns) {
    if (pat.re.test(txt)) secretHits.push(`${rel}: ${pat.name}`);
  }
}
record("15. Sin secretos o tokens filtrados", secretHits.length === 0, secretHits.join("; "));

// 16. Sin vercel.json ni temporales basura
const badRootFiles = walkFiles(ROOT).filter((rel) =>
  /(?:^|[\\/])vercel\.json$|\.(?:tmp|bak|old|orig)$/i.test(rel)
);
record("16. Sin vercel.json ni archivos temporales", badRootFiles.length === 0, badRootFiles.join(", "));

// Controles server.mjs (17 a 19)
const srv = exists("server.mjs") ? read("server.mjs") : "";

// 17. server.mjs bloqueo CWE-22 y dotfiles + 127.0.0.1
record(
  "17. server.mjs CWE-22, dotfiles y loopback",
  /path\.relative/.test(srv) &&
    /startsWith\("\."\)/.test(srv) &&
    /127\.0\.0\.1/.test(srv)
);

// 18. server.mjs cabeceras HTTP y códigos negativos
record(
  "18. server.mjs hardening HTTP (405/414/400/headers)",
  /405/.test(srv) &&
    /414/.test(srv) &&
    /%2e/.test(srv) &&
    /includes\("\\\\"\)/.test(srv) &&
    /X-Content-Type-Options/.test(srv) &&
    /Cross-Origin-Resource-Policy/.test(srv) &&
    /Referrer-Policy/.test(srv) &&
    /Permissions-Policy/.test(srv)
);

// 19. server.mjs Cache-Control: no-store para content.json
record(
  "19. server.mjs Cache-Control no-store en content.json",
  /data\/content\.json/.test(srv) && /no-store/.test(srv)
);

// 20. Sin archivos huérfanos en assets/
let assetFiles = [];
if (exists("assets")) {
  const activeRefs = ["index.html", "styles.css", "app.js", "data/content.json"]
    .filter(exists)
    .map((f) => read(f))
    .join("\n");
  assetFiles = walkFiles(path.join(ROOT, "assets"));
  const orphans = assetFiles.filter((rel) => {
    const posix = rel.replace(/\\/g, "/");
    return !activeRefs.includes(posix);
  });
  record(
    "20. Sin archivos huérfanos en assets/",
    orphans.length === 0,
    orphans.length ? orphans.join(", ") : `${assetFiles.length} en uso`
  );
} else {
  record("20. Sin archivos huérfanos en assets/", false, "No existe carpeta assets/");
}

// 21. Imágenes sin metadatos EXIF/XMP/IPTC
const metaMarkers = ["Exif\0\0", "http://ns.adobe.com/xap", "Photoshop 3.0"];
const dirtyImgs = [];
for (const rel of assetFiles) {
  if (!/\.(jpe?g|png|webp)$/i.test(rel)) continue;
  const buf = fs.readFileSync(path.join(ROOT, rel));
  const latin = buf.toString("latin1");
  for (const mk of metaMarkers) {
    if (latin.includes(mk)) {
      dirtyImgs.push(`${rel} (${mk.replace(/\0/g, "\\0")})`);
      break;
    }
  }
}
record(
  "21. Imágenes limpias sin EXIF/XMP/IPTC",
  assetFiles.length > 0 && dirtyImgs.length === 0,
  dirtyImgs.length ? dirtyImgs.join(", ") : `${assetFiles.length} limpias`
);

// 22. SEO files (sitemap.xml y robots.txt)
const hasRobots = exists("robots.txt") && /Sitemap:\s*https:\/\//i.test(read("robots.txt"));
const hasSitemap = exists("sitemap.xml") && /<loc>https:\/\//i.test(read("sitemap.xml"));
record("22. SEO files (sitemap.xml y robots.txt)", hasRobots && hasSitemap);

// 23. Regla de aislamiento de prestadores (sin teléfonos/emails/apps de Boulevard, CAP, EMI)
const partnerData = [read("index.html"), exists("data/content.json") ? read("data/content.json") : ""].join("\n");
const forbiddenPartnerContacts = [
  /boulevardsepelios\.com/i,
  /emiemergencias|emi-salud|grupoemi/i,
  /centromedico.*cap|capcordoba|consultorioscap/i,
  /https?:\/\/[^\s"'<>]*(?:boulevard|cap|emi)[^\s"'<>]*/i,
  /mailto:[^\s"'<>]*(?:boulevard|cap|emi)[^\s"'<>]*/i,
  /0810-?333-?364|422-?4444|426-?2222/i,
];
const partnerViolations = forbiddenPartnerContacts.filter((re) => re.test(partnerData));
record(
  "23. Aislamiento de prestadores (Boulevard/CAP/EMI)",
  partnerViolations.length === 0,
  partnerViolations.length ? `${partnerViolations.length} coincidencias prohibidas` : "sin contactos directos"
);

console.log("=== AUDITORÍA DE SEGURIDAD — PUNILLA SERVICIOS SOCIALES ===");
for (const c of checks) {
  const tag = c.ok ? "PASS" : "FAIL";
  console.log(`[${tag}] ${c.name}${c.detail ? ` — ${c.detail}` : ""}`);
}
console.log(`\nTotal: ${checks.length} controles · ${errors.length} fallos`);
if (errors.length > 0) {
  process.exit(1);
}
