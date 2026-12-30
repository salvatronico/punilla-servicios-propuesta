# Punilla Servicios Sociales — Web App Móvil Guiada

Propuesta de web app móvil guiada para **Punilla Servicios Sociales** (`El Junco Servicios Sociales S.A.`), diseñada con dirección visual **Editorial Suizo / Bento Punilla** (índigo `#282A5E`, naranja bermellón `#D14517`, piedra `#F2F3F7`, bandeja hielo-índigo `#E2E7F4` y dock unificado carbón `#14151E`).

## Características principales

- **Mobile-first para adultos mayores:** tipografía legible (`Bricolage Grotesque` + `DM Sans`), contraste WCAG AA+, targets táctiles amplios (`≥ 48–68 px`), `safe-area-inset` y cero desbordes horizontales.
- **Arquitectura diferenciada:** grilla Bento de 2 columnas para accesos principales (`Sepelios e Inhumación` y `Afiliarme`), bandeja agrupada para gestiones (`Pagar mi cuota`, `Salud`, `Seguros`, `Contacto y Consultas`) y dock inferior cápsula unificada.
- **Dock adaptativo de Promociones:** al ingresar a `Afiliarme`, la barra inferior muta en un botón ancho completo **Promociones** que abre la ventana flotante con fondo desenfocado.
- **Planes diferenciados:** Individual, Grupal (sin vínculo familiar directo) y Familiar.
- **Prestadores discretos no clickeables:** Boulevard, CAP, EMI y aseguradoras (El Norte, Previnca, Beneficio S.A., SSN) sin publicar teléfonos ni apps externas propias.
- **Compatible 100% con `gestor-web-app`:** contrato `data/content.json` + `data/content.schema.json` `v1.1.0` (`site.id: "punilla"`) y modo vista previa en vivo (`?preview=1`).
- **SEO local:** Córdoba Capital, Villa Carlos Paz, Valle de Punilla y Alta Gracia (`JSON-LD` `LocalBusiness` + `FAQPage`, `sitemap.xml`, `robots.txt`).
- **Hardening de ciberseguridad:** CSP estricta en `<meta>` y cabeceras HTTP, cero sinks XSS, sanitización estricta, `postMessage` blindado, formulario anti-spam y auditoría automatizada de **23 controles**.

## Desarrollo y verificación local

```bash
# Auditoría de seguridad (23 controles)
node scripts/security-audit.mjs

# Servidor local endurecido (http://127.0.0.1:4174)
node server.mjs
```

## Estructura del proyecto

- `index.html` — HTML estático sincronizado para SEO y fallback sin JS.
- `styles.css` — Sistema de diseño **Editorial Suizo / Bento Punilla**.
- `app.js` — Motor dinámico de hidratación, navegación, promociones, formulario regulado y `?preview=1`.
- `data/content.schema.json` — Esquema estándar `v1.1.0`.
- `data/content.json` — Fuente única de datos editables de Punilla.
- `assets/` — Logo oficial, fotografía editorial, oficina y logos de respaldo.
- `server.mjs` — Servidor local endurecido (solo `GET`/`HEAD`, protección CWE-22, dotfiles y cabeceras).
- `scripts/security-audit.mjs` — Suite automatizada de 23 controles.
- `sitemap.xml` / `robots.txt` — Archivos SEO.
