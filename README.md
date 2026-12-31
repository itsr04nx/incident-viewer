# Incident Viewer (Wave 2 template)

React+Vite+TypeScript frontend, Python `app.py` API unchanged
(`/health`, `/api/me|people|incidents|alerts|avatar`, POST incidents/addendum).
Markup fragments in `src/fragments/` and `src/styles.css` are verbatim from
legacy `static/index.html`; behaviour in `src/legacy.ts` is the legacy inline
script moved unchanged (window assignments for inline handlers). Rendered
DOM/look identical; content tests pin extracted text + DOM ids vs legacy.

Template for jobs/db-explorer/repo-explorer: keep Python API, Vite SPA in
`dist/`, `app.py` serves `dist/` when present and falls back to
`static/index.html`, Actions CI lint/typecheck/test/build/secret scan,
pull-based deploy (build on host or CI artifact), rollback = remove `dist/`
or revert commit + restart `homelab-incident-viewer`.

Dev: `npm run dev` (proxies /api to 127.0.0.1:17176). Build: `npm run build`.
