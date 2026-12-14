# Discoverykastle — Roadmap

Last updated: 2026-12-14

## Currently open PR

- PR #63: chore(deps): bump react-router from 7.18.2 to 7.18.7 in /ui — waiting for merge
  - Security-related: yes
  - Dependabot PR: addresses alerts #55, #54, #53, #52
  - Branch: dependabot/npm_and_yarn/ui/npm_and_yarn-d453557882
  - CI status: clean (no conflicts)
  - Notes: Dependabot PR. Fixes HIGH CVE-2026-139998 (ReDoS) and 3 MEDIUM advisories.
    No review comments. Waiting for merge.

## Open Dependabot alerts

- [HIGH] Alert #55 — react-router — CVE-2026-139998 / GHSA-x8j4-g9rr-8j87 — ReDoS in matchPath/matchRoutes — patched: 7.18.3 — [IN PROGRESS via PR #63]
- [MEDIUM] Alert #54 — react-router — CVE-2026-139997 / GHSA-7m2v-44vx-v55w — Open redirect via tab character — patched: 7.18.3 — [IN PROGRESS via PR #63]
- [MEDIUM] Alert #53 — react-router — CVE-2026-139999 / GHSA-8wpx-2pj4-ggvx — Cross-scheme CSRF bypass — patched: 7.18.3 — [IN PROGRESS via PR #63]
- [MEDIUM] Alert #52 — react-router — CVE-2026-139994 / GHSA-mjj8-rxh9-q8f5 — XSS via meta refresh attributes — patched: 7.18.4 — [IN PROGRESS via PR #63]

Note: Dependabot API access restored as of 2026-12-14 (previous 403 errors resolved).
All 4 open alerts are for the same package (react-router) and are resolved by upgrading to 7.18.7.
PR #63 from Dependabot handles all of them.

## Recently merged

- PR #62: docs(roadmap): sync state 2026-11-20 — merged (roadmap-only commit)
- PR #61: docs(roadmap): sync state 2026-11-06 — no open PRs, Dependabot 403 persists — merged 2026-11-06
- PR #60: fix(deps): update certifi to address GHSA-6q48-6c7w-9gw2 — merged 2026-10-24
- PR #59: chore(deps-dev): bump vite from 8.2.0 to 8.3.4 — merged 2026-10-23
- PR #58: chore(deps): bump aiohttp from 3.14.3 to 3.14.4 — merged 2026-10-20
- PR #57: feat(ui)+fix(deps): device detail panel + bump mako/multidict/urllib3 — merged 2026-10-15
- PR #56: chore(deps): bump the uv group across 1 directory with 2 updates — merged 2026-10-15
- PR #52: chore(deps): bump pyjwt from 2.13.0 to 2.15.0 (security fix) — merged 2026-10-12
- PR #51: feat(tls): track cert expires_at on agent registration and renewal — merged 2026-10-01
- PR #50: feat: NVD monitor — server-side CVE poller with alert pipeline — merged 2026-09-30

## Todo — prioritized

1. [SECURITY][HIGH] Alert #55 — react-router CVE-2026-139998 (ReDoS) — IN PROGRESS via PR #63
2. [SECURITY][MEDIUM] Alert #54 — react-router CVE-2026-139997 (open redirect) — IN PROGRESS via PR #63
3. [SECURITY][MEDIUM] Alert #53 — react-router CVE-2026-139999 (CSRF) — IN PROGRESS via PR #63
4. [SECURITY][MEDIUM] Alert #52 — react-router CVE-2026-139994 (XSS) — IN PROGRESS via PR #63
5. [MEDIUM] Topology improvements — edge labels (port/service), drag-and-drop layout persistence
6. [LOW] Alembic auto-generation — `alembic revision --autogenerate` guidance in CONTRIBUTING.md
7. [LOW] Enroll in Anthropic OSS Scanner — add `projects/discoverykastle/` once project reaches beta

## Done

- fix(deps): certifi 2026.6.17→2026.10.23 (GHSA-6q48-6c7w-9gw2) — PR #60
- feat(ui): device detail panel (interfaces/routes/VLANs/SNMP/config tabs) — PR #57
- fix(deps): mako 1.3.12→1.4.3, multidict 6.7.1→6.9.1, urllib3 2.7.0→2.8.0 (8 advisories) — PR #57
- fix(deps): pyjwt 2.13.0 → 2.15.0 (14 PYSEC advisories) — PR #52
- feat(tls): track cert expires_at on agent registration and renewal — PR #51
- feat: NVD monitor — server-side CVE poller with alert pipeline — PR #50
- feat: complete tenant isolation for all inventory endpoints — PR #49
- feat(db): replace create_all() with alembic upgrade head at startup — PR #46
- fix(deps): nanoid 3.3.18 (Dependabot alert #18, GHSA-2v37-7h3g-55p8) — PR #46
- feat(tls): mTLS cert rotation — renew endpoint + agent auto-renewal, 20 tests — PR #45
- feat(ui): Hosts page team assignment picker — PR #44
- feat(agent): SNMP collector — v1/v2c/v3, OID mappings, vendor/model detection, 30 tests — PR #43
- fix(data): dispatch on_vulnerability_found for new high/critical CVEs (3 new tests) — PR #42
- feat(ui): Teams page — list/create/delete + member management (PR #41)
- feat(ui): Networks page — CIDR table + Auth Requests tab (approve/deny)
- feat(ui): Topology page — SVG canvas graph of host connections
- feat(agent): CVE scan — Grype + NVD API fallback, dpkg/rpm/pip/Windows packages
- feat(modules): LDAP/AD enrichment — OU path, group memberships, last logon, account status
- feat(agent): nmap network scanner — XML parsing, OS detection, service versions
- Windows WMI collector + 14 CIS Level-1 hardening checks (32 tests) — PR #31
- Windows installer: install.ps1, uninstall.ps1, service.py (pywin32)
- Team assignment API: PATCH hosts/{id}/team + networks/{id}/team — PR #30
- Team-scoped data isolation (migration 0005) — PR #29
- fix(deps): browserslist 4.28.8, python-jose → PyJWT, aiohttp 3.14.3 — PR #35, #39
- Vuln UI: CVE drill-down + team-scoped stats — PR #34, #33
- Multitenancy: Teams + memberships, CRUD API — PR #24
- Integration tests, credential vault, rate limiting, docs gen, agent auto-deploy — PR #23, #19
- RBAC, audit log, dkctl CLI, Docker agent — PR #16, #15
- Full test suite + CI — PR #14
- All server foundation, modules, agent, SPA pages
