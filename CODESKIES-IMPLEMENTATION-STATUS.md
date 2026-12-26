# Codeskies implementation status

Programme: "Professional cloud deployment platform upgrade" (brief received 2026-12-25).
App: Flask app in `kova/` (backend `kova/kova/*.py`, SPA in `kova/kova/static/js/app.js`, SQLite, job queue in `kova/kova/jobs.py`).
Everything below is **local only, uncommitted, not deployed** to codeskys.com unless stated otherwise.

Legend: [x] done and tested · [~] exists before this programme / partial · [ ] pending

## Session log

### Session 1 — 2026-12-25
- Project Settings: removed **Git & auto-deploy**, **Outgoing webhooks**, **People & access**, **Live application** cards (UI + their JS functions).
- Build & development card: Save now stores settings only (it never did deploy, now covered by a test); admin-only deployment lifetime moved here; hint that env vars live in the Environment tab.
- New **Build, deploy & restart** card with explicit buttons: Build & deploy (`POST /api/projects/<slug>/deploy`), Restart (`POST /api/projects/<slug>/app/restart`), Rollback (new endpoint).
- New endpoint `POST /api/projects/<slug>/rollback` (optional `deployment_id`): redeploys the newest earlier successful production deployment's commit / uploaded archive as a new deployment (same pause, plan, rate-limit and queue checks); audit `deploy.rollback`; allowed for `deploy`-scoped API tokens.
- Tests: `tests/test_platform.py` +2 (`test_project_rollback_redeploys_previous_success`, `test_saving_build_settings_does_not_deploy`) — 23/23 pass. Full suite: see "Tests" below.
- Not browser-tested yet this session.

### Session 2 — 2026-12-25
- Finding: the session-1 UI changes were already in the code and being served; the local server (no reloader) had been started before the backend edits, so it was restarted (STOP/START-CODESKYS.bat). DB backup before schema 34: `kova/instance-local/kova.db.pre-schema34.bak`. codeskys.com (production) is NOT updated.
- **API access card** (new, Settings): base URL, project tokens (create with name/scope/expiry, list with last used + request count, revoke), per-project endpoint table with required scope, OpenAPI link, cURL/Python/JavaScript examples. AI card renamed "AI assistance".
- Backend: migration **34** (`api_tokens.project_id`, `api_tokens.request_count`); `GET/POST /api/projects/<slug>/api-tokens`, `DELETE /api/projects/<slug>/api-tokens/<id>` (developer role); bearer auth limits project tokens to `/api/projects/<own slug>/…` and `/api/deployments/<own id>/…`; no token can manage tokens; every authenticated call increments `request_count`. Personal `/api/tokens` lists personal tokens only.
- Tests: `test_project_api_token_reaches_only_its_project`. Browser-verified headless (Chrome/Playwright) on local server: 13 cards render, create→use (200)→other path (403)→revoke→401, no console errors.
- Removed leftover orphan comments of the deleted cards in app.js.

### Session 3 — 2026-12-25 (brief: "student project configuration rework")
- Settings (student view) now: Project name, Description, Build & development, Databases, Storage, Persistent volumes, Functions, API access, AI assistance, Danger zone. **Removed for students:** the Build / Deploy / Restart / Rollback card (deleted; deploys go through the Deployments tab; `/rollback` endpoint stays), Monitoring card and Codeskys authorization card (still shown to administrators only).
- Build & development: added **Runtime version** (Node.js 18/20/22 select for Node frameworks; Python note; Dockerfile note) and **inline environment variables** (list/add/edit/delete, same encrypted store as Environment tab). Save = PATCH only. `PATCH` now refuses unsupported Node versions (400) instead of failing at build; `/api/frameworks` returns `node_versions`.
- **Databases root cause:** "not available on this server yet" = no `KOVA_DBSERVICE_*_ADMIN_URL` configured (the code was complete). Fix: local shared PostgreSQL 16 + pgvector container `codeskys-local-postgres` (volume `codeskys-local-pg`, `127.0.0.1:55432`), admin URL in `kova/instance-local/dbservice.env` (generated password, git-ignored), loaded by `START-CODESKYS.bat`, apps reach it as `host.docker.internal:55432`. Docker Desktop must be running.
- Verified live (headless Chrome, test student): engines postgresql + pgvector available (others honestly unavailable); create -> connection URL + `DATABASE_URL` env var; connect from host and **from a container** (read back a row); tenant `CREATE DATABASE` refused (InsufficientPrivilege); usage; delete removes DB and its env var. No console errors.
- Tests: `test_runtime_version_is_checked_on_save`; platform/dbservice/cli/sdks 43 pass, 5 skipped.

### Session 4 — 2026-12-25 ("fix 'not available on the server yet'")
- Root causes (every message is a server-config gate, not missing routes): Databases = no `KOVA_DBSERVICE_*_ADMIN_URL` (fixed session 3); Volumes = `KOVA_VOLUMES` unset **and a real data-loss bug**; Storage = no Garage admin URL/token/S3 endpoint (`objectstore.available`); Functions = no runner URL/token (`functions.available`).
- **Volumes bug 1:** LocalDocker ran each deployment under its own compose project, so `csv-<slug>-<name>` became `<compose project>_csv-…` (a new empty volume per app) and `delete_app` (`down -v`) destroyed it. Fix: `_write_compose` creates the exact-named volume (`docker volume create --label codeskys.volume=1`) and declares it `external`.
- **Volumes bug 2:** generated images run as uid 10001 / node, and a new volume is root-owned, so apps could not write. Fix: `dockerfiles.generate(mounts=…)` creates the mount folders owned by the app user before `USER` (Docker copies the owner into an empty named volume); engine passes the project's active mount paths. Own-Dockerfile projects must create/own the folder themselves.
- **Volumes lifecycle locally:** `localdocker.sync_volumes` (in the existing collector thread, about every 60 s) measures usage and removes deleted volumes once no container uses them; `volumes.agent_plan` / `apply_report` extracted so the HTTP agent routes and the local sync share one code path. `START-CODESKYS.bat` sets `KOVA_VOLUMES=1`.
- **Live test PASS** (`vol_e2e.py`, test student temporarily on pro, then restored to hobby): Flask ZIP upload; create volume `data` at `/data`; redeploy; app (user `app`) writes a file; Codeskys restart → file still there (same container); redeploy v3 → file there in a new container; usage measured (8192 bytes); delete → Docker volume removed; test projects deleted.
- Databases card text now lists only engines the server actually offers.
- Tests: new `test_project_volumes_keep_their_name_and_survive_down`, `test_volume_mount_paths_belong_to_the_app_user`; dockerfiles/volumes/localdocker/coolify/multiservice 116 pass. Full suite after session 3: 1151 pass, 1 fail (`test_entrypoint::test_server_commands`, already failing on committed code: buildpolicy.py/dockerfiles.py were unmodified then).
- Environment notes: local Docker has ~3.9 GB; running containers reserve most of it, so new builds can be refused for memory (two old e2e containers were stopped for the test and started again). Local admin password is no longer the setup default.

### Session 5 — 2026-12-25 — Functions working end to end (local)
**Root cause of "Functions are not available on this server yet":** the backend (`kova/functions.py`), the UI (Settings → Functions card, Functions page) and the isolated runner (`infra/functions/runner.py`) already existed; the runner was never started locally and the website had no `KOVA_FUNCTIONS_RUNNER_URL` / `_TOKEN`.

**Infrastructure added (local)**
- `kova/instance-local/functions.env` (git-ignored): runner URL `http://127.0.0.1:8790` + generated 64-hex token.
- `tools/local_ctl.ps1 runner`: starts the runner hidden, bound to 127.0.0.1 only, with a **cleared environment** (Windows/Docker essentials + its token; none of the website's SMTP, database-admin or encryption secrets); log `instance-local/functions-runner.log`; `stop` also stops it. `START-CODESKYS.bat` loads functions.env and starts it.
- Requires Docker Desktop running; first start pulls `python:3.12-alpine` and `node:20-alpine`.

**Code changes**
- `kova/functions.py`: HTTP events get `json` (parsed body when Content-Type is application/json; `body` keeps raw text); function list gets `last_run`; monthly usage read from the new counter.
- `kova/db.py` migration **35**: `function_usage` (owner, month, count) kept by SQLite triggers (+1 per invocation, -1 on cancel), backfilled. **Fixes a quota bypass**: invocation rows cascade with their function/project, so deleting a function used to reset the student's monthly allowance.
- `kova/static/js/app.js`: last run, HTTP methods next to the URL, honest editor hint (event fields, `{statusCode, headers, body}`, standard library only, no network).
- Tests: `test_monthly_quota_is_enforced_with_a_clear_message` (delete + re-create keeps the count), `test_http_trigger_is_sandboxed` (json field).

**Backend routes (pre-existing, now live):** `GET/POST /api/projects/<slug>/functions`, `GET/PATCH/DELETE …/functions/<id>`, `POST …/<id>/versions` (deploy new code), `POST …/<id>/rollback`, `PUT/DELETE …/<id>/secrets[/<key>]`, `POST …/<id>/invoke` (sync or background), `GET …/<id>/invocations[/<inv>]`, `POST …/invocations/<inv>/replay`, `POST …/<id>/webhook`, public `GET|POST|PUT|PATCH|DELETE /fn/<slug>/<name>[/path]`, `POST /api/hooks/fn/<hook>` (HMAC).

**Runtimes verified live:** Python 3.12 (full 12-step test) and Node.js 20 (created in the dashboard UI, HTTP 200 `{"n": 42}`, dashboard Run result shown). Standard library only: no dependency installation (functions have no network). Not offered: other runtimes.

**Security (verified):** one container per invocation, `--network none` (connect refused), read-only root, `/tmp` noexec 16 MB, `--cap-drop ALL`, no-new-privileges, uid 65534, pids 64, memory = swap, 0.5 CPU, wall-clock kill; no Docker socket; no platform env vars inside; secrets encrypted at rest and masked in logs (`********`); HTTP answers sandboxed (CSP `sandbox`, no Set-Cookie/Location); dashboard API needs sign-in and project role; plan caps (hobby 10 s / 128 MB / 2 functions / 5000 runs a month).

**Tests and results**
- Live 12-step test as local test student (`fn_e2e.py`): **20/20 PASS** — create, code persisted, secret, HTTP 201 with computed JSON, sandbox headers, intentional error → HTTP 500 + traceback recorded, logs captured, secret masked, v2 deployed and answering, infinite loop → 504 timeout, 400 MB allocation → 502 OOM, 600 s / 8 GB refused (422), other project's functions 404 (list, invoke, create), anonymous 401, in-container probe (uid 65534, network blocked, read-only, no socket, no platform env), delete → API 404, URL 404, no containers left.
- Dashboard UI test (`fn_ui.py`, headless Chrome): create Node function, run from the dashboard (Run #17 ok, result shown), delete; no console errors; Databases and Volumes still available.
- `tests/test_functions.py` 25 pass incl. `RealRunner` (real Docker isolation); changed-area files: 168 pass, 5 skipped.

**Remaining limitations**
- No outbound network from functions (cannot call external APIs or the project's database); needs an egress allow-list proxy.
- No package installs (standard library only); single-file code with `handler` as the entry point (no separate entry-file setting).
- Cold start ~2–6 s on this machine (a container per call, no warm pool).
- Isolation boundary is Docker namespaces + default seccomp; gVisor (`CODESKYS_FN_RUNTIME=runsc`) not installed.
- Production (codeskys.com) not updated; it needs the runner installed per `infra/functions/README.md` (owner approval).

### Session 6 — 2026-12-25 — Storage (Garage, S3-compatible) working end to end (local)
**Root cause of "Object storage is not available on this server yet":** `kova/objectstore.py` (per-bucket Garage keys, quotas, signed URLs, lifecycle) and `infra/storage` (compose, config, layout) existed, but no Garage server ran locally and the website had no `KOVA_STORAGE_*` settings.

**Infrastructure configured (local)**
- Garage v1.0.1 via the existing `kova/infra/storage/docker-compose.yml` (container `codeskys-garage`, `restart: unless-stopped`, data in volumes `codeskys-storage_garage-meta` / `garage-data`, 256 MB, no capabilities). Ports on **127.0.0.1 only**: 3900 (S3), 3903 (admin). Single node, 10 GB layout (`init_layout.py`).
- `kova/infra/storage/storage.env` + `garage.toml` (git-ignored): admin token, rpc secret.
- `kova/instance-local/storage.env` (git-ignored), loaded by `START-CODESKYS.bat` (which also `docker start`s Garage): admin URL/token, website endpoint `127.0.0.1:3900`, app endpoint `host.docker.internal:3900`, 100 MB per-file upload limit.

**Backend APIs (new this session, `kova/objectstore.py`)**
- `POST /api/projects/<slug>/storage/<id>/objects?key=` — upload: raw body **streamed** to Garage (never buffered whole; `_Sized` keeps it fixed-length), Content-Length required, per-file limit (`KOVA_STORAGE_MAX_UPLOAD_MB`, capped by the site limit), key validation (no leading `/`, empty, `.` or `..` segments, no backslash), 201 only after Garage answers 200; quota refusal → 422 "The bucket is full…".
- `GET …/objects` (flat, as before) and `GET …/objects?delimiter=/&prefix=` (one folder: files + sub-folders).
- `GET …/objects/meta?key=` — size, content type, upload date, ETag.
- `GET …/objects/download?key=` — **streamed** download as attachment, CSP `sandbox`, nosniff, no-store.
- `DELETE …/objects?key=`.
- Usage re-measured after every upload/delete; list response adds `project_bytes`, `max_upload_mb`, app `endpoint`, `providers` (Garage + Cloudflare R2 "not available").
- Garage/S3 outages → 502 "The storage server could not complete the request…" (no stack trace, no fake success).
- Existing (kept): create bucket, rotate key, usage, signed GET/PUT URLs, lifecycle rules, delete bucket.
- `kova/config.py`: `STORAGE_S3_APP_ENDPOINT`, `STORAGE_MAX_UPLOAD_MB`. Provider interface: `objectstore.providers()`; only Garage is implemented.

**Frontend (Settings → Storage card)**: provider line (Garage; R2 not available), project usage, per-file limit; per bucket: Files, Connect, Usage, Lifecycle, New key, Delete. File browser: breadcrumb folders, upload one or many files (progress), download, details, signed link, delete (browser reopens at the same folder). Connection panel: real endpoint, bucket, region, access key id; secret only in the create / new-key dialog; copyable boto3 example reading the S3_* variables (values shown as comments, secret never hard-coded).

**Credential security**: one Garage key per bucket with read+write on that bucket only (no owner, cannot create buckets or set policies); secret encrypted at rest, returned only by create/rotate, never by list/detail; S3_SECRET_ACCESS_KEY stored as an encrypted secret env var; Garage admin token only on the server (127.0.0.1:3903); bucket routes need sign-in and a project role (upload/delete: developer; delete bucket: admin).

**Tests and actual results**
- Live 13-step test as the local test student (`st_e2e.py`, Flask + boto3 app deployed through Codeskys): **22/22 PASS** — create bucket; secret absent from list; upload; visible; download identical; details (19 B, text/plain, date); 3 more files incl. folders and a 1 MiB random file (byte-identical); delete one; usage 4 files/1,048,611 B → 3 files/1,048,602 B and project total; deployed app lists, writes (dashboard reads it back) via the generated S3_* vars at `host.docker.internal:3900`; **after app restart and `docker restart codeskys-garage` all 4 files remain and content is intact**; other project's storage 404 (list and files); this bucket's key denied on another bucket; anonymous 401; rotation → old key denied, new works; delete → Garage bucket and key gone, S3_* vars removed.
- Dashboard UI test (`st_ui.py`, headless Chrome): create bucket (connection dialog, secret once), upload 2 files via file picker, delete one (browser stays), Garage stopped → clear 502 message, delete bucket; no console errors.
- `tests/test_objectstore.py` against the real local Garage: 11 pass (incl. new `test_dashboard_upload_folders_download_details_delete`, cross-student isolation, multipart, quota, signed URLs, rotation). Changed-area files: 109 pass, 5 skipped.
- Test student was temporarily on `pro` (free 24 h expired) and restored to `hobby`; two old e2e containers were stopped for memory and started again; all test projects/buckets deleted.

**Is it genuinely working?** Garage: **yes, locally**, verified as above. Cloudflare R2: **no** — not implemented; shown as "not available" (needs an administrator-entered R2 token + account id and an implementation of the same provider interface). codeskys.com: not updated.

**Remaining limitations**
- Interrupted uploads are not resumable through the dashboard (a failed upload is reported and nothing is stored); large files need an S3 client (multipart works with the bucket key).
- Folder listing shows the first 1,000 entries per folder.
- No bucket backup/snapshot (Garage has no snapshot API; copy the volumes while stopped or mirror with rclone).
- Usage figures come from Garage's counters (exact in tests).
- Unrelated: one bucket `cs-nexora-d357a0` exists for project `nexora` (owner account), created outside these tests; left untouched.

### NEXT TASK (session 7)
Databases part 2 (SQL console + table browser for managed PostgreSQL as the tenant role, backup/restore). Cloudflare (D1/R2) once an administrator provides a Cloudflare API token + account id: admin-only settings page, then R2 behind `objectstore.providers()`.

## Feature checklist

### 2. Project configuration
- [x] Keep: name, description, build & development, monitoring, API access (AI assistance & API card), danger zone
- [x] Remove from Settings UI: Git & auto-deploy, outgoing webhooks, people & access, live application
- [ ] Remove backend for those safely. **Deliberately not done yet:** deploy hooks (`webhooks.py`, `/hook/rotate`) still drive GitHub-push deploys for existing projects; `outhooks.py` and `teams.py` still back API endpoints and project roles (`my_role`). Decide with owner before deleting routes/tables.

### 3. Build & development
- [~] Framework, install/build/start command, output dir, root dir, port, branch (pre-existing fields)
- [x] Save = save only (tested)
- [x] Build & deploy / Restart / Rollback buttons wired to real endpoints
- [ ] Separate **Build only** (build image without publishing) and **Deploy built artifact** — the engine currently builds and publishes in one pipeline; needs an engine stage split
- [ ] Framework auto-detect button in the card (detection exists in `analyzer.py`/`projectscan.py`, not surfaced here)
- [ ] Env vars inline in the card (currently Environment tab)
- [~] Build logs and history (Deployments tab, pre-existing)

### 4A. Databases
- [x] PostgreSQL 16 (+pgvector) working locally on a real shared server (session 3, verified end-to-end). MySQL/MariaDB/Redis/MongoDB code exists but no local server, so shown unavailable
- [ ] SQLite, Redis-compatible as first-class resources (check `dbservice.py` coverage)
- [ ] Cloudflare D1, Workers KV, Durable Objects, Hyperdrive (need Cloudflare integration, §7)
- [ ] External DB connections, SQL console, table browser, backups/restore, usage — audit what `dbservice.py` already exposes

### 4B. Storage
- [~] S3-compatible buckets with per-bucket keys on Garage (`objectstore.py`) — pre-existing
- [ ] File manager / search / upload / download UI, signed URLs, public/private, CORS — audit existing endpoints
- [ ] Cloudflare R2 backend

### 4C. Persistent volumes
- [~] Docker named volumes survive redeploys (`volumes.py`, `composegen.with_volumes`) — pre-existing
- [ ] Attach/detach, capacity limits, usage, backup/restore, expansion — audit

### 4D. Functions
- [~] Serverless functions with versions, rollback, secrets, runner (`functions.py`, `infra/functions/runner.py`) — pre-existing
- [~] Python jobs (`pyjobs.py`), scheduled jobs — partial
- [ ] HTTP-triggered functions, queue-based execution, retries policy UI — audit

### 5. Monitoring
- [~] Uptime probes, container metrics from host collector, request counts (`monitor.py`, `sysmetrics.py`) — pre-existing, real measurements only
- [ ] Per-project error rates, DB health, storage usage in one view — audit

### 6. API management
- [~] Personal API tokens with scopes full/deploy/read + expiry (`account.py`), OpenAPI 3.1 generated from route table (`apidocs.py`), `/api/v1` aliases — pre-existing
- [x] Project-scoped tokens, usage tracking (request count, last used), Python/JS/cURL examples, endpoint table (session 2)
- [ ] Per-key rate limits, Swagger UI page

### 7. Cloudflare integration
- [ ] Not started. No Cloudflare code exists. **Needs:** a Cloudflare API token (scopes: Workers, Pages, D1, R2, KV, DNS, Queues, Hyperdrive as required) + account id, stored server-side via `crypto.py`. Plan: `kova/cloudflare.py` client, `cf_resources` table, discovery + Sync Now + worker-scheduled sync with deletion detection and `last_synced_at`.

### 8. Platform features
- [~] Dockerfile deploy, ZIP upload, CLI (`kova/cli/codeskys.py`), preview/production targets, custom domains + HTTPS (Traefik/Coolify), env vars, rollback, health checks — pre-existing, verify each
- [ ] Docker image deployment, private networking, resource limits UI — audit

### 10. Security
- [~] Tenant isolation via `_load_project`, CSRF, audit log, encrypted secrets, `security.for_student()` — pre-existing

## Architecture decisions
- Rollback = new deployment of an old version (not repointing), so free-plan expiry, pause and queue rules stay enforced and history is never rewritten. Static instant promote (`/api/deployments/<id>/promote`) is unchanged.
- Lifecycle actions are separate HTTP calls; `PATCH /api/projects/<slug>` never queues work.

## Modified files (this programme)
- `kova/kova/projects.py` — `rollback` endpoint
- `kova/kova/account.py` — `/rollback` in `DEPLOY_WRITE`
- `kova/kova/static/js/app.js` — settings cards
- `kova/tests/test_platform.py` — 2 tests
- `CODESKIES-IMPLEMENTATION-STATUS.md` — this file

## Required credentials / infrastructure
- Cloudflare API token + account id (for §4A D1/KV/DO/Hyperdrive, §4B R2, §7)
- Docker running locally for functions/volumes/build verification

## Tests
- Session 1: `pytest tests/test_platform.py` 23 passed. Full suite (session 1): 1133 passed, 43 skipped, 1 deselected (17m46s)
- Known pre-existing failure (excluded): `tests/test_entrypoint.py::RequiredFiles::test_server_commands`

## Next task (session 2)
1. Browser-check the Settings page (cards render, Build & deploy / Rollback flows).
2. Audit `dbservice.py`, `objectstore.py`, `volumes.py` endpoints against §4A–4C and update the checklist with exact gaps.
3. Start `kova/cloudflare.py` (token verify + resource discovery for D1/R2/KV/Workers, read-only sync) once the owner supplies a token.
