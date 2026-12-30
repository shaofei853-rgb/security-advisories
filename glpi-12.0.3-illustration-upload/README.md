# GLPI 12.0.3 — Missing Authorization in `/UI/Illustration/Upload` (CWE-862)

## Summary
In GLPI `12.0.3`, `POST /UI/Illustration/Upload` (`src/Glpi/Controller/UI/Illustration/UploadController.php`) omits an explicit management or configuration permission check and defaults to `CENTRAL_ACCESS`. Combined with `/ajax/fileupload.php` (accessible to authenticated users), any read-only standard-interface (`central`) user such as *Observer* (`config` right = `0`) can persist arbitrary image files into the global custom illustration storage (`GLPI_PICTURE_DIR/illustrations`) and serve them via `/UI/Illustration/CustomIllustration/<id>`.

## Affected Product
- **Product:** GLPI (`glpi-project/glpi`)
- **Verified Version:** `12.0.3` (default configuration, no plugins)
- **Weakness:** CWE-862 (Missing Authorization)
- **Upstream Disclosure:** Reported as a public `[Security]` issue per GLPI `SECURITY.md` Rule 2 (`(https://github.com/glpi-project/glpi/issues/26959)`)

## Technical Root Cause
- `src/Glpi/Controller/UI/Illustration/UploadController.php` (lines 54–78): The route handler does not declare `#[SecurityStrategy]` (falling back to `CENTRAL_ACCESS`) and does not check `Session::haveRight('config', UPDATE)` or any dedicated management right.
- `src/Glpi/UI/IllustrationManager.php` (lines 258–268): `saveCustomIllustration()` moves the validated temporary file from `GLPI_TMP_DIR` into `GLPI_PICTURE_DIR/illustrations/<uniqid>.<ext>`.

## Steps to Reproduce
1. Sign in as *Observer* (`normal`, `central` interface, `config` right = `0`).
2. Upload a PNG image via `POST /ajax/fileupload.php` (`name=_custom_icon`, `showfilesize=false`, `_custom_icon[]`).
3. Submit `POST /UI/Illustration/Upload` with `filename=<tmp_name>` and `X-Requested-With: XMLHttpRequest`.
4. Observe HTTP `200 OK` with `{"file":"<uniqid>.png"}`.
5. Retrieve `GET /UI/Illustration/CustomIllustration/<uniqid>.png` and observe HTTP `200 OK` (`image/png`).

**Controls:**
- *Self-Service* (`post-only`) calling `POST /UI/Illustration/Upload` receives `403 Forbidden`.
- Unauthenticated requests are blocked by the firewall.

## Evidence Screenshots

### 1. Login as Observer (`normal`)
![Login normal](./31-GLPI-1203-ILLUSTRATION-UPLOAD-AUTHZ-01-login-normal.png)

### 2. Observer Central Interface (`config` right = `0`)
![Observer central](./31-GLPI-1203-ILLUSTRATION-UPLOAD-AUTHZ-02-observer-central.png)

### 3. `/ajax/fileupload.php` & `/UI/Illustration/Upload` HTTP 200 Responses
![Upload responses](./31-GLPI-1203-ILLUSTRATION-UPLOAD-AUTHZ-03-upload-responses.png)

### 4. Persisted Custom Illustration Served via `/UI/Illustration/CustomIllustration/<id>`
![Custom illustration served](./31-GLPI-1203-ILLUSTRATION-UPLOAD-AUTHZ-04-custom-illustration-served.png)

## Impact
Read-only `central` users without configuration or administrative rights can persist arbitrary images into the global custom illustration directory, causing shared-asset pollution and storage abuse.

## Remediation
Enforce a function-level authorization check (e.g., `Session::haveRight('config', UPDATE)` or a dedicated illustration management right) in `UploadController` and return `403 Forbidden` for unauthorized users.

## Credit
Reported by / Credit: Yangfei Shao, Information System and Security & Countermeasures Experimental Center, Beijing Institute of Technology (`@shaofei853-rgb`)
