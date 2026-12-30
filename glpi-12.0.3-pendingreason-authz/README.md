# GLPI 12.0.3 — Missing Object and Entity Read Authorization in `ajax/pendingreason.php` (CWE-862 / CWE-200)

## Summary
In GLPI `12.0.3`, `ajax/pendingreason.php` checks only that the active interface is `central` before loading a `PendingReason` record via `PendingReason::getById()` and returning its `followup_frequency` and `followups_before_resolution` fields. Because `Session::haveRight('pendingreason', READ)` and object/entity visibility checks (`canViewItem()` / `can($id, READ)`) are missing, any authenticated `central` user—even with zero `pendingreason` rights and restricted active entity scope—can read `PendingReason` configurations belonging to other entities by numeric ID.

## Affected Product
- **Product:** GLPI (`glpi-project/glpi`)
- **Verified Version:** `12.0.3` (no plugins)
- **Weakness:** CWE-862 (Missing Authorization), CWE-200 (Exposure of Sensitive Information)
- **Upstream Disclosure:** Reported as a public `[Security]` issue per GLPI `SECURITY.md` Rule 2 (`https://github.com/glpi-project/glpi/issues/26960`)

## Technical Root Cause
- `ajax/pendingreason.php` (lines 46–48): Verifies only `Session::getCurrentInterface() !== "central"`.
- `ajax/pendingreason.php` (line 51): Calls `PendingReason::getById($_REQUEST['pendingreasons_id'] ?? null)`, which delegates to `CommonDBTM::getFromDB()` without checking user rights or entity restrictions.
- `ajax/pendingreason.php` (lines 56–59): Returns `followup_frequency` and `followups_before_resolution` as JSON.

## Steps to Reproduce
1. Seed `PendingReason` records in child entities (`id=1` in entity `1` with `77`/`3`, `id=2` in entity `2` with `88`/`4`; see `fixture_pendingreason.sql`).
2. Sign in as *Observer* (`normal`, active entity `0` non-recursive, `pendingreason` right = `0`) or *Technician* (`tech`, active entity `0` non-recursive).
3. Request `GET /ajax/pendingreason.php?pendingreasons_id=1` and `GET /ajax/pendingreason.php?pendingreasons_id=2`.
4. Observe HTTP `200 OK` returning `{"followup_frequency":77,"followups_before_resolution":3}` and `{"followup_frequency":88,"followups_before_resolution":4}` across entity boundaries (control `id=999` returns HTTP `400`).

## Evidence Screenshots

### 1. Login as Observer (`normal`)
![Login normal](./32-GLPI-1203-PENDINGREASON-AUTHZ-01-login-normal.png)

### 2. Cross-Entity Read of `pendingreasons_id=1` (Entity 1)
![PendingReason id 1](./32-GLPI-1203-PENDINGREASON-AUTHZ-02-pendingreason-id1-json.png)

### 3. Cross-Entity Read of `pendingreasons_id=2` (Entity 2)
![PendingReason id 2](./32-GLPI-1203-PENDINGREASON-AUTHZ-03-pendingreason-id2-json.png)

## Impact
Any `central` user without `pendingreason` read rights or entity visibility can enumerate numeric IDs to read `followup_frequency` and `followups_before_resolution` settings of `PendingReason` records in other entities.

## Remediation
Enforce `Session::haveRight('pendingreason', READ)` and object/entity visibility checks (`$pending_reason->canViewItem()` or `can($id, READ)`) in `ajax/pendingreason.php`, returning `403`/`404` for unauthorized or out-of-scope requests.

## Credit
Reported by / Credit: Yangfei Shao, Information System and Security & Countermeasures Experimental Center, Beijing Institute of Technology (`@shaofei853-rgb`)
