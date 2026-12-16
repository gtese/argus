# Deployment Heartbeat Reliability and Local/AD Account Directory

**Goal:** Prevent automatic deployment from failing while first inventory is still running, clean up failed enrollments, and resolve/store server accounts with local-versus-AD source.

## Root cause to fix

On 134 the agent enrolled, generated cert/state, and started, but the first synchronous inventory ran a cold DNF metadata refresh longer than the 30-second activation window. The deployer rolled back before the first heartbeat. Fix at source and defense-in-depth:

- Bound DNF update checks (15s command context and DNF timeout/retry options); on timeout report `update_check=unavailable`, continue other collection.
- Initial heartbeat/device presence must not wait indefinitely for optional inventory.
- Increase deployment activation wait default to 60s while retaining bounded rollback.
- If deployment fails after enrollment, revoke/delete the newly created device record so retries do not accumulate orphans. Preserve existing healthy agent state on upgrade failures.
- Add regression tests for slow inventory first heartbeat, DNF timeout, rollback cleanup, and retry producing one device.

## Account identity

- Actor contract adds `account_source`: `local`, `ad`, or `unknown`.
- Agent identity resolver checks local `/etc/passwd` first; if absent, bounded `getent passwd <uid>`. If `/etc/nsswitch.conf` password db uses `sss`/`ldap`, classify resolved non-local users as `ad`; otherwise `nss`. Fallback `uid:<uid>` remains `unknown`.
- Behavior/session events use resolved username and source; no password hashes or directory secrets collected.
- Server persists per-device account directory in PostgreSQL/memory: device_id, uid, username, account_source, first_seen, last_seen. Upsert from signed batches.
- Admin APIs list/filter accounts by device/source/search. UI shows local/AD/unknown account classification in a compact security directory and asset detail counts.
- Existing `uid:...` historical events remain unchanged; future events and account directory resolve to `linyiyao`/`ad`.

## Acceptance

Re-deploy 134 using saved credentials. Confirm agent reaches stable heartbeat well inside activation window, only one active device is created for 134, and platform account directory classifies uid 1423602104 as AD user `linyiyao` while root/local accounts are `local`.
