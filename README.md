# AD Control Paths v2

ADCP is a local Active Directory snapshot review tool inspired by [ANSSI AD Control Paths](https://github.com/ANSSI-FR/AD-control-paths). It uses SQLite and NetworkX, with a React interface and a Python CLI. Graphs show modeled relationships. They cannot establish effective Windows access.

![Graph view of the synthetic CORP.LOCAL demo snapshot, showing shortest control paths to Tier 0 with recommended fixes](docs/screenshot.png)

## Enterprise sign-in

The [enterprise deployment guide](deploy/enterprise.md) covers OpenID Connect, individual roles, mandatory MFA evidence, sign-out and private JSON Lines audit logs. This opt-in mode requires the enterprise extra, a trusted HTTPS gateway and an approved identity provider. The local setup below uses shared credentials.

## Local setup

Use the source checkout with Python 3.11 or newer, uv, Node.js and pnpm. Run these commands from the repository root in Bash. Use a fresh private data directory for the first run.

```bash
umask 077
uv sync --frozen --extra dev --extra ldap
(cd web && pnpm install --frozen-lockfile && pnpm build)
mkdir -p "$HOME/.local/share/adcp"
(
  read -r -s -p 'ADCP admin password: ' ADCP_ADMIN_PASSWORD
  printf '\n'
  export ADCP_ADMIN_PASSWORD
  uv run --no-sync adcp serve --db "$HOME/.local/share/adcp/local.db" --no-sample
)
```

Open [the local app](http://127.0.0.1:8000) and sign in as `admin` with the password you entered. Use a random, unique application password with at least 24 printable ASCII characters, excluding surrounding spaces. Keep directory credentials separate. The shell prompt avoids storing the password in your command history. Stop the server with Ctrl+C. A new database starts empty. Use the sample button to explore synthetic data.

Local mode uses HTTP Basic authentication for the UI, API and assets. Set at least one of these variables through a protected process environment before startup. Restart the service to rotate credentials. Browsers may cache credentials until you close the session.

| Variable | Username | Permissions |
| --- | --- | --- |
| `ADCP_ADMIN_PASSWORD` | `admin` | Read, export, edit, import, delete, simulate and generate review artifacts |
| `ADCP_READER_PASSWORD` | `reader` | Read all snapshots, download data exports, run analyses and preview simulations |

Choose distinct passwords if enabling both roles. The CLI and direct database access rely on operating system permissions. A reader can see sensitive directory data.

## Interpreting results

- Import ADCP JSON, CSV, LDIF, supported BloodHound JSON or a ZIP bundle. The HTTP import limit is 100 MiB, with a separate 100 MiB limit for expanded data. Unknown CSV relations produce an error with a row number.
- Use native JSON or Snapshot CSV for graph interchange. CSV includes separate node, edge and snapshot rows. The `adcp_record` JSON field carries the authoritative data. Display names in adjacent columns are for reading. Import creates a new snapshot. Keep the original data and database backups.
- Check Findings for coverage, unresolved references, inferred tiers and rules without evidence. An unavailable grade means the model lacks sufficient evidence. Even a graded snapshot can have partial coverage. Confirm policy scope, group membership, certificate publication and effective permissions independently.
- The remediation workflow saves local simulations. PowerShell exports only print records and reject `-Apply`. Runbooks require manual verification, scoped approval and a separate rollback plan.
- The optional read-only collector requires LDAPS, a matching hostname and a trusted certificate. It prompts for the bind password. Use `--ca-file` for an internal trust bundle. Validate this in an approved test environment before use.
- For mixed-domain imports, use one LDIF file per domain. Pick the specific object in the selector or supply its ID. Ambiguous names and partial matches return HTTP 409. The CLI also stops on ambiguous or missing explicit selectors. When creating an entity in a snapshot with multiple domains, select a domain explicitly.

## Large directories

The browser downloads six fields per object using `GET /api/graph/nodes?compact=true`. Omitting the flag returns complete records. The query and relationship selectors display 100 results per page and retain the current selection when filtering. Search by name, domain, type or ID. Confirm the selected ID before saving. The inspector loads full attributes before enabling edits. The service retains up to two cached graphs. Active requests, the current browser index and large graph responses can still require additional memory.

## HTTPS proxy and recovery

The [Nginx template](deploy/nginx.conf.template) is a loopback-only configuration. Replace `@HTTPS_PORT@`, `@APP_PORT@`, `@CERT@` and `@KEY@`, and set `ADCP_PUBLIC_ORIGIN` to the exact HTTPS origin including the port. The configuration uses a private prefix for temporary files and [preserves Host](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header). The [per-address limit](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html#limit_req) allows bursts for selector pagination. Tune it with the actual client mix, especially behind a shared gateway. Keep the backend and its trusted proxy isolated from untrusted local processes.

Before a rollout, use a managed certificate and private key, verify renewal, configure identity and protected audit logging, and validate the deployment on the intended host. Use a fresh data directory with restricted permissions. Restore into a separate location, verify snapshot counts and exports, and retain the original data until the restored instance is accepted. Never copy just the main file of an active SQLite database.

## Exchange evidence

The app reads normalized snapshot records. It has no live Exchange connector. Use stable IDs for mailbox owners (`properties.owner_id`) and delegates. A `FULL_ACCESS_MAILBOX` edge targets a mailbox. A `WRITE_EXCHANGE_PERMISSIONS` edge describes administrative scope. [Microsoft distinguishes Full Access from sending rights](https://learn.microsoft.com/en-us/exchange/recipients/mailbox-permissions). Keep them separate.

For native JSON, absence of a deny marker on a typed grant means the source asserts a grant. If supplied, `properties.Deny` must be boolean false and `effect`, `AccessControlType` or `access_control_type` must be Allow, ignoring case. Unsupported values on these fields are retained for review and excluded from modeled grants. This does not resolve conflicting grants and denials or establish effective access. For live validation, compare a sanitized snapshot with an independent administrator's expected results for an owner, a delegate, a denied grant, an inherited grant and an administrative role in an approved Exchange lab.

## Before shared use

1. Use a dedicated OS account and a private, encrypted data volume. New databases and CLI export files use mode 0600 on POSIX. Existing files retain their permissions. Protect SQLite sidecars, uploads, downloads and backups. Rehearse a consistent backup and restore.
2. Keep the app on loopback behind a trusted local HTTPS reverse proxy. Set `ADCP_PUBLIC_ORIGIN` to the exact browser origin, for example `https://adcp.example.org`. Preserve Host, replace client-supplied forwarded headers and set the forwarded protocol to HTTPS. Keep the application port private. Test the authenticated `/api/health` endpoint through the proxy.
3. Set request size, timeout and rate limits at the proxy. Protect logs from credentials and snapshot contents. Use [enterprise sign-in](deploy/enterprise.md) for team access. Validate the provider MFA policy and independent audit forwarding.
4. Validate the built UI, proxy configuration, expected directory results and restore procedure in an isolated environment. Check performance with representative data volumes. Review existing snapshots against original exports because old inferences and previously lost data cannot be repaired automatically.

## License

ADCP is released under the [MIT License](LICENSE).
