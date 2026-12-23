<p align="center">
  <a href="https://nineliveszerotrust.com/"><img src="https://raw.githubusercontent.com/j-dahl7/j-dahl7/7f740e91fb563554111dc37f13e59f8d0e969581/assets/nine-lives-banner.png" width="100%" alt="Nine Lives, Zero Trust — Curiosity Verified." /></a>
</p>

# Zero Standing Privilege Gateway for Azure

![ZSP Gateway Architecture](https://nineliveszerotrust.com/images/blog/zsp-azure/zsp-gateway-architecture.svg)

> **Companion repo for the blog post: [Just-In-Time Access for AI Agents: Building a ZSP Gateway in Azure](https://nineliveszerotrust.com/blog/zero-standing-privilege-azure/)**

A serverless gateway that grants time-bounded Azure permissions to AI agents, automation workflows, and service principals. The target roles are absent until granted; unrelated baseline permissions can still exist. The gateway itself remains a privileged workload.

## Validation Boundary

Offline checks only, as of November 14, 2026. This revision is validated with
offline Python unit/contract tests, real SDK registration and mocked transport
checks, PowerShell regressions, and Bicep compilation. An offline test runs the
manual-test commands that `Deploy-Lab.ps1` prints against a loopback stand-in
for the gateway, not a deployed Function. It has not been freshly deployed to an
Azure/Entra tenant, and no live role grant, group
membership, Durable Functions lifecycle, audit ingestion, or cleanup was run
for this revision. Treat the smoke test and API responses as runtime checks
that must pass in your own tenant.

## Lifecycle v2 Migration — Required Before Deployment

This repair also changes the runtime to Python 3.12 and migrates host/deployment
storage from account keys to the Function's system-assigned identity. For an
existing v2 app, pause admission and the backup timer and settle active grants
before that configuration transition as well. Keep the same owned storage
account and task hub; do not delete histories or queues as a migration step.
Verify storage RBAC propagation, host startup, deployment-package access, audit
ingestion, and exact revocation before reopening admission. Offline checks do
not prove those tenant-specific outcomes.

New HTTP and scheduled requests start `access_lifecycle_orchestrator_v3`.
The v2 orchestrator stays registered to preserve existing histories and
revocation timers. Older, unversioned `access_lifecycle_orchestrator` and
`revocation_orchestrator` handlers remain retired. **In-flight legacy histories and timers
cannot replay their retired handlers after the new code is deployed.** Do not
publish this code over a running legacy task hub and assume cleanup will run.

For an existing app, the operator must first:

1. Restrict client admission and disable the backup timer through the approved
   operational change process while leaving the old workers running for drain.
   Inventory every legacy instance and its exact group membership/RBAC assignment
   in the correct task hub; include Pending, Running, Suspended, failed, and
   terminated histories and the standing-privilege audit hunt below.
2. Let authorized legacy workflows finish with the old code. Verify successful
   revocation against the actual exact entitlement IDs in Azure/Graph; elapsed
   duration or terminal orchestration status alone is insufficient. Reconcile
   any stranded grants using the ownership recovery runbook. Do not terminate
   or purge a workflow as a substitute for removing its owned entitlement.
3. Rotate any Durable extension system key previously exposed in a management
   response before reopening admission, and verify the old key no longer
   authenticates. Rotation is an operator security change, not performed by
   these scripts. Restrict access during this work. The source fix cannot
   invalidate already issued keys or management URLs. An extension key holder
   can still invoke Durable APIs or terminate even a v2 workflow.
4. Record the inventory, exact cleanup evidence, and key-rotation result. Then
   deploy the new code and use the updated smoke test to verify admission,
   authenticated status polling, and exact revocation. Retain old evidence.

Microsoft documents that [Durable HTTP APIs use an extension system key](https://learn.microsoft.com/en-us/azure/durable-task/durable-functions/durable-functions-http-api)
with broad management access. This is why management URLs must stay with
operators and previously exposed keys must be rotated.

A fresh isolated app/task hub has no legacy histories to drain, but that fact
must be verified. `-ConfirmLifecycleMigration` is an acknowledgement of this
operator work, **not evidence or an automatic check that it happened**. The
script refuses all changes until it is supplied, including settings changes
when `-SkipFunctionDeploy` is used. Direct Core Tools/zip publishing bypasses
this script guard and still requires the same migration process.

The HTTP and timer triggers record a trusted UTC admission time and expiry.
Queue delay, authorization retries and the grant itself consume that window.
The v3 workflow rejects expired preflight work and begins revocation immediately
if a grant returns late. A failed revoke or compensation gets additional Durable
retries after 1, 5 and 15 minutes, each with its own bounded activity retries.
A delayed admin retry requires a fresh ownership check. Monitor
`revocation_failed`, `ownership_unverified` and `ownership_lost` and reconcile
the exact entitlement immediately. There is no independent expiry service.
If a host or task hub fails, access can remain active.

The new orchestration records policy admission in Durable history before any
privilege operation. Preflight and grant activities also recheck current
allowlists, supported roles, workflows, and duration. Revocation retains its
exact ownership checks and does not require that the old grant is still in
current admission policy. Host availability, storage history, permissions,
manual interference, and ownership conflicts can still prevent cleanup;
monitor and verify it rather than promising unconditional removal.

Credential destinations are restricted to public Azure. `Test-Lab.ps1` now
requires `-FunctionAppResourceId` and the original deployment manifest (default
`.zsp-deployment.json`); it verifies the active account, live ownership tags,
and exact ARM `defaultHostName` before sending a Function key. A supplied custom
hostname or another app's Azure hostname is refused. `Configure-Function.ps1`
now requires `-DceResourceId` and verifies the endpoint against that exact DCE
in the active subscription/resource group. Runtime audit ingestion accepts only
Azure Monitor ingestion origins and immutable `dcr-` IDs, and the SDK cannot
follow redirects with its managed-identity token. Sovereign/custom endpoints
require an explicitly reviewed implementation change.

## The Problem

Modern Azure environments can accumulate many non-human identities (NHIs),
often with standing access they use only briefly:

- A backup service principal with 24/7 Key Vault access for a 5-minute nightly job
- A CI/CD pipeline with permanent Contributor rights for occasional deployments
- An AI coding assistant with broad permissions "just in case"

Standing privileges create unnecessary attack surface. If a service principal is compromised, attackers inherit all its permissions immediately.

## The Solution

A centralized gateway that grants temporary, scoped access:

```
Access Request → ZSP Gateway → RBAC Assignment (time-bounded)
                     │
                     ├── Durable Functions (scheduled revocation)
                     └── Log Analytics (audit trail)
```

The gateway:
- Validates requests and creates scoped Azure RBAC role assignments
- Schedules automatic revocation via Durable Functions timers
- Logs all grants/revocations to Log Analytics with workflow IDs

---

## What This Does Not Eliminate

The gateway itself holds standing, tenant-wide `RoleManagement.ReadWrite.Directory`.
That is not an oversight, and it is worth being direct about it in a lab whose whole
subject is removing standing privilege.

**Why it cannot be removed.** Microsoft Graph requires `RoleManagement.ReadWrite.Directory`
to change the membership of a role-assignable group. The narrower
`GroupMember.ReadWrite.All` is not sufficient for those groups. Since group-based
elevation is how the gateway grants Entra roles, the permission is a hard requirement.

**What it actually confers.** This permission can assign *any* directory role,
including Global Administrator. It is not scoped to the roles this lab manages.

**So what the lab really does.** It moves standing privilege off *people* and into
*one audited workload*. That is a genuine improvement — a single identity with
logging, alerting, and a controlled deployment surface is easier to monitor than a
dozen humans with permanent role assignments — but it is a relocation, not an
elimination. **Treat the Function App as a Tier 0 asset.** Anyone who can deploy code
to it, or steal its managed identity token, holds Global Administrator.

**Production alternatives.** [PIM for Groups](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/concept-pim-for-groups)
and [Entra Entitlement Management](https://learn.microsoft.com/en-us/entra/id-governance/entitlement-management-overview)
deliver the same just-in-time group membership without granting this permission to a
workload you operate yourself. If you are solving this problem for real rather than
learning how it works, start there.

---

## Use Cases

| Identity Type | Example | Access Pattern |
|--------------|---------|----------------|
| **AI Coding Agent** | Coding assistant | 30-min Reader access to an approved lab scope |
| **Backup Automation** | Nightly backup SP | 10-min Key Vault Secrets User during backup window |
| **Security Scanner** | Scheduled vulnerability scan | 60-min Reader access every 6 hours |
| **Human Admin** | IT administrator | 15-min Intune Admin via Entra group membership |
| **CI/CD Pipeline** | GitHub Actions | Scoped Storage Blob Data Contributor access during a backup workflow |

---

## Prerequisites

- Python 3.12 and `jq` for the Bash examples. Azure Functions Core Tools is recommended. The deployer can also build an explicit ZIP package.

- Azure subscription with Owner access
- Azure CLI configured (`az login`)
- PowerShell 7.6 or later (`pwsh`); every script declares `#Requires -Version 7.6`
- Entra ID P1 or P2 license (for group-based role assignment)
- **Privileged Role Administrator** directory role (required to create role-assignable security groups)
- Permission to create applications/service principals, grant the documented
  Microsoft Graph application permissions with admin consent, activate/assign
  the two directory roles, and create Azure role assignments
- Log Analytics Contributor and Monitoring Contributor capabilities used for
  the custom table/DCR, whether supplied directly or through a broader lab role
- Permission to configure diagnostic settings and create the workspace lock.
  Assign someone independent of the Function to review the evidence, retire
  grants and manage the lock. Budget for ingestion, retention and export.

Use a dedicated lab tenant/subscription. The deployment creates privileged
role-assignable groups, an app/service principal, directory-role assignments,
Graph app-role grants for the Function managed identity, Azure RBAC
assignments, a Key Vault, Storage, Function resources, and Log Analytics
resources. These are tenant/shared security and billing changes, not an
isolated local simulation.

---

## Quick Start

### 1. Clone the Repository

```bash
git clone https://github.com/j-dahl7/zsp-azure-lab.git
cd zsp-azure-lab
```

### 2. Deploy

Review the tenant-wide Graph grant and the migration checklist before using
either example. `-AcceptTenantWideRoleManagement` is a separate acknowledgement
of the Function identity's standing rights. Without it the deployment stops
before any provider calls. Plan manual Azure cleanup and assign a cost owner
before provisioning. The cleanup helper cannot delete the resource group.

Read these consequences before passing the required `-AcceptEvidenceProtection`
switch to either deployment script.

- The vault enables [purge protection](https://learn.microsoft.com/en-us/azure/key-vault/general/key-vault-recovery).
  Once enabled it cannot be switched off. The lab's seven-day recovery
  interval is set at creation. After deletion the name remains reserved and
  even an administrator cannot force an early purge. Review existing vaults
  before upgrading. This also applies to reruns.
- The deployment routes [vault AuditEvent](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-logs/microsoft-keyvault-vaults-logs),
  [target blob reads, writes and deletes](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-logs/microsoft-storage-storageaccounts-blobservices-logs)
  and [FunctionAppLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-logs/microsoft-web-sites-logs)
  to the lab workspace. Restrict log readers. Usage and identifiers may be
  sensitive. Application Insights can record overlapping telemetry. Check
  actual ingestion after authorized test events. Configuration readback
  alone cannot prove delivery.
- `-AuditRetentionDays` sets the workspace default and `ZSPAudit_CL` analytics
  retention to 90 days on new deployments. Choose 30, 90, 180 or 365. Prior
  settings are preserved on rerun and shorter periods are refused. Existing
  overrides on other tables still apply. Check [retention and billing](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-retention-configure)
  for the subscription. Ingestion and extended retention may incur charges
  even for a short lab.
- A workspace-only [CanNotDelete lock](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/lock-resources)
  prevents accidental workspace and containing group deletion. It permits
  changes and cannot guarantee immutable logs. Broad locks can obstruct
  temporary assignment removal. Export required records independently and
  verify the copy before an authorized owner considers removing this lock.

```powershell
./scripts/Deploy-Lab.ps1 -ConfirmLifecycleMigration -AcceptTenantWideRoleManagement -AcceptEvidenceProtection -ProjectName "zsp-lab" -Location "eastus" -MaxAccessDurationMinutes 480
```

Or with custom settings:

```powershell
./scripts/Deploy-Lab.ps1 -ConfirmLifecycleMigration -AcceptTenantWideRoleManagement -AcceptEvidenceProtection -ProjectName "my-zsp" -Location "westus2"
```

The script:

1. Deploys Azure resources via Bicep (Resource Group, Key Vault, Storage, Function App, Log Analytics, DCE)
2. Creates Entra ID objects (ZSP groups, directory role assignments, backup SP)
3. Creates the `ZSPAudit_CL` custom table and Data Collection Rule
4. Grants Graph API permissions and RBAC roles to the Function App managed identity
5. Configures the Function App through `Configure-Function.ps1`
6. Deploys Function code
7. Runs an exact-ID smoke test and waits for the temporary role assignment to
   reach the Durable `revoked` state and disappear from Azure RBAC

`Deploy-Lab.ps1` has no `-WhatIf` mode. Running it performs live Azure,
Microsoft Graph, Entra directory-role, RBAC, Function deployment, and test
operations. Inspect the active subscription/tenant and every parameter before
execution.

Current deployment parameters include `-ProjectName`, `-Location`,
`-ConfirmLifecycleMigration`, `-AcceptTenantWideRoleManagement`,
`-AcceptEvidenceProtection`, `-AuditRetentionDays`,
`-BackupJobDurationMinutes` (1 through the effective maximum, default 35),
`-MaxAccessDurationMinutes` (5–1440; default 480),
`-SkipFunctionDeploy`, `-SkipTest`, `-ManifestPath`, and the four optional
explicit identity assertions:
`-ExpectedIntuneAdminGroupId`, `-ExpectedSecurityReaderGroupId`,
`-ExpectedBackupAppObjectId`, and `-ExpectedBackupSpObjectId`.

`-SkipTest` is an explicit acceptance of an unvalidated deployment. That path
records manifest state `deployed_unvalidated` and prints **Deployment Finished
- Smoke Test Skipped**, never **Deployment Complete**. A missing Function key,
failed Function publish, failed health check, wrong/missing role assignment,
Durable failure, revocation timeout, or failed exact-ID RBAC lookup terminates
deployment without recording `validated` or printing a completion banner.

### Safe Reruns and Object Ownership

Before creating a new group, deployment writes a version-2 manifest in
`planned` state. Its default path is `.zsp-deployment.json` at the repository
root. If you use `-ManifestPath`, keep that file private and use the same
path for reruns, permission retirement and cleanup. The manifest
binds the active tenant and subscription, project, location, exact expected
resource-group ID, stable Azure owner marker, and a unique deployment UUID. The
Bicep deployment writes the same owner marker and UUID to exact `nlzt-owner`
and `nlzt-deployment` resource-group tags. Caller-provided tags cannot override
them, and deployment reads them back before continuing. External tag drift is
detected and refused.

An existing resource group is never adopted by name. Rerun succeeds only when
the manifest, exact live resource-group ID, active tenant/subscription, owner
tag, and deployment tag all agree. A same-named resource group without that
exact manifest and tags is refused before Bicep runs. Version-1 manifests and
older untagged resource groups are intentionally not auto-migrated.

Always enter through `scripts/Deploy-Lab.ps1` or `scripts/Deploy-Azure.ps1`.
Directly invoking `bicep/main.bicep` or `main.bicepparam` is unsupported because
an ARM resource-group upsert cannot perform the wrapper's local-manifest and
live-tag ownership preflight.

If the first Bicep deployment stops before its outputs are recorded, the
manifest stays `planned`. On a rerun against an existing, verified group,
the wrapper records `azure_deployed` **before** invoking Bicep to clear any
earlier validation. Both paths keep the same deployment UUID. Check the
actual Azure deployment and live identifiers before retrying. Neither state
proves that the latest deployment succeeded. After Entra setup the manifest
advances to `identities_configured`, then to `deployed_unvalidated` if the
smoke test is skipped or `validated` after it passes.

After resolving Entra objects, the manifest also records immutable group,
application-object, service-principal, and application/client IDs plus their
tenant/project provenance marker. It contains no credentials and is
gitignored. Preserve it because exact-ID cleanup and safe reruns depend on it.

If any same-named Entra object already exists, the deployer refuses to adopt it
by display name. On a normal rerun, a manifest with the full identity set automatically
supplies all four immutable object IDs. You may also provide them explicitly;
any supplied value must match the manifest exactly. For a deliberate first
deployment that reuses already-owned, provenance-marked Entra objects, supply
all four IDs:

```powershell
./scripts/Deploy-Lab.ps1 -ConfirmLifecycleMigration -AcceptTenantWideRoleManagement -AcceptEvidenceProtection -ProjectName "zsp-lab" `
  -ExpectedIntuneAdminGroupId "<group-object-id>" `
  -ExpectedSecurityReaderGroupId "<group-object-id>" `
  -ExpectedBackupAppObjectId "<application-object-id-not-client-id>" `
  -ExpectedBackupSpObjectId "<service-principal-object-id>"
```

The scripts verify provenance, exact names/IDs, application-to-service-
principal linkage, and that privileged groups have no active direct members
before reuse. Older unmarked objects are not auto-adopted.

### Immutable Function Dependencies

Azure Functions remote build reads `function/requirements.txt`, which enables
pip hash-checking and includes `function/pins.txt`. The pins file locks all 55
resolved Python 3.12 packages and their distribution hashes. CI installs the
same manifest with `--require-hashes` before tests. Edit direct requirements
only in `function/requirements.in`, then regenerate the pins with:

```bash
uv pip compile --python-version 3.12 --universal --generate-hashes \
  function/requirements.in -o function/pins.txt
```

The `.txt` extension lets Dependabot follow the nested pins file, while
`function/.python-version` keeps its resolver on the same Python 3.12 line as
Azure Functions and CI.

Function publishing excludes `local.settings.json`, virtual environments,
tests, caches, private-key files, and arbitrary working-directory content.
Core Tools follows `function/.funcignore`; the zip fallback builds an explicit
allowlist containing only reviewed runtime modules, `host.json`, and the two
dependency manifest files.

### Runtime dependency evidence

`function/requirements.txt` remains the hash-enforced entry point for the
resolved versions in `function/pins.txt`. The existing h2 pin is 4.4.1, which
includes the duplicate-Host-header fix; do not replace the entry point with an
unhashed package list to make dependency metadata appear current.

CI records the actual hash-verified pip installation, checks installed versions
and imports h2, then prepares a bounded dependency snapshot. After a successful
`main` push, a separate job uses GitHub's official dependency submission API to
refresh the `function/requirements.txt` graph from that evidence. Pull requests
only validate and prepare evidence; they cannot submit it. The validation job
has read-only permissions, and only the submission job receives `contents: write`.
See [GitHub dependency submission](https://docs.github.com/en/rest/dependency-graph/dependency-submission).

### 3. Test NHI Access

When `Deploy-Lab.ps1` finishes, it prints these steps as PowerShell commands for
the deployed app, with its names and IDs filled in. The Bash form below needs
curl 7.55.0 or later. Set `FUNCTION_APP_NAME`, `RESOURCE_GROUP_NAME` and
`FUNCTION_URL` from the Function App, Resource Group and Function App URL values
that the deployment prints.

Read the ordinary host Function key from Azure into a shell variable instead of
typing or pasting it, so it is not echoed and not saved in shell history:

```bash
FUNCTION_KEY="$(az functionapp keys list --name "$FUNCTION_APP_NAME" \
  --resource-group "$RESOURCE_GROUP_NAME" --query functionKeys.default --output tsv)"
```

Request five minutes of Key Vault access, matching the printed PowerShell
example and the lowest supported deployment maximum. Replace the two JSON
placeholders below with the exact `backup_service_principal_id` and
`key_vault_resource_id` from the private deployment manifest. Do not infer
the vault name from the project prefix. The key reaches curl
on standard input (`--header @-`), not in a `-H` argument: command-line arguments
are visible to other local processes and to command-line logging. `printf` is a
shell builtin, so the key never becomes a process argument:

```bash
printf 'x-functions-key: %s\n' "$FUNCTION_KEY" | curl --max-redirs 0 --header @- \
  -X POST "$FUNCTION_URL/api/nhi-access" \
  -H "Content-Type: application/json" \
  -d '{
    "sp_object_id": "<backup_service_principal_id>",
    "scope": "<key_vault_resource_id>",
    "role": "Key Vault Secrets User",
    "duration_minutes": 5,
    "workflow_id": "manual-test"
  }'
```

The request is asynchronous. A successful admission returns HTTP `202` with a
restricted lifecycle polling response. Admission does not prove access already exists:

```json
{
  "id": "<orchestration-instance-id>",
  "status": "accepted",
  "statusQueryGetUri": "https://<function-app>.azurewebsites.net/api/access-status/<orchestration-instance-id>"
}
```

Validate that `statusQueryGetUri` is exactly the same verified Function origin
and `/api/access-status/{id}` path, with no query or fragment. Set
`STATUS_QUERY_GET_URI` to that verified URL. Send the ordinary
Function key in `X-Functions-Key` for every poll, and do not follow redirects:

```bash
printf 'X-Functions-Key: %s\n' "$FUNCTION_KEY" | curl --max-redirs 0 --header @- "$STATUS_QUERY_GET_URI"
```

The key must authorize both the admission and status routes; the lab deployer
uses the host's default Function key. A key limited to another individual
Function may not authorize the status route. Never substitute a Durable
extension system key or a host master key. The response never includes a key,
Durable management URLs, raw orchestration input/output/history, or failure
details. Status includes a bounded phase, expiry, counts, and only assignment
IDs deterministically matching an admitted NHI request. It excludes admin user
and group details. `404` means the instance is unavailable; `403` also covers
legacy or now-disallowed instance context. Operators use their separate Azure
management access for investigation.

Poll `statusQueryGetUri` until `customStatus.status` is `active` and inspect the
returned grants/assignment IDs before using the access. `Pending` or `Running`
without that custom status is not a grant. `Failed`, `Terminated`,
`Canceled`, a timeout, or a missing assignment ID means the request did not
establish usable access. Continue polling/monitoring until revocation is
confirmed; do not assume that elapsed wall-clock time alone proves removal.

The access and status HTTP endpoints use a Function key, so the gateway authenticates possession
of that key rather than an individual requester identity. Protect and rotate
the key. Status access is scoped by the shared key and current resource policy,
not by an individual owner identity. Do not expose the endpoints publicly as a production authorization
service without a stronger caller-identity layer.

---

## Architecture

**Components:**

- **ZSP Function Gateway** - Azure Function App with two endpoints:
  - `/api/nhi-access` - Grants RBAC role assignments to service principals
  - `/api/admin-access` - Grants Entra group membership to human admins
- **Durable Functions** - Schedules and executes automatic revocation
- **Log Analytics** - Custom `ZSPAudit_CL` table for audit trail
- **Data Collection Endpoint/Rule** - Ingests audit events from the Function

Every new grant, revoke, and ownership-guard failure includes two exact
correlation fields:

- `LifecycleId` is the Durable orchestration instance ID.
- `EntitlementId` is the deterministic admin membership ownership key or the
  full deterministic Azure role-assignment resource ID.

`/api/health` is also a readiness signal for this audit dependency. Missing or
malformed `DCR_ENDPOINT`/`DCR_RULE_ID` settings return HTTP 503 with
`status: degraded`. Both request admission and each grant activity check the
same configuration before any privilege side effect, so a stale Durable
instance cannot bypass the gate after an app-setting change.

---

## File Structure

```
zsp-azure-lab/
├── README.md
├── bicep/
│   ├── main.bicep            # Resource group and module orchestration
│   ├── main.bicepparam       # Parameter template
│   └── modules/
│       ├── core.bicep        # Key Vault, target storage and diagnostics
│       ├── function.bicep    # Function App, Plan, Insights
│       └── monitoring.bicep  # Log Analytics, workspace lock and DCE
├── scripts/
│   ├── Deploy-Lab.ps1        # Main deployment script
│   ├── Deploy-Azure.ps1      # Bicep deployment
│   ├── Azure-Cli.ps1         # Checked CLI calls and conditional delegation
│   ├── Credential-Destinations.ps1 # Function endpoint checks
│   ├── Retire-GatewayPermissions.ps1 # Preview and retire reviewed direct assignments
│   ├── Remove-LegacyGraphGrants.ps1 # Reviewed legacy app-role migration
│   ├── Setup-EntraID.ps1     # Entra ID objects
│   ├── Grant-Permissions.ps1 # Graph app roles and scoped Azure RBAC
│   ├── Configure-Function.ps1 # Function settings
│   ├── Test-Lab.ps1          # Smoke tests
│   └── Cleanup-Lab.ps1       # Exact-ID, provenance-checked cleanup
├── function/
│   ├── .funcignore           # Excludes local secrets and development files
│   ├── function_app.py       # Main function handlers
│   ├── access_safety.py      # Grant validation and entitlement identity
│   ├── client_lifecycle.py   # SDK client lifetime
│   ├── security_boundaries.py # Verified service destinations
│   ├── nhi_access.py         # NHI ZSP logic
│   ├── admin_access.py       # Human ZSP logic
│   ├── audit.py              # Logging utilities
│   ├── .python-version       # Dependabot/pyenv Python 3.12 selection
│   ├── requirements.in       # Direct dependency constraints
│   ├── pins.txt              # Python 3.12 transitive pins + hashes
│   ├── requirements.txt      # Remote-build hash-lock entry point
│   └── host.json
└── .github/workflows/
    └── validate.yml         # SHA-pinned offline validation
```

---

## Supported Roles

| Role | Use Case |
|------|----------|
| Key Vault Secrets User | Read secrets during backup |
| Key Vault Reader | Read vault metadata |
| Storage Blob Data Reader | Read backup data |
| Storage Blob Data Contributor | Write backup data |
| Reader | Read-only access to resources |

These are the bundled defaults. Runtime configuration can further restrict the
allowed role names, service-principal IDs, scopes, workflows, and admin-group
IDs. Requests outside those allowlists are rejected.

---

## Admin Lifecycle Ownership and Recovery

### Canonical scope and permission migration

Resource scopes must use canonical, unescaped ARM IDs. The gateway rejects dot
path components, percent escapes, query/fragment text, backslashes, control
characters, and whitespace before admission and again during activity policy
checks. Allowed targets are compared by complete path segments; child resources
remain allowed, while similarly prefixed sibling names do not. ASCII casing is
ignored; use the exact non-ASCII resource-name spelling from the configured ID.
Role-assignment responses must carry the expected complete ID and scope. An
unexpected response does not authorize deletion of its returned ID; compensation
uses only the lifecycle's pre-recorded deterministic assignment ID.

The audit client now uses the SDK's supported `permit_redirects=False` setting.
Its in-memory SDK probe verifies that a redirect does not produce a second
transport request. This is offline contract validation, not a live DCR test.

Earlier revisions labelled application permission
`62a82d76-70ea-41e2-9197-370581804d09` as GroupMember.ReadWrite.All, but it is
**Group.ReadWrite.All**. The corrected membership permission is
`dbaae8cf-10b5-4b86-a4a1-f871c94c6695`. New deployments also omit the unnecessary
Directory.Read.All grant. Updating code does not automatically remove grants
already present in an existing tenant. The grant script reports legacy broad
assignments for review; verify the identity has no other consumer relying on
them, then supply their exact Graph assignment IDs to the migration helper:

```powershell
# Substitute the exact Function managed-identity object ID and reviewed Graph
# appRoleAssignment IDs printed by Grant-Permissions.ps1.
./scripts/Remove-LegacyGraphGrants.ps1 -FunctionAppPrincipalId '<object-guid>' `
  -AssignmentIds @('<reviewed-assignment-id>') -WhatIf
# Remove -WhatIf only after reviewing the exact selected legacy assignments.
```

The helper preflights all selected IDs before deleting anything and rechecks each
one. It refuses other principals, resources, and roles. It does not remove the
separately required RoleManagement.ReadWrite.Directory permission or make this
Tier 0 workload unprivileged. No cloud grant removal was performed as part of
the source repair.

### Runtime and deployment maintenance

Python 3.12 is selected consistently by the Function template, resolver marker,
CI and regenerated hash lock. Full SDK installation/import is checked on the
Linux CI runner. The generated Graph SDK contains paths longer than the default
Windows path limit; a local Windows installation needs long-path support or an
equivalent verified environment. The source repair does not change OS settings.

ARM and audit operations run in worker threads rather than blocking the shared
async event loop. Graph uses an asynchronous managed-identity credential. Owned
SDK credentials and HTTP clients are closed after each operation; injected test
clients remain the caller's responsibility. This favors explicit lifetime and
identity boundaries over a cross-event-loop singleton.

Host and Flex deployment storage now use system-assigned identity. The host
receives Blob Data Owner plus Queue/Table Data Contributor on its exact storage
account; Durable uses the same `AzureWebJobsStorage` identity prefix. The two
legacy connection-string settings are removed after template deployment because
an exact setting would override that prefix. Shared-key authorization is disabled
on both host and target storage. These are source/configuration changes, not a
claim that an existing tenant has already migrated.

Key Vault control-plane resources use API `2026-02-01` with RBAC explicitly
enabled. New templates no longer add a standing Key Vault Administrator grant
to the deployer. Incremental deployments do not automatically delete that older
assignment: inspect its exact ID, principal and consumers before removing it.
The deployment name remains deterministic, and soft-deleted vault names remain
reserved during retention. Use an explicitly reviewed recovery or a different
project name; cleanup never purges a vault automatically. Project names must
start with a lowercase letter and cannot contain adjacent or trailing hyphens.

New deployments shorten the vault and storage prefixes before appending the
full 13-character resource-group suffix. Global availability still needs a
check. Keep the private manifest. Existing groups with older receipts retain
their original names (including the Durable host storage account), even if
the suffix was shorter. Never change `naming_version` or point a new task hub
at existing work. For a name conflict, stop and reconcile the original
deployment rather than adopting or replacing a resource.

The manifest records the access-duration policy and exact Function identity.
Reruns preserve the recorded maximum and backup durations unless explicitly changed and
print a command with the location, manifest path, duration and required migration
acknowledgement. The default backup schedule is **01:55 UTC**.

PowerShell entry points require 7.6. The CLI adapter separates stdout JSON from
diagnostics and preserves native arguments on Windows. Failure warnings include
bounded provider codes without echoing bodies or credentials; permission retry
loops retry only recognized transient failures. Entra-only cleanup leaves Azure
resources in place. Review all grants and charges independently.

New deployments use [conditional delegation](https://learn.microsoft.com/en-us/azure/role-based-access-control/delegate-role-assignments-examples)
with Role Based Access Control Administrator on the exact lab vault and backup
storage account. Both assignment creation and deletion are limited to the
recorded backup service principal. The vault allows Key Vault Secrets User,
Key Vault Reader and Reader. Storage allows Storage Blob Data Contributor,
Storage Blob Data Reader and Reader. Other principals require separate review.
Readback must match the expected condition. A legacy group-wide User Access
Administrator grant stops configuration. Keep existing revocation workers
operational until active entitlements drain, then have the subscription owner
review and reconcile the exact legacy assignment. Never remove required access
mid-revocation. The Azure restrictions do not narrow the separate tenant-wide
Graph permissions. Function-key admission still identifies a route, not an
individual caller. Production requires caller-bound authorization and approval.

A Durable Entity serializes ownership of each user/group membership. Only the
lifecycle that claimed that entity may revoke the membership it created.

At the initial ownership check, if the entity confirms a different owner, the orchestrator sets
`customStatus.status` to `ownership_lost`. If the ownership lookup itself throws,
it sets `customStatus.status` to `ownership_unverified`. Both paths attempt a
correlated `Result == "Failed"` `AccessRevoke` row in `ZSPAudit_CL`, retain the
owner lock, and fail **without deleting the membership**. That refusal is
deliberate: Graph membership edges carry no owner token, so a blind delete could
remove a newer or independently managed entitlement. The cost is that temporary
privilege can remain live, so either state requires manual recovery.

Recovery runbook:

1. Stop issuing new requests for that user/group pair.
2. Correlate the Durable instance history, Entra ID audit logs, and current group
   membership to establish which lifecycle actually created the membership.
3. Remove the user manually **only after** that attribution is confirmed.
4. Once the entitlement is confirmed absent, repair or purge that owner entity.
   A task-hub reset or redeployment is the fallback in this disposable lab.
5. Verify the membership is gone, then resume normal operation.

Never clear the owner lock first, and never change privileged ZSP group
memberships manually while a lifecycle is active.

### Hunting for standing privilege

`build_kql_query_unrevoked_expired_grants()` in `function/audit.py` returns the
hunt for the failure this design can produce: a grant that is past its expiry
with no successful `AccessRevoke` for that exact `LifecycleId` and
`EntitlementId`. It never guesses using principal and target, because repeated
admin lifecycles and multiple NHI roles on one scope make that heuristic both
false-positive and false-negative prone. The example scans 30 days to match
the configured retention window. Reconcile older unresolved grants separately.
A grace period can overlap revocation retries. Check the current status before
intervening. This hunt is a recommendation and is not automatically deployed.

```kusto
let grace = 15m;
let exact_grants =
    ZSPAudit_CL
    | where TimeGenerated > ago(30d)
    | where EventType == "AccessGrant" and Result == "Success"
    | where isnotempty(ExpiresAt)
    | extend Expiry = todatetime(ExpiresAt)
    | where Expiry < ago(grace)
    | where isnotempty(LifecycleId) and isnotempty(EntitlementId)
    | summarize
        GrantTime = min(TimeGenerated),
        LastExpiry = max(Expiry),
        PrincipalId = take_any(PrincipalId),
        Target = take_any(Target),
        Role = take_any(Role),
        IdentityType = take_any(IdentityType)
      by LifecycleId, EntitlementId;
let exact_revokes =
    ZSPAudit_CL
    | where TimeGenerated > ago(30d)
    | where EventType == "AccessRevoke" and Result == "Success"
    | where isnotempty(LifecycleId) and isnotempty(EntitlementId)
    | summarize RevokeTime = max(TimeGenerated) by LifecycleId, EntitlementId;
let exact_findings =
    exact_grants
    | join kind=leftanti exact_revokes on LifecycleId, EntitlementId
    | extend
        MinutesOverdue = datetime_diff('minute', now(), LastExpiry),
        CorrelationStatus = "Exact",
        Finding = "Expired lifecycle entitlement with no successful revoke";
let legacy_findings =
    ZSPAudit_CL
    | where TimeGenerated > ago(30d)
    | where EventType == "AccessGrant" and Result == "Success"
    | where isnotempty(ExpiresAt)
    | extend LastExpiry = todatetime(ExpiresAt)
    | where LastExpiry < ago(grace)
    | where isempty(LifecycleId) or isempty(EntitlementId)
    | project GrantTime = TimeGenerated, LastExpiry, PrincipalId, Target, Role,
              IdentityType, LifecycleId, EntitlementId
    | extend
        MinutesOverdue = datetime_diff('minute', now(), LastExpiry),
        CorrelationStatus = "LegacyUncorrelated",
        Finding = "Legacy expired grant lacks exact lifecycle correlation; review manually";
union exact_findings, legacy_findings
| order by MinutesOverdue desc
```

Recommended alert: a Sentinel scheduled analytics rule running this query every
15 minutes, severity High, with `CorrelationStatus == "Exact"` creating an
incident. Route `LegacyUncorrelated` rows to a separate manual-review queue; they
are intentionally not labeled as confirmed unrevoked grants because old rows do
not contain a safe join key. Pair this with alerts on
`customStatus.status in ("ownership_lost", "ownership_unverified")` and failed
audit rows whose `ErrorMessage` begins with either state name.

---

## Cleanup

Before cleanup, stop new requests, poll all Durable instances, revoke/verify
every active group membership and RBAC grant, and confirm the two privileged
groups have no direct members. Deleting the Function while revocation timers
are outstanding can strand privilege.

### Retire the gateway first

For a configured deployment, suspend the backup schedule and block new
requests while leaving revocation workers running. Confirm all histories,
including retries and failed or ambiguous grants, have drained. Check both
groups and the backup principal independently. Preserve audit records and
the private manifest, then stop the Function and keep it stopped. Serialize
retirement with all deployments and role changes. Disable automatic restarts.

The operator needs complete subscription visibility, access to the relevant
Graph collections, permission to [remove app roles](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-delete-approleassignedto?view=graph-rest-1.0)
and permission to [remove role assignments by ID](https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/delete-by-id?view=rest-authorization-2022-04-01).
Use the same private `-ManifestPath` on every call if it differs from the
default. Preview without changing anything.

```powershell
$plan = ./scripts/Retire-GatewayPermissions.ps1 -ConfirmProject "zsp-lab"
$plan.PrincipalId
$plan.Assignments | Format-List *
$plan.ReviewedSha256
```

Match every returned ID, role, principal and scope to deployment and audit
records. Verify the two Graph application roles, both conditional delegations,
DCR publisher and three host storage assignments as applicable. A matching
condition alone cannot prove who created an assignment. Resolve missing or
unexpected entries, legacy permissions, incomplete receipts and untagged
targets independently. Do not redeploy to create retirement evidence.

Only after approval, enter the reviewed digest when prompted. This removes
the gateway's ability to grant, audit and revoke. The command cannot prove
that every workflow has drained.

```powershell
./scripts/Retire-GatewayPermissions.ps1 -ConfirmProject "zsp-lab" -Execute -ConfirmDrained -ReviewedSha256 (Read-Host "Reviewed SHA-256")
```

The helper rechecks the exact remaining inventory before each removal and
checks for an empty result afterward. It never deletes the resource group
or clears the manifest. A lost response, delayed propagation or changed
assignment stops the operation. Save the results privately and investigate
before making a fresh preview of any remaining grants. Verify again after
propagation and account for previously issued tokens.

```powershell
./scripts/Retire-GatewayPermissions.ps1 -ConfirmProject "zsp-lab" -VerifyOnly
```

Verification covers directly assigned app roles and direct Azure RBAC in
the recorded subscription. Check inherited, group-based, cross-subscription,
directory and legacy access separately. A previously removed host or missing
receipt requires independent review against the original immutable IDs.

### Clean up Entra objects

Preview exact-ID cleanup using the deployment-generated manifest:

```powershell
./scripts/Cleanup-Lab.ps1 -ConfirmProject "zsp-lab" -WhatIf
```

That preview performs read-only Azure/Graph lookups. Before the first possible
delete, it verifies the current tenant/subscription, exact project
confirmation, manifest state and consistency, the exact live resource-group ID
and both ownership tags, Entra provenance markers, exact display names and IDs,
group emptiness, and application/service-principal linkage. It does not delete
anything and never falls back to display-name discovery. If the recorded
resource group exists with missing or changed ownership tags, cleanup fails
before any Entra or Azure delete.

With the group present, a live cleanup of a configured deployment also
requires the gateway verification above to succeed. After review, remove
the manifest-recorded Entra groups, application, and service principal.

```powershell
./scripts/Cleanup-Lab.ps1 -ConfirmProject "zsp-lab"
```

To inspect the recorded Azure group alongside the Entra inventory, use the
read-only preview.

```powershell
./scripts/Cleanup-Lab.ps1 -ConfirmProject "zsp-lab" -DestroyAzureResources -WhatIf
```

`-DestroyAzureResources` requires explicit `-WhatIf`. A live request stops
before any provider calls or manifest changes, even if the group is already
absent. Group tags cannot establish ownership of every child. This script
never deletes the Azure resource group.

Keep the manifest private. The separate Entra cleanup above leaves Azure
resources in place. Have the owners independently review every resource,
dependency, outstanding revocation, managed identity, tenant-wide Graph grant,
Azure RBAC assignment and ongoing charge. Preserve the Function until all
access revocations are verified. Stop if any ownership or dependency is unclear.

After independent Azure cleanup, configured deployments retain the receipt
for a final review of permissions, exported evidence, the workspace lock,
vault recovery and billing. Archive it privately. A partial deployment
without a recorded gateway principal can remove its receipt after the
recorded group and all recorded Entra IDs are absent. Preview always retains
the receipt.

Cleanup parameters are mandatory `-ConfirmProject`, optional `-ManifestPath`,
`-DestroyAzureResources`, and PowerShell's common `-WhatIf`. Never replace this
workflow with group/application deletion by display name.

---

## Resources

- [Blog: Just-In-Time Access for AI Agents](https://nineliveszerotrust.com/blog/zero-standing-privilege-azure/)
- [Lab Guide with KQL Queries](https://nineliveszerotrust.com/labs/zsp-azure/)
- [Microsoft Graph PIM APIs](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-apis)
- [Azure Durable Functions](https://learn.microsoft.com/en-us/azure/azure-functions/durable/durable-functions-overview)

---

## License

MIT License - See [LICENSE](LICENSE) for details.

### Interrupted deployments and expiry

Each deployment attempt resets validation before Azure mutation. The backup job defaults to 35 minutes. Set `-BackupJobDurationMinutes` explicitly when the access maximum is lower. Invalid combinations stop before deployment and produce degraded runtime readiness. Both publish paths stage the same reviewed files.

Keep the deployment manifest private and serialize setup and cleanup. During Entra setup, `entra_partial` identifies a journaled deployment. If `entra_pending` is absent, preview cleanup with the original manifest, check each immutable ID and its live provenance, and use the existing cleanup procedure. Partial deployments are never adopted on retry. When it finds none of the recorded objects any more, cleanup archives the journal beside the manifest as `.zsp-deployment.json.retired.<id>` and clears it, so a rerun with the same project name creates new objects. A new object can take minutes to appear in a lookup. If cleanup warns that a recorded object was not found, wait and run it again with `-ManifestPath` set to the archived file before you rerun the deployment. A write that Graph explicitly rejected leaves no pending marker. If a write is pending, stop. Preserve a private copy, reconcile the exact request against provider audit records and live ownership, and check for any granted role membership. Have an independent operator verify any returned object and client IDs and record the confirmed outcome in the private journal before removing the pending marker. If the outcome is uncertain, leave the marker in place. A name match alone is never authorization. Directory role activation is tenant-wide and is never automatically reversed.

Delayed grant attempts use the original timezone-aware deadline. A missed deadline starts reconciliation of the potentially committed entitlement and earlier bundle entries. Ownership failures can leave a retained lock requiring the manual recovery procedure above.
