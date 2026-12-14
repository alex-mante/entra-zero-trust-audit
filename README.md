# Entra ID Zero Trust Audit (Read-Only)

A **read-only** Microsoft Graph PowerShell script that produces a point-in-time Zero Trust posture report for a Microsoft Entra ID tenant. Portfolio project demonstrating identity security assessment and Graph automation.

## What it audits

| Area | Source (Microsoft Graph) | Flags |
| --- | --- | --- |
| MFA registration | `GET /reports/authenticationMethods/userRegistrationDetails` | Enabled admins without MFA; enabled users without MFA; registration % |
| Legacy authentication | `GET /beta/auditLogs/signIns` (interactive + non-interactive) | Successful legacy-protocol sign-ins (IMAP, POP, SMTP AUTH, ActiveSync, "Other clients", etc.) in the lookback window |
| Conditional Access | `GET /identity/conditionalAccess/policies` | No policies; no enabled policy blocking legacy auth; no enabled policy requiring MFA; report-only/disabled policies; user exclusions |
| Privileged roles & PIM | `roleAssignmentScheduleInstances`, `roleEligibilityScheduleInstances`, `roleDefinitions` | Too many / too few Global Admins; standing (permanent) privileged assignments; no PIM eligibility in use |

## Safety

- Requests **read-only delegated scopes only**: `AuditLog.Read.All`, `Policy.Read.All`, `RoleManagement.Read.Directory`, `RoleAssignmentSchedule.Read.Directory`, `RoleEligibilitySchedule.Read.Directory`, `User.Read.All`.
- Issues **GET requests only** via `Invoke-MgGraphRequest`.
- Sign in as a **Global Reader** (the recommended, supported role). **Reports Reader alone is not enough**: it cannot read Conditional Access policies or role assignments. Security Reader may also work, but has not been tested here.
- **First run needs an admin to consent.** The six scopes above are delegated Graph permissions that require admin consent in the tenant. The first time the script runs, a Global Administrator (or Privileged Role Administrator) must sign in and approve them (tick *Consent on behalf of your organisation* in the Microsoft Graph Command Line Tools prompt). After that, a Global Reader can run it.

## Requirements

- PowerShell 7+. The script was written for and checked with PowerShell 7. Windows PowerShell 5.1 is untested (for example `Export-Csv` writes an extra `#TYPE` header line there), so use PowerShell 7.
- `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser`
- Microsoft Entra ID **P1** for the registration report and sign-in logs; **P2** for PIM eligibility data. Sections that cannot be read are marked in *Section status* rather than failing the whole run.
- Run only against a tenant you are authorised to assess (your own lab tenant is ideal).

## Usage

```powershell
./Invoke-EntraZeroTrustAudit.ps1
./Invoke-EntraZeroTrustAudit.ps1 -SignInLookbackDays 30 -IncludeGuests -OutputPath C:\Reports\EntraAudit
```

## Output

A timestamped folder (default next to the script) containing:

| File | Contents |
| --- | --- |
| `EntraZeroTrustAudit.html` | Summary, prioritised findings, section status and detail tables |
| `Summary.csv` | Key metrics |
| `Findings.csv` | Findings with severity (High / Medium / Low / Info) |
| `MfaRegistration.csv` | Per-user MFA registration details |
| `LegacyAuthentication.csv` | Legacy-protocol sign-ins |
| `ConditionalAccessPolicies.csv` | Policy state, scope, client apps, grant controls |
| `PrivilegedRoleAssignments.csv` | Active (permanent vs PIM-activated) and eligible privileged assignments |

> Reports contain user names and sign-in IP addresses. **Do not commit real tenant output to GitHub** — `.gitignore` excludes the output folders. Use screenshots from a lab tenant with fictional users in your portfolio.

## Limitations

- Legacy client detection relies on the `clientAppUsed` value reported by sign-in logs.
- "Blocks legacy auth" detection looks for enabled policies with a **Block** grant targeting Exchange ActiveSync or other legacy clients; custom designs may need manual review.
- A Conditional Access policy counts as "blocking legacy auth" or "requiring MFA" based on its grant controls and client app types only. The script does not check which users or apps the policy targets, so a policy scoped to a pilot group is counted. Review scope manually.
- Role assignments made to groups are listed as the group; members are not expanded.
- MFA *registered* is not the same as MFA *enforced*: the report shows registration, and Conditional Access findings show whether a policy requires it.
- The privileged role list is defined in `$privilegedRoleNames` and can be extended.
- Sign-ins are filtered on the server by legacy client type (`clientAppUsed`) so only relevant records are downloaded. This server-side filter has not been tested against a live tenant; if the tenant rejects it, the script warns and falls back to downloading every sign-in in the window and filtering locally, which can take several minutes on large tenants.
- The active role assignment read is separate from the PIM eligibility read. If either is unavailable (permissions or licensing), the Privileged roles section is marked *Partial* and the findings that depend on it are skipped.

## Suggested extensions

- Add authentication methods policy / security defaults state.
- Add risky users and risky sign-ins (Identity Protection, `IdentityRiskyUser.Read.All`).
- Schedule weekly runs and diff `Findings.csv` over time.

## References

- [Microsoft Graph PowerShell SDK install](https://learn.microsoft.com/en-us/powershell/microsoftgraph/installation)
- [List userRegistrationDetails](https://learn.microsoft.com/en-us/graph/api/authenticationmethodsroot-list-userregistrationdetails)
- [List signIns](https://learn.microsoft.com/en-us/graph/api/signin-list)
- [Block legacy authentication with Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication)
- [PIM for Microsoft Entra roles (Graph)](https://learn.microsoft.com/en-us/graph/api/resources/privilegedidentitymanagementv3-overview)
