# Security Posture Report

_Generated 2026-12-03 23:18 UTC_

## Executive Summary

- **Posture score**: 30 / 100
- **Failing findings**:
  - Critical: **1**
  - High: **4**
  - Medium: **1**
  - Low: **0**

## Findings

### 🔴 MFA enforced for all directory-role admins

- **ID**: `m365.mfa_admins_enforced`
- **Severity**: Critical
- **CIS**: CIS 1.1.1
- **NIST CSF**: PR.AC-1

**Evidence**: 1/2 admin(s) NOT covered by any MFA-enforcing CA policy: legacy_admin@contoso.com

**Remediation**: Open the Conditional Access policy that targets your admins and ensure: (a) Include → Directory roles covers every privileged role you've assigned; (b) Exclude → Users/Groups and Exclude → Roles do not list any active admin (the most common failure mode is a 'break-glass' exclusion group that has accumulated regular admins over time); (c) State is set to 'On', not 'Report-only'. Re-run the audit after the change.

**References**:
- https://learn.microsoft.com/azure/active-directory/conditional-access/howto-conditional-access-policy-admin-mfa

### 🟠 No IAM user with console access has been unused for 90+ days

- **ID**: `aws_iam.unused_users`
- **Severity**: High
- **CIS**: CIS 1.12
- **NIST CSF**: PR.AC-1

**Evidence**: 3 user(s) with console access stale > 90 days: alice, bob_legacy, carol_intern

**Remediation**: Review each user. If the person has left the organization, delete the user. If the account is service-style, replace it with an IAM role. Otherwise, disable console access until needed.

### 🟠 Legacy authentication blocked tenant-wide

- **ID**: `m365.legacy_auth_disabled`
- **Severity**: High
- **CIS**: CIS 1.2.1
- **NIST CSF**: PR.AC-7

**Evidence**: No enabled Conditional Access policy blocks legacy authentication tenant-wide. Enabled CA policies exist but none use 'block' in grantControls.

**Remediation**: In the Entra admin center, create a Conditional Access policy: Users → 'All users' (Exclude → at most one or two break-glass accounts); Cloud apps → 'All cloud apps'; Conditions → Client apps → check 'Exchange ActiveSync clients' AND 'Other clients'; Grant → 'Block access'; State → 'On'. Verify by attempting a basic-auth IMAP login with a test account before broadly enabling, and watch the sign-in logs for unexpected legacy-auth users you may need to migrate to modern auth first.

**References**:
- https://learn.microsoft.com/azure/active-directory/conditional-access/howto-conditional-access-policy-block-legacy
- https://www.cisecurity.org/benchmark/microsoft_365

### 🟠 Non-admin users cannot register applications in Entra ID

- **ID**: `m365.user_app_registration_restricted`
- **Severity**: High
- **CIS**: CIS 5.1.3
- **NIST CSF**: PR.AC-4

**Evidence**: defaultUserRolePermissions.allowedToCreateApps=true (tenant default); every tenant member can register OAuth applications and thus initiate illicit-consent-grant campaigns.

**Remediation**: In the Entra admin center, open Identity → Users → User settings → App registrations and set 'Users can register applications' to 'No'. Equivalent Graph call: PATCH /policies/authorizationPolicy with {"defaultUserRolePermissions": {"allowedToCreateApps": false}}. After tightening, audit existing enterprise applications (`Get-MgServicePrincipal -Filter "servicePrincipalType eq 'Application'"`) and revoke consent for any app that no admin explicitly approved. Pair with a Conditional-Access user-consent policy ("Users can consent to apps from verified publishers, for selected permissions") to close the second half of the illicit-consent-grant surface.

**References**:
- https://learn.microsoft.com/entra/identity/enterprise-apps/restrict-user-consent
- https://learn.microsoft.com/graph/api/resources/authorizationpolicy
- https://attack.mitre.org/techniques/T1528/
- https://www.cisecurity.org/benchmark/microsoft_365

### 🟠 User consent to OAuth apps restricted to verified publishers

- **ID**: `m365.user_consent_to_apps_restricted`
- **Severity**: High
- **CIS**: CIS 5.1.5
- **NIST CSF**: PR.AC-4

**Evidence**: permissionGrantPoliciesAssigned includes 'ManagePermissionGrantsForSelf.microsoft-user-default-legacy'; any tenant member can consent to arbitrary OAuth apps requesting 'low-impact' delegated permissions (which includes Mail.Read, Files.Read.All, offline_access).

**Remediation**: In the Entra admin center, open Identity → Applications → Enterprise applications → Consent and permissions → User consent settings and select either 'Allow user consent for apps from verified publishers, for selected permissions' (recommended) or 'Do not allow user consent'. Equivalent Graph call: PATCH /policies/authorizationPolicy with {"defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": ["ManagePermissionGrantsForSelf.microsoft-user-default-low"]}}. After tightening, review any admin-consent requests queued in the interim and audit already-consented enterprise applications (`Get-MgOauth2PermissionGrant`) for over-scoped historical grants — the tightening is prospective, existing consent is preserved.

**References**:
- https://learn.microsoft.com/entra/identity/enterprise-apps/configure-user-consent
- https://learn.microsoft.com/entra/identity/enterprise-apps/manage-consent-requests
- https://attack.mitre.org/techniques/T1528/
- https://www.cisecurity.org/benchmark/microsoft_365

### 🟡 Guest invitations restricted to admins / Guest Inviters

- **ID**: `m365.guest_invite_restricted`
- **Severity**: Medium
- **CIS**: CIS 5.1
- **NIST CSF**: PR.AC-4

**Evidence**: allowInvitesFrom='adminsGuestInvitersAndAllMembers' (must be 'none' or 'adminsAndGuestInviters')

**Remediation**: In the Entra admin center, open External Identities → External collaboration settings. Set 'Guest invite settings' to 'Only users assigned to specific admin roles can invite guest users' (equivalent to allowInvitesFrom='adminsAndGuestInviters'). Under 'Guest user access', select 'Guest users have limited access to properties and memberships of directory objects' or stricter — never 'same as member users'. If your tenant requires self-service invitation for a specific team, grant those users the 'Guest Inviter' directory role instead of widening the tenant-wide policy. Audit existing guests after tightening (`Get-MgUser -Filter "userType eq 'Guest'"`) — past over-permissive invites do not retroactively disappear.

**References**:
- https://learn.microsoft.com/azure/active-directory/external-identities/external-collaboration-settings-configure
- https://learn.microsoft.com/graph/api/resources/authorizationpolicy
- https://www.cisecurity.org/benchmark/microsoft_365
