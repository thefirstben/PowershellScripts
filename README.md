**Requirements for all my PS Scripts** : Powershell 7+, i do not create script for older PS since PS7 is available on most OS.
Many functions will work on older Powershell versions, but since Microsoft will not do any update to Powershell 5 and lower (and there are multiple existing bugs) i do not plan and doing the support for them ;)

I just uploaded all my functions that i used for all kinds of stuff in iClic-Shared.psm1, do not hesitate to give me feedback if you find anything that is not working as expected.
I will add function descriptions as soon as i find a little time

## SharePoint file upload

`Send-SharepointFile` uploads or replaces a local file using Microsoft Graph. Pass the library root URL (not its `AllItems.aspx` URL) and an existing folder path relative to the library; omit `-FolderPath` to upload to the library root.

```powershell
Send-SharepointFile -LibraryURL 'https://contoso.sharepoint.com/sites/Team/Shared Documents' -FolderPath 'Reports/Monthly' -FilePath 'C:\Reports\report.csv' -Token $Token
```

The token must be a valid iClic Graph token with access to the site. For application access using `Sites.Selected`, grant the application at least `write` on the site. Uploads use one request and are limited to 250 MB. Errors terminate the command.

## Azure RBAC assignments

`Add-AzureRBACRights` creates an active assignment by default. Add `-Eligible` to require activation before use. Both assignment types expire after one year by default. Use `-Duration` (an ISO 8601 duration) or `-EndDateTime` to change the expiration, or `-Permanent` for no expiration. Use at most one of these three options. `-StartDateTime` optionally sets the start; otherwise it is now.

```powershell
# Active until a specified date
Add-AzureRBACRights -Id $ObjectId -ID_Type User -Role Contributor -Scope $Scope -EndDateTime '2027-01-31T18:00:00+01:00'

# Eligible for 30 days
Add-AzureRBACRights -Id $ObjectId -ID_Type User -Role Contributor -Scope $Scope -Eligible -Duration 'P30D'

# Active without expiration
Add-AzureRBACRights -Id $ObjectId -ID_Type User -Role Contributor -Scope $Scope -Permanent
```

Dates with an offset are converted to UTC; dates without an offset use the local time zone. The end date must be in the future and after the start date. Azure role settings and permissions may restrict these assignments, including permanent eligibility. The former `-EligibleDuration`, `-EligibleStartDateTime`, and `-EligiblePermanent` parameters are replaced by `-Duration`, `-StartDateTime`, and `-Permanent`.

## Bulk Enterprise App Permission Export

`Get-AzureServicePrincipalPermissionsForAllApps` reports granted application and delegated permissions. It retrieves service principals and their role definitions once, collects delegated grants tenant-wide, and queries application-role assignments once per selected app. Collections are paginated automatically; additional page requests and throttling retries may be necessary.

```powershell
$ServicePrincipalPermission = Get-AzureServicePrincipalPermissionsForAllApps -Token $tokens.AppToken
$ServicePrincipalPermission | Export-Csv -Path './ServicePrincipalPermissions.csv' -NoTypeInformation
```

By default, `ServiceIdentity`, `ManagedIdentity`, and `SocialIdp` are excluded, matching the existing audit workflow. To include all service principal types, including managed identities:

```powershell
Get-AzureServicePrincipalPermissionsForAllApps -Token $tokens.AppToken -ExcludedServicePrincipalTypes @()
```

`-HideGUID`, `-HideDate`, and `-Readable` are supported, as in `Get-AzureServicePrincipalPermissions`. Delegated grants produce one row per scope and preserve admin versus user consent. Graph request failures terminate the function before it emits report rows; assignments with unresolved role metadata remain in the output with their IDs.

The token needs permission to read service principals, application-role assignments, and tenant-wide delegated grants (for example, Microsoft Graph `Directory.Read.All` with admin consent). This report shows granted permissions, not unconsented permissions configured on app registrations. Token lifetime and tenant throttling still apply; runtime should be measured in the target tenant.
