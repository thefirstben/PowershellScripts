$ErrorActionPreference = 'Stop'
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'iClic.psm1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($modulePath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw "Module parse errors: $parseErrors" }
$definition = $ast.Find({
 param($node)
 $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-SentinelAppInfo'
}, $true)
if (! $definition) { throw 'Get-SentinelAppInfo was not found' }
. ([scriptblock]::Create($definition.Extent.Text))

function Assert-IsGUID { param($Value) return $true }
function Assert-IsTokenLifetimeValid { param($Token) return $true }
function Get-AuthMethod { param($BoundParameters, $PassedToken) return @{ Token = 'mock-graph-token' } }
function Get-AzureAppRegistrationSecrets {
 param($Application, $Token)
 if ($script:failMetadata) { throw 'Metadata lookup failed' }
 if ($script:noMetadata) { return [pscustomobject]@{ Secrets = @() } }
 [pscustomobject]@{ Secrets = @([pscustomobject]@{ KeyId = 'key-1'; DisplayName = 'First credential' }) }
}
function Get-AzureLogAnalyticsRequest {
 param($WorkspaceID, $Query, $Token)
 $script:lastQuery = $Query
 if ($script:noResults) { return }
 @(
  [pscustomobject]@{ AppDisplayName = 'Example app'; SecretID = 'key-1'; TimeGenerated = [datetime]'2026-12-20T12:00:00'; UsageCount = 3 }
  [pscustomobject]@{ AppDisplayName = 'Example app'; SecretID = ''; TimeGenerated = [datetime]'2026-12-19T13:00:00'; UsageCount = 7 }
  [pscustomobject]@{ AppDisplayName = 'Example app'; SecretID = 'deleted-key'; TimeGenerated = [datetime]'2026-12-18T14:00:00'; UsageCount = 1 }
 )
}
function Assert-True {
 param([bool]$Condition, [string]$Message)
 if (! $Condition) { throw $Message }
}

$originalTimeZone = $env:WEBSITE_TIME_ZONE
try {
 $env:WEBSITE_TIME_ZONE = 'W. Europe Standard Time'
 $appId = '00000000-0000-0000-0000-000000000001'
 $params = @{
  App = $appId
  WorkspaceID = 'mock-workspace'
  AzureMonitorToken = 'mock-monitor-token'
  ShowLastSecretUsage = $true
  Duration = '30d'
 }
 $result = @(Get-SentinelAppInfo @params -ShowOnlySuccess -ShowUniqueIPs -ShowRawResult)
 Assert-True ($result.Count -eq 3) 'Expected one row for each credential ID and one for missing IDs'
 Assert-True (($result[0].PSObject.Properties.Name -join ',') -eq 'AppDisplayName,AppId,SecretDescription,SecretID,LastUsedDatetime,UsageCount') 'Unexpected summary columns'
 Assert-True ($result[0].AppId -eq $appId -and $result[0].SecretDescription -eq 'First credential' -and $result[0].UsageCount -eq 3) 'Known credential summary is incorrect'
 Assert-True ($result[0].LastUsedDatetime -eq [datetime]'2026-12-20T13:00:00') 'Latest usage was not converted to local time'
 Assert-True ($result[1].SecretID -eq '' -and ! $result[1].SecretDescription -and $result[1].UsageCount -eq 7 -and $result[1].LastUsedDatetime -eq [datetime]'2026-12-19T14:00:00') 'Missing-credential summary is incorrect'
 Assert-True ($result[2].SecretID -eq 'deleted-key' -and ! $result[2].SecretDescription) 'Unknown credential should retain its ID without a description'
 Assert-True ($script:lastQuery -match 'ago\(30d\)' -and $script:lastQuery -match 'ResultSignature =~ "SUCCESS"' -and $script:lastQuery -match ('where AppId =~ "' + $appId + '"')) 'Summary query is missing its time, result, or signing-in application filter'
 Assert-True ($script:lastQuery -match 'summarize UsageCount = count\(\), arg_max\(TimeGenerated, SignInAppDisplayName\) by SecretID') 'Summary query must calculate counts and latest sign-ins by credential ID'

 $script:noMetadata = $true
 $result = @(Get-SentinelAppInfo @params -StartDuration '2026-12-01 00:00:00' -EndDuration '2026-12-02 00:00:00')
 Assert-True (! $result[0].SecretDescription -and $result[0].SecretID -eq 'key-1') 'Empty credential metadata should not suppress recorded usage'
 Assert-True ($script:lastQuery -match 'datetime\(2026-12-01 00:00:00\) \.\. datetime\(2026-12-02 00:00:00\)') 'Explicit time window was not applied'
 $script:noMetadata = $false
 $script:noResults = $true
 Assert-True (@(Get-SentinelAppInfo @params).Count -eq 0) 'No sign-ins should produce no summary rows'
 $script:noResults = $false
 $script:failMetadata = $true
 $caught = $false
 try { Get-SentinelAppInfo @params -ErrorAction Stop } catch { $caught = $_ -match 'Metadata lookup failed' }
 Assert-True $caught 'Credential lookup errors must be surfaced'
 'Get-SentinelAppInfo summary tests passed.'
} finally {
 $env:WEBSITE_TIME_ZONE = $originalTimeZone
}
