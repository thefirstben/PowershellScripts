$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'iClic.psm1'
Import-Module $modulePath -Force -DisableNameChecking

Describe 'Send-SharepointFile' {
 BeforeEach {
  $global:uploadTestCalls = [System.Collections.Generic.List[object]]::new()
  $global:uploadTestMissingLibrary = $false
  $global:uploadTestFailPut = $false
  $script:token = [pscustomobject]@{
   token_type = 'Bearer'
   access_token = 'test-access-token'
   expires_on = [DateTimeOffset]::UtcNow.AddHours(1)
  }
  $script:filePath = Join-Path $TestDrive 'report #1.csv'
  Set-Content -LiteralPath $script:filePath -Value 'test'
  Mock Invoke-RestMethod -ModuleName iClic {
   $global:uploadTestCalls.Add([pscustomobject]@{
    Uri = ([Uri]$Uri).AbsoluteUri; Method = $Method; Headers = $Headers; InFile = $InFile; ContentType = $ContentType
   })
   if ($Uri -eq 'https://graph.microsoft.com/v1.0/sites/contoso.sharepoint.com:/sites/Team') {
    return @{ id = 'host,site,web'; displayName = 'Team' }
   }
   if ($Uri -eq 'https://graph.microsoft.com/v1.0/sites/host%2Csite%2Cweb/drives') {
    return @{ value = @(@{ id = 'other'; webUrl = 'https://contoso.sharepoint.com/sites/Team/Other' }); '@odata.nextLink' = 'https://graph.microsoft.com/next' }
   }
   if ($Uri -eq 'https://graph.microsoft.com/next') {
    if ($global:uploadTestMissingLibrary) { return @{ value = @() } }
    return @{ value = @(@{ id = 'drive+id'; webUrl = 'https://contoso.sharepoint.com/sites/Team/Shared%20Documents' }) }
   }
   if ($Method -eq 'Put') {
    if ($global:uploadTestFailPut) { throw 'Upload denied' }
    return @{ id = 'uploaded' }
   }
   throw "Unexpected request: $Uri"
  }
 }

 It 'uploads to the matching library on a later page using the bearer token and encoded path' {
  $result = Send-SharepointFile -LibraryURL 'https://contoso.sharepoint.com/sites/Team/Shared%20Documents' -FolderPath 'Reports & data/Monthly' -FilePath $script:filePath -ContentType 'text/csv' -Token $script:token
  $result.id | Should Be 'uploaded'
  $upload = @($global:uploadTestCalls | Where-Object Method -eq 'Put')
  $upload.Count | Should Be 1
  $upload[0].Uri | Should Be 'https://graph.microsoft.com/v1.0/drives/drive%2Bid/root:/Reports%20%26%20data/Monthly/report%20%231.csv:/content'
  $upload[0].Headers.Authorization | Should Be 'Bearer test-access-token'
  $upload[0].InFile | Should Be $script:filePath
  $upload[0].ContentType | Should Be 'text/csv'
 }

 It 'uploads to the library root when no folder is specified' {
  Send-SharepointFile -LibraryURL 'https://contoso.sharepoint.com/sites/Team/Shared%20Documents' -FilePath $script:filePath -Token $script:token | Out-Null
  $upload = $global:uploadTestCalls | Where-Object Method -eq 'Put'
  $upload.Uri | Should Be 'https://graph.microsoft.com/v1.0/drives/drive%2Bid/root:/report%20%231.csv:/content'
 }

 It 'fails without uploading when the library does not exist' {
  $global:uploadTestMissingLibrary = $true
  { Send-SharepointFile -LibraryURL 'https://contoso.sharepoint.com/sites/Team/Shared%20Documents' -FilePath $script:filePath -Token $script:token } | Should Throw 'was not found'
  @($global:uploadTestCalls | Where-Object Method -eq 'Put').Count | Should Be 0
 }

 It 'propagates upload failures' {
  $global:uploadTestFailPut = $true
  { Send-SharepointFile -LibraryURL 'https://contoso.sharepoint.com/sites/Team/Shared%20Documents' -FilePath $script:filePath -Token $script:token } | Should Throw 'Upload denied'
 }

 It 'rejects expired tokens before making requests' {
  $script:token.expires_on = [DateTimeOffset]::UtcNow.AddMinutes(-1)
  { Send-SharepointFile -LibraryURL 'https://contoso.sharepoint.com/sites/Team/Shared%20Documents' -FilePath $script:filePath -Token $script:token } | Should Throw 'Token expired'
  $global:uploadTestCalls.Count | Should Be 0
 }

 It 'rejects folder paths that could resolve to a different destination' {
  { Send-SharepointFile -LibraryURL 'https://contoso.sharepoint.com/sites/Team/Shared%20Documents' -FolderPath 'Reports/../Other' -FilePath $script:filePath -Token $script:token } | Should Throw 'path segments'
  $global:uploadTestCalls.Count | Should Be 0
 }

 It 'rejects files larger than the Graph single-request limit' {
  Mock Get-Item -ModuleName iClic { [pscustomobject]@{ Length = 250MB + 1; PSIsContainer = $false } }
  { Send-SharepointFile -LibraryURL 'https://contoso.sharepoint.com/sites/Team/Shared%20Documents' -FilePath $script:filePath -Token $script:token } | Should Throw '250 MB limit'
  $global:uploadTestCalls.Count | Should Be 0
 }
}
