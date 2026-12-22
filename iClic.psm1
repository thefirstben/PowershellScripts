#region SECTION : Notes

#   Type of indentation : K&R 1TBS
# Add de Beep to functions / commands
#   [console]::Beep()
# Mod default error output :
#   $ErrorView="CategoryView"
#   $ErrorView="Normal"
# List all Profiles
#   $PROFILE | Format-List * -Force
# To Test Function parameters : Show-Command
# To log all commands
#   $outputfile="d:\iClicLog_"+(get-date -uformat "%Y%m%d")+".log"
#   Start-Transcript -path $outputfile -append
# Change Security Protocol of NetFramework
#   [System.Net.ServicePointManager]::SecurityProtocol
#   [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]'Tls,Tls11,Tls12'
# Remote Launch Function
#   Invoke-Command -ScriptBlock ${function:FUNCTIONNAME} -ComputerName $ServerName
# Add NuGet as package source
#   Register-PackageSource -Name NuGet.Org -Location https://www.nuget.org/api/v2 -ProviderName NuGet
# See security applied to PsSession and update them if needed
#   List : Get-PSSessionConfiguration
#   Modify : Set-PSSessionConfiguration -showSecurityDescriptorUI
# To pass variable from a function to the inside of a function use Splatting:
#   https://docs.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_splatting
#   Example with AzCli : Get-AzureServicePrincipal
#   Example with standard PowerShell cmdlet : Get-NetStat
# Create Objects
#   $Lic_List=@()
#   $Lic_List+=[pscustomobject]@{Name="Windows Server 2016 Datacenter";Key="1"}
#   $Lic_List+=[pscustomobject]@{Name="Windows Server 2016 Standard (MSDN)";Key="2"}
# Add comment only if verbose is set
#  $PSCmdlet.MyInvocation.BoundParameters["Verbose"].IsPresent
# Added --only-show-errors on all Az AD Cmdlets until the migration is dones to Microsoft Graph
# Azure Query filter
#  az account list --all --query "[?id=='$ObjectID'].{id:id, name:name}"
# To add dynamic number of values (Example to show all tags)
#  Get-MDCConfiguration
# Example to add all Members to an Object without knowing the name first
#  $TagList = [PSCustomObject]@{}
#  $_.Tags | ForEach-Object { $TagList | Add-Member -MemberType NoteProperty -Name ($_ -split ":")[0] -Value ($_ -split ":")[1] }
# Check Get-AzureADObjectInfo to see Error Management for AzCli cmdlines
# Methods to look into a hastable from slowest to fastest
#  Measure-Command {$AppRegistrationExpiration.apptags | Where-Object {$_.Contact -eq "$ValueToSearch"}}
#  Measure-Command {$AppRegistrationExpiration.apptags.Where{$_.Contact -eq "$ValueToSearch"}}
#  Measure-Command {$AppRegistrationExpiration[$AppRegistrationExpiration.apptags.indexof($ValueToSearch)]} # WARNING INDEXOF RETURN -1 IF NO VALUE FOUND
#  Best method : Convert to hashTable
#  $TotoHash = @{} ; $toto | ForEach-Object { $TotoHash[$_.ID] = $_ }
#  Much better way to convert to Hash :  $TotoHash = $toto | Group-Object -Property ID -AsHashTable
#  measure-command {$TotoHash[$TotoHash.ContainsKey("$KeyValueToCheck")]}
# AzCLI Token Management
#  To use Current user token for Az : $UserToken = az account get-access-token
# Re-Use Parameter in subfunction : $PSBoundParameters
# Console history found here : (Get-PSReadLineOption).HistorySavePath
# To generate Self Signed Certificate : $Certificate=New-SelfSignedCertificate -Subject "$($env:username)" -CertStoreLocation "Cert:\CurrentUser\My" -KeyExportPolicy NonExportable -KeySpec Signature -KeyLength 2048 -KeyAlgorithm RSA -HashAlgorithm SHA256 -NotAfter $((get-date).addmonths(6))
# To generate Self Signed Certificate for App Registration : $Certificate=New-SelfSignedCertificate -Subject "$AppName" -CertStoreLocation "Cert:\CurrentUser\My" -KeySpec Signature -KeyLength 2048 -KeyAlgorithm RSA -HashAlgorithm SHA256 -NotAfter $((get-date).addmonths(6))
# Export Cert : $Certificate | Export-Certificate -Type CERT -FilePath "$AppName.cer"
# Export PFX : $Password = New-Password ;  $Certificate | Export-PfxCertificate -FilePath "$AppName.pfx" -Password (ConvertTo-SecureString -String $Password -Force -AsPlainText)
# Full EXPORT : $AppName = "AppName" ; $Password = New-Password ;  gci cert:\CurrentUser\My | ? Subject -like "*$AppName" | Export-PfxCertificate -FilePath "$AppName.pfx" -Password (ConvertTo-SecureString -String $Password -Force -AsPlainText)
# Default Catch : Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
# Catch with Graph : $_.ErrorDetails.Message
# Query in Azure without any specific module, check example : Get-AzureManagementGroups

#endregion SECTION : Notes
#region SECTION : Required External Modules

# ActiveDirectory for : Set-AdUser, Get-AdUser etc.
# For Azure : Azure CLI or Microsoft.Graph
# For Exchange Management : ExchangeOnlineManagement
# For SQL Management : SqlServer
# To store secure data in Credential Manager : TUN.CredentialManager or in PS Store : Microsoft.PowerShell.SecretManagement AND Microsoft.PowerShell.SecretStore
# Module to NOT use : MSAL.PS - Avoid using this module as this generates conflicts with other MS Modules (example : ExchangeOnlineManagement)

#endregion SECTION : Required Modules
#region SECTION : Display Functions

Function Title { # Used to manage the title of the Powershell Window
 Param (
  $PostMsg
 )
 # $Host.UI.RawUI.WindowTitle = "PowerShell " + (get-host).Version.Major + "." + (get-host).Version.Minor + " $username`@$($env:computername)" + " (" + $pwd.Provider.Name + ") " + $pwd.Path
 if (Assert-IsAdmin) {$TitleAdmin="[*]"} else {$TitleAdmin=""}
 if (! $([Environment]::Is64BitProcess)) {$TitleArchitecture="<32>"} else {$TitleArchitecture=""}
 # $TitleUsername=$env:USERNAME
 if ($IsWindows) {
  $WHOAMI = whoami /UPN 2>$null
  $TitleUsername = if ($WHOAMI) {($WHOAMI -split("@"))[0]} else { [System.Environment]::UserName }
  $TitleUserDomain = $env:USERDOMAIN
  $TitleHostname = $env:COMPUTERNAME
 } else {
  $TitleUsername = [System.Environment]::UserName
  $TitleUserDomain = if ($env:USERDOMAIN) { $env:USERDOMAIN } elseif ($env:HOSTNAME) { $env:HOSTNAME } else { 'local' }
  $TitleHostname = [System.Net.Dns]::GetHostName()
 }
 $TitleUserInfo="[$TitleUsername`@$TitleUserDomain`|$TitleHostname]"
 #Check if in RemoteSession
 if (! $PSSenderInfo) {
  # $HostInfo=get-host
  # $TitlePsVersion="PS$($psversiontable.PSVersion)"
 }
 #Add this to be able to import profile in parallele PS commands (Noninteractive check do not work)
 try {
  $Host.UI.RawUI.WindowTitle = "$TitleUserInfo$TitleAdmin$TitlePsVersion$PostMsg$TitleArchitecture"
 } catch {
  Write-Error "Nothing here"
 }
}
Function prompt { # Used to have a "pretty" Powershell prompt showing important info

 # $backcolor=[console]::backgroundcolor
 # $frontcolor=[console]::foregroundcolor

 #When using admin session :
 if ($IsLinux -or $IsMacOS) {
  $promptcolor="green"
  $ColorGray="Gray"
  $P_UserName=$username
  $P_UserDomain = if ($env:USERDOMAIN) { $env:USERDOMAIN } else { 'local' }
  $P_ComputerName=[System.Net.Dns]::GetHostName().ToLower()
 } else {
   if( Assert-IsAdmin ) { $promptcolor = "red" } else {$promptcolor = "green"}
   if ($PSSenderInfo) {$promptcolor = "Magenta"}
   $ColorGray = "DarkGray"
   # $P_UserName = $env:USERNAME
   $WHOAMI = whoami /UPN 2>$null
   $P_UserName = if ($WHOAMI) {($WHOAMI -split("@"))[0]} else {[System.Environment]::UserName}
   $P_UserDomain = $env:USERDOMAIN
   $P_ComputerName = $($env:COMPUTERNAME).tolower()
 }

 # Show providername if you are outside FileSystem
 if ($($pwd.Provider.Name) -ne "FileSystem") {
  Write-Colored $ColorGray -ColoredText "[" -nonewline
  Write-Colored "Gray" -ColoredText $($pwd.Provider.Name) -nonewline
  Write-Colored $ColorGray -ColoredText "]"
 }

 # $userathostname="$P_UserName@$P_ComputerName"
 write-colored $ColorGray -ColoredText "[$(get-date -uformat '%Y-%m-%d %T')] [" -nonewline
 write-colored $promptcolor -ColoredText $P_UserName -nonewline
 write-colored $ColorGray -ColoredText "@" -nonewline
 write-colored $promptcolor -ColoredText $P_UserDomain -nonewline
 write-colored $ColorGray -ColoredText "|" -nonewline
 write-colored $promptcolor -ColoredText $P_ComputerName -nonewline
 write-colored $ColorGray -ColoredText "] " -nonewline
 # write-colored $ColorGray -ColoredText "] "

 $CurrentPath = "$($executionContext.SessionState.Path.CurrentLocation)" -replace "Microsoft.PowerShell.Core\\FileSystem::",""

 #If Remote Session
 if ($PSSenderInfo) {
  # $cn = $env:computername
  $cn = $PSSenderInfo.ConnectionString -replace ".*://","" -replace ":.*",""

  # generate backspaces to cover [computername]: pre-prompt printed by powershell
  $backspaces = "`b" * ($cn.Length + 4)

  # compute how much extra, if any, needs to be cleaned up at the end
  $remainingChars = [Math]::Max(($cn.Length + 4) - $CurrentPath.Length, 0)
  $tail = (" " * $remainingChars) + ("`b" * $remainingChars)
  # Check Ascii table for consolas font : https://www.fileformat.info/info/unicode/font/consolas/list.htm
  $EndChar=[char]0x25BA

  "${backspaces}${CurrentPath}${tail} $EndChar "
 } else {
  # Backspace last \ and write >
  # write-colored $promptcolor -NonColoredText ${CurrentPath} -ColoredText " >" -nonewline ; return " "
  # Added cariage return (need to add backspace to avoid PS>)
  write-colored $promptcolor -NonColoredText ${CurrentPath} -ColoredText " >" ; return "`b"

 }

 # Title $($myinvocation.Line)
}
Function Question { # Function to ask simple yes/no question
 Param (
  $message,
  [int]$defaultChoice=0,
  $helpforYes="No Information",
  $helpforNo="No Information",
  $title=""
 )
 # For default choice : -1 for none, 0 for yes, 1 for N
 $yes = New-Object System.Management.Automation.Host.ChoiceDescription "&Yes", $helpforYes
 $no = New-Object System.Management.Automation.Host.ChoiceDescription "&No", $helpforNo
 $options = [System.Management.Automation.Host.ChoiceDescription[]]($yes, $no)
 $result = $host.ui.PromptForChoice($title, $message, $options, $defaultChoice)
 if ($result -eq 0) {
  return $true
 } else {
  return $false
 }
}
Function Banner { # Prints a default banner
 Param (
  [string]$title
 )
 $date=get-date -uformat "%Y-%m-%d"
 Write-Blank
 Write-StarLine
 if ( $title ) { Write-Centered $title }
 Write-Centered "User $username"
 Write-Centered "Server $($env:COMPUTERNAME)"
 Write-Centered "$date"
 Write-StarLine
 Write-Blank
}
Function ClearProgressBar { # Remove Powershell process bar which sometimes is not closed
 for ($i = 1; $i -le 100; $i++ ) {write-progress -activity "Finishing" -status "$i% Complete:" -percentcomplete $i -Completed}
}
Function PSWindowResize { # Used to resize the Powershell Window
 Param (
  $windowsize="100"
 )
 #Console Size
 try {
  [console]::windowwidth=$windowsize
  [console]::SetBufferSize($windowsize,"999")
 # [console]::windowheight=(get-host).UI.RawUI.MaxPhysicalWindowSize.Height
 } catch {
  Write-Error "Nothing here"
 }
}
Function PSWindowsColors { # Used to change default Powershell colors
 Param (
  [switch]$Dark=$false
 )
 #Console Colors
 if ($Dark) { $BG_Color="Black" ; $FG_Color="white" } else { $BG_Color="white" ; $FG_Color="Black" }
 # if (! (Assert-MinPSVersion 7 -Silent)) {$BG_Color = "White" ; $FG_Color = "Black"}
 [console]::backgroundcolor=$BG_Color
 [console]::foregroundcolor=$FG_Color
 if ( ! (Assert-MinPSVersion 5 -CurrentFunction $($MyInvocation.MyCommand)) ) {return}
 try {
  $host.PrivateData.ErrorBackgroundColor = $BG_Color
 } catch {
  Write-Error "Nothing here"
 }
}
Function Progress { # Default progress function, used to show a progress of something that may take time
 Param (
  $Message,
  $Value,
  [Switch]$PrintTime
 )
 try {
  $blanklinesize=" "*([console]::windowwidth -2)
 } catch {$blanklinesize=" "*100}
 if ($PrintTime) {
  $Time="$(Get-Date -uformat '%Y-%m-%d %T') | "
 } else {
  $Time=""
 }
 Write-Colored -Color $defaultblue -NonColoredText "`r$blanklinesize" -nonewline
 Write-Colored -Color $defaultblue -NonColoredText "`r$Time$Message" -ColoredText $Value -nonewline
}
Function ProgressClear { # Clear progress when a progress is done
 try {
  $blanklinesize=" "*([console]::windowwidth -2)
 } catch {$blanklinesize=" "*100}
 Write-Colored -Color $defaultblue -NonColoredText "`r$blanklinesize" -nonewline
}
Function Align { # Align function depending on the window size
 Param (
  $variable,
  $size,
  $ending=""
 )
 if ($variable.length -lt $size) {$variable=$variable+(" "*($size-$variable.length))+$ending}
 return $variable
}
#endregion SECTION : Display Functions
#region SECTION : Write Functions

Function Write-Centered { # Function to print text centered on the powershell screen
 Param (
  [string]$message,
  [string]$Color = $defaultblue,
  [switch]$NoNewLine=$false
 )
 try {
  $offsetvalue = [Math]::Round(([Console]::WindowWidth / 2) + ($message.Length / 2))
 } catch {
  $offsetvalue=50
 }
 if ($NoNewLine) {$NoNewLineValue="-nonewline"} else {$NoNewLineValue=""}
 Write-Colored -Color $Color -NonColoredText "" ("{0,$offsetvalue}" -f $message) $NoNewLineValue
}
Function Write-StarLine { # Print a line of a specific character
 Param (
  $character,
  $color="Blue"
 )
 if (!$character){$character="*"}
 try {
  $starsize=$character * ([console]::windowwidth - 2)
 } catch {
  $starsize=$character * 100
 }
 Write-Centered $starsize $color
}
Function Write-Blank { # Print a blank line (\n equivalent)
 Write-Host
}
Function Write-Colored { # Advanced Write-Host function which can be used to print to a file at the same time as the screen
 Param (
  $Color=$defaultblue,
  $NonColoredText,
  $ColoredText,
  [switch]$NoNewLine=$false,
  [Switch]$PrintDate,
  $filepath
 )
 If (! $Color) { $Color = "Cyan" }
 if ($PrintDate) {
  $Date="$(get-date -uformat '%Y-%m-%d %T') " } else { $Date= ""
 }
 write-host -nonewline "$Date$NonColoredText"
 if ($NoNewLine) {
  write-host -nonewline -foregroundcolor $Color $ColoredText
 } else {
  write-host -foregroundcolor $Color $ColoredText
 }
 if ($filepath) {
  write-output "$Date$NonColoredText $ColoredText" | out-file -append $filepath
 }
}
#endregion SECTION : Write Functions
#region SECTION : Format conversion Function

Function Format-FileSize {
 Param (
  $size
 )
 If ($size -gt 1TB) {[string]::Format("{0:0.00} TB", $size / 1TB)}
 ElseIf ($size -gt 1GB) {[string]::Format("{0:0.00} GB", $size / 1GB)}
 ElseIf ($size -gt 1MB) {[string]::Format("{0:0.00} MB", $size / 1MB)}
 ElseIf ($size -gt 1KB) {[string]::Format("{0:0.00} kB", $size / 1KB)}
 ElseIf ($size -gt 0) {[string]::Format("{0:0.00} B", $size)}
 Else {""}
}
Function Format-Color {
 Param (
  [hashtable] $Colors = @{}
 )
 #To add color to a table depending on a patern
 $lines = ($input | Out-String) -replace "`r", "" -split "`n"
 foreach($line in $lines) {
  $color = ''
  foreach($pattern in $Colors.Keys){ if ($line -match $pattern) { $color = $Colors[$pattern] }}
  Write-Colored -Color $Color -NonColoredText "" $line
 }
}
Function Format-TypeServices {
 Param (
  [Parameter(Mandatory)]$Service,
  [switch]$formattable=$false
 )
 # if ($_.displayname -eq $_.name) { $RealName=(get-service -ComputerName $servername -name $_.name).DisplayName } else {$RealName=$_.displayname}
 if ( ! $Service.startname) { $LoginName="Unknown"} else {$LoginName=$Service.startname}
 if ( ! $Service.CommandLine) { if ( ! $Service.PathName) { $CommandLine="Unknown" } else {$CommandLine=$Service.PathName} } else {$CommandLine=$Service.CommandLine}

 # write-colored "Magenta" "" ($RealName,"(",$_.name,")")
 if (! $formattable) {
  write-colored -Color "Magenta" -ColoredText ($Service.displayname,"(",$Service.name,")")
  Write-Colored -Color $defaultblue -NonColoredText " Start Mode : " $Service.startmode -nonewline
  Write-Colored -Color $defaultblue -NonColoredText " | Status : " $Service.state -nonewline
  Write-Colored -Color $defaultblue -NonColoredText " | Login Name : " $LoginName
  Write-Colored -Color $defaultblue -NonColoredText " CommandLine : " $CommandLine
 } else {
  $obj=@()
  $obj+=[pscustomobject]@{
   DisplayName=$Service.displayname
   name=$Service.name
   startmode=$Service.startmode
   state=$Service.state
   LoginName=$LoginName
   CommandLine=$CommandLine
  }
  return $obj
 }
}
Function Format-TypeDNS {
 Param (
  $NSLOOKUP_RESULT
 )
 #Put all on one line then replace multiple spaces with one then replace tabs with ; then replace ,, with a ! then remove ending , and finally split lines containing !
 # $NSLOOKUP_RESULT=($NSLOOKUP_RESULT -join "," -replace '\s+', ' ' -replace ",\t",";" -replace ",,","!" -replace ",$","").split("!")
 # $NSLOOKUP_RESULT=($NSLOOKUP_RESULT -join "," -replace '\s+', ' ' -replace ",\t",";" -replace ",,","!" -replace ",$","").split("!")
 $NSLOOKUP_RESULT=($NSLOOKUP_RESULT -join "," -replace "\s+"," " -replace ",\t",";" -replace ",,","" -replace ",$","" -replace "Name:","SplitHereName:" -split "SplitHere")
 #Get DNS Server Info
 $DNSServerNAME=($NSLOOKUP_RESULT | Select-string -pattern "Server: ").line.split(',')[0].TrimStart("Server:").trim()
 $DNSServerIP=($NSLOOKUP_RESULT | Select-string -pattern "Server: ").line.split(',')[1].TrimStart("Address:").trim()
 #Get Server Name (with Name: (space) it does not work)
 $ServerNAME=($NSLOOKUP_RESULT | Select-string -pattern "Name: ").line.split(',')[0].TrimStart("Name:").trim()
 #Get Server IP
 $NumberOfIP=($NSLOOKUP_RESULT | Select-string -pattern "Name: ").line.split(',').Count
 $IpLOOP=1

 #Create a list
 $ServerIPv4 = New-Object System.Collections.Generic.List[System.Object]
 $ServerIPv6 = New-Object System.Collections.Generic.List[System.Object]
 while ( $IpLOOP -lt $NumberOfIP ) {
  $ServerIP=($NSLOOKUP_RESULT | Select-string -pattern "Name: ").line.split(',')["$IpLOOP"].TrimStart("Address:").trim()
  if ( ([ipaddress]$ServerIP).AddressFamily -eq "InterNetwork" ) { $ServerIPv4.add($ServerIP) } elseif ( ([ipaddress]$ServerIP).AddressFamily -eq "InterNetworkV6" ) { $ServerIPv6=$ServerIP}
  $IpLOOP++
 }

 if (! $ServerIPv6) {$ServerIPv6="N/A"}

 $returnvalue = New-Object PsObject
 Add-Member -InputObject $returnvalue -MemberType NoteProperty -Name "DNSServerNAME" -value "$DNSServerNAME"
 Add-Member -InputObject $returnvalue -MemberType NoteProperty -Name "DNSServerIP" -value "$DNSServerIP"
 Add-Member -InputObject $returnvalue -MemberType NoteProperty -Name "ServerNAME" -value "$ServerNAME"
 Add-Member -InputObject $returnvalue -MemberType NoteProperty -Name "ServerIPv4" -value "$ServerIPv4"
 Add-Member -InputObject $returnvalue -MemberType NoteProperty -Name "ServerIPv6" -value "$ServerIPv6"
 return $returnvalue
}
Function Format-TypeGPO {
 Param (
  $gpresult,
  $policy
 )
 $TabSize = 25

 $POLICYTOCHECK=$gpresult | Select-String "$policy" -context 0,1
 if ($null -eq $gpresult ) {write-Colored -Color "Red" (Align -Variable $policy -Size $Tabsize -Ending " : ") "UNABLE TO CHECK GPOs - Please run script as Admin";return}
 if ($null -eq $POLICYTOCHECK) {write-Colored -Color "Red" (Align -Variable $policy -Size $Tabsize -Ending " : ") "NOT CONFIGURED (KO)" -foregroundcolor "red";return}

 #GetPosition of ":" | Get only end of name of GPO
 #$position=$POLICYTOCHECK.Line.indexof(":")
 #$policy=( $POLICYTOCHECK.Line.substring($position+1).trim() ).split('\')[-1]

 #Get Policy Value
 $value=$POLICYTOCHECK.Context.DisplayPostContext | Out-String

 #Check Policy Value
 if ( $policy -eq "MaxCompressionLevel" -and $value.Contains("3, 0, 0, 0")) {Write-colored "darkgreen" (Align -Variable $policy -Size $Tabsize -Ending " : ") "ENABLED (OK)" ; return}

 if ($value.Contains("1, 0, 0, 0")) {Write-colored "darkgreen" (Align -Variable $policy -Size $Tabsize -Ending " : ") "ENABLED (OK)"} -Size else -Ending {
  If ($value.Contains("0, 0, 0, 0")) {write-Colored -Color "Red" (Align -Variable $policy -Size $Tabsize -Ending " : ") -Size "DISABLED -Ending (KO)"}
  else {write-Colored -Color "Red" (Align -Variable $policy -Size $Tabsize -Ending " : ") "ERROR DURING CHECK - PLEASE -Size CHECK -Ending MANUALLY"}
 }
}
Function Format-TypeMSDTC {
 Param (
  $ValueToCheck,
  $ValueText
 )
 if ( $ValueToCheck ) {
  write-colored "darkgreen" "" "$ValueText : 1"
 } else {
  write-Colored -Color "Red" "" "$ValueText : 0"
 }
}
Function Format-TypeLogcat {
 Process {
  if ($_) {
   $color = "black"
   if($_ -like "* V *"){ $color = "darkgray"}
   elseif($_ -like "* D *") { $color = "darkgreen"}
   elseif($_ -like "* I *") { $color = "gray" }
   elseif($_ -like "* w *") { $color = "magenta" }
   elseif($_ -like "* E *") { $color = "red" }
   elseif($_ -like "* F *") { $color = "yellow" }
   write-colored "$color" "" $_
  }
 }
}
Function Format-PrintLineByLine {
 Param (
  $variable,
  $color
 )
 $tmpcolor=[console]::foregroundcolor
 [console]::foregroundcolor=$color
 $variable
 [console]::foregroundcolor=$tmpcolor
}
Function Format-ADUserExtract {
 Param (
  $ADUserInfo
 )
 $ADUserInfo | Select-Object SamAccountName,EmployeeNumber,GivenName,Surname,DisplayName,EmailAddress,autocontactBirthdayDate,
  HomePhone,mobile,personalTitle,Department,OfficePhone,telephoneNumber,MobilePhone,Fax,
  @{name="ManagerFirstName,ManagerLastName";expression={Split-FirstAndLastName($_.Manager.split(",")[0].split("=")[1])}},
  StreetAddress,physicalDeliveryOfficeName,PostalCode,Country,autocontactMatricule,Company,targetAddress,Description,
  @{name="OU";expression={$_.CanonicalName -replace '/[^/]+$'}},proxyAddresses,info,UserPrincipalName,ServerName
}
Function Format-Date {
 Param (
  $Date,
  $DateFormat='%Y-%m-%d %T'
 )
 try {
  $ReturnValue=get-date -uformat $DateFormat $Date -ErrorAction SilentlyContinue
  if (! ($(get-date $ReturnValue) -eq 0)) { return $ReturnValue }
 } catch {
  Write-Verbose "Catched error $($_)"
 }
}
#endregion SECTION : Format conversion Function
#region SECTION : Convert Function

Function Convert-DateSpecific {
 Param (
  $Date,
  $EntryFormat="dd/MM/yyyy H:mm"
 )
 Format-Date $([datetime]::ParseExact($date, $EntryFormat, [cultureinfo]::InvariantCulture))
}
Function Convert-TimeZones {
 Param (
  $time,
  $fromTimeZone,
  $toTimeZone
 )
 Function ConvertTime($time, $fromTimeZone, $toTimeZone) {
   $oFromTimeZone = [System.TimeZoneInfo]::FindSystemTimeZoneById($fromTimeZone)
   $oToTimeZone = [System.TimeZoneInfo]::FindSystemTimeZoneById($toTimeZone)
   $utc = [System.TimeZoneInfo]::ConvertTimeToUtc($time, $oFromTimeZone)
   $newTime = [System.TimeZoneInfo]::ConvertTime($utc, $oToTimeZone)
   return $newTime
 }
 Function ConvertUTC ($time, $fromTimeZone){
   $oFromTimeZone = [System.TimeZoneInfo]::FindSystemTimeZoneById($fromTimeZone)
   $utc = [System.TimeZoneInfo]::ConvertTimeToUtc($time, $oFromTimeZone)
   return $utc
 }
 if ($toTimeZone){
   [datetime]$time = $time
   $toUTC = ConvertUTC -time $time -fromTimeZone $fromTimeZone
   $toNewTimeZone = ConvertTime -time $time -fromTimeZone $fromTimeZone -toTimeZone $toTimeZone
   Write-Host ("Original Time ({0}): {1}" -f $fromTimeZone, $time)
   Write-Host ("UTC Time: {0}" -f $toUTC)
   Write-Host ("{0}: {1}" -f $toTimeZone, $toNewTimeZone)
 } else {
   if (!($time)) {
     $fromTimeZone = (([System.TimeZoneInfo]::Local).Id).ToString()
     $time = [DateTime]::SpecifyKind((Get-Date), [DateTimeKind]::Unspecified)
   }
   else { [datetime]$time = $time }
   Write-Host ("Original Time - {0}: {1}" -f $fromTimeZone, $time)
   $toUTC = ConvertUTC -time $time -fromTimeZone $fromTimeZone
   $times = @()
   foreach ($timeZone in ([system.timezoneinfo]::GetSystemTimeZones()))
   {
    $times += (New-Object psobject -Property @{'Name' = $timeZone.DisplayName; 'ID' = $timeZone.id; 'Time' = (ConvertTime -time $time -fromTimeZone $fromTimeZone -toTimeZone $timeZone.id); 'DST' = $timeZone.SupportsDaylightSavingTime})
   }
   $times | Sort-Object Time | Format-Table -Property * -AutoSize
 }
}
Function Convert-StringToBase64UTF8 {
 Param (
  $ValueToEncode
 )
 [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($ValueToEncode))
}
Function Convert-Base64UTF8ToString {
 [CmdletBinding()]
 param(
  [Parameter(Mandatory, ValueFromPipeline)][string]$ValueToDecode
 )
 process {
  [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($ValueToDecode)) | ConvertFrom-Json
 }
}
Function Convert-BytesToHex {
 Param (
  $GUID
 )
 ($GUID -split " " | ForEach-Object {[convert]::tostring($_,16)}) -join " "
}
Function Convert-HexToBytes {
 Param (
  $HEX
 )
 ($HEX -split " " | ForEach-Object {[convert]::ToInt32($_,16)})
}
Function Convert-BytesToGUID {
 Param (
  $ByteArray
 )
 [Guid]$ByteArray
}
Function Convert-GUIDToBytes {
 Param (
  $GUID
 )
 $GUID.ToByteArray()
}
Function Convert-HexToASCII {
 Param (
  $HEX
 )
 ($HEX -split " " | ForEach-Object {[char][byte]"0x$_"}) -join ''
}
Function Convert-GUIDToImmutableID {
 [CmdletBinding()]
 [OutputType([String])]
 Param (
  [Parameter(Mandatory = $true, ValueFromPipeline = $true)]$Guid
 )
 process {
  [Convert]::ToBase64String([guid]::New($Guid).ToByteArray())
 }
}
Function Convert-ImmutableIDToGUID {
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $true, ValueFromPipeline = $true)]$ImmutableID
 )
 process {
  ([Guid]([Convert]::FromBase64String("$ImmutableID"))).GUID
 }
}
function Convert-SIDToAzureObjectId { # Get Azure ObjectID From SID (based on : https://github.com/okieselbach/Intune/blob/master/Convert-AzureAdSidToObjectId.ps1)
 param(
  [String] $Sid
 )
 $text = $sid.Replace('S-1-12-1-', '')
 $array = [UInt32[]]$text.Split('-')

 $bytes = New-Object 'Byte[]' 16
 [Buffer]::BlockCopy($array, 0, $bytes, 0, 16)
 [Guid]$guid = $bytes

 return $guid
}
function Convert-AzureObjectIDToSID {
 [CmdletBinding()]
 [OutputType([String])]
 param(
  [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
  [Guid]$ObjectID
 )
 process {
  $bytes = $ObjectID.ToByteArray()
  $array = New-Object 'UInt32[]' 4
  [Buffer]::BlockCopy($bytes, 0, $array, 0, 16)
  'S-1-12-1-' + ($array -join '-')
 }
}
Function Convert-MacAddressFormat { # Convert Mac format to proper format [ Thanks Gemini ]
    <#
    .SYNOPSIS
        Converts a MAC address string to a standard format with colons.
    .DESCRIPTION
        This function takes a string representing a MAC address, removes any existing separators (hyphens or colons),
        validates that it contains exactly 12 hexadecimal characters, and then formats it with a colon every two characters.
    .PARAMETER MacAddress
        The MAC address string to be converted. It can be with or without separators.
    .EXAMPLE
        PS> ConvertTo-MacAddress -MacAddress "001122334455"
        00:11:22:33:44:55
    .EXAMPLE
        PS> ConvertTo-MacAddress -MacAddress "AA-BB-CC-DD-EE-FF"
        AA:BB:CC:DD:EE:FF
    .EXAMPLE
        PS> ConvertTo-MacAddress -MacAddress "aabbccddeeff"
        aa:bb:cc:dd:ee:ff
    .EXAMPLE
        PS> ConvertTo-MacAddress -MacAddress "00112233445Z"
        ERROR: Invalid character found in MAC address. Only hexadecimal characters (0-9, A-F) are allowed.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$MacAddress,
        $JoinCharacter = ":"
    )

    # Remove any existing separators (hyphens or colons)
    $cleanedMac = $MacAddress -replace '[:-]'

    # Check if the cleaned string contains only valid hexadecimal characters and is 12 characters long
    if ($cleanedMac -notmatch '^[a-fA-F0-9]{12}$') {
        if ($cleanedMac.Length -ne 12) {
            Write-Error "Invalid MAC address length. The input string must resolve to 12 characters after removing separators."
        } else {
            Write-Error "Invalid character found in MAC address. Only hexadecimal characters (0-9, A-F) are allowed."
        }
        return
    }

    # Insert a colon every two characters
    $formattedMac = ($cleanedMac -split '(..)' | Where-Object { $_ }) -join "$JoinCharacter"

    return $formattedMac
}
function ConvertTo-Base64Url {
 param($InputObject)
  # Standard Base64 encoding can contain characters ('+', '/', '=') that are not URL-safe.
  # Base64Url replaces them and removes padding.
  $base64 = [System.Convert]::ToBase64String($InputObject)
  return $base64.Replace('+', '-').Replace('/', '_').TrimEnd('=')
}
Function ConvertFrom-EncodedCommand { # Allows to decode data from PowerShell 'EncodedCommand'
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $true, ValueFromPipeline = $true)][string]$EncodedString
 )
 process {
  try {
   # Decode the Base64 string
   $decodedBytes = [System.Convert]::FromBase64String($EncodedString)

   # PowerShell's -EncodedCommand uses UTF-16LE, which is [System.Text.Encoding]::Unicode
   $decodedString = [System.Text.Encoding]::Unicode.GetString($decodedBytes)

   # Output the decoded string to the pipeline
   $decodedString
  }
  catch {
   Write-Error "Failed to decode string. Ensure it is a valid Base64-encoded string."
  }
 }
}
#endregion SECTION : Convert Function
#region SECTION : Linux equivalent

Function Watch { # 'watch' equivalent
 Param (
  $commandline,
  $timeout="1",
  [switch]$clear,
  [switch]$NoNewLine,
  [switch]$PrintCommand,
  [switch]$HideTime
 )
 # Example : watch "test-port devgrl-01 514" 2 ; watch uptime
 while ($true) {
  if ($clear) {clear-host}
  if (! $HideTime) {Write-Colored -Color $defaultblue -NonColoredText "Test Date/Time : " $(get-date -uformat '%Y-%m-%d %T') -nonewline}

  if ($PrintCommand) {
   if ($NoNewLine) {Write-Colored -Color $defaultblue -NonColoredText " | Command : " $commandline -nonewline ; Write-Colored -Color $defaultblue -NonColoredText " | " -nonewline}
   else { Write-Colored -Color $defaultblue -NonColoredText " | Command : " $commandline}
  } else {
   if ($NoNewLine) {Write-Colored -Color $defaultblue -NonColoredText " | " "" -nonewline}
   else {Write-Colored -Color $defaultblue -NonColoredText " " ""}
  }

  Invoke-Expression $($commandline)
  Start-Sleep $timeout
 }
}
Function Fuser { # 'fuser' equivalent
 Param (
  $relativeFile
 )
 #Who uses what
 try {
 $file = Resolve-Path $relativeFile -ErrorAction Stop
  foreach ( $Process in (Get-Process -ErrorAction Stop)) {
   foreach ( $Module in $Process.Modules) {
    if ( $Module.FileName -like "$file*" ) {
     $Process | Select-Object ID, Path,@{Name="CommandLine";Expression={ (Get-CimInstance Win32_Process -Filter "ProcessId='$($_.ID)'").commandline }}
    }
   }
  }
 } catch {write-Colored -Color "Red" -ColoredText $error[0]}
}
Function Tail { # 'tail' equivalent
 Param (
  $filename,
  $tailsize=10
 )
 if ( ! (test-path $filename)) { write-Colored -Color "Red" "" "Unavailable path : $filename" ; return }
 get-content $filename -wait -tail $tailsize
}
Function Get-TopProcesses { # 'top' equivalent using Get-Process
 Param (
  $NumberOfProcess = 25
 )
 Get-Process | Sort-Object -Descending cpu | Select-Object -First $NumberOfProcess ProcessName,ID,@{N="Memory";E={Format-Filesize $_.PrivateMemorySize}},StartTime,
 @{N="TotalProcessorTime";E={($_.TotalProcessorTime).ToString().Split(".")[0]}},Path | Sort-Object CPU -Descending | Format-Table
}
Function Top { # 'top' equivalent using Windows Counters
 Param (
  $MaxProcess = 25
 )
 $ProcNum = $env:NUMBER_OF_PROCESSORS
 while ($true) {
   $Counter = Get-Counter '\Process(*)\% Processor Time' | `
   Select-Object -ExpandProperty countersamples | `
   Select-Object -Property instancename, cookedvalue | `
   Where-Object {$_.instanceName -notmatch "^(idle|_total|system)$"} | `
    Sort-Object -Property cookedvalue -Descending | `
    Select-Object -First $MaxProcess | Format-Table InstanceName,@{Label='CPU';Expression={($_.Cookedvalue/100/$ProcNum).toString('P')}} -AutoSize
   Clear-Host
   $Counter
 }
}
Function Get-ChildItemBen { # 'ls' equivalent
 Param (
  $Path,
  [ValidateSet("Name","Length","LastWrite","Mode")][string]$Sort,
  [switch]$NoColor
 )
 # Available only in powershell 5 or more : https://docs.microsoft.com/en-us/windows/console/console-virtual-terminal-sequences#span-idtextformattingspanspan-idtextformattingspanspan-idtextformattingspantext-formatting
 # Get Colors : https://docs.microsoft.com/en-us/windows/console/console-virtual-terminal-sequences#text-formatting

 $ErrorActionPreference='Stop'

 try {

 #Test path before anything else
 if ($path) { test-path $path | Out-Null }

 #Set Colors
 $OrigFore = [console]::foregroundcolor
 $CompressedList = @(".7z", ".gz", ".rar", ".tar",".zip",".jar")
 $TextList = @(".csv", ".log", ".markdown", ".srt",".txt",".ini",".pem",".req",".cer")
 $ExecutableList = @(".exe", ".bat", ".cmd", ".py", ".pl", ".ps1",".psm1", ".vbs", ".rb", ".reg", ".fsx", ".sh")
 # $DllPdbList = @(".dll", ".pdb")
 $ConfigsList = @(".cfg", ".conf", ".config", ".json")
 $Multimedia = @(".mp3", ".avi", ".mkv")
 $OfficeDocuments = @(".doc",".xls",".xlsx",".docx",".xml")

 #Search
 $Result = Get-ChildItem -ErrorAction Stop -force -Path $Path | Select-Object Mode,Name,Length,
  @{Label='LastWrite'; Expression={Get-Date $_.LastWriteTime -uformat '%Y-%m-%d %T'}},
  @{Label='Size'; Expression={ if ($_.Length -gt '1') {format-FileSize $_.Length }}},
  @{Label='Type'; Expression={ $Type=$($_.GetType().Name) ; if (! ($Type -like 'DirectoryInfo')) {$Type=$_.Extension.ToLower()};$Type}},Target

 #Sort result
 if ($sort) { $Result=$Result | Sort-Object $sort }

 #Under powershell 5 we cannot colorize Tables so we add a column with color
 if ( ! $(Assert-MinPSVersion -Silent -Version 5)) {
  $Result=$Result | Select-Object *,
   @{Label='Color'; Expression={
    if ($_.Type -eq 'DirectoryInfo') { $color = 'DarkCyan' }
    elseif ($TextList -Contains($_.Type)) {$color = 'Cyan'}
    elseif ($CompressedList -Contains($_.Type)) {$color = 'Yellow'}
    elseif ($ExecutableList -Contains($_.Type)) {$color = 'Red'}
    elseif ($ConfigsList -Contains($_.Type)) {$color = 'Cyan'}
    elseif ($Multimedia -Contains($_.Type)) {$color = 'DarkGreen'}
    elseif ($OfficeDocuments -Contains($_.Type)) {$color = 'Green'}
    else {$color = $OrigFore}
    $color
   }}

   if (! ($result.count -eq 0)) {
    #Print Header
    write-colored -Color "DarkGreen" -ColoredText "[----LastWrite----] [Mode]  $(Align '[-Size-]' 10) $(Align '[Name]')"
    $result | ForEach-Object {
     #print text in color
     write-colored -Color $_.Color -ColoredText "$(Align $($_.LastWrite) 19) $(Align $($_.Mode) 7) $(Align -Variable $($_.Size) 10) $($_.Name)"
    }
   }
   return
  }

  $EscapeChar=[char]27
  # When in remote session disable color for alignement
  if ($NoColor -or $PSSenderInfo) {
   $Result | Format-Table LastWrite,Mode,Name,Length,Size,Target
  } else {
   $EscapeChar=[char]27
   $Result | Format-Table LastWrite,
    @{Label = "Mode" ; Expression = {
      if ($($_.Mode).Contains('s')) { $color = '91' } else {$color = '0'}
      "${EscapeChar}[${color}m$($_.Mode)${EscapeChar}[0m"
     }
     },
    @{Label = "Name" ; Expression = {
      if ($_.Type -eq 'DirectoryInfo') { $color = '95' }
      elseif ($TextList.Contains($_.Type)) {$color = '32'}
      elseif ($CompressedList.Contains($_.Type)) {$color = '93'}
      elseif ($ExecutableList.Contains($_.Type)) {$color = '91'}
      elseif ($ConfigsList.Contains($_.Type)) {$color = '94'}
      elseif ($Multimedia.Contains($_.Type)) {$color = '96'}
      elseif ($OfficeDocuments.Contains($_.Type)) {$color = '92'}
      else {$color = '0'}
      "${EscapeChar}[${color}m$($_.Name)${EscapeChar}[0m"
     }
     },Length,Size,Target
  }

 } catch { write-host -foregroundcolor "Red" $Error[0] ; return }

}
Function Get-DiskUsage { # 'du' equivalent
 Param (
  [string]$path="."
 )

 $global:TotalSize=0
 $global:TotalCount=0

 #Added '-Attributes !ReparsePoint' to ignore Links
 Get-ChildItem $path -Attributes !ReparsePoint -Directory -force -ErrorAction SilentlyContinue | ForEach-Object {
  $CurrentFolder=$_
  try {
   # Progress "Checking Folder : " $CurrentFolder
   #Recurse Folder
   Get-ChildItem $_.FullName -Attributes !ReparsePoint -recurse -force -ErrorAction SilentlyContinue |
    measure-object -property length -sum -ErrorAction SilentlyContinue |
    Select-Object  @{Name="Name"; Expression={Progress "Checking Folder : " $_.Directory ; $CurrentFolder}},
            @{Name="Size(Auto)"; Expression={Format-FileSize $_.sum}},
            @{Name="Size"; Expression={$_.Sum ; $global:TotalSize+=$_.Sum}},
            @{Name="Count"; Expression={$_.Count; $global:TotalCount+=$_.Count}}
  } catch {
   Write-Error "Nothing here"
  }

  ProgressClear

 } | Sort-Object -Descending Size

 # Current Files
 Get-ChildItem $path -force -ErrorAction SilentlyContinue -Attributes !Directory |
   measure-object -property length -sum -ErrorAction SilentlyContinue |
   Select-Object  @{Name="Name"; Expression={"."}},
           @{Name="Size(Auto)"; Expression={Format-FileSize $_.sum}},
           @{Name="Size"; Expression={$_.Sum ; $global:TotalSize+=$_.Sum}},
           @{Name="Count"; Expression={$_.Count; $global:TotalCount+=$_.Count}}



 New-Object PSObject -Property @{Name="[Total]";'Size(Auto)'=$(Format-FileSize $global:TotalSize);Size=$global:TotalSize;Count=$global:TotalCount}

}
Function Get-LastReboots { # 'last reboot' equivalent
 Param (
  [switch]$ShowAll,
  $EventID = "6009",
  $Server = $Env:COMPUTERNAME
 )
 # Event ID 6005 (alternate): "The event log service was started." This is synonymous to system startup.
 # Event ID 6006 (alternate): "The event log service was stopped." This is synonymous to system shutdown.
 # Event ID 6008 (alternate): "The previous system shutdown was unexpected." Records that the system started after it was not shut down properly.
 # Event ID 6009 (alternate): Indicates the Windows product name, version, build number, service pack number, and operating system type detected at boot time.

 Try {
  if ($ShowAll) {
   Get-WinEvent -FilterHashtable @{LogName='System';ID="$EventID"} -ComputerName $Server -ErrorAction Stop | Select-Object RecordID,
    @{name="Date";expression={$(get-date -Date $_.TimeCreated -UFormat "%Y-%m-%d %T")}}
  } else {
   (Get-WinEvent -FilterHashtable @{LogName='System';ID="$EventID"} -MaxEvents 1 -ComputerName $Server -ErrorAction Stop | Select-Object RecordID,
    @{name="Date";expression={$(get-date -Date $_.TimeCreated -UFormat "%Y-%m-%d %T")}}).Date
  }
 } Catch {
  Write-Host -Foreground 'Red' $Error[0]
 }

 #  It is also possible to do this using XML :
 #  $xml=@'
 # <QueryList><Query Id="0" Path="System"><Select Path="System">*[System[(EventID=6005)]]</Select></Query></QueryList>
 # '@
 #   Get-WinEvent -FilterXml $xml -MaxEvents $MaxEvents -ComputerName $Server | Select-Object @{Name="Reboots";Expression={Format-Date $_.TimeCreated}}
}
#endregion SECTION : Linux equivalent
#region SECTION : SID Convert

Function Get-SIDFromUser {
 Param (
  [string]$user
 )
 try {
  $objUser = New-Object System.Security.Principal.NTAccount("$user")
  $strSID = $objUser.Translate([System.Security.Principal.SecurityIdentifier])
  $strSID.Value
 } catch {
  Write-Error "Nothing here"
 }
}
Function Get-UserFromSID {
 Param (
  [string] $sid
 )
 # $user=[wmi]"Win32_SID.SID='$sid'"
 try {
  $user=[wmi]"Win32_SID.SID='$sid'"
  if (! $user.AccountName) {$sid} else {$user.AccountName}
 } catch {
  return $sid
 }
}
Function Get-UPNFromADUser {
 Param (
  $User=$Env:USERNAME
 )
 try {
   $objSearcher = New-Object System.DirectoryServices.DirectorySearcher
   $objSearcher.SearchRoot = New-Object System.DirectoryServices.DirectoryEntry
   $objSearcher.PageSize = 1
   $objSearcher.Filter = "(&(objectCategory=User)(SAMAccountName=$User))"
   $objSearcher.SearchScope = "Subtree"
   $objSearcher.PropertiesToLoad.Add("userprincipalname") | Out-Null
   $colResults = $objSearcher.FindAll()
   $colResults[0].Properties.userprincipalname
 } catch {write-Colored -Color "Red" -ColoredText $Error[0]}
}
#endregion SECTION : SID Convert
#region SECTION : Wait for User Interractions

Function WaitForKeyPressAdvanced {
 Param (
  $Message = "Press any key to continue . . . "
 )
 If ($psISE) {
  # The "ReadKey" functionality is not supported in Windows PowerShell ISE ...
  $Shell = New-Object -ComObject "WScript.Shell"
  $Shell.Popup("Click OK to continue.", 0, "Script Paused", 0)
  Return
 }

 write-colored -NonColoredText $Message -nonewline

 $Ignore =
  16, # Shift (left or right)
  17, # Ctrl (left or right)
  18, # Alt (left or right)
  20, # Caps lock
  91, # Windows key (left)
  92, # Windows key (right)
  93, # Menu key
  144, # Num lock
  145, # Scroll lock
  166, # Back
  167, # Forward
  168, # Refresh
  169, # Stop
  170, # Search
  171, # Favorites
  172, # Start/Home
  173, # Mute
  174, # Volume Down
  175, # Volume Up
  176, # Next Track
  177, # Previous Track
  178, # Stop Media
  179, # Play
  180, # Mail
  181, # Select Media
  182, # Application 1
  183 # Application 2

 While ((! $KeyInfo.VirtualKeyCode) -Or $Ignore -Contains $KeyInfo.VirtualKeyCode) { $KeyInfo = $Host.UI.RawUI.ReadKey("NoEcho, IncludeKeyDown") }

 Write-Blank
}
Function WaitForKeyPress {
 write-centered "Press a key to continue" "Red"
 #Below function looses focus when pressing on ALT (ALT+TAB for example)
 # $x = $host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
 #Below function should work correctly
 [void][System.Console]::ReadKey($FALSE)
}
#endregion SECTION : Wait for User Interractions
#region SECTION : Check

Function Assert-IsNumeric {
 Param (
  $Value
 )
 #Check if passed value is numeric (for IP for example)
 return $Value -match "^[\d\.]+$"
}
Function Assert-IsAdmin {
 if ($IsWindows) {
  if( ( New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
   return $true
  } else {
   return $false
  }
 }

 try {
  return ((id -u) -eq 0)
 } catch {
  return $false
 }
}
Function Assert-IsInExchange {
 Param (
  $AdUser
 )
 if ( $(get-mailbox $AdUser -ErrorAction SilentlyContinue) ) {return $true} else {return $false}
}
Function Assert-IsUserInGroup {
 Param (
  $AdUser,
  $AdGroup
 )
 if ((Get-ADUser $AdUser -Properties memberof).memberof -like "*$AdGroup*") { $true } Else { $false }
}
Function Assert-IsComputerInGroup {
 Param (
  $AdComputer,
  $AdGroup
 )
 $ErrorActionPreference='Stop'
 Try {
  if ((Get-ADComputer $AdComputer -Properties memberof).memberof -like "*$AdGroup*") { $True } Else { $False }
 } Catch {
  $False
 }
}
Function Assert-IsFileWritable {
 Param (
  $Filename
 )
 Try { [io.file]::OpenWrite($Filename).close() ; return $true } Catch { return $false }
}
Function Assert-MinPSVersion {
 Param (
  [int]$Version = 5,
  [switch]$Silent,
  $CurrentFunction
 )
 $CurrentPSVersion=$PSVERSIONTABLE.PSVersion.major
 if ($CurrentPSVersion -lt $Version ) {
  if (! $Silent) { Write-Host -ForegroundColor "red" "This function ($CurrentFunction) does not work on powershell lower than $Version" }
  return $false
 } else {
  return $true
 }
}
Function Assert-MinOSVersion {
 Param (
  [int]$OSVersion
 )
 $CurrentOSVersion=(Get-CimInstance -ClassName Win32_OperatingSystem).BuildNumber
 if ( ! $OSVersion ) {Write-Colored -Color $defaultblue -NonColoredText "Current OS Version : " $CurrentOSVersion ; return $true}
 elseif ( [int]$CurrentOSVersion -lt [int]$OSVersion ) { write-Colored -Color "Red" "" "This function does not work on older than Windows Build $OSVersion OS (Current build : $CurrentOSVersion)" ; return $false}
 else {return $true}
}
Function Assert-OSType {
 Param (
  [switch]$PrintMessage
 )
 #Currently Only Check if Workstation OS is being used
 if ( (Get-CimInstance Win32_OperatingSystem).ProductType -eq "1" ) { if ($PrintMessage) {write-Colored -Color "Red" "" "This function does not work on workstation OS"} ; return $false} else {return $true}
}
Function Assert-IsCommandAvailable {
 Param (
  $commandname,
  [switch]$NoError
 )
 if (!$commandname) {Write-Colored -Color "red" -NonColoredText  "" "Provide command name";return}

 if ( !(Get-Command "$commandname" -ErrorAction SilentlyContinue)) {
  if (! $NoError) {Write-Colored -Color "red" -NonColoredText  "" "$commandname is not available (not in path or cmdlet not available)"}
  return $false
 } else { return $true }
}
Function Assert-IsDLLInRegistry {
 Param (
  $DllName,
  [Switch]$Detailed,
  $RegPath="SOFTWARE\Classes\TypeLib"
 )
 if ($Detailed) {
  $ValueFound=$False
  Get-ChildItem HKLM:\$RegPath -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
   $CurrentProperty=(Get-ItemProperty -Path $_.PsPath)
   if($CurrentProperty -match $DllName) {
    $TypeLibLocation=$_.PsPath.split("\").indexof("TypeLib")
    $CLSID=$_.PsPath.split("\")[$TypeLibLocation+1]
    $Value=$CurrentProperty.'(default)'
    $ValueFound=$True
   }
   [pscustomobject]@{CLSID=$CLSID;ValueFound=$ValueFound;Value=$Value}
  }
 } else {
  reg query HKLM\$RegPath /s /f $DllName | Out-Null
  $Result=$LastExitCode
  if ($Result) { return $False } else { Return $True }
 }
}
Function Assert-IsInAAD {
 Param (
  [Parameter(Mandatory=$true)]$NameOrID, # Works with Name (UPN for users) & ID
  [ValidateSet("Group","User")]$Type="User",
  [switch]$PrintError,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  if ($Type -eq 'Group') {
   $Result = Get-AzureADGroup -Group $NameOrID -HideError -Token $authDetails.Token
  } else {
   $Result = Get-AzureADUserInfo -UPNorID $NameOrID -Token $authDetails.Token
  }
  if ($Result) { return $True } else { return $False }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  return $False
 }
}
Function Assert-IsGUID {
 Param (
  [Parameter(Mandatory)]$Value
 )
 $ObjectGuid = [System.Guid]::empty
 # Returns True if successfully parsed, otherwise returns False.
 if ( [System.Guid]::TryParse($Value,[System.Management.Automation.PSReference]$ObjectGuid) ) { return $true } else {return $false}
}
#endregion SECTION : Check
#region SECTION : Tests

Function Test-Port { # TO DO : ADD UDP TEST : system.Net.Sockets.UDPClient
 Param (
  [Parameter(Mandatory)]$Server,
  [Parameter(Mandatory)]$Port,
  $Timeout=1000,
  [Switch]$UDP
  # [switch]$Verbose
 )
 # Code based on http://poshcode.org/85

 if ( ! (Assert-IsCommandAvailable Resolve-DNSName) ) { Write-Colored -Color "red" -NonColoredText  "Resolve-DNSName if not available, please use Test-PortOld (IPv6 test will not be available)" ; return $false }

 #If it is a name that is used as argument
 try {
  $IPType=([ipaddress]$Server).AddressFamily
 } catch {
  # if ($Server.contains(".")) { $ServerName=$Server.split(".")[0] } else {$ServerName=$Server}
  try {
   $ServerIP=(Resolve-DNSName -ErrorAction Stop $Server)
  } catch {
   if ($Verbose) {Write-Colored -Color "red" -NonColoredText  "Error during dns check : " $error[0]}
   return $false
  }
  #Check if a CNAME responds
  if ($ServerIP.Type -eq "CNAME") {
   #Added [0] when more than one IPv4 answers
   $ServerIP=($ServerIP.IP4Address)[0]
  } else {
   #Added [0] when more than one IPv4 answers
   if ($ServerIP.Count -gt 1) {$ServerIP=($ServerIP | Where-Object {$_.IP4Address})[0]}
   $ServerIP=$ServerIP.ipaddress
  }
  $IPType=([ipaddress]$ServerIP).AddressFamily
 }

 if ($IPType -eq "InterNetwork" ) {
  #OK
 } elseif ($IPType -eq "InterNetworkV6" ) {
  Write-Colored -Color "red" -NonColoredText  "" "Test does not work with IPv6 - Please enter IPv4 $((Resolve-DNSName $Server)[1].ipaddress)"
  return $false
 } else {
  Write-Colored -Color "red" -NonColoredText  "Error while checking IP type : " $error[0]
  return $false
 }

 if ($UDP) {
  $UDPclient = new-Object system.Net.Sockets.Udpclient
  $UDPclient.Connect($Server,$Port)
  $UDPclient.Client.ReceiveTimeout = $Timeout
  $EncodingObject = new-object system.text.asciiencoding
  $byte = $EncodingObject.GetBytes("Anyone there ?")
  [void]$UDPclient.Send($byte,$byte.length)
  $RemoteEndpoint = New-Object system.net.ipendpoint([system.net.ipaddress]::Any,0)
  Try {
   $receivebytes = $UDPclient.Receive([ref]$RemoteEndpoint)
  } Catch {
   if ($Verbose) {Write-Warning "$($Error[0])"}
  }
  If ($receivebytes) {
   if ($Verbose) {
    [string]$returndata = $EncodingObject.GetString($receivebytes)
    $returndata
   }
   return $true
  } Else {
   if ($Verbose) {Write-Colored -Color "red" -ColoredText "$Server : No response from Port $Port in UDP"}
   return $false
  }
  $UDPclient.close()
 } else {
  # Create TCP Client
  $tcpclient = new-Object system.Net.Sockets.TcpClient

 # Tell TCP Client to connect to machine on Port
 $iar = $tcpclient.BeginConnect($Server,$Port,$null,$null)
 # Set the wait time
 $wait = $iar.AsyncWaitHandle.WaitOne($Timeout,$false)

 #If connection failed return error
 $error.Clear()
 if( ! $wait ) {
  $tcpclient.Close()
  if ($Verbose) {Write-Colored -Color "red" -ColoredText "$Server : No response from Port $Port"}
  return $false
 }

 # Close the connection and report the error if there is one
 $error.Clear()
 try {
  $tcpclient.EndConnect($iar) 2>&1 | out-Null
 } catch {
  Write-Colored -Color "red" -NonColoredText  "" $error[0];return $false
 }
 $tcpclient.Close()

 # If no failure return $true
 return $true
 }
}
Function Test-PortOld {
 Param (
  $server,
  $port,
  $timeout=1000,
  $Verbose
 )
 #Does not require anything
 # Found part of code on http://poshcode.org/85

 if( ! $server -or ! $port ) { write-host -foregroundcolor "Red" "Please enter at least the server name (server = $server) and the port (port= $port) to test" ; return }

 # Create TCP Client
 $tcpclient = new-Object system.Net.Sockets.TcpClient

 # Tell TCP Client to connect to machine on Port
 $iar = $tcpclient.BeginConnect($server,$port,$null,$null)

 # Set the wait time
 $wait = $iar.AsyncWaitHandle.WaitOne($timeout,$false)

 # Check to see if the connection is done
 if( ! $wait ) {
  # Close the connection and report timeout
  $tcpclient.Close()
  if ( $verbose ) { Write-host -foregroundcolor "Red" "Connection Timeout" }
  $failed = $true
 } else {
  # Close the connection and report the error if there is one
  $error.Clear()
  try { $tcpclient.EndConnect($iar) 2>&1 | out-Null } catch {if($verbose){write-host -foregroundcolor "Red" $error[0]};$failed = $true}
  $tcpclient.Close()
 }

 # Return $true if connection Establish else $False
 if($failed){return $false}else{return $true}
}
Function Test-PortList {
 Param (
  [Parameter(Mandatory=$true)]$FilePath
 )
 if ( ! (test-path $FilePath)) { Write-Colored -Color "red" -NonColoredText  "" "Unavailable path : $FilePath" ; return }
 Import-CSV -Encoding UTF8 -Delimiter ";" $FilePath | ForEach-Object {
  if (! $_.Service) {return}
  Write-Colored -Color $defaultblue -NonColoredText "Testing " (Align -Variable $_.Service 30) -nonewline
  Write-Colored -Color $defaultblue -NonColoredText " | " (Align -Variable $_.IP 15) -nonewline
  Write-Colored -Color $defaultblue -NonColoredText " | Port " (Align -Variable $_.Port 5) -nonewline
  Write-Colored -Color $defaultblue -NonColoredText " | " "" -nonewline
  if (Test-Port $_.IP $_.Port) {write-colored "DarkGreen" "" "Access OK"} else {Write-Colored -Color "red" -NonColoredText  "" "No Access"}
 }
}
Function Test-ADPorts {
 Param (
  [Parameter(Mandatory)]$Domain
 )
 $DNSServerList = (Resolve-DnsName $Domain).IPAddress
 $portlist = $('135','389','636','3268','3269','53','88','445','138','139','42')

 $DNSServerList | ForEach-Object {
  $CurrentServer = $_
  $portlist | ForEach-Object {
   Write-Colored -Color $defaultblue -NonColoredText "Testing " (Align -Variable TCP 3) -nonewline
   Write-Colored -Color $defaultblue -NonColoredText " | " (Align -Variable $CurrentServer 15) -nonewline
   Write-Colored -Color $defaultblue -NonColoredText " | Port " (Align -Variable $_ 5) -nonewline
   Write-Colored -Color $defaultblue -NonColoredText " | " "" -nonewline
   if (Test-Port -Server $CurrentServer -Port $_) {write-colored "DarkGreen" -ColoredText "Access OK"} else {Write-Colored -Color "red" -ColoredText "No Access"}
   Write-Colored -Color $defaultblue -NonColoredText "Testing " (Align -Variable UDP 3) -nonewline
   Write-Colored -Color $defaultblue -NonColoredText " | " (Align -Variable $CurrentServer 15) -nonewline
   Write-Colored -Color $defaultblue -NonColoredText " | Port " (Align -Variable $_ 5) -nonewline
   Write-Colored -Color $defaultblue -NonColoredText " | " "" -nonewline
   if (Test-Port -Server $CurrentServer -Port $_ -UDP) {write-colored "DarkGreen" -ColoredText "Access OK"} else {Write-Colored -Color "red" -ColoredText "No Access"}
  }
 }
}
Function Test-Account {
 Param (
  $AdUser=$env:USERNAME
 )
 # Check if account is in AD and if account is enabled
 if ( ! (Assert-IsCommandAvailable Get-ADUser) ) {return}
 if ( $(try { get-aduser $AdUser } catch { Write-Error "Nothing here" }) ) {if ( (get-aduser $AdUser).Enabled ) {return $true} else {return $false}} else {return $false}
}
Function Test-Group {
 Param (
  $Group
 )
 #Must not indicate the domain
 if ( ! (Assert-IsCommandAvailable Get-ADGroup) ) {return}
 try {Get-ADGroup $Group | Out-Null ; return $true}
 catch {return $false}
}
Function Test-AccountPasswordRunAs {
 Param (
  [Parameter(Mandatory=$true)]$User,
  [Parameter(Mandatory=$true)][SecureString]$Password,
  [switch]$printerror,
  [switch]$printcredentials
 )
 # Example : test-accountpassword DOMAIN\username password $false $true
 # WARNING : if the password contains "$" then it cannot be passed directly in the command line except if protected by `

 try {
  # $Credential = Get-Credential -Credential "${User}"
  $Credential = New-Object -TypeName System.Management.Automation.PSCredential -ArgumentList $User,$Password

  #This function prints the exact credentatials used for testing
  if ($printcredentials) {
   Write-StarLine "-"
   Write-Colored -Color $defaultblue -NonColoredText "Domain : " $Credential.GetNetworkCredential().Domain -nonewline
   Write-Colored -Color $defaultblue -NonColoredText " | UserName : " $Credential.GetNetworkCredential().UserName -nonewline
   Write-Colored -Color $defaultblue -NonColoredText " | Password : " $Credential.GetNetworkCredential().Password
   Write-StarLine "-"
  }

  Start-Process -FilePath cmd.exe /c -Credential $Credential
 } catch {
  if ($printerror) {Write-Error $error[0] } ; return $false
 }

 return $true
}
function Test-AccountPassword { # Not Working - Should be recreated
 Param(
  [Parameter(Mandatory)][string]$User,
  [Parameter(Mandatory)][SecureString]$Password,
  [Parameter(Mandatory = $false)]$Server,
  [Parameter(Mandatory = $false)][string]$Domain = $env:USERDOMAIN
 )
 Add-Type -AssemblyName System.DirectoryServices.AccountManagement
 $contextType = [System.DirectoryServices.AccountManagement.ContextType]::Domain
 $argumentList = New-Object -TypeName "System.Collections.ArrayList"
 $null = $argumentList.Add($contextType)
 $null = $argumentList.Add($Domain)
 if($null -ne $Server){ $argumentList.Add($Server)}

 $principalContext = New-Object System.DirectoryServices.AccountManagement.PrincipalContext -ArgumentList $argumentList -ErrorAction SilentlyContinue

 if ($null -eq $principalContext) { Write-Warning "$Domain\$User - AD Authentication failed" }
 if ($principalContext.ValidateCredentials($User, $Password)) { Write-Host -ForegroundColor green "$Domain\$User - AD Authentication OK" }
 else { Write-Warning "$Domain\$User - AD Authentication failed" }
}
Function Test-AccountPasswordList {
 Param (
  [Parameter(Mandatory=$true)]$FilePath
 )
 if ( ! (test-path $FilePath)) { Write-Colored -Color "red" -NonColoredText  "" "Unavailable path : $FilePath" ; return }
 Import-CSV $FilePath | ForEach-Object {
 if (! $_.Login) {return}
 $user=$_.Domain + "\" + $_.Login
 Write-Colored -Color $defaultblue -NonColoredText "Testing " $user -nonewline
 Write-Colored -Color $defaultblue -NonColoredText " with Password : " $_.Password -nonewline
 Write-Colored -Color $defaultblue -NonColoredText " -> " "" -nonewline
 if ( ! (Test-Account $_.Login)) {Write-Colored -Color "red" -NonColoredText  "" "Account does not exist" ; return}
 if (Test-AccountPassword $user $_.Password) {write-colored "DarkGreen" "" "OK"} else {Write-Colored -Color "red" -NonColoredText  "" "KO"}
 }
}
Function Test-URL {
 Param (
  [Parameter(Mandatory=$true)]$URL,
  [PSCredential]$credential,
  [Switch]$comment
 )
 # while ( ! $credential ) { $credential = get-credential }
 # try { (curl -uri $URL -credential $credential).StatusCode } catch { Write-Colored -Color "red" -NonColoredText  "" $Error[0].Exception.Message ; Write-Colored -Color "red" -NonColoredText  "-> " $Error[0] }
 if ( $comment ) {
  Write-Colored -Color $defaultblue -NonColoredText "Testing URL : " "$URL" -nonewline
  Write-Colored -Color $defaultblue -NonColoredText " with account : " $credential.username
 }
 if ( $credential ) {
  try {
   (Invoke-WebRequest -uri $URL -credential $credential).StatusCode
  } catch {
   Write-Colored -Color "red" -NonColoredText  "Return Code : " $_.Exception.Response.StatusCode.Value__ -nonewline ; Write-Colored -Color "red" -NonColoredText  " -> " $Error[0]
  }
 }
 else {
  try {
   (Invoke-WebRequest -uri $URL -credential $credential).StatusCode
  } catch {
   Write-Colored -Color "red" -NonColoredText  "Return Code : " $_.Exception.Response.StatusCode.Value__ -nonewline ; Write-Colored -Color "red" -NonColoredText  " -> " $Error[0]
  }
 }

 #To pass credential
 # $user="user"
 # $pass="password"
 # $secpasswd = ConvertTo-SecureString $pass -AsPlainText -Force
 # $credential = New-Object System.Management.Automation.PSCredential($user, $secpasswd)
}
Function Test-RemotePowershell {
 Param (
  $servername=$env:computername,
  [PSCredential]$Credential,
  [switch]$printmessage,
  [switch]$UseSSL
 )
 try {
  if ($UseSSL) {
   $ServerFQDN=(Resolve-DnsName $servername -QuickTimeout).Name
   if ($Credential) {
    Invoke-Command -ErrorAction Stop -computername $ServerFQDN -UseSSL -credential $Credential -ScriptBlock { }
   } else {
    Invoke-Command -ErrorAction Stop -computername $ServerFQDN -UseSSL -ScriptBlock { }
   }
  } else {
   if ($Credential) {
    Invoke-Command -ErrorAction Stop -computername $servername -credential $Credential -ScriptBlock { }
   } else {
    Invoke-Command -ErrorAction Stop -computername $servername -ScriptBlock { }
   }
  }
  if ($printmessage) {write-colored "Cyan" -ColoredText "$servername`t$true"} else {return $true}
 } catch { if ($printmessage) {write-colored -Color "red" -ColoredText "$servername`t$false`t$($error[0])"} else { return $false } }
}
#endregion SECTION : Tests
#region SECTION : Get User Info

Function Get-UserInfo {
 Param (
  $user=$env:USERNAME,
  [Switch]$NoExpire
 )
 <#
 .SYNOPSIS
  Get filtered information on Active Directory User
 .EXAMPLE
  Get-UserInfo toto
  Get all user info on user Toto
 #>
 $TabSize = 20
 write-centered "Account $user"

 if ( ! (Test-Account $user)) {Write-Colored -Color "red" -NonColoredText  "" "Account does not exist" ; return} else {$userinformation=Get-ADUser $user -Properties * | Select-Object *}

 Write-Blank

 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Name" -Size $Tabsize -Ending " = ") $userinformation.Name
 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "DisplayName" -Size $Tabsize -Ending " = ") $userinformation.DisplayName
 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "SamAccountName" -Size $Tabsize -Ending " = ") $userinformation.SamAccountName
 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "UserPrincipalName" -Size $Tabsize -Ending " = ") $userinformation.UserPrincipalName
 if ( $userinformation.mail ) { Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "mail" -Size $Tabsize -Ending " = ") $userinformation.mail }
 if ( $userinformation.mailNickname ) { Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "mailNickname" -Size $Tabsize -Ending " = ") $userinformation.mailNickname }
 if ( $userinformation.OfficePhone ) { Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "OfficePhone" -Size $Tabsize -Ending " = ") $userinformation.OfficePhone }

 Write-Blank

 $TabSize = 40
 if ( $userinformation.Enabled ) { $color = "darkgreen" } else { $color = "red" }
 Write-Colored -Color $Color -NonColoredText (Align -Variable "Account Enabled" -Size $Tabsize -Ending " = ") $userinformation.Enabled

 if ( $userinformation.CannotChangePassword -or ! $noexpire ) { $color = "darkgreen" } else { $color = "red" }
 Write-Colored -Color $Color -NonColoredText (Align -Variable "User cannot change password" -Size $Tabsize -Ending " = ") $userinformation.CannotChangePassword

 if ( ! $userinformation.PasswordNotRequired ) { $color = "darkgreen" } else { $color = "red" }
 Write-Colored -Color $Color -NonColoredText (Align -Variable "User must change password at next logon" -Size $Tabsize -Ending " = ") $userinformation.PasswordNotRequired

 if ( ! $userinformation.LockedOut ) { $color = "darkgreen" } else { $color = "red" }
 Write-Colored -Color $Color -NonColoredText (Align -Variable "Account Locked" -Size $Tabsize -Ending " = ") $userinformation.LockedOut -nonewline
 if ( $userinformation.LastBadPasswordAttempt ) { Write-Colored -Color $defaultblue -NonColoredText " (Last Failed Attempt : " $userinformation.LastBadPasswordAttempt -nonewline ; ")" } else { Write-Blank }

 if ( $userinformation.PasswordNeverExpires -or ! $noexpire ) { $color = "darkgreen" } else { $color = "red" }
 Write-Colored -Color $Color -NonColoredText (Align -Variable "Password Never Expires" -Size $Tabsize -Ending " = ") $userinformation.PasswordNeverExpires

 if ( ! $userinformation.PasswordExpired ) { $color = "darkgreen" } else { $color = "darkgreen" }
 Write-Colored -Color $Color -NonColoredText (Align -Variable "Password Expired" -Size $Tabsize -Ending " = ") $userinformation.PasswordExpired -nonewline
 if ( $userinformation.AccountExpirationDate ) { Write-Colored -Color $defaultblue -NonColoredText " (Expiration date : " $userinformation.AccountExpirationDate -nonewline ; ")" } else { Write-Blank }

}
Function Get-UserGroupContent {
 Param (
  [System.Collections.ArrayList] $LocalGroup = @{}
 )
 if ( ! $LocalGroup ) {
  $LocalGroup.clear()
  $AdminGroup=Get-UserFromSID "S-1-5-32-544"
  $LocalGroup.add($AdminGroup) | out-null
 } elseif ( $LocalGroup[0] -eq "ALL" ) {
  $LocalGroup.remove("ALL") | out-null
  $Groups=(Get-CimInstance win32_group -filter "LocalAccount='True'").Name
  foreach ($Group in $Groups) { $LocalGroup.add($Group) | out-null }
}

 foreach ($Group in $LocalGroup) {
  Write-Centered $Group
  $Users=(net localgroup $Group | Where-Object {$_})
  if ($Users.count -lt 6) {write-colored "DarkGreen" "" "No user in this group"} else { $Users[4..($Users.count-2)] }
 }

}
Function Get-OSInfo {
 Param (
  [switch]$Hardware,
  [switch]$Software
 )
 $TabSize = 31

 if (! ($Hardware) -and ! ($Software)) {$Hardware=$true;$Software=$true}

 if ( $Hardware ) {
  Write-Blank
  write-centered "HARDWARE`n" "Magenta"

  #Get PC Model
  $ComputerSystemInfo = Get-CimInstance Win32_ComputerSystem
  #Get Motherboardinfo :
  $MotherBoardInfo = Get-CimInstance Win32_BaseBoard
  #Get BatteryInfo :
  $BatteryInfo = Get-CimInstance win32_battery
  #Installed RAM in GB :
  $RamInfo = Get-CimInstance Win32_PhysicalMemory
  $InstalledRam=($RamInfo | Measure-Object -Property capacity -Sum | ForEach-Object {[Math]::Round(($_.sum / 1GB),2)})
  #Processor :
  $ProcInfo=Get-CimInstance win32_Processor
  $BiosInfo=Get-ciminstance win32_bios

  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Hardware Info" -Size $Tabsize -Ending " : ") -ColoredText ($ComputerSystemInfo.manufacturer + " (Model : " + $ComputerSystemInfo.Model + ")")
  if ($MotherBoardInfo) {
   Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Motherboard Info" -Size $Tabsize -Ending " : ") ("Manufacturer : " + $MotherBoardInfo.Manufacturer + " | Product : " + $MotherBoardInfo.Product)
  }
  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Bios Info" -Size $Tabsize -Ending " : ") ("Serial Number : " + $BiosInfo.SerialNumber + " | Bios Name : " + $BiosInfo.Name)
  write-host
  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Installed RAM" -Size $Tabsize -Ending " : ") ($InstalledRam.tostring() + " GB")
  $RamInfo | foreach-object {
   Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "$($_.DeviceLocator)-RAM" -Size $Tabsize -Ending " : ") $("$($_.PartNumber.trim()) ($($_.Manufacturer)) | $(Format-FileSize $_.Capacity) ($($_.ConfiguredClockSpeed)Mhz/$($_.Speed)Mhz)")
  }
  write-host
  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Processor Total" -Size $Tabsize -Ending " : ") ("$($ComputerSystemInfo.NumberOfProcessors) Physical | $($ComputerSystemInfo.NumberOfLogicalProcessors)  Logical")
  $ProcInfo | foreach-object {
   Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "$($_.SocketDesignation)-Processor" -Size $Tabsize -Ending " : ") $(($_.Name.trim() -replace '\s+',' ')," | ",$_.Description)
   Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "$($_.SocketDesignation)-Logical Processors" -Size $Tabsize -Ending " : ") ($_.NumberOfLogicalProcessors)
   Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "$($_.SocketDesignation)-Speed Current/Max" -Size $Tabsize -Ending " : ") ($_.CurrentClockSpeed,"Mhz /",$_.MaxClockSpeed,"Mhz")
  }
  write-host
  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Hypervisor Present" -Size $Tabsize -Ending " : ") ($ComputerSystemInfo.HypervisorPresent)
  if ($BatteryInfo) {

   if ($BatteryInfo.EstimatedChargeRemaining -eq 100) {$BatteryColor = "Green"} elseif ($BatteryInfo.EstimatedChargeRemaining -ge 15) {$BatteryColor = "DarkYellow"} else {$BatteryColor = "Red"}
   Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Battery Info" -Size $Tabsize -Ending " : ") ($BatteryInfo.Name) -NoNewLine
   write-colored -Color $BatteryColor -NonColoredText " | % remaining : " -ColoredText $BatteryInfo.EstimatedChargeRemaining -NoNewLine
   write-colored -Color $defaultblue -NonColoredText " | Estimated runtime : " -ColoredText $BatteryInfo.EstimatedRunTime
  }
  write-host
 }

 if ( $Software ) {
  Write-Blank
  write-centered "SOFTWARE`n" "Magenta"

  $os = Get-CimInstance win32_operatingsystem

  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Windows Version" -Size $Tabsize -Ending " : ") (Get-WindowsVersion)
  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Installation Date" -Size $Tabsize -Ending " : ") $(Format-Date ($os.InstallDate.tostring()))
  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Uptime" -Size $Tabsize -Ending " : ") (Get-UptimePerso)
  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "TimeZone" -Size $Tabsize -Ending " : ") (([TimeZoneInfo]::Local).DisplayName)

  #NLA (If Error Message NLA will be marked as KO)
  $NLA_Config=(Get-CimInstance "Win32_TSGeneralSetting "-Namespace root\cimv2\terminalservices -Filter "TerminalName='RDP-tcp'").UserAuthenticationRequired 2>$null
  if ( $NLA_Config) {Write-colored darkgreen (Align -Variable "NLA" -Size $TabSize -Ending " : ") "OK"} else { Write-colored red (Align -Variable "NLA" -Size $Tabsize -Ending " : ") "KO"}

  #SCCM
  if ((Get-SCCMSiteCode)) {
   if ( (test-path C:\SMSLogs\*JoinDomain*) ) {
    $installer=get-content "C:\SMSLogs\*JoinDomain*" | select-string "InstallerUserName" | get-unique | ForEach-Object { $_.Line.Split(":")[1].Trim()}
   }
   if ($installer) { Write-Colored -Color $defaultblue -NonColoredText " (Installed by : " "$installer" -nonewline ; write-Colored "Black" ")" } else {write-blank}
   Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "SCCM Site Code" -Size $Tabsize -Ending " : ") (Get-SCCMSiteCode)
   Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Business Category" -Size $Tabsize -Ending " : ") (Get-BusinessCategory)
  }

  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Swap" -Size $Tabsize -Ending " : ") (Get-Swap)

  #Get Proxy Settings
  # ([System.Net.WebProxy]::GetDefaultProxy()).Address

  #Bitlocker
  if (Assert-IsAdmin) {
   Try {
    Get-BitlockerVolume | Sort-Object MountPoint | ForEach-Object {
     Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Bitlocker $($_.MountPoint)" -Size $Tabsize -Ending " : ") ("$($_.VolumeStatus)")
    }
   } Catch {
   Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Bitlocker" -Size $Tabsize -Ending " : ") "Not Available"
   }
  }

  #Secure Boot
  if (Assert-IsAdmin) {
   Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Secure Boot" -Size $Tabsize -Ending " : ") $(Try {Confirm-SecureBootUEFI -ErrorAction Stop} catch {$False})
  }

  #Fast Boot
  $FastBootBinary = Try {
   (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power').HiberbootEnabled
  } catch {
   ""
  }
  if ($FastBootBinary -eq 0) {
   $FastBoot = 'Disabled'
  } elseif ( $FastBootBinary -eq 1 ) {
   $FastBoot = 'Enabled'
  } else {
   $FastBoot = "Unknown"
  }
  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Fast Boot" -Size $Tabsize -Ending " : ") -ColoredText $FastBoot

  #SMB1 Check
  if (Assert-IsAdmin) {
   $SMB1Enabled=(Get-SmbServerConfiguration).EnableSMB1Protocol
   if ($SMB1Enabled) {$SMBColor = "Red"} else {$SMBColor = "Green"}
   Write-Colored -Color $SMBColor -NonColoredText (Align -Variable "SMB1 Enabled" -Size $Tabsize -Ending " : ") -ColoredText $SMB1Enabled
  }

  #Credential Guard

  # Info : https://learn.microsoft.com/en-us/windows/security/threat-protection/device-guard/enable-virtualization-based-protection-of-code-integrity
  Try {
   $CredentialGuardInfo=Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
   $VirtualizationBasedSecurityStatus=switch ($CredentialGuardInfo.VirtualizationBasedSecurityStatus)
   {
    0 {"Red","Disabled"}
    1 {"Yellow","Enabled but not Running"}
    2 {"Green","Enabled and Running"}
   }
   Write-Colored -Color $VirtualizationBasedSecurityStatus[0] -NonColoredText (Align -Variable "Virtualization Security" -Size $Tabsize -Ending " : ") -ColoredText $VirtualizationBasedSecurityStatus[1]

   if ($CredentialGuardInfo.SecurityServicesRunning[0] -eq 0) {
    Write-Colored -Color "red" -NonColoredText  (Align -Variable "Credential Guard" -Size $Tabsize -Ending " : ") "No Service Running"
   } else {
    if ($CredentialGuardInfo.SecurityServicesRunning -Contains('1') ){ Write-Colored -Color "Green" -NonColoredText (Align -Variable "Credential Guard" -Size $Tabsize -Ending " : ") "Windows Defender Credential Guard is running" }
    if ($CredentialGuardInfo.SecurityServicesRunning -Contains('2') ){ Write-Colored -Color "Green" -NonColoredText (Align -Variable "Credential Guard" -Size $Tabsize -Ending " : ") "Memory integrity is running (HVCI)" }
    if ($CredentialGuardInfo.SecurityServicesRunning -Contains('3') ){ Write-Colored -Color "Green" -NonColoredText (Align -Variable "Credential Guard" -Size $Tabsize -Ending " : ") "System Guard Secure Launch is running" }
    if ($CredentialGuardInfo.SecurityServicesRunning -Contains('4') ){ Write-Colored -Color "Green" -NonColoredText (Align -Variable "Credential Guard" -Size $Tabsize -Ending " : ") "SMM Firmware Measurement is running" }
   }

  } Catch {
   Write-Colored -Color "red" -NonColoredText  (Align -Variable "Credential Guard" -Size $Tabsize -Ending " : ") "Error checking status"
  }


  $LSA_Info = Try { Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" } catch { "" }
  $RunAsPPLColor="Red"
  if ($LSA_Info.RunAsPPL -eq 0) {
    $RunAsPPL = 'Disabled' ; $RunAsPPLColor = "Red"
  } elseif ( $LSA_Info.RunAsPPL -eq 1 ) { $RunAsPPL = 'Enabled with UEFI Lock' ; $RunAsPPLColor = "Green"
  } elseif ( $LSA_Info.RunAsPPL -eq 2 ) { $RunAsPPL = 'Enabled without UEFI Lock' ; $RunAsPPLColor = "DarkYellow"
  } else { $RunAsPPL = "Unknown" ; $RunAsPPLColor = "Red" }
  if ($LSA_Info.RunAsPPLBoot -gt 0 ) { $RunAsPPLOnBoot = 'Enabled' ; $RunAsPPLOnBootColor = "Green" } else { $RunAsPPLOnBoot = 'Disabled' ; $RunAsPPLOnBootColor = "Red" }

  Write-Colored -Color $RunAsPPLColor -NonColoredText (Align -Variable "RunAsPPL" -Size $Tabsize -Ending " : ") -ColoredText $RunAsPPL
  Write-Colored -Color $RunAsPPLOnBootColor -NonColoredText (Align -Variable "RunAsPPLOnBoot" -Size $Tabsize -Ending " : ") -ColoredText $RunAsPPLOnBoot

  #Anvitirus
  $AntivirusResult=Get-AntiVirus
  If ($AntivirusResult) {
   $Count=0
   $AntivirusResult | ForEach-Object {
    $Count++
    Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Antivirus [$Count]" -Size $Tabsize -Ending " : ") $_.DisplayName -NoNewLine
    Write-Colored -Color $defaultblue " - " -NoNewLine
    if ($_.'Real-time Protection Status' -ne 'On') {$Color='Red'} else {$Color='Green'}
    Write-Colored -Color $Color -ColoredText "$($_.'Real-time Protection Status') " -NoNewLine
    if ($_.'Definition Status' -ne 'Up To Date') {$Color='Red'} else {$Color='Green'}
    Write-Colored -Color $Color -ColoredText "[$($_.'Definition Status')]"
   }
  }

 }
}
Function Get-LocalDomainInfo {
 $TabSize=20
 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Server Hostname" -Size $Tabsize -Ending " : ") $env:computerName
 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Server FQDN" -Size $Tabsize -Ending " : ") ([System.Net.Dns]::GetHostByName(($env:computerName))).HostName
 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Server Domain" -Size $Tabsize -Ending " : ") (Get-CimInstance WIN32_ComputerSystem).Domain
 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "User DNS Domain" -Size $Tabsize -Ending " : ") $env:USERDNSDOMAIN
 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "User Domain" -Size $Tabsize -Ending " : ") $env:USERDOMAIN
 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "User Domain Roaming" -Size $Tabsize -Ending " : ") $env:USERDOMAIN_ROAMINGPROFILE
 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Logon Server" -Size $Tabsize -Ending " : ") $env:LOGONSERVER
}
Function Get-DomainInfo {
 Param (
  [Switch]$Object
 )
 # Show FSMO Roles
 $Roles=(Get-ADDomainController -Filter * | Select-Object OperationMasterRoles | Where-Object {$_.OperationMasterRoles}).OperationMasterRoles

 $ByRole=$Roles | ForEach-Object {
  $Role=$_
  Get-ADDomainController -Filter * | Where-Object {$_.OperationMasterRoles -like "$Role"} | Select-Object @{Name="OperationMasterRoles";Expression={$Role}},Name,Domain,Forest,IPV4Address,Site,OperatingSystem, OperatingSystemServicePack
 }

 if ($Object) {
  return $ByRole
 }

 $ByRole | ForEach-Object {
 $TabSize=40
 Write-Colored -NonColoredText (Align -Variable "$($_.OperationMasterRoles) ($($_.Domain))" -Size $Tabsize -Ending " : ") -ColoredText "$($_.Name) ($($_.IPV4Address))"
 }
}
Function Get-WindowsVersion {
 Param (
  $ServerName,
  [Switch]$Quick
 )
 Try {
  if (! ($Quick)) {
   #Check Command Availability (PS 5.1+)
   if ($ServerName) {
    $AdvCommandAvailable=invoke-command -ComputerName $ServerName -ScriptBlock {$(get-command Get-ComputerInfo -ErrorAction SilentlyContinue)}
   } else {
    $AdvCommandAvailable=$(get-command Get-ComputerInfo -ErrorAction SilentlyContinue)
   }
  }

  $BuildVersion = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").DisplayVersion

  if ($AdvCommandAvailable ) {
   if ($ServerName) {
    $ComputerInfo=invoke-command -ComputerName $ServerName -ScriptBlock {Get-ComputerInfo -Property OsName,WindowsVersion,OsHardwareAbstractionLayer,BiosFirmwareType,OsLanguage,OsArchitecture} -ErrorAction Stop
   } else {
    $ComputerInfo=Get-ComputerInfo -Property OsName,WindowsVersion,OsHardwareAbstractionLayer,BiosFirmwareType,OsLanguage,OsArchitecture
   }

   if ($($ComputerInfo.WindowsVersion)) { $OsSpecificVersion=$ComputerInfo.WindowsVersion } else { $OsSpecificVersion="("+$ComputerInfo.OsHardwareAbstractionLayer+")" }
   if ($($ComputerInfo.BiosFirmwareType.Value)) { $BiosType=$ComputerInfo.BiosFirmwareType.Value } else { $BiosType=$ComputerInfo.BiosFirmwareType }
   $version=$ComputerInfo.OsName + " " + $OsSpecificVersion + " [" + $BiosType + "]" + "[" + $ComputerInfo.OsLanguage + "]" + "[" + $ComputerInfo.OsArchitecture + "]" + "[" + $BuildVersion + "] "

  } else {

   If (! ($ServerName) ) {
    $ReleaseID=(Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").ReleaseId
    if ($ReleaseID) { $Revision=" | Release $ReleaseID" } else {$Revision=""}
   } else {
    $Revision=""
   }

   If (get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
    $OSINFO=Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue -ComputerName $ServerName
   } else {
    $OSINFO=Get-WmiObject Win32_OperatingSystem -ErrorAction Stop -ComputerName $ServerName
   }

   $OSNAME=$OSINFO.caption.trim()
   if ($OSINFO.CSDVersion) { $OSSP=" - "+$OSINFO.CSDVersion.trim() } else { $OSSP="" }
   $OSBUILD=$OSINFO.Version.trim()
   if ($OSINFO.OSArchitecture) { $OSArchitecture=$OSINFO.OSArchitecture.Trim() } else { $OSArchitecture="N/A" }
   $version="$OSNAME $OSSP ($OSBUILD$Revision | $OSArchitecture | $BuildVersion)"
  }
  return $version
 } catch {
  Return "Cannot get Windows Version ($($Error[0].ToString().Trim()))"
 }
}
Function Get-LicenseStatus {
 $result=Get-CimInstance SoftwareLicensingProduct -filter "LicenseStatus LIKE 1" | Select-Object Name, Description,
  @{Label='KeyServerDiscovered'; Expression={if (!$_.DiscoveredKeyManagementServiceMachineName) {"No Key Server Discovered"} else { $_.DiscoveredKeyManagementServiceMachineName }}},
  @{Label='KeyServer'; Expression={if (!$_.KeyManagementServiceMachine) {"No Key Server Defined"} else { $_.KeyManagementServiceMachine }}},
  @{Label='KeyServerPort'; Expression={$_.DiscoveredKeyManagementServiceMachinePort}}

 write-blank

 if (! ($result)) {Write-Colored -Color "red" -NonColoredText  "" "Server is not activated"} else {
  ($result | out-string).split("`r`n") | Where-Object { $_ }
  if ($result.KeyServer -eq "No Key Server Defined" -and $result.KeyServerDiscovered -eq "No Key Server Discovered") {Write-Colored -Color "red" -ColoredText "No KMS server found"}
  Write-Colored -Color "darkgreen" -ColoredText "Server is Activated"
 }
 write-blank
 $LicenseKey=(Get-CimInstance -query 'select * from SoftwareLicensingService').OA3xOriginalProductKey
 if (! $LicenseKey) {$LicenseKey="Not found"}
 Write-Colored -Color $defaultblue -NonColoredText "Windows License Key : " $LicenseKey
 write-blank
}
Function Get-ActivationStatus {
 # Script found : https://social.technet.microsoft.com/wiki/contents/articles/5675.determine-windows-activation-status-with-powershell.aspx
 [CmdletBinding()]
 param(
     [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
     [string]$DNSHostName = $Env:COMPUTERNAME
 )
 process {
     try {
         $wpa = Get-CimInstance SoftwareLicensingProduct -ComputerName $DNSHostName `
         -Filter "ApplicationID = '55c92734-d682-4d71-983e-d6ec3f16059f'" `
         -Property LicenseStatus -ErrorAction Stop
     } catch {
         $status = New-Object ComponentModel.Win32Exception ($_.Exception.ErrorCode)
         $wpa = $null
     }
     $out = New-Object psobject -Property @{
         ComputerName = $DNSHostName;
         Status = [string]::Empty;
     }
     if ($wpa) {
         :outer foreach($item in $wpa) {
             switch ($item.LicenseStatus) {
                 0 {$out.Status = "Unlicensed"}
                 1 {$out.Status = "Licensed"; break outer}
                 2 {$out.Status = "Out-Of-Box Grace Period"; break outer}
                 3 {$out.Status = "Out-Of-Tolerance Grace Period"; break outer}
                 4 {$out.Status = "Non-Genuine Grace Period"; break outer}
                 5 {$out.Status = "Notification"; break outer}
                 6 {$out.Status = "Extended Grace"; break outer}
                 default {$out.Status = "Unknown value"}
             }
         }
     } else {$out.Status = $status.Message}
     $out
 }
}
Function Get-HostContent {
 $FilePath="$env:SystemRoot\system32\drivers\etc\hosts"
 $FileContent=get-content $FilePath | select-string -Pattern '^#|^$' -NotMatch
 if ($FileContent) { $filecontent | ForEach-Object {write-host $_} } else { write-colored "darkgreen" "" "$FilePath is empty"}
}
Function Set-HostContent {
 $FilePath="$env:SystemRoot\system32\drivers\etc\hosts"
 notepad $FilePath
}
Function Get-LangSettings {
  $alignsize=20
  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "OS Language" -Size $alignsize -Ending " : " ) $PsUICulture
  #get-culture | format-list -property * => Get all Regional Properties
  $RegionalInfo = get-culture
  $RegionalInfoFull=$RegionalInfo.Name+" [ "+$RegionalInfo.DisplayName+" ]"
  Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Regional Settings" -Size $alignsize -Ending " : " ) $RegionalInfoFull

  #$PsCulture => Get Only Name of Regional Settings
}
Function Get-LangForAllUser {
 if ( ! (Assert-IsAdmin) ) {Write-host -ForegroundColor "red" "You must be admin to run this command" ; return}
 New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS | Out-Null
 $ObjUserList=@()
 foreach( $user in $((Get-ChildItem HKU:\).PSChildName | Sort-Object)) {
  try {$DateFormat=(Get-ItemProperty -ErrorAction SilentlyContinue -Path "HKU:\$user\Control Panel\International")} catch { Write-Error "Nothing here" }
  if ($DateFormat) {
   $obj = New-Object PSObject
   if (($user -eq ".DEFAULT") -or ( !(Get-Command "Get-UserFromSID" -ErrorAction SilentlyContinue))) {$login=$user} else { $login=$(Get-UserFromSID $user) }
   $obj | Add-Member NoteProperty User $login
   $obj | Add-Member NoteProperty sCountry $DateFormat.sCountry
   $obj | Add-Member NoteProperty LocalName $DateFormat.LocaleName
   $obj | Add-Member NoteProperty sLanguage $DateFormat.sLanguage
   $obj | Add-Member NoteProperty sShortDate $DateFormat.sShortDate
   $obj | Add-Member NoteProperty sShortTime $DateFormat.sShortTime
   $obj | Add-Member NoteProperty sDecimal $DateFormat.sDecimal
   $obj | Add-Member NoteProperty sList $DateFormat.sList
   $obj | Add-Member NoteProperty sCurrency $DateFormat.sCurrency
   $obj | Add-Member NoteProperty sLongDate $DateFormat.sLongDate
   $ObjUserList += $obj
  }
 }
 $ObjUserList
}
Function Get-RolesAndFeatures {
 Param (
  $RoleOrFeature
 )
 #Only works on server OS starting with Windows 2008R2
 if ( ! (Assert-MinOSVersion 7000) ) {return}
 if ( ! (Assert-OSType) ) {Get-WindowsOptionalFeature -Online | Where-Object state -ne 'disabled' ; return}
 $ProgressPreference="SilentlyContinue"
 Import-module servermanager
 if ($RoleOrFeature -eq "Role") {$RolesAndFeatures=Get-WindowsFeature | Where-Object {$_.installed -and $_.FeatureType -eq "Role"}}
 elseif ($RoleOrFeature -eq "Feature") {$RolesAndFeatures=Get-WindowsFeature | Where-Object {$_.installed -and $_.FeatureType -eq "Feature"}}
 else {$RolesAndFeatures=Get-WindowsFeature | Where-Object {$_.installed}}
 # Get-WindowsFeature | Where-Object Installed
 $RolesAndFeatures | ForEach-Object {
  If ($_.FeatureType -eq "Role") { Write-Colored -Color "Magenta" -NonColoredText ("   " *$_.Depth+"[") -ColoredText "R" -nonewline} else { Write-Colored -Color $defaultblue -NonColoredText ("   " *$_.Depth+"[") -ColoredText "F" -nonewline}
  write-colored -NonColoredText "] " -ColoredText ($_.DisplayName+" ("+$_.Name+")")
 }
 $ProgressPreference = "Continue";
}
Function Get-KMS {
 $KMSServerList=(nslookup -type=srv _vlmcs._tcp 2>$errormessage | Select-Object -skip 3 | select-string -notmatch -pattern "internet address =|nameserver =")
 # if ( $KMSServerList[0].line.contains("DNS request timed out") ) { Write-Colored -Color "red" -NonColoredText  "" "No kms server found" ; return}
 if ( $KMSServerList | select-string "timeout" )  { Write-Colored -Color "red" -NonColoredText  "" "DNS request timed out" ; return}
 $KMSServerList_Split = $KMSServerList -replace "_vlmcs._","__SplitHere" -split "SplitHere" -replace "\s+"," " -join "," -split "__" -replace ", ","," -replace "^,","" -notmatch '^\s*$'

 foreach($server in $KMSServerList_Split) {
  $server_line=($server | Select-string -pattern ",").line.split(',')
  $Priority=$server_line[1].TrimStart("priority =")
  $Weight=$server_line[2].TrimStart("weight =")
  $Port=$server_line[3].TrimStart("port =")
  $ServerName=$server_line[4].TrimStart("svr hostname =")

  Write-Colored -Color $defaultblue -NonColoredText "Server : " (Align -Variable $ServerName 20) -nonewline
  Write-Colored -Color $defaultblue -NonColoredText " | Port : " (Align -Variable $Port 4) -nonewline
  Write-Colored -Color $defaultblue -NonColoredText " | Priority : " (Align -Variable $Priority 2) -nonewline
  Write-Colored -Color $defaultblue -NonColoredText " | Weight : " (Align -Variable $Weight 2) -nonewline
  if ( ! (Test-Port $ServerName $Port) ) { Write-Colored -Color "red" -NonColoredText  "| Access : " "KO" } else { write-colored "DarkGreen" "| Access : " "OK" }
 }

}
Function Get-TimeZoneCIM {
 #Does not seem to be the same as the clock (must check)
 # [TimeZoneInfo]::Local
 (Get-CimInstance -ClassName win32_timezone).Caption
}
Function Get-InstalledHotfix {
 Param (
  $KBInstalled= @{},
  $ServerName = $env:COMPUTERNAME,
  [PSCredential]$Credential
 )
 # Example to find more than one KB : Get-InstalledHotfix ("KB3042553","KB3149090")
 $count=0 ; $globalcount=0 ; $alignsize=9
 Write-Centered "$ServerName"
 Write-StarLine "-" ([console]::foregroundcolor)
 try {
 if ($Credential) {
  $AllHotFix=Get-Hotfix -ComputerName $ServerName -credential $Credential
 } else {
  $AllHotFix=Get-Hotfix -ComputerName $ServerName
 }

 } catch {Write-Colored -Color "red" -NonColoredText  "" $error[0]}

 $AllHotFix | Sort-Object HotfixID | Where-Object {
  $globalcount++
  #Color specified hotfixes
  if ($KBInstalled -contains $_.HotfixID) {$color="red"} else { $color=$defaultblue }
  #Last occurence global
  if ($globalcount -eq $AllHotFix.count -or ! $AllHotFix.count) {
   #If last occurence is the first of a line
   # if ($count -ne 0 ) {write-colored -NonColoredText " | " -nonewline}
   Write-Colored -Color $Color -NonColoredText " | " (Align -Variable $_.HotfixID -Size $alignsize) -nonewline
   Write-Colored -Color $Color -NonColoredText " |"
   Write-StarLine "-" ([console]::foregroundcolor)
  }
  #First occurence per line
  elseif ($count -eq 0 ) { Write-Colored -Color $Color -NonColoredText " | " (Align -Variable $_.HotfixID -Size $alignsize) -nonewline ; $count++}
  #Last occurence per line
  elseif ($count -eq 7 ) { Write-Colored -Color $Color -NonColoredText " | " (Align -Variable $_.HotfixID -Size $alignsize) -nonewline ;  Write-Colored -Color $Color -NonColoredText " |" ; $count=0}
  #All other occurence
  else { Write-Colored -Color $Color -NonColoredText " | " (Align -Variable $_.HotfixID -Size $alignsize) -nonewline ; $count++}
  }
 write-Centered "Number of installed hotfixes :  $globalcount"
 Write-StarLine "*"

 # $cred=get-Credential
 # (Get-ADAllServerInSameOU $ExampleServerName).Name | ForEach-Object {Get-InstalledHotfix -KBInstalled "" -ServerName $_ -Credential $cred }
}
Function Get-AdditionnalFeatures {
 # Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate | Where-Object { $_.DisplayName -like "*.Net Framework*" -and $_.InstallDate}
 Get-CimInstance Win32_Product| Select-Object Name, Vendor, InstallDate | Sort-Object Vendor,Name
}
Function Get-NetFrameworkVersion {
 #More info here : https://docs.microsoft.com/en-us/dotnet/framework/migration-guide/how-to-determine-which-versions-are-installed
 Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP' -recurse |
 Get-ItemProperty -name Version,Release -EA 0 | Where-Object { $_.PSChildName -match '^(?![SW])\p{L}'} |
 Select-Object @{Name="Type";Expression={$_.PSChildName}}, Version, Release, @{
  name="Product"
  expression={
   switch -regex ($_.Release) {
    "378389" { [Version]"4.5" }
    "378675|378758" { [Version]"4.5.1" }
    "379893" { [Version]"4.5.2" }
    "393295|393297" { [Version]"4.6" }
    "394254|394271" { [Version]"4.6.1" }
    "394802|394806" { [Version]"4.6.2" }
    "460798|460805" { [Version]"4.7" }
    "461308|461310" { [Version]"4.7.1" }
    "461808|461814" { [Version]"4.7.2" }
    "528040|528049" { [Version]"4.8" }
    Default { [Version]"Undocumented version (> 4.7.2), please update script" }
   }
  }
 }
}

#endregion SECTION : Get User Info
#region SECTION : IIS

Function Update-IISPoolIdentity {
 Param (
  $IISDomainAccountCurrent,
  [pscredential]$NewCredential
 )
 Import-Module WebAdministration

 Get-ChildItem IIS:\AppPools | Where-Object { $_.processModel.userName -eq $IISDomainAccountCurrent } | ForEach-Object {
  $Pool=$_.Name

  write-host "Checking `"$Pool`""
  write-host "Current Login : $($_.processModel.userName) | Current Password : $($_.processModel.password)"

  write-host "Clearing user and password"
  clear-ItemProperty "IIS:\AppPools\$Pool" -Name processModel.userName
  clear-ItemProperty "IIS:\AppPools\$Pool" -Name processModel.password

  $ClearedProperties=Get-ItemProperty "IIS:\AppPools\$Pool"
  write-host "Cleared login : $($ClearedProperties.processModel.userName) | Current Password : $($ClearedProperties.processModel.password)"

  write-host "Setting new user and password"
  # Set-ItemProperty "IIS:\AppPools\$Pool" -name processModel -value @{userName=$IISDomainAccountNew;password=$IISDomainPasswordNew;identitytype=3}
  Set-ItemProperty "IIS:\AppPools\$Pool" -name processModel.userName -value $NewCredential.UserName
  Set-ItemProperty "IIS:\AppPools\$Pool" -name processModel.password -value $NewCredential.GetNetworkCredential().password

  write-host "New Login / Password"
  $NewProperties=Get-ItemProperty "IIS:\AppPools\$Pool"
  write-host "Current Login : $($NewProperties.processModel.userName) | Current Password : $($NewProperties.processModel.password)"

  write-host "Start pool $Pool"
  Start-WebAppPool -Name $Pool
 }
}
Function Get-IISVersion {
 [System.Diagnostics.FileVersionInfo]::GetVersionInfo("$env:SystemRoot\system32\inetsrv\InetMgr.exe").ProductVersion
}
Function Get-IISSite {
 #Import module does not work remotely
 try { Import-Module WebAdministration -ErrorAction Stop } catch {write-host -foregroundcolor "Red" $Error[0] ; return}
 $ServerName=$Env:COMPUTERNAME

 $BindingList=@();
 Get-ChildItem "IIS:\Sites\" | ForEach-Object {
  $S_SiteName=$_.Name
  $S_LogFolder=(Get-ItemProperty "IIS:\Sites\$S_SiteName" -Name Logfile).Directory
  $S_ID=$_.ID;
  $S_state=$_.state;
  $S_physicalPath=$_.physicalPath;
  $_.Bindings.Collection | ForEach-Object {
   $BindingList+=New-Object PSObject -Property @{
    ServerName=$ServerName;
    Name=$S_SiteName;
    ID=$S_ID;
    State=$S_state;
    PhysicalPath=$S_LogFolder;
    LogPath=$S_physicalPath;
    BindingProtocol=$_.protocol;
    Binding=$_.bindingInformation;
    BindingSSLFlag=$_.sslFlags;
   }
  }
 }
 $BindingList
}
#endregion SECTION : IIS
#region SECTION : EventLog

Function Get-EventLogInfo {
 Param (
  $LogType,
  $ErrorCount=2,
  $NumberOfDays,
  $ServerName=$env:COMPUTERNAME
 )
 if ( ! (Assert-IsCommandAvailable Get-EventLog) ) {return}
 try {
  $EventLogList=(Get-EventLog -ComputerName $ServerName -list).log
 } catch {Write-Colored -Color "Red" -ColoredText $Error[0] ; return}
 while (! ($EventLogList -contains $LogType) ) {$LogType=read-host "Please choose one of the following Log : $([system.String]::Join(", ", $EventLogList)) "}

 if (! $NumberOfDays) {
  $LastBootLabel="since last reboot"
  $LastBootTime=(Get-CimInstance -ClassName win32_operatingsystem -ComputerName $ServerName).lastbootuptime
 } else {
  #Get the date from X days !
  $LastBootLabel="in the past $NumberOfDays days"
  $LastBootTime=(Get-Date).Adddays(-$NumberOfDays)
 }

 Write-Centered -Color 'Magenta' "[Checking Event from event log $LogType $LastBootLabel ($LastBootTime)]"
 Write-Blank

 try {
  $AllEvents=(Get-EventLog -ComputerName $ServerName $LogType -after $LastBootTime | Where-Object {$_.entrytype -eq "Error" -or $_.entrytype -eq "Warning" -or $_.entrytype -eq "Critical"}) 2>$null
 } catch {
  Write-Colored -Color "Red" -ColoredText $Error[0].Exception.Message
 }

 $Events=($AllEvents | Select-Object @{Label='SourceID'; Expression={ $_.Source +" (Event:"+$_.EventID +")" }},Message | Group-Object Message | Where-Object {$_.count -gt $ErrorCount})
 if ($Events.count -eq 0 ) {write-Colored "darkgreen" -ColoredText "No recurring (more than $ErrorCount) Errors/Warnings/Criticals message in log $LogType $LastBootLabel ($LastBootTime)";return}
 $Events | ForEach-Object {
  if ($_.group.count -gt 1) {$Plural="s"} else {$Plural=""}
  write-colored -Color Cyan -ColoredText "$($_.group[0].SourceID) | $($_.group.count) Occurence$Plural since $LastBootLabel ($LastBootTime)"
  $_.group[0].Message.trim()
  Write-Blank
 }
}
Function Get-EventLogNPSSecurity {

 #List all NPS Logons

 $ID=$(6272,6273)

 Get-WinEvent -FilterHashtable @{ProviderName='Microsoft-Windows-Security-Auditing';ID=$ID} |  Select-Object RecordID,
  @{Label='DateTime';Expression={get-date -uformat '%Y-%m-%d %T' $_.TimeCreated -ErrorAction SilentlyContinue}},
  # @{Label='Machine';Expression={($_.MachineName -Split ('\.'))[0]}},
  @{Label='U_AccountName';Expression={$_.Properties[1].value}},
  @{Label='U_FQAN';Expression={$_.Properties[3].value}},
  #@{Label='M_AccountName';Expression={$_.Properties[5].value}},
  #@{Label='M_FQAN';Expression={$_.Properties[6].value}},
  @{Label='M_CallingID';Expression={$_.Properties[8].value}},
  @{Label='M_CalledID';Expression={$_.Properties[7].value}},
  @{Label='NAS_ID';Expression={$_.Properties[11].value}},
  @{Label='NAS_IP';Expression={$_.Properties[9].value}}
  #@{Label='RAD_Client_Name';Expression={$_.Properties[14].value}},
  #@{Label='RAD_Client_IP';Expression={$_.Properties[15].value}}

}
Function Get-EventLogNPSSystem () {

 #List all NPS Logons

$XML = @'
 <QueryList>
  <Query Id="0" Path="System">
   <Select Path="System">*[System[Provider[@Name='RemoteAccess']]]</Select>
  </Query>
 </QueryList>
'@

# Status Message
 $Status_List=@()
 # 20249 : The user $($_.properties.Value[1]) has connected and failed to authenticate on port $($_.properties.Value[2]). The line has been disconnected.
 $Status_List+=New-Object PSObject -Property @{Name='20249';Status='Connected | Failed Authentication'}
 # 20250 : The user $($_.properties.Value[2]) has connected and has been successfully authenticated on port $($_.properties.Value[3]).
 $Status_List+=New-Object PSObject -Property @{Name='20250';Status='Connected and Authenticated'}
 # 20253 : The user $($_.properties.Value[2]) connected to port $($_.properties.Value[3]) has been disconnected because no network protocols were successfully negotiated.
 $Status_List+=New-Object PSObject -Property @{Name='20253';Status='Disconnected | Failed Negociation'}
 # 20255 : The following error occurred in the Point to Point Protocol module on port: $($_.properties.Value[1]), UserName: $($_.properties.Value[2]). $($_.properties.Value[3]) |ErrorMessage|
 $Status_List+=New-Object PSObject -Property @{Name='20255';Status='Error'}
 # 20271 : The user $($_.properties.Value[1]) connected from $($_.properties.Value[2]) |SourceIP| but failed an authentication attempt due to the following reason: $($_.properties.Value[3]) |ErrorMessage|
 $Status_List+=New-Object PSObject -Property @{Name='20271';Status='Connected | Failed Authentication | Error'}
 # 20272 (Full User Stats) : The user $($_.properties.Value[2]) connected on port $($_.properties.Value[3]) on $($_.properties.Value[4]) at $($_.properties.Value[5]) and disconnected on $($_.properties.Value[6]) at $($_.properties.Value[7]).  The user was active for $($_.properties.Value[8]) minutes $($_.properties.Value[9]) seconds.  $($_.properties.Value[10]) bytes were sent and $($_.properties.Value[11]) bytes were received. The reason for disconnecting was $($_.properties.Value[12]). The tunnel used was WAN $($_.properties.Value[13]). The quarantine state was $($_.properties.Value[14]).
 $Status_List+=New-Object PSObject -Property @{Name='20272';Status='Full Status'}
 # 20274 : The user $($_.properties.Value[2]) connected on port $($_.properties.Value[3]) has been assigned address $($_.properties.Value[4])
 $Status_List+=New-Object PSObject -Property @{Name='20274';Status='IP Assignement'}
 # 20275 : The user with ip address $($_.properties.Value[2]) has disconnected
 $Status_List+=New-Object PSObject -Property @{Name='20275';Status='Disconnected'}

#ID 20271 is the same with more information than : 20255 & 20249 so we will ignore them

Get-WinEvent -FilterXml $xml | Where-Object { ($_.ID -ne '20249') -and ($_.ID -ne '20255') } | Select-Object RecordID,
@{Label='DateTime';Expression={get-date -uformat '%Y-%m-%d %T' $_.TimeCreated -ErrorAction SilentlyContinue}},ID,
@{Label='Status';Expression={ $Value=$Status_List | Where-Object Name -eq $_.ID ; if ($Value) {$Value.Status} else {"Unknown"} }},
@{Name="UserUPN";Expression={
 $ActionListProperties1=@('20249','20271')
 $ActionListProperties2=@('20250','20253','20255','20272','20274')
 if ( $ActionListProperties1 -Contains($_.ID) ) {$_.Properties[1].value}
 elseif ( $ActionListProperties2 -Contains($_.ID) ) {$_.Properties[2].value}
 else {"N/A"}
}},
@{Name="Origin_IP";Expression={
 $ActionListProperties2=@('20271')
 if ( $ActionListProperties2 -Contains($_.ID) ) {$_.Properties[2].value}
 else {"N/A"}
}},
@{Name="VPN_IP";Expression={
 $ActionListProperties2=@('20275')
 $ActionListProperties4=@('20274')
 if ( $ActionListProperties2 -Contains($_.ID) ) {$_.Properties[2].value}
 elseif ( $ActionListProperties4 -Contains($_.ID) ) {$_.Properties[4].value}
 else {"N/A"}
}},
@{Name="ErrorMessage";Expression={
 $ActionListProperties3=@('20255','20271')
 if ( $ActionListProperties3 -Contains($_.ID) ) {$_.Properties[3].value}
 else {"N/A"}
}},
@{Name="FullMessage";Expression={$_.Message.ToString() -Replace "^RoutingDomainID- {.*}: ","" -Replace "^CoId={.*}: ",""}}
# @{Name="Info";Expression={$_.Message.ToString() -Replace "^CoId={.*}: ",""}} | Where-Object { ($_.Id -ne 20257) -and ($_.Id -ne 20249) }

}
Function Get-EventLogNPSDetailed {
 Param (
  $ServerName=$Env:COMPUTERNAME,
  $StartTime=$(Get-Date).addDays(-31),
  $EndTime=$(Get-Date)
 )
 Get-WinEvent -ComputerName $ServerName -FilterHashtable @{LogName='System';ID='20272';StartTime=$StartTime;EndTime=$EndTime} | Select-Object `
  @{Name="UPN";Expression={$_.Properties[2].value}},
  @{Name="UserName";Expression={(Get-AzureAduserinfo -UPNorID $_.Properties[2].value).displayName}},
  @{Name="DateConnection";Expression={Convert-DateSpecific $("$($_.Properties[4].value) $($_.Properties[5].value)")}},
  @{Name="DateDisconnection";Expression={Convert-DateSpecific $("$($_.Properties[6].value) $($_.Properties[7].value)")}},
  @{Name="Duration";Expression={ [timespan]::fromseconds($([int]$_.Properties[8].value*60)+$([int]$_.Properties[9].value)) }} ,
  @{Name="DataSent";Expression={$([int]$_.Properties[10].value)}},
  @{Name="DataReceived";Expression={$([int]$_.Properties[11].value)}},
  @{Name="DisconnectReason";Expression={$_.Properties[12].value}}
}
Function Get-EventLogSecurityAuthentication {
 # EventID 4624 info : https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624

 # To Check NTLM: Get-EventLogSecurityAuthentication | ? {$_.LogonProcessName -like "*NtLm*"} | ft


$ErrorActionPreference="Stop"
Try {
  Get-WinEvent -FilterHashtable @{ProviderName='Microsoft-Windows-Security-Auditing';ID=4624} | Select-Object RecordID,
   @{Label='DateTime';Expression={get-date -uformat '%Y-%m-%d %T' $_.TimeCreated -ErrorAction SilentlyContinue}},
   @{Label='Machine';Expression={($_.MachineName -Split ('\.'))[0]}},
   @{Label='User';Expression={$_.UserID}},
   @{Label='SubjectUser';Expression={"$($_.Properties[2].value)\$($_.Properties[1].value)"}},
   @{Label='TargetUser';Expression={"$($_.Properties[6].value)\$($_.Properties[5].value)"}},
   @{Label='LogonType';Expression={
    switch ($_.Properties[8].value) {
     2  {'Interactive'}
     3  {'Network'}
     4  {'Batch'}
     5  {'Service'}
     7  {'Unlock'}
     8  {'NetworkCleartext'}
     9  {'NewCredentials'}
     10 {'RemoteInteractive'}
     11 {'CachedInteractive'}
    }
    }},
   @{Label='LogonProcessName';Expression={$_.Properties[9].value}},
   @{Label='AuthPackage';Expression={$_.Properties[10].value}},
   @{Label='MachineName';Expression={$_.Properties[11].value}},
   @{Label='IpAddress';Expression={$_.Properties[18].value}},
   @{Label='IpPort';Expression={$_.Properties[19].value}},
   @{Label='LogonProcess';Expression={$_.Properties[17].value}},
   @{Label='ElevatedToken';Expression={
    switch ($_.Properties[26].value) {
     '%%1842' {$True}
     '%%1843' {$False}
   }
   }}
 } Catch {
  write-Host -ForegroundColor "red" $Error[0]
 }
}
Function Get-EventLogSecurityDCAccountLocked {
 Param (
  $DCServer=$((Get-ADDomain).InfrastructureMaster)
 )
 Try {
 Get-WinEvent -ComputerName $DCServer -FilterHashtable @{LogName='Security';Id=4740} -ErrorAction Stop | Select-Object -Property TimeCreated,
  @{Label='UserName';Expression={$_.Properties[0].Value}},
  @{Label='ClientName';Expression={$_.Properties[1].Value}}
 } catch {
  write-host -ForegroundColor "Red" $Error[0]
 }
}
Function Get-EventLogPCNSSVC {
 Param (
  $PCNSSVCServer
 )
 Get-WinEvent -ComputerName $PCNSSVCServer -FilterHashtable @{LogName='application';ProviderName='PCNSSVC';ID=2100} | `
  Select-Object @{Name="Date";Expression={Format-Date $_.TimeCreated}},
   @{Name="UpdatedUser";Expression={$_.Properties[2].value}},
   @{Name="MIM_SRV_ID";Expression={$_.Properties[3].value}}
}
Function Get-EventLogLockedAccounts { # Check all latest lockout accounts (needs access to PDC and must be elavated)
 Param (
  $PDCEmulatorServer = (Get-ADDomain).pdcemulator
 )
 Get-EventLog -LogName security -ComputerName $PDCEmulatorServer -InstanceId 4740
}
#endregion SECTION : EventLog
#region SECTION : Network

Function Get-EthernetConf {
 Param (
  [Switch]$NoFilter,
  [Switch]$ShowDisconnected
 )
 $alignsize=30
 $fontcolor="Cyan"
 $ErrorActionPreference="Stop"
 try {
  # Because of a bug, it will not list PPP (VPN) connections : https://docs.microsoft.com/en-US/troubleshoot/windows/win32/win32-networkadapterconfiguration-unable-retrieve-information
  $NetworkInfo=Get-CimInstance Win32_NetworkAdapter -property * | where-object MACAddress | Sort-Object NetConnectionStatus

  $NetworkInfo | foreach-object {
   if ( (! $NoFilter) -and (! $_.NetConnectionStatus ) ) { Return }
   if ((($_.NetConnectionStatus -eq "0") -or ($_.NetConnectionStatus -eq "7")) -and (! $ShowDisconnected)) {Return}

  Write-StarLine "-" ; write-centered $_.MACAddress "Magenta" ; Write-StarLine "-"
   write-colored $fontcolor (Align -Variable "Interface Name " -Size $alignsize -Ending " : ") $_.ProductName
   write-colored $fontcolor (Align -Variable "Interface Alias " -Size $alignsize -Ending " : ") $_.NetConnectionID
   write-colored $fontcolor (Align -Variable "Interface Index " -Size $alignsize -Ending " : ") $_.InterfaceIndex
   $ConnectionStatus=switch ($_.NetConnectionStatus) {
    0 {"Disconnected";"Red"}
    1 {"Connecting";"DarkYellow"}
    2 {"Connected";"Green"}
    3 {"Disconnecting";"DarkYellow"}
    4 {"Hardware not present";"Red"}
    5 {"Hardware disabled";"Red"}
    6 {"Hardware malfunction";"Red"}
    7 {"Media disconnected";"Red"}
    8 {"Authenticating";"DarkYellow"}
    9 {"Authentication succeeded";"Yellow"}
    10 {"Authentication failed";"Red"}
    11 {"Invalid address";"Red"}
    12 {"Credentials required";"Red"}
   }
   if ($ConnectionStatus) {
    $ConnectionStatusColor=$ConnectionStatus[1]
    write-colored $ConnectionStatusColor (Align -Variable "Interface Status " -Size $alignsize -Ending " : ") $ConnectionStatus[0]
   } else {
   }

   write-colored $fontcolor (Align -Variable "Interface Last Reset " -Size $alignsize -Ending " : ") $_.TimeOfLastReset
   if ( (Assert-IsCommandAvailable Get-NetAdapter -NoError) ) {
    $NetworkInfoHard=Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
    If (! $NetworkInfoHard) {Write-Blank ; Return}
    Write-Colored -Color $fontcolor -NonColoredText (Align -Variable "LinkSpeed " -Size $alignsize -Ending " : ") -ColoredText $NetworkInfoHard."LinkSpeed" -NoNewLine
    if (! $NetworkInfoHard.FullDuplex) {
      if ($ConnectionStatus[0] -ne "Connected") {
        Write-Colored "Gray" -ColoredText " (Not connected)"
       } else {
       write-Colored -Color "Red" -ColoredText " (NOT FULL DUPLEX)"
       }
    }else {
     Write-Colored -Color "Green" -ColoredText " (Full Duplex)"
    }
    write-colored -Color $fontcolor -NonColoredText (Align -Variable "Driver " -Size $alignsize -Ending " : ")  -nonewline
    Write-Colored -Color $fontcolor -NonColoredText "Provider " -ColoredText $NetworkInfoHard.DriverProvider -nonewline
    Write-Colored -Color $fontcolor -NonColoredText " | Version " -ColoredText $NetworkInfoHard.DriverVersion -nonewline
    Write-Colored -Color $fontcolor -NonColoredText " | Date " -ColoredText $NetworkInfoHard.DriverDate
  }
  if ($ConnectionStatus[0] -ne "Connected") { Return }

  $NetworkConfig=Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object InterfaceIndex -eq $_.InterfaceIndex

  if ($NetworkConfig.IPAddress.count -eq 0) { Return }

  write-Blank
  $count=0 ; while ($count -lt $NetworkConfig.IPAddress.count) {
   if (([IpAddress]$NetworkConfig.IPAddress[$count]).AddressFamily -eq "InterNetworkV6") { $type="IPv6" } else { $type="IPv4" }
   write-colored $fontcolor (Align -Variable "IP Address($count) - $type" -Size $alignsize -Ending " : ") (Align -Variable $NetworkConfig.IPAddress[$count] 40) -nonewline
   write-colored $fontcolor (Align -Variable "Mask($count)" 8 ": ") $NetworkConfig.IPSubnet[$count]
   $count++
  }

  if ($NetworkConfig.DefaultIPGateway) {
   write-blank
   write-colored $fontcolor (Align -Variable "Gateway - IPv4" -Size $alignsize -Ending " : ") $NetworkConfig.DefaultIPGateway[0]
   if ($NetworkConfig.DefaultIPGateway.length -gt 1) {
    $count=1
    write-colored $fontcolor (Align -Variable "Gateway - IPv6" -Size $alignsize -Ending " : ") $NetworkConfig.DefaultIPGateway[$count]
    $count++
   }
  }

  write-blank

  $count=0 ; $NetworkConfig.DNSServerSearchOrder | Where-Object { write-colored $fontcolor (Align -Variable "DNS Servers ($count)" -Size $alignsize -Ending " : ") $_ ; $count++ }

  if ($NetworkConfig.WINSPrimaryServer) {write-blank; write-colored $fontcolor (Align -Variable "WINS Server (0)" -Size $alignsize -Ending " : ") ($NetworkConfig.WINSPrimaryServer)}
  if ($NetworkConfig.WINSSecondaryServer) {write-colored $fontcolor (Align -Variable "WINS Server (1)" -Size $alignsize -Ending " : ") ($NetworkConfig.WINSSecondaryServer)}

  write-Blank
  if (! $NetworkConfig.DHCPServer) { $DHCP_Server="N/A" } else { $DHCP_Server=$NetworkConfig.DHCPServer }
  write-colored $fontcolor (Align -Variable "DHCP Server" -Size $alignsize -Ending " : ") $DHCP_Server -nonewline
  write-colored $fontcolor " (Enabled: " $NetworkConfig.DHCPEnabled -nonewline
  write-colored -NonColoredText ")`n"

  write-colored $fontcolor(Align -Variable "DNS Domain" -Size $alignsize -Ending " : ") $NetworkConfig.DNSDomain

  $count=0 ; $NetworkConfig.DNSDomainSuffixSearchOrder | Where-Object { write-colored $fontcolor (Align -Variable "DNS Suffix Search Order ($count)" -Size $alignsize -Ending " : ") $_ ; write-blank ; $count++ }

  # Format-PrintLineByLine $_.DNSDomainSuffixSearchOrder $fontcolor

  write-colored $fontcolor (Align -Variable "IP Metric " -Size $alignsize -Ending " : ") $NetworkConfig.IPConnectionMetric

  write-blank

  if ( ! $NetworkConfig.FullDNSRegistrationEnabled) { $color="red" } else { $color="darkgreen" }
  Write-Colored -Color $Color -NonColoredText (Align -Variable "DNS Auto Register" -Size $alignsize -Ending " : ") $NetworkConfig.FullDNSRegistrationEnabled -NoNewLine
  if ( $NetworkConfig.DomainDNSRegistrationEnabled) { $color="red" } else { $color="darkgreen" }
  Write-Colored -Color $Color -NonColoredText " (Uses Suffix : " $NetworkConfig.DomainDNSRegistrationEnabled -NoNewLine
  Write-Colored -Color $Color -NonColoredText ")"

  if ($NetworkConfig.WINSEnableLMHostsLookup) { $color="red" } else { $color="darkgreen" }
  Write-Colored -Color $Color -NonColoredText (Align -Variable "WINS Search for LMHosts" -Size $alignsize -Ending " : ") $NetworkConfig.WINSEnableLMHostsLookup -nonewline
  if ($NetworkConfig.DNSEnabledForWINSResolution) { $color="red" } else { $color="darkgreen" }
  Write-Colored -Color $Color -NonColoredText " (WINS DNS Resolution : " $NetworkConfig.DNSEnabledForWINSResolution -nonewline
  Write-Colored -Color $Color -NonColoredText ")"

  if ($NetworkConfig.TcpipNetbiosOptions -ne 2) { $color="red" } else { $color="darkgreen" }
  $NetBiosValue = switch ($NetworkConfig.TcpipNetbiosOptions) {
   "0"  {"Enabled via DHCP"; break}
   "1"   {"Enabled"; break}
   "2"   {"Disabled"; break}
  }
  Write-Colored -Color $Color -NonColoredText (Align -Variable "NETBIOS" -Size $alignsize -Ending " : ") $NetBiosValue

 }
 } Catch {
  Write-Colored -Color "Red" -ColoredText $Error[0]
 }
}
Function Get-IP {
 Param (
  [Switch]$ShowSubInterface, # Show Interfaces without Index (Sub Interfaces linked to real cards
  [Switch]$ShowDisconnected, # Show all Interfaces
  [Switch]$ShowDriverInfo, # Slower
  [Switch]$ShowBindings, # Slower
  $MacFilter
 )
 $alignsize=35
 $fontcolor="Cyan"
 $ErrorActionPreference="Stop"

 # Get Interface info

 $InterfaceList=[System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object Name -ne 'Loopback Pseudo-Interface 1' | Sort-Object Name | ForEach-Object {
  if ((($_.OperationalStatus -in "Down","NotPresent") -or ($_.Speed -eq '-1')) -and ! ($ShowDisconnected)) {Return}
  $IpProperties=$_.GetIPProperties()
  $IpStatistics=$_.GetIPStatistics()
  $IpMetricInfo=Get-NetIPInterface -InterfaceAlias $_.Name -AddressFamily IPv4 -ErrorAction SilentlyContinue
  if ((! $IpMetricInfo.ifIndex) -and (! $ShowSubInterface) ) {Return}
  if (! $IpMetricInfo -and ! $ShowDisconnected -and ! $ShowSubInterface) {return}
  New-Object PSObject -Property @{
   MAC=$_.GetPhysicalAddress()
   Name=$_.Name
   Index=$IpMetricInfo.ifIndex
   Metric=$IpMetricInfo.InterfaceMetric
   AutomaticMetric=$IpMetricInfo.AutomaticMetric
   Description=$_.Description
   NetworkInterfaceType=$_.NetworkInterfaceType
   IP=$IpProperties.UnicastAddresses | Where-Object PrefixOrigin -ne WellKnown | Select-Object Address,IPv4Mask,PrefixLength,PrefixOrigin,SuffixOrigin
   InterfaceSpeed=$(if ($_.Speed -gt 0) {"$([Math]::round($_.Speed/1000/1000,1)) Mbps"})
   OperationalStatus=$_.OperationalStatus
   DNSSuffix=$IpProperties.DnsSuffix
   DNS=$IpProperties.DnsAddresses.IPAddressToString
   Gateway=$IpProperties.GatewayAddresses.Address.IPAddressToString
   DHCP=$IpProperties.DhcpServerAddresses.IPAddressToString
   WINS=$IpProperties.WinsServersAddresses.IPAddressToString
   Sent=Format-FileSize ($IpStatistics.BytesSent)
   Received=Format-FileSize ($IpStatistics.BytesReceived)
  }
 }

 # Get all DNS info not be available on interface
 $DNSInfo = Get-DnsClient

 # Get all Route info
 $RouteInfo = Get-NetRoute

 if ($MacFilter) {
  $InterfaceList = $InterfaceList | Where-Object Mac -eq $MacFilter
 }

 if ($HideSubInterface) {
  $InterfaceList = $InterfaceList | Where-Object
 }

 $InterfaceList | Sort-Object OperationalStatus,Metric | ForEach-Object {
  Write-StarLine -character "-"
  if ($_.Mac.ToString().Trim() -eq "") {
   $DeviceDisplay = $_.Name
   $MAC = ""
  } else {
   $MAC = Convert-MacAddressFormat -MacAddress $_.MAC
   $DeviceDisplay = "$($_.Name) [$MAC]"
  }
  Write-Centered -Color 'Magenta' -message $DeviceDisplay
  Write-StarLine -character "-"

  # Interface info
  write-colored $fontcolor (Align -Variable "Interface Name " -Size $alignsize -Ending " : ") $_.Name
  if ($MAC) { write-colored $fontcolor (Align -Variable "Interface MAC " -Size $alignsize -Ending " : ") "$($_.MAC) ($MAC)" }
  write-colored $fontcolor (Align -Variable "Interface Description " -Size $alignsize -Ending " : ") $_.Description
  write-colored $fontcolor (Align -Variable "Interface Type " -Size $alignsize -Ending " : ") $_.NetworkInterfaceType
  if ($_.Metric) { write-colored $fontcolor (Align -Variable "Interface Metric " -Size $alignsize -Ending " : ") "$($_.Metric)$(if ($_.AutomaticMetric) {" (Automatic)"})" }
  if ($_.Index) { write-colored $fontcolor (Align -Variable "Interface Index " -Size $alignsize -Ending " : ") $_.Index }
  if ($_.OperationalStatus -eq "Up") {$StatusColor = "Green"} elseif ($_.OperationalStatus -eq "Down") {$StatusColor = "Red"} else {$StatusColor = "DarkYellow"}
  write-colored $StatusColor (Align -Variable "Interface Status " -Size $alignsize -Ending " : ") $_.OperationalStatus
  if ($_.InterfaceSpeed) { write-colored $fontcolor (Align -Variable "Interface Speed " -Size $alignsize -Ending " : ") $_.InterfaceSpeed }
  if ($_.DNSSuffix) {write-colored $fontcolor (Align -Variable "Interface DNS Suffix " -Size $alignsize -Ending " : ") $_.DNSSuffix}
  $RouteInfoForThisInterface = $RouteInfo | Where-Object ifIndex -eq $_.Index
  if ($RouteInfoForThisInterface) {
   write-colored $fontcolor (Align -Variable "Number of routes " -Size $alignsize -Ending " : ") $RouteInfoForThisInterface.Count
  }

  # Driver info
  if ($ShowDriverInfo -and $_.Index) {
   $AdapterInfo = Get-NetAdapter -InterfaceIndex $_.Index -ErrorAction SilentlyContinue | Select-Object DriverProvider,DriverVersionString,NdisVersion,DriverDescription,DriverDate
   if ($AdapterInfo) {
    write-colored $fontcolor (Align -Variable "Driver Description " -Size $alignsize -Ending " : ") $AdapterInfo.DriverDescription
    write-colored $fontcolor (Align -Variable "Driver Info " -Size $alignsize -Ending " : ") $($AdapterInfo.DriverProvider,"[",$AdapterInfo.DriverVersionString,"]","(",$AdapterInfo.DriverDate,")")
    write-colored $fontcolor (Align -Variable "Driver Ndis Version " -Size $alignsize -Ending " : ") $AdapterInfo.NdisVersion
   }
  }

    # Driver info
    if ($ShowBindings -and $_.Index) {
     $AdapterBindings = ( Get-NetAdapter -InterfaceIndex $_.Index -ErrorAction SilentlyContinue  | Get-NetAdapterBinding | Where-Object Enabled ).ComponentID -join ","
     if ($AdapterBindings) {
      write-colored $fontcolor (Align -Variable "Enabled bindings " -Size $alignsize -Ending " : ") $AdapterBindings
     }
    }

  # Network Category
  if ($_.IP) {
   If (Assert-IsCommandAvailable Get-NetConnectionProfile) {
    try {
     $ConnectionProfile=Get-NetConnectionProfile -InterfaceIndex $_.Index -ErrorAction SilentlyContinue
     # Network Category
     if ($ConnectionProfile.NetworkCategory -eq 'Public') {$StatusColor = "Red"} else { $StatusColor="Green" }
     write-colored $StatusColor (Align -Variable "Network Category " -Size $alignsize -Ending " : ") $ConnectionProfile.NetworkCategory
     # Internet Connectivity (IPv4)
     if ($ConnectionProfile.IPv4Connectivity -ne 'Internet') {$StatusColor = "Red"} else { $StatusColor="Green" }
     write-colored $StatusColor (Align -Variable "Internet Access (IPv4)" -Size $alignsize -Ending " : ") $ConnectionProfile.IPv4Connectivity
     # Internet Connectivity (IPv6)
     if ($ConnectionProfile.IPv6Connectivity -ne 'Internet') {$StatusColor = "Red"} else { $StatusColor="Green" }
     write-colored $StatusColor (Align -Variable "Internet Access (IPv6)" -Size $alignsize -Ending " : ") $ConnectionProfile.IPv6Connectivity
    } Catch {
     Write-Error "Nothing here (Category Info) ($($Error[0]))"
    }
   }

   # IP information
   $count=0
   $countIPv6=0
   $_.IP | Sort-Object PrefixLength | ForEach-Object {
    if ($_.PrefixLength -le "32") {
     # IPv4
     if ($count -eq 0) {
      write-colored $fontcolor (Align -Variable "IP" -Size $alignsize -Ending " : ") "$($_.Address) | $($_.IPv4Mask) ($($_.PrefixLength)) | Source : $($_.PrefixOrigin)"
     }
     else {
      write-colored $fontcolor (Align -Variable "IP ($count)" -Size $alignsize -Ending " : ") "$($_.Address) | $($_.IPv4Mask) ($($_.PrefixLength)) | Source : $($_.PrefixOrigin)"
     }
     $count++
    }
    if (($_.PrefixLength -gt "32")) {
     # IPv6
     if ($countIPv6 -eq 0) {
      write-colored $fontcolor (Align -Variable "IPv6" -Size $alignsize -Ending " : ") "$($_.Address) ($($_.PrefixLength)) | Source : $($_.PrefixOrigin)"
     }
     else {
      write-colored $fontcolor (Align -Variable "IPv6 ($countIPv6)" -Size $alignsize -Ending " : ") "$($_.Address) ($($_.PrefixLength)) | Source : $($_.PrefixOrigin)"
     }
     $countIPv6++
    }
   }
  }

  # Gateway information
  if ($_.Gateway) {
   $_.Gateway | ForEach-Object {
    $IPTypeCheck = ([IPAddress]$_).AddressFamily
    $IPType = if ($IPTypeCheck -eq "InterNetworkV6") {"IPv6"} elseif ($IPTypeCheck -eq "InterNetwork") {"IPv4"}
    write-colored $fontcolor -NonColoredText (Align -Variable "Gateway $IPType" -Size $alignsize -Ending " : ") -ColoredText $_
   }
  }

  # WINS information
  if ($_.WINS) {
   $count=0
   $_.DNS | ForEach-Object {
    $count++
    write-colored $fontcolor (Align -Variable "WINS Server ($count)" -Size $alignsize -Ending " : ") $_
   }
  }

  # DHCP information
  if ($_.DHCP) {write-colored $fontcolor (Align -Variable "DHCP Server" -Size $alignsize -Ending " : ") $_.DHCP}

  # DNS information
  if ($_.DNS) {
   write-colored $fontcolor -NonColoredText (Align -Variable "DNS Server " -Size $alignsize -Ending " : ") -NoNewLine
   $count=0
   $_.DNS | ForEach-Object {
    if ($count -eq 0) {write-colored -Color $fontcolor -ColoredText $_ -NoNewLine} else {write-colored -Color $fontcolor -ColoredText " | $($_)" -NoNewLine}
    $count++
   }
   Write-Host
  }
  $DNSInfoForThisInterface = $DNSInfo | Where-Object InterfaceIndex -eq $_.Index
  if ($DNSInfoForThisInterface) {
   if ($DNSInfoForThisInterface.Suffix) {
    write-colored $fontcolor (Align -Variable "DNS Suffix " -Size $alignsize -Ending " : ") $DNSInfoForThisInterface.Suffix
   }
   $DNSSuffixSearchListCount = 0
   $DNSInfoForThisInterface.SuffixSearchList | ForEach-Object {
    write-colored $fontcolor (Align -Variable "DNS SuffixSearchList [$DNSSuffixSearchListCount]" -Size $alignsize -Ending " : ") $DNSInfoForThisInterface.SuffixSearchList[$DNSSuffixSearchListCount]
    $DNSSuffixSearchListCount++
   }
   if ($DNSInfoForThisInterface.RegisterThisConnectionsAddress) {$StatusColor = "Green"} else { $StatusColor="Red" }
   write-colored $StatusColor (Align -Variable "DNS RegisterConnectionsAddress " -Size $alignsize -Ending " : ") $DNSInfoForThisInterface.RegisterThisConnectionsAddress
   if ($DNSInfoForThisInterface.UseSuffixWhenRegistering) {$StatusColor = "Red"} else { $StatusColor="Green" }
   write-colored $StatusColor (Align -Variable "DNS UseSuffixWhenRegistering " -Size $alignsize -Ending " : ") $DNSInfoForThisInterface.UseSuffixWhenRegistering
  }
  if ($_.Sent) {write-colored $fontcolor (Align -Variable "Sent | Received " -Size $alignsize -Ending " : ") "$($_.Sent) | $($_.Received)"}
 }

 # NRPT Information
 $NRPTPolicies = Get-DnsClientNrptPolicy -Effective
 if ($NRPTPolicies) {
  Write-StarLine -character "-"
  Write-Centered -Color 'Magenta' "NRPT Policies"
  Write-StarLine -character "-"
  $NRPTPolicies | ForEach-Object {
   write-colored $fontcolor (Align -Variable "$($_.Namespace) " -Size $alignsize -Ending " : ") $_.NameServers
  }
 }
}
Function Get-NetIP {
 Param (
  $Server,
  [Switch]$Verbose
 )
 #To test multiple server : $("","toto","server-01","server-02") | ForEach-Object {"[$($_)]" ; Get-NetIP $_ ; write-host}
 $ErrorActionPreference="Stop"
 Try {
  $CommandLine="(Invoke-WebRequest 'https://ifconfig.me/ip' -ErrorAction Stop -TimeoutSec 1 -UseBasicParsing).Content.Trim()"
  if ($server) {
   $PsRemoteResult=$(Try {Test-WSMAN $Server -ErrorAction Stop | Out-Null; $true} catch {$false})
   if ($PsRemoteResult) {
    Invoke-Command -ComputerName $Server -ArgumentList $CommandLine -ErrorAction Stop -ScriptBlock {
     #Curl is not available before version 3
     if ($PSVersionTable.PSVersion.Major -lt "3") { throw "Cannot Check (PS version < 3)" }
     #$Using: does not work well when remoting to PC
     Invoke-Expression $args[0] -ErrorAction Stop
    }
   } else {
    throw "$Server is not accessible"
   }
  } else {
   invoke-expression $CommandLine -ErrorAction Stop
  }
 } Catch {
  if ($Verbose) { write-Host -ForegroundColor "Red" "No Internet Connection ($($Error[0]))" }
 }
}
Function Get-Bandwidth {
 Param (
  $DurationInMinutes="0.5"
 )
 $startTime = get-date
 $endTime = $startTime.addMinutes($durationinminutes)
 $timeSpan = new-timespan $startTime $endTime

 $count = 0 ; $totalBandwidth = 0

 while ($timeSpan -gt 0) {
  # Get an object for the network interfaces, excluding any that are currently disabled.
  $colInterfaces = Get-CimInstance -ClassName Win32_PerfFormattedData_Tcpip_NetworkInterface |Select-Object BytesTotalPersec, CurrentBandwidth,PacketsPersec|Where-Object {$_.PacketsPersec -gt 0}
   foreach ($interface in $colInterfaces) {
    Write-Colored -Color $defaultblue -NonColoredText "`rCurrent bandwith: " (Align -Variable ((Format-FileSize $interface.BytesTotalPersec)+"/s") 25) -nonewline
    $totalBandwidth = $totalBandwidth + $interface.BytesTotalPersec ; $count++
   }
   Start-Sleep -milliseconds 150
   # recalculate the remaining time
   $timeSpan = new-timespan $(Get-Date) $endTime
}

 $averageBandwidth = $totalBandwidth / $count
 # $value = "{0:N2}" -f $averageBandwidth
 $value = ((Format-FileSize $averageBandwidth)+"/s")
 Write-Colored -Color $defaultblue -NonColoredText "Average Bandwidth after $durationinminutes minutes: " $value

}
Function Get-DNSResponseTime {
 Param (
  $DNSServer=(Get-DnsClientServerAddress | Where-Object {($_.AddressFamily -eq "2") -and ($_.ServerAddresses)})[0].ServerAddresses[0],
  $DurationInMinutes="0.5",
  $SleepDurationInMs='150',
  $Request,
  [Switch]$DNSServerCheck
 )

 $startTime = get-date
 $endTime = $startTime.addMinutes($durationinminutes)
 $timeSpan = new-timespan $startTime $endTime

 if (! $Request) { $Request=$DNSServer }

 $count = 0 ; $TotalResult = 0 ; $AverageResult = 0 ; $MinResult = 10000 ; $MaxResult = 0

 if ($DNSServerCheck) {
  try {
   $DNSServerFQDN=(Resolve-DnsName $DNSServer -ErrorAction Stop -QuickTimeout -DnsOnly).NameHost
  Write-Colored -Color $defaultblue -ColoredText "Testing response time using DNS Server $DNSServer ($DNSServerFQDN) during $DurationInMinutes minutes (destination : $Request) (Pause time : $SleepDurationInMs`ms)"
  } catch {
   write-host -foregroundcolor "Red" $Error[0]
   Return
  }
 }

 while ($timeSpan -gt 0) {
 try {
  $Result=(Measure-Command {Resolve-DnsName $Request -NoHostsFile -DnsOnly -Server $DNSServer -ErrorAction Stop -QuickTimeout}).TotalMilliseconds
 } catch {
  write-host -foregroundcolor "Red" $Error[0]
  Return
 }

 Progress "Current response time: " $Result
 $TotalResult=$TotalResult+$Result
 if ($Result -lt $MinResult) {$MinResult = $Result}
 if ($Result -gt $MaxResult) {$MaxResult = $Result}
 $count++
 Start-Sleep -milliseconds $SleepDurationInMs
 $timeSpan = new-timespan $(Get-Date) $endTime
 }
 ProgressClear
 write-Blank
 $AverageResult=$TotalResult / $count
 Write-Colored -Color $defaultblue -NonColoredText "Average response time after $durationinminutes minutes: " "$AverageResult ms" -NoNewLine
 Write-Colored -Color $defaultblue -NonColoredText " (Min : " $MinResult -NoNewLine
 Write-Colored -Color $defaultblue -NonColoredText " - Max : " $MaxResult -NoNewLine
 Write-Colored -Color $defaultblue -NonColoredText ")"
}
Function Get-NetworkStatistics {
 # Based on https://gist.github.com/cainejunkazama/6244413#file-get-networkstatistics

 # Example : Get-NetworkStatistics -IISFilter | group ProcessCMD | Sort-Object Count -desc | Select-Object Count,Name | Format-Table -AutoSize *

  [OutputType('System.Management.Automation.PSObject')]
  [CmdletBinding(DefaultParameterSetName='name')]

  param(
   [Parameter(Position=0,ValueFromPipeline=$true,ParameterSetName='port')]
   [System.String]$Port='*',

   [Parameter(Position=0,ValueFromPipeline=$true,ParameterSetName='name')]
   [System.String]$ProcessName='*',

   [Parameter(Position=0,ValueFromPipeline=$true,ParameterSetName='address')]
   [System.String]$Address='*',

   [Parameter()]
   [ValidateSet('*','tcp','udp')]
   [System.String]$Protocol='*',

   [Parameter()]
   [ValidateSet('*','Closed','CloseWait','Closing','DeleteTcb','Established','FinWait1','FinWait2','LastAck','Listen','SynReceived','SynSent','TimeWait','Unknown')]
   [System.String]$State='*',

   [Parameter()]
   [switch]$IISFilter=$false
  )

  begin {
   $properties = 'Protocol','LocalAddress','LocalPort','RemoteAddress','RemotePort','State','ProcessName','ProcessPath','ProcessCMD','PID'
  }

  process {
  # netstat -qano | Select-String -Pattern '\s+(TCP|UDP)' | ForEach-Object {
  netstat -ano | Select-String -Pattern '\s+(TCP|UDP)' | ForEach-Object {

  $item = $_.line.split(' ',[System.StringSplitOptions]::RemoveEmptyEntries)

  if($item[1] -notmatch '^\[::') {
   if (($la -eq $item[1] -as [ipaddress]).AddressFamily -eq 'InterNetworkV6') { $localAddress = $la.IPAddressToString ; $localPort = $item[1].split('\]:')[-1]
   } else { $localAddress = $item[1].split(':')[0] ; $localPort = $item[1].split(':')[-1] }

   if (($ra -eq $item[2] -as [ipaddress]).AddressFamily -eq 'InterNetworkV6') { $remoteAddress = $ra.IPAddressToString ; $remotePort = $item[2].split('\]:')[-1]
   } else { $remoteAddress = $item[2].split(':')[0] ; $remotePort = $item[2].split(':')[-1] }

   $procId = $item[-1]
   $ProcInfo= (Get-Process -Id $item[-1] -ErrorAction SilentlyContinue)
   $procName = $ProcInfo.Name
   $procPath = $ProcInfo.Path

   # Write-host -nonewline "`r                                                                            "
   # write-host -nonewline "`rChecking current process : $procId ($procName)"

   if ($IISFilter) {
    if ($procPath -eq 'C:\Windows\SysWOW64\inetsrv\w3wp.exe') {$procCMD=(Get-CimInstance Win32_Process -Filter "ProcessId='$procId'").commandline} else {$procCMD="Not IIS"}
   } else {
    $procCMD=(Get-CimInstance Win32_Process -Filter "ProcessId='$procId'").commandline
    if (! $procCMD) {$procCMD=$procName}
   }

   $proto = $item[0]
   $status = if($item[0] -eq 'tcp') {$item[3]} else {$null}


   $pso = New-Object -TypeName PSObject -Property @{
    PID = $procId
    ProcessName = $procName
    ProcessPath = $procPath
    ProcessCMD = $procCMD
    Protocol = $proto
    LocalAddress = $localAddress
    LocalPort = $localPort
    RemoteAddress =$remoteAddress
    RemotePort = $remotePort
    State = $status
   } | Select-Object -Property $properties

   if($PSCmdlet.ParameterSetName -eq 'port') { if($pso.RemotePort -like $Port -or $pso.LocalPort -like $Port) { if($pso.Protocol -like $Protocol -and $pso.State -like $State) { $pso } } }
   if($PSCmdlet.ParameterSetName -eq 'address') { if($pso.RemoteAddress -like $Address -or $pso.LocalAddress -like $Address) { if($pso.Protocol -like $Protocol -and $pso.State -like $State) { $pso } } }
   if($PSCmdlet.ParameterSetName -eq 'name') { if($pso.ProcessName -like $ProcessName) { if($pso.Protocol -like $Protocol -and $pso.State -like $State) { $pso } } }
   }
  }
  Write-host -nonewline "`r                                                                            "
 }


 <#

 .SYNOPSIS
  Displays the current TCP/IP connections.

 .DESCRIPTION
  Displays active TCP connections and includes the process ID (PID) and Name for each connection.
  If the port is not yet established, the port number is shown as an asterisk (*).

 .PARAMETER ProcessName
  Gets connections by the name of the process. The default value is '*'.

 .PARAMETER Port
  The port number of the local computer or remote computer. The default value is '*'.

 .PARAMETER Address
  Gets connections by the IP address of the connection, local or remote. Wildcard is supported. The default value is '*'.

 .PARAMETER Protocol
  The name of the protocol (TCP or UDP). The default value is '*' (all)

 .PARAMETER State
  Indicates the state of a TCP connection. The possible states are as follows:

  Closed  - The TCP connection is closed.
  CloseWait    - The local endpoint of the TCP connection is waiting for a connection termination request from the local user.
  Closing - The local endpoint of the TCP connection is waiting for an acknowledgement of the connection termination request sent previously.
  DeleteTcb    - The transmission control buffer (TCB) for the TCP connection is being deleted.
  Established   - The TCP handshake is complete. The connection has been established and data can be sent.
  FinWait1 - The local endpoint of the TCP connection is waiting for a connection termination request from the remote endpoint or for an acknowledgement of the connection termination request sent previously.
  FinWait2 - The local endpoint of the TCP connection is waiting for a connection termination request from the remote endpoint.
  LastAck - The local endpoint of the TCP connection is waiting for the final acknowledgement of the connection termination request sent previously.
  Listen  - The local endpoint of the TCP connection is listening for a connection request from any remote endpoint.
  SynReceived   - The local endpoint of the TCP connection has sent and received a connection request and is waiting for an acknowledgment.
  SynSent - The local endpoint of the TCP connection has sent the remote endpoint a segment header with the synchronize (SYN) control bit set and is waiting for a matching connection request.
  TimeWait - The local endpoint of the TCP connection is waiting for enough time to pass to ensure that the remote endpoint received the acknowledgement of its connection termination request.
  Unknown - The TCP connection state is unknown.

  Values are based on the TcpState Enumeration:
  http://msdn.microsoft.com/en-us/library/system.net.networkinformation.tcpstate%28VS.85%29.aspx

 .EXAMPLE
  Get-NetworkStatistics

 .EXAMPLE
  Get-NetworkStatistics iexplore

 .EXAMPLE
  Get-NetworkStatistics -ProcessName md* -Protocol tcp

 .EXAMPLE
  Get-NetworkStatistics -Address 192* -State LISTENING

 .EXAMPLE
  Get-NetworkStatistics -State LISTENING -Protocol tcp

 .OUTPUTS
  System.Management.Automation.PSObject

 .NOTES
  Author: Shay Levy
  Blog : http://PowerShay.com
 #>
 }
Function Get-NetStat {
 Param (
   $PathFilter="*",
   $LocalAddress,
   $LocalPort,
   $RemoteAddress,
   $RemotePort,
   [ValidateSet('Bound','Closed','CloseWait','Closing','DeleteTCB','Established','FinWait1','FinWait2','LastAck','Listen','SynReceived','SynSent','TimeWait')]$State
  )
  $NetConnectionParams = $PSBoundParameters
  $NetConnectionParams.Remove('PathFilter') | Out-Null
  Get-NetTCPConnection @NetConnectionParams | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,AppliedSetting,
   @{name="ProcessInfo";expression={Get-Process -PID $_.OwningProcess | `
    Select-Object ID,ProcessName,Path}} | `
    Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,AppliedSetting,
     @{name="PID";expression={$_.ProcessInfo.ID}},
     @{name="ProcessName";expression={$_.ProcessInfo.ProcessName}},
     @{name="ProcessPath";expression={$_.ProcessInfo.Path}} | Where-Object {$_.ProcessPath -like $PathFilter}
}
Function Get-PortInfo {
 Param (
  $Port
 )
 if (! $Port) {Write-Host -ForegroundColor Red "Port is required" ; return}
 Try {
  Get-Process -Id (Get-NetTCPConnection -LocalPort $Port -ErrorAction Stop).OwningProcess | Select-Object Name,ID,Path,CommandLine,SessionId,StartTime
 } Catch {
  Write-Host -ForegroundColor Green "Port not in use" ; return
 }
}
Function Open-Port {
 Param (
  $Port = 80,
  $IPSource = 'any'
 )
 #Found here https://gallery.technet.microsoft.com/scriptcenter/Listen-Port-Powershell-8deb99e4
 $endpoint = new-object System.Net.IPEndPoint ([system.net.ipaddress]::$IPSource, $port)
 $listener = new-object System.Net.Sockets.TcpListener $endpoint
 $listener.server.ReceiveTimeout = 3000
 $listener.start()
 try {
  Write-Host "Listening on port $port, press CTRL+C to cancel"
  While ($true){
   if (!$listener.Pending()) {
    Start-Sleep -Seconds 1;
    continue;
   }
   $client = $listener.AcceptTcpClient()
   $client.client.RemoteEndPoint | Add-Member -NotePropertyName DateTime -NotePropertyValue (get-date) -PassThru
   $client.close()
   }
  }
 catch {
  Write-Error $_
 }
 finally{
  $listener.stop()
  Write-host "Listener Closed Safely"
 }
}
#endregion SECTION : Network
#region SECTION : Registry check

Function Get-RegAllUserProfiles {
 Param (
  $ServerToTest=$env:computername
 )
 try {
  $UserAndSid=invoke-command -ErrorAction Stop -ComputerName $ServerToTest -ScriptBlock {
   $ProfileListPath='hklm:software/microsoft/windows nt/currentversion/profilelist'
   Get-ItemProperty $ProfileListPath\* | Select-Object PSChildName,ProfileImagePath,@{Name="UserADName";Expression={$SID=$_.PSChildName;([wmi]"Win32_SID.SID='$SID'").AccountName}}
  }
 } catch {write-host -foregroundcolor "Red" $Error[0] ; return}
 return $UserAndSid
}
Function Get-RegAllUserRegKey {
 Param (
  $RegKey,
  $ServerToTest=$env:computername
 )
 if (!$RegKey) {write-host -foregroundcolor "Red" "Regkey is mandatory" ; return}
 # $RegKey must start after the HKU/ID/*, for example : 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'

 try {
  if ($ServerToTest) {
   $UserAndSid=Get-RegAllUserProfiles $ServerToTest
   $AllUserResult=invoke-command -ErrorAction Stop -ArgumentList $RegKey -ComputerName $ServerToTest -ScriptBlock {
    New-PSDrive -PSProvider Registry -Name HKU -Root HKEY_USERS | Out-Null
    $RegKey=$args[0]
    Get-ItemProperty -Path "HKU:\*\$RegKey"
   }
  } else {
   $UserAndSid=Get-RegAllUserProfiles
   New-PSDrive -PSProvider Registry -Name HKU -Root HKEY_USERS | Out-Null
   $AllUserResult=Get-ItemProperty -Path "HKU:\*\$RegKey"
  }
 } catch {
  write-host -foregroundcolor "Red" $Error[0] ; return
 }

 $AllUserResult=$AllUserResult | Select-Object -property *,
  @{Name="RegPath";Expression={$_.PSPath -replace ("Microsoft.PowerShell.Core\\Registry::HKEY_USERS","HKU:")}},
  @{Name="UserSID";Expression={[regex]::matches($_.PSParentPath,'(?<=HKEY_USERS\\).+?(?=\\Software)').value}} -ExcludeProperty PSPath,
  PSParentPath,PSChildName,PSDrive,PSProvider,PSComputerName,RunspaceId | Select-Object *,
   @{Name="UserName";Expression={$SID=$_.UserSID;($UserAndSid | Where-Object {$_.PSChildName -eq $SID}).UserADName}}

 Return $AllUserResult
}
Function Set-RegAllUserRegKey {
 Param (
  [Parameter(Mandatory=$true)]$RegKey,
  $RegName,
  $RegValue,
  $ServerToTest
 )

 # $RegKey must start after the HKU/ID/*, for example : 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'

 try {
  if ($ServerToTest) {
   $AllUserResult=invoke-command -ErrorAction Stop -ArgumentList $RegKey,$RegName,$RegValue -ComputerName $ServerToTest -ScriptBlock {
    New-PSDrive -PSProvider Registry -Name HKU -Root HKEY_USERS | Out-Null
    $RegKey=$args[0];$RegName=$args[1];$RegValue=$args[2]
    Set-ItemProperty -Path "HKU:\*\$RegKey" -Name $RegName -Value $RegValue
   }
  } else {
   $AllUserResult=invoke-command -ErrorAction Stop -ArgumentList $RegKey,$RegName,$RegValue -ScriptBlock {
    New-PSDrive -PSProvider Registry -Name HKU -Root HKEY_USERS | Out-Null
    $RegKey=$args[0];$RegName=$args[1];$RegValue=$args[2]
    Set-ItemProperty -Path "HKU:\*\$RegKey" -Name $RegName -Value $RegValue
   }
  }
 } catch {write-host -foregroundcolor "Red" $Error[0] ; return}

 Return $AllUserResult
}
Function Get-AllUserStartup {
 Param (
  $ServerToTest=$env:computername
 )
 Get-RegAllUserRegKey -RegKey 'Software\Microsoft\Windows\CurrentVersion\Run' -ServerToTest $ServerToTest
}
Function Get-AllUsersProxy {
 Param (
  $ServerToTest=$env:computername
 )
 Get-RegAllUserRegKey -RegKey 'Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ServerToTest $ServerToTest |`
  Select-Object @{Name="UserName";Expression={if ($_.UserName) {$_.UserName} else {$_.UserSID}}},* -ExcludeProperty `
   ZonesSecurityUpgrade,IE5_UA_Backup_Flag,RegPath,UserName,UserSID,LockDatabase,WarnonZoneCrossing,NoNetAutodial,EnableAutodial,MigrateProxy,CertificateRevocation,DisableCachingOfSSLPages,PrivacyAdvanced,SecureProtocols
}
Function Set-RegKey {
 Param (
  [Parameter(Mandatory=$true)]$RegKey,
  [Parameter(Mandatory=$true)]$Name,
  [Parameter(Mandatory=$true)]$Value,
  [Parameter(Mandatory=$true)]$Type
 )
 Set-ItemProperty -path $RegKey -Name $Name -value $Value -Type $Type
}
#endregion SECTION : Registry check
#region SECTION : Services, Tasks, GPO

Function Get-ServicesSpecific {
 Param (
  [Switch]$Filter,
  $ServerName
 )
 try {
  if ($ServerName) {
   $result = Get-CimInstance Win32_Service -ErrorAction Stop -ComputerName $ServerName
  } else {
   $result = Get-CimInstance Win32_Service -ErrorAction Stop
  }
  if ($Filter) {
   $result = $result | Where-Object {
    $_.PathName -notlike "$env:windir\system32\svchost.exe*" -and
    $_.PathName -notlike "$env:windir\system32\SearchIndexer.exe*" -and
    $_.PathName -notlike "$env:windir\system32\SgrmBroker.exe*" -and
    $_.PathName -notlike "$env:windir\system32\lsass.exe" -and
    $_.PathName -notlike "$env:windir\system32\sppsvc.exe" -and
    $_.PathName -notlike "$env:windir\system32\SecurityHealthService.exe" -and
    $_.PathName -notlike "$env:windir\System32\spoolsv.exe"
   }
  }
  $result = $result | Where-Object { (($_.startmode -eq 'Auto') -or ($_.state -eq 'Running')) }
 } catch {
  write-Colored -Color "Red" -ColoredText $error[0] ; return
 }
 if (! ($result)) {
  Write-Colored "darkgreen" -coloredtext "No service found"
 } else {
  $result | Sort-Object DisplayName | ForEach-Object { Format-TypeServices $_ -formattable }
 }
}
Function Get-ServicesFiltered { # Search specific service(s), can do actions on all the services (Start/Stop)
 Param (
  [Switch]$Start,
  [Switch]$Stop,
  $Services=@('')
 )

 #For VmWare : $Services=@('Vmware')
 #For SQL : $Services=@('MSSQL','SQLAgent')

 $ServicesList=Get-CimInstance Win32_Service
 $Result=$Services | ForEach-Object {
  $ServiceName=$_
  $ServicesList | Where-Object {$_.Name -like "*$ServiceName*"}
 }

 if ( ! $result) {write-Colored -Color "Red" -ColoredText "$Services Services Not Found" ; return}

 #Print Service List
 if ((! $Start) -and (! $Stop)) {
  $result | ForEach-Object {Format-TypeServices $_}
 }

 if ($Stop) {
  if ( ! (Assert-IsAdmin) ) {Write-host -ForegroundColor "red" "You must be admin to run this command" ; return}
  $result | ForEach-Object {Write-Colored -Color $defaultblue -NonColoredText "Stopping : " $_.displayname ; Stop-Service -force $_.name }
 }
 if ($Start) {
  if ( ! (Assert-IsAdmin) ) {Write-host -ForegroundColor "red" "You must be admin to run this command" ; return }
  $result | ForEach-Object { Write-Colored -Color $defaultblue -NonColoredText "Starting : " $_.displayname ; Start-Service $_.name }
 }

}
Function Get-PlannedTasks {
 Get-ScheduledTask | Where-Object state -NE 'Disabled' | Get-ScheduledTaskInfo | Where-Object NextRunTime | Sort-Object NextRunTime
}
Function Get-TasksSpecific {
 Param (
  $Server=$($env:computername),
  [switch]$csv
 )
 # Starting with windows 8.1 / Windows 2012 R2 we can use : Get-ScheduledTask
 # To remove tasks : Unregister-ScheduledTask

 # PROBLEM : Does not find tasks in subfolders

 if ($PSVERSIONTABLE.PSVersion.major -lt 3 ) {write-host -foregroundcolor "red" "$($env:computername) : Function does not work with powershell lower than 3" ; return}
 if ( $PsUICulture -ne "en-US" ) { write-host -foregroundcolor "red"  "$($env:computername) : This function does not work on non english based OS" ; return }

 $TaskQueryResult=schtasks /s $Server /query /v /fo csv | ConvertFrom-Csv | Where-Object {
       $_."Author" -notmatch "Microsoft Corporation|Microsoft|N/A" `
  -and $_."Author" -notlike "$`(@%SystemRoot%\*" `
  -and $_."HostName" -notmatch "HostName" `
  -and $_."Scheduled Task State" -notmatch "Disabled" `
  -and $_."Task To Run" -notmatch "COM handler" `
  -and $_."Schedule Type" -notmatch "On demand only" `
  } | select-object "Run As User","Author","TaskName","Last Run Time","Scheduled Task State","Task To Run","Comment","Last Result"

 if ( ! $TaskQueryResult ) {Write-colored "darkgreen" "" "No tasks using specific account and no non Microsoft tasks found" ; return}

 if ($csv) {
  $TaskQueryResult | ForEach-Object {
   $taskname=$_.TaskName
   $author=$_."Author"
   $runasuser=$_.'Run As User'
   $lastruntime=$_.'Last Run Time'
   $tasktorun=$_.'Task To Run'
   $comment=$_.Comment
   $lastresult=$_."Last Result"
   write-output "$server,$taskname,$author,$runasuser,$lastruntime,$lastresult,$tasktorun,$comment"
  }
 } else {
  $TaskQueryResult | ForEach-Object {
   Write-colored "Magenta" "" ($_.TaskName,"(Run as :",$_."Run As User",")")
   Write-Colored -Color $defaultblue -NonColoredText "Status : " $_."Scheduled Task State" -nonewline
   Write-Colored -Color $defaultblue -NonColoredText " - Last Run : " $_."Last Run Time"
   Write-Colored -Color $defaultblue -NonColoredText "CommandLine : " $_."Task To Run"
   write-blank
  }
 }
}
Function Get-TasksLogs {
  Param (
   $StartTime=(Get-Date).addDays(-1),
   $EndTime=$(Get-Date),
   [Switch]$NoFilter,
   [Switch]$ExportLog,
   $LogPath="$iClic_TempPath\TasksLogsExport_$(get-date -uformat '%Y-%m-%d').csv"
  )

  #Event To ID:
  #100 	Task Started
  #101 	Task Start Failed
  #102 	Task completed
  #103 	Action start failed
  #106 	Task registered
  #107 	Task triggered on scheduler
  #108 	Task triggered on event
  #110 	Task triggered by user
  #111 	Task terminated
  #118 	Task triggered by computer startup
  #119 	Task triggered on logon
  #129 	Created Task Process
  #135 	Launch condition not met, machine not idle
  #140 	Task registration updated
  #141 	Task registration deleted
  #142 	Task disabled
  #200 	Action started
  #201 	Action completed
  #202 	Action Failed
  #203 	Action failed to start
  #301 	Task engine properly shut down
  #310 	Task Engine started
  #311 	Task Engine failed to start
  #314 	Task Engine idle
  #317 	Task Engine started
  #318 	Task engine properly shut down
  #319 	Task Engine received message to start task
  #322 	Launch request ignored, instance already running
  #329 	Task stopping due to timeout reached
  #332 	Launch condition not met, user not logged-on
  #400 	Service started
  #402  Service is shutting down
  #411 	Service signaled time change
  #700 	Compatibility module started

  # Get-ScheduledTasksLogs -StartTime $(Get-Date "2020-04-04 22:00") -EndTime $(Get-Date "2020-04-05 21:30") -ExportLog

  # Print properties once for each type detected
  # $AllEvents | Group-Object TaskDisplayName | ForEach-Object { ($AllEvents | Where-Object TaskDisplayName -eq $_.Name)[0] } | ForEach-Object { $count=0 ; $_.TaskDisplayName ; $_.Message ; $_.Properties | ForEach-Object { write-host "$count : $($_.Value)" ; $count++ } ; Write-StarLine }

  $ErrorActionPreference='Stop'

  if ( ! (Assert-IsAdmin) ) {Write-host -ForegroundColor "red" "You must be admin to run this command" ; return}

  try {
  write-host -ForegroundColor Cyan "$(get-date -uformat '%Y-%m-%d %T') - Checking Scheduled Tasks between $StartTime and $EndTime"
  if ($NoFilter) {
   $AllEvents=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TaskScheduler/Operational';StartTime=$StartTime;EndTime=$EndTime} | `
   Where-Object {($_.Task -ne '314')}
  } else {
   $AllEvents=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TaskScheduler/Operational';StartTime=$StartTime;EndTime=$EndTime;ID=100,101,102,111,329}
  }

 } catch {
  write-Colored -Color "Red" -ColoredText $error[0] ; return
 }

  write-host -ForegroundColor Cyan "$(get-date -uformat '%Y-%m-%d %T') - Filtering results"
  $FilteredEvents=$AllEvents | Select-Object TimeCreated,RecordId,TaskDisplayName,Task,MachineName,UserId,`
   @{Label='TaskPath';Expression={
     $ActionListIgnored=@('402','311','301','318','310','317')
     $ActionListProperties1=@('319')
     if ( $ActionListProperties1 -Contains($_.Task) ) {$_.Properties[1].value}
     elseif ( $ActionListIgnored -Contains($_.Task) ) {"N/A"}
     else { $_.Properties[0].value }
    }},
   @{Label='UserName';Expression={
     $ActionListProperties0=@('301','310','317','318','319')
     $ActionListProperties1=@('100','101','102','119','140','332')
     $ActionListProperties2=@('103','110')
     if ($ActionListProperties0 -Contains($_.Task)) {$_.Properties[0].value}
     elseif ($ActionListProperties1 -Contains($_.Task)) {$_.Properties[1].value}
     elseif ($ActionListProperties2 -Contains($_.Task)) {$_.Properties[2].value}
     else {'N/A'}
    }},
   @{Label='TaskAction';Expression={
     $ActionListProperties1=@('129','200')
     $ActionListProperties2=@('201','202','203')
     if ($ActionListProperties1 -Contains($_.Task)) {$_.Properties[1].value}
     elseif ($ActionListProperties2 -Contains($_.Task)) {$_.Properties[2].value}
     else {'N/A'}
    }},message

  if ($ExportLog) {
   write-host -ForegroundColor Cyan "$(get-date -uformat '%Y-%m-%d %T') - Exporting results to : $LogPath"
   #CreateFolder If it does not exist
   $LogFolder=Split-Path -Path $LogPath -Parent
   New-Item -Type Directory -Path $LogFolder -Force
   $FilteredEvents | Export-csv $LogPath -Delimiter ";" -NoTypeInformation
  }

  write-host -ForegroundColor Cyan "$(get-date -uformat '%Y-%m-%d %T') - Finished"
  return $FilteredEvents
 }
Function Get-GPOALL {
 Param (
  $ServerToCheck=$env:COMPUTERNAME,
  $UserToCheck,
  $TempPath="$env:temp\tmp_gporeport.xml"
 )
 # New cmdlet
 # if(!$(Get-Module -List grouppolicy)) {write-host -foregroundcolor "Red" "Module GroupPolicy Unavailable" ; return} else {import-module grouppolicy}
 # Get-GPResultantSetOfPolicy -ReportType xml -path $tempPath -Computer $ServerToCheck -user $UserToCheck -ErrorAction Stop | out-Null

 # If admin check user and computer otherwise check only user
 try {
  if ( Assert-IsAdmin ) {
   if (! $UserToCheck) {
    gpresult /x $tempPath /s $ServerToCheck /SCOPE Computer /f
   } else {
    gpresult /x $tempPath /s $ServerToCheck /USER $UserToCheck /f
   }
  } else {
   if (! $UserToCheck ) {$UserToCheck = $env:USERNAME}
   gpresult /x $tempPath /s $ServerToCheck /scope User /USER $UserToCheck /f
  }
 } catch {write-Colored -Color "Red" -ColoredText $error[0] ; return}

 #Convert XML  to PS Object
 [xml]$xml = try {
  get-content $tempPath -ErrorAction Stop
 } catch {
  write-Colored -Color "Red" -ColoredText $error[0] ; return
 }

 #Computer
 $ComputerResult=$xml.DocumentElement.ComputerResults.GPO | Where-Object {
  # ($_.IsValid -eq $true) -and ($_.Enabled -eq $true) -and ($_.FilterAllowed -eq $true) -and ($_.AccessDenied -eq $False)
  ($_.IsValid -eq $true) -and ($_.Enabled -eq $true)
 } | Select-Object @{LABEL="Computer";EXPRESSION={$ServerToCheck}},
            @{LABEL="User";EXPRESSION={"N/A"}},
            @{LABEL="Type";EXPRESSION={"Computer"}},
            @{LABEL="LinkOrder";EXPRESSION={[int]$_.link.linkorder}},
            @{LABEL="Denied";EXPRESSION={$_.AccessDenied}},
            Name,
            @{LABEL="LinkLocation";EXPRESSION={$_.link.SOMPath}},SecurityFilter | Sort-Object { [int]$_.linkorder[0] }

 #User
 $UserResult=$xml.DocumentElement.UserResults.GPO | Where-Object {
  # ($_.IsValid -eq $true) -and ($_.Enabled -eq $true) -and ($_.FilterAllowed -eq $true) -and ($_.AccessDenied -eq $False)
  ($_.IsValid -eq $true) -and ($_.Enabled -eq $true)
 } | Select-Object @{LABEL="Computer";EXPRESSION={$ServerToCheck}},
            @{LABEL="User";EXPRESSION={$UserToCheck}},
            @{LABEL="Type";EXPRESSION={"User"}},
            @{LABEL="LinkOrder";EXPRESSION={[int]$_.link.linkorder}},
            @{LABEL="Denied";EXPRESSION={$_.AccessDenied}},
            Name,
            @{LABEL="LinkLocation";EXPRESSION={$_.link.SOMPath}},SecurityFilter | Sort-Object { [int]$_.linkorder[0] }

 $AllEnabled=$ComputerResult+$UserResult | Where-Object Denied -eq false
 $AllDisabled=$ComputerResult+$UserResult | Where-Object Denied -eq True
 return $($AllEnabled+$AllDisabled)
}
#endregion SECTION : Services, Tasks, GPO
#region SECTION : SQL

Function Get-SQLInfo {
 Param (
  $TITLE,
  $SQLREQUEST
 )
 if (!$SQLREQUEST) {write-Colored -Color "Red" -ColoredText "Provide SQL request";return}
 if ( ! (Assert-IsCommandAvailable sqlcmd) ) {return}
 write-starline "-"
 write-centered $TITLE
 write-starline "-"
 write-colored "DarkGreen" -ColoredText $SQLREQUEST
 write-blank
 ($SQLRESPONSE = sqlcmd -W -Q $SQLREQUEST) | Select-Object -index (2..$($SQLRESPONSE.count -3))
 write-blank
}
Function Remove-SQLUser {
 Param (
  $USER
 )
 if ( ! (Assert-IsCommandAvailable sqlcmd) ) {return}
 $SQLREQUEST="DROP LOGIN [$USER]"
 write-colored "DarkGreen" "" $SQLREQUEST
 sqlcmd -W -Q $SQLREQUEST
}
Function Enable-KerberosAccess {
 Param (
  [Parameter(Mandatory=$true)][String]$UserName,
  [Parameter(Mandatory=$true)][String]$ServerName,
  [String]$Domain=$env:USERDNSDOMAIN
 )
 $ErrorActionPreference='Stop'
 Try {
  #Generate FQDN with standard format
  $ServerFQDN=$ServerName.ToUpper()+"."+$Domain.ToLower()

  #Add Service Principal Name (SPN) to Server
  Set-ADComputer -Identity $ServerName -ServicePrincipalNames @{Add="MSSQLSvc/$ServerFQDN"}

  #Enable Trusted Delegation on User
  # Set-ADAccountControl -Identity $UserName -TrustedForDelegation $True

  #Add delegation to user for specific service
  Set-ADUser -Identity $UserName -Add @{'msDS-AllowedToDelegateTo'=@("MSSQLSvc/$ServerFQDN")}
 } Catch {
  write-Host -ForeGroundColor "Red" $error[0]
 }
}
Function Get-SQLOpenedConnections {
 Param (
  $ServerName
 )
 if ( !(Get-Command sqlcmd -ErrorAction SilentlyContinue)) {
  Write-Host -ForegroundColor "red" "sqlcmd is not in the path)"
  Return
 }
 Try {
  Invoke-Command -ComputerName $ServerName -ErrorAction Stop -ScriptBlock {(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server').InstalledInstances} | ForEach-Object {
   $Instance = $_
   $SQLCMDEXTRACT = sqlcmd -S $ServerName\$_ -W  -Q "SELECT connect_time,session_id,local_net_address,local_tcp_port,client_net_address,client_tcp_port,auth_scheme,protocol_type,net_transport FROM sys.dm_exec_connections where protocol_type <> 'Database Mirroring' and client_net_address <> '<local machine>' Order by connect_time ;" -s ";"
   $SQLCMDEXTRACT[0..($SQLCMDEXTRACT.count -3)] | ConvertFrom-Csv -Delimiter ";" | Where-Object session_id -notlike "*--*" | Select-Object `
    @{name="Server";expression={$ServerName}},@{name="Instance";expression={$Instance}},
    @{name="DateTime";expression={$_.connect_time}},@{name="SessionID";expression={$_.session_id}},
    @{name="LocalIP";expression={$_.local_net_address}},@{name="LocalPort";expression={$_.local_tcp_port}},
    @{name="RemoteIP";expression={$_.client_net_address}},@{name="RemotePort";expression={$_.client_tcp_port}},
    @{name="Authentication";expression={$_.auth_scheme}},@{name="Transport";expression={$_.net_transport}}
  }
 } Catch {
  write-Host -ForegroundColor "Red" $error[0]
 }
}
#endregion SECTION : SQL
#region SECTION : File Info

Function Get-FileInfoFull {
 Param (
  [Parameter(Mandatory=$true)]$path
 )
 if ( ! (test-path $path)) { Write-Colored -Color "red" -NonColoredText  "" "Unavailable path : $path" ; return }
 Get-ItemProperty -Path $path | Format-list -Property *
}
Function Get-FileInfo {
 Param (
  [Parameter(Mandatory=$true)]$path
 )
 if (!$path) { Write-Colored -Color "red" -NonColoredText  "" "Please provide a path" ; return }
 if ( ! (test-path $path)) { Write-Colored -Color "red" -NonColoredText  "" "Unavailable path : $path" ; return }
 (Get-ItemProperty -Path $path).versioninfo
}
#endregion SECTION : File Info
#region SECTION : SWAP Management

Function Get-SWAP {
 if ( ! (Assert-MinPSVersion 3 -CurrentFunction $($MyInvocation.MyCommand)) ) {return}
 #Works only with one swapfile defined
 $PageFileInfo=Get-CimInstance -ClassName Win32_PageFileSetting

 if (! $PageFileInfo) {
  Return "PageFile set as Auto"
 }

 $PageFileInfo | foreach-object {
  $PageFileName=$_.Name
  if (! $PageFileName) {$PageFileName="Automatic Configuration"}
  $PageFileInitSize=$_.InitialSize
  if (! $PageFileInitSize) {$PageFileInitSize="Auto"}
  $PageFileMaxSize=$_.MaximumSize
  if ( ! $PageFileMaxSize) {$PageFileMaxSize="Auto"}
  Return "$PageFileName ($PageFileInitSize/$PageFileMaxSize)"
 }

}
Function Set-SWAP {
 Param (
  [int]$MinSize,
  [int]$MaxSize,
  [switch]$Auto
 )
 if ( ! (Assert-MinPSVersion 3 -CurrentFunction $($MyInvocation.MyCommand)) ) {return}
 if ( ! (Assert-IsAdmin) ) {Write-host -ForegroundColor "red" "You must be admin to run this command"; return}

 if ($Auto) {
  $AutomaticValue=$True
  $MessageValue="Automatic Configuration"
 } else {
  $AutomaticValue=$False
  $MessageValue="Manual Configuration"
 }
 Write-host -ForegroundColor $defaultblue $MessageValue

 #Set Automatic Value
 if (Get-Command Get-CimInstance) {
  $computersys = Get-CimInstance Win32_ComputerSystem
  $computersys.AutomaticManagedPagefile = $AutomaticValue
  Set-CimInstance -CimInstance $computersys
 } else {
  $computersys = Get-WmiObject Win32_ComputerSystem -EnableAllPrivileges
  $computersys.AutomaticManagedPagefile = $AutomaticValue
  $computersys.Put() | out-null
 }

 if ( ! $Auto ) {
  if (Get-Command Get-CimInstance) {
   $physicalmemMB = [int]((Get-CimInstance -Classname Win32_ComputerSystem).TotalPhysicalMemory/1mb)
   $pagefile = Get-CimInstance -Query "Select * From Win32_PageFileSetting"
  } else {
   $physicalmemMB = [int]((Get-WmiObject -Class Win32_ComputerSystem).TotalPhysicalMemory/1mb)
   $pagefile = Get-WmiObject -Query "Select * From Win32_PageFileSetting"
  }
  if (! $MinSize ) { $MinSize=$physicalmemMB }
  if (! $MaxSize ) { $MaxSize=$physicalmemMB }

  #Common Configuration
  $pagefile.InitialSize = $MinSize
  $pagefile.MaximumSize = $MaxSize

  if (Get-Command Get-CimInstance) {
   Set-CimInstance -CimInstance $pagefile
  } else {
   $pagefile.Put() | out-null
  }
 }

 #Print Configuration
 Get-SWAP
}
#endregion SECTION : SWAP Management
#region SECTION : AD Management

Function Get-ADOUFromServer {
 Param (
  $ServerName=$env:COMPUTERNAME
 )
 $DistinguishedName=(get-adcomputer $Servername -properties DistinguishedName).DistinguishedName.split(",")
 ($DistinguishedName[1..($DistinguishedName.Length -1)] -join ",")
}
Function Get-ADOUFromUser {
 Param (
  $User=$env:USERNAME
 )
 $DistinguishedName=(get-aduser $User -properties DistinguishedName).DistinguishedName.split(",")
 ($DistinguishedName[1..($DistinguishedName.Length -1)] -join ",")
}
Function Get-ADGroupContent {
 Param (
  [Parameter(Mandatory=$true)]$ADGroup
 )
 write-centered "$ADGroup Members"
 (Get-ADGroupMember $ADGroup) | ForEach-Object {
  $Name=(Align -Variable $_.SamAccountName 10)
  write-colored -NonColoredText ($Name,"(",$_.Name,")")
 }
 Write-Blank
 write-centered "$ADGroup Member of"
 #Add check if empty
 $GroupMemberOf=(Get-ADGroup $ADGroup -Properties *).memberof
 if ( $GroupMemberOf) {($GroupMemberOf.split(',') | select-string "CN=").line.substring(3) | Sort-Object } else {write-colored -Color "Green" -Color "**This group is not member of any group**" ""}
}
Function Get-ADMembersWithMails {
 Param (
  $OU=(Get-ADDomain).DistinguishedName,
  $Filter="*"
 )
 Write-Verbose "Filtering on $Filter"
 Get-adgroup -SearchBase $OU -Filter {Name -like $Filter} | ForEach-Object {
  try { (Get-ADGroupMember -ErrorAction Stop $_.Name) | ForEach-Object {
   $mail=(get-aduser $_.SamAccountName -properties mail).mail
   $allmails=$allmails+$mail+";" }
   write-host -nonewline "$mail;"
  } catch {
   Write-Error "Nothing here"
  }
 }
 clear-host
 $allmails
 # Get-ADMembersWithMails | Out-File "$iClic_TempPath\ADUsersMails.csv"
}
Function Get-ADUserMemberOf {
 Param (
  $ADUser=$env:USERNAME
 )
 if ( ! (Test-Account $ADUser)) {
  Write-host -foregroundcolor "Red" "Account $ADUser does not exist"
 } else {
  $Groups=(Get-ADUser $ADUser -properties memberof).memberof | Sort-Object
  $Groups | ForEach-Object {
   if ( ! (Test-Group $_)) {
    Write-host -foregroundcolor "Red" "Group $_ does not exist"
   } else {
    $Group=(Get-ADGroup -properties CanonicalName $_)
    [pscustomobject]@{
     Name=$Group.SamAccountName;
     DisplayName=$Group.Name;
     GroupCategory=$Group.GroupCategory;
     GroupScope=$Group.GroupScope;
     OU=$Group.CanonicalName | ForEach-Object {(($_ -split('/'))| Select-Object -skiplast 1) -join '/'}
    }
   }
  }
 }
}
Function Get-ADServerMemberOf {
 Param (
  $ServerName=$($env:computername)
 )
 if ( ! (Assert-IsCommandAvailable "Get-ADComputer") ) { return }
 try { $GROUPLIST=(Get-ADComputer $ServerName -Properties memberof).memberof }
 catch {Write-Colored -Color "red" -NonColoredText  "" "Server $ServerName does not exist" ; return}
 if ( $GROUPLIST ) { ($GROUPLIST.split(',') | select-string "CN=").line.substring(3) | Sort-Object } else { Write-Colored -Color "red" -NonColoredText  "" "Server $ServerName is not in any group" }
}
Function Get-ADSubnetsOld {
 Param (
  [Parameter(Mandatory=$true)]$AD_site_name
 )
 if ( ! (Assert-IsCommandAvailable "Get-ADRootDSE") ) {return}
 $configNCDN = (Get-ADRootDSE).ConfigurationNamingContext
 $siteContainerDN = ("CN=Sites," + $configNCDN)
 $siteDN = "CN=" + $AD_site_name + "," + $siteContainerDN
 $siteObj = try {Get-ADObject -Identity $siteDN -properties "siteObjectBL", "description", "location"} catch {Write-Colored -Color "red" -NonColoredText  "" $error[0]}
 $(foreach ($subnetDN in $siteObj.siteObjectBL) { (Get-ADObject -Identity $subnetDN -properties "siteObject", "description", "location").Name }) | Sort-Object
}
Function Get-ADSubnets {
 Get-ADReplicationSubnet -Filter * | Select-Object @{name="SiteShortName";expression={(($_.Site -split ",")[0] -Split "CN=")[1]}},Name | Sort-Object SiteShortName
}
Function Get-ADUserLastLogon {
 Param (
  [string]$user=$env:USERNAME
 )
 $DomainControllers=Get-ADDomainController -Filter {Name -like "*"}
 $lastlogonInit=0
 $lastLogonTimestampInit=0
 foreach($DomainController in $DomainControllers){
  $ServerName=$DomainController.HostName
  $userinfo=(Get-ADUser $user -properties *)
  $lastlogon=$userinfo.lastLogon
  $lastLogonTimestamp=$userinfo.lastLogonTimestamp
  if($lastlogon -gt $lastlogonInit){ $lastlogondc=$ServerName ; $lastlogonInit=$lastlogon }
  if($lastLogonTimestamp -gt $lastLogonTimestampInit){ $lastLogonTimestamdc=$ServerName ; $lastLogonTimestampInit=$lastLogonTimestamp }
 }
 $ll = [DateTime]::FromFileTime($lastlogonInit)
 $llts = [DateTime]::FromFileTime($lastLogonTimestampInit)
 if ( ! $lastlogondc -and ! $lastLogonTimestamdc ) { Write-Host "$user : No trace of any logon"} else { Write-Host "$user : Last Logon $ll on $lastlogondc | Last Logon time stamp : $llts on $lastLogonTimestamdc" }
}
Function Get-ADUnusedComputers {
 Param (
  $DaysInactive=91
 )
 $time = (Get-Date).AddDays(-($DaysInactive))
 $UnusedComputerList=Get-ADComputer -Filter {LastLogonTimeStamp -lt $time} -Properties LastLogonTimeStamp,OperatingSystem,OperatingSystemServicePack,CanonicalName,Description `
  | sort-object LastLogonTimeStamp `
  | Group-Object OperatingSystem,OperatingSystemServicePack

 $Count=0 ; $EnabledCount=0
 $ComputerObj=@()
 $UnusedComputerList | ForEach-Object {
  if ( ! $_.Name ) { $GroupName="None" } else { $GroupName=$_.Name }
  $_.Group | ForEach-Object {
   $Count++
   if ($_.Enabled) {$EnabledCount++}
   $LastLogon=[DateTime]::FromFileTime($_.lastLogonTimestamp)
   $Name=$_.Name
   $ComputerObj+=[pscustomobject]@{Group=$GroupName;Name=$Name;LastLogon=$LastLogon;Enabled=$_.Enabled;Description=$_.Description}
   write-host -NoNewline "`r$Name"
  }
 }

 write-host "`r                              "
 Write-StarLine "-"
 write-centered "$Count server unused since $time"
 $UnusedComputerList | Sort-Object Count,Name | ForEach-Object {if (! $_.Name) {$Name="N/A"} else {$Name=$_.Name} ; write-host "($($_.Count)) $Name"}
 Write-StarLine "-"

 return $ComputerObj
}
Function Get-ADUsersMailsWithNoExchangeAccount {
 # Return All AD Account with a mail with no corresponding account in Exchange
 Get-ADUsersMails | ForEach-Object { if ( ! (Assert-IsInExchange $_.SamAccountName) ) { Format-ADUserExtract $_ } }
 # Get-ADUsersMailsWithNoExchangeAccount | Export-Csv "$iClic_TempPath\ADUsersMailsWithNoExchangeAccount.csv" -encoding "unicode" -notypeinformation
}
Function Get-ADUserLastLogonInOU {
 Param (
  $OU=$(Get-ADOUFromUser)
 )
 (Get-ADUser -SearchBase $OU -Filter { Name -like "*" } ) | ForEach-Object { Get-ADUserLastLogon $_.SamAccountName }
}
Function Get-ADUsersUPN {
 Param (
  $OU=$(Get-ADOUFromUser)
 )
 (Get-ADUser -properties Name,SamAccountName,proxyAddresses,UserPrincipalName,AccountExpirationDate,CanonicalName,EmailAddress,Description -SearchBase $OU -Filter {( ObjectClass -like "user") -and (Enabled -eq "True")} ) |
 Select-Object Name,SamAccountName,UserPrincipalName,AccountExpirationDate,CanonicalName,Description,EmailAddress,@{name="ProxyAddresses";expression={$_.proxyaddresses -replace "SMTP:","" -join ","}}
 # Get-ADUsersUPN | Export-Csv "$iClic_TempPath\AllUsers.csv" -encoding "unicode" -notypeinformation
}
Function Get-ADComputersAll {
 Param (
  $OU=$(Get-ADOUFromServer)
 )
 Get-ADComputer -SearchBase $OU -filter {Enabled -eq "True"} | Select-Object Name
}
Function Get-ADAllServerInSameOU {
 Param (
  $ServerName=$env:COMPUTERNAME
 )
 Get-ADComputer -SearchBase ( Get-ADOUFromServer $Servername ) -filter 'OperatingSystem -like "*Windows*"'
}
Function Update-ADUserUPN_Full_OU {
 Param (
  [Parameter(Mandatory=$true)]$OldUPNSuffix,
  [Parameter(Mandatory=$true)]$NewUPNSuffix,
  $Filter="*"
 )
 $ADFilter = $Filter
 Get-ADUser -Filter { Name -like $ADFilter } -properties UserPrincipalName,Created,Modified | Select-Object Name,SamAccountName,UserPrincipalName,Created,Modified |
 Where-Object {$_.UserPrincipalName -like "*@$OldUPNSuffix"} | ForEach-Object {
  $OldUPN=$_.UserPrincipalName
  $OldSamAccount=($OldUPN -split("@"))[0]
  $NewUPN="$OldSamAccount`@$NewUPNSuffix"
  #Could use one liner but notepad ++ does not understand the syntax : "$(($OldUPN -split("@"))[0])`@$NewUPNSuffix"

  write-host "UPN Before : $OldUPN | After: $NewUPN"
  write-host "Set-ADUser $($_.SamAccountName) -UserPrincipalName $NewUPN"

  if ( $(read-host "Continue with the action (Y/N)") -eq "N" ) {write-host "Skipped" ; return}

  try {
   Set-ADUser $($_.SamAccountName) -UserPrincipalName $NewUPN
   write-host "Done"
  } catch {
   write-host -foregroundcolor "red" $error[0]
  }
 }
 write-host "Finished updating"
}
Function Update-ADUserUPN {
 Param (
  [Parameter(Mandatory=$true)]$SamAccountName,
  [Parameter(Mandatory=$true)]$NewUPNSuffix
 )
 $UserInfo = Get-Aduser -Identity $SamAccountName
 $OldUPN = $UserInfo.UserPrincipalName
 $UPNPrefix = ($OldUPN -split("@"))[0]
 $NewUPN = $UPNPrefix + "@" + $NewUPNSuffix

 if ($OldUPN -eq $NewUPN) {
  Write-Host -ForegroundColor Cyan "Nothing to do, UPN is already set $NewUPN"
 } else {
  write-host "UPN Before : $OldUPN | After: $NewUPN"
  write-host "Set-ADUser $SamAccountName -UserPrincipalName $NewUPN"
  Set-ADUser $SamAccountName -UserPrincipalName $NewUPN
 }
}
Function Update-ADUserSamAccountName {
 Param (
  [Parameter(Mandatory=$true)]$OldSamAccountName,
  [Parameter(Mandatory=$true)]$NewSamAccountName
 )
 Set-ADUser $OldSamAccountName -Replace @{samaccountname=$NewSamAccountName}
}
Function Get-ADSecurityDomain {
 Param (
  $ADLocation="AD:$((Get-ADDomain).DistinguishedName)",
  $UserFilter
 )
 # $UserFilter="$Env:USERNAME"
 # Get-ADSecurityDomain | Where-Object {! $_.IsInherited}
 Import-Module ActiveDirectory
 $schemaIDGUID=Get-SchemaGUIDDefinition
 if ($UserFilter) {
  (get-acl $ADLocation).access | Where-Object { $_.IdentityReference -eq $UserFilter } | Select-Object IdentityReference,IsInherited,AccessControlType,ActiveDirectoryRights,
   @{name='objectTypeName';expression={if ($_.objectType.ToString() -eq '00000000-0000-0000-0000-000000000000') {'-'} Else {$schemaIDGUID.Item($_.objectType)}}}
 } else {
  (get-acl $ADLocation).access | Select-Object IdentityReference,IsInherited,AccessControlType,ActiveDirectoryRights,
   @{name='objectTypeName';expression={if ($_.objectType.ToString() -eq '00000000-0000-0000-0000-000000000000') {'-'} Else {$schemaIDGUID.Item($_.objectType)}}}
 }
}
Function Get-ADSecurityGroup {
 Param (
  [Parameter(Mandatory=$true)]$Group
 )
 # Use Get-ADSecurityDomain instead
 #check self access only
 Import-Module ActiveDirectory
 $schemaIDGUID=Get-SchemaGUIDDefinition
 try {
  (Get-acl $("AD:"+((get-adgroup $Group).DistinguishedName))).Access | Where-Object {! $_.IsInherited} | Select-Object IdentityReference,
   @{name="ADRights";expression={
    if ($_.ActiveDirectoryRights -eq 'ExtendedRight') { $schemaIDGUID.Item($_.ObjectType) }
    else {$_.ActiveDirectoryRights}
   }},ObjectType,
   @{name="Type";expression={$_.AccessControlType}}
 } catch {Write-Colored -Color "red" -NonColoredText  "Error during check ($($error[0]))"}
}
Function Get-ADSecurityUser {
 Param (
  [Parameter(Mandatory=$true)]$User
 )
 # Use Get-ADSecurityDomain instead
 #check self access only
 #On specific OU
  # Get-Acl -Path "AD:\DC=contoso,DC=com" |  Select-Object -ExpandProperty Access | Where-Object {! $_.IsInherited} | Where-Object {$_.IdentityReference -eq "CONTOSO\UserSamAccountName"}
 Import-Module ActiveDirectory
 try {
  (get-acl $("AD:"+((get-aduser $User).DistinguishedName))).Access | Where-Object {! $_.IsInherited} | Select-Object IdentityReference,ActiveDirectoryRights,AccessControlType,ObjectType
 } catch {Write-Colored -Color "red" -NonColoredText  "Error during check ($($error[0]))"}
}
Function Get-ADComputerInVLAN {
 Param (
  [Parameter(Mandatory=$true)]$VLAN # Format example "192.168.1.*"
 )
 $ObjUserList=@()
 Get-ADComputer -Filter * -Properties ipv4Address | Where-Object {$_.ipv4Address -like $VLAN} | ForEach-Object {
  Progress "Checking : " $_.Name
  $obj = New-Object PSObject
  $obj | Add-Member NoteProperty Name $_.Name
  if ($_.ipv4Address) {$ip=$_.ipv4Address} else {$ip="-"}
  $obj | Add-Member NoteProperty IP $ip
  $ObjUserList += $obj
 }
 $ObjUserList | Sort-Object {[version]$_.IP}
}
Function Get-ADSendAsPermission {
 Param (
  $DisplayName
 )
 # Does not work with Connect-Exchange. This will always work but is really slow

 $ErrorActionPreference=Stop

 #When using Exchange Module
 if ( ! (Assert-IsCommandAvailable Get-RecipientPermission -NoError) ) {
  $Result=Get-ADPermission -identity $DisplayName | Where-Object {($_.ExtendedRights -like "*Send-As*") -and ($_.IsInherited -eq $false)}
  if ($Result) {return $Result.User} else {return "-"}
 }

 #When using O365
 $PermissionList=Get-RecipientPermission $DisplayName -AccessRights SendAs
 $Permissions=@()
 $PermissionList | ForEach-Object {
  if ($_.Trustee -eq "NT AUTHORITY\SELF") {$Permissions+="SELF"}
  else {
   $Trustee=$_.Trustee
   if ($Trustee.contains("/")) {
    #With Exchange command we get the canonical name
    $name=($Trustee -split "/")[-1]
    $Perm=Get-ADObject -Filter "Name -eq '$Name'"
   } elseif ($Trustee.contains("@")) {
    #with Office 365 we get the UPN
    $name=(get-aduser -filter {UserPrincipalName -eq $Trustee}).Name
    $Perm=Get-ADObject -Filter "Name -eq '$Name'"
   } else {
    $name=(get-aduser -filter {Name -eq '$Trustee'}).Name
   }
   if (! $Perm) {return}

   $Perm | ForEach-Object {
    if ($_.ObjectClass -eq 'Group') {
     $Permissions+=((Get-ADGroupMember $_.Name -Recursive).Name)
    } else {$Permissions+=$_.Name}
   }
  }
 }
 $Permissions | ForEach-Object {
  $User=$_
  #Remove blank values
  if (! $User) {return}
  if ($User -eq "SELF") {write-output "$user"} else {
   try {
    $useradinfo=get-aduser -filter {DisplayName -eq $User}
    if ($useradinfo.Enabled) {$UPN=$useradinfo.UserPrincipalName}
   } catch {$UPN=""}
   if (! $UPN) {write-output "$user"} else { write-output $UPN }}
 } | Sort-Object -uniq
}
Function Get-ADSendAsAndFullControlPermission {
 Param (
  [Parameter(Mandatory=$true)]$AccountName
 )
 # Work only with Exchange Module
 # Should Use Get-RecipientPermission instead
 Import-Module ActiveDirectory
 $SendAs=@()
 $FullControl=@()
 Get-ADPermission $AccountName | Where-Object {
  (! $_.IsInherited) -and ($_.User -inotlike "S-1-5-32-548") -and ($_.User -inotlike "NT AUTHORITY\SYSTEM") -and (($_.ExtendedRights -like "*Send-As*") -or ($_.AccessRights -eq "GenericAll"))
 } | Select-Object user,extendedrights,accessrights | ForEach-Object {
   if ($_.extendedrights -like "*Send-As*") {$SendAs=$SendAs+$_.User}
   elseif ($_.AccessRights -eq "GenericAll") {$FullControl=$FullControl+$_.User}
  }
 $SendAs=$SendAs -join ","
 if ($FullControl) {$FullControl=",FULLCONTROL : $($FullControl -join ",")"}
 return "$SendAs$FullControl"
}
Function Get-ADUpnFromMail {
 Param (
  $MailList=@()
 )
 ($MailList | ForEach-Object {$name=$_ ; get-aduser -filter {Mail -eq $name}}).UserPrincipalName
}
Function Get-ADVersion {
 Get-ADObject (Get-ADRootDSE).schemaNamingContext -Property objectVersion
}
Function Update-AccountPassword {
 Param (
  [Parameter(Mandatory=$true)]$OU,
  $Date = (Get-Date).AddDays(-120),
  $OutFile="UserList_$(get-date -uformat '%Y-%m-%d').csv"
 )
 Write-Verbose "Filtering on PasswordLastSet older than $Date"
 # Usage example : Update-AccountPassword -OU @("OU=ouName1,DC=dcname,DC=com","OU=ouName2,DC=dcname,DC=com")
 $OU | ForEach-Object {
  write-host
  write-Colored -color 'Cyan' -ColoredText $_
  $UserList=Get-ADUser -Filter {PasswordLastSet -LT $Date} -Properties PasswordLastSet -SearchBase $_ -SearchScope OneLevel
  $UserListAll=Get-ADUser -Filter * -Properties PasswordLastSet -SearchBase $_ -SearchScope OneLevel
  write-Colored -color 'Magenta' -ColoredText "Current passwords to update $($UserList.count)/$($UserListAll.count)"
  $UserList | ForEach-Object {
   Progress "Forcing password update for user : " $_.SamAccountName
   $t_lastset=try {get-date -ErrorAction Stop -uformat '%Y-%m-%d-%T' $_.PasswordLastSet} catch {"Not Found"}
   write-output "$(get-date -uformat '%Y-%m-%d-%T')`t$($_.SamAccountName)`t$t_lastset`t$($_.Name)" | out-file -append $OutFile
   Set-aduser $_.SamAccountName -ChangePasswordAtLogon $true -PasswordNeverExpires $false
  }
 }
}
Function Get-ADCertificateStatus {
param(
 $ComputerList=$(Get-ADOUFromServer),
 $CommonName,
 $CALocation=(Get-CaLocationString),
 [ValidateSet("Machine","CodeSigning","EFS","WebServer","DomainController","User","CrossCA","AOVPNUserAuthentication")]$CertType='machine'
 )
 Try {

  $CertList=Get-IssuedCertificate -CAlocation $CALocation

  if ($CertType -eq 'AOVPNUserAuthentication') {
   $CertOID=Get-CertificateTemplateOID $CertType
   $CertListFiltered=$CertList | Where-Object {$_.'Certificate Template' -eq $CertOID}
  } else {
   $CertListFiltered=$CertList | Where-Object {$_.'Certificate Template' -eq $CertType}
  }

  if ($CertType -eq 'machine') {
   $FullComputerList=Get-AdComputer -SearchBase $ComputerList -Filter {Enabled -eq "True"} -Properties LastLogonDate,Description,DNSHostName,created,OperatingSystem,LastLogonDate,CanonicalName
   if ($CommonName) {
    $FullComputerList=$FullComputerList | Where-Object { $_.Name -like "*$CommonName*"}
   }
   $FullComputerList | Select-Object `
    Name,SamAccountName,DNSHostName,Description,Created,LastLogonDate,OperatingSystem,@{name="OU";expression={$_.CanonicalName -replace '/[^/]+$'}} | Select-Object *,`
     @{name="Cert";expression={$tmp=$_.DNSHostName;($CertListFiltered | Where-Object {$_.'Issued Common Name' -eq $tmp})[-1]}} | Select-Object -exclude cert *,`
      @{name="CertCN";expression={if (! $_.Cert) {'NotFound'} else {$_.Cert.'Issued Request ID'}}},`
      @{name="CertMSG";expression={if ($_.Cert) {$_.Cert.'Request Disposition Message'}}},`
      @{name="CertCreateDate";expression={if ($_.Cert) {$_.Cert.'Certificate Effective Date'}}},`
      @{name="CertExpirationDate";expression={if ($_.Cert) {$_.Cert.'Certificate Expiration Date'}}}
  } else {
   if ($CommonName) {
    $CertListFiltered=$CertListFiltered | Where-Object {$_.'Issued Common Name' -like "*$CommonName*"}
   }
   $CertListFiltered | Select-Object 'Certificate Template','Issued Common Name','Requester Name','Issued Request ID','Certificate Effective Date',`
    'Certificate Expiration Date',@{name="Message";expression={$_.'Request Disposition Message' -replace "`t","" -replace "`n",""}}`
    | Sort-Object 'Issued Request ID'
   }
 } Catch {
   write-host -ForegroundColor "Red" $Error[0]
 }
}
Function AreComputersInOUInGroup {
 Param (
  $OU=$(Get-ADOUFromServer),
  [Parameter(Mandatory=$true)]$GROUP,
  [switch]$ExportFile
 )
 $G_List=@()
 get-adcomputer -SearchBase $OU -filter * -Properties CanonicalName | Sort-Object Name | ForEach-Object {
  $G_List+=[pscustomobject]@{
   Name=$_.Name
   SamAccountName=$_.SamAccountName
   IsInGroup=$(Assert-IsComputerInGroup $_.SamAccountName $GROUP)
   OU=$(($_.CanonicalName -split('/')| Select-Object -skiplast 1) -join '/')}
 }
 if ($ExportFile) {
  $G_List | Export-Csv -Path "$GROUP.csv" -NoClobber -Encoding UTF8 -Delimiter ";" -NoTypeInformation
 }
 return $G_List
}
Function AreUsersInOUInGroup {
 Param (
  $OU=$(Get-ADOUFromUser),
  [Parameter(Mandatory=$true)]$GROUP,
  [switch]$ExportFile)
 $G_List=@()
 get-aduser -SearchBase $OU -filter * -Properties CanonicalName | Sort-Object Name | ForEach-Object {
  $G_List+=[pscustomobject]@{
   Name=$_.Name
   SamAccountName=$_.SamAccountName
   IsInGroup=$(Assert-IsUserInGroup $_.SamAccountName $GROUP)
   OU=$(($_.CanonicalName -split('/')| Select-Object -skiplast 1) -join '/')}
 }
 if ($ExportFile) {
  $G_List | Export-Csv -Path "$GROUP.csv" -NoClobber -Encoding UTF8 -Delimiter ";" -NoTypeInformation
 }
 return $G_List
}
Function Get-ADUserFromName {
 Param (
  $DisplayName
 )
 Write-Verbose "Filtering on $DisplayName"
 Get-ADUser -Filter {Name -eq $DisplayName}
}
#endregion SECTION : AD Management
#region SECTION : SCCM Management

Function Set-BusinessCategory {
 Param (
  [Parameter(Mandatory=$true)]$BC #BusinessCategory
 )
 if ( ! (Assert-IsCommandAvailable "Get-ADComputer" -NoError) ) { return "N/A" }
 $ServerPath=(Get-ADComputer $($env:computername)).DistinguishedName
 Set-ItemProperty "AD:\$ServerPath" -Name "BusinessCategory" -Value $BC
}
Function Get-BusinessCategory {
 if ( ! (Assert-IsCommandAvailable "Get-ADComputer" -NoError) ) { return "N/A" }
 $ServerName=$($env:computername)
 try {
  $ServerPath=(Get-ADComputer $ServerName).DistinguishedName
 } catch {return "Error checking value"}
 $ServerBusinessCategory=(Get-ItemProperty "AD:\$ServerPath" -Name "BusinessCategory").BusinessCategory
 if (! $ServerBusinessCategory) {$ServerBusinessCategory="N/A"}
 return $ServerBusinessCategory
}
#endregion SECTION : SCCM Management
#region SECTION : MS GUID Conversion scripts

Function Get-SchemaGUIDDefinition {
 #Set global to use in other scripts
 # $global:schemaIDGUID = @{}
 $schemaIDGUID = @{}
 $ErrorActionPreference = 'SilentlyContinue'
 Get-ADObject -erroraction 'SilentlyContinue' -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter '(schemaIDGUID=*)' -Properties name, schemaIDGUID | ForEach-Object {$schemaIDGUID.add([System.GUID]$_.schemaIDGUID,$_.name)}
 Get-ADObject -SearchBase "CN=Extended-Rights,$((Get-ADRootDSE).configurationNamingContext)" -LDAPFilter '(objectClass=controlAccessRight)' -Properties name, rightsGUID | ForEach-Object {$schemaIDGUID.add([System.GUID]$_.rightsGUID,$_.name)}
 $ErrorActionPreference = 'Continue'
 return $schemaIDGUID
}
Function Get-ValueFromGUID {
 Param (
  [Parameter(Mandatory=$true)]$Guid
 )
 $GuidList=Get-SchemaGUIDDefinition
 $GuidResult=$GuidList.GetEnumerator() | Where-Object { ($_.Name | Where-Object {$_ -eq $Guid} ) }
 if ($GuidResult.Value) { $returnvalue=$GuidResult.Value } else {$returnvalue="GUID Not Found"}
 return $returnvalue
}
#endregion SECTION : MS GUID Conversion scripts
#region SECTION : MS-DS-ConsistencyGUID Management

Function Get-ADUserGUID {
 Param (
  $user=$env:ComputerName
 )
 Try {
 ([GUID]((Get-ADUser $user -property mS-DS-ConsistencyGuid)."mS-DS-ConsistencyGuid")).GUID
 } Catch {
  write-host -ForegroundColor 'Red' "User $User does not have an mS-DS-ConsistencyGuid"
 }
}
Function Get-ADComputerGUID {
 Param (
  $Computer=$env:ComputerName
 )
 Try {
 ([GUID]((Get-ADComputer $Computer -property mS-DS-ConsistencyGuid)."mS-DS-ConsistencyGuid")).GUID
 } Catch {
  write-host -ForegroundColor 'Red' "Computer $Computer does not have a mS-DS-ConsistencyGuid"
 }
}
Function Set-ADComputerObjectIDAsMSDSConsistencyGUID { # Set the Object ID as the ms-ds-consistencyGUID
 Param (
  [Parameter(Mandatory=$true)]$Computer
 )
 $ComputerGUID = (Get-ADComputer -Identity $Computer).ObjectGUID
 Set-ADComputer -Identity $Computer -Replace @{'mS-DS-ConsistencyGuid'=$ComputerGUID}
}
Function Set-ADUserObjectIDAsMSDSConsistencyGUID { # Set the Object ID as the ms-ds-consistencyGUID
 Param (
  [Parameter(Mandatory=$true)]$User
 )
 $UserGUID = (Get-ADUser -Identity $User).ObjectGUID
 Set-ADUser -Identity $User -Replace @{'mS-DS-ConsistencyGuid'=$UserGUID}
}
Function Set-ADGroupObjectIDAsMSDSConsistencyGUID { # Set the Object ID as the ms-ds-consistencyGUID
 Param (
  [Parameter(Mandatory=$true)]$Group
 )
 $GroupGUID = (Get-ADGroup -Identity $Group).ObjectGUID
 Set-ADGroup -Identity $Group -Replace @{'mS-DS-ConsistencyGuid'=$GroupGUID}
}
#endregion SECTION : MS-DS-ConsistencyGUID Management
#region SECTION : Bitlocker

Function Get-BitlockerRemote {
 Param (
  $ServerName=$env:COMPUTERNAME
 )
 Invoke-Command -ComputerName $ServerName -ScriptBlock {(Get-BitLockerVolume).KeyProtector | Where-Object KeyProtectorType -eq RecoveryPassword} | Select-Object KeyProtectorId,RecoveryPassword
}
Function Get-BitLockerKeyInAD {
 Param (
  $ServerName=$env:COMPUTERNAME
 )
 Try {
  Get-ADObject -Filter {objectclass -eq 'msFVE-RecoveryInformation'} -SearchBase (Get-ADComputer $ServerName).DistinguishedName -Properties CanonicalName,msFVE-RecoveryPassword,Created `
   | Select-Object @{Name="Name";Expression={$ServerName}},@{Name="ID";Expression={$_.CanonicalName -replace '.*{', '' -replace "}",""}},msFVE-RecoveryPassword,Created
 } Catch {
  write-host -foregroundcolor "red" $Error[0]
 }
}
Function Set-BitlockerKeyInAD {
 $NumericalID=((get-BitLockerVolume).KeyProtector | Where-Object {$_.KeyProtectorType -eq "RecoveryPassword"}).KeyProtectorId
 if (! $NumericalID) {
  write-host -foregroundcolor "red" "No Key Found - Check Encryption Status"
  Return
 }
 manage-bde -protectors -adbackup c: -id $NumericalID
}
Function Get-BitlockerKeyFromID {
 Param (
  $ID
 )
 if (!$ID) {write-host -foregroundcolor "Red" "ID is mandatory" ; Return}
 Get-ADObject -Filter {objectclass -eq 'msFVE-RecoveryInformation'} -SearchBase $((Get-ADDomain).DistinguishedName) `
  -Properties CanonicalName, msFVE-RecoveryPassword, Created `
   | Select-Object @{Name="Name";Expression={($_.CanonicalName -split "/")[-2]}},`
            @{Name="ID";Expression={$_.CanonicalName -replace '.*{', '' -replace "}",""}},`
            msFVE-RecoveryPassword,Created `
   | Where-Object {$_.ID -like "*$ID*"}
}
#endregion SECTION : Bitlocker
#region SECTION : Exchange/O365 - Old Not Updated
Function Connect-Exchange () {
 [Parameter(Mandatory=$true)]$ExchangeServerName,
 $SessionName = "Exchange-Local"
 try {
  $URL = "http://$ExchangeServerName/PowerShell/"
  $SessionNumber = New-PSSession -ConfigurationName Microsoft.Exchange -ConnectionUri $URL -Authentication Kerberos -AllowRedirection -Name $SessionName -ErrorAction Stop
  Import-PSSession $SessionNumber -AllowClobber -DisableNameChecking | Out-Null
  Title -PostMsg " | Exchange Connected"
 } catch {
  write-host -foregroundcolor "Red" $Error[0]
 }
}
Function Disconnect-Exchange () {
 #Disconnect all Exchange Local PS Sessions
 Get-PSSession -ErrorAction Ignore -Name "Exchange-Local" | Remove-PSSession

 $ModuleSource=get-command -ErrorAction Ignore get-mailbox
 if ($ModuleSource) { Remove-Module -ErrorAction Ignore -Name $($ModuleSource.Source) }
 Title
}
Function Get-ExchangeVersion {
 if ( ! (Assert-IsCommandAvailable EXSetup) ) {return}
 $ExchangeFileVersion=Get-Command EXSetup | Where-Object {$_.FileVersionInfo}
 $ExchangeFileVersion | Where-Object {
 Write-Colored -Color $defaultblue -NonColoredText "" $($_.ProductName,$_.Comments,"(",$_.ProductVersion,")")
 }
}
Function Get-ExchangeMailboxSize {
 Param (
  [Parameter(Mandatory=$true)]$DisplayName,
  [switch]$NoError
 )
 # if ( ! (LoadExchangeModule) ) {return}
 if ( ! (Assert-IsCommandAvailable Get-MailboxStatistics) ) {return}
 try {
  $MailboxStats=Get-MailboxStatistics -ErrorAction stop $DisplayName | Select-Object DisplayName,TotalItemSize,ItemCount,ServerName
  $mailboxinfo = New-Object PSObject
  $mailboxinfo | Add-Member NoteProperty Size $(($MailboxStats.TotalItemSize -replace (",","") -replace (" bytes","")).Split('()')[1])
  $mailboxinfo | Add-Member NoteProperty Count $MailboxStats.ItemCount
  $mailboxinfo | Add-Member NoteProperty ServerName $MailboxStats.ServerName
  return $mailboxinfo
 } catch {
  if ($NoError) {return}
  Write-Colored -Color "red" -NonColoredText  "" "Error with account $DisplayName ($($error[0]))"
 }
}
Function Get-MailboxPermissionFiltered {
 Param (
  [Parameter(Mandatory=$true)]$Mailbox,
  [Parameter(Mandatory=$true)]$PermissionType
 )
# Works for SharedMailbox also
 $ErrorActionPreference="Stop"

 #Check Command Availability
 if ( ! (Assert-IsCommandAvailable Get-Mailbox) ) {return}

 #Check mandatory params
 if (! $Mailbox) {write-Colored -Color "Red" -ColoredText "A Mailbox Name is mandatory";return}

 #Get Mailbox SendAs permission
 try { $MailboxPermissionSendAs = Get-RecipientPermission $Mailbox -ErrorAction "Stop" } catch {if ($verbose) {write-Colored -Color "Red" -ColoredText $error[0]}}
 # Ignore Deny and Self
 if ($MailboxPermissionSendAs) {
  $MailboxPermissionSendAs = $MailboxPermissionSendAs | Where-Object {! (( $_.IsInherited ) -or ( $_.Deny ) -or ($_.Trustee -like "*nt authority\self*"))}
 }

 #Get Mailbox Full Access permission
 try { $MailboxPermissionFullAccess = Get-MailboxPermission $Mailbox -ErrorAction "Stop" } catch {if ($verbose) {write-Colored -Color "Red" -ColoredText $error[0]}}
 # Ignore Deny and Self
 if ($MailboxPermissionFullAccess) {
  $MailboxPermissionFullAccess = $MailboxPermissionFullAccess | Where-Object {! (( $_.IsInherited ) -or ( $_.Deny ) -or ($_.User -like "*nt authority\self*"))}
 }

 If ((! $PermissionType) -or ($PermissionType -eq "SendAs") ) {
 $MailboxPermissionSendAs | Select-Object @{name="MailBox";expression={$_.Identity}},
  @{name="ID";expression={$_.Trustee}},
  @{name="Rights";expression={"SendAs"}},
  @{name="DetailObject";expression={Get-Mailbox $_.Trustee -ErrorAction SilentlyContinue |`
   Select-Object UserPrincipalName,Identity,CustomAttribute2,DisplayName,WindowsEmailAddress}} |`
   Select-Object Mailbox,ID,Rights,
    @{name="DisplayName";expression={$($_.DetailObject.DisplayName)}},
    @{name="Mail";expression={$($_.DetailObject.WindowsEmailAddress)}},
    @{name="OrganisationID";expression={$($_.DetailObject.CustomAttribute2)}}
 }
 If ((! $PermissionType) -or ($PermissionType -eq "FullAccess") ) {
 $MailboxPermissionFullAccess | Select-Object @{name="MailBox";expression={$_.Identity}},
  @{name="ID";expression={$_.User}},
  @{name="Rights";expression={"FullAccess"}},
  @{name="DetailObject";expression={Get-Mailbox $_.User -ErrorAction SilentlyContinue |`
   Select-Object UserPrincipalName,Identity,CustomAttribute2,DisplayName,WindowsEmailAddress}} |`
   Select-Object Mailbox,ID,Rights,
    @{name="DisplayName";expression={$($_.DetailObject.DisplayName)}},
    @{name="Mail";expression={$($_.DetailObject.WindowsEmailAddress)}},
    @{name="OrganisationID";expression={$($_.DetailObject.CustomAttribute2)}}
 }
}
Function Get-MemberFilter {
 Param (
  $Members,
  $Type
 )
 ($Members | Where-Object {$_.RecipientType -eq $Type}).name -join ","
}
Function Get-O365MemberOf {
 Param (
  [Parameter(Mandatory=$true)]$Mail
 )
 $UserDN=Get-User $mail | Select-Object -ExpandProperty DistinguishedName
(Get-Recipient -Filter "Members -eq '$UserDN'" ) | Select-Object Alias,DisplayName,PrimarySmtpAddress,RecipientType | Sort-Object DisplayName
}
Function Get-ExchangeUserDetails { # Uses Exchange Module - Does 1000 elements at the time (and loop is about every 2 to 5 seconds)
 Param (
  $PropertyList = @("Name","DisplayName","WindowsLiveID","ExternalDirectoryObjectId","IsDirSynced","CustomAttribute10","RecipientType","RecipientTypeDetails"),
  $RecipientTypeToCheck = @("MailUser","UserMailbox"),
  $RecipientTypeDetailsToCheck = @("MailUser","DiscoveryMailbox","EquipmentMailbox","RoomMailbox","SchedulingMailbox","SharedMailbox","TeamMailbox","UserMailbox"),
  $ExportFileName = "$iClic_TempPath\Global_ExchangeUserDetails_$([DateTime]::Now.ToString("yyyyMMdd")).csv",
  [Switch]$UsingToken,
  [Switch]$FileExport
 )
 if (! $UsingToken) {
  if (!((Get-ConnectionInformation).State -eq "Connected")) { Connect-ExchangeOnline }
 }
  $Result = Get-Recipient -Properties $PropertyList -RecipientType $RecipientTypeToCheck -RecipientTypeDetails $RecipientTypeDetailsToCheck -ResultSize unlimited | Select-Object $PropertyList
 if (-not $FileExport) {
  $Result
 } else {
  $Result | Export-Csv -Path $ExportFileName
  return $ExportFileName
 }
}
Function Assert-O365DistributionList {
 Param (
  $DLMail,
  [switch]$NoError
 )
 # if ( ! (Assert-IsCommandAvailable Get-MsolGroup) ) {return}
 if ( ! (Assert-IsCommandAvailable Get-DistributionGroup) ) {return}
 $result=$false
 try {
  # $result=Get-MsolGroup -erroraction stop -SearchString $DLMail
  $result=Get-DistributionGroup -erroraction stop $DLMail
 } catch {
  if (! $NoError) {Write-Colored -Color "red" -NonColoredText  "" "Error while searching for $DLMail ($($error[0]))"}
 }
 if ($result) {$result="$($result.GroupType) | $($result.DisplayName) | $($result.PrimarySmtpAddress)"} else {$result=$false}
 return $result
}
Function Assert-O365User {
 Param (
  [Parameter(Mandatory=$true)]$ANumber,
  [switch]$CheckInAD,
  [switch]$ShowMessage
 )
 if ( ! (Assert-IsCommandAvailable get-mailbox) ) {return}

 #Check In AD Allows to get UPN from AD
 # work with mail if UPN contains the good value
 # Usage : Assert-O365User toto@microsoft.com -CheckInAD -ShowMessage

 $result=$false

 if ($CheckInAD) {
  $UserPrincipalName=(get-aduser -filter {mail -eq $ANumber}).UserPrincipalName
  if (! $UserPrincipalName) {
   if ($ShowMessage) {write-host "$ANumber | $False | Non existing in AD"}
   return $false
  }
 }

 if ($UserPrincipalName) { $SearchValue=$UserPrincipalName} else {$SearchValue=$ANumber}

 try {
  $result=get-mailbox $SearchValue  -erroraction stop
 } catch {
  if ($ShowMessage) {Write-Colored -Color "red" -NonColoredText  "" "Error while searching Office 365 for $SearchValue ($($error[0]))"}
 }
 if ($result) {
  if ($ShowMessage) {
   write-host "$SearchValue | $($result.IsMailboxEnabled) | $($result.DisplayName) | $($result.ID) | $($result.WindowsLiveID) | $($result.PrimarySmtpAddress) | $($result.WhenMailboxCreated) | $($result.WhenMailboxCreated)"
  }
  return $($result.IsMailboxEnabled)
 } else {
  if ($ShowMessage) {write-host "$SearchValue | $False | Non Existing in Office 365 | "}
  return $false
 }
}
Function Assert-O365Account {
 Param (
  $LoginName
 )
 #Check Account info :
 try {
  $accountinfo=get-aduser $loginname -properties UserPrincipalName,mail,proxyAddresses,targetAddress,legacyExchangeDN
 } catch {Write-Colored -Color "red" -NonColoredText  "$(get-date -uformat '%Y-%m-%d-%T') | Fatal Error | $loginname | " "Error during account check ($($error[0]))" $logfile ; return}

 Write-StarLine "-"
 #Backup Info
 write-colored "blue" "$(get-date -uformat '%Y-%m-%d-%T') | Normal | $loginname | Account check" "" $logfile
 write-colored "blue" "target address : " "$($accountinfo.targetAddress)" $logfile
 write-colored "blue" "LegacyExchangeDN address : " "$($accountinfo.legacyExchangeDN)" $logfile
 write-colored "blue" "Proxy Addresses : " "$($accountinfo.proxyAddresses) " $logfile
 Write-StarLine "-"

 return $accountinfo
}
Function New-PSTBackup {
 Param (
  $userlist=@(""),
  $Path=""
 )
 $userlist | ForEach-Object {
  $user=$_
  $BackupPath="$path$user.pst"
  try {
   if (test-path $BackupPath) {write-colored "Blue" "$(get-date -uformat '%Y-%m-%d-%T') | Warning | $User | " "Backup already exists : $BackupPath" $logfile; return}
   New-MailboxExportRequest -ErrorAction stop -name $user -Mailbox $user -FilePath $BackupPath
  } catch {
   Write-Colored -Color "red" -NonColoredText  "$(get-date -uformat '%Y-%m-%d-%T') | Fatal Error | $User | " "Error during the backup of $user ($($error[0]))" $logfile ; return
  }
 }
}
Function SamToMail {
 Param (
  $Sam
 )
 Write-Verbose "Filtering on $Sam"
 try {
  $UserInfo=get-aduser -filter {SamAccountName -eq $Sam} -properties mail
 } catch {write-host -foregroundcolor "Red" $Error[0]}
 $UserInfo.Name
 $UserInfo.Mail
}
Function CreateMailContactFromSam {
 Param (
  $Sam
 )
 Connect-Exchange
 if ( !(Get-Command "New-MailContact" -ErrorAction SilentlyContinue)) {write-host -foregroundcolor "Red" "Could not create mail contact for `"$Sam`"" ; return}
 $Result=SamToMail $Sam
 New-MailContact -Name $Result[0] -ExternalEmailAddress $Result[1]
 Disconnect-Exchange
}
Function Remove-O365UserFromDG {
 Param (
  $Mail
 )
 while (! $Mail) {$Mail=read-host "Enter mail :"}

 # Search for UPN from mail
 $UPN=$((get-aduser -Filter {Mail -eq $Mail}).UserPrincipalName)

 # check if one and only one answer is received
 if ($UPN.count -ne 1) {write-host -foregroundcolor "red" "Error while searching for user" ; return}

 # Get Distribution List Member
 $DistributionGroupList=Get-O365MemberOf $UPN | Where-Object {$_.RecipientType -like "MailUniversalDistributionGroup"}

 # Remove user from Distribution List
 $DistributionGroupList | ForEach-Object {
  New-item -ItemType Directory $iClic_TempPath\ -Force | Out-Null
  write-host "Removing User $Mail from Distribution Group $($_.DisplayName)"
  Remove-DistributionGroupMember -Identity $_.DisplayName -Member $UPN
  write-output "Removed user $UPN from Distribution Group $($_.DisplayName)" >> "$iClic_TempPath\O365-DG-Removal.log"
 }
}
Function Get-DistributionGroupMemberRecursive {
 Param ($GroupIdentity)
	$member_list = Get-DistributionGroupMember -Identity $GroupIdentity
	foreach ($member in $member_list) {
		if ($member.RecipientType -like '*Group*') {
			Get-DistributionGroupMemberRecursive -GroupIdentity $member.ExchangeObjectId
		} else {
			$member | Select-Object Name,PrimarySmtpAddress,DisplayName,RecipientType
		}
	}
}
#endregion SECTION : Exchange/O365 - Old Not Updated
#region SECTION : Windows Update

Function Get-WindowsUpdateConfig {
 Param (
  [Switch]$DisableWUServer,
  [Switch]$EnableWUServer
 )
 $MsUpdateReg = "HKLM:SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
 # Machine
 if ($EnableWUServer) {
  Set-ItemProperty "$MsUpdateReg\AU" -Name 'UseWUServer' -Value 1
 }
 if ($DisableWUServer) {
  Set-ItemProperty "$MsUpdateReg\AU" -Name 'UseWUServer' -Value 0
 }

 $WINDOWSUPDATE = Get-ItemProperty $MsUpdateReg 2>$null
 $WINDOWSUPDATE_WU_AU = Get-ItemProperty "$MsUpdateReg\AU" 2>$null

 if ( $WINDOWSUPDATE_WU_AU.UseWUServer -eq 1 ) {
  $COLOR="darkgreen";$WINDOWSUPDATE_WU_AU_UseWUServer_Status="Yes"
 } else {
  $COLOR="red";$WINDOWSUPDATE_WU_AU_UseWUServer_Status="No"
 }
 write-host -foregroundcolor $Color "Use WU Server  :" $WINDOWSUPDATE_WU_AU_UseWUServer_Status
 write-host "WUServer       : $($WINDOWSUPDATE.WUServer)"
 write-host "WUStatusServer : $($WINDOWSUPDATE.WUStatusServer)"
 write-host "Target Group   :" $WINDOWSUPDATE.TargetGroup
 # User
 $WINDOWSUPDATE=Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\WindowsUpdate" 2>$null
 if ( $WINDOWSUPDATE.DisableWindowsUpdateAccess ) {
  $Color="red" ; $WINDOWSUPDATESTATUS="Disabled"
 } else {
  $Color="darkgreen" ; $WINDOWSUPDATESTATUS="Enabled"
 }
 write-host -foregroundcolor $Color "CurrentUser WU : $WINDOWSUPDATESTATUS ($env:username)"
}
Function Get-WindowsUpdate {
 $AutoUpdates = New-Object -ComObject "Microsoft.Update.AutoUpdate"
 $AutoUpdates.DetectNow()
 $AutoUpdates.Results
}
Function Restart-WindowsUpdate {
 Param (
  [Switch]$Start
 )
 # Restart Windows Update Service on client
 $ServiceList=("wuauserv","cryptSvc","bits","msiserver")
 if ($Start) {$startorstop="Start-Service" ; $RequiredStatus="Running"} else {$startorstop="Stop-Service -Force" ; $RequiredStatus="Stopped"}
 $ServiceList | ForEach-Object {
  $ServiceStatus=get-service $_
  $Count=0
  while (($ServiceStatus.Status -ne $RequiredStatus) -and ($count -le "10") ) {
   try {
    Write-Host -ForegroundColor Magenta "Waiting for service $($_) to be in status $RequiredStatus"
    Invoke-Expression "$startorstop $_"
    Start-Sleep -s 1
    $ServiceStatus=get-service $_
    $Count++
    if ($count -gt 10) {Throw {"Error Stopping service after 10 Tries"}}
   } catch {
    write-host -foregroundcolor "Red" "Error while starting or stopping $_"
   }
  }
  write-host "$($ServiceStatus.DisplayName) ( $($ServiceStatus.Name) ) : $($ServiceStatus.Status)"
 }
}
Function Reset-WindowsUpdate {
 $regkey="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\"
 try {
  remove-ItemProperty $regkey "SusClientID" -ErrorAction SilentlyContinue
  remove-ItemProperty $regkey "SusClientIdValidation" -ErrorAction SilentlyContinue
  Restart-WindowsUpdate
  remove-item "C:\Windows\SoftwareDistribution" -recurse -ErrorAction Stop
  remove-item "C:\Windows\System32\catroot2" -recurse -ErrorAction Stop
  Restart-WindowsUpdate -Start
 } catch {
  write-host -foregroundcolor "Red" $error[0]
 }
 Get-WindowsUpdate
}
Function Get-WU {

 Param (
  $ServerName=$Env:ComputerName,
  $ScriptLog="$iClic_TempPath\$($MyInvocation.MyCommand).Log",
  [switch]$Install,
  [switch]$IgnoreWsus,
  $UpdateID
 )

 Write-Verbose "Filtering on $UpdateID"
 $ErrorActionPreference="Stop"

 Function LocalUpdate ([Switch]$Install,$ScriptLog) {
  $ErrorActionPreference="Stop"

  New-Item -Type Directory $(Split-Path $ScriptLog) -Force | Out-Null

  if ($Install) { $Action='Install' } else {$Action='GetUpdate'}
  $ServerName=$Env:ComputerName

  Function Format-FileSize ($Size,$Format="0:0.00") {
   If ($size -gt 1TB) {[string]::Format("{$Format} TB", $size / 1TB)}
   ElseIf ($size -gt 1GB) {[string]::Format("{$Format} GB", $size / 1GB)}
   ElseIf ($size -gt 1MB) {[string]::Format("{$Format} MB", $size / 1MB)}
   ElseIf ($size -gt 1KB) {[string]::Format("{$Format} kB", $size / 1KB)}
   ElseIf ($size -gt 0) {[string]::Format("{$Format} B", $size)}
   Else {""}
  }
  Function Get-NetIP ($Server,[Switch]$Verbose) {
 #To test multiple server : $("","toto","Server-01","Server-02") | ForEach-Object {"[$($_)]" ; Get-NetIP $_ ; write-host}
 $ErrorActionPreference="Stop"
 Try {
  $CommandLine="(Invoke-WebRequest 'https://ifconfig.me/ip' -ErrorAction Stop -TimeoutSec 1 -UseBasicParsing).Content.Trim()"
  if ($server) {
   $PsRemoteResult=$(Try {Test-WSMAN $Server -ErrorAction Stop | Out-Null; $true} catch {$false})
   if ($PsRemoteResult) {
    Invoke-Command -ComputerName $Server -ArgumentList $CommandLine -ErrorAction Stop -ScriptBlock {
     #Curl is not available before version 3
     if ($PSVersionTable.PSVersion.Major -lt "3") { throw "Cannot Check (PS version < 3)" }
     #$Using: does not work well when remoting to PC
     Invoke-Expression $args[0] -ErrorAction Stop
    }
   } else {
    throw "$Server is not accessible"
   }
  } else {
   invoke-expression $CommandLine -ErrorAction Stop
  }
 } Catch {
  if ($Verbose) { write-Host -ForegroundColor "Red" "No Internet Connection ($($Error[0]))" }
 }
}
  Function Write-Colored ($Color=$defaultblue,$NonColoredText,$ColoredText,[switch]$NoNewLine=$false,[Switch]$PrintDate,$filepath) {
   If (! $Color) {$Color = "Cyan"}
   if ($PrintDate) { $Date="$(get-date -uformat '%Y-%m-%d %T') " } else { $Date= "" }
   write-host -nonewline "$Date$NonColoredText"
   if ($NoNewLine) {write-host -nonewline -foregroundcolor $Color $ColoredText} else {write-host -foregroundcolor $Color $ColoredText}
   if ($filepath) { write-output "$Date$NonColoredText $ColoredText" | out-file -append $filepath }
  }

  Try {
   Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action in progress | " -ColoredText "Starting Process"

   Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action in progress | " -ColoredText "Creating API Object"
   $UpdateSession = New-Object -ComObject "Microsoft.Update.Session"

   Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action in progress | " -ColoredText "Disabling Proxy Search"
   if ( $UpdateSession.WebProxy ) { $UpdateSession.WebProxy.BypassProxyOnLocal=$true ; $UpdateSession.WebProxy.AutoDetect=$false }

   #Choose Criteria (Default all non installed) -> Could filter by type : $Criteria = "IsInstalled=0 and Type='Software'"
   $Criteria = "IsInstalled=0"

  If ($UpdateID) {$Criteria = $Criteria + " and UpdateID=`'$UpdateID`'"}
   Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action in progress | " -ColoredText "Choosing default Criteria : " -NoNewLine
   Write-Colored -filepath $ScriptLog  -Color 'Magenta' -ColoredText $Criteria

   Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action in progress | " -ColoredText "Checking Internet Access : " -NoNewLine
   $UpdateSearcherObject=$UpdateSession.CreateUpdateSearcher()
   if (! $(Get-NetIP)) {
    $UpdateSearcherObject.Online=$false
    Write-Colored -filepath $ScriptLog -Color 'Red' -ColoredText "No Internet Access"
   } else {
    Write-Colored -filepath $ScriptLog -Color 'Green' -ColoredText "Internet Access found"
   }

   Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action in progress | " -ColoredText "Launch Search with user Locale : " -NoNewLine
   Write-Colored -filepath $ScriptLog  -Color 'Magenta' -ColoredText $UpdateSession.UserLocale
   $Updates = $UpdateSearcherObject.Search($Criteria).updates

   if (! ($Updates.Count -eq 0)) {
    if ($Updates.Count -gt 1) {$plural="s"}
    Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action in progress | " -ColoredText "$($Updates.Count) update$plural found"

    $ReturnResult = $Updates | Select-Object @{name="ServerName";expression={$ServerName}}, Title, MsrcSeverity, RebootRequired,
     @{name="MinDlSize";expression={Format-FileSize $_.MinDownloadSize}},
     @{name="MaxDlSize";expression={Format-FileSize $_.MaxDownloadSize}}, SupportUrl, Description ,
     @{name="KB";expression={$_.KBArticleIDs | ForEach-Object { "KB$($_)" }}},
     @{name="UpdateID";expression={$_.Identity.UpdateID}}

    #Print result to Screen
    $ReturnResult
    #Print result to file
    $ReturnResult | Out-String >> $ScriptLog
	   if ($Install) {
     Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action in progress | " -ColoredText "Downloading $($Updates.Count) update$plural"
     #Download updates
     $ReturnInfo=""
     $Downloader = $UpdateSession.CreateUpdateDownloader()
     $Downloader.Updates = $Updates
     $ReturnInfo = $Downloader.Download()
     Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action in progress | " -ColoredText "Downloading result : $($ReturnInfo.ResultCode) ($($ReturnInfo.HResult))"

     Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action in progress | " -ColoredText "Installing $($Updates.Count) update$plural"
     #Install updates
     $ReturnInfo=""
     $Installer = $UpdateSession.CreateUpdateInstaller()
     $Installer.Updates = $Updates
     $ReturnInfo=$Installer.Install()

     Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action in progress | " -ColoredText "Installing result : $($ReturnInfo.ResultCode) ($($ReturnInfo.HResult))"

     Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action Finished    | " -ColoredText "Installed $($Updates.Count) update$plural"

     if ($InstallerStatus.RebootRequired) {
      Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action Finished    | " -ColoredText "Reboot required"
     }
	   }
   } else {
    Write-Colored -filepath $ScriptLog -Color 'Green' -PrintDate -NonColoredText "| $ServerName | $Action Finished    | " -ColoredText "Nothing to do"
    $ReturnResult=New-Object PSObject -Property @{ServerName=$ServerName;Title="";MsrcSeverity="";RebootRequired="";MinDlSize="";MaxDlSize="";SupportUrl="";Description="No Update Required"}
   }
 } Catch {
    $ErrorMessage = $_.Exception.Message
    if ([string]::IsNullOrWhiteSpace($ErrorMessage)) {$ErrorMessage = $_.ToString()}
    Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName | $Action Finished    | " -ColoredText "ERROR : $ErrorMessage"
    $ReturnResult=New-Object PSObject -Property @{ServerName=$ServerName;Title="";MsrcSeverity="";RebootRequired="";MinDlSize="";MaxDlSize="";SupportUrl="";Description="ERROR : $ErrorMessage"}
 }
 # return $ReturnResult
}

 if ($Install -and ($PSSenderInfo -or ( $ServerName -ne $($Env:ComputerName) ) ) ) {
  write-Host -ForegroundColor "Red" "Install is not available remotely - A scheduled task must be used"
  return
 }

 if ($ServerName -ne $($Env:ComputerName)) {
  try {
   if ($IgnoreWsus) {
    Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName |  ------ DEBUG ------  | " -ColoredText "Disabling WSUS"
    Invoke-command -ComputerName $ServerName -ScriptBlock { Set-ItemProperty "HKLM:SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Name 'UseWUServer' -Value 0 }
   }
   Invoke-command -ComputerName $ServerName -ScriptBlock ${function:LocalUpdate}
  } catch {
  $ErrorMessage = $_.Exception.Message
  if ([string]::IsNullOrWhiteSpace($ErrorMessage)) {$ErrorMessage = $_.ToString()}
  New-Object PSObject -Property @{ServerName=$ServerName;Title="";MsrcSeverity="";RebootRequired="";MinDlSize="";MaxDlSize="";SupportUrl="";Description="ERROR : $ErrorMessage"}
  }
 } else {
  if ($IgnoreWsus) {
   Write-Colored -filepath $ScriptLog -PrintDate -NonColoredText "| $ServerName |  ------ DEBUG ------  | " -ColoredText "Disabling WSUS"
   Set-ItemProperty "HKLM:SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Name 'UseWUServer' -Value 0
  }
  if ($Install) {
   LocalUpdate -Install -ScriptLog $ScriptLog
  } else {
   LocalUpdate -ScriptLog $ScriptLog
  }
 }
}
Function Disable-WSUS {
 Set-ItemProperty "HKLM:SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Name 'UseWUServer' -Value 0
}
Function Enable-WSUS {
 Set-ItemProperty "HKLM:SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Name 'UseWUServer' -Value 1
}
Function Convert-WuaResultCodeToName {
 param( [Parameter(Mandatory=$true)]
  [int] $ResultCode
 )
 $Result = $ResultCode
 switch($ResultCode)
  { 2 { $Result = "Succeeded"
  } 3 { $Result = "Succeeded With Errors"
  } 4 { $Result = "Failed"
  }
 }
 return $Result
}
function Get-WuHistory { # Get latest updates
 # Get a WUA Session
 $session = (New-Object -ComObject 'Microsoft.Update.Session')
 # Query the latest 1000 History starting with the first recordp
 $history = $session.QueryHistory("",0,1000) | ForEach-Object {
  $Result = Convert-WuaResultCodeToName -ResultCode $_.ResultCode
  # Make the properties hidden in com properties visible.
  $_ | Add-Member -MemberType NoteProperty -Value $Result -Name Result
  $Product = $_.Categories | Where-Object {$_.Type -eq 'Product'} | Select-Object -First 1 -ExpandProperty Name
  $_ | Add-Member -MemberType NoteProperty -Value $_.UpdateIdentity.UpdateId -Name UpdateId
  $_ | Add-Member -MemberType NoteProperty -Value $_.UpdateIdentity.RevisionNumber -Name RevisionNumber
  $_ | Add-Member -MemberType NoteProperty -Value $Product -Name Product -PassThru
  Write-Output $_
 }
 #Remove null records and only return the fields we want
 $history | Where-Object {![String]::IsNullOrWhiteSpace($_.title)} | Select-Object Result, Date, Title,Description, SupportUrl, Product, UpdateId, RevisionNumber
}
#endregion SECTION : Windows Update
#region SECTION : WSUS

Function Install-WSUS { # Install WSUS Service on a Server
 Param (
  $DataFolder="E:\WSUS"
 )
 # Install Feature
 Install-WindowsFeature -Name UpdateServices -IncludeManagementTools | Out-Null

 # Create Folder
 $WSUSDataLocation=$DataFolder
 New-Item -Path $WSUSDataLocation -ItemType Directory -Force | Out-Null

 # WSUS Post Install (Must be run from the server)
 Start-Process -NoNewWindow "C:\Program Files\Update Services\Tools\wsusutil.exe" -ArgumentList "postinstall","CONTENT_DIR=$WSUSDataLocation"
}
Function Set-WSUSConfig { # Fully configure WSUS using commandlines
 Param (
  $ProxyInfo,
  [Parameter(Mandatory=$true)]$ProductsToEnable, # List of products to enable, works with wildcards : @("Product1","Product2","Product3*")
  [Parameter(Mandatory=$true)]$ComputerTargetGroups, # Filter on specific groups, does not work with wildcards : @("All Computers")
  [Parameter(Mandatory=$true)]$UpdateClassificationsIDs, # Filter selected classification, does not work with wildcards, uses ID because of potential Language issues : @('e6cf1350-c01b-414d-a61f-263d14d133b4', 'e0789628-ce08-4437-be74-2495b842f43b' , '68c5b0a3-d1a6-4553-ae49-01d3a7827828')
  [Parameter(Mandatory=$true)]$AutoApproveRuleName, # Name of AutoApproval Rule
  $TimeOfSync = (New-TimeSpan -Hours 0 -Minutes 0), # Default Midnite
  [Parameter(Mandatory=$true)]$NumberOfSync = 3 # Number of Synchronisation per day
 )

 # Get WSUS Name
 $WsusServer = Get-WSUSServer

 # Connect to WSUS server configuration
 $wsusConfig = $WsusServer.GetConfiguration()

 # Set to download updates from Microsoft Updates
 Set-WsusServerSynchronization -SyncFromMU | Out-Null

 # Set Update Languages to English
 $wsusConfig.AllUpdateLanguagesEnabled = $false
 $wsusConfig.SetEnabledUpdateLanguages("en")

 #If Proxy is required
 if ($ProxyInfo) {
  $wsusConfig.ProxyName=$ProxyInfo[0]
  $wsusConfig.ProxyServerPort=$ProxyInfo[1]
  $wsusConfig.UseProxy=$true
 }

 # Save WSUS Config settings
 $wsusConfig.Save()

 # Get WSUS Subscription
 $subscription = $WsusServer.GetSubscription()
 $subscription.StartSynchronizationForCategoryOnly()

 # Perform initial synchronization to get latest categories
 While ($subscription.GetSynchronizationStatus() -ne 'NotProcessing') {
  Write-Host "`r$(get-date -uformat '%Y-%m-%d %T') Subscription Sync In Progress - Please Wait - May take multiple minutes" -NoNewline
  Start-Sleep -Seconds 1
 }

 # Configure the Classifications (Disable Drivers by default)
 Get-WsusClassification | Where-Object { $_.Classification.Title -notlike "*driver*" } | Set-WsusClassification

 # Get all available products
 $ProductList = $WsusServer | Get-WsusProduct

 # To List products names : $ProductList.Product.Title

 # Disable all products
 $ProductList | Set-WsusProduct -Disable

 # Create Object for all required Products
 $ProductsToEnableObj = $ProductsToEnable | foreach-object {
  $CurrentProductName = $_
  $ProductList | Where-Object { $_.product.title -like $CurrentProductName }
 }

 # Enable only required products
 $ProductsToEnableObj | Set-WsusProduct

 #Configure Synchronizations
 $subscription.SynchronizeAutomatically=$true

 #Set Auto Approvals
 # List current rules :
 #  $ApprovalRules = $WsusServer.GetInstallApprovalRules()
 #   Get configured target groups : $ApprovalRules.GetComputerTargetGroups()
 #   Get configured classifications : $ApprovalRules.GetUpdateClassifications()

 # Get Available Computer Target Groups
 #  $WsusServer.GetComputerTargetGroups()
 # Get Available Classigication
 #  $WsusServer.GetUpdateClassifications()

 # Remove existing Approval Rule if it exists
 $ExistingApprovalRule = $WsusServer.GetInstallApprovalRules() | Where-Object Name -eq $AutoApproveRuleName
 if ($ExistingApprovalRule) {
  $WsusServer.DeleteInstallApprovalRule($ExistingApprovalRule.ID)
 }

 # Create Approval Rule
 $ApprovalRule = $WsusServer.CreateInstallApprovalRule($AutoApproveRuleName)

 # Create Classification Object
 $ClassificationForAutoApproval = $WsusServer.GetUpdateClassifications() | Where-Object Id -in $UpdateClassificationsIDs
 $ClassificationForAutoApprovalObj = New-Object Microsoft.UpdateServices.Administration.UpdateClassificationCollection
 Write-Host -ForegroundColor Cyan "Adding Update classifications : $($ClassificationForAutoApproval.Title -join ";")"
 if (! $ClassificationForAutoApproval) {
  Write-Host -ForegroundColor Red "Error adding classifications"
  Return
 }
 $ClassificationForAutoApprovalObj.AddRange($ClassificationForAutoApproval)
 $ApprovalRule.SetUpdateClassifications($ClassificationForAutoApprovalObj)

 #Create Target Group Object
 $TargetGroupForAutoApproval = $WsusServer.GetComputerTargetGroups() | Where-Object Name -in $ComputerTargetGroups
 $TargetGroupForAutoApprovalObj = New-Object Microsoft.UpdateServices.Administration.ComputerTargetGroupCollection
 Write-Host -ForegroundColor Cyan "Adding Target Groups : $($TargetGroupForAutoApproval.Name -join ";")"
 if (! $TargetGroupForAutoApproval) {
  Write-Host -ForegroundColor Red "Error adding groups"
  Return
 }
 $TargetGroupForAutoApprovalObj.AddRange($TargetGroupForAutoApproval)
 $ApprovalRule.SetComputerTargetGroups($TargetGroupForAutoApprovalObj)

 $ApprovalRule.Enabled = $True # Set Rule as Enabled
 $ApprovalRule.Save()          # Save Rule
 $ApprovalRule.ApplyRule()     # Apply Rule

 # Set synchronization scheduled
 $subscription.SynchronizeAutomaticallyTimeOfDay=$TimeOfSync
 $subscription.NumberOfSynchronizationsPerDay=$NumberOfSync
 $subscription.Save()

 # Launch Sync
 $subscription.StartSynchronization()

 # Monitor Progress of Synchronisation
 Start-Sleep -Seconds 15 # Wait for sync to start before monitoring
 while ($subscription.GetSynchronizationProgress().ProcessedItems -ne $subscription.GetSynchronizationProgress().TotalItems) {
  $ProgressPercentage=[System.Math]::Round($subscription.GetSynchronizationProgress().ProcessedItems * 100/($subscription.GetSynchronizationProgress().TotalItems),2)
  Write-Host "`r$(get-date -uformat '%Y-%m-%d %T') Sync In Progress $($subscription.GetSynchronizationProgress().ProcessedItems)/$($subscription.GetSynchronizationProgress().TotalItems) - $ProgressPercentage %    " -NoNewline
  Start-Sleep -Seconds 1
 }

 write-host
 write-host "WSUS Configuration Done"
}
Function Remove-WSUSSuperseeded { # Decline all superseeded updates
 Param (
  $WsusServerInfo=$(Get-WSUSServer)
 )
 # Load .NET assembly
 [void][reflection.assembly]::LoadWithPartialName("Microsoft.UpdateServices.Administration")
 $wsus=$WsusServerInfo
 # Connect to WSUS Server
 $updateServerInfo = [Microsoft.UpdateServices.Administration.AdminProxy]::getUpdateServer($wsus.Name,$wsus.useSecureConnection,$wsus.PortNumber)
 $updatescope = New-Object Microsoft.UpdateServices.Administration.UpdateScope
 $UpdateList=$updateServerInfo.GetUpdates($updatescope )

 $count = 0
 foreach ($Update in $UpdateList ) {
  if (($Update.IsSuperseded) -and ! ($Update.IsDeclined)) {
   write-host "Decline Update : $($Update.Title)"
   $Update.Decline()
   $count=$count + 1
  }
 }
 write-host "Total Declined Updates: $count"
}
Function Get-WSUSConfiguredCategories { # List all enabled categories on a WSUS Server
 Param (
  $wsusServer=$(Get-WsusServer)
 )
 $wsusSubscription = $wsusServer.GetSubscription()
 $wsusSubscription.GetUpdateCategories() | select-object Title,Description
}
Function Get-WSUSConfiguredClassifications { # List all enabled classification on a WSUS Server
 Param (
  $wsusServer=$(Get-WsusServer)
 )
 $wsusSubscription = $wsusServer.GetSubscription()
 $wsusSubscription.GetUpdateClassifications() | Select-Object Title,Description
}
Function Get-WSUSConfiguredApprovalRules { # List all approval rules on a WSUS Server
 Param (
  $wsusServer=$(Get-WsusServer)
 )
 $ApprovalRulesList=@()
 $wsusServer.GetInstallApprovalRules() | ForEach-Object {
  $ApprovalRulesList+=[pscustomobject]@{
   Name=$_.Name;
   TargetGroups=$_.GetComputerTargetGroups().Name -join ",";
   UpdateClassification=$_.GetUpdateClassifications().Title -join ","
   Enabled=$_.Enabled
   Action=$_.Action
   Deadline=$_.Deadline
   CanSetDeadline=$_.CanSetDeadline
  }
 }
 return $ApprovalRulesList
}
Function Connect-WSUS { # Open connection to WSUS service
 Param (
  [Parameter(Mandatory=$true)]$WsusServer, #WSUS FQDN
  [Switch]$NoSSL
 )
 if ($NoSSL) {
  $UseSSL=$false
  $PortNumber="8530"
 } else {
  $UseSSL=$true
  $PortNumber="8531"
 }

 [void][reflection.assembly]::LoadWithPartialName("Microsoft.UpdateServices.Administration")

 #Create WSUS connection Object
 try {
  $wsus = [Microsoft.UpdateServices.Administration.AdminProxy]::GetUpdateServer($WsusServer,$UseSSL,$PortNumber)
 } catch {
  write-host -foregroundcolor "red" "$WsusServer : $($error[0])"
  return
 }

 return $wsus
}
Function Get-WSUSUpdatesFull { # List all Updates on WSUS Servers
 Param (
  $wsus=$(Connect-WSUS)
 )
 $updates = $wsus.GetUpdates()
 return $updates
}
Function Get-WSUSUpdatesWaitingForApproval { # List all updates waiting for approval from
 Param (
  [Parameter(Mandatory=$true)]$ServerGroup
 )
 Get-ADGroupMember $ServerGroup | ForEach-Object {
  $CurrentServer=$_.Name
  Invoke-Command -ComputerName $CurrentServer -ArgumentList $CurrentServer -ScriptBlock {
   $ServerName=$args[0]
   Write-host -ForegroundColor Cyan "Checking server $ServerName"
   Get-WsusUpdate -Approval Unapproved -Status Needed | Select-Object *, @{Name="Server";Expression={$ServerName}}, @{Name="Title";Expression={$_.Update.Title}}
  }
 } | Select-Object Server,Title,Classification,ComputersWithErrors,ComputersNeedingThisUpdate,RestartBehavior,`
 @{Name="Products";Expression={$_.Products -join ','}},UpdateId
}
#endregion SECTION : WSUS
#region SECTION : DNSManagement

Function Test-DNS { # Check DNS resolution and reverse for a server or IP
Param (
 $Server=$($env:computername)
)
try { $IP=[IPAddress]$Server } catch { Write-Error "Nothing here" }

 try {

  if ($IP) {
   $Name=Resolve-DNSName -Name $IP -ErrorAction SilentlyContinue
   $Server=$Name.NameHost
   if (!$Server) {Throw "No name found for this IP"}
  }
  $Server | ForEach-Object {
   Resolve-DNSName -QuickTimeout -Name $_ -type A -ErrorAction Stop |
   Select-Object `
    @{Name="Name (Ping)";Expression={ $Ping=Test-Connection $_.Name -BufferSize 16 -Count 1 -ea 0 -quiet ; "$($_.Name) ($Ping)"}},
    @{Name="IPAddress (Ping)";Expression={ $Ping=Test-Connection $_.IPAddress -BufferSize 16 -Count 1 -ea 0 -quiet ; "$($_.IPAddress) ($Ping)"}},
    @{Name="Reverse";Expression={ (Resolve-DNSName -QuickTimeout -ErrorAction SilentlyContinue $_.IPAddress).NameHost }}
  }
 } catch {
  New-Object PSObject -Property @{"Name (Ping)"=$Server;"IPAddress (Ping)"=$Error[0];"Reverse"=$Error[0]}
 }
}
Function Test-VLAN { # Check if a Gateway is responding to ping and if reverse zone is defined on DNS
 Param (
  $GatewayIP
 )
 #1) Check if IP is valid
 try {[ipaddress]$GatewayIP 2>&1>$null} catch { Write-Error "Nothing here" }
 if (!$? -or !$GatewayIP -or [regex]::matches("$GatewayIP","\.").count -ne 3) { Write-Colored -Color "red" -NonColoredText  "" "You must provide a correct Gateway IP" ; return}

 #2) Show which Gateway will be used
 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Checking Gateway" 20 " : ") $GatewayIP -nonewline

 #3) Test Gateway Ping response :
 if ( ! (Test-Connection -Cn $GatewayIP -BufferSize 16 -Count 1 -ea 0 -quiet) ) { Write-Colored -Color "red" -NonColoredText  " - ping " "KO" } else { Write-Colored -Color "Green" -NonColoredText " - ping " "OK" }

 #4) Get Reverse zone
 $IPElements=$GatewayIP.split('.')
 $Reverse=$IPElements[2]+"."+$IPElements[1]+"."+$IPElements[0]

 Write-Colored -Color $defaultblue -NonColoredText (Align -Variable "Reverse Zone" 20 " : ") $Reverse

 #5) Check Reverse zone
 try {
  $NameServers=(nslookup -type=NS "$Reverse.in-addr.arpa" 2>&1 | Select-string -pattern "nameserver").line | ForEach-Object {$_.split("=")[1].trim()}
  Write-Colored -Color $defaultblue -NonColoredText "Reverse zone defined on following DNS Servers : "
  Format-PrintLineByLine $NameServers $defaultblue
  } catch { Write-Colored -Color "red" -NonColoredText  "" "Failed checking reverse zone or reverse zone not defined" }
}
Function Get-DNSAllZoneUsingAlias {
 Param (
  $DNSServerName=((Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses)[0]),
  $AliasFilter="vip*"
 )
 $ZoneList=@(Get-DnsServerZone -ComputerName $DNSServerName | Where-Object { ! ($_.IsReverseLookupZone)})
 $RecordList=@()
 $ZoneList | ForEach-Object {
  $Record=Get-DnsServerResourceRecord -ZoneName $($_.ZoneName) -ComputerName $DNSServerName | Where-Object {$_.RecordData.HostNameAlias -like $AliasFilter}
  if ( $Record.Count -eq 0 ) {
   $CurrentZone="" ; $ZoneTTL=""
   return
  } else {
   $CurrentZone=$_.ZoneName
   $ZoneTTL=$(($record.TimeToLive | Get-Unique).TotalSeconds)
   $record | ForEach-Object {
    $RecordList+=New-Object PSObject -Property @{
     ZoneName=$CurrentZone;
     ZoneTTL=$ZoneTTL;
     Hostname=$_.HostName;
     RecordType=$_.RecordType;
     RecordAlias=$_.RecordData.HostNameAlias
    }
   }
  }
  $RecordList | Select-Object ZoneName,Hostname,RecordAlias,ZoneTTL,RecordType
 }
}
Function Get-DNSAllZoneInfoSOA {
 Param (
  $DNSServerName=$((Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses)[0])
 )
 @(Get-DnsServerZone -ComputerName $DNSServerName | Where-Object {! ($_.IsReverseLookupZone)}) | ForEach-Object {
  $Record=Get-DnsServerResourceRecord -ZoneName $($_.ZoneName) -ComputerName $DNSServerName -RRType "SOA"
  if ( $Record.Count -eq 0 ) {return} else {write-host -nonewline -foreground "Magenta" "$($_.ZoneName)"}
  $record | ForEach-Object { write-host " : $($_.RecordData.PrimaryServer) `(Hostname : $($_.Hostname)`)"}
 }
}
Function Get-DNSAllZoneInfoNS {
 Param (
  $DNSServerName=$((Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses)[0]),
  $ServerToMark=""
 )
 try {Get-DnsServerZone -ErrorAction Stop -ComputerName $DNSServerName | Where-Object {! ($_.IsReverseLookupZone)} | ForEach-Object {
  $Record=Get-DnsServerResourceRecord -ZoneName $($_.ZoneName) -ComputerName $DNSServerName -RRType "NS"
  if ( $Record.Count -eq 0 ) {return} else {write-host -foreground "Magenta" "$($_.ZoneName)"}
  $record | Group-Object -Property Hostname | ForEach-Object {
   Write-host -foregroundcolor "Green" "=> Hostname $($_.Name)"
   $_.Group.RecordData.NameServer | ForEach-Object {
    if ($_ -like $ServerToMark ) {write-host -foregroundcolor "Red" $_} else {$_}
    }
   }
  Write-host $("*" * ([console]::windowwidth - 2))
 }
 } catch {write-host -foregroundcolor "red" $error[0]}
}
Function Remove-DNSEntry {
 Param (
  $ServerName,
  $DNSServer=(Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses)[0],
  $CurrentZone=$env:USERDNSDOMAIN
 )
 Remove-DnsServerResourceRecord -ZoneName $CurrentZone -RRType "A" -ComputerName $DNSServer -Name $ServerName
}
#endregion SECTION : DNSManagement
#region SECTION : DHCP Management

Function CheckDHCPReservations { #Check DHCP Reservation of a group of machine in a Scope

 Param (
  [Parameter(Mandatory=$true)]$Scope, # IP Scope using the format : 192.168.0.0
  [Parameter(Mandatory=$true)]$DHCPServer, # DHCP Server Name
  [Parameter(Mandatory=$true)]$ADGroup # AD Group Name containing Machines
 )

 write-host "Checking Reservation"
 $ReservationList=Get-DhcpServerv4Reservation -ScopeId $Scope -ComputerName $DHCPServer | `
  Select-Object IPAddress,@{Name="MAC";Expression={$_.ClientId -replace "-",""}},Name,AddressState | `
   Sort-Object -Property { [Version]$_.IPAddress }

 write-host "Checking Computers"
 $ComputerList=Get-ADGroupMember $ADGroup | Select-Object name | Sort-Object Name | ForEach-Object {
  Progress "Checking : " -Value $_.Name
  try {
   invoke-command -ComputerName $_.Name -ErrorAction Stop -ScriptBlock {
    [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Select-Object Description,@{Name="MAC";Expression={$_.GetPhysicalAddress()}}
   } | Where-Object Description -eq 'vmxnet3 Ethernet Adapter'
  } catch {
   write-host -ForegroundColor "Red" "Error checking $($_.Name) $($Error[0])"
  }
 }

 $ComputerList | `
 Select-Object PSComputerName,MAC,
  @{Name="ReservationIP";Expression={($ReservationList | Where-Object MAC -eq $_.MAC).IPAddress}},
  @{Name="ReservationName";Expression={($ReservationList | Where-Object MAC -eq $_.MAC).Name}},
  @{Name="Status";Expression={($ReservationList | Where-Object MAC -eq $_.MAC).AddressState}}

}
#endregion SECTION : DHCP Management
#region SECTION : Disks

Function Get-PartitionInfo {
 Param (
  $ServerName,
  $MinimumFreeSpace="20",
  [Switch]$Object
 )
 #Init Global Volume List Object
 $VolumeListObj=@()

 #Get Volume info
 try {
  if ($ServerName) {
   if (Assert-IsCommandAvailable -NoError "Get-CimInstance") {
    $VolumeList=Get-CimInstance Win32_Volume -ComputerName $ServerName -ErrorAction Stop
   } else {
    $VolumeList=Get-WmiObject Win32_Volume -ComputerName $ServerName -ErrorAction Stop
   }
  } else {
   $ServerName=$Env:COMPUTERNAME
   if (Assert-IsCommandAvailable -NoError "Get-CimInstance") {
    $VolumeList=Get-CimInstance Win32_Volume -ErrorAction Stop
   } else {
    $VolumeList=Get-WmiObject Win32_Volume -ErrorAction Stop
   }
  }
 } catch {
  write-Colored -Color "Red" -ColoredText $Error[0] ; return
 }

 #Volume check loop
 $VolumeList | Sort-Object DriveLetter | ForEach-Object {

  #Check Disk Type
  if ($_.Drivetype -eq 3) {
   $textcolor = $defaultblue ; $drivetype="HDD"
  } elseif ($_.Drivetype -eq 4) {
   $textcolor = "Magenta" ; $drivetype="Network"
  } elseif ($_.Drivetype -eq 5) {
   $textcolor = "Magenta" ; $drivetype="CD/DVD"
  } else {
   $textcolor= "DarkGray" ; $drivetype="Other"
  }

  if ( $_.Freespace) {
   $drivefreespace=[math]::round($_.Freespace/$_.Capacity*100,0)
   $UsedSpace=($_.Capacity-$_.freespace)

   #For Total
   $SizeTotal=$SizeTotal+$_.Capacity
   $FreeTotal=$FreeTotal+$_.freespace
  } else {
   $drivefreespace=""
   $UsedSpace=""
  }

  $VolumeListObj+=New-Object PSObject -Property @{
   ServerName=$ServerName
   Name=$_.Name;
   Letter=$_.DriveLetter;
   Label=$_.Label;
   Type=$drivetype;
   ClusterSize=$_.BlockSize;
   Indexing=$_.IndexingEnabled;
   BootVolume=$_.BootVolume;
   FileSystem=$_.FileSystem;
   Swap=$_.PageFilePresent;
   TotalSize=$_.Capacity;
   UsedSpace=$UsedSpace;
   FreeSpace=$_.freespace;
   TotalSizeH=Format-FileSize $_.Capacity;
   UsedSpaceH=Format-FileSize $UsedSpace;
   FreeSpaceH=Format-FileSize $_.freespace;
   FreePercent=$drivefreespace;
  }

  if (! $Object) {
   #Add color if size is under minimum freespace
   if ([decimal]$drivefreespace -lt [decimal]$MinimumFreeSpace) { $sizecolor = "red" } else {$sizecolor = [console]::foregroundcolor}
   #Check Label
   if ( ! $_.Label ) { $volumelabel = "N/A" } else { $volumelabel=$_.Label }
   #Align Drive Letter
   if ( ! $_.DriveLetter ) { $DriveLetter = "  " } else { $DriveLetter = $_.DriveLetter}
   #Check Page File
   if ($_.PageFilePresent) { $SWAP=" *SWAP*" } else { $SWAP="" }

   #Print
   write-starline "-"
   write-colored $textcolor -ColoredText (Align -Variable ($DriveLetter+" ($drivetype $($_.FileSystem) : $volumelabel$SWAP)") 38) -nonewline
   if ($_.Freespace) {
    write-colored $sizecolor -NonColoredText " | Total $(Align -Variable $(Format-FileSize($_.Capacity)) 10) / Free $(Align -Variable $(Format-FileSize($_.freespace)) 10) " -ColoredText $(Align -Variable "( $drivefreespace% )" 12) -nonewline
   }
   Write-Colored -Color $defaultblue -ColoredText $(Format-FileSize $_.BlockSize)
  }
 }

 #Add Total :
 $VolumeListObj+=New-Object PSObject -Property @{
  ServerName=$ServerName;
  Name="-";
  Letter="-";
  Label="-";
  Type="TOTAL";
  ClusterSize="-";
  Indexing="-";
  BootVolume="-";
  FileSystem="-";
  Swap="-";
  TotalSize=$SizeTotal;
  UsedSpace=($SizeTotal-$FreeTotal);
  FreeSpace=$FreeTotal;
  TotalSizeH=Format-FileSize $SizeTotal;
  UsedSpaceH=Format-FileSize ($SizeTotal-$FreeTotal);
  FreeSpaceH=Format-FileSize $FreeTotal;
  FreePercent=[math]::round($FreeTotal/$SizeTotal*100,0);
 }
 if ($Object) {
  $VolumeListObj | Select-Object ServerName,Letter,Label,Type,
   FileSystem,ClusterSize,Indexing,BootVolume,Swap,FreePercent,
   TotalSize,TotalSizeH,UsedSpace,UsedSpaceH,FreeSpace,FreeSpaceH,Name
 } else {
  write-starline "*"
  write-centered ("Total",$VolumeListObj[-1].TotalSizeH," | Free ",$VolumeListObj[-1].FreeSpaceH,"(",$VolumeListObj[-1].FreePercent,"% )") "Magenta"
  write-starline "*"
 }
}
Function Get-DriveInfo {
 if ( ! (Assert-IsCommandAvailable "Get-disk") ) {
  Get-CimInstance win32_diskdrive | Select-Object Model,Name,SerialNumber,InterfaceType,FirmwareRevision,Manufacturer
 } else {
  # get-disk | Select-Object Number,Model,PartitionStyle,HealthStatus,BusType,UniqueIdFormat,FirmwareVersion,SerialNumber,IsBoot,IsSystem,
  # Location,PhysicalSectorSize,LogicalSectorSize,NumberOfPartitions,@{Label='Size'; Expression={ if ($_.Size -gt '1') {format-FileSize $_.Size }}} | Sort-Object Number
  Get-Disk | ForEach-Object {
   $CurrentDisk=$_
   Get-Partition -DiskId $_.Path | Select-Object `
   @{Name="DiskNum"; Expression={$_.DiskNumber}},
   @{Name="PartNum"; Expression={$_.PartitionNumber}},
   # @{Name="TotalPart"; Expression={$CurrentDisk.NumberOfPartitions}},
   @{Name="Location"; Expression={$CurrentDisk.Location}},
   # @{Name="Manufacturer"; Expression={$CurrentDisk.Manufacturer}},
   @{Name="PartStyle"; Expression={$CurrentDisk.PartitionStyle}},
   @{Name="BusType"; Expression={$CurrentDisk.BusType}},
   @{Name="Letter"; Expression={$_.DriveLetter}},
   Type,
   @{Name="DiskSize"; Expression={Format-FileSize $CurrentDisk.Size}},
   @{Name="PartSize"; Expression={Format-FileSize $_.Size}},
   # @{Name="PartPercent"; Expression={($_.Size/$CurrentDisk.Size)*100}},
   @{Name="IsSystem"; Expression={$CurrentDisk.IsSystem}},
   @{Name="IsHidden"; Expression={$_.IsHidden}},
   @{Name="IsActive"; Expression={$_.IsActive}},
   @{Name="IsBoot"; Expression={$_.IsBoot}},
   @{Name="IsClustered"; Expression={$CurrentDisk.IsClustered}},
   @{Name="IsHighlyAvailable"; Expression={$CurrentDisk.IsHighlyAvailable}},
   @{Name="Model"; Expression={$CurrentDisk.Model}},
   @{Name="HealthStatus"; Expression={$CurrentDisk.HealthStatus}},
   @{Name="Status"; Expression={$CurrentDisk.OperationalStatus}},
   @{Name="PhysicalSector"; Expression={$CurrentDisk.PhysicalSectorSize}},
   @{Name="LogicalSector"; Expression={$CurrentDisk.LogicalSectorSize}},
   Offset,
   @{Name="UniqueIdFormat"; Expression={$CurrentDisk.UniqueIdFormat}},
   @{Name="UniqueID"; Expression={$CurrentDisk.UniqueID}}
  }
 }
}
Function Get-DriveRights {
 get-CimInstance win32_logicaldisk | select-object $_.DeviceID | Where-Object {$_.DriveType-eq 3 } | ForEach-Object {
  write-starline "-" ; write-centered ($_.deviceID,"(",$_.volumename,")") ; write-starline "-"
  Get-Rights( $_.deviceID+"\" )
 }
}
Function Get-Rights {

 Param (
  $path=$pwd.path,
  $highlighteduser,
  [switch]$Object
 )

 $U_Users=Get-UserFromSID 'S-1-5-32-545'
 $U_System=Get-UserFromSID 'S-1-5-18'
 $U_Administrators=Get-UserFromSID 'S-1-5-32-544'
 $U_CreatorOwner=Get-UserFromSID 'S-1-3-0'

 try {
  # while ( ! $path ) { $path = read-host "Enter path to check" }
  if ( ! ($(try {test-path $path -ErrorAction SilentlyContinue} catch { Write-Error "Nothing here" }))) {write-Colored -Color "Red" -ColoredText "Please provide a valid path. `"$path`" is not accessible" ; return}
  $objlist=@()
  get-acl $path | ForEach-Object {$_.Access} | Sort-Object | ForEach-Object {
   $obj = New-Object PSObject
   $obj | Add-Member NoteProperty ID $_.IdentityReference
   if ($_.GetType().Name -eq 'FileSystemAccessRule') { $CurrentRights=$_.FileSystemRights }
   elseif ($_.GetType().Name -eq 'RegistryAccessRule') { $CurrentRights=$_.RegistryRights }
   #Add different type of rights
   else { $CurrentRights='UNKNOWN' }
   $obj | Add-Member NoteProperty Rights $CurrentRights
   $obj | Add-Member NoteProperty Type $_.AccessControlType
   $objlist += $obj
  }

  if ($Object) {
   $objlist | ForEach-Object {
    if ($_.Type -eq "Allow") {"$($_.ID) ($($_.Rights))"} else {"$($_.ID) ($($_.Rights)) [DENIED]"}
   }
   return
  }

  $objlist | ForEach-Object {
   #$textcolor = [console]::foregroundcolor
   $textcolor = "red"
   #if ( $_.Rights -eq "FullControl" ) { $textcolor = "red" }
   #Different color for default rights
   if ( $_.ID -eq "BUILTIN\$U_Users") {if ( $_.Rights -like "ReadAndExecute*" ) {$textcolor = $defaultblue} }
   if ( $_.Rights -eq "FullControl" -and $_.ID -eq "BUILTIN\$U_Administrators" -or $_.ID -eq "NT AUTHORITY\$U_System" ) { $textcolor = "DarkGreen" }
   if ( $path -eq "C:\" ) {
    if ( $_.ID -eq "BUILTIN\$U_Users" -and ( $_.Rights -like "AppendData*" -or $_.Rights -like "CreateFiles*" ) ) {$textcolor = $defaultblue}
    if ( $_.ID -eq $U_CreatorOwner -and $_.Rights -like "268435456" ) {$textcolor = $defaultblue}
   }
   #To Highlight a specific user. Everything is black except specified user
   if ( $highlighteduser ) { if ( $_.ID -like "*"+$highlighteduser ) {$textcolor =$defaultblue} else {$textcolor = [console]::foregroundcolor} }
   if ($_.Type -eq "Allow") {
    Write-colored $textcolor "=>" ($_.ID,"(",$_.Rights,")")
   } else {
    Write-colored $textcolor "=>" ($_.ID,"(",$_.Rights,") [DENIED]")
   }
  }
 } Catch {
  write-host -foregroundcolor "Red" "Error checking rights on folder $path ($($Error[0]))"
 }
}
Function Set-Rights {
 [CmdletBinding()]
 Param (
  $Path=$(Get-Location).ProviderPath,
  [Switch]$Commit,
  [Switch]$ChangeOwner,
  $SpecificOwner,
  [Switch]$PurgeNonInherited,
  [Switch]$Details,
  [ValidateSet("Ignore","Add","Remove")][string]$GlobalInheritance="Ignore",
  $User
 )

 DynamicParam {
  #Default
  $attributes = new-object System.Management.Automation.ParameterAttribute
  $attributes.Mandatory = $False
  $paramList = new-object -Type System.Management.Automation.RuntimeDefinedParameterDictionary

  ###### Rights ######
  $SetList = [System.Security.AccessControl.FileSystemRights].DeclaredFields.Name | Where-Object {! ($_ -eq "value__")}

  $ValidateSet = New-Object -Type System.Management.Automation.ValidateSetAttribute -ArgumentList $SetList
  $Collection = new-object -Type System.Collections.ObjectModel.Collection[System.Attribute]
  $Collection.Add($attributes)
  $Collection.Add($ValidateSet)

  $Param = new-object -Type System.Management.Automation.RuntimeDefinedParameter("UserRights", [string], $Collection)
  $PSBoundParameters['UserRights'] = "FullControl" #Default Value
  $paramList.Add("UserRights", $Param)

  ###### InheritanceFlags ######
  $SetList = [System.Security.AccessControl.InheritanceFlags].DeclaredFields.Name | Where-Object {! ($_ -eq "value__")}

  $ValidateSet = New-Object -Type System.Management.Automation.ValidateSetAttribute -ArgumentList $SetList
  $Collection = new-object -Type System.Collections.ObjectModel.Collection[System.Attribute]
  $Collection.Add($attributes)
  $Collection.Add($ValidateSet)

  $Param = new-object -Type System.Management.Automation.RuntimeDefinedParameter("UserInheritance", [string], $Collection)
  # Default for folders : "ContainerInherit, ObjectInherit"
  # Default for Users : "None"
  $PSBoundParameters['UserInheritance'] = "ContainerInherit, ObjectInherit" #Default Value
  $paramList.Add("UserInheritance", $Param)

  ###### PropagationFlags ######
  $SetList = [System.Security.AccessControl.PropagationFlags].DeclaredFields.Name | Where-Object {! ($_ -eq "value__")}

  $ValidateSet = New-Object -Type System.Management.Automation.ValidateSetAttribute -ArgumentList $SetList
  $Collection = new-object -Type System.Collections.ObjectModel.Collection[System.Attribute]
  $Collection.Add($attributes)
  $Collection.Add($ValidateSet)

  $Param = new-object -Type System.Management.Automation.RuntimeDefinedParameter("UserPropagationFlags", [string], $Collection)
  $PSBoundParameters['UserPropagationFlags'] = "None" #Default Value
  $paramList.Add("UserPropagationFlags", $Param)

  ###### AccessControlType ######
  $SetList = [System.Security.AccessControl.AccessControlType].DeclaredFields.Name | Where-Object {! ($_ -eq "value__")}

  $ValidateSet = New-Object -Type System.Management.Automation.ValidateSetAttribute -ArgumentList $SetList
  $Collection = new-object -Type System.Collections.ObjectModel.Collection[System.Attribute]
  $Collection.Add($attributes)
  $Collection.Add($ValidateSet)

  $Param = new-object -Type System.Management.Automation.RuntimeDefinedParameter("UserAccessControlType", [string], $Collection)
  $PSBoundParameters['UserAccessControlType'] = "Allow" #Default Value
  $paramList.Add("UserAccessControlType", $Param)

  return $paramList
 }

 End {

  $ErrorActionPreference="Stop"
  [Switch]$RequireCommit=$false

  Try {
   $CurrentFolderACL=(Get-ACL $Path)

   # Change Owner, default is builtin Admin group, or specific user can be used
   if ($ChangeOwner) {
    if ($Details) {write-host -ForegroundColor "Green" "Previous owner was $($CurrentFolderACL.Owner)"}
    if ($SpecificOwner) {
     $Group = New-Object System.Security.Principal.NTAccount($($env:USERDOMAIN), $SpecificOwner)
    } else {
     $Group = New-Object System.Security.Principal.NTAccount("Builtin", $(Get-UserFromSID "S-1-5-32-544"))
    }
    $CurrentFolderACL.SetOwner($Group)
    Set-ACL -Path $path -AclObject $CurrentFolderACL
    if ($Details) {write-host -ForegroundColor "Green" "Owner was changed to $($Group.Value)"}
   }

   # Get Current Rights
   # $DirectorySecurity = (Get-Item $Path).GetAccessControl('Access')
   $DirectorySecurity = (Get-ACL $Path)

   # If Purge is set remove all non inherited rights
   if ($PurgeNonInherited) {
    $RequireCommit=$true
    $DirectorySecurity.Access | ForEach-Object {$DirectorySecurity.RemoveAccessRule($_)} | Out-Null
   }

   # If User is set Add User Rights
   if ($user) {
    $RequireCommit=$true
    # If PurgeNonInherited is not set the user can only have more rights not less (Modify => FullControl OK | FullControl => Read KO)
    $Account = New-Object System.Security.Principal.NTAccount($User)
    $FileSystemRights = [System.Security.AccessControl.FileSystemRights]$PSBoundParameters['UserRights']
    $InheritanceFlags = [System.Security.AccessControl.InheritanceFlags]$PSBoundParameters['UserInheritance']
    $PropagationFlags = [System.Security.AccessControl.PropagationFlags]$PSBoundParameters['UserPropagationFlags']
    $AccessControlType =[System.Security.AccessControl.AccessControlType]$PSBoundParameters['UserAccessControlType']

    #Files cannot have ContainerInherit option. So we will change it to none if default or if set incorrectly
    if ($InheritanceFlags -eq 'ContainerInherit, ObjectInherit') {
     if ((Get-Item $Path) -is [System.IO.FileInfo]) {[System.Security.AccessControl.InheritanceFlags]$InheritanceFlags='None' }
    }

    $NewRights = New-Object System.Security.AccessControl.FileSystemAccessRule($Account, $FileSystemRights, $InheritanceFlags, $PropagationFlags, $AccessControlType)

    $DirectorySecurity.AddAccessRule($NewRights)
   }

   # If Global Inheritance is set Add or Remove all inheritance
   if (! ($GlobalInheritance -eq 'Ignore') ) { $RequireCommit=$true }
   if ($GlobalInheritance -eq 'Add') {
    $DirectorySecurity.SetAccessRuleProtection($False,$False)
   } elseif ($GlobalInheritance -eq 'Remove') {
    $DirectorySecurity.SetAccessRuleProtection($True,$False)
   }

   # Commit Previous updates
   if ( $Commit ) {
    if ($Details) {
     Set-ACL -Path $Path -AclObject $DirectorySecurity -verbose
    } else {
     Set-ACL -Path $Path -AclObject $DirectorySecurity
    }
   } else {
    if ($RequireCommit) {
     write-host -foregroundcolor "Yellow" "***** ['commit' flag required to validate update] *****"
    }
    $DirectorySecurity | Select-Object @{name="Path";expression={$Path}},@{name="Owner";expression={$CurrentFolderACL.Owner}},AccessToString,@{name="Inheritance";expression={if ($_.AreAccessRulesProtected) {$False} else {$True}}},Access
   }

  } catch {
   write-host -foregroundcolor "Red" "Error Settings rights $Rights on folder $Path for user $User ($($Error[0]))"
  }
 }
}
#endregion SECTION : Disks
#region SECTION : Share

Function Get-WindowsShareRights {
 Param (
  $ShareName
 )
 $ErrorActionPreference="Stop"

 #For OS 2012+
 if (get-command Get-SmbShare -ErrorAction SilentlyContinue) {
  if ($ShareName) {
   $SearchResult=Get-SmbShareAccess $_.Name
  } else {
   $SearchResult=Get-SmbShare | Get-SmbShareAccess
  }
  $SearchResult | Sort-Object Name | Select-Object Name,AccountName,AccessRight,AccessControlType
  Return
 }

 #Warning : When using method below administrative shares are ignored
 #Retrieve share information from computer
 if ($ShareName) {
  $ShareSec = Get-WmiObject -Class Win32_LogicalShareSecuritySetting | Sort-Object Name | Where-Object Name -eq $ShareName
 } else {
  $ShareSec = Get-WmiObject -Class Win32_LogicalShareSecuritySetting | Sort-Object Name
 }

 $objlist=@()

 ForEach ($Shares in $ShareSec) {
  #Try to get the security descriptor
  $SecurityDescriptor = $Shares.GetSecurityDescriptor()

  #Iterate through each descriptor
  ForEach ($DACL in $SecurityDescriptor.Descriptor.DACL) {
   #Convert the current output into something more readable
   Switch ($DACL.AccessMask) {
    2032127 {$AccessMask = "FullControl"}
    1179785 {$AccessMask = "Read"}
    1180063 {$AccessMask = "Read, Write"}
    1179817 {$AccessMask = "ReadAndExecute"}
    -1610612736 {$AccessMask = "ReadAndExecuteExtended"}
    1245631 {$AccessMask = "ReadAndExecute, Modify, Write"}
    1180095 {$AccessMask = "ReadAndExecute, Write"}
    268435456 {$AccessMask = "FullControl (Sub Only)"}
    default {$AccessMask = $DACL.AccessMask}
    }
   #Convert the current output into something more readable
   Switch ($DACL.AceType) {
    0 {$AceType = "Allow"}
    1 {$AceType = "Deny"}
    2 {$AceType = "Audit"}
   }
   #Add to existing array
   $trusteedomain=$DACL.Trustee.Domain
   if ($trusteedomain) {$trusteedomain=$trusteedomain+"\"}
   $objlist+=New-Object PSObject -Property @{Name=$Shares.Name;AccountName=$($trusteedomain+$DACL.Trustee.Name);AccessRight=$AccessMask;AccessControlType=$AceType}
  }
 }
 $objlist
}
Function Get-WindowsShareOld {
 Param (
  $ServerName
 )
 if ($ServerName) {
  $wmiresult=get-CimInstance win32_share -ComputerName $ServerName
 } else {
  $wmiresult=get-CimInstance win32_share
 }

 $wmiresult | ForEach-Object {

  if ( ! $_.Description ) {$Description="No Desc"} else {$Description=$_.Description}

  Write-Blank

  #Default admin share
  # if ( $_.Type -eq "2147483648" ) { Write-colored "darkgreen" "" ($_.Name,"(",$Description,") :",$_.Path) ; return }
  # IPC share

  if ($_.Type -eq "2147483651" ) { Write-colored "darkgreen" "" ($_.Name,"(",$Description,")") ; return }

  #Print Info
  Write-Colored -Color $defaultblue -NonColoredText "Share Name : " ($_.Name,"(",$Description,")")

  if ($ServerName) {$dnsname=$ServerName} else {$dnsname=$env:computerName}

  $ShareFullPath="\\"+([System.Net.Dns]::GetHostByName($dnsname)).HostName+"\"+$_.Name
  Write-Colored -Color $defaultblue -NonColoredText "Local Path : " $_.Path
  Write-Colored -Color $defaultblue -NonColoredText "Remote Path : " $ShareFullPath

  #Do not try to get share info on print share
  if ( $_.Name -eq "shared_printer" -and $Description -eq "shared_printer" ) { return }

  write-colored "Black" "[NTFS Rights]"
  Get-Rights $ShareFullPath

  write-colored "Black" "[Share Rights]"
  if ($ServerName) {
   Get-WindowsShareRights -ShareName $_.Name -ServerName $ServerName
  } else {
   Get-WindowsShareRights -ShareName $_.Name
  }
 }
}
Function Get-WindowsShare {
 Param (
  $ShareName
 )
 if ($ShareName) {
  $ShareList=get-CimInstance win32_share | Where-Object Name -eq $ShareName
 } else {
  $ShareList=get-CimInstance win32_share
 }
 $FQDN="\\"+([System.Net.Dns]::GetHostByName($env:computerName)).HostName+"\"

 $FullResult=@()

 $ShareList | ForEach-Object {

  $ShareRights=Get-WindowsShareRights $_.Name | ForEach-Object {
   if ($_.AccessControlType -eq "Allow") {
    "$($_.AccountName) ($($_.AccessRight))"
   } else {
    "$($_.AccountName) ($($_.AccessRight))[DENIED]"
   }
  }

  $FullResult+=[pscustomobject]@{
   Name=$_.Name
   Description=$_.Description
   Path=$_.Path
   FullPath=$FQDN+$_.Name
   NTFSRights=if ($_.Path) {Get-Rights ( $_.Path ) -Object} else {"N/A"}
   ShareRights=$ShareRights
  }
 }
 return $FullResult
}
#endregion SECTION : Share
#region SECTION : CopyManagement

Function CopyWithBITS {
 Param (
  [Parameter(Mandatory=$true)]$Source,
  [Parameter(Mandatory=$true)]$Destination
 )
 # Warning : Will not work with a user that is not logged in interactive mode :
 # https://docs.microsoft.com/en-us/windows/desktop/Bits/using-windows-powershell-to-create-bits-transfer-jobs
 #Remove PS Progress Bar
 # $ProgressPreference='SilentlyContinue'

 if ( ! (test-path $Source)) {
  write-Colored -Color "Red" -ColoredText "Unavailable source path : $Source"
  return
 }

 Try {
  $FullPath=(Resolve-Path $Source -ErrorAction Stop).ProviderPath
  write-colored -Color "Green" -ColoredText "Using path : $FullPath"
 } catch {
  write-Colored -Color "Red" -ColoredText "Error finding full path"
 }

 Import-Module BitsTransfer

 Get-ChildItem -Path $FullPath -Recurse -ErrorAction SilentlyContinue | Where-Object {$_.PSisContainer} | ForEach-Object {
  $CurrentFolder = $_.BaseName
  $spath = $_.FullName.Replace($FullPath,'')
  $C_SRC="$FullPath$spath"
  $C_DST="$Destination$spath"
  # $C_DST="$Destination"
  # write-host "$C_SRC To $C_DST"
  Progress "Currently copying " ($C_SRC,"To",$C_DST)
  New-Item -Type Directory $C_DST -Force | Out-Null
  try {
   Start-BitsTransfer -Source $C_SRC\*.* -Destination $C_DST -ErrorAction Stop -Description "Copying $C_SRC to $C_DST" -DisplayName "Current Folder `'$CurrentFolder`'"
  } Catch {
  write-Colored -Color "Red" -ColoredText $Error[0]
  }
 }
 ProgressClear
 Start-BitsTransfer $FullPath\*.* $Destination
}
#endregion SECTION : CopyManagement
#region SECTION : SCCM

Function Get-SCCMSiteCode {
 Param (
  $SCCMCODE,
  $SERVERNAME=$env:COMPUTERNAME
 )
 try {
  if ( ! $SCCMCODE ) { ($([WmiClass]"\\$SERVERNAME\ROOT\ccm:SMS_Client").getassignedsite()).sSiteCode }
  else { ($([WmiClass]"\\$SERVERNAME\ROOT\ccm:SMS_Client").SetAssignedSite($SCCMCODE)) | Out-Null}
 } catch { return $false }
}
Function Get-SCCMInfo {
 if ( ! (Get-SCCMSiteCode) ) {$color="red" ; $sitecode="N/A"} else {$color=$defaultblue ; $sitecode=(Get-SCCMSiteCode)}
 $alignsize=20
 Write-Colored -Color $Color -NonColoredText (Align -Variable "SCCM Site Code" -Size $alignsize -Ending " : ") $sitecode
 try {
  $SCCMVersion=(Get-CimInstance -ErrorAction "Stop" -Namespace root\ccm -ClassName SMS_Client).clientversion
  $color=$defaultblue
 } catch {
  $SCCMVersion="SCCM Client not installed"
  $color="red"
 }
 Write-Colored -Color $Color -NonColoredText (Align -Variable "SCCM Client Version" -Size $alignsize -Ending " : ") $SCCMVersion
}
#endregion SECTION : SCCM
#region SECTION : License Management

Function Set-WindowsLicense {
 Param (
  $computer = $env:computername,
  $key
 )
 if (((Get-ActivationStatus).Status -eq "Licensed")) {write-host -foregroundcolor Green "$computer is already activated" ; return}
 if (! ($key)) {write-host -foregroundcolor Red "A key is mandatory" ; return}
 if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
  $service = Get-CimInstance "SoftwareLicensingService" -computername $computer
  Invoke-CimMethod -InputObject $service -MethodName InstallProductKey -Arguments @{ProductKey=$key}
 } else {
  $service = Get-WmiObject -query "select * from SoftwareLicensingService" -computername $computer
  $service.InstallProductKey($key) | Out-Null
  $service.RefreshLicenseStatus() | Out-Null
 }
 if (((Get-ActivationStatus).Status -ne "Licensed")) {write-host -foregroundcolor Red "$computer is not activated" ; return}
}
#endregion SECTION : License Management
#region SECTION : Kaspersky

Function Get-KasperskyStatus {
 Param (
  $KasperskyPath="${env:ProgramFiles(x86)}\Kaspersky Lab\NetworkAgent\"
 )
 if ( ! (Assert-IsAdmin) ) {Write-host -ForegroundColor "red" "You must be admin to run this command"; return}
 if ( ! (test-path $KasperskyPath)) { write-Colored -Color "Red" -ColoredText "Unavailable path : $KasperskyPath" ; return }

 $command=$KasperskyPath+"klnagchk.exe"
 & $command
}
Function Set-KasperskyServer {
 Param (
  [Parameter(Mandatory=$true)]$ServerIP, # Kaspersky Serveur IP
  $KasperskyPath="${env:ProgramFiles(x86)}\Kaspersky Lab\NetworkAgent\"
 )
 if ( ! (Assert-IsAdmin) ) {Write-host -ForegroundColor "red" "You must be admin to run this command"; return}
 if ( ! (test-path $KasperskyPath)) { write-Colored -Color "Red" -ColoredText "Unavailable path : $KasperskyPath" ; return }

 $command=$KasperskyPath+"klmover.exe"
 &$command -address $ServerIP
}
Function Set-KasperskyCert {
 Param (
  $CertLocation="$iClic_TempPath\klserver.cer",
  $KasperskyPath="${env:ProgramFiles(x86)}\Kaspersky Lab\NetworkAgent\"
 )
 # Cert location on server %ALLUSERSPROFILE%\Application Data\KasperskyLab\adminkit\1093\cert
 if ( ! (Assert-IsAdmin) ) {Write-host -ForegroundColor "red" "You must be admin to run this command"; return}
 if ( ! (test-path $KasperskyPath)) { Write-host -ForegroundColor "red" "Unavailable path : $KasperskyPath" ; return }

 $command=$KasperskyPath+"klmover.exe"
 &$command -cert $CertLocation
}
Function Update-KasperskyDatabase {
 param(
  $S_Name=$env:COMPUTERNAME,
  $logfile=$([environment]::GetEnvironmentVariable("temp","machine"))+'\kes_std.log',
  $avpPath="${env:ProgramFiles(x86)}\Kaspersky Lab\Kaspersky Endpoint Security *\",
  $TaskName="Workstation - Install"
 )
 Invoke-Command -ErrorAction Stop -computername $S_Name -ArgumentList $logfile,$avpPath,$TaskName -ScriptBlock {
  $logfile=$args[0]
  $avpPath=$args[1]
  $TaskName=$args[2]
  start-process -WorkingDirectory $avpPath -FilePath "$avpPath\avp.com" -ArgumentList "status" -NoNewWindow -Wait -RedirectStandardOutput $logfile
  $UpdateName=(get-content $logfile | Select-String $TaskName).Line.Trim().split()[0]
  if ($UpdateName) {
   start-process -WorkingDirectory $avpPath -FilePath "$avpPath\avp.com" -ArgumentList "start $UpdateName" -NoNewWindow -Wait -RedirectStandardOutput $logfile
   get-content $logfile
  } else {
   write-host -foregroundcolor "Red" "Error while checking for task name"
  }
 }
}
Function Connect-Kaspersky { #Connect to the API
 Param (
  $KLUser=$env:USERNAME,
  $KLDomain=$env:USERDOMAIN,
  [Parameter(Mandatory=$true)]$KLServerFull #Kaspersky FQDN
 )

 $ErrorActionPreference='Stop'

 $KLUserEncoded=Convert-StringToBase64UTF8 $KLUser
 $KLPassword=$(read-host -AsSecureString "Enter $KLUser password")
 $KLPasswordEncoded=Convert-StringToBase64UTF8 $(ConvertFrom-SecureString $KLPassword -AsPlainText)
 $KLDomainEncoded=Convert-StringToBase64UTF8 $KLDomain

 $url = "https://$($KLServerFull):13299/api/v1.0/login"
 $Authentheaders = @{
 "Authorization" = "KSCBasic user=`"$KLUserEncoded`", pass=`"$KLPasswordEncoded`", domain-str=`"$KLDomainEncoded`", internal=`"0`""
 "Content-Type" = "application/json"
 "Accept-Encoding" = "gzip, deflate"
# "X-KSC-VServer" = $KLServerEncoded
 # "Content-Length" = 2
 }
 Try {
  $ReturnValue=Invoke-WebRequest -Method POST -Uri $url -SkipCertificateCheck -Header $Authentheaders -SessionVariable 'Session'
  if ($ReturnValue.StatusCode -eq '200') {return $Session} else {Return $ReturnValue.RawContent}
 } Catch {
  Write-Host -ForegroundColor Red $Error[0]
 }
}
#endregion SECTION : Kaspersky
#region SECTION : Protocol & Cipher

Function Get-Protocols {
 $ProtocolList = [enum]::GetNames([Net.SecurityProtocolType])
 $ProtocolList | ForEach-Object {
  $Protocol=$_
  if ($Protocol -eq 'SystemDefault') {return}
  $ProtocolFolder=switch ($Protocol) {
   Ssl2 {"SSL 2.0"}
   Ssl3 {"SSL 3.0"}
   tls {"TLS 1.0"}
   tls11 {"TLS 1.1"}
   tls12 {"TLS 1.2"}
   tls13 {"TLS 1.3"}
   default {"Unknown"}
  }
  if ($ProtocolFolder -eq "Unknown") {write-host -ForegroundColor Red "$Protocol is unknown, please check" ; return}
  $S_RegKey="HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$ProtocolFolder\Server"
  $C_RegKey="HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$ProtocolFolder\Client"
  $S_ForcedEnabled = Try {(get-ItemProperty -path $S_RegKey -Name "Enabled" -ErrorAction Stop).Enabled} catch {"Default"}
  $S_ForceDisabled = Try {(Get-ItemProperty -path $S_RegKey -Name "DisabledByDefault" -ErrorAction Stop).DisabledByDefault} catch {"Default"}
  $C_ForcedEnabled = Try {(get-ItemProperty -path $C_RegKey -Name "Enabled" -ErrorAction Stop).Enabled} catch {"Default"}
  $C_ForceDisabled = Try {(Get-ItemProperty -path $C_RegKey -Name "DisabledByDefault" -ErrorAction Stop).DisabledByDefault} catch {"Default"}
 [pscustomobject]@{Name="$Protocol";REG="$ProtocolFolder";Server_Enabled=$S_ForcedEnabled;Server_DisabledByDefault=$S_ForceDisabled;Client_Enabled=$C_ForcedEnabled;Client_DisabledByDefault=$C_ForceDisabled}
 }
}
Function Get-Cipher {
  #Starting with Windows 10 or Windows 2016 we can use Disable-TlsCipherSuite / Get-CipherSuite
  $AdvancedCmdLine=$(get-command Get-TlsCipherSuite -ErrorAction SilentlyContinue)
  if ($AdvancedCmdLine) {
   $CipherListFull=(Get-TlsCipherSuite).Name
  } else {
   $CipherListFull=(Get-ItemProperty -ErrorAction Stop -path 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002' -Name 'Functions').Functions
  }
  #Print Cipher List
  $CipherListFull
}
Function Update-ProtocolsAndCipher {
 Param (
  $ProtocolToDisable=@("PCT 1.0","SSL 2.0","SSL 3.0","TLS 1.0","TLS 1.1"),
  $CipherToDisable=@("*RC4*","*MD5*","*3DES*"),
  [Switch]$DisableClientProtocol,
  [switch]$NoQuestion
 )
 write-host -ForegroundColor Magenta "[PROTOCOLS]"

 $ProtocolToDisable | ForEach-Object {
  $Protocol=$_
  #Server
  $RegKey="HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$Protocol\Server"
  try {
   New-Item -ErrorAction STOP -force $RegKey | out-null
   Set-ItemProperty -path $RegKey -Name "Enabled" -Value "0" -Type DWord
   Set-ItemProperty -path $RegKey -Name "DisabledByDefault" -Value "1" -Type DWord
   write-host -foregroundcolor "DarkGreen" "Protocol $protocol disabled (Server)"
  } catch {
   write-host -foregroundcolor "Red" "Protocol $protocol not disabled (Server) - $($Error[0])"
  }
  # (Do not disable the client part as this will remove the possibility to use it to connect to other system)
  if ($DisableClientProtocol) {
   #Client
   $RegKey="HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$Protocol\Client"
   try {
    New-Item -ErrorAction STOP -force $RegKey | out-null
    Set-ItemProperty -path $RegKey -Name "Enabled" -Value "0" -Type DWord
    Set-ItemProperty -path $RegKey -Name "DisabledByDefault" -Value "1" -Type DWord
    write-host -foregroundcolor "DarkGreen" "Protocol $protocol disabled (Client)"
   } catch {
    write-host -foregroundcolor "Red" "Protocol $protocol not disabled (Client) - $($Error[0])"
   }
  }
 }

 write-host -ForegroundColor Magenta "[CIPHERS]"

 #Init Var
 $CipherListToRemove=@()
 $CipherListToReplace=@()
 $Marker=0

 #Starting with Windows 10 or Windows 2016 we can use Disable-TlsCipherSuite / Get-CipherSuite
 $AdvancedCmdLine=$(get-command Get-TlsCipherSuite -ErrorAction SilentlyContinue)

 write-host -ForegroundColor DarkGreen "Current Cipher List"
 if ($AdvancedCmdLine) {
  $CipherListFull=(Get-TlsCipherSuite).Name
 } else {
  $CipherListFull=(Get-ItemProperty -ErrorAction Stop -path 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002' -Name 'Functions').Functions
  $CipherListToReplace=$CipherListFull
 }
 #Print Cipher List
 $CipherListFull

 $CipherToDisable | ForEach-Object {
  $Cipher=$_
  write-host -foregroundcolor "DarkGreen" "Checking cipher `'$Cipher`' : " -NoNewline
  if ($CipherListFull | Where-Object {$_ -like "$Cipher"}) {
   write-host -foregroundcolor "DarkYellow" "Cipher will be removed"
   $Marker++
   if ($AdvancedCmdLine) {
    $CipherListToRemove += $CipherListFull | Where-Object {$_ -like "$Cipher"}
   } else {
    $CipherListToReplace = $CipherListToReplace -split "," | Where-Object {$_ -notlike $Cipher}
   }
  } else {
   write-host -foregroundcolor "Cyan" "Cipher not present"
  }
 }

 if ($Marker -gt 0) {
  write-host -ForegroundColor "Green" "Nothing to do"
 } else {
  if ($AdvancedCmdLine) {
   write-host -ForegroundColor "Yellow" "Following Cipher will be removed"
   $CipherListToRemove
  } else {
   write-host -ForegroundColor "Yellow" "Cipher list will be replaced by the following"
   $CipherListToReplace
  }
  #Add manual validation
  if (! $NoQuestion) {
   write-host
   # Ask for validation
   $Answer=Question "Please confirm the action" "0"
   if (! $Answer) {write-host -foregroundcolor "Yellow" "Canceled" ; return}
  }
  Try {
   if ($AdvancedCmdLine) {
    $CipherListToRemove | ForEach-Object {
     write-host -foregroundcolor "DarkGreen" "Removing cipher $($_)"
     Disable-TlsCipherSuite $_ -ErrorAction SilentlyContinue
    }
   } else {
    # Update Cipher Suite
    $CipherListToReplace=$CipherListToReplace -join(',')
    Set-ItemProperty -ErrorAction Stop -Force -path 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002' -name 'Functions' -value $CipherListToReplace | Out-Null
   }
  } catch {
   write-host -foregroundcolor "Red" $error[0]
  }
 }
}
#endregion SECTION : Protocol & Cipher
#region SECTION : Remote

Function RunRemoteWMI {
 Param (
  $server=$($env:COMPUTERNAME),
  $processName = 'notepad'
 )
 #Run app remotely using WMI
 $Arguments=@{
  CommandLine=$processName;
  # CurrentDirectory = $null;
 }
 $process = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments $Arguments -ComputerName $server
 write-host "Return value : $($process.ReturnValue) | PID : $($process.ProcessID)"
}
Function RunLocalWMI {
 Param (
  $command = "notepad.exe"
 )
 #Run app localy using WMI
 $process = [WMICLASS]"\\$($env:computername)\ROOT\CIMV2:win32_process"
 $result = $process.Create($command)
 write-host "Return value : $($result.ReturnValue)"
}
Function RunRemotePS {
 Param (
  $server=$($env:computername),
  $processName = 'notepad',
  [PSCredential]$credential
 )
 if ($credential) {
   $remoteSession = New-PSSession -ComputerName $server -credential $credential
  } else {
   $remoteSession = New-PSSession -ComputerName $server
  }
 $command = 'Start-process ' + $processName + ';'
 Invoke-Command -Session $remoteSession -ScriptBlock  ([ScriptBlock]::create($command))
}
Function Remote {
 Param (
  $ComputerName,
  $Port,
  [PSCredential]$Credential,
  [switch]$ForceNewSession=$false,
  [Switch]$CredSSP,
  [Switch]$UseSSL,
  [Switch]$IgnoreCACheck, #For SSL With Autosigned)
  $SessionTimeout="00:00:05",
  $PsVersion
 )
 try {

 # If port is not set then use default port depending on SSL or not.
 if (! $Port) { if ($UseSSL) { $Port = 5986 } else { $Port = 5985 } }

  # PsVersion : To check available PS version on remote : (Get-PSSessionConfiguration).Name
  # To register other PS Version : Enable-PSRemoting
  # To remove older PS Version : Unregister-PSSessionConfiguration PowerShell.7.0.0-rc.2
  # To install New PS Version : Install-Powershell

  #Set Defaults Options
  $SessionOption=New-PSSessionOption
  $SessionOption.MaximumConnectionRedirectionCount=1
  $SessionOption.OperationTimeout=$SessionTimeout
  $SessionOption.OpenTimeout=$SessionTimeout
  $SessionOption.CancelTimeout=$SessionTimeout

  #For SSL with self signed certificates
  if ($IgnoreCACheck) { $SessionOption.SkipCACheck=$true }

  if (! $ForceNewSession) {
   #BUG : when using -Computername does not work with non admin session (?)
   # $SessionID=$(Get-PSSession -ComputerName $ComputerName -State 'Opened' -ErrorAction SilentlyContinue | Sort-Object ID | Select-Object -Last 1)
   $SessionID=$(Get-PSSession -ErrorAction SilentlyContinue | Where-Object {($_.ComputerName -eq $ComputerName) -and ($_.State -eq "Opened")} | Sort-Object ID | Select-Object -Last 1)
   if ($SessionID) {
    write-host -foregroundcolor "Cyan" "Using existing connexion (use -ForceNewSession to force new session)"
    Enter-PSSession -ErrorAction Stop $SessionID ; return
   }
  }

  $PSSessionParams = @{
   ErrorAction = "Stop" ;
   ComputerName = $ComputerName ;
   Port = $Port ;
   SessionOption = $SessionOption ;
  }

  if ($PsVersion) {$PSSessionParams.Add("ConfigurationName",$PsVersion)}
  if ($Credential) {$PSSessionParams.Add("credential",$Credential)}
  #CredSSP Allows Second Hop (network access from remote session) but requires credential - Also requires FQDN
  if ($CredSSP) {
   if (! $Credential) {throw "Credentials are mandatory for CredSSP"}
   $PSSessionParams.Add("Authentication","CredSSP")
  }
  if ($UseSSL) {$PSSessionParams.Add("UseSSL",$True)}

  #Create Connection
  $session = New-PSSession @PSSessionParams

  Invoke-Command -ErrorAction Stop -FilePath $profile.AllUsersAllHosts -Session $session
  Enter-PSSession -ErrorAction Stop -Session $session
 } catch {
  write-host -foregroundcolor "Red" $Error[0]
 }
}
Function Send-RemoteCommand {
 Param (
  $ComputerName,
  $CommandLine,
  $SessionTimeout="00:00:05",
  $ScriptSourcePath=$profile.AllUsersAllHosts
 )
 if (! (Test-Path $ScriptSourcePath)) {
  New-Item -ItemType file $ScriptSourcePath
 }
 $ErrorActionPreference = 'Stop'
 Try {
  $SessionOption=New-PSSessionOption
  $SessionOption.MaximumConnectionRedirectionCount=1
  $SessionOption.OperationTimeout=$SessionTimeout
  $SessionOption.OpenTimeout=$SessionTimeout
  $SessionOption.CancelTimeout=$SessionTimeout

  $session = New-PSSession -ComputerName $ComputerName -SessionOption $SessionOption
  invoke-Command -FilePath $ScriptSourcePath -Session $session
  invoke-Command -Session $session -ArgumentList $CommandLine -ScriptBlock { Invoke-Expression $Args[0] }
  Remove-PSSession $session
 } Catch {
  write-host -ForegroundColor 'Red' "Error on computer $ComputerName : $($Error[0])"
 }
}
#endregion SECTION : Remote
#region SECTION : VMware

Function Get-VMLic {
 Param (
  [Parameter(Mandatory=$true)]$vCenterServer # vCenter FQDN
 )
 $vCenterConnexion=$global:defaultviserver
 if (! $vCenterConnexion) {
  $vCenterConnexion=connect-VIServer $vCenterServer -Protocol https -WarningAction silentlyContinue
 }
 (Get-View licensemanager).licenses | Select-Object Name,LicenseKey,Total,Used,
  @{Name="Label";Expression={$_.Labels | Select-Object -expand Value}},
  @{Name="ExpirationDate";Expression={$_.Properties  | Where-Object { $_.key -eq "expirationDate" } | Select-Object -ExpandProperty Value }},
  @{Name="Features";Expression={ ($_.Properties | Where-Object { $_.key -eq "feature" } | Select-Object -ExpandProperty Value).value -join "," }}
}
Function Get-VMAutoUpdateStatus {
 Param (
  $VMName,
  [Parameter(Mandatory=$true)]$vCenterServer # vCenter FQDN
 )
 $vCenterConnexion=$global:defaultviserver
 if (! $vCenterConnexion) {
  $vCenterConnexion=connect-VIServer $vCenterServer -Protocol https -WarningAction silentlyContinue
 }
 if ($VMName) {
  Get-VM $VMName | Get-View | Select-Object Name,@{N='ToolsUpgradePolicy';E={$_.Config.Tools.ToolsUpgradePolicy } }
 } else {
  Get-VM | Get-View | Select-Object Name,@{N='ToolsUpgradePolicy';E={$_.Config.Tools.ToolsUpgradePolicy } }
 }
}
Function Set-VMToolsAutoUpdate {
 Param (
  $VMName,
  [ValidateSet('upgradeAtPowerCycle','Manual')]$Status='Manual',
  [Parameter(Mandatory=$true)]$vCenterServer # vCenter FQDN
 )
 $vCenterConnexion=$global:defaultviserver
 if (! $vCenterConnexion) {
  $vCenterConnexion=connect-VIServer $vCenterServer -Protocol https -WarningAction silentlyContinue
 }
 try {
  if (! $VMName) {throw "VM Name is required"}
  $VMConfig = Get-View -VIObject (Get-VM $VMName) -ErrorAction Stop
  $vmConfigSpec = New-Object VMware.Vim.VirtualMachineConfigSpec
  $vmConfigSpec.Tools = New-Object VMware.Vim.ToolsConfigInfo
  $vmConfigSpec.Tools.ToolsUpgradePolicy = $Status
  $VMConfig.ReconfigVM($vmConfigSpec)
 } catch {
  write-host -foregroundcolor "Red" $Error[0]
 }
}
Function Set-VMToolsSyncTime {
 Param (
  $VMName,
  [switch]$Enable=$false,
  [Parameter(Mandatory=$true)]$vCenterServer # vCenter FQDN
 )
 $vCenterConnexion=$global:defaultviserver
 if (! $vCenterConnexion) {
  $vCenterConnexion=connect-VIServer $vCenterServer -Protocol https -WarningAction silentlyContinue
 }
 try {
  if (! $VMName) {throw "VM Name is required"}
  $VMConfig = Get-View -VIObject (Get-VM $VMName) -ErrorAction Stop
  $vmConfigSpec = New-Object VMware.Vim.VirtualMachineConfigSpec
  $vmConfigSpec.Tools = New-Object VMware.Vim.ToolsConfigInfo
  $vmConfigSpec.Tools.SyncTimeWithHost = $Enable
  $VMConfig.ReconfigVM($vmConfigSpec)
 } catch {
  write-host -foregroundcolor "Red" $Error[0]
 }
}
Function Connect-vCenter {
 Param (
  [Parameter(Mandatory=$true)]$vCenterServer, # vCenter FQDN
  [Switch]$Verbose
 )
 $vCenterConnexion=$global:defaultviserver
 if (! $vCenterConnexion) {
  $vCenterConnexion=connect-VIServer $vCenterServer -Protocol https -WarningAction silentlyContinue
 }
 if ($Verbose) {Return $vCenterConnexion}
}
#endregion SECTION : VMware
#region SECTION : Captures

Function Get-BufferContentToTxt {
 #Must clear window before function and must send the output to a file (>file.txt)
 if ($host.Name -ne "ConsoleHost"){ write-host -ForegroundColor Red "This script runs only in the console host. You cannot run this script in $($host.Name)." ; exit -1}

 # Initialize string builder.
 $textBuilder = new-object system.text.stringbuilder
 # Grab the console screen buffer contents using the Host console API
 $bufferWidth = $host.ui.rawui.BufferSize.Width
 $bufferHeight = $host.ui.rawui.CursorPosition.Y
 $rec = new-object System.Management.Automation.Host.Rectangle 0,0,($bufferWidth - 1),$bufferHeight
 $buffer = $host.ui.rawui.GetBufferContents($rec)
 # Iterate through the lines in the console buffer.
 for($i = 0; $i -lt $bufferHeight; $i++) {
  for($j = 0; $j -lt $bufferWidth; $j++) { $cell = $buffer[$i,$j] ; $null = $textBuilder.Append($cell.Character) }
  $null = $textBuilder.Append("`r`n")
 }
 return $textBuilder.ToString()
}
Function Get-ConsoleBuffer {
 # Found but heavily modified from http://blogs.msdn.com/b/powershell/archive/2009/01/11/colorized-capture-of-console-screen-in-html-and-rtf.aspx
 # Usage example : clear ; Get-CheckListWindows ; Get-ConsoleBuffer -full -preview
 #region header
 param (
  [string]$Path = "$env:temp\$($env:computername)-console-$(Get-Date -uformat '%Y%m%d').",
  [switch]$Full,
  [switch]$Preview,
  [bool]$_boolFull = $false,
  [bool]$_boolPreview = $false
 );
 #endregion
 #region html functions
 Function Set-HtmlColor ($color) {
  # The Windows PowerShell console host redefines DarkYellow and DarkMagenta colors and uses them as defaults.
 # The redefined colors do not correspond to the color names used in HTML, so they need to be mapped to digital color codes.
  if ($color -eq "DarkYellow") { "#eeedf0"; }
  elseif ($color -eq "DarkMagenta") { "#012456"; }
  else { $color; }
 }
 Function Add-HtmlSpan ($Text, $ForegroundColor = "DarkYellow", $BackgroundColor = "DarkMagenta") {
  $ForegroundColor= Set-HtmlColor $ForegroundColor;
  $BackgroundColor= Set-HtmlColor $BackgroundColor;
  $node = $script:xml.CreateElement("span");
  $node.SetAttribute("style", "font-family:Courier New;color:$ForegroundColor;background:$backgroundColor");
  $node.InnerText = $text;
  $script:xml.LastChild.AppendChild($node) | Out-Null;
 }
 Function Add-HtmlBreak { $script:xml.LastChild.AppendChild($script:xml.CreateElement("br")) | Out-Null; }
 #endregion

 #region core code

 # Check the host name and exit if the host is not the Windows PowerShell console host.
 if ($host.Name -ne "ConsoleHost") { Write-Warning "$((Get-Variable -ValueOnly -Name MyInvocation).MyCommand)runs only in the console host. You cannot run this script in $($Host.Name)."; return; }

 # handle [switch] parameters in nested functions
 if (!$Full) { $Full = $_boolFull; }
 if (!$Preview) { $Preview = $_boolPreview; }

 # initialize document name and object
 [xml]$script:xml = "<pre style='MARGIN: 0in 10pt 0in;line-height:normal' />";
 $Path += "html";

 # Grab the console screen buffer contents using the Host console API.
 $bufferWidth = $Host.UI.RawUI.BufferSize.Width
 $bufferHeight = $Host.UI.RawUI.CursorPosition.Y

 # Line at which capture starts is either top of buffer or top of window.
 if ($Full) { $startY = 0; } elseif (($startY -eq $bufferHeight - $Host.UI.RawUI.WindowSize.Height) -lt 0) { $startY = 0; }

 $rec = New-Object System.Management.Automation.Host.Rectangle 0,$startY,($bufferWidth - 1),$bufferHeight
 $buffer = $Host.UI.RawUI.GetBufferContents($rec);

 # Iterate through the lines in the console buffer.
 for($i = 0; $i -lt $bufferHeight; $i++) {
  $stringBuilder = New-Object System.Text.StringBuilder;

  # Track the colors to identify spans of text with the same formatting.
  $currentForegroundColor = $buffer[$i, 0].ForegroundColor;
  $currentBackgroundColor = $buffer[$i, 0].BackgroundColor;

  for($j = 0; $j -lt $bufferWidth; $j++) {
   $cell = $buffer[$i,$j];
   # If the colors change, generate an HTML span and append it to the HTML string builder.
   if (($cell.ForegroundColor -ne $currentForegroundColor) -or ($cell.BackgroundColor -ne $currentBackgroundColor)) {
    Add-HtmlSpan -Text $stringBuilder.ToString() -ForegroundColor $currentForegroundColor -BackgroundColor $currentBackgroundColor;
    # Reset the span builder and colors.
    $stringBuilder = New-Object System.Text.StringBuilder;
    $currentForegroundColor = $cell.ForegroundColor;
    $currentBackgroundColor = $cell.BackgroundColor;
   }
   $stringBuilder.Append($cell.Character) | Out-Null;
  }
  Add-HtmlSpan -Text $stringBuilder.ToString() -ForegroundColor $currentForegroundColor -BackgroundColor $currentBackgroundColor;
  Add-HtmlBreak;
 }

 & { $script:xml.OuterXml; } | Out-File -FilePath $Path -Encoding ascii;

 #Write name or Open file
 if (Test-Path -Path $Path) { if ($Preview) { <#Invoke-Item $Path#>; Invoke-Item $(($Path -split("\\") |Select-Object -skiplast 1) -join '\') } ; Write-StarLine ; write-centered $Path; Write-StarLine} else { Write-Warning "Unable to save to -Path $Path"; }
 #endregion
}
#endregion SECTION : Captures
#region SECTION : Tweak Windows

Function Remove-Windows10NonEnterpriseApps {
 $ApplistOnline = Get-AppXProvisionedPackage -online
 $Applist = Get-AppxPackage -AllUsers
 $AppToRemove=@("3DBuilder","MicrosoftSolitaireCollection","MicrosoftOfficeHub","OneNote","OneConnect",
                "WindowsFeedbackHub","Xbox","Print3D","SkypeApp","Microsoft3DViewer","Microsoft.People","StorePurchaseApp",
                "BingWeather","windowscommunicationsapps","WindowsMaps","Messaging","Wallet","ZuneMusic","ZuneVideo",
                "MixedReality.Portal","Sway","NetworkSpeedTest","BingNews","OfficeLens","Microsoft.YourPhone")
 # Ignore Package 'Microsoft.XboxGameCallableUI' since it cannot be removed
 $AppToIgnore=@("Microsoft.XboxGameCallableUI")
 $AppToRemove | ForEach-Object {
  $App=$_
  $ApplistOnline | Where-Object {$_.packagename -like "*$App*"} | ForEach-Object {
   try {
    write-Colored -Color "cyan" -NonColoredText "Removing Provisionned Package : " -ColoredText $_.PackageName -filepath $LogPath
    $_ | Remove-AppxProvisionedPackage -online | Out-Null
   } catch {
    write-Colored -Color "Red" -NonColoredText "App $App `: " -ColoredText $($error[0]) -filepath $LogPath
   }
  }
  $Applist | where-object {$_.name -like "*$App*"} | ForEach-Object {
   try {
    write-Colored "cyan" -NonColoredText "Removing Appx Package : " -ColoredText $_.Name -filepath $LogPath
    if (! $AppToIgnore.Contains($_.Name)) { Remove-AppxPackage $_ -AllUsers | Out-Null }
   } catch {
    write-Colored -Color "Red" -NonColoredText "Appx $App `: " -ColoredText $($error[0]) -filepath $LogPath
   }
  }
 }
}
Function Disable-Windows10UnusedServices {
 Get-Service | Where-Object {($_.Name -eq "OneSyncSvc") -or ($_.Name -eq "CDPUserSvc") -or ($_.Name -eq "MapsBroker") -or ($_.Name -eq "CDPSVC") } | Stop-Service -PassThru | Set-Service -StartupType Manual
 Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\CDPUserSvc*\" -Name Start -Value 4 | Out-Null
 set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\OneSyncSvc*\" -Name Start -Value 4 | Out-Null
}
Function Disable-Windows10Prefetch {
 Try {
  Set-RegKey -RegKey "HKLM:SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters" -Name "EnablePrefetcher" -Value "0" -Type "DWord"
 } catch {
  write-host -foregroundcolor "red" $error[0]
 }
 Try {Set-Service -ErrorAction "Stop" -Name "SysMain" -DisplayName "superfetch" -Status "Stopped" -StartupType "Manual"} catch {write-host -foregroundcolor "red" $error[0]}
}
Function Set-REGModsUser {
 $HKEYExplorer = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer'
 $HKEYExplorerAdvanced="$HKEYExplorer\Advanced"
 $ThumbsKey="HKCU:\Software\Policies\Microsoft\Windows\Explorer"

 #Disable Thumbs.db on network folders
 New-Item -force $ThumbsKey | Out-Null
 Set-ItemProperty -Path $ThumbsKey -Name DisableThumbsDBOnNetworkFolders -Value 1 | Out-Null

 #Folder Options
 Set-ItemProperty -Path $HKEYExplorerAdvanced -Name Hidden -Value 1
 Set-ItemProperty -Path $HKEYExplorerAdvanced -Name HideFileExt -Value 0
 Set-ItemProperty -Path $HKEYExplorerAdvanced -Name ShowSuperHidden -Value 1
 Set-ItemProperty -Path $HKEYExplorerAdvanced -Name SeparateProcess -Value 1
 Set-ItemProperty -Path $HKEYExplorerAdvanced -Name HideFileExt -Value 0
 Set-ItemProperty -Path $HKEYExplorerAdvanced -Name Start_ShowRun -Value 1
 Set-ItemProperty -Path $HKEYExplorerAdvanced -Name Start_ShowSetProgramAccessAndDefaults -Value 0
 Set-ItemProperty -Path $HKEYExplorerAdvanced -Name LaunchTo -Value 1

 #Disable ShortcutTo on new shortcut
 Set-ItemProperty -Path $HKEYExplorer -Name "link" -Value ([byte[]](0x00,0x00,0x00,0x00))

 #Show All icons in tray
 Set-ItemProperty -Path $HKEYExplorer -Name EnableAutoTray -Value 0

 #Lock Taskbar
 Set-ItemProperty -Path $HKEYExplorerAdvanced -Name TaskbarSizeMove -Value 0
}
Function Set-REGModsMachine {
 if ( ! (Assert-IsAdmin) ) {Write-host -ForegroundColor "red" "You must be admin to run this command"; return}
 #Enable FastBoot
 Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" -Name HiberbootEnabled -Value 1
 #Disable Screensaver
 Disable-ScreenSaver
 #Enable Verbose startup/shutdown
 $RegKey="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
 Set-ItemProperty -path $RegKey -Name "VerboseStatus" -Value "1" -Type DWord -Force | Out-Null
}
Function Set-REGModsMachineRemoveMyPCFolders {
 #64Bits Remove All User Folders In This PC
 #Music
 remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{3dfdf296-dbec-4fb4-81d1-6a3438bcf4de}]"
 remove-Item -Path "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{3dfdf296-dbec-4fb4-81d1-6a3438bcf4de}]"
 #Downloads
 remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{088e3905-0323-4b02-9826-5d99428e115f}]"
 remove-Item -Path "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{088e3905-0323-4b02-9826-5d99428e115f}]"
 #Pictures
 remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{24ad3ad4-a569-4530-98e1-ab02f9417aa8}]"
 remove-Item -Path "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{24ad3ad4-a569-4530-98e1-ab02f9417aa8}]"
 #Videos
 remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a}]"
 remove-Item -Path "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a}]"
 #Documents
 remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{d3162b92-9365-467a-956b-92703aca08af}]"
 remove-Item -Path "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{d3162b92-9365-467a-956b-92703aca08af}]"
 #Desktop
 remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}]"
 remove-Item -Path "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}]"
}
Function Set-REGModsMachineDisableAdminShares {
 Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name LocalAccountTokenFilterPolicy -Value 1
}
Function Clear-IconCache {
 Stop-Process explorer.exe
 Remove-Item $Env:LOCALAPPDATA\IconCache.db
 Remove-Item $Env:LOCALAPPDATA\Microsoft\Windows\Explorer\iconcache*
}
Function Update-TimeZone {

 $Tmp_TimeZone=(Get-TimeZone).DisplayName
 write-host "Current TimeZone : [$Tmp_TimeZone] | $(get-date)"
 $Tmp_Value=read-host "Press enter to keep current any other key to update timezone"
 if (!($Tmp_Value)) {return}

 $TimeZoneList=Get-TimeZone -ListAvailable
 Write-StarLine "-"
 $Count=0 ; $TimeZoneList | ForEach-Object {write-host "[$Count] - $($_.DisplayName)" ; $Count++}
 Write-StarLine "-"
 $Tmp_Value=read-host "TimeZone | Enter ID [*] of timezone"

 if (!($Tmp_Value)) {return}

 $Tmp_TimeZone=$TimeZoneList[$Tmp_Value]
 if (! $Tmp_TimeZone) {write-host -foregroundcolor "red" "Value not found" ; return}

 Write-StarLine
 Write-Host -foregroundcolor "Cyan" "This key will be used : $($Tmp_TimeZone.DisplayName)"
 $Answer=read-host "Press 'Y' to confirm above information, any other key will cancel the process"
 Write-StarLine
 if ($Answer -eq "Y") {Set-TimeZone -ID $Tmp_TimeZone.ID}
}
Function Set-MemoryDump {
 Param(
 [ValidateSet("Full","None","Small","Kernel","Auto")][String]$DumpType="None"
 )
 switch ($DumpType) {
   "None" {$D_Type="0"; break}
   "Full" {$D_Type="1"; break}
   "Kernel" {$D_Type="2"; break}
   "Small" {$D_Type="3"; break}
   "Auto" {$D_Type="7"; break}
 }
 wmic RECOVEROS set DebugInfoType = $D_Type | out-null
 wmic RECOVEROS set AutoReboot = true | out-null
}
Function Set-FirewallRules {
 Configure-SMRemoting.exe -Enable | Out-Null
 Set-NetFirewallRule -DisplayGroup "Remote Event Log Management" -Enabled True -PassThru | Out-Null
 # Set-NetFirewallRule -DisplayGroup 'Windows Management Instrumentation (WMI)' -Enabled true -PassThru | Out-Null
 Set-NetFirewallRule -DisplayGroup "File and Printer Sharing" -Enabled True -PassThru | Out-Null
}
Function Set-RDPNLA {
 if ( ! (Assert-IsAdmin) ) {Write-host -ForegroundColor "red" "You must be admin to run this command"; return}
 #Only ticks checkbox (if available)
 Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value "0" | Out-Null
 Enable-NetFirewallRule -DisplayGroup "Remote Desktop"
 if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
  $RDPClass=Get-CimInstance -classname "Win32_TSGeneralSetting" -Namespace root\cimv2\terminalservices -Filter "TerminalName='RDP-tcp'"
  Invoke-CimMethod -InputObject $RDPClass -MethodName SetEncryptionLevel -Arguments @{MinEncryptionLevel=4} | Out-Null
  Invoke-CimMethod -InputObject $RDPClass -MethodName SetSecurityLayer -Arguments @{SecurityLayer=2} | Out-Null
  Invoke-CimMethod -InputObject $RDPClass -MethodName SetUserAuthenticationRequired -Arguments @{UserAuthenticationRequired=1} | Out-Null
 } else {
  (Get-WmiObject -class "Win32_TSGeneralSetting" -Namespace root\cimv2\terminalservices -Filter "TerminalName='RDP-tcp'").SetUserAuthenticationRequired(1)
  #Modifies all RDP-TCP Configuration
  $RegKey="HKLM:\SYSTEM\CurrentControlSet\Control\Terminal*Server\WinStations\RDP-TCP\"
  Set-RegKey -RegKey $RegKey -Name "MinEncryptionLevel" -Value "4" -Type "DWord"
  Set-RegKey -RegKey $RegKey -Name "UserAuthentication" -Value "1" -Type "DWord"
  Set-RegKey -RegKey $RegKey -Name "SecurityLayer" -Value "2" -Type "DWord"
 }
}
Function Set-NumlockOnStart {
 New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS |Out-Null
 Set-ItemProperty -ErrorAction SilentlyContinue -Path "HKU:\.DEFAULT\Control Panel\Keyboard" -Name InitialKeyboardIndicators -Value 2
}
Function Disable-NetbiosAndLMHostSearch {
 #Disable LMhostSearch
 $regkey = "HKLM:SYSTEM\CurrentControlSet\services\NetBT\Parameters"
 Set-ItemProperty -Path "$regkey\" -Name EnableLMHOSTS -Value 0
 #Disable Netbios
 # Using Reg :
 # Get-ChildItem "$regkey\Interfaces" |ForEach-Object {
 #  Set-ItemProperty -Path "$regkey\Interfaces\$($_.pschildname)" -Name NetbiosOptions -Value 2
 # }
 # Using CIM
 Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object {$_.TcpipNetbiosOptions -or ($_.TcpipNetbiosOptions -eq 0)} | ForEach-Object {
   Invoke-CimMethod -InputObject $_ -MethodName SetTcpipNetbios -Arguments @{TcpipNetbiosOptions=2} | Out-Null
 }
}
Function ConfigureMemoryDump {
 wmic RECOVEROS set DebugInfoType = 0 | out-null
 wmic RECOVEROS set AutoReboot = true | out-null
}
Function Enable-RDP {
 Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value "0" | Out-Null
 Enable-NetFirewallRule -DisplayGroup "Remote Desktop" | Out-Null
 (Get-WmiObject -class "Win32_TSGeneralSetting" -Namespace root\cimv2\terminalservices -Filter "TerminalName='RDP-tcp'").SetUserAuthenticationRequired(1) | Out-Null
}
Function Disable-PSTelemetry {
 [Environment]::SetEnvironmentVariable('POWERSHELL_TELEMETRY_OPTOUT','1',"Machine")
}
Function Clear-Windows {
 $DwordList = @(
  "Active Setup Temp Folders",
  "BranchCache",
  "Content Indexer Cleaner",
  "D3D Shader Cache",
  "Delivery Optimization Files",
  "Device Driver Packages",
  "Diagnostic Data Viewer database files",
  "Downloaded Program Files",
  "Internet Cache Files",
  "Language Pack",
  "Offline Pages Files",
  "Old ChkDsk Files",
  "Previous Installations",
  "Recycle Bin",
  "Service Pack Cleanup",
  "Setup Log Files",
  "System error memory dump files",
  "System error minidump files",
  "Temporary Files",
  "Temporary Setup Files",
  "Temporary Sync Files",
  "Thumbnail Cache",
  "Update Cleanup",
  "Upgrade Discarded Files",
  "User file versions",
  "Windows Defender",
  "Windows Error Reporting Files",
  "Windows ESD installation files",
  "Windows Upgrade Log Files")

 $SourceRegKey="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches\"
 $DwordList | ForEach-Object {
  $RegKey=$SourceRegKey+$_
  New-Itemproperty $RegKey -PropertyType "DWord" -Name 'StateFlags0666' -Value 2
 }
 #Add removal for all non selected values
 Start-Process -FilePath CleanMgr.exe -ArgumentList '/sagerun:666' -WindowStyle Hidden -Wait
}
Function Set-MSDTC {
 $RegKey="HKLM:\Software\Microsoft\MSDTC\"
 Set-RegKey -RegKey $RegKey -Name "AllowOnlySecureRpcCalls" -Value "0" -Type "DWord"
 Set-RegKey -RegKey $RegKey -Name "FallbackToUnsecureRPCIfNecessary" -Value "0" -Type "DWord"
 Set-RegKey -RegKey $RegKey -Name "TurnOffRpcSecurity" -Value "1" -Type "DWord"

 $RegKey="HKLM:\Software\Microsoft\MSDTC\Security\"
 Set-RegKey -RegKey $RegKey -Name "NetworkDtcAccess" -Value "1" -Type "DWord"
 Set-RegKey -RegKey $RegKey -Name "NetworkDtcAccessClients" -Value "1" -Type "DWord"
 Set-RegKey -RegKey $RegKey -Name "NetworkDtcAccessAdmin" -Value "1" -Type "DWord"
 Set-RegKey -RegKey $RegKey -Name "XaTransactions" -Value "1" -Type "DWord"
 Set-RegKey -RegKey $RegKey -Name "NetworkDtcAccessTransactions" -Value "1" -Type "DWord"
 Set-RegKey -RegKey $RegKey -Name "NetworkDtcAccessInbound" -Value "1" -Type "DWord"
 Set-RegKey -RegKey $RegKey -Name "NetworkDtcAccessOutbound" -Value "1" -Type "DWord"
 Set-RegKey -RegKey $RegKey -Name "LuTransactions" -Value "1" -Type "DWord"

 Restart-Service -displayname "Distributed Transaction Coordinator"
}
Function Get-MSDTC {
 $MSDTC_Security=Get-ItemProperty "HKLM:\Software\Microsoft\MSDTC\Security" 2>$null

 Format-TypeMSDTC $MSDTC_Security.NetworkDtcAccess "Network DTC Access"
 Format-TypeMSDTC $MSDTC_Security.NetworkDtcAccessClients "Client And Administration | Allow Remote Clients"
 Format-TypeMSDTC $MSDTC_Security.NetworkDtcAccessAdmin "Client And Administration | Allow Remote Administration"
 Format-TypeMSDTC $MSDTC_Security.XaTransactions "Enable XA Transactions"
 Format-TypeMSDTC $MSDTC_Security.LuTransactions "Enable SNA LU 6.2 Transactions"
 Format-TypeMSDTC $MSDTC_Security.NetworkDtcAccessTransactions "Transaction Manager Communication"
 Format-TypeMSDTC $MSDTC_Security.NetworkDtcAccessInbound "Transaction Manager Communication | Allow Inbound"
 Format-TypeMSDTC $MSDTC_Security.NetworkDtcAccessOutbound "Transaction Manager Communication | Allow Outbound"

 $MSDTC=Get-ItemProperty "HKLM:\Software\Microsoft\MSDTC" 2>$null

 $NoAuthenticatioNRequired=1
 if ( $MSDTC.AllowOnlySecureRpcCalls ) {$NoAuthenticatioNRequired=$NoAuthenticatioNRequired-1}
 if ( $MSDTC.FallbackToUnsecureRPCIfNecessary ) {$NoAuthenticatioNRequired=$NoAuthenticatioNRequired-1}
 if ( ! $MSDTC.TurnOffRpcSecurity ) {$NoAuthenticatioNRequired=$NoAuthenticatioNRequired-1}
 Format-TypeMSDTC $NoAuthenticatioNRequired "Transaction Manager Communication | No Authentication Required"
}
Function Set-DCOMUsers {
 # Add 'System' and 'Network Service' to 'Distributed COM Users'
 Add-LocalGroupMember -Group $(Get-UserFromSID 'S-1-5-32-562') -Member $(Get-UserFromSID 'S-1-5-18'),$(Get-UserFromSID 'S-1-5-20')
}
Function Remove-PublicDesktopIcons {
 Remove-Item $Env:PUBLIC\Desktop\*
}
#endregion SECTION : Tweak Windows
#region SECTION : PowerManagement

Function Set-Powersettings {
 Param (
  $SettingsGUID="8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
 )
 #To find High Perf GUID:
 # (powercfg  /l | Select-String "High performance").ToString().split(" ")[3]
 powercfg /s $SettingsGUID
}
Function Get-Powersettings {
 $plan = Get-WmiObject -Class win32_powerplan -Namespace root\cimv2\power -Filter "isActive='true'"
 $regex = [regex]"{(.*?)}$"
 $planGuid = $regex.Match($plan.instanceID.Tostring()).groups[1].value
 powercfg -query $planGuid
}
Function Get-PowerSettingsAdvanced {
 # Created from https://gist.github.com/raspi/203aef3694e34fefebf772c78c37ec2c
 # List all possible Power Options
 # To UnHide an Option : powercfg -attributes $ID -ATTRIB_HIDE
 Get-CimInstance -ClassName Win32_PowerSetting -Namespace root\cimv2\power | Select-Object ElementName,@{name="ID";expression={$_.InstanceID.split("\")[1] -replace '}','' -replace '{',''}},Description | Sort-Object ElementName
}
Function Enable-PowerSettingsUnhideAll {
 if (!$IsLinux -and !$IsMacOS) {
  # Unlock Power Plans by disabling "Connected Standby"
  Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -Name 'CSEnabled' -Value 0 -Force

  # Unlock hidden options
  $PowerSettings = Get-ChildItem -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\PowerSettings' -Recurse -Depth 1 | Where-Object { $_.PSChildName -NotLike 'DefaultPowerSchemeValues' -and $_.PSChildName -NotLike '0' -and $_.PSChildName -NotLike '1' }
  ForEach ($item in $PowerSettings) { $path = $item -replace "HKEY_LOCAL_MACHINE","HKLM:"; Set-ItemProperty -Path $path -Name 'Attributes' -Value 2 -Force }
 }
}
#endregion SECTION : PowerManagement
#region SECTION : Sound

Function Set-Speaker {
 Param (
  $Volume,
  [switch]$ToggleMute
 )
 $wshShell = new-object -com wscript.shell;1..50 | ForEach-Object {
  $wshShell.SendKeys([char]174)
 };1..$Volume | ForEach-Object {
  $wshShell.SendKeys([char]175)
 }
 if ($ToggleMute) {
  $wshShell = new-object -com wscript.shell;$wshShell.SendKeys([char]173)
 }
}
#endregion SECTION : Sound
#region SECTION : Office Tools

Function Save-ExcelToCSV {
 Param (
  $FileName
 )
 $excelApp = New-Object -ComObject Excel.Application
 $excelApp.DisplayAlerts = $false
 $workbook = $excelApp.Workbooks.Open($FileName)
 $NewFilePath = $FileName -replace "\.xlsx$", ".csv"
 $workbook.SaveAs($NewFilePath, [Microsoft.Office.Interop.Excel.XlFileFormat]::xlCSV)
 $workbook.Close()
}
Function Save-CSVToExcel {
 Param (
  $FileName
 )
 #Name management
 $FullPath=(Get-Item $FileName).FullName
 $BaseName=(Get-Item $FileName).BaseName
 $NewFilePath = $FullPath -replace "\.csv$", ".xlsx"

 $excelApp = New-Object -ComObject Excel.Application
 $excelApp.DisplayAlerts = $false

 #To Show the windows and what is happening:
 # $excelApp.Visible = $true

 # CANNOT USE THIS AS IT WILL OPEN AS DEFAULT:
 # $workbook = $excelApp.Workbooks.Open($FullPath)

 #Create new workbook
 $workbook = $excelApp.Workbooks.Add(1)
 $worksheet = $workbook.worksheets.Item(1)

 #Change Worksheet Name
 $worksheet.Name = $BaseName

 ### Build the QueryTables.Add command
 ### QueryTables does the same as when clicking "Data » From Text" in Excel
 $TxtConnector = ("TEXT;" + $FullPath)
 $Connector = $worksheet.QueryTables.add($TxtConnector,$worksheet.Range("A1"))
 $query = $worksheet.QueryTables.item($Connector.name)

 ### Set the delimiter (, or ;) according to your regional settings
 ### $Excel.Application.International(3) = ,
 ### $Excel.Application.International(5) = ;
 $query.TextFileOtherDelimiter = $excelApp.Application.International(5)

 ### Set the format to delimited and text for every column
 ### A trick to create an array of 2s is used with the preceding comma
 # $query.TextFileParseType  = 1
 # $query.TextFileColumnDataTypes = ,2 * $worksheet.Cells.Columns.Count
 $query.AdjustColumnWidth = 1

 ### Execute & delete the import query
 $query.Refresh()
 $query.Delete()

 $workbook.SaveAs($NewFilePath,51)
 $workbook.Close()
}
#endregion SECTION : Office Tools
#region SECTION : Keycloak

Function Get-KeycloakToken {
 Param (
  [Parameter(Mandatory=$true)]$ClientID,
  [Parameter(Mandatory=$true)]$ClientSecret,
  [Parameter(Mandatory=$true)]$KeycloakURL,
  $Realm = 'master'
 )
 Try {
  $RequestFullURL = "https://$KeycloakURL/auth/realms/$Realm/protocol/openid-connect/token"
  $postParams = @{client_id=$ClientID;grant_type="client_credentials";client_secret=$ClientSecret}
  $Web_Response = Invoke-WebRequest -Uri $RequestFullURL -Method Post -Body $postParams -ErrorAction Stop
  return ($Web_Response.Content | ConvertFrom-Json).access_token
 } catch {
  Write-host -ForegroundColor 'Red' $Error[0]
 }
}
Function Get-KeycloakRealms {
 Param (
  [Parameter(Mandatory=$true)]$KeycloakURL,
  [Parameter(Mandatory=$true)]$BearerToken,
  $MaxAnswers = '20000'
 )
 (Invoke-WebRequest -Uri  "https://$KeycloakURL/auth/admin/realms?max=$MaxAnswers" -Method Get -header @{Authorization = "Bearer $BearerToken"}).Content | ConvertFrom-Json | Sort-Object ID
}
Function Get-KeycloakValue {
 Param (
  [Parameter(Mandatory=$true)]$KeycloakURL,
  $Realm = 'master',
  $MaxAnswers = '20000',
  [Parameter(Mandatory=$true)]$BearerToken,
  [Parameter(Mandatory=$true)]$Request
 )
 (Invoke-WebRequest -Uri "https://$KeycloakURL/auth/admin/realms/$Realm/$Request`?max=$MaxAnswers" -Method Get -header @{Authorization = "Bearer $BearerToken"}).Content | ConvertFrom-Json
}
Function Set-KeycloakValue { #To be tested
 Param (
  [Parameter(Mandatory=$true)]$KeycloakURL,
  $Realm = 'master',
  [Parameter(Mandatory=$true)]$BearerToken,
  [Parameter(Mandatory=$true)]$Request
 )
 (Invoke-WebRequest -Uri "https://$KeycloakURL/auth/admin/realms/$Realm/$Request" -Method POST -header @{Authorization = "Bearer $BearerToken"}).Content
}
Function Remove-KeycloakValue { #To be tested
 Param (
  [Parameter(Mandatory=$true)]$KeycloakURL,
  $Realm = 'master',
  [Parameter(Mandatory=$true)]$BearerToken,
  [Parameter(Mandatory=$true)]$Request
 )
 (Invoke-WebRequest -Uri "https://$KeycloakURL/auth/admin/realms/$Realm/$Request" -Method Delete -header @{Authorization = "Bearer $BearerToken"}).Content
}
Function Get-KeycloakValueForAllUsers {
 Param (
  [Parameter(Mandatory=$true)]$KeycloakURL,
  $Realm = 'master',
  [Parameter(Mandatory=$true)]$BearerToken,
  $MaxAnswers = '20000',
  [Parameter(Mandatory=$true)]$UserRequest
 )

 # TO DO : TRIM ON ALL VALUES

 #GenerateUserList
 $UserList = Get-KeycloakValue -KeycloakURL $KeycloakURL -BearerToken $BearerToken -Realm $Realm -Request "users" -MaxAnswers $MaxAnswers
 $UserList | ForEach-Object {
  #Request
  $CurrentValue = Get-KeycloakValue -KeycloakURL $KeycloakURL -BearerToken $BearerToken -Realm $Realm -Request "users/$($_.id)/$UserRequest"
  #Add Keycloak UserName and GUID
  $CurrentValue | Add-Member -MemberType NoteProperty "UserNameKC" -value $($_.username.Trim())
  $CurrentValue | Add-Member -MemberType NoteProperty "GUID" -value $($_.ID.Trim())
  $CurrentValue | Select-Object identityProvider,GUID,UserNameKC,@{Label="UserID";Expression={$_.userId.Trim()}},@{Label="UserName";Expression={$_.userName.Trim()}}
 }
}
Function Get-KeyCloakRolesFromID { # Get All Assigned Role from Users or Service Account
 Param (
  [Parameter(Mandatory=$true)]$KeyCloakID,
  [Parameter(Mandatory=$true)]$KeycloakURL,
  $Realm = 'master',
  [Parameter(Mandatory=$true)]$BearerToken,
  [ValidateSet("User","ServiceAccount")]$TypeOfClient = "User"
 )

 #Check Client
 if ($TypeOfClient -eq "User") {
  $ClientInfo = Get-KeycloakValue -KeycloakURL $KeycloakURL -Realm $Realm -BearerToken $BearerToken -Request users/$KeyCloakID

  $ClientName = $ClientInfo.username
  $ClientMail = $ClientInfo.email
  $UserID = $ClientInfo.ID
 } elseif ($TypeOfClient -eq "ServiceAccount") {
  $ClientInfo = Get-KeycloakValue -KeycloakURL $KeycloakURL -Realm $Realm -BearerToken $BearerToken -Request clients/$KeyCloakID
  # Find Hidden user:
  $HiddenAccount = Get-KeycloakValue -KeycloakURL $KeycloakURL -Realm $Realm -BearerToken $BearerToken -Request clients/$KeyCloakID/service-account-user

  $ClientName = $ClientInfo.clientId
  $ClientMail = "-"
  $UserID = $HiddenAccount.ID
 }
 $ClientMappings = Get-KeycloakValue -KeycloakURL $KeycloakURL -Realm $Realm -BearerToken $bearertoken -Request "users/$UserID/role-mappings"

 # GetDetailed Info :
 $DetailedRights = ($ClientMappings.clientMappings | get-member -Type NoteProperty).Name | ForEach-Object {
  $CurrentMappingName = $_
  $ClientMappings.clientMappings.$CurrentMappingName | select-object @{Label='Name';Expression={$CurrentMappingName}},@{Label='Rights';Expression={$_.mappings.Name -join ","}}
 }
  #Create Object
  $GlobalClientRights = @()
  $ClientMappings.realmMappings | ForEach-Object {
   $GlobalClientRights+=[pscustomobject]@{KeycloakURL=$KeycloakURL;Realm=$Realm;ClientName=$ClientName;ClientMail=$ClientMail;ClientID=$UserID;RightsName="RealmMappings";Rights=$_.name}
  }
  $DetailedRights | ForEach-Object {
   $GlobalClientRights+=[pscustomobject]@{KeycloakURL=$KeycloakURL;Realm=$Realm;ClientName=$ClientName;ClientMail=$ClientMail;ClientID=$UserID;RightsName=$_.Name;Rights=$_.Rights}
  }
  $GlobalClientRights
}
#endregion SECTION : Keycloak
#region SECTION : Powershell history management
#Found on github : https://github.com/PowerShell/PSReadLine/issues/1778
Function Remove-PSReadlineHistory {
 param (
  [Parameter(Mandatory = $true)]
  [string]$Pattern
 )
 $historyPath = (Get-PSReadLineOption).HistorySavePath
 $historyLines = [System.IO.File]::ReadAllLines($historyPath)
 $filteredLines = $historyLines | Where-Object { $_ -notmatch $Pattern }
 [System.IO.File]::WriteAllLines($historyPath, $filteredLines)

 Write-Host "Removed $($historyLines.Count - $filteredLines.Count) line(s) from PSReadLine history."
}
Function Remove-PSHistory {
 param (
  [Parameter(Mandatory = $true)]
  [string]$Pattern
 )

 $historyLines = Get-History
 $matchingLines = $historyLines | Where-Object { $_.CommandLine -match $Pattern }
 $matchingLines | ForEach-Object { Clear-History -Id $_.Id }
 Write-Host "Removed $($matchingLines.Count) line(s) from PowerShell history."
}
Function Remove-History {
 param (
  [Parameter(Mandatory = $true)]
  [string]$Pattern
 )
 Remove-PSReadlineHistory -Pattern $Pattern
 Remove-PSHistory -Pattern $Pattern
}
#endregion SECTION : Powershell history management
#region SECTION : Install APP (Generic Functions)

Function Add-ToPath {
 Param (
  [Parameter(Mandatory=$true)]$PathToAdd,
  $logfile
 )
 if (Assert-IsAdmin) {
  Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Adding $PathToAdd to Environnment Variable PATH (System - Persistent)" -FilePath $logfile
  Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Path variable before update" -FilePath $logfile
  $([Environment]::GetEnvironmentVariable('PATH', "MACHINE")) -split ";"
  $FullEnvPath="$([Environment]::GetEnvironmentVariable('PATH','MACHINE'));$PathToAdd"
  [Environment]::SetEnvironmentVariable("PATH", $FullEnvPath, "MACHINE")
  Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Path variable after update" -FilePath $logfile
  $([Environment]::GetEnvironmentVariable('PATH', "MACHINE")) -split ";"
  } Else {
   if ($([Environment]::GetEnvironmentVariable('PATH', "USER")).contains($PathToAdd)) {
    Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "$PathToAdd is already in PATH" -FilePath $logfile
  } else {
   Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Adding $PathToAdd to Environnment Variable PATH (User - $($Env:UserName) - Persistent)" -FilePath $logfile
   Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Path variable before update" -FilePath $logfile
   $([Environment]::GetEnvironmentVariable('PATH', "USER")) -split ";"
   $FullEnvPath="$([Environment]::GetEnvironmentVariable('PATH',"USER"));$PathToAdd"
   [Environment]::SetEnvironmentVariable("PATH", $FullEnvPath, "USER")
   Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Path variable after update" -FilePath $logfile
   $([Environment]::GetEnvironmentVariable('PATH', "USER")) -split ";"
  }
 }
 Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Adding $PathToAdd to Environnment Variable (CurrentSession)"
 if ($Env:path -notlike "*$PathToAdd*") {
  $Env:path += ";$PathToAdd"
 }
}
Function Install-MSI { #Generic MSI Installer with logs
 Param (
  [Parameter(Mandatory=$true)]$MsiPath,
  $ProductName = "Product",
  $LogfileLocation = $("$env:SystemRoot\Temp"),
  [switch]$Remove=$false
 )
 $ErrorActionPreference="Stop"

 try {
  if ( ! $(test-path $MsiPath) ) { throw "Path unavailable : $MsiPath" }
  $DataStamp = get-date -uformat "%Y%m%d-%H%M"
  $MsiFileName=[System.IO.Path]::GetFileNameWithoutExtension($MsiPath)
  $logFile = $LogfileLocation+"\"+$MsiFileName+"-"+$DataStamp+".log"
  if ($Remove) {$InstallOrRemove="x"} else {$InstallOrRemove="i"}
  $MSIArguments = @(
   "/$InstallOrRemove"
   ('"{0}"' -f $MsiPath)
   "/qn"
   "/norestart"
   "/Lv*x"
   $logFile
  )
  Start-Process "msiexec.exe" -ArgumentList $MSIArguments -Wait -NoNewWindow

  write-output "$(get-date -uformat '%Y-%m-%d %T') $($Env:COMPUTERNAME) - Install OK Check Log"

  Get-Content $logFile | Select-String "MSI \(s\)" | Select-String $ProductName |  Out-String
 } catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }
}
Function Install-MSIRemote { #Copy and Install a MSI on a remote computer
 Param(
  [Parameter(Mandatory=$true)]$ServerName,
  [Parameter(Mandatory=$true)]$MSIPath,
  $TempPath='$iClic_TempPath\'
 )

 $ErrorActionPreference="Stop"

 try {
  Write-Colored -Color Cyan -PrintDate -ColoredText "Retrieving MSI file Name from path"
  $MsiFileName=[System.IO.Path]::GetFileName($MsiPath)
  Write-Colored -Color Cyan -PrintDate -ColoredText "MSI Short Name : $MsiFileName"
  Write-Colored -Color Cyan -PrintDate -ColoredText "Opening PSSession to $ServerName"
  $ServerSessionID=New-PSSession -ComputerName $ServerName -Name $ServerName
  Write-Colored -Color Cyan -PrintDate -ColoredText "Sending remote command to $ServerName : Create Temp Folder"
  Invoke-Command -ErrorAction Stop -Session $ServerSessionID -ArgumentList $TempPath -ScriptBlock {
   new-item -type directory $Args[0] -ErrorAction SilentlyContinue | Out-Null
  }
  Write-Colored -Color Cyan -PrintDate -ColoredText "Copying files from MSIPath to Path $TempPath on $ServerName"
  $progressPreference = 'silentlyContinue'
  Copy-Item $MSIPath -ToSession $ServerSessionID -Destination $TempPath -Force
  Write-Colored -Color Cyan -PrintDate -ColoredText "Running install of $MsiFileName on $ServerName"
  Invoke-command -ErrorAction Stop -Session $ServerSessionID -ScriptBlock ${function:Install-MSI} -ArgumentList $($TempPath+$MsiFileName)
  Write-Colored -Color Cyan -PrintDate -ColoredText "Closing PS Session $ServerName"
  Remove-PSSession $ServerSessionID
 } catch {
  Write-Colored -Color Red -PrintDate -ColoredText "ERROR : $($Error[0])"
  Remove-PSSession $ServerSessionID
 }
}
Function Get-GITHUB_App_LatestVersion { # Find latest version on Github if using standardized tree
 Param (
  [Parameter(Mandatory=$true)]$Developper,
  [Parameter(Mandatory=$true)]$ApplicationName,
  $FileNamePrefix,
  $FileNameSuffix,
  [ValidateSet("None","Base","Trimmed")]$VersionInFileNameType = "None"
 )

 if (! $FileNamePrefix) { $FileNamePrefix = $ApplicationName }
 if (! $FileNameSuffix) { $FileNameSuffix = ".zip" }

 # GITHUB Base URL
 $URL = "https://github.com/$Developper/$ApplicationName/releases/latest"

 # Get latest tag URL (Can Browse)
 $Request = [System.Net.WebRequest]::Create($URL)
 $Response = $Request.GetResponse()
 $TagUrl = $Response.ResponseUri.OriginalString

 # Get Latest version number
 $BaseVersion = $TagUrl.split('/')[-1]
 $version = $TagUrl.split('/')[-1].Trim('v').Trim('n')

 # Generate FileName with available info
 if ($VersionInFileNameType -eq 'None') {
  $FileName = $FileNamePrefix + $FileNameSuffix
 } elseif ($VersionInFileNameType -eq 'Base') {
  $FileName = $FileNamePrefix + $BaseVersion + $FileNameSuffix
 } elseif ($VersionInFileNameType -eq 'Trimmed') {
  $FileName = $FileNamePrefix + $version + $FileNameSuffix
 }


 # Get latest Download URL (Cannot Browse)
 $DownloadUrl = $TagUrl.Replace('tag', 'download') + '/' + $fileName
 $BaseDownloadUrl = $TagUrl.Replace('tag', 'download') + '/'

 return [pscustomobject]@{BaseVersion=$BaseVersion;Version=$Version;TagURL=$TagUrl;BaseDownloadUrl=$BaseDownloadUrl;DownloadUrl=$DownloadUrl}
}
#endregion SECTION : Install APP (Generic Functions)
#region SECTION : Install APP (UserMode)

Function Install-VsCode { # Download and install latest VSCode [User version] (Non Admin) [EXE]
 $FileName = Get-FileFromURL "https://code.visualstudio.com/sha/download?build=stable&os=win32-x64-user"
 Invoke-Expression  "& { ./$FileName  /VERYSILENT /NORESTART /MERGETASKS=!runcode }"
}
Function Install-GIT { # Download and install latest GIT [User version] (Non Admin) [EXE]
 Param (
  $InstallDestination="C:\Apps\Git"
 )

 $Binary = "Git.exe"
 $Installer = "Git_Installer.exe"

 # Check current version
 if (Assert-IsCommandAvailable $Binary -NoError) {
  $CurrentVersion = Invoke-Expression -Command "$Binary version" -ErrorAction SilentlyContinue
  if ($CurrentVersion) {
   Write-Colored -NonColoredText "Current installed version : " -ColoredText $CurrentVersion -PrintDate
  }
 }

 try {
  $DownloadLink = ((Invoke-WebRequest 'http://git-scm.com/install/windows').links | Where-Object { ($_ -like  "*-64-bit*") -and ($_ -notlike "*Portable*") }).href[0]
  #Check Newest Version :
  $NewestVersion = ($DownloadLink -split "/" | Select-Object -Last 1) -replace '-64-bit.exe','' -replace 'Git-',''
  Write-Colored -NonColoredText "Newest version : " -ColoredText $NewestVersion -PrintDate

  if ($CurrentVersion) {
   $Answer = Question -message "Install newest version ?" -defaultChoice '1'
   if (! $Answer) {
    Return
   }
  }

  $SetupFileName = Get-FileFromURL $DownloadLink -OutputFile $Installer
  New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
  Invoke-Expression  "& { ./$SetupFileName /verysilent /Log /suppressmsgboxes /norestart /forcecloseapplications /restartapplications /CURRENTUSER /lang=EN /dir='$InstallDestination' }"
  Wait-ProcessTermination -Process $SetupFileName -Message "Waiting for the end of the installation"
  Write-Blank
  Remove-Item $SetupFileName
  Add-ToPath "$InstallDestination\cmd"
 } Catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }
}
Function Install-StorageExplorer { # Download and install latest Storage Explorer (Non Admin) [EXE]
 Param (
  $InstallDestination="C:\Apps\StorageExplorer"
 )
 try {
  $DownloadLink = "https://go.microsoft.com/fwlink/?LinkId=708343&clcid=0x409"
  $SetupFileName = Get-FileFromURL $DownloadLink -OutputFile 'StorageExplorer.exe'
  New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
  Invoke-Expression  "& { .\$SetupFileName /VERYSILENT /SUPPRESSMSGBOXES /FORCECLOSEAPPLICATIONS /LANG=US /CURRENTUSER /NORESTART /LOG=$InstallDestination\StorageExplorerInstall.log /dir='$InstallDestination' }"
  Wait-ProcessTermination -Process $SetupFileName -Message "Waiting for the end of the installation"
  Remove-Item $SetupFileName
  Add-ToPath "$InstallDestination"
 } Catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }
}
Function Install-KubeCTL { # Download and 'install' latest KubeCTL - Add Binary to PATH [EXE]
 Param (
  $InstallDestination="C:\Apps\Kubectl"
 )
 New-Item -Type Directory $InstallDestination -Force
 $logfile = "$InstallDestination\Kubectl_Install.log"
 Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Getting latest version number" -FilePath $logfile
 $CurrentVersionNumber=$(Invoke-WebRequest 'https://storage.googleapis.com/kubernetes-release/release/stable.txt' -ErrorAction Stop -TimeoutSec 1 -UseBasicParsing).Content.Trim()

 Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Downloading latest version" -FilePath $logfile
 $FileName=Get-FileFromURL https://storage.googleapis.com/kubernetes-release/release/$CurrentVersionNumber/bin/windows/amd64/kubectl.exe

 Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Creating Folder" -FilePath $logfile
 new-item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null

 Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Move file to destination" -FilePath $logfile
 Move-Item $FileName $InstallDestination -force -ErrorAction Stop

 Add-ToPath -PathToAdd $InstallDestination -logfile $logfile

 if (Assert-IsAdmin) {
 Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Adding to Environnment Variable Kubectl_HOME (System - Persistent)" -FilePath $logfile
 [Environment]::SetEnvironmentVariable("Kubectl_HOME", $InstallDestination, "MACHINE")
 } Else {
  Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Adding to Environnment Variable Kubectl_HOME (User - $($Env:UserName) - Persistent)" -FilePath $logfile
  [Environment]::SetEnvironmentVariable("Kubectl_HOME", $InstallDestination, "USER")
 }
 Write-Colored -Color "Blue" "$(get-date -uformat "%Y-%m-%d %T") " "Adding to Environnment Variable (CurrentSession)" -FilePath $logfile
 $Env:Kubectl_HOME=$InstallDestination
}
Function Install-Terraform { # Download and 'install' latest Terraform - Add Binary to PATH [ZIP]
 Param (
  $InstallDestination="C:\Apps\Terraform"
 )
 # $LatestTerraformVersion = (Invoke-WebRequest "https://api.github.com/repos/hashicorp/terraform/releases/latest"  | ConvertFrom-Json).name -replace ("v","")
 # $DownloadLink = "https://releases.hashicorp.com/terraform/$LatestTerraformVersion/terraform_$LatestTerraformVersion`_windows_amd64.zip"
 $DownloadLink = ((Invoke-WebRequest https://www.terraform.io/downloads.html ).links | Where-Object { $_ -like  "*windows_amd64.zip*" }).href
 try {
  Get-FileFromURL $DownloadLink -OutputFile 'terraform.zip'
  New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
  Expand-Archive -Path 'terraform.zip' -DestinationPath $InstallDestination -Force
  Remove-Item 'terraform.zip'
  Add-ToPath $InstallDestination
 } Catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }
}
Function Install-OpenJDK { # Download and 'install' latest OpenJDK - Add Binary to PATH [ZIP]
 Param (
  $InstallDestination="C:\Apps\OpenJDK"
 )
 $LatestBuild = ((Invoke-WebRequest https://openjdk.java.net/).links | Where-Object { $_ -like  "*/jdk.java.net/*" }).href
 $DownloadLink = ((Invoke-WebRequest $LatestBuild).Links | Where-Object {$_ -like "*windows-x64_bin.zip`"*"}).href
 try {
  Get-FileFromURL $DownloadLink -OutputFile 'OpenJDK.zip'
  New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
  Expand-Archive -Path 'OpenJDK.zip' -DestinationPath $InstallDestination -Force
  Remove-Item 'OpenJDK.zip'
  $LatestFolder = Get-ChildItem $InstallDestination -Directory | Sort-Object LastWriteTime | Select-Object -Last 1
  Move-Item $LatestFolder\* $InstallDestination -Force
  Remove-Item $InstallDestination\jdk-* -Recurse
  Add-ToPath "$InstallDestination\bin"
 } Catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }
}
Function Install-Putty { # Download and 'install' latest Putty Suite - Add Binary to PATH [ZIP]
 Param (
  $InstallDestination="C:\Apps\Putty"
 )
 $DownloadLink = "https://the.earth.li/~sgtatham/putty/latest/w64/putty.zip"
 try {
  Get-FileFromURL $DownloadLink -OutputFile 'putty.zip'
  New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
  Expand-Archive -Path 'putty.zip' -DestinationPath $InstallDestination -Force
  Remove-Item 'putty.zip'
  Add-ToPath $InstallDestination
 } Catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }

}
Function Install-K9S { # Download and 'install' latest K9S - Add Binary to PATH [TGZ] - SRC : GITHUB
 Param (
  $InstallDestination="C:\Apps\k9s"
 )
 # Current version : k9s version
 $Developer = 'derailed'
 $ApplicationName = "k9s"
 $FileNamePrefix = $ApplicationName
 $FileNameSuffix = "_Windows_amd64.zip"
 $TempFileName = $FileNamePrefix + $FileNameSuffix
 try {
  $GitHubInfo = Get-GITHUB_App_LatestVersion -Developper $Developer -ApplicationName $ApplicationName -FileNamePrefix $FileNamePrefix -FileNameSuffix $FileNameSuffix
  Get-FileFromURL $GitHubInfo.DownloadUrl -OutputFile $TempFileName
  New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
  tar -xvf $TempFileName --directory $InstallDestination\
  Remove-Item $TempFileName
  Add-ToPath $InstallDestination
 } Catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }
}
Function Install-FFMpeg { # Download and 'install' latest FFMpeg - Add Binary to PATH [ZIP] - SRC : GITHUB
 Param (
  $InstallDestination="C:\Apps\FFmpeg"
 )
  # Current version : FFMpeg -version
 $Developer = 'BtbN'
 $ApplicationName = "FFmpeg-Builds"
 $FileNamePrefix = "ffmpeg-master-"
 $FileNameSuffix = "-win64-gpl-shared.zip"
 $TempFileName = $FileNamePrefix + $FileNameSuffix
 try {
  $GitHubInfo = Get-GITHUB_App_LatestVersion -Developper $Developer -ApplicationName $ApplicationName -FileNamePrefix $FileNamePrefix -FileNameSuffix $FileNameSuffix -VersionInFileNameType Base
  Get-FileFromURL $GitHubInfo.DownloadUrl -OutputFile $TempFileName
  New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
  Expand-Archive -Path $TempFileName -DestinationPath $InstallDestination -Force
  Remove-Item $TempFileName
  Move-Item $InstallDestination\$FileNamePrefix*\* $InstallDestination\ -Force
  Remove-Item $InstallDestination\$FileNamePrefix*\
  Add-ToPath $InstallDestination\bin
 } Catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }
}
Function Install-Robo3T { # Download and 'install' latest Robo3T - Add Binary to PATH [ZIP] - SRC : GITHUB
 Param (
  $InstallDestination="C:\Apps\Robo3T"
 )
 # Current version : Get-FileInfo $InstallDestination\robo3t.exe
 $Developer = 'Studio3T'
 $ApplicationName = "robomongo"
 $FileNamePrefix = "robo3t-"
 $FileNameSuffix = "-windows-x86_64-HASH.zip"
 $TempFileName = $FileNamePrefix + $FileNameSuffix

 try {
  $GitHubInfo = Get-GITHUB_App_LatestVersion -Developper $Developer -ApplicationName $ApplicationName -FileNamePrefix $FileNamePrefix -FileNameSuffix $FileNameSuffix -VersionInFileNameType Trimmed
  #Get Latest Hash to get correct filename
  $LastHash = ((((Invoke-WebRequest $GitHubInfo.TagURL).Links | Where-Object 'data-hovercard-type' -eq 'commit').href -split "/")[-1]).SubString(0,8)

  Get-FileFromURL $($GitHubInfo.DownloadUrl -replace 'HASH',$LastHash) -OutputFile $TempFileName
  New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
  Expand-Archive -Path $TempFileName -DestinationPath $InstallDestination -Force
  Remove-Item $TempFileName
  Move-Item $InstallDestination\$ProductNameAlternative*\* $InstallDestination\ -Force
  Remove-Item $InstallDestination\$ProductNameAlternative-*\
  Add-ToPath $InstallDestination
 } Catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }
}
Function Install-ShareX { # Download and 'install' latest ShareX - Add Binary to PATH [ZIP] - SRC : GITHUB
 Param (
  $InstallDestination="C:\Apps\ShareX"
 )
 $Developer = 'ShareX'
 $ApplicationName = "ShareX"
 $FileNamePrefix = "ShareX-"
 $FileNameSuffix = "-portable.zip"
 $TempFileName = $FileNamePrefix + $FileNameSuffix

 try {
  $GitHubInfo = Get-GITHUB_App_LatestVersion -Developper $Developer -ApplicationName $ApplicationName -FileNamePrefix $FileNamePrefix -FileNameSuffix $FileNameSuffix -VersionInFileNameType Trimmed
  Get-FileFromURL $GitHubInfo.DownloadUrl -OutputFile $TempFileName
  New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
  Expand-Archive -Path $TempFileName -DestinationPath $InstallDestination -Force
  Remove-Item $TempFileName
  Add-ToPath $InstallDestination
 } Catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }
}
Function Install-MongoDBCompass { # Download and 'install' latest ShareX - Add Binary to PATH [ZIP] - SRC : GITHUB
 Param (
  $InstallDestination="C:\Apps\MongoDBCompass"
 )
 $Developer = 'mongodb-js'
 $ApplicationName = "compass"
 $FileNamePrefix = "mongodb-compass-"
 $FileNameSuffix = "-win32-x64.zip"
 $TempFileName = $FileNamePrefix + $FileNameSuffix

 try {
  $GitHubInfo = Get-GITHUB_App_LatestVersion -Developper $Developer -ApplicationName $ApplicationName -FileNamePrefix $FileNamePrefix -FileNameSuffix $FileNameSuffix -VersionInFileNameType Trimmed
  Get-FileFromURL $GitHubInfo.DownloadUrl -OutputFile $TempFileName
  New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
  Expand-Archive -Path $TempFileName -DestinationPath $InstallDestination -Force
  Remove-Item $TempFileName
  Add-ToPath $InstallDestination
 } Catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }
}
Function Install-WinSCP { # Download and install latest WinSCP [ZIP]
 Param (
  $InstallDestination="C:\Apps\WinSCP"
 )
 $RootURL = "https://winscp.net"
 $ProductName = "WinSCP"

 #Must add intermediate link to follow link
 $DownloadLinkTMP = $RootURL + ((Invoke-WebRequest $RootURL/eng/downloads.php).links | Where-Object { ($_ -like  "*$ProductName-*.zip*") -and ($_ -notlike  "*beta*") -and ($_ -notlike  "*Automation*") -and ($_ -notlike  "*Source*")  }).href
 $DownloadLink = ((Invoke-WebRequest $DownloadLinkTMP).links | Where-Object {$_ -like "*Direct download*"}).href
 $SetupFileName = Get-FileFromURL $DownloadLink
 New-Item -Type Directory $InstallDestination -force -ErrorAction Stop | Out-Null
 Expand-Archive -Path $SetupFileName -DestinationPath $InstallDestination -Force
 Remove-Item $SetupFileName
 Add-ToPath $InstallDestination
}
Function Install-Filezilla { # Download and install latest Filezilla [ZIP]
 Param (
  $InstallDestination="C:\Apps\FileZilla"
 )
 $RootURL = "https://filezilla-project.org"
 $ProductName = "FileZilla"

 #Must add intermediate link to follow link
 $DownloadLink = ((Invoke-WebRequest $RootURL/download.php?show_all=1).links  | Where-Object { ($_ -like  "*$ProductName-*64.zip*")}).href
 Get-FileFromURL $DownloadLink -OutputFile "$ProductName.zip"
 New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
 Expand-Archive -Path "$ProductName.zip" -DestinationPath $InstallDestination -Force
 Remove-Item "$ProductName.zip"
 Move-Item $InstallDestination\$ProductName-*\* $InstallDestination\ -Force
 Remove-Item $InstallDestination\$ProductName-*\
 Add-ToPath $InstallDestination
}
Function Install-OpenSSL { # Download and install lastest OpenSSL (from firedaemon)
 Param (
  $InstallDestination="C:\Apps\OpenSSL"
 )
 $RootURL = "https://kb.firedaemon.com/support/solutions/articles/4000121705"
 $ProductName = "OpenSSL"

 # Check current version
 if (Assert-IsCommandAvailable $ProductName -NoError) {
  $CurrentVersion = Invoke-Expression -Command "$ProductName version" -ErrorAction SilentlyContinue
  if ($CurrentVersion) {
   Write-Colored -NonColoredText "Current installed version : " -ColoredText $CurrentVersion -PrintDate
  }
 }

 #Must add intermediate link to follow link
 $DownloadLinks = ((Invoke-WebRequest $RootURL).links  | Where-Object { ($_ -like  "*$ProductName-*.zip*")}).href
 # Get latest version :
 $LatestVersionNumber = (($DownloadLinks | ForEach-Object { ($_ -split "-")[-1] }) -replace ".zip","" | Sort-Object)[-1]

 Write-Colored -NonColoredText "Newest version : " -ColoredText $LatestVersionNumber -PrintDate

 if ($CurrentVersion) {
  $Answer = Question -message "Install newest version ?" -defaultChoice '1'
  if (! $Answer) {
   Return
  }
 }

 $DownloadLink = $DownloadLinks | Where-Object { $_ -like "*$LatestVersionNumber*" }
 Get-FileFromURL $DownloadLink -OutputFile "$ProductName.zip"
 New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
 Expand-Archive -Path "$ProductName.zip" -DestinationPath $InstallDestination -Force
 Copy-Item $InstallDestination\$ProductName-*\* $InstallDestination\ -Recurse -Force
 Remove-Item "$ProductName.zip"
 Remove-Item "$InstallDestination\$ProductName-*\" -Recurse
 Add-ToPath "$InstallDestination\x64\bin"
}
#endregion SECTION : Install APP (UserMode)
#region SECTION : Install APP (Admin)

Function Install-RSAT { # Install Full RSAT (Remote Server Administration Tools) [Windows Component] - Can remote install
 Param (
  [Switch]$SkipWSUS,
  [Switch]$Remote # When connected in a remote sessions using Add-WindowsCapability will not work, so i added this to allow it anyway
 )

 If ($SkipWSUS) {
  $UseWSUSServerOldValue = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\").UseWUServer
  Restart-Service wuauserv
 }

 if (! $Remote) {
  get-WindowsCapability -online -Name RSAT.* | ForEach-Object { add-WindowsCapability -online -Name $_.Name }
 } else {
  $Name='Install-RSAT'
  Register-ScheduledJob -Name $name -ScriptBlock {get-WindowsCapability -online -Name RSAT.* | ForEach-Object { add-WindowsCapability -online -Name $_.Name }} -RunNow
  Start-Sleep 2
  Wait-Job $Name
  Unregister-ScheduledJob $Name -force
 }

 If ($UseWSUSServerOldValue) {
  Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\" -Name UseWUServer -Value $UseWSUSServerOldValue
  Restart-Service wuauserv
 }

}
Function Install-WAC { # Download and install latest WAC (Windows Admin Center) [MSI]
 Param (
  $URL = 'http://aka.ms/WACDownload'
 )
 $MSIInstallFile = Get-FileFromURL $URL
 Install-MSI -MsiPath $MSIInstallFile -ProductName "Windows Admin Center"
 Remove-Item $MSIInstallFile
}
Function Install-AzureCli { # Download and install latest AzureCLI [MSI]
 Param (
  $URL = 'https://aka.ms/installazurecliwindows'
 )
 $MSIInstallFile = Get-FileFromURL $URL
 Install-MSI -MsiPath $MSIInstallFile -ProductName "Microsoft Azure CLI"
 Remove-Item $MSIInstallFile
}
Function Install-7zip { # Download and install latest 7Zip [MSI]
 $MSIInstallFile = '7zip.msi'
 $RootURL = "https://www.7-zip.org/"
 $DownloadLink = $RootURL + $((Invoke-WebRequest $RootURL/download.html).links | Where-Object { $_ -like  "*x64.msi*" } | Select-Object -first 1).href
 Get-FileFromURL $DownloadLink -OutputFile $MSIInstallFile
 Install-MSI -MsiPath $MSIInstallFile -ProductName "7-Zip"
 Remove-Item $MSIInstallFile
}
Function Install-Nmap { # Download and install latest Nmap [EXE] - No silent install on Non-OEM installs
 Param (
  $InstallDestination="C:\Apps\Nmap"
 )
 try {
  $DownloadLink = ((Invoke-WebRequest https://nmap.org/download.html).links | Where-Object { ($_ -like  "*nmap-*.exe*") -and ($_ -notlike  "*beta*") }).href
  $SetupFileName = Get-FileFromURL $DownloadLink
  New-Item -Type Directory $InstallDestination -force -ErrorAction Stop | Out-Null
  Invoke-Expression  "& { ./$SetupFileName }"
  Remove-Item $SetupFileName
 } Catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }
}
Function Install-NotepadPlusPlus { # Download and install latest Notepad++ [EXE] - SRC : GITHUB
 Param (
  $InstallDestination="C:\Apps\Notepad++"
 )
 $RootURL = "https://github.com"
 $ProductName = "notepad-plus-plus"

 $DownloadLink = $RootURL + ((Invoke-WebRequest $RootURL/notepad-plus-plus/$ProductName/releases/latest).links | Where-Object {($_ -like "*Installer.x64*") -and ($_ -notlike  "*sig*")}).href
 $SetupFileName = Get-FileFromURL $DownloadLink -OutputFile "$env:Temp\$ProductName.exe"
 Invoke-Expression  "& { $SetupFileName /S /D=$InstallDestination }"
}
Function Install-Bitvise { # Download and install latest Bitvise SSH Client [EXE]
 Param (
  $InstallDestination="C:\Apps\Bitvise"
 )
 $RootURL = "https://www.bitvise.com/"
 $DownloadLink = ((Invoke-WebRequest $RootURL/ssh-client-download).links | Where-Object { ($_ -like  "*BvSshClient-Inst*.exe*") -and ($_ -notlike  "*alternative*") }).href
 $SetupFileName = Get-FileFromURL $DownloadLink
 Invoke-Expression  "& { .\$SetupFileName -acceptEULA -installDir=$InstallDestination }"
 Remove-Item $SetupFileName
}
Function Install-Python { # Download and install latest Python [EXE] - Possible to use the Store in Windows 11 (at least)
 Param (
  $InstallDestination="C:\Apps\Python"
 )
 $RootURL = "https://www.python.org"
 $ProductName = "Python"

 $DownloadLink = ((Invoke-WebRequest "$RootURL/downloads/").Links  | Where-Object { ($_ -like  "*Download $ProductName*") -and ($_ -like  "*amd64.exe*") } ).href
 try {
  $SetupFileName = Get-FileFromURL $DownloadLink -OutputFile "$ProductName.exe"
  New-Item -type directory $InstallDestination -force -ErrorAction Stop | Out-Null
  Invoke-Expression  "& { .\$SetupFileName /quiet Include_test=0 PrependPath=1 /TargetDir='$InstallDestination' }"
  Remove-Item "$ProductName.exe"
  Add-ToPath $InstallDestination
 } Catch {
  write-output "$(get-date -uformat '%Y-%m-%d %T') - ERROR : $($Error[0])"
 }
}
Function Install-Powershell { # Default Powershell 7 install - does not work fine with proxy | Function to update
 Invoke-Expression "& { $(Invoke-RestMethod https://aka.ms/install-powershell.ps1) } -UseMSI -Quiet"
}
Function Install-VisualStudio { # Install Visual Studio with some default options (Requires the Binary Path) | Function to update : Must auto download and restrict to allowed binaries
 Param (
  $BinaryPath = "vs_Professional.exe",
  $VsParams = "--includeOptional --add Microsoft.VisualStudio.Workload.NetCoreTools;includeOptional --add Microsoft.VisualStudio.Workload.Node;includeOptional --add Microsoft.VisualStudio.Workload.ManagedDesktop;includeOptional --add Microsoft.VisualStudio.Workload.NativeDesktop;includeOptional --add Microsoft.VisualStudio.Workload.NetWeb;includeOptional --add Component.GitHub.VisualStudio;includeOptional --quiet --wait",
  $ProductKey = "" # If product key is empty, will not activate the product
 )
 $startInfo = New-Object System.Diagnostics.ProcessStartInfo
 $startInfo.FileName = $BinaryPath
 $startInfo.Arguments = "$VsParams --productKey $ProductKey"
 $process = New-Object System.Diagnostics.Process
 $process.StartInfo = $startInfo
 $process.Start()
 $process.WaitForExit()
}
Function Install-DellDSIAPC { # Download and install latest Dell DSIAPC
 Param (
  $CompressedFileURL = "http://downloads.dell.com/catalog/DellSDPCatalogPC.cab",
  $ContentFile = "DellSDPCatalogPC.xml",
  $FilterToFind = "https://downloads.dell.com.*DSIAPC.*.msi",
  $TempFolder = "$env:TEMP\"
 )
 Try {
  #Download File from source
  Write-Colored -Color Cyan -PrintDate -ColoredText "Download compressed file"
  $FileName = Get-FileFromURL $CompressedFileURL -OutputFolder $TempFolder
  #Get content of compressed file
  Write-Colored -Color Cyan -PrintDate -ColoredText "Read compressed File $FileName"
  $shell = new-object -Comobject shell.application
  $CabContent = $shell.namespace("$FileName")
  #Get info on needed file
  Write-Colored -Color Cyan -PrintDate -ColoredText "Search compressed file for $ContentFile"
  $Item = $CabContent.items() | Where-Object Path -like "*$ContentFile"
  #Extract only needed file
  Write-Colored -Color Cyan -PrintDate -ColoredText "Extract $ContentFile from $FileName to $TempFolder"
  $shell.namespace("$TempFolder").copyhere($Item)
  #Search content file for String
  Write-Colored -Color Cyan -PrintDate -ColoredText "Search $FilterToFind in $TempFolder\$ContentFile"
  $URL = (Select-String $FilterToFind $TempFolder\$ContentFile).Matches[0].Value
  Write-Colored -Color Cyan -PrintDate -ColoredText "Downloading file from $URL"
  $FileToInstall = Get-FileFromURL $URL
  Write-Colored -Color Cyan -PrintDate -ColoredText "Installing MSI $FileToInstall"
  Install-MSI -MsiPath $FileToInstall
 } Catch {
  Write-Host -ForegroundColor Red $Error[0]
 }
}
Function Install-SSMS { # Download and install latest SQL Server Management Studio [EXE]
 $SetupFileName = Get-FileFromURL "https://aka.ms/ssmsfullsetup"
 $Arguments = @(
  "/quiet"
 )
 Start-Process -FilePath $SetupFileName -ArgumentList $Arguments -Wait
 Remove-Item $SetupFileName
}
#endregion SECTION : Install APP (Admin)
#region SECTION : Git
Function Get-GitLabGroups {
 Param (
  $Access_Token = $env:GitLabKey,
  $MaxResult = 1000,
  [Parameter(Mandatory=$true)]$GitLabURL #"https://FQDN/api/v4"
 )
 curl -s "$GitLabURL/groups?private_token=$Access_Token;per_page=$MaxResult" | ConvertFrom-Json | Select-Object name,full_path,visibility,
 @{name="LDAPGroup_Reporter(20)";expression={($_.ldap_group_links | Where-Object group_access -eq 20).cn -join ";"}},
 @{name="LDAPGroup_Owner(50)";expression={($_.ldap_group_links | Where-Object group_access -eq 50).cn -join ";"}},
 @{name="LDAPGroup_Maintainer(40)";expression={($_.ldap_group_links | Where-Object group_access -eq 40).cn -join ";"}},
 @{name="LDAPGroup_Developer(30)";expression={($_.ldap_group_links | Where-Object group_access -eq 30).cn -join ";"}} | Sort-Object full_path
}
Function Get-GitLabRunners {
 Param (
  $Access_Token = $env:GitLabKey,
  [Parameter(Mandatory=$true)]$GitLabURL #"https://FQDN/api/v4"
 )
 curl -s "$GitLabURL/runners/all?private_token=$Access_Token" | ConvertFrom-Json | Select-Object description,ip_address
}
Function Get-GitLabUsers {
 Param (
  $Access_Token = $env:GitLabKey,
  $NumberOfPages = 4,
  [Parameter(Mandatory=$true)]$GitLabURL #"https://FQDN/api/v4"
 )
 $UserList = @()
 For ($i=1; $i -le $NumberOfPages; $i++) {
  $UserList += curl -s -H "private-token: $Access_Token" "$GitLabURL/users?per_page=100&page=$i" | ConvertFrom-Json | `
   Select-Object Id,name,username,state,created_at,last_sign_in_at,last_activity_on,using_license_seat,external,two_factor_enabled,is_admin,email
 }
 $UserList
}
Function Set-GitConfig {
 Param (
  $UserName = $env:USERNAME,
  $Email,
  [switch]$Proxy,
  $ProxyURL
 )
 git config --global user.name $UserName
 if ($Email) { git config --global user.email $Email }
 # If error http HTTP Basic : Access Denied => git config --global http.emptyAuth true
 if ($Proxy -and $ProxyURL) {
  git config --global http.proxy $ProxyURL
 } else {
  git config --global --unset http.proxy
 }
}
Function Get-GitConfig {
 write-host -ForegroundColor Blue "Global"
 git config --global --list
 write-host -ForegroundColor Blue "System"
 git config --system --list
}
#endregion SECTION : Git
#region SECTION : Misc Functions

Function Add-ValuesToArray { # Example to add values to a Powershell Array
 Param (
  $userlist=@(""),
  $FirstColumnLabel,
  $SecondColumnLabel,
  $SecondColumnValue,
  $ThirdColumnLabel,
  $ThirdColumnValue
 )
 $OutputArray = @()
 $UserList | Sort-Object | ForEach-Object {
  $TmpObj = New-Object PSObject
  $TmpObj | Add-Member -type NoteProperty -Name $FirstColumnLabel -Value $_
  $TmpObj | Add-Member -type NoteProperty -Name $SecondColumnLabel -Value $SecondColumnValue
  $TmpObj | Add-Member -type NoteProperty -Name $ThirdColumnLabel -Value $ThirdColumnValue
  $OutputArray += $TmpObj
 }
 $OutputArray
}
Function Clear-Temp { # Clean all temp folder of a machine - Can be used for any folder - Will add rights if needed
 Param(
  [int]$NumberOfDays="5",
  [switch]$NoConfirm,
  $TempPath
 )

 #System Temp : [environment]::GetEnvironmentVariable("temp","machine")
 #Local Temp : $($env:Temp)
 #All users Temp : Get-ChildItem C:\Users\*\AppData\Local\Temp | Select-Object FullName

 if (! $TempPath) {
  if (Assert-IsAdmin) {
   $TempPath=@($($env:Temp),$([environment]::GetEnvironmentVariable("temp","machine")),$((Get-ChildItem -ErrorAction SilentlyContinue C:\Users\*\AppData\Local\Temp).FullName -join ";"))
  } else {
   $TempPath=@($($env:Temp))
  }
 }

 $TempPath -split ";" | ForEach-Object {
  try {
   $FileList=Get-ChildItem $_ -Recurse -ErrorAction Stop | Where-Object {($_.LastWriteTime -lt (Get-Date).AddDays(-$NumberOfDays))} | Select-Object FullName
   $ObjectCount=$FileList.count
   if (! $ObjectCount) {write-colored -Color "Green" -ColoredText "Nothing to do in folder $($_)" ; return}
   if (! $NoConfirm) {$Answer=Question "Are you sure you want to remove $ObjectCount files older than $NumberOfDays days in $($_)" "1"} else {$Answer=$true}
   if ($Answer) {
    write-Centered -Color "Magenta" -Message "[****** Removing $ObjectCount files from $($_) ******]"
    write-Blank
    $FileList | ForEach-Object {
     $CurrentError=''
     try {
      $CurrentFile=$_.FullName
      Progress -Message "Removing File " -Value $_.FullName
      Remove-Item $_.FullName -ErrorAction Stop -Force -Recurse
     } catch {
      ProgressClear
      $CurrentError=$Error[0]
      #Change rights if access is denied
      if ($CurrentError.CategoryInfo.Reason -eq "UnauthorizedAccessException") {
       write-colored -Color "DarkYellow" -NonColoredText "`r" -ColoredText "Changing rights for file $CurrentFile"
       #Change Owner To Admin Group
       Set-Rights $CurrentFile -ChangeOwner | Out-Null
       #Reenable Inheritance
       Set-Rights $CurrentFile -GlobalInheritance Add -Commit  | Out-Null
       #Change Rights to Admin Group
       # $Dump=Set-Rights $CurrentFile -User $(Get-UserFromSID('S-1-5-32-544')) -UserRights FullControl -UserInheritance None -Commit
       Remove-Item $CurrentFile -Force -ErrorAction Stop
       Return
      }
      #Print message if not file not found (because of recurse)
      if ($CurrentError.CategoryInfo.Reason -ne "ItemNotFoundException") {
       write-colored -Color "Red" -NonColoredText "`r$CurrentFile : " -ColoredText $Error[0]
      }
     }
    }
    ProgressClear
    $ObjectCountAfterAction=$ObjectCount-$((Get-ChildItem $_ -ErrorAction Stop | Where-Object {($_.LastWriteTime -lt (Get-Date).AddDays(-$NumberOfDays))})).Count
    write-Blank
    write-Centered -Color "Green" -Message "[****** $ObjectCountAfterAction files deleted from $($_) ******]"
   } else {
     write-host -foregroundcolor "Magenta" "Cancelled"
   }
   Write-StarLine
  } catch {
   write-colored -Color "Red" -ColoredText $Error[0]
  }
 }
}
Function ConvertTo-PDF { # Convert any file to PDF using the MS Print To PDF virtual Printer
 Param (
  [Parameter(Mandatory=$true)]$TextDocumentPath
 )
 Add-Type -AssemblyName System.Drawing
 $doc = New-Object System.Drawing.Printing.PrintDocument
 $doc.DocumentName = $TextDocumentPath
 $doc.PrinterSettings = new-Object System.Drawing.Printing.PrinterSettings
 $doc.PrinterSettings.PrinterName = 'Microsoft Print to PDF'
 $doc.PrinterSettings.PrintToFile = $true
 $file=[io.fileinfo]$TextDocumentPath
 $pdf= [io.path]::Combine($file.DirectoryName,$file.BaseName) + '.pdf'
 $doc.PrinterSettings.PrintFileName = $pdf
 $doc.Print()
 $doc.Dispose()
}
Function Disable-ScreenSaver { # Disable screensaver GPO (Will work only until the GPO reapplies)
 if ( ! (Assert-IsAdmin) ) {Write-host -ForegroundColor "red" "You must be admin to run this command"; return}
 $RegKey="\Software\Policies\Microsoft\Windows\Control Panel\Desktop"
 $("ScreenSaveActive","ScreenSaverIsSecure","ScreenSaveTimeOut") | ForEach-Object {
  Set-RegAllUserRegKey $RegKey -RegName $_ -RegValue 0
 }
}
Function Disable-IEEnhancedSecurity { # Disable IEEnhancedSecurity on Windows Server
 $AdminKey = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}"
 Set-ItemProperty -Path $AdminKey -Name "IsInstalled" -Value 0 -Force
}
Function Expand-ZIPFile { # Unzip all files of a Zip to a specific destination - Non external app required
 Param (
  [Parameter(Mandatory=$true)]$File,
  [Parameter(Mandatory=$true)]$Destination
 )
 if ( ! (test-path $File)) { write-Colored -Color "Red" -ColoredText "Unavailable file : $File" ; return }

 New-Item -type directory "$Destination" 2>&1 | Out-Null
 $Shell = new-object -com shell.application
 $Zip = $Shell.NameSpace($File)
 foreach($item in $zip.items()) { $Shell.Namespace($Destination).copyhere($Item),16 }
}
Function Read-ZipFile2 { # Read Zip File content
 Param (
  [Parameter(Mandatory=$true)]$File
 )
 if ( ! (test-path $File)) { write-Colored -Color "Red" -ColoredText "Unavailable file : $File" ; return }

 $Shell = new-object -com shell.application
 $FullPath = (Resolve-Path $File).Path
 $Zip = $Shell.NameSpace($FullPath)
 $Zip.items()
}
Function Read-ZipFile { # Read Zip File content using dotnet Object (faster but locks the file)
 Param (
  [Parameter(Mandatory=$true)]$File
 )
 if ( ! (test-path $File)) { write-Colored -Color "Red" -ColoredText "Unavailable file : $File" ; return }

 $FullPath = (Resolve-Path $File).Path
 $ZipFileRead = [System.IO.Compression.ZipFile]::OpenRead($FullPath)
 $FileContent = $ZipFileRead.Entries
 $ZipFileRead.Dispose()
 $FileContent
}
Function Find-TextInFiles {
 Param (
  $Path,
  $TextToFind
 )
 Get-ChildItem -path $Path -Recurse -exclude *.dll,*.exe | Select-String $TextToFind | Select-Object -unique path | ForEach-Object { $_.path}
}
Function Get-FileFromURL { # Download file from URL - Try to follow link if possible
 Param (
  [Parameter(Mandatory=$true)]$Link,
  $OutputFile,
  $OutputFolder
 )
 #Should use browser authentication (check with basic parsing => mandatory for Core Server)

 #This will speed file download a lot !
 $progressPreference = 'silentlyContinue'

 $start_time = Get-Date
 Write-Colored -Color Cyan -PrintDate -ColoredText "Checking real filename"

 #Check if destination file is specified
 if (! $outputfile) {
  try {
   #Get Real FileName if available
   #Direct Connexion
   $FullLink = (Invoke-WebRequest -Uri $link -Method Head -UseBasicParsing).BaseResponse.ResponseUri.AbsoluteUri
   #Via Proxy
   if (! $FullLink) {
    $FullLink = (Invoke-WebRequest -Uri $link -Method Head -UseBasicParsing).BaseResponse.RequestMessage.RequestUri.OriginalString
   }
   $outputfile=[System.IO.Path]::GetFileName(($FullLink))
  } catch {
   #If cannot find filename and nothing is specified then the end of the link name will be used
   $outputfile=[System.IO.Path]::GetFileName(($link))
  }
 }

 Write-Colored -Color Cyan -PrintDate -ColoredText "Starting download of file $outputfile, please wait"

 if ($OutputFolder) {
  $destinationPath = Join-Path -Path $OutputFolder -ChildPath $outputfile
 } else {
  $destinationPath = $outputfile
 }
 Write-Colored -Color Cyan -PrintDate -ColoredText "Source URL: $link"
 Write-Colored -Color Cyan -PrintDate -ColoredText "Destination: $destinationPath"
 Write-Colored -Color Cyan -PrintDate -ColoredText "PowerShell version: $($PSVersionTable.PSVersion)"

 try {
  $response = Invoke-WebRequest -Uri $link -OutFile $destinationPath -UseBasicParsing -ErrorAction Stop
  if ($response.StatusCode) {
   Write-Colored -Color Cyan -PrintDate -ColoredText "HTTP status: $($response.StatusCode) $($response.StatusDescription)"
  }
 } catch {
  $exception = $_.Exception
  Write-Colored -Color "Red" -PrintDate -ColoredText "Download failed: $($exception.Message)"
  if ($exception.Response) {
   Write-Colored -Color "Red" -PrintDate -ColoredText "HTTP status: $([int]$exception.Response.StatusCode) $($exception.Response.StatusDescription)"
  }
  if ($exception.InnerException) {
   Write-Colored -Color "Red" -PrintDate -ColoredText "Inner exception: $($exception.InnerException.Message)"
  }
  return
 }

 if (!(Test-Path -LiteralPath $destinationPath)) {
  Write-Colored -Color "Red" -PrintDate -ColoredText "Download completed but no file was created at: $destinationPath"
  return
 }

 $FileSize = Format-FileSize (Get-ChildItem -LiteralPath $destinationPath).Length

 Write-Colored -Color Cyan -PrintDate -ColoredText "Downloaded file $destinationPath in $((Get-Date).Subtract($start_time).Seconds) second(s) [$FileSize]"

 return $destinationPath
}
Function Get-FileContent { # Can be used to search for a string in a file
 Param (
  [Parameter(Mandatory=$true)]$File,
  [Parameter(Mandatory=$true)]$StringToSearch,
  [Switch]$Context
 )
 write-blank
 Write-Colored -Color $defaultblue -NonColoredText "Search for message " $StringToSearch -nonewline
 Write-Colored -Color $defaultblue -NonColoredText " in " $File

 if ( $Context ) {
  $filecontent=get-content $File | select-string $StringToSearch -context 0,1
 } else {
  $filecontent=get-content $File | select-string $StringToSearch
 }

 if ( ! $filecontent ) { write-blank ; write-colored "darkgreen" "" "Cannot find `"$StringToSearch`" in $File"} else { $filecontent }
}
Function Get-RDPSession { # List open RDP Sessions (Convert qwinsta them to PS Object)
 $Results = qwinsta
 #Extract titles
 $PropertiesTitle = $Results[0].Trim(" ") -replace (" +",";")
 #Convert to Title Case
 $PropertiesTitle = (Get-Culture).TextInfo.ToTitleCase($PropertiesTitle.ToLower()).split(";")
 #Add Column
 $PropertiesTitle += "Current"
 #Get sessions
 $Sessions = $Results[1..$($Results.Count -1)]

 Foreach ($Session in $Sessions) {
  #If first character is > then it's current session
  if ( $($Session.Substring(0,1).Trim()) -eq "`>" ) { $current = $true } else { $current = $false }
  $hash = [ordered]@{
   $PropertiesTitle[0] = $Session.Substring(1,18).Trim()
   $PropertiesTitle[1] = $Session.Substring(19,22).Trim()
   $PropertiesTitle[2] = $Session.Substring(41,7).Trim()
   $PropertiesTitle[3] = $Session.Substring(48,8).Trim()
   $PropertiesTitle[4] = $Session.Substring(56,12).Trim()
   $PropertiesTitle[5] = $Session.Substring(68,8).Trim()
   $PropertiesTitle[6] = $current
   'ComputerName' = $env:ComputerName
  }
  New-Object -TypeName PSObject -Property $hash
 }
}
Function Get-NetAdapterPowersaving { # Check Powersaving values on Network Adapters - Can disable PowerSaving for performance issues
 Param (
  [Switch]$Disable
 )
  $NIC_List=@()
 foreach ($NIC in (Get-NetAdapter -Physical)){
  $PowerSaving = Get-CimInstance -ClassName MSPower_DeviceEnable -Namespace root\wmi | Where-Object {
   $_.InstanceName -match [Regex]::Escape($NIC.PnPDeviceID)
  }
  $NIC_List+=[pscustomobject]@{DeviceName=$NIC.Name;Description=$NIC.InterfaceDescription;MacAddress=$NIC.MacAddress;Status=$NIC.Status;PhysicalMediaType=$NIC.PhysicalMediaType;Powersaving=$PowerSaving.Enable}
  if ($Disable) {
   if ($PowerSaving.Enable){
    write-host "Disabling powersaving on device $($NIC.Name)"
    $PowerSaving.Enable = $false
    $PowerSaving | Set-CimInstance
  }
 }
 }
 return $NIC_List
}
Function Get-IniContent { # Convert INI file to a Powershell Object
 Param (
  $filePath
 )
 #Script found here : https://devblogs.microsoft.com/scripting/use-powershell-to-work-with-any-ini-file/
 $ini = @{}
 switch -regex -file $FilePath {
 # Section
  "^\[(.+)\]" { $section = $matches[1] ; $ini[$section] = @{} ; $CommentCount = 0 }
  # Comment
  "^(;.*)$" { $value = $matches[1] ; $CommentCount = $CommentCount + 1 ; $name = "Comment" + $CommentCount ; $ini[$section][$name] = $value }
  # Key
   "(.+?)\s*=(.*)" { $name,$value = $matches[1..2] ; $ini[$section][$name] = $value }
 }
 return $ini
}
Function Get-WindowsImageInfo { # Get information from a Windows Image
 Param (
  $ImagePath="D:\sources\install.wim"
 )
 $IndexList = (Dism /Get-ImageInfo /ImageFile:$ImagePath | Select-String "Index") -replace "Index : ",""
 $OS_List=@()
 $IndexList | ForEach-Object {
  $CurrentIndexInfo=dism /Get-WimInfo /WimFile:$ImagePath /index:$_
  $OS_List+=New-Object PSObject -Property @{
  Name=($CurrentIndexInfo | select-string "Name :") -Replace("Name : ")
  Description=($CurrentIndexInfo | select-string "Description :") -Replace("Description : ")
  Architecture=($CurrentIndexInfo | select-string "Architecture :") -Replace("Architecture : ")
  Version=($CurrentIndexInfo | select-string "Version :") -Replace("Version : ")
  Edition=($CurrentIndexInfo | select-string "Edition :") -Replace("Edition : ")
  Installation=($CurrentIndexInfo | select-string "Installation :") -Replace("Installation : ")
  ProductType=($CurrentIndexInfo | select-string "ProductType :") -Replace("ProductType : ")
  ProductSuite=($CurrentIndexInfo | select-string "ProductSuite :") -Replace("ProductSuite : ")
  Created=($CurrentIndexInfo | select-string "Created :") -Replace("Created : ")
  Modified=($CurrentIndexInfo | select-string "Modified :") -Replace("Modified : ")
 }
 }
 $OS_List
}
Function Get-TeamviewerSettings { # Get all Teamviewer settings locally or remotely (Includes ID)
 Param (
  $remotecomputer
 )
 #On Winx86 : (get-ItemProperty "HKLM:\SOFTWARE\TeamViewer").ClientID
 try {
  if ($remotecomputer) {
   $returnresult=Invoke-Command -ComputerName $remotecomputer -ErrorAction Stop -ScriptBlock {get-ItemProperty "HKLM:\SOFTWARE\WOW6432Node\TeamViewer"}
  } else {
   $returnresult=get-ItemProperty "HKLM:\SOFTWARE\WOW6432Node\TeamViewer"
  }
  $returnresult | Select-Object ClientID,Proxy_IP,General_DirectLAN,Version
 }catch {
  write-host -foregroundcolor "Red" $Error[0]
 }
}
Function Get-AntiVirus { # Get Current antivirus used (Only if the antivirus respects Microsoft Implementations)
 Try {
  $AntiVirusProducts = Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop
 } Catch {Return}

 Function Format-AntivirusIdToStatus ($AntivirusStatusID) {
  $AntivirusStatusIDHex = [convert]::ToString($AntivirusStatusID, 16).PadLeft(6,'0')

  $RealTimeProtectionStatus = switch ($AntivirusStatusIDHex.Substring(2,2)) {
   "00" {"Off"}
   "01" {"Disabled"}
   "10" {"On"}
   "11" {"On"}
   default {"UNKNOWN"}
  }
  $DefinitionStatus = switch ($AntivirusStatusIDHex.Substring(4,2)) {
   "00" {"Up To Date"}
   "10" {"Out Of Date"}
   default {"UNKNOWN"}
  }
  Return $RealTimeProtectionStatus,$DefinitionStatus
 }

 $ComputerList = @()

 $AntiVirusProducts | ForEach-Object {
  $Status=Format-AntivirusIdToStatus $_.productState
  $ComputerList += New-Object -TypeName PSObject -Property @{
   'Computername'=$computername
   'DisplayName'=$_.displayName
   'Product GUID'=$_.instanceGuid
   'Product Executable'=$_.pathToSignedProductExe
   'Reporting Executable'=$_.pathToSignedReportingExe
   'Definition Status'=$Status[1]
   'Real-time Protection Status'=$Status[0]
   'TimeStamp'=Format-Date $_.timestamp
  }
 }
 Return $ComputerList
}
Function Get-ProcessWithPath { # Shows all process which contains a path
 Get-Process -IncludeUserName  | Select-Object StartTime,Name,Id,UserName,Product,Description,Path | Where-Object Path | Sort-Object StartTime | Format-Table
}
Function Get-WallpaperForAllUsers { # Check the wallpaper applied for all users (can set a wallpaper for all users)
 Param (
  $Wallpaper="C:\Windows\Web\Wallpaper.jpg",
  [switch]$Set
 )
 New-PSDrive -Name 'HKU' -PSProvider Registry -Root 'HKEY_USERS' | Out-Null
 $RegValueToUpdate="Control Panel\Desktop"

 foreach( $User in $((Get-ChildItem HKU:\).PSChildName | Sort-Object )) {
  try {$Value=(Get-ItemProperty -ErrorAction SilentlyContinue -Path "HKU:\$user\$RegValueToUpdate")} catch { Write-Error "Nothing here" }
  if (! $value) {return} else {
   $CurrentUser=Get-UserFromSID $User
   $UserRegPath="HKU:\$user\$RegValueToUpdate"
   $OldValue=(Get-ItemProperty -path $UserRegPath).WallPaper
   write-host -foregroundcolor "Green" "Value for user `'$CurrentUser`' : $OldValue [$UserRegPath]"
   if ($Set) {
    Set-ItemProperty -path $UserRegPath -name 'Wallpaper' -value $Wallpaper
    $NewValue=(Get-ItemProperty -path $UserRegPath).WallPaper
    write-host -foregroundcolor "Green" "Value for user `'$CurrentUser`' : $NewValue [$UserRegPath]"
   }
  }
 }
}
Function Get-DuplicatePSModules { # Check duplicate Powershell modules as the old versions are not automatically removed (by default only checks one module folder)
 Param (
  $ModulePaths=($env:PSModulePath -split ";")[0], # Look only the first one by default, other are usually system ones
  [Switch]$Remove
 )
 #$PSModulePath variable contains too many folder. Specific Apps folders may appear here also.

 $OldModuleList = @()

 $ModulePaths | ForEach-Object {
  Try {
   Get-ChildItem $_ -Directory -ErrorAction Stop | ForEach-Object {
    $CurrentModule = $_.FullName
    $ModuleVersions = Get-ChildItem $CurrentModule -Directory | Select-Object Name,FullName,@{Label='Version';Expression={[Version]$_.Name}} | Sort-Object Version
    if ($ModuleVersions.count -gt 1) {
     $LatestVersion = $($ModuleVersions | Select-Object -Last 1).Name
     $ModuleVersions | Select-Object -Index 0, ($ModuleVersions.Count -2) | ForEach-Object {
      $OldModuleList+=[pscustomobject]@{Name = $_.FullName ; LatestVersion = $LatestVersion}
     }
    }
   }
   If ($Remove) {
    # Remove-Item $OldModuleList.Name -Recurse -Verbose -Force
    $OldModuleList | ForEach-Object {
     Write-Host -ForegroundColor Cyan "Removing $($_.Name)"
     Remove-Item $_.Name -Recurse -Force
    }
   } else {
    $OldModuleList
   }
  } Catch {
   write-host -foregroundcolor "red" $error[0]
  }
 }
}
Function Get-WebSiteCertificate { # built from here : https://gist.github.com/jstangroome/5945820 - Works on PS Core
 Param (
  [Parameter(Mandatory=$true)][string]$URL,
  [Int16]$Port=443,
  [Int]$Timeout = 500

 )
 $certificate = $null
 $TcpClient = New-Object -TypeName System.Net.Sockets.TcpClient
 $TcpClient.ReceiveTimeout = $Timeout
 $TcpClient.SendTimeout = $Timeout

 try {
  $TcpClient.Connect($URL, $Port)
  $TcpStream = $TcpClient.GetStream()
  $SslStream = New-Object -TypeName System.Net.Security.SslStream -ArgumentList @($TcpStream, $true)
  try {
   $SslStream.AuthenticateAsClient($URL)
   $certificate = $SslStream.RemoteCertificate
  } finally {
   $SslStream.Dispose()
  }
 } catch {
 Write-Host -ForegroundColor Red "Error checking URL `"$URL`" on port $Port with a timeout of $Timeout`ms ($($Error[0]))"
 } finally {
  $TcpClient.Dispose()
 }
 if ($certificate) {
  if ($certificate -isnot [System.Security.Cryptography.X509Certificates.X509Certificate2]) {
   $certificate = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $certificate
  }
 }
 return $certificate
}
Function Get-CertificatStatusFromList { # Check Certificat status from a list
 Param (
  [Parameter(Mandatory=$true)][string]$FileName # Must be a CSV containing the list of site with the important column being 'SiteName'
 )
 import-csv $FileName | ForEach-Object {
   $URL_Called = $_.SiteName
   get-certificate -Domain $URL_Called -Timeout .1 | Select-Object  -ExcludeProperty Thumbprint @{Label='URL_Called';Expression={$URL_Called}},NotBefore,NotAfter,Issuer,Subject
 } | Export-Csv "$FileName`_Result.csv"
}
Function Get-Weather { # Shows weather
 Param (
  $Town = "Bordeaux"
 )
 (Invoke-WebRequest http://wttr.in/$Town -UserAgent "curl").Content
}
Function Install-ModuleRemote { # Install a Module on a remote machine
 Param (
  [Parameter(Mandatory=$true)]$RemoteServer,
  $ModuleName="PSWindowsUpdate",
  $PsModuleRequiredVersion="2.1.1.2",
  $PSMinVersion="5"
 )
 $ErrorActionPreference="Stop"
 try {

  #Check Remote Access
  write-host -foregroundcolor Blue "$(get-date -uformat '%Y-%m-%d %T') - $RemoteServer - Checking Remote Access"
  $PsRemoteResult=$(Try {Test-WSMAN $RemoteServer -ErrorAction Stop | Out-Null; $true} catch {$false})
  If (! $PsRemoteResult) {Throw "$(get-date -uformat '%Y-%m-%d %T') - $RemoteServer - WinRM is not accessible"}

  #Open Session
  write-host -foregroundcolor Blue "$(get-date -uformat '%Y-%m-%d %T') - $RemoteServer - Opening Session"
  $SessionInfo=New-PSSession -ComputerName $RemoteServer -Name "UpdateModule$ModuleName"

  #Check Remote PS Version
  write-host -foregroundcolor Blue "$(get-date -uformat '%Y-%m-%d %T') - $RemoteServer - Checking PS Version"
  $PSVersion=invoke-command -Session $SessionInfo -Scriptblock {$psversiontable.PSVersion.Major}
  if ($PSVersion -lt $PSMinVersion) {Throw "$(get-date -uformat '%Y-%m-%d %T') - $RemoteServer - Powershell $PSMinVersion or more is required (Current version : $PSVersion)"}

  #Check existing module
  $RemotePsModuleVersion=invoke-command -ArgumentList $ModuleName -Session $SessionInfo -Scriptblock {
   $ModuleName=$args[0]
   # try {(get-command -Module $Using:ModuleName -ErrorAction Stop -WarningAction silentlyContinue)[0].Version -join "" } catch { "N/A" }
   try {(get-command -Module $ModuleName -ErrorAction Stop -WarningAction silentlyContinue)[0].Version -join "" } catch { "N/A" }
  }
  if ($RemotePsModuleVersion -eq $PsModuleRequiredVersion) {
   write-host -foregroundcolor Yellow "$(get-date -uformat '%Y-%m-%d %T') - $RemoteServer - PS Module $ModuleName version $PsModuleRequiredVersion is already installed" ; return
  }

  #Remove existing module
  write-host -foregroundcolor Blue "$(get-date -uformat '%Y-%m-%d %T') - $RemoteServer - Removing existing module $ModuleName"
  invoke-command -Session $SessionInfo -ArgumentList $ModuleName -scriptblock {
   # $ModuleName=$Using:ModuleName
   $ModuleName=$args[0]
   Remove-Module $ModuleName -ErrorAction SilentlyContinue
   # Uninstall-Module $ModuleName -ErrorAction SilentlyContinue
   $ModulePath="C:\Program Files\WindowsPowerShell\Modules\$ModuleName"
   write-host -foregroundcolor Blue "$(get-date -uformat '%Y-%m-%d %T') - Module Path : $ModulePath"
   if ($(Test-Path $ModulePath)) {
    Takeown /r /a /d Y /f $ModulePath | Out-Null
	Remove-Item -Recurse -Force $ModulePath | Out-Null
   }
  }

  #Install new module
  write-host -foregroundcolor Blue "$(get-date -uformat '%Y-%m-%d %T') - $RemoteServer - Copy new module and import"
  $progressPreference = 'silentlyContinue'
  Copy-Item -Path "C:\Program Files\WindowsPowerShell\Modules\$ModuleName\" -Force -Recurse -ToSession $SessionInfo -Destination "C:\Program Files\WindowsPowerShell\Modules\"
  invoke-command -Session $SessionInfo -scriptblock {
   Import-Module $ModuleName
  }
 } Catch {
  write-host -foregroundcolor Red "$(get-date -uformat '%Y-%m-%d %T') - $RemoteServer - ERROR : $($Error[0])"
 }
 try { Remove-PSSession $SessionInfo -ErrorAction SilentlyContinue } catch { Write-Error "Nothing here" }
}
Function New-Password { # Generate random password.  Will not start with : @ | and will not use : ' %^,<>"~`
 Param (
  [int]$Length=16,
  [ValidateSet("ASCII","ASCII-Limited","AlphaNum")]$Type="ASCII",
  [Switch]$Clip,
  [Switch]$ScriptCompatible
 )

 Switch ($Type) {
  ASCII {[string[]]$sourcedata=$(For ($a=33;$a -le 126;$a++) {$ascii+=,[char][byte]$a} ; $ascii)} #All ascii characters
  ASCII-Limited {[string[]]$sourcedata=$(For ($a=48;$a -le 122;$a++) {$ascii+=,[char][byte]$a} ; $ascii)} #Different set of ascii
  AlphaNum {[string[]]$sourcedata=For ($a=65;$a -le 90;$a++) {$sourcedata+=,[char][byte]$a} ; For ($a=97;$a -le 122;$a++) {$sourcedata+=,[char][byte]$a} ;For ($a=48;$a -le 57;$a++) {$sourcedata+=,[char][byte]$a}} #AlphaNum
 }

 #[char][byte]32 =
 #[char][byte]34 = "
 #[char][byte]37 = %
 #[char][byte]39 = '
 #[char][byte]44 = ,
 #[char][byte]58 = :
 #[char][byte]59 = ;
 #[char][byte]60 = <
 #[char][byte]61 = =
 #[char][byte]62 = >
 #[char][byte]63 = ?
 #[char][byte]64 = @
 #[char][byte]94 = ^
 #[char][byte]96 = `
 #[char][byte]126 = ~

 $Hashlist = "$([char][byte]39)$([char][byte]32)$([char][byte]37)$([char][byte]94)$([char][byte]44)$([char][byte]60)$([char][byte]62)$([char][byte]63)$([char][byte]34)$([char][byte]126)$([char][byte]96)"
 if ($ScriptCompatible) {
  $Hashlist = $Hashlist + $([char][byte]64) + $([char][byte]61) + $([char][byte]58) + $([char][byte]59)
 }

 $HashlistFirstCharacter = $HashlistFirst + $([char][byte]64)

 For ($loop=1; $loop -le $length; $loop++) {
  $Temp = $($sourcedata | GET-RANDOM)
  if ($loop -eq 1) {
   while ("$HashlistFirstCharacter".Contains($Temp)) {
    $Temp = $($sourcedata | GET-RANDOM)
   }
  } else {
   while ("$Hashlist".Contains($Temp)) {
    $Temp = $($sourcedata | GET-RANDOM)
   }
  }
  $TempPassword+=$Temp
 }

 #To send answer to clipboard
 if ($clip) {$TempPassword | CLIP}
 return $TempPassword
}
Function Optimize-Teams { # Reset Teams entirely
 Param (
  [Switch]$NoConfirm
 )
 $TeamsPath="$env:APPDATA\Microsoft\teams"
 # $TeamsBinaryPath="$env:LOCALAPPDATA\Microsoft\Teams"
 Write-Host "Stopping Teams Process" -ForegroundColor Cyan
 try {
  $TeamsProcess=Get-Process -ProcessName ms-teams -ErrorAction SilentlyContinue
  if ($TeamsProcess) {
   Stop-Process -Force -ErrorAction Stop $TeamsProcess
   Start-Sleep 3
   If ($(Get-Process -ProcessName Teams -ErrorAction SilentlyContinue)) {
    Throw "Error Stopping Teams process"
   }
  }
  Write-Host "Teams Process Sucessfully Stopped" -ForegroundColor Green
 } catch {
  Write-Host "Error Stopping Teams $($Error[0])" -ForegroundColor Red
 }
 Write-Host "Clearing Teams Disk Cache" -ForegroundColor Cyan
 try {
  $FolderList=@(
   "$TeamsPath\application cache\cache",
   "$TeamsPath\blob_storage",
   "$TeamsPath\databases",
   "$TeamsPath\cache",
   "$TeamsPath\gpucache",
   "$TeamsPath\Indexeddb",
   "$TeamsPath\Local Storage",
   "$TeamsPath\tmp"
  )
  $FolderList | ForEach-Object {
   $Folder=Get-ChildItem $_ -ErrorAction SilentlyContinue
   if ($Folder) {
    if ($NoConfirm) {
     Remove-Item -Path $_ -Recurse -Confirm:$false
    } else {
     Remove-Item -Path $_ -Recurse
    }
   }
  }
  Write-Host "Teams Disk Cache Cleaned" -ForegroundColor Green
 } catch {
  Write-Host "Error removing Teams data $($Error[0])"
 }

 Write-Host "Cleanup Complete... Launching Teams" -ForegroundColor Green
 #Start-Process -FilePath $TeamsBinaryPath\Current\Teams.exe -PassThru
}
Function Open-EtcHost { # Opens ETC Host in a notepad
 notepad c:\windows\system32\drivers\etc\hosts
}
Function Remove-SkypeAds { # Remove Skype ADs (may not be usefull anymore)
 $RegKey="HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\skype.com\apps"
 New-Item $RegKey -Force | Out-Null
 Set-RegKey -RegKey $RegKey -Name "https" -Value "4" -Type "DWord"

 #not required if done before installing skype
 $SkypeProfileName = read-host "What is your skype username"
 while ( ! (Test-Path $env:APPDATA\skype\$SkypeProfileName\) -or ! $SkypeProfileName) {
  write-Colored -Color "Red" "" "`"$SkypeProfileName`" does not exist or a connexion was not done with this account on this computer"
  $SkypeProfileName = read-host "What is your skype username"
 }
 $configpath= "$env:APPDATA\skype\$SkypeProfileName\config.xml"

 (Get-Content $configpath).Replace("<AdvertPlaceholder>1</AdvertPlaceholder>","<AdvertPlaceholder>0</AdvertPlaceholder>") | Set-Content $configpath
}
Function Remove-LocalOutlookAddressBooks { # Remove local Outlook Offline Address Books
 try {
  remove-item "$($env:LOCALAPPDATA)\Microsoft\Outlook\Offline Address Books\" -recurse -ErrorAction Stop
 } catch {
  write-host -foregroundcolor "Red" $error[0]
 }
}
Function Save-Wallpapers { #Copy Spotlight images (Random Backgrounds) file to a folder
 Param (
  $Destination="$home\Pictures\Wallpapers"
 )
 if ( ! (test-path $Destination) ) { New-Item -type directory "$Destination" 2>&1 | Out-Null}
 Get-ChildItem $home\AppData\Local\Packages\Microsoft.Windows.ContentDeliveryManager_cw5n1h2txyewy\LocalState\Assets | Where-Object {$_.length -gt 400kb} | ForEach-Object { Copy-Item -force -path $_.FullName -Destination "$Destination\$($_.Name).jpg" }
}
Function Set-LockScreenInfo { # Add information of the lockscreen wallpaper (Machine name etc.). No external software required [Work in progress]
 Param (
  $SourceFilename = "$($env:windir)\Web\Wallpaper.jpg",
  $SupportMail = "toto@toto.com",
  $SupportPhone = "3615"
 )

 #Load Var
 Add-Type -AssemblyName system.drawing

 $DestFilename = "$($env:windir)\system32\oobe\info\backgrounds\backgroundDefault.jpg"

 #If registry key does not exist create it (Requires admin rights)
 if(!(Test-Path HKLM:\Software\Microsoft\Windows\CurrentVersion\Authentication\LogonUI\Background )) {
  New-Item "HKLM:\Software\Microsoft\Windows\CurrentVersion\Authentication\LogonUI\" -Name "Background" -Force
 }

 # should use : "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "UseOEMBackground" "1"
 # Check info https://www.howtogeek.com/112110/how-to-set-a-custom-logon-screen-background-on-windows-7/
 # Check info https://gallery.technet.microsoft.com/scriptcenter/LSInfo-BGInfo-for-WIndows-43d58172/view/Discussions#content

 #Force OEM Login
 New-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Authentication\LogonUI\Background" -Name "OEMBackground" -Value 1 -PropertyType "DWord" -Force

 #Create required folders (Requires admin rights)
 mkdir "$($env:windir)\system32\oobe\info" -Force
 mkdir "$($env:windir)\system32\oobe\info\backgrounds" -Force

 #Load File
 $SourceFilename=get-item $SourceFilename
 $bmp = [System.Drawing.Image]::Fromfile($SourceFilename);

 #Set default font/colors
 $font = New-Object System.Drawing.Font("Arial",8,[System.Drawing.FontStyle]::Regular)
 $brushfg = [System.Drawing.Brushes]::Black
 $graphics = [System.Drawing.Graphics]::FromImage($bmp)

 #Draw
 $graphics.DrawString("Computername: $($env:COMPUTERNAME)",$font,$brushfg,500,0)
 $boottime = get-date -uformat '%Y-%m-%d %T' $((Get-CimInstance Win32_OperatingSystem).lastbootuptime)
 $graphics.DrawString("Last Boot: $($boottime)",$font,$brushfg,500,32)
 $graphics.DrawString("Support Mail : $SupportMail",$font,[System.Drawing.Brushes]::blue,500,48)
 $graphics.DrawString("Support Phone : $SupportPhone",$font,[System.Drawing.Brushes]::blue,500,64)

 $graphics.Dispose()
 $bmp.Save($DestFilename)
}
Function Set-CurrentUserLang { # Set User locales
 param(
  [ValidateSet("FR","DE","US","Mixed")][String]$Lang='Mixed'
 )

 $Lang_List=@()
 #Settings for Mixed : US Lang + FR KeyBoard
 $Lang_List+=[pscustomobject]@{Lang="Mixed";WinUserLanguageList="en-US";WinSystemLocale="en-US";Culture="fr-FR";WinHomeLocation="84";Input="0409:0000040C"}
 #Settings for FR : FR for all but Unicode
 $Lang_List+=[pscustomobject]@{Lang="FR";WinUserLanguageList="fr-FR";WinSystemLocale="en-US";Culture="fr-FR";WinHomeLocation="84";Input="0409:0000040C"}
 #Settings for US : US for all
 $Lang_List+=[pscustomobject]@{Lang="US";WinUserLanguageList="en-US";WinSystemLocale="en-US";Culture="en-US";WinHomeLocation="244";Input="0409:00000409"}
 #Settings for DE : DE for all but Unicode
 $Lang_List+=[pscustomobject]@{Lang="DE";WinUserLanguageList="de-DE";WinSystemLocale="en-US";Culture="de-DE";WinHomeLocation="94";Input="0407:00000407"}

 $ChosenLang=$Lang_List | Where-Object {$_.Lang -eq $Lang}

 write-host "Setting Language as $($ChosenLang.WinUserLanguageList)"
 #OS/Menu Language ('-Force' removes all other languages)
 set-WinUserLanguageList $($ChosenLang.WinUserLanguageList) -Force

 #Set UI Language
 # Set-WinUILanguageOverride $($ChosenLang.WinUserLanguageList)

 #Language For Non Unicode programs / Default Language
 Set-WinSystemLocale -SystemLocale $ChosenLang.WinSystemLocale

 #Regional Format (date separator etc.)
 Set-Culture $ChosenLang.Culture

 #Region
 Set-WinHomeLocation -GeoId $ChosenLang.WinHomeLocation

 if ($Lang -eq "Mixed") {
  #Keyboard (to have a different keyboard than language keyboard)
  $CurrentLang=Get-WinUserLanguageList
  $CurrentLang[0].InputMethodTips.Clear()
  $CurrentLang[0].InputMethodTips.Add($ChosenLang.Input)
  Set-WinUserLanguageList $CurrentLang -Force
 }
}
Function Set-CurrentUserLangToAllUsers { # Set the current local from current user to all user
 Param (
  [Parameter(Mandatory=$true)]$UserToCopy
 )

 ############ [ Variables ] ############

 $TempLocation='C:\Windows\Temp'
 $DefaultHKEY = "HKU\DEFAULT_USER"
 $DefaultRegPath = "C:\Users\Default\NTUSER.DAT"
 $UserList=@(".DEFAULT","DEFAULT_USER","S-1-5-18")

 #Remove all lang files
 Remove-Object$TempLocation\Lang*.reg

 Write-Colored "Green" -NonColoredText "$(get-date -uformat '%Y-%m-%d %T') - " -ColoredText "Mount REG"
 #Mount NTUSER.DAT in local Registry
 reg load $DefaultHKEY $DefaultRegPath | Out-Null
 #Mount HKU in Registry
 New-PSDrive -Name 'HKU' -PSProvider Registry -Root 'HKEY_USERS' | Out-Null

 $UserSID=Get-SIDFromUser $UserToCopy

 if (! $UserSID) {
  write-Colored -Color "Red" -NonColoredText "$(get-date -uformat '%Y-%m-%d %T') - " -ColoredText "User $UserToCopy does not exist"
  return
 }

 Try {
  get-item "HKU:\$UserSID\Control Panel\Input Method" | Out-Null
 } catch {
  write-Colored -Color "Red" -NonColoredText "$(get-date -uformat '%Y-%m-%d %T') - " -ColoredText "The profile of User $UserToCopy is not accessible (Open Session)"
  return
 }

 Write-Colored "Green" -NonColoredText "$(get-date -uformat '%Y-%m-%d %T') - " -ColoredText "Get Current User Config"

 #Export Required Registry Keys from Chosen user

 $CurrentPath="HKEY_USERS\$UserSID"

 try {
 reg export "$CurrentPath\Control Panel\Input Method" $TempLocation\LangExport_1.reg | Out-Null
 reg export "$CurrentPath\Control Panel\International" $TempLocation\LangExport_2.reg | Out-Null
 reg export "$CurrentPath\Keyboard Layout" $TempLocation\LangExport_3.reg | Out-Null
 } catch {
  write-Colored -Color "Red" -NonColoredText "$(get-date -uformat '%Y-%m-%d %T') - " -ColoredText $Error[0]
  return
 }

 if (! (test-path $TempLocation\LangExport_3.reg)) {
  write-Colored -Color "Red" -NonColoredText "$(get-date -uformat '%Y-%m-%d %T') - " -ColoredText "Error during export"
  Return
 }

 #Merge Files and Remove 'Registry Editor Line Export Line'
 (get-content $TempLocation\LangExport_*.reg).Replace('Windows Registry Editor Version 5.00','') | Out-File -Encoding unicode -FilePath $TempLocation\LangExportFull.Reg

 Write-Colored "Green" -NonColoredText "$(get-date -uformat '%Y-%m-%d %T') - " -ColoredText "Remove Current Info for all users and create New LangFile"

 @('Windows Registry Editor Version 5.00') | Out-File -Encoding unicode -FilePath $TempLocation\LangNew.reg

 #Remove all preloard Layout
 $UserList | ForEach-Object {
  $CurrentUser=$_
  Remove-ItemProperty "HKU:\$CurrentUser\Keyboard Layout\Preload\" -Name *
  (Get-Content $TempLocation\LangExportFull.Reg).replace('[HKEY_CURRENT_USER\', '[HKEY_USERS\'+$CurrentUser+'\') | Out-File -Encoding unicode -FilePath $TempLocation\LangNew.reg -Append
 }

 Write-Colored "Green" -NonColoredText "$(get-date -uformat '%Y-%m-%d %T') - " -ColoredText "Import new lang file"

 reg import $TempLocation\LangNew.Reg 2>&1 | Out-Null

 # write-colored -Color "Green" -ColoredText "Unload NTUSER.DAT"
 # reg unload $DefaultHKEY | Out-Null
}
Function Set-PowershellProfileForAllUsers { # Set a file as the profile for all users
 Param (
  $ProfilePath="$env:OneDrive\Git\PowershellScripts\iClic.psm1"
 )
 $ProfileList=$($PROFILE.AllUsersAllHosts,$PROFILE.CurrentUserAllHosts)
 $ProfileList | ForEach-Object {
  try {
   Write-Host -ForegroundColor Cyan "removing existing profile at $_"
   Remove-Item $_ -ErrorAction silentlycontinue
   write-host -foregroundcolor "Green" "Creating symbolic link for $_ to $ProfilePath"
   new-Item -Path $_ -ItemType HardLink -Value $ProfilePath -ErrorAction Stop
  } catch {
   write-host -foregroundcolor "Red" $Error[0]
  }
 }
}
Function Set-Proxy { # Sets or Unsets the proxy
 Param (
  [Switch]$Set,
  [Switch]$UnSet,
  $Proxy,
  [switch]$System
 )
 $ErrorActionPreference="Stop"
 $ProxyVariables=@("HTTP_PROXY","HTTPS_PROXY")
 $ProxyVariables | ForEach-Object {
  $CurrentProxyVariable=$_
  if ($System) {
   try {
    if ($Set) { [Environment]::SetEnvironmentVariable($CurrentProxyVariable,$Proxy,"Machine") }
    if ($UnSet) { [Environment]::SetEnvironmentVariable($CurrentProxyVariable,$null,"Machine") }
   } Catch {
    write-host -foregroundcolor "Red" $Error[0]
   }
   Write-Host -ForegroundColor "Cyan" "$CurrentProxyVariable : $([Environment]::GetEnvironmentVariable($CurrentProxyVariable,"Machine"))"
  } else {
   if ($Set) {
    [Environment]::SetEnvironmentVariable($CurrentProxyVariable,$Proxy)
    [Environment]::SetEnvironmentVariable($CurrentProxyVariable,$Proxy,[System.EnvironmentVariableTarget]::User)
   }
   if ($UnSet) {
    [Environment]::SetEnvironmentVariable($CurrentProxyVariable,$null,[System.EnvironmentVariableTarget]::User)
    [Environment]::SetEnvironmentVariable($CurrentProxyVariable,$null)
   }
   Write-Host -ForegroundColor "Cyan" "$CurrentProxyVariable current session : $([Environment]::GetEnvironmentVariable($CurrentProxyVariable))"
   Write-Host -ForegroundColor "Cyan" "$CurrentProxyVariable Persistent: $([Environment]::GetEnvironmentVariable($CurrentProxyVariable))"
  }
 }
}
Function Show-ConsoleColors { # Print all the console possible colors
 $colors = [enum]::GetValues([System.ConsoleColor])
 Foreach ($bgcolor in $colors){
  Foreach ($fgcolor in $colors) { Write-Host "$fgcolor|"  -ForegroundColor $fgcolor -BackgroundColor $bgcolor -NoNewLine }
  Write-Host " on $bgcolor"
 }
}
Function Split-FirstAndLastName { # Split a firstname lastname to 2 objects
 Param (
  $FullName
 )
 if ( ! $FullName ) {return}
 #Take All but last space
 $FirstName=$FullName.substring(0,$FullName.lastindexof(" "))
 #Take only what's after last space
 $LastName=$FullName.substring($FullName.lastindexof(" ")+1)
 write-output "$FirstName,$LastName"
}
Function Wait-ProcessTermination { # Script used to wait for the end of a process
 Param (
  [Parameter(Mandatory=$true)]$Process,
  $Message
 )
 $InProgress=1 ; Start-Sleep -s 1
 while ( $InProgress -ne "0" ) {
  $InProgress=(Get-Process | Where-Object { $_.ProcessName -match $Process.split(".")[0] } | Measure-Object).count
  write-host -nonewline "`r$(get-date -uformat "%Y-%m-%d %T") - $Message"
  Start-Sleep -s 1
 }
}
Function MassCheckLinux {
 Param (
  $UserName=$env:USERNAME,
  $CommandLine=" `"hostnamectl | grep 'Operating System' | awk -F':' '{print ```$2}' | xargs`"",
  [Parameter(Mandatory=$true)]$Servers # List of Server Names

 )
 $ServerList=@()
 $Servers | ForEach-Object {
  $CurrentServer=$_
  Progress  -Message "Checking : "  -Value  $CurrentServer
  $PlinkString="plink -no-antispoof -ssh -batch $UserName@$CurrentServer"
  $FullCommandLine=$PlinkString+$CommandLine
  $OsVersionVersion=invoke-expression $FullCommandLine
  $ServerList+=New-Object PSObject -Property @{ServerName=$CurrentServer;Version=$OsVersionVersion}
 }
 $ServerList | Select-Object ServerName,Version
}
Function MassCheckLinuxScript {
 Param (
  $UserName = $env:USERNAME,
  [Parameter(Mandatory=$true)]$ScriptLocation, #Script Path (Full path)
  $ResultLocation = "$iClic_TempPath\LinuxStatus-$(get-date -uformat '%Y-%m-%d').csv",
  [Parameter(Mandatory=$true)]$Servers # List of Server Names
 )
 $FirstRun=$true
 $Servers | ForEach-Object {
  $CurrentServer = $_
  Progress  -Message "Checking : " -Value $CurrentServer
  $RemoteResult = plink -l $UserName -no-antispoof -ssh -batch -m $ScriptLocation $CurrentServer
  $Header="" ; $Content=""
  $RemoteResult -split ";" -replace "^ ","" | ForEach-Object {
   $Header+="$(($_ -split ":")[0]);" ; $Content+="$(($_ -split ":")[1].trim());"
  }
  if ($FirstRun) { $Header > $ResultLocation ;  $FirstRun=$False }
  $Content >> $ResultLocation
 }
}
Function Clear-CBSFolder {
 # For Windows 7 Bug : system queued windows error Reporting taking too much space
 Try {
  Get-Process TrustedInstaller -ErrorAction Stop | Stop-Process -Confirm:$false -Force
 } Catch {
  Write-Error "Nothing here"
 }
 Remove-Item C:\Windows\Logs\CBS\CbsPersist_*.*
 Remove-Item C:\Windows\Logs\CBS\cbs.log
 Start-Service TrustedInstaller
}
function Get-CertProvider { # Check protocol used by a certificate (TPM or not) - Works on PS Core
 [CmdletBinding()]
 param (
  [Parameter(Mandatory = $true, Position = 0)]
  [string]$Thumbprint,

  [ValidateSet('CurrentUser', 'LocalMachine')]
  [string]$StoreLocation = 'CurrentUser'
 )

 $cleanThumbprint = $Thumbprint -replace '\s', ''
 $userFlag = if ($StoreLocation -eq 'CurrentUser') { "-user" } else { "" }

 # Run certutil against the specific store and thumbprint
 $rawOutput = certutil $userFlag -store My $cleanThumbprint 2>&1 | Out-String

 if ($rawOutput -match 'Provider\s*=\s*(.+)') {
  $provider = $matches[1].Trim()
 }
 else {
  $provider = "Provider not found or key missing"
 }

 # Extract Subject Name if available
 $subject = "Unknown"
 if ($rawOutput -match 'Subject:\s*(.+)') {
  $subject = $matches[1].Trim()
 }

 [PSCustomObject]@{
  Thumbprint    = $cleanThumbprint
  Subject       = $subject
  StoreLocation = $StoreLocation
  Provider      = $provider
  IsTPMProtected         = ($provider -eq "Microsoft Platform Crypto Provider")
 }
}
Function New-AzureServiceBusSASToken { # Generate SAS Token using Powershell using Access Policy Name & Key
 Param (
  [Parameter(Mandatory)]$Access_Policy_Name,
  [Parameter(Mandatory)]$Access_Policy_Key,
  [Parameter(Mandatory)]$URI,
  $DurationInSeconds=300
 )
 [Reflection.Assembly]::LoadWithPartialName("System.Web")| out-null
 $Expires=([DateTimeOffset]::Now.ToUnixTimeSeconds())+$DurationInSeconds
 $SignatureString=[System.Web.HttpUtility]::UrlEncode($URI)+ "`n" + [string]$Expires
 $HMAC = New-Object System.Security.Cryptography.HMACSHA256
 $HMAC.key = [Text.Encoding]::ASCII.GetBytes($Access_Policy_Key)
 $Signature = $HMAC.ComputeHash([Text.Encoding]::ASCII.GetBytes($SignatureString))
 $Signature = [Convert]::ToBase64String($Signature)
 $SASToken = "SharedAccessSignature sr=" + [System.Web.HttpUtility]::UrlEncode($URI) + "&sig=" + [System.Web.HttpUtility]::UrlEncode($Signature) + "&se=" + $Expires + "&skn=" + $Access_Policy_Name
 $SASToken
}
Function Get-AzureObjectSingleValueFromID { # Get Single Value from Object ID, must faster
 Param (
  [Parameter(Mandatory)]$ID,
  [ValidateSet("Users","","Groups","Applications","servicePrincipals")]$Type,
  $Value = "displayName", # or UserPrincipalName
  $Token
 )
 if (! $(Assert-IsTokenLifetimeValid -Token $Token -ErrorAction Stop) ) { write-error "Token is invalid, provide a valid token" ; Return }
 $header = @{
  'Authorization' = "$($Token.token_type) $($Token.access_token)"
  'Content-type'  = "application/json"
 }
 (Invoke-RestMethod -Method GET -headers $header -Uri "https://graph.microsoft.com/v1.0/$Type/$ID`?`$select=$Value").$Value
}
Function Get-AzureADObjectInfo { # Get Object GUID Info
 [CmdletBinding()]
 Param (
  # Parameter for the 'SingleID' set
  [Parameter(Mandatory=$true, ParameterSetName='SingleID')]
  [GUID]$ObjectID,

  # Parameter for the 'MultipleIDs' set, accepts an array of GUIDs
  [Parameter(Mandatory=$true, ParameterSetName='MultipleIDs')]
  [GUID[]]$ObjectIDList,

  # Common
  [Switch]$PrintError,
  [Switch]$ShowAll,
  $Token
 )

 try {

 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token

 if ($authDetails.Method -eq "Token") {
   # This block will hold the final objects to be processed, regardless of the method used
   $objectsToProcess = $null
  # --- Logic for SINGLE ID lookup ---
  if ($PSCmdlet.ParameterSetName -eq 'SingleID') {
   Write-Verbose "Getting single object: $ObjectID"
   # Your original Graph call
   $objectsToProcess = Get-AzureGraph -Token $authDetails.Token -GraphRequest "/directoryObjects/$ObjectID" -ErrorAction Stop
  }

  # --- Logic for MULTIPLE ID lookup ---
  if ($PSCmdlet.ParameterSetName -eq 'MultipleIDs') {
   Write-Verbose "Getting multiple objects via POST request."

   $body = @{
    ids = $ObjectIDList
    # Use "directoryObject" to get any type (user, group, app, etc.)
    type = "directoryObject"
   } | ConvertTo-Json

   # Use Invoke-RestMethod for the POST call
   $result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "/directoryObjects/getByIds" -Method POST -Body $Body -ErrorAction Stop
   $objectsToProcess = $result
  }

  # --- Unified Output Processing ---
  if ($objectsToProcess) {
   if ($ShowAll) {
    $objectsToProcess
   } else {
    # This formatting is now applied to both single and multiple results
    $objectsToProcess | Select-Object `
     @{name="ID";expression={$_.id}},
     @{name="Type";expression={$_.'@odata.type' -replace "#microsoft.graph.",""}},
     @{name="DisplayName";expression={$_.displayName}},
     mail,
     userPrincipalName,
     description
   }
  }
 } else {
  if ($PSCmdlet.ParameterSetName -eq 'MultipleIDs') { throw "Bulk ID lookups are not supported with the Az CLI fallback method. Please ensure you have a valid Graph Token to process lists, or query a single ObjectID." }
  $ResultJson = az rest --method GET --uri "https://graph.microsoft.com/beta/directoryObjects/$ObjectID" --headers Content-Type=application/json 2>&1
  $ErrorMessage = $ResultJson | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] }
  $Result = $ResultJson | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }
  if ($ErrorMessage) {
   if ($PrintError) { write-host -ForegroundColor "Red" -Object "Error searching for ObjectID $ObjectID [$ErrorMessage]" }
   [pscustomobject]@{ID=$ObjectID;Type="Unknown";DisplayName="ID Not Found in Azure";mail="Unknown";userPrincipalName="Unknown"}
  } else {
   $Result = $ResultJson | ConvertFrom-Json
   if ($ShowAll) {
    $Result
   } else {
    $Result | Select-Object `
     @{name="ID";expression={$_.id}},
     @{name="Type";expression={$_.'@odata.type'}},
     @{name="DisplayName";expression={$_.displayName}},mail,userPrincipalName
   }
  }
 }
 } catch {
  # Error handling can be added here
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureSKUs { # Usefull to get all license related IDs and descriptions in the current tenant
 [CmdletBinding()]
 Param (
  $Token
 )
 Try {
 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
 if ($authDetails.Method -eq "Token") {
  $header = $authDetails.Header
  (Invoke-RestMethod -Method GET -headers $header -Uri "https://graph.microsoft.com/v1.0/subscribedSkus").value | Select-Object appliesTo,capabilityStatus,skuId,skuPartNumber
 } else {
  ((az rest --method GET --uri "https://graph.microsoft.com/v1.0/subscribedSkus" -o json | ConvertFrom-Json).value | Select-Object appliesTo,capabilityStatus,skuId,skuPartNumber)
 }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-TOR_IP_List { # Will not work with Zscaler
 $response = Invoke-WebRequest -Uri "https://check.torproject.org/torbulkexitlist" -UseBasicParsing
 $response.RawContent -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$' }
}
Function Add-ToStorageAccount { # Used to send file to a storage account (not finished - Works with Managed Identity for now in a Function App)
 Param (
  $storageAccountName = "stglprodgwcentraid",
  $containerName      = "mfa-status",
  $blobName           = "Global_AzureAD_UserAndMFA_Status-$(Get-Date -Format 'yyyyMMdd').csv",
  $PsObject # Will be the file sent to the Storage Account
 )
 # GET THE MANAGED IDENTITY TOKEN
 $identityEndpoint = $env:IDENTITY_ENDPOINT
 $identityHeader   = $env:IDENTITY_HEADER
 $resourceURI      = "https://storage.azure.com/"

  # Convert to CSV the Powershell Object
 $PsObjectArray = $PsObject | ConvertTo-CSV -NoTypeInformation
 # Convert to proper CSV content
 $CSVContent = ($PsObjectArray -join "`r`n") + "`r`n"
 # Convert to ByteArray to avoid issues with encoding
 $byteArray = [System.Text.Encoding]::UTF8.GetBytes($CSVContent)

 # GET STORAGE ACCOUNT ACCESS TOKEN
 $tokenResponse = Invoke-RestMethod -Method Get -Headers @{ "X-IDENTITY-HEADER" = $identityHeader } -Uri "$identityEndpoint`?resource=$resourceURI&api-version=2019-08-01"
 $accessToken = $tokenResponse.access_token
 Write-Host "Successfully acquired an access token for Storage Account $storageAccountName"

 # 3. PREPARE AND EXECUTE THE UPLOAD REQUEST
 $blobUri = "https://$storageAccountName.blob.core.windows.net/$containerName/$blobName"
 $headers = @{
    "Authorization"  = "Bearer $accessToken"
    "x-ms-version"   = "2023-11-03"
    "x-ms-blob-type" = "BlockBlob"
    "Content-Type"   = "text/csv"
}

 # Perform the upload using the Put Blob operation.
 Invoke-RestMethod -Method Put -Uri $blobUri -Headers $headers -Body $byteArray
 Write-Host "File '$blobName' uploaded successfully to container '$containerName'."
}
Function Get-Profile { # Reload profile/module files into global scope without restarting the session
 $ProfileList = @(
  $PROFILE.AllUsersAllHosts,
  $PROFILE.AllUsersCurrentHost,
  $PROFILE.CurrentUserAllHosts,
  $PROFILE.CurrentUserCurrentHost
 )

 if (Test-Path $env:iClic_Addon_Path -ErrorAction SilentlyContinue) {
  $ProfileList += $env:iClic_Addon_Path
 }
 if (Test-Path $env:iClic_Perso_Path -ErrorAction SilentlyContinue) {
  $ProfileList += $env:iClic_Perso_Path
 }

 $ProfileList = $ProfileList | Where-Object { $_ } | Select-Object -Unique

 foreach ($Path in $ProfileList) {
  if (-not (Test-Path $Path -ErrorAction SilentlyContinue)) {
   continue
  }

  Write-Host "Reloading profile from $Path"
  Import-Module $Path -Force -Global -ErrorAction Stop
 }
}
Function Get-UptimePerso { # Show machine uptime, works with any OS and works remotely
 Param (
  $ServerName=$env:ComputerName,
  [switch]$Obj
 )
 try {
  if ($ServerName -ne $env:ComputerName) {

   $WSmanTest=Test-Wsman $ServerName -ErrorAction Stop
   $WSmanTest=[Int]($WSmanTest.ProductVersion -split "Stack: ")[-1]

   if ($WSmanTest -gt 2) {
    # Win 2008 R2+
    $os = Get-CimInstance win32_operatingsystem -computername $ServerName -ErrorAction Stop -OperationTimeoutSec 1
    $UnformatedDate=($os.lastbootuptime)
   } else {
     # Win 2003+
    $os = Get-WmiObject  win32_operatingsystem -ComputerName $ServerName -ErrorAction Stop
    $UnformatedDate=($os.ConvertToDateTime($os.lastbootuptime))
   }
  } else {
    $os = Get-CimInstance win32_operatingsystem -ErrorAction Stop -OperationTimeoutSec 1
    $UnformatedDate=($os.lastbootuptime)
  }

  $uptime = (Get-Date) - $UnformatedDate
  $LastRebootDate=get-date $UnformatedDate -uformat '%Y-%m-%d %T'
  if ($Obj) {
   $returnmessage=$($LastRebootDate;"$($Uptime.Days) days $($Uptime.Hours) hours $($Uptime.Minutes) minutes $($Uptime.Seconds) seconds")
  } else {
   $returnmessage="$LastRebootDate - $($Uptime.Days) days $($Uptime.Hours) hours $($Uptime.Minutes) minutes $($Uptime.Seconds) seconds"
  }
 } catch {
  if ($Obj) {
   $returnmessage=$($($Error[0].Exception.Message.Trim());"N/A")
  } else {
   $returnmessage=$Error[0].Exception.Message.Trim()
  }
 }
 return $returnmessage
}

#endregion SECTION : Misc Functions
#endregion SECTION : Misc Functions
#region SECTION : Non standard verbs

Function ScreenOff { # Turns of screen (no additional software required)
 (Add-Type '[DllImport("user32.dll")] public static extern int SendMessage(int hWnd, int hMsg, int wParam, int lParam);' -Name a -Pas)::SendMessage(-1,0x0112,0xF170,2)
}
Function SignPSScript { # Sign Powershell Scripts
 Param (
  [Parameter(Mandatory=$true)]$ScriptName
 )
 $CodeSignCert = (@(Get-ChildItem Cert:\CurrentUser\My -CodeSign) | Sort-Object NotAfter)[-1]
 if ( ! $CodeSignCert ) {write-host -ForegroundColor "Red" "No code signing certificate found" ; return}
 Set-AuthenticodeSignature $ScriptName $CodeSignCert -TimestampServer http://timestamp.digicert.com -HashAlgorithm SHA256
}
Function Update { # Update machine (Windows Update / Chocolatey / Office / Store Apps / PS Modules)
 if ( ! (Assert-IsAdmin) ) {Write-host -ForegroundColor "red" "You must be admin to run this command"; return}

 write-host -foregroundcolor Cyan "$(get-date -uformat '%Y-%m-%d %T') - Updating all apps using WinGet"
 try {
  winget upgrade --all --include-unknown
 } Catch {
  write-host -ForegroundColor "Magenta" "$(get-date -uformat '%Y-%m-%d %T') - $($Error[0])"
 }

 write-host -foregroundcolor Cyan "$(get-date -uformat '%Y-%m-%d %T') - Updating Modules"
 try {
  update-module -ErrorAction Ignore -verbose
 } Catch {
  write-host -ForegroundColor "Magenta" "$(get-date -uformat '%Y-%m-%d %T') - $($Error[0])"
 }
 write-host -foregroundcolor Cyan "$(get-date -uformat '%Y-%m-%d %T') - Checking Windows Updates"
 Get-WU -Install

 write-host -foregroundcolor Cyan "$(get-date -uformat '%Y-%m-%d %T') - Office 365 Update"
 try {
  $OfficeBinary = "$env:CommonProgramFiles\Microsoft Shared\ClickToRun\OfficeC2RClient.exe"
  start-process $OfficeBinary -ArgumentList "/update user updatepromptuser=true forceappshutdown=true displaylevel=true" -wait -NoNewWindow
 } Catch {
  write-host -ForegroundColor "Magenta" "$(get-date -uformat '%Y-%m-%d %T') - Error during Office 365 Update"
 }

 write-host -foregroundcolor Cyan "$(get-date -uformat '%Y-%m-%d %T') - Updating store Apps"
 try {
  Get-CimInstance -Namespace "Root\cimv2\mdm\dmmap" -ClassName "MDM_EnterpriseModernAppManagement_AppManagement01" -ErrorAction Stop | Invoke-CimMethod -MethodName UpdateScanMethod -ErrorAction Stop
 } Catch {
  write-host -ForegroundColor "Magenta" "$(get-date -uformat '%Y-%m-%d %T') - Error during Windows Store Update"
 }

 write-host -foregroundcolor Cyan "$(get-date -uformat '%Y-%m-%d %T') - Upgrading choco packages"
 try {
  get-command "Choco" -ErrorAction Stop | Out-Null
  Choco Upgrade All -r
 } Catch {
  write-host -ForegroundColor "Magenta" "$(get-date -uformat '%Y-%m-%d %T') - Choco Not Present"
 }
}
Function LaunchAsUser { # Launch Script as another user
 Param (
  [Parameter(Mandatory=$true)]$script,
  [Parameter(Mandatory=$true)]$user,
  [Parameter(Mandatory=$true)]$pass
 )
 $secpasswd = ConvertTo-SecureString $pass -AsPlainText -Force
 $credential = New-Object System.Management.Automation.PSCredential($user, $secpasswd)
 Start-Process -NoNewWindow powershell.exe -Credential $credential $script
}
Function PSElevate { # Open an elevated Powershell window (not possible to elevate without opening a new window). If already elevated will open another window
 Param (
  $User
 )
 $NewVer = $(Assert-MinPSVersion 6 -Silent)

 if ($NewVer) {
  $ShellName='pwsh.exe'
 } else {
  $ShellName='powershell.exe'
 }

 $ErrorActionPreference='Stop'

 try {

 if ($user) {
  while (! $Password) {$Password=read-host -AsSecureString "Enter Password of account `"$User`" "}
  $Credential = New-Object -TypeName System.Management.Automation.PSCredential -ArgumentList $User,$Password
  Start-Process $ShellName -Credential $Credential -UseNewEnvironment -WindowStyle Hidden -ArgumentList "-NoProfile -Command Start-Process $ShellName -Verb runAs"
 } else {
  Start-Process $ShellName -Verb runAs
 }

 } catch {
  write-Colored -Color "Red" "Error while Elevate : " $error[0]
 }
}
Function KillAllPsSessions { # Remove all opened PS sessions
 $Sessions=get-pssession
 try {
  $Sessions | Remove-PSSession -ErrorAction Stop
 } catch {
  write-Colored -Color "Red" -ColoredText $Error[0]
 }
 write-colored "Magenta" -ColoredText "$($Sessions.Count) session(s) deleted"
 #Remove Temporary Modules
 Title
 Remove-Module -Name "tmp_*"
}
#endregion SECTION : Non standard verbs
#region SECTION : Misc Functions (Require Additionnal Tools)

Function Reset-GraphicCard { # Disables/Enables device [Requires Nirsoft DevManView] - On windows 11 can use : Ctrl+Win+Shift+B
 Param (
  $AppPath="C:\Apps\NirSoft",
  $GraphicCardName = "NVIDIA GeForce GTX 1080"
 )
 . "$AppPath\DevManView.exe" /disable_enable $GraphicCardName
}
Function LoginHome { # Open SSH Tunnel using Bitvise
 Param (
  $Path="$($env:OneDriveConsumer)\BitVise\BitVisePerso.tlp"
 )
 if ( ! (test-path $Path)) { write-Colored -Color "Red" -ColoredText "Unavailable path : $Path" ; return }
 # Use Pageant for Certificate Password
 bvssh -profile="$Path" -loginonstartup
}
Function Logcat { # Get Logcat from android device [Requires ADB]
 if ( ! (Assert-IsCommandAvailable adb) ) {return}
 adb logcat $args -T 100 | Format-TypeLogcat
}
Function MenuNmap { # Menu to help with default nmap scans [Requires NMAP]

 Param (
  $Server,
  $Port=443,
  $VLAN,
  [switch]$VPN=$False,
  [switch]$NoPing=$False
 )

 $ExitValue=$true
 Clear-Host

 if ($VPN) {
  $AdditionalCommandLine+='--unprivileged'
  $AdditionalMessage+=' [UnPrivileged]'
 }

 if ($NoPing) {
  $AdditionalCommandLine+=' -Pn'
  $AdditionalMessage+=' [NoPing]'
 }

 while ($ExitValue) {
  $Function_List=@()
  $Function_List+=New-Object PSObject -Property @{Name="Change Destination Server";Function='$Server=Read-host ServerName'}
  $Function_List+=New-Object PSObject -Property @{Name="Change Destination Port";Function='$Port=Read-host Port'}
  $Function_List+=New-Object PSObject -Property @{Name="Change Destination VLAN and MASK";Function='$VLAN=Read-host "VLAN/MASK"'}
  $Function_List+=New-Object PSObject -Property @{Name="Full Vuln Scan (Warning : Heavy load)";
   Function='While (! $Server) {$Server=Read-host ServerName};nmap $AdditionalCommandLine -v --script vuln $Server;Read-Host'}
  $Function_List+=New-Object PSObject -Property @{Name="Full Scan (Warning : Medium load)";
   Function='While (! $Server) {$Server=Read-host ServerName};nmap $AdditionalCommandLine -A -T4 $Server;Read-Host'}
  $Function_List+=New-Object PSObject -Property @{Name="Service/Daemon Version (Warning : Medium load)";
   Function='While (! $Server) {$Server=Read-host ServerName};nmap $AdditionalCommandLine -sV $Server;Read-Host'}
  $Function_List+=New-Object PSObject -Property @{Name="Standard TCP Test";
   Function='While (! $Server) {$Server=Read-host ServerName};nmap $AdditionalCommandLine -sV $Server;Read-Host'}
  $Function_List+=New-Object PSObject -Property @{Name="Standard UDP Test";
   Function='While (! $Server) {$Server=Read-host ServerName};nmap $AdditionalCommandLine -sT $Server;Read-Host'}
  $Function_List+=New-Object PSObject -Property @{Name="SSH Checks Auth Methods";
   Function='While (! $Server) {$Server=Read-host ServerName};nmap $AdditionalCommandLine --script ssh-auth-methods $Server -p $Port;Read-Host'}
  $Function_List+=New-Object PSObject -Property @{Name="SSH Checks Algorithms";
   Function='While (! $Server) {$Server=Read-host ServerName};nmap $AdditionalCommandLine --script ssh2-enum-algos $Server -p $Port;Read-Host'}
  $Function_List+=New-Object PSObject -Property @{Name="HTTPS/SSL Checks Cipher";
   Function='While (! $Server) {$Server=Read-host ServerName};nmap $AdditionalCommandLine --script ssl-enum-ciphers $Server -p $Port;Read-Host'}
  $Function_List+=New-Object PSObject -Property @{Name="SMB Protocols";
   Function='While (! $Server) {$Server=Read-host ServerName};nmap $AdditionalCommandLine --script smb-protocols $Server -p $Port;Read-Host'}
  $Function_List+=New-Object PSObject -Property @{Name="RDP Protocol";
   Function='While (! $Server) {$Server=Read-host ServerName};nmap $AdditionalCommandLine --script rdp-enum-encryption $Server -p $Port;Read-Host'}
  $Function_List+=New-Object PSObject -Property @{Name="Scan VLAN";
   Function='while (! $VLAN) {$VLAN=Read-host "VLAN/MASK"} ; nmap $AdditionalCommandLine -sP $VLAN;Read-Host'}

  Write-StarLine

  write-Centered "NMAP$AdditionalMessage"
  Write-Colored -Color "Green" -NonColoredText "[Current Server " -ColoredText $Server -NoNewLine
  Write-Colored -Color "Green" -NonColoredText "] [Current Port " -ColoredText $Port -NoNewLine
  Write-Colored -Color "Green" -NonColoredText "] [Current VLAN/Mask " -ColoredText $VLAN -NoNewLine
  Write-Colored -Color "Green" -NonColoredText "]"

  Write-StarLine
  $count=0 ; $Function_List | ForEach-Object { $count++ ; write-host -nonewline "[$count] - " ; write-host -foregroundcolor "Cyan" $_.Name }
  Write-StarLine

  #Read Answer
  try { [int]$ExitValue = Read-Host } catch { Write-Error "Nothing here" }

  if ($ExitValue -eq 0) {return}

  #Run Command if different than 0
  try {
   $CommandNumber=$ExitValue - 1
   $Command=$Function_List[$CommandNumber].Function
   write-host -ForegroundColor "Magenta" "[Running function '$($Function_List[$CommandNumber].Name)' ($Command)]"
   write-host
   invoke-expression -ErrorAction Stop $Command
   Clear-Host
  } catch {write-host -foregroundcolor "Red" "No command found ($($Error[0]))"}
 }
}
Function Get-UnapprovedProtocolAndCipher { # Remotely checks unsecure Ciphers [Requires NMAP]
 Param (
  $Computer=$Env:COMPUTERNAME,
  $Port=443
 )
 nmap --script ssl-enum-ciphers --unprivileged -p $Port $Computer | Select-String -NotMatch " - A","Starting Nmap","Host is up","NULL","compressors"
}
Function Add-PasswordToPFX { # Add a password to a PFX File [Requires OpenSSL]
 Param (
  [Parameter(Mandatory=$true)]$InputFile
 )
 if ( ! (Assert-IsCommandAvailable OpenSSL) ) {return}
 if ( ! (Test-Path $InputFile)) {write-host -ForegroundColor "Red" -Object "File $InputFile is not accessible" ; return}
 $TempFile = New-TemporaryFile
 $OutputFile = $InputFile -replace ".pfx","_withPassword.pfx"
 # Export PFX to PEM without a password
 $ResultTMP = openssl pkcs12 -in $InputFile -out $TempFile -nodes -password "pass:" 2>&1
 $ErrorMessage = $ResultTMP | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] }
 if ($ErrorMessage) { write-host -ForegroundColor "Red" -Object "Error during convertion of PFX to PEM [$ErrorMessage]" }
 # Recreted new PFX with randomly generated password
 $Password = new-password
 openssl pkcs12 -export -in $TempFile -out $OutputFile -password "pass:$Password" 2>&1
 $ErrorMessage = $ResultTMP | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] }
 if ($ErrorMessage) { write-host -ForegroundColor "Red" -Object "Errpr during convertion of PEM to PFX [$ErrorMessage]" }
 Remove-Item $TempFile
 [pscustomobject]@{Location=$OutputFile;Password=$Password}
}
#endregion SECTION : Misc Functions (Require Additionnal Tools)
#region SECTION : Video / Audio Encoding

Function Encode { # Encodes Video using FFMPEG [Requires FFMPEG]
 Param (
  $ffmpegbinary=$(get-command ffmpeg -ErrorAction SilentlyContinue),
  $Source,
  $Destination,
  [int]$QualityLevel=28,
  [Switch]$NoSound,
  [Switch]$Nvidia
 )

 Try {
  if (! $ffmpegbinary) {Throw "FFmpeg Binary not in path"}
  if (! (test-path $Source)) {Throw "Source Path Not Available"}
  # if (! (test-path $Destination)) {Throw "Destination Path Not Available"}

  if ($Nvidia) {
   # . $ffmpegbinary -hwaccel cuda -hwaccel_output_format cuda -i $Source -c:v hevc_nvenc -c:a aac -b:a 128k $Destination
   . $ffmpegbinary -hwaccel cuda -hwaccel_output_format cuda -i $Source -c:v hevc_nvenc -preset slow -c:a aac -b:a 128k $Destination
  }

  if ($NoSound -and (! $Nvidia)) {
   . $ffmpegbinary -i $Source -c:v libx265 -crf $QualityLevel -an $Destination
  } else {
   . $ffmpegbinary -i $Source -c:v libx265 -crf $QualityLevel -c:a aac -b:a 128k $Destination
  }
 } catch {
  Write-Host -ForegroundColor Red $Error[0]
 }
}
Function Get-AudioTracks { # Uses FFMPEG
 Param (
  [Parameter(Mandatory)]$FileName,
  $AnalyzeMaxDuration = '2147483647' # Max INT size
 )
 $AudioTrackListProbed = ffprobe -i $FileName -analyzeduration $AnalyzeMaxDuration -probesize $AnalyzeMaxDuration 2>&1 | select-string "Audio"
 $AudioTrackList = @()
 $ValueNumber = -1
 [Int]$Answer = "-1"
 $AudioTrackListProbed | ForEach-Object {
  $CurrentTrackName = $_.tostring().Trim()
  $AudioTrackList += $CurrentTrackName
  $ValueNumber++
  Write-host "$ValueNumber : $CurrentTrackName"
 }
 While (($Answer -gt $ValueNumber) -or ($Answer -lt 0)) {
  [Int]$Answer = Read-Host "Choose Audio Track (Between 0 & $ValueNumber) - 0 will be default"
 }
 $TrackSelected = $AudioTrackList[$Answer]
 Write-Host "Track Selected : $TrackSelected"
 Return $Answer
}
Function Save-AudioTrack { # Uses FFmpeg
 Param (
  [Parameter(Mandatory)]$FileName,
  $OutputFormat='ac3', # To get Uncompressed use wav / Slow but good use aac
  $AnalyzeMaxDuration = '2147483647' # Max INT size
 )
 $SelectedTrack = Get-AudioTracks -FileName $FileName
 ffmpeg -analyzeduration $AnalyzeMaxDuration -probesize $AnalyzeMaxDuration -i $FileName -map 0:a:$SelectedTrack "$($FileName)_AudioTrack_$($SelectedTrack).$OutputFormat"
}
#endregion SECTION : Video / Audio Encoding
#region SECTION : Security (Check Admin Mods)

Function Get-LocalGroupMod { # Get Information on the modification of local groups
 try {
  Get-WinEvent -FilterHashtable @{ProviderName='Microsoft-Windows-Security-Auditing';ID=$(4732,4733)} -ErrorAction Stop | Select-Object RecordId,
 @{Label='DateTime';Expression={get-date -uformat '%Y-%m-%d %T' $_.TimeCreated -ErrorAction SilentlyContinue}},
 @{Label='Machine';Expression={($_.MachineName -Split ('\.'))[0]}},
 @{Label='User';Expression={try { $sid=$_.Properties[1].value ; $user=[wmi]"Win32_SID.SID='$sid'" ; $user.AccountName } catch { return $sid }}},
 @{Label='Type';Expression={if ($_.ID -eq 4732) {'User Added'} elseif ($_.ID -eq 4733) {'User Removed'} }},
 @{Label='Group';Expression={Get-UserFromSID $_.Properties[2].value}}
 } Catch {
  write-host -foregroundcolor "Red" $Error[0]
 }
}
Function Get-InstalledApps { # List all installed apps with required information
 $PathList = @()
 $PathList += [pscustomobject]@{Name="HKLM_32Bits_Path";Key="HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"}
 $PathList += [pscustomobject]@{Name="HKLM_64Bits_Path";Key="HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"}
 $PathList += [pscustomobject]@{Name="HKCU_32Bits_Path";Key="HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"}
 $PathList += [pscustomobject]@{Name="HKCU_64Bits_Path";Key="HKCU:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"}

 $GlobalResult = @()

 $PathList | ForEach-Object {
  $CurrentPath = $_.Name
  $Result = Get-ItemProperty $_.Key -ErrorAction SilentlyContinue | Select-Object *,@{Label='Source';Expression={$CurrentPath}}
  $GlobalResult += $Result
 }

 $GlobalResult | Select-Object  @{Label='Name';Expression={if ($_.DisplayName) {$_.DisplayName} else {$_.PSChildName} }},
  DisplayVersion, Publisher, InstallDate, UninstallString, WindowsInstaller, SystemComponent, InstallSource,
  InstallLocation, Source, @{Label='RegeditSrc';Expression={($_.PSPath -Split "::")[1]}} | Sort-Object Name
}
Function Get-InstalledAppsFromEvents { # Check all installed apps using event logs to see who installed what/when with what account
 Get-WinEvent -FilterHashtable @{ProviderName='MsiInstaller';ID=$(1033,1034,1035,1036,1037)} | Select-Object RecordId,
 @{Label='DateTime';Expression={get-date -uformat '%Y-%m-%d %T' $_.TimeCreated -ErrorAction SilentlyContinue}},
 @{Label='Machine';Expression={($_.MachineName -Split ('\.'))[0]}},
 @{Label='User';Expression={try { $sid=$_.UserId ; $user=[wmi]"Win32_SID.SID='$sid'" ; $user.AccountName } catch { return $sid }}},
 @{Label='Type';Expression={
  if ($_.ID -eq 1033) {'Application Installed'}
  elseif ($_.ID -eq 1034) {'Application Removed'}
  elseif ($_.ID -eq 1035) {'Application Changed'}
  elseif ($_.ID -eq 1036) {'Application Updated'}
  elseif ($_.ID -eq 1036) {'Application Update Removed'}}},
 @{Label='Name';Expression={$_.Properties[0].value}},
 @{Label='Manufacturer';Expression={$_.Properties[4].value}},
 @{Label='Version';Expression={$_.Properties[1].value}},
 @{Label='LanguageCode';Expression={$_.Properties[2].value}}
}
Function Get-LocalAdmin { # Prints local Admins

 $AdminGroupName = ([wmi]"Win32_SID.SID='S-1-5-32-544'").AccountName

 # List Administrator based on CIM
 $Administrators = @(
 ([ADSI]"WinNT://./$AdminGroupName").psbase.Invoke('Members') | ForEach-Object {
  $_.GetType().InvokeMember('AdsPath','GetProperty',$null,$($_),$null)
 }
 ) -match '^WinNT' -replace "WinNT://",""

 $Administrators | ForEach-Object {
  if ($_ -like "S-*") {
   $Result = Convert-SIDToAzureObjectId -Sid $_
   if (Get-Command "Az" -ErrorAction SilentlyContinue) {
    (Get-AzureADObjectInfo -ObjectID $Result).DisplayName
   } else {
    $Result
   }
  } else {
   $_
  }
 }
}
Function Get-LocalSecurityPolicy { # Show local security policies and which users have which local policies applied
 Param (
  $RightName
 )

 #Check Current User LocalSecurityPolicy : whoami /priv
 #Check Current User LocalSecurityPolicy (Full) : whoami /all

 $TempFile="$($env:Temp)\LogOnAsRightsExport.ini"
 $ExportResult=secedit /export /areas USER_RIGHTS /cfg $TempFile
 if ( ! $ExportResult.Contains('The task has completed successfully.') ) {
  Write-Host -Foregroundcolor Red $($ExportResult.Trim())
  Return
 }

 $ExportFileContent=Get-IniContent $TempFile

 if ($RightName) {
  #Filtered rights
  $($ExportFileContent.'Privilege Rights'.$RightName.Trim() -Replace "\*","" -Split "," | ForEach-Object { Get-UserFromSID $_ }) -Join(",")
 } else {
  #Print All Rights
  $ExportFileContent.'Privilege Rights'.GetEnumerator() | ForEach-Object {
   [pscustomobject]@{
    Name=$_.Name
    Rights=$(($_.Value -Replace "\*","" -Split ",").Trim() | ForEach-Object { Get-UserFromSID $_ }) -Join(",")
   }
  }
 }
}
Function MassCheckSecurityPolicy { # Mass Check Local Security Policy on servers
 Param (
  [Parameter(Mandatory=$true)]$ADGroupName
 )
 $ComputerList=try {Get-ADGroupMember $AdGroupName -Recursive} catch {write-colored -Color "Red" -ColoredText $Error[0]}
 $Result=$ComputerList | ForEach-Object {
  Progress -PrintTime -Message "Checking Server : " -Value $_.Name
  $SecPol=$(Send-RemoteCommand -ComputerName $_.Name -CommandLine "Get-LocalSecurityPolicy")
  If ($SecPol) {
   $SecPol | Select-Object @{Label='Server'; Expression={$_.PSComputerName}}, @{Label='SecPol'; Expression={$_.Name}},Rights
  } else {
   [pscustomobject]@{
    Server=$_.Name
    SecPol="Error Checking Rights"
    Rights="Error Checking Rights"
   }
  }
 }
 Return $Result
}

#endregion SECTION : Security (Check Admin Mods)
#region SECTION : Certificates

Function Get-LocalCertificate { # Print all local certificates
 Param (
  $CertPath=@('LocalMachine','CurrentUser')
 )
 $CertPath | ForEach-Object {
  $Location=$_
  Get-ChildItem CERT:\$Location\My | Select-Object @{LABEL="Location";EXPRESSION={$Location}},@{LABEL="Name";EXPRESSION={$_.Subject -replace "^CN=|^E=|,.*$"}},
   Thumbprint,HasPrivateKey,
   @{LABEL="KeyUsage";EXPRESSION={($_.EnhancedKeyUsageList -split "," -replace "\(.*\)|{|}","").trim() -join ","}},
   @{Label='ExportableKey';Expression={$_.PrivateKey.Key.ExportPolicy}},
   Issuer,NotAfter,@{N="Template";E={($_.Extensions | Where-Object {$_.oid.Friendlyname -match "Certificate Template Information"}).Format(0) -replace "(.+)?=(.+)\((.+)?", '$2'}}
 }
}
Function Get-EncryptionCertificate { # Retreive certificat that can be used for document encryption
 $Certificate=Get-ChildItem CERT:\CurrentUser\My | Select-Object Thumbprint,HasPrivateKey,Issuer,NotAfter,
 @{Name="Name";Expression={$_.Subject -replace "^CN=|^E=|,.*$"}},
 @{Name="KeyUsage";Expression={($_.EnhancedKeyUsageList -split "," -replace "\(.*\)|{|}","").trim() -join ","}},
 @{Name="Template";Expression={($_.Extensions | Where-Object {$_.oid.Value -match "1.3.6.1.4.1.311.21.7"}).Format(0) -replace "(.+)?=(.+)\((.+)?", '$2'}} `
  | Where-Object {$_.KeyUsage -like '*Document Encryption*'} | Sort-Object NotAfter | Select-Object -Last 1
 return $Certificate
}

#endregion SECTION : Certificates
#region SECTION : VPN (OnPrem)

Function Get-VPNUserFromIP {
 Param (
  $IP,
  [Parameter(Mandatory)]$VPNServerName
 )
 Invoke-Command -ScriptBlock ${function:Get-EventLogNPSSystem} -ComputerName $VPNServerName | Where-Object {$_.VPN_IP -eq $IP} | Select-Object DateTime,Status,UserUPN,@{Name="UserName";Expression={(Get-AzureAduserinfo -UPNorID  $_.UserUPN).displayName}},VPN_IP
}
Function Get-VPNIPFromUser {
 Param (
  $SamAccountName=$Env:USERNAME,
  [Parameter(Mandatory)]$VPNServerName
 )
 Try {
  $UPN=(get-aduser $SamAccountName).UserPrincipalName
  Invoke-Command -ScriptBlock ${function:Get-EventLogNPSSystem} -ComputerName $VPNServerName | Where-Object { ($_.UserUPN -eq $UPN ) -and ($_.Status -eq "IP Assignement")} | Select-Object DateTime,UserUPN,VPN_IP
 } Catch {
  Write-Host -ForegroundColor Red $Error[0]
 }
}
Function Get-VPNInfoFromUser {
 Param (
  $SamAccountName=$Env:USERNAME,
  [Parameter(Mandatory)]$VPNServerName,
  $NumberOfDay='7'
 )
 $UPN=(get-aduser $SamAccountName).UserPrincipalName
 write-host -ForegroundColor Cyan "Searching for VPN connection info for user $SamAccountName ($UPN) in the past $NumberOfDay days on server $VPNServerName (Initial search may take some time, please wait)"
 Get-EventLogNPSDetailed -ServerName $VPNServerName -StartTime $(Get-Date).addDays(-$NumberOfDay)  | Where-Object UPN -eq $UPN
}
#endregion SECTION : VPN (OnPrem)
#region SECTION : Azure Connection

Function Connect-AzureCli {
 Param (
  [Parameter(Mandatory)]$AzureLogin
 )
 while (! $Password) {$Password=read-host -AsSecureString "Enter Azure Password `"$AzureLogin`" "}
 $Credential = New-Object -TypeName System.Management.Automation.PSCredential -ArgumentList $AzureLogin,$Password
 az login -u $Credential.UserName -p $Credential.GetNetworkCredential().Password
}
Function Open-MgGraphConnection {
 Param (
  $Scopes,
  $ContextScope
 )
 $MgGraphParam = $PSBoundParameters

 if (!(Get-MgContext)) {
  Connect-MgGraph @MgGraphParam | Out-Null
  $CurrentContext = Get-MgContext

  if ( ! $CurrentContext ) {
   write-host -foregroundcolor Red "Unable to connect to MgGraph" ; Return
  } else {
   write-host "Connected to MgGraph with user $($CurrentContext.Account) and $($CurrentContext.scopes.count) scopes"
  }
 }
}
#endregion SECTION : Azure Connection
#region SECTION : Get Azure Resource Data using Azure Resource Graph API with KQL Queries

Function Get-AzureManagementGroups { # Get all subscription and associated Management Groups
  [CmdletBinding()]
 Param (
  $Token,
  $APIVersion = "2024-04-01"
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # $baseQuery = "ResourceContainers | where type == 'microsoft.management/managementgroups'"
  $baseQuery = "ResourceContainers | where type == 'microsoft.resources/subscriptions'" # Get All subscriptions better to find details on Management Group

  # 2. Get Total Count First
  # We run a lightweight query just to get the number of records.
  $countQuery = "$baseQuery | count"

  $bodyHashtable = @{
   query = $countQuery
   options = @{ resultFormat = "objectArray" }
  }
  $Body = $bodyHashtable | ConvertTo-Json -Depth 5

  Write-Verbose "Checking total count..."
  $countResponse = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body

  # Extract the integer from the response (usually { "count": 123 })
  if ($countResponse.data) {
   # Access dynamically because property name is usually 'count_' or 'count'
   $TotalRecords = $countResponse.data[0].PSObject.Properties.Value
  } else {
   $TotalRecords = 0
  }

  Write-Verbose "Total Resources found: $TotalRecords"

  if ($TotalRecords -eq 0) {
   Throw "$Name not found"
  }

  # 3. Fetch Data
  $GlobalResult = @()
  $PageSize = 1000

  # OPTIMIZATION: If data fits in one page, don't use the complex loop
  if ($TotalRecords -le $PageSize) {
   Write-Verbose "Fetching all $TotalRecords records in a single call..."

   $query = "$baseQuery | order by id asc | take $PageSize"

   $bodyHashtable = @{
    query = $query
    options = @{ resultFormat = "objectArray" }
   }
   $Body = $bodyHashtable | ConvertTo-Json -Depth 5

   $response = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body

   if ($response.data) { $GlobalResult += $response.data }

  } else {
   # PAGINATION LOOP: Use strcmp for > 1000 items
   Write-Verbose "Large dataset detected ($TotalRecords). Starting pagination..."

   $LastId = $null
   $loopCount = 0

   do {
    $currentQuery = $baseQuery

    # Keyset Filter
    if (-not [string]::IsNullOrEmpty($LastId)) {
     $currentQuery += " | where strcmp(id, '$LastId') > 0"
    }

    $currentQuery += " | order by id asc | take $PageSize"

    $bodyHashtable = @{
     query = $currentQuery
     options = @{ resultFormat = "objectArray" }
    }
    $Body = $bodyHashtable | ConvertTo-Json -Depth 5

    # Retry logic or simple execute
    $response = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body

    if ($response.data) {
     $count = $response.data.Count
     $GlobalResult += $response.data
     $LastId = $response.data[-1].id
     $loopCount++

     Write-Verbose "Page $loopCount : Fetched $count rows... (Total: $($GlobalResult.Count) / $TotalRecords)"
    } else {
     $count = 0
    }

   } while ($count -eq $PageSize -and $GlobalResult.Count -lt $TotalRecords)
  }

  # 4. Final Validation
  if ($GlobalResult.Count -ne $TotalRecords) {
   Throw "MISMATCH: Expected $TotalRecords but retrieved $($GlobalResult.Count). Some data may be missing due to API consistency or timeouts."
  }

  $GlobalResult | ForEach-Object {
    $ManagementGroupPath = @($_.properties.managementGroupAncestorsChain.displayName)
    $ManagementGroupIdPath = @($_.properties.managementGroupAncestorsChain.name)
    [array]::Reverse($ManagementGroupPath)
    [array]::Reverse($ManagementGroupIdPath)

    [PSCustomObject]@{
     managementgroup = if ($ManagementGroupPath.Count -gt 0) { $ManagementGroupPath[-1] } else { $null }
     managementgroupid = if ($ManagementGroupIdPath.Count -gt 0) { $ManagementGroupIdPath[-1] } else { $null }
     managementgrouppath = $ManagementGroupPath -join "/"
     subscription = [PSCustomObject]@{
      name = $_.name
      id = $_.subscriptionId
     }
    }
   } | Group-Object -Property managementgroup, managementgroupid, managementgrouppath |
   ForEach-Object {
    [PSCustomObject]@{
     managementgroup = $_.Group[0].managementgroup
     managementgroupid = $_.Group[0].managementgroupid
     managementgrouppath = $_.Group[0].managementgrouppath
     subscription = @($_.Group.subscription | Sort-Object name -Unique)
    }
   } | Sort-Object managementgrouppath, managementgroup
 } catch {
  $Exception = $($Error[0])
  if ($Exception.ErrorDetails.message) {
   $StatusCode = ($Exception.ErrorDetails.message | ConvertFrom-json).error.code
   $StatusMessage = ($Exception.ErrorDetails.message | ConvertFrom-json).error.message
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_ ($StatusCode | $StatusMessage)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
Function Get-AzureSecurityPolicyAssignments { # Find where Regulatory Standards (NIST, ISO, CIS, MCSB...) are assigned (Management Groups / Subscriptions / Resource Groups)
 # Example : Get-AzureSecurityPolicyAssignments | Sort-Object StandardName, ScopeLevel | Format-Table StandardName, ScopeType, ScopeName, IsTenantRoot, EnforcementMode
 # Example : Get-AzureSecurityPolicyAssignments -Standard "*NIST*"
 # Example : Get-AzureSecurityPolicyAssignments -All # All Azure Policy initiative assignments, not only standards
 # Example : Get-AzureSecurityPolicyAssignments -IncludeDefender # Also query Defender standards on each management group and subscription (slower)
 [CmdletBinding()]
 Param (
  $Token,
  $Standard, # Wildcard filter on Standard name (ex: "*ISO*")
  [Switch]$All,
  [Switch]$IncludeDefender,
  $APIVersion = "2024-04-01",
  $PolicyAPIVersion = "2023-04-01",
  $SecurityAPIVersion = "2024-08-01"
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $ARGUrl = "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion"

  # Resource Graph returns 'data' + '$skipToken' (no 'value'), so paging is handled here
  $InvokeARG = {
   Param ($Query)
   $Results = @()
   $SkipToken = $null
   do {
    $Options = @{ resultFormat = "objectArray" ; '$top' = 1000 }
    if ($SkipToken) { $Options['$skipToken'] = $SkipToken }
    $Body = @{ query = $Query ; options = $Options } | ConvertTo-Json -Depth 5
    $Response = Get-AzureGraph -Token $authDetails.Token -GraphRequest $ARGUrl -Method POST -Body $Body
    if ($Response.data) { $Results += $Response.data }
    $SkipToken = $Response.'$skipToken'
   } while ($SkipToken)
   $Results
  }

  # 1. All Initiative (Policy Set) assignments on every scope
  Write-Verbose "Retrieving Initiative assignments..."
  $Assignments = & $InvokeARG "policyresources
   | where type =~ 'microsoft.authorization/policyassignments'
   | extend policyDefinitionId = tostring(properties.policyDefinitionId)
   | where policyDefinitionId contains '/policySetDefinitions/'
   | project id, name, policyDefinitionId,
     assignmentDisplayName = tostring(properties.displayName),
     scope = tostring(properties.scope),
     enforcementMode = tostring(properties.enforcementMode),
     subscriptionId, resourceGroup"

  # 2. Initiative definitions (Built-In from ARM + Custom from Resource Graph) to get Name/Category
  Write-Verbose "Retrieving Initiative definitions..."
  $SetDefinitions = @{}
  $BuiltIn = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.Authorization/policySetDefinitions?api-version=$PolicyAPIVersion&`$filter=policyType eq 'BuiltIn'"
  $BuiltInList = if ($BuiltIn.value) { $BuiltIn.value } else { $BuiltIn }
  $BuiltInList | Where-Object { $_.id } | ForEach-Object {
   $SetDefinitions[$_.id.ToLower()] = [PSCustomObject]@{ DisplayName = $_.properties.displayName ; Category = $_.properties.metadata.category ; Version = $_.properties.version ; PolicyType = $_.properties.policyType }
  }
  & $InvokeARG "policyresources
   | where type =~ 'microsoft.authorization/policysetdefinitions'
   | project id, displayName = tostring(properties.displayName), category = tostring(properties.metadata.category), version = tostring(properties.version), policyType = tostring(properties.policyType)" | ForEach-Object {
   $SetDefinitions[$_.id.ToLower()] = [PSCustomObject]@{ DisplayName = $_.displayName ; Category = $_.category ; Version = $_.version ; PolicyType = $_.policyType }
  }

  # 3. Scope names (Management Groups + Subscriptions)
  Write-Verbose "Retrieving Management Groups and Subscriptions names..."
  $ScopeNames = @{}
  & $InvokeARG "resourcecontainers
   | where type =~ 'microsoft.management/managementgroups' or type =~ 'microsoft.resources/subscriptions'
   | project id, name, displayName = tostring(properties.displayName), tenantId" | ForEach-Object {
   $ScopeNames[$_.id.ToLower()] = [PSCustomObject]@{ Id = $_.id ; Name = if ($_.displayName) { $_.displayName } else { $_.name } ; IsTenantRoot = ($_.name -eq $_.tenantId) }
  }

  $GetScope = {
   Param ($Scope)
   $ScopeInfo = $ScopeNames[$Scope.ToLower()]
   $ScopeType, $ScopeLevel = switch -Regex ($Scope) {
    '/providers/Microsoft.Management/managementGroups/' { if ($ScopeInfo.IsTenantRoot) { "Tenant Root Group", 0 } else { "Management Group", 1 } ; break }
    '/resourceGroups/' { "Resource Group", 3 ; break }
    '^/subscriptions/' { "Subscription", 2 ; break }
    default { "Other", 4 }
   }
   [PSCustomObject]@{
    ScopeType = $ScopeType
    ScopeLevel = $ScopeLevel
    ScopeName = if ($ScopeInfo) { $ScopeInfo.Name } else { ($Scope -split '/')[-1] }
    IsTenantRoot = [bool]$ScopeInfo.IsTenantRoot
   }
  }

  # MCSB (formerly Azure Security Benchmark) is not tagged 'Regulatory Compliance' but is a Defender standard
  $MCSBId = "/providers/microsoft.authorization/policysetdefinitions/1f3afdf9-d0c9-4c3d-847f-89da613e70a8"

  $PolicyResults = $Assignments | ForEach-Object {
   $DefinitionId = $_.policyDefinitionId.ToLower()
   $Definition = $SetDefinitions[$DefinitionId]
   $Scope = if ($_.scope) { $_.scope } else { ($_.id -split '/providers/Microsoft.Authorization/policyAssignments/')[0] }
   $ScopeDetails = & $GetScope $Scope

   [PSCustomObject]@{
    StandardName = if ($Definition.DisplayName) { $Definition.DisplayName } else { $_.assignmentDisplayName }
    Source = "Azure Policy"
    Category = $Definition.Category
    Version = $Definition.Version
    ScopeType = $ScopeDetails.ScopeType
    ScopeLevel = $ScopeDetails.ScopeLevel
    ScopeName = $ScopeDetails.ScopeName
    IsTenantRoot = $ScopeDetails.IsTenantRoot
    AssignmentName = $_.assignmentDisplayName
    EnforcementMode = $_.enforcementMode
    Scope = $Scope
    AssignmentId = $_.id
    PolicySetDefinitionId = $_.policyDefinitionId
    IsStandard = ($Definition.Category -in @('Regulatory Compliance', 'Security Center')) -or ($DefinitionId -eq $MCSBId)
   }
  }

  $DefenderResults = @()
  if ($IncludeDefender) {
   # Defender standards use a separate resource type and require one list call per scope.
   Write-Verbose "Retrieving Defender for Cloud Standard assignments on $($ScopeNames.Count) scopes..."
   $SecurityStandards = @{}
   $DefenderAssignments = @{}
   $ScopeIndex = 0
   $CatalogCalls = 0
   foreach ($ScopeEntry in $ScopeNames.Values) {
    $ScopeIndex++
    Write-Verbose "Defender scope $ScopeIndex/$($ScopeNames.Count): $($ScopeEntry.Name) ($($ScopeEntry.Id))"
    $Found = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://management.azure.com$($ScopeEntry.Id)/providers/Microsoft.Security/standardAssignments?api-version=$SecurityAPIVersion" -ErrorAction Continue
    $Found | Where-Object { $_.id } | ForEach-Object { $DefenderAssignments[$_.id.ToLower()] = $_ }
    if ($SecurityStandards.Count -eq 0 -and $ScopeEntry.IsTenantRoot) {
     $CatalogCalls++
     Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://management.azure.com$($ScopeEntry.Id)/providers/Microsoft.Security/securityStandards?api-version=$SecurityAPIVersion" -ErrorAction Continue |
      Where-Object { $_.id } | ForEach-Object { $SecurityStandards[($_.id -split '/')[-1].ToLower()] = $_.properties.displayName }
    }
   }
   Write-Verbose "Defender lookup finished: $ScopeIndex assignment-list calls and $CatalogCalls standard-catalog calls to Get-AzureGraph (excluding any additional HTTP pages or retries)."

   $DefenderResults = $DefenderAssignments.Values | ForEach-Object {
    $Scope = ($_.id -split '/providers/Microsoft.Security/standardAssignments/')[0]
    $ScopeDetails = & $GetScope $Scope
    $StandardId = $_.properties.assignedStandard.id
    $StandardName = $SecurityStandards[($StandardId -split '/')[-1].ToLower()]

    [PSCustomObject]@{
     StandardName = if ($StandardName) { $StandardName } else { $_.properties.displayName }
     Source = "Defender Standard"
     Category = "Defender for Cloud"
     Version = $null
     ScopeType = $ScopeDetails.ScopeType
     ScopeLevel = $ScopeDetails.ScopeLevel
     ScopeName = $ScopeDetails.ScopeName
     IsTenantRoot = $ScopeDetails.IsTenantRoot
     AssignmentName = $_.properties.displayName
     EnforcementMode = $_.properties.effect
     Scope = $Scope
     AssignmentId = $_.id
     PolicySetDefinitionId = $StandardId
     IsStandard = $True
    }
   }
  } else {
   Write-Verbose "Skipping Defender for Cloud standards. Use -IncludeDefender to query them."
  }

  @($PolicyResults) + @($DefenderResults) | Where-Object { $_ } | Where-Object {
   ($All -or $_.IsStandard) -and (-not $Standard -or $_.StandardName -like $Standard -or $_.AssignmentName -like $Standard)
  } | Sort-Object StandardName, ScopeLevel, ScopeName
 } catch {
  $Exception = $($Error[0])
  if ($Exception.ErrorDetails.message) {
   $StatusCode = ($Exception.ErrorDetails.message | ConvertFrom-json).error.code
   $StatusMessage = ($Exception.ErrorDetails.message | ConvertFrom-json).error.message
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_ ($StatusCode | $StatusMessage)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
Function Get-AzureSubscriptions { # Get Azure Subscriptions using API with KQL
 [CmdletBinding()]
 Param (
  [String]$Subscription,
  $Token,
  $APIVersion = "2024-04-01",
  [switch]$Exact
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Check Requested Value
  if (Assert-IsGUID -Value $Subscription) { $ValueToSearch = "subscriptionId" } else { $ValueToSearch = "name" }
  if ($Exact) { $ComparisonValue = "=~" } else {$ComparisonValue = "contains"}

  # 1. Base Query Construction
  if ($Subscription) {
   $baseQuery = "ResourceContainers | where type == 'microsoft.resources/subscriptions' | where $ValueToSearch $ComparisonValue '$Subscription'"
  } else {
   $baseQuery = "ResourceContainers | where type == 'microsoft.resources/subscriptions'"
  }

  Write-Verbose "Using Base Query $baseQuery"

# 2. Get Total Count First
  # We run a lightweight query just to get the number of records.
  $countQuery = "$baseQuery | count"

  $bodyHashtable = @{
   query = $countQuery
   options = @{ resultFormat = "objectArray" }
  }
  $Body = $bodyHashtable | ConvertTo-Json -Depth 5

  $countResponse = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body -ErrorAction Stop

  # Extract the integer from the response (usually { "count": 123 })
  if ($countResponse.data) {
   # Access dynamically because property name is usually 'count_' or 'count'
   $TotalRecords = $countResponse.data[0].PSObject.Properties.Value
  } else {
   $TotalRecords = 0
  }

  Write-Verbose "Total Resources found: $TotalRecords"

  if ($TotalRecords -eq 0) { Throw "$Subscription not found" }

  # 3. Fetch Data
  $GlobalResult = @()
  $PageSize = 1000

  # OPTIMIZATION: If data fits in one page, don't use the complex loop
  if ($TotalRecords -le $PageSize) {
   Write-Verbose "Fetching all $TotalRecords records in a single call..."

   $query = "$baseQuery | order by id asc | take $PageSize"

   $bodyHashtable = @{
    query = $query
    options = @{ resultFormat = "objectArray" }
   }
   $Body = $bodyHashtable | ConvertTo-Json -Depth 5

   $response = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body

   if ($response.data) { $GlobalResult += $response.data }

  } else {
   # PAGINATION LOOP: Use strcmp for > 1000 items
   Write-Verbose "Large dataset detected ($TotalRecords). Starting pagination..."

   $LastId = $null
   $loopCount = 0

   do {
    $currentQuery = $baseQuery

    # Keyset Filter
    if (-not [string]::IsNullOrEmpty($LastId)) {
     $currentQuery += " | where strcmp(id, '$LastId') > 0"
    }

    $currentQuery += " | order by id asc | take $PageSize"

    $bodyHashtable = @{
     query = $currentQuery
     options = @{ resultFormat = "objectArray" }
    }
    $Body = $bodyHashtable | ConvertTo-Json -Depth 5

    # Retry logic or simple execute
    $response = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body

    if ($response.data) {
     $count = $response.data.Count
     $GlobalResult += $response.data
     $LastId = $response.data[-1].id
     $loopCount++

     Write-Verbose "Page $loopCount : Fetched $count rows... (Total: $($GlobalResult.Count) / $TotalRecords)"
    } else {
     $count = 0
    }

   } while ($count -eq $PageSize -and $GlobalResult.Count -lt $TotalRecords)
  }

  # 4. Final Validation
  if ($GlobalResult.Count -ne $TotalRecords) {
   Throw "MISMATCH: Expected $TotalRecords but retrieved $($GlobalResult.Count). Some data may be missing due to API consistency or timeouts."
  }

  $GlobalResult | Select-Object -ExpandProperty properties -ExcludeProperty properties | Sort-Object name
 } catch {
  $Exception = $($Error[0])
  if ($Exception.ErrorDetails.message) {
   $StatusCode = ($Exception.ErrorDetails.message | ConvertFrom-json).error.code
   $StatusMessage = ($Exception.ErrorDetails.message | ConvertFrom-json).error.message
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_ ($StatusCode | $StatusMessage)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
Function Get-AzureResourceGroup { # Get Azure Resource Group using API with KQL (Should be created as a template Query and variabilize only the Query)
 [CmdletBinding()]
 Param (
  [String]$Name,
  [String]$Subscription,
  $Token,
  $APIVersion = "2024-04-01",
  [switch]$Exact,
  [switch]$Readable
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  if ($Readable) {
   Write-Verbose "Getting Subscription Information for better read input"
   # Get Subscriptions Name information
   $SubscriptionList = get-azuresubscriptions -Token $authDetails.Token
   $SubscriptionListHash = $SubscriptionList | Group-Object -Property subscriptionId -AsHashTable
  }

  # 1. Base Query Construction
  if ($Name) {
   if ($Exact) {
    $baseQuery = "ResourceContainers | where type == 'microsoft.resources/subscriptions/resourcegroups' | where name =~ '$Name'"
   } else {
    $baseQuery = "ResourceContainers | where type == 'microsoft.resources/subscriptions/resourcegroups' | where name contains '$Name'"
   }
  } else {
   $baseQuery = "ResourceContainers | where type == 'microsoft.resources/subscriptions/resourcegroups'"
  }

  if ($Subscription) {
   if (Assert-IsGUID -Value $Subscription) {
    $baseQuery += " | where subscriptionId =~ '$Subscription'"
   } else {
    $SubscriptionIdList = @(Get-AzureSubscriptions -Subscription $Subscription -Token $authDetails.Token | Select-Object -ExpandProperty subscriptionId -Unique)

    if (! $SubscriptionIdList) {
     Throw "Subscription $Subscription not found"
    }

    $baseQuery += " | where subscriptionId in~ ('$($SubscriptionIdList -join "','")')"
   }
  }

# 2. Get Total Count First
  # We run a lightweight query just to get the number of records.
  $countQuery = "$baseQuery | count"

  $bodyHashtable = @{
   query = $countQuery
   options = @{ resultFormat = "objectArray" }
  }
  $Body = $bodyHashtable | ConvertTo-Json -Depth 5

  Write-Verbose "Checking total count..."
  Write-Verbose $body
  $countResponse = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body

  # Extract the integer from the response (usually { "count": 123 })
  if ($countResponse.data) {
   # Access dynamically because property name is usually 'count_' or 'count'
   $TotalRecords = $countResponse.data[0].PSObject.Properties.Value
  } else {
   $TotalRecords = 0
  }

  Write-Verbose "Total Resources found: $TotalRecords"

  if ($TotalRecords -eq 0) {
   Throw "$Name not found"
  }

  # 3. Fetch Data
  $GlobalResult = @()
  $PageSize = 1000

  # OPTIMIZATION: If data fits in one page, don't use the complex loop
  if ($TotalRecords -le $PageSize) {
   Write-Verbose "Fetching all $TotalRecords records in a single call..."

   $query = "$baseQuery | order by id asc | take $PageSize"

   $bodyHashtable = @{
    query = $query
    options = @{ resultFormat = "objectArray" }
   }
   $Body = $bodyHashtable | ConvertTo-Json -Depth 5

   $response = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body

   if ($response.data) { $GlobalResult += $response.data }

  } else {
   # PAGINATION LOOP: Use strcmp for > 1000 items
   Write-Verbose "Large dataset detected ($TotalRecords). Starting pagination..."

   $LastId = $null
   $loopCount = 0

   do {
    $currentQuery = $baseQuery

    # Keyset Filter
    if (-not [string]::IsNullOrEmpty($LastId)) {
     $currentQuery += " | where strcmp(id, '$LastId') > 0"
    }

    $currentQuery += " | order by id asc | take $PageSize"

    $bodyHashtable = @{
     query = $currentQuery
     options = @{ resultFormat = "objectArray" }
    }
    $Body = $bodyHashtable | ConvertTo-Json -Depth 5

    # Retry logic or simple execute
    $response = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body

    if ($response.data) {
     $count = $response.data.Count
     $GlobalResult += $response.data
     $LastId = $response.data[-1].id
     $loopCount++

     Write-Verbose "Page $loopCount : Fetched $count rows... (Total: $($GlobalResult.Count) / $TotalRecords)"
    } else {
     $count = 0
    }

   } while ($count -eq $PageSize -and $GlobalResult.Count -lt $TotalRecords)
  }

  # 4. Final Validation
  if ($GlobalResult.Count -ne $TotalRecords) {
   Throw "MISMATCH: Expected $TotalRecords but retrieved $($GlobalResult.Count). Some data may be missing due to API consistency or timeouts."
  }

  if ($Readable) {
   $GlobalResult | Select-Object resourceGroup,@{Label="SubscriptionName";expression={$SubscriptionListHash[$_.subscriptionId].name}},SubscriptionID,id,location,tags
  } else {
   return $GlobalResult
  }
 } catch {
  $Exception = $($Error[0])
  if ($Exception.ErrorDetails.message) {
   $StatusCode = ($Exception.ErrorDetails.message | ConvertFrom-json).error.code
   $StatusMessage = ($Exception.ErrorDetails.message | ConvertFrom-json).error.message
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_ ($StatusCode | $StatusMessage)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
Function Get-AzureResource { # Get Azure Resources using API with KQL
 [CmdletBinding()]
 Param (
  [String]$Name,
  [String[]]$SubscriptionId,
  $Token,
  $APIVersion = "2024-04-01",
  $Columns,
  [switch]$Exact,
  [switch]$Readable

 )
 try {
  # Had to make more detailed because of potential issues in resources with incorrect parameters
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  if ($global:Tokens) {
   if (-not $AzureToken) { $AzureToken = $global:Tokens.AzureToken }
   if (-not $UserToken) { $UserToken = $global:Tokens.UserToken }
  }

  if ($Readable) {
   Write-Verbose "Getting Subscription Information for better read input"
   # Get Subscriptions Name information
   $SubscriptionList = get-azuresubscriptions -Token $authDetails.Token
   $SubscriptionListHash = $SubscriptionList | Group-Object -Property subscriptionId -AsHashTable
  }

  # 1. Base Query Construction
  $filterClause = ""
  if ($Name) {
   if ($Exact) { $filterClause += " | where name =~ '$Name'" }
   else        { $filterClause += " | where name contains '$Name'" }
  }
  if ($SubscriptionId) {
   $subList = "'" + ($SubscriptionId -join "','") + "'"
   $filterClause += " | where subscriptionId in ($subList)"
  }

  # 2. Discovery Phase: Get list of relevant subscriptions
  # This is usually safe because it only returns counts, not the corrupted resource properties.
  Write-Verbose "Identifying relevant subscriptions..."

  $subQuery = "Resources $filterClause | summarize Total=count() by subscriptionId | order by Total desc"
  $bodyHashtable = @{ query = $subQuery; options = @{ resultFormat = "objectArray" } }
  $Body = $bodyHashtable | ConvertTo-Json -Depth 5

  Write-Verbose $body
  $subResponse = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body

  if (-not $subResponse.data) { Throw "No resources found." }

  $TargetSubs = $subResponse.data
  $GlobalTotalExpected = ($TargetSubs | Measure-Object -Property Total -Sum).Sum
  Write-Verbose "Found $($TargetSubs.Count) subscriptions. Expected Total: $GlobalTotalExpected"

  $GlobalResult = @()
  $PageSize = 1000

  # 3. Processing Loop (One Subscription at a time)
  foreach ($subRow in $TargetSubs) {
   $CurrentSubId = $subRow.subscriptionId
   $ExpectedCount = $subRow.Total

   if ($ExpectedCount -eq 0) { continue }

   $SubResult = @()
   $FetchedForSub = 0
   $SubLastId = $null
   $SkipSubscription = $false

   # Pagination Loop
   try {
    do {
     # Use 'strcmp' logic for reliable paging
     if ($FetchedForSub -eq 0) {
      $q = "Resources | where subscriptionId == '$CurrentSubId' $filterClause | extend SortKey=tostring(id) | order by SortKey asc | take $PageSize$Columns"
     } else {
      $q = "Resources | where subscriptionId == '$CurrentSubId' $filterClause | extend SortKey=tostring(id) | where strcmp(SortKey, '$SubLastId') > 0 | order by SortKey asc | take $PageSize$Columns"
     }

     # Write-Host -Object "Checking Subscription $($CurrentSubId) " -ForegroundColor Red

     $bodyHashtable = @{ query = $q; options = @{ resultFormat = "objectArray" } }
     $Body = $bodyHashtable | ConvertTo-Json -Depth 5

     # --- THE SIMPLIFIED CHECK ---
     # We wrap the call. If it fails (due to "Duplicate Key" JSON or API error), we catch it and SKIP the sub.
     $response = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body -ErrorAction Stop

     if ($response.data) {
      $pageCount = $response.data.Count
      $SubResult += $response.data
      $FetchedForSub += $pageCount

      # Update Cursor safely
      if ($pageCount -gt 0) {
       # Handle object vs hashtable just in case, but assume object for simple path
       if ($response.data[-1].PSObject.Properties['SortKey']) {
        $SubLastId = $response.data[-1].SortKey
       } else {
        $SubLastId = $response.data[-1].id
       }
      }
     } else {
      $pageCount = 0
     }

    } while ($pageCount -eq $PageSize)

   } catch {
    # This block catches the "Duplicate Key" JSON error or any API timeout
    Write-Host -Object "SKIPPING Subscription $($CurrentSubId) due to data corruption or API error: $($_.Exception.Message)" -ForegroundColor Red
    $SkipSubscription = $true
   }

   # Only add to global results if the subscription was clean
   if (-not $SkipSubscription) {
    if ($SubResult.Count -eq $ExpectedCount) {
     $GlobalResult += $SubResult
     Write-verbose "Subscription $($CurrentSubId) - Found $($SubResult.Count) resources"
    } else {
     # If we didn't crash but counts don't match, warn but keep what we got
     Write-Host -Object "Mismatch on Subscription $($CurrentSubId) : Expected $ExpectedCount, Got $($SubResult.Count)" -ForegroundColor Red
     $GlobalResult += $SubResult
    }
   }
  }

  Write-verbose "Success: Retrieved $($GlobalResult.Count) of $GlobalTotalExpected expected resources."
  if ($Readable) {
   $GlobalResult | Select-Object name,resourceGroup,@{Label="SubscriptionName";expression={$SubscriptionListHash[$_.subscriptionId].name}},type,kind,id,location,tags
  } else {
   return $GlobalResult
  }
 } catch {
  Write-Error "Script Error: $_"
 }
}
Function New-AzureResourceGroup { # Create new Azure Resource Group user API
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory)][String]$ResourceGroupName,
  [Parameter(Mandatory)]$Subscription,
  [Parameter(Mandatory)]$Location,
  $Tags, # Format of Tags : @{ "Environment" = "Production" ; "CostCenter"  = "12345" ; "ManagedBy"   = "PowerShell" }
  $Token,
  $APIVersion = "2025-04-01"
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Build Body
  $BodyParams = @{
  "location" = $Location
  "tags"     = $Tags
  }
 $JsonBody = $BodyParams | ConvertTo-Json -Depth 15

 Write-Verbose "Using Body $JsonBody"

[guid]$SubscriptionID = (Get-AzureSubscriptions -Subscription $Subscription -Token $authDetails.Token).SubscriptionID
if (! $SubscriptionID) { Throw "Subscription $Subscription does not exist"}

Get-AzureGraph -Token $authDetails.Token -Method "PUT" -Body $JsonBody -GraphRequest "https://management.azure.com/subscriptions/$SubscriptionID/resourcegroups/$ResourceGroupName`?api-version=$APIVersion" -ErrorAction Stop

 } Catch {
  $Exception = $($Error[0])
  if ($Exception.ErrorDetails.message) {
   $StatusCode = ($Exception.ErrorDetails.message | ConvertFrom-json).error.code
   $StatusMessage = ($Exception.ErrorDetails.message | ConvertFrom-json).error.message
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_ ($StatusCode | $StatusMessage)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}

#endregion SECTION : Get Azure Resource Data using Azure Resource Graph API with KQL Queries
#region SECTION : Get Azure Resource Data user Azure CLI (Legacy)

Function Get-AzureSubscriptionsAZCLI { # Get all subscription of a Tenant, a lot faster than using the Az Graph cmdline to "https://management.azure.com/subscriptions?api-version=2023-07-01"
[CmdletBinding(DefaultParameterSetName='ShowAll')]
 Param (
  [Switch]$ShowAll,
  [parameter(Mandatory = $false, ParameterSetName="Name")][String]$Name,
  [parameter(Mandatory = $false, ParameterSetName="Id")][GUID]$Id,
  $Token,
  $APIVersion = "2025-04-01"
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  if ($authDetails.Method -eq "Token") {
   Write-Verbose "Using Token Method"
   $URL = "/subscriptions"
   if ($ID) {$URL+="/$ID"}
   $GraphRequest = "https://management.azure.com$($URL)?api-version=$APIVersion"
   Write-Verbose "Running Request : $GraphRequest"
   $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphRequest -ErrorAction Stop

   if (! $Result) { Throw "No Result Found"} else { $ReturnValue = $Result }
   if ($Name) { $ReturnValue = $ReturnValue | Where-Object DisplayName -like $Name }
   if (! $ReturnValue) { Throw "No Result Found"}
   if ($ShowAll) {
    $ReturnValue
   } else {
    # Update columns to match Az CLI return
    $ReturnValue | Select-Object @{Label="id";expression={$_.subscriptionId}},@{Label="name";expression={$_.displayName}},State
   }
  } else {
   Write-Verbose "Using Az CLI Method"
   # Default Value
   $Arguments = '--output', 'json'

   if ( $ShowAll ) {
    $Arguments += '--all'
   } else {
    $Arguments += '--only-show-errors' # Ignore warnings when not set to Display All, otherwise this will appear each time
   }

   # Add Query
   $Arguments += '--query'

   if ($Name) {
    $Arguments += '"[?name==' + "'" + $Name + "'" + '].{id:id, name:name, state:state}"'
   } elseif ($Id) {
    $Arguments += '"[?id==' + "'" + $Id + "'" + '].{id:id, name:name, state:state}"'
   } else {
    $Arguments += '"[].{id:id, name:name, state:state}"'
   }
   az account list @Arguments | convertfrom-json | select-object id,name,state
  }
 } Catch {
  $Exception = $($Error[0])
  if ($Exception.ErrorDetails.message) {
   $StatusCode = ($Exception.ErrorDetails.message | ConvertFrom-json).error.code
   $StatusMessage = ($Exception.ErrorDetails.message | ConvertFrom-json).error.message
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_ ($StatusCode | $StatusMessage)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
#endregion SECTION : Get Azure Resource Data user Azure CLI (Legacy)
#region SECTION : AzCli Env Management

Function Get-AzureCliEnvironment { # Get Current Environment used by AzCli
 # az account list --query [?isDefault] | ConvertFrom-Json | Select-Object tenantId,@{Name="SubscriptionID";Expression={$_.id}},@{Name="SubscriptionName";Expression={$_.name}},@{Name="WhoAmI";Expression={$_.user.name}}
 az account show | ConvertFrom-Json | Select-Object tenantId,@{Name="SubscriptionID";Expression={$_.id}},@{Name="SubscriptionName";Expression={$_.name}},@{Name="WhoAmI";Expression={$_.user.name}}
}
#endregion SECTION : AzCli Env Management
#region SECTION : Get Azure Resource Information

Function Get-AzurePublicIPs { # Get all public IPs in Azure (Only resources of Type : Public IPs)
 Get-AzureSubscriptionsAZCLI | foreach-object {
  $SubscriptionName = $_.Name
  az network public-ip list --subscription $_.id -o json | convertfrom-json | Select-Object @{Name="SubscriptionName";Expression={$SubscriptionName}},location,resourceGroup,ipAddress,linkedPublicIpAddress
 }
}
Function Get-AzureKeyvaults { # Get all Azure Keyvaults for all Subscriptions (Checks ACLs) # Uses AZ Cli
 Param (
  [switch]$ShowAccessPolicies # Will add a huge time on the check
 )
 Get-AzureSubscriptionsAZCLI | ForEach-Object {
  $subscriptionId = $_.id
  $subscriptionName = $_.name
  Progress -Message "Checking Keyvaults of subscription : " -Value $subscriptionName -PrintTime
  az account set --subscription $subscriptionId
  $CurrentSubscriptionResources = az keyvault list --output json | ConvertFrom-Json
  $CurrentSubscriptionResources | ForEach-Object {
   Progress -Message "Checking Keyvaults of subscription : $subscriptionName : " -Value $_.Name -PrintTime
   $KV_Properties = az keyvault show --name $_.name --query '{properties:properties,systemData:systemData}' -o json | ConvertFrom-Json
   $Bypass = $KV_Properties.properties.networkAcls.bypass
   $PublicAccess = $KV_Properties.properties.publicNetworkAccess
   $NetworkACLsDefaultAction = $KV_Properties.properties.networkAcls.defaultAction
   if ($KV_Properties.properties.networkAcls.ipRules.count -eq 0) { $OpenIPs = $False } else { $OpenIPs = $True }
   if ($KV_Properties.properties.networkAcls.virtualNetworkRules.count -eq 0) { $PublicVNET = $False } else { $PublicVNET = $True }
   if ($KV_Properties.properties.privateEndpointConnections.count -eq 0) { $PrivateEndpoint = $False } else { $PrivateEndpoint = $True }
   if ($Bypass) {$BypassText = " with Bypass ($Bypass)"} else {$BypassText = ""}
   if (($PublicAccess -eq "Enabled") -and ($NetworkACLsDefaultAction -eq "Deny")) {$PublicFiltered = $True} else { $PublicFiltered = $False }
   if (($NetworkACLsDefaultAction -eq "Allow") -or (($PublicAccess -eq "Enabled") -and (! $NetworkACLsDefaultAction))) {$Public = $True} else { $Public = $False }
   if (($PublicAccess -eq "Disabled")) {$Private = $True} else { $Private = $True }

   $PublicMode = `
   if ($Public) {
    "Allow public access from all networks"
   } elseif ($PublicFiltered -and $OpenIPs -and $PublicVNET -and $PrivateEndpoint ) {
    "Allow public access from specific virtual networks and IP addresses : Open public IPs, VNETs and Private Endpoint$BypassText"
   } elseif ($PublicFiltered -and $OpenIPs -and $PublicVNET ) {
    "Allow public access from specific virtual networks and IP addresses : Open public IPs and VNETs$BypassText"
   } elseif ($PublicFiltered -and $PublicVNET -and $PrivateEndpoint ) {
    "Allow public access from specific virtual networks and IP addresses : Open public VNETs and Private Endpoint$BypassText"
   } elseif ($PublicFiltered -and $PublicVNET ) {
    "Allow public access from specific virtual networks and IP addresses : Open public VNETs$BypassText"
   } elseif ($PublicFiltered -and $OpenIPs -and $PrivateEndpoint ) {
    "Allow public access from specific virtual networks and IP addresses : Open public IPs and Private Endpoint$BypassText"
   } elseif ($PublicFiltered -and $OpenIPs ) {
    "Allow public access from specific virtual networks and IP addresses : Open public IPs$BypassText"
   } elseif ($PublicFiltered) {
    "Allow public access from specific virtual networks and IP addresses$BypassText"
   } elseif ($Private -and $Bypass -and (!$PrivateEndpoint)) {
    "$Bypass only"
   } elseif ($Private -and $PrivateEndpoint) {
    "Private$BypassText"
   } else {
    "Unmanaged"
   }

   $AccessPolicies_Users = $AccessPolicies_Apps = $AccessPolicies_Other = $AccessPolicies_Groups = @()
   if ($KV_Properties.properties.enableRbacAuthorization) {
    $AccessPolicies_Users = $AccessPolicies_Apps = $AccessPolicies_Other = $AccessPolicies_Groups = "RBAC"
   } else {
    if ($ShowAccessPolicies) {
     $KV_Properties.properties.accessPolicies | ForEach-Object {
      $CurrentPolicyID = Get-AzureADObjectInfo -ObjectID $_.objectId
      if ($CurrentPolicyID.Type -eq "#microsoft.graph.user") {
       $AccessPolicies_Users+=$CurrentPolicyID.DisplayName
      } elseif ($CurrentPolicyID.Type -eq "#microsoft.graph.servicePrincipal") {
       $AccessPolicies_Apps+=$CurrentPolicyID.DisplayName
      } elseif ($CurrentPolicyID.Type -eq "#microsoft.graph.group") {
       $AccessPolicies_Groups+=$CurrentPolicyID.DisplayName
      } else {
       $AccessPolicies_Other+=$CurrentPolicyID.ID
      }
     }
    } else {
     $AccessPolicies_Users = $AccessPolicies_Apps = $AccessPolicies_Other = $AccessPolicies_Groups = "Use_ShowAccessPolicies_For_Details"
    }
   }

   $_ | Add-Member -NotePropertyName RBAC_Enabled -NotePropertyValue $KV_Properties.properties.enableRbacAuthorization
   $_ | Add-Member -NotePropertyName Access_Policies_Count -NotePropertyValue $KV_Properties.properties.accessPolicies.count
   $_ | Add-Member -NotePropertyName SKU -NotePropertyValue $KV_Properties.properties.sku.name
   $_ | Add-Member -NotePropertyName Network_Mode -NotePropertyValue $PublicMode
   $_ | Add-Member -NotePropertyName Network_Public_Access -NotePropertyValue $KV_Properties.properties.publicNetworkAccess
   $_ | Add-Member -NotePropertyName Network_Bypass -NotePropertyValue $KV_Properties.properties.networkAcls.bypass
   $_ | Add-Member -NotePropertyName Network_Public_IP -NotePropertyValue $KV_Properties.properties.networkAcls.ipRules.count
   $_ | Add-Member -NotePropertyName Network_Public_VNET -NotePropertyValue $KV_Properties.properties.networkAcls.virtualNetworkRules.count
   $_ | Add-Member -NotePropertyName Network_Private_Endpoints -NotePropertyValue $KV_Properties.properties.privateEndpointConnections.count
   $_ | Add-Member -NotePropertyName Network_Default_Action -NotePropertyValue $NetworkACLsDefaultAction
   $_ | Add-Member -NotePropertyName SubscriptionId -NotePropertyValue $subscriptionId
   $_ | Add-Member -NotePropertyName SubscriptionName -NotePropertyValue $subscriptionName
   $_ | Add-Member -NotePropertyName AccessPolicies_Users -NotePropertyValue ($AccessPolicies_Users -join ",")
   $_ | Add-Member -NotePropertyName AccessPolicies_Groups -NotePropertyValue ($AccessPolicies_Groups -join ",")
   $_ | Add-Member -NotePropertyName AccessPolicies_Apps -NotePropertyValue ($AccessPolicies_Apps -join ",")
   $_ | Add-Member -NotePropertyName AccessPolicies_Other -NotePropertyValue ($AccessPolicies_Other -join ",")
   $_ | Add-Member -NotePropertyName createdAt -NotePropertyValue  $KV_Properties.systemData.createdAt
   $_ | Add-Member -NotePropertyName createdBy -NotePropertyValue  $KV_Properties.systemData.createdBy
   $_ | Add-Member -NotePropertyName lastModifiedAt -NotePropertyValue  $KV_Properties.systemData.lastModifiedAt
   $_ | Add-Member -NotePropertyName lastModifiedBy -NotePropertyValue  $KV_Properties.systemData.lastModifiedBy
   $_ | Add-Member -NotePropertyName lastModifiedByType -NotePropertyValue  $KV_Properties.systemData.lastModifiedByType
  }
  $CurrentSubscriptionResources | Export-Csv "$iClic_TempPath\AzureAllKeyvaults_$([DateTime]::Now.ToString("yyyyMMdd")).csv" -Append
 }
}
Function Get-AzureStorageAccounts { # Get all Azure Storage Accounts for all Subscriptions (Checks ACLs)
 # Filter Example : | select SubscriptionName,resourceGroup,name,AD_Authentication,minimumTlsVersion,enableHttpsTrafficOnly,Network_Public_Mode,Network_Public_Blob_Mode,Network_Bypass,Network_Default_Action,Network_Private_Endpoint_Name | ft
 Get-AzureSubscriptionsAZCLI | ForEach-Object {
  $subscriptionId = $_.id
  $subscriptionName = $_.name
  Progress -Message "Checking Storage Accounts of subscription : " -Value $subscriptionName -PrintTime
  az account set --subscription $subscriptionId
  $CurrentSubscriptionResources = az storage account list -o json | ConvertFrom-Json
  $CurrentSubscriptionResources | ForEach-Object {
   Progress -Message "Checking Storage Account of subscription : $subscriptionName : " -Value $_.Name -PrintTime
   # $PublicMode = if (($_.publicNetworkAccess -eq "Enabled") -or ($_.networkRuleSet.defaultAction -eq "Allow")) {
   #  "Public"
   # } elseif ($_.publicNetworkAccess -eq "Disabled") {
   #  "Private"
   # } else {
   #  "Public Filtered"
   # }

   $Bypass = $_.networkRuleSet.bypass
   $PublicAccess = $_.publicNetworkAccess
   $NetworkACLsDefaultAction = $_.networkRuleSet.defaultAction
   if ($_.networkRuleSet.ipRules.count -eq 0) { $OpenIPs = $False } else { $OpenIPs = $True }
   if ($_.networkRuleSet.virtualNetworkRules.count -eq 0) { $PublicVNET = $False } else { $PublicVNET = $True }
   if ($_.privateEndpointConnections.count -eq 0) { $PrivateEndpoint = $False } else { $PrivateEndpoint = $True }
   if ($Bypass) {$BypassText = " with Bypass ($Bypass)"} else {$BypassText = ""}
   # Public Access is usually empty, when empty it seems the default value is Enabled
   if (($PublicAccess -ne "Disabled") -and ($NetworkACLsDefaultAction -eq "Deny")) {$PublicFiltered = $True} else { $PublicFiltered = $False }
   if (($NetworkACLsDefaultAction -eq "Allow") -or (($PublicAccess -ne "Disabled") -and (! $NetworkACLsDefaultAction))) {$Public = $True} else { $Public = $False }
   if (($PublicAccess -eq "Disabled")) {$Private = $True} else { $Private = $True }

   $PublicMode = `
   if ($Public) {
    "Allow public access from all networks"
   } elseif ($PublicFiltered -and $OpenIPs -and $PublicVNET -and $PrivateEndpoint ) {
    "Allow public access from specific virtual networks and IP addresses : Open public IPs, VNETs and Private Endpoint$BypassText"
   } elseif ($PublicFiltered -and $OpenIPs -and $PublicVNET ) {
    "Allow public access from specific virtual networks and IP addresses : Open public IPs and VNETs$BypassText"
   } elseif ($PublicFiltered -and $PublicVNET -and $PrivateEndpoint ) {
    "Allow public access from specific virtual networks and IP addresses : Open public VNETs and Private Endpoint$BypassText"
   } elseif ($PublicFiltered -and $PublicVNET ) {
    "Allow public access from specific virtual networks and IP addresses : Open public VNETs$BypassText"
   } elseif ($PublicFiltered -and $OpenIPs -and $PrivateEndpoint ) {
    "Allow public access from specific virtual networks and IP addresses : Open public IPs and Private Endpoint$BypassText"
   } elseif ($PublicFiltered -and $OpenIPs ) {
    "Allow public access from specific virtual networks and IP addresses : Open public IPs$BypassText"
   } elseif ($PublicFiltered) {
    "Allow public access from specific virtual networks and IP addresses$BypassText"
   } elseif ($Private -and $Bypass -and (!$PrivateEndpoint)) {
    "$Bypass only"
   } elseif ($Private -and $PrivateEndpoint) {
    "Private$BypassText"
   } else {
    "Unmanaged"
   }

   $_ | Add-Member -NotePropertyName AD_Authentication -NotePropertyValue $_.azureFilesIdentityBasedAuthentication.directoryServiceOptions
   $_ | Add-Member -NotePropertyName requireInfrastructureEncryption -NotePropertyValue $_.encryption.requireInfrastructureEncryption
   # $_ | Add-Member -NotePropertyName Network_Public_Mode -NotePropertyValue $_.publicNetworkAccess
   $_ | Add-Member -NotePropertyName Network_Mode -NotePropertyValue $PublicMode # Check if it's enough
   $_ | Add-Member -NotePropertyName Network_Public_Blob_Mode -NotePropertyValue $_.allowBlobPublicAccess # For Alert : Storage account public access should be disallowed
   $_ | Add-Member -NotePropertyName Network_Bypass -NotePropertyValue $_.networkRuleSet.bypass
   $_ | Add-Member -NotePropertyName Network_Open_IP -NotePropertyValue $_.networkRuleSet.ipRules.count
   $_ | Add-Member -NotePropertyName Network_Open_VNET -NotePropertyValue $_.networkRuleSet.virtualNetworkRules.count
   $_ | Add-Member -NotePropertyName Network_Open_Resources -NotePropertyValue $_.networkRuleSet.resourceAccessRules.count
   $_ | Add-Member -NotePropertyName Network_Default_Action -NotePropertyValue $_.networkRuleSet.defaultAction
   $_ | Add-Member -NotePropertyName Network_Private_Endpoint_Name -NotePropertyValue $_.privateEndpointConnections.Name
   $_ | Add-Member -NotePropertyName Network_Private_Endpoint_ID -NotePropertyValue $_.privateEndpointConnections.ID
   $_ | Add-Member -NotePropertyName SubscriptionId -NotePropertyValue $subscriptionId
   $_ | Add-Member -NotePropertyName SubscriptionName -NotePropertyValue $subscriptionName
  }
  $CurrentSubscriptionResources | Export-Csv "$iClic_TempPath\AzureAllStorageAccounts_$([DateTime]::Now.ToString("yyyyMMdd")).csv" -Append
 }
}
Function Get-AzureSQLServers { # Get all Azure SQL Servers for all Subscription (check ACLs and firewall rules)
 Get-AzureSubscriptionsAZCLI | ForEach-Object {
  $subscriptionId = $_.id
  $subscriptionName = $_.name
  Progress -Message "Checking SQL Server of subscription : " -Value $subscriptionName -PrintTime
  az account set --subscription $subscriptionId
  $CurrentSubscriptionResources = az sql server list --output json | ConvertFrom-Json
  $CurrentSubscriptionResources | ForEach-Object {
   Progress -Message "Checking SQL Server of subscription : $subscriptionName : " -Value $_.Name -PrintTime
   $SQL_Properties = az sql server firewall-rule list --id $_.id -o json | ConvertFrom-Json
   $SQL_Vnet_Properties = az sql server vnet-rule list --id $_.id -o json | ConvertFrom-Json
   $SQL_Audit_Properties = az sql server audit-policy show --id $_.id -o json | ConvertFrom-Json
   $PublicMode = if (($_.publicNetworkAccess -eq "Enabled") -and (($SQL_Properties | Where-Object name -ne 'AllowAllWindowsAzureIps').Count -gt 0) ) {
    "Public Filtered"
   } elseif ($_.publicNetworkAccess -eq "Disabled") {
    "Private"
   } elseif (($_.publicNetworkAccess -eq "Enabled") -and (($SQL_Properties | Where-Object name -eq 'AllowAllWindowsAzureIps').Count -eq 1) -and ($SQL_Properties.Count -eq 1) ) {
    "Microsoft IPs Only"
   } elseif (($_.publicNetworkAccess -eq "Enabled") -and (($SQL_Properties | Where-Object name -ne 'AllowAllWindowsAzureIps').Count -eq 0) ) {
    "Public Without Open IPs"
   } else {
    "Other"
   }
   if (($SQL_Properties | Where-Object name -eq 'AllowAllWindowsAzureIps').Count -eq 1) {$Network_Bypass = 'AllowAllWindowsAzureIps'} else {$Network_Bypass = 'None'}

   $_ | Add-Member -NotePropertyName RBAC_Enabled -NotePropertyValue $_.administrators.administratorType
   $_ | Add-Member -NotePropertyName RBAC_Enforced -NotePropertyValue $_.administrators.azureAdOnlyAuthentication
   $_ | Add-Member -NotePropertyName Admin_Login -NotePropertyValue $_.administrators.login
   $_ | Add-Member -NotePropertyName Admin_Type -NotePropertyValue $_.administrators.principalType
   $_ | Add-Member -NotePropertyName Admin_SID -NotePropertyValue $_.administrators.sid
   $_ | Add-Member -NotePropertyName Auditing_Status -NotePropertyValue $SQL_Audit_Properties.state
   $_ | Add-Member -NotePropertyName Network_Mode -NotePropertyValue $PublicMode
   $_ | Add-Member -NotePropertyName Network_Bypass -NotePropertyValue $Network_Bypass
   $_ | Add-Member -NotePropertyName Network_Open_IP -NotePropertyValue ($SQL_Properties | Where-Object name -ne 'AllowAllWindowsAzureIps').Count
   $_ | Add-Member -NotePropertyName Network_Open_VNET -NotePropertyValue $SQL_Vnet_Properties.Count
   $_ | Add-Member -NotePropertyName Network_PrivateEndpoint -NotePropertyValue ($_.privateEndpointConnections.properties.privateEndpoint.id -split("/"))[-1]
   $_ | Add-Member -NotePropertyName SubscriptionId -NotePropertyValue $subscriptionId
   $_ | Add-Member -NotePropertyName SubscriptionName -NotePropertyValue $subscriptionName
  }
  $CurrentSubscriptionResources | Export-Csv "$iClic_TempPath\AzureAllSQLServers_$([DateTime]::Now.ToString("yyyyMMdd")).csv" -Append
 }
}
Function Get-AzureVMs { # Get all Azure VM and linked Extensions # TO DO : Add all Tags in separate columns, same for Extensions [See example : Get-MDCConfiguration]
 Get-AzureSubscriptionsAZCLI | ForEach-Object {
  $subscriptionId = $_.id
  $subscriptionName = $_.name
  Progress -Message "Checking VMs of subscription : " -Value $subscriptionName -PrintTime
  az account set --subscription $subscriptionId
  $CurrentSubscriptionResources = az vm list --show-details --output json | ConvertFrom-Json
  $CurrentSubscriptionResources | ForEach-Object {
   Progress -Message "Checking VMs of subscription : $subscriptionName : " -Value $_.Name -PrintTime
   $VM_Extensions = az vm extension list --ids $_.Id -o json | ConvertFrom-Json
   if ($_.privateIps -and $_.publicIps) {
    $Network_Mode = "PublicAndPrivate"
   } elseif ($_.privateIps) {
    $Network_Mode = "Private"
   } elseif ($_.publicIps) {
    $Network_Mode = "Public"
   } else {
    $Network_Mode = "Unknown"
   }

   $_ | Add-Member -NotePropertyName VM_Type -NotePropertyValue $_.hardwareProfile.vmSize
   $_ | Add-Member -NotePropertyName VM_Name -NotePropertyValue $_.Name
   $_ | Add-Member -NotePropertyName LinkedResourcesCount -NotePropertyValue $_.resources.Count
   $_ | Add-Member -NotePropertyName LocalAdmin -NotePropertyValue $_.osProfile.adminUsername
   $_ | Add-Member -NotePropertyName LocalAdminPassword -NotePropertyValue $_.osProfile.adminPassword
   $_ | Add-Member -NotePropertyName OSType -NotePropertyValue $_.storageProfile.osDisk.osType
   $_ | Add-Member -NotePropertyName OSRefImg -NotePropertyValue $_.storageProfile.osDisk.imageReference
   $_ | Add-Member -NotePropertyName Network_Mode -NotePropertyValue $Network_Mode
   $_ | Add-Member -NotePropertyName Owner -NotePropertyValue $_.tags.Owner
   $_ | Add-Member -NotePropertyName GNumber -NotePropertyValue $_.tags.'G-number'
   $_ | Add-Member -NotePropertyName Extensions -NotePropertyValue ($VM_Extensions.typePropertiesType -join ";")
   $_ | Add-Member -NotePropertyName SubscriptionId -NotePropertyValue $subscriptionId
   $_ | Add-Member -NotePropertyName SubscriptionName -NotePropertyValue $subscriptionName
  }
  $CurrentSubscriptionResources | Export-Csv "$iClic_TempPath\AzureAllVMs_$([DateTime]::Now.ToString("yyyyMMdd")).csv" -Append
 }
}
Function Get-AzurePolicyExemption { # Get All Azure Policy Exemption using Graph
  [CmdletBinding()]
 Param (
  $Token,
  $APIVersion = "2024-04-01"
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $baseQuery = "PolicyResources | where type == 'microsoft.authorization/policyexemptions'" # Get All subscriptions better to find details on Management Group

  # 2. Get Total Count First
  # We run a lightweight query just to get the number of records.
  $countQuery = "$baseQuery | count"

  $bodyHashtable = @{
   query = $countQuery
   options = @{ resultFormat = "objectArray" }
  }
  $Body = $bodyHashtable | ConvertTo-Json -Depth 5

  Write-Verbose "Checking total count..."
  $countResponse = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body

  # Extract the integer from the response (usually { "count": 123 })
  if ($countResponse.data) {
   # Access dynamically because property name is usually 'count_' or 'count'
   $TotalRecords = $countResponse.data[0].PSObject.Properties.Value
  } else {
   $TotalRecords = 0
  }

  Write-Verbose "Total Resources found: $TotalRecords"

  if ($TotalRecords -eq 0) {
   Throw "$Name not found"
  }

  # 3. Fetch Data
  $GlobalResult = @()
  $PageSize = 1000

  # OPTIMIZATION: If data fits in one page, don't use the complex loop
  if ($TotalRecords -le $PageSize) {
   Write-Verbose "Fetching all $TotalRecords records in a single call..."

   $query = "$baseQuery | order by id asc | take $PageSize"

   $bodyHashtable = @{
    query = $query
    options = @{ resultFormat = "objectArray" }
   }
   $Body = $bodyHashtable | ConvertTo-Json -Depth 5

   $response = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body

   if ($response.data) { $GlobalResult += $response.data }

  } else {
   # PAGINATION LOOP: Use strcmp for > 1000 items
   Write-Verbose "Large dataset detected ($TotalRecords). Starting pagination..."

   $LastId = $null
   $loopCount = 0

   do {
    $currentQuery = $baseQuery

    # Keyset Filter
    if (-not [string]::IsNullOrEmpty($LastId)) {
     $currentQuery += " | where strcmp(id, '$LastId') > 0"
    }

    $currentQuery += " | order by id asc | take $PageSize"

    $bodyHashtable = @{
     query = $currentQuery
     options = @{ resultFormat = "objectArray" }
    }
    $Body = $bodyHashtable | ConvertTo-Json -Depth 5

    # Retry logic or simple execute
    $response = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$APIVersion" -Method POST -Body $Body

    if ($response.data) {
     $count = $response.data.Count
     $GlobalResult += $response.data
     $LastId = $response.data[-1].id
     $loopCount++

     Write-Verbose "Page $loopCount : Fetched $count rows... (Total: $($GlobalResult.Count) / $TotalRecords)"
    } else {
     $count = 0
    }

   } while ($count -eq $PageSize -and $GlobalResult.Count -lt $TotalRecords)
  }

  # 4. Final Validation
  if ($GlobalResult.Count -ne $TotalRecords) {
   Throw "MISMATCH: Expected $TotalRecords but retrieved $($GlobalResult.Count). Some data may be missing due to API consistency or timeouts."
  }

  $GlobalResult | Select-Object * -ExpandProperty properties -ExcludeProperty properties
 } catch {
  $Exception = $($Error[0])
  if ($Exception.ErrorDetails.message) {
   $StatusCode = ($Exception.ErrorDetails.message | ConvertFrom-json).error.code
   $StatusMessage = ($Exception.ErrorDetails.message | ConvertFrom-json).error.message
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_ ($StatusCode | $StatusMessage)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
Function Remove-AzurePolicyExemption {
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory=$true)]$ExemptionId,
  $Token,
  $APIVersion = "2024-12-01-preview"
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $GraphFullURL = "https://management.azure.com$($ExemptionId)?api-version=$APIVersion"
  $CurrentValue = get-azuregraph -Token $authDetails.Token -GraphRequest $GraphFullURL
  if ($CurrentValue) {
   Write-Host -foregroundcolor "Yellow" -Object "Will delete Exemption :"
   ($CurrentValue | Select-Object * -ExpandProperty Properties -ExcludeProperty Properties)

   $Answer = Question "Please confirm removal" -defaultChoice "1"
   if (! $Answer) {
    write-host -foregroundcolor "Yellow" -Object "Cancelled"
   } else {
    write-host -ForegroundColor "Red" -Object "DELETED"
    get-azuregraph -Token $authDetails.Token -GraphRequest $GraphFullURL -Method DELETE
   }
  }
 } catch {
  $Exception = $($Error[0])
  if ($Exception.ErrorDetails.message) {
   $StatusCode = ($Exception.ErrorDetails.message | ConvertFrom-json).error.code
   $StatusMessage = ($Exception.ErrorDetails.message | ConvertFrom-json).error.message
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_ ($StatusCode | $StatusMessage)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
Function Get-AzureWebAppSSL { # Get All Azure App Service Certificate in the tenant
 [CmdletBinding()]
 Param (
  $Token,
  $APIVersion = "2022-03-01"
 )

 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $SubscriptionList = Get-AzureSubscriptions -Token $authDetails.Token
  $ExportPath = "$iClic_TempPath\WebAppCertificates_$([DateTime]::Now.ToString("yyyyMMdd")).csv"

  $SubscriptionList | ForEach-Object {
   $subscriptionId = $_.subscriptionId
   $subscriptionName = $_.name
   Progress -Message "Checking App Service Certificates of subscription : " -Value $subscriptionName -PrintTime

   $CurrentSubscriptionResources = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/subscriptions/$subscriptionId/providers/Microsoft.Web/certificates?api-version=$APIVersion" -ErrorAction Stop

   if ($CurrentSubscriptionResources) {
    $CurrentSubscriptionResources | Select-Object *,@{Name="SubscriptionName";Expression={$subscriptionName}},@{Name="subscriptionId";Expression={$subscriptionId}} |
     Export-Csv $ExportPath -Append
   }
  }
 } catch {
  $Exception = $($Error[0])
  if ($Exception.ErrorDetails.message) {
   $StatusCode = ($Exception.ErrorDetails.message | ConvertFrom-json).error.code
   $StatusMessage = ($Exception.ErrorDetails.message | ConvertFrom-json).error.message
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_ ($StatusCode | $StatusMessage)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
Function Get-AzureCertificates { # Check All Azure Web Certificates -> Check keyVaultId error
 [CmdletBinding()]
 Param (
  $Token,
  $APIVersion = "2022-03-01"
 )

 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $SubscriptionList = Get-AzureSubscriptions -Token $authDetails.Token
  $ExportPath = "$iClic_TempPath\AzureCertificates_$([DateTime]::Now.ToString("yyyyMMdd")).csv"

  $SubscriptionList | ForEach-Object {
   $subscriptionId = $_.subscriptionId
   $subscriptionName = $_.name
   Progress -Message "Checking Certificates of subscription : " -Value $subscriptionName -PrintTime

   $CertificateList = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/subscriptions/$subscriptionId/providers/Microsoft.Web/certificates?api-version=$APIVersion" -ErrorAction Stop

   if ($CertificateList) {
    $CertificateList | Select-Object -ExpandProperty properties -ExcludeProperty tags,properties,keyVaultId *,@{Name="SubscriptionID";Expression={$subscriptionId}},@{Name="SubscriptionName";Expression={$subscriptionName}} `
     | Export-Csv $ExportPath -Append
   }
  }
 } catch {
  $Exception = $($Error[0])
  if ($Exception.ErrorDetails.message) {
   $StatusCode = ($Exception.ErrorDetails.message | ConvertFrom-json).error.code
   $StatusMessage = ($Exception.ErrorDetails.message | ConvertFrom-json).error.message
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_ ($StatusCode | $StatusMessage)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
Function Get-AzureReservation { # Check all Azure Reservation Orders
 [CmdletBinding()]
 Param (
  [Switch]$ShowPermissions,
  $Token,
  $APIVersion = "2022-11-01",
  $RBACAPIVersion = "2022-04-01"
 )

 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $ReservationList = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/providers/Microsoft.Capacity/reservationOrders?api-version=$APIVersion" -ErrorAction Stop

  if (! $ShowPermissions) {
   Return $ReservationList
  }

  $ReservationList | ForEach-Object {
   Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://management.azure.com$($_.id)/providers/Microsoft.Authorization/roleAssignments?api-version=$RBACAPIVersion" -ErrorAction Stop
  }
 } catch {
  $Exception = $($Error[0])
  if ($Exception.ErrorDetails.message) {
   $StatusCode = ($Exception.ErrorDetails.message | ConvertFrom-json).error.code
   $StatusMessage = ($Exception.ErrorDetails.message | ConvertFrom-json).error.message
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_ ($StatusCode | $StatusMessage)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
Function Get-AzureApplicationGateway { # Check all Azure Application Gateway
 Get-AzureSubscriptionsAZCLI | ForEach-Object {
  $SubscriptionID = $_.id
  $SubscriptionName = $_.name
  Progress -Message "Currently processing " -Value $SubscriptionName -PrintTime
  (az rest --method GET --uri "https://management.azure.com/subscriptions/$SubscriptionID/providers/Microsoft.Network/applicationGateways?api-version=2023-11-01"| ConvertFrom-Json).value `
   | Select-Object -ExcludeProperty properties *,@{Name="Listeners";Expression={($_.properties.httpListeners.properties.hostName + $_.properties.httpListeners.properties.hostNames) -join ";"}}
 }
}

#endregion SECTION : Get Azure Resource Information
#region SECTION : Convert Methods

Function Convert-Tag { # Convert Tags to a usable value
 Param (
  $TagToSearch,
  $TagVariable # Format : name1=value1 , name2=value2
 )
 # Replace beginning and end
 $TrimmedValue = $TagVariable -replace("@{","") -replace(" *}","") -split("; ")
 (($TrimmedValue | Select-String $TagToSearch) -split"=")[1]
}
Function Convert-GuidToSourceAnchor { # Convert Azure AD Object ID to Source Anchor (used in AAD Connect)
 Param (
  $Guid
 )
 $GUID_Obj = [GUID]$Guid
 [System.Convert]::ToBase64String($GUID_Obj.ToByteArray())
}
Function Convert-SourceAnchorToGUID { # Convert Source Anchor to Azure AD Object ID (used in AAD Connect)
 Param (
  $SourceAnchor
 )
 [Guid]([Convert]::FromBase64String("$SourceAnchor"))
}
Function Convert-AzureAppRegistrationPermissionsGUIDToReadable { #Converts all GUID of Object containing App Registration Permission List with GUID to Readable Names
 Param (
  [Parameter(Mandatory=$true)]$AppRegistrationObjectWithGUIDPermissions,
  $IDConversionTable, #Send Conversion Table for faster treatment
  $Token
 )

 try {
 # If no conversion table is passed, it will be generated for the single Object - Will add 2 seconds to the treament of the request - Not recommended for big treatment
 if ( ! $PSBoundParameters.ContainsKey('IDConversionTable') ) {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  $IDConversionTable = @()
  if ($authDetails.Method -eq "Token") {
   $AppRegistrationObjectWithGUIDPermissions.PolicyID | Select-Object -Unique | ForEach-Object { $IDConversionTable += Get-AzureServicePrincipalPolicyPermissions -ServicePrincipalAppID $_ -Token $authDetails.Token }
  } else {
   $AppRegistrationObjectWithGUIDPermissions.PolicyID | Select-Object -Unique | ForEach-Object { $IDConversionTable += Get-AzureServicePrincipalPolicyPermissions -ServicePrincipalAppID $_ }
  }
 } else {
  $IDConversionTable = $IDConversionTable | select-object -ExcludeProperty ServicePrincipalName,ServicePrincipalID
 }

 $AppRegistrationObjectWithGUIDPermissions | ForEach-Object {

  $CurrentPolicy = $_.PolicyID ;
  $CurrentRule = $_.RuleID  ;
  if ($_.RuleType -eq 'Scope') {$CurrentType = 'Delegated'} else {$CurrentType = 'Application'}

  $Policy = $IDConversionTable | where-object {($_.PolicyID -eq $CurrentPolicy) -and ($_.RuleID -eq $CurrentRule) -and ($_.PermissionType -eq $CurrentType)}

  if (!$Policy) {
   [pscustomobject]@{
    AppRegistrationName=$_.AppRegistrationName
    AppRegistrationID=$_.AppRegistrationID
    PolicyName="Unresolved API"
    PolicyID=$CurrentPolicy
    Value=$CurrentRule
    ValueID=$CurrentRule
    PermissionType=$CurrentType
    Description="Permission definition could not be resolved. The API/resource may no longer exist in this tenant."
    PermissionSource=$_.PermissionSource
    ConsentType=$_.ConsentType
   }
   return
  }

  [pscustomobject]@{
   AppRegistrationName=$_.AppRegistrationName
   AppRegistrationID=$_.AppRegistrationID
   PolicyName=$Policy.PolicyName
   PolicyID=$Policy.PolicyID
   Value=$Policy.Value
   ValueID=$Policy.RuleID
   PermissionType=$Policy.PermissionType
   Description=$Policy.Description
  PermissionSource=$_.PermissionSource
  ConsentType=$_.ConsentType
  }
 }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Convert-AzureServicePrincipalPermissionsGUIDToReadable { #Converts all GUID of Object containing Service Principal Permission List with GUID to Readable Names
 Param (
  [Parameter(Mandatory=$true)]$ServicePrincipalObjectWithGUIDPermissions,
  $IDConversionTable #Send Conversion Table for faster treatment
 )
 # If no conversion table is passed, it will be generated for the single Object - Will add 2 seconds to the treament of the request - Not recommended for big treatment
 if ( ! $IDConversionTable ) {
  $IDConversionTable = @()
  $ServicePrincipalObjectWithGUIDPermissions.PolicyID | Select-Object -Unique | ForEach-Object { $IDConversionTable += Get-AzureServicePrincipalPolicyPermissions -ServicePrincipalAppID $_ }
 } else {
  $IDConversionTable = $IDConversionTable | select-object -ExcludeProperty ServicePrincipalName,ServicePrincipalID
 }

 $ServicePrincipalObjectWithGUIDPermissions | ForEach-Object {
  $CurrentPolicy = $_.PolicyID ;
  $CurrentRule = $_.RuleID  ;
  $Policy = $IDConversionTable | where-object {($_.PolicyID -eq $CurrentPolicy) -and ($_.RuleID -eq $CurrentRule)}
  # Some policies have multiple of the same set of PolicyID and RuleID .... If there are multiple result, will take the admin result or the first result
  if ($Policy.Count -gt 1) {
   Write-Host -Foregroundcolor "Magenta" "WARNING : PolicyID $CurrentPolicy with RuleID $CurrentRule contains multiple result"
   if ($Policy | Where-Object Type -eq "Admin") {$Policy = $Policy | Where-Object Type -eq "Admin" } else {$Policy = $Policy[0]}
  }
  [pscustomobject]@{
   ServicePrincipalName=$_.ServicePrincipalName
   ServicePrincipalID=$_.ServicePrincipalID
   PolicyName=$Policy.PolicyName
   PolicyID=$Policy.PolicyID
   Value=$Policy.Value
   ValueID=$Policy.RuleID
   PermissionType=$Policy.PermissionType
   Description=$Policy.Description
   # Type=$Policy.Type => This value is empty
  }
 }
}
Function Convert-KubectlTLSSecretToPSObject { #Convert TLS Secret (found with Kubectl) to a PS Object (Cert + Key)
 Param (
  [Parameter(Mandatory)]$SecretName,
  [Parameter(Mandatory)]$NameSpace
 )
 $SECRETCONTENT = kubectl get secrets $SecretName -n $NameSpace -o json
 $TLSCERTB64 = (( $SECRETCONTENT | select-string tls.crt) -split("`""))[3]
 $TLSCERT = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($TLSCERTB64))
 $TLSKEYB64 = (( $SECRETCONTENT | select-string tls.key) -split("`""))[3]
 $TLSKEY = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($TLSKEYB64))
 $Secret=@()
 $Secret+=[pscustomobject]@{Cert=$TLSCERT;Key=$TLSKEY}
 $Secret
}
#endregion SECTION : Convert Methods
#region SECTION : Azure Rights Management (RBAC)

Function Get-AzureRBACRights { # Get permissions via Graph only request
 [CmdletBinding(DefaultParameterSetName = 'ManagementGroupScope')]
 Param (
  # == Parameters available in ALL sets ==
  [parameter(Mandatory = $false)]$AzureToken,# Management.Azure.com token => Can be the same app, but it's a different Endpoint
  [parameter(Mandatory = $false)]$UserToken, # Graph Token
  [Switch]$Readable, # Simplified view excluding uneeded data
  [Switch]$ExactScope, # Check to see what this is used for
  [Switch]$HideDefender, # Exclude Defender permissions which are often too much and not relevant for most of the use cases
  [Switch]$HideSubscription, # Hide Subscription and Management Group from the result, to avoid confusion with Management Group or Resource Group permissions
  [Switch]$HideManagementGroup, # Hide Management Group from the result, to avoid confusion with Subscription or Resource Group permissions
  [GUID]$TargetPrincipalId, # To filter by ID, to avoid looking everything

  # == SCOPE PARAMETERS (Mutually Exclusive Sets) ==

  # Set 1: Management Group Scope
  [parameter(Mandatory = $true, ParameterSetName = 'ManagementGroupScope')][string]$ManagementGroupID,
  # Only available with ManagementGroupID to enable recursive search
  [parameter(Mandatory = $false, ParameterSetName = 'ManagementGroupScope')][Switch]$Recurse,

  # Set 2: Subscription Scope
  [parameter(Mandatory = $true, ParameterSetName = 'SubscriptionScope')][string]$Subscription, # Name or ID, resolved via Get-AzureSubscriptions

  # Set 3: Resource Group Scope
  [parameter(Mandatory = $true, ParameterSetName = 'ResourceGroupScope')][string]$ResourceGroup, # Resolved via Get-AzureResourceGroup -Exact

  # Set 4: Resource Scope (By Name)
  [parameter(Mandatory = $true, ParameterSetName = 'ResourceScope')][string]$Resource, # Resolved via Get-AzureResource -Exact

  # Set 5: Full Resource ID Scope (New and Independent)
  [parameter(Mandatory = $true, ParameterSetName = 'FullResourceScope')][string]$FullScope, # Takes the full resource ID, e.g., /subscriptions/{guid}/...

  # API Version which may be changed at some point by Microsoft
  [string]$APIVersion = "2022-04-01",
  [string]$APIVersionEligible = "2020-10-01",
  [string]$APIVersionMgmt = "2021-04-01"
 )
 Try {
  if (-not $AzureToken) { $AzureToken = $global:AzureToken }
  if (-not $UserToken) { $UserToken = $global:Token }
  if ($global:Tokens) {
   if (-not $AzureToken) { $AzureToken = $global:Tokens.AzureToken }
   if (-not $UserToken) { $UserToken = $global:Tokens.UserToken }
  }

  Write-Verbose "Checking Azure Token Validity"
  if (! $(Assert-IsTokenLifetimeValid -Token $AzureToken -ErrorAction Stop) ) { Throw "AzureToken is invalid, provide a valid token" }

  Write-Verbose "Checking User Token Validity"
  if (! $(Assert-IsTokenLifetimeValid -Token $UserToken -ErrorAction Stop) ) { Throw "UserToken is invalid, provide a valid token" }

  # You can check which parameter set was used inside your script
  Write-Verbose "Parameter Set Used: $($PSCmdlet.ParameterSetName)"

 $TenantID = $azuretoken.token_converted.tid
 Write-Verbose "Tenant ID = $TenantID"

 if (! $TenantID) { Throw "Tenant ID not found in token"}

 # Initialize variables to hold all scopes and results
 $AllScopes = @()
 $AllPermanentResults = @()
 $AllEligibleResults = @()
 $SpecificRoles = @()
 $RoleDefinitionsList = @()

 Write-Verbose "Get Subscription List"
 $SubscriptionList = Get-AzureSubscriptions -Token $AzureToken
 $SubscriptionListHash = @{} ; $SubscriptionList | ForEach-Object { $SubscriptionListHash[$_.SubscriptionID] = $_ }

 Write-Verbose "Determining scope(s) based on parameters..."
 switch ($PSCmdlet.ParameterSetName) {
  'ManagementGroupScope' {
   # Add the Management Group itself to the list of scopes
   $AllScopes += "/providers/Microsoft.Management/managementGroups/$ManagementGroupID"

   # If -Recurse is used, get all descendant subscriptions and add them too
   if ($Recurse) {
    Write-Verbose "Recurse switch detected. Getting all descendant subscriptions for MG: $ManagementGroupID"
    try {
     # --- PAGINATION HANDLING LOGIC ---
     $AllDescendants = @()
     # Start with the initial API endpoint
     $DescendantsURL = "https://management.azure.com/providers/Microsoft.Management/managementGroups/$ManagementGroupID/descendants?api-version=$APIVersionMgmt"
     $AllDescendants = Get-AzureGraph -Token $AzureToken -GraphRequest $DescendantsURL

     if ($Verbose) {Write-Host -ForegroundColor Yellow "  Finished fetching. Found a total of $($AllDescendants.Count) descendant resources across all pages."}

     # Filter the complete list of descendants for subscriptions
     $SubscriptionIDs = $AllDescendants | Where-Object { $_.type -eq 'Microsoft.Management/managementGroups/subscriptions' } | Select-Object -ExpandProperty name

     if ($SubscriptionIDs) {
        if ($Verbose) {Write-Host -ForegroundColor Green "  Successfully filtered $($SubscriptionIDs.Count) descendant subscriptions."}
        $SubscriptionIDs | ForEach-Object { $AllScopes += "/subscriptions/$_" }
     } else {
        if ($Verbose) {Write-Host -ForegroundColor Yellow "  No descendant subscriptions found for this Management Group."}
     }

    } catch {
     Write-Error "Failed to get descendants for Management Group '$ManagementGroupID'. Error: $_"
    }
   }
  }
  'SubscriptionScope' {
   $SubscriptionsFound = @(Get-AzureSubscriptions -Subscription $Subscription -Exact -Token $AzureToken)
   if (-not $SubscriptionsFound) { Throw "Subscription $Subscription not found" }
   $SubscriptionsFound | ForEach-Object { $AllScopes += "/subscriptions/$($_.subscriptionId)" }
  }
  'ResourceGroupScope' {
   $RGObject = @(Get-AzureResourceGroup -Name $ResourceGroup -Exact -Token $AzureToken)
   if (-not $RGObject) { Throw "Resource Group $ResourceGroup not found" }
   $RGObject | ForEach-Object { $AllScopes += $_.id }
  }
  'ResourceScope' {
   $ResourceObject = @(Get-AzureResource -Name $Resource -Exact -Token $AzureToken)
   if (-not $ResourceObject) { Throw "Resource $Resource not found" }
   $ResourceObject | ForEach-Object { $AllScopes += $_.id }
  }
  'FullResourceScope' {
   $AllScopes += $FullScope
  }
 }

 Write-Verbose "Ready to query $($AllScopes.Count) scope(s)."

 # 2. Loop through each determined scope and fetch the assignments
 foreach ($scope in $AllScopes) {
  try {
   $FilterParts = @()
   # Add 'atScope()' if requested
   if ($ExactScope) { $FilterParts += "atScope()" }
   # Add 'principalId eq' if requested
   if ($TargetPrincipalId) { $FilterParts += "principalId eq '$TargetPrincipalId'" }
   # Combine filters
   $Filter = ""
   if ($FilterParts.Count -gt 0) {
    $FilterString = $FilterParts -join " and "
    $Filter = "&`$filter=$FilterString"
    Write-Verbose "Applying Filter: $FilterString"
   }

   Write-Verbose "Checking RBAC on Scope $Scope"

   Write-Verbose "Getting Assignements [Permanent] for scope: $scope"
   $PermanentResults = Get-AzureGraph -Token $AzureToken -GraphRequest "https://management.azure.com/$scope/providers/Microsoft.Authorization/roleAssignments?api-version=$APIVersion$Filter" -ErrorAction Stop
   # Expand properties but keep the assignment ID
   $PermanentRequestResultWithGUIDS = $PermanentResults | Select-Object -Property @{Name='assignmentId';Expression={$_.id}},@{Name='assignmentName';Expression={$_.name}} -ExpandProperty properties
   if ($PermanentRequestResultWithGUIDS) { $AllPermanentResults += $PermanentRequestResultWithGUIDS }

   Write-Verbose "Getting Assignements [Eligible] for scope: $scope"
   $EligibleResults = Get-AzureGraph -Token $AzureToken  -GraphRequest "https://management.azure.com/$scope/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=$APIVersionEligible$Filter" -ErrorAction Stop
   # Expand properties but keep the assignment ID
   $EligibleRequestResultWithGUIDS = $EligibleResults | Select-Object -Property @{Name='assignmentId';Expression={$_.id}},@{Name='assignmentName';Expression={$_.name}} -ExpandProperty properties
   if ($EligibleRequestResultWithGUIDS) { $AllEligibleResults += $EligibleRequestResultWithGUIDS }
  } catch {
   Write-Warning "Could not retrieve assignments for scope '$scope'. You may not have sufficient permissions. Error: $_"
  }
 }

 # 3. Process and combine all collected results
 Try {
  Write-Verbose "Processing a total of $($AllPermanentResults.Count) permanent and $($AllEligibleResults.Count) eligible assignments..."
  if ($AllPermanentResults) { $AllPermanentResults | Add-Member -MemberType NoteProperty -Name AssignmentType -Value Permanent -Force }
  if ($AllEligibleResults) { $AllEligibleResults | Add-Member -MemberType NoteProperty -Name AssignmentType -Value Eligible -Force }

  # Remove Duplicates (Usefull when looking at Management Group with Recurse)

  # First, combine all results, including duplicates, into a single array
  $CombinedResults = $AllPermanentResults + $AllEligibleResults

  write-verbose "Removing duplicate role assignments to show a unique effective list. Before duplicate detection $($CombinedResults.Count) assignements found"
  # Group objects by a unique combination of their properties, then select the first object from each group. This effectively creates a unique list.
  $RequestResultWithGUIDS = $CombinedResults | Group-Object scope, principalId, roleDefinitionId, AssignmentType | ForEach-Object { $_.Group | Select-Object -First 1 }

  write-verbose "Processing complete. Found $($RequestResultWithGUIDS.Count) total assignments."
 } Catch {
  Write-Error "An error occurred while processing the final results: $_"
 }

 # Only assignments created by MS-PIM can be activations, check their scopes once each (atScope to avoid listing all child resources)
 Write-Verbose "Checking PIM created assignments for activated eligible roles"
 $PIMObjectID = $null
 try {
  $PIMObjectID = @(Get-AzureGraph -Token $UserToken -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '01fc33a7-78ba-4d2f-a4b7-768e336e890e'&`$select=id" -ErrorAction Stop)[0].id
 } catch {
  Write-Verbose "Could not resolve MS-PIM Service Principal, activated assignments will show as Permanent. Error: $_"
 }
 if ($PIMObjectID) {
  $PIMCreatedAssignments = @($RequestResultWithGUIDS | Where-Object { $_.AssignmentType -eq 'Permanent' -and $_.createdBy -eq $PIMObjectID })
  $ActivatedKeys = @{}
  $PIMScopes = @($PIMCreatedAssignments.scope | Select-Object -Unique)
  Write-Verbose "Found $($PIMCreatedAssignments.Count) PIM created assignments on $($PIMScopes.Count) unique scope(s)"
  foreach ($PIMScope in $PIMScopes) {
   $PIMFilterParts = @("atScope()")
   if ($TargetPrincipalId) { $PIMFilterParts += "principalId eq '$TargetPrincipalId'" }
   try {
    $ActiveInstances = Get-AzureGraph -Token $AzureToken -GraphRequest "https://management.azure.com$($PIMScope)/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=$APIVersionEligible&`$filter=$($PIMFilterParts -join ' and ')" -ErrorAction Stop
    @($ActiveInstances.properties) | Where-Object { $_.assignmentType -eq 'Activated' } | ForEach-Object {
     if ($_.originRoleAssignmentId) { $ActivatedKeys[$_.originRoleAssignmentId] = $true }
     $ActivatedKeys["$($_.scope)|$($_.principalId)|$($_.roleDefinitionId.split('/')[-1])"] = $true
    }
   } catch {
    Write-Verbose "Could not retrieve active schedule instances for scope '$PIMScope'. Error: $_"
   }
  }
  $PIMCreatedAssignments | ForEach-Object {
   if ($ActivatedKeys[$_.assignmentId] -or $ActivatedKeys["$($_.scope)|$($_.principalId)|$($_.roleDefinitionId.split('/')[-1])"]) { $_.AssignmentType = 'Activated' }
  }
 }

 # Add Role GUID
 Write-Verbose "Add Role Definition ID to Object"
 $RequestResultWithGUIDSAndRoleIDs = $RequestResultWithGUIDS | Select-Object *,@{name="roleDefinitionGUID";expression={$_.roleDefinitionId.split('/')[-1]}}

 Write-Verbose "Getting Role Definition Information"
 # Get All Tenant Level Role Definitions
 $RoleDefinitions = Get-AzureGraph -Token $AzureToken -GraphRequest "https://management.azure.com/providers/Microsoft.Authorization/roleDefinitions/?api-version=$APIVersion"
 $RolesConvertedTableHash = $RoleDefinitions | Group-Object -Property Name -AsHashTable

 Write-Verbose "Create dedicated Definition Table"
 $RoleDefinitionsListWithDuplicates = $RequestResultWithGUIDSAndRoleIDs | ForEach-Object {
    $RoleGuid = $_.roleDefinitionGUID
    $RoleInformation = $RolesConvertedTableHash[$RoleGuid].Properties
    if ($RoleInformation) {
     $RoleInformation | Select-Object @{name="id";expression={$RoleGuid}},roleName,type
    } else {
     # Adds Table on Role if role is not defined on Tenant Level
     $SpecificRoles += $_
    }
   }
 Write-Verbose "Adding to custom definition table Roles not defined on tenant level"
 $SpecificRoles | Select-Object -Unique roleDefinitionId,roleDefinitionGUID | ForEach-Object {
  Write-Verbose  "Role not defined on Tenant Level ($($_.roleDefinitionGUID)), will search for dedicated role information on current location level $($_.roleDefinitionId)"
  $RoleGuid = $_.roleDefinitionGUID
  $CurrentSpecificRole = (Get-AzureGraph -Token $AzureToken -GraphRequest "https://management.azure.com/$($_.roleDefinitionId)/?api-version=$APIVersion").Properties | Select-Object @{name="id";expression={$RoleGuid}},roleName,type
  $RoleDefinitionsListWithDuplicates += $CurrentSpecificRole
 }

 Write-Verbose "Removing duplicate Definitions"
 $RoleDefinitionsList =  $RoleDefinitionsListWithDuplicates | Sort-Object -Unique *
 $RoleDefinitionsListHash = $RoleDefinitionsList | Group-Object -Property ID -AsHashTable

 # Get the complete list of unique principal IDs
 Write-Verbose "Getting unique principals"
 $PrincipalListGlobal = @()
 $PrincipalListGlobal += $RequestResultWithGUIDSAndRoleIDs.principalId
 $PrincipalListGlobal += $RequestResultWithGUIDSAndRoleIDs.createdBy
 $PrincipalListGlobal += $RequestResultWithGUIDSAndRoleIDs.updatedBy
 # Force array so a single principal is not indexed as a string of characters
 $PrincipalList = @($PrincipalListGlobal | Where-Object { $_ } | Select-Object -Unique)

 # Initialize an empty array to store the results from all batches
 $PrincipalConvertedTable = @()
 $BatchSize = 999 # Set batch size just under the 1000 limit to be safe

 Write-Verbose "Found $($PrincipalList.Count) unique principals. Fetching details in batches of $BatchSize..."

 # Loop through the list in batches
 for ($i = 0; $i -lt $PrincipalList.Count; $i += $BatchSize) {
  # Get the current chunk of IDs

  $CurrentBatch = $PrincipalList[$i..($i + $BatchSize - 1)]

  Write-Verbose "  Processing batch $(($i/$BatchSize)+1)..."
  # Call your function with the current batch
  $BatchResult = Get-AzureADObjectInfo -ObjectIDList $CurrentBatch -Token $UserToken

  # Add the results from this batch to our master list
  if ($BatchResult) { $PrincipalConvertedTable += $BatchResult }
 }
 # Create the final hash table from the complete list of results
 $PrincipalConvertedTableHash = $PrincipalConvertedTable | Group-Object -Property ID -AsHashTable
  Write-Verbose "Successfully retrieved details for all principals (Found $($PrincipalConvertedTable.Count) entries)"

  Write-Verbose "Removing duplicates after role definition validation"
  $RequestResultWithGUIDSAndRoleIDsWithoutDuplicates = $RequestResultWithGUIDSAndRoleIDs | Select-Object -ExcludeProperty roleDefinitionId,roleEligibilityScheduleId | Sort-Object -Unique *

  Write-Verbose "Merging Data (Using Safe Property Discovery to avoid loss of properties)"

  # Get all existing properties
  $ExistingProperties = $RequestResultWithGUIDSAndRoleIDsWithoutDuplicates | ForEach-Object { $_.PSObject.Properties.Name } | Select-Object -Unique | Where-Object { $_ -ne $null }

  # Remove uneeded properties
  $PropertiesToKeep = $ExistingProperties | Where-Object { $_ -notin "CreatedOn", "roleDefinitionId", "roleEligibilityScheduleId" }

  # 3. Define Calculated Properties
  $CalculatedProperties = @(
   @{name="principalName";expression={$PrincipalConvertedTableHash[$_.principalId].DisplayName}},
   @{name="roleDefinitionName";expression={$RoleDefinitionsListHash[$_.roleDefinitionGUID].roleName}},
   @{name="roleDefinitionType";expression={$RoleDefinitionsListHash[$_.roleDefinitionGUID].type}},
   @{Name="SubscriptionID";Expression={ if ($_.scope -match "subscriptions/([^/]+)") {$matches[1]} }},
   @{Name="ManagementGroup";Expression={ if ($_.scope -match "managementGroups/([^/]+)") {if ($matches[1] -eq $TenantID) {"Tenant"} else {$matches[1]}} }},
   @{Name="ResourceGroupName";Expression={ if ($_.scope -match "resourceGroups/([^/]+)") {$matches[1]} }},
   @{name="createdOnDateTime";expression={$_.createdOn}},
   @{name="createdByName";expression={$PrincipalConvertedTableHash[$_.createdBy].DisplayName}},
   @{name="updatedByName";expression={$PrincipalConvertedTableHash[$_.updatedBy].DisplayName}}
  )

  $RequestResult = $RequestResultWithGUIDSAndRoleIDsWithoutDuplicates |
   Select-Object -Property ($PropertiesToKeep + $CalculatedProperties) |
   Select-Object *,
   @{Name="SubscriptionName";Expression={ if ($_.SubscriptionID) {$SubscriptionListHash[$_.SubscriptionID].Name}}},
   @{Name="ResourceName";Expression={
    $Scope_Split = $_.scope.split("/")[-1]
    if ($Scope_Split -eq $_.SubscriptionID ) {
     "Subscription"
    } elseif ($Scope_Split -eq $TenantID) {
     "Tenant"
    } elseif ($Scope_Split -eq $_.resourceGroup) {
     "ResourceGroup"
    } else {
     $Scope_Split
    }
   }},
   @{Name="ResourceType";Expression={ $_.scope.split("/")[-2] }}

  if ($HideManagementGroup) { $RequestResult = $RequestResult | Where-Object { $_.ResourceType -notin "managementGroups" } }
  if ($HideSubscription) { $RequestResult = $RequestResult | Where-Object { $_.ResourceType -notin "subscriptions","managementGroups" } }

  if ($HideDefender) { $RequestResult = $RequestResult | Where-Object {
   $_.principalName -notlike "ASC provisioning default*" -and
   $_.principalName -notlike "Defender for *" -and
   $_.principalName -notlike "*/securityOperators/Defender*" -and
   $_.principalName -notlike "Microsoft Defender for*" -and
   $_.principalName -notlike "Microsoft Defender for*" -and
   $_.principalName -ne "SqlVmAndArcSqlServersProtection" -and
   $_.principalName -ne "storageDataScanner"
  }}

  if ($Readable) {
   $RequestResult | Sort-Object Scope,principalName,ResourceType | Select-Object AssignmentType,principalType,principalName,roleDefinitionName,roleDefinitionType,ManagementGroup,SubscriptionName,ResourceGroupName,ResourceName,ResourceType,scope,assignmentId
  } else {
   $RequestResult
  }
 } Catch {
  Write-Error $_
 }
}
Function Add-AzureRBACRights {
 <#
 .SYNOPSIS
  Assigns an Azure RBAC role at a specified scope.

 .DESCRIPTION
  Creates an active role assignment by default, or an eligible assignment with -Eligible.
  Assignments default to a duration of P365D (365 days). Azure role management policies
  may require a shorter duration, a justification, or other restrictions. Provide
  -Description as the justification for scheduled assignments when required.

  Exactly one scope parameter is required. Scheduled assignments use an Azure role
  assignment or eligibility schedule request. An active -Permanent assignment without
  -StartDateTime uses a regular role assignment instead.

 .PARAMETER Id
  Principal object ID. A display name can also be resolved for Group, ForeignGroup,
  or ServicePrincipal; users must be specified by object ID.
 .PARAMETER ID_Type
  Principal type: Group, ServicePrincipal, User, or ForeignGroup.
 .PARAMETER Role
  Role name, such as Contributor, or a full subscription-scoped role definition ID.
 .PARAMETER ManagementGroupID
  Management group ID to use as the assignment scope.
 .PARAMETER Subscription
  Subscription to resolve and use as the assignment scope.
 .PARAMETER ResourceGroup
  Resource group name to resolve and use as the assignment scope.
 .PARAMETER Resource
  Resource name to resolve and use as the assignment scope.
 .PARAMETER Container
  Blob container name within the storage account specified by -Resource.
 .PARAMETER FullScope
  Full Azure resource scope path. Alias: Scope.
 .PARAMETER Description
  Description for a regular assignment, or justification for a scheduled assignment.
  Supply this when the applicable role policy requires justification.
 .PARAMETER Condition
  Azure attribute-based access control (ABAC) condition for the assignment.
 .PARAMETER ConditionVersion
  Version of the ABAC condition. Defaults to 2.0.
 .PARAMETER AzureToken
  Azure Resource Manager token. Defaults to $global:AzureToken, then
  $global:Tokens.AzureToken.
 .PARAMETER UserToken
  Microsoft Graph token. Defaults to $global:Token, then $global:Tokens.UserToken.
 .PARAMETER APIVersion
  Azure API version for role definition lookup and regular assignments. Defaults to 2022-04-01.
 .PARAMETER Eligible
  Create an eligible assignment rather than an active assignment.
 .PARAMETER StartDateTime
  Start date and time for a scheduled assignment. Defaults to the current UTC time.
 .PARAMETER EndDateTime
  End date and time for a scheduled assignment. It must be in the future and after the
  start time. Cannot be combined with -Duration or -Permanent.
 .PARAMETER Duration
  ISO 8601 duration for a scheduled assignment. Defaults to P365D (365 days).
  Examples: PT8H (8 hours), P1D (1 day), P30D (30 days). P denotes the period,
  and T introduces time units. The requested duration must comply with the applicable
  role policy. Cannot be combined with -EndDateTime or -Permanent.
 .PARAMETER Permanent
  Request an assignment without expiration, subject to the applicable role policy.
  Cannot be combined with -EndDateTime or -Duration.
 .PARAMETER PIMAPIVersion
  Azure API version for scheduled assignment requests. Defaults to 2020-10-01.

 .EXAMPLE
  Add-AzureRBACRights -ResourceGroup 'rg-example' -Id 'Example-Admins' -ID_Type Group -Role Contributor -Duration 'PT8H' -Description 'Temporary administrative access'

  Requests an active eight-hour assignment with a justification. The duration and
  justification must meet the role policy for the scope.
 .EXAMPLE
  Add-AzureRBACRights -FullScope '/subscriptions/00000000-0000-0000-0000-000000000001' -Id '00000000-0000-0000-0000-000000000002' -ID_Type User -Role Reader -Eligible -Duration 'P30D' -Description 'Eligible access for support'

  Requests an eligible 30-day assignment for a user, subject to the role policy.
 #>
  [CmdletBinding(DefaultParameterSetName = 'FullResourceScope')]
  Param (
  [parameter(Mandatory = $true)][String]$Id, # Changed to String to handle input flexibility
  [parameter(Mandatory = $true)][ValidateSet("Group","ServicePrincipal","User","ForeignGroup")]$ID_Type,
  [Parameter(Mandatory=$true)]$Role, # Can be Name or ID
  [Parameter(Mandatory=$true, ParameterSetName='ManagementGroupScope')][String]$ManagementGroupID,
  [Parameter(Mandatory=$true, ParameterSetName='SubscriptionScope')][String]$Subscription,
  [Parameter(Mandatory=$true, ParameterSetName='ResourceGroupScope')][String]$ResourceGroup,
  [Parameter(Mandatory=$true, ParameterSetName='ResourceScope')][String]$Resource,
  [Parameter(Mandatory=$false, ParameterSetName='ResourceScope')][String]$Container, # Blob container inside the Storage Account set in -Resource
  [Parameter(Mandatory=$true, ParameterSetName='FullResourceScope')][Alias('Scope')][String]$FullScope,
  [Parameter(Mandatory=$false)][String]$Description, # Optional description like in Azure Portal
  [Parameter(Mandatory=$false)]$Condition, # New Parameter for ABAC Logic
  [Parameter(Mandatory=$false)]$ConditionVersion = "2.0", # Default version for Conditions
  [parameter(Mandatory = $false)]$AzureToken,# Management.Azure.com token => Can be the same app, but it's a different Endpoint
  [parameter(Mandatory = $false)]$UserToken, # Graph Token
  $APIVersion = "2022-04-01",
  [switch]$Eligible, # Create a PIM Eligible assignment instead of an Active one
  [Parameter(Mandatory=$false)][DateTimeOffset]$StartDateTime, # Optional start date, defaults to now
  [Parameter(Mandatory=$false)][DateTimeOffset]$EndDateTime, # Optional end date, instead of duration
  [Parameter(Mandatory=$false)][ValidateNotNullOrEmpty()][String]$Duration = "P365D", # ISO 8601 duration (ex: P365D / PT8H)
  [switch]$Permanent, # No expiration; subject to the role policy
  $PIMAPIVersion = "2020-10-01"
  )

 Try {
    if ($Permanent -and ($PSBoundParameters.ContainsKey('EndDateTime') -or $PSBoundParameters.ContainsKey('Duration'))) { Throw "-Permanent cannot be combined with -EndDateTime or -Duration." }
    if ($PSBoundParameters.ContainsKey('EndDateTime') -and $PSBoundParameters.ContainsKey('Duration')) { Throw "Use either -EndDateTime or -Duration, not both." }
    if ($PSBoundParameters.ContainsKey('StartDateTime')) { $StartDate = $StartDateTime.UtcDateTime } else { $StartDate = [DateTime]::UtcNow }
    if ($PSBoundParameters.ContainsKey('EndDateTime')) {
     if ($EndDateTime -le [DateTimeOffset]::UtcNow) { Throw "-EndDateTime must be in the future." }
     if ($EndDateTime.UtcDateTime -le $StartDate) { Throw "-EndDateTime must be later than -StartDateTime." }
    }

    if (-not $AzureToken) {
   $AzureToken = $global:AzureToken
    }
    if (-not $UserToken) {
   $UserToken = $global:Token
    }
  if ($global:Tokens) {
   if (-not $AzureToken) { $AzureToken = $global:Tokens.AzureToken }
   if (-not $UserToken) { $UserToken = $global:Tokens.UserToken }
    }

    Write-Verbose "Checking Azure Token Validity"
    if (! $(Assert-IsTokenLifetimeValid -Token $AzureToken -ErrorAction Stop) ) { Throw "AzureToken is invalid, provide a valid token" }

    Write-Verbose "Checking User Token Validity"
    if (! $(Assert-IsTokenLifetimeValid -Token $UserToken -ErrorAction Stop) ) { Throw "UserToken is invalid, provide a valid token" }

  if (-not (Assert-IsGUID $Id)) {
   switch ($ID_Type) {
    'ServicePrincipal' {
      $ResolvedPrincipal = @(Get-AzureServicePrincipal -Application $Id -Token $UserToken -ErrorAction Stop)
    }
     'Group' { $ResolvedPrincipal = @(Get-AzureADGroup -Group $Id -Token $UserToken -ErrorAction Stop) }
     'ForeignGroup' { $ResolvedPrincipal = @(Get-AzureADGroup -Group $Id -Token $UserToken -ErrorAction Stop) }
    default { Throw "A display name can only be resolved for ServicePrincipal, Group, or ForeignGroup. Provide a GUID for ID_Type '$ID_Type'." }
   }

   if ($ResolvedPrincipal.Count -eq 0) { Throw "No $ID_Type found for '$Id'." }
   if ($ResolvedPrincipal.Count -gt 1) { Throw "Multiple $ID_Type objects found for '$Id'. Use the object ID instead." }
   if (-not $ResolvedPrincipal[0].Id) { Throw "The resolved $ID_Type '$Id' does not contain an object ID." }
   $Id = $ResolvedPrincipal[0].Id
  }

  switch ($PSCmdlet.ParameterSetName) {
   'ManagementGroupScope' {
    $FullScope = "/providers/Microsoft.Management/managementGroups/$ManagementGroupID"
   }
   'SubscriptionScope' {
    $SubscriptionObject = @(Get-AzureSubscriptions -Subscription $Subscription -Exact -Token $AzureToken)
    if (-not $SubscriptionObject) { Throw "Subscription $Subscription not found" }
    $FullScope = "/subscriptions/$($SubscriptionObject[0].SubscriptionID)"
   }
   'ResourceGroupScope' {
    $ResourceGroupObject = @(Get-AzureResourceGroup -Name $ResourceGroup -Exact -Token $AzureToken)
    if (-not $ResourceGroupObject) { Throw "Resource Group $ResourceGroup not found" }
    $FullScope = $ResourceGroupObject[0].id
   }
   'ResourceScope' {
    $ResourceObject = @(Get-AzureResource -Name $Resource -Exact -Token $AzureToken)
    if (-not $ResourceObject) { Throw "Resource $Resource not found" }
    $FullScope = $ResourceObject[0].id
    if ($Container) {
     if ($ResourceObject[0].type -ne 'microsoft.storage/storageaccounts') { Throw "Resource $Resource is not a Storage Account (type : $($ResourceObject[0].type)), -Container cannot be used" }
     $FullScope = "$FullScope/blobServices/default/containers/$Container"
    }
   }
  }

  Write-Verbose "Getting Role Definition"
  # Resolve Role Definition ID
  # The API requires: /subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/{guid}

  # Initialize Variable
  $roleDefId = $null

  Write-Verbose "Using Scope $FullScope"

  # Check if input is already a fully qualified ID
  if ($Role -match "^/subscriptions/") {
   Write-Verbose "Role Definition ID provided no need to search"
   $roleDefId = $Role
  } else {
   # It's a name (e.g., "Contributor"). We must search for it. Search at the scope provided.
   Write-Verbose "Role Definition Name provided, will search for ID"
  $roleSearchUrl = "https://management.azure.com$($FullScope)/providers/Microsoft.Authorization/roleDefinitions?`$filter=roleName eq '$Role'&api-version=$APIVersion"
  $roleResult = Get-AzureGraph -Token $AzureToken -GraphRequest $roleSearchUrl
  if ($roleResult.Count -eq 0) { Throw "Role '$Role' not found at scope '$FullScope'." }
  if ($roleResult.Count -gt 1) { Throw "Role '$Role' was found multiple times at scope '$FullScope'." }
   $roleDefId = $roleResult.id
  }

  # Generate a unique GUID for the new assignment
  $assignmentName = [Guid]::NewGuid().Guid

# Build Properties Hash Table
  $properties = @{
   roleDefinitionId = $roleDefId
   principalId = $Id
   principalType = $ID_Type
  }

  # Insert Condition if present
  if ($Condition) {
   Write-Verbose "Adding ABAC Condition to request"
   $properties["condition"] = $Condition
   $properties["conditionVersion"] = $ConditionVersion
  }

  if ($Description) {
   Write-Verbose "Adding description to role assignment request"
   $properties["description"] = $Description
  }

  if ($Eligible -or -not $Permanent -or $PSBoundParameters.ContainsKey('StartDateTime')) {
   $properties["requestType"] = "AdminAssign"
   $properties.Remove("principalType")
   if ($Description) { $properties["justification"] = $Description ; $properties.Remove("description") }

   if ($Permanent) {
    $expiration = @{ type = "NoExpiration" }
   } elseif ($PSBoundParameters.ContainsKey('EndDateTime')) {
    $expiration = @{ type = "AfterDateTime" ; endDateTime = $EndDateTime.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ") }
   } else {
    $expiration = @{ type = "AfterDuration" ; duration = $Duration }
   }

   $properties["scheduleInfo"] = @{
    startDateTime = $StartDate.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ")
    expiration = $expiration
   }

   $body = @{ properties = $properties } | ConvertTo-Json -Depth 5

   if ($Eligible) {
    Write-Host -ForegroundColor Cyan -Object "Assigning ELIGIBLE role $Role for $Id [$ID_Type] on Scope $FullScope"
    $putUrl = "https://management.azure.com$($FullScope)/providers/Microsoft.Authorization/roleEligibilityScheduleRequests/$($assignmentName)?api-version=$PIMAPIVersion"
   } else {
    Write-Host -ForegroundColor Cyan -Object "Assigning ACTIVE role $Role for $Id [$ID_Type] on Scope $FullScope"
    $putUrl = "https://management.azure.com$($FullScope)/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/$($assignmentName)?api-version=$PIMAPIVersion"
   }
  } else {
   $body = @{ properties = $properties } | ConvertTo-Json -Depth 5

  Write-Host -ForegroundColor Cyan -Object "Assigning role $Role for $Id [$ID_Type] on Scope $FullScope"
  $putUrl = "https://management.azure.com$($FullScope)/providers/Microsoft.Authorization/roleAssignments/$($assignmentName)?api-version=$APIVersion"
  }

  # Run Graph Method
  $response = Get-AzureGraph -Token $AzureToken -GraphRequest $putUrl -ErrorAction Stop -Method PUT -Body $body
  Write-Host -ForegroundColor Green "Success: Role assigned."
  if ($Verbose) { return $response }

  } Catch {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
Function Remove-AzureRBACRights { # Remove rights to a resource using UserName or Object ID (for types other than users) - Requires Exact Scope
 Param (
  [parameter(Mandatory = $true, ParameterSetName="UserRoleScope")][GUID]$Id, # Principal ID (User, Group, or Service Principal Object ID)
  [parameter(Mandatory = $true, ParameterSetName="UserRoleScope")]$Role, # Role name or ID
  [parameter(Mandatory = $true, ParameterSetName="UserRoleScope")]$Scope,
  [parameter(Mandatory = $true, ParameterSetName="ID")]$AssignmentID, # Full assignment ID or just the GUID
  [Switch]$Eligible, # Target a PIM Eligible assignment instead of an Active one
  [Switch]$ShowProgress,
  $Token, # Must be Azure Management Token
  $APIVersion = "2022-04-01",
  $PIMAPIVersion = "2020-10-01"
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Eligible assignments are read-only projections, they can only be removed by sending an AdminRemove request
  $RemoveEligibility = {
   Param($EligibleScope,$PrincipalId,$RoleDefinitionId)
   $RequestBody = @{ properties = @{
     principalId = $PrincipalId
     roleDefinitionId = $RoleDefinitionId
     requestType = "AdminRemove"
   }} | ConvertTo-Json -Depth 5
   $RequestUrl = "https://management.azure.com$($EligibleScope)/providers/Microsoft.Authorization/roleEligibilityScheduleRequests/$([Guid]::NewGuid().Guid)?api-version=$PIMAPIVersion"
   Get-AzureGraph -Token $authDetails.Token -GraphRequest $RequestUrl -Method PUT -Body $RequestBody -ErrorAction Stop | Out-Null
   Write-Host -ForegroundColor Green "Successfully removed eligible assignment for principal $PrincipalId on scope $EligibleScope"
  }

  if ($AssignmentID) {
   # Direct deletion using Assignment ID
   if ($ShowProgress) { Progress -Message "Removing permission" -Value $AssignmentID }

   if ($AssignmentID -notmatch "^/") {
    # AssignmentID is just a GUID, need scope to construct full path
    Throw "When using AssignmentID as GUID only, please provide the full assignment ID path (e.g., /subscriptions/.../providers/Microsoft.Authorization/roleAssignments/{guid})"
   }

   if ($AssignmentID -match "/roleEligibilitySchedule") {
    Write-Verbose "Eligible assignment detected, retrieving details before sending removal request"
    $EligibleItem = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://management.azure.com$($AssignmentID)?api-version=$PIMAPIVersion" -ErrorAction Stop
    & $RemoveEligibility $EligibleItem.properties.scope $EligibleItem.properties.principalId $EligibleItem.properties.roleDefinitionId
   } else {
    $DeleteUrl = "https://management.azure.com$($AssignmentID)?api-version=$APIVersion"
    Write-Verbose "Deleting role assignment: $AssignmentID"
    Get-AzureGraph -Token $authDetails.Token -GraphRequest $DeleteUrl -Method DELETE -ErrorAction Stop
    Write-Host -ForegroundColor Green "Successfully removed role assignment: $AssignmentID"
   }

  } else {
   # Find the assignment based on Id, Role, and Scope, then delete it
   if ($ShowProgress) { Progress -Message "Finding role assignment" -Value "$Id on $Scope" }

   Write-Verbose "Searching for role assignment with PrincipalId: $Id, Role: $Role, Scope: $Scope"

   # Resolve Role Definition ID if role name is provided
   $roleDefId = $null
   if ($Role -match "^/subscriptions/") {
    $roleDefId = $Role
   } else {
    # Search for role by name
    $roleSearchUrl = "https://management.azure.com$($Scope)/providers/Microsoft.Authorization/roleDefinitions?`$filter=roleName eq '$Role'&api-version=$APIVersion"
    $roleResult = Get-AzureGraph -Token $authDetails.Token -GraphRequest $roleSearchUrl -ErrorAction Stop
    if ($roleResult.Count -eq 0) { Throw "Role '$Role' not found at scope '$Scope'." }
    if ($roleResult.Count -gt 1) { Throw "Role '$Role' was found multiple times at scope '$Scope'." }
    $roleDefId = $roleResult[0].id
   }

   # Find the assignment
   $Filter = "principalId eq '$Id'"
   if ($Eligible) {
    $ListUrl = "https://management.azure.com$($Scope)/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?`$filter=$Filter&api-version=$PIMAPIVersion"
   } else {
    $ListUrl = "https://management.azure.com$($Scope)/providers/Microsoft.Authorization/roleAssignments?`$filter=$Filter&api-version=$APIVersion"
   }
   $assignments = Get-AzureGraph -Token $authDetails.Token -GraphRequest $ListUrl -ErrorAction Stop

   # Filter by role definition
   $matchingAssignment = $assignments | Where-Object { $_.properties.roleDefinitionId -eq $roleDefId }

   if (-not $matchingAssignment) {
    Throw "No role assignment found for Principal '$Id' with Role '$Role' at Scope '$Scope'"
   }

   if ($matchingAssignment.Count -gt 1) {
    Write-Warning "Multiple matching assignments found. Deleting all of them."
   }

   # Delete each matching assignment
   $matchingAssignment | ForEach-Object {
    if ($Eligible) {
     Write-Verbose "Removing eligible assignment: $($_.id)"
     & $RemoveEligibility $_.properties.scope $_.properties.principalId $_.properties.roleDefinitionId
    } else {
     $DeleteUrl = "https://management.azure.com$($_.id)?api-version=$APIVersion"
     Write-Verbose "Deleting role assignment: $($_.id)"
     Get-AzureGraph -Token $authDetails.Token -GraphRequest $DeleteUrl -Method DELETE -ErrorAction Stop
     Write-Host -ForegroundColor Green "Successfully removed role assignment: $($_.properties.roleDefinitionId) for principal $Id"
    }
   }
  }

  if ($ShowProgress) { ProgressClear }

 } Catch {
  if ($ShowProgress) { ProgressClear }
  if ($_.ErrorDetails.Message) {
   $ErrorDetails = $_.ErrorDetails.Message | ConvertFrom-Json
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $($ErrorDetails.error.message)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}

#endregion SECTION : Azure Rights Management (RBAC)
#region SECTION : App Registration, Service Principal creation

Function New-AzureAppRegistration { # Create a single App Registration completely blank (No rights) - Can associate/create a SP for RBAC rights
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $true)]
  [string]$AppRegistrationName,
  [switch]$CreateAssociatedServicePrincipal,
  $Token
 )
 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
 $AppID = $null

 # 1. CHECK FOR/CREATE APP REGISTRATION
 try {
  Write-Verbose "Checking for existing App Registration with name '$AppRegistrationName'"
  $existingApp = get-azuregraph -Token $authDetails.Token -GraphRequest "/applications?`$filter=displayName eq '$AppRegistrationName'" -ErrorAction SilentlyContinue

  if ($existingApp.Count -gt 0) {
   $AppID = $existingApp.appId
   Write-Host -ForegroundColor Cyan "App Registration with name `"$AppRegistrationName`" already exists with ID: $AppID"
  } else {
   Write-Host -ForegroundColor DarkMagenta -Object "No existing App Registration found with name '$AppRegistrationName'. Creating a new one."
   # Create a new, clean App Registration
   $appBody = @{
    displayName          = $AppRegistrationName
    signInAudience       = "AzureADMyOrg"
    requiredResourceAccess = @() # Ensures no default permissions are added
   } | ConvertTo-Json

   $newApp = Get-AzureGraph -Token $authDetails.Token -GraphRequest "/applications" -ErrorAction Stop -Method POST -Body $appBody
   $AppID = $newApp.appId
   Write-Host -ForegroundColor Green -Object "Created clean App Registration `"$AppRegistrationName`" with ID: $AppID"
  }
 }
 catch {
  Write-Error "Error during Graph API App Registration operation for '$AppRegistrationName': $_"
  return
 }

 # 2. CREATE ASSOCIATED SERVICE PRINCIPAL (IF REQUESTED)
 if ($AppID -and $CreateAssociatedServicePrincipal) {
  write-verbose "CreateAssociatedServicePrincipal switch detected. Checking for or creating associated Service Principal for App ID: $AppID"
  try {
   # Check if the SP already exists to avoid errors
   $existingSp = Get-AzureGraph -Token $authDetails.Token -GraphRequest "/servicePrincipals?`$filter=appId eq '$AppID'" -ErrorAction SilentlyContinue

   if ($existingSp.Count -gt 0) {
    Write-Host -ForegroundColor Cyan -Object "Associated Service Principal already exists with Object ID: $($existingSp.id)"
   } else {
    Write-Host -ForegroundColor DarkMagenta -Object "Creating associated Service Principal for `"$AppRegistrationName`" with App ID: $AppID"

    # Retry logic for Service Principal creation - handles Azure AD replication delays
    $maxRetries = 6
    $retryCount = 0
    $newSp = $null
    $lastError = $null

    while ($retryCount -lt $maxRetries -and -not $newSp) {
     try {
      $spBody = @{
       appId = $AppID
       appRoleAssignmentRequired = $true
      } | ConvertTo-Json

      $newSp = Get-AzureGraph -Token $authDetails.Token -GraphRequest "/servicePrincipals" -ErrorAction Stop -Method POST -Body $spBody
      Write-Host -ForegroundColor Green "Created associated Service Principal with Object ID: $($newSp.id) and Assignment Required set to True (Attempt: $($retryCount + 1))"

      if (-not $newSp.id) {
       Throw "Failed to create Service Principal for App ID: $AppID. No Object ID returned."
      }

      # Added verification step to confirm SP creation due to potential Azure AD replication delays
      $verificationAttempts = 0
      $maxVerificationAttempts = 20
      $newlyCreatedSP = $null

      while ($verificationAttempts -lt $maxVerificationAttempts -and -not $newlyCreatedSP) {
       Write-Host -ForegroundColor Cyan -Object "Verifying creation of Service Principal for App ID: $AppID (Attempt $($verificationAttempts + 1)/$maxVerificationAttempts)"
       $verificationResult = Get-AzureGraph -Token $authDetails.Token -GraphRequest "/servicePrincipals?`$filter=appId eq '$AppID'" -ErrorAction SilentlyContinue

       # Check if we got a valid result with an id
       if ($verificationResult -and $verificationResult.id) {
        $newlyCreatedSP = $verificationResult
        Write-Host -ForegroundColor Green "Service Principal verified successfully with Object ID: $($newlyCreatedSP.id)"
        break
       }

       $verificationAttempts++
       if ($verificationAttempts -lt $maxVerificationAttempts) {
        Start-Sleep -Seconds 2 # Short delay before next verification attempt
       } else {
        Write-Warning "Service Principal verification timeout. Max attempts ($maxVerificationAttempts) reached. SP may still be replicating."
       }
      }
     } catch {
      $lastError = $_
      $retryCount++

      if ($retryCount -lt $maxRetries) {
       $backoffSeconds = [Math]::Min([Math]::Pow(2, $retryCount - 1), 32) # Exponential backoff: 1, 2, 4, 8, 16, 32 seconds
       Write-Verbose "SP creation failed (Attempt $retryCount/$maxRetries): $($lastError.Exception.Message). Retrying in $backoffSeconds seconds..."
       Start-Sleep -Seconds $backoffSeconds
      }
      else {
       throw $lastError
      }
     }
    }
   }
  }
  catch {
   Write-Error "Error creating Associated Service Principal for '$AppRegistrationName': $_"
  }
 }
 # In both cases return AppID
 return $AppID
}
Function New-AzureServicePrincipal { # Created a new Service Principal that can be used for SAML & Provisionning
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $true)]
  [string]$Name,
  $ApplicationTemplateID = "8adf8e6e-67b2-4cf2-a259-e3dc5476c621",
  $Token
 )
 try {
 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
 Write-Verbose "Checking for existing App with name $Name"
 $existingApp = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/ServicePrincipals?`$filter=displayName eq '$Name'"
 if ($existingApp.Count -gt 0) {
  $AppID = $existingApp.appId
  Throw "App Registration with name '$Name' already exists with ID: $AppID"
 }

 Write-Verbose "Creating App"
 $Body = (@{
  "displayName" = "$Name"
 }) | ConvertTo-JSON

 $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/applicationTemplates/$ApplicationTemplateID/instantiate" -Method POST -Body $Body
 Write-Host -ForegroundColor Green -Object "Created App $Name with AppID $($Result.application.appid), App ObjectID $($Result.application.id)"
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureServicePrincipal { # Add Service Principal to Tenant using an existing App Registration (AppID) - Used to create First Party Service Principals
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $true)]
  [string]$AppID,
  $Token
 )
 try {
 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
 Write-Verbose "Checking for existing App with ApplicationID $AppID"
 $existingApp = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/ServicePrincipals?`$filter=appId eq '$AppID'"
 if ($existingApp.Count -gt 0) {
  $AppID = $existingApp.appId
  Throw "App Registration with ApplicationID '$AppID' already exists with ID: $AppID"
 }

 Write-Verbose "Creating App"
 $Body = (@{
  "appId" = "$AppID"
 }) | ConvertTo-JSON

 $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals" -Method POST -Body $Body
 Write-Host -ForegroundColor Green -Object "Created Service Principal for AppID $AppID with ObjectID $($Result.id)"
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureAppRegistration { # Find App Registration Info using REST | Usefull to Find 'App Roles' : (Get-AzureAppRegistration -AppID $AppID).appRoles | select id,value
 [CmdletBinding()]
 Param (
  [parameter(Mandatory=$true,ParameterSetName="Application")][String]$Application,
  [parameter(Mandatory=$true,ParameterSetName="AppID")][String]$AppID,
  [parameter(Mandatory=$true,ParameterSetName="ID")][String]$ID,
  [parameter(Mandatory=$true,ParameterSetName="NAME")][String]$DisplayName,
  [switch]$PriorityObjectID,
  $Token,
  [Switch]$HideGUID,
  $ValuesToShow = "createdDateTime,displayName,appId,id,description,notes,tags,signInAudience,appRoles,defaultRedirectUri,identifierUris,optionalClaims,publisherDomain,implicitGrantSettings,spa,web,publicClient,isFallbackPublicClient"
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $SearchByFilter = {
   param (
    [string]$CurrentFilter,
    [string]$CurrentValue
   )

   $GraphURI = "https://graph.microsoft.com/v1.0/applications?`$count=true&`$select=$ValuesToShow&`$filter=$CurrentFilter eq '$CurrentValue'"
   $QueryResult = Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphURI

   if ($QueryResult -and (@($QueryResult).Count -gt 1)) {
    throw "Multiple App Registrations found for $CurrentFilter '$CurrentValue'. Use a unique identifier."
   }

   return $QueryResult
  }

  if ($AppID) {
   $Result = & $SearchByFilter -CurrentFilter 'AppID' -CurrentValue $AppID
   if (! $Result) { throw "No result found for search value '$AppID'" }
  } elseif ($ID) {
   $Result = & $SearchByFilter -CurrentFilter 'ID' -CurrentValue $ID
   if (! $Result) { throw "No result found for search value '$ID'" }
  } elseif ($DisplayName) {
   $Result = & $SearchByFilter -CurrentFilter 'DisplayName' -CurrentValue $DisplayName
   if (! $Result) { throw "No result found for search value '$DisplayName'" }
  } elseif ($Application) {
   if (Assert-IsGUID $Application) {
    if ($PriorityObjectID) {
     $LookupOrder = @('ID','AppID')
    } else {
     $LookupOrder = @('AppID','ID')
    }

    $Result = $null
    foreach ($CurrentFilter in $LookupOrder) {
     $Result = & $SearchByFilter -CurrentFilter $CurrentFilter -CurrentValue $Application
     if ($Result) { break }
    }

    if (! $Result) {
     throw "No result found for search value '$Application' (lookup order: $($LookupOrder -join ' -> '))"
    }
   } else {
    if ($PriorityObjectID) {
     Write-Verbose "PriorityObjectID is ignored because Application '$Application' is not a GUID."
    }
    $Result = & $SearchByFilter -CurrentFilter 'DisplayName' -CurrentValue $Application
    if (! $Result) { throw "No result found for search value '$Application'" }
   }
  }

  $Result = @($Result)[0]

  # Add Generic Redirect URLs with all the different redirect URLs
  $RedirectURLS = @()
  $RedirectURLS += [pscustomobject]@{Type="SPA";URLs=$Result.SPA.redirectUris}
  $RedirectURLS += [pscustomobject]@{Type="WEB";URLs=$Result.WEB.redirectUris}
  $RedirectURLS += [pscustomobject]@{Type="publicClient";URLs=$Result.publicClient.redirectUris}
  $Result | Add-Member -MemberType NoteProperty -Name "RedirectURLS" -Value $RedirectURLS

  if ($HideGUID) {
   $Result | Select-Object -ExcludeProperty *ID
  } else {
   $Result
  }
 } catch {
  if ($_.ErrorDetails.Message) {
   $ErrorDetails = $_.ErrorDetails.Message | ConvertFrom-Json
   Write-Error $ErrorDetails.error.Message
  } else {
   Write-Error $_
  }
 }
}
Function Get-AzureAppRegistrations { # Get all App Registration of a Tenant # SPA = SinglePage Authentication ; WEB = Web ; Public Client =  Client
 Param (
  [Switch]$ShowAllColumns,
  [Switch]$ShowOwners,
  [Switch]$Fast,
  $NameFilter,
  $URLFilter,
  [switch]$Verbose,
  $Token
 )
 try {
 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

 if ($Fast) {
  $Columns = "DisplayName,appId,id"
 } else {
  $Columns = "DisplayName,AppID,id,appRoles,createdDateTime,defaultRedirectUri,groupMembershipClaims,identifierUris,keyCredentials,passwordCredentials,publisherDomain,signInAudience,tags,publicClient,spa,web"
 }

 $CmdLine = "https://graph.microsoft.com/beta/applications?`$top=999"
 if (! $ShowAllColumns) { $CmdLine += "&`$select=$Columns" }

 $GlobalResult = Get-AzureGraph -Token $authDetails.Token -GraphRequest $CmdLine

 $Result = $GlobalResult | Sort-Object displayName | Select-Object *,@{Name="URLs";Expression={($_.publicClient.redirectUris -join ",") + ($_.sap.redirectUris -join ",") + ($_.web.redirectUris -join ",")}}

 # Convert Tag to proper format :
 $Result = $Result | Select-Object -ExcludeProperty Tags *,@{Name="Tags";Expression={
  $TagList = [PSCustomObject]@{}
  $_.Tags | ForEach-Object { $TagList | Add-Member -MemberType NoteProperty -Name ($_ -split ":")[0] -Value ($_ -split ":")[1] }
  $TagList
 }}

 if ($URLFilter -and (! $Fast)) { $Result = $Result | Where-Object URLs -like "*$URLFilter*" }
 if ($NameFilter) { $Result = $Result | Where-Object displayName -like "*$NameFilter*" }
 if ($ShowOwners) { $Result = $Result | Select-Object *,@{Name="Owner";Expression={
  Progress -Message "Check Owner of App : " -Value $_.DisplayName -PrintTime ;
  Get-AzureAppRegistrationOwner -AppRegistrationObjectID $_.ID -Token $authDetails.Token
 }}
 }
 if ($Verbose) { ProgressClear }
 $Result
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureAppRegistrationOwner { # Get owner(s) of an App Registration
 Param (
  [Parameter(Mandatory=$true)]$Application, # App Registration AppID (client ID) or Display Name
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  $AppInfo = Get-AzureAppRegistration -Application $Application -Token $authDetails.Token
  if (! $AppInfo.ID) { Throw "Application $Application not found" }

  $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest /applications/$($AppInfo.ID)/owners
  $Result | Select-Object @{Name="AppObjectID";Expression={$($AppInfo.ID)}},
  @{Name="AppID";Expression={$AppInfo.appId}},
  @{Name="AppName";Expression={$AppInfo.displayName}},id,userPrincipalName,displayName
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureAppRegistrationOwner { # Add an owner to an App Registration
 Param (
  [Parameter(Mandatory=$true)]$Owner,  # UPN or Object ID of the user to add as owner
  [Parameter(Mandatory=$true)]$Application, # App Registration AppID (client ID) or Display Name
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  Write-Verbose "Adding user $Owner as owner of App Registration $Application"
  if (Assert-IsGUID $Owner) {
   $UserObjectID = $Owner
  } else {
   $UserObjectID = (Get-AzureADUserInfo -UPNorID $Owner -Token $authDetails.Token -ErrorAction Stop).ID
  }
  Write-Verbose "Found user with Object ID $UserObjectID"
  $AppInfo = Get-AzureAppRegistration -Application $Application -Token $authDetails.Token -ErrorAction Stop
  if (!$AppInfo.ID) { Throw "Application not found: $Application" } else { Write-Verbose "Found App with Object ID $($AppInfo.ID)" }
  Write-Host -ForegroundColor "Cyan" "Adding owner $Owner on App Registration $($AppInfo.displayName)"
  $Body = @{ "@odata.id" = "https://graph.microsoft.com/v1.0/directoryObjects/$UserObjectID" } | ConvertTo-Json
  Get-AzureGraph -Token $authDetails.Token -GraphRequest "/applications/$($AppInfo.ID)/owners/`$ref" -Method POST -Body $Body -ErrorAction Stop
  Write-Host -ForegroundColor "Green" "Successfully added owner $Owner to App Registration $($AppInfo.displayName)"
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Remove-AzureAppRegistrationOwner { # Remove an owner from an App Registration
 Param (
  [Parameter(Mandatory=$true)]$Owner,  # UPN or Object ID of the user to add as owner
  [Parameter(Mandatory=$true)]$Application, # App Registration AppID (client ID) or Display Name
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  Write-Verbose "Adding user $Owner as owner of App Registration $Application"
  if (Assert-IsGUID $Owner) {
   $UserObjectID = $Owner
  } else {
   $UserObjectID = (Get-AzureADUserInfo -UPNorID $Owner -Token $authDetails.Token -ErrorAction Stop).ID
  }
  Write-Verbose "Found user with Object ID $UserObjectID"
  $AppInfo = Get-AzureAppRegistration -Application $Application -Token $authDetails.Token -ErrorAction Stop
  if (!$AppInfo.ID) { Throw "Application not found: $Application" } else { Write-Verbose "Found App with Object ID $($AppInfo.ID)" }
  Write-Host -ForegroundColor "Cyan" "Removing owner $Owner on App Registration $($AppInfo.displayName)"
  Get-AzureGraph -Token $authDetails.Token -GraphRequest "/applications/$($AppInfo.ID)/owners/$UserObjectID/`$ref" -Method DELETE -ErrorAction Stop
  Write-Host -ForegroundColor "Green" "Successfully removed owner $Owner from App Registration $($AppInfo.displayName)"
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Remove-AzureAppRegistrationOwners { # remove all owner to an App Registration
 Param (
  [Parameter(Mandatory=$true)]$Application, # App Registration AppID (client ID) or Display Name
  $Token # Token for authentication
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  Get-AzureAppRegistrationOwner -Application $Application -Token $authDetails.Token | ForEach-Object {
   Write-Host "Removing Owners from App Registration $Application : $($_.displayName)"
   Remove-AzureAppRegistrationOwner -Application $Application -Owner $_.id -Token $authDetails.Token
  }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureAppRegistrationPermissions { # Retrieves all permissions of App Registration with GUID Only (faster) | Uses AzCli or Token
 [CmdletBinding()]
 Param (
  [Alias("AppRegistration","AppRegistrationID","AppRegistrationName","AppRegistrationObjectID")]$Application,
  [switch]$Readable,
  [switch]$HideGUID,
  [switch]$ConfiguredOnly,
  $Token
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

   $header = $authDetails.Header
   if (Assert-IsGUID $Application) {
    $CurrentResult = Invoke-RestMethod -Method GET -headers $header -Uri "https://graph.microsoft.com/v1.0/applications(appId='$Application')?`$select=id,appId,displayName,requiredResourceAccess"
   } else {
    $CurrentResult = Invoke-RestMethod -Method GET -headers $header -Uri "https://graph.microsoft.com/v1.0/applications?`$filter=displayName eq '$Application'&`$select=id,appId,displayName,requiredResourceAccess" | Select-Object * -ExpandProperty value -ExcludeProperty Value
   }
   $AppRegistrationName = $CurrentResult.displayName
   $AppRegistrationID = $CurrentResult.appId
   $PermissionListJson = $CurrentResult.requiredResourceAccess

  $Result = @()
  $PermissionListJson | ForEach-Object {
    $PolicyID = $_.resourceAppId
    # $PolicyExpiration = $_.expiryTime
    $_.resourceAccess | ForEach-Object {
     $Result += [pscustomobject]@{
      AppRegistrationName=$AppRegistrationName;
      AppRegistrationID=$AppRegistrationID;
      PolicyID=$PolicyID;
      RuleID=$_.ID;
      RuleType=$_.Type;
      PermissionSource="Configured";
      ConsentType=$null}
    }
  }

  if (!$ConfiguredOnly) {
   $ServicePrincipal = Get-AzureServicePrincipal -Application $AppRegistrationID -Token $authDetails.Token -ErrorAction SilentlyContinue
   if ($ServicePrincipal) {
    $ResourceServicePrincipalCache = @{}

    $AppRoleAssignments = @(Get-AzureGraph -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals/$($ServicePrincipal.id)/appRoleAssignments" -Token $authDetails.Token -ErrorAction SilentlyContinue)
    $AppRoleAssignments | ForEach-Object {
     if (!$ResourceServicePrincipalCache.ContainsKey($_.resourceId)) {
      $ResourceServicePrincipalCache[$_.resourceId] = Get-AzureServicePrincipal -ID $_.resourceId -Token $authDetails.Token -ErrorAction SilentlyContinue
     }
     $ResourceServicePrincipal = $ResourceServicePrincipalCache[$_.resourceId]
     if (!$ResourceServicePrincipal) { return }
    $ResourceAppID = $ResourceServicePrincipal.appId
    $AppRoleID = $_.appRoleId
    $ExistingPermission = $Result | Where-Object { ($_.PolicyID -eq $ResourceAppID) -and ($_.RuleID -eq $AppRoleID) -and ($_.RuleType -eq "Role") } | Select-Object -First 1
     if ($ExistingPermission) {
     $ExistingPermission.PermissionSource = ((@($ExistingPermission.PermissionSource -split ",") + "Consented") | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique) -join ","
      $ExistingPermission.ConsentType = (@("Admin Consent","User Consent") | Where-Object { $_ -in (@($ExistingPermission.ConsentType -split ",") + "Admin Consent") }) -join ","
     } else {
      $Result += [pscustomobject]@{
       AppRegistrationName=$AppRegistrationName;
       AppRegistrationID=$AppRegistrationID;
       PolicyID=$ResourceAppID;
       RuleID=$AppRoleID;
       RuleType="Role";
       PermissionSource="Consented";
       ConsentType="Admin Consent"}
     }
    }

    $Oauth2PermissionGrants = @(Get-AzureGraph -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals/$($ServicePrincipal.id)/oauth2PermissionGrants" -Token $authDetails.Token -ErrorAction SilentlyContinue)
    $Oauth2PermissionGrants | ForEach-Object {
     $CurrentGrant = $_
     if (!$ResourceServicePrincipalCache.ContainsKey($CurrentGrant.resourceId)) {
      $ResourceServicePrincipalCache[$CurrentGrant.resourceId] = Get-AzureServicePrincipal -ID $CurrentGrant.resourceId -Token $authDetails.Token -ErrorAction SilentlyContinue
     }
     $ResourceServicePrincipal = $ResourceServicePrincipalCache[$CurrentGrant.resourceId]
     if (!$ResourceServicePrincipal) { return }

     $CurrentGrant.scope -split " " | ForEach-Object {
      $Scope = $_
      if (!$Scope) { return }
      $ScopeInfo = $ResourceServicePrincipal.oauth2PermissionScopes | Where-Object value -eq $Scope | Select-Object -First 1
      if (!$ScopeInfo) { return }
      $ConsentType = if ($CurrentGrant.consentType -eq "AllPrincipals") { "Admin Consent" } else { "User Consent" }
      $ResourceAppID = $ResourceServicePrincipal.appId
      $ScopeID = $ScopeInfo.id
      $ExistingPermission = $Result | Where-Object { ($_.PolicyID -eq $ResourceAppID) -and ($_.RuleID -eq $ScopeID) -and ($_.RuleType -eq "Scope") } | Select-Object -First 1
      if ($ExistingPermission) {
        $ExistingPermission.PermissionSource = ((@($ExistingPermission.PermissionSource -split ",") + "Consented") | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique) -join ","
       $ExistingPermission.ConsentType = (@("Admin Consent","User Consent") | Where-Object { $_ -in (@($ExistingPermission.ConsentType -split ",") + $ConsentType) }) -join ","
      } else {
       $Result += [pscustomobject]@{
        AppRegistrationName=$AppRegistrationName;
        AppRegistrationID=$AppRegistrationID;
        PolicyID=$ResourceAppID;
        RuleID=$ScopeID;
        RuleType="Scope";
        PermissionSource="Consented";
        ConsentType=$ConsentType}
      }
     }
    }
   }
  }

  If ($Readable -and $Result) {
   $ReadablePermissionList = Convert-AzureAppRegistrationPermissionsGUIDToReadable -AppRegistrationObjectWithGUIDPermissions $Result -Token $authDetails.Token
   if ($HideGUID) {
    $ReadablePermissionList | Select-Object -ExcludeProperty *ID
   } else {
    $ReadablePermissionList
   }
  } else {
   $Result
  }
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureAppRegistrationPermissionsGlobal { # Check Permission for All App Registration of a Tenant | Uses Get-AzureAppRegistrationPermissions
 [CmdletBinding()]
 Param (
  $FinalFile = "$iClic_TempPath\AppRegistrationPermissions_$([DateTime]::Now.ToString("yyyyMMdd")).csv",
  $Token
 )

 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  #Extract all App Registration Permission with only GUID (Faster)
  Write-Colored -PrintDate -NonColoredText "| Step 1 | " -ColoredText "Retrieving App Registrations"
  $AppRegistrationList = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/applications?`$select=displayName,appId,requiredResourceAccess&`$top=999")

  Write-Colored -PrintDate -NonColoredText "| Step 2 | " -ColoredText "Found $($AppRegistrationList.Count) App Registrations"

  Write-Colored -PrintDate -NonColoredText "| Step 3 | " -ColoredText "Building configured and consented permission list with bulk Graph calls"
  $AppRegistrationHash = @{}
  $AppRegistrationList | ForEach-Object { $AppRegistrationHash[$_.appId] = $_ }

  $PermissionRows = [System.Collections.Generic.List[object]]::new()
  $PermissionIndex = @{}
  $AddPermissionRow = {
   Param(
    $AppRegistrationName,
    $AppRegistrationID,
    $PolicyID,
    $RuleID,
    $RuleType,
    $PermissionSource,
    $ConsentType
   )
   if (!$AppRegistrationID -or !$PolicyID -or !$RuleID -or !$RuleType) { return }

   $PermissionKey = "$AppRegistrationID|$PolicyID|$RuleID|$RuleType"
   if ($PermissionIndex.ContainsKey($PermissionKey)) {
    $ExistingPermission = $PermissionIndex[$PermissionKey]
    $ExistingPermission.PermissionSource = ((@($ExistingPermission.PermissionSource -split ",") + $PermissionSource) | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique) -join ","
      if ($ConsentType) { $ExistingPermission.ConsentType = (@("Admin Consent","User Consent") | Where-Object { $_ -in (@($ExistingPermission.ConsentType -split ",") + $ConsentType) }) -join "," }
   } else {
    $PermissionObject = [pscustomobject]@{
     AppRegistrationName=$AppRegistrationName;
     AppRegistrationID=$AppRegistrationID;
     PolicyID=$PolicyID;
     RuleID=$RuleID;
     RuleType=$RuleType;
     PermissionSource=$PermissionSource;
     ConsentType=$ConsentType
    }
    $PermissionRows.Add($PermissionObject) | Out-Null
    $PermissionIndex[$PermissionKey] = $PermissionObject
   }
  }

  $AppRegistrationList | Sort-Object DisplayName | ForEach-Object {
   $CurrentAppRegistration = $_
   $CurrentAppRegistration.requiredResourceAccess | ForEach-Object {
    $PolicyID = $_.resourceAppId
    $_.resourceAccess | ForEach-Object {
     & $AddPermissionRow $CurrentAppRegistration.displayName $CurrentAppRegistration.appId $PolicyID $_.id $_.type "Configured" $null
    }
   }
  }

  Write-Colored -PrintDate -NonColoredText "| Step 3.1 | " -ColoredText "Retrieving Service Principals once for App Registration and API lookup"
  $ServicePrincipalList = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals?`$select=id,appId,displayName,appRoles,oauth2PermissionScopes&`$top=999")
  $ServicePrincipalIDHash = @{}
  $ServicePrincipalAppIDHash = @{}
  $ServicePrincipalList | ForEach-Object {
   $ServicePrincipalIDHash[$_.id] = $_
   if ($_.appId) { $ServicePrincipalAppIDHash[$_.appId] = $_ }
  }
  $ClientServicePrincipals = @($AppRegistrationList | ForEach-Object { $ServicePrincipalAppIDHash[$_.appId] } | Where-Object { $_ })

  Write-Colored -PrintDate -NonColoredText "| Step 3.2 | " -ColoredText "Retrieving delegated consent grants in one request"
  $Oauth2PermissionGrants = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$top=999" -ErrorAction SilentlyContinue)
  $Oauth2PermissionGrants | ForEach-Object {
   $CurrentGrant = $_
   $ClientServicePrincipal = $ServicePrincipalIDHash[$CurrentGrant.clientId]
   if (!$ClientServicePrincipal -or !$AppRegistrationHash.ContainsKey($ClientServicePrincipal.appId)) { return }

   $ResourceServicePrincipal = $ServicePrincipalIDHash[$CurrentGrant.resourceId]
   if (!$ResourceServicePrincipal) { return }
   $ConsentType = if ($CurrentGrant.consentType -eq "AllPrincipals") { "Admin Consent" } else { "User Consent" }

   $CurrentGrant.scope -split " " | ForEach-Object {
    $Scope = $_
    if (!$Scope) { return }
    $ScopeInfo = $ResourceServicePrincipal.oauth2PermissionScopes | Where-Object value -eq $Scope | Select-Object -First 1
    if (!$ScopeInfo) { return }
    & $AddPermissionRow $ClientServicePrincipal.displayName $ClientServicePrincipal.appId $ResourceServicePrincipal.appId $ScopeInfo.id "Scope" "Consented" $ConsentType
   }
  }

  Write-Colored -PrintDate -NonColoredText "| Step 3.3 | " -ColoredText "Retrieving application consent grants using Graph batch calls"
  $BatchSize = 20
  for ($i = 0; $i -lt $ClientServicePrincipals.Count; $i += $BatchSize) {
   $ChunkEnd = [Math]::Min($i + $BatchSize - 1, $ClientServicePrincipals.Count - 1)
   $Chunk = @($ClientServicePrincipals[$i..$ChunkEnd])
   Progress -Message "Checking App Role Assignments Batch : " -Value "$($ChunkEnd + 1)/$($ClientServicePrincipals.Count)" -PrintTime

   $RequestMap = @{}
   $Requests = for ($j = 0; $j -lt $Chunk.Count; $j++) {
    $RequestMap["$j"] = $Chunk[$j]
    @{
     id = "$j"
     method = "GET"
     url = "/servicePrincipals/$($Chunk[$j].id)/appRoleAssignments?`$select=appRoleId,resourceId&`$top=999"
    }
   }

   $BatchBody = @{ requests = @($Requests) } | ConvertTo-Json -Depth 5
   $BatchResult = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/`$batch" -Method POST -Body $BatchBody -ErrorAction Stop
   $BatchResult.responses | ForEach-Object {
    if ($_.status -ne 200) {
     Write-Warning "Error checking App Role Assignments for $($RequestMap[$_.id].displayName) : HTTP $($_.status)"
     return
    }

    $ClientServicePrincipal = $RequestMap[$_.id]
    @($_.body.value) | ForEach-Object {
     $ResourceServicePrincipal = $ServicePrincipalIDHash[$_.resourceId]
     if (!$ResourceServicePrincipal) { return }
     & $AddPermissionRow $ClientServicePrincipal.displayName $ClientServicePrincipal.appId $ResourceServicePrincipal.appId $_.appRoleId "Role" "Consented" "Admin Consent"
    }
   }
  }
  ProgressClear ; Write-Blank

  if ($PermissionRows.Count -eq 0) {
   Write-Colored -Color "Green" -ColoredText "No permission found"
   return
  }

  #Convert permission list to PS Object
  Write-Colored -PrintDate -NonColoredText "| Step 4 | " -ColoredText "Convert permission list to PS Object"
  $AzureAppRegistrationPermissionGUID = @($PermissionRows)

  # [Stats]
  $UniqueAppRegistrationWithPermissions = ($AzureAppRegistrationPermissionGUID | Select-Object AppRegistrationID -Unique).Count
  Write-Colored -PrintDate -NonColoredText "| Step 5 | " -ColoredText "Found $UniqueAppRegistrationWithPermissions unique App Registration with permissions (Total permissions $($AzureAppRegistrationPermissionGUID.count))"

  # Generate conversion Table from the service principal cache, with fallback lookups only for missing APIs
  Write-Colored -PrintDate -NonColoredText "| Step 6 | " -ColoredText "Generate conversion Table from cached Service Principal API definitions"
  $IDConversionTable = @()
  $UniquePolicyIDs = @($AzureAppRegistrationPermissionGUID | Select-Object -ExpandProperty PolicyID -Unique | Where-Object { $_ })
  $ServicePrincipalList | Where-Object { $_.appId -in $UniquePolicyIDs } | ForEach-Object {
   $PolicyName = $_.displayName
   $PolicyID = $_.appId

   $_.oauth2PermissionScopes | ForEach-Object {
    $IDConversionTable += [pscustomobject]@{
     PolicyName = $PolicyName
     PolicyID = $PolicyID
     RuleID = $_.id
     PermissionType = "Delegated"
     Type = $_.type
     Value = $_.value
     Description = $_.adminConsentDisplayName
    }
   }

   $_.appRoles | ForEach-Object {
    if ($_.DisplayName -eq $_.Value) {$Description = $_.Description} else {$Description = $_.DisplayName}
    $IDConversionTable += [pscustomobject]@{
     PolicyName = $PolicyName
     PolicyID = $PolicyID
     RuleID = $_.id
     PermissionType = "Application"
     Type = $_.allowedMemberTypes
     Value = $_.value
     Description = $Description
    }
   }
  }

  $MissingPolicyIDs = @($UniquePolicyIDs | Where-Object { $_ -notin @($IDConversionTable.PolicyID | Select-Object -Unique) })
  $MissingPolicyIDs | ForEach-Object {
   Progress -Message "Checking Missing Policy : " -Value $_ -PrintTime
   try {
    if ($Token) {
     $IDConversionTable += Get-AzureServicePrincipalPolicyPermissions -ServicePrincipalAppID $_ -Token $Token -ErrorAction Stop
    } else {
     $IDConversionTable += Get-AzureServicePrincipalPolicyPermissions -ServicePrincipalAppID $_ -ErrorAction Stop
    }
   } catch {
    Write-Warning "Unable to resolve permission API '$($_)'. Keeping GUID values in final export."
   }
  }
  ProgressClear ; Write-Blank

  # Convert GUID To READABLE (Takes a couple seconds)
  Write-Colored -PrintDate -NonColoredText "| Step 7 | " -ColoredText "Convert GUID to Readable and export to file $FinalFile - Will take a couple seconds"
  Convert-AzureAppRegistrationPermissionsGUIDToReadable -AppRegistrationObjectWithGUIDPermissions $AzureAppRegistrationPermissionGUID -IDConversionTable $IDConversionTable | Export-CSV -Path $FinalFile
 } catch {
  Write-Error $_
 }
}
Function Add-AzureAppRegistrationPermission { # Add rights on App Registration (Requires Grant to be fully working)
 [CmdletBinding()]
 Param (
  [Alias("AppRegistration")][parameter(Mandatory=$true)]$Application, # App to update
  [parameter(Mandatory=$true)]$API, # Service Principal Object ID that holds the Permission - Example : 'Microsoft Graph'
  [Parameter(Mandatory=$true)]$Permission, # Permission(s) to add (single value, array, or pasted string split by newline/comma/semicolon)
  [ValidateSet("Application","Delegated")]$PermissionType,
  $Token,
  [switch]$Consent
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $header = $authDetails.Header

  # BLOCK 1 - Get App Information
  write-verbose "Retrieving App Registration information for $Application"
  $AppInfo = Get-AzureAppRegistration -Application $Application -Token $authDetails.Token
  if (! $AppInfo.ID) { Throw "Application $Application not found" } else { Write-Verbose "Found App Registration with Object ID $($AppInfo.ID) and AppID $($AppInfo.AppID)" }
  $AppID = $AppInfo.AppID

  # BLOCK 2 - Find Rights ID depending on backend_API_ID
  write-verbose "Finding API ID for $API"
  if (Assert-IsGUID $API ) {
   Write-Verbose "Using API ID no need to search"
   $ServicePrincipalID = $API
  } else {
   Write-Verbose "Using API Name will search for GUID"
   $ServicePrincipalID = (Get-AzureServicePrincipal -Token $authDetails.Token -Application $API -ErrorAction SilentlyContinue).Id
  }
  Write-Verbose "Check if value was found"
  if (! $ServicePrincipalID ) {Throw "API $API not found" } else { Write-Verbose "Found API ID : $ServicePrincipalID" }

  # BLOCK 3 - Find Permission Detail(s)
  Write-Verbose "Searching for Permissions Type $PermissionType"
  $PolicyPermissions = @(Get-AzureServicePrincipalPolicyPermissions -ServicePrincipalAppID $ServicePrincipalID -Token $authDetails.Token)

  # Backward compatible input handling: single value, array, or pasted content
  $PermissionCandidates = @()
  foreach ($PermissionItem in @($Permission)) {
   if ($null -eq $PermissionItem) { continue }
   $PermissionItemString = "$PermissionItem".Trim()
   if (-not $PermissionItemString) { continue }
   $PermissionCandidates += ($PermissionItemString -split "[\r\n,;]+")
  }
  $PermissionCandidates = @($PermissionCandidates | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
  if ($PermissionCandidates.Count -eq 0) { Throw "No valid permission value provided" }

  $RightsToAdd = @()
  foreach ($PermissionCandidate in $PermissionCandidates) {
   if ($PermissionType) {
    if (Assert-IsGUID -Value $PermissionCandidate) {
     Write-Verbose "Permission provided as GUID, searching for $PermissionCandidate in API $ServicePrincipalID with type $PermissionType"
     $MatchingRights = @($PolicyPermissions | Where-Object { ($_.RuleID -eq $PermissionCandidate) -and ($_.PermissionType -eq $PermissionType) })
    } else {
     Write-Verbose "Permission provided as Name, searching for $PermissionCandidate in API $ServicePrincipalID with type $PermissionType"
     $MatchingRights = @($PolicyPermissions | Where-Object { ($_.Value -eq $PermissionCandidate) -and ($_.PermissionType -eq $PermissionType) })
    }
   } else {
    if (Assert-IsGUID -Value $PermissionCandidate) {
     Write-Verbose "Permission provided as GUID, searching for $PermissionCandidate in API $ServicePrincipalID with no specific type"
     $MatchingRights = @($PolicyPermissions | Where-Object { $_.RuleID -eq $PermissionCandidate })
    } else {
      Write-Verbose "Permission provided as Name, searching for $PermissionCandidate in API $ServicePrincipalID with no specific type"
      $MatchingRights = @($PolicyPermissions | Where-Object { $_.Value -eq $PermissionCandidate })
    }
   }

   if (! $MatchingRights) {
    Throw "$PermissionCandidate ($PermissionType) was not found in API $ServicePrincipalID, please check"
   } elseif ($MatchingRights.Count -gt 1) {
    Throw "$PermissionCandidate contains multiple values in API $ServicePrincipalID, please check or force the permission type"
   }

   $RightsToAdd += $MatchingRights
  }
  $RightsToAdd = @($RightsToAdd | Sort-Object PolicyID,RuleID,PermissionType -Unique)

  # BLOCK 4 - Add Permission(s) to App Registration (Graph API)
  Write-Verbose "Processing App Registration Update..."

  # Get the Application Object (We need the Object ID, not the Client AppID)
  $AppObject = Invoke-RestMethod -Headers $Header -Method Get -Uri "https://graph.microsoft.com/v1.0/applications(appId='$AppID')?`$select=id,requiredResourceAccess"
  if (-not $AppObject) { Throw "Could not retrieve Application Object for AppID: $AppID" }

  # Logic to merge permissions (requiredResourceAccess is a list)
  $CurrentAccessList = @($AppObject.requiredResourceAccess)
  $HasManifestChanges = $false

  foreach ($RightToAdd in $RightsToAdd) {
   $ApiAppID = $RightToAdd.PolicyID # The Resource App ID (e.g. Graph 000003...)
   $PermUUID = $RightToAdd.RuleID   # The Permission UUID
   $TypeStr  = If ($RightToAdd.PermissionType -eq 'Delegated') { "Scope" } Else { "Role" }

   # Check if the API (Resource) is already listed in the app
   $ApiEntry = @($CurrentAccessList | Where-Object { $_.resourceAppId -eq $ApiAppID } | Select-Object -First 1)

   if ($ApiEntry.Count -eq 0) {
    # API not found, create new entry
    Write-Verbose "Adding new API entry for $ApiAppID"
    $NewEntry = @{
     resourceAppId = $ApiAppID
     resourceAccess = @( @{ id = $PermUUID; type = $TypeStr } )
    }
    $CurrentAccessList += $NewEntry
    $HasManifestChanges = $true
   } else {
    # API found, check if specific permission exists
    $PermissionExists = $ApiEntry[0].resourceAccess | Where-Object { $_.id -eq $PermUUID -and $_.type -eq $TypeStr }
    if (-not $PermissionExists) {
     Write-Verbose "Adding permission $PermUUID to existing API entry"
     $ApiEntry[0].resourceAccess += @{ id = $PermUUID; type = $TypeStr }
     $HasManifestChanges = $true
    } else {
     Write-Host -ForegroundColor "Magenta" -Object "Permission '$($RightToAdd.Value) [$($RightToAdd.PermissionType)]' already exists on the App Registration '$Application'"
    }
   }
  }

  if ($HasManifestChanges) {
   # Commit the Update (PATCH)
   Write-Verbose "Applying new permissions (Patch Method)"
   $Body = @{ requiredResourceAccess = $CurrentAccessList } | ConvertTo-Json -Depth 5 -Compress
   Invoke-RestMethod -Headers $Header -Method Patch -Body $Body -Uri "https://graph.microsoft.com/v1.0/applications/$($AppObject.id)"
  } else {
   Write-Verbose "No manifest change required, skipping PATCH"
  }

  if ($Consent) {
   Write-Verbose "Granting Consent"
    $ConsentDelaySeconds = 2
    $ConsentGrantIndex = 0
    foreach ($RightToConsent in $RightsToAdd) {
     $ConsentGrantIndex++
     if ($ConsentGrantIndex -gt 1) {
      Start-Sleep -Seconds $ConsentDelaySeconds
     }
     Grant-AzureAppRegistrationConsent -AppRegistration $Application -API $API -Permission $RightToConsent.RuleID -PermissionType $RightToConsent.PermissionType -Token $authDetails.Token
    }
  }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Revoke-AzureAppRegistrationConsent { # Remove App Registration Consent
 [CmdletBinding()]
 Param (
  [parameter(Mandatory=$true)]$AppRegistration,
  [parameter(Mandatory=$true)]$API,
  [Parameter(Mandatory=$true)]$RightName,
  [ValidateSet("Application","Delegated")]$PermissionType,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $Header = $authDetails.Header

  # --- 1. Resolve IDs (Mirroring Grant Logic) ---

  # A. Client Service Principal (The one LOSING the permission)
  if (Assert-IsGUID $AppRegistration) {
   Write-Verbose "Using App Registration AppID - Checking if proper AppSP ID"
   $AppSPID = (Get-AzureServicePrincipal -ID $AppRegistration -Token $authDetails.Token -ErrorAction SilentlyContinue).ID
   if (! $AppSPID) {
    Write-Verbose "Not proper AppSP ID found, searching via AppID..."
    $AppSPID = (Get-AzureServicePrincipal -AppID $AppRegistration -Token $authDetails.Token).ID
   }
  } else {
   Write-Verbose "Using App Registration Name, will search for AppID"
   $AppSPID = (Get-AzureServicePrincipal -Token $authDetails.Token -Application $AppRegistration -ErrorAction SilentlyContinue).Id
  }
  if (!$AppSPID) { Throw "Service Principal for '$AppRegistration' not found. (Check Enterprise Applications)" }
  Write-Verbose "Using Client Service Principal ID: $AppSPID"

  # B. Resource Service Principal (The API, e.g., Graph)
  if (Assert-IsGUID $API) {
   Write-Verbose "Using API ID - Will Search for Service Principal via ID: $API"
   $ResSP = Get-AzureServicePrincipal -ID $API -Token $authDetails.Token -ErrorAction SilentlyContinue
   if (! $ResSP) {
    Write-Verbose "ID not found - Will Search for Service Principal via AppID: $API"
    $ResSP = Get-AzureServicePrincipal -AppID $API -Token $authDetails.Token -ErrorAction SilentlyContinue
   }
  } else {
   Write-Verbose "Using API Name - Will Search for Service Principal via Name: $API"
   $ResSP = Get-AzureServicePrincipal -DisplayName $API -Token $authDetails.Token
  }
  if (!$ResSP) { Throw "Service Principal for API '$API' not found." }
  Write-Verbose "Using Resource Service Principal ID: $($ResSP.id)"

  # --- 2. Perform Revocation ---

  if ($PermissionType -eq "Application") {
   # === Application Permission (AppRole) ===

   # 1. Find the Role UUID from the Resource SP definition
   $RoleID = ($ResSP.appRoles | Where-Object { $_.value -eq $RightName }).id
   if (!$RoleID) { Throw "Role '$RightName' not found in API '$API' definition." }

   # 2. Get Assignments (Server-side: Filter only by Resource; Client-side: Filter by Role)
   # This avoids the "Filtering on more than one resource" error.
   $Uri = "https://graph.microsoft.com/v1.0/servicePrincipals/$AppSPID/appRoleAssignments?`$filter=resourceId eq $($ResSP.id)"
   $AllGrants = (Invoke-RestMethod -Headers $Header -Method Get -Uri $Uri).value

   $AssignmentToRemove = $AllGrants | Where-Object { $_.appRoleId -eq $RoleID }

   if ($AssignmentToRemove) {
    Write-Verbose "Found Assignment ID: $($AssignmentToRemove.id). Revoking..."
    Invoke-RestMethod -Headers $Header -Method Delete -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$AppSPID/appRoleAssignments/$($AssignmentToRemove.id)"
    Write-Host -ForegroundColor Cyan "Revoked Admin Consent for '$RightName' (Application)"
   } else {
    Write-Warning "No active Application consent found for '$RightName' on '$AppRegistration'"
   }

  } else {
   # === Delegated Permission (Scope) ===

   # 1. Verify Scope Name (Handle case sensitivity)
   $OfficialScope = $ResSP.oauth2PermissionScopes | Where-Object { $_.value -eq $RightName } | Select-Object -ExpandProperty value
   if (!$OfficialScope) { Throw "Scope '$RightName' not found in API definitions." }

   # 2. Get Grants
   $Uri = "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$AppSPID' and consentType eq 'AllPrincipals' and resourceId eq '$($ResSP.id)'"
   $ExistingGrant = (Invoke-RestMethod -Headers $Header -Method Get -Uri $Uri -ErrorAction SilentlyContinue).value

   if ($ExistingGrant) {
    $CurrentScopes = $ExistingGrant.scope -split " "

    if ($CurrentScopes -contains $OfficialScope) {
     # Remove the specific scope
     $NewScopes = $CurrentScopes | Where-Object { $_ -ne $OfficialScope }

     if ($NewScopes.Count -eq 0) {
      # No scopes left? Delete the entire grant object.
      Write-Verbose "No scopes remaining. Deleting Grant object..."
      Invoke-RestMethod -Headers $Header -Method Delete -Uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/$($ExistingGrant.id)"
      Write-Host -ForegroundColor Cyan "Revoked Admin Consent for '$RightName' (Delegated - Grant Deleted)"
     } else {
      # Patch the grant with the remaining scopes
      $NewScopeStr = $NewScopes -join " "
      Write-Verbose "Updating Grant to remove scope..."
      $Body = @{ scope = $NewScopeStr } | ConvertTo-Json
      Invoke-RestMethod -Headers $Header -Method Patch -Body $Body -Uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/$($ExistingGrant.id)"
      Write-Host -ForegroundColor Cyan "Revoked Admin Consent for '$RightName' (Delegated - Scope Removed)"
     }
    } else {
     Write-Warning "Scope '$OfficialScope' was not present in the existing grant."
    }
   } else {
    Write-Warning "No active Delegated grant found for this API."
   }
  }

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Remove-AzureAppRegistrationPermission { # Remove Azure App Registration Permission, has a switch to remove Consent as well
 [CmdletBinding()]
 Param (
  [parameter(Mandatory=$true)]$AppRegistration,
  [parameter(Mandatory=$true)]$API,
  [Parameter(Mandatory=$true)]$RightName,
  [ValidateSet("Application","Delegated")]$PermissionType,
  $Token,
  [switch]$RevokeConsent
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $header = $authDetails.Header

  # BLOCK 1 - Get App Information
  $AppInfo = Get-AzureAppRegistration -Application $Application -Token $authDetails.Token -ErrorAction Stop
  if (!$AppInfo.ID) { Throw "Application not found: $Application" } else { Write-Verbose "Found App with Object ID $($AppInfo.ID)" }
  $AppID = $AppInfo.AppID

  # BLOCK 2 - Find API ID
  if (Assert-IsGUID $API ) { $ServicePrincipalID = $API }
  else { $ServicePrincipalID = (Get-AzureServicePrincipal -Token $authDetails.Token -Application $API).Id }
  if (! $ServicePrincipalID ) { Throw "API $API not found" }

  # BLOCK 3 - Find Permission Detail
  $RightsToRemove = Get-AzureServicePrincipalPolicyPermissions -ServicePrincipalAppID $ServicePrincipalID -Token $authDetails.Token | Where-Object {
   ($_.Value -eq $RightName) -and (!$PermissionType -or $_.PermissionType -eq $PermissionType)
  }
  if (! $RightsToRemove) { Throw "Permission $RightName not found in API $API" }

  $ApiAppID = $RightsToRemove.PolicyID
  $PermUUID = $RightsToRemove.RuleID
  $TypeStr = If ($RightsToRemove.PermissionType -eq 'Delegated') { "Scope" } Else { "Role" }

  # BLOCK 4 - Update App Registration Manifest
  Write-Verbose "Retrieving current App Registration permissions..."
  $AppObject = Invoke-RestMethod -Headers $Header -Method Get -Uri "https://graph.microsoft.com/v1.0/applications(appId='$AppID')?`$select=id,requiredResourceAccess"

  $ModifiedAccessList = New-Object System.Collections.Generic.List[Object]
  $FoundInManifest = $false

  foreach ($resource in $AppObject.requiredResourceAccess) {
   if ($resource.resourceAppId -eq $ApiAppID) {
    # Force array type
    $currentAccess = @($resource.resourceAccess)

    # Filter the list
    $filteredAccess = @($currentAccess | Where-Object { -not ($_.id -eq $PermUUID -and $_.type -eq $TypeStr) })

    if ($currentAccess.Count -ne $filteredAccess.Count) { $FoundInManifest = $true }

    # Only keep the API entry if there are permissions left
    if ($filteredAccess.Count -gt 0) {
     $ModifiedAccessList.Add(@{
      resourceAppId = $resource.resourceAppId
      resourceAccess = $filteredAccess # Standard array assignment
     })
    }
   } else {
    $ModifiedAccessList.Add($resource)
   }
  }

  if ($FoundInManifest) {
   Write-Verbose "Updating App Registration (Removing permission from manifest)..."
   $Body = @{ requiredResourceAccess = $ModifiedAccessList } | ConvertTo-Json -Depth 10 -Compress

   Invoke-RestMethod -Headers $Header -Method Patch -Body $Body -Uri "https://graph.microsoft.com/v1.0/applications/$($AppObject.id)"
   Write-Host -ForegroundColor "Green" "Successfully removed '$RightName' from App Registration Manifest"
  } else {
   Write-Verbose "Permission not found in manifest, skipping manifest update."
  }

  # BLOCK 5 - Call Standalone Consent Revocation
  if ($RevokeConsent) {
   Revoke-AzureAppRegistrationConsent -AppRegistration $AppRegistration -API $API -RightName $RightName -PermissionType $PermissionType -Token $Token
  }

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Grant-AzureAppRegistrationConsent { # Grants Admin Consent for a SPECIFIC permission to the Service Principal.
 [CmdletBinding()]
 Param (
  [parameter(Mandatory=$true)]$AppRegistration,
  [parameter(Mandatory=$true)]$API,
  [Alias("RightName")][Parameter(Mandatory=$true)]$Permission,
  [ValidateSet("Application","Delegated")]$PermissionType,
  [INT]$ConsistencyDelaySeconds = 5,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  function Get-GraphErrorText {
   Param([Parameter(Mandatory=$true)]$ErrorRecord)
   return (("$($ErrorRecord.Exception.Message)`n$($ErrorRecord.ErrorDetails.Message)").Trim())
  }

  # --- 1. Resolve IDs (We need the Service Principal IDs for BOTH sides) ---

  # A. Client Service Principal (object that "Receives" the permission)
  $AppSPID = (Get-AzureServicePrincipal -Application $AppRegistration -Token $authDetails.Token -ErrorAction SilentlyContinue).ID
  if (!$AppSPID) { Throw "Service Principal for '$AppRegistration' not found. (Check Enterprise Applications)" } else { Write-Verbose "Using AppID : $AppSPID" }

  # B. Resource Service Principal (The API, e.g., Microsoft Graph)
  $ResSP = get-azureservicePrincipal -Application $API -Token $authDetails.Token
  if (!$ResSP) { Throw "Service Principal for API '$API' not found." } else { Write-Verbose "Using API ID : $($ResSP.id)" }

  Write-Verbose "Resolving permission details"
  if (Assert-IsGUID -Value $Permission) {
   $PermissionToGrant = Get-AzureServicePrincipalPolicyPermissions -ServicePrincipalAppID $ResSP.appId -Token $authDetails.Token | Where-Object {
    ($_.RuleID -eq $Permission) -and ($_.PermissionType -eq $PermissionType)
   }
  } else {
   $PermissionToGrant = Get-AzureServicePrincipalPolicyPermissions -ServicePrincipalAppID $ResSP.appId -Token $authDetails.Token | Where-Object {
    ($_.Value -eq $Permission) -and ($_.PermissionType -eq $PermissionType)
   }
  }
  if (!$PermissionToGrant) {
   Throw "Permission '$Permission' ($PermissionType) not found in API '$API'."
  } elseif ($PermissionToGrant.Count -gt 1) {
   Throw "Permission '$Permission' contains multiple values in API '$API', please force the permission type."
  }

  $PermissionValue = $PermissionToGrant.Value
  $PermissionId = $PermissionToGrant.RuleID

  # --- 2. Perform Grant ---

  if ($PermissionType -eq "Application") {
   # === Application Permission (AppRole) ===

   # 1. Find the Role UUID inside the API definition
   Write-Verbose "Find Role UUID on the API"
   $RoleID = ($ResSP.appRoles | Where-Object { $_.id -eq $PermissionId }).id
   if (!$RoleID) { Throw "Role '$Permission' not found in API '$API'." }

   # 2. Check Existing Grants # Grant on App Registration are seen by the appRoleAssigneTo (whereas permission only show permissions not if it's Assigned)
   Write-Verbose "Get current Grants"
   $AllGrants = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals/$AppSPID/appRoleAssignments?`$filter=resourceId eq $($ResSP.id)" -ErrorAction SilentlyContinue
   # Check if we already have this specific Role on this specific Resource | Cannot add multiple clause to the API request for some reason
   $AlreadyGranted = $AllGrants | Where-Object { $_.appRoleId -eq $RoleID }

   if (!$AlreadyGranted) {
    Write-Verbose "Granting App Role: $PermissionValue"
    $Body = @{
     principalId = $AppSPID  # The Client (You)
     resourceId  = $ResSP.id     # The API (Graph)
     appRoleId   = $RoleID       # The Permission (Sites.Selected)
    } | ConvertTo-Json

      try {
       Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals/$AppSPID/appRoleAssignments" -Method Post -Body $Body | Out-Null
      } catch {
       $GraphErrorText = Get-GraphErrorText -ErrorRecord $_
       if ($GraphErrorText -notmatch "Request_MultipleObjectsWithSameKeyValue|Permission entry already exists|Request_ResourceNotFound") {
        throw
       }
        Write-Verbose "App role grant returned transient/duplicate status. Verifying immediately before waiting."
      }

      $AllGrantsCheck = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals/$AppSPID/appRoleAssignments?`$filter=resourceId eq $($ResSP.id)" -ErrorAction SilentlyContinue
      $AlreadyGrantedCheck = $AllGrantsCheck | Where-Object { $_.appRoleId -eq $RoleID }
            if (-not $AlreadyGrantedCheck) {
        Start-Sleep -Seconds $ConsistencyDelaySeconds
        $AllGrantsCheck = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals/$AppSPID/appRoleAssignments?`$filter=resourceId eq $($ResSP.id)" -ErrorAction SilentlyContinue
        $AlreadyGrantedCheck = $AllGrantsCheck | Where-Object { $_.appRoleId -eq $RoleID }
            }
      if ($AlreadyGrantedCheck) {
       Write-Host -ForegroundColor Magenta -Object "App Role $PermissionValue from API $API already granted for App $AppRegistration ($PermissionType)"
      } else {
       Throw "Unable to confirm app role '$PermissionValue' after waiting $ConsistencyDelaySeconds second(s)."
      }
   } else {
     Write-Host -ForegroundColor Magenta -Object "App Role $PermissionValue from API $API already granted for App $AppRegistration ($PermissionType)"
   }
  } else {
   # === Delegated Permission (Scope) ===
   # Delegated grants use a different endpoint that DOES support filtering safely.
   Write-Verbose "Get Current Delegated Grants"
   # Used the Get-AzureGraph to avoid Error as the ErrorAction SilentlyContinue on the Invoke-RestMethod was still failing when not finding existing grants
   $ExistingGrant = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$AppSPID' and consentType eq 'AllPrincipals' and resourceId eq '$($ResSP.id)'" -ErrorAction SilentlyContinue)
   if ($ExistingGrant.Count -gt 1) {
    Write-Warning "Found multiple delegated grant objects. Using the first one."
   }
   $ExistingGrant = @($ExistingGrant | Select-Object -First 1)

   Write-Verbose "Searching for API Scope Name"
   # Look up the OFFICIAL case-sensitive name from the API # This fixes the "Profile" vs "profile" issue.
   $OfficialScope = $ResSP.oauth2PermissionScopes | Where-Object { $_.id -eq $PermissionId } | Select-Object -ExpandProperty value
   if (!$OfficialScope) { Throw "Scope '$Permission' not found in API definitions." }
   if (($Permission -is [string]) -and (-not (Assert-IsGUID -Value $Permission)) -and ($OfficialScope -cne $Permission)) { Write-Warning "Case mismatch detected. Auto-correcting '$Permission' to '$OfficialScope'." }

   if (!$ExistingGrant) {
    # Create New
    Write-Verbose "Creating new Grant for Scope: $OfficialScope"
    $Body = @{
     clientId = $AppSPID
     consentType = "AllPrincipals"
     resourceId = $ResSP.id
     scope = $OfficialScope
    } | ConvertTo-Json

    try {
     Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/oauth2PermissionGrants" -Method Post -Body $Body
    } catch {
     $GraphErrorText = Get-GraphErrorText -ErrorRecord $_
     if ($GraphErrorText -notmatch "Request_MultipleObjectsWithSameKeyValue|Permission entry already exists|Request_ResourceNotFound") {
      throw
     }
      Write-Verbose "Delegated grant create returned transient/duplicate status. Verifying immediately before waiting."
    }

    $ExistingGrant = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$AppSPID' and consentType eq 'AllPrincipals' and resourceId eq '$($ResSP.id)'" -ErrorAction SilentlyContinue)
        if (!$ExistingGrant) {
      Start-Sleep -Seconds $ConsistencyDelaySeconds
      $ExistingGrant = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$AppSPID' and consentType eq 'AllPrincipals' and resourceId eq '$($ResSP.id)'" -ErrorAction SilentlyContinue)
        }
    if ($ExistingGrant.Count -gt 1) {
     Write-Warning "Found multiple delegated grant objects. Using the first one."
    }
    $ExistingGrant = @($ExistingGrant | Select-Object -First 1)
    if (!$ExistingGrant) {
     Throw "Delegated grant object not visible after waiting $ConsistencyDelaySeconds second(s)."
    }
   } else {
    # Update Existing (Merge)
    Write-Verbose "Delegated grant object exists. Checking scope membership."
     }

     $CurrentScopesList = @("$($ExistingGrant[0].scope)" -split " " | Where-Object { $_ })
     if ($CurrentScopesList -notcontains $OfficialScope) {
    Write-Verbose "Appending Scope: $OfficialScope"
    $NewScopes = @($CurrentScopesList + $OfficialScope | Select-Object -Unique) -join " "
    $Body = @{ scope = $NewScopes } | ConvertTo-Json

    try {
     Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/$($ExistingGrant[0].id)" -Method Patch -Body $Body
    } catch {
     $GraphErrorText = Get-GraphErrorText -ErrorRecord $_
     if ($GraphErrorText -notmatch "Request_MultipleObjectsWithSameKeyValue|Permission entry already exists|Request_ResourceNotFound") {
      throw
     }
      Write-Verbose "Delegated grant update returned transient/duplicate status. Verifying immediately before waiting."
    }

    $ExistingGrantCheck = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$AppSPID' and consentType eq 'AllPrincipals' and resourceId eq '$($ResSP.id)'" -ErrorAction SilentlyContinue)
    $ExistingGrantCheck = @($ExistingGrantCheck | Select-Object -First 1)
      if (-not $ExistingGrantCheck) {
       Start-Sleep -Seconds $ConsistencyDelaySeconds
       $ExistingGrantCheck = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$AppSPID' and consentType eq 'AllPrincipals' and resourceId eq '$($ResSP.id)'" -ErrorAction SilentlyContinue)
       $ExistingGrantCheck = @($ExistingGrantCheck | Select-Object -First 1)
      }
    if (-not $ExistingGrantCheck) {
     Throw "Delegated grant object not visible after update wait."
    }
    $CurrentScopesCheck = @("$($ExistingGrantCheck[0].scope)" -split " " | Where-Object { $_ })
    if ($CurrentScopesCheck -contains $OfficialScope) {
     Write-Host -ForegroundColor Magenta -Object "Scope $OfficialScope from API $API already granted for App $AppRegistration ($PermissionType)"
    } else {
     Throw "Unable to confirm delegated scope '$OfficialScope' after waiting $ConsistencyDelaySeconds second(s)."
    }
     } else {
    Write-Host -ForegroundColor Magenta -Object "Scope $OfficialScope from API $API already granted for App $AppRegistration ($PermissionType)"
   }
  }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureAppRegistrationExpiration { # Get All App Registration Secret - Does not see Federated Credential, as the data is not seen in the JSON
 [CmdletBinding()]
 Param (
  $Expiration = 30,
  $MaxExpiration = 730,
  [switch]$ShowAll,
  $Token
 )
 Write-Verbose "Using Expiration of $Expiration days / Max Expiration $MaxExpiration days"
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  $Date_Today = Get-Date
  if ($ShowAll) {
   Write-Verbose "ShowAll enabled: querying all apps with key/password credentials."
  } else {
   Write-Verbose "Default mode: querying all apps and returning only credentials expiring in $Expiration days or less."
  }
  $GraphRequest = "https://graph.microsoft.com/v1.0/applications?`$select=DisplayName,Notes,Tags,AppID,createdDateTime,signInAudience,passwordCredentials,keyCredentials&`$top=999"
  $AppList = get-azuregraph -Token $authDetails.Token -GraphRequest $GraphRequest

  $CredentialTypes = @(
   @{Property="passwordCredentials";Type="Key"},
   @{Property="keyCredentials";Type="Certificate"}
  )

  Write-Verbose "Getting All Key & Certificate Credentials"
  $ResultList = $AppList | Where-Object { $_.passwordCredentials -or $_.keyCredentials } | ForEach-Object {
   $App = $_

   Write-Verbose "Processing Tags for App Registration $($App.DisplayName)"
   $TagList = [PSCustomObject]@{}
   $DuplicateTagNames = @()
   $App.Tags | ForEach-Object {
    $TagParts = $_ -split ':', 2
    $TagName = $TagParts[0].Trim()
    $TagValue = if ($TagParts.Count -gt 1) { $TagParts[1].Trim() } else { '' }
    if ($TagList.PSObject.Properties.Name -contains $TagName) {
     $DuplicateTagNames += $TagName
    } else {
     $TagList | Add-Member -MemberType NoteProperty -Name $TagName -Value $TagValue
    }
   }
   if ($DuplicateTagNames.Count -gt 0) {
    Write-Warning "Duplicate tag(s) on App Registration '$($App.DisplayName)': $((($DuplicateTagNames | Select-Object -Unique) -join ', ')). Keeping the first value and skipping duplicates."
   }

   $KeyCount = ($App.passwordCredentials | Measure-Object).Count
   $CertificateCount = ($App.keyCredentials | Measure-Object).Count

   foreach ($CredentialType in $CredentialTypes) {
    foreach ($Credential in $App.($CredentialType.Property)) {
     $TimeUntilExpiration = (New-TimeSpan -Start $Date_Today -End $Credential.endDateTime).Days
     $Status = if ($TimeUntilExpiration -gt $MaxExpiration) {
      "Infinite"
     } elseif ($TimeUntilExpiration -ge $Expiration) {
      "OK for at least $Expiration days"
     } elseif ($TimeUntilExpiration -gt 0) {
      "Expiring in $TimeUntilExpiration days"
     } elseif ($TimeUntilExpiration -eq 0) {
      "Expires today"
     } else {
      "Expired"
     }

     [PSCustomObject]@{
      AppName = $App.DisplayName
      AppNotes = $App.notes
      AppTags = $TagList
      AppId = $App.appId
      AppCreatedOn = $App.createdDateTime
      AppAudience = $App.signInAudience
      SecretDescription = $Credential.displayName
      SecretCreatedOn = $Credential.startDateTime
      SecretExpiration = $Credential.endDateTime
      KeyCount = $KeyCount
      CertificateCount = $CertificateCount
      SecretType = $CredentialType.Type
      hint = $Credential.hint
      TimeUntilExpiration = $TimeUntilExpiration
      Status = $Status
      SecretCount = $KeyCount + $CertificateCount
     }
    }
   }
  }

  if ($ShowAll) {
   $ResultList | Sort-Object SecretExpiration
  } else {
   $ResultList | Sort-Object SecretExpiration | Where-Object { $_.TimeUntilExpiration -le [int]$Expiration }
  }

  Write-Verbose "Found $(@($ResultList.AppId | Select-Object -Unique).Count) App Registration with Secrets out of $($AppList.Count) total Apps"
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Set-AzureAppRegistrationTags { # Set Tag on App Registration, can add or overwrite existing (add no tags to list current tags)
 [CmdletBinding()]
 Param (
  [parameter(Mandatory = $true)][Alias("AppID","ID","DisplayName")]$Application,
  [string[]]$Tags, # Not mandatory to print tags if no tags are specified
  [switch]$Overwrite,
  [switch]$ShowResult,
  $Token
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $application = Get-AzureAppRegistration -Application $Application -Token $authDetails.Token -ErrorAction Stop

  if (-not $application) {
   Write-Error "Could not find an Application Registration with the specified identifier."
   return
  }

  $currentTags = $application.tags
  $hadTagsInitially = $true
  if ($currentTags -isnot [array]) {
   $currentTags = @()
   $hadTagsInitially = $false
  }

  Write-Host -ForegroundColor Cyan "Current Tags on `"$($application.displayName)`' (App Reg): $($currentTags -join ', ')"

  if (-not $PSBoundParameters.ContainsKey('Tags')) { return }

  $newTags = @()
  if (-not $Overwrite) {
   # Only tags using the "Key:Value" convention are eligible for replacement - plain tags (no colon) are just appended and deduplicated
   $NewTagKeys = $Tags | Where-Object { $_ -like "*:*" } | ForEach-Object { ($_ -split ':',2)[0] }
   $ConflictingTags = $currentTags | Where-Object { ($_ -like "*:*") -and (($_ -split ':',2)[0] -in $NewTagKeys) }
   $ReplaceConflicting = $true
   if ($ConflictingTags) {
    Write-Host -ForegroundColor Yellow "The following existing tags share the same Key as a new tag : $($ConflictingTags -join ', ')"
    $ReplaceConflicting = Question "Replace these tags instead of keeping both"
   }
   if ($ConflictingTags -and $ReplaceConflicting) {
    $newTags += $currentTags | Where-Object { $_ -notin $ConflictingTags }
   } else {
    $newTags += $currentTags
   }
  }
  $newTags += $Tags

  # Wrap the command in @() to ensure the result is always an array
  $newTags = @($newTags | Select-Object -Unique)

  $updateNeeded = $false
  if (-not $hadTagsInitially) {
   $updateNeeded = $true
  } else {
   $currentTagsSortedString = ($currentTags | Sort-Object) -join ','
   $newTagsSortedString = ($newTags | Sort-Object) -join ','
   if ($currentTagsSortedString -ne $newTagsSortedString) {
    $updateNeeded = $true
   }
  }

  if (-not $updateNeeded) {
   Write-Host -ForegroundColor Magenta "Tags are already up to date."
   return
  }

  Write-Host -ForegroundColor Cyan "Setting new tags to: $($newTags -join ', ')"
  $updateUri = "https://graph.microsoft.com/v1.0/applications/$($application.id)"
  $updateBody = @{ tags = $newTags } | ConvertTo-Json
  Get-AzureGraph -Token $authDetails.Token -GraphRequest $updateUri -Method PATCH -Body $updateBody -ErrorAction Stop
  Write-Host -ForegroundColor Green "Tags updated successfully."

  if ($ShowResult) {
   $finalApp = Get-AzureGraph -Token $authDetails.Token -GraphRequest $updateUri -ErrorAction Stop
   Write-Host -ForegroundColor Cyan "New Tags: $($finalApp.tags -join ', ')"
  }
 } catch {
  $errorDetailsMessage = $_.ErrorDetails.Message
  if (-not [string]::IsNullOrWhiteSpace($errorDetailsMessage)) {
   $parsedErrorMessage = $errorDetailsMessage | ConvertFrom-Json -ErrorAction SilentlyContinue
   if ($parsedErrorMessage -and $parsedErrorMessage.error.message) {
    $ConvertedErrorMessage = $parsedErrorMessage.error.message
   } else {
    $ConvertedErrorMessage = $errorDetailsMessage
   }
  } else {
   $ConvertedErrorMessage = $_.Exception.Message
  }
  Write-Error "An error occurred during the Graph API operation: $ConvertedErrorMessage"
 }
}

Function Set-AzureAppRegistrationAcceptMappedClaims { # Set acceptMappedClaims and requestedAccessTokenVersion on an App Registration
 [CmdletBinding()]
 Param (
  [parameter(Mandatory = $true)][Alias("ID")]$Application,
  [bool]$AcceptMappedClaims = $true,
  [ValidateSet(1,2)][int]$AccessTokenAcceptedVersion = 2,
  $Token
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $AppInfo = Get-AzureAppRegistration -Application $Application -Token $authDetails.Token -ValuesToShow "id,appId,displayName" -ErrorAction Stop
  if (!$AppInfo.ID) { Throw "Application not found: $Application" }
  Write-Verbose "Found App with Object ID $($AppInfo.ID)"

  $Body = @{
   api = @{
    acceptMappedClaims = $AcceptMappedClaims
    requestedAccessTokenVersion = $AccessTokenAcceptedVersion
   }
  } | ConvertTo-Json -Depth 10

  $GraphRequest = "https://graph.microsoft.com/v1.0/applications/$($AppInfo.ID)"
  Write-Verbose "Patching application using object ID endpoint $GraphRequest"
  Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphRequest -Method PATCH -Body $Body -ErrorAction Stop | Out-Null
  Write-Host -ForegroundColor Green "Updated App Registration $($AppInfo.displayName) [$($AppInfo.appId)]"
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureAppRegistrationSecrets { # Get Azure App Registration Secret
 Param (
  [parameter(Mandatory=$true,ParameterSetName="Application")][Alias("AppRegistration","AppRegistrationID","AppRegistrationName","AppRegistrationObjectID")][string]$Application,
  [switch]$Count,
  $Token
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  Write-Verbose "Getting Application Details using Token"
  $AppRegistrationInfo = Get-AzureAppRegistration -Application $Application -ValuesToShow "id,appId,displayName" -Token $authDetails.Token

  $SecretRequest = "https://graph.microsoft.com/beta/applications/$($AppRegistrationInfo.ID)"
  $FederatedCredRequest = "https://graph.microsoft.com/beta/applications/$($AppRegistrationInfo.ID)/federatedIdentityCredentials"

  $AppinfoFull = Get-AzureGraph -Token $authDetails.Token -GraphRequest $SecretRequest -ErrorAction Stop
  $FederatedCredentialFull = Get-AzureGraph -Token $authDetails.Token -GraphRequest $FederatedCredRequest -ErrorAction Stop

  # Normalize result shape from Get-AzureGraph (array for collection endpoints, object for direct resources).
  if ($null -eq $FederatedCredentialFull) {
   $FederatedCredential = @()
  } elseif ($FederatedCredentialFull -is [System.Array]) {
   $FederatedCredential = @($FederatedCredentialFull)
  } else {
   $FederatedCredential = @($FederatedCredentialFull)
  }
  $AppInfo = $AppInfoFull | Select-Object AppId,ID,displayName,passwordCredentials,keyCredentials
  # Merge Data
  $AppInfo | Add-Member -Name FederatedCredential -Value $FederatedCredential -MemberType NoteProperty

  # Add a normalized secret list and a compact summary.
  $CertificateSecrets = @($AppInfo.keyCredentials | Where-Object { $_ })
  $ClientSecrets = @($AppInfo.passwordCredentials | Where-Object { $_ })
  $FederatedSecrets = @($AppInfo.FederatedCredential | Where-Object { $_ })

  $Secrets = @()
  $Secrets += $CertificateSecrets | ForEach-Object {
   [pscustomobject]@{
    SecretType = "Certificate"
    KeyId = $_.KeyId
    DisplayName = $_.DisplayName
    StartDateTime = $_.StartDateTime
    EndDateTime = $_.EndDateTime
    Usage = $_.Usage
    CustomKeyIdentifier = $_.CustomKeyIdentifier
    Raw = $_
   }
  }
  $Secrets += $ClientSecrets | ForEach-Object {
   [pscustomobject]@{
    SecretType = "Client secret"
    KeyId = $_.KeyId
    DisplayName = $_.DisplayName
    StartDateTime = $_.StartDateTime
    EndDateTime = $_.EndDateTime
    Hint = $_.Hint
    Raw = $_
   }
  }
  $Secrets += $FederatedSecrets | ForEach-Object {
   [pscustomobject]@{
    SecretType = "Federated credential"
    KeyId = if ($_.KeyId) { $_.KeyId } else { $_.Id }
    DisplayName = if ($_.DisplayName) { $_.DisplayName } else { $_.Name }
    StartDateTime = $_.StartDateTime
    EndDateTime = $_.EndDateTime
    Description = $_.Description
    Issuer = $_.Issuer
    Subject = $_.Subject
    Audiences = ($_.Audiences -join ",")
    Raw = $_
   }
  }

  $SecretSummary = [pscustomobject]@{
  Certificates = $CertificateSecrets.Count
  ClientSecrets = $ClientSecrets.Count
  FederatedCredentials = $FederatedSecrets.Count
   Total = $Secrets.Count
  }

  $AppInfo | Add-Member -MemberType NoteProperty -Name "Secrets" -Value $Secrets
  $AppInfo | Add-Member -MemberType NoteProperty -Name "SecretSummary" -Value $SecretSummary

  if ($Count) {
  $KeyCount = $SecretSummary.Total
   return $KeyCount
  } else {
   Return $AppInfo
  }
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureAppRegistrationSecret { # Add Secret to App (Token)
 [CmdletBinding()]
 Param (
  [Alias("AppRegistration")][parameter(Mandatory=$true)]$Application, # Accepts App Registration Name or AppID (GUID)
  $SecretDescription = "Automatically Generated by $env:username",
  $AppMonths = "6",
  [switch]$ShowObjectID,
  [switch]$Force,
  $Token
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $AppInfo = Get-AzureAppRegistration -Application $Application -Token $authDetails.Token -ErrorAction Stop
  if (!$AppInfo.ID) { Throw "Application not found: $Application" } else { Write-Verbose "Found App with Object ID $($AppInfo.ID)" }
  if ($(Get-AzureAppRegistrationSecrets -Application $AppInfo.AppID -Count -Token $authDetails.Token) -gt 1) {
   write-host -ForegroundColor "Red" -Object "There is already more than 1 Key for this App $($AppInfo.displayName) ($($AppInfo.AppID)), remove existing keys to have maximum 1 before renewing"
   if (! $Force) { return }
  }

  # Parameters
  $AppObjectId = $AppInfo.ID
  $AppName = $AppInfo.displayName

  $GraphURL = "https://graph.microsoft.com/v1.0/applications/$AppObjectId/addPassword"

  $params = @{
   passwordCredential = @{
    "displayName" = $SecretDescription
    "endDateTime" = Format-Date($((Get-Date).AddMonths($AppMonths)))
   }
  }
  $ParamJson = $params | ConvertTo-Json
  $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphURL -Method POST -Body $ParamJson

  $Result | Add-Member -Name ApplicationID -Value $AppInfo.AppID -MemberType NoteProperty
  $Result | Add-Member -Name ApplicationObjectID -Value $AppObjectId -MemberType NoteProperty
  $Result | Add-Member -Name ApplicationDisplayName -Value $AppName -MemberType NoteProperty
  if ($Global:TenantID) {
   $Result | Add-Member -Name TenantID -Value $Global:TenantID -MemberType NoteProperty
   $Result | Add-Member -Name Description -Value $SecretDescription -MemberType NoteProperty
  }

  # Remove uneeded data
  $Result = $Result | Select-Object -ExcludeProperty customKeyIdentifier,'@odata.context',hint,keyId -Property TenantID,ApplicationDisplayName,
   ApplicationID,ApplicationObjectID,
    @{Name="Secret";Expression={$_.secretText}}, Description,
    @{Name="Secret_Start_Date";Expression={$_.startDateTime}},
    @{Name="Secret_End_Date";Expression={$_.endDateTime}}
  if ( ! $ShowObjectID) { $Result = $Result | Select-Object -ExcludeProperty ApplicationObjectID }

  # Print Result
  $Result

 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureAppRegistrationFederatedCredential { # Add Federated Credential to App (Token), currently supports Managed Identity (User Assigned)
 [CmdletBinding()]
 Param (
  [Alias("AppRegistration")][parameter(Mandatory=$true)]$Application, # Accepts App Registration Name or AppID (GUID)
  [parameter(Mandatory=$true)][String]$ManagedIdentity, # Name, AppID or ObjectID (GUID) of the User Assigned Managed Identity, resolved via Get-AzureServicePrincipal
  [parameter(Mandatory=$true)][String]$Description,
  [switch]$ShowObjectID,
  $Token # Graph Token
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $AppInfo = Get-AzureAppRegistration -Application $Application -Token $authDetails.Token -ErrorAction Stop
  if (!$AppInfo.ID) { Throw "Application not found: $Application" } else { Write-Verbose "Found App with Object ID $($AppInfo.ID)" }

  $MISP = Get-AzureServicePrincipal -Application $ManagedIdentity -Token $authDetails.Token -ErrorAction Stop
  if ($MISP.servicePrincipalType -ne "ManagedIdentity") { Throw "Service Principal $ManagedIdentity is not a Managed Identity" }
  $PrincipalId = $MISP.id
  $MIName = $MISP.displayName
  $MITenantId = $authDetails.Token.token_converted.tid
  $MIResourceGroup = $null
  $MISubscriptionId = $null
  $ArmId = @($MISP.alternativeNames) | Where-Object { $_ -like "/subscriptions/*" } | Select-Object -First 1
  if ($ArmId -match "^/subscriptions/([^/]+)/resourceGroups/([^/]+)/") {
   $MISubscriptionId = $Matches[1]
   $MIResourceGroup = $Matches[2]
  }
  if (!$PrincipalId -or !$MITenantId) { Throw "Unable to retrieve principalId / tenantId of Managed Identity $MIName" }

  # Check for an existing credential with the same name
  $AppObjectId = $AppInfo.ID
  $GraphURL = "https://graph.microsoft.com/v1.0/applications/$AppObjectId/federatedIdentityCredentials"
  $Existing = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphURL -ErrorAction Stop | Where-Object { $_.name -eq $MIName })
  if ($Existing.Count -gt 0) { Throw "A federated credential named $MIName already exists on $($AppInfo.displayName)" }

  $params = @{
   name = $MIName
   issuer = "https://login.microsoftonline.com/$MITenantId/v2.0"
   subject = $PrincipalId
   audiences = @("api://AzureADTokenExchange")
   description = $Description
  }
  $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphURL -Method POST -Body ($params | ConvertTo-Json) -ErrorAction Stop

  $Result = [pscustomobject]@{
   TenantID = $MITenantId
   ApplicationDisplayName = $AppInfo.displayName
   ApplicationID = $AppInfo.AppID
   ApplicationObjectID = $AppObjectId
   CredentialName = $Result.name
   CredentialID = $Result.id
   Issuer = $Result.issuer
   Subject = $Result.subject
   Audiences = ($Result.audiences -join ",")
   Description = $Result.description
   ManagedIdentity = $MIName
   ManagedIdentityResourceGroup = $MIResourceGroup
   SubscriptionID = $MISubscriptionId
  }
  if (! $ShowObjectID) { $Result = $Result | Select-Object -ExcludeProperty ApplicationObjectID }
  $Result

 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureAppRegistrationCertificate { # Add Certificate to App (Token)
 [CmdletBinding()]
 Param (
  [Alias("AppRegistration")][parameter(Mandatory=$true)]$Application, # Accepts App Registration Name or AppID (GUID)
  [parameter(Mandatory=$true)]$Certificate, # Accepts a X509Certificate2 object, a path to a .cer/.crt/.pfx file (public key only), or a Base64 DER-encoded string
  $CertificateDescription,
  [switch]$ShowObjectID,
  [switch]$Force,
  $Token
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $AppInfo = Get-AzureAppRegistration -Application $Application -ValuesToShow "id,appId,displayName,keyCredentials" -Token $authDetails.Token -ErrorAction Stop
  if (!$AppInfo.ID) { Throw "Application not found: $Application" } else { Write-Verbose "Found App with Object ID $($AppInfo.ID)" }

  $ExistingCertificates = @($AppInfo.keyCredentials | Where-Object { $_ })
  if ($ExistingCertificates.Count -gt 1) {
   write-host -ForegroundColor "Red" -Object "There is already $($ExistingCertificates.Count) Certificate(s) for this App $($AppInfo.displayName) ($($AppInfo.AppID)), remove existing certificates or use -Force to add another one"
   if (! $Force) { return }
  }

  # Normalize input Certificate (object, file path, or Base64 string) to a X509Certificate2 object
  if ($Certificate -is [System.Security.Cryptography.X509Certificates.X509Certificate2]) {
   $CertObject = $Certificate
  } elseif ($Certificate -is [string] -and (Test-Path $Certificate)) {
   $CertObject = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (Resolve-Path $Certificate).Path
  } elseif ($Certificate -is [string]) {
   $CertBytes = [System.Convert]::FromBase64String(($Certificate -replace "-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s",""))
   $CertObject = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (,$CertBytes)
  } else {
   Throw "Unsupported Certificate parameter type, provide a X509Certificate2 object, a file path, or a Base64 DER-encoded string"
  }

  if (! $CertificateDescription) { $CertificateDescription = $CertObject.Subject }

  # Parameters
  $AppObjectId = $AppInfo.ID
  $AppName = $AppInfo.displayName

  $GraphURL = "https://graph.microsoft.com/v1.0/applications/$AppObjectId"

  $NewKeyCredential = @{
   type = "AsymmetricX509Cert"
   usage = "Verify"
   key = [System.Convert]::ToBase64String($CertObject.GetRawCertData())
   displayName = $CertificateDescription
  }

  # Existing certificates must be resent as-is (without their private 'key') so Graph keeps them instead of removing them.
  $params = @{
   keyCredentials = @($ExistingCertificates + $NewKeyCredential)
  }
  $ParamJson = $params | ConvertTo-Json -Depth 10
  Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphURL -Method PATCH -Body $ParamJson -ErrorAction Stop | Out-Null

  if ($Global:TenantID) { $AppInfo | Add-Member -Name TenantID -Value $Global:TenantID -MemberType NoteProperty -Force }

  # Trust the PATCH and build the result from the request/certificate itself rather than re-fetching, which is too fast and returns incomplete/unreplicated data.
  $Result = [pscustomobject]@{
   TenantID               = $Global:TenantID
   ApplicationDisplayName = $AppName
   ApplicationID          = $AppInfo.AppID
   ApplicationObjectID    = $AppObjectId
   Certificate_DisplayName = $CertificateDescription
   Certificate_Thumbprint = $CertObject.Thumbprint
   Certificate_Start_Date = $CertObject.NotBefore
   Certificate_End_Date   = $CertObject.NotAfter
  }
  if ( ! $ShowObjectID) { $Result = $Result | Select-Object -ExcludeProperty ApplicationObjectID }

  # Print Result
  $Result

 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureAppRegistrationRedirectURI { # Add Redirect URI to App Registration without removing existing values
 [CmdletBinding()]
 Param (
  [Alias("AppRegistration")][parameter(Mandatory=$true)]$Application, # Accepts App Registration Name or AppID (GUID)
  [parameter(Mandatory=$true)]$RedirectURI, # Single value, array, or pasted string split by newline/comma/semicolon
  [ValidateSet("WEB","SPA","PublicClient")]
  [string]$Platform = "WEB",
  $Token
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $AppInfo = Get-AzureAppRegistration -Application $Application -Token $authDetails.Token -ErrorAction Stop
  if (!$AppInfo.ID) { Throw "Application not found: $Application" } else { Write-Verbose "Found App with Object ID $($AppInfo.ID)" }

  # Normalize input list to support single value, array, multiline paste, CSV, and semicolon lists.
  $RedirectCandidates = @()
  foreach ($RedirectItem in @($RedirectURI)) {
   if ($null -eq $RedirectItem) { continue }
   $RedirectItemString = "$RedirectItem".Trim()
   if (-not $RedirectItemString) { continue }
   $RedirectCandidates += ($RedirectItemString -split "[\r\n,;]+")
  }
  $RedirectCandidates = @($RedirectCandidates | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
  if ($RedirectCandidates.Count -eq 0) { Throw "No valid Redirect URI value provided" }

  # Use PublicClient for Mobile/Desktop, Android, and IOS redirect URIs.
  switch ($Platform) {
   "WEB" { $TargetProperty = "web" }
   "SPA" { $TargetProperty = "spa" }
   "PublicClient" { $TargetProperty = "publicClient" }
   default { Throw "Unsupported platform: $Platform" }
  }

  switch ($TargetProperty) {
   "web" { $ExistingRedirectUris = @($AppInfo.web.redirectUris | Where-Object { $_ }) }
   "spa" { $ExistingRedirectUris = @($AppInfo.spa.redirectUris | Where-Object { $_ }) }
   "publicClient" { $ExistingRedirectUris = @($AppInfo.publicClient.redirectUris | Where-Object { $_ }) }
   default { Throw "Unsupported target property: $TargetProperty" }
  }

  $MergedRedirectUris = @($ExistingRedirectUris + $RedirectCandidates | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
  $AddedRedirectUris = @($MergedRedirectUris | Where-Object { $_ -notin $ExistingRedirectUris })

  if ($AddedRedirectUris.Count -eq 0) {
   Write-Host -ForegroundColor "Magenta" -Object "All provided Redirect URI values already exist on '$($AppInfo.displayName)' for platform '$Platform'"
  } else {
   $Body = @{ $TargetProperty = @{ redirectUris = @($MergedRedirectUris) } } | ConvertTo-Json -Depth 10 -Compress
   Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/applications/$($AppInfo.ID)" -Method PATCH -Body $Body -ErrorAction Stop | Out-Null
   Write-Host -ForegroundColor "Green" -Object "Added $($AddedRedirectUris.Count) Redirect URI value(s) to '$($AppInfo.displayName)' for platform '$Platform'"
  }

  [pscustomobject]@{
   ApplicationDisplayName = $AppInfo.displayName
   ApplicationID = $AppInfo.AppID
   ApplicationObjectID = $AppInfo.ID
   Platform = $Platform
   Target = $TargetProperty
   AddedRedirectUris = @($AddedRedirectUris)
   RedirectUris = @($MergedRedirectUris)
  }
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Remove-AzureAppRegistrationSecret { # Remove Secret to App (uses Rest API / Removal) - Not working for Certificate because of requirement for 'Proof'
 Param (
  $Token,
  [parameter(Mandatory=$true,ParameterSetName="AppRegistrationID")]$AppRegistrationID,
  [parameter(Mandatory=$true,ParameterSetName="AppRegistrationName")]$AppRegistrationName,
  [parameter(Mandatory=$true,ParameterSetName="AppRegistrationObjectID")]$AppRegistrationObjectID,
  [parameter(Mandatory=$true)]$KeyID,
  [ValidateSet("Secret","Certificate")]$KeyType = "Secret"
 )
 Try {

 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

 if (! $AppRegistrationObjectID) {
  if (!$AppRegistrationID) {$AppRegistrationID = (Get-AzureAppRegistration -DisplayName $AppRegistrationName -Token $authDetails.Token).AppID}
  # Parameters
  $AppRegistrationObjectID = (Get-AzureAppRegistration -Application $AppRegistrationID -Token $authDetails.Token).id
 }

 if ($KeyType -eq  "Secret") {
  $RemovalFunction = "removePassword"
 } else {
  $RemovalFunction = "removeKey"
 }

 $Body = (@{
  "keyId" = "$KeyID"
 })

 $BodyJSON = $Body | ConvertTo-JSON -Depth 6

  Get-AzureGraph -GraphRequest "/applications/$AppRegistrationObjectID/$RemovalFunction" -Method 'POST' -Body $BodyJSON -Token $authDetails.Token

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Remove-AzureAppregistrationSecretAllButOne { # Removes all but last secret on app registration (only works with Secrets, not certificates)
 Param (
  [parameter(Mandatory=$true)]$Token,
  [parameter(Mandatory=$true,ParameterSetName="AppRegistrationID")]$AppRegistrationID,
  [parameter(Mandatory=$true,ParameterSetName="AppRegistrationName")]$AppRegistrationName,
  [parameter(Mandatory=$true,ParameterSetName="AppRegistrationObjectID")]$AppRegistrationObjectID,
  [switch]$NoConfirm
  )

 try {

  # Check Token status
  if (! $(Assert-IsTokenLifetimeValid -Token $Token -ErrorAction Stop) ) { Throw "Token is invalid, provide a valid token" }
  $CurrentDate = Get-Date

  # Get Param to send them to sub functions
  $AppInfoParam = $PSBoundParameters
  $AppInfoParam.Remove('KeyType') | Out-Null
  $AppInfoParam.Remove('NoConfirm') | Out-Null
  $AppInfo = Get-AzureAppRegistrationSecrets @AppInfoParam
  $SecretInfo = $AppInfo.passwordCredentials

  # Check current secret count
  if ($SecretInfo.count -eq "1") { Throw "Only one secret is available on Application $($AppInfo.displayName) ($($AppInfo.AppID))" }

  # Create list of Secret excluding the newest one
  $LatestSecret = ($SecretInfo | Sort-Object endDateTime)[-1]
  $OldSecrets = $SecretInfo | Where-Object keyId -ne $LatestSecret.keyid

  # Loop through all values and ask for confirmation
  $OldSecrets | ForEach-Object {
   # Print status
   if ($_.endDateTime -le $CurrentDate) {
    $ColorMsg = "Green"
    $TextMsg = "expired on"
    $DefaultChoice = "0"
   } else {
    $ColorMsg = "Red"
    $TextMsg = "will expire on"
    $DefaultChoice = "1"
   }
   Write-host -ForegroundColor $ColorMsg -Object "Will remove the secret $($_.KeyID) [$($_.displayName)] from App $($AppInfo.displayName) that $TextMsg $($_.endDateTime)"
   # If confirmation is required ask for confirmation
   if (! $NoConfirm ) {
    $Answer = Question "Please confirm removal" -defaultChoice $DefaultChoice
    if (! $Answer) {write-host -foregroundcolor "Yellow" "Cancelled" ; return}
   }
   # Remove secret one by one
   Remove-AzureAppRegistrationSecret -Token $Token -AppRegistrationID $AppInfo.AppID -KeyID $_.KeyID
  }
 } Catch {
  write-host -foregroundcolor "Red" -Object $Error[0]
 }
}
Function Get-AzureAppRegistrationAPIExposed { # List Service Principal Exposed API (Equivalent of portal 'Expose an API' values)
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory=$true)][Alias("ID")][string]$Application,
  [switch]$HideGUID,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $AppInfo = Get-AzureAppRegistration -Application $Application -ValuesToShow "id,appId,displayName,api" -Token $authDetails.Token -ErrorAction Stop
  if (!$AppInfo.ID) { Throw "Application not found: $Application" } else { Write-Verbose "Found App with Object ID $($AppInfo.ID)" }

  $Result = @($AppInfo.api.oauth2PermissionScopes) | Select-Object `
   @{Name="AppName";Expression={$AppInfo.DisplayName}},
   @{Name="AppID";Expression={$AppInfo.AppID}},
   *

  if ($HideGUID) { $Result | Select-Object -ExcludeProperty *ID } else { $Result }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureAppRegistrationAppRoles { # List App Roles defined on an App Registration - Uses Get-AzureAppRegistration
 Param (
 [parameter(Mandatory=$true)][Alias("ID")]$Application,
 [switch]$HideGUID,
 $Token
)
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $AppInfo = Get-AzureAppRegistration -Application $Application -Token $authDetails.Token -ErrorAction Stop
  if (!$AppInfo.ID) { Throw "Application not found: $Application" } else { Write-Verbose "Found App with Object ID $($AppInfo.ID)" }

  $AppRoles = $AppInfo | Select-Object -ExpandProperty appRoles
  $Result = $AppRoles | Select-Object -Property @{Name="AppName";Expression={$AppInfo.DisplayName}},@{Name="AppID";Expression={$AppInfo.AppID}},*

  if ($HideGUID) { $Result | Select-Object -ExcludeProperty *ID } else { $Result }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureAppRegistrationAppRoles { # Add Azure AppRegistrationAppRoles, careful, by default it will overwrite existing
 [CmdletBinding(DefaultParameterSetName="IndividualRole")]
 Param (
  # Parameters mandatory in ALL sets
  [parameter(Mandatory = $true)][Alias("AppRegistrationObjectID")][string]$Application, # App Registration AppID (client ID), Object ID, or Display Name

  [parameter(Mandatory = $true)]$Token,

  # --- Parameter Set 1: IndividualRole ---
  [parameter(Mandatory = $true, ParameterSetName = "IndividualRole")][string]$Description,
  [parameter(Mandatory = $true, ParameterSetName = "IndividualRole")][string]$DisplayName,
  [parameter(Mandatory = $true, ParameterSetName = "IndividualRole")][string]$Value,

  [parameter(ParameterSetName = "IndividualRole")][ValidateSet("User", "Application", "Both")][string]$allowedMemberTypes = "User",

  # --- Parameter Set 2: RoleList ---
  [parameter(Mandatory = $true, ParameterSetName = "RoleList")][object[]]$AppRoleList,
  # Example to Copy Role : $RoleList = Get-AzureAppRegistrationAppRoles -Application $AppName -Token $AppToken | select-object description,displayName,value,allowedMemberTypes,@{name="isEnabled";expression={$true}},@{name="id";expression={([guid]::NewGuid()).guid}}
  # To Create an object From CSV : $New_Roles = import-csv FILENAME.csv | ForEach-Object {[PSCustomObject]@{description = $_.Role ; displayName = $_.Role ; value = $_.Role ; allowedMemberTypes = @('User') ; isEnabled = $true ; id = ([guid]::NewGuid()).Guid }}
  # From list of roles : $New_Roles = "MGappUser","TemplateEditor","FrontendPublisher","PushnotificationManager","MonitoringAccess" | ForEach-Object {[PSCustomObject]@{description = $_ ; displayName = $_ ; value = $_ ; allowedMemberTypes = @('User') ; isEnabled = $true ; id = ([guid]::NewGuid()).Guid }}
  [Switch]$Overwrite
 )
 Try {
  # You can check which parameter set was used inside your function like this:
  Write-Output "The active parameter set is: $($PSCmdlet.ParameterSetName)"

  Write-Verbose "Getting Token information"
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  $header = $authDetails.Header
  $AppInfo = Get-AzureAppRegistration -Application $Application -Token $authDetails.Token -ErrorAction Stop
  if (!$AppInfo.ID) { Throw "Application not found: $Application" } else { Write-Verbose "Found App with Object ID $($AppInfo.ID)" }
    $AppRegistrationObjectID = $AppInfo.ID

  # Get existing roles for merge/disable operations
  $ExistingRoles = @()
  if (-not $Overwrite) {
   Write-Verbose "Getting existing roles for merge operation"
   $ExistingRoles = get-azureappregistrationappRoles -ID $AppRegistrationObjectID -Token $authDetails.Token
  }

  if ($AppRoleList) {
   Write-Verbose "Adding Role List"
   $RolesToApply = @()

   if (-not $Overwrite) {
    Write-Verbose "Merging: keeping ALL existing roles and adding new ones"
    # Keep ALL existing roles unchanged (preserving IDs, state, membertypes)
    foreach ($ExistingRole in $ExistingRoles) {
     $RolesToApply += [PSCustomObject]@{
      description        = $ExistingRole.description
      displayName        = $ExistingRole.displayName
      value              = $ExistingRole.value
      allowedMemberTypes = $ExistingRole.allowedMemberTypes
      isEnabled          = $ExistingRole.isEnabled
      id                 = $ExistingRole.id
     }
    }
   }

   # Add new roles (only when not overwriting, or when overwriting with explicit flag)
   $RolesToApply += $AppRoleList

   $body = @{
    appRoles = @($RolesToApply)
   }| ConvertTo-Json -Depth 10
  } else {
   Write-Verbose "Adding Individual Role. Checking Member Type"
   if ($allowedMemberTypes -eq 'Both') { $allowedMemberTypes = "User","Application" }
   $RolesToApply = @()

   if (-not $Overwrite) {
    Write-Verbose "Merging existing roles with new individual role"
    $RolesToApply = @($ExistingRoles | ForEach-Object {
     [PSCustomObject]@{
      description        = $_.description
      displayName        = $_.displayName
      value              = $_.value
      allowedMemberTypes = $_.allowedMemberTypes
      isEnabled          = $_.isEnabled
      id                 = $_.id
     }
    })
   }

   $RolesToApply += @{
    allowedMemberTypes = @($allowedMemberTypes)
    description         = $Description
    displayName         = $DisplayName
    id                  = [guid]::NewGuid()
    isEnabled           = $true
    value               = $Value
   }

   $body = @{
    appRoles = @($RolesToApply)
   } | ConvertTo-Json -Depth 10
  }

  if ($Overwrite) {
   Write-Verbose "Overwrite flag set, disabling existing roles first"
   $AppRoleToRemove = get-azureappregistrationappRoles -ID $AppRegistrationObjectID -Token $authDetails.Token | ForEach-Object {[PSCustomObject]@{description = $_.description ; displayName = $_.displayName ; value = $_.value ; allowedMemberTypes = $_.allowedMemberTypes ; isEnabled = $false ; id = $_.id }}
   $RemovalBody = @{ appRoles = @( $AppRoleToRemove ) }| ConvertTo-Json -Depth 10
   Write-Verbose "Overwrite flag set, sending disable request"
   Invoke-RestMethod -Method Patch -Uri "https://graph.microsoft.com/v1.0/applications/$AppRegistrationObjectID" -Headers $header -Body $RemovalBody
  }

  Write-Verbose "Running Patch command"
  Invoke-RestMethod -Method Patch -Uri "https://graph.microsoft.com/v1.0/applications/$AppRegistrationObjectID" -Headers $header -Body $body

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Remove-AzureAppRegistration { # Remove Azure App Registration | Service Principal should be removed at the same time
 [CmdletBinding(SupportsShouldProcess=$true)]
 Param (
  [parameter(Mandatory=$true)]$AppRegistration, # Name or AppID (Client ID)
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $Header = $authDetails.Header

  # BLOCK 1 - Resolve App Registration (Need the 'id' -> Object ID)
  $AppObj = $null

  if (Assert-IsGUID $AppRegistration) {
   Write-Verbose "Input is a GUID. Checking if it is an AppID (Client ID)..."
   # Try to find by AppID first (Most common input)
   $Uri = "https://graph.microsoft.com/v1.0/applications(appId='$AppRegistration')"
   $AppObj = Invoke-RestMethod -Headers $Header -Method Get -Uri $Uri -ErrorAction SilentlyContinue

   if (-not $AppObj) {
    Write-Verbose "Not found by AppID. Checking if it is an Object ID..."
    $Uri = "https://graph.microsoft.com/v1.0/applications/$AppRegistration"
    $AppObj = Invoke-RestMethod -Headers $Header -Method Get -Uri $Uri -ErrorAction SilentlyContinue
   }
  } else {
   Write-Verbose "Input is a Name. Searching for DisplayName..."
   $Uri = "https://graph.microsoft.com/v1.0/applications?`$filter=displayName eq '$AppRegistration'"
   $Response = Invoke-RestMethod -Headers $Header -Method Get -Uri $Uri
   if ($Response.value.Count -gt 1) {
    Throw "Multiple apps found with name '$AppRegistration'. Please use the AppID (GUID)."
   }
   $AppObj = $Response.value[0]
  }

  if (-not $AppObj) { Throw "App Registration '$AppRegistration' not found." }

  $ObjectId = $AppObj.id
  $AppId = $AppObj.appId
  $DisplayName = $AppObj.displayName

  Write-Verbose "Found App Registration: '$DisplayName' (AppID: $AppId | ObjectID: $ObjectId)"

  # BLOCK 2 - Check for Service Principal (Informational)
  # When deleting an App Registration, the SP is deleted automatically.
  # We just check here to inform the user.
  $SpUri = "https://graph.microsoft.com/v1.0/servicePrincipals(appId='$AppId')"
  $SpObj = Invoke-RestMethod -Headers $Header -Method Get -Uri $SpUri -ErrorAction SilentlyContinue

  if ($SpObj) {
   Write-Verbose "Related Service Principal found (OID: $($SpObj.id)). It will be automatically deleted."
  } else {
   Write-Verbose "No related Service Principal found."
  }

  # BLOCK 3 - Delete
  if ($PSCmdlet.ShouldProcess("App: $DisplayName ($AppId)", "Delete App Registration and related Service Principal")) {
   Write-Verbose "Executing Delete request..."
   $DeleteUri = "https://graph.microsoft.com/v1.0/applications/$ObjectId"
   Invoke-RestMethod -Headers $Header -Method Delete -Uri $DeleteUri

   Write-Host -ForegroundColor "Green" "Successfully deleted App Registration '$DisplayName'"
  }

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
#endregion SECTION : App Registration, Service Principal creation
#region SECTION : Service Principal (Enterprise Applications) [Only]

Function Get-AzureServicePrincipal { # Get Service Principal, either specific or via filter
 [CmdletBinding(DefaultParameterSetName = 'Filter')]
 Param (
  # Parameters part of all sets
  [Parameter(Mandatory = $false, HelpMessage = 'A security token is required.')]
  $Token,
  [Switch]$Fast,
  [Parameter(ParameterSetName = 'Application', Mandatory = $true, HelpMessage = 'Specify the Application (GUID, AppID, ObjectID, or Display Name).')][string]$Application,
  [Parameter(ParameterSetName = 'Application', HelpMessage = 'When Application is a GUID, prioritize ObjectID over AppID for lookup.')][switch]$PriorityObjectID,
  [Parameter(ParameterSetName = 'GetByAppID', Mandatory = $true, HelpMessage = 'Specify the Application ID.')][string]$AppID,
  [Parameter(ParameterSetName = 'GetByID', Mandatory = $true, HelpMessage = 'Specify the Object ID.')][string]$ID,
  [Parameter(ParameterSetName = 'GetByDisplayName', Mandatory = $true, HelpMessage = 'Specify the Display Name.')][string]$DisplayName,
  # --- Filter Parameter Set ---
  [Parameter(ParameterSetName = 'Filter', HelpMessage = 'Filter on URL of Service Principals.')]$URLFilter,
  [Parameter(ParameterSetName = 'Filter', HelpMessage = 'Filter on Name of Service Principals.')]$NameFilter, # Filter must not contain wildcards, it will search value automatically
  [Parameter(ParameterSetName = 'Filter', HelpMessage = 'Raw OData filter expression applied on Graph query.')][string]$GraphFilter,
  [Parameter(Mandatory = $false, HelpMessage = 'A comma-separated list of properties to display.')]$ValuesToShow = "*",
  [switch]$SearchExternalOrgIDNames
 )

 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # --- Script Body ---
  # You can determine which parameter set was used and branch your logic accordingly.
  Write-Verbose "The active parameter set is: $($PSCmdlet.ParameterSetName)"

  $Result = $null

  switch ($PSCmdlet.ParameterSetName) {
   'Filter' {
     Write-Verbose "Running in Filter mode."
     if ($URLFilter) { Write-Verbose "URLFilter: $URLFilter" }
     if ($NameFilter) { Write-Verbose "NameFilter: $NameFilter" }
     if ($GraphFilter) { Write-Verbose "GraphFilter: $GraphFilter" }
     Write-Verbose "ValuesToShow: $ValuesToShow"
     $ApplyClientSideURLFilter = [bool]$URLFilter
     # Colums to select # For fast : id,appId,displayName,servicePrincipalType
     $Arguments += "?`$select=$ValuesToShow"

     $GraphFilterList = @()
     if ($GraphFilter) {
      $GraphFilterList += "($GraphFilter)"
     }
     if ($URLFilter) {
      $EscapedURLFilter = $URLFilter.Replace("'","''")
      $URLPrefixes = @()
      if ($EscapedURLFilter -match '^https?://') {
       $URLPrefixes += $EscapedURLFilter
      } else {
       $URLPrefixes += "https://$EscapedURLFilter"
       $URLPrefixes += "http://$EscapedURLFilter"
      }

      Write-Verbose "URLFilter pre-filter: querying applications redirectUris before servicePrincipals query."
      $URLFilterAppIds = @()
      $RedirectURIPaths = @("web/redirectUris","spa/redirectUris","publicClient/redirectUris")
      foreach ($RedirectURIPath in $RedirectURIPaths) {
       foreach ($URLPrefix in $URLPrefixes) {
        try {
         $AppURLFilter = "$RedirectURIPath/any(uri:startswith(uri,'$URLPrefix'))"
         $EncodedAppURLFilter = [System.Uri]::EscapeDataString($AppURLFilter)
         $AppURLFilterRequest = "https://graph.microsoft.com/v1.0/applications?`$select=appId&`$count=true&`$filter=$EncodedAppURLFilter"
         $PrefilterResult = Get-AzureGraph -GraphRequest $AppURLFilterRequest -Token $authDetails.Token -ConsistencyLevelEventual -ErrorAction Stop
         if ($PrefilterResult) {
          $URLFilterAppIds += $PrefilterResult.appId
         }
        } catch {
         Write-Verbose "URLFilter pre-filter on $RedirectURIPath with '$URLPrefix' failed: $_"
        }
       }
      }

      $URLFilterAppIds = $URLFilterAppIds | Where-Object { $_ } | Select-Object -Unique
      if ($URLFilterAppIds.Count -eq 0) {
       Write-Verbose "URLFilter pre-filter returned no matching applications."
       return @()
      }

      if ($URLFilterAppIds.Count -le 100) {
       $URLFilterAppIdsEscaped = $URLFilterAppIds | ForEach-Object { "'" + $_.Replace("'","''") + "'" }
       $GraphFilterList += "appId in ($($URLFilterAppIdsEscaped -join ','))"
      } else {
       Write-Host -ForegroundColor Magenta -Object "URLFilter pre-filter returned $($URLFilterAppIds.Count) application IDs (>100); using full servicePrincipals loop fallback."
      }
     }
     $UseConsistencyLevelEventual = [bool]($NameFilter -or ($GraphFilterList.Count -gt 0))
     if ($GraphFilterList.Count -gt 0) {
      $EncodedGraphFilter = [System.Uri]::EscapeDataString(($GraphFilterList -join " and "))
      $Arguments += "&`$count=true&`$filter=$EncodedGraphFilter"
     }

     if ($NameFilter) {
      if ($Arguments -notmatch '&`\$count=true') { $Arguments += "&`$count=true" }
      $Arguments += "&`$search=`"displayName:$NameFilter`""
     } else {
      Write-Verbose "No NameFilter provided, a default 100 results limit is applied by Endpoint, 999 top does not work. Consider using -NameFilter or -GraphFilter to get more specific results and avoid hitting limits."
      # $Arguments += "&`$top=999"
     }
     $GraphParams = @{
      GraphRequest = "https://graph.microsoft.com/v1.0/ServicePrincipals$Arguments"
      Token = $authDetails.Token
      ErrorAction = 'Stop'
     }
     if ($UseConsistencyLevelEventual) { $GraphParams.ConsistencyLevelEventual = $true }
     $Result = Get-AzureGraph @GraphParams
    if (-not $Result) {
     Write-Warning "No Service Principals found matching the supplied filters."
     return @()
    }
     # Common conversion
     $ReplyURLColumn = $Result | get-member -MemberType NoteProperty -Name replyUrls
     if ($ReplyURLColumn) { $Result = $Result | Select-Object *,@{Name="URLs";Expression={$_.replyUrls -join ","}} }
     if ($ApplyClientSideURLFilter) { $Result = $Result | Where-Object URLs -like "*$URLFilter*" }
   }
   'Application' {
     Write-Verbose "Running in Application mode."
     Write-Verbose "Application: $Application"

     $SearchByFilter = {
      param (
       [string]$CurrentFilter,
       [string]$CurrentValue
      )

      $URI = "https://graph.microsoft.com/v1.0/ServicePrincipals?`$count=true&`$select=$ValuesToShow&`$filter=$CurrentFilter eq '$CurrentValue'"
      $QueryResult = Get-AzureGraph -GraphRequest $URI -Token $authDetails.Token -ErrorAction SilentlyContinue

      if ($QueryResult -and (@($QueryResult).Count -gt 1)) {
       throw "Multiple Service Principals found for $CurrentFilter '$CurrentValue'. Use a unique identifier."
      }

      return $QueryResult
     }

     if (Assert-IsGUID $Application) {
      if ($PriorityObjectID) {
       $LookupOrder = @('ID','appID')
      } else {
       $LookupOrder = @('appID','ID')
      }

      $Result = $null
      foreach ($CurrentFilter in $LookupOrder) {
       $Result = & $SearchByFilter -CurrentFilter $CurrentFilter -CurrentValue $Application
       if ($Result) { break }
      }

      if (! $Result) {
       throw "No result found for search value '$Application' (lookup order: $($LookupOrder -join ' -> '))"
      }
     } else {
      if ($PriorityObjectID) {
       Write-Verbose "PriorityObjectID is ignored because Application '$Application' is not a GUID."
      }
      $URI = "https://graph.microsoft.com/v1.0/ServicePrincipals?`$count=true&`$select=$ValuesToShow&`$filter=displayName eq '$Application'"
      $Result = Get-AzureGraph -GraphRequest $URI -Token $authDetails.Token -ErrorAction SilentlyContinue
      if (! $Result) {
       throw "No result found for search value '$Application'"
      }
     }
   }
   'GetByAppID' {
     Write-Verbose "Running in GetByAppID mode."
     Write-Verbose "AppID: $AppID"
     $URI = "https://graph.microsoft.com/v1.0/ServicePrincipals?`$count=true&`$select=$ValuesToShow&`$filter=appID eq '$AppID'"
     $Result = Get-AzureGraph -GraphRequest $URI -Token $authDetails.Token
     if (! $Result) { Throw "$AppID Not found as AppID"}
   }
   'GetByID' {
     Write-Verbose "Running in GetByID mode."
     Write-Verbose "ID: $ID"
     $URI = "https://graph.microsoft.com/v1.0/ServicePrincipals?`$count=true&`$select=$ValuesToShow&`$filter=ID eq '$ID'"
     $Result = Get-AzureGraph -GraphRequest $URI -Token $authDetails.Token
     if (! $Result) { Throw "$ID Not found as ID"}
   }
   'GetByDisplayName' {
     Write-Verbose "Running in GetByDisplayName mode."
     Write-Verbose "DisplayName: $DisplayName"
     $URI = "https://graph.microsoft.com/v1.0/ServicePrincipals?`$count=true&`$select=$ValuesToShow&`$filter=displayName eq '$DisplayName'"
     $Result = Get-AzureGraph -GraphRequest $URI -Token $authDetails.Token
     if (! $Result) { Throw "$DisplayName Not found as DisplayName"}
   }
  } # End Switch

  # Single standardized output for all parameter sets
  if ($Result) {
   # Add URLs property if replyUrls exists
   if ($Result.replyUrls -and -not $Result.URLs) {
    $Result = $Result | Select-Object *,@{Name="URLs";Expression={$_.replyUrls -join ","}}
   }

  # Add appOwnerOrganizationName based on appOwnerOrganizationId
   $TenantID = $null
   if ($global:TenantID) {
    $TenantID = $global:TenantID
   }

  # Build cache to store organization names
   $orgNameCache = @{}
   $Result = $Result | ForEach-Object {
   $OrgId = $_.appOwnerOrganizationId

   if (-not $OrgId) {
    $_ | Add-Member -NotePropertyName appOwnerOrganizationName -NotePropertyValue "" -Force
    return $_
   }

   if (-not $orgNameCache.ContainsKey($OrgId)) {
    $OrgName = switch ($OrgId) {
    {$_ -eq $TenantID -and $TenantID} { "Current"; break }
    "f8cdef31-a31e-4b4a-93e4-5f571e91255a" { "Microsoft Services"; break }
    "9188040d-6c67-4c5b-b112-36a304b66dad" { "Microsoft Accounts"; break }
    "72f988bf-86f1-41af-91ab-2d7cd011db47" { "Microsoft"; break }
    "33e01921-4d64-4f8c-a055-5bdaffd5e33d" { "MS Azure Cloud"; break }
    default { $null }
    }

    if (-not $OrgName) {
     if ($SearchExternalOrgIDNames) {
      $TenantInfo = Get-AzureTenantInformationByTenantId -TenantId $OrgId -Token $authDetails.Token -ErrorAction SilentlyContinue
      if ($TenantInfo.displayName) {
       $OrgName = $TenantInfo.displayName
      } else {
       $OrgName = "ExternalTenant"
      }
     } else {
      $OrgName = "ExternalTenant"
     }
    }

    $orgNameCache[$OrgId] = $OrgName
   }

   $_ | Add-Member -NotePropertyName appOwnerOrganizationName -NotePropertyValue $orgNameCache[$OrgId] -Force
    $_
   }

   $Result
  }
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureTenantInformationByTenantId { # Resolve Entra tenant public information from tenant ID (with script cache)
 [CmdletBinding(DefaultParameterSetName = 'Single')]
 Param (
  [Parameter(Mandatory = $true, ParameterSetName = 'Single')][string]$TenantId,
  [Parameter(Mandatory = $true, ParameterSetName = 'Batch')][string[]]$TenantIdList,
  [Parameter(ParameterSetName = 'Batch')][switch]$AsHashTable,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  if (-not $script:AzureTenantInformationCache) {
   $script:AzureTenantInformationCache = @{}
  }

  $ResolvedTenantIdList = if ($PSCmdlet.ParameterSetName -eq 'Single') { @($TenantId) } else { @($TenantIdList) }
  $ResolvedTenantIdList = $ResolvedTenantIdList | Where-Object { $_ } | Select-Object -Unique

  foreach ($CurrentTenantId in $ResolvedTenantIdList) {
   if (-not $script:AzureTenantInformationCache.ContainsKey($CurrentTenantId)) {
    try {
     $GraphUrl = "https://graph.microsoft.com/v1.0/tenantRelationships/findTenantInformationByTenantId(tenantId='$CurrentTenantId')"
     $TenantInfo = Get-AzureGraph -GraphRequest $GraphUrl -Token $authDetails.Token -ErrorAction Stop
     $script:AzureTenantInformationCache[$CurrentTenantId] = $TenantInfo
    } catch {
     Write-Verbose "Could not resolve tenant information for $CurrentTenantId : $_"
     $script:AzureTenantInformationCache[$CurrentTenantId] = $null
    }
   }
  }

  if ($PSCmdlet.ParameterSetName -eq 'Single') {
   return $script:AzureTenantInformationCache[$TenantId]
  }

  if ($AsHashTable) {
   $ResultHash = @{}
   $ResolvedTenantIdList | ForEach-Object { $ResultHash[$_] = $script:AzureTenantInformationCache[$_] }
   return $ResultHash
  }

  return ($ResolvedTenantIdList | ForEach-Object { $script:AzureTenantInformationCache[$_] })
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureServicePrincipalNameFromID { # Get Azure Service Principal Name from Object ID or App ID
 [CmdletBinding(DefaultParameterSetName='ID')]
 Param (
  # Parameter Set for Single AppID Lookup
  [parameter(Mandatory=$true, ParameterSetName="AppID")]
  [String]$AppID,

  # Parameter Set for Single ObjectID Lookup
  [parameter(Mandatory=$true, ParameterSetName="ID")]
  [String]$ID,

  # Parameter Set for Batch AppID Lookup
  [parameter(Mandatory=$true, ParameterSetName="BatchAppID")]
  [String[]]$AppIDList,

  # Parameter Set for Batch ObjectID Lookup
  [parameter(Mandatory=$true, ParameterSetName="BatchID")]
  [String[]]$IDList,

  # Mandatory switch to activate any Batch operation
  [parameter(Mandatory=$true, ParameterSetName="BatchAppID")]
  [parameter(Mandatory=$true, ParameterSetName="BatchID")]
  [Switch]$Batch,

  # Common Parameters
  $Value = "displayName", # Property to return for SINGLE lookups
  $Token
 )

 Try {

 # Validate token and prepare headers once
 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
 $header = $authDetails.Header

 # --- BATCH PROCESSING LOGIC ---
 if ($Batch -and (@($(if ($PSCmdlet.ParameterSetName -eq "BatchAppID") { $AppIDList } else { $IDList })).Count -gt 1)) {
  # Determine which list to process based on the parameter set
  $itemList = @(if ($PSCmdlet.ParameterSetName -eq "BatchAppID") { $AppIDList } else { $IDList })

  # Initialize a hashtable to store results, defaulting to the original value for not-found items
  $resultsHash = @{}
  $itemList.ForEach({ $resultsHash[$_] = $_ })

  # Graph batch endpoint has a limit of 20 requests per batch
  $batchSize = 20
  $itemCount = $itemList.Count

  # Process the item list in chunks of 20
  for ($i = 0; $i -lt $itemCount; $i += $batchSize) {
   $chunk = $itemList[$i..($i + $batchSize - 1)]

   # Build the array of individual requests for the batch body
   # Use a unique index-based id (Graph requires unique ids per batch, item values may contain duplicates)
   $requests = @()
   $idMap = @{}
   for ($j = 0; $j -lt $chunk.Count; $j++) {
    $item = $chunk[$j]
    $batchId = "$j"
    $idMap[$batchId] = $item
    # Always select displayName for batch mode to ensure the output object is consistent.
    $requestUrl = if ($PSCmdlet.ParameterSetName -eq "BatchAppID") {
     "/servicePrincipals(appId='$item')?`$select=displayName"
    } else {
     "/servicePrincipals/$item`?`$select=displayName"
    }
    $requests += @{
     id = $batchId
     method = "GET"
     url = $requestUrl
    }
   }

   # Create the final JSON body for the batch request
   $batchBody = @{ requests = $requests } | ConvertTo-Json -Depth 5
   $batchUri = "https://graph.microsoft.com/v1.0/`$batch"

   # Make the single POST call to the $batch endpoint
   $batchResult = Invoke-RestMethod -Method POST -Headers $header -Uri $batchUri -Body $batchBody

   # Process the responses from the batch
   foreach ($response in $batchResult.responses) {
    if ($response.status -eq 200) {
     # Update the hash table with the successful result, mapping back from the batch id to the original item
     $resultsHash[$idMap[$response.id]] = $response.body.displayName
    }
   }
  }

  # Determine the name for the first column based on the parameter set
  $idColumnName = if ($PSCmdlet.ParameterSetName -eq "BatchAppID") { 'AppID' } else { 'ID' }

  # Return a custom object for each item, creating the two-column output
  return $itemList | ForEach-Object {
   [PSCustomObject]@{
    $idColumnName = $_
    DisplayName   = $resultsHash[$_]
   }
  }
 }

 # --- SINGLE ITEM PROCESSING LOGIC --- (also used when Batch is set but the list only has one item)
 else {
  # Determine which input value was provided, pulling from the Batch list(s) when applicable
  $IsBatchAppID = $PSCmdlet.ParameterSetName -eq "BatchAppID"
  $IsBatchID = $PSCmdlet.ParameterSetName -eq "BatchID"
  if ($IsBatchAppID) { $CurrentAppID = $AppIDList[0] } else { $CurrentAppID = $AppID }
  if ($IsBatchID) { $CurrentID = $IDList[0] } else { $CurrentID = $ID }
  if ($PSCmdlet.ParameterSetName -eq "AppID" -or $IsBatchAppID) { $RequestedValue = $CurrentAppID } else { $RequestedValue = $CurrentID }
  try {
   # Build the appropriate URL for a single lookup
   if ($CurrentID) {
    $RequestURL = "https://graph.microsoft.com/v1.0/ServicePrincipals/$CurrentID`?`$select=$Value"
   } else {
    $RequestURL = "https://graph.microsoft.com/v1.0/ServicePrincipals(appId='$CurrentAppID')`?`$select=$Value"
   }

   $Result = (Invoke-RestMethod -Method GET -headers $header -Uri $RequestURL)

   if (! $Result ) { $ReturnValue = $RequestedValue } else { $ReturnValue = $Result.$Value }
  } catch {
   # If the API call fails (e.g., 404 Not Found), return the original input
   Write-Verbose "Application $RequestedValue not found"
   $ReturnValue = $RequestedValue
  }

  # Keep the same two-column output shape as the Batch path when Batch was requested
  if ($Batch) {
   $idColumnName = if ($IsBatchAppID) { 'AppID' } else { 'ID' }
   return [PSCustomObject]@{
    $idColumnName = $RequestedValue
    DisplayName   = $ReturnValue
   }
  } else {
   return $ReturnValue
  }
 }

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureServicePrincipalOwner { # Get owner(s) of a Service Principal
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $true, HelpMessage = 'Specify the Application (GUID, AppID, ObjectID, or Display Name).')]
  [Alias('AppRegistrationID','ServicePrincipalID','AppRegistrationName','AppID','ID','ObjectID','DisplayName','AppName')][string]$Application,
  [Parameter(HelpMessage = 'When Application is a GUID, prioritize ObjectID over AppID for lookup.')][switch]$PriorityObjectID,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $AppInfo = Get-AzureServicePrincipal -Application $Application -PriorityObjectID:$PriorityObjectID -Token $authDetails.Token -ErrorAction Stop
 if (! $AppInfo.ID) { Throw "Service Principal not found with Application : $Application" }

 $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest /servicePrincipals/$($AppInfo.ID)/owners
 $Result | Select-Object @{Name="SpObjectID";Expression={$($AppInfo.ID)}},
 @{Name="AppID";Expression={$AppInfo.appId}},
 @{Name="AppName";Expression={$AppInfo.displayName}},id,userPrincipalName,displayName
 } catch {
  Write-Error $_
 }
}
Function Add-AzureServicePrincipalOwner { # Add a Owner to a Service Principal (it is different than App Registration Owners) - The ID must be the ObjectID of the 'Enterprise App'
 Param (
  [parameter(Mandatory=$true,ParameterSetName="UPN")][String]$OwnerUPN,
  [parameter(Mandatory=$true,ParameterSetName="ObjectID")][String]$OwnerObjectID,
  [Parameter(Mandatory = $true,ParameterSetName = 'UPN')]
  [Parameter(Mandatory = $true,ParameterSetName = 'ObjectID')]$ServicePrincipalID  #Owner or Object ID is required, both param cannot be set, UPN will be slower
 )

 if ($OwnerUPN) { $UserObjectID = (Get-AzureADUserInfo $OwnerUPN).ID } else { $UserObjectID = $OwnerObjectID }
 Write-Host -ForegroundColor "Cyan" "Adding owner for user $UserObjectID on Service Principal $ServicePrincipalID"

 $Body = '{\"@odata.id\":\"https://graph.microsoft.com/v1.0/directoryObjects/'+$UserObjectID+'\"}'

 az rest --method POST `
   --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$ServicePrincipalID/owners/`$ref" `
   --headers Content-Type=application/json `
   --body $Body
}
Function Remove-AzureServicePrincipalOwner { # Remove an owner from a Service Principal (it is different than App Registration Owners)
 Param (
  [Parameter(Mandatory=$true)]$Owner,  # UPN or Object ID of the user to remove as owner
  [Parameter(Mandatory=$true)]$Application, # Service Principal AppID (client ID), ObjectID or Display Name
  [Parameter(HelpMessage = 'When Application is a GUID, prioritize ObjectID over AppID for lookup.')][switch]$PriorityObjectID,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  Write-Verbose "Removing user $Owner as owner of Service Principal $Application"
  if (Assert-IsGUID $Owner) {
   $UserObjectID = $Owner
  } else {
   $UserObjectID = (Get-AzureADUserInfo -UPNorID $Owner -Token $authDetails.Token -ErrorAction Stop).ID
  }
  Write-Verbose "Found user with Object ID $UserObjectID"
  $SpInfo = Get-AzureServicePrincipal -Application $Application -PriorityObjectID:$PriorityObjectID -Token $authDetails.Token -ErrorAction Stop
  if (!$SpInfo.ID) { Throw "Service Principal not found: $Application" } else { Write-Verbose "Found Service Principal with Object ID $($SpInfo.ID)" }
  Write-Host -ForegroundColor "Cyan" "Removing owner $Owner from Service Principal $($SpInfo.displayName)"
  Get-AzureGraph -Token $authDetails.Token -GraphRequest "/servicePrincipals/$($SpInfo.ID)/owners/$UserObjectID/`$ref" -Method DELETE -ErrorAction Stop
  Write-Host -ForegroundColor "Green" "Successfully removed owner $Owner from Service Principal $($SpInfo.displayName)"
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureServicePrincipalPolicyPermissions { # Used to convert ID to names of Service Principal Permission (Can be used to get ID of Role of a backend API for example). Uses AzCli or Graph
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory=$true)]$ServicePrincipalAppID, # Service Principal App ID
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  if ($authDetails.Method -eq "Token") {
    # Search for ID
    $PolicyListJson = Get-AzureServicePrincipal -Token $authDetails.Token -ID $ServicePrincipalAppID -ErrorAction SilentlyContinue
    # If not found search for AppID instead
    if (! $PolicyListJson) {
     Write-Verbose "Not found using ID, searching with AppID"
     $PolicyListJson = Get-AzureServicePrincipal -Token $authDetails.Token -AppID $ServicePrincipalAppID
    }
    if (! $PolicyListJson) {
     Write-Verbose "Not found using ID and AppID, searching with App Registration Instead Of Service Principal (Happens for App Registration with Service Principals)"
     $PolicyListJson = get-azureappregistration -Token $authDetails.Token -AppID $ServicePrincipalAppID -ValuesToShow "createdDateTime,displayName,appId,id,description,notes,
      tags,signInAudience,appRoles,defaultRedirectUri,identifierUris,optionalClaims,publisherDomain,implicitGrantSettings,spa,web,publicClient,isFallbackPublicClient,
      api" | Select-Object * -ExpandProperty api
    }
    if (! $PolicyListJson) { Throw "Api Was not Found for $ServicePrincipalAppID" }
  } else {
   $PolicyListJson = az ad sp show --id $ServicePrincipalAppID --only-show-errors -o json | ConvertFrom-Json
  }

  $PolicyName = $PolicyListJson.displayName

  $PolicyContent = $PolicyListJson | Select-Object @{name="oauth2Permissions";expression={
   $oauth2Permissions_List=@()
   $AppID = $_.appId
   $_.oauth2PermissionScopes | ForEach-Object {
    $oauth2Permissions_List+=[pscustomobject]@{
     PolicyName = $PolicyName
     PolicyID = $AppID;
     RuleID = $_.id
     PermissionType = "Delegated"
     Type = $_.type;
     Value = $_.value
     Description = $_.adminConsentDisplayName
    }
   }
   $oauth2Permissions_List
 }},@{name="appRoles";expression={
  $appRoles_List=@()
  $AppID = $_.appId
  $_.appRoles | ForEach-Object {
   if ($_.DisplayName -eq $_.Value) {$Description = $_.Description} else {$Description = $_.DisplayName}
   $appRoles_List+=[pscustomobject]@{
    PolicyName = $PolicyName
    PolicyID=$AppID
    RuleID=$_.id
    PermissionType = "Application"
    Type = $_.allowedMemberTypes
    Value = $_.value
    Description = $Description
   }
  }
  $appRoles_List
 }}

  if ($PolicyContent.oauth2Permissions -and $PolicyContent.appRoles) {
   @($PolicyContent.appRoles) + @($PolicyContent.oauth2Permissions)
  } elseif ($PolicyContent.oauth2Permissions) { $PolicyContent.oauth2Permissions
  } elseif ($PolicyContent.appRoles) { $PolicyContent.appRoles
  }
 } catch {
  if ($Error[0].ErrorDetails.message) {
   $ErrorMessage = ($Error[0].ErrorDetails.message | ConvertFrom-Json).error.message
  } else {
   $ErrorMessage = $Error[0]
  }
  Write-Error "Error during lookup : $ErrorMessage"
}
}
Function Set-AzureServicePrincipalTags { # Set Tag on Service Principal, can add or overwrite existing (add no tags to list current tags)
 Param (
  [parameter(Mandatory=$true,ParameterSetName="AppID")][String]$AppID,
  [parameter(Mandatory=$true,ParameterSetName="ID")][String]$ID,
  [parameter(Mandatory=$true,ParameterSetName="NAME")][String]$DisplayName,
  $Tags,
  [switch]$Overwrite,
  [switch]$ShowResult
 )
 Try {

  # Get current params to send to other function
  $FunctionParams = $PSBoundParameters
  $FunctionParams.Remove('Tags') | Out-Null
  $FunctionParams.Remove('Overwrite') | Out-Null
  $FunctionParams.Remove('ShowResult') | Out-Null

  # Get Current Tags
  $SP_Info = Get-AzureServicePrincipal @FunctionParams

  write-colored -Color Cyan -PrintDate -NonColoredText "Current Tags on Service Principal `'$($SP_Info.displayName)`' : " $($SP_Info.Tags -join ",")

  if (! $Tags ) { Return }

  # Add all Tags to a new array
  $TagsToAdd = @()
  $Tags | Foreach-Object { $TagsToAdd += $_ }

  # Add existing tags to object, if any, except if overwrite
  if (! $Overwrite) {
   If ($SP_Info.Tags) { $TagsToAdd += $SP_Info.Tags }
  }

  # Remove duplicates
  $TagsToAddUnique = $TagsToAdd | Select-Object -Unique

  if ($SP_Info.Tags -eq $TagsToAddUnique) {
   write-colored -Color Magenta -PrintDate -ColoredText "Tag to add and current tags are the same : $($TagsToAddUnique -Join ",")"
   return
  }

  # Change format for required format
  $TagsToAddUnique | Foreach-Object {
   $TagsToAd_Converted_tmp += "\`"$($_)\`","
  }

  write-colored -Color Cyan -PrintDate -NonColoredText "Tags that will be added to Service Principal `'$($SP_Info.displayName)`' : " $($TagsToAddUnique -Join ",")

  # Generate Body
  $TagsToAdd_Converted_prefix = '{"tags":['
  $TagsToAdd_Converted_suffix = ']}'
  $Body = ($TagsToAdd_Converted_prefix + $TagsToAd_Converted_tmp + $TagsToAdd_Converted_suffix) -replace ",]}","]}"

  write-colored -Color Cyan -PrintDate -NonColoredText "Body sent to Graph API : " $Body

  az rest --method PATCH --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($SP_Info.ID)" `
   --headers "Content-Type=application/json" `
   --body $body

  If ($ShowResult) {
   $SP_Info = Get-AzureServicePrincipal @FunctionParams
   write-colored -Color Cyan -PrintDate -NonColoredText "New Tags on Service Principal `'$($SP_Info.displayName)`' : " $($SP_Info.Tags -join ",")
  }
 } catch {
  write-host -foregroundcolor "Red" -Object $Error[0]
 }
}
Function Get-AzureServicePrincipalAssignments { # Get Service Principal Assigned Users and Groups
 Param (
  [parameter(Mandatory=$true)][Alias("ServicePrincipalID","ServicePrincipalName")][string]$Application,
  [switch]$ShowAppRole,
  [switch]$Readable,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -ErrorAction Stop -TokenOnly

  # Resolve the service principal from a single application input.
  $ResolvedServicePrincipal = Get-AzureServicePrincipal -Application $Application -Token $authDetails.Token -ErrorAction Stop

  if (@($ResolvedServicePrincipal).Count -gt 1) {
   throw "Multiple service principals found for Application '$Application'. Please pass a unique identifier."
  }

  $ServicePrincipalID = $ResolvedServicePrincipal.ID
  if (! $ServicePrincipalID) { Throw "Service Principal '$Application' not found" }

  # Get App Assignements
  $URI = "https://graph.microsoft.com/v1.0/servicePrincipals/$ServicePrincipalID/appRoleAssignedTo"

  $AppAssigments = get-azuregraph -GraphRequest $URI -Token $authDetails.Token

  # If App Roles is selected add the information to the result
  If ($ShowAppRole) {
   $AppRole = Get-AzureServicePrincipalPolicyPermissions -ServicePrincipalAppID $ServicePrincipalID -Token $authDetails.Token
   $AppAssigments | ForEach-Object {
    if ($AppRole) { $CurrentRole = $AppRole[$AppRole.RuleID.indexof($_.appRoleId)] }
    $_ | Add-Member -MemberType NoteProperty -Name RoleName -Value $CurrentRole.value
    $_ | Add-Member -MemberType NoteProperty -Name RoleDescription -Value $CurrentRole.Description
   }
  }
  # Remove ID information for Reading purpose
  If ($Readable) {
   $AppAssigments | Select-Object -ExcludeProperty *id,deletedDateTime
  } else {
   $AppAssigments
  }
 } Catch {
  Write-Error $_
 }
}
Function Remove-AzureServicePrincipalAssignments { # Remove Assignements, Assignement IDs are recommended, but UserName is possible but will be a lot slower
 Param (
  [Parameter(Mandatory=$true)][Alias("ServicePrincipalID","Application","ServicePrincipalName")][string]$ServicePrincipal, # GUID, AppID or Display Name
  [Parameter(Mandatory=$true)][Alias("AssignmentID","UserDisplayName")][string]$Assignment, # Assignment GUID (faster) or principal display name
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly -ErrorAction Stop
  $headers = $authDetails.Header
  $GuidRef = [guid]::Empty

  # Resolve the Service Principal (Get-AzureServicePrincipal handles GUIDs and names)
  $ResolvedServicePrincipal = @(Get-AzureServicePrincipal -Application $ServicePrincipal -Token $authDetails.Token -ErrorAction Stop)
  if ($ResolvedServicePrincipal.Count -gt 1) {
   throw "Multiple service principals found for '$ServicePrincipal'. Please pass a unique identifier."
  }
  $ServicePrincipalID = $ResolvedServicePrincipal[0].ID
  if (! $ServicePrincipalID) { Throw "Service Principal '$ServicePrincipal' not found" }

  if ([guid]::TryParse($Assignment, [ref]$GuidRef)) {
   $AssignmentID = $Assignment
  } else {
   $PermissionInfo = @(Get-AzureServicePrincipalAssignments -Application $ServicePrincipalID -Token $authDetails.Token -ErrorAction Stop | Where-Object principalDisplayName -eq $Assignment)
   if ($PermissionInfo.Count -eq 0) { Throw "Assignment '$Assignment' was not found" }
   if ($PermissionInfo.Count -gt 1) {
    $Details = ($PermissionInfo | ForEach-Object { "$($_.principalDisplayName) [$($_.principalType)] (AssignmentID: $($_.id))" }) -join "; "
    Throw "Multiple assignments found for '$Assignment': $Details. Please use the AssignmentID."
   }
   $AssignmentID = $PermissionInfo[0].id
  }
  Invoke-RestMethod -Method DELETE -headers $headers -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$ServicePrincipalID/appRoleAssignedTo/$AssignmentID"
 } Catch {
  Write-Error $_
 }
}
Function Get-AzureServicePrincipalPermissions { # Get Assigned API Permission. Uses Rest
 Param (
  [Parameter(Mandatory=$true)][Alias("principalId","principalName")][string]$Application, # GUID, AppID, ObjectID, or Display Name
  [switch]$HideGUID,
  [switch]$HideDate,
  [switch]$Readable,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  # $header = $authDetails.Header

  # Resolve the service principal from a single application input.
  $CheckedValue = $Application
  $ResolvedServicePrincipal = Get-AzureServicePrincipal -Token $authDetails.Token -Application $Application -ErrorAction Stop
  if (@($ResolvedServicePrincipal).Count -gt 1) {
   throw "Multiple service principals found for Application '$Application'. Please pass a unique identifier."
  }

  $principalId = $ResolvedServicePrincipal.id
  $principalName = $ResolvedServicePrincipal.displayName
  if (! $principalId) {
   throw "No service principal found for Application '$Application'."
  }

  ########## APPLICATION ROLES ##########
  # Get all App Roles [ Application ]
  $ResultAppRole = Get-AzureGraph -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals/$principalId/appRoleAssignments" -Token $authDetails.Token
  # $ResultAppRole | ForEach-Object {
  #  $_ | Add-Member -MemberType NoteProperty -Name "principalDisplayName" -Value "$principalName"
  #  $_ | Add-Member -MemberType NoteProperty -Name "principalType" -Value "ServicePrincipal"
  # }
  # Add a column for PermissionType
  $ResultAppRole | ForEach-Object { $_ | Add-Member -MemberType NoteProperty -Name PermissionType -Value "Application" }
  $ResultAppRole | ForEach-Object {
   $AppRoleDisplayName = (Get-AzureServicePrincipal -Token $authDetails.Token -ID $_.resourceId).appRoles | Where-Object id -eq $_.appRoleId
   $_ | Add-Member -MemberType NoteProperty -Name appRoleDisplayName -Value $AppRoleDisplayName.displayName
   $_ | Add-Member -MemberType NoteProperty -Name appRoleValue -Value $AppRoleDisplayName.value
   $_ | Add-Member -MemberType NoteProperty -Name ConsentType -Value "Admin Consent" # Add to match the Delegated Permissions
  }

  ########## DELEGATED ROLES ##########
  # Get all App Roles [ Delegated ]
  $ResultPermissionGrantTMP = Get-AzureGraph -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals/$principalId/oauth2PermissionGrants" -Token $authDetails.Token

  # Set all the Delegated Permissions as a clean object
  $ResultPermissionGrantTMP | ForEach-Object {
    $RoleDisplayName =  $(Get-AzureServicePrincipal -Token $authDetails.Token -ID $_.resourceId).DisplayName
    $_ | Add-Member -MemberType NoteProperty -Name "appRoleId" -Value $_.clientId
    $_ | Add-Member -MemberType NoteProperty -Name "createdDateTime" -Value ""
    $_ | Add-Member -MemberType NoteProperty -Name "deletedDateTime" -Value ""
    $_ | Add-Member -MemberType NoteProperty -Name "principalDisplayName" -Value "$principalName"
    $_ | Add-Member -MemberType NoteProperty -Name "principalType" -Value "ServicePrincipal"
    $_ | Add-Member -MemberType NoteProperty -Name "appRoleValue" -Value $RoleDisplayName
    $_ | Add-Member -MemberType NoteProperty -Name "resourceDisplayName" -Value $RoleDisplayName
    $_ | Add-Member -MemberType NoteProperty -Name "PermissionType" -Value "Delegated"
  }

  $ResultPermissionGrant = $ResultPermissionGrantTMP | ForEach-Object {
   $CurrentObject = $_
   ($_.scope -split " ") | ForEach-Object {
    $Scope = $_
    if (! $Scope ) { Return }
    $CurrentObject | Select-Object -ExcludeProperty scope,appRoleDisplayName,clientId,consentType *,
    @{name="appRoleDisplayName";expression={$Scope}},
    @{name="ConsentType";expression={
     if ($_.consentType -eq "AllPrincipals") {"Admin Consent"} else {"User Consent"}
    }}
    }
  }

  # Normalize both collections to arrays before concatenation to avoid
  # "op_Addition" failures when one side is a single PSObject.
  $Result = @($ResultAppRole) + @($ResultPermissionGrant)

  if ($HideGUID -or $Readable) { $Result = $Result | Select-Object -ExcludeProperty *ID }
  if ($HideDate -or $Readable) { $Result = $Result | Select-Object -ExcludeProperty *DateTime }
  $Result
 } Catch {
  $Exception = $($Error[0])
  if ($Exception.ErrorDetails.message) {
   $StatusCode = ($Exception.ErrorDetails.message | ConvertFrom-json).error.code
   $StatusMessage = ($Exception.ErrorDetails.message | ConvertFrom-json).error.message
   Write-Error "Error in $($MyInvocation.MyCommand.Name) checking $CheckedValue : $_ ($StatusCode | $StatusMessage)"
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
Function Get-AzureServicePrincipalPermissionsForAllApps {
 [CmdletBinding()]
 Param (
  [string[]]$ExcludedServicePrincipalTypes = @("ServiceIdentity","ManagedIdentity","SocialIdp"),
  [switch]$HideGUID,
  [switch]$HideDate,
  [switch]$Readable,
  $Token
 )

 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $ServicePrincipals = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest 'https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,displayName,servicePrincipalType,appRoles' -ErrorAction Stop)
  $PrincipalById = @{}
  $RoleByResourceId = @{}
  foreach ($Principal in $ServicePrincipals) {
   $PrincipalById[$Principal.id] = $Principal
   $Roles = @{}
   foreach ($Role in $Principal.appRoles) {
    $Roles[$Role.id] = $Role
   }
   $RoleByResourceId[$Principal.id] = $Roles
  }

  $DelegatedGrants = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants' -ErrorAction Stop)
  $GrantsByClientId = @{}
  foreach ($Grant in $DelegatedGrants) {
   if (! $GrantsByClientId.ContainsKey($Grant.clientId)) {
    $GrantsByClientId[$Grant.clientId] = [System.Collections.Generic.List[object]]::new()
   }
   $GrantsByClientId[$Grant.clientId].Add($Grant)
  }

  $SelectedPrincipals = @($ServicePrincipals | Where-Object { $_.servicePrincipalType -notin $ExcludedServicePrincipalTypes })
  $Result = [System.Collections.Generic.List[object]]::new()
  $Count = 0
  foreach ($Principal in $SelectedPrincipals) {
   $Count++
   Write-Progress -Activity 'Checking service principal permissions' -Status "$($Principal.displayName) - $Count/$($SelectedPrincipals.Count)" -PercentComplete ($Count * 100 / $SelectedPrincipals.Count)
   $Assignments = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals/$($Principal.id)/appRoleAssignments" -ErrorAction Stop)
   foreach ($Assignment in $Assignments) {
    $Role = $null
    if ($RoleByResourceId.ContainsKey($Assignment.resourceId)) {
     $Role = $RoleByResourceId[$Assignment.resourceId][$Assignment.appRoleId]
    }
    $Result.Add([pscustomobject][ordered]@{
     id = $Assignment.id
     deletedDateTime = $Assignment.deletedDateTime
     appRoleId = $Assignment.appRoleId
     createdDateTime = $Assignment.createdDateTime
     principalDisplayName = $Principal.displayName
     principalId = $Assignment.principalId
     principalType = 'ServicePrincipal'
     resourceDisplayName = $Assignment.resourceDisplayName
     resourceId = $Assignment.resourceId
     PermissionType = 'Application'
     appRoleDisplayName = $Role.displayName
     appRoleValue = $Role.value
     ConsentType = 'Admin Consent'
    })
   }

   foreach ($Grant in $GrantsByClientId[$Principal.id]) {
    $Resource = $PrincipalById[$Grant.resourceId]
    foreach ($Scope in ($Grant.scope -split ' ')) {
     if (! $Scope) { continue }
     $Result.Add([pscustomobject][ordered]@{
      id = $Grant.id
      deletedDateTime = ''
      appRoleId = $Grant.clientId
      createdDateTime = ''
      principalDisplayName = $Principal.displayName
      principalId = $Grant.principalId
      principalType = 'ServicePrincipal'
      resourceDisplayName = $Resource.displayName
      resourceId = $Grant.resourceId
      PermissionType = 'Delegated'
      appRoleDisplayName = $Scope
      appRoleValue = $Resource.displayName
      ConsentType = $(if ($Grant.consentType -eq 'AllPrincipals') { 'Admin Consent' } else { 'User Consent' })
     })
    }
   }
  }

  $Output = $Result
  if ($HideGUID -or $Readable) { $Output = $Output | Select-Object -ExcludeProperty *ID }
  if ($HideDate -or $Readable) { $Output = $Output | Select-Object -ExcludeProperty *DateTime }
  $Output
 } Finally {
  Write-Progress -Activity 'Checking service principal permissions' -Completed
 }
}
Function Add-AzureServicePrincipalPermission { # Add rights on Service Principal - Does not require an App Registration (Works on Managed Identity) - CHECK, A ISSUE SEEMS TO EXIST
 Param (
  [parameter(Mandatory=$true)][Alias("principalId","principalName")][string]$Application, # GUID, AppID, ObjectID, or Display Name of the Service Principal to change
  [parameter(Mandatory=$true)][Alias("appRoleId","appRoleName")][string]$AppRole, # Role ID (GUID) or Role Name/Value (example: User.Read.All)
  [Parameter(Mandatory=$true)][Alias("resourceDisplayName","resourceId")][string]$Resource, # GUID, AppID, ObjectID, or Display Name of the API to use [Like Microsoft Graph or a custom API]
  [ValidateSet("Application","Delegated")]$PermissionType,
  $Token
 )

 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Resolve the target service principal from a single application input.
  $ResolvedServicePrincipal = Get-AzureServicePrincipal -Token $authDetails.Token -Application $Application -ErrorAction Stop
  if (@($ResolvedServicePrincipal).Count -gt 1) {
   throw "Multiple service principals found for Application '$Application'. Please pass a unique identifier."
  }

  $principalId = $ResolvedServicePrincipal.id
  $principalName = $ResolvedServicePrincipal.displayName
  if ($principalId) {
   Write-Verbose "Using Principal ID $PrincipalID ($principalName)"
  } else {
   Throw "PrincipalID not found for Application '$Application'"
  }

  # Resolve the target resource API service principal from a single resource input.
  $ResolvedResourceServicePrincipal = Get-AzureServicePrincipal -Token $authDetails.Token -Application $Resource -ErrorAction Stop
  if (@($ResolvedResourceServicePrincipal).Count -gt 1) {
   throw "Multiple resource service principals found for Resource '$Resource'. Please pass a unique identifier."
  }

  $resourceId = $ResolvedResourceServicePrincipal.id
  $resourceDisplayName = $ResolvedResourceServicePrincipal.displayName
  if (! $resourceId) {
   Throw "ResourceID not found for Resource '$Resource'"
  }

  # Resolve role by ID or name/value. This keeps legacy AppRoleID behavior safe and supports delegated flow needing scope text.
  $AllPermissions = @(Get-AzureServicePrincipalPolicyPermissions -ServicePrincipalAppID $resourceId -Token $authDetails.Token)
  $IsAppRoleGuid = Assert-IsGUID $AppRole

  if ($IsAppRoleGuid) {
   if ($PermissionType) {
    $RightsToAdd = $AllPermissions | Where-Object { ($_.RuleID -eq $AppRole) -and ($_.PermissionType -eq $PermissionType) }
   } else {
    $RightsToAdd = $AllPermissions | Where-Object { $_.RuleID -eq $AppRole }
   }
  } else {
   if ($PermissionType) {
    $RightsToAdd = $AllPermissions | Where-Object { ($_.Value -eq $AppRole) -and ($_.PermissionType -eq $PermissionType) }
   } else {
    $RightsToAdd = $AllPermissions | Where-Object { $_.Value -eq $AppRole }
   }
  }

  if (! $RightsToAdd) {
   Throw "AppRole '$AppRole' ($PermissionType) was not found in API $resourceDisplayName ($resourceId), please check"
  }

  if (@($RightsToAdd).Count -gt 1) {
   Throw "AppRole '$AppRole' contains multiple values in API $resourceDisplayName ($resourceId), please check or force -PermissionType"
  }

  $SelectedRight = @($RightsToAdd)[0]
  $appRoleId = $SelectedRight.RuleID
  $appRoleName = $SelectedRight.Value
  if (! $PermissionType) { $PermissionType = $SelectedRight.PermissionType }

  # appRoleAssignments = Application Permission
  # oauth2PermissionGrants = Delegated Permission

  Write-Verbose "Permission Type = $PermissionType"

  if ($PermissionType -ne "Delegated") {

   # APPLICATION

   $EndPointURL = "https://graph.microsoft.com/v1.0/servicePrincipals/$principalId/appRoleAssignments"

   $Body = @{
    appRoleId = $appRoleId
    principalId = $principalId
    resourceDisplayName = $resourceDisplayName
    resourceId = $resourceId
   } | ConvertTo-JSON -Depth 6

   Write-Verbose "Running POST Method on $EndPointURL"
   Get-AzureGraph -Token $authDetails.Token -Method POST -GraphRequest $EndPointURL -Body $Body

  } else {

   # DELEGATED

   # Check oAuth2PermissionGrantinfo if the Principal already has an entry
   $oAuth2PermissionGrantInfo = Get-AzureGraph -Token $authDetails.Token -Method GET -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals/$principalId/oauth2PermissionGrants" | Where-Object { ($_.consentType -eq "AllPrincipals") -and ($_.resourceId -eq "$resourceId") }

   # if principal never had an entry then it must be created
   if (! $oAuth2PermissionGrantInfo) {
    Write-Verbose "Running POST Method on $EndPointURL (No Existing Permissions)"
    # clientId is the Service Principal that we need to update
    # resourceId is the Service Principal containing the permission we need to add
    $EndPointURL = "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/"

    $Body = @{
     clientId = $principalId
     consentType = 'AllPrincipals'
     scope = $appRoleName
     resourceId = $resourceId
    } | ConvertTo-JSON -Depth 6

    Write-Verbose $Body
    Get-AzureGraph -Token $authDetails.Token -Method POST -GraphRequest $EndPointURL -Body $Body

   } else { # If an entry already exists it MUST be updated and not overwrote
    Write-Verbose "Running PATCH Method on $EndPointURL (Keeping existing permissions)"
    # Get Grant ID to be used in the Endpoint URL
    $oAuth2PermissionGrantId = $oAuth2PermissionGrantInfo.id
    $EndPointURL = "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/$oAuth2PermissionGrantId"

    # Update Scope (if you do not do this, then the scope will be overwrote - DO NOT FORGET THE SPACE) - Remove Duplicate
      $OldScope = (($oAuth2PermissionGrantInfo.scope -split(" ") | Where-Object { $_ }) | Sort-Object -Unique) -join(" ")
      $NewScope = ((( $oAuth2PermissionGrantInfo.scope + " " + $appRoleName) -split(" ") | Where-Object { $_ }) | Sort-Object -Unique) -join(" ")

      Write-Verbose "Old Scope : $OldScope ($(($OldScope -split(" ")).Count))"
      Write-Verbose "New Scope : $NewScope ($(($NewScope -split(" ")).Count))"

      if ($OldScope -eq $NewScope) {
       Write-Host -ForegroundColor Cyan "Delegated permission '$appRoleName' is already configured on '$resourceDisplayName' for principal '$principalId'."
       return
      }

    $Body = @{
     Scope = $NewScope
    } | ConvertTo-JSON -Depth 6

    Get-AzureGraph -Token $authDetails.Token -Method PATCH -GraphRequest $EndPointURL -Body $Body
   }
  }
  } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Remove-AzureServicePrincipalPermissions { # Remove rights on Service Principal - Uses Rest API with Token
 [CmdletBinding(DefaultParameterSetName = "Direct")]
 Param (
  [Parameter(Mandatory=$true, ParameterSetName = "Direct", ValueFromPipelineByPropertyName = $true)]
  [Alias("id")]
  $PermissionID,
  [Parameter(Mandatory=$true, ParameterSetName = "Pipeline", ValueFromPipeline = $true)]
  $PermissionObject,
  [Parameter(ParameterSetName = "Direct", ValueFromPipelineByPropertyName = $true)]
  [Parameter(ParameterSetName = "Pipeline")]
  [Alias("principalId")]
  $ServicePrincipalID,
  [Parameter(ParameterSetName = "Direct", ValueFromPipelineByPropertyName = $true)]
  [Parameter(ParameterSetName = "Pipeline")]
  [ValidateSet("Application","Delegated")]
  $PermissionType,
  [parameter(Mandatory = $true)]$Token
 )
 Process {
  Try {
   $ResolvedPermissionID = $PermissionID
   $ResolvedPermissionType = $PermissionType
   $ResolvedServicePrincipalID = $ServicePrincipalID

   if ($PSCmdlet.ParameterSetName -eq "Pipeline") {
    $ResolvedPermissionID = $PermissionObject.id
    if (! $ResolvedPermissionID) { $ResolvedPermissionID = $PermissionObject.PermissionID }
    if (! $ResolvedPermissionType) { $ResolvedPermissionType = $PermissionObject.PermissionType }
    if (! $ResolvedServicePrincipalID) { $ResolvedServicePrincipalID = $PermissionObject.principalId }
   }

   if (! $ResolvedPermissionID) { Throw "PermissionID not found" }
   if (! $ResolvedPermissionType) { $ResolvedPermissionType = "Delegated" }

   $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
   $header = $authDetails.Header

   if ($ResolvedPermissionType -eq "Application") {
    if (! $ResolvedServicePrincipalID) {
     Throw "ServicePrincipalID is required to remove Application permissions. Pass -ServicePrincipalID with -PermissionID or pipe the object from Get-AzureServicePrincipalPermissions."
    }

    Invoke-RestMethod -Method DELETE -headers $header -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$ResolvedServicePrincipalID/appRoleAssignments/$ResolvedPermissionID"
   } else {
    Invoke-RestMethod -Method DELETE -headers $header -Uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/$ResolvedPermissionID"
   }
  } Catch {
   write-host -foregroundcolor "Red" -Object "Error removing $ResolvedPermissionType permissions $ResolvedPermissionID : $($Error[0])"
  }
 }
}
Function Get-AzureServicePrincipalRoleAssignment { # Get all Service Principal and group them by type and Role Assignment Status
 Param (
  [Switch]$ShowAssignements # Slow
 )
 $AllApps = Get-AzureServicePrincipal

 if ($ShowAssignements) {
  $AllApps | ForEach-Object {
   Get-AzureServicePrincipalAssignments -ServicePrincipalID $_.id
  }
 } else {
  $AllApps | Select-Object appdisplayname,servicePrincipalType,accountEnabled,appRoleAssignmentRequired | Group-Object signInAudience,servicePrincipalType,appRoleAssignmentRequired
 }
}
Function Set-AzureServicePrincipalAssignementRequired { # Set the Checkbox on enterprise app to ensure Assignment is required
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $true, HelpMessage = 'Specify the Application (GUID, AppID, ObjectID, or Display Name).')]
  [Alias('ServicePrincipalID','AppID','ID','ObjectID','DisplayName','AppName')][string]$Application,
  [Parameter(HelpMessage = 'When Application is a GUID, prioritize ObjectID over AppID for lookup.')][switch]$PriorityObjectID,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $AppInfo = Get-AzureServicePrincipal -Application $Application -PriorityObjectID:$PriorityObjectID -Token $authDetails.Token -ErrorAction Stop
  if (! $AppInfo.ID) { Throw "Service Principal not found with Application : $Application" }
  $URI = "https://graph.microsoft.com/v1.0/servicePrincipals/$($AppInfo.ID)"
  $CurrentValue = Get-AzureGraph -Token $authDetails.Token -GraphRequest $URI -ErrorAction Stop
  if ( ! $CurrentValue.AppID ) { Throw "Service Principal not found" }
  $Body = (@{
   "appRoleAssignmentRequired" = 'true'
  })
  $BodyJSON = $Body | ConvertTo-JSON -Depth 6

  Get-AzureGraph -Token $authDetails.Token -GraphRequest $URI -ErrorAction Stop -Method PATCH -Body $BodyJSON
  Write-Verbose "Assignement required value set to true on $($AppInfo.ID)"
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Set-AzureServicePrincipalCustomSecurityAttribute { # Set Custom Security Attribute on enterprise app
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory=$true)][Alias("principalId","principalName","ServicePrincipalID")][string]$Application, # GUID, AppID, ObjectID, or Display Name
  [Parameter(Mandatory=$true)]$AttributeName,
  [Parameter(Mandatory=$true)]$AttributeValue,
  [Parameter(Mandatory=$true)]$AttributeSetName,
  $Token
 )

 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $AppInfo = Get-AzureServicePrincipal -Token $authDetails.Token -Application $Application -ErrorAction Stop
  if (! $AppInfo.ID) { Throw "Service Principal not found with Application : $Application" }

  $graphUrl = "https://graph.microsoft.com/v1.0/servicePrincipals/$($AppInfo.ID)"

  $payload = @{
   customSecurityAttributes = @{
    "$AttributeSetName" = @{
     "@odata.type" = "#Microsoft.DirectoryServices.CustomSecurityAttributeValue"
     "$AttributeName" = $AttributeValue
    }
   }
  }

  $jsonBody = $payload | ConvertTo-Json -Depth 6

  Get-AzureGraph -Token $authDetails.Token -GraphRequest $graphUrl -Method PATCH -Body $jsonBody -ErrorAction Stop
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureServicePrincipalExpiration { # Get All Service Principal Secrets (Copied function from App Registration) - Used to get SAML certificate Expiration
 [CmdletBinding()]
 Param (
  [switch]$ShowAll,        # Ignore expiration
  [switch]$ShowOnlySAML,   # Only show SAML Apps (as they often have certificate that expire and are often forgotten)
  [switch]$ExcludeLegacy,  # Exclude Legacy App (servicePrincipalType = "Legacy") as they often have no owner and are often forgotten, but they can not be managed and often do not have secrets
  $NameFilterInclusion,    # Filter on Display Name with wildcard support (* and ?), only supported for simple cases (StartsWith, EndsWith, Contains, Exact) when possible to avoid loading all service principals and filter locally which can be very long if you have a lot of service principals
  $NameFilterExclusion,    # Filter on Display Name with wildcard support (* and ?), only supported for simple cases (StartsWith, EndsWith, Contains, Exact) when possible to avoid loading all service principals and filter locally which can be very long if you have a lot of service principals
  $Expiration = 30,        # Number of days before expiration to be included in the result, ignored if ShowAll is set
  $Token
 )

 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token

  # Build server-side Graph filter when possible to avoid loading all service principals.
  $GraphFilterClauses = @()
  $LocalInclusionFilterNeeded = $false
  $LocalExclusionFilterNeeded = $false

  if ($ShowOnlySAML) { $GraphFilterClauses += "preferredSingleSignOnMode eq 'saml'" }
  # Note: servicePrincipalType is NOT filterable on the Graph servicePrincipals endpoint - ExcludeLegacy is applied locally after retrieval

  if ($NameFilterInclusion) {
   $EscapedInclusion = $NameFilterInclusion.Replace("'","''")
   switch -Regex ($NameFilterInclusion) {
    '^[^*?]+$' {
     $GraphFilterClauses += "displayName eq '$EscapedInclusion'"
    }
    '^\*[^*?]+\*$' {
     $ContainsText = $NameFilterInclusion.Trim('*').Replace("'","''")
     $GraphFilterClauses += "contains(displayName,'$ContainsText')"
    }
    '^[^*?]+\*$' {
     $StartsWithText = $NameFilterInclusion.TrimEnd('*').Replace("'","''")
     $GraphFilterClauses += "startswith(displayName,'$StartsWithText')"
    }
    '^\*[^*?]+$' {
     $EndsWithText = $NameFilterInclusion.TrimStart('*').Replace("'","''")
     $GraphFilterClauses += "endswith(displayName,'$EndsWithText')"
    }
    default {
     $LocalInclusionFilterNeeded = $true
    }
   }
  }

  if ($NameFilterExclusion) {
   $EscapedExclusion = $NameFilterExclusion.Replace("'","''")
   switch -Regex ($NameFilterExclusion) {
    '^[^*?]+$' {
     $GraphFilterClauses += "displayName ne '$EscapedExclusion'"
    }
    '^\*[^*?]+\*$' {
     $NotContainsText = $NameFilterExclusion.Trim('*').Replace("'","''")
     $GraphFilterClauses += "not(contains(displayName,'$NotContainsText'))"
    }
    '^[^*?]+\*$' {
     $NotStartsWithText = $NameFilterExclusion.TrimEnd('*').Replace("'","''")
     $GraphFilterClauses += "not(startswith(displayName,'$NotStartsWithText'))"
    }
    '^\*[^*?]+$' {
     $NotEndsWithText = $NameFilterExclusion.TrimStart('*').Replace("'","''")
     $GraphFilterClauses += "not(endswith(displayName,'$NotEndsWithText'))"
    }
    default {
     $LocalExclusionFilterNeeded = $true
    }
   }
  }

  $GraphFilter = $null
  if ($GraphFilterClauses.Count -gt 0) {
   $GraphFilter = ($GraphFilterClauses -join " and ")
  }

  # Get Data (only required properties, with server-side filtering when available)
  $ValuesToShow = "id,appId,displayName,appRoleAssignmentRequired,preferredSingleSignOnMode,servicePrincipalType,notificationEmailAddresses,createdDateTime,replyUrls,signInAudience,passwordCredentials"
  $AppList = Get-AzureServicePrincipal -Token $authDetails.Token -ValuesToShow $ValuesToShow -GraphFilter $GraphFilter

  $Date_Today = Get-Date

  # Format data
  $Result = $AppList | Where-Object passwordCredentials | Select-Object `
   @{Name="Name";Expression={$_.DisplayName}},AppID,id,appRoleAssignmentRequired,
   @{Name="Mode";Expression={$_.preferredSingleSignOnMode}},
   @{Name="Type";Expression={$_.servicePrincipalType}},
   @{Name="Contacts";Expression={($_.notificationEmailAddresses | Sort-Object) -join ","}},
   @{Name="AppCreatedOn";Expression={$_.createdDateTime}},
   @{Name="URLs";Expression={$_.replyUrls -join ","}},
   @{Name="Audience";Expression={$_.signInAudience}} -ExpandProperty passwordCredentials | `
    Select-Object -Property `
    @{Name="SecretDescription";Expression={$_.DisplayName}},
    @{Name="SecretCreatedOn";Expression={$_.startDateTime}},
    @{Name="SecretExpiration";Expression={$_.endDateTime}},
    @{Name="ExpiresIn";Expression={(NEW-TIMESPAN -Start $Date_Today -End $_.endDateTime).Days}},* | `
     Select-Object  -ExcludeProperty displayName,createdDateTime,customKeyIdentifier,hint,keyId,secretText,startDateTime,endDateTime *,
     @{Name="Count";Expression={$AppList[$AppList.AppID.indexof($_.AppId)].passwordCredentials.Count}} # A lot Faster than Where cmdlet

  # Filter Data
  if ($LocalInclusionFilterNeeded) { $Result = $Result | Where-Object Name -like $NameFilterInclusion }
  if ($LocalExclusionFilterNeeded) { $Result = $Result | Where-Object Name -notlike $NameFilterExclusion }
  if ($ExcludeLegacy) { $Result = $Result | Where-Object Type -ne "Legacy" }
  if (! $ShowAll) { $Result = $Result | Where-Object ExpiresIn -lt $Expiration }

  # Print Data
  $Result | Sort-Object ExpiresIn | Select-Object Name,Type,Audience,Mode,appRoleAssignmentRequired,ExpiresIn,Count,AppCreatedOn,SecretExpiration,Contacts,URLs,AppID,ID,SecretDescription,SecretCreatedOn
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureServicePrincipalRBACPermission { # Add RBAC Permissions for Service Principals
 [CmdletBinding(DefaultParameterSetName = 'SPName_SubName')] # Optional: sets a default if no unique set is determined
 Param (
   # --- Parameter Set: ServicePrincipalName and SubscriptionName ---
  [Parameter(Mandatory = $true, ParameterSetName = 'SPName_SubName', HelpMessage = "The name of the Azure AD service principal.")]
  [Parameter(Mandatory = $true, ParameterSetName = 'SPName_SubID', HelpMessage = "The name of the Azure AD service principal.")]
  [string]$ServicePrincipalName,

  [Parameter(Mandatory = $true, ParameterSetName = 'SPID_SubName', HelpMessage = "The Object ID or Application ID of the Azure AD service principal.")]
  [Parameter(Mandatory = $true, ParameterSetName = 'SPID_SubID', HelpMessage = "The Object ID or Application ID of the Azure AD service principal.")]
  [string]$ServicePrincipalID,

  [Parameter(Mandatory = $true, ParameterSetName = 'SPName_SubName', HelpMessage = "The name of the Azure subscription.")]
  [Parameter(Mandatory = $true, ParameterSetName = 'SPID_SubName', HelpMessage = "The name of the Azure subscription.")]
  [string]$SubscriptionName,

  [Parameter(Mandatory = $true, ParameterSetName = 'SPName_SubID', HelpMessage = "The ID of the Azure subscription.")]
  [Parameter(Mandatory = $true, ParameterSetName = 'SPID_SubID', HelpMessage = "The ID of the Azure subscription.")]
  [string]$SubscriptionID,

  # --- Common Parameters ---
  [Parameter(Mandatory = $true, HelpMessage = "The permission level to assign (e.g., Reader, Contributor).")]
  [string]$Permission,

  [Parameter(Mandatory = $false, HelpMessage = "Optional. The name of the resource group to scope the permission. If not provided, permission is usually applied at the subscription scope.")]
  [string]$ResourceGroupName,

  $Token # Allow passing Token (Must be Azure Management Token) - Currently only used for Subscription
)
 if (! $SubscriptionID ) {
  if ($Token) {
   $SubscriptionID = $((Get-AzureSubscriptions -Name $SubscriptionName -Token $Token).id)
  } else {
   $SubscriptionID = $((Get-AzureSubscriptionsAZCLI -Name $SubscriptionName).id)
  }
 }
 if (! $SubscriptionID ) { write-host -ForegroundColor Red "Subscription $SubscriptionName not found" ; Return}

 if (! $ServicePrincipalID) { $ServicePrincipalID = (Get-AzureServicePrincipal -Token $authDetails.Token -Application $ServicePrincipalName).Id }
 if (! $ServicePrincipalID ) { write-host -ForegroundColor Red "Service Principal $ServicePrincipalName not found" ; Return}

 if ($ResourceGroupName) {
  Add-AzureADRBACRights -ID_Type ServicePrincipal -Id $ServicePrincipalID -Role $Permission -Scope "/subscriptions/$SubscriptionID/resourceGroups/$ResourceGroupName"
 } else {
  Add-AzureADRBACRights -ID_Type ServicePrincipal -Id $ServicePrincipalID -Role $Permission -Scope "/subscriptions/$SubscriptionID"
 }
}
Function Add-AzureServicePrincipalAssignments { # Add Assignments to Service principal, Assignment IDs are recommended, but UserName is possible but will be a lot slower. Uses Rest API with Token
 Param (
  [parameter(Mandatory = $true)][Alias('ServicePrincipalID')]$ServicePrincipal, # Service Principal To Update (DisplayName, AppID or Object ID)
  [parameter(Mandatory = $true)][Alias('ObjectToAddID')]$Member,
  $AppRole, # AppRole to add (default : User)
  $Token,
  [ValidateSet("userPrincipalName","groups","ServicePrincipals")]$Type = "userPrincipalName"
 )
 Try {
 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
 $headers = @{
  'Authorization' = "$($authDetails.Token.token_type) $($authDetails.Token.access_token)"
  'Content-type'  = "application/json"
 }

 if (Assert-IsGUID $ServicePrincipal) {
  # GUID input: try Object ID first, then AppID if Object ID lookup fails.
  $ServicePrincipalInfo = Get-AzureServicePrincipal -ID $ServicePrincipal -Token $authDetails.Token -ErrorAction SilentlyContinue
  if (! $ServicePrincipalInfo.ID) {
   $ServicePrincipalInfo = Get-AzureServicePrincipal -AppID $ServicePrincipal -Token $authDetails.Token -ErrorAction Stop
  }
 } else {
  $ServicePrincipalInfo = Get-AzureServicePrincipal -DisplayName $ServicePrincipal -Token $authDetails.Token -ErrorAction Stop
 }

 if (! $ServicePrincipalInfo.ID) { Throw "Service Principal not found: $ServicePrincipal" }
 $ServicePrincipalID = $ServicePrincipalInfo.ID

 if (Assert-IsGUID $Member) {
  $MemberGUID = $Member
 } else {
  $MemberEscaped = [System.Uri]::EscapeDataString(($Member -replace "'", "''"))
  if ($Type -eq "userPrincipalName") {
   $MemberURI = "https://graph.microsoft.com/v1.0/users?`$count=true&`$select=id&`$filter=userPrincipalName eq '$MemberEscaped'"
  } else {
   $MemberURI = "https://graph.microsoft.com/v1.0/$Type`?`$filter=displayname eq '$MemberEscaped'"
  }
  $MemberGUID = (Invoke-RestMethod -Method GET -Headers $headers -Uri $MemberURI -ErrorAction Stop).Value.Id
 }

 if (! $MemberGUID) { Throw "$Member not found as $Type" }
 if (@($MemberGUID).Count -ne 1) { Throw "Multiple members found for $Member as $Type; use an Object ID" }

 if ($AppRole) {
  if (Assert-IsGUID $AppRole) {
   $AppRoleID = $AppRole
  } else {
  $AppID = $ServicePrincipalInfo.appId
  $AppRoleID = ((Get-AzureAppRegistration -AppID $AppID -Token $authDetails.Token).appRoles | Where-Object displayName -eq "$AppRole").id
  if (! $AppRoleID ) { throw "AppRole not found : $AppRole"}
  }
 }

 $Body = (@{
  "principalId" = "$MemberGUID"
  "resourceId" =  "$ServicePrincipalID"
 })

 # App role is not a mandatory value
 if ($AppRole) {
  $Body.add("appRoleId" , "$AppRoleID")
 }

 $BodyJSON = $Body | ConvertTo-JSON -Depth 6

 $CMDParams = @{
  "URI"         = "https://graph.microsoft.com/v1.0/servicePrincipals/$ServicePrincipalID/appRoleAssignedTo"
  "Headers"     = $Headers
  "Method"      = "POST"
  "ContentType" = 'application/json'
  "Body" = $BodyJSON
 }

 # $CMDParams ;  return
 Invoke-RestMethod @CMDParams
 } catch {
  write-host -foregroundcolor "Red" -Object "Error adding permissions $Member to app $ServicePrincipalID : $($Error[0])"
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Set-AzureServicePrincipalContact { # Set Contact on Service Principal, can be used to set an email to receive notification of expiring secrets or certificates. Uses Graph API
 Param (
  [parameter(Mandatory=$true,ParameterSetName="AppRegistrationID")]$AppRegistrationID,
  [parameter(Mandatory=$true,ParameterSetName="ServicePrincipalID")]$ServicePrincipalID,
  [parameter(Mandatory=$true,ParameterSetName="AppRegistrationName")]$AppRegistrationName,
  [parameter(Mandatory=$true)]$Contact, # Can use multiple values like : "mail1@mail.com","mail2@mail.com"
  [switch]$Append,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  if ($AppRegistrationID) { $AppInfo = Get-AzureServicePrincipal -AppID $AppRegistrationID -Token $authDetails.Token -ErrorAction Stop }
  if ($AppRegistrationName) { $AppInfo = Get-AzureServicePrincipal -DisplayName $AppRegistrationName -Token $authDetails.Token -ErrorAction Stop }
  if ($ServicePrincipalID) { $AppInfo = Get-AzureServicePrincipal -ID $ServicePrincipalID -Token $authDetails.Token -ErrorAction Stop }
  if (! $AppInfo.ID) { Throw "Service Principal not found with AppID : $AppRegistrationID, Object ID : $ServicePrincipalID and AppName : $AppRegistrationName" }
  if ($Append) {
   $CurrentContacts = (Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals/$($AppInfo.ID)?`$select=notificationEmailAddresses").notificationEmailAddresses
   $FinalContact = $CurrentContacts + $Contact | Sort-Object Unique
   Write-Host "Found current Contacts $CurrentContacts, will append $Contact to app $($AppInfo.AppDisplayName). Full Contact List = $FinalContact"
  } else {
   $FinalContact = $Contact
  }
  $Body = (@{
   "notificationEmailAddresses" = @($FinalContact)
  })
  $BodyJSON = $Body | ConvertTo-JSON -Depth 6
  Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/servicePrincipals/$($AppInfo.ID)" -Method PATCH -Body $BodyJSON
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Remove-AzureServicePrincipalSecret { # Remove expired Service Principal secrets. Uses MGGraph
 Param (
  [switch]$Commit,
  [Parameter(ParameterSetName = 'GetByAppID', Mandatory = $true, HelpMessage = 'Specify the Application ID.')][string]$AppID,
  [Parameter(ParameterSetName = 'GetByID', Mandatory = $true, HelpMessage = 'Specify the Object ID.')][string]$ID,
  [Parameter(ParameterSetName = 'GetByDisplayName', Mandatory = $true, HelpMessage = 'Specify the Display Name.')][string]$DisplayName
 )
 Try {
  # Connect to MgGraph
  connect-MgGraph

  if ($ParameterSetName -eq "GetByAppID") {
   $sp = Get-MgServicePrincipal -Filter "appId eq '$AppID'"
  } elseif ($ParameterSetName -eq "GetByID") {
   $sp = Get-MgServicePrincipal -ServicePrincipalId $ID
  } elseif ($ParameterSetName -eq "GetByDisplayName") {
   $sp = Get-MgServicePrincipal -Filter "DisplayName eq '$DisplayName'"
  } else {
   Throw "No valid parameter set found"
  }

  # Get all current keys
  $allKeys = $sp.KeyCredentials

  # Filter: Keep only keys where EndDateTime is in the future
  $validKeys = $allKeys | Where-Object { $_.EndDateTime -gt (Get-Date) }

  # Check what we are about to do
  Write-Host "Found $( $allKeys.Count ) total keys." -ForegroundColor Cyan
  Write-Host "Keeping $( $validKeys.Count ) valid keys." -ForegroundColor Green
  Write-Host "Removing $( $allKeys.Count - $validKeys.Count ) expired keys." -ForegroundColor Yellow

  if (! $Commit) {
   Write-Host "This is a dry run. No keys will be removed. Use -Commit to apply changes." -ForegroundColor Magenta
  } else {
   if ($validKeys.Count -eq $allKeys.Count) {
    Write-Host "No expired keys to remove. Exiting." -ForegroundColor Green
   } elseif ($validKeys.Count -eq 0) {
    Write-Host "All keys are expired. Cannot use this to remove the last key (requires proof)" -ForegroundColor Red
   } else {
    Update-MgServicePrincipal -ServicePrincipalId $sp.Id -KeyCredentials $validKeys
   }
  }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
#endregion SECTION : Service Principal (Enterprise Applications) [Only]
#region SECTION : User Role Assignment (Not RBAC)

Function Get-AzureADRoleAssignments { # With GRAPH [Shows ALL Azure Roles assignments, unlike the other cmdline that misses some information] - But right now does not allow Eligible check
 Param (
  $Token,
  [Switch]$HideGUID
 )

 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Eligible value available here https://graph.microsoft.com/beta/roleManagement/directory/roleAssignmentScheduleInstances, but does not work with AzCli with User Authentication. Missing Consent
  # Would work with App registration login with the following value : RoleEligibilitySchedule.Read.Directory

  # Get all role definitions
  Progress -Message "Current Step : " -Value "Get all role definitions" -PrintTime
  $RoleDefinitionList = Get-AzureRoleDefinitions -Token $authDetails.Token

  # Get all Administrative Unit
  Progress -Message "Current Step : " -Value "Get all Administrative Unit" -PrintTime
  $AdminUnitList = Get-AzureAdministrativeUnit -Token $authDetails.Token

  # Get all Permanent Assignement
  Progress -Message "Current Step : " -Value "Get all Permanent Assignement" -PrintTime
  $DirectMembersGUID = Get-AzureRoleAssignements -Token $authDetails.Token

  # Get all Eligible Assignement
  Progress -Message "Current Step : " -Value "Get all Permanent Assignement" -PrintTime
  $DirectMembersEligibleGUID = Get-AzureRoleAssignementsEligible -Token $authDetails.Token

  # Convert all user ID
  Progress -Message "Current Step : " -Value "Convert all user ID" -PrintTime
  $AllUniquePrincipals = $DirectMembersGUID.principalId + $DirectMembersEligibleGUID.PrincipalID | Select-Object -Unique
  $PrincipalInfo = Get-AzureADObjectInfo -ObjectIDList $AllUniquePrincipals -Token $authDetails.Token

  Progress -Message "Current Step : " -Value "Check Roles" -PrintTime
  $Result = $DirectMembersGUID + $DirectMembersEligibleGUID | Select-Object *,
   @{name="roleDefinitionName";expression={
    if ($RoleDefinitionList.id.contains($_.roleDefinitionId)) {
     ($RoleDefinitionList[$RoleDefinitionList.id.indexof($_.roleDefinitionId)]).displayName
    } else {
     (Get-AzureADObjectInfo -ObjectID $_.roleDefinitionId -Token $authDetails.Token).displayName
    }
   }},
   @{name="directoryScopeInfo";expression={
    if ($_.directoryScopeID -like "/administrativeUnits/*" ) {
     $DirectoryScopeID = (($_.directoryScopeID).split('/'))[-1]
     [pscustomobject]@{Name=$(($AdminUnitList[$AdminUnitList.id.indexof($DirectoryScopeID)]).displayName);Type="Administrative Unit"}
    } elseif ($_.directoryScopeID -eq "/") {
     [pscustomobject]@{Name="Directory";Type="Directory"}
    } else {
     $ObjectInfo = Get-AzureADObjectInfo -ObjectID (($_.directoryScopeID).split('/'))[-1] -Token $authDetails.Token
     if (! $ObjectInfo) {
      [pscustomobject]@{Name="NOT FOUND Role $($_.roleDefinitionId) | Scope $($_.directoryScopeID) | principalId $($_.principalId) ";Type="NOT FOUND"}
     } else {
      [pscustomobject]@{Name=$($ObjectInfo.DisplayName);Type=$($ObjectInfo.Type)}
     }
    }
   }},
   @{name="PrincipalInfo";expression={
    if ($PrincipalInfo.id.contains($_.principalId)) { # Added check to ensure that a Principal was found otherwise it will just print the Principal ID
     $PrincipalInfo[$PrincipalInfo.id.indexof($_.principalId)]
    } else {
     $_.principalId
    }
   } } | Select-Object -ExcludeProperty directoryScopeInfo,PrincipalInfo *,
   @{name="directoryScopeName";expression={$_.directoryScopeInfo.Name}},
   @{name="directoryScopeType";expression={$_.directoryScopeInfo.Type}},
   @{name="principalName";expression={$_.PrincipalInfo.DisplayName}},
   @{name="principalType";expression={$_.PrincipalInfo.Type}},
   @{name="Type";expression={
    if ($_.SourceID -eq "roleEligibilityScheduleInstances") {
     'Eligible'
    } elseif ($_.assignmentType -eq 'Activated') {
     'Permanent Activated'
    } elseif (($_.SourceID -eq "roleAssignmentScheduleInstances") -and $_.endDateTime) {
     'Time Limited Permanent'
    } else {
     'Permanent'
    }
   }
  }

  if ($HideGUID) {
   $Result = $Result | Select-Object -ExcludeProperty *ID
  }
  $Result
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureADUserAssignedRole { # Get Role Assignement from ObjectID - Missing Eligible
 Param (
  $UserObjectID
 )
 # If object is empty return nothing (does not work if the param is set to mandatory)
 if (! $UserObjectID) {return}
 (az rest --method GET --uri "https://graph.microsoft.com/v1.0/rolemanagement/directory/roleAssignments?`$filter=principalId eq '$UserObjectID'" --header Content-Type=application/json | ConvertFrom-Json).value | Select-Object directoryScopeId,principalId,roleDefinitionId
}
Function Get-AzureRoleDefinitions { # Get all data but requires Service Principal with proper rights to get the values
 Param (
  $Token
 )
 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
 $Result = Get-AzureGraph -GraphRequest "/roleManagement/directory/roleDefinitions" -Token $authDetails.Token
 $Result | select-object id, displayName,description,templateId,isBuiltIn,isEnabled
}
Function Get-AzureRoleAssignements { # Get all Azure Roles Assignements
 Param (
  [parameter(Mandatory = $true)]$Token
 )

 $headers = @{
  'Authorization' = "$($Token.token_type) $($Token.access_token)"
  'Content-type'  = "application/json"
 }

 $FullResult = @()
 $CurrentResult = Invoke-RestMethod -Method GET -headers $headers -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?`$top=999"
 $FullResult += $CurrentResult.value
 While ($CurrentResult.'@odata.nextLink') {
  $CurrentResult = Invoke-RestMethod -Method GET -headers $headers -Uri $CurrentResult.'@odata.nextLink'
  $FullResult += $CurrentResult.value
 }
 $FullResult | Select-Object *,@{name="SourceID";expression={"roleAssignmentScheduleInstances"}}
}
Function Get-AzureRoleAssignementsEligible { # Get all Azure Eligible Roles
 Param (
  [parameter(Mandatory = $true)]$Token
 )

 $headers = @{
  'Authorization' = "$($Token.token_type) $($Token.access_token)"
  'Content-type'  = "application/json"
 }

 $FullResult = @()
 $CurrentResult = Invoke-RestMethod -Method GET -headers $headers -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?`$top=999"
 $FullResult += $CurrentResult.value
 While ($CurrentResult.'@odata.nextLink') {
  $CurrentResult = Invoke-RestMethod -Method GET -headers $headers -Uri $CurrentResult.'@odata.nextLink'
  $FullResult += $CurrentResult.value
 }
 $FullResult | Select-Object *,@{name="SourceID";expression={"roleEligibilityScheduleInstances"}}
}
Function Get-AzureAdministrativeUnit {
 Param (
  $Token,
  [string]$Name,
  [guid]$Id,
  [switch]$ShowMembers
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  if ($Id) {
   # Direct lookup by GUID — no need to enumerate all units
   $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "/directory/administrativeUnits/$Id"
   if ($Result) { $Result = @($Result) }
  } else {
   $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "/directory/administrativeUnits"

   # Apply name filter if provided
   if ($Name) {
    $Result = $Result | Where-Object { $_.displayName -like "*$Name*" }
   }
  }

  # Fetch members if ShowMembers flag is set
  if ($ShowMembers -and $Result) {
   $Result | ForEach-Object {
    $AdminUnitId = $_.id
    $Members = Get-AzureGraph -Token $authDetails.Token -GraphRequest "/directory/administrativeUnits/$AdminUnitId/members"
    $_ | Add-Member -MemberType NoteProperty -Name "members" -Value $Members -Force
   }
  }

  $Result | select-object * -ExcludeProperty deletedDateTime
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureRole {
 Param (
  [parameter(Mandatory = $true)]$Token,
  [Parameter(Mandatory=$true,ParameterSetName="ID")]$GroupID,
  [Parameter(Mandatory=$true,ParameterSetName="ID")]$RoleTemplateID,
  [Parameter(Mandatory=$true,ParameterSetName="ID")]$DirectoryScope,
  [Parameter(Mandatory=$true,ParameterSetName="Name")]$GroupName,
  [Parameter(Mandatory=$true,ParameterSetName="Name")]$RoleName,
  [Parameter(Mandatory=$true,ParameterSetName="Name")]$AdminUnitName

 )

 try {

 if (! $(Assert-IsTokenLifetimeValid -Token $Token -ErrorAction Stop) ) { Throw "Token is invalid, provide a valid token" }

 $BearerToken = $Token.access_token

 $Header = @{
  'Content-Type'  = "application\json"
  'Authorization' = "Bearer $BearerToken"
 }

 if ($GroupName) {
  # Get Group ID
  $GroupIDRequest = Invoke-RestMethod -Method GET -headers $Header -Uri "https://graph.microsoft.com/v1.0/Groups?`$count=true&`$select=id&`$filter=displayName eq '$GroupName'"
  $GroupID = $GroupIDRequest.Value.ID

  # Get Role ID
  $RoleTemplateIDRequest = (Invoke-RestMethod -Method GET -headers $Header -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions?`$filter=displayName eq '$RoleName'")
  $RoleTemplateID = $RoleTemplateIDRequest.Value.templateId
 }

 if (($AdminUnitName -eq "/") -or ($DirectoryScope -eq "/") ) {
  $DirectoryScope = '/'
 } else {
  if ($AdminUnitName) {
   # Get Scope
   $DirectoryScopeRequest = Invoke-RestMethod -Method GET -headers $Header -Uri "https://graph.microsoft.com/v1.0/directory/administrativeUnits?`$filter=displayName eq '$AdminUnitName'"
   $DirectoryScope = '/administrativeUnits/' +  $DirectoryScopeRequest.value.id
  }
 }

 if (! $GroupID) { throw "Group ID not found"}
 if (! $DirectoryScope) { throw "Incorrect DirectoryScope"}
 if (! $RoleTemplateID) { throw "Role not found"}

 $CMDParams = @{
   "URI"         = "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments"
   "Headers"     = $Header
   "Method"      = "POST"
   "ContentType" = 'application/json'
   "Body" = (@{
    'odata.type' = "#microsoft.graph.unifiedRoleAssignment"
    "principalId" = "$GroupID"
    "roleDefinitionId" =  "$RoleTemplateID"
    "directoryScopeId" = "$DirectoryScope"
   }) | ConvertTo-JSON -Depth 6
  }
  # $CMDParams ;  return
  $Result = Invoke-RestMethod @CMDParams
  $Result.Value | select-object id, displayName,description,templateId,isBuiltIn,isEnabled
 } catch {
  Write-host -ForegroundColor Red "Error Adding Role ($($Error[0]))"
 }
}

#endregion SECTION : User Role Assignment (Not RBAC)
#region SECTION : Devices

Function Get-AzureDeviceInfo { # Get Azure Device Information
 param(
  [parameter(Mandatory=$true)]$Device,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  if (! (Assert-IsGUID -Value $Device)) {
   $DeviceInfo = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/devices?`$filter=displayName eq '$Device'"
   if ($DeviceInfo) {
    $DeviceID = $DeviceInfo.id
   } else {
    Throw "Device $Device not found"
   }
  } else {
   $DeviceID = $Device
  }

  $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/devices/$DeviceID"

  if ($Result) {
   return $Result
  } else {
   Throw "Device $DeviceID not found"
  }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }

}
Function Get-AzureADUserOwnedDevice { # Find Owned Devices for a User, useful to find all devices a user has registered and can be used for Conditional Access
 Param (
  [Parameter(Mandatory)][Alias("UserID")]$User,
  $ValuesToShow = "displayName,deviceOwnership,isCompliant,enrollmentType,enrollmentProfileName,managementType,profileType,trustType,manufacturer,accountEnabled,approximateLastSignInDateTime,createdDateTime",
  $Token # Access Token retrieved with Get-AzureGraphAPIToken
 )

 Try {

  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/users/$User/ownedDevices?`$select=$ValuesToShow"

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Set-AzureDeviceExtensionAttribute { # Same as User but with the updates for Devices vs Users
 [CmdletBinding(DefaultParameterSetName = 'Set')]
 Param (
  [Parameter(Mandatory)]$Device,
  [Parameter(Mandatory)][Int32][ValidateRange(1,15)]$ExtensionAttributeNumber,
  [Parameter(Mandatory, ParameterSetName = 'Set')]$Value,
  [Switch]$ShowResult,
  [Parameter(Mandatory, ParameterSetName = 'Clear')][Switch]$Clear,
  $Token
 )
  Try {
   $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

   if (! (Assert-IsGUID -Value $Device)) {
    $DeviceObjectID = (Get-AzureDeviceInfo -Device $Device -Token $authDetails.Token).id
   } else {
    $DeviceObjectID = $Device
   }

   if (! $DeviceObjectID) { Throw "Device not found with provided value: $Device" }

   if ($Clear) { $Value = $null }

   $ParamJson = @{
    "extensionAttributes" = @{
     $("extensionAttribute"+$ExtensionAttributeNumber) = $Value
    }
   } | ConvertTo-json


   Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/devices/$DeviceObjectID" -Method PATCH -Body $ParamJson
   if ($ShowResult) {
    $ExtensionAttributeName = $("extensionAttribute"+$ExtensionAttributeNumber)
    Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/devices/$DeviceObjectID" | Select-Object displayName,userPrincipalName, @{name="extensionAttribute";expression={$_.onPremisesExtensionAttributes.$ExtensionAttributeName}}
   }
  } catch {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
}
Function Get-AzureDeviceIntuneAssignementGroups { # Find if a group is used in Intune, and show in which policies
 Param (
  [Parameter(Mandatory)]$Group,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  if (! (Assert-IsGUID -Value $Group -ErrorAction Stop)) {
   $GroupID = (Get-AzureADGroup -Group $Group -Token $authDetails.Token -ErrorAction Stop).id
  } else {
   $GroupID = $Group
  }
  if (! $GroupID) { Throw "Group not found with provided value: $Group" }
  $AllIntunePoliciesWithAssignements = Get-AzureGraph -Token $authDetails.Token -GraphRequest 'https://graph.microsoft.com/v1.0/deviceManagement/deviceConfigurations?$expand=assignments' -ErrorAction Stop
  Write-Verbose "Found $($AllIntunePoliciesWithAssignements.Count) Intune Device Configurations with Assignments, filtering for GroupID $GroupID"
  $AllIntunePoliciesWithAssignements | Where-Object {$_.assignments.target.GroupID -eq $GroupID}

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}

#endregion SECTION : Devices
#region SECTION : Administrative Unit Management

Function Get-AzureADAdministrativeUnit { # Get all Administrative Units with associated Data
 [CmdletBinding()]
 Param (
  $Filter,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  if ($authDetails.Method -eq "Token") {
   get-AzureGraph -Token $authDetails.Token -GraphRequest "/directory/administrativeUnits$Filter" -Method GET
  } else {
   (az rest --method GET --uri "https://graph.microsoft.com/v1.0/directory/administrativeUnits$Filter" --header Content-Type=application/json | ConvertFrom-Json).value | Select-Object displayName,id,description,membershipType,membershipRule | Sort-Object DisplayName
  }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}

#endregion SECTION : Administrative Unit Management
#region SECTION : Schema Extensions

Function Get-AzureADExtension { # Extract all schema extension of Azure AD
 #How to filter by Type :
 # ($result | ? targetTypes -Contains "user").count
 # ($result | ? targetTypes -Contains "Group").count
 # ($result | ? targetTypes -Contains "Message").count
 # $CurrentResult = az rest --method GET --uri "https://graph.microsoft.com/v1.0/schemaExtensions" --header Content-Type="application/json" -o json | convertfrom-json
 $CurrentResult = az rest --method GET --uri '"https://graph.microsoft.com/v1.0/schemaExtensions?$top=999"' --header Content-Type="application/json" -o json | convertfrom-json
 $CurrentResult.Value | Select-Object ID,description,targettypes,status,owner
 While ($CurrentResult.'@odata.nextLink') {
  $NextRequest = "`""+$CurrentResult.'@odata.nextLink'+"`""
  $CurrentResult = az rest --method GET --uri $NextRequest --header Content-Type="application/json" -o json | convertfrom-json
  $CurrentResult.Value | Select-Object ID,description,targettypes,status,owner
 }
}
#endregion SECTION : Schema Extensions
#region SECTION : Defender for Cloud (MDC)

Function Get-MDCConfiguration { # Retrieve Microsoft Defender For Cloud (MDC) configuration for all Subscriptions of current Tenant (uses AzCli rest API Access) | EXAMPLE FOR UNKNOWN NUMBER OF VALUES IN TABLE
 [CmdletBinding()]
 Param (
  $Token,
  $Subscription
 )
 Try {
 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
 If ($Subscription) {
  $Subscriptions = Get-AzureSubscriptions -Subscription $Subscription -Token $authDetails.Token
 } else {
  $Subscriptions = Get-AzureSubscriptions -Token $authDetails.Token
 }
 $APIVersion = "2024-01-01"
 $GlobalResult = $()

 #Variable to follow up the columns without having to rebuild the entire object (Otherwise export-csv only exports columns depending on the first object created)
 $MemberList = $('id','name','SubscriptionName','SubscriptionID','pricingTier','EnabledOn','FullJSON')
 $Subscriptions | ForEach-Object {
  $SubscriptionName = $_.Name
  $SubscriptionID = $_.ID
  Progress -PrintTime -Message "Checking subscription " -Value "$($_.subscriptionId) ($($_.Name))"

  # Export all information of MDC in current subscription
  $RawApiResponse = get-azuregraph -Token $authDetails.Token -GraphRequest "https://management.azure.com/subscriptions/$($_.subscriptionId)/providers/Microsoft.Security/pricings?api-version=$APIVersion"
  $Result = $RawApiResponse | Select-Object id,Name,
   @{Name="SubscriptionName";Expression={$SubscriptionName}},
   @{Name="SubscriptionID";Expression={$SubscriptionID}},
   @{Name="pricingTier";Expression={$_.properties.pricingTier}},
   @{Name="subPlan";Expression={$_.properties.subPlan}},
   @{Name="EnabledOn";Expression={$_.properties.enablementTime}},
   @{Name="Extensions";Expression={$_.properties.Extensions}},
   @{Name="additionalExtensionProperties";Expression={$_.properties.Extensions.additionalExtensionProperties}},
   @{Name="FullJSON";Expression={$_ | ConvertTo-Json -Depth 10}}

   # Convert Extension and Additional Extension content to additional columns built from the current Extension being used
   $Result | ForEach-Object {
   for ($ExtensionCount = 0; $ExtensionCount -le $($_.Extensions.count-1); $ExtensionCount++) {
    $ExtensionName = "EXT_" + $_.Extensions.Name[$ExtensionCount]
    $ExtensionValue = $_.Extensions.IsEnabled[$ExtensionCount]
    $ExtensionAdditionalProperties = $_.additionalExtensionProperties[$ExtensionCount]
    $MemberList+=$ExtensionName
    $_ | Add-Member -NotePropertyName $ExtensionName -NotePropertyValue $ExtensionValue
    if ($ExtensionAdditionalProperties) {
     $AdditionalPropertiesName = ($ExtensionAdditionalProperties | get-member -MemberType NoteProperty).Name
     $AdditionalPropertiesValue = $ExtensionAdditionalProperties.$AdditionalPropertiesName
     $_ | Add-Member -NotePropertyName $($ExtensionName+$AdditionalPropertiesName) -NotePropertyValue $AdditionalPropertiesValue
     $MemberList+=$($ExtensionName+$AdditionalPropertiesName)
    }
   }
  }
  $GlobalResult+=$Result
 }
 # Remove duplicate values
 $MemberList = $MemberList | Select-Object -Unique
 ProgressClear
 $GlobalResult | Select-Object $MemberList
 # $GlobalResult | Select-Object $MemberList | Export-Csv "$iClic_TempPath\MDCConfiguration_$([DateTime]::Now.ToString("yyyyMMdd")).csv"

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Enable-MDCDefaults { # Enable Microsoft Defender for Cloud (MDC)
 Param (
  [Parameter(Mandatory=$true)]$SubscriptionID,
  [Switch]$EnableVMProtection, # Does not set it by default until we have a clear view of the impact
  $APIVersion = "2024-01-01"
 )
 $BaseURL = "https://management.azure.com/subscriptions/$SubscriptionID/providers/Microsoft.Security/pricings"
 if ($EnableVMProtection) {
 # VirtualMachines
  $Body = '{\"properties\":{\"extensions\":[{\"isEnabled\":\"False\",\"name\":\"MdeDesignatedSubscription\"},{\"additionalExtensionProperties\":{\"ExclusionTags\":\"[]\"},\"isEnabled\":\"True\",\"name\":\"AgentlessVmScanning\"}],\"pricingTier\":\"Standard\",\"subPlan\":\"P2\"}"}'
  az rest --method PUT --uri "$BaseURL/VirtualMachines?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 }
 # SqlServers
 $Body = '{\"properties\":{\"pricingTier\":\"Standard\"}}'
 az rest --method PUT --uri "$BaseURL/SqlServers?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # AppServices
 $Body = '{\"properties\":{\"pricingTier\":\"Standard\"}}'
 az rest --method PUT --uri "$BaseURL/AppServices?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # StorageAccounts
 $Body = '{\"properties\":{\"extensions\":[{\"name\":\"OnUploadMalwareScanning\",\"isEnabled\":\"False\",},{\"name\":\"SensitiveDataDiscovery\",\"isEnabled\":\"True\"}],\"subPlan\":\"DefenderForStorageV2\",\"pricingTier\":\"Standard\"}}'
 az rest --method PUT --uri "$BaseURL/StorageAccounts?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # SqlServerVirtualMachines
 $Body = '{\"properties\":{\"pricingTier\":\"Standard\"}}'
 az rest --method PUT --uri "$BaseURL/SqlServerVirtualMachines?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # KubernetesService
 $Body = '{\"properties\":{\"pricingTier\":\"Free\",\"isEnabled\":\"False\"}}'
 az rest --method PUT --uri "$BaseURL/KubernetesService?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # ContainerRegistry
 $Body = '{\"properties\":{\"pricingTier\":\"Free\",\"isEnabled\":\"False\"}}'
 az rest --method PUT --uri "$BaseURL/ContainerRegistry?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # Keyvaults
 $body = '{\"name\":\"KeyVaults\",\"properties\":{\"pricingTier\":\"Standard\",\"subPlan\":\"PerKeyVault\"} }'
 az rest --method PUT --uri "$BaseURL/Keyvaults?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # Dns
 $Body = '{\"properties\":{\"pricingTier\":\"Free\",\"isEnabled\":\"False\"}}'
 az rest --method PUT --uri "$BaseURL/Dns?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # Arm
 $Body='{\"properties\":{\"pricingTier\":\"Standard\",\"subPlan\":\"PerSubscription\"}}'
 az rest --method PUT --uri "$BaseURL/Arm?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # OpenSourceRelationalDatabases
 $Body = '{\"properties\":{\"pricingTier\":\"Standard\"}}'
 az rest --method PUT --uri "$BaseURL/OpenSourceRelationalDatabases/?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # CosmosDbs
 $Body = '{\"properties\":{\"pricingTier\":\"Standard\"}}'
 az rest --method PUT --uri "$BaseURL/CosmosDbs?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # Containers (Updated on 2025-04-01)
 $Body='{\"name\":\"Containers\",\"properties\":{\"extensions\":[{\"isEnabled\":\"True\",\"name\":\"ContainerRegistriesVulnerabilityAssessments\"},{ \"isEnabled\": \"True\", \"name\": \"ContainerSensor\"},{\"isEnabled\": \"True\",\"name\": \"ContainerIntegrityContribution\"}],\"pricingTier\":\"Standard\"},\"type\":\"Microsoft.Security/pricings\"}}'
 az rest --method PUT --uri "$BaseURL/Containers?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # CloudPosture (CSPM) (Updated on 2025-04-01)
 $Body='{\"properties\":{\"extensions\":[{\"isEnabled\":\"True\",\"name\":\"SensitiveDataDiscovery\"},{\"isEnabled\":\"True\",\"name\":\"ContainerRegistriesVulnerabilityAssessments\"},{\"isEnabled\":\"True\",\"name\":\"AgentlessDiscoveryForKubernetes\"},{\"additionalExtensionProperties\":{\"ExclusionTags\":\"[]\"},\"isEnabled\":\"True\",\"name\":\"AgentlessVmScanning\"},{ \"isEnabled\": \"True\",\"name\": \"ApiPosture\"}],\"pricingTier\":\"Standard\"}}'
 az rest --method PUT --uri "$BaseURL/CloudPosture?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
 # Api
 $Body = '{\"properties\":{\"pricingTier\":\"Free\"}}'
 az rest --method PUT --uri "$BaseURL/Api?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
# AI (Updated on 2025-04-01)
 $Body = '{\"properties\":{\"extensions\": [ {\"isEnabled\": \"True\", \"name\": \"AIPromptEvidence\" }, { \"isEnabled\": \"False\", \"name\": \"AIPromptSharingWithPurview\" }],\"freeTrialRemainingTime\": \"P29DT22H11M\",\"pricingTier\": \"Standard\", \"resourcesCoverageStatus\": \"FullyCovered\"}}'
 az rest --method PUT --uri "$BaseURL/AI?api-version=$APIVersion" --headers "Content-Type=application/json" --body $body
}
#endregion SECTION : Defender for Cloud (MDC)
#region SECTION : DevOps

Function Get-ADO_Request { # Check documentation of API here : https://learn.microsoft.com/en-us/rest/api/azure/devops | Uses API Only
 <#
 .SYNOPSIS
  Standard Wrapper for Azure DevOps GET Requests (API Only).
 .DESCRIPTION
  PS 7+ Compatible. Handles Auth, Pagination, and Error unwrapping.
  Strictly GET only. Uses Token Object for Auth.
 #>
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $true, Position = 0)]
  [string]$RequestURI,

  [Parameter(Mandatory = $true)]
  [string]$Organization,

  [Parameter()]
  $Token, # Accepts the full Token Object

  [string]$BaseURI = "https://dev.azure.com/"
 )

 $AzureDevOpsServiceAppID = "499b84ac-1321-427f-aa17-267ca6975798" # Azure DevOps

 # Global Try/Catch for Auth + Execution
 try {
  # 1. Standardized Authentication
  # We use -TokenOnly to enforce the use of the Token Object (no CLI fallback here)
  # This ensures the header construction below always has valid token properties.
  try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $TokenScopes = ([string]$authDetails.token.scope) -split '\s+'
  if (-not ($TokenScopes -contains "$AzureDevOpsServiceAppID/.default" -or
            $TokenScopes -contains "$AzureDevOpsServiceAppID/user_impersonation")) { throw "Token does not have the required scope. ADO Token is mandatory" }
  } catch {
  Throw "Authentication failed: $($_.Exception.Message)"
  return
  }

  $Header = @{
  'Authorization' = "$($authDetails.token.token_type) $($authDetails.token.access_token)"
  }

  # 2. URI Construction
  $CleanBase = "$($BaseURI.TrimEnd('/'))/$($Organization.Trim('/'))/_apis/"
  $TargetUri = $CleanBase + $RequestURI.TrimStart('/')

  Write-Verbose "ADO Request: $TargetUri"

  # 3. Execution
  # Note: We do NOT send Content-Type for GET requests to avoid 400 errors on strict endpoints (Graph).
  $Result = Invoke-WebRequest -Uri $TargetUri -Method Get -Headers $Header

  # Safety Check: Did we get a Login Page?
  if ($Result.Headers['Content-Type'] -like "text/html*") {
  Throw "API returned HTML instead of JSON. Check Permissions/URL."
  }

  $Payload = $Result.Content | ConvertFrom-Json
  $FullResult = @()

  # Smart Unwrap (Value vs Single Object)
  if ($Payload.PSObject.Properties.Match('value') -and ($Payload.value -is [System.Array])) {
  $FullResult += $Payload.value
  } else {
  $FullResult += $Payload
  }

  # 4. Pagination (Standard ADO Pattern)
  $ContinuationToken = $Result.Headers.'x-ms-continuationtoken'
  while ($ContinuationToken) {
  Write-Verbose "Fetching next page..."
  $Separator = if ($TargetUri -match '\?') { '&' } else { '?' }
  $NextPageUri = "${TargetUri}${Separator}continuationToken=$ContinuationToken"

  $Result = Invoke-WebRequest -Uri $NextPageUri -Method Get -Headers $Header
  $Payload = $Result.Content | ConvertFrom-Json

  if ($Payload.PSObject.Properties.Match('value')) {
  $FullResult += $Payload.value
  } else {
  $FullResult += $Payload
  }
  $ContinuationToken = $Result.Headers.'x-ms-continuationtoken'
  }

  return $FullResult

 } catch {
  # PS 7+ Robust Error Handling
  $Ex = $_.Exception
  $Msg = $Ex.Message

  if ($Ex.Response) {
  try {
  $RawContent = $Ex.Response.Content.ReadAsStringAsync().Result
  $Msg = "HTTP $($Ex.Response.StatusCode) | Body: $RawContent"
  } catch {
  $Msg = "HTTP $($Ex.Response.StatusCode) (Body disposed/unreadable)"
  }
  }

  Write-Error "Request Failed for '$TargetUri': $Msg"
  return $null
 }
}
Function Get-ADOPermissions_Groups { # Get all ADO Permissions for all Projects (or a single project) | Uses on Get-ADO_Request
 param (
  [string]$ProjectName,
  [Parameter(Mandatory = $false)]$Token,
  [Parameter(Mandatory = $false)]$Organization
 )

 Try {
  if (! $Token) { $Token = $global:ADOToken }
  if (! $Token) { throw "No Token provided and no global ADOToken available" }
  if (! $Organization) { $Organization = $global:AzureDevOpsOrganizationName }
  if (! $Organization) { throw "No Organization provided and no global AzureDevOpsOrganizationName available" }


 # 1. Get Project List
 if ($ProjectName) {
  # Encode name for URL safety (e.g. "My Project" -> "My%20Project")
  $EncodedName = [Uri]::EscapeDataString($ProjectName)
  $URI = "projects/$EncodedName`?api-version=7.0"

  Write-Verbose "Fetching single project from: $URI"

  # Force result into an array explicitly to prevent null-pipeline issues
  $RawResult = Get-ADO_Request -RequestURI $URI -Token $Token -Organization $Organization -ErrorAction Stop
  $ProjectList = @($RawResult)

  # Debugging Output
  if (($ProjectList.Count -eq 0) -or ($null -eq $ProjectList[0])) {
   Write-Warning "Project '$ProjectName' lookup returned empty/null. Check if project name is exact."
   return
  }
  Write-Verbose "Project Lookup Success: Found '$($ProjectList[0].name)' (ID: $($ProjectList[0].id))"

 } else {
  $ProjectList = Get-ADO_Request -RequestURI "projects?api-version=7.0" -Token $Token -Organization $Organization
  $ProjectList = $ProjectList | Sort-Object name
 }

 # 2. Process Projects
 foreach ($Proj in $ProjectList) {
  if ($null -eq $Proj) { continue } # Skip nulls

  $ProjectRealName = $Proj.name
  $ProjectId = $Proj.id

  $CleanProjectName = $ProjectRealName -replace " - ","-" -replace "- ","_" -replace "--","-" -replace " ","_"

  Write-Progress -Activity "Fetching Permissions" -Status "Checking Project: $ProjectRealName"

  try {
   # 3. Get Project Descriptor
   $DescriptorObj = Get-ADO_Request -RequestURI "graph/descriptors/$ProjectId" -Token $Token -Organization $Organization -BaseURI "https://vssps.dev.azure.com/"

   # Handle wrapped vs unwrapped descriptor return
   if ($DescriptorObj -is [Array]) { $Descriptor = $DescriptorObj[0].value }
   elseif ($DescriptorObj.value) { $Descriptor = $DescriptorObj.value }
   else { $Descriptor = $DescriptorObj }

   if ([string]::IsNullOrWhiteSpace($Descriptor)) {
    Write-Warning "Could not find descriptor for project: $ProjectRealName. Skipping."
    continue
   }

   # 4. Get Groups
   $GroupList = Get-ADO_Request -RequestURI "graph/groups?scopeDescriptor=$Descriptor" -Token $Token -Organization $Organization -BaseURI "https://vssps.dev.azure.com/"

   if ($GroupList) {
    $AADCount = ($GroupList | Where-Object origin -eq "aad").Count

    $GroupList | Select-Object `
     @{Name="ProjectRealName";Expression={$ProjectRealName}},
     @{Name="ProjectName";Expression={$CleanProjectName}},
     @{Name="PermissionName";Expression={$_.displayName}},
     @{Name="PermissionID";Expression={$_.descriptor}},
     origin,
     isCrossProject,
     subjectKind,
     @{Name="AADGroupCount";Expression={$AADCount}}
   }
  } catch {
   Write-Warning "Failed to retrieve permissions for project '$ProjectRealName': $($_.Exception.Message)"
  }
  }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-ADOProjectList { # Get All Azure DevOps project list | Uses on Get-ADO_Request
 param (
  [Parameter(Mandatory = $false)]$Token,
  [Parameter(Mandatory = $false)]$Organization
 )
 Try {

  if (! $Token) { $Token = $global:ADOToken }
  if (! $Token) { throw "No Token provided and no global ADOToken available" }
  if (! $Organization) { $Organization = $global:AzureDevOpsOrganizationName }
  if (! $Organization) { throw "No Organization provided and no global AzureDevOpsOrganizationName available" }

  Get-ADO_Request -RequestURI "projects" -Token $Token -Organization $Organization

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }

}
Function Get-ADOUsers { # Get All Azure DevOps Users | Uses on Get-ADO_Request
 param (
  [Parameter(Mandatory = $false)]$Token,
  [Parameter(Mandatory = $false)]$Organization
 )
 Try {

  if (! $Token) { $Token = $global:ADOToken }
  if (! $Token) { throw "No Token provided and no global ADOToken available" }
  if (! $Organization) { $Organization = $global:AzureDevOpsOrganizationName }
  if (! $Organization) { throw "No Organization provided and no global AzureDevOpsOrganizationName available" }

  Get-ADO_Request -RequestURI "graph/users" -Token $Token -Organization $Organization -BaseURI "https://vssps.dev.azure.com/"

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-ADOGroups { # Get All Azure DevOps Groups | Uses on Get-ADO_Request
 param (
  [Parameter(Mandatory = $false)]$Token,
  [Parameter(Mandatory = $false)]$Organization
 )
 Try {

 if (! $Token) { $Token = $global:ADOToken }
 if (! $Token) { throw "No Token provided and no global ADOToken available" }
 if (! $Organization) { $Organization = $global:AzureDevOpsOrganizationName }
 if (! $Organization) { throw "No Organization provided and no global AzureDevOpsOrganizationName available" }

  Get-ADO_Request -RequestURI "graph/groups" -Token $Token -Organization $Organization -BaseURI "https://vssps.dev.azure.com/"

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-ADORepositoryList { # Get All Azure DevOps Repository from a single Project | Get-ADO_Request
 param (
  [Parameter(Mandatory)]$ProjectName,
  [Parameter(Mandatory = $false)]$Token,
  [Parameter(Mandatory = $false)]$Organization
 )
 Try {
 if (! $Token) { $Token = $global:ADOToken }
 if (! $Token) { throw "No Token provided and no global ADOToken available" }
 if (! $Organization) { $Organization = $global:AzureDevOpsOrganizationName }
 if (! $Organization) { throw "No Organization provided and no global AzureDevOpsOrganizationName available" }

  # 1. Resolve Project Name to ID
  # We look up the project first because using the Project ID in the URL is safer than using a name with spaces.
  $EncodedProject = [Uri]::EscapeDataString($ProjectName)
  $ProjectReq = Get-ADO_Request -RequestURI "projects/$EncodedProject`?api-version=7.0" -Token $Token -Organization $Organization

  # Handle wrapper return types (Array vs Single Object)
  $ProjectObj = if ($ProjectReq -is [Array]) { $ProjectReq[0] } else { $ProjectReq }

  if (-not $ProjectObj -or -not $ProjectObj.id) {
   Write-Warning "Project '$ProjectName' not found. Cannot list repositories."
   return
  }

  $ProjectId = $ProjectObj.id
  Write-Verbose "Resolved Project '$ProjectName' to ID: $ProjectId"

  # 2. Force Project Context using ID
  # We inject the Project ID into the Organization path. URL becomes: https://dev.azure.com/{Org}/{ProjectID}/_apis/git/repositories
  $ScopedContext = "$Organization/$ProjectId"

  $Result = Get-ADO_Request -RequestURI "git/repositories?api-version=7.0" -Token $Token -Organization $ScopedContext

  Write-Verbose "Repositories found: $(@($Result).Count)"

  # 3. Output
  $Result | Sort-Object name | Select-Object name,@{N="Size";E={
   if (Get-Command "Format-Filesize" -ErrorAction SilentlyContinue) {
    Format-Filesize $_.size
   } else {
    $_.size
   }
  }},remoteUrl

  } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-ADOProjectMembers {# Get all members of a Project (it lists only Groups AAD & ADO)
 <#
 .SYNOPSIS
  Lists all Groups (ADO & AAD) in a specific Project.
 .DESCRIPTION
  Uses 'Get-AuthMethod' for standardized authentication.
  1. Validates Token.
  2. Resolves Project Name to ID (Safe Listing).
  3. Resolves ID to Scope Descriptor.
  4. Lists groups in Scope.
 #>
 param (
  [Parameter(Mandatory)][string]$ProjectName,
  [Parameter(Mandatory = $false)][string]$Organization,
  $Token,
  [string]$Filter,
  [Switch]$ShowAll
 )

 # 1. Standardized Authentication
 try {

 if (! $Token) { $Token = $global:ADOToken }
 if (! $Token) { throw "No Token provided and no global ADOToken available" }
 if (! $Organization) { $Organization = $global:AzureDevOpsOrganizationName }
 if (! $Organization) { throw "No Organization provided and no global AzureDevOpsOrganizationName available" }

 $CoreUrl = "https://dev.azure.com/$Organization"
 $VsspsUrl = "https://vssps.dev.azure.com/$Organization"

 # 2. Resolve Project ID (Safe Lookup)
 Write-Verbose "1. Resolving Project ID for '$ProjectName'..."
 try {
  $ProjUrl = "$CoreUrl/_apis/projects?api-version=7.0"
  $Response = Get-AzureGraph -GraphRequest $ProjUrl -Token $token -ErrorAction Stop

  # if ($Response.ContentType -like "text/html*") { throw "API returned HTML. Token may be expired or invalid." }
  if ($Response.Contains('html PUBLIC')) { throw "API returned HTML. Token may be expired or invalid." }

  # Case-insensitive lookup
  $ProjectObj = $Response | Where-Object { $_.name -ieq $ProjectName } | Select-Object -First 1

  if (-not $ProjectObj) {
  Write-Error "Project '$ProjectName' not found in organization '$Organization'."
  return
  }

  $ProjectId = $ProjectObj.id
  Write-Verbose "   Found Project ID: $ProjectId"
 } catch {
  Write-Error "Failed to list projects. $($_.Exception.Message)"
  return
 }

 # 3. Resolve Scope Descriptor
 Write-Verbose "2. Resolving Scope Descriptor..."
 try {
  $DescUrl = "$VsspsUrl/_apis/graph/descriptors/$ProjectId`?api-version=7.0-preview"
  $DescRes = Get-AzureGraph -GraphRequest $DescUrl -Token $token -ErrorAction Stop

  $ScopeDescriptor = $DescRes
  Write-Verbose "   Scope Descriptor: $ScopeDescriptor"
 } catch {
  Write-Error "Failed to get project scope. $($_.Exception.Message)"
  return
 }

 # 4. List Groups
 Write-Verbose "3. Fetching groups..."
 try {
  $GroupsUrl = "$VsspsUrl/_apis/graph/groups`?scopeDescriptor=$ScopeDescriptor&api-version=7.0-preview"
  $Response = Get-AzureGraph -GraphRequest $GroupsUrl -Token $token -ErrorAction Stop

  $AllGroups = $Response
 } catch {
  Write-Error "Failed to list groups. $($_.Exception.Message)"
  return
 }

 if (-not $AllGroups) {
  Write-Verbose "No groups found."
  return
 }

 # 5. Filter & Output
 if ($Filter) {
  $AllGroups = $AllGroups | Where-Object { $_.displayName -like "*$Filter*" }
 }

 $Sorted = $AllGroups | Sort-Object displayName

 if ($ShowAll) {
  $Sorted
 } else {
  $Sorted | Select-Object displayName, principalName, origin, subjectKind, descriptor
 }
  } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-ADOGroupMembers { # Get all members of a Azure DevOps Group (Requires Group Descriptor in Azure DevOps)
 param (
  [Parameter(Mandatory)][string]$GroupDescriptor,
  $Token,
  $Organization,
  [Switch]$ShowAll
 )

 try {
  if (! $Token) { $Token = $global:ADOToken }
  if (! $Token) { throw "No Token provided and no global ADOToken available" }
  if (! $Organization) { $Organization = $global:AzureDevOpsOrganizationName }
  if (! $Organization) { throw "No Organization provided and no global AzureDevOpsOrganizationName available" }

 # 1. Clean Input
 $CleanDescriptor = ($GroupDescriptor -split '\?')[0].Trim().Trim("'").Trim('"')
 $EncodedDescriptor = [Uri]::EscapeDataString($CleanDescriptor)

 Write-Verbose "1. Fetching memberships..."
 $BaseUrl = "https://vssps.dev.azure.com/$Organization"

 # 2. Get Membership List (The IDs)
 try {
  $MemUrl = "$BaseUrl/_apis/graph/memberships/$EncodedDescriptor`?direction=down&api-version=7.0-preview"
  $MembershipLinks = Get-AzureGraph -GraphRequest $MemUrl -Token $Token -ErrorAction Stop
 } catch {
  Write-Error "Failed to get members. API Error: $($_.Exception.Message)"
  return
 }

 if (-not $MembershipLinks) {
  Write-Verbose "Group is empty."
  return
 }

 Write-Verbose "2. Found $( $MembershipLinks.Count ) member(s). Resolving types..."

 # 3. Universal Resolve (The "Triple Hunter" Logic)
 $FullMembers = foreach ($Link in $MembershipLinks) {
  if ($null -eq $Link) { continue }

  $MemberDescriptor = $Link.memberDescriptor
  $EncodedMember = [Uri]::EscapeDataString($MemberDescriptor)
  $MemberDetails = $null

  # --- STRATEGY: Try endpoints in order of likelihood ---

  # Attempt A: USER
  if (-not $MemberDetails) {
  try {
   $Url = "$BaseUrl/_apis/graph/users/$EncodedMember`?api-version=7.0-preview"
   $MemberDetails = Get-AzureGraph -GraphRequest $Url -Token $Token -ErrorAction Stop
   $MemberDetails | Add-Member -MemberType NoteProperty -Name "Type" -Value "User" -Force
  } catch {
   Write-Verbose "  [$MemberDescriptor] Not a User. Checking Group..."
  }
  }

  # Attempt B: GROUP
  if (-not $MemberDetails) {
  try {
   $Url = "$BaseUrl/_apis/graph/groups/$EncodedMember`?api-version=7.0-preview"
   $MemberDetails = Get-AzureGraph -GraphRequest $Url -Token $Token -ErrorAction Stop
   $MemberDetails | Add-Member -MemberType NoteProperty -Name "Type" -Value "Group" -Force
  } catch {
   Write-Verbose "  [$MemberDescriptor] Not a Group. Checking Service Principal..."
  }
  }

  # Attempt C: SERVICE PRINCIPAL
  if (-not $MemberDetails) {
  try {
   $Url = "$BaseUrl/_apis/graph/serviceprincipals/$EncodedMember`?api-version=7.0-preview"
   $MemberDetails = Get-AzureGraph -GraphRequest $Url -Token $Token -ErrorAction Stop
   $MemberDetails | Add-Member -MemberType NoteProperty -Name "Type" -Value "ServicePrincipal" -Force
  } catch {
   Write-Verbose "  [$MemberDescriptor] Not a Service Principal."
  }
  }

  # 4. Result Output
  if ($MemberDetails) {
  $MemberDetails
  } else {
  # If all 3 fail, it's truly unresolvable (e.g. deleted user)
  [PSCustomObject]@{
   descriptor = $MemberDescriptor
   displayName = "Unknown (Lookup Failed)"
   principalName = "N/A"
   Type = "Unknown"
  }
  }
 }

 # 5. Output
 if ($ShowAll) {
  $FullMembers | Sort-Object displayName
 } else {
  $FullMembers | Sort-Object displayName | Select-Object displayName, principalName, Type, descriptor
 }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function New-ADOAADGroup { # Create AAD Group inside Azure DevOps based on AAD GRoup
 <#
 .SYNOPSIS
  Materializes (Links) an AAD Group into Azure DevOps.
 .DESCRIPTION
  Replaces 'az devops security group create --origin-id ...'
  Uses the Graph API to create/sync an AAD group descriptor in ADO.
 #>
 param (
  [Parameter(Mandatory)][string]$AADObjectId, # The Object ID from Azure AD (OriginID)
  [Parameter(Mandatory)][string]$Organization,
  [Parameter()]$Token,
  [Switch]$ShowAll
 )

 # 1. Standardized Authentication
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
 } catch {
  Write-Error "Authentication check failed: $($_.Exception.Message)"
  return
 }

 $Header = @{
  'Authorization' = "$($authDetails.token.token_type) $($authDetails.token.access_token)"
 }

 $VsspsUrl = "https://vssps.dev.azure.com/$Organization"

 # 2. Prepare Payload
 # To add an AAD group, we send its OriginID (The GUID from Azure AD)
 $Body = @{
  originId = $AADObjectId
 } | ConvertTo-Json

 Write-Verbose "Materializing AAD Group ($AADObjectId) in Organization '$Organization'..."

 # 3. Execute Create (POST)
 try {
  $CreateUrl = "$VsspsUrl/_apis/graph/groups`?api-version=7.0-preview"

  # We use POST here to create/link the group
  $Response = Invoke-RestMethod -Uri $CreateUrl -Method Post -Headers $Header -Body $Body -ErrorAction Stop

  Write-Verbose "Success! Group Descriptor: $($Response.descriptor)"

  if ($ShowAll) {
  $Response
  } else {
  $Response | Select-Object displayName, principalName, origin, subjectKind, descriptor
  }

 } catch {
  # Handle specific error where group might already exist or permission denied
  $Msg = $_.Exception.Message
  if ($_.Exception.Response) {
  try {
   $Raw = $_.Exception.Response.Content.ReadAsStringAsync().Result
   $Msg += " | API Body: $Raw"
  } catch {
   $Msg += " (Body unreadable)"
  }
  }
  Write-Error "Failed to add AAD Group. $Msg"
 }
}
Function Add-ADOGroupMember { # Add ADO Group inside and ADO Group
 <#
 .SYNOPSIS
  Adds a Member (User/Group) to an Azure DevOps Group.
 .DESCRIPTION
  Replaces 'az devops security group membership add'.
  Uses Graph API 'PUT' to link a Subject (Child) to a Container (Parent).
 #>
 param (
  [Parameter(Mandatory)][string]$MemberDescriptor, # The Child (e.g. $GroupInfo.descriptor)
  [Parameter(Mandatory)][string]$GroupDescriptor,  # The Parent (e.g. $_.Descriptor)
  [Parameter(Mandatory)][string]$Organization,
  [Parameter()]$Token,
  [Switch]$ShowAll
 )

 # 1. Standardized Authentication
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
 } catch {
  Write-Error "Authentication check failed: $($_.Exception.Message)"
  return
 }

 # PUT requests generally don't need a body here, but we still define the Auth header.
 $Header = @{
  'Authorization' = "$($authDetails.token.token_type) $($authDetails.token.access_token)"
 }

 $VsspsUrl = "https://vssps.dev.azure.com/$Organization"

 # 2. Clean Inputs (Safety)
 $CleanMember = $MemberDescriptor.Trim()
 $CleanGroup = $GroupDescriptor.Trim()

 Write-Verbose "Adding Member ($CleanMember) to Group ($CleanGroup)..."

 # 3. Execute Add (PUT)
 # API Format: PUT /_apis/graph/memberships/{subjectDescriptor}/{containerDescriptor}
 try {
  $LinkUrl = "$VsspsUrl/_apis/graph/memberships/$CleanMember/$CleanGroup`?api-version=7.0-preview"

  $Response = Invoke-RestMethod -Uri $LinkUrl -Method Put -Headers $Header -ErrorAction Stop

  Write-Verbose "Success! Membership created."

  if ($ShowAll) {
  $Response
  } else {
  # Return a clean object showing the relationship
  [PSCustomObject]@{
   Action = "Add"
   MemberDescriptor = $Response.memberDescriptor
   ContainerDescriptor = $Response.containerDescriptor
  }
  }

 } catch {
  $Msg = $_.Exception.Message
  if ($_.Exception.Response) {
  try {
   $Raw = $_.Exception.Response.Content.ReadAsStringAsync().Result
   $Msg += " | API Body: $Raw"
  } catch {
   $Msg += " (Body unreadable)"
  }
  }
  Write-Error "Failed to add member to group. $Msg"
 }
}

#endregion SECTION : DevOps
#region SECTION : MFA

Function Get-AzureADUserMFA { # Extract all MFA Data for all users (Graph Loop - Fast) - seems to give about 1000 response per loop - Added a Restart on Throttle/Fail
  [CmdletBinding()]
 Param (
  $ExportFileName = "$iClic_TempPath\Global_AzureAD_MFA_Status_$([DateTime]::Now.ToString("yyyyMMdd")).csv",
  $Token,
  [Switch]$FileExport
 )

 try {
  # Doc here : https://learn.microsoft.com/en-us/graph/api/resources/userRegistrationDetails?view=graph-rest-1.0&preserve-view=true
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $UserRegistrationMethods = get-azuregraph -GraphRequest "https://graph.microsoft.com/beta/reports/authenticationMethods/userRegistrationDetails`?`$top=999" -Token $authDetails.token -Throttle $Throttle
  if ($FileExport) {
   $UserRegistrationMethods | Export-CSV $ExportFileName
   Write-Blank
   Return $ExportFileName
  } else {
   Return $UserRegistrationMethods
  }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureADUserMFAPhone { # Add phone number as a method for users
 Param (
  $Token, # Access Token retrieved with Get-AzureGraphAPIToken
  [parameter(Mandatory = $true)]$PhoneNumber,
  [parameter(Mandatory = $true)][Alias("User")]$UPNorID # can be UPN or GUID
 )

 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $params = @{
   phoneNumber = $PhoneNumber
   phoneType = "mobile"
  }

  $GraphURL = "https://graph.microsoft.com/v1.0/users/$UPNorID/authentication/phoneMethods/"

  # Add check if user is found and / exists
  # Add check if value already exists

  $ParamJson = $params | convertto-json

  $Result = get-azuregraph -Token $authDetails.Token -GraphRequest $GraphURL -Body $ParamJson -Method POST

  if (! $Result) {
   Throw "Error during apply of update"
  }
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureAdUserMFATemporaryAccessPass { # Add Temporary Access Pass as a method for users
 [CmdletBinding(DefaultParameterSetName = "ByEndDateTime")]
 Param (
  $Token, # Access Token retrieved with Get-AzureGraphAPIToken
  [parameter(Mandatory = $true)]$User, # can be UPN or GUID
  [Parameter(ParameterSetName = "ByEndDateTime")]
  [Parameter(ParameterSetName = "ByDuration")]
  $StartDateTime=([DateTime]::Now),
  [Parameter(ParameterSetName = "ByEndDateTime")]
  $EndDateTime=([DateTime]::Now).AddHours(1),
  [Parameter(ParameterSetName = "ByDuration", Mandatory = $true)]
  [ValidateRange(60, 43200)]
  [int]$DurationInMinutes,
  [string]$DisplayName = "iClic Generated Temporary Access Pass"
 )

 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -tokenOnly

  # Graph validates TAP datetimes in UTC; always send explicit UTC values.
  $StartDateTimeUtc = ([DateTime]$StartDateTime).ToUniversalTime()
  if ($PSCmdlet.ParameterSetName -eq "ByDuration") {
   $LifetimeInMinutes = [int]$DurationInMinutes
   $EndDateTimeUtc = $StartDateTimeUtc.AddMinutes($LifetimeInMinutes)
  } else {
   $EndDateTimeUtc = ([DateTime]$EndDateTime).ToUniversalTime()

   if ($EndDateTimeUtc -le $StartDateTimeUtc) {
    Throw "EndDateTime must be greater than StartDateTime"
   }

   $LifetimeInMinutes = [int][Math]::Ceiling(($EndDateTimeUtc - $StartDateTimeUtc).TotalMinutes)

   if ($LifetimeInMinutes -le 0) {
    Throw "EndDateTime must be at least 1 minute greater than StartDateTime"
   }
  }

  $params = @{
   startDateTime = $StartDateTimeUtc.ToString("o")
   lifetimeInMinutes = $LifetimeInMinutes
   displayName = $DisplayName
  }
  $ParamJson = $params | convertto-json
  $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/users/$User/authentication/temporaryAccessPassMethods/" -Method POST -Body $ParamJson

  if (! $Result) {
   Throw "Error during apply of update"
  } else {
   $UserDisplayName = (Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/users/$User`?`$select=displayName").displayname
   $Result | Select-Object -ExcludeProperty '@odata.context',createdDateTime,startDateTime,endDateTime *,
   @{Name="CreatedDateTimeLocal"; Expression={ ([DateTimeOffset]$_.createdDateTime).LocalDateTime }},
   @{Name="UserName"; Expression={ $User }},
   @{Name="UserDisplayName"; Expression={ $UserDisplayName }},
    @{Name="startDateTimeUTC"; Expression={ ([DateTimeOffset]$_.startDateTime).UtcDateTime }},
    @{Name="startDateTimeLocal"; Expression={ ([DateTimeOffset]$_.startDateTime).LocalDateTime }},
    @{Name="endDateTimeUTC"; Expression={ ([DateTimeOffset]$_.startDateTime).AddMinutes([double]$_.lifetimeInMinutes).UtcDateTime }},
    @{Name="endDateTimeLocal"; Expression={ ([DateTimeOffset]$_.startDateTime).AddMinutes([double]$_.lifetimeInMinutes).LocalDateTime }}
  }
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureADUserMFADeviceBoundAAGUID { # Retrieve Azure AD User MFA Device Bound AA GUIDs
 Param (
  $Token, # Access Token retrieved with Get-AzureGraphAPIToken
  [parameter(Mandatory = $true)]$InputFile # Must contain be an output of Get-AzureADUserMFA
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $usermfa = Import-csv $InputFile | Where-Object { $_.MFA_Method_passKeyDeviceBound -eq "True" }

 $aaGuidList = $usermfa | ForEach-Object {
  Progress -Message "Current Users " -PrintTime -Value $_.userDisplayName
  get-azuregraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/beta/users/$($_.id)/authentication/fido2Methods" | Select-Object -ExcludeProperty id
 }
 $aaGuidList | Group-Object aaGuid
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureADUserMFAMethods { # Check MFA Methods
 Param (
  $Token, # Access Token retrieved with Get-AzureGraphAPIToken
  [parameter(Mandatory = $true)][Alias("User")]$UPNorID, # can be UPN or GUID
  [ValidateSet("methods","emailMethods","fido2Methods","microsoftAuthenticatorMethods","passwordMethods","phoneMethods","softwareOathMethods",
  "temporaryAccessPassMethods","windowsHelloForBusinessMethods")]$Method = "methods" # Getting details from a specific Methods is about twice faster than the generic | Methods gets all methods
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $GraphURL = "https://graph.microsoft.com/v1.0/users/$UPNorID/authentication/$Method"

  $Result = get-azuregraph -Token $authDetails.Token -GraphRequest $GraphURL

  if (! $Result) {
   Throw "No result from Get-AzureGraph"
  } else {
   $Result | Select-Object @{Name="UPNorID";Expression={$UPNorID}},
   @{Name="Method";Expression={
    if ($Method -eq 'methods') {
     $_.'@odata.type'.split('.')[-1] -replace "AuthenticationMethod","Methods" # The replace is to get a standardized answer same as the methods
    } else {
     $Method # If method is requested then it is shown here. Value will be a bit different than the type, but the proper value is not in the graph result
    }
   }},* -ExcludeProperty '@odata.type'
  }
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Remove-AzureADUserMFAMethods { # Remove MFA Methods
 Param (
  $Token, # Access Token retrieved with Get-AzureGraphAPIToken
  [parameter(Mandatory = $true)][Alias("User")]$UPNorID, # can be UPN or GUID
  [parameter(Mandatory = $true)]$MethodID, # can be UPN or GUID
  [ValidateSet("methods","emailMethods","fido2Methods","microsoftAuthenticatorMethods","passwordMethods","phoneMethods","softwareOathMethods",
  "temporaryAccessPassMethods","windowsHelloForBusinessMethods")]$Method = "methods" # Getting details from a specific Methods is about twice faster than the generic | Methods gets all methods
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $GraphURL = "https://graph.microsoft.com/v1.0/users/$UPNorID/authentication/$Method/$MethodID"

  get-azuregraph -Token $authDetails.Token -GraphRequest $GraphURL -Method DELETE
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Set-AzureADUserMFADefaultMethod { # Change Default Method for authentication (will work only if method is available in systemPreferredAuthenticationMethod endpoint)
 Param (
  [Parameter(Mandatory)][Alias("User")]$UPNorID,
  [Parameter(Mandatory)][ValidateSet("push", "oath", "voiceMobile", "voiceAlternateMobile", "voiceOffice", "sms", "none", "unknownFutureValue")]$Method,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $params = @{
   "userPreferredMethodForSecondaryAuthentication" = $Method
  } | convertto-json

  get-azuregraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/beta/users/$UPNorID/authentication/signInPreferences" -Body $params -Method PATCH
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureADUserMFADefaultMethod { # Get Default Method for authentication
 Param (
  [Parameter(Mandatory)][Alias("User")]$UPNorID,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  get-azuregraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/beta/users/$UPNorID/authentication/signInPreferences" | select-object -ExcludeProperty '@odata.context'
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}

#endregion SECTION : MFA
#region SECTION : AAD Group Management

Function Assert-IsAADUserInAADGroup { # Check if a User is in a AAD Group (Not required to have exact username) - Switch for ObjectID ID for faster result
 Param (
  [Parameter(Mandatory=$true)]$Member, # If name is provided will search for "MemberType"
  [Parameter(Mandatory=$true)]$Group, # If Group Name is used will search for ID
  [ValidateSet("Auto","Group", "ServicePrincipal", "User", "Device")]$MemberType = "Auto",
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  if ( ! (Assert-IsGUID $Group) ) {
   Write-Verbose "When using graph Group GUID is mandatory - Will Search"
   $GroupID = (Get-AzureADGroup -Group $Group -HideError -Token $authDetails.Token).ID
   if (! $GroupID) { Throw "Group $Group Not Found"} else { Write-Verbose "Found GroupID $GroupID"}
  } else {
   $GroupID = $Group
  }
  if ( ! (Assert-IsGUID $Member) ) {
   Write-Verbose "When using graph User GUID is mandatory"
   if ((! $MemberID) -and ($MemberType -eq "User" -or $MemberType -eq "Auto")) {
    Write-Verbose "Searching for users"
    $MemberID = (Get-AzureADUserInfo -UPNorID $Member -Token $authDetails.Token -ErrorAction SilentlyContinue).ID
   }
   if ((! $MemberID) -and ($MemberType -eq "Group" -or $MemberType -eq "Auto") ) {
    Write-Verbose "Searching for Groups"
    $MemberID = (Get-AzureADGroup -Group $Group -HideError -Token $authDetails.Token).ID
   }
   if ( (! $MemberID) -and ($MemberType -eq "ServicePrincipal" -or $MemberType -eq "Auto") ) {
    Write-Verbose "Searching for ServicePrincipals"
    $MemberID = (Get-AzureServicePrincipal -Token $authDetails.Token -Application $Member -ErrorAction SilentlyContinue).Id
   }
   if ( (! $MemberID) -and ($MemberType -eq "Device" -or $MemberType -eq "Auto") ) {
    Write-Verbose "Searching for Devices"
    $MemberID = (Get-AzureDeviceInfo -Device $Member -Token $authDetails.Token -ErrorAction SilentlyContinue).ID
   }
   if (! $MemberID) { Throw "Member $Member Not Found"} else { Write-Verbose "Found MemberID $MemberID"}
  } else {
   $MemberID = $Member
  }
  $Body = @{ groupIds = @( $GroupID ) } | ConvertTo-Json
  $Result = get-azuregraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/directoryObjects/$MemberID/checkMemberGroups" -Method POST -Body $Body
  if ($Result -eq $GroupID) { return $True } else { return $False }
 } Catch {
  if ($_.ErrorDetails.Message) {
   $ErrorCode = ($_.ErrorDetails.Message | ConvertFrom-Json).Error.code
   if ($ErrorCode -eq "Request_ResourceNotFound") {
    write-verbose "User $Member not in Group $Group"
    return $false
   }
  } else {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
Function Get-AzureADGroupMembers { # Get Members from a Azure Ad Group - Before beta it did not list Service principals
 Param (
  [Parameter(Mandatory)]$Group,
  $Token,
  [Switch]$Recurse, # Get all users in the group, even in subgroups
  [Switch]$ForceName, # Used to get the Name as in Az CLI it only gives GUID otherwise
  [Switch]$RecurseHideGroups, # Using recursive still shows groups by default, but using this switch they will be hidden
  [Switch]$Fast, # Restrict the amounts of columns to make faster response time
  [Switch]$Readable, # Removes all GUID information in the result
  [Switch]$ShowExtensionAttributes # Show Extension Attributes
 )
 Try {
  Write-Verbose "Start $($($MyInvocation.MyCommand.Name))"

 # We create the list of columns here.
  # We use .GetNewClosure() to ensure the $Name variable is "frozen" for each iteration.
  $ReadableProperties = @('GroupName','displayName','userPrincipalName','accountEnabled','userType')
  if ($ShowExtensionAttributes) {
   Write-Verbose "Adding Extension Attributes to Readable Properties"
   $ReadableProperties += 1..15 | ForEach-Object {
    $Index = $_
    $Name = "extensionAttribute$Index"
    @{
     Name = $Name
     Expression = {
      # We check if the parent object exists, then access the specific property by name
      if ($_.onPremisesExtensionAttributes) {
       return $_.onPremisesExtensionAttributes.$Name
      }
      return $null
     }.GetNewClosure() # This captures the correct value of $Name for each column
    }
   }
  }

  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Check if parameter was a GUID or the Name, and if it was a GUID, check if ForceName parameter is set to get the GroupName
  if (Assert-IsGUID $Group) {
   $GroupGUID = $Group
   if ($ForceName) {
    Write-Verbose "Search Using GUID - Using ForceName - Getting GroupName"
    $GroupName = (Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/groups/$Group").displayName
   } else { # If name is not used then set the Group Name as the GUID
    Write-Verbose "Search Using GUID"
    $GroupName = $Group
   }
  } else { # If the Group name was sent we need to find the GUID
   Write-Verbose "Search Using Name - Searching for GUID"
   $GroupGUID = (Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/groups?`$filter=displayName eq '$Group'&`$select=id").id
   $GroupName = $Group # In this case the Group Name is the parameter sent to the function
  }
  if (! $GroupGUID) {Throw "$Group not found)"} else { write-verbose "Found GUID : $GroupGUID"}

  # If Recurse Parameter is set get all users for any subgroups
  if ($Recurse) {
   Write-Verbose "Using Recursive Search"
   $SearchType = "transitiveMembers" } else { $SearchType = "members"
  }

  if ($Fast) {
   Write-Verbose "Search Using Fast Parameter - Will only search for UPN & ID"
   $GraphURL = "https://graph.microsoft.com/beta/groups/$GroupGUID/$SearchType`?`$top=999&`$select=userPrincipalName,id"
  } else {
   $GraphURL = "https://graph.microsoft.com/beta/groups/$GroupGUID/$SearchType`?`$top=999"
  }
  Write-Verbose "Running Request"
  $GraphResultRAW = Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphURL
  Write-Verbose "Adding Type"
  $GraphResult = $GraphResultRAW | Select-Object @{Name="GroupID";Expression={$GroupGUID}},@{Name="GroupName";Expression={$GroupName}},*,@{Name="Type";Expression={($_.'@odata.type'.split("."))[-1]}}
  if ($RecurseHideGroups) { $GraphResult = $GraphResult | Where-Object '@odata.type' -ne '#microsoft.graph.group' }
  if ($Readable) {
   Write-Verbose "Using Readable Tag : Remove *id parameters, and expand OnPremSecurityAttribute"
   if (! $Fast) {
    $GraphResult | Select-Object $ReadableProperties
   } else {
    $GraphResult | Select-Object -ExcludeProperty *ID,'@odata.type'
   }
  } else {
   $GraphResult
  }
  Write-Verbose "Finished $($($MyInvocation.MyCommand.Name))"
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureADGroup { # Get Azure Ad Group Details
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory)]$Group,
  $Token,
  [Switch]$HideError
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  if (Assert-IsGUID $Group) {
   $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/groups/$Group" -ErrorAction Stop
  } else {
   $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/groups?`$filter=displayName eq '$Group'" -ErrorAction Stop
  }
  if ($Result) { Return $Result} else { Throw "Group $Group not found"}
 } Catch {
  if (! $HideError) {Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"}
 }
}
Function Get-AzureADGroups { # Get all groups (with members), works with wildcard - Startswith
 Param (
  [Parameter(Mandatory)]$GroupName,
  [Switch]$ShowMembers,
  [Switch]$ExpandMembers,
  [Switch]$ExpandMembersRaw,
  [Switch]$ShowAppRoles,
  [Switch]$ShowMemberOf,
  [Switch]$ExcludeDynamicGroups,
  $DoNotExpandGroups, # Used to avoid checking members of some groups, this must be an object like @("Group1","Group2")
  $Token
 )

 Try {
  if (Assert-IsGUID $GroupName) { Throw "GroupName must be a name not a GUID as this is a search function" }
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $GroupList = @(Get-AzureGraph -Token $authDetails.Token -BaseURL "https://graph.microsoft.com/v1.0" -GraphRequest "/groups?`$filter=startswith(displayname,'$GroupName')")

  if ($ShowAppRoles) {
   $GroupWithRoles = @()
   $GroupList | ForEach-Object {
    $AppRoles = Get-AzureGraph -Token $authDetails.Token -BaseURL "https://graph.microsoft.com/v1.0" -GraphRequest "/groups/$($_.ID)/appRoleAssignments"
    $_ | Add-Member -MemberType "NoteProperty" -Name "AppRoles" -Value $AppRoles.resourceDisplayName
    $GroupWithRoles += $_
   }
   $GroupList = $GroupWithRoles
  }
  if ($ShowMemberOf) {
   $GroupWithRoles = @()
   $GroupList | ForEach-Object {
    $memberOf = Get-AzureGraph -Token $authDetails.Token -BaseURL "https://graph.microsoft.com/v1.0" -GraphRequest "/groups/$($_.ID)/memberOf"
    $_ | Add-Member -MemberType "NoteProperty" -Name "memberOf" -Value $($memberOf | Select-Object id,displayName)
    $GroupWithRoles += $_
   }
   $GroupList = $GroupWithRoles
  }

  # Exclude Dynamic Groups if requested
  if ($ExcludeDynamicGroups) { $GroupList = $GroupList | Where-Object {! $_.membershipRule}  }

  $Result = $GroupList |`
   Select-Object displayName,description,@{Name="GroupID";Expression={$_.Id}},
   @{Name="Type";Expression={
    if ($_.membershipRule -and ($_.membershipRuleProcessingState -ne 'Paused')) {"Dynamic"} else {"Fixed"}
   }},
    membershipRule,mailEnabled,securityEnabled,isAssignableToRole,onPremisesSyncEnabled,AppRoles,memberOf

  if (! $ShowAppRoles) { $Result = $Result | Select-Object -ExcludeProperty AppRoles }
  if (! $ShowMemberOf) { $Result = $Result | Select-Object -ExcludeProperty memberOf }

  if ($ShowMembers) {
   $Result = $Result | Select-Object *,@{Name="Members";Expression={
    if ($_.displayName -NotIn $DoNotExpandGroups) {
     Get-AzureADGroupMembers -Group $($_.GroupID) -Recurse -RecurseHideGroups -ForceName -Token $authDetails.Token
    }
   }}
  }
  if ($ExpandMembersRaw) {
   $Result.members
  } elseif ($ExpandMembers) {
   $Result.members | Select-Object GroupName,userPrincipalName,displayName
  } else {
  $Result
 }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }


}
Function Remove-AzureADGroupMember { # Remove Azure Ad Group Member (TokenOnly)
 Param (
  [Parameter(Mandatory)]$Group,
  [Parameter(Mandatory)]$Member, # Can use ID or name (for Group : name | for user upn | for serviceprincipal : Name)
  [ValidateSet("userPrincipalName","groups","ServicePrincipals")]$Type = "userPrincipalName", # Select different type, uses user by default
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $header = $authDetails.Header
  $BaseURI = "https://graph.microsoft.com/v1.0"

  # Get Member GUID if not provided
  if (Assert-IsGUID $Member) {
   Write-Verbose "Using Provided Member ID : $Member"
   $MemberGUID = $Member
  } else {
   Write-Verbose "Searching for $Type : $Member"
   if ($Type -eq "userPrincipalName") {
    $MemberGUID = (Invoke-RestMethod -Method GET -headers $header -Uri "$BaseURI/users?`$count=true&`$select=id&`$filter=userPrincipalName eq '$Member'").Value.Id
   } else { # For Service Principals or Groups
    $MemberGUID = (Invoke-RestMethod -Method GET -headers $header -Uri "$BaseURI/$Type`?`$filter=displayname eq '$Member'").Value.Id
   }
  }

  # Member not found as provided type
  if (! $MemberGUID) {
   Throw "$Member not found as $Type"
  } else {
   Write-Verbose "Found member GUID for $Member ($Type) : $MemberGUID"
  }

  # Get Group GUID if not provided
  if (Assert-IsGUID $Group) {
   Write-Verbose "Using Provided Group ID : $Member"
   $GroupGUID = $Group
  } else {
   $GroupGUID = (Invoke-RestMethod -Method GET -headers $header -Uri "$BaseURI/groups?`$filter=displayname eq '$Group'").Value.Id
  }

  # Member not found as provided type
  if (! $GroupGUID) {
   Throw "$Group not found"
  } else {
   Write-Verbose "Found Group GUID $GroupGUID"
  }

  $URI = "https://graph.microsoft.com/v1.0/groups/$GroupGUID/members/$MemberGUID/`$ref"
  Write-Verbose "Removing $MemberGUID from group $GroupGUID ($URI)"
  Invoke-RestMethod -Method DELETE -headers $header -Uri $URI
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) removing user $Member ($MemberGUID) from group $Group ($GroupGUID) : $_"
 }
}
Function Remove-AzureADGroupOwner { # Remove Owner from group using Rest
 Param (
  [Parameter(Mandatory)]$GroupID,
  [Parameter(Mandatory)]$UserID,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  $header = $authDetails.Header
  Invoke-RestMethod -Method DELETE -headers $header -Uri "https://graph.microsoft.com/v1.0/groups/$GroupID/owners/$UserID/`$ref"

 } catch {
  $Exception = $($Error[0])
  $StatusCodeJson = $Exception.ErrorDetails.message
  if ($StatusCodeJson) { $StatusCode = ($StatusCodeJson| ConvertFrom-json).error.code }
  $StatusMessageJson = $Exception.ErrorDetails.message
  if ($StatusMessageJson) { $StatusMessage = ($StatusMessageJson | ConvertFrom-json).error.message }
  if ((! $StatusMessageJson) -and (!$StatusCodeJson ) ) { $StatusCode = "Catch Error" ; $StatusMessage = $($Error[0])}
  Write-host -ForegroundColor Red "Error removing user $UserID from owner of group $GroupName ($StatusCode | $StatusMessage))"
 }
}
Function Add-AzureADGroupOwner { # Add Owner from group using Rest
 Param (
  [GUID][Parameter(Mandatory)]$GroupID,
  [GUID][Parameter(Mandatory)]$UserID,
  [ValidateSet("users","serviceprincipals")]$OwnerType = "users",
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  $header = $authDetails.Header

  $Body = (@{
   "@odata.id" = "https://graph.microsoft.com/v1.0/$OwnerType/$UserID"
  })
  $BodyJSON = $Body | ConvertTo-JSON -Depth 6

  Invoke-RestMethod -Method POST -headers $header -Uri "https://graph.microsoft.com/v1.0/groups/$GroupID/owners/`$ref" -Body $BodyJSON

 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureADGroupOwner { # See Owner from group using Rest
 Param (
  [GUID][Parameter(Mandatory)]$GroupID,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  $header = $authDetails.Header
  Invoke-RestMethod -Method GET -headers $header -Uri "https://graph.microsoft.com/v1.0/groups/$GroupID/owners"
 } catch {
  $Exception = $($Error[0])
  $StatusCodeJson = $Exception.ErrorDetails.message
  if ($StatusCodeJson) { $StatusCode = ($StatusCodeJson| ConvertFrom-json).error.code }
  $StatusMessageJson = $Exception.ErrorDetails.message
  if ($StatusMessageJson) { $StatusMessage = ($StatusMessageJson | ConvertFrom-json).error.message }
  if ((! $StatusMessageJson) -and (!$StatusCodeJson ) ) { $StatusCode = "Catch Error" ; $StatusMessage = $($Error[0])}
  Write-host -ForegroundColor Red "Error checking owner of group $GroupID ($StatusCode | $StatusMessage))"
 }
}
Function Remove-AzureADGroup { # Remove Azure AD Group
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory, ValueFromPipeline)]$Group,
  $Token
 )
 process {
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  $header = $authDetails.Header

  # Get Group GUID if not provided
  if (Assert-IsGUID $Group) {
   $GroupGUID = $Group
  } else {
   $GroupGUID = (Invoke-RestMethod -Method GET -headers $header -Uri "https://graph.microsoft.com/v1.0/groups?`$filter=displayname eq '$Group'").Value.ID
  }
  Invoke-RestMethod -Method DELETE -headers $header -Uri "https://graph.microsoft.com/v1.0/groups/$GroupGUID"

 } catch {
  $Exception = $($Error[0])
  $StatusCodeJson = $Exception.ErrorDetails.message
  if ($StatusCodeJson) { $StatusCode = ($StatusCodeJson| ConvertFrom-json).error.code }
  $StatusMessageJson = $Exception.ErrorDetails.message
  if ($StatusMessageJson) { $StatusMessage = ($StatusMessageJson | ConvertFrom-json).error.message }
  if ((! $StatusMessageJson) -and (!$StatusCodeJson ) ) { $StatusCode = "Catch Error" ; $StatusMessage = $($Error[0])}
  Write-host -ForegroundColor Red "Error removing user $UPNorID from group $GroupName ($StatusCode | $StatusMessage))"
 }
}
}
Function Add-AzureADGroupMember { # Add  Azure Ad Group Member (TokenOnly)
 Param (
  [Parameter(Mandatory)]$Group,
  [Parameter(Mandatory)]$Member, # Can use ID or name (for Group : name | for user upn | for serviceprincipal : Name)
  [ValidateSet("userPrincipalName","groups","ServicePrincipals")]$Type = "userPrincipalName", # Select different type, uses user by default
  $Token
 )

 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly -ErrorAction Stop
  $header = $authDetails.Header
  $BaseURI = "https://graph.microsoft.com/v1.0"

  # Get Member GUID if not provided
  if (Assert-IsGUID $Member) {
   Write-Verbose "Using Provided Member ID : $Member"
   $MemberGUID = $Member
  } else {
   Write-Verbose "Searching for $Type : $Member"
   if ($Type -eq "userPrincipalName") {
    $MemberEscaped = [System.Uri]::EscapeDataString($Member)
    $MemberGUID = (Invoke-RestMethod -Method GET -headers $header -Uri "$BaseURI/users?`$count=true&`$select=id&`$filter=userPrincipalName eq '$MemberEscaped'").Value.Id
   } else { # For Service Principals or Groups
    $MemberEscaped = [System.Uri]::EscapeDataString($Member)
    $MemberGUID = (Invoke-RestMethod -Method GET -headers $header -Uri "$BaseURI/$Type`?`$filter=displayname eq '$MemberEscaped'").Value.Id
   }
  }

  # Member not found as provided type
  if (! $MemberGUID) {
   Throw "$Member not found as $Type"
  } else {
   Write-Verbose "Found member GUID for $Member ($Type) : $MemberGUID"
  }

  # Get Group GUID if not provided
  if (Assert-IsGUID $Group) {
   Write-Verbose "Using Provided Group ID : $Member"
   $GroupGUID = $Group
  } else {
   $GroupEscaped = [System.Uri]::EscapeDataString($Group)
   $GroupGUID = (Invoke-RestMethod -Method GET -headers $header -Uri "$BaseURI/groups?`$filter=displayname eq '$GroupEscaped'").Value.Id
  }

  # Member not found as provided type
  if (! $GroupGUID) {
   Throw "$Group not found"
  } else {
   Write-Verbose "Found Group GUID $GroupGUID"
  }

  # Run Creation
  if ($authDetails.Method -eq "Token") {
   $params = @{ "@odata.id" = "$BaseURI/directoryObjects/$MemberGUID" }
   $ParamJson = $params | convertto-json
   Invoke-RestMethod -Method POST -headers $header -Uri "$BaseURI/groups/$GroupGUID/members/`$ref"  -Body $ParamJson
  }

 } catch {
  $Exception = $_
  $StatusCode = "Catch Error"
  $StatusMessage = $Exception.Exception.Message
  $RequestId = $null

  $StatusMessageJson = $Exception.ErrorDetails.message
  if ($StatusMessageJson) {
   try {
    $GraphError = $StatusMessageJson | ConvertFrom-json -ErrorAction Stop
    if ($GraphError.error.code) { $StatusCode = $GraphError.error.code }
    if ($GraphError.error.message) { $StatusMessage = $GraphError.error.message }
    if ($GraphError.error.innerError.'request-id') { $RequestId = $GraphError.error.innerError.'request-id' }
   } catch {
    # Some errors are plain text and not JSON.
    $StatusMessage = $StatusMessageJson
   }
  }

  if (! $StatusMessage) { $StatusMessage = $Exception.ToString() }
  if ($RequestId) {
   Write-host -ForegroundColor Red "Error adding user $Member in group $Group ($StatusCode | $StatusMessage | RequestId: $RequestId)"
  } else {
   Write-host -ForegroundColor Red "Error adding user $Member in group $Group ($StatusCode | $StatusMessage)"
  }
  # Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Copy-AzureADGroupMembers { # Copy Group Members from one group to another
 Param (
  [Parameter(Mandatory)]$SourceGroup,
  [Parameter(Mandatory)]$DestinationGroup
 )
 Get-AzureADGroupMembers -Group $SourceGroup | ForEach-Object {
  Write-Verbose "Copying User $($_.DisplayName) from Group $SourceGroup to $DestinationGroup"
  Add-AzureADGroupMember -Group $DestinationGroup -Member $_.id
 }
}
Function Remove-AzureADDisabledUsersFromGroups { # Remove disabled users from Groups
 Param (
  [Parameter(Mandatory)]$GroupPrefix,
  [switch]$PrintOnly,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $GroupList = Get-AzureADGroups -GroupName $GroupPrefix -ShowMembers -ExcludeDynamicGroups -Token $authDetails.Token
  $Result = $GroupList |
   `Select-Object -ExpandProperty members @{Name="GroupName";Expression={$_.displayName}} -ErrorAction SilentlyContinue |
   `Where-Object {! $_.accountEnabled} |
   `Where-Object userPrincipalName |
   `Select-Object userPrincipalName,displayName,accountEnabled,GroupName,id -ErrorAction SilentlyContinue

  if ($($Result.Count) -eq 0) {
   Write-Host -Foregroundcolor Green "No disabled user found in groups starting with $GroupPrefix, nothing to do in $($GroupList.Count) groups"
  } else {
   write-host "Found $($Result.Count) disabled account in group $GroupPrefix*"
   if ($PrintOnly) {
    $Result
   } else {
    $QuestionResult = Question "Are you sure you want to remove the users from their respective Groups"
    if ($QuestionResult) {
     $Result | ForEach-Object {
      Write-Host "Removing user $($_.displayName) ($($_.userPrincipalName)) from group $($_.GroupName)"
      Remove-AzureADGroupMember -Group $_.GroupName -Member $_.id -Token $authDetails.Token
     }
    }
   }
  }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function New-AzureADGroup { # Create New Group using Graph
 Param (
  $Token,
  [Parameter(Mandatory)]$GroupName,
  [Parameter(Mandatory)]$GroupDescription,
  [Switch]$SecurityEnabled,
  [Switch]$MailEnabled,
  [Switch]$Unified,
  [Switch]$Dynamic,
  [Switch]$isAssignableToRole,
  $membershipRule,
  $mailNickname
 )
 Try {

  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $header = $authDetails.Header

  $CurrentGroup = Get-AzureADGroup -Group $GroupName -HideError -Token $authDetails.token
  if ($CurrentGroup) { Throw "Group Already Exists. Group ID : $CurrentGroup"}

  if (($GroupName.length -ge 64) -and (! $mailNickname)) {
   Write-Warning -Message "length greater than 64 caracters and not Mailnickname provided, will truncate the GroupName to 64 caracters if not a security group otherwise it will be a GUID"
   if ($MailEnabled -or $Unified) {
    $mailNickname = $GroupName -replace "^(.{0,64}).*",'$1'
   } else {
    $mailNickname = "SECGRP_$([Guid]::NewGuid().ToString())"
   }
  }

  if (! $mailNickname) { $mailNickname = $GroupName }

  if ($Unified) {
   if ($Dynamic) {
    $GroupType = @("Unified", "DynamicMembership")
   } else {
    $GroupType = @("Unified")
   }
   $MailEnabled = $true
  } else {
   if ($Dynamic) {
    $GroupType = @("DynamicMembership")
   } else {
    $GroupType = @()
   }
  }

  $params = @{
   description = $GroupDescription
   displayName = $GroupName
   groupTypes = $GroupType
   mailNickname = $mailNickname
  }

  if ($MailEnabled) { $params.mailEnabled = $true } else { $params.mailEnabled = $false }
  if ($SecurityEnabled) { $params.securityEnabled = $true } else { $params.securityEnabled = $false }
  if ($isAssignableToRole) { $params.isAssignableToRole = $true } else { $params.isAssignableToRole = $false }

  if ($membershipRule) {
   $params.membershipRule = $membershipRule
   $params.membershipRuleProcessingState = "On"
  }

  $ParamJSON = $params | ConvertTo-Json

  $GraphURL = 'https://graph.microsoft.com/v1.0/groups/'

  Invoke-RestMethod -Method POST -headers $header -Uri $GraphURL -Body $ParamJson
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Sync-UserGroupMembership {
 Param (
  [Parameter(Mandatory)] [string] $GroupID,
  [Parameter(Mandatory)] [AllowEmptyCollection()] [array] $DesiredUsers,
  [Parameter(Mandatory)] [string] $GroupDescription,
  [Parameter(Mandatory)] $Token,
  [switch] $AddOnly
 )

 Write-Output "Getting current members for $GroupDescription"
 $CurrentMembers = Get-AzureADGroupMembers -Group $GroupID -Fast -Token $Token -ErrorAction Stop

 $DesiredUserHash = @{}
 foreach ($User in $DesiredUsers) {
  if ($User.id) { $DesiredUserHash[$User.id] = $User }
 }

 $CurrentMemberHash = @{}
 foreach ($Member in $CurrentMembers) {
  if ($Member.id) { $CurrentMemberHash[$Member.id] = $Member }
  elseif ($Member.ID) { $CurrentMemberHash[$Member.ID] = $Member }
 }

 $UsersToAdd = $DesiredUsers | Where-Object { $_.id -and !$CurrentMemberHash.ContainsKey($_.id) }
 $UsersToRemove = $CurrentMembers | Where-Object {
  $MemberId = if ($_.id) { $_.id } else { $_.ID }
  $MemberId -and !$DesiredUserHash.ContainsKey($MemberId)
 }

 Write-Output "$GroupDescription desired users: $($DesiredUserHash.Count)"
 Write-Output "$GroupDescription current members: $($CurrentMemberHash.Count)"
 Write-Output "$GroupDescription users to add: $($UsersToAdd.Count)"
 if ($AddOnly) {
  Write-Output "$GroupDescription add-only mode enabled; users to remove: $($UsersToRemove.Count)"
 } else {
  Write-Output "$GroupDescription users to remove: $($UsersToRemove.Count)"
 }

 foreach ($User in $UsersToAdd) {
  Write-Output "Adding $($User.userPrincipalName) ($($User.id)) to $GroupDescription"
  Add-AzureADGroupMember -Group $GroupID -Member $User.id -Token $Token -ErrorAction Stop
 }

 if (!$AddOnly) {
  foreach ($User in $UsersToRemove) {
   $MemberId = if ($User.id) { $User.id } else { $User.ID }
   Write-Output "Removing $($User.userPrincipalName) ($MemberId) from $GroupDescription"
   Remove-AzureADGroupMember -Group $GroupID -Member $MemberId -Token $Token -ErrorAction Stop
  }
 }

 $CurrentMembers = $null ; $CurrentMemberHash = $null ; $DesiredUserHash = $null ; $UsersToAdd = $null ; $UsersToRemove = $null
}

#endregion SECTION : AAD Group Management
#region SECTION : AAD User Management

Function Get-AzureADUsers { # Get all AAD User of a Tenant (limited info or full info)
 Param (
  $ExportFileName = "$iClic_TempPath\Global_AzureAD_Users_Status_$([DateTime]::Now.ToString("yyyyMMdd")).csv",
  $Throttle = 2,
  $Token,
  [Switch]$FileExport,
  [Switch]$HideProgress
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # To Add License check
  $SKUList = Get-AzureSKUs -Token $authDetails.Token

  $GraphRequest = "/users?`$top=999&`$select=id,userPrincipalName,displayName,mail,companyName,onPremisesImmutableId,accountEnabled,createdDateTime,onPremisesSyncEnabled,preferredLanguage,userType,signInActivity,creationType,onPremisesExtensionAttributes,assignedLicenses,employeeHireDate,employeeLeaveDateTime,lastPasswordChangeDateTime"
  $RawResult = Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphRequest -ShowState:(! $HideProgress)

  $GlobalResult = $RawResult | select-object -ExcludeProperty signInActivity,onPremisesImmutableId,onPremisesExtensionAttributes,assignedLicenses,onPremisesSyncEnabled *,
  @{name="Local_GUID";expression={if ($_.onPremisesImmutableId) {Convert-ImmutableIDToGUID $_.onPremisesImmutableId} else {"None"}}},
   @{name="lastSignInDateTime";expression={$_.signInActivity.lastSignInDateTime}},
   @{name="lastNonInteractiveSignInDateTime";expression={$_.signInActivity.lastNonInteractiveSignInDateTime}},
   @{name="lastSuccessfulSignInDateTime";expression={$_.signInActivity.lastSuccessfulSignInDateTime}},
   @{name="onPremisesSyncEnabled";expression={
    if ($_.onPremisesSyncEnabled -eq "True") { # To avoid empty values of OnPremSync
     "True"
    } else {
     "False"
    }
   }},
   @{name="extensionAttribute1";expression={$_.onPremisesExtensionAttributes.extensionAttribute1}},
   @{name="extensionAttribute2";expression={$_.onPremisesExtensionAttributes.extensionAttribute2}},
   @{name="extensionAttribute3";expression={$_.onPremisesExtensionAttributes.extensionAttribute3}},
   @{name="extensionAttribute4";expression={$_.onPremisesExtensionAttributes.extensionAttribute4}},
   @{name="extensionAttribute5";expression={$_.onPremisesExtensionAttributes.extensionAttribute5}},
   @{name="extensionAttribute6";expression={$_.onPremisesExtensionAttributes.extensionAttribute6}},
   @{name="extensionAttribute7";expression={$_.onPremisesExtensionAttributes.extensionAttribute7}},
   @{name="extensionAttribute8";expression={$_.onPremisesExtensionAttributes.extensionAttribute8}},
   @{name="extensionAttribute9";expression={$_.onPremisesExtensionAttributes.extensionAttribute9}},
   @{name="extensionAttribute10";expression={$_.onPremisesExtensionAttributes.extensionAttribute10}},
   @{name="extensionAttribute11";expression={$_.onPremisesExtensionAttributes.extensionAttribute11}},
   @{name="extensionAttribute12";expression={$_.onPremisesExtensionAttributes.extensionAttribute12}},
   @{name="extensionAttribute13";expression={$_.onPremisesExtensionAttributes.extensionAttribute13}},
   @{name="extensionAttribute14";expression={$_.onPremisesExtensionAttributes.extensionAttribute14}},
   @{name="extensionAttribute15";expression={$_.onPremisesExtensionAttributes.extensionAttribute15}},
   @{name="License";expression={(($_.assignedLicenses | ForEach-Object { ($SKUList[$SKUList.skuId.indexof($_.skuid)]).skuPartNumber}) | Sort-Object ) -join "," }}
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
 if (-not $FileExport) {
  return $GlobalResult
 } else {
  $GlobalResult | Export-CSV $ExportFileName
  Write-Blank
  return $ExportFileName
 }
}
Function Get-AzureADUserInfo { # Show user information From AAD (Uses Graph Beta for Detailed to get all default values, to get specific value they must be specifically selected, like signInActivity)
 Param (
  [Parameter(Mandatory)][Alias("UPNorID")]$User,
  [Switch]$Detailed,
  [Switch]$ShowManager,
  [Switch]$ShowMemberOf,
  [Switch]$ShowOwnedObjects,
  [Switch]$ShowOwnedDevices,
  [Switch]$ShowAppRoleAssignments,
  $Token
 )

 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  if (Assert-IsGUID $User) {
   Write-Verbose "Using GUID"
   $UserGUID = $User
  } else {
   Write-Verbose "Using UPN, will have to get GUID"
   $UserGUID = (Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/beta/users?`$count=true&`$select=id&`$filter=userPrincipalName eq '$User'" -ErrorAction Stop).id
 }
 if (! $UserGUID) { Throw "User $User was not found" }
 Write-Verbose "Getting user detail using GUID $UserGUID"
 if ($Detailed) { # Version v1.0 of graph is really limited with the values it returns
   $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/beta/users/$UserGUID" -ErrorAction Stop
  } else {
   $Filter = "id,onPremisesImmutableId,userPrincipalName,displayName,mail,accountEnabled,createdDateTime,signInActivity,lastPasswordChangeDateTime"
   $RestResult = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/beta/users/$UserGUID`?`$select=$Filter" -ErrorAction Stop
   $Result = $RestResult | Select-Object `
   id,onPremisesImmutableId,displayName,userPrincipalName,mail,accountEnabled,createdDateTime,
   @{name="lastSignInDateTime";expression={$_.signInActivity.lastSignInDateTime}},
   @{name="lastNonInteractiveSignInDateTime";expression={$_.signInActivity.lastNonInteractiveSignInDateTime}},
   @{name="lastSuccessfulSignInDateTime";expression={$_.signInActivity.lastSuccessfulSignInDateTime}},lastPasswordChangeDateTime
 }
 if ($ShowManager) {
  Write-Verbose "Getting Manager details"
  $ManagerJson = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/beta/users/$UserGUID/manager" -ErrorAction SilentlyContinue
  $Manager = $ManagerJson | Select-Object `
    @{name="ManagerdisplayName";expression={$_.displayName}},
    @{name="ManagerUPN";expression={$_.userPrincipalName}},
    @{name="ManagerMail";expression={$_.mail}}
  $Result | Add-Member -NotePropertyName ManagerdisplayName -NotePropertyValue $Manager.ManagerdisplayName
  $Result | Add-Member -NotePropertyName ManagerUPN -NotePropertyValue $Manager.ManagerUPN
  $Result | Add-Member -NotePropertyName ManagerMail -NotePropertyValue $Manager.ManagerMail
 }
 if ($ShowOwnedObjects) {
  Write-Verbose "Getting all Owned Objects"
  $OwnedObjects = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/beta/users/$UserGUID/ownedObjects"
  $Result | Add-Member -NotePropertyName OwnedObjects -NotePropertyValue $OwnedObjects
 }
 if ($ShowOwnedDevices) {
  Write-Verbose "Getting all Owned Devices"
  $OwnedDevices = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/beta/users/$UserGUID/OwnedDevices"
  $Result | Add-Member -NotePropertyName OwnedDevices -NotePropertyValue $OwnedDevices
 }
 if ($ShowAppRoleAssignments) {
  Write-Verbose "Getting App Role Assignments"
  $AppRoleAssignments = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/users/$UserGUID/appRoleAssignments"
  $Result | Add-Member -NotePropertyName AppRoleAssignments -NotePropertyValue $AppRoleAssignments
 }
 if ($ShowMemberOf) {
  Write-Verbose "Getting Member Of"
  $MemberOf=@()
  $MemberOf = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/beta/users/$UserGUID/memberOf"
  $MemberOfFinal = $MemberOf | Select-Object id,displayName,@{name="Type";expression={
   if (($_.'@odata.type' -eq '#microsoft.graph.group') -and ($_.securityEnabled) -and ($_.onPremisesSyncEnabled)) {
    "AD_SecurityGroup"
   } elseif (($_.'@odata.type' -eq '#microsoft.graph.group') -and (! $_.securityEnabled) -and ($_.onPremisesSyncEnabled)) {
    "AD_Group"
   } elseif (($_.'@odata.type' -eq '#microsoft.graph.administrativeUnit') -and ($_.membershipType -eq 'Dynamic') ) {
    "AdminUnit_Dynamic"
   } elseif (($_.'@odata.type' -eq '#microsoft.graph.administrativeUnit') -and ($_.membershipType -ne 'Dynamic') ) {
    "AdminUnit_Fixed"
   } elseif (($_.'@odata.type' -eq '#microsoft.graph.group') -and ($_.groupTypes -contains 'DynamicMembership') -and ($_.securityEnabled) -and (! $_.onPremisesSyncEnabled)) {
    "Entra_Dynamic_SecurityGroup"
   } elseif (($_.'@odata.type' -eq '#microsoft.graph.group') -and ($_.groupTypes -Contains 'DynamicMembership') -and (! $_.securityEnabled) -and (! $_.onPremisesSyncEnabled)) {
    "Entra_Dynamic_Group"
   } elseif (($_.'@odata.type' -eq '#microsoft.graph.group') -and ($_.groupTypes -contains 'Unified') -and ($_.securityEnabled) -and (! $_.onPremisesSyncEnabled)) {
    "Entra_Unified_SecurityGroup"
   } elseif (($_.'@odata.type' -eq '#microsoft.graph.group') -and ($_.groupTypes -contains 'Unified') -and (! $_.securityEnabled) -and (! $_.onPremisesSyncEnabled)) {
    "Entra_Unified_Group"
   } elseif (($_.'@odata.type' -eq '#microsoft.graph.group') -and ($_.securityEnabled) -and (! $_.onPremisesSyncEnabled)) {
    "Entra_Security_Group"
   } elseif (($_.'@odata.type' -eq '#microsoft.graph.group') -and (! $_.securityEnabled) -and (! $_.onPremisesSyncEnabled)) {
    "Entra_Group"
   }
  }}
  $Result | Add-Member -NotePropertyName MemberOf -NotePropertyValue $MemberOfFinal
 }
 $Result
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureADUserStartingWith { # Get all AAD Users starting with something [Token or Az Cli] - Can search for exact value or start with values
 param (
  [Parameter(Mandatory=$true)]$SearchValue,
  [ValidateSet("displayName","userPrincipalName","mail")]$Type = "displayName",
  [switch]$Exact, # Search for exact value
  [switch]$Beta, # Gives much more details
  [switch]$HideError,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  if ($authDetails.Method -eq "Token") {
   $header = $authDetails.Header
   if ( $Beta ) { $EndpointType = "beta" } else { $EndpointType = "v1.0" }
   if ($Exact) {
    $GraphURL = "https://graph.microsoft.com/$EndpointType/users?`$filter=$Type eq '$SearchValue'"
   } else {
    $GraphURL = "https://graph.microsoft.com/$EndpointType/users?`$filter=startswith($Type,'$SearchValue')"
   }
   $ResultJSON = Invoke-RestMethod -Method GET -headers $header -Uri $GraphURL
   if (! $ResultJSON.value) {
    if ($Exact) {
     Throw "No user with $Type equals to $SearchValue"
    } else {
     Throw "No user with $Type starting with $SearchValue"
    }
   }
   Return $ResultJSON.value
   } else {
    az ad user list --query '[].{objectId:id,displayName:displayName,userPrincipalName:userPrincipalName,mail:mail}' --filter "startswith($Type, `'$SearchValue`')" -o json --only-show-errors | ConvertFrom-Json
   }
 } catch {
  if ($_.ErrorDetails.Message) {
   $StatusCode = ($_.ErrorDetails.Message | ConvertFrom-Json).error.code
   $StatusMessage = ($_.ErrorDetails.Message | ConvertFrom-Json).error.message
   $ErrorMessage = "$StatusCode | $StatusMessage"
  } else {
   $ErrorMessage = $_.Exception.Message
  }
  if (! $HideError ) { Write-Error -Message "Error searching for user $SearchValue ($ErrorMessage)" }
 }
}
Function Get-AzureADUserCustomAttributes { # Show user information From O365
 Param (
  [Parameter(Mandatory)]$UPN
 )
 #Check if a session is already opened otherwise open it
 if (!((Get-ConnectionInformation).State -eq "Connected")) { Connect-ExchangeOnline }

 Get-EXORecipient -Identity $UPN -PropertySets Custom
}
Function Set-AzureADManager { # Set Manager on User in Azure
 Param (
  [Parameter(Mandatory)]$UserID,
  [Parameter(Mandatory)]$ManagerID
 )
 $ManagerOdataObject = @{
  "@odata.id"="https://graph.microsoft.com/v1.0/users/$ManagerID"
 }
 Set-MgUserManagerByRef -UserId $UserID -BodyParameter $ManagerOdataObject
}
Function Set-AzureADUserExtensionAttribute { # Set Extension Attribute on Cloud Only Users ; For Exchange use the Exchange Module and the cmdline : Set-Mailbox -Identity $_.id -CustomAttribute10 "Value"
 Param (
  [Parameter(Mandatory)]$UPNorID,
  [Parameter(Mandatory)][Int32][ValidateRange(1,12)]$ExtensionAttributeNumber,
  [Parameter(Mandatory)]$Value,
  [Switch]$ShowResult,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token

  if (Assert-IsGUID $UPNorID) {
   Write-Verbose "Working with GUID"
   $UserGUID = $UPNorID
  } else {
   Write-Verbose "Working with UPN, will be slower"
   if ($authDetails.Method -eq "Token") {
    $UserGUID = (get-azureaduserInfo -UPNorID $UPNorID -Token $authDetails.Token).id
   } else {
    $UserGUID = (get-azureaduserInfo -UPNorID $UPNorID).id
   }
  }

 if (! $UserGUID) { throw "User $UPNorID not found" }

 if ($authDetails.Method -eq "Token") {
    $header = $authDetails.Header

    $params = @{
     "onPremisesExtensionAttributes" = @{
      $("extensionAttribute"+$ExtensionAttributeNumber) = $Value
     }
    }

    $ParamJson = $params | convertto-json
    Invoke-RestMethod -Method PATCH -headers $header -Uri "https://graph.microsoft.com/beta/users/$UserGUID"  -Body $ParamJson | Out-Null
    if ($ShowResult) {
     $ExtensionAttributeName = $("extensionAttribute"+$ExtensionAttributeNumber)
     Invoke-RestMethod -Method GET -headers $header -Uri "https://graph.microsoft.com/beta/users/$UserGUID" | Select-Object displayName,userPrincipalName,
      @{name="extensionAttribute";expression={$_.onPremisesExtensionAttributes.$ExtensionAttributeName}}
    }

  } else { # If using Az CLI
   $Body = '{\"onPremisesExtensionAttributes\": {\"extensionAttribute'+$ExtensionAttributeNumber+'\": \"'+$Value+'\"}}'
   az rest --method PATCH --uri "https://graph.microsoft.com/beta/users/$UserGUID/" --headers Content-Type=application/json --body $body
   if ($ShowResult) {
    (az rest --method GET --uri "https://graph.microsoft.com/beta/users/$UserGUID/" --headers Content-Type=application/json | ConvertFrom-Json).onPremisesExtensionAttributes
   }
  }
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Set-AzureADUserDisablePasswordExpiration { # Set Disable password Expiration on Azure AD Account
 Param (
  [Parameter(Mandatory)]$UPNorID,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $params = @{
   "passwordPolicies" = "DisablePasswordExpiration"
  }

  $ParamJson = $params | convertto-json
  Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/beta/users/$UPNorID" -Method PATCH -Body $ParamJson
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureADRiskyUsers { # Can only get 500 users at the time
 Param (
  [Parameter(Mandatory)]$Token
 )
 if (! $(Assert-IsTokenLifetimeValid -Token $Token -ErrorAction Stop) ) { Throw "Token is invalid, provide a valid token" }

 # Set Header
 $header = @{
  'Authorization' = "$($Token.token_type) $($Token.access_token)"
  'Content-type'  = "application/json"
 }

 $UserList = @()
 $Count = 0
 $CurrentResult = Invoke-RestMethod -Method GET -headers $header -Uri "https://graph.microsoft.com/beta/identityProtection/riskyUsers?`$top=500&`$filter=riskState eq 'atRisk'"
 $UserList += $CurrentResult.Value
 while ($CurrentResult.'@odata.nextLink') {
  $Count++
  Progress -Message "Looping through result Loop : " -Value $Count
  $CurrentResult = $CurrentResult = Invoke-RestMethod -Method GET -headers $header -Uri $CurrentResult.'@odata.nextLink' -MaximumRetryCount 2
  $UserList += $CurrentResult.Value
 }
 $UserList
}
Function Confirm-AzureADRiskyUser {
 Param (
  [Parameter(Mandatory)]$Token,
  [Parameter(Mandatory)]$UserList # Array of user Object ID
 )
 Try {
  if (! $(Assert-IsTokenLifetimeValid -Token $Token -ErrorAction Stop) ) { Throw "Token is invalid, provide a valid token" }
  $header = @{
   'Authorization' = "$($Token.token_type) $($Token.access_token)"
   'Content-type'  = "application/json"
  }

 $UserListOject = @{}
 $UserListOject.userIds = $UserList
 $UserListJson = $UserListOject | ConvertTo-Json

 Invoke-RestMethod -Method POST -headers $header -Uri "https://graph.microsoft.com/v1.0/identityProtection/riskyUsers/dismiss" -Body $UserListJson | Out-Null
 } catch {
  Write-host -ForegroundColor Red "Error during  Azure AD Risky Users Removal ($($Error[0]))"
 }
}
Function Disable-AzureADUser { # Disable Azure Ad User
 Param (
  [Parameter(Mandatory)]$UPNorID,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  $Body = @{
   accountEnabled = 'false'
  } | ConvertTo-Json
  Get-AzureGraph -Token $authDetails.Token -GraphRequest "/users/$UPNorID/" -Body $Body -Method PATCH

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Enable-AzureADUser { # Enable Azure Ad User
 Param (
  [Parameter(Mandatory)]$UPNorID,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
   $Body = @{
    accountEnabled = 'true'
   } | ConvertTo-Json
   Get-AzureGraph -Token $authDetails.Token -GraphRequest "/users/$UPNorID/" -Body $Body -Method PATCH
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Remove-AzureADUser { # Remove Azure AD User
 Param (
  [Parameter(Mandatory)]$UPNorID,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  Get-AzureGraph -Token $authDetails.Token -GraphRequest "/users/$UPNorID" -Method DELETE
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Set-AzureADUserLeaveDateTime {
 [CmdletBinding()]
 Param(
  [Parameter(Mandatory=$true)]$UserPrincipalNameOrId,
  [Parameter(Mandatory=$true)]$EmployeeLeaveDateTime,
  $Token
 )
 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
 $GraphRequest = "https://graph.microsoft.com/v1.0/users/$UserPrincipalNameOrId"
 $Body = @{ employeeLeaveDateTime = $EmployeeLeaveDateTime } | ConvertTo-Json
 try {
  $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphRequest -Method PATCH -Body $Body
  return $Result
 } catch {
  Write-Error "Failed to set employeeLeaveDateTime: $($_.Exception.Message)"
 }
}
Function Set-AzureADUserUPNAsMail { # Set the User Mail as UPN
 Param (
  [parameter(Mandatory = $true)]$Token, # Access Token retrieved with Get-AzureGraphAPIToken
  [parameter(Mandatory = $true)]$UserUPN
 )
 $GraphURL = "https://graph.microsoft.com/v1.0/users/" + "$UserUPN"

 $params = @{
  mail = $UserUPN
 }

 $ParamJson = $params | convertto-json

 $header = @{
  'Authorization' = "$($Token.token_type) $($Token.access_token)"
  'Content-type'  = "application/json"
 }

 write-host "Setting Mail as UserUPN for user $UserUPN"
 Invoke-RestMethod -Method PATCH -headers $header -Uri $GraphURL -Body $ParamJson
}
Function Convert-AzureADUserType { # Convert User Type from Guest to Member or Member to Guest
 Param (
  $Token, # Access Token retrieved with Get-AzureGraphAPIToken
  [parameter(Mandatory = $true)]$UPNorID,
  [parameter(Mandatory = $true)][ValidateSet("Member","Guest")]$TargetType
 )
  try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $GraphURL = "https://graph.microsoft.com/v1.0/users/" + "$UPNorID"
  $params = @{
   userType = $TargetType
  }
  $ParamJson = $params | convertto-json
  write-host "Converting user $UPNorID type to $TargetType"
  Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphURL -Method PATCH -Body $ParamJson | Out-Null
 } Catch {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
#endregion SECTION : AAD User Management
#region SECTION : Token Management

Function Get-AzureGraphAPIToken { # Generate Graph API Token, Works with App Reg with Secret or CertificateThumbprint on user device (personal cert) or interractive (No External Modules needed) and Managed Identity (tested in Function App)
 [CmdletBinding(DefaultParameterSetName = 'ClientSecret')]
 Param (
  # TenantID is required for app-only flows; Interactive can default to a generic authority.
  [parameter(Mandatory = $True, ParameterSetName="ClientSecret")]
  [parameter(Mandatory = $True, ParameterSetName="CertificateThumbprint")]
  [parameter(Mandatory = $True, ParameterSetName="Certificate")]
  [parameter(Mandatory = $False, ParameterSetName="Interactive")]
  $TenantID,
  # This parameter is optional for all sets and defaults to the Microsoft Graph Command Line Tools public App ID.
  [parameter(Mandatory = $False, ParameterSetName="ClientSecret")]
  [parameter(Mandatory = $False, ParameterSetName="CertificateThumbprint")]
  [parameter(Mandatory = $False, ParameterSetName="Certificate")]
  [parameter(Mandatory = $False, ParameterSetName="Interactive")]
  $ApplicationID = "14d82eec-204b-4c2f-b7e8-296a70dab67e", # "Microsoft Graph Command Line Tools" Public App ID
  # Optional resource parameter, available to all sets /.default is the modern recommended scope.
  [parameter(Mandatory = $False)]$Scope = "https://graph.microsoft.com/.default",
  # Optional switch to print the full token response (including refresh token if applicable) instead of just the access token.
  [parameter(Mandatory = $False)][Switch]$PrintTokenResponse,
  # This parameter is mandatory ONLY for the 'ClientSecret' set.
  [parameter(Mandatory = $True, ParameterSetName="ClientSecret")]$ClientKey,
  # This parameter is mandatory ONLY for the 'CertificateThumbprint' set. Thumbprint must be in the local user certificate store
  [parameter(Mandatory = $True, ParameterSetName="CertificateThumbprint")]$CertificateThumbprint,
  # This parameter is mandatory ONLY when getting the certificate from Vault using MS Vault Storage in Powershell
  [parameter(Mandatory = $True, ParameterSetName="Certificate")]$Certificate,
  # This switch activates the 'Interactive' parameter set.
  [parameter(Mandatory = $True, ParameterSetName="Interactive")][switch]$Interactive,
  [parameter(Mandatory = $False, ParameterSetName="Interactive")][string]$RefreshToken,
  [parameter(Mandatory = $False, ParameterSetName="Interactive")][ValidateRange(1, 3600)][int]$InteractiveTimeoutSeconds = 300,
  # Parameter for Managed Identity Set ---
  [parameter(Mandatory = $True, ParameterSetName="ManagedIdentity")][switch]$ManagedIdentity,
  # Dedicated parameter for User-Assigned Managed Identity ---
  [parameter(Mandatory = $False, ParameterSetName="ManagedIdentity")][string]$UserAssignedClientID
 )

 $httpListener = $null
 $context = $null
 try {
  # --- Endpoint and Body setup based on Parameter Set ---
  $tokenResponse = $null
  $CertObject = $null
  $LocalAppID = $ApplicationID

  if (($Scope -eq 'https://api.loganalytics.io/.default') -and ($ApplicationID -eq '14d82eec-204b-4c2f-b7e8-296a70dab67e')) {
   Write-Verbose "Log Analytics API scope detected with default Microsoft Graph App ID. Switching to Microsoft Azure PowerShell Public App ID for proper token acquisition."
   $ApplicationID = "1950a258-227b-4e31-a9cf-717495945fc2" #"Microsoft Azure PowerShell" Public App ID
  }

  if ($PSCmdlet.ParameterSetName -eq "ManagedIdentity") {
   # --- MANAGED IDENTITY AUTHENTICATION FLOW ---
   Write-Verbose "Attempting to acquire token using Managed Identity..."

   $endpoint = ""
   $headers = @{}

   if ($env:IDENTITY_ENDPOINT) {
    # Running in an Azure App Service/Function
    Write-Verbose "Azure App Service/Function environment detected. Using environment variables."
    $endpoint = $env:IDENTITY_ENDPOINT
    $headers = @{ 'secret' = $env:IDENTITY_HEADER }
    # Use the API version compatible with the /msi/token endpoint
    $apiVersion = "2017-09-01"
   } else {
    # Running in a VM or other IMDS environment
    Write-Verbose "Azure VM (IMDS) environment detected."
    $endpoint = "http://169.254.169.254/metadata/identity/oauth2/token"
    $headers = @{ Metadata = 'true' }
    # Use a more modern API version for the IMDS endpoint
    $apiVersion = "2018-02-01"
   }
   # For the IMDS endpoint, the 'scope' is passed as the 'resource' parameter.
   $resource = $Scope.Replace(".default", "") # IMDS doesn't use .default, so we trim it.

   # 2. Build the request URI.
    $uri = "$endpoint`?api-version=$apiVersion&resource=$([System.Web.HttpUtility]::UrlEncode($resource))"

   # Is using the UserAssignedClientID then it is a User Assigned Managed Identity, otherwise it will be the system assigned Identity
    if ($UserAssignedClientID) {
     $uri += "&client_id=$UserAssignedClientID"
     Write-Verbose "Using User-Assigned Managed Identity with Client ID: $UserAssignedClientID"
    } else {
     Write-Verbose "Using System-Assigned Managed Identity."
    }

    # The final call uses the dynamically set $uri and $headers
    $tokenResponse = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers

  } elseif ($PSCmdlet.ParameterSetName -in @("ClientSecret", "CertificateThumbprint", "Certificate")) {
   $tokenEndpoint = "https://login.microsoftonline.com/$TenantID/oauth2/v2.0/token"
   # Client Credentials flow for non-interactive methods
   $Body = @{
    grant_type = 'client_credentials'
    client_id  = $ApplicationID
    scope   = $Scope
   }

   if ($PSCmdlet.ParameterSetName -eq "ClientSecret") {
    if ($ClientKey -is [System.Security.SecureString]) {
      Write-Verbose "Decrypting ClientKey from SecureString..."
      $DecodedClientKey = $ClientKey | ConvertFrom-SecureString -AsPlainText
     } else {
      $DecodedClientKey = $ClientKey
     }
    $Body.client_secret = $DecodedClientKey
   } else { # CertificateThumbprint or Certificate
    # --- 1. GET THE CERTIFICATE AND APPID ---
    if ($PSCmdlet.ParameterSetName -eq "CertificateThumbprint") {
     if ($CertificateThumbprint -is [System.Security.SecureString]) {
      Write-Verbose "Decrypting CertificateThumbprint from SecureString..."
      $DecodedThumbprint = $CertificateThumbprint | ConvertFrom-SecureString -AsPlainText
     } else {
      $DecodedThumbprint = $CertificateThumbprint
     }
     Write-Verbose "Getting certificate from local store using thumbprint..."
     $CertObject = Get-ChildItem -Path "Cert:\CurrentUser\My\$DecodedThumbprint" -ErrorAction Stop
     # $LocalAppID already defaults to the $ApplicationID parameter

    } elseif ($PSCmdlet.ParameterSetName -eq "Certificate") {
     Write-Verbose "Loading certificate from vault secret..."

     # The $Certificate parameter holds the Hashtable from the vault
     $secretData = $Certificate

     $pfxBytes = $secretData.PfxData
     $pfxPassword = $secretData.PfxPassword # This is a SecureString

     $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet
     $CertObject = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($pfxBytes, $pfxPassword, $flags)

     # Check if the user *explicitly* passed a value to -ApplicationID
     if ($PSBoundParameters.ContainsKey('ApplicationID')) {
      # User provided it. We will use $LocalAppID (which is already set to $ApplicationID).
      Write-Verbose "Using user-provided ApplicationID: $LocalAppID"
     } else {
      # User did NOT provide -ApplicationID. We'll use the AppID from the vault as a fallback.
      $LocalAppID = $secretData.AppID
      Write-Verbose "Using ApplicationID from vault: $LocalAppID"
     }

     # Update the Body with the final chosen AppID
     $Body.client_id = $LocalAppID
    }
    # --- End of Cert/AppID logic ---

    # SHARED JWT CREATION LOGIC
    # This code now runs using the $CertObject and $LocalAppID populated above

    # 2. BUILD THE JWT HEADER - The x5t claim (SHA-1 thumbprint) is required.
    $jwtHeader = @{ alg = "RS256"; typ = "JWT"; x5t = ConvertTo-Base64Url -InputObject $CertObject.GetCertHash() } | ConvertTo-Json -Compress
    # 3. BUILD THE JWT CLAIMS (Payload) - Using modern methods for timestamps and adding recommended claims.
    $now = [System.DateTimeOffset]::UtcNow
    $jwtClaims = @{
     aud = $tokenEndpoint
     iss = $LocalAppID
     sub = $LocalAppID
     jti = [System.Guid]::NewGuid().ToString()
     nbf = $now.ToUnixTimeSeconds()
     exp = $now.AddHours(1).ToUnixTimeSeconds()
    } | ConvertTo-Json -Compress

    # 4. ENCODE, SIGN, AND ASSEMBLE THE JWT
    $encodedHeader = ConvertTo-Base64Url -InputObject ([System.Text.Encoding]::UTF8.GetBytes($jwtHeader))
    $encodedClaims = ConvertTo-Base64Url -InputObject ([System.Text.Encoding]::UTF8.GetBytes($jwtClaims))
    $signingInput = "$encodedHeader.$encodedClaims"
    $rsaPrivateKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($CertObject)
    $signatureBytes = $rsaPrivateKey.SignData([System.Text.Encoding]::UTF8.GetBytes($signingInput), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $encodedSignature = ConvertTo-Base64Url -InputObject $signatureBytes

    # 5. BUILD THE FINAL REQUEST BODY Using the V2 endpoint parameters.
    $Body.client_assertion = "$encodedHeader.$encodedClaims.$encodedSignature"
    $Body.client_assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
   }
   $tokenResponse = Invoke-RestMethod -Method Post -Uri $tokenEndpoint -Body $Body

  } elseif ($PSCmdlet.ParameterSetName -eq "Interactive") {
   Write-Verbose "Using Interactive Login"
   $interactiveTenant = if ($TenantID) { $TenantID } else { "organizations" }
   $tokenEndpoint = "https://login.microsoftonline.com/$interactiveTenant/oauth2/v2.0/token"
    if ($RefreshToken) {
     $Body = @{
      grant_type = 'refresh_token'
      client_id = $ApplicationID
      refresh_token = $RefreshToken
      scope = $Scope
     }
     try {
      $tokenResponse = Invoke-RestMethod -Method Post -Uri $tokenEndpoint -Body $Body -ErrorAction Stop
      if (-not $tokenResponse.refresh_token) {
      $tokenResponse | Add-Member -NotePropertyName refresh_token -NotePropertyValue $RefreshToken -Force
      }
     } catch {
      $OAuthError = $null
      try { $OAuthError = $_.ErrorDetails.Message | ConvertFrom-Json -ErrorAction Stop } catch { }
      if ($OAuthError.error -notin 'invalid_grant', 'interaction_required', 'consent_required') { throw }
      Write-Warning "Silent token renewal requires sign-in or consent for $Scope."
     }
    }
    if (-not $tokenResponse) {
    $InteractiveScope = "$Scope offline_access"
   # --- Native Interactive Authentication Flow ---

   # 1. Set up a listener on localhost to catch the redirect
   # We try random ports between 5001 and 5050 until we find one that works.
   $httpListener = New-Object System.Net.HttpListener
   $listening = $false
   $retryCount = 0
   $maxRetries = 20
   $redirectPort = 0
   $redirectUri = ""

   while (-not $listening -and $retryCount -lt $maxRetries) {
    try {
     $retryCount++
     # Get a random port between 5001 and 5050
     $redirectPort = Get-Random -Minimum 5001 -Maximum 5051
     $redirectUri = "http://localhost:$redirectPort/"

     # Important: Clear prefixes from previous failed attempts in this loop
     $httpListener.Prefixes.Clear()
     $httpListener.Prefixes.Add($redirectUri)
     $httpListener.Start()

     $listening = $true
     Write-Verbose "Listening on $redirectUri"
    } catch {
     Write-Verbose "Port $redirectPort is busy or unavailable. Retrying..."
    }
   }

   if (-not $listening) {
    throw "Unable to start interactive listener after $maxRetries attempts. Please check your network settings or close conflicting applications."
   }

   # 2. Build the authorization URL and launch the browser
  $authUrl = "https://login.microsoftonline.com/$interactiveTenant/oauth2/v2.0/authorize?" +
    "client_id=$ApplicationID" +
    "&response_type=code" +
    "&redirect_uri=$([System.Web.HttpUtility]::UrlEncode($redirectUri))" +
    "&response_mode=query" +
    "&prompt=select_account" +
    "&scope=$([System.Web.HttpUtility]::UrlEncode($InteractiveScope))"

   Write-Warning "Launching browser for interactive login. Select the intended account. Press Ctrl+C in PowerShell to cancel, or wait up to $InteractiveTimeoutSeconds seconds. If the wrong browser opens, open the URL below in the intended browser or a private window."
   Write-Host $authUrl
   Start-Process $authUrl -ErrorAction Stop

   # 3. Wait for the user to login and be redirected
   $contextTask = $httpListener.GetContextAsync()
   $loginTimer = [System.Diagnostics.Stopwatch]::StartNew()
   while (-not $contextTask.IsCompleted) {
    if ($loginTimer.Elapsed.TotalSeconds -ge $InteractiveTimeoutSeconds) {
     throw "Interactive login timed out after $InteractiveTimeoutSeconds seconds. Run the command again and use the intended browser and account."
    }
    [void]$contextTask.Wait(200)
   }
   $context = $contextTask.GetAwaiter().GetResult()
   $authCode = $context.Request.QueryString["code"]
   $authError = $context.Request.QueryString["error"]
   $authErrorDescription = $context.Request.QueryString["error_description"]

   # 4. Send a response to the browser and stop the listener
   $responseHtml = if ($authError -or -not $authCode) {
    "<html><body><h1>Authentication failed or was cancelled.</h1><p>Return to PowerShell for details. You can close this browser tab.</p></body></html>"
   } else {
    "<html><body><h1>Authentication response received.</h1><p>Return to PowerShell to check the result. You can close this browser tab.</p></body></html>"
   }
   $buffer = [System.Text.Encoding]::UTF8.GetBytes($responseHtml)
   $context.Response.ContentLength64 = $buffer.Length
   $context.Response.OutputStream.Write($buffer, 0, $buffer.Length)
   $context.Response.Close()
   $httpListener.Stop()

    if ($authError) { throw "Interactive authentication failed: $authError. $authErrorDescription" }
   if (-not $authCode) { throw "Authentication failed or was cancelled. Authorization code not received." }

   # 5. Exchange the authorization code for an access token
   $Body = @{
    grant_type = 'authorization_code'
    client_id  = $ApplicationID
    code    = $authCode
    redirect_uri  = $redirectUri
    scope   = $InteractiveScope
   }
   $tokenResponse = Invoke-RestMethod -Method Post -Uri $tokenEndpoint -Body $Body
     }
  }

  # --- Process and return the token ---
  if ($tokenResponse) {
   if ($PrintTokenResponse) {
    write-host "Token Response : $tokenResponse"
   }
   # If the server response includes a scope (interactive flow), use it. Otherwise (client credentials flow), use the scope that was originally requested.
    # The MI endpoint returns 'resource', while OAuth2 returns 'scope'. This handles both.
   $finalScope = if ($tokenResponse.scope) {
     $tokenResponse.scope
    } elseif ($tokenResponse.resource) {
     $tokenResponse.resource
    } else {
     $Scope
    }
   $expirationTime = $null
   if ($tokenResponse.expires_on) {
    # Managed Identity Flow: Parse the date string directly.
    # Using InvariantCulture is a best practice for machine-readable dates.
    $expirationTime = [System.DateTimeOffset]::Parse($tokenResponse.expires_on, [System.Globalization.CultureInfo]::InvariantCulture)
   }
   else {
    # Standard OAuth Flow: Calculate the expiration from 'expires_in'.
    $expirationTime = ([System.DateTimeOffset]::UtcNow).AddSeconds($tokenResponse.expires_in)
   }

   # Get App Source :
   $TokenInfo = $tokenResponse | Convert-AccessToken
   if ($TokenInfo.app_displayname) {
    $App_Source = $TokenInfo.app_displayname
   } else {
    $App_Source = $TokenInfo.appid
   }

   $token = [PSCustomObject]@{
    token_source        = $PSCmdlet.ParameterSetName
    client_id           = if ($PSCmdlet.ParameterSetName -eq 'Interactive') { $ApplicationID } else { $LocalAppID }
    token_type          = $tokenResponse.token_type
    access_token        = $tokenResponse.access_token
    token_response      = $tokenResponse
    token_converted     = $TokenInfo
    expires_on          = $expirationTime
    scope               = $finalScope
    source_application  = $App_Source
    token_role          = $TokenInfo.roles
   }

   # Token Date Check
   $ExpirationDateTime = $token.expires_on.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
   $ExpiresIn = [math]::Round(($(get-date $ExpirationDateTime) - $(get-date)).TotalMinutes)

   Write-Host "API Token acquired from $Scope using $($token.token_source) from App $($token.source_application). It will expire at $ExpirationDateTime [$ExpiresIn mins]" -ForegroundColor Green
   return $token
  } else {
   throw "Token acquisition failed for an unknown reason. ($Scope)"
  }
 } catch {
  if ($PSCmdlet.ParameterSetName -eq "Interactive") {
   $PSCmdlet.ThrowTerminatingError($_)
  }

  # Use the $_ automatic variable, which reliably contains the current exception.
  Write-Error "Failed to acquire token. The original error was: $_"

  # Optionally, show more detail from the specific exception object
  if ($_.Exception) {
   Write-Error "Underlying Exception Message: $($_.Exception.Message)"
  }
  return $null
 } finally {
  if ($httpListener) {
   try {
    if ($context -and $context.Response) { $context.Response.Close() }
   } catch {
    Write-Verbose "Ignore errors closing the response context, it might be already closed or null"
   }
   try {
    $httpListener.Close()
   } catch {
    Write-Verbose "Ignore errors closing the listener"
   }
  }
 }
}
Function Assert-IsTokenLifetimeValid { # Check validity of token
 Param (
  [parameter(Mandatory = $True)][psobject]$Token,
  [switch]$ShowExpiration
 )
 try {
  if (-not $Token.PSObject.Properties.Name.Contains('expires_on')) {
   throw "The provided token object does not have an 'expires_on' property."
  }

  $rawExpiration = $Token.expires_on
  if ($rawExpiration -is [datetimeoffset]) {
   $expirationDateTime = $rawExpiration.LocalDateTime
  } elseif ($rawExpiration -is [datetime]) {
   $expirationDateTime = $rawExpiration.ToLocalTime()
  } else {
   $parsedDateTimeOffset = [datetimeoffset]::MinValue
   if ([datetimeoffset]::TryParse([string]$rawExpiration, [ref]$parsedDateTimeOffset)) {
    $expirationDateTime = $parsedDateTimeOffset.LocalDateTime
   } else {
    $expirationDateTime = ([datetime]$rawExpiration).ToLocalTime()
   }
  }

  $ExpirationDate = Format-date (Get-Date $expirationDateTime)
  $CurrentDate = Format-date (Get-Date)

  if ($ShowExpiration) { Write-Host "$CurrentDate : Token will expire at $ExpirationDate" }

  $Result = ((New-TimeSpan -Start (Get-Date) -End $expirationDateTime) -gt 0)
  if ($Result) { return $true }

  throw "Token expired on $ExpirationDate."
 } catch {
  $tokenValidationMessage = if ($_.Exception -and $_.Exception.Message) { $_.Exception.Message } else { [string]$_ }
  throw "Token validation failed: $tokenValidationMessage"
 }
}
Function Convert-AccessToken { # Convert Access Token from a token
 Param (
  [Parameter(Mandatory=$true, ValueFromPipeline=$true)]$Token
 )
 process {
  # This code will now run FOR EACH $Token object piped in
  try {
   $Token.access_token | ConvertFrom-Jwt
  } catch {
   Write-Error "Failed to get token: $($_.Exception.Message)"
  }
 }
}
Function Get-AzureCLIJWTToken { # Get Token information from Az CLI
 (az account get-access-token --scope "https://graph.microsoft.com/.default" | ConvertFrom-Json).accessToken | ConvertFrom-Jwt
}
function ConvertFrom-Jwt { # Convert Token to Powershell Object
 [CmdletBinding()]
 param(
  [Parameter(Mandatory, ValueFromPipeline)][string]$JwtToken
 )

 process {
  # 1. Split the token and get the payload (the second part).
  $payloadB64Url = ($JwtToken -split '\.')[1]

  # 2. Convert Base64Url to standard Base64.
  #    - Replace URL-safe characters ('-', '_') with standard Base64 characters ('+', '/').
  #    - Add padding ('=') so the string length is a multiple of 4.
  $payloadB64 = $payloadB64Url.Replace('-', '+').Replace('_', '/')
  switch ($payloadB64.Length % 4) {
   2 { $payloadB64 += '==' }
   3 { $payloadB64 += '=' }
  }

  # 3. Decode the Base64 string into bytes, then convert bytes to a UTF8 string.
  $payloadBytes = [System.Convert]::FromBase64String($payloadB64)
  $payloadJson = [System.Text.Encoding]::UTF8.GetString($payloadBytes)

  # 4. Convert the JSON string into a PowerShell object and output it.
  $payloadJson | ConvertFrom-Json
 }
}
Function Test-MsGraphDelegated { # Function to test MS Graph Delegated Access with ClientID/UserName/Password
 Param (
  [parameter(Mandatory = $True)]$tenantId,
  [parameter(Mandatory = $True)]$clientId,
  [parameter(Mandatory = $True)]$username,
  $Scope = "https://graph.microsoft.com/Mail.Read", # Scope to test
  $GraphRequest = "https://graph.microsoft.com/v1.0/me/messages?`$top=5" # Graph Request to test
 )

 # Prompt for password
 $Credentials = get-credential -Credential $username

 # Construct the URI and the request body
 $tokenUri = "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token"
 $tokenBody = @{
  client_id  = $clientId
  scope      = $Scope
  username   = $username
  password   = $($credentials.GetNetworkCredential().Password)
  grant_type = "password"
 }

 # Request the token
 try {
  $tokenResponse = Invoke-RestMethod -Uri $tokenUri -Method Post -Body $tokenBody
  $accessToken = $tokenResponse.access_token
  Write-Host -ForegroundColor Green "Successfully retrieved access token."
 }
 catch {
  if ($_.ErrorDetails.Message) {
   $ErrorDetails = $_.ErrorDetails.Message | ConvertFrom-Json
   Write-Error "$($ErrorDetails.error) [$($ErrorDetails.suberror)] : $($ErrorDetails.error_description)"
  } else {
   Write-Error $_
  }
  return
 }

 # Construct the headers for the Graph API call
 $headers = @{
  Authorization = "Bearer $accessToken"
 }

 try {
  $Result = Invoke-RestMethod -Uri $GraphRequest -Headers $headers -Method Get
  $Result.Value
 } catch {
  Write-Error "Error reading mail: $($_.Exception.Message)"
 }
}
Function Get-AuthMethod { # Used to replace in all scripts a standard method check to see if Az CLI / Global Token / Token variable
 <#
 .SYNOPSIS
  Determines and validates the correct authentication method based on a prioritized order.
 .DESCRIPTION
  This function checks for a passed token, a global token, and the Az CLI.
  If a token is found, it is validated using Assert-IsTokenLifetimeValid.
  It returns an object with the determined method and the associated token.
 #>
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory)][System.Collections.IDictionary]$BoundParameters,
  $PassedToken,
  [Switch]$TokenOnly # Used to force Token Only
 )

 # This variable will hold the token we find
 $foundToken = $null

 # Priority 1: Check if -Token parameter was explicitly used.
 if ($BoundParameters.ContainsKey('Token')) {
   Write-Verbose "Auth Method: Found token provided via parameter."
   $foundToken = $PassedToken
  } elseif ($global:token) { # Priority 2: Check if a global token variable exists.
   Write-Verbose "Auth Method: Found token in `$global:token."
   $foundToken = $global:token
  }

 # If a token was found, validate it and construct the return object
 if ($null -ne $foundToken) {
  # VALIDATE THE TOKEN
  Assert-IsTokenLifetimeValid -Token $foundToken -ErrorAction Stop | Out-Null
  Write-Verbose "Token lifetime is valid."

  # Assumes your token object has .token_type and .access_token properties
  $apiHeader = @{
   'Authorization' = "$($foundToken.token_type) $($foundToken.access_token)"
   'Content-type'  = 'application/json'
  }

  # Return a custom object
  return [PSCustomObject]@{
   Method = 'Token'
   Token  = $foundToken
   Header = $apiHeader # create a base Header Property as it is often used
  }

 }

 if ($TokenOnly) {
  # The switch was used, so we must fail immediately.
  Throw "The -TokenOnly switch was specified, but no token was provided (via parameter or `$global:token)."
 } else {  # Priority 3: Fallback to Az CLI (no token to validate here).
  Write-Verbose "Auth Method: No token found, attempting to use Az CLI."
  if (Get-Command az -ErrorAction SilentlyContinue) {
   return [PSCustomObject]@{ # Keep the object shape consistent
    Method = 'AzCLI'
    Token  = $null
    Header = $null
   }
  }
  else {
   Throw "Authentication failed: A token was not provided or was invalid, and the Az CLI is not available."
  }
 }
}
#endregion SECTION : Token Management
#region SECTION : Sharepoint Scripts

Function Get-SharepointSiteID { # Resolve a SharePoint Site ID from a full URL or hostname&path [Uses Rest API]
 [CmdletBinding()]
 Param(
  [Parameter(Mandatory = $true)][string]$SiteURL, # Full URL e.g. https://DOMAIN.sharepoint.com/sites/SITENAME/docs/Forms/AllItems.aspx
  $Token
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Parse hostname and site path from the URL (ignore anything beyond /sites/<name>)
  $uri = [System.Uri]$SiteURL
  $hostname = $uri.Host
  # Match /sites/<name> or /teams/<name>
  if ($uri.AbsolutePath -match "^(/sites/[^/]+|/teams/[^/]+)") {
   $sitePath = $Matches[1]
  } else {
   throw "Could not extract site path from URL '$SiteURL'. Expected a /sites/ or /teams/ path."
  }

  Write-Verbose "Resolving Site ID for: $hostname$sitePath"
  $result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/sites/${hostname}:${sitePath}" -ErrorAction Stop

  Write-Host -ForegroundColor Green "Resolved Site: $($result.displayName)"
  Write-Host -ForegroundColor Green "Site ID: $($result.id)"
  return $result
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-SharepointSiteAppPermission { # Grant an App Registration access to a specific SharePoint site (Sites.Selected model) [Uses Rest API]
 [CmdletBinding(DefaultParameterSetName = "BySiteID")]
 Param (
  [Parameter(Mandatory = $true, ParameterSetName = "BySiteID")][string]$SiteID,            # SharePoint Site ID (hostname,guid,guid format from Graph API)
  [Parameter(Mandatory = $true, ParameterSetName = "ByURL")][string]$SiteURL,              # Full SharePoint URL e.g. https://DOMAIN.sharepoint.com/sites/SITENAME
  [Parameter(Mandatory = $true)][PSObject]$AppInfo,                                        # Object containing AppID and AppName
  [Parameter(Mandatory = $true)][ValidateSet("read", "write", "read,write")][string]$Role, # Permission role to grant
  $Token
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Resolve Site ID from URL if provided
  if ($PSCmdlet.ParameterSetName -eq "ByURL") {
   Write-Host -ForegroundColor DarkMagenta "Resolving Site ID from URL: $SiteURL"
   $site = Get-SharepointSiteID -SiteURL $SiteURL -Token $authDetails.Token -ErrorAction Stop
   $SiteID = $site.id
  }

  $AppID = $AppInfo.Appid
  $AppName = $AppInfo.DisplayName

  $body = @{
   roles              = @($Role -split ",")
   grantedToIdentities = @(
    @{
     application = @{
      id          = $AppID
      displayName = $AppName
     }
    }
   )
  } | ConvertTo-Json -Depth 5

  Write-Host -ForegroundColor DarkMagenta "Granting '$Role' permission on Site '$SiteID' to App '$AppName' ($AppID)"
  $encodedSiteID = [System.Uri]::EscapeDataString($SiteID)
  $result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/sites/$encodedSiteID/permissions" -Method POST -Body $body -ErrorAction Stop
  Write-Host -ForegroundColor Green "Permission granted successfully. Permission ID: $($result.id)"
  return $result
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-SharepointSiteAppPermission { # List App Registration(s) permissions granted on a specific SharePoint site (Sites.Selected model) [Uses Rest API]
 [CmdletBinding(DefaultParameterSetName = "BySiteID")]
 Param (
  [Parameter(Mandatory = $true, ParameterSetName = "BySiteID")][string]$SiteID,     # SharePoint Site ID (hostname,guid,guid format from Graph API)
  [Parameter(Mandatory = $true, ParameterSetName = "ByURL")][string]$SiteURL,       # Full SharePoint URL e.g. https://DOMAIN.sharepoint.com/sites/SITENAME
  [string]$AppID,                                                                   # Optional: filter results to a specific App (Application) ID
  $Token
 )
 try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Resolve Site ID from URL if provided
  if ($PSCmdlet.ParameterSetName -eq "ByURL") {
   Write-Host -ForegroundColor DarkMagenta "Resolving Site ID from URL: $SiteURL"
   $site = Get-SharepointSiteID -SiteURL $SiteURL -Token $authDetails.Token -ErrorAction Stop
   $SiteID = $site.id
  }

  Write-Host -ForegroundColor DarkMagenta "Retrieving permissions on Site '$SiteID'"
  $encodedSiteID = [System.Uri]::EscapeDataString($SiteID)
  $permissions = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/sites/$encodedSiteID/permissions" -ErrorAction Stop

  # Flatten each permission's identity (application/user) into readable columns instead of nested objects
  $result = foreach ($permission in $permissions) {
   $identity = $permission.grantedToIdentitiesV2 | Select-Object -First 1
   if (! $identity) { $identity = $permission.grantedToIdentities | Select-Object -First 1 }

   [PSCustomObject]@{
    PermissionID = $permission.id
    Roles        = $permission.roles -join ","
    AppID        = $identity.application.id
    AppName      = $identity.application.displayName
    GrantedTo    = if ($identity.application) { "Application" } elseif ($identity.user) { "User" } else { "Unknown" }
   }
  }

  if ($AppID) {
   $result = $result | Where-Object { $_.AppID -eq $AppID }
  }

  return $result
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Send-SharepointFile { # Upload a local file to a SharePoint document library using Microsoft Graph
 <#
 .SYNOPSIS
  Uploads or replaces a file in a SharePoint document library.
 .DESCRIPTION
  LibraryURL is the URL of the library root, not an AllItems.aspx URL. FolderPath
  is relative to that library and uses forward slashes. The folder must exist.
  The single-request upload supports files up to 250 MB and returns the driveItem.
 .EXAMPLE
  Send-SharepointFile -LibraryURL "https://contoso.sharepoint.com/sites/Team/Shared Documents" -FolderPath "Reports/Monthly" -FilePath "C:\Reports\report.csv" -Token $Token
 #>
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $true)][string]$LibraryURL,
  [Parameter(Mandatory = $true)][string]$FilePath,
  [string]$FolderPath,
  [string]$ContentType = "application/octet-stream",
  $Token
 )

 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
 $libraryUri = [Uri]$LibraryURL
 if (-not $libraryUri.IsAbsoluteUri -or $libraryUri.Scheme -ne "https" -or $libraryUri.Query -or $libraryUri.Fragment) {
  throw "LibraryURL must be an absolute HTTPS URL to the document library root, without a query or fragment."
 }
 $file = Get-Item -LiteralPath $FilePath -ErrorAction Stop
 if ($file.PSIsContainer) { throw "FilePath must refer to a file, not a directory." }
 if ($file.Length -gt 250MB) { throw "The file exceeds the 250 MB limit for a single Microsoft Graph upload." }
 $pathParts = @()
 if ($FolderPath -and $FolderPath.Trim('/')) {
  $pathParts = @($FolderPath.Trim('/') -split '/')
  if ($pathParts -contains '' -or $pathParts -contains '.' -or $pathParts -contains '..') {
   throw "FolderPath must not contain empty, '.' or '..' path segments."
  }
 }

 $site = Get-SharepointSiteID -SiteURL $LibraryURL -Token $authDetails.Token -ErrorAction Stop
 if (-not $site.id) { throw "Microsoft Graph did not return a SharePoint site ID." }
 $encodedSiteId = [Uri]::EscapeDataString($site.id)
 $libraryPath = [Uri]::UnescapeDataString($libraryUri.AbsolutePath).TrimEnd('/')
 $drive = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/sites/$encodedSiteId/drives" -ErrorAction Stop |
  Where-Object {
   $_.webUrl -and ([Uri]$_.webUrl).Host -eq $libraryUri.Host -and
   [Uri]::UnescapeDataString(([Uri]$_.webUrl).AbsolutePath).TrimEnd('/') -eq $libraryPath
  } | Select-Object -First 1
 if (-not $drive.id) { throw "SharePoint document library '$LibraryURL' was not found." }

 $encodedPath = (($pathParts + $file.Name) | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/'
 $encodedDriveId = [Uri]::EscapeDataString($drive.id)
 $uploadUri = "https://graph.microsoft.com/v1.0/drives/$encodedDriveId/root:/${encodedPath}:/content"
 $headers = @{ Authorization = $authDetails.Header.Authorization }
 Invoke-RestMethod -Method Put -Uri $uploadUri -Headers $headers -ContentType $ContentType -InFile $file.FullName -ErrorAction Stop
}

#endregion SECTION : Sharepoint Scripts
#region SECTION : API Call Management

Function New-StaticBearerToken { # Wrap a non-expiring API Key (e.g. Atlassian) into the token shape expected by Get-AuthMethod/Get-AzureGraph
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $True)][string]$ApiKey,
  [string]$TokenType = "Bearer"
 )
 [PSCustomObject]@{
  token_type   = $TokenType
  access_token = $ApiKey
  expires_on   = (Get-Date).AddDays(1) # Static keys don't expire, set far in the future so Assert-IsTokenLifetimeValid passes
 }
}
Function Get-AzureGraph { # Send base graph request without any requirements
 [CmdletBinding()]
 Param (
  $Token,
  [parameter(Mandatory = $True)]$GraphRequest,
  $BaseURL = 'https://graph.microsoft.com/beta',
  [ValidateSet("GET","POST","DELETE","PATCH","PUT")]$Method="GET",
  [Switch]$ConsistencyLevelEventual,
  [Switch]$SinglePage,
  [Switch]$ShowState,
  $Throttle='10',
  $Body # Json Format Body
 )

 try {
   $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
   $header = $authDetails.Header

  if ($ConsistencyLevelEventual) {
   $header.Add("ConsistencyLevel", "eventual")
  }

  # Build the Base URL for the API call
  if ($GraphRequest.StartsWith("http")) {
   $URL = $GraphRequest
  } else {
   $URL = $BaseURL + $GraphRequest
  }

  #Initialize Variables (Mostly used for LOOP)
  $Count=0
  $GlobalResult = @()
  $ContinueRunning = $True
  $FirstRun=$True

  While ($ContinueRunning) {
   try { # Try/Catch for Throttle issues
    if ($FirstRun) {
     Write-Verbose "First Loop of Get-AzureGraph on $URL with Method ($Method)"
     # Call the REST-API
     if ($Body) {
      $CurrentResult = Invoke-RestMethod -Method $Method -headers $header -Uri $url -Body $Body -ContentType "application/json"
     } else {
      $CurrentResult = Invoke-RestMethod -Method $Method -headers $header -Uri $url
     }

     # If 'value' is null, it's a direct resource (like /users/me), so return it immediately.
     if ($null -eq $CurrentResult.value) {
      return $CurrentResult
     }

    # Optional mode: return only the first page even if @odata.nextLink is present.
    if ($SinglePage) {
     return $CurrentResult.Value
    }

     # Get the Count if the value is present
     if ($($CurrentResult.'@odata.count') -gt 1) {
      $NumberOfLoop = [Math]::Ceiling($($CurrentResult.'@odata.count') / 999)
      Write-Verbose "Found $($CurrentResult.'@odata.count') results will require $NumberOfLoop Loops"
     } else {
      $NumberOfLoop = "X"
     }

     # Set Variables for next run
     $FirstRun=$False ; $Count++

     # If only one result then exit and print it (does not have the .value)
     if ( ! $CurrentResult.PSObject.Properties.Match('value')) { Return $CurrentResult }

     # Check if next link or stops
     if ($CurrentResult.'@odata.nextLink') {
      if ($ShowState) { Write-host -ForegroundColor "Magenta" -Object "Running loop $Count / $NumberOfLoop" }
     } else {
      $ContinueRunning = $False
     }
    } else {
     $CurrentResult = Invoke-RestMethod -Method GET -headers $header -Uri $NextRequest -MaximumRetryCount 2
     if ($ShowState) { Write-host -ForegroundColor "Magenta" -Object "Running loop $Count / $NumberOfLoop" }
    }
    # Check Results
    Write-Verbose "Calculate Result for request $URL (loop $Count)"
    $GlobalResult += $CurrentResult.Value
    $NextRequest = $CurrentResult.'@odata.nextLink'
    if ($NextRequest) {
      Write-Verbose "NextLink found for request $URL (loop $Count) : $NextRequest"
     $ContinueRunning = $True
    } else {
     $ContinueRunning = $False
    }

    $Count++
   } catch {
    # Check for 429 (Too Many Requests)
    if ($_.Exception.Response.StatusCode -eq 429) {
     $RetryAfter = $_.Exception.Response.Headers["Retry-After"]
     if (-not $RetryAfter) { $RetryAfter = $Throttle }
     Write-Warning "Throttled. Waiting $RetryAfter seconds..."
     Start-Sleep -Seconds $RetryAfter
    } else {
     throw $_ # Throw other errors immediately
    }
   }
  }
  Write-Verbose "Return Result for $URL"
  return $GlobalResult
 } catch {
  $ConvertedErrorMessage = $null
  $errorDetailsMessage = $_.ErrorDetails.Message

  if (-not [string]::IsNullOrWhiteSpace($errorDetailsMessage)) {
   $parsedErrorMessage = $errorDetailsMessage | ConvertFrom-Json -ErrorAction SilentlyContinue
   if ($parsedErrorMessage -and $parsedErrorMessage.error.message) {
    $ConvertedErrorMessage = $parsedErrorMessage.error.message
   } else {
    Write-Verbose "ErrorDetails.Message is not valid JSON with error.message, returning raw message."
    $ConvertedErrorMessage = $errorDetailsMessage
   }
  } else {
   Write-Verbose "No ErrorDetails.Message found, returning exception message."
   $ConvertedErrorMessage = $_.Exception.Message
  }

  Write-Error -Message "Error during Azure Graph Request $URL ($ConvertedErrorMessage)"
 }
}
Function Get-AtlassianOrgAPI { # Send a request to the Atlassian Organization Admin API using an Organization API Key. Handles Atlassian's own 'links.next' pagination (different shape than Graph's @odata.nextLink)
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $True)]$ApiKey,
  [Parameter(Mandatory = $True)]$OrganizationID,
  [Parameter(Mandatory = $True)]$Request, # e.g. "/users" or "/events"
  $BaseURL = 'https://api.atlassian.com/admin/v2',
  [ValidateSet("GET","POST","DELETE","PATCH","PUT")]$Method="GET",
  $Limit, # Page size, only honored by endpoints that support a 'limit' query param (e.g. events, groups)
  [Switch]$SinglePage,
  $Body # Json Format Body
 )

 try {
  $Token = New-StaticBearerToken -ApiKey $ApiKey
  $header = @{ Authorization = "$($Token.token_type) $($Token.access_token)" ; 'Content-type' = 'application/json' }
  $URL = $BaseURL + "/orgs/$OrganizationID$Request"
  if ($Limit) { $URL += $(if ($URL.Contains('?')) { "&limit=$Limit" } else { "?limit=$Limit" }) }

  $GlobalResult = @()
  $CurrentBody = $Body
  do {
   if ($CurrentBody) {
    $CurrentResult = Invoke-RestMethod -Method $Method -Headers $header -Uri $URL -Body $CurrentBody -ContentType "application/json"
   } else {
    $CurrentResult = Invoke-RestMethod -Method $Method -Headers $header -Uri $URL
   }

   # Direct resource (no 'data' collection) is returned as-is
   if ($null -eq $CurrentResult.data) { return $CurrentResult }

   $GlobalResult += $CurrentResult.data
   if ($SinglePage) { return $GlobalResult }

   $NextLink = $CurrentResult.links.next
   if (-not $NextLink) { $NextLink = $null }

   if ($NextLink -match '^https?://') {
    # GET-style pagination: 'next' is already a full URL
    $URL = $NextLink
   } elseif ($NextLink) {
    # POST search-style pagination: 'next' is a cursor to merge into the request body, URL stays the same
    $BodyObject = $CurrentBody | ConvertFrom-Json
    $BodyObject | Add-Member -MemberType NoteProperty -Name 'cursor' -Value $NextLink -Force
    $CurrentBody = $BodyObject | ConvertTo-Json -Depth 10
   } else {
    $URL = $null
   }
  } while ($URL)

  return $GlobalResult
 } catch {
  Write-Error "Error during Atlassian Org API Request $URL : $_"
 }
}
#endregion SECTION : API Call Management
#region SECTION : Conditional Access

Function Get-AzureConditionalAccessLocations { # Get all conditional Access Policies Locations
 [CmdletBinding()]
 Param (
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  Write-Verbose "Getting all Conditional Access Policies Locations"
  $Result = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations" -ErrorAction Stop
  foreach ($Location in $Result) {
   [pscustomobject]@{
    id = $Location.id
    displayName = $Location.displayName
    Location_Type = ($Location.'@odata.type' -split '\.')[-1]
    isTrusted = $Location.isTrusted
    Country = $Location.countriesAndRegions -join(";")
    countryLookupMethod = $Location.countryLookupMethod
    IP_Range = $Location.iPRanges.cidrAddress -join(";")
   }
  }
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureConditionalAccessLocations { # Add IP ranges to an existing IP Named Location (by Name or ID), IP or IP_List (from object)
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory=$true)]$NamedLocation,
  [string[]]$IP,
  [Parameter(ValueFromPipelineByPropertyName=$true)][Alias('IP_Range')][string[]]$IP_List, # IPs separated by ';' or ',' (as returned by Get-AzureConditionalAccessLocations)
  $Token
 )
 Process {
  Try {
   $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
   $LocationUrl = "https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations"

   $RequestedRanges = @(@($IP) + @($IP_List) | ForEach-Object { $_ -split '[;,]' }) | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique
   if (-not $RequestedRanges) { throw "No IP or IP_List value provided." }

   # Validate each entry and normalize to CIDR (single IPs get /32 or /128)
   $NormalizedRanges = foreach ($Range in $RequestedRanges) {
    $Address, $Prefix = $Range -split '/', 2
    $ParsedIP = $null
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$ParsedIP)) { throw "Invalid IP address [$Range]" }
    $MaxPrefix = if ($ParsedIP.AddressFamily -eq 'InterNetworkV6') { 128 } else { 32 }
    $PrefixValue = if ($Prefix) { $Prefix } else { $MaxPrefix }
    if ($PrefixValue -notmatch '^\d+$' -or [int]$PrefixValue -gt $MaxPrefix) { throw "Invalid CIDR range [$Range]" }
    "$Address/$PrefixValue"
   }

   if (Assert-IsGUID -Value $NamedLocation) {
    $Location = Invoke-RestMethod -Method GET -Uri "$LocationUrl/$NamedLocation" -Headers $authDetails.Header
   } else {
    $Found = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest "$LocationUrl`?`$filter=displayName eq '$NamedLocation'" -ErrorAction Stop)
    if ($Found.Count -gt 1) { throw "More than one Named Location found with name '$NamedLocation'. Please specify by ID." }
    if ($Found.Count -eq 0) { throw "No Named Location found with name '$NamedLocation'." }
    $Location = $Found[0]
   }

   if ($Location.'@odata.type' -ne '#microsoft.graph.ipNamedLocation') { throw "Named Location '$($Location.displayName)' is not an IP Named Location." }

   $ExistingRanges = @($Location.iPRanges)
   $RangesToAdd = @($NormalizedRanges | Where-Object { $_ -notin $ExistingRanges.cidrAddress })
   if (-not $RangesToAdd) {
    Write-Host "All IP ranges already exist in Named Location '$($Location.displayName)'. Nothing to add." -ForegroundColor Yellow
    return
   }

   $NewRanges = foreach ($Range in $RangesToAdd) {
    @{ '@odata.type' = $(if ($Range -match ':') { '#microsoft.graph.iPv6CidrRange' } else { '#microsoft.graph.iPv4CidrRange' }); cidrAddress = $Range }
   }

   # PATCH replaces the whole iPRanges collection, so existing ranges must be sent back along with the new ones
   $Body = @{
    '@odata.type' = '#microsoft.graph.ipNamedLocation'
    iPRanges = @($ExistingRanges) + @($NewRanges)
   } | ConvertTo-Json -Depth 10

   Invoke-RestMethod -Method PATCH -Uri "$LocationUrl/$($Location.id)" -Headers $authDetails.Header -Body $Body -ContentType "application/json" | Out-Null
   Write-Host "Added $($RangesToAdd.Count) IP range(s) to Named Location '$($Location.displayName)': $($RangesToAdd -join ';')" -ForegroundColor Green

  } Catch {
   Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
  }
 }
}
Function Get-AzureConditionalAccessPolicies { # Get all conditional Access Policies with details of Users/Groups/Apps and more
 [CmdletBinding()]
 Param (
  $Token,
  [Switch]$ShowOnlyEnabled,
  [Switch]$ShowJSON,
  $ContentFilter,
  $NameFilter,
  $GroupFilter # Group Name or Group ID - Only show policies referencing this group
 )
 Try {
 $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

 Write-Verbose "Getting all Conditional Access Policies"
 $Result = get-azuregraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/identity/conditionalAccess/Policies"

 if ($GroupFilter) {
  if (Assert-IsGUID -Value $GroupFilter) {
   $GroupFilterID = $GroupFilter
  } else {
   Write-Verbose "Resolving Group Name [$GroupFilter] to ID"
   $GroupFound = Get-AzureADGroup -Token $authDetails.Token -Group $GroupFilter -HideError
   if (! $GroupFound) { Throw "No group found with name '$GroupFilter'." }
   if (($GroupFound | Measure-Object).Count -gt 1) { Throw "More than one group found with name '$GroupFilter'. Please specify by ID." }
   $GroupFilterID = $GroupFound.id
  }
  Write-Verbose "Filter on policies containing Group ID [$GroupFilterID]"
  $Result = $Result | Where-Object { ($_ | ConvertTo-Json -Depth 10).Contains($GroupFilterID) }
 }

 Write-Verbose "Getting all NamedLocations"
 $NamedLocations = Get-AzureConditionalAccessLocations -Token $authDetails.Token
 $NamedLocationsHash = $NamedLocations | Group-Object -Property ID -AsHashTable
 if (! $NamedLocationsHash) { $NamedLocationsHash = @{} }

 Write-Verbose "Getting all Role Definitions"
 $RoleNames = Get-AzureRoleDefinitions -Token $authDetails.Token
 $RoleNamesHash = @{} ; $RoleNames | ForEach-Object { $RoleNamesHash[$_.ID] = $_ }

 Write-Verbose "Getting all Terms Of Use Agreements"
 $TermsOfUse = Get-AzureGraph -Token $authDetails.Token -GraphRequest "https://graph.microsoft.com/v1.0/identityGovernance/termsOfUse/agreements?`$select=id,displayName"
 $TermsOfUseHash = @{} ; $TermsOfUse | ForEach-Object { $TermsOfUseHash[$_.ID] = $_ }

 if ($NameFilter) {
  Write-Verbose "Filter on only named values"
  $Result = $Result | Where-Object displayName -like $NameFilter
 }

 if ($ShowOnlyEnabled) {
  Write-Verbose "Filter on enabled values"
  $Result = $Result | Where-Object state -eq enabled
 }

 # To allow parsing to get only GUID we need a "Template"
 $dummyGuid = [guid]::Empty

 $UsersListHash = @{}
 [array]$UsersToConvertList = $Result.conditions.users.includeUsers + $Result.conditions.users.excludeUsers + $Result.conditions.users.includeGroups + $Result.conditions.users.excludeGroups | Sort-Object -Unique | Where-Object { [guid]::TryParse($_, [ref]$dummyGuid) }
 if ($UsersToConvertList) {
  Write-Verbose "Get details of all individual IDs [Users/Groups]"
  $UsersList = Get-AzureADObjectInfo -token $authDetails.Token -ObjectIDList $UsersToConvertList
  $UsersListHash = $UsersList | Group-Object -Property ID -AsHashTable
  if (! $UsersListHash) { $UsersListHash = @{} }
 }
 $AppListHash = @{}
 [array]$AppToConvertList = $Result.conditions.applications.includeApplications + $Result.conditions.applications.excludeApplications | Sort-Object -Unique | Where-Object { [guid]::TryParse($_, [ref]$dummyGuid) }
 if ($AppToConvertList) {
  Write-Verbose "Get details of all individual IDs [Apps]"
  $AppList = Get-AzureServicePrincipalNameFromID -Token $authDetails.Token -Batch -AppIDList $AppToConvertList
  $AppListHash = $AppList | Group-Object -Property AppID -AsHashTable
  if (! $AppListHash) { $AppListHash = @{} }
 }

 [array]$ExternalTenantIdToConvertList = $Result | ForEach-Object {
  $_.conditions.users.includeGuestsOrExternalUsers.externalTenants.members
  $_.conditions.users.excludeGuestsOrExternalUsers.externalTenants.members
 } | Where-Object { [guid]::TryParse($_, [ref]$dummyGuid) } | Sort-Object -Unique
 $ExternalTenantInfoHash = @{}
 if ($ExternalTenantIdToConvertList) {
  Write-Verbose "Get details of all individual IDs [External Tenants]"
  $ExternalTenantInfoHash = Get-AzureTenantInformationByTenantId -Token $authDetails.Token -TenantIdList $ExternalTenantIdToConvertList -AsHashTable
 }

 $FormatGuestOrExternalUsers = {
  param($GuestOrExternalUsers)

  if (-not $GuestOrExternalUsers) { return $null }

  $GuestTypes = $GuestOrExternalUsers.guestOrExternalUserTypes
  $GuestTypesFormatted = if ($GuestTypes) { $GuestTypes -replace ",",";" } else { "" }

  if (-not $GuestOrExternalUsers.externalTenants) {
   return $GuestTypesFormatted
  }

  $MembershipKind = $GuestOrExternalUsers.externalTenants.membershipKind
  $ExternalTenantDetails = $null

  if (($MembershipKind -eq "enumerated") -and $GuestOrExternalUsers.externalTenants.members) {
   $ExternalTenantDetails = ($GuestOrExternalUsers.externalTenants.members | ForEach-Object {
    if ($ExternalTenantInfoHash.ContainsKey($_) -and $ExternalTenantInfoHash[$_] -and $ExternalTenantInfoHash[$_].displayName) {
     $ExternalTenantInfoHash[$_].displayName
    } else {
     $_
    }
   }) -join ";"
  } elseif ($MembershipKind -eq "all") {
   $ExternalTenantDetails = "all"
  } elseif ($MembershipKind) {
   $ExternalTenantDetails = $MembershipKind
  }

  if ($ExternalTenantDetails) {
   if ($GuestTypesFormatted) {
    "$GuestTypesFormatted [ExternalTenants: $ExternalTenantDetails]"
   } else {
    "ExternalTenants: $ExternalTenantDetails"
   }
  } else {
   $GuestTypesFormatted
  }
 }

 Write-Verbose "Convert result"
 $ResultConverted = foreach ($Policy in $Result) {
  $Controls = @()
  if ($Policy.grantControls.builtInControls) {
   $Controls += $Policy.grantControls.builtInControls
  }

  if ($Policy.grantControls.termsOfUse) {
   $Controls += "termsOfUse: " + (($Policy.grantControls.termsOfUse | ForEach-Object {
    if ($TermsOfUseHash.ContainsKey($_)) { $TermsOfUseHash[$_].displayName } else { $_ }
   }) -join ";")
  }

  if ($Policy.grantcontrols.authenticationStrength) {
   $Controls += "$($Policy.grantcontrols.authenticationStrength.displayname) [$($Policy.grantcontrols.authenticationStrength.allowedCombinations -replace ",","+" -join ";")]"
  }

  $AccessControl = if ($Controls.Count -gt 1) {
   $Controls -join(" "+$Policy.grantControls.operator+" ")
  } else {
   $Controls
  }

  $SessionControlsList = @()
  if ($Policy.sessionControls.applicationEnforcedRestrictions.isEnabled) { $SessionControlsList += "applicationEnforcedRestrictions" }
  if ($Policy.sessionControls.cloudAppSecurity.isEnabled) { $SessionControlsList += "cloudAppSecurity [$($Policy.sessionControls.cloudAppSecurity.cloudAppSecurityType)]" }
  if ($Policy.sessionControls.signInFrequency.isEnabled) {
   $SignInFrequencyDetail = if ($Policy.sessionControls.signInFrequency.frequencyInterval -eq "everyTime") {
    "everyTime"
   } else {
    "$($Policy.sessionControls.signInFrequency.value) $($Policy.sessionControls.signInFrequency.type)"
   }
   $SessionControlsList += "signInFrequency [$SignInFrequencyDetail]"
  }
  if ($Policy.sessionControls.persistentBrowser.isEnabled) { $SessionControlsList += "persistentBrowser [$($Policy.sessionControls.persistentBrowser.mode)]" }
  if ($Policy.sessionControls.secureSignInSession.isEnabled) { $SessionControlsList += "secureSignInSession" }
  if ($Policy.sessionControls.continuousAccessEvaluation.mode) { $SessionControlsList += "continuousAccessEvaluation [$($Policy.sessionControls.continuousAccessEvaluation.mode)]" }
  if ($Policy.sessionControls.disableResilienceDefaults -eq $true) { $SessionControlsList += "disableResilienceDefaults" }
  $SessionControls = $SessionControlsList -join(";")

  $IncludedUsers = if (($Policy.conditions.users.includeUsers) -and ($Policy.conditions.users.includeUsers -ne "All")) {
   ($Policy.conditions.users.includeUsers | ForEach-Object { if ($UsersListHash.ContainsKey($_)) { $UsersListHash[$_].displayName } else { $_ } }) -join(";")
  } else {
   $Policy.conditions.users.includeUsers
  }

  $IncludeGroups = if ($Policy.conditions.users.includeGroups) {
   ($Policy.conditions.users.includeGroups | ForEach-Object { if ($UsersListHash.ContainsKey($_)) { $UsersListHash[$_].displayName } else { $_ } }) -join(";")
  } else {
   $Policy.conditions.users.includeGroups
  }

  $IncludeRoles = ($Policy.conditions.users.includeRoles | ForEach-Object { if ($RoleNamesHash.ContainsKey($_)) { $RoleNamesHash[$_].displayName } else { $_ } }) -join(";")
  $IncludeGuestsOrExternalUsers = & $FormatGuestOrExternalUsers $Policy.conditions.users.includeGuestsOrExternalUsers
  $ExcludeUsers = ($Policy.conditions.users.excludeUsers | ForEach-Object { if ($UsersListHash.ContainsKey($_)) { $UsersListHash[$_].displayName } else { $_ } }) -join(";")
  $ExcludeGroups = ($Policy.conditions.users.excludeGroups | ForEach-Object { if ($UsersListHash.ContainsKey($_)) { $UsersListHash[$_].displayName } else { $_ } }) -join(";")
  $ExcludeRoles = ($Policy.conditions.users.excludeRoles | ForEach-Object { if ($RoleNamesHash.ContainsKey($_)) { $RoleNamesHash[$_].displayName } else { $_ } }) -join(";")
  $ExcludeGuestsOrExternalUsers = & $FormatGuestOrExternalUsers $Policy.conditions.users.excludeGuestsOrExternalUsers

  $IncludeApplications = ($Policy.conditions.applications.includeApplications | ForEach-Object {
   if ((Assert-IsGUID -Value $_) -and $AppListHash.ContainsKey($_)) { $AppListHash[$_].DisplayName } else { $_ }
  }) -join(";")
  $ExcludeApplications = ($Policy.conditions.applications.excludeApplications | ForEach-Object {
   if ((Assert-IsGUID -Value $_) -and $AppListHash.ContainsKey($_)) { $AppListHash[$_].DisplayName } else { $_ }
  }) -join(";")
  $IncludeUserActions = $Policy.conditions.applications.includeUserActions -join(";")

  $ApplicationFilterInclude = ($Policy.conditions.applications.applicationFilter | Where-Object mode -eq include).Rule
  $ApplicationFilterExclude = ($Policy.conditions.applications.applicationFilter | Where-Object mode -eq exclude).Rule
  $IncludePlatforms = $Policy.conditions.platforms.includePlatforms -join(";")
  $ExcludePlatforms = $Policy.conditions.platforms.excludePlatforms -join(";")
  $SignInRiskLevels = $Policy.conditions.signInRiskLevels -join(";")
  $UserRiskLevels = $Policy.conditions.userRiskLevels -join(";")
  $ClientAppTypes = $Policy.conditions.clientAppTypes -join(";")

  $TermsOfUse = if ($Policy.grantControls.termsOfUse) {
   ($Policy.grantControls.termsOfUse | ForEach-Object {
    if ($TermsOfUseHash.ContainsKey($_)) { $TermsOfUseHash[$_].displayName } else { $_ }
   }) -join(";")
  }

  $AuthenticationProtocolFilter = $Policy.conditions.authenticationFlows.transferMethods -join(";")
  $DeviceFilterIncluded = if ($Policy.conditions.devices.deviceFilter) { ($Policy.conditions.devices.deviceFilter | Where-Object {$_.mode -eq "include"}).Rule }
  $DeviceFilterExluded = if ($Policy.conditions.devices.deviceFilter) { ($Policy.conditions.devices.deviceFilter | Where-Object {$_.mode -eq "exclude"}).Rule }

  $IncludeLocations = if (($Policy.conditions.locations.includeLocations) -and ($Policy.conditions.locations.includeLocations -ne "All")) {
   ($Policy.conditions.locations.includeLocations | ForEach-Object { if ($NamedLocationsHash.ContainsKey($_)) { $NamedLocationsHash[$_].displayName } else { $_ } }) -join(";")
  } else {
   $Policy.conditions.locations.includeLocations
  }

  $ExcludeLocations = if (($Policy.conditions.locations.excludeLocations) -and ($Policy.conditions.locations.excludeLocations -ne "All")) {
   ($Policy.conditions.locations.excludeLocations | ForEach-Object { if ($NamedLocationsHash.ContainsKey($_)) { $NamedLocationsHash[$_].displayName } else { $_ } }) -join(";")
  } else {
   $Policy.conditions.locations.excludeLocations
  }

  [pscustomobject]@{
   id = $Policy.id
   displayName = $Policy.displayName
   createdDateTime = $Policy.createdDateTime
   modifiedDateTime = $Policy.modifiedDateTime
   state = $Policy.state
   Access_Control = $AccessControl
   Session_Control = $SessionControls
   IncludedUsers = $IncludedUsers
   includeGroups = $IncludeGroups
   includeRoles = $IncludeRoles
   includeGuestsOrExternalUsers = $IncludeGuestsOrExternalUsers
   excludeUsers = $ExcludeUsers
   excludeGroups = $ExcludeGroups
   excludeRoles = $ExcludeRoles
   excludeGuestsOrExternalUsers = $ExcludeGuestsOrExternalUsers
   includeApplications = $IncludeApplications
   excludeApplications = $ExcludeApplications
   includeUserActions = $IncludeUserActions
   applicationFilter_Include = $ApplicationFilterInclude
   applicationFilter_Exclude = $ApplicationFilterExclude
   includePlatforms = $IncludePlatforms
   excludePlatforms = $ExcludePlatforms
   signInRiskLevels = $SignInRiskLevels
   userRiskLevels = $UserRiskLevels
   clientAppTypes = $ClientAppTypes
   termsOfUse = $TermsOfUse
   authenticationProtocolFilter = $AuthenticationProtocolFilter
   deviceFilterIncluded = $DeviceFilterIncluded
   deviceFilterExluded = $DeviceFilterExluded
   includeLocations = $IncludeLocations
   excludeLocations = $ExcludeLocations
   Full_JSON = $Policy | ConvertTo-Json -Depth 6
  }
 }
  if ($ContentFilter) {
   $ResultConverted = $ResultConverted | Where-Object { $_.Full_JSON.Contains("$ContentFilter")}
  }
  if ($ShowJSON) {
   $ResultConverted
  } else {
   Write-Verbose "Exclude JSON Data"
   $ResultConverted | Select-Object -ExcludeProperty Full_JSON
  }

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Disable-AzureConditionalAccessPolicy { # Disable Conditional Access Policy by Name or ID
 Param (
  [Parameter(Mandatory=$true)]$Policy, # Unified parameter for Name or ID
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Define the base resource path
  $PolicyGraphUrl = "https://graph.microsoft.com/v1.0/identity/conditionalAccess/Policies"

  if (Assert-IsGUID -Value $Policy) {
   # If GUID, target the specific policy endpoint
   $GraphUrl = "$PolicyGraphUrl/$Policy"
  } else {
   # If Name, use the protected OData filter to find the policy first
   $GraphUrl = "$PolicyGraphUrl`?`$filter=displayName eq '$Policy'"
   $policies = get-azuregraph -Token $authDetails.Token -GraphRequest $GraphUrl -ErrorAction Stop

   if ($policies.count -gt 1) { throw "More than one policy found with name '$Policy'. Please specify by ID." }
   if (-not $policies) { throw "No policy found with name '$Policy'." }

   $GraphUrl = "$PolicyGraphUrl/$($policies[0].id)"
  }

  # Prepare the body to disable the policy
  $Body = @{
   state = "disabled"
  } | ConvertTo-Json

  # Send the PATCH request to disable the policy
  Invoke-RestMethod -Method PATCH -Uri $GraphUrl -Headers $authDetails.Header -Body $Body -ContentType "application/json"
  Write-Host "Policy '$Policy' has been disabled." -ForegroundColor Green

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
#endregion SECTION : Conditional Access
#region SECTION : Access Packages

Function Get-AzureAccessPackages { # Get All Access Packages (can use ExpandAssignementPolicies to expand all policies, takes a while)
 Param (
  [Switch]$ExpandAssignmentPolicies,
  $AccessPackage,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Define the base resource path
  $ResourcePath = "identityGovernance/entitlementManagement/accessPackages"
  $GraphUrl = "https://graph.microsoft.com/v1.0/$ResourcePath"

  if ($AccessPackage) {
   if (Assert-IsGUID -Value $AccessPackage) {
    # If GUID, append directly to the path
    $GraphUrl = "https://graph.microsoft.com/v1.0/$ResourcePath/$AccessPackage"
   }
   else {
    # If Name, append as a query parameter filter
    $GraphUrl = "https://graph.microsoft.com/v1.0/$ResourcePath`?`$filter=displayName eq '$AccessPackage'"
   }
  }

  $AccessPackages = get-azuregraph -Token $authDetails.Token -GraphRequest $GraphUrl

  if ($ExpandAssignementPolicies) {
   $AccessPackages | Sort-Object displayName | ForEach-Object {
    Progress -Message "Checking Policy of Access Package : " -Value $_.displayName -PrintTime

    # We use the ID to expand policies specifically for each package found
    $ExpandUrl = "https://graph.microsoft.com/v1.0/$ResourcePath/$($_.ID)?`$expand=assignmentPolicies"
    $Policy = Get-AzureGraph -Token $authDetails.Token -GraphRequest $ExpandUrl

    $_ | Add-Member -MemberType NoteProperty -Name "LinkedPolicies" -Value $Policy.assignmentPolicies -Force
   }
  }

  $AccessPackages
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureAccessPackageCatalogs {
 Param (
  [Switch]$ExpandAssignedResources,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Define the base resource path
  $GraphUrl = "https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/catalogs"

  $AccessPackageCatalogs = get-azuregraph -Token $authDetails.Token -GraphRequest $GraphUrl

  if ($ExpandAssignedResources) {
   $ResourcesWithCatalog = @()

   $AccessPackageCatalogs | Sort-Object displayName | ForEach-Object {
    $CurrentCatalog = $_
    Progress -Message "Checking Assigned Resources of Catalog : " -Value $CurrentCatalog.displayName -PrintTime

    # Expand assigned resources for each catalog and return resource-first output
    $ExpandUrl = "https://graph.microsoft.com/beta/identityGovernance/entitlementManagement/accessPackageCatalogs/$($CurrentCatalog.ID)/accessPackageResources?`$top=999"
    $AssignedResources = @(Get-AzureGraph -Token $authDetails.Token -GraphRequest $ExpandUrl)

    foreach ($Resource in $AssignedResources) {
     $ResourceData = [ordered]@{}
     $Resource.PSObject.Properties | ForEach-Object {
      $ResourceData[$_.Name] = $_.Value
     }

    $CurrentCatalog.PSObject.Properties | ForEach-Object {
     $ResourceData["Catalog_$($_.Name)"] = $_.Value
    }

     $ResourcesWithCatalog += [PSCustomObject]$ResourceData
    }
   }

   $ResourcesWithCatalog
   return
  }

  $AccessPackageCatalogs
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureAccessPackagesAssignmentPolicies { # Get All Assignement Policies
 Param (
  $Policy, # Unified parameter for Name or ID
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  # Define the base resource path
  $ResourcePath = "identityGovernance/entitlementManagement/assignmentPolicies"
  $GraphUrl = "https://graph.microsoft.com/v1.0/$ResourcePath"

  if ($Policy) {
   if (Assert-IsGUID -Value $Policy) {
    # If GUID, target the specific policy endpoint
    $GraphUrl = "https://graph.microsoft.com/v1.0/$ResourcePath/$Policy"
   }
   else {
    # If Name, use the protected OData filter
    $GraphUrl = "https://graph.microsoft.com/v1.0/$ResourcePath`?`$filter=displayName eq '$Policy'"
   }
  }

  get-azuregraph -Token $authDetails.Token -GraphRequest $GraphUrl

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Add-AzureAccessPackageAssignment { # Provision users to Access Package, can bypass Approval
 Param (
  [Parameter(Mandatory=$true)]
  $TargetId,
  [Parameter(Mandatory=$true)]
  $AccessPackage, # Can be Name or GUID
  [Parameter(Mandatory=$true)]
  $Policy,        # Can be Name or GUID
  [String]$Justification = "Automated assignment via script",
  [Switch]$BypassApproval,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $ResourcePath = "identityGovernance/entitlementManagement"

  $ResolvedPackageId = $null
  $ResolvedPolicyId = $null

  # --- Step 1: Resolve Access Package ---
  if (Assert-IsGUID -Value $AccessPackage) {
   $ResolvedPackageId = $AccessPackage
  } else {
   $apUrl = "https://graph.microsoft.com/v1.0/$ResourcePath/accessPackages`?`$filter=displayName eq '$AccessPackage'&`$expand=assignmentPolicies"
   $apResult = get-azuregraph -Token $authDetails.Token -GraphRequest $apUrl -ErrorAction Stop

   if ($apResult.count -gt 1) { throw "More than one Access Package found with name '$AccessPackage'" }
   if (-not $apResult) { throw "Access Package '$AccessPackage' not found." }

   $ResolvedPackageId = $apResult.id
   $apPolicies = $apResult.assignmentPolicies # Store for step 2 if needed
  }

  # --- Step 2: Resolve Policy ---
  if (Assert-IsGUID -Value $Policy) {
   $ResolvedPolicyId = $Policy
  } else {
   # If we didn't search for the package in Step 1 (because ID was provided), we need to find the policy now
   if ($null -eq $apPolicies) {
    $apUrl = "https://graph.microsoft.com/v1.0/$ResourcePath/accessPackages/$ResolvedPackageId`?`$expand=assignmentPolicies"
    $apResult = get-azuregraph -Token $authDetails.Token -GraphRequest $apUrl -ErrorAction Stop
    $apPolicies = $apResult.assignmentPolicies
   }

   $targetPolicy = $apPolicies | Where-Object { $_.displayName -eq $Policy }
   if ($targetPolicy.count -gt 1) { throw "More than one Policy found with name '$Policy' in this package" }
   if (-not $targetPolicy) { throw "Policy '$Policy' not found in this package." }

   $ResolvedPolicyId = $targetPolicy.id
  }

  # --- Step 3: Create the Request ---
  $requestType = if ($BypassApproval) { "adminAdd" } else { "userAdd" }
  $now = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")

  $body = @{
   requestType = $requestType
   justification = $Justification
   assignment = @{
    targetId = $TargetId
    assignmentPolicyId = $ResolvedPolicyId
    accessPackageId = $ResolvedPackageId
    schedule = @{
     startDateTime = $now
     expiration = @{ type = "noExpiration" }
    }
   }
  } | ConvertTo-Json -Depth 10

  $requestUrl = "https://graph.microsoft.com/v1.0/$ResourcePath/assignmentRequests"
  get-azuregraph -Token $authDetails.Token -GraphRequest $requestUrl -Method POST -Body $body -ErrorAction Stop

 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Remove-AzureAccessPackageAssignment { # Mass-remove Access Package assignments. TargetId/Policy are optional filters; omit both to wipe an entire Access Package (up to ~2000 assignments) using batched Graph requests
 [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
 Param (
  [Parameter(Mandatory=$true)]$AccessPackage, # Can be Name or GUID
  $Policy,                                    # Can be Name or GUID. Omit to match all policies in the package
  $TargetId,                                  # Single ID or array. Omit to match all targets in the package
  [Switch]$Force,                             # Skip the confirmation prompt
  [ValidateRange(0, 20)]
  [Int]$MaxThrottleRetries = 10,
  $Token
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $ResourcePath = "identityGovernance/entitlementManagement"

  $ResolvedPackageId = $null
  $ResolvedPolicyId = $null

  # --- Step 1: Resolve Access Package ---
  if (Assert-IsGUID -Value $AccessPackage) {
   $ResolvedPackageId = $AccessPackage
  } else {
   $apUrl = "https://graph.microsoft.com/v1.0/$ResourcePath/accessPackages`?`$filter=displayName eq '$AccessPackage'&`$expand=assignmentPolicies"
   $apResult = get-azuregraph -Token $authDetails.Token -GraphRequest $apUrl -ErrorAction Stop

   if ($apResult.count -gt 1) { throw "More than one Access Package found with name '$AccessPackage'" }
   if (-not $apResult) { throw "Access Package '$AccessPackage' not found." }

   $ResolvedPackageId = $apResult.id
   $apPolicies = $apResult.assignmentPolicies # Store for step 2 if needed
  }

  # --- Step 2: Resolve Policy (optional) ---
  if ($Policy) {
   if (Assert-IsGUID -Value $Policy) {
    $ResolvedPolicyId = $Policy
   } else {
    # If we didn't search for the package in Step 1 (because ID was provided), we need to find the policy now
    if ($null -eq $apPolicies) {
     $apUrl = "https://graph.microsoft.com/v1.0/$ResourcePath/accessPackages/$ResolvedPackageId`?`$expand=assignmentPolicies"
     $apResult = get-azuregraph -Token $authDetails.Token -GraphRequest $apUrl -ErrorAction Stop
     $apPolicies = $apResult.assignmentPolicies
    }

    $targetPolicy = $apPolicies | Where-Object { $_.displayName -eq $Policy }
    if ($targetPolicy.count -gt 1) { throw "More than one Policy found with name '$Policy' in this package" }
    if (-not $targetPolicy) { throw "Policy '$Policy' not found in this package." }

    $ResolvedPolicyId = $targetPolicy.id
   }
  }

  # --- Step 3: Find matching active assignments (server-side filter on package/policy, keeps paging under control for large packages) ---
  # Filters on the assignment resource must go through the expanded navigation properties (accessPackage/id, assignmentPolicy/id), not flat Ids
  $filterParts = @("accessPackage/id eq '$ResolvedPackageId'")
  if ($ResolvedPolicyId) { $filterParts += "assignmentPolicy/id eq '$ResolvedPolicyId'" }
  $filter = [System.Uri]::EscapeDataString($filterParts -join " and ")
  $assignmentUrl = "https://graph.microsoft.com/v1.0/$ResourcePath/assignments?`$filter=$filter&`$expand=target,accessPackage,assignmentPolicy"
  $allAssignments = @(get-azuregraph -Token $authDetails.Token -GraphRequest $assignmentUrl -ErrorAction Stop)
  $activeAssignments = @($allAssignments | Where-Object { $_.state -ne "expired" })

  # TargetId can be either the target's directory objectId or the assignment's own id (e.g. copied from the GUI)
  $matchingAssignments = if ($TargetId) {
   @($activeAssignments | Where-Object { $_.target.objectId -in @($TargetId) -or $_.id -in @($TargetId) })
  } else {
   $activeAssignments
  }

  if (-not $matchingAssignments) {
   Write-Warning "No matching assignment found in AccessPackage '$AccessPackage'$(if ($Policy) { " with Policy '$Policy'" })$(if ($TargetId) { " for the given TargetId(s)" })."
   return $false
  }

  $confirmMessage = "Remove $($matchingAssignments.Count) assignment(s) from Access Package '$AccessPackage'"
  if (-not $Force -and -not $PSCmdlet.ShouldProcess($confirmMessage, $confirmMessage, "Confirm mass removal")) {
   return
  }

  # --- Step 4: Create remove requests ---
  $requestUrl = "https://graph.microsoft.com/v1.0/$ResourcePath/assignmentRequests"
  $removeResults = @()

  if ($matchingAssignments.Count -eq 1) {
   $assignment = $matchingAssignments[0]
   $body = @{
    requestType = "adminRemove"
    assignment  = @{ id = $assignment.id }
   } | ConvertTo-Json -Depth 5

   $result = get-azuregraph -Token $authDetails.Token -GraphRequest $requestUrl -Method POST -Body $body -ErrorAction Stop
   $removeResults += [PSCustomObject]@{
    AssignmentId  = $assignment.id
    TargetObjectId = $assignment.target.objectId
    AssignmentState = $assignment.state
    HTTPStatus     = 201
    RequestId      = $result.id
    RequestState   = if ($result.requestState) { $result.requestState } else { $result.state }
    RequestStatus  = if ($result.requestStatus) { $result.requestStatus } else { $result.status }
    Error           = $null
   }
   return $removeResults
  }

  $batchUrl = "https://graph.microsoft.com/v1.0/`$batch"
  $requestUri = "/$ResourcePath/assignmentRequests"
  $batchSize = 20
  $assignmentGroups = for ($i = 0; $i -lt $matchingAssignments.Count; $i += $batchSize) {
   ,@($matchingAssignments[$i..([Math]::Min($i + $batchSize - 1, $matchingAssignments.Count - 1))])
  }

  foreach ($group in $assignmentGroups) {
   $pendingAssignments = @($group)
   $throttleAttempt = 0

   while ($pendingAssignments.Count -gt 0) {
    $requestMap = @{}
    $requests = for ($i = 0; $i -lt $pendingAssignments.Count; $i++) {
     $requestMap["$i"] = $pendingAssignments[$i]
     @{
      id     = "$i"
      method = "POST"
      url    = $requestUri
      headers = @{ "Content-Type" = "application/json" }
      body   = @{
       requestType = "adminRemove"
       assignment  = @{ id = $pendingAssignments[$i].id }
      }
     }
    }

    $batchBody = @{ requests = @($requests) } | ConvertTo-Json -Depth 10
    $batchResult = get-azuregraph -Token $authDetails.Token -GraphRequest $batchUrl -Method POST -Body $batchBody -ErrorAction Stop
    $throttledAssignments = @()
    $retryAfterValues = @()

    foreach ($response in $batchResult.responses) {
     $assignment = $requestMap[$response.id]
     if ($response.status -eq 429 -and $throttleAttempt -lt $MaxThrottleRetries) {
      $throttledAssignments += $assignment
      if ($response.headers.'Retry-After') {
       $retryAfterValues += [Int]$response.headers.'Retry-After'
      }
      continue
     }

     $errorMessage = if ($response.status -notin 200..299) {
      if ($response.body.error.message) { $response.body.error.message } else { "Graph returned HTTP $($response.status)" }
     }

     $removeResults += [PSCustomObject]@{
      AssignmentId  = $assignment.id
      TargetObjectId = $assignment.target.objectId
      AssignmentState = $assignment.state
      HTTPStatus     = $response.status
      RequestId      = $response.body.id
      RequestState   = if ($response.body.requestState) { $response.body.requestState } else { $response.body.state }
      RequestStatus  = if ($response.body.requestStatus) { $response.body.requestStatus } else { $response.body.status }
      Error           = $errorMessage
     }
    }

    $pendingAssignments = @($throttledAssignments)
    if ($pendingAssignments.Count -gt 0) {
     $throttleAttempt++
     $retryAfter = if ($retryAfterValues.Count -gt 0) {
      ($retryAfterValues | Measure-Object -Maximum).Maximum
     } else {
      [Math]::Min([Math]::Pow(2, $throttleAttempt), 60)
     }
     Write-Warning "Graph throttled $($pendingAssignments.Count) removal request(s). Retrying in $retryAfter second(s), attempt $throttleAttempt of $MaxThrottleRetries."
     Start-Sleep -Seconds $retryAfter
    }
   }
  }

  $failedResults = @($removeResults | Where-Object { $_.HTTPStatus -notin 200..299 })
  if ($failedResults) {
  $failureSummary = ($failedResults | ForEach-Object { "$($_.AssignmentId): HTTP $($_.HTTPStatus) - $($_.Error)" }) -join "; "
  throw "$($failedResults.Count) of $($removeResults.Count) removal requests failed. $failureSummary"
  }

  $removeResults
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}

#endregion SECTION : Access Packages
#region SECTION : Log Analytics

Function Convert-AzureLogAnalyticsRequestAnswer { # Convert Log Analytics Request to a proper PS Object [ Created with Gemini ]
 Param (
  [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true,Mandatory)]$LogAnalyticsResult
 )
  process {
   Write-Verbose -Message "Converting result to Object"

   # First, check if the result has the expected structure and contains any rows.
   # The '?.' null-conditional operator safely checks for the 'rows' property.
   if (-not $LogAnalyticsResult.tables.rows) {
    Write-Host "No results found for the query."
    # Exit the function, returning nothing ($null).
    return $False
   }

   # FIX 1: Guarantee that column headers are always an array.
   # The .name property on a single-column result would return a single string.
   # Wrapping it in @() ensures that even a single column name becomes an array of one.
   $headerRow = @($LogAnalyticsResult.tables.columns.name)
   $columnsCount = $headerRow.Count

   $logData = @()

   # FIX 2: Guarantee that the rows collection is always an array of arrays.
   # This is the main fix for the "single result" problem.
   $rowsCollection = $LogAnalyticsResult.tables.rows

   # When one row is returned, PowerShell might "unwrap" it from [["value1", "value2"]]
   # to just ["value1", "value2"]. We need to detect this and re-wrap it.
   # The condition checks if the collection's first item is NOT another collection.
   if ($rowsCollection -is [System.Collections.IList] -and $rowsCollection.Count -gt 0 -and $rowsCollection[0] -isnot [System.Collections.IList]) {
    # The collection is a single, unwrapped row. We re-wrap it into an outer array
    # using the unary comma operator, so it becomes a collection of one row.
    $rowsCollection = @(,$rowsCollection)
   }

   # Now that we are certain $rowsCollection is an array of arrays, we can safely loop.
   foreach ($row in $rowsCollection) {
    $properties = [ordered]@{}
    for ($i = 0; $i -lt $columnsCount; $i++) {
     # We can now safely index into the $row array.
     $properties[$headerRow[$i]] = $row[$i]
    }
    $logData += [PSCustomObject]$properties
   }
   # Return the final array of PSObjects.
   $logData
 }
}
Function Get-AzureLogAnalyticsRequest { # Run cmd towards Log Analytics Workspace
 [CmdletBinding()]
 Param(
  [Parameter(Mandatory)]$WorkspaceID,
  [Parameter(Mandatory)]$Query, #in string (if JSON it can be a POST query with query in BODY)
  $Token,
  $BaseAPIURL = "api.loganalytics.azure.com" #URL api.loganalytics.io will be deprecated, replaced it with api.loganalytics.azure.com
 )

 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
  $header = $authDetails.Header

  # Using post with Query in the BODY
  $QueryJSON = @{"query" = $Query} | ConvertTo-Json
  $Result = Invoke-RestMethod -Method POST -headers $header -Uri "https://$BaseAPIURL/v1/workspaces/$WorkspaceID/query?query=$query" -MaximumRetryCount 2 -Body $QueryJSON -ErrorAction Stop
  if ($Result.Error) {
   Write-Verbose $Query
   Throw "Error Found : $Result.Error '$($Result.error.details.innererror)'"
  }

  Write-Verbose -Message "Converting result to Object"
  $Result | Convert-AzureLogAnalyticsRequestAnswer
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
#endregion SECTION : Log Analytics
#region SECTION : Sentinel Specific Functions

Function Get-SentinelUserInfo {
 <#
 .SYNOPSIS
  Retrieves Sentinel sign-in logs for a user or device.

 .DESCRIPTION
  Queries interactive and non-interactive user sign-ins in the Log Analytics workspace.
  Supply a user identifier or a device ID. User and application names are resolved through
  Microsoft Graph. Unique-device, IP and application summaries are calculated server-side;
  if more than one summary switch is specified, devices take precedence over IPs and apps.
  Normal sign-in results include a local time conversion.

 .PARAMETER User
  User object ID or exact user value identified by UserType. Required in the User parameter set.
 .PARAMETER DeviceId
  Device GUID to search for in device details or authentication details. Required in the Device parameter set.
 .PARAMETER ConditionalAccessShowOnlySuccess
  Include only sign-ins with a successful Conditional Access status.
 .PARAMETER ConditionalAccessShowOnlyFailure
  Include only sign-ins with a failed Conditional Access status.
 .PARAMETER ShowOnlySuccess
  Include only sign-ins with a SUCCESS result signature.
 .PARAMETER ShowOnlyFailures
  Include only sign-ins with a FAILURE result signature.
 .PARAMETER ShowOnlyInteractive
  Include only interactive sign-ins from SigninLogs.
 .PARAMETER ConditionalAccessIgnoreNotApplied
  Exclude sign-ins whose Conditional Access status is notApplied.
 .PARAMETER SimplifiedQuery
  Request a reduced set of columns and omit ID fields from the output.
 .PARAMETER IncludeMFARequirement
  Include successful named authentication methods, including Password, as MFAMethodUsed
  in a simplified query. Token reuse, satisfaction-only and skipped steps are excluded.
  Steps with empty result details are included; this does not prove a fresh user prompt.
  Non-empty authenticationMethodDetail is appended in brackets.
  Distinct method/detail combinations are separated by semicolons; no matching steps produces an empty value.
  AuthenticationRequirement is already included in simplified output; the switch name is retained for compatibility.
 .PARAMETER ShowOnlyMFA
  Include only sign-ins containing a successful named authentication step, including Password,
  excluding token reuse, satisfaction-only and skipped steps. Empty result details are allowed.
  Other authentication steps remain in the output. This does not prove a fresh MFA prompt.
 .PARAMETER AppFilter
  Filter by application ID or display name, matching the sign-in application or resource.
 .PARAMETER ExcludeWindowsSignIn
  Exclude sign-ins whose AppDisplayName is Windows Sign In, before results are returned.
 .PARAMETER ShowUniqueDevices
  Return devices and connection counts, with compliance from the latest matching sign-in.
 .PARAMETER ShowUniqueIPs
  Return IP addresses and connection counts.
 .PARAMETER ShowUniqueApps
  Return application and resource combinations and connection counts.
 .PARAMETER Colorize
  Add ANSI colors to result and Conditional Access status values. This affects filtering on those values.
 .PARAMETER Readable
  Enable both SimplifiedQuery and Colorize.
 .PARAMETER ShowRawResult
  Skip JSON expansion and return the queried columns with local time. SimplifiedQuery still limits the columns.
 .PARAMETER HidePrivateData
  Remove IPAddress from normal results. Unique summaries return before this option is applied.
 .PARAMETER ResultTypeExclusion
  Result type codes to exclude, for example 50126 and 53003.
 .PARAMETER ResultTypeInclusion
  Result type codes to include, for example 90094.
 .PARAMETER AzureMonitorToken
  Azure Monitor token. Defaults to $global:AzureMonitorToken.
 .PARAMETER Token
  Token used for user or application name lookup; otherwise the configured authentication method is used.
 .PARAMETER Duration
  KQL lookback duration, such as '12h' or '30d'. Defaults to '1d'; overridden by StartDuration.
 .PARAMETER StartDuration
  Start date and time of the query window; overrides Duration.
 .PARAMETER EndDuration
  End date and time of the query window. Defaults to the current time.
 .PARAMETER WorkspaceID
  Log Analytics workspace ID. Defaults to $global:SentinelWorkspaceID.
 .PARAMETER UserType
  Field used to resolve a non-GUID User: DisplayName, Mail or UserPrincipalName (default).

 .EXAMPLE
  Get-SentinelUserInfo -User 'user@example.com' -Duration '7d' -SimplifiedQuery

  Retrieves a reduced view of the user's sign-ins over the last seven days.
 .EXAMPLE
  Get-SentinelUserInfo -User 'user@example.com' -Duration '30d' -ShowUniqueIPs

  Summarizes the IP addresses used by the user.
 .EXAMPLE
  Get-SentinelUserInfo -DeviceId '00000000-0000-0000-0000-000000000001' -ShowOnlyFailures

  Retrieves failed sign-ins associated with the device.
 .OUTPUTS
  Sign-in records or aggregated device, IP address or application records.
 #>
 [CmdletBinding(DefaultParameterSetName = 'User')]
 Param (
  [Parameter(Mandatory = $true, ParameterSetName = 'User')]$User,
  [Parameter(Mandatory = $true, ParameterSetName = 'Device')][guid]$DeviceId,
  [switch]$ConditionalAccessShowOnlySuccess,
  [switch]$ConditionalAccessShowOnlyFailure,
  [switch]$ShowOnlySuccess,
  [switch]$ShowOnlyFailures,
  [switch]$ShowOnlyInteractive,
  [switch]$ConditionalAccessIgnoreNotApplied,
  [switch]$SimplifiedQuery,
  [switch]$IncludeMFARequirement,
  [switch]$ShowOnlyMFA,
  $AppFilter,
  [switch]$ShowUniqueDevices,
  [switch]$ShowUniqueIPs,
  [switch]$ShowUniqueApps,
  [switch]$Colorize, # Wraps values in ANSI colors (display only, breaks filtering on those columns)
  [switch]$Readable, # Same as -SimplifiedQuery -Colorize
  [switch]$ShowRawResult,
  [switch]$HidePrivateData, # Removes the IPAddress property from the result
  $ResultTypeExclusion, # Exclude specific result types (e.g. "50140" ("Keep me signed in"), "50126" ("Incorrect Password"), "53003" ("Blocked by CA Policy"), "50076" ("Standard MFA"))
  $ResultTypeInclusion, # Include only specific result types (e.g. "90094" for "Admin consent is required")
  $AzureMonitorToken,
  $Token,
  $Duration = '1d',
  $StartDuration,
  $EndDuration,
  $WorkspaceID,
  [ValidateSet("DisplayName","Mail","UserPrincipalName")][string]$UserType="UserPrincipalName",
  [switch]$ExcludeWindowsSignIn
 )

 try {

  if ($Readable) { $SimplifiedQuery = [switch]$true; $Colorize = [switch]$true }

  Write-Verbose "Getting WorkspaceID"
  if (! $WorkspaceID) { $WorkspaceID = $global:SentinelWorkspaceID }
  if (! $WorkspaceID) {Throw "Workspace ID Not Found (Either set variable or pass the parameter)"} else {write-verbose "Found Workspace ID : $WorkspaceID"}

  if ($PSCmdlet.ParameterSetName -eq 'Device') {
   Write-Verbose "Searching for Device GUID : $DeviceId"
  } elseif ( ! (Assert-IsGUID $User) ) {
   Write-Verbose "User GUID not provided, searching for user via UserType $UserType (slower)"
   # Get User ID from User Token
   Write-Verbose "Getting user Token"
   $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
   Write-Verbose "Search for user"
   $UserID = (Get-AzureADUserStartingWith -SearchValue $User -Type $UserType -Exact -Token $authDetails.Token -ErrorAction Stop).ID
   if (! $UserID) {Throw "User $User Not Found"} else {Write-Verbose "Found User GUID : $UserID"}
  } else {
   Write-Verbose "User GUID provided using faster search"
   $UserID = $User
  }

  if ($AppFilter) {
   if ( ! (Assert-IsGUID $AppFilter) ) {
    Write-Verbose "App GUID not provided, searching for App via name (slower)"
    Write-Verbose "Getting App Token"
    $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
    Write-Verbose "Search for App"
    $AppID = (Get-AzureAppRegistration -DisplayName $AppFilter -ValuesToShow appid -Token $authDetails.Token -ErrorAction SilentlyContinue).appID
    if (! $AppID) {
     Write-Verbose "App Registration not found, searching for Enterprise App"
     $AppID = (Get-AzureServicePrincipal -DisplayName $AppFilter -ValuesToShow appid -Token $authDetails.Token -ErrorAction Stop).appID
     }
    if (! $AppID) {Throw "App $AppFilter Not Found"} else {Write-Verbose "Found App GUID : $AppID"}
   } else {
    Write-Verbose "App GUID provided using faster search"
    $AppID = $AppFilter
   }
  }

  # Get and check Azure Monitor Token
  Write-Verbose "Getting AzureMonitor Token information"
  if ($PSBoundParameters.ContainsKey('AzureMonitorToken')) {
   Write-Verbose "Auth Method: Found AzureMonitorToken provided via parameter."
  } elseif ($global:AzureMonitorToken) { # Priority 2: Check if a global token variable exists.
   Write-Verbose "Auth Method: Found token in `$global:AzureMonitorToken."
   $AzureMonitorToken = $global:AzureMonitorToken
  } else {
   Throw 'Azure Monitor Token is not found as a variable nor as a Parameter'
  }

  if (! (Assert-IsTokenLifetimeValid -Token $AzureMonitorToken -ErrorAction Stop) ) { Return }

  # Pepare TimeFrame :
  if (! $EndDuration) {
   $EndDuration = "now()"
  } else {
   $EndDuration = "datetime(" + $(get-date $EndDuration).ToString("yyyy-MM-dd HH:mm:ss") + ")"
   Write-Verbose "Using EndDuration $EndDuration"
  }
  if (! $StartDuration) {
   $StartDuration = "ago($Duration)"
  } else {
   $StartDuration = "datetime(" + $(get-date $StartDuration).ToString("yyyy-MM-dd HH:mm:ss") + ")"
   Write-Verbose "Using StartDuration $StartDuration"
  }

  $TimeFrame = "$StartDuration .. $EndDuration"

  Write-Verbose "Using TimeFrame $TimeFrame"

  # Start of Query
  $QueryStart = 'union SigninLogs, AADNonInteractiveUserSignInLogs
 | where TimeGenerated between ('+$TimeFrame+')
 '

  if ($PSCmdlet.ParameterSetName -eq 'Device') {
   $QueryStart += '| where tostring(coalesce(DeviceDetail_dynamic, parse_json(DeviceDetail_string)).deviceId) == "'+$DeviceId+'" or AuthenticationDetails has "'+$DeviceId+'" '
  } else {
   $QueryStart += '| where UserId == "'+$UserID+'" '
  }

 if ($AppFilter) {
   $QueryStart += '| where AppId =~ "'+$AppID+'" or ResourceIdentity =~ "'+$AppID+'" '
 }

  # Add specific query to filter results
  if ($ExcludeWindowsSignIn) { $QueryStart += '| where AppDisplayName !~ "Windows Sign In" ' }
  if ($AppDisplayNameFilter) { $QueryStart += '| where AppDisplayName == "'+$AppDisplayNameFilter+'"' }
  if ($ResourceDisplayNameFilter) { $QueryStart += '| where ResourceDisplayName == "'+$ResourceDisplayNameFilter+'"' }
  if ($ConditionalAccessShowOnlySuccess) { $QueryStart += '| where ConditionalAccessStatus == "success"' }
  if ($ConditionalAccessShowOnlyFailure) { $QueryStart += '| where ConditionalAccessStatus == "failure"' }
  if ($ConditionalAccessIgnoreNotApplied) { $QueryStart += '| where ConditionalAccessStatus != "notApplied"' }
  if ($ShowOnlySuccess) { $QueryStart += '| where ResultSignature == "SUCCESS"' }
  if ($ShowOnlyInteractive) { $QueryStart += '| where Type == "SigninLogs"' }
  if ($ShowOnlyFailures) { $QueryStart += '| where ResultSignature == "FAILURE"' }
  $AuthenticationStepFilter = 'where isnotempty(tostring(auth.authenticationMethod))
   and tobool(auth.succeeded) == true
   and tostring(auth.authenticationMethod) !in~ ("Previously satisfied", "Satisfied by token")
   and tostring(auth.authenticationStepResultDetail) !contains "satisfied by"
   and tostring(auth.authenticationStepResultDetail) !contains "skipped"'
  if ($ShowOnlyMFA) {
   $QueryStart += '
 | mv-apply auth = parse_json(AuthenticationDetails) on (
  '+$AuthenticationStepFilter+'
  | summarize AuthenticationStepCount = count()
 )
 | where AuthenticationStepCount > 0
 | project-away AuthenticationStepCount
 '
  }
  if ($ResultTypeExclusion) { $QueryStart += '| where ResultType !in (' + ($ResultTypeExclusion -join ',') + ')' }
  if ($ResultTypeInclusion) { $QueryStart += '| where ResultType in (' + ($ResultTypeInclusion -join ',') + ')' }

  # Get distinct devices and compliance at the latest sign-in directly from Sentinel
  if ($ShowUniqueDevices) {
   $Query = $QueryStart + '| extend UnifiedDeviceDetailSTRING = coalesce(DeviceDetail_dynamic, parse_json(DeviceDetail_string))
 | extend DeviceId = tostring(UnifiedDeviceDetailSTRING.deviceId), DeviceDisplayName = tostring(UnifiedDeviceDetailSTRING.displayName), DeviceOS = tostring(UnifiedDeviceDetailSTRING.operatingSystem), DeviceBrowser = tostring(UnifiedDeviceDetailSTRING.browser), DeviceTrustType = tostring(UnifiedDeviceDetailSTRING.trustType), DeviceIsCompliant = tobool(UnifiedDeviceDetailSTRING.isCompliant)
 | where isnotempty(DeviceId) or isnotempty(DeviceDisplayName)
 | summarize ConnectionCount = count(), arg_max(TimeGenerated, DeviceIsCompliant) by DeviceId, DeviceDisplayName, DeviceOS, DeviceBrowser, DeviceTrustType
 | project-away TimeGenerated
 | sort by ConnectionCount desc'
   Write-Verbose "Final Query : $Query"
   $ResultRaw = Get-AzureLogAnalyticsRequest -WorkspaceID $WorkspaceID -Query $Query -Token $AzureMonitorToken -ErrorAction Stop
   if (! $ResultRaw) { return }
    if ($PSCmdlet.ParameterSetName -eq 'Device') {
     return ($ResultRaw | Select-Object @{Name = 'SearchedDevice'; Expression = { $DeviceId } }, *)
    }
    return ($ResultRaw | Select-Object @{Name = 'SearchedUser'; Expression = { $User } }, *)
  }

  # Get distinct IPs directly from Sentinel (avoids pulling/parsing every log line just to dedupe locally)
  if ($ShowUniqueIPs) {
   $Query = $QueryStart + '| where isnotempty(IPAddress) | summarize ConnectionCount = count() by IPAddress | sort by ConnectionCount desc'
    Write-Verbose "Final Query : $Query"
   $ResultRaw = Get-AzureLogAnalyticsRequest -WorkspaceID $WorkspaceID -Query $Query -Token $AzureMonitorToken -ErrorAction Stop
   if (! $ResultRaw) { return }
    if ($PSCmdlet.ParameterSetName -eq 'Device') {
     return ($ResultRaw | Select-Object @{Name = 'SearchedDevice'; Expression = { $DeviceId } }, *)
    }
    return ($ResultRaw | Select-Object @{Name = 'SearchedUser'; Expression = { $User } }, *)
  }

  # Get distinct Apps/Resources directly from Sentinel (avoids pulling/parsing every log line just to dedupe locally)
  if ($ShowUniqueApps) {
   $Query = $QueryStart + '| where isnotempty(AppDisplayName) and isnotempty(ResourceDisplayName) | summarize ConnectionCount = count() by AppDisplayName, AppId, ResourceDisplayName, ResourceServicePrincipalId | sort by ConnectionCount desc'
    Write-Verbose "Final Query : $Query"
   $ResultRaw = Get-AzureLogAnalyticsRequest -WorkspaceID $WorkspaceID -Query $Query -Token $AzureMonitorToken -ErrorAction Stop
   if (! $ResultRaw) { return }
    if ($PSCmdlet.ParameterSetName -eq 'Device') {
     return ($ResultRaw | Select-Object @{Name = 'SearchedDevice'; Expression = { $DeviceId } }, *)
    }
    return ($ResultRaw | Select-Object @{Name = 'SearchedUser'; Expression = { $User } }, *)
  }

  # Add Unified Values
  $QueryStart += '| extend UnifiedMFADetailSTRING = coalesce(MfaDetail_dynamic, parse_json(MfaDetail_string))
 | extend UnifiedDeviceDetailSTRING = coalesce(DeviceDetail_dynamic, parse_json(DeviceDetail_string))
 | extend UnifiedStatusSTRING = coalesce(Status_dynamic, parse_json(Status_string))
 | extend UnifiedLocationDetailSTRING = coalesce(LocationDetails_dynamic, parse_json(LocationDetails_string))
 | extend UnifiedTokenProtectionStatusDetailsSTRING = coalesce(TokenProtectionStatusDetails_dynamic, parse_json(TokenProtectionStatusDetails_string))
 | extend UnifiedAgentSTRING = coalesce(Agent_dynamic, parse_json(Agent_string))'

 # Specifically add the Conditional Access Part where we exclude the reportOnlyNotApplied,notApplied,notEnabled values as they are not at all needed/used
 $QueryStart += '
 | extend UnifiedCAP_TEMP = coalesce(ConditionalAccessPolicies_dynamic, parse_json(ConditionalAccessPolicies_string))
 | mv-apply CAP = UnifiedCAP_TEMP on ( where CAP.result !in ("reportOnlyNotApplied", "notApplied", "notEnabled") | summarize CAP_List = make_list(CAP) )
 | extend UnifiedConditionalAccessPoliciesSTRING = tostring(CAP_List)
 | project-away UnifiedCAP_TEMP, CAP_List
 '

 $QueryStart += '
 | extend CAP = coalesce(ConditionalAccessPolicies_dynamic, parse_json(ConditionalAccessPolicies_string))
 | mv-apply p = CAP on (
  where tostring(p.result) in ("success", "failure")
  | summarize
   Conditional_Access_Success = make_set_if(tostring(p.displayName), tostring(p.result) == "success"),
   Conditional_Access_Failure = make_set_if(tostring(p.displayName), tostring(p.result) == "failure")
 )
 | extend
  Conditional_Access_Success = strcat_array(Conditional_Access_Success, ";"),
  Conditional_Access_Failure = strcat_array(Conditional_Access_Failure, ";")
 | project-away CAP
'

 # $QueryStart += '| extend UnifiedConditionalAccessPoliciesSTRING = coalesce(ConditionalAccessPolicies_dynamic, parse_json(ConditionalAccessPolicies_string))'


  # Get Simplified Answer, important when looking for much data to avoid getting blocked by API
  if ($SimplifiedQuery) {
   if ($IncludeMFARequirement) {
    $QueryStart += '
 | mv-apply auth = parse_json(AuthenticationDetails) on (
  '+$AuthenticationStepFilter+'
  | extend UsedMethod = strcat(tostring(auth.authenticationMethod),
   iff(isnotempty(tostring(auth.authenticationMethodDetail)), strcat(" [", tostring(auth.authenticationMethodDetail), "]"), ""))
  | summarize AuthenticationMethods = make_set(UsedMethod)
 )
'
   }
   $QueryStart += '| project TimeGenerated,AppDisplayName,AppId,ResourceDisplayName,ResourceServicePrincipalId,UserDisplayName,UserId,UserPrincipalName,
   IPAddress,AuthenticationRequirement,Category,ResultSignature,ResultType,ConditionalAccessStatus, ClientAppUsed, AuthenticationProtocol,
   ResultDescription,DeviceDisplayName = UnifiedDeviceDetailSTRING.displayName,
   DeviceOS = UnifiedDeviceDetailSTRING.operatingSystem,DeviceBrowser = UnifiedDeviceDetailSTRING.browser,DeviceTrust = UnifiedDeviceDetailSTRING.trustType,
   Conditional_Access_Success, Conditional_Access_Failure'
  if ($IncludeMFARequirement) {
   $QueryStart += ', MFAMethodUsed = strcat_array(AuthenticationMethods, ";") '
  }
  }

  # Query will always end with this
  $QueryEnd = '| sort by TimeGenerated'

  # Merge Start & End
  $Query = $QueryStart + $QueryEnd

  Write-Verbose "Final Query : $Query"

  # Launch Query
  $ResultRaw = Get-AzureLogAnalyticsRequest -WorkspaceID $WorkspaceID -Query $Query -Token $AzureMonitorToken | Sort-Object -Property TimeGenerated

  if ($ResultRaw) {
   if ($SimplifiedQuery) { $ResultRaw = $ResultRaw | Select-Object -ExcludeProperty *id } # Removes ID from result

   # Convert TimeGenerated from UTC to the local user timezone (WEBSITE_TIME_ZONE for FunctionApps)
   $localTz = if ($env:WEBSITE_TIME_ZONE) { [System.TimeZoneInfo]::FindSystemTimeZoneById($env:WEBSITE_TIME_ZONE) } else { [System.TimeZoneInfo]::Local }
   $green = $PSStyle.Foreground.Green; $red = $PSStyle.Foreground.Red; $reset = $PSStyle.Reset
   $ResultRaw = $ResultRaw | ForEach-Object {
    $_ | Add-Member -MemberType NoteProperty -Name 'Local_TimeGenerated' -Value ([System.TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($_.TimeGenerated, [System.DateTimeKind]::Utc), $localTz))
    $_ | Add-Member -MemberType NoteProperty -Name 'Local_Timezone' -Value $localTz.Id
    if ($Colorize) {
     $_.ResultSignature = $(if ($_.ResultSignature -eq 'SUCCESS') { $green } else { $red }) + $_.ResultSignature + $reset
     $_.ConditionalAccessStatus = $(if ($_.ConditionalAccessStatus -in 'success', 'notApplied') { $green } else { $red }) + $_.ConditionalAccessStatus + $reset
    }
    $_
   }
  } else {
   # Stop here if no results where found
   return @()
  }

  # Build ordered column list: time columns first, then everything else
  $timeColumns = @('TimeGenerated', 'Local_TimeGenerated', 'Local_Timezone')

  if ($SimplifiedQuery -or $ShowRawResult) {
   $colOrder = $timeColumns + ($ResultRaw[0].PSObject.Properties.Name | Where-Object { $_ -notin $timeColumns })
   $colOrder = $colOrder | Where-Object { $_ -notin @('TimeGenerated','Local_Timezone') }
   $Output = $ResultRaw | Select-Object -Property $colOrder
   if ($HidePrivateData) { $Output = $Output | Select-Object -ExcludeProperty IPAddress }
   return $Output
  } else {
   $Result = $ResultRaw | ForEach-Object {
    # Use Add-Member to create the new properties on the read-only object
    # UNIFIED
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedMFADetail' -Value ($_.UnifiedMFADetailSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedDeviceDetail' -Value ($_.UnifiedDeviceDetailSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedStatus' -Value ($_.UnifiedStatusSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedLocationDetail' -Value ($_.UnifiedLocationDetailSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedConditionalAccessPolicies' -Value ($_.UnifiedConditionalAccessPoliciesSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue | Select-Object -ExcludeProperty id)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedTokenProtectionStatusDetails' -Value ($_.UnifiedTokenProtectionStatusDetailsSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedAgent' -Value ($_.UnifiedAgentSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    # CONVERSION ONLY
    $_ | Add-Member -MemberType NoteProperty -Name 'Authentication_Details' -Value ($_.AuthenticationDetails | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'Authentication_Processing_Details' -Value ($_.AuthenticationProcessingDetails | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'Authentication_Requirement_Policies' -Value ($_.AuthenticationRequirementPolicies | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'Network_Details' -Value ($_.NetworkLocationDetails | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'Session_Lifetime_Policies' -Value ($_.SessionLifetimePolicies | ConvertFrom-Json -ErrorAction SilentlyContinue)
    # Conditional Access Details
    # $_ | Add-Member -MemberType NoteProperty -Name 'Conditional_Access_Success' -Value (($_.UnifiedConditionalAccessPolicies | Where-Object result -eq "success" | Select-Object -Property displayName).displayName -Join ";")
    # $_ | Add-Member -MemberType NoteProperty -Name 'Conditional_Access_Failure' -Value (($_.UnifiedConditionalAccessPolicies | Where-Object result -eq "failure" | Select-Object -Property displayName).displayName -Join ";")
    # # Output the modified object down the pipeline
    $_
   } | Select-Object -Property * -ExcludeProperty *STRING,*_dynamic,*_string, # UNIFIED
   AuthenticationDetails,AuthenticationProcessingDetails,AuthenticationRequirementPolicies,NetworkLocationDetails,SessionLifetimePolicies # CONVERTED

   $colOrder = $timeColumns + ($Result[0].PSObject.Properties.Name | Where-Object { $_ -notin $timeColumns })
   $Output = $Result | Select-Object -Property $colOrder
   if ($HidePrivateData) { $Output = $Output | Select-Object -ExcludeProperty IPAddress }
   return $Output
  }
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-SentinelDeviceInfo {
 <#
 .SYNOPSIS
  Retrieves Sentinel user sign-in logs associated with a device.

 .DESCRIPTION
  Calls Get-SentinelUserInfo with a device GUID and forwards the supplied filters and
  output options. It searches interactive and non-interactive user sign-in logs.
  Unique-device and IP summaries are computed server-side and take precedence over
  normal output options; the device summary takes precedence if both are requested.

 .PARAMETER DeviceId
  Device GUID to search for in device details or authentication details. Alias: Device.
 .PARAMETER ConditionalAccessShowOnlySuccess
  Include only sign-ins with a successful Conditional Access status.
 .PARAMETER ConditionalAccessShowOnlyFailure
  Include only sign-ins with a failed Conditional Access status.
 .PARAMETER ShowOnlySuccess
  Include only sign-ins with a SUCCESS result signature.
 .PARAMETER ShowOnlyFailures
  Include only sign-ins with a FAILURE result signature.
 .PARAMETER ShowOnlyInteractive
  Include only interactive sign-ins from SigninLogs.
 .PARAMETER ConditionalAccessIgnoreNotApplied
  Exclude sign-ins whose Conditional Access status is notApplied.
 .PARAMETER SimplifiedQuery
  Request a reduced set of columns and omit ID fields from the output.
 .PARAMETER IncludeMFARequirement
  Include successful named authentication methods, including Password, as MFAMethodUsed
  in a simplified query. Token reuse, satisfaction-only and skipped steps are excluded.
  Steps with empty result details are included; this does not prove a fresh user prompt.
  Non-empty authenticationMethodDetail is appended in brackets.
  Distinct method/detail combinations are separated by semicolons; no matching steps produces an empty value.
  AuthenticationRequirement is already included in simplified output; the switch name is retained for compatibility.
 .PARAMETER ShowRawResult
  Skip JSON expansion and return the queried columns with local time.
 .PARAMETER ShowUniqueDevices
  Return devices and connection counts, with compliance from the latest matching sign-in.
 .PARAMETER ShowUniqueIPs
  Return IP addresses and connection counts.
 .PARAMETER Colorize
  Add ANSI colors to result and Conditional Access status values. This affects filtering on those values.
 .PARAMETER Readable
  Enable both SimplifiedQuery and Colorize.
 .PARAMETER HidePrivateData
  Remove IPAddress from normal results. Unique summaries return before this option is applied.
 .PARAMETER ShowOnlyMFA
  Include only sign-ins containing a successful named authentication step, including Password,
  excluding token reuse, satisfaction-only and skipped steps. Empty result details are allowed.
  Other authentication steps remain in the output. This does not prove a fresh MFA prompt.
 .PARAMETER Token
  Token used for application name lookup; otherwise the configured authentication method is used.
 .PARAMETER ResultTypeExclusion
  Result type codes to exclude, for example 50126 and 53003.
 .PARAMETER ResultTypeInclusion
  Result type codes to include, for example 90094.
 .PARAMETER AzureMonitorToken
  Azure Monitor token. Defaults to $global:AzureMonitorToken.
 .PARAMETER Duration
  KQL lookback duration, such as '12h' or '30d'. Defaults to '1d'; overridden by StartDuration.
 .PARAMETER StartDuration
  Start date and time of the query window; overrides Duration.
 .PARAMETER EndDuration
  End date and time of the query window. Defaults to the current time.
 .PARAMETER WorkspaceID
  Log Analytics workspace ID. Defaults to $global:SentinelWorkspaceID.
 .PARAMETER AppFilter
  Filter by application ID or display name, matching the sign-in application or resource.
 .PARAMETER ExcludeWindowsSignIn
  Exclude sign-ins whose AppDisplayName is Windows Sign In, before results are returned.

 .EXAMPLE
  Get-SentinelDeviceInfo -DeviceId '00000000-0000-0000-0000-000000000001' -Duration '7d' -SimplifiedQuery

  Retrieves a reduced view of sign-ins associated with the device.
 .EXAMPLE
  Get-SentinelDeviceInfo -DeviceId '00000000-0000-0000-0000-000000000001' -ShowUniqueIPs

  Summarizes IP addresses in matching sign-ins.
 .OUTPUTS
  Sign-in records or aggregated device or IP address records.
 #>
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $true)][Alias('Device')][guid]$DeviceId,
  [switch]$ConditionalAccessShowOnlySuccess,
  [switch]$ConditionalAccessShowOnlyFailure,
  [switch]$ShowOnlySuccess,
  [switch]$ShowOnlyFailures,
  [switch]$ShowOnlyInteractive,
  [switch]$ConditionalAccessIgnoreNotApplied,
  [switch]$SimplifiedQuery,
  [switch]$IncludeMFARequirement,
  [switch]$ShowRawResult,
  [switch]$ShowUniqueDevices,
  [switch]$ShowUniqueIPs,
  [switch]$Colorize,
  [switch]$Readable,
  [switch]$HidePrivateData,
  [switch]$ShowOnlyMFA,
  $Token,
  $ResultTypeExclusion,
  $ResultTypeInclusion,
  $AzureMonitorToken,
  $Duration,
  $StartDuration,
  $EndDuration,
  $WorkspaceID,
  $AppFilter,
  [switch]$ExcludeWindowsSignIn
 )

 Get-SentinelUserInfo @PSBoundParameters
}
Function Get-SentinelAppInfo {
 <#
 .SYNOPSIS
  Retrieves sign-in logs for an application from Microsoft Sentinel (Log Analytics).

 .DESCRIPTION
  Queries the SigninLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs and
  AADManagedIdentitySignInLogs tables in the Sentinel workspace and returns the sign-ins where the
  application is either the AppId or the ResourceIdentity.

  The application can be provided as a GUID (faster) or as a display name. For a display name, the
  function looks up the App Registration first and falls back to the Enterprise Application (Service Principal).

  The Azure Monitor token is taken from -AzureMonitorToken, or from $global:AzureMonitorToken if not provided.
  The workspace is taken from -WorkspaceID, or from $global:SentinelWorkspaceID if not provided.

  Normal sign-in results are sorted by TimeGenerated, with a local timezone conversion.
  The -ShowUniqueUsers, -ShowUniqueDevices and -ShowUniqueIPs switches compute their aggregation
  server-side and return early. If combined, users take precedence over devices and IPs.
  -ShowLastSecretUsage takes precedence over these summaries and normal output options.

 .PARAMETER App
  The application to search for. Either the application GUID (AppId) or the display name of an
  App Registration or Enterprise Application. This parameter is mandatory.

 .PARAMETER AzureMonitorToken
  Bearer token for the Azure Monitor / Log Analytics API. If not provided, $global:AzureMonitorToken is used.

 .PARAMETER Token
  Microsoft Graph token used to resolve the application name and, with -ShowSecretDetails or
  -ShowLastSecretUsage, to read the app credentials.
  If not provided, the authentication method is determined automatically.

 .PARAMETER SimplifiedQuery
  Returns a reduced set of columns (for example TimeGenerated, AppDisplayName, UserPrincipalName, IPAddress,
  ResultSignature, ResultType, ConditionalAccessStatus, DeviceDisplayName). Useful when retrieving large volumes of data.

 .PARAMETER Colorize
  Wraps ResultSignature and ConditionalAccessStatus values in ANSI colors. Conditional Access notApplied is green.
  This is for display only and breaks filtering on those columns.

 .PARAMETER Readable
  Enables both SimplifiedQuery and Colorize.

 .PARAMETER ShowOnlySuccess
  Keeps only sign-ins with ResultSignature equal to SUCCESS.

 .PARAMETER ShowOnlyFailure
  Keeps only sign-ins with ResultSignature equal to FAILURE.

 .PARAMETER ConditionalAccessShowOnlySuccess
  Keeps only sign-ins where ConditionalAccessStatus is success.

 .PARAMETER ConditionalAccessIgnoreNotApplied
  Excludes sign-ins where ConditionalAccessStatus is notApplied.

 .PARAMETER ShowOnlyInteractive
  Keeps only interactive sign-ins (the SigninLogs table) and excludes non-interactive and workload identity sign-ins.

 .PARAMETER ShowSecretDetails
  Adds SecretID and SecretDescription columns using credential key IDs and the application's secret metadata.
  Raw and unique-summary results return before these columns are added.

 .PARAMETER ShowLastSecretUsage
  Summarizes sign-ins by credential key ID for the requested signing-in application, with a count and
  latest local timestamp within the selected time window. Credentials can include certificates as well
  as client secrets. Records without a credential key ID are grouped together with an empty SecretID;
  this does not necessarily mean no credential was used. Missing credential descriptions are empty.
  Existing sign-in filters apply, including failed sign-ins unless filtered out; only recorded usage is returned.

 .PARAMETER ShowRawResult
  Skips JSON expansion and returns queried columns with local time columns added. SimplifiedQuery still limits
  the columns, and Colorize still affects status values.

 .PARAMETER ShowUniqueUsers
  Returns the distinct UserDisplayName, UserPrincipalName and UserObjectId values with their usage count.

 .PARAMETER ShowUniqueDevices
  Returns the distinct devices with their connection count, operating system, browser, trust type and the
  compliance state at the latest sign-in.

 .PARAMETER ShowUniqueIPs
  Returns the distinct IP addresses with their connection count.

 .PARAMETER Duration
  How far back to search, in the KQL ago() format, for example '12h', '1d' or '30d'. The default value is '1d'.
  Ignored when -StartDuration is provided.

 .PARAMETER StartDuration
  Start of the search window as a date/time string, for example "2025-12-19 14:46:33". Overrides -Duration.

 .PARAMETER EndDuration
  End of the search window as a date/time string, for example "2025-12-20 14:46:33". If not provided, the current time is used.

 .PARAMETER WorkspaceID
  The Log Analytics workspace ID. If not provided, $global:SentinelWorkspaceID is used.

 .EXAMPLE
  Get-SentinelAppInfo -App 'My Application'

  Returns all sign-ins for the application over the last day.

 .EXAMPLE
  $Result = Get-SentinelAppInfo -App $AppName -Duration '1d' -SimplifiedQuery -StartDuration "2025-12-19 14:46:33" -EndDuration "2025-12-20 14:46:33"

  Returns the simplified sign-ins between two fixed dates.

 .EXAMPLE
  $Result = Get-SentinelAppInfo -App $AppName -Duration '30d' -ShowUniqueUsers

  Returns the distinct users of the application over the last 30 days, computed server-side in Sentinel.

 .EXAMPLE
  $Result = Get-SentinelAppInfo -App $AppName -Duration '30d' -ShowUniqueDevices

  Returns the distinct devices that signed in to the application over the last 30 days.

 .EXAMPLE
  $Result = Get-SentinelAppInfo -App $AppName -Duration '30d' -ShowUniqueIPs

  Returns the distinct IP addresses that signed in to the application over the last 30 days.

 .EXAMPLE
  Get-SentinelAppInfo -App $AppName -Duration '30d' -ShowLastSecretUsage

  Returns the latest sign-in and usage count per credential key ID over the last 30 days.

 .INPUTS
  None. This function does not accept pipeline input.

 .OUTPUTS
  System.Management.Automation.PSObject
  Sign-in records, or aggregated records when one of the -ShowUnique* switches is used.
 #>
 Param (
  [Parameter(Mandatory = $true)]$App,
  $AzureMonitorToken,
  $Token,
  [switch]$SimplifiedQuery,
  [switch]$Colorize, # Wraps values in ANSI colors (display only, breaks filtering on those columns)
  [switch]$Readable, # Same as -SimplifiedQuery -Colorize
  [switch]$ShowOnlySuccess,
  [switch]$ShowOnlyFailure,
  [switch]$ConditionalAccessShowOnlySuccess,
  [switch]$ConditionalAccessIgnoreNotApplied,
  [switch]$ShowOnlyInteractive,
  [switch]$ShowSecretDetails,
  [switch]$ShowRawResult,
  [switch]$ShowUniqueUsers,
  [switch]$ShowUniqueDevices,
  [switch]$ShowUniqueIPs,
  $Duration = '1d',
  $StartDuration,
  $EndDuration,
  $WorkspaceID,
  [switch]$ShowLastSecretUsage
 )
  # Example : $Result = get-sentinelappInfo -App $AppName -Duration '1d' -SimplifiedQuery -StartDuration "2025-12-19 14:46:33" -EndDuration "2025-12-20 14:46:33"
  # Example : $Result = get-sentinelappInfo -App $AppName -Duration '30d' -ShowUniqueUsers # Returns distinct UserDisplayName+UserPrincipalName, computed server-side (Sentinel) instead of client-side
  # Example : $Result = get-sentinelappInfo -App $AppName -Duration '30d' -ShowUniqueDevices # Returns distinct devices, connection counts and compliance at the latest sign-in
  # Example : $Result = get-sentinelappInfo -App $AppName -Duration '30d' -ShowUniqueIPs # Returns distinct IPs and connection counts
  try {

  if ($Readable) { $SimplifiedQuery = [switch]$true; $Colorize = [switch]$true }

  Write-Verbose "Getting WorkspaceID"
  if (! $WorkspaceID) { $WorkspaceID = $global:SentinelWorkspaceID }
  if (! $WorkspaceID) {Throw "Workspace ID Not Found (Either set variable or pass the parameter)"} else {write-verbose "Found Workspace ID : $WorkspaceID"}

  if ( ! (Assert-IsGUID $App) ) {
   Write-Verbose "App GUID not provided, searching for App via name (slower)"
   Write-Verbose "Getting App Token"
   $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
   Write-Verbose "Search for App"
   $AppID = (Get-AzureAppRegistration -DisplayName $App -ValuesToShow appid -Token $authDetails.Token -ErrorAction SilentlyContinue).appID
   if (! $AppID) {
    Write-Verbose "App Registration not found, searching for Enterprise App"
    $AppID = (Get-AzureServicePrincipal -DisplayName $App -ValuesToShow appid -Token $authDetails.Token -ErrorAction Stop).appID
    }
   if (! $AppID) {Throw "App $App Not Found"} else {Write-Verbose "Found App GUID : $AppID"}
  } else {
   Write-Verbose "App GUID provided using faster search"
   $AppID = $App
  }

  if ($ShowSecretDetails -or $ShowLastSecretUsage) {
   if (! $authDetails) {
    Write-Verbose "Getting App Token"
    $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token
   }
   if ($ShowLastSecretUsage) {
    $SecretsInfo = Get-AzureAppRegistrationSecrets -Application $AppID -Token $authDetails.Token -ErrorAction Stop
   } else {
    $SecretsInfo = Get-AzureAppRegistrationSecrets -Application $AppID -Token $authDetails.Token
   }
   $SecretsInfoHash = $SecretsInfo.Secrets | Where-Object KeyId | Group-Object -Property KeyId -AsHashTable
  }

  # Get and check Azure Monitor Token
  Write-Verbose "Getting AzureMonitor Token information"
  if ($PSBoundParameters.ContainsKey('AzureMonitorToken')) {
   Write-Verbose "Auth Method: Found AzureMonitorToken provided via parameter."
  } elseif ($global:AzureMonitorToken) { # Priority 2: Check if a global token variable exists.
   Write-Verbose "Auth Method: Found token in `$global:AzureMonitorToken."
   $AzureMonitorToken = $global:AzureMonitorToken
  } else {
   Throw 'Azure Monitor Token is not found as a variable nor as a Parameter'
  }

  if (! (Assert-IsTokenLifetimeValid -Token $AzureMonitorToken -ErrorAction Stop) ) { Return }

  # Pepare TimeFrame :
  if (! $EndDuration) {
   $EndDuration = "now()"
  } else {
   $EndDuration = "datetime(" + $(get-date $EndDuration).ToString("yyyy-MM-dd HH:mm:ss") + ")"
   Write-Verbose "Using EndDuration $EndDuration"
  }
  if (! $StartDuration) {
   $StartDuration = "ago($Duration)"
  } else {
   $StartDuration = "datetime(" + $(get-date $StartDuration).ToString("yyyy-MM-dd HH:mm:ss") + ")"
   Write-Verbose "Using StartDuration $StartDuration"
  }

  $TimeFrame = "$StartDuration .. $EndDuration"

  Write-Verbose "Using TimeFrame $TimeFrame"

  # Add Unified Values
  $QueryStart = 'union SigninLogs, AADNonInteractiveUserSignInLogs,AADServicePrincipalSignInLogs,AADManagedIdentitySignInLogs
 | where TimeGenerated between ('+$TimeFrame+')
 | where AppId =~ "'+$AppID+'" or ResourceIdentity =~ "'+$AppID+'"
 '
# | where "'+$AppID+'" in~ (AppId, ResourceIdentity)

  # Add specific query to filter results
  if ($ConditionalAccessShowOnlySuccess) { $QueryStart += '| where ConditionalAccessStatus == "success"' }
  if ($ConditionalAccessIgnoreNotApplied) { $QueryStart += '| where ConditionalAccessStatus != "notApplied"' }
  if ($ShowOnlySuccess) { $QueryStart += '| where ResultSignature =~ "SUCCESS"' }
  if ($ShowOnlyFailure) { $QueryStart += '| where ResultSignature =~ "FAILURE"' }
  if ($ShowOnlyInteractive) { $QueryStart += '| where Type == "SigninLogs"' }

  if ($ShowLastSecretUsage) {
   $Query = $QueryStart + '| where AppId =~ "'+$AppID+'"
 | extend SecretID = tostring(column_ifexists("ServicePrincipalCredentialKeyId", "")), SignInAppDisplayName = coalesce(column_ifexists("AppDisplayName", ""), column_ifexists("ServicePrincipalName", ""))
 | summarize UsageCount = count(), arg_max(TimeGenerated, SignInAppDisplayName) by SecretID
 | project AppDisplayName = SignInAppDisplayName, SecretID, TimeGenerated, UsageCount
 | sort by TimeGenerated desc'
   Write-Verbose "Final Query : $Query"
   $ResultRaw = Get-AzureLogAnalyticsRequest -WorkspaceID $WorkspaceID -Query $Query -Token $AzureMonitorToken -ErrorAction Stop
   if (! $ResultRaw) { return }
   $localTz = if ($env:WEBSITE_TIME_ZONE) { [System.TimeZoneInfo]::FindSystemTimeZoneById($env:WEBSITE_TIME_ZONE) } else { [System.TimeZoneInfo]::Local }
   return ($ResultRaw | ForEach-Object {
    $description = if ($_.SecretID -and $SecretsInfoHash -and $SecretsInfoHash.ContainsKey($_.SecretID)) { $SecretsInfoHash[$_.SecretID].displayName } else { $null }
    [pscustomobject]@{
     AppDisplayName = $_.AppDisplayName
     AppId = $AppID
     SecretDescription = $description
     SecretID = $_.SecretID
     LastUsedDatetime = [System.TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($_.TimeGenerated, [System.DateTimeKind]::Utc), $localTz)
     UsageCount = $_.UsageCount
    }
   })
  }

  # Get distinct Users directly from Sentinel (avoids pulling/parsing every log line just to dedupe locally)
  if ($ShowUniqueUsers) {
   $Query = $QueryStart + '| where isnotempty(UserPrincipalName) | summarize UsageCount = count() by UserDisplayName, UserPrincipalName, UserId | sort by UserPrincipalName asc'
    Write-Verbose "Final Query : $Query"
   $ResultRaw = Get-AzureLogAnalyticsRequest -WorkspaceID $WorkspaceID -Query $Query -Token $AzureMonitorToken -ErrorAction Stop
   if (! $ResultRaw) { return }
   return ($ResultRaw | Select-Object UserDisplayName, UserPrincipalName, @{Name = 'UserObjectId'; Expression = { $_.UserId } }, UsageCount)
  }

  if ($ShowUniqueDevices) {
   $Query = $QueryStart + '| extend UnifiedDeviceDetailSTRING = coalesce(DeviceDetail_dynamic, parse_json(DeviceDetail_string))
 | extend DeviceId = tostring(UnifiedDeviceDetailSTRING.deviceId), DeviceDisplayName = tostring(UnifiedDeviceDetailSTRING.displayName), DeviceOS = tostring(UnifiedDeviceDetailSTRING.operatingSystem), DeviceBrowser = tostring(UnifiedDeviceDetailSTRING.browser), DeviceTrustType = tostring(UnifiedDeviceDetailSTRING.trustType), DeviceIsCompliant = tobool(UnifiedDeviceDetailSTRING.isCompliant)
 | where isnotempty(DeviceId) or isnotempty(DeviceDisplayName)
 | summarize ConnectionCount = count(), arg_max(TimeGenerated, DeviceIsCompliant) by DeviceId, DeviceDisplayName, DeviceOS, DeviceBrowser, DeviceTrustType
 | project-away TimeGenerated
 | sort by ConnectionCount desc'
   Write-Verbose "Final Query : $Query"
   $ResultRaw = Get-AzureLogAnalyticsRequest -WorkspaceID $WorkspaceID -Query $Query -Token $AzureMonitorToken -ErrorAction Stop
   if (! $ResultRaw) { return }
   return ($ResultRaw | Select-Object @{Name = 'SearchedApp'; Expression = { $App } }, *)
  }

  if ($ShowUniqueIPs) {
   $Query = $QueryStart + '| where isnotempty(IPAddress) | summarize ConnectionCount = count() by IPAddress | sort by ConnectionCount desc'
   Write-Verbose "Final Query : $Query"
   $ResultRaw = Get-AzureLogAnalyticsRequest -WorkspaceID $WorkspaceID -Query $Query -Token $AzureMonitorToken -ErrorAction Stop
   if (! $ResultRaw) { return }
   return ($ResultRaw | Select-Object @{Name = 'SearchedApp'; Expression = { $App } }, *)
  }

  # Add Unified Values
  $QueryStart += '| extend UnifiedMFADetailSTRING = coalesce(MfaDetail_dynamic, parse_json(MfaDetail_string))
 | extend UnifiedDeviceDetailSTRING = coalesce(DeviceDetail_dynamic, parse_json(DeviceDetail_string))
 | extend UnifiedStatusSTRING = coalesce(Status_dynamic, parse_json(Status_string))
 | extend UnifiedLocationDetailSTRING = coalesce(LocationDetails_dynamic, parse_json(LocationDetails_string))
 | extend UnifiedTokenProtectionStatusDetailsSTRING = coalesce(TokenProtectionStatusDetails_dynamic, parse_json(TokenProtectionStatusDetails_string))
 | extend UnifiedAgentSTRING = coalesce(Agent_dynamic, parse_json(Agent_string))'

 # Specifically add the Conditional Access Part where we exclude the reportOnlyNotApplied,notApplied,notEnabled values as they are not at all needed/used
 $QueryStart += '
 | extend UnifiedCAP_TEMP = coalesce(ConditionalAccessPolicies_dynamic, parse_json(ConditionalAccessPolicies_string))
 | mv-apply CAP = UnifiedCAP_TEMP on ( where CAP.result !in ("reportOnlyNotApplied", "notApplied", "notEnabled") | summarize CAP_List = make_list(CAP) )
 | extend UnifiedConditionalAccessPoliciesSTRING = tostring(CAP_List)
 | project-away UnifiedCAP_TEMP, CAP_List
 '

 $QueryStart += '
 | extend CAP = coalesce(ConditionalAccessPolicies_dynamic, parse_json(ConditionalAccessPolicies_string))
 | mv-apply p = CAP on (
  where tostring(p.result) in ("success", "failure")
  | summarize
   Conditional_Access_Success = make_set_if(tostring(p.displayName), tostring(p.result) == "success"),
   Conditional_Access_Failure = make_set_if(tostring(p.displayName), tostring(p.result) == "failure")
 )
 | extend
  Conditional_Access_Success = strcat_array(Conditional_Access_Success, ";"),
  Conditional_Access_Failure = strcat_array(Conditional_Access_Failure, ";")
 | project-away CAP
'

  # Get Simplified Answer, important when looking for much data to avoid getting blocked by API
  if ($SimplifiedQuery) {
    $QueryStart += '| project TimeGenerated,AppDisplayName = coalesce(AppDisplayName, ServicePrincipalName),AppId,ResourceDisplayName,ResourceIdentity,UserDisplayName,UserId,UserPrincipalName,
   IPAddress,AuthenticationRequirement,Category,ResultSignature,ResultType,ConditionalAccessStatus, ClientAppUsed, AuthenticationProtocol,
   ResultDescription,DeviceDisplayName = UnifiedDeviceDetailSTRING.displayName,
   DeviceOS = UnifiedDeviceDetailSTRING.operatingSystem,DeviceBrowser = UnifiedDeviceDetailSTRING.browser,DeviceTrust = UnifiedDeviceDetailSTRING.trustType,
   Conditional_Access_Success, Conditional_Access_Failure,ServicePrincipalCredentialKeyId'
  }
  # Query will always end with this
  $QueryEnd = '| sort by TimeGenerated'

  # Merge Start & End
  $Query = $QueryStart + $QueryEnd

  Write-Verbose "Final Query : $Query"

  # Launch Query
  $ResultRaw = Get-AzureLogAnalyticsRequest -WorkspaceID $WorkspaceID -Query $Query -Token $AzureMonitorToken -ErrorAction Stop | Sort-Object -Property TimeGenerated

  # Stop here if no results where found
  if (! $ResultRaw) { return }

  # Convert TimeGenerated from UTC to the local user timezone (WEBSITE_TIME_ZONE for FunctionApps)
  $localTz = if ($env:WEBSITE_TIME_ZONE) { [System.TimeZoneInfo]::FindSystemTimeZoneById($env:WEBSITE_TIME_ZONE) } else { [System.TimeZoneInfo]::Local }
  $green = $PSStyle.Foreground.Green; $red = $PSStyle.Foreground.Red; $reset = $PSStyle.Reset
  $ResultRaw = $ResultRaw | ForEach-Object {
   $_ | Add-Member -MemberType NoteProperty -Name 'Local_TimeGenerated' -Value ([System.TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($_.TimeGenerated, [System.DateTimeKind]::Utc), $localTz))
   $_ | Add-Member -MemberType NoteProperty -Name 'Local_Timezone' -Value $localTz.Id
   if ($Colorize) {
    $_.ResultSignature = $(if ($_.ResultSignature -eq 'SUCCESS') { $green } else { $red }) + $_.ResultSignature + $reset
    $_.ConditionalAccessStatus = $(if ($_.ConditionalAccessStatus -in 'success', 'notApplied') { $green } else { $red }) + $_.ConditionalAccessStatus + $reset
   }
   $_
  }

  if ($ShowRawResult) {
   $timeColumns = @('TimeGenerated', 'Local_TimeGenerated', 'Local_Timezone')
   $colOrder = $timeColumns + ($ResultRaw[0].PSObject.Properties.Name | Where-Object { $_ -notin $timeColumns })
   return ($ResultRaw | Select-Object -Property $colOrder)
  }

  if ($ShowSecretDetails) {
   $ResultRaw = $ResultRaw | ForEach-Object {
    if ($_.ServicePrincipalCredentialKeyId) {
     $_ | Add-Member -MemberType NoteProperty -Name 'SecretID' -Value ($_.ServicePrincipalCredentialKeyId)
     $_ | Add-Member -MemberType NoteProperty -Name 'SecretDescription' -Value ($SecretsInfoHash[$_.ServicePrincipalCredentialKeyId].displayName)
    } else {
     $_ | Add-Member -MemberType NoteProperty -Name 'SecretID' -Value ""
     $_ | Add-Member -MemberType NoteProperty -Name 'SecretDescription' -Value ""
    }
    $_
   }
  }

  if ($SimplifiedQuery) {
   $ResultRaw = $ResultRaw | Select-Object -ExcludeProperty *id,ResourceIdentity
  }

  if ($SimplifiedQuery) {
   $Result = $ResultRaw
  } else {
   $Result = $ResultRaw | ForEach-Object {
    # Use Add-Member to create the new properties on the read-only object
    # UNIFIED
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedMFADetail' -Value ($_.UnifiedMFADetailSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedDeviceDetail' -Value ($_.UnifiedDeviceDetailSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedStatus' -Value ($_.UnifiedStatusSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedLocationDetail' -Value ($_.UnifiedLocationDetailSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedConditionalAccessPolicies' -Value ($_.UnifiedConditionalAccessPoliciesSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue | Select-Object -ExcludeProperty id)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedTokenProtectionStatusDetails' -Value ($_.UnifiedTokenProtectionStatusDetailsSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedAgent' -Value ($_.UnifiedAgentSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    # CONVERSION ONLY
    $_ | Add-Member -MemberType NoteProperty -Name 'Authentication_Details' -Value ($_.AuthenticationDetails | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'Authentication_Processing_Details' -Value ($_.AuthenticationProcessingDetails | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'Authentication_Requirement_Policies' -Value ($_.AuthenticationRequirementPolicies | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'Network_Details' -Value ($_.NetworkLocationDetails | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'Session_Lifetime_Policies' -Value ($_.SessionLifetimePolicies | ConvertFrom-Json -ErrorAction SilentlyContinue)
    # Output the modified object down the pipeline
    $_
   } | Select-Object -Property * -ExcludeProperty *STRING,*_dynamic,*_string, # UNIFIED
    AuthenticationDetails,AuthenticationProcessingDetails,AuthenticationRequirementPolicies,
    NetworkLocationDetails,SessionLifetimePolicies # CONVERTED
  }
    $timeColumns = @('TimeGenerated', 'Local_TimeGenerated', 'Local_Timezone')
    $colOrder = $timeColumns + ($Result[0].PSObject.Properties.Name | Where-Object { $_ -notin $timeColumns })
    $colOrder = $colOrder | Where-Object { $_ -notin @('TimeGenerated','Local_Timezone') }
    return ($Result | Select-Object -Property $colOrder)
 } catch {
  if ($Query) {Write-Verbose $Query}
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-SentinelIPInfo {
 <#
 .SYNOPSIS
  Retrieves Sentinel user sign-in logs for an IP address.

 .DESCRIPTION
  Queries interactive and non-interactive user sign-in logs in the Log Analytics
  workspace for an exact IP address match. The Azure Monitor token and workspace
  default to $global:AzureMonitorToken and $global:SentinelWorkspaceID.

 .PARAMETER IPAddress
  IPv4 or IPv6 address to search for.
 .PARAMETER AzureMonitorToken
  Azure Monitor token. Defaults to $global:AzureMonitorToken.
 .PARAMETER ConditionalAccessShowOnlySuccess
  Include only sign-ins with a successful Conditional Access status.
 .PARAMETER ShowOnlySuccess
  Include only sign-ins with a SUCCESS result signature.
 .PARAMETER ShowOnlyInteractive
  Include only interactive sign-ins from SigninLogs.
 .PARAMETER ConditionalAccessIgnoreNotApplied
  Exclude sign-ins whose Conditional Access status is notApplied.
 .PARAMETER SimplifiedQuery
  Request a reduced set of columns and omit ID fields from the output.
 .PARAMETER ShowRawResult
  Skip JSON expansion and return the queried columns. SimplifiedQuery still limits the columns.
 .PARAMETER Duration
  KQL lookback duration, such as '12h' or '30d'. Defaults to '1d'.
 .PARAMETER WorkspaceID
  Log Analytics workspace ID. Defaults to $global:SentinelWorkspaceID.

 .EXAMPLE
  Get-SentinelIPInfo -IPAddress '192.0.2.1' -Duration '7d' -SimplifiedQuery

  Retrieves a reduced view of sign-ins from the IP address over the last seven days.
 .OUTPUTS
  Sign-in records.
 #>
 Param (
  [Parameter(Mandatory = $true)][ipaddress]$IPAddress,
  $AzureMonitorToken,
  [switch]$ConditionalAccessShowOnlySuccess,
  [switch]$ShowOnlySuccess,
  [switch]$ShowOnlyInteractive,
  [switch]$ConditionalAccessIgnoreNotApplied,
  [switch]$SimplifiedQuery,
  [switch]$ShowRawResult,
  $Duration = '1d',
  $WorkspaceID
 )

 try {

  Write-Verbose "Getting WorkspaceID"
  if (! $WorkspaceID) { $WorkspaceID = $global:SentinelWorkspaceID }
  if (! $WorkspaceID) {Throw "Workspace ID Not Found (Either set variable or pass the parameter)"} else {write-verbose "Found Workspace ID : $WorkspaceID"}

  # Get and check Azure Monitor Token
  Write-Verbose "Getting AzureMonitor Token information"
  if ($PSBoundParameters.ContainsKey('AzureMonitorToken')) {
   Write-Verbose "Auth Method: Found AzureMonitorToken provided via parameter."
  } elseif ($global:AzureMonitorToken) { # Priority 2: Check if a global token variable exists.
   Write-Verbose "Auth Method: Found token in `$global:AzureMonitorToken."
   $AzureMonitorToken = $global:AzureMonitorToken
  } else {
   Throw 'Azure Monitor Token is not found as a variable nor as a Parameter'
  }

  if (! (Assert-IsTokenLifetimeValid -Token $AzureMonitorToken -ErrorAction Stop) ) { Return }

  # Start of Query
  $QueryStart = 'union SigninLogs, AADNonInteractiveUserSignInLogs
 | where TimeGenerated between (ago('+$Duration+') .. now() )
 | where IPAddress == "'+$IPAddress+'"
 '

  # Add specific query to filter results
  if ($ConditionalAccessShowOnlySuccess) { $QueryStart += '| where ConditionalAccessStatus == "success"' }
  if ($ConditionalAccessIgnoreNotApplied) { $QueryStart += '| where ConditionalAccessStatus != "notApplied"' }
  if ($ShowOnlySuccess) { $QueryStart += '| where ResultSignature == "SUCCESS"' }
  if ($ShowOnlyInteractive) { $QueryStart += '| where Type == "SigninLogs"' }

  # Add Unified Values
  $QueryStart += '| extend UnifiedMFADetailSTRING = coalesce(MfaDetail_dynamic, parse_json(MfaDetail_string))
 | extend UnifiedDeviceDetailSTRING = coalesce(DeviceDetail_dynamic, parse_json(DeviceDetail_string))
 | extend UnifiedStatusSTRING = coalesce(Status_dynamic, parse_json(Status_string))
 | extend UnifiedLocationDetailSTRING = coalesce(LocationDetails_dynamic, parse_json(LocationDetails_string))
 | extend UnifiedTokenProtectionStatusDetailsSTRING = coalesce(TokenProtectionStatusDetails_dynamic, parse_json(TokenProtectionStatusDetails_string))
 | extend UnifiedAgentSTRING = coalesce(Agent_dynamic, parse_json(Agent_string))'

 # Specifically add the Conditional Access Part where we exclude the reportOnlyNotApplied,notApplied,notEnabled values as they are not at all needed/used
 $QueryStart += '
 | extend UnifiedCAP_TEMP = coalesce(ConditionalAccessPolicies_dynamic, parse_json(ConditionalAccessPolicies_string))
 | mv-apply CAP = UnifiedCAP_TEMP on ( where CAP.result !in ("reportOnlyNotApplied", "notApplied", "notEnabled") | summarize CAP_List = make_list(CAP) )
 | extend UnifiedConditionalAccessPoliciesSTRING = tostring(CAP_List)
 | project-away UnifiedCAP_TEMP, CAP_List
 '
  if ($SimplifiedQuery) {
   $QueryStart += '| project TimeGenerated,AppDisplayName,AppId,ResourceDisplayName,ResourceServicePrincipalId,UserDisplayName,UserId,UserPrincipalName,
   IPAddress,AuthenticationRequirement,Category,ResultSignature,ConditionalAccessStatus,
   ResultDescription,DeviceDisplayName = UnifiedDeviceDetailSTRING.displayName'
  }

  # Query will always end with this
  $QueryEnd = '| sort by TimeGenerated'

  # Merge Start & End
  $Query = $QueryStart + $QueryEnd

  Write-Verbose "Final Query : $Query"

  # Launch Query
  $ResultRaw = Get-AzureLogAnalyticsRequest -WorkspaceID $WorkspaceID -Query $Query -Token $AzureMonitorToken

  if ($ResultRaw) {
   if ($SimplifiedQuery) { $ResultRaw = $ResultRaw | Select-Object -ExcludeProperty *id } # Removes ID from result
  } else {
   # Stop here if no results where found
   return
  }

  if ($SimplifiedQuery -or $ShowRawResult) {
   return $ResultRaw
  } else {
   $Result = $ResultRaw | ForEach-Object {
    # Use Add-Member to create the new properties on the read-only object
    # UNIFIED
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedMFADetail' -Value ($_.UnifiedMFADetailSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedDeviceDetail' -Value ($_.UnifiedDeviceDetailSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedStatus' -Value ($_.UnifiedStatusSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedLocationDetail' -Value ($_.UnifiedLocationDetailSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedConditionalAccessPolicies' -Value ($_.UnifiedConditionalAccessPoliciesSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue | Where-Object Result -notin 'reportOnlyNotApplied','notApplied','notEnabled' | Select-Object -ExcludeProperty id)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedTokenProtectionStatusDetails' -Value ($_.UnifiedTokenProtectionStatusDetailsSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue | Where-Object Result -notin 'reportOnlyNotApplied','notApplied','notEnabled' | Select-Object -ExcludeProperty id)
    $_ | Add-Member -MemberType NoteProperty -Name 'UnifiedAgent' -Value ($_.UnifiedAgentSTRING | ConvertFrom-Json -ErrorAction SilentlyContinue | Where-Object Result -notin 'reportOnlyNotApplied','notApplied','notEnabled' | Select-Object -ExcludeProperty id)
    # CONVERSION ONLY
    $_ | Add-Member -MemberType NoteProperty -Name 'Authentication_Details' -Value ($_.AuthenticationDetails | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'Authentication_Processing_Details' -Value ($_.AuthenticationProcessingDetails | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'Authentication_Requirement_Policies' -Value ($_.AuthenticationRequirementPolicies | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'Network_Details' -Value ($_.NetworkLocationDetails | ConvertFrom-Json -ErrorAction SilentlyContinue)
    $_ | Add-Member -MemberType NoteProperty -Name 'Session_Lifetime_Policies' -Value ($_.SessionLifetimePolicies | ConvertFrom-Json -ErrorAction SilentlyContinue)
    # Output the modified object down the pipeline
    $_
   } | Select-Object -Property * -ExcludeProperty *STRING,*_dynamic,*_string, # UNIFIED
   AuthenticationDetails,AuthenticationProcessingDetails,AuthenticationRequirementPolicies,NetworkLocationDetails,SessionLifetimePolicies # CONVERTED

   return $Result
  }
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-SentinelAuditInfo {
 <#
 .SYNOPSIS
  Retrieves and analyzes Microsoft Entra audit logs from Sentinel.

 .DESCRIPTION
  Queries AuditLogs and uses IdentityInfo to resolve user initiator names. Results include
  target information, local time and a comparison of old and new values. Filters are
  applied in the query, while real-change filtering is applied to the returned records.

 .PARAMETER Initiator
  Text to match against the initiator name or the audit record's InitiatedBy field.
 .PARAMETER Category
  Text contained in the audit category.
 .PARAMETER OperationName
  Text contained in the audit operation name.
 .PARAMETER TargetName
  Text contained in the audit record's target resources.
 .PARAMETER CorrelationId
  Exact correlation ID to match.
 .PARAMETER AzureMonitorToken
  Azure Monitor token. Defaults to $global:AzureMonitorToken.
 .PARAMETER Duration
  KQL lookback duration, such as '12h' or '30d'. Defaults to '1d'; overridden by StartDuration.
 .PARAMETER StartDuration
  Start date and time of the query window; overrides Duration.
 .PARAMETER EndDuration
  End date and time of the query window. Defaults to the current time.
 .PARAMETER WorkspaceID
  Log Analytics workspace ID. Defaults to $global:SentinelWorkspaceID.
 .PARAMETER ExcludeDefaultApps
  Exclude the function's predefined noisy initiators, operations and services.
 .PARAMETER DefaultFilter
  Project a reduced set of audit columns in the query.
 .PARAMETER OnlyRealChanges
  Return only records with detected old-to-new value changes.
 .PARAMETER IgnoreProperties
  Property names ignored when comparing JSON objects. Defaults to LastAuthenticatedTimestamp,
  OathTokenTimeDrift and TimeInterval.
 .PARAMETER Readable
  Select a reduced set of audit and change-detail columns for display.

 .EXAMPLE
  Get-SentinelAuditInfo -OperationName 'Update user' -Duration '7d' -Readable

  Retrieves matching audit events from the past seven days.
 .EXAMPLE
  Get-SentinelAuditInfo -StartDuration '2025-12-19 00:00:00' -EndDuration '2025-12-20 00:00:00' -OnlyRealChanges

  Returns detected changes in the specified time window.
 .OUTPUTS
  Audit records with initiator, target and change details.
 #>
 [CmdletBinding()]
 Param (
  $Initiator,
  $Category,
  $OperationName,
  $TargetName,
  $CorrelationId,
  $AzureMonitorToken,
  $Duration = '1d',
  $StartDuration,
  $EndDuration,
  $WorkspaceID,
  [Switch]$ExcludeDefaultApps,
  [Switch]$DefaultFilter,
  [Switch]$OnlyRealChanges,
  [string[]]$IgnoreProperties = @('LastAuthenticatedTimestamp','OathTokenTimeDrift','TimeInterval'),
  [Switch]$Readable
 )

 # Example to loop for multiple days : $all = 0..10 | ForEach-Object {  $end = (Get-Date).Date.AddDays(-$_ + 1) ;  write-host "loop $($_)" ;  Get-SentinelAuditInfo -StartDuration $end.AddDays(-1) -EndDuration $end -Initiator "Azure MFA StrongAuthenticationService" -Readable }

 # 1. Setup & Auth
 if (! $WorkspaceID) { $WorkspaceID = $global:SentinelWorkspaceID }
 if (! $WorkspaceID) {Throw "Workspace ID Not Found"}

 if ($PSBoundParameters.ContainsKey('AzureMonitorToken')) {
  # Provided via param
 } elseif ($global:AzureMonitorToken) {
  $AzureMonitorToken = $global:AzureMonitorToken
 } else {
  Throw 'Azure Monitor Token is not found'
 }
 if (! (Assert-IsTokenLifetimeValid -Token $AzureMonitorToken -ErrorAction Stop) ) { Return }

 # Prepare TimeFrame
 if (! $EndDuration) {
  $EndDuration = "now()"
 } else {
  $EndDuration = "datetime(" + $(get-date $EndDuration).ToString("yyyy-MM-dd HH:mm:ss") + ")"
  Write-Verbose "Using EndDuration $EndDuration"
 }
 if (! $StartDuration) {
  $StartDuration = "ago($Duration)"
 } else {
  $StartDuration = "datetime(" + $(get-date $StartDuration).ToString("yyyy-MM-dd HH:mm:ss") + ")"
  Write-Verbose "Using StartDuration $StartDuration"
 }
 $TimeFrame = "$StartDuration .. $EndDuration"

 # 2. Build Safe Pre-Filters (Applied before Join)
 $PreFilters = ""
 if ($OperationName) { $PreFilters += "| where OperationName contains '$OperationName' `n" }
 if ($Category) { $PreFilters += "| where Category contains '$Category' `n" }
 if ($TargetName) { $PreFilters += "| where TargetResources contains '$TargetName' `n" }
 if ($CorrelationId) { $PreFilters += "| where CorrelationId == '$CorrelationId' `n" }

 if ($ExcludeDefaultApps) {
  $PreFilters += @"
  | where InitiatedBy !in (
  'Intune MonoDeviceService',
  'Intune Compliance Client',
  'Intune Application Protection',
  'Intune Grouping and Targeting',
  'Device Registration Service'
  )
  | where OperationName !in (
  'GroupsODataV4_Get',
  'Group_GetDynamicGroupProperties',
  'Validate user authentication',
  'Settings_GetSettingsAsync',
  'Remove access package resource assignment',
  'Update StsRefreshTokenValidFrom Timestamp'
  )
  | where LoggedByService !in (
  'Account Provisioning',
  'B2C',
  'PIM'
  )
"@
 }

 # 3. Construct KQL Query
 $Query = @"
  let UserDetails = IdentityInfo
  | where isnotempty(AccountObjectId)
  $(if ($Initiator) { "| where AccountDisplayName contains '$Initiator'" })
  | summarize arg_max(TimeGenerated, AccountDisplayName) by AccountObjectId
  | project InitiatorId = AccountObjectId, UserDisplayName = AccountDisplayName;
  let MatchedInitiatorIds = toscalar(UserDetails | summarize make_set(InitiatorId));

  AuditLogs
  | where TimeGenerated between ($TimeFrame)
  $PreFilters
  $(if ($Initiator) { "| where tostring(InitiatedBy) contains '$Initiator' or tostring(InitiatedBy) has_any (coalesce(MatchedInitiatorIds, dynamic(['__none__'])))" })

  // MEMORY OPTIMIZATION: Project ONLY what we need immediately to prevent 'Low Memory' errors
  | project TimeGenerated, OperationName, Category, LoggedByService, InitiatedBy, TargetResources, CorrelationId, AdditionalDetails

  // Parse Initiator ID
  | extend InitiatedByParams = parse_json(InitiatedBy)
  | extend AdditionalDetailsParams = parse_json(AdditionalDetails)
  | extend AdditionalDetailsParams = iff(isnull(AdditionalDetailsParams) or array_length(AdditionalDetailsParams) == 0, dynamic([{"key":"","value":""}]), AdditionalDetailsParams)
  | mv-apply detail = AdditionalDetailsParams on (
    summarize
      ActivityAppId = take_anyif(tostring(detail.value), tostring(detail.key) == "AppId"),
      ActivityAppOwnerOrganizationId = take_anyif(tostring(detail.value), tostring(detail.key) == "AppOwnerOrganizationId"),
      ActivityIPAddress = take_anyif(tostring(detail.value), tostring(detail.key) in ("IP Address", "IPAddress", "Source IP Address"))
  )
  | extend
    InitiatorType = iff(isnotempty(tostring(InitiatedByParams.user.id)), "User", iff(isnotempty(tostring(InitiatedByParams.app.displayName)), "Application", "Unknown")),
    InitiatorId = iff(isnotempty(tostring(InitiatedByParams.user.id)), tostring(InitiatedByParams.user.id), coalesce(tostring(InitiatedByParams.app.appId), tostring(InitiatedByParams.app.servicePrincipalId))),
    InitiatorNameFallback = iff(isnotempty(tostring(InitiatedByParams.user.userPrincipalName)), tostring(InitiatedByParams.user.userPrincipalName), tostring(InitiatedByParams.app.displayName)),
    SourceIPAddress = coalesce(tostring(InitiatedByParams.user.ipAddress), ActivityIPAddress)

  // Resolve directory users only. Application actors must remain the application actor,
  // even when their audit record does not contain an appId or servicePrincipalId.
  // PERFORMANCE: when filtering on Initiator, reduce rows BEFORE the join (app/UPN match or user whose display name matches)
  $(if ($Initiator) { "| where InitiatorNameFallback contains '$Initiator' or tostring(InitiatedBy) contains '$Initiator' or InitiatorId in (MatchedInitiatorIds)" })
  | join hint.strategy=broadcast kind=leftouter (UserDetails) on InitiatorId
  | project-away InitiatorId1
  | extend InitiatorName = iff(InitiatorType == "User", coalesce(UserDisplayName, InitiatorNameFallback), InitiatorNameFallback)
  | project-away InitiatorNameFallback, ActivityIPAddress

  // FILTER BY INITIATOR (Done after join to ensure names are resolved)
  $(if ($Initiator) { "| where InitiatorName contains '$Initiator' or tostring(InitiatedBy) contains '$Initiator'" })
  $(if ($ExcludeDefaultApps) {
    "| where InitiatorName !has 'Microsoft Substrate Management'
     | where InitiatorName !has 'Microsoft Approval Management'
     | where InitiatorName !has 'Modern Workplace Customer APIs'
     | where InitiatorName !has 'Azure AD Identity Governance - User Management'"
  })

  // Expand Targets
  | extend TargetResources = parse_json(TargetResources)
  | mv-expand TargetResources
  | extend
    ModifiedObjectDisplayName = tostring(TargetResources.displayName),
    ModifiedObjectType = tostring(TargetResources.type),
    ModifiedObjectID = tostring(TargetResources.id),
    ModifiedObjectUPN = tostring(TargetResources.userPrincipalName)

  // Extract Properties (Safe Logic to preserve rows with no changes)
  | extend mProps = TargetResources.modifiedProperties
  | extend mProps = iff(isnull(mProps) or array_length(mProps) == 0, dynamic([null]), mProps)

  // Get Old/New Values. Keep the first changed property so changes such as
  // AccountEnabled are visible even when they are not ID or display-name changes.
  | mv-apply mProps on (
    summarize
      Change_Details = take_anyif(mProps, isnotempty(tostring(mProps.displayName)) and tostring(mProps.displayName) !has "Included Updated Properties" and tostring(mProps.displayName) != "TargetId.UserType"),
      Change_All_Details = make_list(mProps)
  )

  | extend
    Change_Property = tostring(Change_Details.displayName),
    OldValue = tostring(Change_Details.oldValue),
    NewValue = tostring(Change_Details.newValue),
    ModifiedProperties = tostring(Change_All_Details)

  $(if ($DefaultFilter) { "| project TimeGenerated, OperationName, LoggedByService, InitiatorType, InitiatorName, ModifiedObjectType, ModifiedObjectDisplayName, ModifiedObjectUPN, ModifiedObjectID, ActivityAppId, ActivityAppOwnerOrganizationId, SourceIPAddress, Change_Property, OldValue, NewValue, ModifiedProperties" })
  | sort by TimeGenerated asc
"@

 # 4. Execute
 Write-Verbose "Final Query : $Query"
 $Result = Get-AzureLogAnalyticsRequest -WorkspaceID $WorkspaceID -Query $Query -Token $AzureMonitorToken
 if ($Result) {
  $localTz = if ($env:WEBSITE_TIME_ZONE) { [System.TimeZoneInfo]::FindSystemTimeZoneById($env:WEBSITE_TIME_ZONE) } else { [System.TimeZoneInfo]::Local }
  $Result = @($Result | ForEach-Object {
   if ($_.TimeGenerated) {
    $_ | Add-Member -MemberType NoteProperty -Name 'Local_TimeGenerated' -Value ([System.TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($_.TimeGenerated, [System.DateTimeKind]::Utc), $localTz)) -Force
    $_ | Add-Member -MemberType NoteProperty -Name 'Local_Timezone' -Value $localTz.Id -Force
   }
   $_ | Add-Member -MemberType NoteProperty -Name 'OldValueJson' -Value $(if ($_.OldValue -match '^\s*[\[{]') { $_.OldValue | ConvertFrom-Json -ErrorAction SilentlyContinue }) -Force
   $_ | Add-Member -MemberType NoteProperty -Name 'NewValueJson' -Value $(if ($_.NewValue -match '^\s*[\[{]') { $_.NewValue | ConvertFrom-Json -ErrorAction SilentlyContinue }) -Force
   # Real changes only : compare old/new per item (keyed by Id/DeviceId) while ignoring noisy properties
   $Changes = @()
   if ($_.OldValueJson -or $_.NewValueJson) {
    $GetKey = { param($Item, $Index) if ($Item -is [string] -or $Item -is [ValueType]) { "$Item" } elseif ($Item.Id) { "$($Item.Id)" } elseif ($Item.DeviceId) { "$($Item.DeviceId)" } else { "#$Index" } }
    $OldItems = @{}; $NewItems = @{}
    $i = 0; foreach ($Item in @($_.OldValueJson)) { $OldItems[(& $GetKey $Item $i)] = $Item; $i++ }
    $i = 0; foreach ($Item in @($_.NewValueJson)) { $NewItems[(& $GetKey $Item $i)] = $Item; $i++ }
    foreach ($Key in ($OldItems.Keys + $NewItems.Keys | Select-Object -Unique)) {
     $Old = $OldItems[$Key]; $New = $NewItems[$Key]
     if ($null -eq $Old) { $Changes += [PSCustomObject]@{ Key = $Key; DeviceName = $New.DeviceName; Change = 'Added'; Property = $_.Change_Property; OldValue = $null; NewValue = $(if ($New -is [string] -or $New -is [ValueType]) { $New }) }; continue }
     if ($null -eq $New) { $Changes += [PSCustomObject]@{ Key = $Key; DeviceName = $Old.DeviceName; Change = 'Removed'; Property = $_.Change_Property;      OldValue = $(if ($Old -is [string] -or $Old -is [ValueType]) { $Old }); NewValue = $null }; continue }
          if ($Old -is [string] -or $Old -is [ValueType]) { continue }
     foreach ($Prop in ($Old.PSObject.Properties.Name + $New.PSObject.Properties.Name | Select-Object -Unique)) {
      if ($Prop -in $IgnoreProperties) { continue }
      if ("$($Old.$Prop)" -ne "$($New.$Prop)") { $Changes += [PSCustomObject]@{ Key = $Key; DeviceName = $New.DeviceName; Change = 'Updated'; Property = $Prop; OldValue = $Old.$Prop; NewValue = $New.$Prop } }
     }
    }
   } elseif ($_.OldValue -ne $_.NewValue) {
    $Changes += [PSCustomObject]@{ Key = $null; DeviceName = $null; Change = 'Updated'; Property = $_.Change_Property; OldValue = $_.OldValue; NewValue = $_.NewValue }
   }
   $_ | Add-Member -MemberType NoteProperty -Name 'UpdatedValue' -Value $Changes -Force
   $_ | Add-Member -MemberType NoteProperty -Name 'UpdatedValueText' -Value (($Changes | ForEach-Object {
     $Target = (@($_.DeviceName, $_.Key) | Where-Object { $_ } | Select-Object -First 1)
     $Label = (@($_.Property, $(if ($Target) { "[$Target]" })) | Where-Object { $_ }) -join ' '
     "$($_.Change) $Label$(if ($_.Change -eq 'Updated') { " : $($_.OldValue) -> $($_.NewValue)" } elseif ($_.NewValue) { " : $($_.NewValue)" } elseif ($_.OldValue) { " : $($_.OldValue)" })"
    }) -join ' | ') -Force
   $_ | Add-Member -MemberType NoteProperty -Name 'HasRealChange' -Value ([bool]$Changes.Count) -Force
   $_
  })
  if ($OnlyRealChanges) { $Result = @($Result | Where-Object HasRealChange) }
 }
 if ($Readable ) {
  # $Result | Select-Object -ExcludeProperty InitiatedBy,TargetResources,AdditionalDetails,InitiatedByParams,AdditionalDetailsParams,mProps,Change_Details,Change_All_Details,ModifiedProperties
  $Result | Select-Object Local_TimeGenerated,OperationName,Category,LoggedByService,InitiatorType,SourceIPAddress,InitiatorName,ModifiedObjectUPN,ModifiedObjectDisplayName,ModifiedObjectID,ModifiedObjectType,Change_Property,HasRealChange,UpdatedValue,UpdatedValueText,OldValue,NewValue,OldValueJson,NewValueJson
 } else {
  $Result
 }
}
Function Get-SentinelGraphActivityInfo {
 <#
 .SYNOPSIS
  Retrieves Microsoft Graph activity logs from Sentinel.

 .DESCRIPTION
  Queries MicrosoftGraphActivityLogs with optional request and identity filters.
  By default a built-in list of application IDs is excluded. A custom exclusion list
  replaces that list; IncludeDefaultExcludedAppIds disables application ID exclusions.
  UriPrefixToExtract instead returns a summary grouped by the next URI path segment.

 .PARAMETER AppId
  Text contained in the application ID.
 .PARAMETER User
  User object ID or user principal name. A non-GUID value is resolved to a user ID. Alias: UserId.
 .PARAMETER RequestUri
  Text contained in the request URI.
 .PARAMETER IPAddress
  Text contained in the request IP address.
 .PARAMETER UserAgent
  Text contained in the user agent.
 .PARAMETER ResponseStatusCode
  Exact HTTP response status code.
 .PARAMETER AzureMonitorToken
  Azure Monitor token. Defaults to $global:AzureMonitorToken.
 .PARAMETER Duration
  KQL lookback duration, such as '12h' or '30d'. Defaults to '1d'.
 .PARAMETER WorkspaceID
  Log Analytics workspace ID. Defaults to $global:SentinelWorkspaceID.
 .PARAMETER ExcludedAppIds
  Application IDs to exclude instead of the built-in list, unless IncludeDefaultExcludedAppIds is set.
 .PARAMETER IncludeDefaultExcludedAppIds
  Disable the application ID exclusion filter, including a supplied ExcludedAppIds list.
 .PARAMETER DefaultFilter
  Project a reduced set of request columns.
 .PARAMETER UriPrefixToExtract
  Restrict requests to this URI prefix and summarize by the next path segment, including
  request counts, first and last seen times, and up to 20 sample URIs per segment.

 .EXAMPLE
  Get-SentinelGraphActivityInfo -User 'user@example.com' -Duration '7d' -DefaultFilter

  Retrieves a reduced view of the user's Graph requests.
 .EXAMPLE
  Get-SentinelGraphActivityInfo -UriPrefixToExtract 'https://graph.microsoft.com/v1.0/users/' -Duration '30d'

  Summarizes requests by the user path segment following the prefix.
 .OUTPUTS
  Graph activity records or URI-segment summaries.
 #>
 [CmdletBinding()]
 Param (
  $AppId,
  [Alias('UserId')]$User,
  $RequestUri,
  $IPAddress,
  $UserAgent,
  $ResponseStatusCode,
  $AzureMonitorToken,
  $Duration = '1d',
  $WorkspaceID,
  [string[]]$ExcludedAppIds,
  [switch]$IncludeDefaultExcludedAppIds,
  [switch]$DefaultFilter,
  # URL prefix whose next path segment is extracted from RequestUri, e.g. 'https://graph.microsoft.com/v1.0/users/'
  [string]$UriPrefixToExtract
 )

 # Example to get users for an app : Get-SentinelGraphActivityInfo -UriPrefixToExtract 'https://graph.microsoft.com/v1.0/users/' -Duration 30d

 # 1. Setup & Auth
 if (! $WorkspaceID) { $WorkspaceID = $global:SentinelWorkspaceID }
 if (! $WorkspaceID) { Throw "Workspace ID Not Found" }

 if ($PSBoundParameters.ContainsKey('AzureMonitorToken')) {
  # Provided via param
 } elseif ($global:AzureMonitorToken) {
  $AzureMonitorToken = $global:AzureMonitorToken
 } else {
  Throw 'Azure Monitor Token is not found'
 }
 if (! (Assert-IsTokenLifetimeValid -Token $AzureMonitorToken -ErrorAction Stop)) { Return }

 # Default AppId exclusion list (populate with Microsoft first-party AppIds).
 # Example value: '00000003-0000-0000-c000-000000000000'
 $DefaultExcludedAppIds = @(
  '4354e225-50c9-4423-9ece-2d5afd904870', #Augmentation Loop
  'd3590ed6-52b3-4102-aeff-aad2292ab01c', #Microsoft Office
  'a150d169-7d37-47dd-9b20-156207b7b02f', #MIP Exchange Solutions
  '8adc51cc-7477-49a4-be4e-263946b4d561', #MIP Exchange Solutions - ODB
  '192644fe-6aac-4786-8d93-775a056aa1de', #MIP Exchange Solutions - SPO
  '2c220739-d44d-4bf7-ba5f-95cf9fb7f10c', #MIP Exchange Solutions - Teams
  '644c1b11-f63f-45fa-826b-a9d2801db711', #CompliancePolicy
  '00000003-0000-0ff1-ce00-000000000000', #Office 365 SharePoint Online
  'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe', #Microsoft Teams Services
  '1fec8e78-bce4-4aaf-ab1b-5451cc387264', #Microsoft Teams
  '2793995e-0a7d-40d7-bd35-6968ba142197', #My Apps
  '257601fd-462f-4a21-b623-7f719f0f90f4', #Centralized Deployment
  '00000014-0000-0000-c000-000000000000', #Microsoft.Azure.SyncFabric
  '7ab7862c-4c57-491e-8a45-d52a7e023983', #App Service
  'a68e1e61-ad4f-45b6-897d-0a1ea8786345', #Office365 Shell WCSS-Server Default
  '60ca1954-583c-4d1f-86de-39d835f3e452', #Microsoft Defender for Identity
  '29d9ed98-a469-4536-ade2-f981bc1d605e', #Microsoft Authentication Broker
  '394866fc-eedb-4f01-8536-3ff84b16be2a', #Microsoft People Cards Service
  'cab96880-db5b-4e15-90a7-f3f1d62ffe39', #Microsoft Defender Platform
  '00000007-0000-0000-c000-000000000000', #Dataverse
  '00000009-0000-0000-c000-000000000000', #Power BI Service
  '05a65629-4c1b-48c1-a78b-804c4abdd4af', #Microsoft Cloud App Security
  'c98e5057-edde-4666-b301-186a01b4dc58'  #MicrosoftEndpointDLP
 )
 if (-not $ExcludedAppIds) {
  $ExcludedAppIds = $DefaultExcludedAppIds
 }

 # 2. Build pre-filters
 $QueryLines = @(
  'MicrosoftGraphActivityLogs'
  "| where TimeGenerated between (ago($Duration) .. now())"
 )

 if ($AppId) { $QueryLines += "| where AppId contains '$AppId'" }
 if ($User) {
  if (Assert-IsGUID $User) {
   $UserId = $User
  } else {
   Write-Verbose "Using UPN, getting user ID"
   $UserId = (Get-AzureADUserInfo -User $User -ErrorAction Stop).id
   if (! $UserId) { Throw "User $User was not found" }
  }
  $QueryLines += "| where UserId contains '$UserId'"
 }
 if ($RequestUri) { $QueryLines += "| where RequestUri contains '$RequestUri'" }
 if ($IPAddress) { $QueryLines += "| where IPAddress contains '$IPAddress'" }
 if ($UserAgent) { $QueryLines += "| where UserAgent contains '$UserAgent'" }
 if ($ResponseStatusCode) { $QueryLines += "| where ResponseStatusCode == $ResponseStatusCode" }

 if (-not $IncludeDefaultExcludedAppIds) {
  $NormalizedExcludedAppIds = $ExcludedAppIds |
   Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
   ForEach-Object { $_.Trim() }
  if ($null -eq $NormalizedExcludedAppIds) {
   $NormalizedExcludedAppIds = @()
  }
  if ($NormalizedExcludedAppIds.Count -gt 0) {
   $ExcludedAppIdsKql = ($NormalizedExcludedAppIds | ForEach-Object { "'$_'" }) -join ', '
   $QueryLines += "| where AppId !in~ ($ExcludedAppIdsKql)"
  }
 }

 if ($DefaultFilter) {
  $QueryLines += '| project TimeGenerated, AppId, UserId, IPAddress, RequestMethod, RequestUri, ResponseStatusCode, UserAgent, DurationMs, OperationId, RequestId'
 }

 if ($UriPrefixToExtract) {
  $EscapedPrefix = $UriPrefixToExtract.Replace("'", "''")
  $QueryLines += "| where RequestUri startswith '$EscapedPrefix'"
  $QueryLines += "| extend ExtractedValue = tostring(split(split(substring(RequestUri, $($UriPrefixToExtract.Length)), '/')[0], '?')[0])"
  $QueryLines += '| summarize Requests = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), SampleUris = make_set(RequestUri, 20) by ExtractedValue'
  $QueryLines += '| sort by LastSeen desc'
 } else {
  $QueryLines += '| sort by TimeGenerated asc'
 }
 $Query = $QueryLines -join "`n"

 Write-Verbose "Final Query : $Query"
 # 3. Execute
 Get-AzureLogAnalyticsRequest -WorkspaceID $WorkspaceID -Query $Query -Token $AzureMonitorToken
}
Function Get-SentinelAppLastLogin {
 <#
 .SYNOPSIS
  Summarizes the latest successful application sign-in for each user or service principal.

 .DESCRIPTION
  Retrieves successful application sign-ins from Sentinel and groups them by user principal
  name, or by service principal name when no user principal name is present. It adds a
  user classification from the supplied directory data and sorts by connection count.
  The Azure Monitor token is obtained from $global:AzureMonitorToken by Get-SentinelAppInfo.

 .PARAMETER App
  Application ID or display name to search for.
 .PARAMETER AllUserInfo
  User records containing UserPrincipalName and the property specified by ParameterToCheck.
 .PARAMETER ParameterToCheck
  Name of the property in AllUserInfo to use as the returned UserType. Unmatched users are Unknown.
 .PARAMETER Token
  Token for application lookup; otherwise the configured authentication method is used.
 .PARAMETER Duration
  KQL lookback duration, such as '7d' or '30d'. Defaults to '30d'.
 .PARAMETER WorkspaceID
  Log Analytics workspace ID. Defaults to $global:SentinelWorkspaceID.

 .EXAMPLE
  Get-SentinelAppLastLogin -App 'My Application' -AllUserInfo $Users -ParameterToCheck 'UserType' -Duration '30d'

  Summarizes successful sign-ins and classifies users using the UserType property in $Users.
 .OUTPUTS
  Objects containing UserDisplayName, UserPrincipalName, ConnectionCount, LastLogin and UserType.
 #>
 [CmdletBinding()]
 param (
  [Parameter(Mandatory = $true)]$App,
  [Parameter(Mandatory = $true)]$AllUserInfo,
  [Parameter(Mandatory = $true)]$ParameterToCheck,
  $Token,
  $Duration = '30d',
  $WorkspaceID
 )

  try {

  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token

  Write-Verbose "Getting WorkspaceID"
  if (! $WorkspaceID) { $WorkspaceID = $global:SentinelWorkspaceID }
  if (! $WorkspaceID) {Throw "Workspace ID Not Found (Either set variable or pass the parameter)"} else {write-verbose "Found Workspace ID : $WorkspaceID"}

  # Create User Map Table to easily get user type based on UPN from the Azure AD Export
  $AllUserInfoHash = $AllUserInfo | Group-Object -Property UserPrincipalName -AsHashTable

 # Get Application Logins
 $AppLogs = get-sentinelAppInfo -App $App -Duration $Duration -ShowOnlySuccess -SimplifiedQuery -Token $authDetails.Token -WorkspaceID $WorkspaceID

 # Merge info
 $userConnectionSummary = $AppLogs | Group-Object {
  if ([string]::IsNullOrWhiteSpace($_.UserPrincipalName)) { $_.ServicePrincipalName } else { $_.UserPrincipalName }
 } | ForEach-Object {
  # Sort the group by TimeGenerated to ensure we get the most recent login
  $sortedLogs = $_.Group | Sort-Object TimeGenerated -Descending
  $latestLog = $sortedLogs[0]
  $identifier = $_.Name

  # Check if this group is a Service Principal (empty UPN)
  if ([string]::IsNullOrWhiteSpace($latestLog.UserPrincipalName)) {
   $displayName = $latestLog.AppDisplayName
   $userType = 'ServicePrincipal'
  } else {
   $displayName = $latestLog.UserDisplayName
   $userType = $AllUserInfoHash[$identifier].$ParameterToCheck # Get the user type from the Azure AD export based on UPN

   # Catch users who exist in logs but weren't found in the Azure AD export
   if ([string]::IsNullOrWhiteSpace($userType)) {
    $userType = 'Unknown'
   }
  }

  [PSCustomObject]@{
   UserDisplayName   = $displayName
   UserPrincipalName = $identifier
   ConnectionCount   = $_.Count
   LastLogin         = $latestLog.TimeGenerated
   UserType          = $userType
  }
 } | Sort-Object ConnectionCount -Descending

 $userConnectionSummary

 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureSignInLogs {
 Param (
  [Parameter(Mandatory = $true)]$User,
  [switch]$ConditionalAccessShowOnlySuccess,
  [switch]$ShowOnlySuccess,
  [switch]$ShowOnlyFailures,
  [switch]$ShowOnlyInteractive,
  [switch]$ShowOnlyNonInteractive,
  [ValidateSet("All","Interactive","NonInteractive")][string]$SignInType = "All",
  [switch]$ConditionalAccessIgnoreNotApplied,
  [switch]$SimplifiedQuery,
  [switch]$HideGuid,
  $Token,
  $ResultTypeExclusion, # Exclude specific result types (e.g. "50140" ("Keep me signed in"), "50126" ("Incorrect Password"), "53003" ("Blocked by CA Policy"), "50076" ("Standard MFA"))
  $ResultTypeInclusion, # Include only specific result types (e.g. "90094" for "Admin consent is required")
  $Duration = '1d',
  $StartDuration,
  $EndDuration,
  $AppFilter,
  $AppDisplayNameFilter,
  $IPAddressFilter,
  [ValidateSet("DisplayName","Mail","UserPrincipalName")][string]$UserType = "UserPrincipalName",
  [int]$Top = 999
 )
 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  if ($ShowOnlyInteractive -and $ShowOnlyNonInteractive) {
   Throw "ShowOnlyInteractive and ShowOnlyNonInteractive cannot be used together."
  }

  if ($ShowOnlyInteractive) { $SignInType = "Interactive" }
  if ($ShowOnlyNonInteractive) { $SignInType = "NonInteractive" }

  if ( ! (Assert-IsGUID $User) ) {
   Write-Verbose "User GUID not provided, searching for user via UserType $UserType (slower)"
   Write-Verbose "Search for user"
   $UserID = (Get-AzureADUserStartingWith -SearchValue $User -Type $UserType -Exact -Token $authDetails.Token -ErrorAction Stop).ID
   if (! $UserID) { Throw "User $User Not Found" } else { Write-Verbose "Found User GUID : $UserID" }
  } else {
   Write-Verbose "User GUID provided using faster search"
   $UserID = $User
  }

  if ($AppFilter) {
   if ( ! (Assert-IsGUID $AppFilter) ) {
    Write-Verbose "App GUID not provided, searching for App via name (slower)"
    Write-Verbose "Search for App"
    $AppID = (Get-AzureAppRegistration -DisplayName $AppFilter -ValuesToShow appid -Token $authDetails.Token -ErrorAction SilentlyContinue).appID
    if (! $AppID) {
     Write-Verbose "App Registration not found, searching for Enterprise App"
     $AppID = (Get-AzureServicePrincipal -DisplayName $AppFilter -ValuesToShow appid -Token $authDetails.Token -ErrorAction Stop).appID
    }
    if (! $AppID) { Throw "App $AppFilter Not Found" } else { Write-Verbose "Found App GUID : $AppID" }
   } else {
    Write-Verbose "App GUID provided using faster search"
    $AppID = $AppFilter
   }
  }

  $dateFormat = "yyyy-MM-ddTHH:mm:ssZ"
  if (! $EndDuration) {
   $EndDate = (Get-Date).ToUniversalTime()
  } else {
   $EndDate = (Get-Date $EndDuration).ToUniversalTime()
   Write-Verbose "Using EndDuration $($EndDate.ToString($dateFormat))"
  }

  if (! $StartDuration) {
   $DurationValue = if ($Duration) { $Duration } else { "1d" }
   if ($DurationValue -match '^(?<n>\d+)d$') {
    $StartDate = $EndDate.AddDays(-[int]$Matches['n'])
   } elseif ($DurationValue -match '^(?<n>\d+)h$') {
    $StartDate = $EndDate.AddHours(-[int]$Matches['n'])
   } elseif ($DurationValue -match '^(?<n>\d+)m$') {
    $StartDate = $EndDate.AddMinutes(-[int]$Matches['n'])
   } else {
    Throw "Invalid Duration format '$DurationValue'. Use formats like '1d', '12h', or '30m'."
   }
  } else {
   $StartDate = (Get-Date $StartDuration).ToUniversalTime()
   Write-Verbose "Using StartDuration $($StartDate.ToString($dateFormat))"
  }

  if ($StartDate -gt $EndDate) {
   Throw "StartDuration must be earlier than EndDuration."
  }

  $filterParts = @()
  $filterParts += "userId eq '$UserID'"
  $filterParts += "createdDateTime ge $($StartDate.ToString($dateFormat))"
  $filterParts += "createdDateTime le $($EndDate.ToString($dateFormat))"

  if ($SignInType -eq "Interactive") {
   $filterParts += "signInEventTypes/any(t:t eq 'interactiveUser')"
  } elseif ($SignInType -eq "NonInteractive") {
   $filterParts += "signInEventTypes/any(t:t eq 'nonInteractiveUser')"
  } else {
   $filterParts += "signInEventTypes/any(t:t eq 'interactiveUser' or t eq 'nonInteractiveUser')"
  }

  if ($AppID) { $filterParts += "appId eq '$AppID'" }
  if ($AppDisplayNameFilter) { $filterParts += "appDisplayName eq '$AppDisplayNameFilter'" }
  if ($IPAddressFilter) { $filterParts += "ipAddress eq '$IPAddressFilter'" }
  if ($ConditionalAccessShowOnlySuccess) { $filterParts += "conditionalAccessStatus eq 'success'" }
  if ($ConditionalAccessIgnoreNotApplied) { $filterParts += "conditionalAccessStatus ne 'notApplied'" }
  if ($ShowOnlySuccess) { $filterParts += "status/errorCode eq 0" }
  if ($ShowOnlyFailures) { $filterParts += "status/errorCode ne 0" }

  if ($ResultTypeInclusion) {
   $includeFilters = @($ResultTypeInclusion | ForEach-Object { "status/errorCode eq $_" })
   if ($includeFilters) { $filterParts += "(" + ($includeFilters -join " or ") + ")" }
  }

  if ($ResultTypeExclusion) {
   $excludeFilters = @($ResultTypeExclusion | ForEach-Object { "status/errorCode ne $_" })
   if ($excludeFilters) { $filterParts += "(" + ($excludeFilters -join " and ") + ")" }
  }

  $FilterString = $filterParts -join " and "
  $EncodedFilter = [System.Uri]::EscapeDataString($FilterString)

  $TopValue = if ($Top -gt 0) { $Top } else { 999 }
  $GraphRequest = "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=$EncodedFilter&`$top=$TopValue"
  if ($SimplifiedQuery) {
   $SelectProperties = @(
    'createdDateTime',
    'userDisplayName',
    'userPrincipalName',
    'userId',
    'appDisplayName',
    'appId',
    'resourceDisplayName',
    'resourceId',
    'ipAddress',
    'clientAppUsed',
    'isInteractive',
    'authenticationRequirement',
    'conditionalAccessStatus',
    'appliedConditionalAccessPolicies',
    'status'
   ) -join ','
   $GraphRequest += "&`$select=$SelectProperties"
  }

  Write-Verbose "Final Graph Request: $GraphRequest"
  $ResultRaw = Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphRequest -ErrorAction Stop

  if (! $ResultRaw) {
   Write-Verbose "No sign-in logs found."
   return
  }

  $localTz = if ($env:WEBSITE_TIME_ZONE) { [System.TimeZoneInfo]::FindSystemTimeZoneById($env:WEBSITE_TIME_ZONE) } else { [System.TimeZoneInfo]::Local }
  $ResultRaw = @($ResultRaw | ForEach-Object {
    $CurrentCAP = @($_.appliedConditionalAccessPolicies)
    $CASuccess = @(
     $CurrentCAP |
     Where-Object { $_.result -eq "success" } |
     ForEach-Object { if ($_.displayName) { $_.displayName } elseif ($_.policyDisplayName) { $_.policyDisplayName } } |
     Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
     Sort-Object -Unique
    ) -join ";"
    $CAFailure = @(
     $CurrentCAP |
     Where-Object { $_.result -eq "failure" } |
     ForEach-Object { if ($_.displayName) { $_.displayName } elseif ($_.policyDisplayName) { $_.policyDisplayName } } |
     Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
     Sort-Object -Unique
    ) -join ";"

   $_ | Add-Member -MemberType NoteProperty -Name 'Local_TimeGenerated' -Value ([System.TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($_.createdDateTime, [System.DateTimeKind]::Utc), $localTz)) -Force
   $_ | Add-Member -MemberType NoteProperty -Name 'Local_Timezone' -Value $localTz.Id -Force
    $_ | Add-Member -MemberType NoteProperty -Name 'Conditional_Access_Success' -Value $CASuccess -Force
    $_ | Add-Member -MemberType NoteProperty -Name 'Conditional_Access_Failure' -Value $CAFailure -Force
   $_
  })

  if ($SimplifiedQuery) {
   $Result = $ResultRaw | Select-Object `
   Local_TimeGenerated,userDisplayName,userPrincipalName,userId,appDisplayName,appId,
   resourceDisplayName,resourceId,ipAddress,clientAppUsed,isInteractive,authenticationRequirement,
   @{name='ResultType';expression={ $_.status.errorCode }},
   @{name='ResultDescription';expression={ $_.status.failureReason }},
  Conditional_Access_Success,Conditional_Access_Failure,
   conditionalAccessStatus
   if ($HideGuid) {
    $Result = $Result | Select-Object -ExcludeProperty userId,appId,resourceId
   }
   return ($Result | Sort-Object Local_TimeGenerated)
  }

  return ($ResultRaw | Sort-Object Local_TimeGenerated)
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function Get-AzureServicePrincipalSignInLogs {
 [CmdletBinding()]
 Param (
  [Parameter(Mandatory = $true)]
  [Alias("AppFilter","ServicePrincipalFilter","Application")]
  $ServicePrincipal,
  [switch]$ConditionalAccessShowOnlySuccess,
  [switch]$ShowOnlySuccess,
  [switch]$ShowOnlyFailures,
  [switch]$ConditionalAccessIgnoreNotApplied,
  [switch]$SimplifiedQuery,
  [switch]$HideGuid,
  $Token,
  $ResultTypeExclusion,
  $ResultTypeInclusion,
  $Duration = '1d',
  $StartDuration,
  $EndDuration,
  $AppDisplayNameFilter,
  $IPAddressFilter,
  [int]$Top = 1000
 )

 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly

  if ( ! (Assert-IsGUID $ServicePrincipal) ) {
   Write-Verbose "Service principal GUID not provided, resolving via Get-AzureServicePrincipal -Application"
   $ServicePrincipalInfo = Get-AzureServicePrincipal -Application $ServicePrincipal -PriorityObjectID -Token $authDetails.Token -ErrorAction Stop
  } else {
   Write-Verbose "Service principal GUID provided, resolving via Get-AzureServicePrincipal -Application"
   $ServicePrincipalInfo = Get-AzureServicePrincipal -Application $ServicePrincipal -PriorityObjectID -Token $authDetails.Token -ErrorAction Stop
  }

  if (! $ServicePrincipalInfo) { Throw "Service Principal $ServicePrincipal Not Found" }

  $ServicePrincipalAppID = $ServicePrincipalInfo.appID
  $ServicePrincipalObjectID = $ServicePrincipalInfo.ID

  if (! $ServicePrincipalAppID) {
   Throw "Service Principal $ServicePrincipal did not resolve to an AppID"
  }

  $dateFormat = "yyyy-MM-ddTHH:mm:ssZ"
  if (! $EndDuration) {
   $EndDate = (Get-Date).ToUniversalTime()
  } else {
   $EndDate = (Get-Date $EndDuration).ToUniversalTime()
   Write-Verbose "Using EndDuration $($EndDate.ToString($dateFormat))"
  }

  if (! $StartDuration) {
   $DurationValue = if ($Duration) { $Duration } else { "1d" }
   if ($DurationValue -match '^(?<n>\d+)d$') {
    $StartDate = $EndDate.AddDays(-[int]$Matches['n'])
   } elseif ($DurationValue -match '^(?<n>\d+)h$') {
    $StartDate = $EndDate.AddHours(-[int]$Matches['n'])
   } elseif ($DurationValue -match '^(?<n>\d+)m$') {
    $StartDate = $EndDate.AddMinutes(-[int]$Matches['n'])
   } else {
    Throw "Invalid Duration format '$DurationValue'. Use formats like '1d', '12h', or '30m'."
   }
  } else {
   $StartDate = (Get-Date $StartDuration).ToUniversalTime()
   Write-Verbose "Using StartDuration $($StartDate.ToString($dateFormat))"
  }

  if ($StartDate -gt $EndDate) {
   Throw "StartDuration must be earlier than EndDuration."
  }

  $filterParts = @()
  $filterParts += "signInEventTypes/any(t:t eq 'servicePrincipal')"
  $filterParts += "appId eq '$ServicePrincipalAppID'"
  $filterParts += "createdDateTime ge $($StartDate.ToString($dateFormat))"
  $filterParts += "createdDateTime le $($EndDate.ToString($dateFormat))"

  if ($AppDisplayNameFilter) { $filterParts += "appDisplayName eq '$AppDisplayNameFilter'" }
  if ($IPAddressFilter) { $filterParts += "ipAddress eq '$IPAddressFilter'" }
  if ($ConditionalAccessShowOnlySuccess) { $filterParts += "conditionalAccessStatus eq 'success'" }
  if ($ConditionalAccessIgnoreNotApplied) { $filterParts += "conditionalAccessStatus ne 'notApplied'" }
  if ($ShowOnlySuccess) { $filterParts += "status/errorCode eq 0" }
  if ($ShowOnlyFailures) { $filterParts += "status/errorCode ne 0" }

  if ($ResultTypeInclusion) {
   $includeFilters = @($ResultTypeInclusion | ForEach-Object { "status/errorCode eq $_" })
   if ($includeFilters) { $filterParts += "(" + ($includeFilters -join " or ") + ")" }
  }

  if ($ResultTypeExclusion) {
   $excludeFilters = @($ResultTypeExclusion | ForEach-Object { "status/errorCode ne $_" })
   if ($excludeFilters) { $filterParts += "(" + ($excludeFilters -join " and ") + ")" }
  }

  $FilterString = $filterParts -join " and "
  $EncodedFilter = [System.Uri]::EscapeDataString($FilterString)

  $TopValue = if ($Top -gt 0) { $Top } else { 1000 }
  $GraphRequest = "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=$EncodedFilter&`$top=$TopValue"

  Write-Verbose "Service Principal AppID : $ServicePrincipalAppID"
  Write-Verbose "Service Principal ObjectID : $ServicePrincipalObjectID"
  Write-Verbose "Final Graph Request: $GraphRequest"

  $ResultRaw = Get-AzureGraph -Token $authDetails.Token -GraphRequest $GraphRequest -ErrorAction Stop

  if (! $ResultRaw) {
   Write-Verbose "No service principal sign-in logs found."
   return
  }

  $localTz = if ($env:WEBSITE_TIME_ZONE) { [System.TimeZoneInfo]::FindSystemTimeZoneById($env:WEBSITE_TIME_ZONE) } else { [System.TimeZoneInfo]::Local }
  $ResultRaw = @($ResultRaw | ForEach-Object {
    $CurrentCAP = @($_.appliedConditionalAccessPolicies)
    $CASuccess = @(
     $CurrentCAP |
     Where-Object { $_.result -eq "success" } |
     ForEach-Object { if ($_.displayName) { $_.displayName } elseif ($_.policyDisplayName) { $_.policyDisplayName } } |
     Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
     Sort-Object -Unique
    ) -join ";"
    $CAFailure = @(
     $CurrentCAP |
     Where-Object { $_.result -eq "failure" } |
     ForEach-Object { if ($_.displayName) { $_.displayName } elseif ($_.policyDisplayName) { $_.policyDisplayName } } |
     Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
     Sort-Object -Unique
    ) -join ";"

   $_ | Add-Member -MemberType NoteProperty -Name 'Local_TimeGenerated' -Value ([System.TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($_.createdDateTime, [System.DateTimeKind]::Utc), $localTz)) -Force
   $_ | Add-Member -MemberType NoteProperty -Name 'Local_Timezone' -Value $localTz.Id -Force
   $_ | Add-Member -MemberType NoteProperty -Name 'Conditional_Access_Success' -Value $CASuccess -Force
   $_ | Add-Member -MemberType NoteProperty -Name 'Conditional_Access_Failure' -Value $CAFailure -Force
   $_
  })

  if ($SimplifiedQuery) {
   $Result = $ResultRaw | Select-Object `
   Local_TimeGenerated,signInEventTypes,servicePrincipalName,servicePrincipalId,appDisplayName,appId,
   resourceDisplayName,resourceId,ipAddress,clientAppUsed,isInteractive,servicePrincipalCredentialKeyId,servicePrincipalCredentialThumbprint,
   @{name='ResultType';expression={ $_.status.errorCode }},
   @{name='ResultDescription';expression={ $_.status.failureReason }},
   Conditional_Access_Success,Conditional_Access_Failure,
   conditionalAccessStatus
   if ($HideGuid) {
    $Result = $Result | Select-Object -ExcludeProperty servicePrincipalId,appId,resourceId,servicePrincipalCredentialKeyId,servicePrincipalCredentialThumbprint
   }
   return ($Result | Sort-Object Local_TimeGenerated)
  }

  return ($ResultRaw | Sort-Object Local_TimeGenerated)
 } catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}


#endregion SECTION : Sentinel Specific Functions
#region SECTION : Mail Management

Function Send-EncryptedEmail { # Will send an encrypted email using Outlook COM object (Encrypt-Only). Requires Outlook to be installed and configured on the machine running the script.
 param (
  [Parameter(Mandatory)][string]$Recipient,
  [Parameter(Mandatory)][string]$Subject,
  [Parameter(Mandatory)][string]$Body,
  $SentOnBehalfOfName,
  [switch]$SendNow
 )
 $Outlook = New-Object -ComObject Outlook.Application
 $Mail = $Outlook.CreateItem(0)

 # Send from a M365 Group Mailbox
 if ($SentOnBehalfOfName) {
  $Mail.SentOnBehalfOfName = $SentOnBehalfOfName
 }

 # 2. Basic Metadata
 $Mail.To = $Recipient
 $Mail.Subject = $Subject
 $Mail.HTMLBody = $Body

 # 3. Apply Encryption (Encrypt-Only)
 $Mail.Permission = 3

 $Mail.Display()

 if ($SendNow) { $Mail.Send() }
}
Function Send-MailMGGraph {  # To make automated Email, it requires an account with a mailbox | Should add a "From" Option | Requires MG Graph
 Param (
  [Parameter(Mandatory)]$UserMail,
  [Parameter(Mandatory)]$SenderUPN,
  [Parameter(Mandatory)]$MessageContent, # Format @"TEXT"@
  [Parameter(Mandatory)]$Subject,
  $From
 )

 $CurrentConnection = Get-MgContext | where-object { ($_.ContextScope -eq "Process") -and ($_.Scopes -contains "Mail.Send") }
 if (!$CurrentConnection) { Open-MgGraphConnection -Scopes 'Mail.Send' -ContextScope 'Process' }

 $params = @{
  Message = @{
   Subject = $Subject
   Body = @{ ContentType = "HTML" ; Content = $MessageContent }
   ToRecipients = @( @{ EmailAddress = @{ Address = $UserMail } } )
  }
  SaveToSentItems = "true"
 }
 if ($From) {
  $params.Message.Add("From",@( @{ From = @{ Address = $From } } ))
 }
 Send-MgUserMail -UserId $SenderUPN -BodyParameter $params
}
Function Send-Mail { # Send Email using Azure Graph without any external modules
 Param (
  [Parameter(Mandatory)][Alias("To")]$Recipient,
  [Parameter(Mandatory)]$SenderUPN,
  [Parameter(Mandatory)][Alias("Body")]$MessageContent, # Format @"TEXT"@
  [Parameter(Mandatory)]$Subject,
  $From,
  $Token,
  [Alias("SendInCopy")]$ccRecipients
 )

 Try {
  $authDetails = Get-AuthMethod -BoundParameters $PSBoundParameters -PassedToken $Token -TokenOnly
  $Header = $authDetails.Header

    $RecipientList = @($Recipient)
    if ($Recipient -is [string]) {
     $RecipientList = $Recipient -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
    }

  $MessageBody = @{
   "subject" = $Subject
   "body"    = @{
    "contentType" = 'HTML'
    "content"     = $MessageContent
   }
     "toRecipients" = @(
      $RecipientList | ForEach-Object {
       @{ "emailAddress" = @{ "address" = $_ } }
      }
     )
  }

  if ($From) {
   $MessageBody["from"] = @{ "emailAddress" = @{"address" = $From } }
  }

  if ($ccRecipients) {
   $CCList = @($ccRecipients)
   if ($ccRecipients -is [string]) {
    $CCList = $ccRecipients -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
   }
   $MessageBody["ccRecipients"] = @(
    $CCList | ForEach-Object {
     @{ "emailAddress" = @{ "address" = $_ } }
    }
   )
  }

  $MessageParams = @{
   "URI"         = "https://graph.microsoft.com/v1.0/users/$SenderUPN/sendMail"
   "Headers"     = $Header
   "Method"      = "POST"
   "ContentType" = 'application/json'
   "Body" = (@{
    "message" = $MessageBody
   }) | ConvertTo-JSON -Depth 8
  }
  Invoke-RestMethod @Messageparams
 } Catch {
  Write-Error "Error in $($MyInvocation.MyCommand.Name) : $_"
 }
}
Function New-AppRegistrationEmailContent { # Used to prepare the content of the email in a structured format (PSCustomObject) that can be easily converted to HTML for the email body.
 [CmdletBinding(DefaultParameterSetName = 'SingleEntry')]
 param (
  [parameter(Mandatory = $false, ParameterSetName = 'SingleEntry')]
  [parameter(Mandatory = $false, ParameterSetName = 'ResultSet')]
  [GUID]$TenantID,
  [parameter(Mandatory = $true, ParameterSetName = 'SingleEntry')]
  [string]$ApplicationDisplayName,
  [parameter(Mandatory = $true, ParameterSetName = 'SingleEntry')]
  [GUID]$ApplicationID,
  [parameter(Mandatory = $true, ParameterSetName = 'SingleEntry')]
  [string]$secret,
  [parameter(Mandatory = $true, ParameterSetName = 'SingleEntry')]
  [datetime]$Secret_Start_Date,
  [parameter(Mandatory = $true, ParameterSetName = 'SingleEntry')]
  [datetime]$Secret_End_Date,
  [parameter(Mandatory = $true, ParameterSetName = 'ResultSet')]
  $Result,
  [switch]$Certificate
  )

 # 1. If tenant ID is not provided, use local token first, then global token.
 if (! $TenantID -and $Global:Token.token_converted) { $TenantID = $Global:Token.token_converted.tid }

 if ($PSCmdlet.ParameterSetName -eq 'SingleEntry' -and ! $TenantID) {
  throw "TenantID is required in SingleEntry mode."
 }

 # Build one row per object in Result (including duplicates), or fallback to single-parameter row.
 $Rows = @()
 if ($Result) {
  foreach ($Item in @($Result)) {
   $Rows += [ordered]@{
    "Tenant ID" = if ($Item.TenantID) { $Item.TenantID } else { $TenantID }
    "Application Name" = if ($Item.ApplicationDisplayName) { $Item.ApplicationDisplayName } else { $Item."Application Name" }
    "Application ID" = if ($Item.ApplicationID) { $Item.ApplicationID } else { $Item."Application ID" }
    "Secret" = $Item.secret
    "Secret Start Date" = if ($Item.Secret_Start_Date) { $Item.Secret_Start_Date } else { $Item."Secret Start Date" }
    "Secret End Date" = if ($Item.Secret_End_Date) { $Item.Secret_End_Date } else { $Item."Secret End Date" }
   }
  }
 } else {
  $Rows += [ordered]@{
   "Tenant ID" = $TenantID
   "Application Name" = $ApplicationDisplayName
   "Application ID" = $ApplicationID
   "Secret" = $secret
   "Secret Start Date" = $Secret_Start_Date
   "Secret End Date" = $Secret_End_Date
  }
 }

# Create Base CSS
$Header = @"
<style>
 table { border-collapse: collapse; width: 100%; font-family: Arial, sans-serif; font-size: 10pt; table-layout: fixed; }
 th { background-color: #0078D4; color: white; padding: 8px; text-align: center; }
 td { border: 1px solid #dddddd; padding: 8px; }
 tr:nth-child(even) { background-color: #f2f2f2; }
</style>
"@

if ($Certificate) {
 $SecretLabel = "Certificate"
 $CertificateComment = "Secret provided is the PFX password for the file that was sent via alternative method"
} else {
 $SecretLabel = "Secret"
 $CertificateComment = ""
}

# Build table HTML with one row per object
$TableHtml = "<table>"
$TableHtml += "<tr><th>Tenant ID</th><th>Application Name</th><th>Application ID</th><th>$SecretLabel</th><th>Secret Start Date</th><th>Secret End Date</th></tr>"
foreach ($Row in $Rows) {
 $TableHtml += ("<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td></tr>" -f
  [System.Web.HttpUtility]::HtmlEncode($Row['Tenant ID']),
  [System.Web.HttpUtility]::HtmlEncode($Row['Application Name']),
  [System.Web.HttpUtility]::HtmlEncode($Row['Application ID']),
  [System.Web.HttpUtility]::HtmlEncode($Row['Secret']),
  [System.Web.HttpUtility]::HtmlEncode($Row['Secret Start Date']),
  [System.Web.HttpUtility]::HtmlEncode($Row['Secret End Date']))
}
$TableHtml += "</table>"

# 3. Build the full HTML Body
$FullBody = @"
<html>
 <head>$Header</head>
 <body>
  <p>Hello,</p>
  <p>The following application $SecretLabel has been generated/rotated:</p>
  <p><B><span style='color:red;'>$CertificateComment</span></B></p>
  $TableHtml
  <p><i>Note: This message is encrypted (Encrypt-Only).</i></p>
 </body>
</html>
"@

 return $FullBody
}
Function New-UserEmailContent { # Used to prepare the content of the email in a structured format (PSCustomObject) that can be easily converted to HTML for the email body. It supports both single user and multiple users (in case of bulk creation) by accepting either individual parameters or a result object containing an array of users.
 param (
  [string]$DisplayName,
  [string]$UserPrincipalName,
  [string]$Secret,
  [string]$ID,
  $Result
 )

 $UserRows = @()

 if ($Result) {
  # Support a single object, an array of objects, or a Graph-style object containing a .value array.
  $ResultItems = if ($Result.PSObject.Properties.Name -contains 'value' -and $Result.value) { @($Result.value) } else { @($Result) }

  foreach ($Item in $ResultItems) {
   $UserRows += [pscustomobject]@{
    DisplayName = $Item.DisplayName
    UserPrincipalName = $Item.UserPrincipalName
    Password = $Item.Password
    ID = $Item.ID
   }
  }
 } else {
  $UserRows += [pscustomobject]@{
   DisplayName = $DisplayName
   UserPrincipalName = $UserPrincipalName
   Password = $Secret
   ID = $ID
  }
 }

 # Create Base CSS
 $Header = @"
<style>
 table { border-collapse: collapse; width: 100%; font-family: Arial, sans-serif; }
 th { background-color: #0078D4; color: white; padding: 8px; text-align: center; }
 td { border: 1px solid #dddddd; padding: 8px; }
 tr:nth-child(even) { background-color: #f2f2f2; }
</style>
"@

 # Build horizontal table HTML (1 row per user)
 $TableHtml = "<table>"
 $TableHtml += "<tr><th>Display Name</th><th>User Principal Name</th><th>Password</th><th>ID</th></tr>"
 foreach ($User in $UserRows) {
  $TableHtml += "<tr><td>$( [System.Web.HttpUtility]::HtmlEncode($User.DisplayName) )</td><td>$( [System.Web.HttpUtility]::HtmlEncode($User.UserPrincipalName) )</td><td>$( [System.Web.HttpUtility]::HtmlEncode($User.Password) )</td><td>$( [System.Web.HttpUtility]::HtmlEncode($User.ID) )</td></tr>"
 }
 $TableHtml += "</table>"

 $UserCount = $UserRows.Count
 if ($UserCount -eq 1) {
  $CreatedMessage = "The following user has been created:"
 } else {
  $CreatedMessage = "The following $UserCount users have been created:"
 }

 # Build the full HTML Body
 $FullBody = @"
<html>
 <head>$Header</head>
 <body>
  <p>Hello,</p>
  <p>$CreatedMessage</p>
  $TableHtml
  <p><i>Note: This message is encrypted (Encrypt-Only).</i></p>
 </body>
</html>
"@

 return $FullBody
}
Function New-UserEmailContentForTAP { # Used to prepare TAP email content in a structured HTML table. Supports single TAP entry parameters or a result object/array.
 param (
  [datetime]$CreatedDateTimeLocal,
  [string]$UserName,
  [string]$UserDisplayName,
  [string]$temporaryAccessPass,
  [string]$methodUsabilityReason,
  [bool]$isUsableOnce,
  [int]$lifetimeInMinutes,
  [datetime]$startDateTimeLocal,
  [datetime]$endDateTimeLocal,
  $Result,
  [switch]$AskForEnforcement
 )

 $TapRows = @()

 if ($Result) {
  # Support a single object, an array of objects, or a Graph-style object containing a .value array.
  $ResultItems = if ($Result.PSObject.Properties.Name -contains 'value' -and $Result.value) { @($Result.value) } else { @($Result) }

  foreach ($Item in $ResultItems) {
   $TapRows += [pscustomobject]@{
    CreatedDateTimeLocal = if ($Item.PSObject.Properties.Name -contains 'CreatedDateTimeLocal') { $Item.CreatedDateTimeLocal } else { $Item.createdDateTime }
    UserName = $Item.UserName
    UserDisplayName = if ($Item.PSObject.Properties.Name -contains 'UserDisplayName') { $Item.UserDisplayName } else { $null }
    temporaryAccessPass = $Item.temporaryAccessPass
    methodUsabilityReason = $Item.methodUsabilityReason
    isUsableOnce = $Item.isUsableOnce
    lifetimeInMinutes = $Item.lifetimeInMinutes
    startDateTimeLocal = $Item.startDateTimeLocal
    endDateTimeLocal = $Item.endDateTimeLocal
   }
  }
 } else {
  $TapRows += [pscustomobject]@{
   CreatedDateTimeLocal = $CreatedDateTimeLocal
   UserName = $UserName
   UserDisplayName = $UserDisplayName
   temporaryAccessPass = $temporaryAccessPass
   methodUsabilityReason = $methodUsabilityReason
   isUsableOnce = $isUsableOnce
   lifetimeInMinutes = $lifetimeInMinutes
   startDateTimeLocal = $startDateTimeLocal
   endDateTimeLocal = $endDateTimeLocal
  }
 }

 # Create Base CSS
 $Header = @"
<style>
 table { border-collapse: collapse; width: 100%; font-family: Arial, sans-serif; }
 th { background-color: #0078D4; color: white; padding: 8px; text-align: center; }
 td { border: 1px solid #dddddd; padding: 8px; }
 tr:nth-child(even) { background-color: #f2f2f2; }
</style>
"@

 # Build horizontal table HTML (1 row per TAP entry)
 $TableHtml = "<table>"
 $TableHtml += "<tr><th>CreatedDateTimeLocal</th><th>UserName</th><th>UserDisplayName</th><th>temporaryAccessPass</th><th>methodUsabilityReason</th><th>isUsableOnce</th><th>lifetimeInMinutes</th><th>startDateTimeLocal</th><th>endDateTimeLocal</th></tr>"
 foreach ($Tap in $TapRows) {
  $TableHtml += "<tr><td>$( [System.Web.HttpUtility]::HtmlEncode($Tap.CreatedDateTimeLocal) )</td><td>$( [System.Web.HttpUtility]::HtmlEncode($Tap.UserName) )</td><td>$( [System.Web.HttpUtility]::HtmlEncode($Tap.UserDisplayName) )</td><td>$( [System.Web.HttpUtility]::HtmlEncode($Tap.temporaryAccessPass) )</td><td>$( [System.Web.HttpUtility]::HtmlEncode($Tap.methodUsabilityReason) )</td><td>$( [System.Web.HttpUtility]::HtmlEncode($Tap.isUsableOnce) )</td><td>$( [System.Web.HttpUtility]::HtmlEncode($Tap.lifetimeInMinutes) )</td><td>$( [System.Web.HttpUtility]::HtmlEncode($Tap.startDateTimeLocal) )</td><td>$( [System.Web.HttpUtility]::HtmlEncode($Tap.endDateTimeLocal) )</td></tr>"
 }
 $TableHtml += "</table>"

 $TapCount = $TapRows.Count
 if ($TapCount -eq 1) {
  $CreatedMessage = "The following Temporary Access Pass has been created:"
 } else {
  $CreatedMessage = "The following $TapCount Temporary Access Pass entries have been created:"
 }

 if ($AskForEnforcement) {
  $CreatedMessage += "<P style='color: red; font-weight: bold;'>You have until endDateTimeLocal seen in table above to set up Passkey and Passwordless in MsAuthenticator (done via MsAuthenticator app)</P>"
 }

 # Build the full HTML Body
 $FullBody = @"
<html>
 <head>$Header</head>
 <body>
  <p>Hello,</p>
  <p>$CreatedMessage</p>
  $TableHtml
  <p><i>Note: This message is encrypted (Encrypt-Only).</i></p>
 </body>
</html>
"@

 return $FullBody
}

#endregion SECTION : Mail Management
#region SECTION : Loaded on Import

#Variables

# Set default colors used in functions
$defaultblue="Cyan"

# Set Azure Prompt as False by default as this slows down display
[Switch]$global:AzurePrompt=$False

#Alias
Set-Alias -Name ls -Value "Get-ChildItemBen" -Option AllScope
Set-Alias -Name ll -Value "ls" -Option AllScope
Set-Alias -Name ip -Value "get-ip" -Option AllScope
Set-Alias -Name uptime -Value "Get-UptimePerso" -Option AllScope
Set-Alias -Name npp -Value "notepad++.exe" -Option AllScope
Set-Alias -Name su -Value "pselevate" -Option AllScope
Set-Alias -Name du -Value "Get-DiskUsage" -Option AllScope
Set-Alias -Name df -Value "Get-PartitionInfo" -Option AllScope
Set-Alias -Name dns -Value "Test-DNS" -Option AllScope
Set-Alias -Name grep -Value "Select-String"
Set-Alias -Name jd -value Start-Jdownloader
Set-Alias -Name Home -value "LoginHome"
Set-Alias -Name Which -value "Get-Command"
Set-Alias -Name Reload -value "Get-Profile"

# Advanced Aliases
Function Start-Jdownloader { get-job | remove-job ;  invoke-expression -Command "java -jar C:\JDownloader\JDownloader.jar &" }
Function LoadMMC { mmc "$env:OneDriveCommercial\RootConsole.msc" }

# Check Os Type
if ($IsLinux -or $IsMacOS) {
 $username=[System.Environment]::UserName
} else {
 $username=([System.Security.Principal.WindowsIdentity]::GetCurrent().name).ToUpper()
}

# Set future console in QuickEdit mode
if ( ($host.Name -match 'consolehost') ) {
 Try {
  set-itemproperty -path "HKCU:\Console" -name QuickEdit -Value 1 -ErrorAction Ignore
 } catch {
  Write-Verbose "Issue setting QuickEdit ${$Error[0]}"
 }
}

# iClic Temp Path
if ($IsWindows) {
 if ($env:LOCALAPPDATA) {
  $iClic_TempPath = Join-Path $env:USERPROFILE 'iClic'
 } else {
  $iClic_TempPath = Join-Path $env:TEMP 'iClic'
 }
} else {
 $iClic_TempPath = Join-Path ([System.IO.Path]::GetTempPath()) 'iClic'
}
if (! (Test-Path $iClic_TempPath)) { New-item -ItemType Directory $iClic_TempPath -Force | Out-Null }

# Check version and load Addons
if (Assert-MinPSVersion 6 -Silent) {
 if ( (test-path $env:iClic_Addon_Path -ErrorAction SilentlyContinue)) { import-module $env:iClic_Addon_Path }
 if ( (test-path $env:iClic_Perso_Path -ErrorAction SilentlyContinue)) { import-module $env:iClic_Perso_Path }
} else {
 Try {
  Write-Host -ForegroundColor "Magenta" -Object "WARNING : You are using old legacy PowerShell versions - Some Cmdlet will surely fail"
 } Catch {
  Write-Output -InputObject "WARNING : You are using old legacy PowerShell versions - Some Cmdlet will surely fail"
 }
}

#endregion SECTION : Loaded on Import
