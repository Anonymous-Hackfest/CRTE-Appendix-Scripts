<#
.SYNOPSIS
    Comprehensive GPO Security Assessment Tool v3.7
.DESCRIPTION
    v3.7 fixes:
    - "Argument types do not match" crash: List[object].Add() replaced with
      array accumulation; all LDAP values extracted via safe Get-LdapProp
      helper; every object property string-interpolated
    - Bisected per-GPO processing (5 isolated steps, each reports its
      exact failing line + statement)
    - gPLink parser handles MULTIPLE links per OU ([regex]::Matches)
    - ACL section flags WRITE access on GPO objects
.NOTES
    Author: Red Team Operations
    Version: 3.7
#>

[CmdletBinding()]
param(
    [switch]$SkipSYSVOL,
    [switch]$ExtractGPP,
    [switch]$CheckPermissions,
    [switch]$ResolveAllSIDs,
    [switch]$ExportJSON,
    [switch]$ExportCSV,
    [switch]$ShowAll,
    [switch]$DeepScan
)

$ErrorActionPreference = 'Continue'
$Script:ToolVersion = '3.7'

# ============================================
# INITIALIZATION
# ============================================
try {
    $DomainDN   = ([ADSI]"LDAP://RootDSE").defaultNamingContext[0]
    $DomainName = $DomainDN -replace 'DC=', '' -replace ',', '.'
} catch {
    Write-Host "[ERROR] Cannot contact LDAP RootDSE: $($_.Exception.Message)" -ForegroundColor Red
    return
}

Write-Host @"

============================================================
  GPO SECURITY ASSESSMENT TOOL v$Script:ToolVersion
============================================================
  Domain  : $DomainName
  Time    : $(Get-Date)
============================================================

"@

# ============================================
# HELPER FUNCTIONS
# ============================================

function Write-Status {
    param(
        [ValidateSet('OK','FOUND','ERROR','WARN','INFO')]
        [string]$Status,
        [string]$Message
    )
    $color = switch ($Status) {
        'OK'    { 'Green'  }
        'FOUND' { 'Yellow' }
        'ERROR' { 'Red'    }
        'WARN'  { 'Cyan'   }
        default { 'Gray'   }
    }
    Write-Host "    [$Status] $Message" -ForegroundColor $color
}

# Safe property getter for SearchResult / DirectoryEntry property collections.
# Avoids "Argument types do not match" from direct indexing + [string] casts.
function Get-LdapProp {
    param($Props, [string]$Name)
    try {
        if ($null -eq $Props) { return '' }
        if ($Props.Contains($Name)) {
            $vals = $Props[$Name]
            if ($null -ne $vals -and $vals.Count -gt 0) {
                return "$($vals[0])"
            }
        }
    } catch { }
    return ''
}

function Resolve-SID {
    param([string]$SID)
    if ([string]::IsNullOrWhiteSpace($SID)) { return 'N/A' }

    $knownSIDs = @{
        'S-1-5-32-544' = 'BUILTIN\Administrators'
        'S-1-5-32-545' = 'BUILTIN\Users'
        'S-1-5-32-546' = 'BUILTIN\Guests'
        'S-1-5-32-547' = 'BUILTIN\Power Users'
        'S-1-5-32-548' = 'BUILTIN\Account Operators'
        'S-1-5-32-549' = 'BUILTIN\Server Operators'
        'S-1-5-32-550' = 'BUILTIN\Print Operators'
        'S-1-5-32-551' = 'BUILTIN\Backup Operators'
        'S-1-5-32-555' = 'BUILTIN\Remote Desktop Users'
        'S-1-5-32-556' = 'BUILTIN\Network Configuration Operators'
        'S-1-5-32-559' = 'BUILTIN\Performance Log Users'
        'S-1-5-32-560' = 'BUILTIN\Windows Authorization Access Group'
        'S-1-5-32-562' = 'BUILTIN\Distributed COM Users'
        'S-1-5-32-568' = 'BUILTIN\IIS_IUSRS'
        'S-1-5-18'     = 'SYSTEM'
        'S-1-5-19'     = 'LOCAL SERVICE'
        'S-1-5-20'     = 'NETWORK SERVICE'
        'S-1-5-11'     = 'Authenticated Users'
        'S-1-5-9'      = 'Enterprise Domain Controllers'
        'S-1-5-10'     = 'Principal Self'
        'S-1-1-0'      = 'Everyone'
        'S-1-0-0'      = 'Nobody'
        'S-1-5-1'      = 'Dialup'
        'S-1-5-2'      = 'Network'
        'S-1-5-3'      = 'Batch'
        'S-1-5-4'      = 'Interactive'
        'S-1-5-6'      = 'Service'
        'S-1-5-7'      = 'Anonymous Logon'
        'S-1-5-8'      = 'Proxy'
        'S-1-5-12'     = 'Restricted Code'
        'S-1-5-13'     = 'Terminal Server User'
    }

    if ($knownSIDs.ContainsKey($SID)) { return $knownSIDs[$SID] }

    try {
        return (New-Object System.Security.Principal.SecurityIdentifier($SID)).Translate([System.Security.Principal.NTAccount]).Value
    } catch {
        return $SID
    }
}

function Decrypt-GPPPassword {
    param([string]$EncryptedPassword)

    if ([string]::IsNullOrWhiteSpace($EncryptedPassword)) { return 'EMPTY' }

    try {
        Add-Type -AssemblyName System.Security | Out-Null

        $encryptedBytes = [Convert]::FromBase64String($EncryptedPassword)
        if ($encryptedBytes.Length -le 16) { return 'DECRYPTION_FAILED (too short)' }

        # MS14-025 well-known AES key
        $key = [byte[]]@(0x4e,0x99,0x06,0xe8,0xfc,0xb6,0x6c,0xc9,
                          0xfa,0xf4,0x93,0x10,0x62,0x0f,0xfe,0xe8,
                          0xf4,0x96,0xe8,0x06,0xcc,0x05,0x79,0x90,
                          0x20,0x9b,0x09,0xa4,0x33,0xb6,0x6c,0x1b)

        $aes = New-Object System.Security.Cryptography.AesCryptoServiceProvider
        $aes.Key     = $key
        $aes.IV      = $encryptedBytes[0..15]
        $aes.Mode    = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7

        $memoryStream  = New-Object System.IO.MemoryStream
        $memoryStream.Write($encryptedBytes, 16, $encryptedBytes.Length - 16)
        $memoryStream.Position = 0
        $cryptoStream  = New-Object System.Security.Cryptography.CryptoStream(
            $memoryStream, $aes.CreateDecryptor(), [System.Security.Cryptography.CryptoStreamMode]::Read)
        $streamReader  = New-Object System.IO.StreamReader($cryptoStream)

        $plain = $streamReader.ReadToEnd()
        $streamReader.Close(); $cryptoStream.Close(); $memoryStream.Close(); $aes.Dispose()
        return $plain
    } catch {
        return "DECRYPTION_FAILED ($($_.Exception.Message))"
    }
}

# ============================================
# CSE GUID DATABASE
# ============================================
$CSEDatabase = @{
    '42B5FAAE-6536-11D2-AE5A-0000F87571E3' = @{ Name = 'Scripts';              Type = 'Scripts';                  Interest = 'HIGH'     }
    '40B6664F-4972-11D1-A7CA-0000F87571E3' = @{ Name = 'Scripts';              Type = 'Scripts CSE';              Interest = 'HIGH'     }
    '827D319E-6EAC-11D2-A4EA-00C04F79F83A' = @{ Name = 'Security';             Type = 'Security Settings';        Interest = 'HIGH'     }
    '803E14A0-B4FB-11D0-A0D0-00A0C90F574B' = @{ Name = 'Registry';             Type = 'Administrative Templates'; Interest = 'MEDIUM'   }
    'C6DC5466-785A-11D2-84D0-00C04FB169F7' = @{ Name = 'SoftwareInstallation'; Type = 'Software Installation';    Interest = 'HIGH'     }
    '0E0E8EDC-6B7E-11D2-954D-0000F872A6CF' = @{ Name = 'FolderRedirection';    Type = 'Folder Redirection';       Interest = 'MEDIUM'   }
    '79F92669-4224-476C-9C5C-6EFB4D87DF4A' = @{ Name = 'GPP';                  Type = 'Group Policy Preferences'; Interest = 'HIGH'   }
    'AADCED64-746C-4633-A97C-D6134904651C' = @{ Name = 'ScheduledTasks';       Type = 'Scheduled Tasks';          Interest = 'HIGH'     }
    'B087BE9D-ED37-454F-AF9C-04291E351182' = @{ Name = 'EnvironmentVariables'; Type = 'Environment Variables';   Interest = 'MEDIUM'   }
    '7150F9BF-48AD-4DA4-A49C-29EF4AE8364B' = @{ Name = 'Files';                Type = 'Files';                    Interest = 'MEDIUM'   }
    '728EE579-943D-4519-9EF7-AB432657A35B' = @{ Name = 'Folders';              Type = 'Folders';                  Interest = 'MEDIUM'   }
    'E62688F0-25FD-4C90-BFF5-F508B9D2E31F' = @{ Name = 'NetworkShares';        Type = 'Network Shares';           Interest = 'MEDIUM'   }
    '91FBB303-0CD5-4055-BF42-E512A681B325' = @{ Name = 'LocalUsersGroups';     Type = 'Local Users and Groups';   Interest = 'CRITICAL' }
    '17D89FEC-5C44-4972-B12B-241CAEF74509' = @{ Name = 'DriveMaps';            Type = 'Drive Maps';               Interest = 'MEDIUM'   }
    '3A0DBA37-F8B2-4356-83DE-3E90BD5C261F' = @{ Name = 'IniFiles';             Type = 'Ini Files';                Interest = 'LOW'      }
    '1A6364EB-776B-4120-ADE1-B63A406A76B5' = @{ Name = 'Services';             Type = 'Services';                 Interest = 'HIGH'     }
    '6232C319-91AC-4931-9385-E70C2B099F0E' = @{ Name = 'Shortcuts';            Type = 'Shortcuts';                Interest = 'MEDIUM'   }
    '74EE6C03-5363-4554-B161-627540339CAF' = @{ Name = 'Printers';             Type = 'Printers';                 Interest = 'LOW'      }
    '34ABE3C0-9F3C-11D2-BF3B-00C04FB93E39' = @{ Name = 'ScheduledTasksV1';     Type = 'Scheduled Tasks';          Interest = 'HIGH'     }
    '53D6AB1D-2488-11D1-A28C-00C04FB94F17' = @{ Name = 'CertificateServices';  Type = 'Certificate Services';     Interest = 'HIGH'     }
    'D02B1F73-3407-48AE-BA88-E8213C6761F1' = @{ Name = 'AppLocker';             Type = 'AppLocker';                Interest = 'MEDIUM'   }
    'B05545A3-DEC8-40AB-8D86-2FCF632E148B' = @{ Name = 'WindowsFirewall';       Type = 'Windows Firewall';         Interest = 'MEDIUM'   }
    '0ACDD40C-75AC-47AB-BAA0-BF6DE7E7FE63' = @{ Name = 'Wireless';             Type = 'Wireless Network Policy';  Interest = 'MEDIUM'   }
    'BC75B1ED-5833-4858-9BB8-CBF0B166DF9D' = @{ Name = 'Printers';             Type = 'Printers (alt)';           Interest = 'LOW'      }
    'B1BE8D72-6EAC-11D2-A4EA-00C04F79F83A' = @{ Name = 'EFS';                  Type = 'Encrypting File System';   Interest = 'MEDIUM'   }
    'A2E30F80-D7DE-11D2-BBDE-00C04F86AE3B' = @{ Name = 'IEMaintenance';        Type = 'IE Maintenance';          Interest = 'MEDIUM'   }
}

# ============================================
# AD ENUMERATION
# ============================================

function Get-OUUsers {
    param([string]$OUDN)
    $users = @()
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.SearchRoot  = [ADSI]"LDAP://$OUDN"
        $searcher.Filter      = '(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))'
        $searcher.PageSize    = 1000
        $searcher.SearchScope = 'Subtree'
        [void]$searcher.PropertiesToLoad.AddRange(@('samAccountName','distinguishedName','objectSid'))

        foreach ($result in $searcher.FindAll()) {
            $samName = Get-LdapProp $result.Properties 'samaccountname'
            $dn      = Get-LdapProp $result.Properties 'distinguishedname'
            $sid     = ''
            try {
                if ($result.Properties.Contains('objectsid') -and $result.Properties['objectsid'].Count -gt 0) {
                    $sidBytes = [byte[]]$result.Properties['objectsid'][0]
                    $sid = (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
                }
            } catch {}
            if ("$samName".EndsWith('$')) { continue }
            $users += [PSCustomObject]@{
                Name = "$samName"; SamAccountName = "$samName"; SID = "$sid"; DistinguishedName = "$dn"
            }
        }
    } catch {
        Write-Status -Status 'ERROR' -Message "Failed to enumerate users in $OUDN`: $($_.Exception.Message)"
    }
    return @($users)
}

function Get-OUComputers {
    param([string]$OUDN)
    $computers = @()
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.SearchRoot  = [ADSI]"LDAP://$OUDN"
        $searcher.Filter      = '(objectCategory=computer)'
        $searcher.PageSize    = 1000
        $searcher.SearchScope = 'Subtree'
        [void]$searcher.PropertiesToLoad.AddRange(@('name','distinguishedName','objectSid'))

        foreach ($result in $searcher.FindAll()) {
            $compName = Get-LdapProp $result.Properties 'name'
            $dn       = Get-LdapProp $result.Properties 'distinguishedname'
            $sid      = ''
            try {
                if ($result.Properties.Contains('objectsid') -and $result.Properties['objectsid'].Count -gt 0) {
                    $sidBytes = [byte[]]$result.Properties['objectsid'][0]
                    $sid = (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
                }
            } catch {}
            $computers += [PSCustomObject]@{
                Name = "$compName"; SID = "$sid"; DistinguishedName = "$dn"
            }
        }
    } catch {
        Write-Status -Status 'ERROR' -Message "Failed to enumerate computers in $OUDN`: $($_.Exception.Message)"
    }
    return @($computers)
}

function Get-GPOACL {
    param([string]$GPOGuid)
    $aclEntries = @()
    try {
        $gpcDN = "CN={$GPOGuid},CN=Policies,CN=System,$DomainDN"
        $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$gpcDN")
        $sec   = $entry.ObjectSecurity
        $rules = $sec.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])

        foreach ($rule in $rules) {
            $sid = "$($rule.IdentityReference.Value)"
            $idName = $sid
            try {
                $idName = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value
            } catch { }
            $aclEntries += [PSCustomObject]@{
                Identity   = $idName
                Rights     = "$($rule.ActiveDirectoryRights)"
                AccessType = "$($rule.AccessControlType)"
                Inherited  = $rule.IsInherited
            }
        }
        $entry.Close()
    } catch {
        Write-Status -Status 'WARN' -Message "ACL read failed for $GPOGuid`: $($_.Exception.Message)"
    }
    return @($aclEntries)
}

# ============================================
# SYSVOL PARSERS
# ============================================

function Parse-GptTmpl {
    param([string]$Path, [string]$GPOName)
    $findings = @()

    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    Write-Status -Status 'FOUND' -Message 'GptTmpl.inf found'

    try {
        $content = Get-Content -LiteralPath $Path -ErrorAction Stop
        $section = ''
        foreach ($line in $content) {
            $trimmed = "$line".Trim()
            if ($trimmed -eq '' -or $trimmed.StartsWith(';')) { continue }
            if ($trimmed -match '^\[(.+)\]$') { $section = $Matches[1]; continue }

            switch ($section) {
                'Group Membership' {
                    if ($trimmed -match '^\*?(S-1-5-\d+[\d-]*)__([^=]+?)\s*=\s*(.+)$') {
                        $targetSID = "$($Matches[1])"
                        $type      = "$($Matches[2])".Trim()
                        $value     = "$($Matches[3])".Trim()

                        $targetName    = Resolve-SID $targetSID
                        $isAdminTarget = ($targetSID -eq 'S-1-5-32-544')

                        $memberSIDs = @()
                        foreach ($mm in [regex]::Matches($value, 'S-1-5-\d+[\d-]*')) { $memberSIDs += $mm.Value }

                        $sidList = @()
                        $sidList += $targetSID
                        foreach ($s in $memberSIDs) { $sidList += "$s" }

                        $severity    = 'HIGH'
                        $description = "Restricted Group: $targetName ($type)"
                        if ($isAdminTarget -and $type -eq 'Memberof') {
                            $severity    = 'CRITICAL'
                            $description = 'Group pushed to LOCAL ADMINISTRATORS'
                        } elseif ($type -eq 'Members') {
                            $severity    = 'HIGH'
                            $description = "Restricted group membership defined for $targetName"
                        }

                        $findings += [PSCustomObject]@{
                            Type        = 'Restricted Group'
                            Severity    = $severity
                            Description = $description
                            Details     = $trimmed
                            SIDs        = $sidList
                            TargetName  = $targetName
                            TargetSID   = $targetSID
                            MemberType  = $type
                            Members     = $memberSIDs
                        }
                    }
                }
                'System Access' {
                    if ($trimmed -match '^([^=]+?)\s*=\s*(.+)$') {
                        $setting = "$($Matches[1])".Trim()
                        $value   = "$($Matches[2])".Trim()
                        $severity = if ($setting -match 'Password|Lockout') { 'HIGH' } else { 'MEDIUM' }
                        $findings += [PSCustomObject]@{
                            Type        = 'Security Policy'
                            Severity    = $severity
                            Description = "$setting = $value"
                            Details     = $trimmed
                            SIDs        = @()
                            SettingName = $setting
                            Value       = $value
                        }
                    }
                }
                'Privilege Rights' {
                    if ($trimmed -match '^([^=]+?)\s*=\s*(.+)$') {
                        $privilege  = "$($Matches[1])".Trim()
                        $principals = "$($Matches[2])".Trim()
                        $principalSIDs = @()
                        foreach ($mm in [regex]::Matches($principals, 'S-1-5-\d+[\d-]*')) { $principalSIDs += $mm.Value }
                        $severity = if ($privilege -match 'SeDebug|SeBackup|SeRestore|SeImpersonate|SeAssignPrimaryToken|SeTakeOwnership|SeLoadDriver|SeTcb') { 'CRITICAL' } else { 'MEDIUM' }
                        $findings += [PSCustomObject]@{
                            Type          = 'User Rights Assignment'
                            Severity      = $severity
                            Description   = "$privilege granted to specified principals"
                            Details       = $trimmed
                            SIDs          = $principalSIDs
                            PrivilegeName = $privilege
                            Principals    = $principals
                        }
                    }
                }
                'Registry Values' {
                    if ($trimmed -match '^(.+?)\s*=\s*(.+)$') {
                        $regPath  = "$($Matches[1])".Trim()
                        $regValue = "$($Matches[2])".Trim()
                        $findings += [PSCustomObject]@{
                            Type         = 'Registry Setting'
                            Severity     = 'MEDIUM'
                            Description  = "Registry: $regPath = $regValue"
                            Details      = $trimmed
                            SIDs         = @()
                            RegistryPath = $regPath
                            Value        = $regValue
                        }
                    }
                }
                'Service General Setting' {
                    if ($trimmed -match '^([^,]+),(\d+),"(.+)"$') {
                        $serviceName = "$($Matches[1])".Trim()
                        $startupType = "$($Matches[2])"
                        $displayName = "$($Matches[3])"
                        $findings += [PSCustomObject]@{
                            Type        = 'Service Setting'
                            Severity    = 'HIGH'
                            Description = "Service: $serviceName (Startup: $startupType)"
                            Details     = $trimmed
                            SIDs        = @()
                            ServiceName = $serviceName
                            StartupType = $startupType
                            DisplayName = $displayName
                        }
                    }
                }
            }
        }
    } catch {
        Write-Status -Status 'ERROR' -Message ("Failed to parse GptTmpl.inf at line {0}: {1} -- {2}" -f `
            $_.InvocationInfo.ScriptLineNumber, $_.InvocationInfo.Line.Trim(), $_.Exception.Message)
    }
    return @($findings)
}

function Parse-GroupsXML {
    param([string]$Path, [string]$GPOName)
    $findings = @()

    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    Write-Status -Status 'FOUND' -Message 'Groups.xml found'

    try {
        [xml]$xml = Get-Content -LiteralPath $Path -ErrorAction Stop
        $groups = @($xml.Groups.Group)

        foreach ($group in $groups) {
            $props = $group.Properties
            if (-not $props) { continue }

            $targetGroup = "$($props.groupName)"
            $targetSID   = "$($props.groupSid)"
            $action      = "$($props.action)"

            $isAdminTarget = ($targetSID -eq 'S-1-5-32-544' -or $targetGroup -match '(?i)^Administrators$')
            $isRDPTarget   = ($targetSID -eq 'S-1-5-32-555' -or $targetGroup -match '(?i)Remote Desktop')

            $severity    = 'MEDIUM'
            $findingDesc = "GPP modifies group: $targetGroup"
            if ($isAdminTarget) {
                $severity    = 'CRITICAL'
                $findingDesc = 'GPP pushes to LOCAL ADMINISTRATORS'
            } elseif ($isRDPTarget) {
                $severity    = 'HIGH'
                $findingDesc = 'GPP modifies RDP group'
            }

            $actionMap = @{ 'C'='Create'; 'R'='Replace'; 'U'='Update'; 'D'='Delete' }
            $actionText = if ($actionMap.ContainsKey($action)) { $actionMap[$action] } else { $action }

            $findings += [PSCustomObject]@{
                Type        = 'GPP Group'
                Severity    = $severity
                Description = $findingDesc
                Details     = "Action: $actionText, Group: $targetGroup (SID: $targetSID)"
                SIDs        = @($targetSID)
                TargetGroup = $targetGroup
                TargetSID   = $targetSID
                Action      = $actionText
            }

            $memberNodes = @()
            if ($group.Members -and $group.Members.PSObject.Properties['Member']) {
                $memberNodes += @($group.Members.Member)
            }
            if ($props.PSObject.Properties['Members'] -and $props.Members) {
                $memberNodes += @($props.Members.Member)
            }

            foreach ($member in $memberNodes) {
                if (-not $member) { continue }
                $memberName      = "$($member.name)"
                $memberSID       = "$($member.sid)"
                $memberAction    = "$($member.action)"
                $memberCpassword = "$($member.cpassword)"

                $memberSeverity = if ($isAdminTarget) { 'CRITICAL' } else { 'MEDIUM' }
                $memberDesc     = if ($isAdminTarget) { "ADMIN member added: $memberName" } else { "Member added: $memberName" }

                $mf = [PSCustomObject]@{
                    Type         = 'GPP Group Member'
                    Severity     = $memberSeverity
                    Description  = $memberDesc
                    Details      = "Action: $memberAction, SID: $memberSID"
                    SIDs         = @($memberSID)
                    MemberName   = $memberName
                    MemberSID    = $memberSID
                    MemberAction = $memberAction
                }

                if ($memberCpassword) {
                    $mf.Severity    = 'CRITICAL'
                    $mf.Description = "GPP PASSWORD FOUND: $memberName"
                    if ($ExtractGPP) {
                        $decrypted = Decrypt-GPPPassword $memberCpassword
                        $mf.Details += "; Decrypted: $decrypted"
                    } else {
                        $mf.Details += '; Password present (use -ExtractGPP to decrypt)'
                    }
                }
                $findings += $mf
            }
        }
    } catch {
        Write-Status -Status 'ERROR' -Message "Failed to parse Groups.xml: $($_.Exception.Message)"
    }
    return @($findings)
}

function Get-XmlDescendantElements {
    param([System.Xml.XmlNode]$Root, [string[]]$LocalNames)
    $result = @()
    $stack  = New-Object System.Collections.Stack
    if ($Root) { $stack.Push($Root) }
    while ($stack.Count -gt 0) {
        $node = $stack.Pop()
        if ($node -is [System.Xml.XmlElement]) {
            if ($LocalNames -contains $node.LocalName) { $result += $node }
            foreach ($child in $node.ChildNodes) { $stack.Push($child) }
        } else {
            foreach ($child in $node.ChildNodes) { $stack.Push($child) }
        }
    }
    return @($result)
}

function Parse-ScheduledTasks {
    param([string]$Path, [string]$GPOName)
    $findings = @()

    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    Write-Status -Status 'FOUND' -Message 'ScheduledTasks.xml found'

    try {
        [xml]$xml = Get-Content -LiteralPath $Path -ErrorAction Stop
        $taskNodes = Get-XmlDescendantElements -Root $xml.DocumentElement -LocalNames @('Task','ImmediateTask')

        foreach ($task in $taskNodes) {
            $taskName    = $task.GetAttribute('name')
            $taskAction  = ''
            $taskCommand = ''
            $taskArgs    = ''
            $taskRunAs   = ''

            $props = $task.SelectSingleNode(".//*[local-name()='Properties']")
            if ($props) {
                $runAsNode = $props.SelectSingleNode(".//*[local-name()='runAs']")
                if ($runAsNode) { $taskRunAs = $runAsNode.InnerText }
                $actNode   = $props.SelectSingleNode(".//*[local-name()='action']")
                if ($actNode)   { $taskAction = $actNode.InnerText }
            }

            $cmdNode  = $task.SelectSingleNode(".//*[local-name()='Command']")
            $argsNode = $task.SelectSingleNode(".//*[local-name()='Arguments']")
            if ($cmdNode)  { $taskCommand = $cmdNode.InnerText }
            if ($argsNode) { $taskArgs    = $argsNode.InnerText }

            $severity = 'HIGH'
            $desc     = "Scheduled task: $taskName"
            if ($taskCommand -match 'powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil|schtasks') {
                $severity = 'CRITICAL'
                $desc     = "SUSPICIOUS task: $taskName"
            }

            $findings += [PSCustomObject]@{
                Type        = 'Scheduled Task'
                Severity    = $severity
                Description = $desc
                Details     = "RunAs: $taskRunAs; Command: $taskCommand $taskArgs"
                SIDs        = @()
                TaskName    = $taskName
                TaskAction  = $taskAction
                TaskCommand = $taskCommand
                TaskArgs    = $taskArgs
                RunAs       = $taskRunAs
            }
        }
    } catch {
        Write-Status -Status 'ERROR' -Message "Failed to parse ScheduledTasks.xml: $($_.Exception.Message)"
    }
    return @($findings)
}

function Parse-Scripts {
    param([string]$GPOPath, [string]$GPOName)
    $findings = @()

    $scriptPaths = @(
        @{ Type = 'Startup';  Path = 'Machine\Scripts\Startup'  },
        @{ Type = 'Shutdown'; Path = 'Machine\Scripts\Shutdown' },
        @{ Type = 'Logon';    Path = 'User\Scripts\Logon'       },
        @{ Type = 'Logoff';   Path = 'User\Scripts\Logoff'      }
    )

    foreach ($sp in $scriptPaths) {
        $fullPath = Join-Path $GPOPath $sp.Path
        if (-not (Test-Path -LiteralPath $fullPath)) { continue }

        $iniPath = Join-Path $fullPath 'scripts.ini'
        if (Test-Path -LiteralPath $iniPath) {
            Write-Status -Status 'FOUND' -Message "scripts.ini found in $($sp.Type)"
            try {
                foreach ($line in (Get-Content -LiteralPath $iniPath)) {
                    if ($line -match '^\s*(\d+)\s*=\s*"([^"]+)"') {
                        $findings += [PSCustomObject]@{
                            Type        = "$($sp.Type) Script"
                            Severity    = 'HIGH'
                            Description = "$($sp.Type) script configured: $($Matches[2])"
                            Details     = "Index: $($Matches[1])"
                            SIDs        = @()
                        }
                    }
                }
            } catch {
                Write-Status -Status 'ERROR' -Message "Failed to parse scripts.ini: $($_.Exception.Message)"
            }
        }

        $files = @(Get-ChildItem -LiteralPath $fullPath -File -ErrorAction SilentlyContinue |
                   Where-Object { $_.Name -ne 'scripts.ini' })
        foreach ($f in $files) {
            $findings += [PSCustomObject]@{
                Type        = "$($sp.Type) Script File"
                Severity    = 'HIGH'
                Description = "$($sp.Type) script file: $($f.Name)"
                Details     = "Path: $($f.FullName)"
                SIDs        = @()
            }
        }
    }
    return @($findings)
}

function Parse-RegistryPol {
    param([string]$Path, [string]$GPOName)
    $findings = @()

    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    Write-Status -Status 'FOUND' -Message 'Registry.pol found (Administrative Templates)'

    try {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -lt 8) { return @() }

        if ([System.Text.Encoding]::ASCII.GetString($bytes, 0, 4) -ne 'PReg') {
            Write-Status -Status 'WARN' -Message 'Registry.pol does not start with PReg magic'
            return @()
        }

        $offset = 8
        $seenPaths = New-Object System.Collections.Generic.HashSet[string]

        while ($offset -lt $bytes.Length - 1) {
            if ([System.Text.Encoding]::Unicode.GetString($bytes, $offset, 2) -ne '[') { break }
            $offset += 2

            $keyStart = $offset
            while ($offset -lt $bytes.Length - 1 -and
                   -not ($bytes[$offset] -eq 0 -and $bytes[$offset+1] -eq 0)) { $offset += 2 }
            $key = [System.Text.Encoding]::Unicode.GetString($bytes, $keyStart, $offset - $keyStart)
            $offset += 2

            if ($offset -ge $bytes.Length - 1 -or
                [System.Text.Encoding]::Unicode.GetString($bytes, $offset, 2) -ne ';') { break }
            $offset += 2

            $valStart = $offset
            while ($offset -lt $bytes.Length - 1 -and
                   -not ($bytes[$offset] -eq 0 -and $bytes[$offset+1] -eq 0)) { $offset += 2 }
            $valName = [System.Text.Encoding]::Unicode.GetString($bytes, $valStart, $offset - $valStart)
            $offset += 2

            if ($offset -lt $bytes.Length - 1 -and
                [System.Text.Encoding]::Unicode.GetString($bytes, $offset, 2) -eq ';') { $offset += 2 }

            $type = [BitConverter]::ToInt32($bytes, $offset); $offset += 4

            if ($offset -lt $bytes.Length - 1 -and
                [System.Text.Encoding]::Unicode.GetString($bytes, $offset, 2) -eq ';') { $offset += 2 }

            $size = [BitConverter]::ToInt32($bytes, $offset); $offset += 4
            if ($size -lt 0 -or $offset + $size -gt $bytes.Length) { break }

            $data = $bytes[$offset..($offset + $size - 1)]
            $offset += $size

            if ($offset -lt $bytes.Length - 1 -and
                [System.Text.Encoding]::Unicode.GetString($bytes, $offset, 2) -eq ']') { $offset += 2 }

            $fullPath = if ($key) { "$key\$valName" } else { $valName }
            if (-not $fullPath -or $seenPaths.Contains($fullPath)) { continue }
            [void]$seenPaths.Add($fullPath)

            $findings += [PSCustomObject]@{
                Type         = 'Registry Policy'
                Severity     = 'MEDIUM'
                Description  = "Registry: $fullPath"
                Details      = "Type: $type, Size: $size bytes"
                SIDs         = @()
                RegistryPath = $fullPath
                ValueType    = $type
                ValueSize    = $size
            }
        }
    } catch {
        Write-Status -Status 'ERROR' -Message "Failed to parse Registry.pol: $($_.Exception.Message)"
    }
    return @($findings)
}

function Parse-GenericGPP {
    param([string]$Path, [string]$Type, [string]$GPOName)
    $findings = @()

    try {
        [xml]$xml = Get-Content -LiteralPath $Path -ErrorAction Stop
        $nodes = Get-XmlDescendantElements -Root $xml.DocumentElement -LocalNames @(
            'Service','Variable','File','Folder','Share','Drive','Shortcut','EnvironmentVariable')

        foreach ($node in $nodes) {
            $nodeName   = $node.GetAttribute('name')
            $nodeAction = ''
            $props = $node.SelectSingleNode(".//*[local-name()='Properties']")
            if ($props) {
                $act = $props.SelectSingleNode(".//*[local-name()='action']")
                if ($act) { $nodeAction = $act.InnerText }
            }

            $severity = switch ($Type) {
                'Services'      { 'HIGH'   }
                'NetworkShares' { 'MEDIUM' }
                'Files'         { 'MEDIUM' }
                'DriveMaps'     { 'MEDIUM' }
                default         { 'LOW'    }
            }

            $findings += [PSCustomObject]@{
                Type        = "GPP $Type"
                Severity    = $severity
                Description = "${Type}: $nodeName"
                Details     = "Action: $nodeAction"
                SIDs        = @()
            }
        }
    } catch {
        Write-Status -Status 'ERROR' -Message "Failed to parse $Type.xml: $($_.Exception.Message)"
    }
    return @($findings)
}

function Analyze-SYSVOLContent {
    param($GPO)
    $findings = @()

    if ([string]::IsNullOrWhiteSpace($GPO.SysvolPath)) {
        Write-Status -Status 'WARN' -Message 'No SYSVOL path available'
        return @()
    }
    if (-not (Test-Path -LiteralPath $GPO.SysvolPath)) {
        Write-Status -Status 'ERROR' -Message "SYSVOL path not accessible: $($GPO.SysvolPath)"
        return @()
    }

    $safeAdd = {
        param($block, $label)
        try { foreach ($f in @(& $block)) { $findings += $f } }
        catch { Write-Status -Status 'ERROR' -Message "$label failed: $($_.Exception.Message)" }
    }

    & $safeAdd { Parse-GptTmpl -Path (Join-Path $GPO.SysvolPath 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf') -GPOName $GPO.Name } 'GptTmpl'
    & $safeAdd { Parse-GroupsXML -Path (Join-Path $GPO.SysvolPath 'Machine\Preferences\Groups\Groups.xml') -GPOName $GPO.Name } 'Groups.xml'
    & $safeAdd { Parse-ScheduledTasks -Path (Join-Path $GPO.SysvolPath 'Machine\Preferences\ScheduledTasks\ScheduledTasks.xml') -GPOName $GPO.Name } 'ScheduledTasks'
    & $safeAdd { Parse-Scripts -GPOPath $GPO.SysvolPath -GPOName $GPO.Name } 'Scripts'
    & $safeAdd { Parse-RegistryPol -Path (Join-Path $GPO.SysvolPath 'Machine\Registry.pol') -GPOName $GPO.Name } 'Registry.pol'

    $gppTypes = @{
        'Services'             = 'Machine\Preferences\Services\Services.xml'
        'EnvironmentVariables' = 'Machine\Preferences\EnvironmentVariables\EnvironmentVariables.xml'
        'Files'                = 'Machine\Preferences\Files\Files.xml'
        'Folders'              = 'Machine\Preferences\Folders\Folders.xml'
        'NetworkShares'        = 'Machine\Preferences\NetworkShares\NetworkShares.xml'
        'DriveMaps'            = 'Machine\Preferences\Drives\Drives.xml'
        'Shortcuts'            = 'Machine\Preferences\Shortcuts\Shortcuts.xml'
    }
    foreach ($k in $gppTypes.Keys) {
        $p = Join-Path $GPO.SysvolPath $gppTypes[$k]
        if (Test-Path -LiteralPath $p) {
            Write-Status -Status 'FOUND' -Message "$k.xml found"
            & $safeAdd { Parse-GenericGPP -Path $p -Type $k -GPOName $GPO.Name } "$k.xml"
        }
    }

    return @($findings)
}

# ============================================
# ENUMERATE GPOs  (bisected, array accumulation)
# ============================================
Write-Host '[*] Enumerating GPOs and settings...' -ForegroundColor Cyan

try {
    $searcher = New-Object System.DirectoryServices.DirectorySearcher
    $searcher.SearchRoot  = [ADSI]"LDAP://CN=Policies,CN=System,$DomainDN"
    $searcher.Filter      = '(objectClass=groupPolicyContainer)'
    $searcher.PageSize    = 1000
    $searcher.SearchScope = 'OneLevel'
    [void]$searcher.PropertiesToLoad.AddRange(@(
        'displayName','cn','gPCMachineExtensionNames','gPCUserExtensionNames',
        'versionNumber','gPCFileSysPath','distinguishedName',
        'whenCreated','whenChanged','gPCWQLFilter','flags'))
    $allGPOs = $searcher.FindAll()
} catch {
    Write-Host "[ERROR] GPO enumeration failed: $($_.Exception.Message)" -ForegroundColor Red
    return
}

$gpoData   = @()
$gpoIndex  = 0

foreach ($gpo in $allGPOs) {
    $gpoIndex++
    $props = $gpo.Properties

    # --- STEP 1: raw property extraction ---
    $step = 'property extraction'
    try {
        $name    = Get-LdapProp $props 'displayname'
        $cn      = Get-LdapProp $props 'cn'
        $ver     = Get-LdapProp $props 'versionnumber'
        $sysvol  = Get-LdapProp $props 'gpcfilesyspath'
        $dn      = Get-LdapProp $props 'distinguishedname'
        $created = Get-LdapProp $props 'whencreated'
        $changed = Get-LdapProp $props 'whenchanged'
        $wql     = Get-LdapProp $props 'gpcwqlfilter'
        $machineExtRaw = Get-LdapProp $props 'gpcmachineextensionnames'
        $userExtRaw    = Get-LdapProp $props 'gpcuserextensionnames'
    } catch {
        Write-Status -Status 'ERROR' -Message "GPO #$gpoIndex - $step failed at line $($_.InvocationInfo.ScriptLineNumber): $($_.InvocationInfo.Line.Trim()) -- $($_.Exception.Message)"
        continue
    }

    # --- STEP 2: GUID + extension GUID parsing ---
    $step = 'extension parsing'
    try {
        if ([string]::IsNullOrWhiteSpace($name)) { $name = 'N/A' }
        if ([string]::IsNullOrWhiteSpace($ver))  { $ver  = '0' }
        $guid = "$cn" -replace '[{}]', ''

        $extGuidList = @()
        foreach ($m in [regex]::Matches("$machineExtRaw$userExtRaw", '\{([^}]+)\}')) {
            $extGuidList += $m.Groups[1].Value.ToUpper()
        }

        $extTypes = @()
        foreach ($g in ($extGuidList | Select-Object -Unique)) {
            if ($CSEDatabase.ContainsKey($g)) { $extTypes += $CSEDatabase[$g].Type }
        }
        $gpoTypeStr = ($extTypes | Select-Object -Unique) -join ', '
    } catch {
        Write-Status -Status 'ERROR' -Message "GPO #$gpoIndex - $step failed at line $($_.InvocationInfo.ScriptLineNumber): $($_.InvocationInfo.Line.Trim()) -- $($_.Exception.Message)"
        continue
    }

    # --- STEP 3: interest ranking ---
    $step = 'interest ranking'
    $maxInterest = 'LOW'
    try {
        foreach ($g in ($extGuidList | Select-Object -Unique)) {
            if ($CSEDatabase.ContainsKey($g)) {
                $interest = $CSEDatabase[$g].Interest
                if ($interest -eq 'CRITICAL') { $maxInterest = 'CRITICAL'; break }
                if ($interest -eq 'HIGH' -and $maxInterest -ne 'CRITICAL') { $maxInterest = 'HIGH' }
                if ($interest -eq 'MEDIUM' -and $maxInterest -notin @('CRITICAL','HIGH')) { $maxInterest = 'MEDIUM' }
            }
        }
    } catch {
        Write-Status -Status 'ERROR' -Message "GPO #$gpoIndex - $step failed: $($_.Exception.Message)"
    }

    # --- STEP 4: object construction ---
    $step = 'object construction'
    try {
        $newGPO = [PSCustomObject]@{
            Name              = "$name"
            GUID              = "$guid"
            Version           = "$ver"
            DN                = "$dn"
            SysvolPath        = "$sysvol"
            Created           = "$created"
            Changed           = "$changed"
            WQLFilter         = "$wql"
            MaxInterest       = "$maxInterest"
            GPOType           = "$gpoTypeStr"
            MachineExtRaw     = "$machineExtRaw"
            UserExtRaw        = "$userExtRaw"
            Links             = @()
            AffectedUsers     = @()
            AffectedComputers = @()
            Findings          = @()
        }
    } catch {
        Write-Status -Status 'ERROR' -Message "GPO #$gpoIndex - $step failed at line $($_.InvocationInfo.ScriptLineNumber): $($_.InvocationInfo.Line.Trim()) -- $($_.Exception.Message)"
        continue
    }

    # --- STEP 5: accumulation ---
    try {
        $gpoData += $newGPO
    } catch {
        Write-Status -Status 'ERROR' -Message "GPO #$gpoIndex - accumulation failed: $($_.Exception.Message)"
    }
}

# ============================================
# MAP GPO LINKS (handles multiple links per OU)
# ============================================
Write-Host '[*] Mapping GPO links and affected objects...' -ForegroundColor Cyan

$containers = @()
try {
    $searcher2 = New-Object System.DirectoryServices.DirectorySearcher
    $searcher2.SearchRoot  = [ADSI]"LDAP://$DomainDN"
    $searcher2.Filter      = '(|(objectClass=organizationalUnit)(objectClass=domainDNS))'
    $searcher2.PageSize    = 1000
    $searcher2.SearchScope = 'Subtree'
    [void]$searcher2.PropertiesToLoad.AddRange(@('name','distinguishedName','gPLink','gPOptions'))
    $containers = $searcher2.FindAll()
} catch {
    Write-Host "[ERROR] Container enumeration failed: $($_.Exception.Message)" -ForegroundColor Red
}

$linkMap = @{}
foreach ($c in $containers) {
    try {
        $cProps = $c.Properties
        if (-not $cProps.Contains('gPLink') -or $cProps['gPLink'].Count -eq 0) { continue }

        $cDN   = Get-LdapProp $cProps 'distinguishedname'
        $cName = Get-LdapProp $cProps 'name'

        # gPLink: [LDAP://CN={GUID},CN=Policies,...;0][LDAP://CN={GUID},...;2]
        foreach ($linkVal in $cProps['gPLink']) {
            foreach ($m in [regex]::Matches("$linkVal", '\[LDAP://CN=\{([0-9A-Fa-f\-]+)\}[^;]*;(\d+)\]')) {
                $g     = $m.Groups[1].Value.ToUpper()
                $flag  = [int]$m.Groups[2].Value
                $status = if ($flag -eq 2) { 'ENFORCED' } elseif ($flag -eq 0) { 'Active' } else { 'Disabled' }

                if (-not $linkMap.ContainsKey($g)) { $linkMap[$g] = @() }
                $linkMap[$g] += [PSCustomObject]@{
                    ContainerName = $cName; ContainerDN = $cDN; Flag = $flag; Status = $status
                }
            }
        }
    } catch {
        Write-Status -Status 'WARN' -Message ("Link mapping failed at line {0}: {1}" -f `
            $_.InvocationInfo.ScriptLineNumber, $_.Exception.Message)
    }
}

$updatedGPOData = @()

foreach ($gpo in $gpoData) {
    $links            = @()
    $affectedUsers     = @()
    $affectedComputers = @()

    $key = "$($gpo.GUID)".ToUpper()
    if ($linkMap.ContainsKey($key)) {
        $links = @($linkMap[$key])
        foreach ($l in $links) {
            $affectedUsers     += @(Get-OUUsers -OUDN $l.ContainerDN)
            $affectedComputers += @(Get-OUComputers -OUDN $l.ContainerDN)
        }
    }

    $updatedGPO = [PSCustomObject]@{
        Name              = $gpo.Name
        GUID              = $gpo.GUID
        Version           = $gpo.Version
        DN                = $gpo.DN
        SysvolPath        = $gpo.SysvolPath
        Created           = $gpo.Created
        Changed           = $gpo.Changed
        WQLFilter         = $gpo.WQLFilter
        MaxInterest       = $gpo.MaxInterest
        GPOType           = $gpo.GPOType
        MachineExtRaw     = $gpo.MachineExtRaw
        UserExtRaw        = $gpo.UserExtRaw
        Links             = @($links)
        AffectedUsers     = @($affectedUsers | Sort-Object Name -Unique)
        AffectedComputers = @($affectedComputers | Sort-Object Name -Unique)
        Findings          = @()
        ACL               = @()
    }

    if ($CheckPermissions) {
        try {
            $updatedGPO.ACL = @(Get-GPOACL -GPOGuid $gpo.GUID)
        } catch {
            Write-Status -Status 'WARN' -Message "ACL read failed for $($gpo.Name): $($_.Exception.Message)"
        }
    }

    if (-not $SkipSYSVOL) {
        try {
            $findings = @(Analyze-SYSVOLContent -GPO $gpo)
            $updatedGPO.Findings = @($findings)
            foreach ($f in $findings) {
                if ("$($f.Severity)" -eq 'CRITICAL') { $updatedGPO.MaxInterest = 'CRITICAL'; break }
            }
        } catch {
            Write-Status -Status 'ERROR' -Message "SYSVOL analysis failed for $($gpo.Name): $($_.Exception.Message)"
        }
    }

    $updatedGPOData += $updatedGPO
}

$gpoData = @($updatedGPOData)

# ============================================
# SUMMARY TABLE
# ============================================
Write-Host ''
Write-Host '============================================================'
Write-Host '  GPO SUMMARY TABLE'
Write-Host '============================================================'
Write-Host ''

$summaryTable = @($gpoData | ForEach-Object {
    [PSCustomObject]@{
        Name      = $_.Name
        Type      = $_.GPOType
        Interest  = $_.MaxInterest
        Links     = @($_.Links).Count
        Users     = @($_.AffectedUsers).Count
        Computers = @($_.AffectedComputers).Count
        Modified  = $_.Changed
    }
})
$summaryTable | Format-Table -AutoSize

# ============================================
# DETAILED ANALYSIS
# ============================================
Write-Host ''
Write-Host '============================================================'
Write-Host '  DETAILED GPO ANALYSIS'
Write-Host '============================================================'
Write-Host ''

$rank   = @{ 'CRITICAL' = 0; 'HIGH' = 1; 'MEDIUM' = 2; 'LOW' = 3 }
$ordered = @($gpoData | Sort-Object @{ Expression = { $rank["$(($_.MaxInterest))"] } }, Name)

foreach ($gpo in $ordered) {
    Write-Host ''
    Write-Host '========================================'
    Write-Host "  GPO: $($gpo.Name)"
    Write-Host '========================================'
    Write-Host "  GUID      : $($gpo.GUID)"
    Write-Host "  Type      : $($gpo.GPOType)"
    Write-Host "  Version   : $($gpo.Version)"
    Write-Host "  Modified  : $($gpo.Changed)"
    Write-Host "  Interest  : $($gpo.MaxInterest)"

    if (@($gpo.Links).Count -gt 0) {
        Write-Host ''
        Write-Host '  Linked To:'
        foreach ($l in @($gpo.Links)) {
            Write-Host "    - $($l.ContainerDN) [$($l.Status)]"
        }
    }

    if (@($gpo.ACL).Count -gt 0) {
        Write-Host ''
        Write-Host '  GPO ACL (look for non-default principals with WRITE!):'
        foreach ($ace in @($gpo.ACL)) {
            $flagText = ''
            if ("$($ace.Rights)" -match 'Write|Modify|FullControl') { $flagText = ' <<<< WRITE ACCESS' }
            Write-Host "    - $($ace.Identity) : $($ace.AccessType) $($ace.Rights)$flagText"
        }
    }

    if (@($gpo.Findings).Count -gt 0) {
        Write-Host ''
        Write-Host '  [!] KEY FINDINGS:' -ForegroundColor Yellow
        foreach ($finding in @($gpo.Findings)) {
            $color = switch ("$($finding.Severity)") {
                'CRITICAL' { 'Red'    }
                'HIGH'     { 'Yellow' }
                'MEDIUM'   { 'Cyan'   }
                default    { 'Gray'   }
            }
            Write-Host "    [$($finding.Severity)] $($finding.Type): $($finding.Description)" -ForegroundColor $color
            if ($finding.Details) {
                Write-Host "        $($finding.Details)" -ForegroundColor DarkGray
            }
            if ($ResolveAllSIDs -and $finding.SIDs) {
                foreach ($sid in @($finding.SIDs | Where-Object { $_ } | Select-Object -Unique)) {
                    $resolved = Resolve-SID "$sid"
                    Write-Host "        SID: $sid -> $resolved" -ForegroundColor Green
                }
            }
        }
    }

    if (@($gpo.AffectedUsers).Count -gt 0) {
        Write-Host ''
        Write-Host "  Affected Users ($(@($gpo.AffectedUsers).Count)):"
        @($gpo.AffectedUsers | Select-Object -First 10) | ForEach-Object {
            Write-Host "    - $($_.Name)"
        }
    }

    if (@($gpo.AffectedComputers).Count -gt 0) {
        Write-Host ''
        Write-Host "  Affected Computers ($(@($gpo.AffectedComputers).Count)):"
        @($gpo.AffectedComputers | Select-Object -First 10) | ForEach-Object {
            Write-Host "    - $($_.Name)"
        }
    }
}

# ============================================
# FINAL SUMMARY
# ============================================
Write-Host ''
Write-Host '============================================================'
Write-Host '  FINAL SUMMARY'
Write-Host '============================================================'

$criticalCount = @($gpoData | Where-Object { "$($_.MaxInterest)" -eq 'CRITICAL' }).Count
$highCount     = @($gpoData | Where-Object { "$($_.MaxInterest)" -eq 'HIGH'     }).Count
$mediumCount   = @($gpoData | Where-Object { "$($_.MaxInterest)" -eq 'MEDIUM'   }).Count
$lowCount      = @($gpoData | Where-Object { "$($_.MaxInterest)" -eq 'LOW'      }).Count

Write-Host "  Total GPOs Analyzed : $($gpoData.Count)"
Write-Host "  Critical            : $criticalCount"
Write-Host "  High                : $highCount"
Write-Host "  Medium              : $mediumCount"
Write-Host "  Low                 : $lowCount"
Write-Host ''

$restrictedGroups = @($gpoData | Where-Object {
    @($_.Findings | Where-Object { "$($_.Type)" -eq 'Restricted Group' -and "$($_.Severity)" -eq 'CRITICAL' }).Count -gt 0 })
$gppGroups = @($gpoData | Where-Object {
    @($_.Findings | Where-Object { "$($_.Type)" -eq 'GPP Group' -and "$($_.Severity)" -eq 'CRITICAL' }).Count -gt 0 })
$scheduledTasks = @($gpoData | Where-Object {
    @($_.Findings | Where-Object { "$($_.Type)" -eq 'Scheduled Task' }).Count -gt 0 })
$gppPasswords = @($gpoData | Where-Object {
    @($_.Findings | Where-Object { "$($_.Type)" -eq 'GPP Group Member' -and "$($_.Severity)" -eq 'CRITICAL' }).Count -gt 0 })
$scripts = @($gpoData | Where-Object {
    @($_.Findings | Where-Object { "$($_.Type)" -match 'Script' }).Count -gt 0 })

$adminPushNames = @(@($restrictedGroups + $gppGroups) | ForEach-Object { "$($_.Name)" } | Select-Object -Unique)

Write-Host '  Key Findings:'
Write-Host "  - GPOs pushing to local admins: $($adminPushNames.Count)"
if ($adminPushNames.Count -gt 0) {
    Write-Host "    * $($adminPushNames -join ', ')" -ForegroundColor Red
}
Write-Host "  - GPOs with scheduled tasks: $($scheduledTasks.Count)"
Write-Host "  - GPOs with GPP passwords: $($gppPasswords.Count)"
Write-Host "  - GPOs with scripts: $($scripts.Count)"
Write-Host ''

# ============================================
# EXPORTS
# ============================================
if ($ExportJSON) {
    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    $exportFile = "GPO_Assessment_v$($Script:ToolVersion)_$ts.json"
    try {
        $gpoData | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $exportFile -Encoding UTF8
        Write-Host "[*] JSON exported to: $exportFile" -ForegroundColor Green
    } catch {
        Write-Host "[ERROR] JSON export failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}

if ($ExportCSV) {
    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    $exportFile = "GPO_Assessment_v$($Script:ToolVersion)_$ts.csv"
    try {
        $flat = @($gpoData | ForEach-Object {
            $g = $_
            if (@($g.Findings).Count -eq 0) {
                [PSCustomObject]@{
                    GPO = $g.Name; GUID = $g.GUID; Interest = $g.MaxInterest
                    FindingType = ''; Severity = ''; Description = ''; Details = ''
                }
            } else {
                foreach ($f in @($g.Findings)) {
                    [PSCustomObject]@{
                        GPO = $g.Name; GUID = $g.GUID; Interest = $g.MaxInterest
                        FindingType = $f.Type; Severity = $f.Severity
                        Description = $f.Description; Details = $f.Details
                    }
                }
            }
        })
        $flat | Export-Csv -LiteralPath $exportFile -NoTypeInformation -Encoding UTF8
        Write-Host "[*] CSV exported to: $exportFile" -ForegroundColor Green
    } catch {
        Write-Host "[ERROR] CSV export failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}
