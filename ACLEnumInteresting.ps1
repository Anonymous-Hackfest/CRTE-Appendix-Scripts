<#
.SYNOPSIS
    Active Directory ACL assessment / enumeration.

.DESCRIPTION
    Enumerates DACL ACEs affecting a specified identity.

    Features:
      - Identity -> SID resolution
      - Optional tokenGroups expansion
      - Dynamic Schema GUID resolution
      - Dynamic Extended-Rights GUID resolution
      - ObjectType decoding
      - InheritedObjectType decoding
      - Full ActiveDirectoryRights flag decoding
      - Allow / Deny distinction
      - Inheritance information
      - Interesting ACE classification
      - Optional CSV / JSON export

.NOTES
    Designed for authorized AD labs / assessments.

.EXAMPLE
    .\ADACLAssessment.ps1 -Identity "studentuser56"

.EXAMPLE
    .\ADACLAssessment.ps1 `
        -Identity "studentuser56" `
        -IncludeGroupMembership `
        -ResolveGUIDs

.EXAMPLE
    .\ADACLAssessment.ps1 `
        -Identity "studentuser56" `
        -IncludeGroupMembership `
        -ResolveGUIDs `
        -ShowAllPermissions `
        -IncludeInherited

.EXAMPLE
    .\ADACLAssessment.ps1 `
        -Identity "studentuser56" `
        -IncludeGroupMembership `
        -ResolveGUIDs `
        -ExportCsv ".\acl-results.csv"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Identity,

    [string]$Domain,

    [switch]$ResolveGUIDs,

    [switch]$IncludeInherited,

    [switch]$ShowAllPermissions,

    [switch]$IncludeGroupMembership,

    [string[]]$TargetObjectClass = @(
        "domain",
        "organizationalUnit",
        "container",
        "group",
        "user",
        "computer",
        "msDS-GroupManagedServiceAccount",
        "msDS-ManagedServiceAccount"
    ),

    [string]$ExportCsv,

    [string]$ExportJson
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

# ============================================================
# Helpers
# ============================================================

function Write-Section {
    param(
        [string]$Title
    )

    Write-Host ""
    Write-Host ("=" * 72) -ForegroundColor DarkGray
    Write-Host " $Title" -ForegroundColor Cyan
    Write-Host ("=" * 72) -ForegroundColor DarkGray
}

function Escape-LdapFilterValue {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    # LDAP filter escaping - RFC 4515
    $sb = New-Object System.Text.StringBuilder

    foreach ($char in $Value.ToCharArray()) {

        switch ([int][char]$char) {

            0 {
                [void]$sb.Append('\00')
            }

            40 {
                [void]$sb.Append('\28')
            }

            41 {
                [void]$sb.Append('\29')
            }

            42 {
                [void]$sb.Append('\2a')
            }

            92 {
                [void]$sb.Append('\5c')
            }

            default {
                [void]$sb.Append($char)
            }
        }
    }

    return $sb.ToString()
}

function Get-DefaultNamingContext {
    param(
        [Parameter(Mandatory)]
        [string]$Server
    )

    try {
        $root = [ADSI]"LDAP://$Server/RootDSE"
        return [string]$root.defaultNamingContext
    }
    catch {
        throw "Unable to query RootDSE on '$Server': $($_.Exception.Message)"
    }
}

function Get-DomainInformation {
    param(
        [string]$RequestedDomain
    )

    if ([string]::IsNullOrWhiteSpace($RequestedDomain)) {
        try {
            $root = [ADSI]"LDAP://RootDSE"

            $defaultNC = [string]$root.defaultNamingContext
            $dnsName   = [string]$root.rootDomainNamingContext

            if ([string]::IsNullOrWhiteSpace($dnsName)) {
                $dnsName = $defaultNC
            }

            return [PSCustomObject]@{
                Server          = ""
                DNSName         = $dnsName
                DefaultNC       = $defaultNC
                ConfigurationNC = [string]$root.configurationNamingContext
                SchemaNC        = [string]$root.schemaNamingContext
            }
        }
        catch {
            throw "Unable to discover domain information: $($_.Exception.Message)"
        }
    }

    # Explicit DC/FQDN
    try {
        $root = [ADSI]"LDAP://$RequestedDomain/RootDSE"

        return [PSCustomObject]@{
            Server          = $RequestedDomain
            DNSName         = $RequestedDomain
            DefaultNC       = [string]$root.defaultNamingContext
            ConfigurationNC = [string]$root.configurationNamingContext
            SchemaNC        = [string]$root.schemaNamingContext
        }
    }
    catch {
        # Explicit DNS domain but LDAP://domain/RootDSE failed:
        # try RootDSE and validate the requested value against DNS naming context.
        try {
            $root = [ADSI]"LDAP://RootDSE"

            $defaultNC = [string]$root.defaultNamingContext
            $configNC  = [string]$root.configurationNamingContext
            $schemaNC  = [string]$root.schemaNamingContext

            return [PSCustomObject]@{
                Server          = $RequestedDomain
                DNSName         = $RequestedDomain
                DefaultNC       = $defaultNC
                ConfigurationNC = $configNC
                SchemaNC        = $schemaNC
            }
        }
        catch {
            throw "Unable to initialize LDAP for '$RequestedDomain': $($_.Exception.Message)"
        }
    }
}

function Resolve-Identity {
    param(
        [Parameter(Mandatory)]
        [string]$Identity,

        [Parameter(Mandatory)]
        [string]$SearchRoot
    )

    # --------------------------------------------------------
    # Direct SID input
    # --------------------------------------------------------

    try {
        $sidObject = New-Object System.Security.Principal.SecurityIdentifier($Identity)

        $sidValue = $sidObject.Value

        try {
            $ntAccount = $sidObject.Translate(
                [System.Security.Principal.NTAccount]
            ).Value
        }
        catch {
            $ntAccount = $sidValue
        }

        return [PSCustomObject]@{
            SID              = $sidValue
            Name             = $ntAccount
            SamAccountName   = ""
            DistinguishedName = "SID:$sidValue"
            ObjectClass      = "Unknown"
        }
    }
    catch {
        # Not a SID; continue.
    }

    # --------------------------------------------------------
    # LDAP lookup
    # --------------------------------------------------------

    $escapedIdentity = Escape-LdapFilterValue $Identity

    $filterNotUsedUseTheBelowOne = @"
(&
    (objectClass=*)
    (|
        (sAMAccountName=$escapedIdentity)
        (cn=$escapedIdentity)
        (distinguishedName=$escapedIdentity)
        (userPrincipalName=$escapedIdentity)
    )
)
"@ -replace '\s+', ''

		$filter = "(&(objectClass=*)(|(sAMAccountName=$escapedIdentity)(cn=$escapedIdentity)(distinguishedName=$escapedIdentity)(userPrincipalName=$escapedIdentity)))"

    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.SearchRoot = [ADSI]"LDAP://$SearchRoot"
        $searcher.Filter = $filter
        $searcher.PageSize = 100
        $searcher.PropertiesToLoad.Add("distinguishedName") | Out-Null
        $searcher.PropertiesToLoad.Add("objectSid") | Out-Null
        $searcher.PropertiesToLoad.Add("sAMAccountName") | Out-Null
        $searcher.PropertiesToLoad.Add("cn") | Out-Null
        $searcher.PropertiesToLoad.Add("objectClass") | Out-Null

        $result = $searcher.FindOne()

        if (-not $result) {
            throw "Identity '$Identity' was not found."
        }

        $sidBytes = $result.Properties["objectsid"][0]

        $sid = New-Object System.Security.Principal.SecurityIdentifier(
            $sidBytes,
            0
        )

        $sam = ""
        if ($result.Properties["samaccountname"].Count -gt 0) {
            $sam = [string]$result.Properties["samaccountname"][0]
        }

        $cn = ""
        if ($result.Properties["cn"].Count -gt 0) {
            $cn = [string]$result.Properties["cn"][0]
        }

        $dn = [string]$result.Properties["distinguishedname"][0]

        $class = "Unknown"
        if ($result.Properties["objectclass"].Count -gt 0) {
            $class = [string]$result.Properties["objectclass"][
                $result.Properties["objectclass"].Count - 1
            ]
        }

        return [PSCustomObject]@{
            SID               = $sid.Value
            Name              = if ($cn) { $cn } else { $sam }
            SamAccountName    = $sam
            DistinguishedName = $dn
            ObjectClass       = $class
        }
    }
    catch {
        throw "Unable to resolve identity '$Identity': $($_.Exception.Message)"
    }
}

function Convert-SidToName {
    param(
        [Parameter(Mandatory)]
        [string]$SID
    )

    try {
        $sidObject = New-Object System.Security.Principal.SecurityIdentifier($SID)

        return $sidObject.Translate(
            [System.Security.Principal.NTAccount]
        ).Value
    }
    catch {
        return $SID
    }
}

# ============================================================
# GUID database
# ============================================================

function Add-GuidMapping {
    param(
        [hashtable]$Map,

        [string]$Guid,

        [string]$Name,

        [string]$Type,

        [string]$LdapDisplayName = "",

        [string]$SchemaIDGUID = ""
    )

    if ([string]::IsNullOrWhiteSpace($Guid)) {
        return
    }

    $normalized = $Guid.ToLowerInvariant()

    if (-not $Map.ContainsKey($normalized)) {
        $Map[$normalized] = [PSCustomObject]@{
            GUID             = $normalized
            Name             = $Name
            Type             = $Type
            LdapDisplayName  = $LdapDisplayName
            SchemaIDGUID     = $SchemaIDGUID
        }
    }
}

function Get-GuidMap {
    param(
        [Parameter(Mandatory)]
        [string]$SchemaNC,

        [Parameter(Mandatory)]
        [string]$ConfigurationNC
    )

    $map = @{}

    Write-Host "[*] Building dynamic AD GUID database..." -ForegroundColor Yellow

    # --------------------------------------------------------
    # Schema objects
    # --------------------------------------------------------

    try {
        $schemaRoot = [ADSI]"LDAP://CN=Schema,$ConfigurationNC"

        $schemaSearcher = New-Object System.DirectoryServices.DirectorySearcher
        $schemaSearcher.SearchRoot = $schemaRoot

        $schemaSearcher.Filter = "(|(objectClass=attributeSchema)(objectClass=classSchema))"

        $schemaSearcher.PageSize = 1000
        $schemaSearcher.SizeLimit = 0

        foreach ($property in @(
            "schemaIDGUID",
            "lDAPDisplayName",
            "name",
            "objectClass"
        )) {
            $schemaSearcher.PropertiesToLoad.Add($property) | Out-Null
        }

        $schemaResults = $schemaSearcher.FindAll()

        foreach ($item in $schemaResults) {

            if (-not $item.Properties["schemaidguid"]) {
                continue
            }

            try {
                $bytes = $item.Properties["schemaidguid"][0]

                $guid = New-Object Guid (,$bytes)

                $name = ""
                if ($item.Properties["name"].Count -gt 0) {
                    $name = [string]$item.Properties["name"][0]
                }

                $ldapName = ""
                if ($item.Properties["ldapdisplayname"].Count -gt 0) {
                    $ldapName = [string]$item.Properties["ldapdisplayname"][0]
                }

                $objectClass = "Schema"

                if ($item.Properties["objectclass"] -contains "classSchema") {
                    $objectClass = "Class"
                }
                elseif ($item.Properties["objectclass"] -contains "attributeSchema") {
                    $objectClass = "Attribute"
                }

                Add-GuidMapping `
                    -Map $map `
                    -Guid $guid.ToString() `
                    -Name $name `
                    -Type $objectClass `
                    -LdapDisplayName $ldapName `
                    -SchemaIDGUID $guid.ToString()
            }
            catch {
                Write-Verbose "Could not process schema GUID."
            }
        }

        Write-Host "[+] Schema GUIDs loaded: $($map.Count)" -ForegroundColor Green
    }
    catch {
        Write-Warning "Schema GUID enumeration failed: $($_.Exception.Message)"
    }

    # --------------------------------------------------------
    # Extended Rights
    # --------------------------------------------------------

    try {
        $extendedRightsDN =
            "CN=Extended-Rights,CN=Configuration,$ConfigurationNC"

        $rightsRoot = [ADSI]"LDAP://$extendedRightsDN"

        $rightsSearcher = New-Object System.DirectoryServices.DirectorySearcher
        $rightsSearcher.SearchRoot = $rightsRoot
        $rightsSearcher.Filter = "(objectClass=controlAccessRight)"
        $rightsSearcher.PageSize = 1000

        foreach ($property in @(
            "rightsGuid",
            "displayName",
            "name",
            "validAccesses",
            "appliesTo"
        )) {
            $rightsSearcher.PropertiesToLoad.Add($property) | Out-Null
        }

        $rightsResults = $rightsSearcher.FindAll()

        foreach ($item in $rightsResults) {

            if (-not $item.Properties["rightsguid"]) {
                continue
            }

            $guid = [string]$item.Properties["rightsguid"][0]

            $displayName = ""
            if ($item.Properties["displayname"].Count -gt 0) {
                $displayName = [string]$item.Properties["displayname"][0]
            }

            $name = ""
            if ($item.Properties["name"].Count -gt 0) {
                $name = [string]$item.Properties["name"][0]
            }

            if (-not $displayName) {
                $displayName = $name
            }

            Add-GuidMapping `
                -Map $map `
                -Guid $guid `
                -Name $displayName `
                -Type "ExtendedRight"
        }

        Write-Host "[+] Extended Rights loaded" -ForegroundColor Green
    }
    catch {
        Write-Warning "Extended-Rights enumeration failed: $($_.Exception.Message)"
    }

    return $map
}

function Resolve-GuidInfo {
    param(
        [Parameter(Mandatory)]
        [hashtable]$GuidMap,

        [Guid]$Guid
    )

    $zero = [Guid]"00000000-0000-0000-0000-000000000000"

    if ($Guid -eq $zero) {
        return [PSCustomObject]@{
            GUID            = ""
            Name            = "All"
            Type            = "All"
            LdapDisplayName = ""
        }
    }

    $key = $Guid.ToString().ToLowerInvariant()

    if ($GuidMap.ContainsKey($key)) {
        return $GuidMap[$key]
    }

    return [PSCustomObject]@{
        GUID            = $key
        Name            = "Unknown GUID"
        Type            = "Unknown"
        LdapDisplayName = ""
    }
}

# ============================================================
# ActiveDirectoryRights decoding
# ============================================================

function Get-RightsDetails {
    param(
        [Parameter(Mandatory)]
        [System.DirectoryServices.ActiveDirectoryRights]$Rights
    )

    $allRights = [System.DirectoryServices.ActiveDirectoryRights]

    $names = New-Object System.Collections.Generic.List[string]

    foreach ($name in [Enum]::GetNames($allRights)) {

        $value = [int64]$allRights::$name

        if (($value -band [int64]$Rights) -eq $value) {
            [void]$names.Add($name)
        }
    }

    return ($names -join ", ")
}

function Test-Right {
    param(
        [Parameter(Mandatory)]
        [System.DirectoryServices.ActiveDirectoryRights]$Rights,

        [Parameter(Mandatory)]
        [System.DirectoryServices.ActiveDirectoryRights]$Test
    )

    return (
        ([int64]$Rights -band [int64]$Test) -eq [int64]$Test
    )
}

# ============================================================
# Classification
# ============================================================

function Get-ACEClassification {
    param(
        [Parameter(Mandatory)]
        [System.DirectoryServices.ActiveDirectoryAccessRule]$Rule,

        [string]$ObjectTypeName,

        [string]$ObjectTypeCategory
    )

    $rights = $Rule.ActiveDirectoryRights

    $severity = "LOW"
    $reason = "No high-impact right identified."

    # --------------------------------------------------------
    # Explicit high-impact security descriptor rights
    # --------------------------------------------------------

    if (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::WriteDacl)) {

        return [PSCustomObject]@{
            Severity = "CRITICAL"
            Reason   = "WriteDacl"
        }
    }

    if (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::WriteOwner)) {

        return [PSCustomObject]@{
            Severity = "CRITICAL"
            Reason   = "WriteOwner"
        }
    }

    if (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::GenericAll)) {

        return [PSCustomObject]@{
            Severity = "CRITICAL"
            Reason   = "GenericAll"
        }
    }

    # --------------------------------------------------------
    # GenericWrite
    # --------------------------------------------------------

    if (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::GenericWrite)) {

        return [PSCustomObject]@{
            Severity = "HIGH"
            Reason   = "GenericWrite"
        }
    }

    # --------------------------------------------------------
    # Extended rights
    # --------------------------------------------------------

    if (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight)) {

        $lower = $ObjectTypeName.ToLowerInvariant()

        if (
            $lower -match "replication" -or
            $lower -match "directory changes" -or
            $lower -match "get changes" -or
            $lower -match "replicating"
        ) {
            return [PSCustomObject]@{
                Severity = "CRITICAL"
                Reason   = "Replication-related ExtendedRight: $ObjectTypeName"
            }
        }

        return [PSCustomObject]@{
            Severity = "HIGH"
            Reason   = "ExtendedRight: $ObjectTypeName"
        }
    }

    # --------------------------------------------------------
    # Write properties
    # --------------------------------------------------------

    if (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::WriteProperty)) {

        return [PSCustomObject]@{
            Severity = "MEDIUM"
            Reason   = "WriteProperty: $ObjectTypeName"
        }
    }

    # --------------------------------------------------------
    # Create child
    # --------------------------------------------------------

    if (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::CreateChild)) {

        return [PSCustomObject]@{
            Severity = "MEDIUM"
            Reason   = "CreateChild: $ObjectTypeName"
        }
    }

    # --------------------------------------------------------
    # Delete / ownership-related
    # --------------------------------------------------------

    if (
        (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::Delete)) -or
        (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::DeleteChild)) -or
        (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::DeleteTree))
    ) {
        return [PSCustomObject]@{
            Severity = "MEDIUM"
            Reason   = "Delete-related permission"
        }
    }

    # --------------------------------------------------------
    # Validated writes / Self
    # --------------------------------------------------------

    if (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::Self)) {

        return [PSCustomObject]@{
            Severity = "MEDIUM"
            Reason   = "Validated write / Self: $ObjectTypeName"
        }
    }

    # --------------------------------------------------------
    # Read
    # --------------------------------------------------------

    if (
        (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::ReadProperty)) -or
        (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::ReadControl)) -or
        (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::ListChildren)) -or
        (Test-Right $rights ([System.DirectoryServices.ActiveDirectoryRights]::ListObject))
    ) {
        $severity = "LOW"
        $reason = "Read / enumeration permission."
    }

    return [PSCustomObject]@{
        Severity = $severity
        Reason   = $reason
    }
}

# ============================================================
# Token groups
# ============================================================

function Get-TokenGroupSIDs {
    param(
        [Parameter(Mandatory)]
        [string]$IdentityDN
    )

    $sids = New-Object System.Collections.Generic.List[string]

    try {
        $obj = [ADSI]"LDAP://$IdentityDN"

        $obj.RefreshCache(
            @("tokenGroups")
        )

        foreach ($rawSid in $obj.Properties["tokenGroups"]) {

            try {
                $sid = New-Object System.Security.Principal.SecurityIdentifier(
                    $rawSid,
                    0
                )

                [void]$sids.Add($sid.Value)
            }
            catch {
                Write-Verbose "Unable to parse token group SID."
            }
        }
    }
    catch {
        Write-Warning "Unable to enumerate tokenGroups: $($_.Exception.Message)"
    }

    return $sids
}

# ============================================================
# Main
# ============================================================

Write-Section "AD ACL ASSESSMENT v5.0"

Write-Host "[*] Identity              : $Identity"
Write-Host "[*] Resolve GUIDs         : $ResolveGUIDs"
Write-Host "[*] Include inherited     : $IncludeInherited"
Write-Host "[*] Show all permissions  : $ShowAllPermissions"
Write-Host "[*] Include group members : $IncludeGroupMembership"

# ------------------------------------------------------------
# Domain
# ------------------------------------------------------------

try {
    $domainInfo = Get-DomainInformation -RequestedDomain $Domain
}
catch {
    Write-Error $_
    return
}

Write-Host ""
Write-Host "[+] Domain DNS            : $($domainInfo.DNSName)"
Write-Host "[+] Default NC            : $($domainInfo.DefaultNC)"
Write-Host "[+] Configuration NC      : $($domainInfo.ConfigurationNC)"
Write-Host "[+] Schema NC             : $($domainInfo.SchemaNC)"

# ------------------------------------------------------------
# Identity
# ------------------------------------------------------------

Write-Section "Identity Resolution"

try {
    $identityInfo = Resolve-Identity `
        -Identity $Identity `
        -SearchRoot $domainInfo.DefaultNC
}
catch {
    Write-Error $_
    return
}

Write-Host "[+] Name                  : $($identityInfo.Name)"
Write-Host "[+] SID                   : $($identityInfo.SID)"
Write-Host "[+] sAMAccountName       : $($identityInfo.SamAccountName)"
Write-Host "[+] DN                    : $($identityInfo.DistinguishedName)"
Write-Host "[+] Object Class          : $($identityInfo.ObjectClass)"

# ------------------------------------------------------------
# SID collection
# ------------------------------------------------------------

$identitySIDs = New-Object System.Collections.Generic.List[string]
$identityNames = @{}

[void]$identitySIDs.Add($identityInfo.SID)
$identityNames[$identityInfo.SID] = $identityInfo.Name

if ($IncludeGroupMembership) {

    Write-Section "Token Groups"

    if ($identityInfo.DistinguishedName -notmatch "^SID:") {

        $groupSIDs = Get-TokenGroupSIDs `
            -IdentityDN $identityInfo.DistinguishedName

        foreach ($sid in $groupSIDs) {

            if (-not ($identitySIDs -contains $sid)) {

                [void]$identitySIDs.Add($sid)
                $identityNames[$sid] = Convert-SidToName $sid
            }
        }

        Write-Host "[+] Effective SIDs collected: $($identitySIDs.Count)"

        foreach ($sid in $identitySIDs) {
            Write-Host ("    {0,-24} {1}" -f $sid, $identityNames[$sid])
        }
    }
    else {
        Write-Warning "Cannot enumerate tokenGroups from a SID-only identity."
    }
}

# ------------------------------------------------------------
# GUID maps
# ------------------------------------------------------------

$guidMap = @{}

if ($ResolveGUIDs) {

    Write-Section "GUID Resolution Database"

    $guidMap = Get-GuidMap `
        -SchemaNC $domainInfo.SchemaNC `
        -ConfigurationNC $domainInfo.ConfigurationNC

    Write-Host "[+] Total GUID mappings: $($guidMap.Count)"
}

# ------------------------------------------------------------
# LDAP object search
# ------------------------------------------------------------

Write-Section "LDAP Object Enumeration"

$classFilters = @()

foreach ($class in $TargetObjectClass) {
    $escapedClass = Escape-LdapFilterValue $class
    $classFilters += "(objectClass=$escapedClass)"
}

$ldapFilter =
    "(&(|$($classFilters -join ''))(objectCategory=*))"

Write-Host "[*] LDAP filter:"
Write-Host "    $ldapFilter"

try {
    $searchRoot = [ADSI]"LDAP://$($domainInfo.DefaultNC)"

    $searcher = New-Object System.DirectoryServices.DirectorySearcher

    $searcher.SearchRoot = $searchRoot
    $searcher.Filter = $ldapFilter
    $searcher.PageSize = 1000
    $searcher.SizeLimit = 0

    foreach ($property in @(
        "distinguishedName",
        "cn",
        "name",
        "objectClass",
        "objectSid"
    )) {
        $searcher.PropertiesToLoad.Add($property) | Out-Null
    }

    $results = $searcher.FindAll()
}
catch {
    Write-Error "LDAP enumeration failed: $($_.Exception.Message)"
    return
}

Write-Host "[+] Objects returned: $($results.Count)"

# ------------------------------------------------------------
# ACL enumeration
# ------------------------------------------------------------

Write-Section "ACL Analysis"

$aclResults = New-Object System.Collections.Generic.List[object]

$processed = 0
$errors = 0

foreach ($result in $results) {

    $processed++

    $dn = ""
    $objectName = ""
    $objectClass = "Unknown"

    try {

        if ($result.Properties["distinguishedname"].Count -eq 0) {
            continue
        }

        $dn = [string]$result.Properties["distinguishedname"][0]

        if ($result.Properties["cn"].Count -gt 0) {
            $objectName = [string]$result.Properties["cn"][0]
        }
        elseif ($result.Properties["name"].Count -gt 0) {
            $objectName = [string]$result.Properties["name"][0]
        }
        else {
            $objectName = $dn
        }

        if ($result.Properties["objectclass"].Count -gt 0) {

            $objectClass = [string]$result.Properties["objectclass"][
                $result.Properties["objectclass"].Count - 1
            ]
        }

        try {
            $obj = [ADSI]"LDAP://$dn"

            $security = $obj.ObjectSecurity

            $rules = $security.GetAccessRules(
                $true,
                $true,
                [System.Security.Principal.SecurityIdentifier]
            )
        }
        catch {
            $errors++
            Write-Verbose "Unable to read ACL for $dn : $($_.Exception.Message)"
            continue
        }

        foreach ($rule in $rules) {

            $sid = [string]$rule.IdentityReference.Value

            # ------------------------------------------------
            # Only identities relevant to the supplied identity
            # ------------------------------------------------

            if (-not ($identitySIDs -contains $sid)) {
                continue
            }

            # ------------------------------------------------
            # Inheritance filtering
            # ------------------------------------------------

            if (
                $rule.IsInherited -and
                -not $IncludeInherited
            ) {
                continue
            }

            $objectTypeGuid =
                [Guid]$rule.ObjectType

            $inheritedObjectTypeGuid =
                [Guid]$rule.InheritedObjectType

            # ------------------------------------------------
            # Resolve ObjectType
            # ------------------------------------------------

            if ($ResolveGUIDs) {

                $objectTypeInfo = Resolve-GuidInfo `
                    -GuidMap $guidMap `
                    -Guid $objectTypeGuid

                $inheritedInfo = Resolve-GuidInfo `
                    -GuidMap $guidMap `
                    -Guid $inheritedObjectTypeGuid

                $objectTypeName = $objectTypeInfo.Name
                $objectTypeCategory = $objectTypeInfo.Type

                $inheritedObjectTypeName =
                    $inheritedInfo.Name
            }
            else {

                $zeroGuid =
                    [Guid]"00000000-0000-0000-0000-000000000000"

                $objectTypeName =
                    if ($objectTypeGuid -eq $zeroGuid) {
                        "All"
                    }
                    else {
                        $objectTypeGuid.ToString()
                    }

                $objectTypeCategory = "Unknown"

                $inheritedObjectTypeName =
                    if ($inheritedObjectTypeGuid -eq $zeroGuid) {
                        "All"
                    }
                    else {
                        $inheritedObjectTypeGuid.ToString()
                    }
            }

            # ------------------------------------------------
            # Rights
            # ------------------------------------------------

            $rights = $rule.ActiveDirectoryRights

            $rightsDetails = Get-RightsDetails -Rights $rights

            # ------------------------------------------------
            # Classification
            # ------------------------------------------------

            $classification = Get-ACEClassification `
                -Rule $rule `
                -ObjectTypeName $objectTypeName `
                -ObjectTypeCategory $objectTypeCategory

            $interesting = (
                $classification.Severity -ne "LOW"
            )

            if (
                -not $ShowAllPermissions -and
                -not $interesting
            ) {
                continue
            }

            # ------------------------------------------------
            # Identity name
            # ------------------------------------------------

            $identityRefName = $sid

            if ($identityNames.ContainsKey($sid)) {
                $identityRefName = $identityNames[$sid]
            }
            else {
                $identityRefName = Convert-SidToName $sid
            }

            # ------------------------------------------------
            # Output object
            # ------------------------------------------------

            $aclResults.Add(
                [PSCustomObject]@{

                    # Target
                    TargetName =
                        $objectName

                    TargetClass =
                        $objectClass

                    TargetDN =
                        $dn

                    # Trustee
                    Trustee =
                        $identityRefName

                    TrusteeSID =
                        $sid

                    RequestedIdentity =
                        $identityInfo.Name

                    RequestedIdentitySID =
                        $identityInfo.SID

                    # Rights
                    ActiveDirectoryRights =
                        [string]$rights

                    RightsDetails =
                        $rightsDetails

                    # ACE
                    AccessControlType =
                        [string]$rule.AccessControlType

                    IsInherited =
                        [bool]$rule.IsInherited

                    InheritanceFlags =
                        [string]$rule.InheritanceFlags

                    PropagationFlags =
                        [string]$rule.PropagationFlags

                    # GUID / Object type
                    ObjectTypeGUID =
                        $objectTypeGuid.ToString()

                    ObjectTypeName =
                        $objectTypeName

                    ObjectTypeCategory =
                        $objectTypeCategory

                    InheritedObjectTypeGUID =
                        $inheritedObjectTypeGuid.ToString()

                    InheritedObjectTypeName =
                        $inheritedObjectTypeName

                    # Assessment
                    Severity =
                        $classification.Severity

                    Reason =
                        $classification.Reason
                }
            )
        }
    }
    catch {
        $errors++
        Write-Verbose "Error processing object '$dn': $($_.Exception.Message)"
    }

    if (($processed % 250) -eq 0) {
        Write-Host "[*] Processed $processed / $($results.Count) objects..." `
            -ForegroundColor DarkGray
    }
}

# ------------------------------------------------------------
# Results
# ------------------------------------------------------------

Write-Section "Results"

Write-Host "[+] Objects processed : $processed"
Write-Host "[+] ACL errors        : $errors"
Write-Host "[+] Matching ACEs      : $($aclResults.Count)"

if ($aclResults.Count -eq 0) {

    Write-Host ""
    Write-Host "[!] No matching ACE found." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Possible reasons:"
    Write-Host "  - Identity has no explicit matching ACE."
    Write-Host "  - Group membership was not included."
    Write-Host "  - Inherited ACEs were excluded."
    Write-Host "  - Target object classes are too restrictive."
    Write-Host ""
}
else {

    $severityOrder = @{
        "CRITICAL" = 0
        "HIGH"     = 1
        "MEDIUM"   = 2
        "LOW"      = 3
    }

    $sortedResults =
        $aclResults |
        Sort-Object `
            @{Expression = {
                if ($severityOrder.ContainsKey($_.Severity)) {
                    $severityOrder[$_.Severity]
                }
                else {
                    99
                }
            }},
            TargetName,
            RightsDetails

    # --------------------------------------------------------
    # Console summary
    # --------------------------------------------------------

    Write-Host ""
    Write-Host "Severity summary:" -ForegroundColor Cyan

    foreach ($level in @(
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW"
    )) {

        $count = @(
            $sortedResults |
            Where-Object Severity -eq $level
        ).Count

        Write-Host ("  {0,-10} : {1}" -f $level, $count)
    }

    Write-Host ""

    # --------------------------------------------------------
    # Detailed output
    # --------------------------------------------------------

    foreach ($item in $sortedResults) {

        Write-Host ("-" * 72) -ForegroundColor DarkGray

        Write-Host "[ $($item.Severity) ] $($item.TargetName)" `
            -ForegroundColor $(
                switch ($item.Severity) {
                    "CRITICAL" { "Red"; break }
                    "HIGH"     { "DarkYellow"; break }
                    "MEDIUM"   { "Yellow"; break }
                    default    { "Gray" }
                }
            )

        Write-Host "Target DN       : $($item.TargetDN)"
        Write-Host "Target Class    : $($item.TargetClass)"

        Write-Host ""
        Write-Host "Trustee         : $($item.Trustee)"
        Write-Host "Trustee SID     : $($item.TrusteeSID)"

        Write-Host ""
        Write-Host "Rights          : $($item.ActiveDirectoryRights)"
        Write-Host "Rights Details  : $($item.RightsDetails)"

        Write-Host ""
        Write-Host "Access Type     : $($item.AccessControlType)"
        Write-Host "Inherited       : $($item.IsInherited)"
        Write-Host "Inheritance     : $($item.InheritanceFlags)"
        Write-Host "Propagation     : $($item.PropagationFlags)"

        Write-Host ""
        Write-Host "ObjectType GUID : $($item.ObjectTypeGUID)"
        Write-Host "ObjectType      : $($item.ObjectTypeName)"
        Write-Host "ObjectType Kind : $($item.ObjectTypeCategory)"

        Write-Host ""
        Write-Host "Inherited GUID  : $($item.InheritedObjectTypeGUID)"
        Write-Host "Inherited Type  : $($item.InheritedObjectTypeName)"

        Write-Host ""
        Write-Host "Assessment      : $($item.Reason)"
    }

    # --------------------------------------------------------
    # Export CSV
    # --------------------------------------------------------

    if ($ExportCsv) {

        try {

            $sortedResults |
                Export-Csv `
                    -Path $ExportCsv `
                    -NoTypeInformation `
                    -Encoding UTF8

            Write-Host ""
            Write-Host "[+] CSV exported: $ExportCsv" `
                -ForegroundColor Green
        }
        catch {
            Write-Warning "CSV export failed: $($_.Exception.Message)"
        }
    }

    # --------------------------------------------------------
    # Export JSON
    # --------------------------------------------------------

    if ($ExportJson) {

        try {

            $sortedResults |
                ConvertTo-Json -Depth 6 |
                Set-Content `
                    -Path $ExportJson `
                    -Encoding UTF8

            Write-Host "[+] JSON exported: $ExportJson" `
                -ForegroundColor Green
        }
        catch {
            Write-Warning "JSON export failed: $($_.Exception.Message)"
        }
    }
}

Write-Host ""
Write-Host ("=" * 72) -ForegroundColor DarkGray
Write-Host " Assessment complete." -ForegroundColor Green
Write-Host ("=" * 72) -ForegroundColor DarkGray
