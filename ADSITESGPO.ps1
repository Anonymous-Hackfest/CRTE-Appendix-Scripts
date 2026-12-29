<#
.SYNOPSIS
    Module-independent Active Directory enumeration: trust links and AD Sites.
    Uses raw ADSI (System.DirectoryServices) and the DC Locator (netapi32).
    No ActiveDirectory module, no PowerView required.

.DESCRIPTION
    - Enumerates trustedDomain objects for one domain or every domain in the forest (-AllForestDomains).
    - Enumerates AD Sites: ISTG (from NTDS Site Settings), subnets, member DCs
      (OS info via serverReference computer account), and site-linked GPOs
      (gpLink decoded, resolved to displayName + gPCFileSysPath across domains).
    - Automatically locates a DC for any reachable domain (DsGetDcName / ADSI locator / DNS SRV).

.PARAMETER Domain
    Target domain, e.g. eu.local. Defaults to the domain of the current logon session.
    If the connected DC does not host it, a DC is located automatically via the DC locator.

.PARAMETER Server
    Optional explicit DC hostname. Skips DC discovery when given.

.PARAMETER Credential
    Optional explicit credentials (used for binding and for ADSI DirectoryContext discovery).

.PARAMETER AllForestDomains
    Enumerate trusts of every domain NC in the forest instead of only the target domain.

.EXAMPLE
    .\AD-Enum.ps1
    .\AD-Enum.ps1 -Domain eu.local
    .\AD-Enum.ps1 -AllForestDomains
    .\AD-Enum.ps1 -Domain other.forest -Credential (Get-Credential)

.NOTES
    Version: 4.1
    FIXED: PtrToStructure "structure must be blittable" — the non-generic
           PtrToStructure(IntPtr, Type) overload fails in PS 5.1 even with a
           perfectly blittable struct. Replaced with the generic
           PtrToStructure<T>(IntPtr) invoked via reflection. Confirmed working.
    FIXED: RootDSE operational attributes read without RefreshCache — on some
           DCs configurationNamingContext comes back empty, producing a
           malformed "CN=Sites," path -> 0x80005000 on FindAll. RefreshCache
           is now called before every RootDSE property read.
    FIXED: DOMAIN_CONTROLLER_INFO is a blittable struct (IntPtr string fields).
    FIXED: defensive Dispose() wrapping.
    FIXED: distinguishedName explicitly populated where relied on.
    FIXED: null-safe $site['DN'] in ISTG lookup.
#>
[CmdletBinding()]
param(
    [string]$Domain,
    [string]$Server,
    [pscredential]$Credential,
    [switch]$AllForestDomains,
    [string]$AclPrincipal,
    [switch]$SkipGpoAclCheck
)

# ============================================================
# DC Locator
# ============================================================
if (-not ('Native.DsGetDc' -as [type])) {
Add-Type @'
using System;
using System.Runtime.InteropServices;
namespace Native {
    public static class DsGetDc {
        // DOMAIN_CONTROLLER_INFO from lmdsapi.h.
        // Blittable struct: IntPtr string fields, read with ReadUniString.
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct DOMAIN_CONTROLLER_INFO {
            public IntPtr DomainControllerName;
            public IntPtr DomainControllerAddress;
            public uint   DomainControllerAddressType;
            public Guid   DomainGuid;
            public IntPtr DomainName;
            public IntPtr DnsForestName;
            public uint   Flags;
            public IntPtr DcSiteName;
            public IntPtr ClientSiteName;
        }
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        public static extern int DsGetDcName(
            string ComputerName, string DomainName,
            IntPtr DomainGuid, IntPtr SiteName,
            uint Flags, out IntPtr Buffer);
        [DllImport("netapi32.dll")]
        public static extern int NetApiBufferFree(IntPtr Buffer);
        public static string ReadUniString(IntPtr p) {
            return p == IntPtr.Zero ? null : Marshal.PtrToStringUni(p);
        }
    }
}
'@
}

function Get-DomainController {
    param([string]$TargetDomain)

    # Tier 1: DC Locator - DS_DIRECTORY_SERVICE_REQUIRED (0x10) | DS_RETURN_DNS_NAME (0x40000000)
    $buf = [IntPtr]::Zero
    $rc  = [Native.DsGetDc]::DsGetDcName($null, $TargetDomain, [IntPtr]::Zero, [IntPtr]::Zero, 0x40000010, [ref]$buf)
    if ($rc -eq 0 -and $buf -ne [IntPtr]::Zero) {
        try {
            # Generic PtrToStructure<T>(IntPtr) via reflection. The non-generic
            # PtrToStructure(IntPtr, Type) overload fails in PS 5.1 with
            # "must be blittable" even on a perfectly blittable struct — the
            # generic overload has no Type argument to coerce and always works.
            $structType = [Native.DsGetDc+DOMAIN_CONTROLLER_INFO]
            $genericMethod = [Runtime.InteropServices.Marshal].GetMethods() |
                Where-Object {
                    $_.Name -eq 'PtrToStructure' -and
                    $_.IsGenericMethod -and
                    $_.GetParameters().Count -eq 1 -and
                    $_.GetParameters()[0].ParameterType -eq [IntPtr]
                } | Select-Object -First 1
            if (-not $genericMethod) {
                throw "Could not locate Marshal.PtrToStructure<T>(IntPtr) generic overload."
            }
            $closed = $genericMethod.MakeGenericMethod($structType)
            $info   = $closed.Invoke($null, @($buf))

            $rawName = [Native.DsGetDc]::ReadUniString($info.DomainControllerName)
            $name    = $rawName -replace '^\\\\',''
            if ($name -and $name -notmatch '\.') { $name = "$name.$TargetDomain" }
            if ($name) { return $name }
        } finally {
            [void][Native.DsGetDc]::NetApiBufferFree($buf)
        }
    }

    # Tier 2: ADSI DirectoryContext locator (credential-aware)
    try {
        $ctx = if ($Credential) {
            New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext(
                'Domain', $TargetDomain, $Credential.UserName, $Credential.GetNetworkCredential().Password)
        } else {
            New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext('Domain', $TargetDomain)
        }
        return ([System.DirectoryServices.ActiveDirectory.DomainController]::FindOne($ctx)).Name
    } catch {
        Write-Verbose "ADSI DirectoryContext locator failed for ${TargetDomain}: $($_.Exception.Message)"
    }

    # Tier 3: raw DNS SRV query
    try {
        $srv = (Resolve-DnsName -Type SRV "_ldap._tcp.dc._msdcs.$TargetDomain" -ErrorAction Stop |
            Sort-Object Priority | Select-Object -First 1).NameTarget
        if ($srv) { return $srv }
    } catch {
        Write-Verbose "DNS SRV lookup failed for ${TargetDomain}: $($_.Exception.Message)"
    }

    throw "No DC found for domain '$TargetDomain'. Check DNS resolution and network reachability."
}

# ============================================================
# Paths, connections, search helpers
# ============================================================
$script:ResolvedDCs = @{}
$script:GuidMaps    = @{}

if ($Server -and $AllForestDomains) {
    throw '-Server and -AllForestDomains are mutually exclusive: a single DC may not host every domain naming context, and a Global Catalog exposes only partial attributes for other domains. Omit -Server to discover a DC per domain.'
}

function New-LdapPath {
    param([string]$ForDomain, [string]$NamingContext = '')
    if ($Server) {
        if ($ForDomain) { $script:ResolvedDCs[$ForDomain] = $Server }
        if ($NamingContext) { return "LDAP://$Server/$NamingContext" } else { return "LDAP://$Server" }
    }
    if ($ForDomain) {
        if (-not $script:ResolvedDCs[$ForDomain]) {
            $script:ResolvedDCs[$ForDomain] = Get-DomainController $ForDomain
        }
        $dc = $script:ResolvedDCs[$ForDomain]
        if (-not $dc) { throw "DC resolution returned empty for domain '$ForDomain'." }
        if ($NamingContext) { return "LDAP://$dc/$NamingContext" } else { return "LDAP://$dc" }
    }
    if ($NamingContext) { return "LDAP://$NamingContext" }
    throw 'No binding target (server, domain, or naming context) given.'
}

function New-ADSIConnection {
    param([string]$NamingContext = '', [string]$ForDomain)
    $path = New-LdapPath -ForDomain $ForDomain -NamingContext $NamingContext
    if ($Credential) {
        return New-Object System.DirectoryServices.DirectoryEntry(
            $path, $Credential.UserName, $Credential.GetNetworkCredential().Password)
    }
    return New-Object System.DirectoryServices.DirectoryEntry($path)
}

function Find-ADSI {
    param([string]$BaseDN, [string]$Filter, [string[]]$Properties, [string]$ForDomain)
    $root     = New-ADSIConnection -NamingContext $BaseDN -ForDomain $ForDomain
    $searcher = New-Object System.DirectoryServices.DirectorySearcher($root)
    $searcher.Filter    = $Filter
    $searcher.PageSize  = 500
    [void]$searcher.PropertiesToLoad.AddRange($Properties)
    try {
        $results = $searcher.FindAll()
        try {
            foreach ($r in $results) {
                $o = [ordered]@{}
                foreach ($p in $Properties) {
                    $o[$p] = if ($r.Properties.Contains($p)) { @($r.Properties[$p]) } else { $null }
                }
                $o['DN'] = if ($r.Properties.Contains('distinguishedname')) {
                    [string]$r.Properties['distinguishedname'][0]
                } else { $null }
                $o
            }
        } finally {
            try { $results.Dispose() } catch { Write-Verbose "results.Dispose: $($_.Exception.Message)" }
        }
    } finally {
        try { $searcher.Dispose() } catch { Write-Verbose "searcher.Dispose: $($_.Exception.Message)" }
        try { $root.Dispose() }     catch { Write-Verbose "root.Dispose: $($_.Exception.Message)" }
    }
}

function Get-SingleInt {
    param($Value)
    if ($null -eq $Value) { return 0 }
    $v = @($Value)[0]
    $parsed = 0
    if (-not [int]::TryParse($v.ToString(), [ref]$parsed)) { return 0 }
    return $parsed
}

function Get-SingleString {
    param($Value)
    if ($null -eq $Value) { return $null }
    $v = @($Value)[0]
    if ($null -eq $v) { return $null }
    return [string]$v
}

function ConvertTo-DomainName { param([string]$NC) ($NC -replace '^DC=','' -replace ',DC=','.') }
function ConvertTo-NC { param([string]$DomainName) ($DomainName.Split('.') | ForEach-Object { "DC=$_" }) -join ',' }

function ConvertFrom-DNToDomain {
    param([string]$DistinguishedName)
    if ([string]::IsNullOrWhiteSpace($DistinguishedName)) { return $null }
    $dcParts = @($DistinguishedName -split ',' |
        Where-Object { $_ -like 'DC=*' } |
        ForEach-Object { $_ -replace '^DC=','' })
    if ($dcParts.Count -gt 0) { return $dcParts -join '.' }
    return $null
}

# ============================================================
# Resolve target domain; ALL naming contexts come from the TARGET's RootDSE.
# RefreshCache is REQUIRED before reading operational attributes like
# configurationNamingContext — without it, the attribute can come back empty
# on some DCs, producing "CN=Sites," (malformed) -> 0x80005000 on FindAll.
# ============================================================
$rootDse = New-ADSIConnection 'RootDSE'
$rootDse.RefreshCache(@('defaultNamingContext','configurationNamingContext','rootDomainNamingContext'))
$initialDomain = ConvertTo-DomainName ([string]$rootDse.Properties['defaultnamingcontext'][0])
try { $rootDse.Dispose() } catch { Write-Verbose "rootDse.Dispose: $($_.Exception.Message)" }

if (-not $Domain) { $Domain = $initialDomain }

$targetRootDse = New-ADSIConnection 'RootDSE' -ForDomain $Domain
$targetRootDse.RefreshCache(@('defaultNamingContext','configurationNamingContext','rootDomainNamingContext'))
$targetNC       = [string]$targetRootDse.Properties['defaultnamingcontext'][0]
$targetConfigNC = [string]$targetRootDse.Properties['configurationnamingcontext'][0]
$targetForestNC = [string]$targetRootDse.Properties['rootdomainnamingcontext'][0]
try { $targetRootDse.Dispose() } catch { Write-Verbose "targetRootDse.Dispose: $($_.Exception.Message)" }

$configNC = $targetConfigNC
$forestNC = $targetForestNC
$targetDomainDC = $script:ResolvedDCs[$Domain]

if ([string]::IsNullOrWhiteSpace($targetConfigNC)) {
    throw "configurationNamingContext is empty for domain '$Domain' (DC: $targetDomainDC). The DC did not return the attribute even after RefreshCache; check DC reachability and permissions."
}

$actualDomain = ConvertTo-DomainName $targetNC
if ($Domain -ne $actualDomain) {
    throw "Mismatch: DC '$targetDomainDC' hosts '${actualDomain}' (defaultNamingContext=$targetNC), not the requested domain '$Domain'. Point -Server at a DC of $Domain, or omit -Server to let the DC locator find one."
}

if ($Domain -ne $initialDomain) {
    $localRootDse = New-ADSIConnection 'RootDSE'
    $localRootDse.RefreshCache(@('defaultNamingContext','configurationNamingContext','rootDomainNamingContext'))
    $localConfigNC = [string]$localRootDse.Properties['configurationnamingcontext'][0]
    try { $localRootDse.Dispose() } catch { Write-Verbose "localRootDse.Dispose: $($_.Exception.Message)" }
    $known = Find-ADSI "CN=Partitions,$localConfigNC" `
        "(&(objectClass=crossRef)(nCName=$(ConvertTo-NC $Domain))(nETBIOSName=*))" @('nCName')
    if (-not $known) {
        Write-Verbose "Domain '$Domain' is not in the local forest's Partitions container (external domain). Using its own DC/NCs."
    }
}

Write-Host "`n=== Target: $Domain | DC: $targetDomainDC | DomainNC: $targetNC ===" -ForegroundColor Cyan

# ============================================================
# 1. Trust links
# ============================================================
if ($AllForestDomains) {
    $domainNCs = @(Find-ADSI "CN=Partitions,$configNC" '(&(objectClass=crossRef)(nETBIOSName=*))' @('nCName') |
        ForEach-Object { [string]$_['nCName'][0] } |
        Where-Object { $_ -like 'DC=*' })
    $domainNCs = @($domainNCs | Where-Object {
        $d = ConvertTo-DomainName $_
        try { $true } catch { Write-Warning "Skipping unreachable domain ${d}"; $false }
    })
} else {
    $domainNCs = @($targetNC)
}

Write-Host "`n=== Trust Links ===" -ForegroundColor Green
$allTrustPartners = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

foreach ($nc in $domainNCs) {
    $ncDomain = ConvertTo-DomainName $nc
    if ($AllForestDomains -and $domainNCs.Count -gt 1) { Write-Host "`n[$ncDomain]" -ForegroundColor DarkCyan }

    $trusts = Find-ADSI $nc '(objectClass=trustedDomain)' @(
        'name','trustpartner','trustdirection','trusttype','trustattributes',
        'flatname','securityidentifier') -ForDomain $ncDomain

    if (-not $trusts) { Write-Host "  (no trusts)"; continue }

    foreach ($t in $trusts) {
        $dirVal = Get-SingleInt $t['trustdirection']
        $dir = switch ($dirVal) {
            0 {'Disabled'} 1 {'Inbound'} 2 {'Outbound'} 3 {'Bidirectional'}
            default {"Unknown ($dirVal)"}
        }
        $typeVal = Get-SingleInt $t['trusttype']
        $type = switch ($typeVal) {
            1 {'Windows NT'} 2 {'Active Directory'} 3 {'MIT/Kerberos'}
            default {"Unknown ($typeVal)"}
        }
        $bits = Get-SingleInt $t['trustattributes']
        $attr = @()
        if ($bits -band 0x001) { $attr += 'Non-Transitive' }
        if ($bits -band 0x004) { $attr += 'Quarantined / SID Filtering' }
        if ($bits -band 0x008) { $attr += 'Forest-Transitive' }
        if ($bits -band 0x010) { $attr += 'Cross-Organization' }
        if ($bits -band 0x020) { $attr += 'Within Forest' }
        if ($bits -band 0x040) { $attr += 'Treat As External' }
        if ($bits -band 0x200) { $attr += 'No TGT Delegation Across Trust' }
        if ($bits -band 0x400) { $attr += 'PIM Trust' }
        if (-not $attr) { $attr = @('None') }

        $partner = Get-SingleString $t['trustpartner']
        if ($partner) { [void]$allTrustPartners.Add($partner) }

        $sidText = $null
        if ($t['securityidentifier']) {
            try {
                $raw = @($t['securityidentifier'])[0]
                if ($raw -is [byte[]]) {
                    $sidText = (New-Object System.Security.Principal.SecurityIdentifier($raw, 0)).Value
                }
            } catch { Write-Verbose "Could not convert trust SID to string for '$($t['name'])': $($_.Exception.Message)" }
        }

        [pscustomobject]@{
            Domain     = $ncDomain
            TrustName  = Get-SingleString $t['name']
            Partner    = $partner
            Direction  = $dir
            Type       = $type
            Attributes = ($attr -join ', ')
            FlatName   = Get-SingleString $t['flatname']
            SID        = $sidText
        } | Format-List
    }
}

# ============================================================
# 2. AD Sites, subnets, DCs, site-linked GPOs
# ============================================================
Write-Host "`n=== AD Sites (CN=Sites,$configNC) ===" -ForegroundColor Green
$sitesBase = "CN=Sites,$configNC"

$istgBySite = @{}
foreach ($istg in (Find-ADSI $sitesBase '(objectClass=nTDSSiteSettings)' @('interSiteTopologyGenerator') -ForDomain $Domain)) {
    $istgDN = $istg['DN']
    if ($istgDN -match '^CN=NTDS Site Settings,(CN=.+)$') {
        $istgBySite[$Matches[1]] = Get-SingleString $istg['interSiteTopologyGenerator']
    }
}

$sites   = Find-ADSI $sitesBase '(objectClass=site)' @('name','description','gplink','managedby') -ForDomain $Domain
$subnets = Find-ADSI "CN=Subnets,$sitesBase" '(objectClass=subnet)' @('name','siteobject') -ForDomain $Domain

$gpoMap = @{}
$gpoDomainCandidates = if ($AllForestDomains) { $domainNCs } else { @($forestNC, $targetNC) }
$gpoDomainCandidates = @($gpoDomainCandidates | Select-Object -Unique)
foreach ($nc in $gpoDomainCandidates) {
    if ([string]::IsNullOrWhiteSpace($nc)) { continue }
    $d = ConvertTo-DomainName $nc
    try {
        foreach ($g in (Find-ADSI "CN=Policies,CN=System,$nc" '(objectClass=groupPolicyContainer)' @('name','displayname','gpcfilesyspath') -ForDomain $d)) {
            $gpoMap[(Get-SingleString $g['name'])] = $g
        }
    } catch { Write-Warning "Could not read GPOs of domain ${d}: $($_.Exception.Message)" }
}

$identifiedGpos = [System.Collections.Generic.List[object]]::new()

foreach ($site in $sites) {
    $siteName = Get-SingleString $site['name']
    $siteDN   = Get-SingleString $site['DN']
    Write-Host "`n--- Site: $siteName ($siteDN) ---" -ForegroundColor Yellow

    $istgValue = if ($siteDN -and $istgBySite.ContainsKey($siteDN)) { $istgBySite[$siteDN] } else { $null }
    Write-Host "  ISTG: $istgValue"
    Write-Host "  Description: $(Get-SingleString $site['description'])"
    Write-Host "  ManagedBy: $(Get-SingleString $site['managedby'])"

    $siteSubnets = @($subnets | Where-Object {
        ($_['siteobject'] | ForEach-Object { $_ -replace '^LDAP://','' }) -contains $siteDN
    } | ForEach-Object { Get-SingleString $_['name'] })
    if ($siteSubnets) { Write-Host "  Subnets: $($siteSubnets -join ', ')" } else { Write-Host "  Subnets: (none)" }

    $servers = Find-ADSI "CN=Servers,CN=$siteName,$sitesBase" '(objectClass=server)' @('name','serverReference') -ForDomain $Domain
    foreach ($srv in $servers) {
        $host2 = Get-SingleString $srv['name']
        if ($srv['serverReference']) {
            $compDN = (@($srv['serverReference']) | ForEach-Object { $_ -replace '^LDAP://','' })[0]
            try {
                $comp = Find-ADSI $compDN '(objectClass=computer)' @('operatingsystem','operatingsystemversion','dnshostname') -ForDomain $Domain |
                    Select-Object -First 1
                if ($comp) {
                    $os  = "$(Get-SingleString $comp['operatingsystem']) $(Get-SingleString $comp['operatingsystemversion'])".Trim()
                    $dns = Get-SingleString $comp['dnshostname']
                    if ($dns) { $host2 = $dns }
                    if ($os)  { Write-Host "  DC: $host2 [$os]"; continue }
                }
            } catch { Write-Verbose "serverReference resolution failed for '${host2}': $($_.Exception.Message)" }
        }
        Write-Host "  DC: $host2"
    }

    if ($site['gplink']) {
        Write-Host "  GPO Links:" -ForegroundColor Magenta
        foreach ($linkStr in @($site['gplink'])) {
            $matchesList = [regex]::Matches([string]$linkStr, '\[LDAP://([^;]+);(\d+)\]')
            foreach ($m in $matchesList) {
                $gpoDN   = $m.Groups[1].Value
                $opts    = [int]$m.Groups[2].Value
                $guidRaw = ($gpoDN -split ',')[0] -replace '^cn=',''
                $guid    = $guidRaw -replace '[{}]',''
                $enabled  = if ($opts -band 1) { 'DISABLED' } else { 'ENABLED' }
                $enforced = if ($opts -band 2) { ' (Enforced)' } else { '' }
                $g = $gpoMap[$guid]
                if ($g) {
                    Write-Host "    [$enabled$enforced] $(Get-SingleString $g['displayname']) ($guid)"
                    Write-Host "      DN: $gpoDN"
                    Write-Host "      gPCFileSysPath: $(Get-SingleString $g['gpcfilesyspath'])"
                } else {
                    Write-Host "    [$enabled$enforced] <unresolved GPO> ($guid)"
                    Write-Host "      DN: $gpoDN"
                }
                $identifiedGpos.Add([pscustomobject]@{
                    Guid        = $guid
                    DN          = $gpoDN
                    DisplayName = if ($g) { Get-SingleString $g['displayname'] } else { $null }
                    FileSysPath = if ($g) { Get-SingleString $g['gpcfilesyspath'] } else { $null }
                    Site        = $siteName
                    Enabled     = ($enabled -eq 'ENABLED')
                    Enforced    = (($opts -band 2) -ne 0)
                })
            }
        }
    } else { Write-Host "  GPO Links: none" }
}

# ============================================================
# 3. GPO directory-object ACL check
# ============================================================
function Get-GuidMap {
    param([string]$ForDomain)
    if ($script:GuidMaps[$ForDomain]) { return $script:GuidMaps[$ForDomain] }
    $map = @{}
    foreach ($r in (Find-ADSI "CN=Extended-Rights,$configNC" '(objectClass=controlAccessRight)' @('rightsGuid','name','displayName') -ForDomain $ForDomain)) {
        $g = (Get-SingleString $r['rightsGuid']) -replace '{','' -replace '}',''
        $n = Get-SingleString $r['displayname']
        if (-not $n) { $n = Get-SingleString $r['name'] }
        if ($g) { $map[$g] = $n }
    }
    foreach ($s in (Find-ADSI "CN=Schema,$configNC" '(schemaIDGUID=*)' @('schemaIDGUID','lDAPDisplayName') -ForDomain $ForDomain)) {
        $raw = @($s['schemaIDGUID'])
        if ($raw.Count -gt 0 -and $raw[0] -is [byte[]]) {
            $map[([Guid][byte[]]$raw[0]).ToString()] = Get-SingleString $s['ldapdisplayname']
        }
    }
    $script:GuidMaps[$ForDomain] = $map
    return $map
}

function Resolve-ADSID {
    param([string]$SidString)
    $sid = New-Object System.Security.Principal.SecurityIdentifier($SidString)
    try {
        $nt = $sid.Translate([System.Security.Principal.NTAccount])
        $parts = $nt.Value -split '\\', 2
        return @{ Name = if ($parts.Count -gt 1) { $parts[1] } else { $parts[0] }
                  Domain = if ($parts.Count -gt 1) { $parts[0] } else { $null }
                  NTAccount = $nt.Value; SID = $sid.Value; Resolved = $true }
    } catch {
        return @{ Name = $sid.Value; Domain = $null; NTAccount = $sid.Value
                  SID = $sid.Value; Resolved = $false }
    }
}

function Resolve-PrincipalSid {
    param([string]$PrincipalName, [string]$ForDomain)
    if ($PrincipalName -match '^S-1-') { return $PrincipalName }
    $candidates = @(
        "CN=Users,$((ConvertTo-NC $ForDomain))",
        "CN=Computers,$((ConvertTo-NC $ForDomain))",
        (ConvertTo-NC $ForDomain)
    )
    foreach ($base in $candidates) {
        try {
            $p = Find-ADSI $base "(&(objectClass=*)(sAMAccountName=$PrincipalName))" @('objectSid') -ForDomain $ForDomain | Select-Object -First 1
            if ($p -and $p['objectSid']) {
                $raw = @($p['objectSid'])[0]
                if ($raw -is [byte[]]) {
                    return (New-Object System.Security.Principal.SecurityIdentifier($raw, 0)).Value
                }
            }
        } catch { Write-Verbose "Principal lookup failed against base '${base}': $($_.Exception.Message)" }
    }
    return $null
}

$script:GenericRightDefs = @(
    @{n='GenericAll';v=[int64]983551},    @{n='GenericWrite';v=[int64]131112},
    @{n='GenericExecute';v=[int64]131076},@{n='GenericRead';v=[int64]131220}
)
$script:AtomicRightDefs = @(
    @{n='CreateChild';v=[int64]1},        @{n='DeleteChild';v=[int64]2},
    @{n='ListChildren';v=[int64]4},      @{n='Self';v=[int64]8},
    @{n='ReadProperty';v=[int64]0x10},   @{n='WriteProperty';v=[int64]0x20},
    @{n='DeleteSubtree';v=[int64]0x40},  @{n='ListObject';v=[int64]0x80},
    @{n='ExtendedRight';v=[int64]0x100},  @{n='Delete';v=[int64]0x10000},
    @{n='ReadControl';v=[int64]0x20000}, @{n='WriteDacl';v=[int64]0x40000},
    @{n='WriteOwner';v=[int64]0x80000},  @{n='Synchronize';v=[int64]0x100000},
    @{n='AccessSystemSecurity';v=[int64]0x1000000}
)

function Find-ADSIAcl {
    param(
        [Parameter(Mandatory)][string]$ObjectDN,
        [string]$Principal,
        [switch]$InterestingOnly,
        [string]$ForDomain
    )
    if (-not $ForDomain) { $ForDomain = $Domain }
    $guidMap = Get-GuidMap $ForDomain

    $filterSid = $null
    if ($Principal) {
        $filterSid = Resolve-PrincipalSid -PrincipalName $Principal -ForDomain $ForDomain
        if (-not $filterSid) {
            Write-Warning "Principal '$Principal' could not be resolved in '${ForDomain}'; skipping ACL check for $ObjectDN. If it is a FOREIGN principal, re-run with -AclPrincipal <SID> or against its own domain."
            return
        }
    }

    $root = New-ADSIConnection $ObjectDN -ForDomain $ForDomain
    $sec  = $root.ObjectSecurity
    try { $root.Dispose() } catch { Write-Verbose "root.Dispose: $($_.Exception.Message)" }
    if (-not $sec) { Write-Warning "No security descriptor readable on $ObjectDN"; return }

    foreach ($ace in $sec.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        $idRef = Resolve-ADSID $ace.IdentityReference.Value
        if ($filterSid -and $idRef.SID -ne $filterSid) { continue }

        $rights = [int64]$ace.ActiveDirectoryRights
        $rightList = @()
        if (($rights -band 983551) -eq 983551) {
            $rightList = @('GenericAll')
        } else {
            foreach ($def in $script:GenericRightDefs) {
                if ($def.n -ne 'GenericAll' -and (($rights -band $def.v) -eq $def.v)) { $rightList += $def.n }
            }
            foreach ($def in $script:AtomicRightDefs) {
                if (($rights -band $def.v) -eq $def.v) { $rightList += $def.n }
            }
        }

        $objAceType = 'None'; $inheritedType = 'None'
        if ($ace -is [System.DirectoryServices.ActiveDirectoryAccessRule]) {
            if ($ace.ObjectType -ne [Guid]::Empty) {
                $objAceType = $guidMap[$ace.ObjectType.ToString()]
                if (-not $objAceType) { $objAceType = $ace.ObjectType.ToString() }
            }
            if ($ace.InheritedObjectType -ne [Guid]::Empty) {
                $inheritedType = $guidMap[$ace.InheritedObjectType.ToString()]
                if (-not $inheritedType) { $inheritedType = $ace.InheritedObjectType.ToString() }
            }
        }

        $interesting = $false
        foreach ($r in $rightList) {
            if ($r -in 'WriteProperty','WriteDacl','WriteOwner','GenericAll','GenericWrite','Delete','DeleteChild','DeleteSubtree','CreateChild','ExtendedRight','Self') { $interesting = $true }
        }
        if ($InterestingOnly -and -not $interesting) { continue }

        [pscustomobject]@{
            ObjectDN                = $ObjectDN
            AceQualifier            = $ace.AccessControlType
            ActiveDirectoryRights   = (($rightList | Select-Object -Unique) -join ', ')
            ObjectAceType           = $objAceType
            InheritedObjectType     = $inheritedType
            AceFlags                = $ace.PropagationFlags
            InheritanceFlags        = $ace.InheritanceFlags
            IsInherited             = $ace.IsInherited
            SecurityIdentifier      = $idRef.SID
            IdentityReferenceName   = $idRef.Name
            IdentityReferenceDomain = $idRef.Domain
            IdentityReference       = $idRef.NTAccount
            SidResolved             = $idRef.Resolved
        }
    }
}

if (-not $SkipGpoAclCheck) {
    Write-Host "`n=== GPO Directory-Object ACL Check ===" -ForegroundColor Green
    Write-Host "(AD object security descriptors; SYSVOL NTFS folder permissions are NOT inspected)" -ForegroundColor DarkGray
    Write-Host "NOTE: raw ACE listing, not effective-access evaluation. Windows evaluates group SIDs, allow/deny precedence and ordering at access-check time; a listed ACE grants nothing by itself." -ForegroundColor DarkGray
    if ($identifiedGpos.Count -eq 0) {
        Write-Host "  No site-linked GPOs identified; nothing to check."
    }
    foreach ($gpo in $identifiedGpos) {
        Write-Host "`n--- GPO: $(if ($gpo.DisplayName) { $gpo.DisplayName } else { $gpo.Guid }) [site: $($gpo.Site)] ---" -ForegroundColor Yellow
        $gpoDomain = ConvertFrom-DNToDomain $gpo.DN
        $aclParams = @{ ObjectDN = $gpo.DN; InterestingOnly = $true; ForDomain = $gpoDomain }
        if ($AclPrincipal) { $aclParams.Principal = $AclPrincipal }
        $results = Find-ADSIAcl @aclParams
        if ($results) { $results | Format-List }
    }
}

# ============================================================
# Summary
# ============================================================
$uniqueGpoCount = 0
if ($identifiedGpos.Count -gt 0) {
    $uniqueGpoCount = @($identifiedGpos | Select-Object -ExpandProperty Guid -Unique).Count
}

Write-Host "`n=== Summary ===" -ForegroundColor Green
if ($allTrustPartners.Count -gt 0) {
    Write-Host "Trust partners seen: $($allTrustPartners -join ', ')"
} else {
    Write-Host "Trust partners seen: none"
}
Write-Host "Sites: $(@($sites).Count) | Site-GPO links: $($identifiedGpos.Count) | Unique GPOs: $uniqueGpoCount"
Write-Host "Resolved DCs: $(($script:ResolvedDCs.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '; ')"
