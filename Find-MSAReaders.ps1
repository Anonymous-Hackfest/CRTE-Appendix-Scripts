# Universal Managed Service Account & dMSA Reader Enumeration
function Find-MSAReaders {
    param(
        [string]$MSAName = "*",           # Default to all MSAs
        [string]$MSAType = "All",         # All, gMSA, sMSA, dMSA, Standard
        [switch]$ShowAll,                 # Show all principals (even low RIDs)
        [switch]$ResolveNames,            # Resolve SIDs to account names
        [switch]$ExportCSV,               # Export results to CSV
        [string]$OutputPath = "MSA_Report.csv",  # CSV output path
        [switch]$CheckBadSuccessor,       # Check for BadSuccessor attack indicators
        [switch]$Detailed                 # Show detailed attribute information
    )
    
    # Initialize results collection
    $results = @()
    $badSuccessorDetections = @()
    
    # Define status messages
    $statusMessages = @{
        "Found" = "[+] Found: {0} MSA(s)`n"
        "Error" = "[!] Error: {0}"
        "Export" = "[+] Report exported to: {0}"
        "Target" = "[*] Target: {0}"
    }
    
    Write-Host "`nMSA/dMSA Enumeration Tool" -ForegroundColor White
    Write-Host ("=" * 40) -ForegroundColor White
    
    $searcher = New-Object System.DirectoryServices.DirectorySearcher
    $searcher.PageSize = 1000
    
    # Build filter based on MSA type
    $filterParts = @()
    $targetDescription = ""
    
    switch ($MSAType.ToLower()) {
        "gmsa" {
            $filterParts += "(objectClass=msDS-GroupManagedServiceAccount)"
            $targetDescription = "Group Managed Service Accounts (gMSA)"
            Write-Host ($statusMessages["Target"] -f $targetDescription) -ForegroundColor Yellow
        }
        "smsa" {
            $filterParts += "(objectClass=msDS-ManagedServiceAccount)"
            $targetDescription = "Standalone Managed Service Accounts (sMSA)"
            Write-Host ($statusMessages["Target"] -f $targetDescription) -ForegroundColor Yellow
        }
        "dmsa" {
            $filterParts += "(objectClass=msDS-DelegatedManagedServiceAccount)"
            $targetDescription = "Delegated Managed Service Accounts (dMSA)"
            Write-Host ($statusMessages["Target"] -f $targetDescription) -ForegroundColor Yellow
        }
        "all" {
            $filterParts += "(objectClass=msDS-GroupManagedServiceAccount)"
            $filterParts += "(objectClass=msDS-ManagedServiceAccount)"
            $filterParts += "(objectClass=msDS-DelegatedManagedServiceAccount)"
            $targetDescription = "All Managed Service Accounts (gMSA, sMSA, dMSA)"
            Write-Host ($statusMessages["Target"] -f $targetDescription) -ForegroundColor Yellow
        }
        "standard" {
            $filterParts += "(objectClass=msDS-GroupManagedServiceAccount)"
            $filterParts += "(objectClass=msDS-ManagedServiceAccount)"
            $targetDescription = "Standard MSA (gMSA, sMSA)"
            Write-Host ($statusMessages["Target"] -f $targetDescription) -ForegroundColor Yellow
        }
        default {
            $filterParts += "(objectClass=msDS-GroupManagedServiceAccount)"
            $filterParts += "(objectClass=msDS-ManagedServiceAccount)"
            $filterParts += "(objectClass=msDS-DelegatedManagedServiceAccount)"
            $targetDescription = "All Managed Service Accounts (gMSA, sMSA, dMSA)"
            Write-Host ($statusMessages["Target"] -f $targetDescription) -ForegroundColor Yellow
        }
    }
    
    # Add name filter if specified
    if ($MSAName -ne "*") {
        if (-not $MSAName.EndsWith('$')) { $MSAName += '$' }
        $filter = "(&(|$($filterParts -join '')($(sAMAccountName=$MSAName))))"
    } else {
        $filter = "(|$($filterParts -join ''))"
    }
    
    $searcher.Filter = $filter
    
    # Properties to load - expanded for dMSA
    $props = @(
        "sAMAccountName",
        "distinguishedName",
        "description",
        "whenCreated",
        "whenChanged",
        "objectClass",
        "msDS-GroupMSAMembership",
        "msDS-HostServiceAccount",
        "userAccountControl",
        "servicePrincipalName",
        "managedBy",
        # dMSA specific properties
        "msDS-DelegatedMSAState",
        "msDS-ManagedAccountPrecededByLink",
        "msDS-SupportedEncryptionTypes",
        "msDS-SupersededManagedAccountLink",
        "msDS-SupersededServiceAccountState"
    )
    
    foreach ($prop in $props) {
        $searcher.PropertiesToLoad.Add($prop) | Out-Null
    }
    
    try {
        $msaResults = $searcher.FindAll()
        $totalMSAs = $msaResults.Count
        Write-Host ($statusMessages["Found"] -f $totalMSAs) -ForegroundColor Green
    } catch {
        Write-Host ($statusMessages["Error"] -f $_) -ForegroundColor Red
        return
    }
    
    $counter = 0
    foreach ($msaResult in $msaResults) {
        $counter++
        $msa = $msaResult.Properties['sAMAccountName'][0]
        $dn = $msaResult.Properties['distinguishedName'][0]
        $objectClass = $msaResult.Properties['objectClass']
        
        # Determine MSA type
        $msaType = if ($objectClass -contains 'msDS-GroupManagedServiceAccount') { "gMSA" } 
                   elseif ($objectClass -contains 'msDS-DelegatedManagedServiceAccount') { "dMSA" }
                   else { "sMSA" }
        
        # Get account status
        $accountStatus = "Active"
        if ($msaResult.Properties.Contains('userAccountControl')) {
            $uac = $msaResult.Properties['userAccountControl'][0]
            if ($uac -band 0x0002) { $accountStatus = "Disabled" }
        }
        
        # Get SPNs
        $spns = @()
        if ($msaResult.Properties.Contains('servicePrincipalName')) {
            $spns = $msaResult.Properties['servicePrincipalName']
        }
        
        # Initialize result object
        $result = [PSCustomObject]@{
            MSA_Name = $msa
            MSA_Type = $msaType
            Status = $accountStatus
            DistinguishedName = $dn
            SPN_Count = $spns.Count
            SPNs = ($spns -join "; ")
            Created = $null
            Modified = $null
            Description = $null
            Principals = @()
            HostAccounts = @()
            ManagedBy = $null
            # dMSA specific
            DelegatedState = $null
            PrecededByLink = $null
            EncryptionTypes = $null
            SupersededLink = $null
            SupersededState = $null
            BadSuccessorIndicators = @()
            IsBadSuccessor = $false
        }
        
        # Add creation date
        if ($msaResult.Properties.Contains('whenCreated')) {
            $result.Created = $msaResult.Properties['whenCreated'][0]
        }
        
        # Add modification date
        if ($msaResult.Properties.Contains('whenChanged')) {
            $result.Modified = $msaResult.Properties['whenChanged'][0]
        }
        
        # Add description
        if ($msaResult.Properties.Contains('description')) {
            $result.Description = $msaResult.Properties['description'][0]
        }
        
        # Output header - dMSA always white
        Write-Host ("[{0}/{1}] {2} : {3}" -f $counter, $totalMSAs, $msaType, $msa) -ForegroundColor White
        Write-Host ("-" * 50) -ForegroundColor Gray
        
        # Display basic properties
        $displayProps = @(
            @{Label="DN"; Value=$dn},
            @{Label="Status"; Value=$accountStatus},
            @{Label="Created"; Value=$result.Created},
            @{Label="Modified"; Value=$result.Modified}
        )
        
        if ($result.Description) {
            $displayProps += @{Label="Description"; Value=$result.Description}
        }
        
        if ($spns.Count -gt 0) {
            $displayProps += @{Label="SPNs"; Value=("{0} total" -f $spns.Count)}
            if ($Detailed) {
                foreach ($spn in $spns) {
                    $displayProps += @{Label="  -"; Value=$spn}
                }
            }
        }
        
        # Display properties with consistent formatting
        foreach ($prop in $displayProps) {
            Write-Host ("  {0,-12}: {1}" -f $prop.Label, $prop.Value) -ForegroundColor Gray
        }
        
        # ==================== dMSA Specific Checks ====================
        if ($msaType -eq "dMSA") {
            Write-Host "  [*] dMSA Attributes:" -ForegroundColor Yellow
            
            # Check msDS-DelegatedMSAState
            if ($msaResult.Properties.Contains('msDS-DelegatedMSAState')) {
                $state = $msaResult.Properties['msDS-DelegatedMSAState'][0]
                $result.DelegatedState = $state
                
                $stateDesc = switch ($state) {
                    0 { "Not started" }
                    1 { "Started" }
                    2 { "Completed" }
                    default { ("Unknown ({0})" -f $state) }
                }
                Write-Host ("    {0,-12}: {1} ({2})" -f "State", $state, $stateDesc) -ForegroundColor Gray
                
                if ($state -eq 2) {
                    $result.BadSuccessorIndicators += "State=2 (Completed)"
                }
            } else {
                Write-Host "    State       : Not set" -ForegroundColor Gray
            }
            
            # Check msDS-ManagedAccountPrecededByLink
            if ($msaResult.Properties.Contains('msDS-ManagedAccountPrecededByLink')) {
                $precededBy = $msaResult.Properties['msDS-ManagedAccountPrecededByLink'][0]
                $result.PrecededByLink = $precededBy
                Write-Host ("    {0,-12}: {1}" -f "PrecededBy", $precededBy) -ForegroundColor Gray
                
                # Check if target is privileged
                try {
                    $target = [ADSI]"LDAP://$precededBy"
                    $targetProps = @{
                        "objectClass" = $target.Properties.Item("objectClass").Value
                        "adminCount" = $target.Properties.Item("adminCount").Value
                        "cn" = $target.Properties.Item("cn").Value
                    }
                    if ($target.Properties.Item("adminCount").Value -eq 1) {
                        $result.BadSuccessorIndicators += ("Privileged target: {0}" -f $target.Properties.Item('cn').Value)
                    }
                } catch {
                    # Silently skip resolution errors
                }
                
                # Check for mutual relationship (BadSuccessor attack)
                if ($CheckBadSuccessor -or $Detailed) {
                    try {
                        $target = [ADSI]"LDAP://$precededBy"
                        $reverseLink = $target.Properties.Item("msDS-SupersededManagedAccountLink").Value
                        $targetState = $target.Properties.Item("msDS-SupersededServiceAccountState").Value
                        
                        if ($reverseLink) {
                            $result.SupersededLink = $reverseLink
                            Write-Host ("    {0,-12}: {1}" -f "Superseded", $reverseLink) -ForegroundColor Gray
                            
                            if ($reverseLink -eq $dn) {
                                $result.BadSuccessorIndicators += "Mutual link established"
                                
                                if ($targetState -eq 2) {
                                    $result.IsBadSuccessor = $true
                                    $result.BadSuccessorIndicators += "COMPLETE ATTACK: Both sides have state=2"
                                    
                                    # Add to detection list
                                    $badSuccessorDetections += [PSCustomObject]@{
                                        dMSA = $msa
                                        Target = $precededBy
                                        DetectionDate = Get-Date
                                        Risk = "HIGH"
                                        Details = "Complete BadSuccessor configuration detected"
                                    }
                                } else {
                                    $result.BadSuccessorIndicators += "Partial attack: Mutual link only"
                                }
                            }
                        } else {
                            $result.BadSuccessorIndicators += "One-way link only (pre-patch attack pattern?)"
                        }
                    } catch {
                        # Target might not be a user object
                    }
                }
            } else {
                Write-Host "    PrecededBy  : Not set" -ForegroundColor Gray
            }
            
            # Check msDS-SupportedEncryptionTypes
            if ($msaResult.Properties.Contains('msDS-SupportedEncryptionTypes')) {
                $enc = $msaResult.Properties['msDS-SupportedEncryptionTypes'][0]
                $result.EncryptionTypes = $enc
                
                $encDesc = switch ($enc) {
                    28 { "RC4 + AES128 + AES256" }
                    24 { "AES128 + AES256" }
                    8  { "RC4 only" }
                    4  { "AES128 only" }
                    16 { "AES256 only" }
                    default { ("Unknown ({0})" -f $enc) }
                }
                Write-Host ("    {0,-12}: {1} ({2})" -f "Encryption", $enc, $encDesc) -ForegroundColor Gray
                
                if ($enc -band 8) { # RC4 enabled
                    $result.BadSuccessorIndicators += "RC4 encryption enabled"
                }
            }
            
            # Check if dMSA has SPNs (unusual)
            if ($spns.Count -gt 0) {
                $result.BadSuccessorIndicators += "dMSA has SPNs"
            }
        }
        
        # ==================== gMSA Enumeration ====================
        if ($msaType -eq "gMSA") {
            if ($msaResult.Properties.Contains('msDS-GroupMSAMembership')) {
                $bytes = $msaResult.Properties['msDS-GroupMSAMembership'][0]
                
                # Parse SIDs from binary data
                $sids = @()
                for ($i = 0; $i -le $bytes.Length - 28; $i++) {
                    if ($bytes[$i] -eq 1 -and $bytes[$i+1] -eq 5 -and $bytes[$i+7] -eq 5) {
                        $offset = $i + 8
                        $subs = @()
                        for ($j = 0; $j -lt 5; $j++) {
                            if ($offset + 4 -le $bytes.Length) {
                                $subs += [BitConverter]::ToUInt32($bytes, $offset)
                                $offset += 4
                            }
                        }
                        if ($subs.Count -eq 5) {
                            $sid = ("S-1-5-{0}" -f ($subs -join '-'))
                            $rid = $subs[4]
                            if (($ShowAll -or $rid -gt 1000) -and $sids -notcontains $sid) {
                                $sids += $sid
                            }
                        }
                    }
                }
                
                if ($sids.Count -gt 0) {
                    Write-Host ("  Principals  : {0}" -f $sids.Count) -ForegroundColor Gray
                    
                    # Resolve SIDs if requested
                    foreach ($sid in $sids) {
                        $principalInfo = $sid
                        
                        if ($ResolveNames) {
                            $resolver = New-Object System.DirectoryServices.DirectorySearcher
                            $resolver.Filter = ("(objectSid={0})" -f $sid)
                            $resolver.PropertiesToLoad.Add("sAMAccountName") | Out-Null
                            $resolver.PropertiesToLoad.Add("userAccountControl") | Out-Null
                            $resolver.PropertiesToLoad.Add("servicePrincipalName") | Out-Null
                            $resolver.PropertiesToLoad.Add("adminCount") | Out-Null
                            
                            $account = $resolver.FindOne()
                            
                            if ($account) {
                                $name = $account.Properties['sAMAccountName'][0]
                                $principalInfo = ("{0} ({1})" -f $name, $sid)
                                
                                # Check if principal is privileged
                                if ($account.Properties.Contains('adminCount')) {
                                    if ($account.Properties['adminCount'][0] -eq 1) {
                                        $principalInfo += " [PRIVILEGED]"
                                    }
                                }
                                
                                # Check if principal is kerberoastable
                                if ($account.Properties.Contains('servicePrincipalName')) {
                                    $principalInfo += " [KERBEROASTABLE]"
                                }
                                
                                # Check if principal is disabled
                                if ($account.Properties.Contains('userAccountControl')) {
                                    $uac = $account.Properties['userAccountControl'][0]
                                    if ($uac -band 0x0002) {
                                        $principalInfo += " [DISABLED]"
                                    }
                                }
                            }
                        }
                        
                        Write-Host ("    - {0}" -f $principalInfo) -ForegroundColor Gray
                        $result.Principals += $principalInfo
                    }
                } else {
                    Write-Host "  Principals  : None found" -ForegroundColor Gray
                }
            }
        }
        
        # ==================== sMSA Enumeration ====================
        if ($msaType -eq "sMSA") {
            if ($msaResult.Properties.Contains('msDS-HostServiceAccount')) {
                $hosts = $msaResult.Properties['msDS-HostServiceAccount']
                Write-Host ("  Hosts       : {0}" -f $hosts.Count) -ForegroundColor Gray
                foreach ($host in $hosts) {
                    Write-Host ("    - {0}" -f $host) -ForegroundColor Gray
                    $result.HostAccounts += $host
                }
            }
            
            if ($msaResult.Properties.Contains('managedBy')) {
                $result.ManagedBy = $msaResult.Properties['managedBy'][0]
                Write-Host ("  Managed By  : {0}" -f $result.ManagedBy) -ForegroundColor Gray
            }
        }
        
        Write-Host ""
        $results += $result
    }
    
    # ==================== BadSuccessor Attack Summary ====================
    if ($badSuccessorDetections.Count -gt 0) {
        Write-Host "`n" + ("=" * 60) -ForegroundColor Yellow
        Write-Host "  [!] BADSUCCESSOR ATTACK DETECTION SUMMARY" -ForegroundColor Red
        Write-Host ("=" * 60) -ForegroundColor Yellow
        
        Write-Host "`nThe following dMSA(s) have been configured with a complete" -ForegroundColor White
        Write-Host "BadSuccessor attack pattern (mutual link + state=2 on both sides):`n" -ForegroundColor White
        
        foreach ($detection in $badSuccessorDetections) {
            Write-Host "  dMSA      : $($detection.dMSA)" -ForegroundColor Yellow
            Write-Host "  Target    : $($detection.Target)" -ForegroundColor Yellow
            Write-Host "  Risk      : $($detection.Risk)" -ForegroundColor Red
            Write-Host "  Details   : $($detection.Details)" -ForegroundColor Gray
            Write-Host ("-" * 40) -ForegroundColor Gray
        }
   
        
        Write-Host "`n" + ("=" * 60) -ForegroundColor Yellow
    }
    
    # Export to CSV if requested
    if ($ExportCSV) {
        $exportData = $results | Select-Object MSA_Name, MSA_Type, Status, SPN_Count, Created, Modified, Description, 
            @{N='Principals';E={$_.Principals -join "; "}}, 
            @{N='HostAccounts';E={$_.HostAccounts -join "; "}}, 
            ManagedBy,
            DelegatedState,
            @{N='PrecededByLink';E={$_.PrecededByLink}},
            @{N='SupersededLink';E={$_.SupersededLink}},
            @{N='BadSuccessorIndicators';E={$_.BadSuccessorIndicators -join "; "}},
            @{N='IsBadSuccessor';E={$_.IsBadSuccessor}}
        
        $exportData | Export-Csv -Path $OutputPath -NoTypeInformation
        Write-Host ($statusMessages["Export"] -f $OutputPath) -ForegroundColor Green
    }
    
    # Summary
    Write-Host "`nSummary:" -ForegroundColor White
    Write-Host ("=" * 50) -ForegroundColor White
    
    $summaryData = @(
        @{Label="Total MSAs"; Value=$totalMSAs},
        @{Label="gMSAs"; Value=$(($results | Where-Object {$_.MSA_Type -eq 'gMSA'}).Count)},
        @{Label="sMSAs"; Value=$(($results | Where-Object {$_.MSA_Type -eq 'sMSA'}).Count)},
        @{Label="dMSAs"; Value=$(($results | Where-Object {$_.MSA_Type -eq 'dMSA'}).Count)},
        @{Label="Active"; Value=$(($results | Where-Object {$_.Status -eq 'Active'}).Count)},
        @{Label="Disabled"; Value=$(($results | Where-Object {$_.Status -eq 'Disabled'}).Count)},
        @{Label="With SPNs"; Value=$(($results | Where-Object {$_.SPN_Count -gt 0}).Count)}
    )
    
    if ($badSuccessorDetections.Count -gt 0) {
        $summaryData += @{Label="[!] BadSuccessor"; Value=$badSuccessorDetections.Count}
    }
    
    foreach ($item in $summaryData) {
        $color = if ($item.Label -match "BadSuccessor") { "Red" } else { "White" }
        Write-Host ("{0,-15}: {1}" -f $item.Label, $item.Value) -ForegroundColor $color
    }
    
    Write-Host ("`nSID Resolution : {0}" -f $(if ($ResolveNames) { "Enabled" } else { "Disabled (use -ResolveNames)" })) -ForegroundColor Gray
    Write-Host ""
}

# ==================== Run Examples ====================

# Run for all MSA types with name resolution and BadSuccessor detection
Find-MSAReaders -MSAType "All" -ResolveNames -CheckBadSuccessor
