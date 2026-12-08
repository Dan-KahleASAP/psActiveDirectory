<#
.SYNOPSIS
    AD / DNS / DHCP admin tool for Entra-joined (Intune) workstations.

.DESCRIPTION
    The Microsoft RSAT consoles (ADUC, DNS, DHCP...) use the identity you signed in to Windows with.
    On an Entra-joined PC that signs in with Windows Hello, that identity often cannot authenticate to
    on-prem AD, so the consoles fail.

    This tool never uses the signed-in identity. You give it an on-prem admin account once per run and:
      * the AD, DNS and DHCP tabs run every command on the servers over PowerShell remoting (WinRM)
        with those credentials, so no RSAT is needed on this PC for them;
      * the Consoles tab opens the normal Microsoft consoles with those credentials for all network
        access (the same thing "runas /netonly" does, without typing the password in a console).

    The Active Directory tab works like "Active Directory Users and Computers": a container tree on the
    left, the contents on the right, right-click menus, drag and drop to move, and tabbed Properties.

    Credentials are kept in memory only. Server names and the username are remembered in
    %APPDATA%\ADAdminTool\settings.json, and every change is logged to %APPDATA%\ADAdminTool\actions.log.

.PARAMETER SmokeTest
    Builds the window and wires everything up, then exits without showing it. For testing only.
#>
[CmdletBinding()]
param([switch]$SmokeTest)

# WPF needs a single-threaded apartment.
if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne [Threading.ApartmentState]::STA) {
    $exe = (Get-Process -Id $PID).Path
    $relaunch = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($SmokeTest) { $relaunch += '-SmokeTest' }
    Start-Process -FilePath $exe -ArgumentList $relaunch -Wait:$SmokeTest
    return
}

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

#region State ---------------------------------------------------------------------------------------
$script:AppDir = Join-Path $env:APPDATA 'ADAdminTool'
if (-not (Test-Path $script:AppDir)) { New-Item -ItemType Directory -Path $script:AppDir | Out-Null }
$script:SettingsFile = Join-Path $script:AppDir 'settings.json'
$script:LogFile = Join-Path $script:AppDir 'actions.log'
$script:Cred = $null
$script:Sessions = @{}
$script:DomainInfo = $null
$script:DnsRecords = @()
$script:Leases = @()
$script:Connecting = $false

# The AD / DNS / DHCP tabs. Each part connects the first time its tab is opened (lazy loading),
# and its tab header shows a status dot.
$script:Svc = [ordered]@{
    AD   = @{ Key = 'AD'; Label = 'AD'; Header = 'Active Directory Users and Computers'; Tab = 'tabAd'; State = 'Off'; Server = '' }
    DNS  = @{ Key = 'DNS'; Label = 'DNS'; Header = 'DNS'; Tab = 'tabDns'; State = 'Off'; Server = '' }
    DHCP = @{ Key = 'DHCP'; Label = 'DHCP'; Header = 'DHCP'; Tab = 'tabDhcp'; State = 'Off'; Server = '' }
}
$script:PendingConnect = $null

$script:AdContainerClasses = @('domainDNS', 'organizationalUnit', 'container', 'builtinDomain', 'lostAndFound',
    'msDS-QuotaContainer', 'msTPM-InformationObjectsContainer', 'msDS-PasswordSettingsContainer', 'msImaging-PSPs')
$script:AdCurrent = $null      # @{ DN; Name } of the container shown on the right
$script:AdFind = $null         # @{ Locked } while search results are shown
$script:AdDragStart = $null
$script:AdDragRows = $null
$script:AdDropTarget = $null
#endregion

#region runas /netonly launcher ---------------------------------------------------------------------
if (-not ('NetOnlyLauncher' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;

public static class NetOnlyLauncher
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessWithLogonW(string user, string domain, IntPtr password, int logonFlags,
        string applicationName, StringBuilder commandLine, int creationFlags, IntPtr environment,
        string currentDirectory, ref STARTUPINFO startupInfo, out PROCESS_INFORMATION processInfo);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    // Same as "runas /netonly": the process runs as you locally, but uses these credentials on the network.
    public static int Start(string user, string domain, SecureString password, string app, string commandLine,
                            string environmentBlock, string currentDirectory)
    {
        const int LOGON_NETCREDENTIALS_ONLY = 2;
        const int CREATE_UNICODE_ENVIRONMENT = 0x400;
        IntPtr pw = IntPtr.Zero, env = IntPtr.Zero;
        try
        {
            pw = Marshal.SecureStringToGlobalAllocUnicode(password);
            if (environmentBlock != null) env = Marshal.StringToHGlobalUni(environmentBlock);
            STARTUPINFO si = new STARTUPINFO();
            si.cb = Marshal.SizeOf(si);
            PROCESS_INFORMATION pi;
            if (!CreateProcessWithLogonW(user, domain, pw, LOGON_NETCREDENTIALS_ONLY, app,
                    new StringBuilder(commandLine), CREATE_UNICODE_ENVIRONMENT, env, currentDirectory, ref si, out pi))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return pi.dwProcessId;
        }
        finally
        {
            if (pw != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(pw);
            if (env != IntPtr.Zero) Marshal.FreeHGlobal(env);
        }
    }
}
'@
}
#endregion

#region Remote script blocks (run on the DC / DNS / DHCP server) ------------------------------------
# Defined in every remote session once, right after it opens.
$script:RemoteBootstrap = {
    $global:ErrorActionPreference = 'Stop'

    $global:AdContainerClasses = @('domainDNS', 'organizationalUnit', 'container', 'builtinDomain', 'lostAndFound',
        'msDS-QuotaContainer', 'msTPM-InformationObjectsContainer', 'msDS-PasswordSettingsContainer', 'msImaging-PSPs')
    $global:AdRowProps = @('description', 'groupType', 'userAccountControl', 'msDS-User-Account-Control-Computed',
        'sAMAccountName', 'canonicalName')

    function global:ConvertTo-AdRow($o) {
        $cls = [string]$o.ObjectClass
        $uac = [int]$o.userAccountControl
        $gt = [int]$o.groupType
        $type = switch ($cls) {
            'user'                            { 'User' }
            'inetOrgPerson'                   { 'InetOrgPerson' }
            'computer'                        { 'Computer' }
            'contact'                         { 'Contact' }
            'organizationalUnit'              { 'Organizational Unit' }
            'container'                       { 'Container' }
            'builtinDomain'                   { 'builtinDomain' }
            'msDS-GroupManagedServiceAccount' { 'Group Managed Service Account' }
            'msDS-ManagedServiceAccount'      { 'Managed Service Account' }
            'foreignSecurityPrincipal'        { 'Foreign Security Principal' }
            'group' {
                $cat = if ($gt -band [int]::MinValue) { 'Security' } else { 'Distribution' }
                $sc = if ($gt -band 2) { 'Global' } elseif ($gt -band 8) { 'Universal' } else { 'Domain Local' }
                "$cat Group - $sc"
            }
            default { $cls }
        }
        $name = [string]$o.Name
        if ($cls -eq 'foreignSecurityPrincipal') {
            try { $name = ([Security.Principal.SecurityIdentifier]$name).Translate([Security.Principal.NTAccount]).Value } catch { }
        }
        $canon = [string]$o.canonicalName
        [pscustomobject]@{
            Name           = $name
            Class          = $cls
            TypeText       = $type
            Description    = (@($o.description) -join '; ')
            Disabled       = if ($uac -band 2) { 'Y' } else { '' }
            Locked         = if ([int]$o.'msDS-User-Account-Control-Computed' -band 0x10) { 'Y' } else { '' }
            SamAccountName = [string]$o.sAMAccountName
            Folder         = if ($canon -and $canon.Contains('/')) { $canon.Substring(0, $canon.LastIndexOf('/')) } else { '' }
            DN             = [string]$o.DistinguishedName
        }
    }

    # Get-ADObject with the row properties; retries without the computed lockout attribute if a DC refuses it.
    function global:Get-AdRowObjects([hashtable]$P) {
        try { Get-ADObject @P -Properties $global:AdRowProps }
        catch {
            if ($_.Exception.Message -match 'msDS-User-Account-Control-Computed') {
                Get-ADObject @P -Properties ($global:AdRowProps | Where-Object { $_ -ne 'msDS-User-Account-Control-Computed' })
            }
            else { throw }
        }
    }

    function global:ConvertTo-RRDataString($r) {
        $d = $r.RecordData
        switch ($r.RecordType) {
            'A'     { $d.IPv4Address.IPAddressToString }
            'AAAA'  { $d.IPv6Address.IPAddressToString }
            'CNAME' { $d.HostNameAlias }
            'PTR'   { $d.PtrDomainName }
            'NS'    { $d.NameServer }
            'MX'    { "[$($d.Preference)] $($d.MailExchange)" }
            'SRV'   { "[$($d.Priority)][$($d.Weight)][$($d.Port)] $($d.DomainName)" }
            'TXT'   { $d.DescriptiveText }
            'SOA'   { "$($d.PrimaryServer)  $($d.ResponsiblePerson)  serial $($d.SerialNumber)" }
            default { ($d.CimInstanceProperties | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; ' }
        }
    }
}

# ---- Active Directory
$script:sbAdInfo = {
    Import-Module ActiveDirectory
    $d = Get-ADDomain
    $f = Get-ADForest
    [pscustomobject]@{
        DNSRoot     = $d.DNSRoot
        NetBIOS     = $d.NetBIOSName
        DN          = $d.DistinguishedName
        UPNSuffixes = (@($f.UPNSuffixes) + @($d.DNSRoot)) -join ';'
    }
}

$script:sbAdChildren = {
    param($DN, $ContainersOnly, $Advanced)
    Import-Module ActiveDirectory
    $f = if ($ContainersOnly) {
        '(|' + (($global:AdContainerClasses | Where-Object { $_ -ne 'domainDNS' } | ForEach-Object { "(objectClass=$_)" }) -join '') + ')'
    }
    else { '(objectClass=*)' }
    if (-not $Advanced) { $f = "(&$f(!(showInAdvancedViewOnly=TRUE)))" }
    Get-AdRowObjects @{ SearchBase = $DN; SearchScope = 'OneLevel'; LDAPFilter = $f; ResultPageSize = 500; ResultSetSize = $null } |
        ForEach-Object { ConvertTo-AdRow $_ } |
        Sort-Object @{ Expression = { if ($global:AdContainerClasses -contains $_.Class) { 0 } else { 1 } } }, Name
}

$script:sbAdSearch = {
    param($Text, $Type, $SearchBase, $LockedOnly)
    Import-Module ActiveDirectory
    $cats = [ordered]@{
        Users     = '(&(objectCategory=person)(objectClass=user))'
        Computers = '(objectCategory=computer)'
        Groups    = '(objectCategory=group)'
        Contacts  = '(&(objectCategory=person)(objectClass=contact))'
        OUs       = '(objectCategory=organizationalUnit)'
    }
    if ($LockedOnly) {
        $filter = '(&(objectCategory=person)(objectClass=user)(lockoutTime>=1))'
    }
    else {
        $cat = $cats[[string]$Type]
        if (-not $cat) { $cat = '(|' + (@($cats.Values) -join '') + ')' }
        $esc = $Text -replace '\\', '\5c' -replace '\(', '\28' -replace '\)', '\29'
        if ($esc.Contains('*')) {
            $filter = "(&$cat(|(name=$esc)(sAMAccountName=$esc)(displayName=$esc)(mail=$esc)(userPrincipalName=$esc)))"
        }
        else {
            $filter = "(&$cat(anr=$esc))"
        }
    }
    Get-AdRowObjects @{ SearchBase = $SearchBase; SearchScope = 'Subtree'; LDAPFilter = $filter; ResultSetSize = 2000 } |
        ForEach-Object { $r = ConvertTo-AdRow $_; if (-not $LockedOnly -or $r.Locked) { $r } } |
        Sort-Object Name
}

$script:sbAdResolve = {
    param($Names, $Classes)
    Import-Module ActiveDirectory
    $cf = @{
        user     = '(&(objectCategory=person)(objectClass=user))'
        group    = '(objectCategory=group)'
        computer = '(objectCategory=computer)'
        contact  = '(objectClass=contact)'
        msa      = '(objectClass=msDS-GroupManagedServiceAccount)'
    }
    $cls = '(|' + ((@($Classes) | ForEach-Object { $cf[$_] }) -join '') + ')'
    foreach ($n in @($Names)) {
        $e = $n -replace '\\', '\5c' -replace '\(', '\28' -replace '\)', '\29' -replace '\*', '\2a'
        $f = if ($n -match '^(CN|OU)=') { "(&$cls(distinguishedName=$e))" }
             else { "(&$cls(|(anr=$e)(sAMAccountName=$e)(sAMAccountName=$e`$)))" }
        Get-AdRowObjects @{ LDAPFilter = $f; ResultSetSize = 200 } | ForEach-Object {
            ConvertTo-AdRow $_ | Add-Member -NotePropertyName Query -NotePropertyValue $n -PassThru
        }
    }
}

# Everything the Properties dialog needs, in one round trip.
$script:sbAdLoad = {
    param($DN)
    Import-Module ActiveDirectory
    function Format-Val($x) {
        if ($x -is [byte[]]) { "(binary, $($x.Length) bytes)" }
        elseif ($x -is [datetime]) { $x.ToString('yyyy-MM-dd HH:mm:ss') }
        else { "$x" }
    }
    $o = Get-ADObject -Identity $DN -Properties '*', 'msDS-User-Account-Control-Computed', 'canonicalName', 'ProtectedFromAccidentalDeletion'
    foreach ($n in $o.PropertyNames) {
        $v = $o.$n
        $multi = ($v -is [System.Collections.ICollection]) -and ($v -isnot [string]) -and ($v -isnot [byte[]])
        $s = if ($null -eq $v) { '' }
             elseif ($multi) { (@($v) | ForEach-Object { Format-Val $_ }) -join "`n" }
             else { Format-Val $v }
        [pscustomobject]@{ A = $n; V = $s; M = $multi }
    }
    [pscustomobject]@{ A = '~class'; V = [string]$o.ObjectClass; M = $false }
    if ($o.primaryGroupID -and $o.objectSid) {
        try {
            $pg = Get-ADGroup -Identity "$($o.objectSid.AccountDomainSid)-$($o.primaryGroupID)"
            [pscustomobject]@{ A = '~primaryGroup'; V = $pg.Name; M = $false }
            [pscustomobject]@{ A = '~primaryGroupDN'; V = $pg.DistinguishedName; M = $false }
        }
        catch { }
    }
    foreach ($link in 'memberOf', 'member', 'directReports') {
        $dns = @($o.$link | Where-Object { $_ })
        for ($i = 0; $i -lt $dns.Count; $i += 40) {
            $chunk = @($dns[$i..([math]::Min($i + 39, $dns.Count - 1))])
            $f = '(|' + (($chunk | ForEach-Object {
                '(distinguishedName=' + ($_ -replace '\\', '\5c' -replace '\(', '\28' -replace '\)', '\29' -replace '\*', '\2a') + ')'
            }) -join '') + ')'
            $found = @{}
            Get-AdRowObjects @{ LDAPFilter = $f } | ForEach-Object { $found[[string]$_.DistinguishedName] = $_ }
            foreach ($d in $chunk) {
                $row = if ($found.ContainsKey($d)) { ConvertTo-AdRow $found[$d] }
                       else {
                           [pscustomobject]@{ Name = ($d -replace '^[^=]+=((?:[^,\\]|\\.)+),.*$', '$1'); Class = '?'; TypeText = ''; Description = ''
                                              Disabled = ''; Locked = ''; SamAccountName = ''; Folder = ''; DN = $d }
                       }
                $row | Add-Member -NotePropertyName Link -NotePropertyValue $link -PassThru
            }
        }
    }
}

$script:sbAdGetAttrs = {
    param($DN, $Attrs)
    Import-Module ActiveDirectory
    $o = Get-ADObject -Identity $DN -Properties $Attrs
    $h = @{}
    foreach ($a in $Attrs) { $h[$a] = [string]$o.$a }
    $h
}

# Other objects that already use an e-mail address (as an alias or as their mail attribute).
$script:sbAdProxyInUse = {
    param($Address, $DN)
    Import-Module ActiveDirectory
    $e = $Address -replace '\\', '\5c' -replace '\(', '\28' -replace '\)', '\29' -replace '\*', '\2a'
    Get-ADObject -LDAPFilter "(|(proxyAddresses=smtp:$e)(mail=$e))" |
        Where-Object { $_.DistinguishedName -ne $DN } | ForEach-Object { [string]$_.Name }
}

# Saves the Properties dialog.
$script:sbAdSave = {
    param($DN, $Replace, $Clear, $Flags, $AddMemberOf, $RemoveMemberOf, $AddMembers, $RemoveMembers)
    Import-Module ActiveDirectory
    if ($Replace -and $Replace.Count) {
        $r = @{}
        foreach ($k in @($Replace.Keys)) {
            $v = $Replace[$k]
            $r[$k] = if ($v -is [System.Collections.IList]) { [string[]]@($v) } else { $v }
        }
        Set-ADObject -Identity $DN -Replace $r
    }
    if ($Clear -and @($Clear).Count) { Set-ADObject -Identity $DN -Clear ([string[]]@($Clear)) }
    $F = if ($Flags) { $Flags } else { @{} }
    $ac = @{}
    foreach ($k in 'PasswordNeverExpires', 'AllowReversiblePasswordEncryption', 'SmartcardLogonRequired', 'AccountNotDelegated', 'DoesNotRequirePreAuth') {
        if ($F.ContainsKey($k)) { $ac[$k] = [bool]$F[$k] }
    }
    if ($ac.Count) { Set-ADAccountControl -Identity $DN @ac }
    if ($F.ContainsKey('Enabled')) { if ($F.Enabled) { Enable-ADAccount -Identity $DN } else { Disable-ADAccount -Identity $DN } }
    if ($F.ContainsKey('MustChange')) { Set-ADObject -Identity $DN -Replace @{ pwdLastSet = $(if ($F.MustChange) { 0 } else { -1 }) } }
    if ($F.Unlock) { Unlock-ADAccount -Identity $DN }
    if ($F.ContainsKey('AccountExpires')) {
        if ($F.AccountExpires) { Set-ADAccountExpiration -Identity $DN -DateTime $F.AccountExpires }
        else { Clear-ADAccountExpiration -Identity $DN }
    }
    if ($F.ContainsKey('Protected')) { Set-ADObject -Identity $DN -ProtectedFromAccidentalDeletion ([bool]$F.Protected) }
    if ($F.GroupScope) { Set-ADGroup -Identity $DN -GroupScope $F.GroupScope }
    if ($F.GroupCategory) { Set-ADGroup -Identity $DN -GroupCategory $F.GroupCategory }
    foreach ($g in @($AddMemberOf)) { if ($g) { Set-ADObject -Identity $g -Add @{ member = $DN } } }
    foreach ($g in @($RemoveMemberOf)) { if ($g) { Set-ADObject -Identity $g -Remove @{ member = $DN } } }
    foreach ($m in @($AddMembers)) { if ($m) { Set-ADObject -Identity $DN -Add @{ member = $m } } }
    foreach ($m in @($RemoveMembers)) { if ($m) { Set-ADObject -Identity $DN -Remove @{ member = $m } } }
    if ($F.PrimaryGroup) {
        $pg = Get-ADGroup -Identity $F.PrimaryGroup -Properties primaryGroupToken
        Set-ADObject -Identity $DN -Replace @{ primaryGroupID = $pg.primaryGroupToken }
    }
}

$script:sbAdAction = {
    param($Action, $DNs, $Extra)
    Import-Module ActiveDirectory
    foreach ($dn in @($DNs)) {
        switch ($Action) {
            'Unlock'  { Unlock-ADAccount -Identity $dn }
            'Enable'  { Enable-ADAccount -Identity $dn }
            'Disable' { Disable-ADAccount -Identity $dn }
            'Move'    { Move-ADObject -Identity $dn -TargetPath $Extra }
            'Delete'  {
                $o = Get-ADObject -Identity $dn
                if ($o.ObjectClass -in 'organizationalUnit', 'container') { Remove-ADObject -Identity $dn -Confirm:$false }
                else { Remove-ADObject -Identity $dn -Recursive -Confirm:$false }
            }
            'DeleteTree' { Remove-ADObject -Identity $dn -Recursive -Confirm:$false }
            'ResetPassword' {
                Set-ADAccountPassword -Identity $dn -Reset -NewPassword $Extra.Password
                if ($Extra.MustChange) { Set-ADObject -Identity $dn -Replace @{ pwdLastSet = 0 } }
                if ($Extra.Unlock) { Unlock-ADAccount -Identity $dn }
            }
            'AddToGroup' {
                foreach ($g in @($Extra)) {
                    try { Set-ADObject -Identity $g -Add @{ member = $dn } }
                    catch { if ($_.Exception.Message -notmatch 'already') { throw } }
                }
            }
            default { throw "Unknown action $Action" }
        }
    }
}

$script:sbAdCreate = {
    param($Kind, $Path, $P)
    Import-Module ActiveDirectory
    switch ($Kind) {
        'user' {
            $s = @{
                Name = $P.Name; DisplayName = $P.Name; SamAccountName = $P.Sam; UserPrincipalName = $P.UPN; Path = $Path
                AccountPassword = $P.Password; Enabled = (-not $P.Disabled); ChangePasswordAtLogon = [bool]$P.MustChange
                CannotChangePassword = [bool]$P.CannotChange; PasswordNeverExpires = [bool]$P.NeverExpires
            }
            foreach ($k in 'GivenName', 'Surname', 'Initials') { if ($P[$k]) { $s[$k] = $P[$k] } }
            New-ADUser @s
            $new = Get-ADUser -Identity $P.Sam
            if ($P.CopyFrom) {
                # Same things ADUC copies: address (not street), profile, organization, expiry, groups.
                $t = Get-ADUser -Identity $P.CopyFrom -Properties memberOf, l, st, postalCode, c, co, countryCode, postOfficeBox,
                    company, department, manager, profilePath, homeDirectory, homeDrive, scriptPath, accountExpires
                $rep = @{}
                foreach ($a in 'l', 'st', 'postalCode', 'c', 'co', 'company', 'department', 'manager', 'homeDrive', 'scriptPath') {
                    if ("$($t.$a)" -ne '') { $rep[$a] = [string]$t.$a }
                }
                if ($t.countryCode) { $rep.countryCode = [int]$t.countryCode }
                if (@($t.postOfficeBox).Count -and "$($t.postOfficeBox)") { $rep.postOfficeBox = [string[]]@($t.postOfficeBox) }
                foreach ($a in 'profilePath', 'homeDirectory') {
                    if ($t.$a) { $rep[$a] = ([string]$t.$a) -replace [regex]::Escape($t.SamAccountName), $P.Sam }
                }
                if ($t.accountExpires -and $t.accountExpires -gt 0 -and $t.accountExpires -lt [long]::MaxValue) { $rep.accountExpires = [long]$t.accountExpires }
                if ($rep.Count) { Set-ADObject -Identity $new.DistinguishedName -Replace $rep }
                foreach ($g in $t.memberOf) { Set-ADObject -Identity $g -Add @{ member = $new.DistinguishedName } }
            }
            $new.DistinguishedName
        }
        'group' {
            (New-ADGroup -Name $P.Name -SamAccountName $P.Sam -GroupScope $P.Scope -GroupCategory $P.Category -Path $Path -PassThru).DistinguishedName
        }
        'computer' {
            (New-ADComputer -Name $P.Name -SamAccountName $P.Sam -Path $Path -Enabled $true -PassThru).DistinguishedName
        }
        'ou' {
            $s = @{ Name = $P.Name; Path = $Path; ProtectedFromAccidentalDeletion = [bool]$P.Protect; PassThru = $true }
            if ($P.Description) { $s.Description = $P.Description }
            (New-ADOrganizationalUnit @s).DistinguishedName
        }
        'contact' {
            $oa = @{}
            foreach ($k in 'givenName', 'sn', 'initials', 'displayName') { if ($P[$k]) { $oa[$k] = $P[$k] } }
            $s = @{ Name = $P.Name; Type = 'contact'; Path = $Path; PassThru = $true }
            if ($oa.Count) { $s.OtherAttributes = $oa }
            (New-ADObject @s).DistinguishedName
        }
    }
}

$script:sbAdRename = {
    param($DN, $NewName, $Replace, $Clear)
    Import-Module ActiveDirectory
    if ($Replace -and $Replace.Count) { Set-ADObject -Identity $DN -Replace $Replace }
    if ($Clear -and @($Clear).Count) { Set-ADObject -Identity $DN -Clear ([string[]]@($Clear)) }
    $o = Get-ADObject -Identity $DN
    if ($NewName -and $NewName -cne $o.Name) { (Rename-ADObject -Identity $DN -NewName $NewName -PassThru).DistinguishedName }
    else { $DN }
}

$script:sbAdLaps = {
    param($DN, $Action)
    Import-Module ActiveDirectory
    $hasWinLaps = [bool](Get-Command Get-LapsADPassword -ErrorAction SilentlyContinue)
    if ($Action -eq 'Expire') {
        if ($hasWinLaps) {
            try { Set-LapsADPasswordExpirationTime -Identity $DN -WhenEffective (Get-Date) | Out-Null; return 'Windows LAPS password set to expire now.' } catch { }
        }
        Set-ADObject -Identity $DN -Replace @{ 'ms-Mcs-AdmPwdExpirationTime' = 0 }
        return 'Legacy LAPS password set to expire now.'
    }
    $err = ''
    if ($hasWinLaps) {
        try {
            $p = Get-LapsADPassword -Identity $DN -AsPlainText
            if ($p -and $p.Password) {
                return [pscustomobject]@{ Account = $p.Account; Password = [string]$p.Password; Expires = "$($p.ExpirationTimestamp)"; Source = "Windows LAPS ($($p.Source))" }
            }
        }
        catch { $err = $_.Exception.Message }
    }
    try {
        $c = Get-ADObject -Identity $DN -Properties 'ms-Mcs-AdmPwd', 'ms-Mcs-AdmPwdExpirationTime'
        if ($c.'ms-Mcs-AdmPwd') {
            $exp = if ($c.'ms-Mcs-AdmPwdExpirationTime') { [datetime]::FromFileTime([int64]$c.'ms-Mcs-AdmPwdExpirationTime').ToString() } else { '' }
            return [pscustomobject]@{ Account = '(built-in Administrator)'; Password = [string]$c.'ms-Mcs-AdmPwd'; Expires = $exp; Source = 'Legacy LAPS' }
        }
    }
    catch { }
    throw ("No LAPS password is stored for this computer, or this account is not allowed to read it." + $(if ($err) { "`n`n$err" }))
}

# ---- DNS
$script:sbDnsZones = {
    Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' } |
        Sort-Object IsReverseLookupZone, ZoneName | ForEach-Object {
            [pscustomobject]@{
                Zone          = $_.ZoneName
                Type          = "$($_.ZoneType)"
                Reverse       = if ($_.IsReverseLookupZone) { 'Yes' } else { '' }
                ADIntegrated  = if ($_.IsDsIntegrated) { 'Yes' } else { '' }
                DynamicUpdate = "$($_.DynamicUpdate)"
            }
        }
}

$script:sbDnsRecords = {
    param($Zone)
    Get-DnsServerResourceRecord -ZoneName $Zone | ForEach-Object {
        [pscustomobject]@{
            Name      = $_.HostName
            Type      = $_.RecordType
            Data      = (ConvertTo-RRDataString $_)
            TTL       = [int]$_.TimeToLive.TotalSeconds
            Timestamp = if ($_.Timestamp) { $_.Timestamp.ToString('yyyy-MM-dd HH:mm') } else { 'Static' }
        }
    } | Sort-Object Name, Type
}

$script:sbDnsChange = {
    param($Action, $Zone, $P)
    $find = {
        $recs = @(Get-DnsServerResourceRecord -ZoneName $Zone -Name $P.Name -RRType $P.Type |
            Where-Object { (ConvertTo-RRDataString $_) -eq $P.Data })
        if ($recs.Count -eq 0) { throw "Record '$($P.Name)' $($P.Type) '$($P.Data)' was not found (it may already have changed). Reload and try again." }
        $recs
    }
    switch ($Action) {
        'Add' {
            $c = @{ ZoneName = $Zone; Name = $P.Name }
            if ($P.TTL) { $c.TimeToLive = [timespan]::FromSeconds([int]$P.TTL) }
            switch ($P.Type) {
                'A'     { Add-DnsServerResourceRecordA @c -IPv4Address $P.Data -CreatePtr:([bool]$P.CreatePtr) }
                'AAAA'  { Add-DnsServerResourceRecordAAAA @c -IPv6Address $P.Data -CreatePtr:([bool]$P.CreatePtr) }
                'CNAME' { Add-DnsServerResourceRecordCName @c -HostNameAlias $P.Data }
                'PTR'   { Add-DnsServerResourceRecordPtr @c -PtrDomainName $P.Data }
                'TXT'   { Add-DnsServerResourceRecord @c -Txt -DescriptiveText $P.Data }
                'MX'    { Add-DnsServerResourceRecordMX @c -MailExchange $P.Data -Preference ([uint16]$P.Preference) }
                default { throw "Adding $($P.Type) records is not supported here." }
            }
        }
        'Remove' { & $find | Remove-DnsServerResourceRecord -ZoneName $Zone -Force }
        'Update' {
            $old = @(& $find)[0]
            $new = $old.Clone()
            switch ($P.Type) {
                'A'     { $new.RecordData.IPv4Address = [ipaddress]$P.NewData }
                'AAAA'  { $new.RecordData.IPv6Address = [ipaddress]$P.NewData }
                'CNAME' { $new.RecordData.HostNameAlias = $P.NewData }
                'PTR'   { $new.RecordData.PtrDomainName = $P.NewData }
                'TXT'   { $new.RecordData.DescriptiveText = $P.NewData }
                'MX'    {
                    $new.RecordData.MailExchange = $P.NewData
                    if ($P.Preference) { $new.RecordData.Preference = [uint16]$P.Preference }
                }
                default { throw "Editing $($P.Type) records is not supported here; delete it and add a new one." }
            }
            if ($P.TTL) { $new.TimeToLive = [timespan]::FromSeconds([int]$P.TTL) }
            Set-DnsServerResourceRecord -ZoneName $Zone -OldInputObject $old -NewInputObject $new
        }
    }
}

# ---- DHCP
$script:sbDhcpDiscover = {
    Import-Module ActiveDirectory
    $cfg = (Get-ADRootDSE).configurationNamingContext
    Get-ADObject -SearchBase "CN=NetServices,CN=Services,$cfg" -LDAPFilter '(objectClass=dHCPClass)' |
        Where-Object { $_.Name -ne 'DhcpRoot' } | ForEach-Object { $_.Name } | Sort-Object -Unique
}

$script:sbDhcpScopes = {
    $stats = @{}
    Get-DhcpServerv4ScopeStatistics | ForEach-Object { $stats["$($_.ScopeId)"] = $_ }
    $failover = @{}
    try { Get-DhcpServerv4Failover | ForEach-Object { foreach ($s in $_.ScopeId) { $failover["$s"] = "$($_.Name) ($($_.Mode))" } } } catch { }
    Get-DhcpServerv4Scope | Sort-Object { [version]"$($_.ScopeId)" } | ForEach-Object {
        $st = $stats["$($_.ScopeId)"]
        [pscustomobject]@{
            ScopeId     = "$($_.ScopeId)"
            Name        = $_.Name
            State       = "$($_.State)"
            StartRange  = "$($_.StartRange)"
            EndRange    = "$($_.EndRange)"
            SubnetMask  = "$($_.SubnetMask)"
            InUse       = [int]$st.InUse
            Free        = [int]$st.Free
            PctUsed     = [math]::Round([double]$st.PercentageInUse, 1)
            Lease       = "$($_.LeaseDuration)"
            Failover    = [string]$failover["$($_.ScopeId)"]
            Description = $_.Description
        }
    }
}

$script:sbDhcpLeases = {
    param($ScopeId, $FindText)
    if ($FindText) {
        $t = $FindText.Trim()
        $mac = ($t -replace '[:\.\-]', '').ToLower()
        $leases = Get-DhcpServerv4Scope | ForEach-Object { Get-DhcpServerv4Lease -ScopeId $_.ScopeId } | Where-Object {
            "$($_.IPAddress)" -eq $t -or
            ($_.HostName -and $_.HostName.ToLower().Contains($t.ToLower())) -or
            ($mac.Length -ge 4 -and ("$($_.ClientId)" -replace '-', '').ToLower().Contains($mac))
        }
    }
    else {
        $leases = Get-DhcpServerv4Lease -ScopeId $ScopeId
    }
    $leases | Sort-Object { [version]"$($_.IPAddress)" } | ForEach-Object {
        [pscustomobject]@{
            IPAddress   = "$($_.IPAddress)"
            HostName    = $_.HostName
            ClientId    = $_.ClientId
            State       = "$($_.AddressState)"
            Expires     = if ($_.LeaseExpiryTime) { $_.LeaseExpiryTime.ToString('yyyy-MM-dd HH:mm') } else { '' }
            Description = $_.Description
            ScopeId     = "$($_.ScopeId)"
        }
    }
}

$script:sbDhcpReservations = {
    param($ScopeId)
    Get-DhcpServerv4Reservation -ScopeId $ScopeId | Sort-Object { [version]"$($_.IPAddress)" } | ForEach-Object {
        [pscustomobject]@{
            IPAddress   = "$($_.IPAddress)"
            Name        = $_.Name
            ClientId    = $_.ClientId
            Type        = "$($_.Type)"
            Description = $_.Description
            ScopeId     = "$($_.ScopeId)"
        }
    }
}

$script:sbDhcpOptions = {
    param($ScopeId)
    $rows = @()
    try { $rows += Get-DhcpServerv4OptionValue | ForEach-Object { [pscustomobject]@{ Level = 'Server'; OptionId = $_.OptionId; Name = $_.Name; Value = (@($_.Value) -join ', ') } } } catch { }
    try { $rows += Get-DhcpServerv4OptionValue -ScopeId $ScopeId | ForEach-Object { [pscustomobject]@{ Level = 'Scope'; OptionId = $_.OptionId; Name = $_.Name; Value = (@($_.Value) -join ', ') } } } catch { }
    $rows | Sort-Object OptionId, Level
}

$script:sbDhcpChange = {
    param($Action, $P)
    switch ($Action) {
        'AddReservation' {
            $s = @{ ScopeId = $P.ScopeId; IPAddress = $P.IPAddress; ClientId = $P.ClientId }
            if ($P.Name) { $s.Name = $P.Name }
            if ($P.Description) { $s.Description = $P.Description }
            Add-DhcpServerv4Reservation @s
        }
        'LeaseToReservation' { Get-DhcpServerv4Lease -IPAddress $P.IPAddress | Add-DhcpServerv4Reservation }
        'RemoveReservation'  { Remove-DhcpServerv4Reservation -IPAddress $P.IPAddress }
        'RemoveLease'        { Remove-DhcpServerv4Lease -IPAddress $P.IPAddress }
        'SetScopeState'      { Set-DhcpServerv4Scope -ScopeId $P.ScopeId -State $P.State }
        'Replicate'          { Invoke-DhcpServerv4FailoverReplication -ScopeId $P.ScopeId -Force | Out-Null; 'Replicated to the failover partner.' }
    }
    # Keep the failover partner in sync after reservation changes.
    if ($Action -match 'Reservation' -and $P.ScopeId) {
        try {
            if (Get-DhcpServerv4Failover -ScopeId $P.ScopeId -ErrorAction Stop) {
                Invoke-DhcpServerv4FailoverReplication -ScopeId $P.ScopeId -Force | Out-Null
                'Replicated to the failover partner.'
            }
        }
        catch { }
    }
}
#endregion

#region XAML ----------------------------------------------------------------------------------------
$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="AD / DNS / DHCP Admin" Width="1320" Height="840" MinWidth="900" MinHeight="560"
        WindowStartupLocation="CenterScreen" FontFamily="Segoe UI" FontSize="12">
  <Window.Resources>
    <Style TargetType="Button">
      <Setter Property="Padding" Value="10,3"/>
      <Setter Property="Margin" Value="0,0,6,6"/>
      <Setter Property="MinWidth" Value="70"/>
    </Style>
    <Style TargetType="TextBox">
      <Setter Property="Padding" Value="3,2"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Margin" Value="0,0,6,6"/>
    </Style>
    <Style TargetType="ComboBox">
      <Setter Property="Margin" Value="0,0,6,6"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
    </Style>
    <Style TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="True"/>
      <Setter Property="IsReadOnly" Value="True"/>
      <Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/>
      <Setter Property="HorizontalGridLinesBrush" Value="#E6E6E6"/>
      <Setter Property="AlternatingRowBackground" Value="#F6F8FB"/>
      <Setter Property="SelectionMode" Value="Extended"/>
      <Setter Property="BorderBrush" Value="#CCCCCC"/>
    </Style>
  </Window.Resources>

  <DockPanel>
    <Border DockPanel.Dock="Top" Background="#24364F" Padding="10,8,10,2">
      <WrapPanel>
        <TextBlock Text="Domain" Foreground="White" VerticalAlignment="Center" Margin="0,0,4,6"/>
        <TextBox x:Name="txtDomain" Width="130"/>
        <TextBlock Text="Domain controller" Foreground="White" VerticalAlignment="Center" Margin="6,0,4,6"/>
        <TextBox x:Name="txtDC" Width="190" ToolTip="Blank = find one automatically"/>
        <TextBlock Text="DNS server" Foreground="White" VerticalAlignment="Center" Margin="6,0,4,6"/>
        <TextBox x:Name="txtDns" Width="190" ToolTip="Blank = use the domain controller"/>
        <TextBlock Text="DHCP server" Foreground="White" VerticalAlignment="Center" Margin="6,0,4,6"/>
        <ComboBox x:Name="cmbDhcp" Width="200" IsEditable="True" ToolTip="Authorized DHCP servers are listed after you connect"/>
        <Button x:Name="btnCred" Content="Credentials..."/>
        <TextBlock x:Name="txtWho" Foreground="#BFD7F5" VerticalAlignment="Center" Margin="4,0,0,6"/>
      </WrapPanel>
    </Border>

    <StatusBar DockPanel.Dock="Bottom">
      <TextBlock x:Name="txtStatus" Text="Not connected."/>
    </StatusBar>

    <TabControl x:Name="tabs" Margin="6">

      <TabItem x:Name="tabAd" Header="Active Directory Users and Computers">
        <DockPanel Margin="6">
          <WrapPanel DockPanel.Dock="Top" Margin="0,0,0,2">
            <Button x:Name="btnAdUp" ToolTip="Up one level (Backspace)"/>
            <Button x:Name="btnAdRefresh" ToolTip="Refresh (F5)"/>
            <Button x:Name="btnAdProps" ToolTip="Properties (Enter)"/>
            <Button x:Name="btnAdDelete" ToolTip="Delete (Del)"/>
            <Border Width="1" Background="#CCCCCC" Margin="2,2,8,8"/>
            <Button x:Name="btnAdNewUser" ToolTip="Create a new user in the current container"/>
            <Button x:Name="btnAdNewGroup" ToolTip="Create a new group in the current container"/>
            <Button x:Name="btnAdNewOU" ToolTip="Create a new organizational unit in the current container"/>
            <Button x:Name="btnAdNewComputer" ToolTip="Create a new computer in the current container"/>
            <Border Width="1" Background="#CCCCCC" Margin="2,2,8,8"/>
            <TextBox x:Name="txtAdFind" Width="200" ToolTip="Find users, computers, groups... in the current container and below (Ctrl+F). * wildcards allowed."/>
            <ComboBox x:Name="cmbAdType" Width="105"/>
            <Button x:Name="btnAdFind" ToolTip="Find in the current container and below"/>
            <Button x:Name="btnAdClearFind" ToolTip="Back to the container contents"/>
            <Button x:Name="btnAdLocked" ToolTip="All locked-out users in the domain"/>
            <CheckBox x:Name="chkAdAdvanced" Content="Advanced features" VerticalAlignment="Center" Margin="6,0,0,6"
                      ToolTip="Show System, LostAndFound and other advanced containers, like View > Advanced Features in ADUC"/>
          </WrapPanel>
          <Grid>
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width="300" MinWidth="150"/>
              <ColumnDefinition Width="5"/>
              <ColumnDefinition Width="*"/>
            </Grid.ColumnDefinitions>
            <TreeView x:Name="treeAd" Grid.Column="0" AllowDrop="True" BorderBrush="#CCCCCC"/>
            <GridSplitter Grid.Column="1" Width="5" HorizontalAlignment="Stretch" Background="Transparent"/>
            <DockPanel Grid.Column="2">
              <Border DockPanel.Dock="Top" Background="#F1F4F8" BorderBrush="#CCCCCC" BorderThickness="1,1,1,0" Padding="8,4">
                <DockPanel>
                  <TextBlock x:Name="txtAdCount" DockPanel.Dock="Right" Foreground="#666666"/>
                  <TextBlock x:Name="txtAdPath" FontWeight="SemiBold" TextTrimming="CharacterEllipsis" Text="Not connected."/>
                </DockPanel>
              </Border>
              <DataGrid x:Name="gridAd" AutoGenerateColumns="False" GridLinesVisibility="None" AlternatingRowBackground="White"
                        RowHeight="22" CanUserResizeRows="False">
                <DataGrid.RowStyle>
                  <Style TargetType="DataGridRow">
                    <Style.Triggers>
                      <DataTrigger Binding="{Binding Disabled}" Value="Y">
                        <Setter Property="Foreground" Value="#8A8F98"/>
                      </DataTrigger>
                    </Style.Triggers>
                  </Style>
                </DataGrid.RowStyle>
                <DataGrid.Columns>
                  <DataGridTemplateColumn Width="26" CanUserResize="False" CanUserSort="False">
                    <DataGridTemplateColumn.CellTemplate>
                      <DataTemplate>
                        <TextBlock FontFamily="Segoe MDL2 Assets" FontSize="14" Text="{Binding Glyph}" Foreground="{Binding GlyphColor}"
                                   HorizontalAlignment="Center" VerticalAlignment="Center"/>
                      </DataTemplate>
                    </DataGridTemplateColumn.CellTemplate>
                  </DataGridTemplateColumn>
                  <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="260"/>
                  <DataGridTextColumn Header="Type" Binding="{Binding TypeText}" Width="200"/>
                  <DataGridTextColumn Header="Description" Binding="{Binding Description}" Width="*" MinWidth="150"/>
                  <DataGridTextColumn Header="Folder" Binding="{Binding Folder}" Width="280" Visibility="Collapsed"/>
                </DataGrid.Columns>
              </DataGrid>
            </DockPanel>
          </Grid>
        </DockPanel>
      </TabItem>

      <TabItem x:Name="tabDns" Header="DNS">
        <Grid Margin="8">
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width="360"/>
            <ColumnDefinition Width="6"/>
            <ColumnDefinition Width="*"/>
          </Grid.ColumnDefinitions>
          <DockPanel Grid.Column="0">
            <WrapPanel DockPanel.Dock="Top">
              <Button x:Name="btnDnsZones" Content="Refresh zones"/>
            </WrapPanel>
            <DataGrid x:Name="gridZones" SelectionMode="Single"/>
          </DockPanel>
          <GridSplitter Grid.Column="1" Width="6" HorizontalAlignment="Stretch" Background="Transparent"/>
          <DockPanel Grid.Column="2">
            <WrapPanel DockPanel.Dock="Top">
              <TextBox x:Name="txtDnsFilter" Width="230" ToolTip="Filter by name or data"/>
              <ComboBox x:Name="cmbDnsType" Width="90"/>
              <Button x:Name="btnDnsRefresh" Content="Reload records"/>
              <TextBlock x:Name="txtDnsCount" VerticalAlignment="Center" Margin="4,0,0,6" Foreground="#555"/>
            </WrapPanel>
            <WrapPanel DockPanel.Dock="Bottom" Margin="0,6,0,0">
              <Button x:Name="btnDnsAdd" Content="Add record..."/>
              <Button x:Name="btnDnsEdit" Content="Edit..."/>
              <Button x:Name="btnDnsDelete" Content="Delete"/>
            </WrapPanel>
            <DataGrid x:Name="gridDns"/>
          </DockPanel>
        </Grid>
      </TabItem>

      <TabItem x:Name="tabDhcp" Header="DHCP">
        <Grid Margin="8">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="2*"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="6"/>
            <RowDefinition Height="3*"/>
          </Grid.RowDefinitions>
          <WrapPanel Grid.Row="0">
            <Button x:Name="btnDhcpScopes" Content="Refresh scopes"/>
            <TextBox x:Name="txtDhcpFind" Width="220" ToolTip="IP address, MAC address or part of a host name"/>
            <Button x:Name="btnDhcpFind" Content="Find lease in all scopes"/>
          </WrapPanel>
          <DataGrid Grid.Row="1" x:Name="gridScopes" SelectionMode="Single"/>
          <WrapPanel Grid.Row="2" Margin="0,6,0,0">
            <Button x:Name="btnScopeOptions" Content="Scope options..."/>
            <Button x:Name="btnScopeToggle" Content="Activate / deactivate"/>
            <Button x:Name="btnScopeReplicate" Content="Replicate to failover partner"/>
          </WrapPanel>
          <GridSplitter Grid.Row="3" Height="6" HorizontalAlignment="Stretch" Background="Transparent"/>
          <TabControl Grid.Row="4">
            <TabItem Header="Leases">
              <DockPanel Margin="4">
                <WrapPanel DockPanel.Dock="Top">
                  <TextBox x:Name="txtLeaseFilter" Width="230" ToolTip="Filter by IP, name or MAC"/>
                  <TextBlock x:Name="txtLeaseCount" VerticalAlignment="Center" Margin="4,0,0,6" Foreground="#555"/>
                </WrapPanel>
                <WrapPanel DockPanel.Dock="Bottom" Margin="0,6,0,0">
                  <Button x:Name="btnLeaseReserve" Content="Make reservation"/>
                  <Button x:Name="btnLeaseDelete" Content="Delete lease"/>
                </WrapPanel>
                <DataGrid x:Name="gridLeases"/>
              </DockPanel>
            </TabItem>
            <TabItem Header="Reservations">
              <DockPanel Margin="4">
                <WrapPanel DockPanel.Dock="Bottom" Margin="0,6,0,0">
                  <Button x:Name="btnResAdd" Content="Add reservation..."/>
                  <Button x:Name="btnResDelete" Content="Delete reservation"/>
                </WrapPanel>
                <DataGrid x:Name="gridRes"/>
              </DockPanel>
            </TabItem>
          </TabControl>
        </Grid>
      </TabItem>

      <TabItem Header="Consoles (RSAT)">
        <StackPanel Margin="14">
          <TextBlock TextWrapping="Wrap" MaxWidth="900" HorizontalAlignment="Left" Margin="0,0,0,12">
            Opens the normal Microsoft consoles. They run as you on this PC but use the admin credentials above for
            everything on the network, which is what "runas /netonly" does. In ADUC and GPMC you may still need to
            pick the domain once (right-click the root, then Change Domain or Add Forest).
          </TextBlock>
          <WrapPanel x:Name="pnlConsoles"/>
          <Button x:Name="btnInstallRsat" Content="Install missing RSAT tools (needs local admin)" HorizontalAlignment="Left" Margin="0,14,0,0"/>
        </StackPanel>
      </TabItem>

      <TabItem Header="Log">
        <TextBox x:Name="txtLog" IsReadOnly="True" FontFamily="Consolas" Margin="8"
                 VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                 TextWrapping="NoWrap" VerticalContentAlignment="Top"/>
      </TabItem>
    </TabControl>
  </DockPanel>
</Window>
'@
#endregion

#region Helpers -------------------------------------------------------------------------------------
function Get-ToolSettings {
    $s = [ordered]@{ Domain = "$env:USERDNSDOMAIN"; DC = ''; Dns = ''; Dhcp = ''; UserName = '' }
    if (Test-Path $script:SettingsFile) {
        try {
            $j = Get-Content -Path $script:SettingsFile -Raw | ConvertFrom-Json
            foreach ($k in @($s.Keys)) { if ($j.$k) { $s[$k] = [string]$j.$k } }
        }
        catch { }
    }
    $s
}

function Save-ToolSettings {
    $user = if ($script:Cred) { $script:Cred.UserName } else { $script:Settings.UserName }
    $o = [ordered]@{
        Domain   = $ui.txtDomain.Text.Trim()
        DC       = $ui.txtDC.Text.Trim()
        Dns      = $ui.txtDns.Text.Trim()
        Dhcp     = $ui.cmbDhcp.Text.Trim()
        UserName = $user
    }
    try { $o | ConvertTo-Json | Set-Content -Path $script:SettingsFile -Encoding UTF8 } catch { }
}

function Write-Log([string]$Message) {
    $line = '{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $Message
    if ($ui -and $ui.txtLog) {
        $ui.txtLog.AppendText($line + "`r`n")
        $ui.txtLog.ScrollToEnd()
    }
    try { Add-Content -Path $script:LogFile -Value $line -Encoding UTF8 } catch { }
}

function Write-Audit([string]$Message) {
    $who = if ($script:Cred) { $script:Cred.UserName } else { '?' }
    Write-Log "[$who] $Message"
}

function Update-Ui {
    try { $script:Window.Dispatcher.Invoke([Action] {}, [Windows.Threading.DispatcherPriority]::Render) } catch { }
}

function Set-Status([string]$Text) {
    $ui.txtStatus.Text = $Text
    Update-Ui
}

function Show-ErrorBox([string]$What, $ErrorRecord) {
    $msg = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception.Message } else { "$ErrorRecord" }
    if ($msg -match 'Access is denied' -and $What -match 'Delete|Move') {
        $msg += "`n`nIf the object is protected from accidental deletion, clear that option on the Object tab of its Properties first."
    }
    Write-Log "ERROR ($What): $msg"
    $ui.txtStatus.Text = "Error: $($msg -replace '\s+', ' ')"
    [void][Windows.MessageBox]::Show($msg, "$What failed", 'OK', 'Error')
}

function Invoke-Safe {
    param([Parameter(Mandatory)][scriptblock]$Action, [string]$What = 'Action')
    $script:Window.Cursor = [Windows.Input.Cursors]::Wait
    try { & $Action }
    catch { Show-ErrorBox $What $_ }
    finally { $script:Window.Cursor = $null }
}

function Confirm-Action([string]$Message, [string]$Title = 'Please confirm') {
    [Windows.MessageBox]::Show($Message, $Title, 'YesNo', 'Warning') -eq 'Yes'
}

function Test-Contains([string]$Text, [string]$Find) {
    $Text.IndexOf($Find, [StringComparison]::OrdinalIgnoreCase) -ge 0
}

function Test-SecureStringEqual([Security.SecureString]$A, [Security.SecureString]$B) {
    $pa = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($A)
    $pb = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($B)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pa) -ceq [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pb) }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pa)
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pb)
    }
}

function ConvertTo-Rows {
    param([Parameter(ValueFromPipeline)]$InputObject)
    process {
        if ($null -ne $InputObject) {
            $InputObject | Select-Object -Property * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName
        }
    }
}

function ConvertTo-Int64([string]$Text) {
    $v = [int64]0
    if ([int64]::TryParse("$Text".Trim(), [ref]$v)) { $v } else { [int64]0 }
}

function Format-FileTime([string]$Raw, [string]$Zero = 'Never') {
    $v = ConvertTo-Int64 $Raw
    if ($v -le 0) { return $Zero }
    if ($v -eq [int64]::MaxValue) { return 'Never' }
    try { [datetime]::FromFileTime($v).ToString('yyyy-MM-dd HH:mm') } catch { $Raw }
}

function Get-CNFromDN([string]$DN) {
    if (-not $DN) { return '' }
    ($DN -replace '^[A-Za-z]+=((?:[^,\\]|\\.)+),.*$', '$1') -replace '\\(.)', '$1'
}

function Get-ParentDN([string]$DN) { $DN -replace '^.+?(?<!\\),', '' }

function Find-VisualParent($Element, [type]$Type) {
    while ($Element -and -not ($Element -is $Type)) {
        if ($Element -is [Windows.Media.Visual] -or $Element -is [Windows.Media.Media3D.Visual3D]) {
            $Element = [Windows.Media.VisualTreeHelper]::GetParent($Element)
        }
        else { $Element = $Element.Parent }
    }
    $Element
}

$script:GridColumnHandler = {
    param($sender, $e)
    if ($e.PropertyName -in 'PSComputerName', 'RunspaceId', 'PSShowComputerName') { $e.Cancel = $true; return }
    $e.Column.MaxWidth = 520
}

function Resolve-Fqdn([string]$Name) {
    $n = "$Name".Trim()
    if (-not $n) { return '' }
    $d = $ui.txtDomain.Text.Trim()
    if ($n -notmatch '\.' -and $d) { $n = "$n.$d" }
    $n
}

function Find-DomainController {
    $d = $ui.txtDomain.Text.Trim()
    if (-not $d) { throw 'Enter the AD domain name at the top (for example corp.local).' }
    $srv = Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$d" -Type SRV -ErrorAction Stop |
        Where-Object { $_.Type -eq 'SRV' } | Sort-Object Priority, Weight | Select-Object -First 1
    if (-not $srv) { throw "No domain controller found in DNS for $d." }
    $srv.NameTarget.TrimEnd('.')
}

function Get-DcName {
    $dc = Resolve-Fqdn $ui.txtDC.Text
    if (-not $dc) { $dc = Find-DomainController; $ui.txtDC.Text = $dc }
    $dc
}

function Get-DnsServerName {
    $n = Resolve-Fqdn $ui.txtDns.Text
    if (-not $n) { $n = Get-DcName; $ui.txtDns.Text = $n }
    $n
}

function Get-DhcpServerName {
    $n = Resolve-Fqdn $ui.cmbDhcp.Text
    if (-not $n) { throw 'Pick or type a DHCP server at the top of the window.' }
    $n
}

function Get-UpnSuffixes {
    if ($script:DomainInfo) { @($script:DomainInfo.UPNSuffixes -split ';' | Where-Object { $_ }) }
    else { @($ui.txtDomain.Text.Trim()) }
}

function Get-NetBiosName {
    if ($script:DomainInfo) { [string]$script:DomainInfo.NetBIOS } else { "$env:USERDOMAIN" }
}

function New-GlyphText([string]$Glyph, [string]$Color, [double]$Size = 14) {
    $t = New-Object Windows.Controls.TextBlock
    $t.FontFamily = 'Segoe MDL2 Assets'; $t.Text = $Glyph; $t.FontSize = $Size; $t.VerticalAlignment = 'Center'
    if ($Color) { $t.Foreground = $Color }
    $t
}

function Set-ToolButton($Button, [int]$Glyph, [string]$Text) {
    $sp = New-Object Windows.Controls.StackPanel
    $sp.Orientation = 'Horizontal'
    [void]$sp.Children.Add((New-GlyphText ([string][char]$Glyph) '#2B4C7E' 13))
    if ($Text) {
        $t = New-Object Windows.Controls.TextBlock
        $t.Text = $Text; $t.Margin = '6,0,0,0'; $t.VerticalAlignment = 'Center'
        [void]$sp.Children.Add($t)
    }
    $Button.Content = $sp; $Button.MinWidth = 0; $Button.Padding = '8,3'
}
#endregion

#region Dialogs -------------------------------------------------------------------------------------
function New-DialogWindow([string]$Title) {
    $w = New-Object Windows.Window
    $w.Title = $Title
    $w.FontFamily = 'Segoe UI'
    $w.FontSize = 12
    $w.ShowInTaskbar = $false
    if ($script:Window -and $script:Window.IsLoaded) {
        $w.Owner = $script:Window
        $w.WindowStartupLocation = 'CenterOwner'
    }
    else { $w.WindowStartupLocation = 'CenterScreen' }
    $w
}

function New-DialogButtons($Ok, [string]$OkText = 'OK') {
    $bp = New-Object Windows.Controls.StackPanel
    $bp.Orientation = 'Horizontal'; $bp.HorizontalAlignment = 'Right'; $bp.Margin = '0,10,0,0'
    $okBtn = New-Object Windows.Controls.Button
    $okBtn.Content = $OkText; $okBtn.IsDefault = $true; $okBtn.MinWidth = 80; $okBtn.Padding = '10,3'; $okBtn.Margin = '0,0,8,0'
    $cancel = New-Object Windows.Controls.Button
    $cancel.Content = 'Cancel'; $cancel.IsCancel = $true; $cancel.MinWidth = 80; $cancel.Padding = '10,3'
    [void]$bp.Children.Add($okBtn); [void]$bp.Children.Add($cancel)
    @{ Panel = $bp; Ok = $okBtn; Cancel = $cancel }
}

# Fields: @{ Name; Label; Type = Text|Password|Check|Combo|Multiline|Info; Default; Items; Editable; ToolTip }
# OnChange (optional) runs whenever a text field changes and gets the ordered field->control map.
function Show-InputDialog {
    param([string]$Title, [object[]]$Fields, [string]$Note, [scriptblock]$OnChange, [int]$FieldWidth = 320)
    $w = New-DialogWindow $Title
    $w.SizeToContent = 'WidthAndHeight'
    $w.ResizeMode = 'NoResize'

    $root = New-Object Windows.Controls.StackPanel
    $root.Margin = '16'
    if ($Note) {
        $tb = New-Object Windows.Controls.TextBlock
        $tb.Text = $Note; $tb.TextWrapping = 'Wrap'; $tb.MaxWidth = 480; $tb.Margin = '0,0,0,12'; $tb.Foreground = '#444444'
        [void]$root.Children.Add($tb)
    }

    $g = New-Object Windows.Controls.Grid
    $c0 = New-Object Windows.Controls.ColumnDefinition; $c0.Width = [Windows.GridLength]::Auto
    $c1 = New-Object Windows.Controls.ColumnDefinition; $c1.Width = New-Object Windows.GridLength($FieldWidth)
    [void]$g.ColumnDefinitions.Add($c0); [void]$g.ColumnDefinitions.Add($c1)

    $controls = [ordered]@{}
    $row = 0
    foreach ($f in $Fields) {
        $rd = New-Object Windows.Controls.RowDefinition; $rd.Height = [Windows.GridLength]::Auto
        [void]$g.RowDefinitions.Add($rd)
        $type = if ($f.Type) { $f.Type } else { 'Text' }
        if ($type -ne 'Check') {
            $lbl = New-Object Windows.Controls.TextBlock
            $lbl.Text = $f.Label; $lbl.VerticalAlignment = 'Center'; $lbl.Margin = '0,0,12,8'
            [Windows.Controls.Grid]::SetRow($lbl, $row); [Windows.Controls.Grid]::SetColumn($lbl, 0)
            [void]$g.Children.Add($lbl)
        }
        switch ($type) {
            'Password' { $c = New-Object Windows.Controls.PasswordBox; $c.Height = 24; $c.VerticalContentAlignment = 'Center' }
            'Check' {
                $c = New-Object Windows.Controls.CheckBox
                $c.Content = $f.Label; $c.IsChecked = [bool]$f.Default
            }
            'Combo' {
                $c = New-Object Windows.Controls.ComboBox
                $c.IsEditable = [bool]$f.Editable; $c.Height = 24
                foreach ($i in @($f.Items)) { [void]$c.Items.Add([string]$i) }
                if ($null -ne $f.Default) {
                    if ($c.IsEditable) { $c.Text = [string]$f.Default } else { $c.SelectedItem = [string]$f.Default }
                }
                if ($c.SelectedIndex -lt 0 -and -not $c.IsEditable -and $c.Items.Count) { $c.SelectedIndex = 0 }
            }
            'Multiline' {
                $c = New-Object Windows.Controls.TextBox
                $c.AcceptsReturn = $true; $c.Height = 110; $c.TextWrapping = 'Wrap'
                $c.VerticalScrollBarVisibility = 'Auto'; $c.Text = [string]$f.Default
            }
            'Info' {
                $c = New-Object Windows.Controls.TextBox
                $c.IsReadOnly = $true; $c.BorderThickness = '0'; $c.Background = 'Transparent'; $c.Text = [string]$f.Default
            }
            default {
                $c = New-Object Windows.Controls.TextBox
                $c.Height = 24; $c.VerticalContentAlignment = 'Center'; $c.Text = [string]$f.Default
            }
        }
        $c.Margin = '0,0,0,8'
        if ($f.ToolTip) { $c.ToolTip = $f.ToolTip }
        [Windows.Controls.Grid]::SetRow($c, $row); [Windows.Controls.Grid]::SetColumn($c, 1)
        [void]$g.Children.Add($c)
        $controls[$f.Name] = @{ Control = $c; Type = $type }
        $row++
    }
    [void]$root.Children.Add($g)

    if ($OnChange) {
        foreach ($k in $controls.Keys) {
            $ci = $controls[$k]
            if ($ci.Type -in 'Text', 'Multiline') {
                $ci.Control.Add_TextChanged({
                    if (-not $script:InDialogChange) {
                        $script:InDialogChange = $true
                        try { & $OnChange $controls } finally { $script:InDialogChange = $false }
                    }
                })
            }
        }
    }

    $btns = New-DialogButtons
    $btns.Ok.Add_Click({ $w.DialogResult = $true })
    [void]$root.Children.Add($btns.Panel)
    $w.Content = $root

    $first = @($controls.Values | Where-Object { $_.Type -ne 'Info' })[0].Control
    $w.Add_ContentRendered({ if ($first) { [void]$first.Focus() } })

    if (-not $w.ShowDialog()) { return $null }
    $result = @{}
    foreach ($k in $controls.Keys) {
        $c = $controls[$k]
        $result[$k] = switch ($c.Type) {
            'Password' { $c.Control.SecurePassword }
            'Check'    { [bool]$c.Control.IsChecked }
            'Combo'    { if ($c.Control.IsEditable) { $c.Control.Text } else { [string]$c.Control.SelectedItem } }
            default    { $c.Control.Text }
        }
    }
    $result
}

# Actions: @{ Label; Handler = { param($selectedRows) ... }; NeedsSelection = $true }
# A handler that returns $false skips the reload.
function Show-ListWindow {
    param([string]$Title, [scriptblock]$Loader, [object[]]$Actions = @(), [string]$Note, [int]$Width = 920, [int]$Height = 580)
    $w = New-DialogWindow $Title
    $w.Width = $Width; $w.Height = $Height

    $dock = New-Object Windows.Controls.DockPanel
    $dock.Margin = '10'
    if ($Note) {
        $tb = New-Object Windows.Controls.TextBlock
        $tb.Text = $Note; $tb.TextWrapping = 'Wrap'; $tb.Margin = '0,0,0,8'; $tb.Foreground = '#444444'
        [Windows.Controls.DockPanel]::SetDock($tb, 'Top')
        [void]$dock.Children.Add($tb)
    }
    $bp = New-Object Windows.Controls.WrapPanel
    $bp.Margin = '0,8,0,0'
    [Windows.Controls.DockPanel]::SetDock($bp, 'Bottom')
    [void]$dock.Children.Add($bp)

    $grid = New-Object Windows.Controls.DataGrid
    $grid.AutoGenerateColumns = $true; $grid.IsReadOnly = $true; $grid.CanUserAddRows = $false
    $grid.HeadersVisibility = 'Column'; $grid.GridLinesVisibility = 'Horizontal'
    $grid.HorizontalGridLinesBrush = '#E6E6E6'; $grid.AlternatingRowBackground = '#F6F8FB'
    $grid.SelectionMode = 'Extended'
    $grid.Add_AutoGeneratingColumn($script:GridColumnHandler)
    [void]$dock.Children.Add($grid)

    foreach ($a in $Actions) {
        $b = New-Object Windows.Controls.Button
        $b.Content = $a.Label; $b.Tag = $a; $b.Margin = '0,0,6,0'; $b.Padding = '10,3'; $b.MinWidth = 70
        $b.Add_Click({
            param($sender, $e)
            $act = $sender.Tag
            Invoke-Safe -What $act.Label -Action {
                $sel = @($grid.SelectedItems)
                if ($act.NeedsSelection -and $sel.Count -eq 0) { throw 'Select one or more rows first.' }
                $changed = & $act.Handler $sel
                if ($changed -ne $false) { $grid.ItemsSource = @(& $Loader | ConvertTo-Rows) }
            }
        })
        [void]$bp.Children.Add($b)
    }
    $close = New-Object Windows.Controls.Button
    $close.Content = 'Close'; $close.IsCancel = $true; $close.Margin = '12,0,0,0'; $close.Padding = '10,3'; $close.MinWidth = 70
    [void]$bp.Children.Add($close)

    $w.Content = $dock
    Invoke-Safe -What $Title -Action { $grid.ItemsSource = @(& $Loader | ConvertTo-Rows) }
    [void]$w.ShowDialog()
}

function Request-Credential {
    $default = if ($script:Cred) { $script:Cred.UserName }
               elseif ($script:Settings.UserName) { $script:Settings.UserName }
               elseif ($env:USERDOMAIN) { "$env:USERDOMAIN\" }
               else { '' }
    $r = Show-InputDialog -Title 'Admin credentials' -Note ("Enter the on-prem AD account to manage with, as DOMAIN\user or user@domain. " +
        "The password is kept in memory only, for as long as this window is open.") -Fields @(
        @{ Name = 'User'; Label = 'Username'; Default = $default },
        @{ Name = 'Password'; Label = 'Password'; Type = 'Password' })
    if (-not $r) { return $false }
    if (-not $r.User.Trim() -or $r.User.Trim().EndsWith('\') -or $r.Password.Length -eq 0) { throw 'Username and password are both required.' }
    $script:Cred = New-Object System.Management.Automation.PSCredential($r.User.Trim(), $r.Password)
    # New credentials: every open connection belonged to the old account.
    foreach ($k in @($script:Svc.Keys)) { if ($script:Svc[$k].State -ne 'Off') { Disconnect-Service $k -KeepSessions } }
    Clear-RemoteSessions
    $ui.txtWho.Text = "Using $($script:Cred.UserName)"
    Save-ToolSettings
    $true
}
#endregion

#region Remoting ------------------------------------------------------------------------------------
function Clear-RemoteSessions {
    foreach ($s in @($script:Sessions.Values)) { Remove-PSSession -Session $s -ErrorAction SilentlyContinue }
    $script:Sessions = @{}
}

function Remove-RemoteSession([string]$ComputerName) {
    $key = $ComputerName.ToLowerInvariant()
    $s = $script:Sessions[$key]
    if ($s) {
        Remove-PSSession -Session $s -ErrorAction SilentlyContinue
        $script:Sessions.Remove($key)
        Write-Log "Disconnected from $ComputerName"
    }
}

function Get-RemoteSession([string]$ComputerName) {
    if (-not $script:Cred) {
        if (-not (Request-Credential)) { throw 'No credentials entered.' }
    }
    if (-not $ComputerName) { throw 'No server name given.' }
    $key = $ComputerName.ToLowerInvariant()
    $s = $script:Sessions[$key]
    if ($s -and $s.State -eq 'Opened' -and $s.Availability -eq 'Available') { return $s }
    if ($s) { Remove-PSSession -Session $s -ErrorAction SilentlyContinue }

    Set-Status "Connecting to $ComputerName ..."
    try {
        $opt = New-PSSessionOption -OpenTimeout 20000 -OperationTimeout 600000
        $s = New-PSSession -ComputerName $ComputerName -Credential $script:Cred -Authentication Negotiate -SessionOption $opt -ErrorAction Stop
    }
    catch {
        $m = $_.Exception.Message
        if ($m -match 'TrustedHosts') {
            $m += "`n`nHint: use the server's full DNS name (for example dc01.$($ui.txtDomain.Text)) so Kerberos is used, and enter the username as DOMAIN\user."
        }
        elseif ($m -match 'Access is denied|logon failure|user name or password|credentials') {
            $m += "`n`nHint: check the username (DOMAIN\user) and password, and that this account is allowed to use PowerShell remoting on that server."
        }
        throw "Could not connect to $ComputerName.`n`n$m"
    }
    Invoke-Command -Session $s -ScriptBlock $script:RemoteBootstrap
    $script:Sessions[$key] = $s
    Write-Log "Connected to $ComputerName as $($script:Cred.UserName)"
    $s
}

function Invoke-Remote {
    param([string]$ComputerName, [scriptblock]$ScriptBlock, [object[]]$ArgumentList = @())
    $s = Get-RemoteSession $ComputerName
    Invoke-Command -Session $s -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -ErrorAction Stop
}
#endregion

#region AD: rows, glyphs, tree ----------------------------------------------------------------------
$script:AdGlyphs = @{
    user                              = @(0xE77B, '#2B6CB0')
    inetOrgPerson                     = @(0xE77B, '#2B6CB0')
    computer                          = @(0xE7F4, '#4A5568')
    group                             = @(0xE716, '#2F855A')
    contact                           = @(0xE779, '#805AD5')
    organizationalUnit                = @(0xE8B7, '#C9921A')
    domainDNS                         = @(0xE774, '#2B6CB0')
    'msDS-GroupManagedServiceAccount' = @(0xE7EF, '#DD6B20')
    'msDS-ManagedServiceAccount'      = @(0xE7EF, '#DD6B20')
    foreignSecurityPrincipal          = @(0xE77B, '#718096')
}

function Get-AdGlyphInfo([string]$Class, [string]$Disabled, [string]$Locked) {
    $g = $script:AdGlyphs[$Class]
    if (-not $g) { $g = if ($script:AdContainerClasses -contains $Class) { @(0xE8B7, '#7A8899') } else { @(0xE7C3, '#718096') } }
    $glyph = [int]$g[0]; $color = [string]$g[1]
    if ($Class -in 'user', 'inetOrgPerson') {
        if ($Locked) { $glyph = 0xE72E; $color = '#C53030' }
        elseif ($Disabled) { $glyph = 0xE8F8; $color = '#9AA5B1' }
    }
    elseif ($Disabled) { $color = '#9AA5B1' }
    @{ Glyph = [string][char]$glyph; Color = $color }
}

function ConvertTo-AdRows {
    param([Parameter(ValueFromPipeline)]$InputObject)
    process {
        if ($null -eq $InputObject) { return }
        $r = $InputObject | Select-Object -Property * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName, Glyph, GlyphColor
        $g = Get-AdGlyphInfo $r.Class $r.Disabled $r.Locked
        $r | Add-Member -NotePropertyName Glyph -NotePropertyValue $g.Glyph
        $r | Add-Member -NotePropertyName GlyphColor -NotePropertyValue $g.Color
        $r
    }
}

function Test-AdContainer([string]$Class) { $script:AdContainerClasses -contains $Class }

function New-GlyphHeader([string]$Class, [string]$Text) {
    $gi = Get-AdGlyphInfo $Class '' ''
    $sp = New-Object Windows.Controls.StackPanel
    $sp.Orientation = 'Horizontal'
    $g = New-GlyphText $gi.Glyph $gi.Color 14
    $g.Margin = '0,0,6,0'
    $t = New-Object Windows.Controls.TextBlock
    $t.Text = $Text; $t.VerticalAlignment = 'Center'
    [void]$sp.Children.Add($g); [void]$sp.Children.Add($t)
    $sp
}

function New-AdTreeItem([string]$Name, [string]$DN, [string]$Class) {
    $item = New-Object Windows.Controls.TreeViewItem
    $item.Header = New-GlyphHeader $Class $Name
    $item.Tag = [pscustomobject]@{ DN = $DN; Class = $Class; Name = $Name; Loaded = $false }
    [void]$item.Items.Add('Loading...')
    $item
}

function Expand-AdTreeItem($Item) {
    $rows = @(Invoke-Remote (Get-DcName) $script:sbAdChildren @($Item.Tag.DN, $true, [bool]$ui.chkAdAdvanced.IsChecked) | ConvertTo-AdRows)
    $Item.Items.Clear()
    foreach ($r in $rows) { [void]$Item.Items.Add((New-AdTreeItem $r.Name $r.DN $r.Class)) }
    $Item.Tag.Loaded = $true
}

$script:TreeExpandedHandler = [Windows.RoutedEventHandler] {
    param($sender, $e)
    $item = $e.OriginalSource
    if ($item -isnot [Windows.Controls.TreeViewItem] -or $item.Tag.Loaded) { return }
    Invoke-Safe -What 'Expand' -Action { Expand-AdTreeItem $item }
}

function New-AdRootItem {
    $info = $script:DomainInfo
    $root = New-AdTreeItem $info.DNSRoot $info.DN 'domainDNS'
    Expand-AdTreeItem $root
    $root
}

function Initialize-AdTree {
    $ui.treeAd.Items.Clear()
    $root = New-AdRootItem
    [void]$ui.treeAd.Items.Add($root)
    $root.IsExpanded = $true
    $root.IsSelected = $true
}

function Find-AdTreeItem([string]$DN, $Items) {
    if ($null -eq $Items) { $Items = $ui.treeAd.Items }
    foreach ($i in $Items) {
        if ($i -isnot [Windows.Controls.TreeViewItem]) { continue }
        if ($i.Tag.DN -eq $DN) { return $i }
        if ($i.Tag.Loaded) { $f = Find-AdTreeItem $DN $i.Items; if ($f) { return $f } }
    }
}

function Reset-AdTreeItem($Item) {
    if (-not $Item -or -not $Item.Tag.Loaded) { return }
    $Item.Tag.Loaded = $false
    $Item.Items.Clear()
    [void]$Item.Items.Add('Loading...')
    if ($Item.IsExpanded) { Expand-AdTreeItem $Item }
}

# Expands the tree down to a container and selects it (which shows its contents).
function Select-AdTreeNode([string]$DN) {
    $root = @($ui.treeAd.Items)[0]
    if (-not $root) { return }
    $rootDN = $root.Tag.DN
    if (-not $DN.EndsWith($rootDN, [StringComparison]::OrdinalIgnoreCase)) { return }
    $rel = $DN.Substring(0, $DN.Length - $rootDN.Length).TrimEnd(',')
    $rdns = @(if ($rel) { [regex]::Split($rel, '(?<!\\),') })
    [array]::Reverse($rdns)
    $item = $root
    $cur = $rootDN
    foreach ($r in $rdns) {
        if (-not $item.Tag.Loaded) { Expand-AdTreeItem $item }
        $item.IsExpanded = $true
        $cur = "$r,$cur"
        $next = $item.Items | Where-Object { $_ -is [Windows.Controls.TreeViewItem] -and $_.Tag.DN -eq $cur } | Select-Object -First 1
        if (-not $next) {
            # Not in the tree (hidden container): just show its contents.
            Show-AdList $DN (Get-CNFromDN $DN)
            return
        }
        $item = $next
    }
    if ($item.IsSelected) { Show-AdList $item.Tag.DN $item.Tag.Name }
    else { $item.IsSelected = $true }
    $item.BringIntoView()
}

function Reset-AdTreeAndSelect([string]$DN) {
    Initialize-AdTree
    if ($DN) { Select-AdTreeNode $DN }
}

function Get-AdTreeRow($Item) {
    $t = $Item.Tag
    $type = switch ($t.Class) { 'organizationalUnit' { 'Organizational Unit' } 'domainDNS' { 'Domain' } 'container' { 'Container' } default { $t.Class } }
    [pscustomobject]@{ Name = $t.Name; Class = $t.Class; TypeText = $type; DN = $t.DN; Disabled = ''; Locked = ''; FromTree = $true }
}
#endregion

#region AD: list pane -------------------------------------------------------------------------------
function Show-AdList([string]$DN, [string]$Name) {
    $script:AdFind = $null
    $script:AdCurrent = @{ DN = $DN; Name = $Name }
    Set-Status "Loading $Name ..."
    $rows = @(Invoke-Remote (Get-DcName) $script:sbAdChildren @($DN, $false, [bool]$ui.chkAdAdvanced.IsChecked) | ConvertTo-AdRows)
    $ui.gridAd.ItemsSource = $rows
    $ui.gridAd.Columns[4].Visibility = 'Collapsed'
    $ui.txtAdPath.Text = $Name
    $ui.txtAdPath.ToolTip = $DN
    $ui.txtAdCount.Text = "$($rows.Count) objects"
    Set-Status "$Name - $($rows.Count) objects"
}

function Find-AdObjects([switch]$Locked) {
    if (-not $script:AdCurrent) { throw 'Connect first.' }
    $text = $ui.txtAdFind.Text.Trim()
    $type = [string]$ui.cmbAdType.SelectedItem
    if (-not $Locked -and -not $text) { throw 'Type a name to find.' }
    $base = if ($Locked) { $script:DomainInfo.DN } else { $script:AdCurrent.DN }
    Set-Status 'Searching...'
    $rows = @(Invoke-Remote (Get-DcName) $script:sbAdSearch @($text, $type, $base, [bool]$Locked) | ConvertTo-AdRows)
    $script:AdFind = @{ Locked = [bool]$Locked }
    $ui.gridAd.ItemsSource = $rows
    $ui.gridAd.Columns[4].Visibility = 'Visible'
    $ui.txtAdPath.Text = if ($Locked) { "Locked-out users in $($script:DomainInfo.DNSRoot)" } else { "Search results for '$text' in $($script:AdCurrent.Name)" }
    $ui.txtAdCount.Text = "$($rows.Count) found" + $(if ($rows.Count -ge 2000) { ' (first 2000)' })
    Set-Status "$($rows.Count) found."
}

function Update-AdView {
    if ($script:AdFind) { Find-AdObjects -Locked:$script:AdFind.Locked }
    elseif ($script:AdCurrent) { Show-AdList $script:AdCurrent.DN $script:AdCurrent.Name }
}

function Select-AdRow([string]$DN) {
    $row = @($ui.gridAd.ItemsSource) | Where-Object { $_.DN -eq $DN } | Select-Object -First 1
    if ($row) { $ui.gridAd.SelectedItem = $row; $ui.gridAd.ScrollIntoView($row) }
}

function Get-SelectedAdRows { @($ui.gridAd.SelectedItems) }

function Open-AdRow($Row) {
    if (-not $Row) { return }
    if (Test-AdContainer $Row.Class) { Select-AdTreeNode $Row.DN }
    else { Show-AdObjectProperties $Row.DN }
}

function Move-AdUp {
    if (-not $script:AdCurrent -or $script:AdCurrent.DN -eq $script:DomainInfo.DN) { return }
    Select-AdTreeNode (Get-ParentDN $script:AdCurrent.DN)
}
#endregion

#region AD: object picker and container picker ------------------------------------------------------
$script:GlyphTemplateXaml = '<DataTemplate xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"><TextBlock FontFamily="Segoe MDL2 Assets" FontSize="14" Text="{Binding Glyph}" Foreground="{Binding GlyphColor}" HorizontalAlignment="Center" VerticalAlignment="Center"/></DataTemplate>'

function New-AdObjectGrid([switch]$ShowFolder) {
    $g = New-Object Windows.Controls.DataGrid
    $g.AutoGenerateColumns = $false; $g.IsReadOnly = $true; $g.CanUserAddRows = $false
    $g.HeadersVisibility = 'Column'; $g.GridLinesVisibility = 'None'; $g.SelectionMode = 'Extended'; $g.RowHeight = 22
    $g.BorderBrush = '#CCCCCC'
    $gc = New-Object Windows.Controls.DataGridTemplateColumn
    $gc.CellTemplate = [Windows.Markup.XamlReader]::Parse($script:GlyphTemplateXaml)
    $gc.Width = 26
    [void]$g.Columns.Add($gc)
    $cols = @(@('Name', 'Name', 1.2), @('Type', 'TypeText', 1))
    if ($ShowFolder) { $cols += , @('Folder', 'Folder', 1.4) }
    foreach ($c in $cols) {
        $tc = New-Object Windows.Controls.DataGridTextColumn
        $tc.Header = $c[0]
        $tc.Binding = New-Object Windows.Data.Binding($c[1])
        $tc.Width = New-Object Windows.Controls.DataGridLength($c[2], [Windows.Controls.DataGridLengthUnitType]::Star)
        [void]$g.Columns.Add($tc)
    }
    $g
}

function Show-PickList([string]$Title, [object[]]$Rows, [string]$Note) {
    $w = New-DialogWindow $Title
    $w.Width = 680; $w.Height = 420
    $dock = New-Object Windows.Controls.DockPanel
    $dock.Margin = '12'
    if ($Note) {
        $tb = New-Object Windows.Controls.TextBlock
        $tb.Text = $Note; $tb.TextWrapping = 'Wrap'; $tb.Margin = '0,0,0,8'
        [Windows.Controls.DockPanel]::SetDock($tb, 'Top'); [void]$dock.Children.Add($tb)
    }
    $btns = New-DialogButtons
    [Windows.Controls.DockPanel]::SetDock($btns.Panel, 'Bottom'); [void]$dock.Children.Add($btns.Panel)
    $grid = New-AdObjectGrid -ShowFolder
    $grid.ItemsSource = @($Rows)
    [void]$dock.Children.Add($grid)
    $btns.Ok.Add_Click({ $w.DialogResult = $true })
    $grid.Add_MouseDoubleClick({ if ($grid.SelectedItem) { $w.DialogResult = $true } })
    $w.Content = $dock
    if (-not $w.ShowDialog()) { return }
    @($grid.SelectedItems)
}

# Like ADUC's "Select Users, Contacts, Computers, or Groups" dialog. Returns AD rows (with .DN), or nothing.
function Show-SelectObjects {
    param([string]$Title = 'Select objects', [string[]]$Classes = @('user', 'group', 'computer', 'contact'), [switch]$Single)
    $names = @{ user = 'users'; group = 'groups'; computer = 'computers'; contact = 'contacts'; msa = 'service accounts' }
    $kinds = ($Classes | ForEach-Object { $names[$_] }) -join ', '
    $r = Show-InputDialog -Title $Title -Note ("Enter the object names to select ($kinds). Separate several names with ; or new lines. " +
        "Part of a name, a username or a display name is fine; if more than one object matches you'll be asked to pick.") -Fields @(
        @{ Name = 'Names'; Label = 'Object names:'; Type = $(if ($Single) { 'Text' } else { 'Multiline' }) })
    if (-not $r) { return }
    $list = @($r.Names -split '[;\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if (-not $list.Count) { return }
    if ($Single -and $list.Count -gt 1) { throw 'Enter just one name.' }
    $rows = @(Invoke-Remote (Get-DcName) $script:sbAdResolve @($list, $Classes) | ConvertTo-AdRows)
    $picked = New-Object Collections.ArrayList
    foreach ($n in $list) {
        $m = @($rows | Where-Object { $_.Query -eq $n })
        if ($m.Count -eq 0) { throw "No $kinds named '$n' were found." }
        if ($m.Count -gt 1) {
            $exact = @($m | Where-Object { $_.Name -eq $n -or $_.SamAccountName -eq $n -or $_.SamAccountName -eq "$n`$" })
            if ($exact.Count -eq 1) { $m = $exact }
            else {
                $m = @(Show-PickList -Title 'Multiple names found' -Rows $m -Note "More than one object matched '$n'. Select one or more:")
                if (-not $m.Count) { return }
                if ($Single) { $m = @($m[0]) }
            }
        }
        foreach ($x in $m) { [void]$picked.Add($x) }
    }
    $picked.ToArray()
}

# Like ADUC's Move dialog: pick a container from the tree.
function Show-ContainerPicker([string]$Title = 'Move', [string]$Note = 'Move object into container:') {
    $w = New-DialogWindow $Title
    $w.Width = 440; $w.Height = 540
    $dock = New-Object Windows.Controls.DockPanel
    $dock.Margin = '12'
    $tb = New-Object Windows.Controls.TextBlock
    $tb.Text = $Note; $tb.Margin = '0,0,0,8'
    [Windows.Controls.DockPanel]::SetDock($tb, 'Top'); [void]$dock.Children.Add($tb)
    $btns = New-DialogButtons
    [Windows.Controls.DockPanel]::SetDock($btns.Panel, 'Bottom'); [void]$dock.Children.Add($btns.Panel)
    $tree = New-Object Windows.Controls.TreeView
    $tree.AddHandler([Windows.Controls.TreeViewItem]::ExpandedEvent, $script:TreeExpandedHandler)
    [void]$dock.Children.Add($tree)
    $root = New-AdRootItem
    [void]$tree.Items.Add($root)
    $root.IsExpanded = $true
    $root.IsSelected = $true
    $btns.Ok.Add_Click({ $w.DialogResult = $true })
    $w.Content = $dock
    if (-not $w.ShowDialog()) { return $null }
    $sel = $tree.SelectedItem
    if ($sel -is [Windows.Controls.TreeViewItem]) { $sel.Tag } else { $null }
}
#endregion

#region AD: actions ---------------------------------------------------------------------------------
function Get-RowsLabel([object[]]$Rows) {
    if ($Rows.Count -eq 1) { "the $($Rows[0].TypeText) named '$($Rows[0].Name)'" }
    else {
        $list = ($Rows | Select-Object -First 15 | ForEach-Object { $_.Name }) -join "`n"
        if ($Rows.Count -gt 15) { $list += "`n...and $($Rows.Count - 15) more" }
        "these $($Rows.Count) objects?`n`n$list"
    }
}

function Update-AfterChange([object[]]$Rows) {
    if (@($Rows | Where-Object { $_.FromTree }).Count) {
        Reset-AdTreeAndSelect (Get-ParentDN $Rows[0].DN)
        return
    }
    if (@($Rows | Where-Object { Test-AdContainer $_.Class }).Count -and $script:AdCurrent) {
        Reset-AdTreeItem (Find-AdTreeItem $script:AdCurrent.DN)
    }
    Update-AdView
}

function Remove-AdRows([object[]]$Rows) {
    $Rows = @($Rows)
    if (-not $Rows.Count) { throw 'Select something to delete.' }
    $label = Get-RowsLabel $Rows
    $q = if ($Rows.Count -eq 1) { "Are you sure you want to delete $label?" } else { "Are you sure you want to delete $label" }
    if (-not (Confirm-Action $q 'Active Directory Domain Services')) { return }
    $dc = Get-DcName
    $done = New-Object Collections.ArrayList
    try {
        foreach ($r in $Rows) {
            try { [void](Invoke-Remote $dc $script:sbAdAction @('Delete', @($r.DN), $null)) }
            catch {
                if ($_.Exception.Message -match 'leaf|child objects') {
                    if (-not (Confirm-Action "'$($r.Name)' contains other objects.`n`nDelete it and everything in it? This cannot be undone." 'Delete subtree')) { continue }
                    [void](Invoke-Remote $dc $script:sbAdAction @('DeleteTree', @($r.DN), $null))
                }
                else { throw }
            }
            Write-Audit "Deleted $($r.TypeText) $($r.DN)"
            [void]$done.Add($r)
        }
    }
    finally {
        if ($done.Count) { Update-AfterChange $done.ToArray(); Set-Status "Deleted $($done.Count) object(s)." }
    }
}

function Move-AdRows([object[]]$Rows, [string]$TargetDN, [string]$TargetName, [switch]$Confirm) {
    $Rows = @($Rows)
    if (-not $Rows.Count) { return }
    if ($Confirm) {
        $what = if ($Rows.Count -eq 1) { "'$($Rows[0].Name)'" } else { "these $($Rows.Count) objects" }
        $msg = "Moving objects in Active Directory can stop things that depend on where they are from working, " +
               "such as Group Policy and delegated permissions.`n`nMove $what to '$TargetName'?"
        if (-not (Confirm-Action $msg 'Active Directory Domain Services')) { return }
    }
    [void](Invoke-Remote (Get-DcName) $script:sbAdAction @('Move', @($Rows | ForEach-Object { $_.DN }), $TargetDN))
    Write-Audit "Moved $(($Rows | ForEach-Object { $_.Name }) -join ', ') to $TargetDN"
    if (@($Rows | Where-Object { $_.FromTree -or (Test-AdContainer $_.Class) }).Count) {
        $keep = if (@($Rows | Where-Object { $_.FromTree }).Count) { $TargetDN } else { $script:AdCurrent.DN }
        Reset-AdTreeAndSelect $keep
    }
    else { Update-AdView }
    Set-Status "Moved $($Rows.Count) object(s) to $TargetName."
}

function Move-AdRowsWithPicker([object[]]$Rows) {
    $t = Show-ContainerPicker
    if ($t) { Move-AdRows $Rows $t.DN $t.Name }
}

function Invoke-AdAccountAction([object[]]$Rows, [string]$Action) {
    $Rows = @($Rows)
    [void](Invoke-Remote (Get-DcName) $script:sbAdAction @($Action, @($Rows | ForEach-Object { $_.DN }), $null))
    Write-Audit "${Action}: $(($Rows | ForEach-Object { $_.Name }) -join ', ')"
    $past = switch ($Action) { 'Enable' { 'enabled' } 'Disable' { 'disabled' } 'Unlock' { 'unlocked' } default { $Action } }
    Update-AdView
    $msg = if ($Rows.Count -eq 1) { "Object $($Rows[0].Name) has been $past." } else { "$($Rows.Count) objects have been $past." }
    Set-Status $msg
    if ($Action -ne 'Unlock') { [void][Windows.MessageBox]::Show($msg, 'Active Directory Domain Services', 'OK', 'Information') }
}

function Reset-AdPasswordDialog([object[]]$Rows) {
    $Rows = @($Rows)
    $locked = @($Rows | Where-Object { $_.Locked }).Count -gt 0
    $r = Show-InputDialog -Title 'Reset Password' -Note ($(if ($Rows.Count -eq 1) { $Rows[0].Name } else { "$($Rows.Count) users" }) +
        "`nAccount lockout status: " + $(if ($locked) { 'Locked' } else { 'Unlocked' })) -Fields @(
        @{ Name = 'P1'; Label = 'New password:'; Type = 'Password' },
        @{ Name = 'P2'; Label = 'Confirm password:'; Type = 'Password' },
        @{ Name = 'MustChange'; Label = 'User must change password at next logon'; Type = 'Check'; Default = $true },
        @{ Name = 'Unlock'; Label = "Unlock the user's account"; Type = 'Check'; Default = $locked })
    if (-not $r) { return }
    if ($r.P1.Length -eq 0) { throw 'The password cannot be empty.' }
    if (-not (Test-SecureStringEqual $r.P1 $r.P2)) { throw 'The New and Confirm passwords must match.' }
    [void](Invoke-Remote (Get-DcName) $script:sbAdAction @('ResetPassword', @($Rows | ForEach-Object { $_.DN }), @{ Password = $r.P1; MustChange = $r.MustChange; Unlock = $r.Unlock }))
    Write-Audit "Reset password: $(($Rows | ForEach-Object { $_.Name }) -join ', ') (must change: $($r.MustChange), unlock: $($r.Unlock))"
    Update-AdView
    [void][Windows.MessageBox]::Show("The password has been changed.", 'Active Directory Domain Services', 'OK', 'Information')
}

function Add-AdRowsToGroup([object[]]$Rows) {
    $Rows = @($Rows)
    $groups = @(Show-SelectObjects -Title 'Select Groups' -Classes 'group')
    if (-not $groups.Count) { return }
    [void](Invoke-Remote (Get-DcName) $script:sbAdAction @('AddToGroup', @($Rows | ForEach-Object { $_.DN }), @($groups | ForEach-Object { $_.DN })))
    Write-Audit "Added $(($Rows | ForEach-Object { $_.Name }) -join ', ') to $(($groups | ForEach-Object { $_.Name }) -join ', ')"
    [void][Windows.MessageBox]::Show('The Add to Group operation was successfully completed.', 'Active Directory Domain Services', 'OK', 'Information')
}

function Rename-AdRowDialog($Row) {
    $dc = Get-DcName
    $rep = @{}; $clr = New-Object Collections.ArrayList
    switch ($Row.Class) {
        { $_ -in 'user', 'inetOrgPerson' } {
            $a = Invoke-Remote $dc $script:sbAdGetAttrs @($Row.DN, @('givenName', 'sn', 'displayName', 'userPrincipalName', 'sAMAccountName'))
            $upn = [string]$a.userPrincipalName
            $at = $upn.LastIndexOf('@')
            $pre = if ($at -ge 0) { $upn.Substring(0, $at) } else { $upn }
            $suf = if ($at -ge 0) { $upn.Substring($at + 1) } else { @(Get-UpnSuffixes)[0] }
            $r = Show-InputDialog -Title 'Rename User' -Fields @(
                @{ Name = 'Name'; Label = 'Full name:'; Default = $Row.Name },
                @{ Name = 'givenName'; Label = 'First name:'; Default = $a.givenName },
                @{ Name = 'sn'; Label = 'Last name:'; Default = $a.sn },
                @{ Name = 'displayName'; Label = 'Display name:'; Default = $a.displayName },
                @{ Name = 'Logon'; Label = 'User logon name:'; Default = $pre },
                @{ Name = 'Suffix'; Label = 'UPN suffix (@):'; Type = 'Combo'; Editable = $true; Items = (Get-UpnSuffixes); Default = $suf },
                @{ Name = 'sAMAccountName'; Label = "User logon name (pre-Windows 2000): $(Get-NetBiosName)\"; Default = $a.sAMAccountName })
            if (-not $r) { return }
            foreach ($k in 'givenName', 'sn', 'displayName', 'sAMAccountName') {
                $v = $r[$k].Trim()
                if ($v -cne [string]$a[$k]) { if ($v) { $rep[$k] = $v } else { [void]$clr.Add($k) } }
            }
            $newUpn = if ($r.Logon.Trim()) { "$($r.Logon.Trim())@$($r.Suffix.Trim())" } else { '' }
            if ($newUpn -cne $upn) { if ($newUpn) { $rep.userPrincipalName = $newUpn } else { [void]$clr.Add('userPrincipalName') } }
        }
        'group' {
            $a = Invoke-Remote $dc $script:sbAdGetAttrs @($Row.DN, @('sAMAccountName'))
            $r = Show-InputDialog -Title 'Rename Group' -Fields @(
                @{ Name = 'Name'; Label = 'Group name:'; Default = $Row.Name },
                @{ Name = 'Sam'; Label = 'Group name (pre-Windows 2000):'; Default = $a.sAMAccountName })
            if (-not $r) { return }
            if ($r.Sam.Trim() -and $r.Sam.Trim() -cne [string]$a.sAMAccountName) { $rep.sAMAccountName = $r.Sam.Trim() }
        }
        'contact' {
            $a = Invoke-Remote $dc $script:sbAdGetAttrs @($Row.DN, @('givenName', 'sn', 'displayName'))
            $r = Show-InputDialog -Title 'Rename Contact' -Fields @(
                @{ Name = 'Name'; Label = 'Full name:'; Default = $Row.Name },
                @{ Name = 'givenName'; Label = 'First name:'; Default = $a.givenName },
                @{ Name = 'sn'; Label = 'Last name:'; Default = $a.sn },
                @{ Name = 'displayName'; Label = 'Display name:'; Default = $a.displayName })
            if (-not $r) { return }
            foreach ($k in 'givenName', 'sn', 'displayName') {
                $v = $r[$k].Trim()
                if ($v -cne [string]$a[$k]) { if ($v) { $rep[$k] = $v } else { [void]$clr.Add($k) } }
            }
        }
        default {
            $r = Show-InputDialog -Title "Rename $($Row.TypeText)" -Fields @(@{ Name = 'Name'; Label = 'New name:'; Default = $Row.Name })
            if (-not $r) { return }
        }
    }
    $newName = $r.Name.Trim()
    if (-not $newName) { throw 'The name cannot be empty.' }
    $newDN = Invoke-Remote $dc $script:sbAdRename @($Row.DN, $newName, $rep, $clr.ToArray())
    Write-Audit "Renamed $($Row.DN) to '$newName'$(if ($rep.Count -or $clr.Count) { " and updated $((@($rep.Keys) + @($clr)) -join ', ')" })"
    if ($Row.FromTree -or (Test-AdContainer $Row.Class)) { Reset-AdTreeAndSelect $(if ($Row.FromTree) { [string]$newDN } else { $script:AdCurrent.DN }) }
    else { Update-AdView; Select-AdRow ([string]$newDN) }
}

function Show-AdLapsWindow($Row) { Show-AdObjectProperties $Row.DN -StartTab 'LAPS' }
#endregion

#region AD: new objects -----------------------------------------------------------------------------
function Complete-AdCreate([string]$Kind, [string]$ContainerDN, [hashtable]$P, [string]$What) {
    try { $newDN = [string](Invoke-Remote (Get-DcName) $script:sbAdCreate @($Kind, $ContainerDN, $P)) }
    catch {
        $m = $_.Exception.Message
        if ($Kind -eq 'user' -and $m -match 'password') {
            $m += "`n`nThe account may have been created (disabled) before the password was rejected. Refresh, then use Reset Password on it or delete it."
        }
        throw $m
    }
    Write-Audit "Created $What in $ContainerDN"
    if ($Kind -eq 'ou') { Reset-AdTreeItem (Find-AdTreeItem $ContainerDN) }
    if ($script:AdCurrent -and $script:AdCurrent.DN -eq $ContainerDN -and -not $script:AdFind) { Update-AdView } else { Select-AdTreeNode $ContainerDN }
    Select-AdRow $newDN
    Set-Status "Created $What."
}

function New-AdUserDialog([string]$ContainerDN, [string]$ContainerName, $CopyFrom) {
    $suffixes = @(Get-UpnSuffixes)
    $auto = @{ Name = ''; Sam = '' }
    $onChange = {
        param($c)
        $first = $c.GivenName.Control.Text.Trim(); $ini = $c.Initials.Control.Text.Trim(); $last = $c.Surname.Control.Text.Trim()
        $full = (@($first, $(if ($ini) { "$ini." }), $last) | Where-Object { $_ }) -join ' '
        if ($c.Name.Control.Text -eq $auto.Name) { $c.Name.Control.Text = $full; $auto.Name = $full }
        $logon = $c.Logon.Control.Text.Trim()
        $sam = if ($logon.Length -gt 20) { $logon.Substring(0, 20) } else { $logon }
        if ($c.Sam.Control.Text -eq $auto.Sam) { $c.Sam.Control.Text = $sam; $auto.Sam = $sam }
    }
    $title = if ($CopyFrom) { 'Copy Object - User' } else { 'New Object - User' }
    $note = "Create in: $ContainerName"
    if ($CopyFrom) { $note += "`nCopying from $($CopyFrom.Name): group memberships, address (except street), profile and home folder paths, department, company, manager and account expiry." }
    $r = Show-InputDialog -Title $title -Note $note -OnChange $onChange -Fields @(
        @{ Name = 'GivenName'; Label = 'First name:' },
        @{ Name = 'Initials'; Label = 'Initials:' },
        @{ Name = 'Surname'; Label = 'Last name:' },
        @{ Name = 'Name'; Label = 'Full name:' },
        @{ Name = 'Logon'; Label = 'User logon name:' },
        @{ Name = 'Suffix'; Label = 'UPN suffix (@):'; Type = 'Combo'; Editable = $true; Items = $suffixes; Default = $suffixes[0] },
        @{ Name = 'Sam'; Label = "User logon name (pre-Windows 2000): $(Get-NetBiosName)\" },
        @{ Name = 'P1'; Label = 'Password:'; Type = 'Password' },
        @{ Name = 'P2'; Label = 'Confirm password:'; Type = 'Password' },
        @{ Name = 'MustChange'; Label = 'User must change password at next logon'; Type = 'Check'; Default = $true },
        @{ Name = 'CannotChange'; Label = 'User cannot change password'; Type = 'Check' },
        @{ Name = 'NeverExpires'; Label = 'Password never expires'; Type = 'Check' },
        @{ Name = 'Disabled'; Label = 'Account is disabled'; Type = 'Check' })
    if (-not $r) { return }
    $name = $r.Name.Trim(); $logon = $r.Logon.Trim(); $sam = $r.Sam.Trim()
    if (-not $name) { throw 'Full name is required.' }
    if (-not $logon -or -not $sam) { throw 'User logon name is required.' }
    if ($r.P1.Length -eq 0) { throw 'A password is required.' }
    if (-not (Test-SecureStringEqual $r.P1 $r.P2)) { throw 'The passwords do not match.' }
    $p = @{
        Name = $name; GivenName = $r.GivenName.Trim(); Initials = $r.Initials.Trim(); Surname = $r.Surname.Trim()
        Sam = $sam; UPN = "$logon@$($r.Suffix.Trim())"; Password = $r.P1
        MustChange = $r.MustChange; CannotChange = $r.CannotChange; NeverExpires = $r.NeverExpires; Disabled = $r.Disabled
        CopyFrom = $(if ($CopyFrom) { $CopyFrom.DN } else { '' })
    }
    Complete-AdCreate 'user' $ContainerDN $p "user $name ($sam)$(if ($CopyFrom) { " copied from $($CopyFrom.Name)" })"
}

function New-AdGroupDialog([string]$ContainerDN, [string]$ContainerName) {
    $auto = @{ Sam = '' }
    $onChange = {
        param($c)
        $n = $c.Name.Control.Text.Trim()
        if ($c.Sam.Control.Text -eq $auto.Sam) { $c.Sam.Control.Text = $n; $auto.Sam = $n }
    }
    $r = Show-InputDialog -Title 'New Object - Group' -Note "Create in: $ContainerName" -OnChange $onChange -Fields @(
        @{ Name = 'Name'; Label = 'Group name:' },
        @{ Name = 'Sam'; Label = 'Group name (pre-Windows 2000):' },
        @{ Name = 'Scope'; Label = 'Group scope:'; Type = 'Combo'; Items = @('Domain local', 'Global', 'Universal'); Default = 'Global' },
        @{ Name = 'Category'; Label = 'Group type:'; Type = 'Combo'; Items = @('Security', 'Distribution'); Default = 'Security' })
    if (-not $r) { return }
    if (-not $r.Name.Trim()) { throw 'Group name is required.' }
    $sam = if ($r.Sam.Trim()) { $r.Sam.Trim() } else { $r.Name.Trim() }
    $scope = @{ 'Domain local' = 'DomainLocal'; Global = 'Global'; Universal = 'Universal' }[$r.Scope]
    Complete-AdCreate 'group' $ContainerDN @{ Name = $r.Name.Trim(); Sam = $sam; Scope = $scope; Category = $r.Category } "group $($r.Name.Trim())"
}

function New-AdComputerDialog([string]$ContainerDN, [string]$ContainerName) {
    $auto = @{ Sam = '' }
    $onChange = {
        param($c)
        $n = $c.Name.Control.Text.Trim().ToUpper()
        if ($n.Length -gt 15) { $n = $n.Substring(0, 15) }
        if ($c.Sam.Control.Text -eq $auto.Sam) { $c.Sam.Control.Text = $n; $auto.Sam = $n }
    }
    $r = Show-InputDialog -Title 'New Object - Computer' -Note "Create in: $ContainerName" -OnChange $onChange -Fields @(
        @{ Name = 'Name'; Label = 'Computer name:' },
        @{ Name = 'Sam'; Label = 'Computer name (pre-Windows 2000):' })
    if (-not $r) { return }
    if (-not $r.Name.Trim()) { throw 'Computer name is required.' }
    $sam = if ($r.Sam.Trim()) { $r.Sam.Trim() } else { $r.Name.Trim().ToUpper() }
    Complete-AdCreate 'computer' $ContainerDN @{ Name = $r.Name.Trim(); Sam = $sam } "computer $($r.Name.Trim())"
}

function New-AdOUDialog([string]$ContainerDN, [string]$ContainerName) {
    $r = Show-InputDialog -Title 'New Object - Organizational Unit' -Note "Create in: $ContainerName" -Fields @(
        @{ Name = 'Name'; Label = 'Name:' },
        @{ Name = 'Description'; Label = 'Description:' },
        @{ Name = 'Protect'; Label = 'Protect container from accidental deletion'; Type = 'Check'; Default = $true })
    if (-not $r) { return }
    if (-not $r.Name.Trim()) { throw 'Name is required.' }
    Complete-AdCreate 'ou' $ContainerDN @{ Name = $r.Name.Trim(); Description = $r.Description.Trim(); Protect = $r.Protect } "OU $($r.Name.Trim())"
}

function New-AdContactDialog([string]$ContainerDN, [string]$ContainerName) {
    $auto = @{ Name = '' }
    $onChange = {
        param($c)
        $first = $c.givenName.Control.Text.Trim(); $ini = $c.initials.Control.Text.Trim(); $last = $c.sn.Control.Text.Trim()
        $full = (@($first, $(if ($ini) { "$ini." }), $last) | Where-Object { $_ }) -join ' '
        if ($c.Name.Control.Text -eq $auto.Name) { $c.Name.Control.Text = $full; $auto.Name = $full }
    }
    $r = Show-InputDialog -Title 'New Object - Contact' -Note "Create in: $ContainerName" -OnChange $onChange -Fields @(
        @{ Name = 'givenName'; Label = 'First name:' },
        @{ Name = 'initials'; Label = 'Initials:' },
        @{ Name = 'sn'; Label = 'Last name:' },
        @{ Name = 'Name'; Label = 'Full name:' },
        @{ Name = 'displayName'; Label = 'Display name:' })
    if (-not $r) { return }
    if (-not $r.Name.Trim()) { throw 'Full name is required.' }
    $p = @{ Name = $r.Name.Trim(); givenName = $r.givenName.Trim(); initials = $r.initials.Trim(); sn = $r.sn.Trim(); displayName = $r.displayName.Trim() }
    Complete-AdCreate 'contact' $ContainerDN $p "contact $($p.Name)"
}

function New-AdObjectFromDialog([string]$Kind, [string]$ContainerDN, [string]$ContainerName) {
    if (-not $ContainerDN) {
        if (-not $script:AdCurrent) { throw 'Connect first.' }
        $ContainerDN = $script:AdCurrent.DN; $ContainerName = $script:AdCurrent.Name
    }
    switch ($Kind) {
        'user'     { New-AdUserDialog $ContainerDN $ContainerName $null }
        'group'    { New-AdGroupDialog $ContainerDN $ContainerName }
        'computer' { New-AdComputerDialog $ContainerDN $ContainerName }
        'ou'       { New-AdOUDialog $ContainerDN $ContainerName }
        'contact'  { New-AdContactDialog $ContainerDN $ContainerName }
    }
}
#endregion

#region AD: Properties dialog -----------------------------------------------------------------------
$script:CountryCodes = @{ US = 840; CA = 124; MX = 484; GB = 826; IE = 372; DE = 276; FR = 250; NL = 528; AU = 36; NZ = 554; IN = 356; CN = 156; JP = 392; BR = 76 }
$script:Countries = $null
function Get-CountryList {
    if (-not $script:Countries) {
        $list = foreach ($c in [Globalization.CultureInfo]::GetCultures([Globalization.CultureTypes]::SpecificCultures)) {
            try {
                $ri = New-Object Globalization.RegionInfo($c.Name)
                if ($ri.TwoLetterISORegionName -match '^[A-Z]{2}$') { "$($ri.EnglishName) ($($ri.TwoLetterISORegionName))" }
            }
            catch { }
        }
        $script:Countries = @($list | Sort-Object -Unique)
    }
    $script:Countries
}

function Initialize-AdPropState($State) {
    $raw = @(Invoke-Remote (Get-DcName) $script:sbAdLoad @($State.DN))
    $A = @{}; $M = @{}
    $links = @{ memberOf = New-Object Collections.ArrayList; member = New-Object Collections.ArrayList; directReports = New-Object Collections.ArrayList }
    foreach ($x in $raw) {
        if ($x.PSObject.Properties['Link']) { [void]$links[[string]$x.Link].Add(($x | ConvertTo-AdRows)) }
        else { $A[[string]$x.A] = [string]$x.V; $M[[string]$x.A] = [bool]$x.M }
    }
    $State.A = $A; $State.M = $M; $State.Links = $links
    $State.Class = [string]$A['~class']
    $State.Kind = switch ($State.Class) {
        'user' { 'user' } 'inetOrgPerson' { 'user' } 'computer' { 'computer' } 'group' { 'group' }
        'contact' { 'contact' } 'organizationalUnit' { 'ou' } default { 'other' }
    }
    $State.Bindings = New-Object Collections.ArrayList
    $State.Pending = @{
        memberOf = @{ Adds = New-Object Collections.ArrayList; Dels = New-Object Collections.ArrayList }
        member   = @{ Adds = New-Object Collections.ArrayList; Dels = New-Object Collections.ArrayList }
    }
    $State.AttrEdits = @{}
    $State.PrimaryGroup = $null
}

function New-PropPage([string]$Header) {
    $tab = New-Object Windows.Controls.TabItem
    $tab.Header = $Header
    $sv = New-Object Windows.Controls.ScrollViewer
    $sv.VerticalScrollBarVisibility = 'Auto'
    $g = New-Object Windows.Controls.Grid
    $g.Margin = '12'
    $c0 = New-Object Windows.Controls.ColumnDefinition; $c0.Width = New-Object Windows.GridLength(170)
    $c1 = New-Object Windows.Controls.ColumnDefinition; $c1.Width = New-Object Windows.GridLength(1, [Windows.GridUnitType]::Star)
    [void]$g.ColumnDefinitions.Add($c0); [void]$g.ColumnDefinitions.Add($c1)
    $sv.Content = $g
    $tab.Content = $sv
    @{ Tab = $tab; Grid = $g; Row = 0 }
}

function Add-PropRow($Page, $Label, $Element, [switch]$TopLabel) {
    $rd = New-Object Windows.Controls.RowDefinition; $rd.Height = [Windows.GridLength]::Auto
    [void]$Page.Grid.RowDefinitions.Add($rd)
    if ($null -ne $Label) {
        $l = New-Object Windows.Controls.TextBlock
        $l.Text = $Label; $l.Margin = '0,3,8,8'; $l.TextWrapping = 'Wrap'
        $l.VerticalAlignment = if ($TopLabel) { 'Top' } else { 'Center' }
        [Windows.Controls.Grid]::SetRow($l, $Page.Row); [Windows.Controls.Grid]::SetColumn($l, 0)
        [void]$Page.Grid.Children.Add($l)
        [Windows.Controls.Grid]::SetColumn($Element, 1)
    }
    else { [Windows.Controls.Grid]::SetColumnSpan($Element, 2) }
    if ($Element.Margin.Bottom -eq 0) { $Element.Margin = '0,0,0,8' }
    [Windows.Controls.Grid]::SetRow($Element, $Page.Row)
    [void]$Page.Grid.Children.Add($Element)
    $Page.Row++
}

function Add-PropHeader($Page, $State) {
    $gi = Get-AdGlyphInfo $State.Class '' ''
    $sp = New-Object Windows.Controls.StackPanel
    $sp.Orientation = 'Horizontal'
    $g = New-GlyphText $gi.Glyph $gi.Color 30
    $g.Margin = '0,0,12,0'
    $t = New-Object Windows.Controls.TextBlock
    $t.Text = $State.A['name']; $t.FontSize = 15; $t.FontWeight = 'SemiBold'; $t.VerticalAlignment = 'Center'
    [void]$sp.Children.Add($g); [void]$sp.Children.Add($t)
    $sp.Margin = '0,0,0,6'
    Add-PropRow $Page $null $sp
    $sep = New-Object Windows.Controls.Separator
    $sep.Margin = '0,0,0,10'
    Add-PropRow $Page $null $sep
}

function Add-PropSection($Page, [string]$Text) {
    $t = New-Object Windows.Controls.TextBlock
    $t.Text = $Text; $t.FontWeight = 'SemiBold'; $t.Margin = '0,8,0,6'
    Add-PropRow $Page $null $t
}

function Add-PropText($Page, $State, [string]$Label, [string]$Attr, [switch]$Multi) {
    $tb = New-Object Windows.Controls.TextBox
    $tb.Text = [string]$State.A[$Attr]
    if ($Multi) {
        $tb.AcceptsReturn = $true; $tb.Height = 70; $tb.TextWrapping = 'Wrap'
        $tb.VerticalScrollBarVisibility = 'Auto'; $tb.VerticalContentAlignment = 'Top'
    }
    else { $tb.Height = 23; $tb.VerticalContentAlignment = 'Center' }
    [void]$State.Bindings.Add(@{ Kind = 'Attr'; Attr = $Attr; Control = $tb; Orig = $tb.Text; Multi = [bool]$Multi })
    Add-PropRow $Page $Label $tb -TopLabel:$Multi
    $tb
}

function Add-PropInfo($Page, [string]$Label, [string]$Value) {
    $tb = New-Object Windows.Controls.TextBox
    $tb.Text = $Value; $tb.IsReadOnly = $true; $tb.BorderThickness = '0'; $tb.Background = 'Transparent'
    $tb.TextWrapping = 'Wrap'
    Add-PropRow $Page $Label $tb
}

function Add-PropCheck($Page, $State, [string]$Label, [string]$Key, [bool]$Value, [bool]$Enabled = $true) {
    $cb = New-Object Windows.Controls.CheckBox
    $cb.Content = $Label; $cb.IsChecked = $Value; $cb.IsEnabled = $Enabled; $cb.Margin = '0,0,0,6'
    [void]$State.Bindings.Add(@{ Kind = 'Flag'; Key = $Key; Control = $cb; Orig = $Value })
    Add-PropRow $Page $null $cb
}

function Add-PropCombo($Page, $State, [string]$Label, [string]$Kind, [string[]]$Items, [string]$Value, [string]$Attr, [bool]$Enabled = $true) {
    $cb = New-Object Windows.Controls.ComboBox
    $cb.Height = 23; $cb.IsEnabled = $Enabled
    foreach ($i in $Items) { [void]$cb.Items.Add($i) }
    if ($Value -and -not $cb.Items.Contains($Value)) { [void]$cb.Items.Add($Value) }
    $cb.SelectedItem = $Value
    [void]$State.Bindings.Add(@{ Kind = $Kind; Attr = $Attr; Control = $cb; Orig = $Value })
    Add-PropRow $Page $Label $cb
}

# A DN-valued attribute (manager, managedBy) with Change.../Clear buttons.
function Add-PropDNRef($Page, $State, [string]$Label, [string]$Attr, [string[]]$Classes) {
    $dn = [string]$State.A[$Attr]
    $dp = New-Object Windows.Controls.DockPanel
    $tb = New-Object Windows.Controls.TextBox
    $tb.IsReadOnly = $true; $tb.Height = 23; $tb.VerticalContentAlignment = 'Center'; $tb.Background = '#F3F3F3'
    $tb.Text = Get-CNFromDN $dn; $tb.Tag = $dn; $tb.ToolTip = $dn
    $ctx = @{ Box = $tb; Classes = $Classes }
    foreach ($spec in @(@('Clear', 'clear'), @('Change...', 'change'))) {
        $b = New-Object Windows.Controls.Button
        $b.Content = $spec[0]; $b.Margin = '6,0,0,0'; $b.MinWidth = 64; $b.Padding = '8,1'
        $b.Tag = @{ Ctx = $ctx; Op = $spec[1] }
        $b.Add_Click({
            param($sender, $e)
            $t = $sender.Tag
            if ($t.Op -eq 'clear') { $t.Ctx.Box.Text = ''; $t.Ctx.Box.Tag = ''; $t.Ctx.Box.ToolTip = $null; return }
            Invoke-Safe -What 'Change' -Action {
                $sel = @(Show-SelectObjects -Title 'Select' -Classes $t.Ctx.Classes -Single)
                if ($sel.Count) { $t.Ctx.Box.Text = $sel[0].Name; $t.Ctx.Box.Tag = $sel[0].DN; $t.Ctx.Box.ToolTip = $sel[0].DN }
            }
        })
        [Windows.Controls.DockPanel]::SetDock($b, 'Right')
        [void]$dp.Children.Add($b)
    }
    [void]$dp.Children.Add($tb)
    [void]$State.Bindings.Add(@{ Kind = 'DNRef'; Attr = $Attr; Control = $tb; Orig = $dn })
    Add-PropRow $Page $Label $dp
}

function Add-PropCountry($Page, $State) {
    $c = [string]$State.A['c']
    $items = @('') + @(Get-CountryList)
    $cur = ''
    if ($c) {
        $cur = $items | Where-Object { $_ -like "*($c)" } | Select-Object -First 1
        if (-not $cur) { $cur = "$($State.A['co']) ($c)" }
    }
    Add-PropCombo $Page $State 'Country/region:' 'Country' $items $cur $null
}

function Add-PropLinkTab($Tabs, $State, [string]$Link, [string]$Header, [string[]]$Classes, [switch]$PrimaryGroup) {
    $tab = New-Object Windows.Controls.TabItem
    $tab.Header = $Header
    $dock = New-Object Windows.Controls.DockPanel
    $dock.Margin = '12'
    $lbl = New-Object Windows.Controls.TextBlock
    $lbl.Text = "${Header}:"; $lbl.Margin = '0,0,0,6'
    [Windows.Controls.DockPanel]::SetDock($lbl, 'Top'); [void]$dock.Children.Add($lbl)
    $grid = New-AdObjectGrid -ShowFolder
    $ctx = @{ State = $State; Link = $Link; Grid = $grid; Classes = $Classes; PgText = $null }

    $bottom = New-Object Windows.Controls.StackPanel
    [Windows.Controls.DockPanel]::SetDock($bottom, 'Bottom')
    $bp = New-Object Windows.Controls.WrapPanel
    $bp.Margin = '0,8,0,0'
    foreach ($spec in @(@('Add...', 'add'), @('Remove', 'remove'))) {
        $b = New-Object Windows.Controls.Button
        $b.Content = $spec[0]; $b.Tag = @{ Ctx = $ctx; Op = $spec[1] }; $b.Margin = '0,0,6,0'; $b.Padding = '10,3'; $b.MinWidth = 70
        $b.Add_Click({
            param($sender, $e)
            $t = $sender.Tag
            Invoke-Safe -What $(if ($t.Op -eq 'add') { 'Add' } else { 'Remove' }) -Action {
                if ($t.Op -eq 'add') { Add-PropLink $t.Ctx } else { Remove-PropLink $t.Ctx }
            }
        })
        [void]$bp.Children.Add($b)
    }
    [void]$bottom.Children.Add($bp)
    if ($PrimaryGroup) {
        $sep = New-Object Windows.Controls.Separator; $sep.Margin = '0,10,0,8'
        [void]$bottom.Children.Add($sep)
        $pg = New-Object Windows.Controls.TextBlock
        $pg.Text = "Primary group:  $($State.A['~primaryGroup'])"; $pg.Margin = '0,0,0,6'
        $ctx.PgText = $pg
        [void]$bottom.Children.Add($pg)
        $pb = New-Object Windows.Controls.Button
        $pb.Content = 'Set Primary Group'; $pb.HorizontalAlignment = 'Left'; $pb.Padding = '10,3'; $pb.Tag = $ctx
        $pb.ToolTip = 'Select a global or universal security group in the list above first'
        $pb.Add_Click({ param($sender, $e) $c = $sender.Tag; Invoke-Safe -What 'Set Primary Group' -Action { Set-PropPrimaryGroup $c } })
        [void]$bottom.Children.Add($pb)
    }
    [void]$dock.Children.Add($bottom)
    [void]$dock.Children.Add($grid)
    $grid.Add_MouseDoubleClick({
        param($sender, $e)
        $r = $sender.SelectedItem
        if ($r -and $r.Class -ne '?') { Invoke-Safe -What 'Properties' -Action { Show-AdObjectProperties $r.DN } }
    })
    Update-PropLinkGrid $ctx
    $tab.Content = $dock
    [void]$Tabs.Items.Add($tab)
}

function Get-PropLinkRows($State, [string]$Link) {
    $pend = $State.Pending[$Link]
    $rows = @($State.Links[$Link] | Where-Object { $pend.Dels -notcontains $_.DN }) + @($pend.Adds)
    $rows | Sort-Object Name
}

function Update-PropLinkGrid($Ctx) { $Ctx.Grid.ItemsSource = @(Get-PropLinkRows $Ctx.State $Ctx.Link) }

function Add-PropLink($Ctx) {
    $title = if ($Ctx.Link -eq 'memberOf') { 'Select Groups' } else { 'Select Users, Contacts, Computers, or Groups' }
    $sel = @(Show-SelectObjects -Title $title -Classes $Ctx.Classes)
    if (-not $sel.Count) { return }
    $pend = $Ctx.State.Pending[$Ctx.Link]
    $existing = @(Get-PropLinkRows $Ctx.State $Ctx.Link | ForEach-Object { $_.DN })
    foreach ($r in $sel) {
        if ($pend.Dels -contains $r.DN) { $pend.Dels.Remove($r.DN); continue }
        if ($existing -contains $r.DN -or $r.DN -eq $Ctx.State.DN) { continue }
        [void]$pend.Adds.Add($r)
    }
    Update-PropLinkGrid $Ctx
}

function Remove-PropLink($Ctx) {
    $sel = @($Ctx.Grid.SelectedItems)
    if (-not $sel.Count) { throw 'Select one or more entries to remove.' }
    $names = ($sel | ForEach-Object { $_.Name }) -join "`n"
    $q = if ($Ctx.Link -eq 'memberOf') { "Do you want to remove $($Ctx.State.A['name']) from the selected group(s)?`n`n$names" }
         else { "Do you want to remove the selected member(s) from this group?`n`n$names" }
    if (-not (Confirm-Action $q 'Remove')) { return }
    $pend = $Ctx.State.Pending[$Ctx.Link]
    foreach ($r in $sel) {
        $added = @($pend.Adds | Where-Object { $_.DN -eq $r.DN })
        if ($added.Count) { foreach ($x in $added) { $pend.Adds.Remove($x) }; continue }
        [void]$pend.Dels.Add([string]$r.DN)
    }
    Update-PropLinkGrid $Ctx
}

function Set-PropPrimaryGroup($Ctx) {
    $sel = @($Ctx.Grid.SelectedItems)
    if ($sel.Count -ne 1) { throw 'Select one group in the list.' }
    $g = $sel[0]
    if ($g.TypeText -notmatch '^Security Group - (Global|Universal)$') { throw 'The primary group must be a global or universal security group.' }
    if (@($Ctx.State.Pending.memberOf.Adds | Where-Object { $_.DN -eq $g.DN }).Count) { throw 'Click Apply to add the membership first, then set it as the primary group.' }
    $Ctx.State.PrimaryGroup = $g.DN
    $Ctx.PgText.Text = "Primary group:  $($g.Name)   (applies when you click OK or Apply)"
}

function Add-PropAttrTab($Tabs, $State) {
    $tab = New-Object Windows.Controls.TabItem
    $tab.Header = 'Attribute Editor'
    $dock = New-Object Windows.Controls.DockPanel
    $dock.Margin = '12'
    $note = New-Object Windows.Controls.TextBlock
    $note.Text = 'Attributes:'; $note.Margin = '0,0,0,6'
    [Windows.Controls.DockPanel]::SetDock($note, 'Top'); [void]$dock.Children.Add($note)
    $grid = New-Object Windows.Controls.DataGrid
    $grid.AutoGenerateColumns = $true; $grid.IsReadOnly = $true; $grid.CanUserAddRows = $false; $grid.HeadersVisibility = 'Column'
    $grid.GridLinesVisibility = 'Horizontal'; $grid.HorizontalGridLinesBrush = '#E6E6E6'; $grid.SelectionMode = 'Single'
    $grid.Add_AutoGeneratingColumn($script:GridColumnHandler)
    $ctx = @{ State = $State; Grid = $grid }
    $b = New-Object Windows.Controls.Button
    $b.Content = 'Edit...'; $b.HorizontalAlignment = 'Left'; $b.Margin = '0,8,0,0'; $b.Padding = '10,3'; $b.MinWidth = 70; $b.Tag = $ctx
    $b.Add_Click({ param($sender, $e) $c = $sender.Tag; Invoke-Safe -What 'Edit attribute' -Action { Edit-PropAttribute $c } })
    [Windows.Controls.DockPanel]::SetDock($b, 'Bottom'); [void]$dock.Children.Add($b)
    [void]$dock.Children.Add($grid)
    $grid.Tag = $ctx
    $grid.Add_MouseDoubleClick({ param($sender, $e) $c = $sender.Tag; Invoke-Safe -What 'Edit attribute' -Action { Edit-PropAttribute $c } })
    Update-PropAttrGrid $ctx
    $tab.Content = $dock
    [void]$Tabs.Items.Add($tab)
}

function Format-AttrValue([string]$Name, [string]$Raw) {
    if ($Name -in 'pwdLastSet', 'lastLogon', 'lastLogonTimestamp', 'accountExpires', 'badPasswordTime', 'lockoutTime') {
        $v = ConvertTo-Int64 $Raw
        if ($v -gt 0 -and $v -lt [int64]::MaxValue) { return "$Raw   ($(Format-FileTime $Raw))" }
    }
    if ($Name -eq 'userAccountControl') { return "$Raw   (0x{0:X})" -f (ConvertTo-Int64 $Raw) }
    $Raw
}

function Update-PropAttrGrid($Ctx) {
    $st = $Ctx.State
    $names = @($st.A.Keys | Where-Object { $_ -notlike '~*' }) + @($st.AttrEdits.Keys) | Sort-Object -Unique
    $Ctx.Grid.ItemsSource = @(foreach ($n in $names) {
        $edited = $st.AttrEdits.ContainsKey($n)
        $raw = if ($edited) { [string]$st.AttrEdits[$n] } else { [string]$st.A[$n] }
        [pscustomobject]@{ Attribute = $n; Value = (Format-AttrValue $n $raw); Changed = $(if ($edited) { 'pending' } else { '' }) }
    })
}

function Edit-PropAttribute($Ctx) {
    $st = $Ctx.State
    $cur = $Ctx.Grid.SelectedItem
    $name = if ($cur) { [string]$cur.Attribute } else { '' }
    $value = if ($name -and $st.AttrEdits.ContainsKey($name)) { [string]$st.AttrEdits[$name] } elseif ($name) { [string]$st.A[$name] } else { '' }
    if ($value -match '^\(binary') { throw 'Binary attributes cannot be edited here.' }
    $r = Show-InputDialog -Title 'Attribute Editor' -FieldWidth 380 -Note ('Changes are saved when you click OK or Apply. ' +
        'For a multi-valued attribute put one value per line. Leave the value empty to clear the attribute. You can also type the name of an attribute that has no value yet.') -Fields @(
        @{ Name = 'Name'; Label = 'Attribute:'; Default = $name },
        @{ Name = 'Value'; Label = 'Value:'; Type = 'Multiline'; Default = $value })
    if (-not $r) { return }
    $n = $r.Name.Trim()
    if (-not $n) { throw 'The attribute name is required.' }
    $st.AttrEdits[$n] = $r.Value
    Update-PropAttrGrid $Ctx
}

# ---- E-mail Addresses tab (proxyAddresses): aliases, primary SMTP address, SIP/X500 addresses.
function Add-PropProxyTab($Tabs, $State) {
    $tab = New-Object Windows.Controls.TabItem
    $tab.Header = 'E-mail Addresses'
    $dock = New-Object Windows.Controls.DockPanel
    $dock.Margin = '12'
    $note = New-Object Windows.Controls.TextBlock
    $note.TextWrapping = 'Wrap'; $note.Margin = '0,0,0,8'; $note.Foreground = '#444444'
    $note.Text = ('The primary SMTP address is the reply address people see; the other SMTP addresses are aliases that also receive mail. ' +
        'Making an address primary also updates the E-mail field on the General tab. Changes are saved when you click OK or Apply.')
    [Windows.Controls.DockPanel]::SetDock($note, 'Top'); [void]$dock.Children.Add($note)

    $grid = New-Object Windows.Controls.DataGrid
    $grid.AutoGenerateColumns = $false; $grid.IsReadOnly = $true; $grid.CanUserAddRows = $false; $grid.HeadersVisibility = 'Column'
    $grid.GridLinesVisibility = 'Horizontal'; $grid.HorizontalGridLinesBrush = '#E6E6E6'; $grid.SelectionMode = 'Extended'; $grid.RowHeight = 22
    foreach ($c in @(@('Type', 'Type', 70), @('Address', 'Address', 0), @('Primary', 'Primary', 70))) {
        $tc = New-Object Windows.Controls.DataGridTextColumn
        $tc.Header = $c[0]; $tc.Binding = New-Object Windows.Data.Binding($c[1])
        $tc.Width = if ($c[2]) { New-Object Windows.Controls.DataGridLength($c[2]) } else { New-Object Windows.Controls.DataGridLength(1, [Windows.Controls.DataGridLengthUnitType]::Star) }
        [void]$grid.Columns.Add($tc)
    }
    $list = New-Object Collections.ArrayList
    foreach ($v in ([string]$State.A['proxyAddresses'] -split "\r?\n")) { if ($v.Trim()) { [void]$list.Add($v.Trim()) } }
    $ctx = @{ State = $State; Grid = $grid; List = $list }

    $bp = New-Object Windows.Controls.WrapPanel
    $bp.Margin = '0,8,0,0'
    foreach ($spec in @(@('Add...', 'add'), @('Edit...', 'edit'), @('Remove', 'remove'), @('Set as Primary', 'primary'))) {
        $b = New-Object Windows.Controls.Button
        $b.Content = $spec[0]; $b.Tag = @{ Ctx = $ctx; Op = $spec[1] }; $b.Margin = '0,0,6,0'; $b.Padding = '10,3'; $b.MinWidth = 70
        $b.Add_Click({
            param($sender, $e)
            $t = $sender.Tag
            Invoke-Safe -What 'E-mail addresses' -Action {
                switch ($t.Op) {
                    'add'     { Add-ProxyAddressDialog $t.Ctx $null }
                    'edit'    { $sel = @($t.Ctx.Grid.SelectedItems); if ($sel.Count -ne 1) { throw 'Select one address to edit.' }; Add-ProxyAddressDialog $t.Ctx $sel[0] }
                    'remove'  { Remove-ProxyAddresses $t.Ctx @($t.Ctx.Grid.SelectedItems) }
                    'primary' { $sel = @($t.Ctx.Grid.SelectedItems); if ($sel.Count -ne 1) { throw 'Select one SMTP address.' }; Set-ProxyPrimary $t.Ctx $sel[0].Address }
                }
            }
        })
        [void]$bp.Children.Add($b)
    }
    [Windows.Controls.DockPanel]::SetDock($bp, 'Bottom'); [void]$dock.Children.Add($bp)
    [void]$dock.Children.Add($grid)
    $grid.Tag = $ctx
    $grid.Add_MouseDoubleClick({
        param($sender, $e)
        $c = $sender.Tag
        $r = $sender.SelectedItem
        if ($r) { Invoke-Safe -What 'E-mail addresses' -Action { Add-ProxyAddressDialog $c $r } }
    })
    [void]$State.Bindings.Add(@{ Kind = 'Proxy'; List = $list; Orig = @($list) })
    Update-ProxyGrid $ctx
    $tab.Content = $dock
    [void]$Tabs.Items.Add($tab)
}

function Get-ProxyRows($List) {
    $rows = foreach ($raw in $List) {
        $i = $raw.IndexOf(':')
        $prefix = if ($i -gt 0) { $raw.Substring(0, $i) } else { '' }
        [pscustomobject]@{
            Type    = $prefix.ToUpperInvariant()
            Address = if ($i -gt 0) { $raw.Substring($i + 1) } else { $raw }
            Primary = if ($prefix -ceq 'SMTP') { 'Yes' } else { '' }
            Raw     = $raw
        }
    }
    @($rows | Sort-Object @{ Expression = { if ($_.Primary) { 0 } else { 1 } } }, @{ Expression = { if ($_.Type -eq 'SMTP') { 0 } else { 1 } } }, Type, Address)
}

function Update-ProxyGrid($Ctx) { $Ctx.Grid.ItemsSource = @(Get-ProxyRows $Ctx.List) }

function Test-ProxyExists($List, [string]$Type, [string]$Address, [string]$Except) {
    @($List | Where-Object { $_ -ne $Except -and $_.ToLowerInvariant() -eq "$($Type.ToLowerInvariant()):$($Address.ToLowerInvariant())" }).Count -gt 0
}

# Changes the list only; nothing reaches AD until OK or Apply.
function Add-ProxyAddress($Ctx, [string]$Type, [string]$Address, [bool]$MakePrimary, [string]$Replace) {
    $Type = $Type.Trim().TrimEnd(':'); $Address = $Address.Trim()
    if (-not $Type -or -not $Address) { throw 'Type and address are both required.' }
    if ($Type -match '[:\s]') { throw 'The type cannot contain spaces or a colon.' }
    $isSmtp = $Type -eq 'SMTP'
    if ($isSmtp -and $Address -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { throw "'$Address' is not a valid e-mail address." }
    if (Test-ProxyExists $Ctx.List $Type $Address $Replace) { throw "$Type`:$Address is already in the list." }
    $wasPrimary = $Replace -and $Replace.StartsWith('SMTP:', [StringComparison]::Ordinal)
    if ($Replace) { $Ctx.List.Remove($Replace) }
    $hasPrimary = @($Ctx.List | Where-Object { $_.StartsWith('SMTP:', [StringComparison]::Ordinal) }).Count -gt 0
    if ($isSmtp -and ($MakePrimary -or $wasPrimary -or -not $hasPrimary)) {
        [void]$Ctx.List.Add("smtp:$Address")
        Set-ProxyPrimary $Ctx $Address
    }
    else {
        [void]$Ctx.List.Add($(if ($isSmtp) { "smtp:$Address" } else { "$($Type.ToUpperInvariant()):$Address" }))
        Update-ProxyGrid $Ctx
    }
}

function Set-ProxyPrimary($Ctx, [string]$Address) {
    $target = @($Ctx.List | Where-Object { $_ -like 'smtp:*' -and $_.Substring(5) -eq $Address })[0]
    if (-not $target) { throw 'Only an SMTP address can be the primary address.' }
    for ($i = 0; $i -lt $Ctx.List.Count; $i++) {
        $v = [string]$Ctx.List[$i]
        if ($v.StartsWith('SMTP:', [StringComparison]::Ordinal)) { $Ctx.List[$i] = 'smtp:' + $v.Substring(5) }
    }
    $i = $Ctx.List.IndexOf($target)
    if ($i -lt 0) { $i = $Ctx.List.IndexOf('smtp:' + $target.Substring(5)) }
    $Ctx.List[$i] = 'SMTP:' + $target.Substring(5)
    # Keep the E-mail field (mail attribute) on the General tab in step with the primary address.
    $mail = @($Ctx.State.Bindings | Where-Object { $_.Kind -eq 'Attr' -and $_.Attr -eq 'mail' })[0]
    if ($mail) { $mail.Control.Text = $target.Substring(5) }
    Update-ProxyGrid $Ctx
}

function Remove-ProxyAddresses($Ctx, [object[]]$Rows) {
    $Rows = @($Rows)
    if (-not $Rows.Count) { throw 'Select one or more addresses to remove.' }
    $primary = @($Rows | Where-Object { $_.Primary })
    $otherSmtp = @(Get-ProxyRows $Ctx.List | Where-Object { $_.Type -eq 'SMTP' -and -not $_.Primary -and ($Rows.Raw -notcontains $_.Raw) })
    if ($primary.Count -and $otherSmtp.Count) { throw 'That is the primary address. Make another SMTP address primary first, then remove it.' }
    $list = ($Rows | ForEach-Object { "$($_.Type):$($_.Address)" }) -join "`n"
    if (-not (Confirm-Action "Remove these addresses?`n`n$list" 'Remove')) { return }
    foreach ($r in $Rows) { $Ctx.List.Remove($r.Raw) }
    Update-ProxyGrid $Ctx
}

function Add-ProxyAddressDialog($Ctx, $Row) {
    $editing = [bool]$Row
    $hasPrimary = @($Ctx.List | Where-Object { $_.StartsWith('SMTP:', [StringComparison]::Ordinal) }).Count -gt 0
    $r = Show-InputDialog -Title $(if ($editing) { 'Edit E-mail Address' } else { 'New E-mail Address' }) -Fields @(
        @{ Name = 'Type'; Label = 'Type:'; Type = 'Combo'; Editable = $true; Items = @('SMTP', 'SIP', 'X500', 'X400'); Default = $(if ($editing) { $Row.Type } else { 'SMTP' }) },
        @{ Name = 'Address'; Label = 'Address:'; Default = $(if ($editing) { $Row.Address } else { '' }) },
        @{ Name = 'Primary'; Label = 'Make this the primary SMTP address'; Type = 'Check'; Default = $(if ($editing) { [bool]$Row.Primary } else { -not $hasPrimary }) })
    if (-not $r) { return }
    $type = $r.Type.Trim().TrimEnd(':').ToUpperInvariant()
    $addr = $r.Address.Trim()
    if ($type -eq 'SMTP' -and $addr -and -not ($editing -and $Row.Type -eq 'SMTP' -and $Row.Address -eq $addr)) {
        $used = @(Invoke-Remote (Get-DcName) $script:sbAdProxyInUse @($addr, $Ctx.State.DN))
        if ($used.Count -and -not (Confirm-Action "$addr is already used by: $($used -join ', ').`n`nTwo objects with the same address cause mail and directory sync problems. Add it anyway?" 'Address in use')) { return }
    }
    Add-ProxyAddress $Ctx $type $addr $r.Primary $(if ($editing) { $Row.Raw } else { $null })
}

function Add-PropObjectTab($Tabs, $State) {
    $A = $State.A
    $p = New-PropPage 'Object'
    Add-PropInfo $p 'Canonical name of object:' $A['canonicalName']
    Add-PropInfo $p 'Object class:' $A['~class']
    Add-PropInfo $p 'Created:' $A['whenCreated']
    Add-PropInfo $p 'Modified:' $A['whenChanged']
    Add-PropInfo $p 'Update Sequence Numbers (USNs):' "Original: $($A['uSNCreated'])    Current: $($A['uSNChanged'])"
    Add-PropInfo $p 'Distinguished name:' $State.DN
    Add-PropCheck $p $State 'Protect object from accidental deletion' 'Protected' ($A['ProtectedFromAccidentalDeletion'] -eq 'True')
    [void]$Tabs.Items.Add($p.Tab)
}

function Add-PropLapsTab($Tabs, $State) {
    $p = New-PropPage 'LAPS'
    $boxes = @{}
    foreach ($spec in @(@('Account', 'Account:'), @('Password', 'Password:'), @('Expires', 'Password expires:'), @('Source', 'Source:'))) {
        $tb = New-Object Windows.Controls.TextBox
        $tb.IsReadOnly = $true; $tb.Height = 24; $tb.VerticalContentAlignment = 'Center'; $tb.Background = '#F3F3F3'
        if ($spec[0] -eq 'Password') { $tb.FontFamily = 'Consolas'; $tb.FontSize = 14 }
        $boxes[$spec[0]] = $tb
        Add-PropRow $p $spec[1] $tb
    }
    $ctx = @{ State = $State; Boxes = $boxes }
    $bp = New-Object Windows.Controls.WrapPanel
    foreach ($spec in @(@('Show LAPS password', 'show'), @('Copy password', 'copy'), @('Expire password now', 'expire'))) {
        $b = New-Object Windows.Controls.Button
        $b.Content = $spec[0]; $b.Tag = @{ Ctx = $ctx; Op = $spec[1] }; $b.Padding = '10,3'; $b.Margin = '0,4,6,0'
        $b.Add_Click({
            param($sender, $e)
            $t = $sender.Tag
            Invoke-Safe -What $t.Op -Action { Invoke-PropLaps $t.Ctx $t.Op }
        })
        [void]$bp.Children.Add($b)
    }
    Add-PropRow $p $null $bp
    $n = New-Object Windows.Controls.TextBlock
    $n.Text = 'Viewing the password is written to the log. Expiring it makes the computer set a new password at its next policy refresh.'
    $n.TextWrapping = 'Wrap'; $n.Foreground = '#666666'; $n.Margin = '0,10,0,0'
    Add-PropRow $p $null $n
    [void]$Tabs.Items.Add($p.Tab)
}

function Invoke-PropLaps($Ctx, [string]$Op) {
    $st = $Ctx.State
    switch ($Op) {
        'show' {
            $r = Invoke-Remote (Get-DcName) $script:sbAdLaps @($st.DN, 'Get')
            $Ctx.Boxes.Account.Text = [string]$r.Account
            $Ctx.Boxes.Password.Text = [string]$r.Password
            $Ctx.Boxes.Expires.Text = [string]$r.Expires
            $Ctx.Boxes.Source.Text = [string]$r.Source
            Write-Audit "Viewed LAPS password of $($st.A['name'])"
        }
        'copy' {
            if (-not $Ctx.Boxes.Password.Text) { throw 'Click Show LAPS password first.' }
            [Windows.Clipboard]::SetText($Ctx.Boxes.Password.Text)
            Set-Status 'LAPS password copied to the clipboard.'
        }
        'expire' {
            if (-not (Confirm-Action "Expire the LAPS password of $($st.A['name']) now?")) { return }
            $msg = Invoke-Remote (Get-DcName) $script:sbAdLaps @($st.DN, 'Expire')
            Write-Audit "Expired LAPS password of $($st.A['name'])"
            Set-Status "$msg"
        }
    }
}

function Add-PropUserTabs($Tabs, $State) {
    $A = $State.A

    $p = New-PropPage 'General'
    Add-PropHeader $p $State
    [void](Add-PropText $p $State 'First name:' 'givenName')
    [void](Add-PropText $p $State 'Initials:' 'initials')
    [void](Add-PropText $p $State 'Last name:' 'sn')
    [void](Add-PropText $p $State 'Display name:' 'displayName')
    [void](Add-PropText $p $State 'Description:' 'description')
    [void](Add-PropText $p $State 'Office:' 'physicalDeliveryOfficeName')
    [void](Add-PropText $p $State 'Telephone number:' 'telephoneNumber')
    [void](Add-PropText $p $State 'E-mail:' 'mail')
    [void](Add-PropText $p $State 'Web page:' 'wWWHomePage')
    [void]$Tabs.Items.Add($p.Tab)
    Add-PropProxyTab $Tabs $State

    $p = New-PropPage 'Address'
    [void](Add-PropText $p $State 'Street:' 'streetAddress' -Multi)
    [void](Add-PropText $p $State 'P.O. Box:' 'postOfficeBox')
    [void](Add-PropText $p $State 'City:' 'l')
    [void](Add-PropText $p $State 'State/province:' 'st')
    [void](Add-PropText $p $State 'Zip/Postal Code:' 'postalCode')
    Add-PropCountry $p $State
    [void]$Tabs.Items.Add($p.Tab)

    $p = New-PropPage 'Account'
    $upn = [string]$A['userPrincipalName']
    $at = $upn.LastIndexOf('@')
    $dp = New-Object Windows.Controls.DockPanel
    $suf = New-Object Windows.Controls.ComboBox
    $suf.IsEditable = $true; $suf.Width = 170; $suf.Height = 23
    foreach ($s in Get-UpnSuffixes) { [void]$suf.Items.Add($s) }
    $suf.Text = if ($at -ge 0) { $upn.Substring($at + 1) } else { @(Get-UpnSuffixes)[0] }
    [Windows.Controls.DockPanel]::SetDock($suf, 'Right')
    $atLbl = New-Object Windows.Controls.TextBlock
    $atLbl.Text = '@'; $atLbl.Margin = '4,0,4,0'; $atLbl.VerticalAlignment = 'Center'
    [Windows.Controls.DockPanel]::SetDock($atLbl, 'Right')
    $pre = New-Object Windows.Controls.TextBox
    $pre.Height = 23; $pre.VerticalContentAlignment = 'Center'
    $pre.Text = if ($at -ge 0) { $upn.Substring(0, $at) } else { $upn }
    [void]$dp.Children.Add($suf); [void]$dp.Children.Add($atLbl); [void]$dp.Children.Add($pre)
    [void]$State.Bindings.Add(@{ Kind = 'UPN'; Prefix = $pre; Suffix = $suf; Orig = $upn })
    Add-PropRow $p 'User logon name:' $dp

    $dp2 = New-Object Windows.Controls.DockPanel
    $nb = New-Object Windows.Controls.TextBlock
    $nb.Text = "$(Get-NetBiosName)\"; $nb.VerticalAlignment = 'Center'; $nb.Margin = '0,0,4,0'
    [Windows.Controls.DockPanel]::SetDock($nb, 'Left')
    $sam = New-Object Windows.Controls.TextBox
    $sam.Height = 23; $sam.VerticalContentAlignment = 'Center'; $sam.Text = [string]$A['sAMAccountName']
    [void]$dp2.Children.Add($nb); [void]$dp2.Children.Add($sam)
    [void]$State.Bindings.Add(@{ Kind = 'Attr'; Attr = 'sAMAccountName'; Control = $sam; Orig = $sam.Text; Multi = $false })
    Add-PropRow $p 'User logon name (pre-Windows 2000):' $dp2

    $uac = ConvertTo-Int64 $A['userAccountControl']
    $locked = ((ConvertTo-Int64 $A['msDS-User-Account-Control-Computed']) -band 0x10) -ne 0
    Add-PropCheck $p $State $(if ($locked) { 'Unlock account. This account is currently locked out.' } else { 'Unlock account' }) 'Unlock' $false $locked

    Add-PropSection $p 'Account options:'
    Add-PropCheck $p $State 'User must change password at next logon' 'MustChange' ($A['pwdLastSet'] -eq '0')
    Add-PropCheck $p $State 'Password never expires' 'PasswordNeverExpires' (($uac -band 0x10000) -ne 0)
    Add-PropCheck $p $State 'Store password using reversible encryption' 'AllowReversiblePasswordEncryption' (($uac -band 0x80) -ne 0)
    Add-PropCheck $p $State 'Account is disabled' 'Disabled' (($uac -band 2) -ne 0)
    Add-PropCheck $p $State 'Smart card is required for interactive logon' 'SmartcardLogonRequired' (($uac -band 0x40000) -ne 0)
    Add-PropCheck $p $State 'Account is sensitive and cannot be delegated' 'AccountNotDelegated' (($uac -band 0x100000) -ne 0)
    Add-PropCheck $p $State 'Do not require Kerberos preauthentication' 'DoesNotRequirePreAuth' (($uac -band 0x400000) -ne 0)

    Add-PropSection $p 'Account expires:'
    $raw = ConvertTo-Int64 $A['accountExpires']
    $never = ($raw -le 0 -or $raw -eq [int64]::MaxValue)
    $origDate = $null
    if (-not $never) {
        $dt = [datetime]::FromFileTime($raw)
        $origDate = if ($dt.TimeOfDay.Ticks -eq 0) { $dt.Date.AddDays(-1) } else { $dt.Date }
    }
    $group = "exp$([guid]::NewGuid().ToString('N'))"
    $sp = New-Object Windows.Controls.StackPanel
    $rbNever = New-Object Windows.Controls.RadioButton
    $rbNever.Content = 'Never'; $rbNever.GroupName = $group; $rbNever.IsChecked = $never; $rbNever.Margin = '0,0,0,6'
    $endRow = New-Object Windows.Controls.StackPanel
    $endRow.Orientation = 'Horizontal'
    $rbEnd = New-Object Windows.Controls.RadioButton
    $rbEnd.Content = 'End of:'; $rbEnd.GroupName = $group; $rbEnd.IsChecked = -not $never; $rbEnd.VerticalAlignment = 'Center'
    $dpk = New-Object Windows.Controls.DatePicker
    $dpk.Width = 170; $dpk.Margin = '10,0,0,0'
    $dpk.SelectedDate = if ($origDate) { $origDate } else { (Get-Date).Date.AddDays(30) }
    [void]$endRow.Children.Add($rbEnd); [void]$endRow.Children.Add($dpk)
    [void]$sp.Children.Add($rbNever); [void]$sp.Children.Add($endRow)
    [void]$State.Bindings.Add(@{ Kind = 'Expires'; Never = $rbNever; Picker = $dpk; OrigNever = $never; OrigDate = $origDate })
    Add-PropRow $p $null $sp

    Add-PropSection $p 'Information:'
    Add-PropInfo $p 'Password last set:' (Format-FileTime $A['pwdLastSet'] 'Must change at next logon')
    Add-PropInfo $p 'Last logon (approximate):' (Format-FileTime $A['lastLogonTimestamp'])
    Add-PropInfo $p 'Bad password count (this DC):' $A['badPwdCount']
    Add-PropInfo $p 'Account created:' $A['whenCreated']
    [void]$Tabs.Items.Add($p.Tab)

    $p = New-PropPage 'Profile'
    Add-PropSection $p 'User profile'
    [void](Add-PropText $p $State 'Profile path:' 'profilePath')
    [void](Add-PropText $p $State 'Logon script:' 'scriptPath')
    Add-PropSection $p 'Home folder'
    $drives = @('') + @(68..90 | ForEach-Object { "$([char]$_):" })
    Add-PropCombo $p $State 'Connect drive:' 'AttrCombo' $drives ([string]$A['homeDrive']) 'homeDrive'
    [void](Add-PropText $p $State 'Home folder path:' 'homeDirectory')
    [void]$Tabs.Items.Add($p.Tab)

    $p = New-PropPage 'Telephones'
    [void](Add-PropText $p $State 'Home:' 'homePhone')
    [void](Add-PropText $p $State 'Pager:' 'pager')
    [void](Add-PropText $p $State 'Mobile:' 'mobile')
    [void](Add-PropText $p $State 'Fax:' 'facsimileTelephoneNumber')
    [void](Add-PropText $p $State 'IP phone:' 'ipPhone')
    [void](Add-PropText $p $State 'Notes:' 'info' -Multi)
    [void]$Tabs.Items.Add($p.Tab)

    Add-PropOrganizationTab $Tabs $State
    Add-PropLinkTab $Tabs $State 'memberOf' 'Member Of' @('group') -PrimaryGroup
}

function Add-PropOrganizationTab($Tabs, $State) {
    $p = New-PropPage 'Organization'
    [void](Add-PropText $p $State 'Job Title:' 'title')
    [void](Add-PropText $p $State 'Department:' 'department')
    [void](Add-PropText $p $State 'Company:' 'company')
    Add-PropDNRef $p $State 'Manager:' 'manager' @('user', 'contact')
    $g = New-AdObjectGrid
    $g.Height = 150
    $g.ItemsSource = @($State.Links.directReports)
    Add-PropRow $p 'Direct reports:' $g -TopLabel
    [void]$Tabs.Items.Add($p.Tab)
}

function Add-PropGroupTabs($Tabs, $State) {
    $A = $State.A
    $gt = [int](ConvertTo-Int64 $A['groupType'])
    $builtin = ($gt -band 1) -ne 0
    $scope = if ($gt -band 2) { 'Global' } elseif ($gt -band 8) { 'Universal' } else { 'Domain local' }
    $cat = if ($gt -band [int]::MinValue) { 'Security' } else { 'Distribution' }

    $p = New-PropPage 'General'
    Add-PropHeader $p $State
    [void](Add-PropText $p $State 'Group name (pre-Windows 2000):' 'sAMAccountName')
    [void](Add-PropText $p $State 'Description:' 'description')
    [void](Add-PropText $p $State 'E-mail:' 'mail')
    Add-PropCombo $p $State 'Group scope:' 'GroupScope' @('Domain local', 'Global', 'Universal') $scope $null (-not $builtin)
    Add-PropCombo $p $State 'Group type:' 'GroupCategory' @('Security', 'Distribution') $cat $null (-not $builtin)
    [void](Add-PropText $p $State 'Notes:' 'info' -Multi)
    [void]$Tabs.Items.Add($p.Tab)
    Add-PropProxyTab $Tabs $State

    Add-PropLinkTab $Tabs $State 'member' 'Members' @('user', 'group', 'computer', 'contact', 'msa')
    Add-PropLinkTab $Tabs $State 'memberOf' 'Member Of' @('group')
    $p = New-PropPage 'Managed By'
    Add-PropDNRef $p $State 'Name:' 'managedBy' @('user', 'group', 'contact')
    [void]$Tabs.Items.Add($p.Tab)
}

function Add-PropComputerTabs($Tabs, $State) {
    $A = $State.A
    $uac = ConvertTo-Int64 $A['userAccountControl']
    $p = New-PropPage 'General'
    Add-PropHeader $p $State
    Add-PropInfo $p 'Computer name (pre-Windows 2000):' $A['sAMAccountName']
    Add-PropInfo $p 'DNS name:' $A['dNSHostName']
    Add-PropInfo $p 'Role:' $(if ($uac -band 0x2000) { 'Domain controller' } else { 'Workstation or server' })
    [void](Add-PropText $p $State 'Description:' 'description')
    Add-PropInfo $p 'Account:' $(if ($uac -band 2) { 'Disabled' } else { 'Enabled' })
    Add-PropInfo $p 'Last logon (approximate):' (Format-FileTime $A['lastLogonTimestamp'])
    Add-PropInfo $p 'Machine password last set:' (Format-FileTime $A['pwdLastSet'])
    [void]$Tabs.Items.Add($p.Tab)

    $p = New-PropPage 'Operating System'
    Add-PropInfo $p 'Name:' $A['operatingSystem']
    Add-PropInfo $p 'Version:' $A['operatingSystemVersion']
    Add-PropInfo $p 'Service pack:' $A['operatingSystemServicePack']
    [void]$Tabs.Items.Add($p.Tab)

    Add-PropLinkTab $Tabs $State 'memberOf' 'Member Of' @('group') -PrimaryGroup

    $p = New-PropPage 'Location'
    [void](Add-PropText $p $State 'Location:' 'location')
    [void]$Tabs.Items.Add($p.Tab)

    $p = New-PropPage 'Managed By'
    Add-PropDNRef $p $State 'Name:' 'managedBy' @('user', 'group', 'contact')
    [void]$Tabs.Items.Add($p.Tab)

    Add-PropLapsTab $Tabs $State
}

function Add-PropContactTabs($Tabs, $State) {
    $p = New-PropPage 'General'
    Add-PropHeader $p $State
    [void](Add-PropText $p $State 'First name:' 'givenName')
    [void](Add-PropText $p $State 'Initials:' 'initials')
    [void](Add-PropText $p $State 'Last name:' 'sn')
    [void](Add-PropText $p $State 'Display name:' 'displayName')
    [void](Add-PropText $p $State 'Description:' 'description')
    [void](Add-PropText $p $State 'Office:' 'physicalDeliveryOfficeName')
    [void](Add-PropText $p $State 'Telephone number:' 'telephoneNumber')
    [void](Add-PropText $p $State 'E-mail:' 'mail')
    [void](Add-PropText $p $State 'Web page:' 'wWWHomePage')
    [void]$Tabs.Items.Add($p.Tab)
    Add-PropProxyTab $Tabs $State

    $p = New-PropPage 'Address'
    [void](Add-PropText $p $State 'Street:' 'streetAddress' -Multi)
    [void](Add-PropText $p $State 'City:' 'l')
    [void](Add-PropText $p $State 'State/province:' 'st')
    [void](Add-PropText $p $State 'Zip/Postal Code:' 'postalCode')
    Add-PropCountry $p $State
    [void]$Tabs.Items.Add($p.Tab)

    $p = New-PropPage 'Telephones'
    [void](Add-PropText $p $State 'Home:' 'homePhone')
    [void](Add-PropText $p $State 'Mobile:' 'mobile')
    [void](Add-PropText $p $State 'Fax:' 'facsimileTelephoneNumber')
    [void](Add-PropText $p $State 'Notes:' 'info' -Multi)
    [void]$Tabs.Items.Add($p.Tab)

    Add-PropOrganizationTab $Tabs $State
    Add-PropLinkTab $Tabs $State 'memberOf' 'Member Of' @('group')
}

function Add-PropOUTabs($Tabs, $State) {
    $p = New-PropPage 'General'
    Add-PropHeader $p $State
    [void](Add-PropText $p $State 'Description:' 'description')
    [void](Add-PropText $p $State 'Street:' 'street' -Multi)
    [void](Add-PropText $p $State 'City:' 'l')
    [void](Add-PropText $p $State 'State/province:' 'st')
    [void](Add-PropText $p $State 'Zip/Postal Code:' 'postalCode')
    Add-PropCountry $p $State
    [void]$Tabs.Items.Add($p.Tab)
    $p = New-PropPage 'Managed By'
    Add-PropDNRef $p $State 'Name:' 'managedBy' @('user', 'group', 'contact')
    [void]$Tabs.Items.Add($p.Tab)
}

function Build-AdPropContent($State) {
    $w = $State.Window
    $w.Title = "$($State.A['name']) Properties"
    $dock = New-Object Windows.Controls.DockPanel
    $dock.Margin = '8'

    $bp = New-Object Windows.Controls.StackPanel
    $bp.Orientation = 'Horizontal'; $bp.HorizontalAlignment = 'Right'; $bp.Margin = '0,8,0,0'
    [Windows.Controls.DockPanel]::SetDock($bp, 'Bottom')
    foreach ($spec in @(@('OK', 'ok'), @('Cancel', 'cancel'), @('Apply', 'apply'))) {
        $b = New-Object Windows.Controls.Button
        $b.Content = $spec[0]; $b.MinWidth = 80; $b.Padding = '10,3'; $b.Margin = '8,0,0,0'
        $b.Tag = @{ State = $State; Op = $spec[1] }
        if ($spec[1] -eq 'ok') { $b.IsDefault = $true }
        if ($spec[1] -eq 'cancel') { $b.IsCancel = $true }
        else {
            $b.Add_Click({
                param($sender, $e)
                $t = $sender.Tag; $st = $t.State
                $st.Window.Cursor = [Windows.Input.Cursors]::Wait
                try {
                    $saved = Save-AdProps $st
                    if ($t.Op -eq 'ok') { $st.Window.DialogResult = $true }
                    elseif ($saved) {
                        $st.TabIndex = $st.Tabs.SelectedIndex
                        Initialize-AdPropState $st
                        Build-AdPropContent $st
                    }
                }
                catch { Show-ErrorBox 'Save' $_ }
                finally { $st.Window.Cursor = $null }
            })
        }
        [void]$bp.Children.Add($b)
    }
    [void]$dock.Children.Add($bp)

    $tabs = New-Object Windows.Controls.TabControl
    $State.Tabs = $tabs
    switch ($State.Kind) {
        'user'     { Add-PropUserTabs $tabs $State }
        'group'    { Add-PropGroupTabs $tabs $State }
        'computer' { Add-PropComputerTabs $tabs $State }
        'contact'  { Add-PropContactTabs $tabs $State }
        'ou'       { Add-PropOUTabs $tabs $State }
        default {
            $p = New-PropPage 'General'
            Add-PropHeader $p $State
            [void](Add-PropText $p $State 'Description:' 'description')
            [void]$tabs.Items.Add($p.Tab)
        }
    }
    Add-PropObjectTab $tabs $State
    Add-PropAttrTab $tabs $State
    [void]$dock.Children.Add($tabs)

    if ($State.StartTab) {
        $t = @($tabs.Items | Where-Object { $_.Header -eq $State.StartTab })[0]
        if ($t) { $tabs.SelectedItem = $t }
        $State.StartTab = $null
    }
    elseif ($State.TabIndex) { $tabs.SelectedIndex = [math]::Min($State.TabIndex, $tabs.Items.Count - 1) }
    $w.Content = $dock
}

# Works out what changed and saves it in one remote call. Returns $true if anything was saved.
function Save-AdProps($State) {
    $rep = @{}
    $clr = New-Object Collections.ArrayList
    $flags = @{}
    $changedNames = New-Object Collections.ArrayList

    foreach ($k in $State.AttrEdits.Keys) {
        $v = [string]$State.AttrEdits[$k]
        if ($v -ceq [string]$State.A[$k]) { continue }
        [void]$changedNames.Add($k)
        if ($v.Trim() -eq '') { [void]$clr.Add($k) }
        elseif ($State.M[$k] -and $v -match "`n") { $rep[$k] = [string[]]@($v -split "\r?\n" | Where-Object { $_ -ne '' }) }
        else { $rep[$k] = $v }
    }

    foreach ($b in $State.Bindings) {
        switch ($b.Kind) {
            'Attr' {
                $new = if ($b.Multi) { $b.Control.Text } else { $b.Control.Text.Trim() }
                if ($new -cne $b.Orig) {
                    [void]$changedNames.Add($b.Attr)
                    if ($new.Trim() -eq '') { [void]$clr.Add($b.Attr) } else { $rep[$b.Attr] = $new }
                }
            }
            'Proxy' {
                $new = @($b.List)
                if ((@($new | Sort-Object -CaseSensitive) -join "`n") -cne (@($b.Orig | Sort-Object -CaseSensitive) -join "`n")) {
                    [void]$changedNames.Add('e-mail addresses')
                    $clr.Remove('proxyAddresses'); $rep.Remove('proxyAddresses')
                    if ($new.Count) { $rep.proxyAddresses = [string[]]$new } else { [void]$clr.Add('proxyAddresses') }
                }
            }
            'AttrCombo' {
                $new = [string]$b.Control.SelectedItem
                if ($new -cne [string]$b.Orig) {
                    [void]$changedNames.Add($b.Attr)
                    if ($new) { $rep[$b.Attr] = $new } else { [void]$clr.Add($b.Attr) }
                }
            }
            'DNRef' {
                $new = [string]$b.Control.Tag
                if ($new -ne [string]$b.Orig) {
                    [void]$changedNames.Add($b.Attr)
                    if ($new) { $rep[$b.Attr] = $new } else { [void]$clr.Add($b.Attr) }
                }
            }
            'UPN' {
                $pre = $b.Prefix.Text.Trim()
                $new = if ($pre) { "$pre@$($b.Suffix.Text.Trim())" } else { '' }
                if ($new -cne $b.Orig) {
                    [void]$changedNames.Add('userPrincipalName')
                    if ($new) { $rep.userPrincipalName = $new } else { [void]$clr.Add('userPrincipalName') }
                }
            }
            'Country' {
                $new = [string]$b.Control.SelectedItem
                if ($new -ne [string]$b.Orig) {
                    [void]$changedNames.Add('country')
                    if ($new -match '^(.+) \(([A-Z]{2})\)$') {
                        $rep.c = $Matches[2]; $rep.co = $Matches[1]
                        if ($script:CountryCodes.ContainsKey($Matches[2])) { $rep.countryCode = [int]$script:CountryCodes[$Matches[2]] }
                    }
                    else { foreach ($a in 'c', 'co', 'countryCode') { if ($State.A.ContainsKey($a)) { [void]$clr.Add($a) } } }
                }
            }
            'Flag' {
                $new = [bool]$b.Control.IsChecked
                if ($new -ne [bool]$b.Orig) {
                    [void]$changedNames.Add($b.Key)
                    if ($b.Key -eq 'Disabled') { $flags.Enabled = -not $new } else { $flags[$b.Key] = $new }
                }
            }
            'Expires' {
                if ($b.Never.IsChecked) {
                    if (-not $b.OrigNever) { $flags.AccountExpires = $null; [void]$changedNames.Add('accountExpires') }
                }
                else {
                    $d = $b.Picker.SelectedDate
                    if (-not $d) { throw 'Pick the date the account expires, or choose Never.' }
                    if ($b.OrigNever -or $d.Date -ne $b.OrigDate) { $flags.AccountExpires = $d.Date.AddDays(1); [void]$changedNames.Add('accountExpires') }
                }
            }
            'GroupScope' {
                $new = [string]$b.Control.SelectedItem
                if ($new -ne $b.Orig) { $flags.GroupScope = @{ 'Domain local' = 'DomainLocal'; Global = 'Global'; Universal = 'Universal' }[$new]; [void]$changedNames.Add('group scope') }
            }
            'GroupCategory' {
                $new = [string]$b.Control.SelectedItem
                if ($new -ne $b.Orig) { $flags.GroupCategory = $new; [void]$changedNames.Add('group type') }
            }
        }
    }
    if ($State.PrimaryGroup) { $flags.PrimaryGroup = $State.PrimaryGroup; [void]$changedNames.Add('primary group') }

    $addMO = @($State.Pending.memberOf.Adds | ForEach-Object { $_.DN })
    $delMO = @($State.Pending.memberOf.Dels)
    $addM = @($State.Pending.member.Adds | ForEach-Object { $_.DN })
    $delM = @($State.Pending.member.Dels)

    if (-not ($rep.Count -or $clr.Count -or $flags.Count -or $addMO.Count -or $delMO.Count -or $addM.Count -or $delM.Count)) { return $false }

    [void](Invoke-Remote (Get-DcName) $script:sbAdSave @($State.DN, $rep, [string[]]$clr.ToArray(), $flags, $addMO, $delMO, $addM, $delM))

    $parts = @()
    if ($changedNames.Count) { $parts += "changed $(($changedNames | Select-Object -Unique) -join ', ')" }
    if ($addMO.Count) { $parts += "added to $(($State.Pending.memberOf.Adds | ForEach-Object { $_.Name }) -join ', ')" }
    if ($delMO.Count) { $parts += "removed from $(($delMO | ForEach-Object { Get-CNFromDN $_ }) -join ', ')" }
    if ($addM.Count) { $parts += "added members $(($State.Pending.member.Adds | ForEach-Object { $_.Name }) -join ', ')" }
    if ($delM.Count) { $parts += "removed members $(($delM | ForEach-Object { Get-CNFromDN $_ }) -join ', ')" }
    Write-Audit "Properties of $($State.DN): $($parts -join '; ')"
    $State.Changed = $true
    $true
}

function Show-AdObjectProperties {
    param([string]$DN, [string]$StartTab)
    $state = @{ DN = $DN; Changed = $false; StartTab = $StartTab; TabIndex = 0 }
    Initialize-AdPropState $state
    $w = New-DialogWindow 'Properties'
    $w.Width = 580; $w.Height = 680; $w.MinWidth = 480; $w.MinHeight = 480
    $state.Window = $w
    Build-AdPropContent $state
    [void]$w.ShowDialog()
    if ($state.Changed) { Invoke-Safe -What 'Refresh' -Action { Update-AdView } }
}
#endregion

#region AD: context menus ---------------------------------------------------------------------------
function New-CtxItem([string]$Header, [scriptblock]$Action, $Ctx, [int]$Glyph = 0, [switch]$Bold, [bool]$Enabled = $true) {
    $mi = New-Object Windows.Controls.MenuItem
    $mi.Header = $Header
    $mi.IsEnabled = $Enabled
    if ($Bold) { $mi.FontWeight = 'Bold' }
    if ($Glyph) { $mi.Icon = New-GlyphText ([string][char]$Glyph) '#2B4C7E' 13 }
    $mi.Tag = @{ Action = $Action; Ctx = $Ctx; Header = ($Header -replace '\.\.\.$', '') }
    $mi.Add_Click({
        param($sender, $e)
        $t = $sender.Tag
        Invoke-Safe -What $t.Header -Action { & $t.Action $t.Ctx }
    })
    $mi
}

function Add-CtxSeparator($Menu) {
    $n = $Menu.Items.Count
    if ($n -and $Menu.Items[$n - 1] -isnot [Windows.Controls.Separator]) { [void]$Menu.Items.Add((New-Object Windows.Controls.Separator)) }
}

function New-CtxNewMenu([string]$DN, [string]$Name) {
    $mi = New-Object Windows.Controls.MenuItem
    $mi.Header = 'New'
    foreach ($k in @(@('Computer', 'computer', 0xE7F4), @('Contact', 'contact', 0xE779), @('Group', 'group', 0xE716),
                     @('Organizational Unit', 'ou', 0xE8B7), @('User', 'user', 0xE77B))) {
        [void]$mi.Items.Add((New-CtxItem $k[0] { param($c) New-AdObjectFromDialog $c.Kind $c.DN $c.Name } @{ Kind = $k[1]; DN = $DN; Name = $Name } $k[2]))
    }
    $mi
}

function Open-AdContextMenu($Target, [object[]]$Rows) {
    $Rows = @($Rows | Where-Object { $_ })
    if (-not $script:AdCurrent) { return }
    $m = New-Object Windows.Controls.ContextMenu
    $ctx = @{ Rows = $Rows }

    if ($Rows.Count -eq 0) {
        # Empty space in the list: acts on the container being shown.
        [void]$m.Items.Add((New-CtxNewMenu $script:AdCurrent.DN $script:AdCurrent.Name))
        [void]$m.Items.Add((New-CtxItem 'Find...' { param($c) [void]$ui.txtAdFind.Focus() } $ctx 0xE721))
        [void]$m.Items.Add((New-CtxItem 'Refresh' { param($c) Update-AdView } $ctx 0xE72C))
    }
    else {
        $r = $Rows[0]
        $one = $Rows.Count -eq 1
        $classes = @($Rows | ForEach-Object { $_.Class } | Select-Object -Unique)
        $allUsers = -not @($classes | Where-Object { $_ -notin 'user', 'inetOrgPerson' }).Count
        $allAccounts = -not @($classes | Where-Object { $_ -notin 'user', 'inetOrgPerson', 'computer', 'msDS-GroupManagedServiceAccount', 'msDS-ManagedServiceAccount' }).Count
        $allPrincipals = -not @($classes | Where-Object { $_ -notin 'user', 'inetOrgPerson', 'computer', 'group', 'contact', 'msDS-GroupManagedServiceAccount' }).Count

        if ($one -and (Test-AdContainer $r.Class)) {
            [void]$m.Items.Add((New-CtxItem 'Open' { param($c) Select-AdTreeNode $c.Rows[0].DN } $ctx 0xE838 -Bold))
            [void]$m.Items.Add((New-CtxNewMenu $r.DN $r.Name))
            [void]$m.Items.Add((New-CtxItem 'Find...' { param($c) Select-AdTreeNode $c.Rows[0].DN; [void]$ui.txtAdFind.Focus() } $ctx 0xE721))
            Add-CtxSeparator $m
        }
        if ($one -and $r.Class -in 'user', 'inetOrgPerson') {
            [void]$m.Items.Add((New-CtxItem 'Copy...' { param($c) New-AdUserDialog (Get-ParentDN $c.Rows[0].DN) (Get-CNFromDN (Get-ParentDN $c.Rows[0].DN)) $c.Rows[0] } $ctx 0xE8C8))
        }
        if ($allPrincipals) { [void]$m.Items.Add((New-CtxItem 'Add to a group...' { param($c) Add-AdRowsToGroup $c.Rows } $ctx 0xE716)) }
        if ($allAccounts) {
            if (@($Rows | Where-Object { $_.Disabled }).Count) { [void]$m.Items.Add((New-CtxItem 'Enable Account' { param($c) Invoke-AdAccountAction $c.Rows 'Enable' } $ctx 0xE8FB)) }
            if (@($Rows | Where-Object { -not $_.Disabled }).Count) { [void]$m.Items.Add((New-CtxItem 'Disable Account' { param($c) Invoke-AdAccountAction $c.Rows 'Disable' } $ctx 0xE8F8)) }
        }
        if ($allUsers) {
            [void]$m.Items.Add((New-CtxItem 'Reset Password...' { param($c) Reset-AdPasswordDialog $c.Rows } $ctx 0xE8D7))
            if (@($Rows | Where-Object { $_.Locked }).Count) { [void]$m.Items.Add((New-CtxItem 'Unlock Account' { param($c) Invoke-AdAccountAction @($c.Rows | Where-Object { $_.Locked }) 'Unlock' } $ctx 0xE785)) }
        }
        if ($one -and $r.Class -in 'user', 'inetOrgPerson', 'contact', 'group') {
            [void]$m.Items.Add((New-CtxItem 'E-mail Addresses...' { param($c) Show-AdObjectProperties $c.Rows[0].DN -StartTab 'E-mail Addresses' } $ctx 0xE715))
        }
        if ($one -and $r.Class -eq 'computer') {
            [void]$m.Items.Add((New-CtxItem 'LAPS password...' { param($c) Show-AdLapsWindow $c.Rows[0] } $ctx 0xE8D7))
        }
        if (-not @($Rows | Where-Object { $_.Class -in 'domainDNS', 'builtinDomain' }).Count) {
            [void]$m.Items.Add((New-CtxItem 'Move...' { param($c) Move-AdRowsWithPicker $c.Rows } $ctx 0xE8DE))
        }
        Add-CtxSeparator $m
        if (-not @($Rows | Where-Object { $_.Class -eq 'domainDNS' }).Count) {
            [void]$m.Items.Add((New-CtxItem 'Delete' { param($c) Remove-AdRows $c.Rows } $ctx 0xE74D))
        }
        if ($one -and $r.Class -in 'user', 'inetOrgPerson', 'group', 'contact', 'organizationalUnit') {
            [void]$m.Items.Add((New-CtxItem 'Rename' { param($c) Rename-AdRowDialog $c.Rows[0] } $ctx 0xE8AC))
        }
        if ($one -and $r.Class -ne '?') {
            Add-CtxSeparator $m
            [void]$m.Items.Add((New-CtxItem 'Properties' { param($c) Show-AdObjectProperties $c.Rows[0].DN } $ctx 0xE946 -Bold:(-not (Test-AdContainer $r.Class))))
        }
    }
    if (-not $m.Items.Count) { return }
    $m.PlacementTarget = $Target
    $m.Placement = 'MousePoint'
    $m.IsOpen = $true
}

function Open-AdTreeMenu($Item) {
    $row = Get-AdTreeRow $Item
    $ctx = @{ Rows = @($row) }
    $m = New-Object Windows.Controls.ContextMenu
    [void]$m.Items.Add((New-CtxNewMenu $row.DN $row.Name))
    [void]$m.Items.Add((New-CtxItem 'Find...' { param($c) [void]$ui.txtAdFind.Focus() } $ctx 0xE721))
    [void]$m.Items.Add((New-CtxItem 'Refresh' { param($c) Reset-AdTreeItem (Find-AdTreeItem $c.Rows[0].DN); Update-AdView } $ctx 0xE72C))
    if ($row.Class -eq 'organizationalUnit') {
        Add-CtxSeparator $m
        [void]$m.Items.Add((New-CtxItem 'Move...' { param($c) Move-AdRowsWithPicker $c.Rows } $ctx 0xE8DE))
        [void]$m.Items.Add((New-CtxItem 'Delete' { param($c) Remove-AdRows $c.Rows } $ctx 0xE74D))
        [void]$m.Items.Add((New-CtxItem 'Rename' { param($c) Rename-AdRowDialog $c.Rows[0] } $ctx 0xE8AC))
    }
    Add-CtxSeparator $m
    [void]$m.Items.Add((New-CtxItem 'Properties' { param($c) Show-AdObjectProperties $c.Rows[0].DN } $ctx 0xE946))
    $m.PlacementTarget = $ui.treeAd
    $m.Placement = 'MousePoint'
    $m.IsOpen = $true
}
#endregion

#region DNS tab -------------------------------------------------------------------------------------
function Update-DnsZones {
    $rows = @(Invoke-Remote (Get-DnsServerName) $script:sbDnsZones | ConvertTo-Rows)
    $ui.gridZones.ItemsSource = $rows
    Set-Status "$($rows.Count) DNS zone(s) on $(Get-DnsServerName)."
}

function Update-DnsRecords {
    $z = $ui.gridZones.SelectedItem
    if (-not $z) { return }
    Set-Status "Loading records in $($z.Zone) ..."
    $script:DnsRecords = @(Invoke-Remote (Get-DnsServerName) $script:sbDnsRecords @($z.Zone) | ConvertTo-Rows)
    Update-DnsView
    Set-Status "$($script:DnsRecords.Count) record(s) in $($z.Zone)."
}

function Update-DnsView {
    $t = $ui.txtDnsFilter.Text.Trim()
    $type = [string]$ui.cmbDnsType.SelectedItem
    $rows = $script:DnsRecords
    if ($type -and $type -ne 'All') { $rows = @($rows | Where-Object { $_.Type -eq $type }) }
    if ($t) { $rows = @($rows | Where-Object { (Test-Contains "$($_.Name)" $t) -or (Test-Contains "$($_.Data)" $t) }) }
    $ui.gridDns.ItemsSource = @($rows)
    $ui.txtDnsCount.Text = "$(@($rows).Count) of $($script:DnsRecords.Count) records"
}

function Get-SelectedZone {
    $z = $ui.gridZones.SelectedItem
    if (-not $z) { throw 'Select a zone on the left first.' }
    $z.Zone
}

function Add-DnsRecordFromDialog {
    $zone = Get-SelectedZone
    $r = Show-InputDialog -Title "Add record to $zone" -Note ('Name is relative to the zone (use @ for the zone itself). Data is the IP address for A/AAAA, the target name for CNAME/PTR/MX, or the text for TXT. ' +
        'Leave TTL blank for the zone default.') -Fields @(
        @{ Name = 'Type'; Label = 'Type'; Type = 'Combo'; Items = @('A', 'AAAA', 'CNAME', 'PTR', 'TXT', 'MX'); Default = 'A' },
        @{ Name = 'Name'; Label = 'Name' },
        @{ Name = 'Data'; Label = 'Data' },
        @{ Name = 'Preference'; Label = 'MX preference'; Default = '10' },
        @{ Name = 'TTL'; Label = 'TTL (seconds)' },
        @{ Name = 'CreatePtr'; Label = 'Also create the reverse (PTR) record (A/AAAA only)'; Type = 'Check'; Default = $true })
    if (-not $r) { return }
    if (-not $r.Name.Trim() -or -not $r.Data.Trim()) { throw 'Name and Data are both required.' }
    if ($r.TTL.Trim() -and $r.TTL.Trim() -notmatch '^\d+$') { throw 'TTL must be a number of seconds.' }
    $p = @{ Type = $r.Type; Name = $r.Name.Trim(); Data = $r.Data.Trim(); Preference = $r.Preference.Trim(); TTL = $r.TTL.Trim(); CreatePtr = $r.CreatePtr }
    [void](Invoke-Remote (Get-DnsServerName) $script:sbDnsChange @('Add', $zone, $p))
    Write-Audit "DNS add $($p.Type) $($p.Name).$zone -> $($p.Data)"
    Update-DnsRecords
}

function Edit-DnsRecordFromDialog {
    $zone = Get-SelectedZone
    $sel = @($ui.gridDns.SelectedItems)
    if ($sel.Count -ne 1) { throw 'Select one record to edit.' }
    $rec = $sel[0]
    if ($rec.Type -notin 'A', 'AAAA', 'CNAME', 'PTR', 'TXT', 'MX') { throw "Editing $($rec.Type) records is not supported here." }
    $data = $rec.Data; $pref = ''
    if ($rec.Type -eq 'MX' -and $rec.Data -match '^\[(\d+)\]\s+(.+)$') { $pref = $Matches[1]; $data = $Matches[2] }
    $fields = @(@{ Name = 'Data'; Label = 'Data'; Default = $data })
    if ($rec.Type -eq 'MX') { $fields += @{ Name = 'Preference'; Label = 'MX preference'; Default = $pref } }
    $fields += @{ Name = 'TTL'; Label = 'TTL (seconds)'; Default = "$($rec.TTL)" }
    $r = Show-InputDialog -Title "Edit $($rec.Type) record $($rec.Name)" -Fields $fields
    if (-not $r) { return }
    if ($r.TTL.Trim() -and $r.TTL.Trim() -notmatch '^\d+$') { throw 'TTL must be a number of seconds.' }
    $p = @{ Type = $rec.Type; Name = $rec.Name; Data = $rec.Data; NewData = $r.Data.Trim(); TTL = $r.TTL.Trim(); Preference = [string]$r.Preference }
    [void](Invoke-Remote (Get-DnsServerName) $script:sbDnsChange @('Update', $zone, $p))
    Write-Audit "DNS edit $($rec.Type) $($rec.Name).$zone : '$($rec.Data)' -> '$($p.NewData)' TTL $($p.TTL)"
    Update-DnsRecords
}

function Remove-DnsRecordsSelected {
    $zone = Get-SelectedZone
    $sel = @($ui.gridDns.SelectedItems)
    if (-not $sel.Count) { throw 'Select one or more records first.' }
    $bad = @($sel | Where-Object { $_.Type -in 'SOA' -or ($_.Type -eq 'NS' -and $_.Name -eq '@') })
    if ($bad.Count) { throw 'The zone SOA and NS records cannot be deleted here.' }
    $list = ($sel | Select-Object -First 20 | ForEach-Object { "$($_.Name)  $($_.Type)  $($_.Data)" }) -join "`n"
    if (-not (Confirm-Action "Delete $($sel.Count) record(s) from ${zone}?`n`n$list")) { return }
    foreach ($rec in $sel) {
        [void](Invoke-Remote (Get-DnsServerName) $script:sbDnsChange @('Remove', $zone, @{ Name = $rec.Name; Type = $rec.Type; Data = $rec.Data }))
        Write-Audit "DNS delete $($rec.Type) $($rec.Name).$zone ($($rec.Data))"
    }
    Update-DnsRecords
}
#endregion

#region DHCP tab ------------------------------------------------------------------------------------
function Update-DhcpServerList {
    $servers = @(Invoke-Remote (Get-DcName) $script:sbDhcpDiscover)
    $cur = $ui.cmbDhcp.Text
    $ui.cmbDhcp.Items.Clear()
    foreach ($s in $servers) { [void]$ui.cmbDhcp.Items.Add([string]$s) }
    if ($cur) { $ui.cmbDhcp.Text = $cur } elseif ($servers.Count) { $ui.cmbDhcp.Text = [string]$servers[0] }
    Write-Log "Authorized DHCP servers: $($servers -join ', ')"
}

function Update-DhcpScopes {
    $srv = Get-DhcpServerName
    Set-Status "Loading scopes from $srv ..."
    $rows = @(Invoke-Remote $srv $script:sbDhcpScopes | ConvertTo-Rows)
    $ui.gridScopes.ItemsSource = $rows
    $ui.gridLeases.ItemsSource = $null; $ui.gridRes.ItemsSource = $null; $script:Leases = @()
    Set-Status "$($rows.Count) scope(s) on $srv."
}

function Get-SelectedScope {
    $sc = $ui.gridScopes.SelectedItem
    if (-not $sc) { throw 'Select a scope first.' }
    $sc
}

function Update-DhcpScopeDetail {
    $sc = $ui.gridScopes.SelectedItem
    if (-not $sc) { return }
    $srv = Get-DhcpServerName
    Set-Status "Loading leases for $($sc.ScopeId) ..."
    $script:Leases = @(Invoke-Remote $srv $script:sbDhcpLeases @($sc.ScopeId, $null) | ConvertTo-Rows)
    Update-LeaseView
    $ui.gridRes.ItemsSource = @(Invoke-Remote $srv $script:sbDhcpReservations @($sc.ScopeId) | ConvertTo-Rows)
    Set-Status "Scope $($sc.ScopeId) ($($sc.Name)): $($script:Leases.Count) lease(s), $(@($ui.gridRes.ItemsSource).Count) reservation(s)."
}

function Update-LeaseView {
    $t = $ui.txtLeaseFilter.Text.Trim()
    $rows = $script:Leases
    if ($t) {
        $mac = $t -replace '[:\.\-]', ''
        $rows = @($rows | Where-Object {
            (Test-Contains "$($_.IPAddress)" $t) -or (Test-Contains "$($_.HostName)" $t) -or
            ($mac -and (Test-Contains ("$($_.ClientId)" -replace '-', '') $mac))
        })
    }
    $ui.gridLeases.ItemsSource = @($rows)
    $ui.txtLeaseCount.Text = "$(@($rows).Count) of $($script:Leases.Count) leases"
}

function Invoke-DhcpChange([string]$Action, [hashtable]$P, [string]$AuditText) {
    $out = @(Invoke-Remote (Get-DhcpServerName) $script:sbDhcpChange @($Action, $P))
    Write-Audit "DHCP $AuditText"
    if ($out.Count) { Write-Log ($out -join ' ') }
}

function Convert-LeasesToReservations([object[]]$Rows) {
    if (-not $Rows.Count) { throw 'Select one or more leases first.' }
    foreach ($l in $Rows) {
        Invoke-DhcpChange 'LeaseToReservation' @{ IPAddress = $l.IPAddress; ScopeId = $l.ScopeId } "reserve $($l.IPAddress) for $($l.ClientId) ($($l.HostName))"
    }
    Set-Status "Created $($Rows.Count) reservation(s)."
}

function Remove-Leases([object[]]$Rows) {
    if (-not $Rows.Count) { throw 'Select one or more leases first.' }
    if (-not (Confirm-Action "Delete $($Rows.Count) lease(s)?`n`n$(($Rows | Select-Object -First 20 | ForEach-Object { "$($_.IPAddress)  $($_.HostName)" }) -join "`n")")) { return $false }
    foreach ($l in $Rows) { Invoke-DhcpChange 'RemoveLease' @{ IPAddress = $l.IPAddress } "delete lease $($l.IPAddress) ($($l.HostName))" }
}

function Add-DhcpReservationFromDialog {
    $sc = Get-SelectedScope
    $r = Show-InputDialog -Title "Add reservation in $($sc.ScopeId)" -Fields @(
        @{ Name = 'IPAddress'; Label = 'IP address' },
        @{ Name = 'ClientId'; Label = 'MAC address'; ToolTip = 'For example 00-11-22-33-44-55' },
        @{ Name = 'Name'; Label = 'Name' },
        @{ Name = 'Description'; Label = 'Description' })
    if (-not $r) { return }
    $mac = ($r.ClientId.Trim() -replace '[:\.\s]', '-').ToLower()
    if ($mac -match '^[0-9a-f]{12}$') { $mac = ($mac -split '(..)' | Where-Object { $_ }) -join '-' }
    if (-not $r.IPAddress.Trim() -or -not $mac) { throw 'IP address and MAC address are required.' }
    Invoke-DhcpChange 'AddReservation' @{ ScopeId = $sc.ScopeId; IPAddress = $r.IPAddress.Trim(); ClientId = $mac; Name = $r.Name.Trim(); Description = $r.Description.Trim() } "add reservation $($r.IPAddress.Trim()) -> $mac ($($r.Name.Trim()))"
    Update-DhcpScopeDetail
}
#endregion

#region RSAT consoles -------------------------------------------------------------------------------
$script:Consoles = @(
    @{ Label = 'AD Users and Computers'; Target = 'dsa.msc'; Args = '/domain={domain} /server={dc}' }
    @{ Label = 'AD Administrative Center'; Target = 'dsac.exe'; Args = '' }
    @{ Label = 'DNS Manager'; Target = 'dnsmgmt.msc'; Args = '/ComputerName {dns}' }
    @{ Label = 'DHCP'; Target = 'dhcpmgmt.msc'; Args = '' }
    @{ Label = 'Group Policy Management'; Target = 'gpmc.msc'; Args = '' }
    @{ Label = 'AD Sites and Services'; Target = 'dssite.msc'; Args = '' }
    @{ Label = 'AD Domains and Trusts'; Target = 'domain.msc'; Args = '' }
    @{ Label = 'ADSI Edit'; Target = 'adsiedit.msc'; Args = '' }
    @{ Label = 'PowerShell (network as admin)'; Target = 'powershell.exe'; Args = '-NoExit -NoLogo -Command "$Host.UI.RawUI.WindowTitle = ''PowerShell - network access uses admin credentials''"' }
)

function Get-EnvironmentBlock {
    $vars = [Environment]::GetEnvironmentVariables()
    $vars['__COMPAT_LAYER'] = 'RunAsInvoker'   # lets MMC start without a UAC elevation demand
    $sb = New-Object Text.StringBuilder
    foreach ($k in ($vars.Keys | Sort-Object)) { [void]$sb.Append("$k=$($vars[$k])").Append([char]0) }
    [void]$sb.Append([char]0)
    $sb.ToString()
}

function Start-NetOnly([string]$Target, [string]$Arguments) {
    if (-not $script:Cred) { if (-not (Request-Credential)) { return } }
    $sys = [Environment]::GetFolderPath('System')
    if ($Target -like '*.msc') {
        $app = Join-Path $sys 'mmc.exe'
        $msc = Join-Path $sys $Target
        if (-not (Test-Path $msc)) { throw "$Target is not installed on this PC. Use 'Install missing RSAT tools'." }
        $cmd = "`"$app`" `"$msc`" $Arguments"
    }
    else {
        $app = Join-Path $sys $Target
        if (-not (Test-Path $app)) { throw "$Target is not installed on this PC. Use 'Install missing RSAT tools'." }
        $cmd = "`"$app`" $Arguments"
    }
    $user = $script:Cred.UserName; $domain = $null
    if ($user -match '^(.+?)\\(.+)$') { $domain = $Matches[1]; $user = $Matches[2] }
    try {
        $procId = [NetOnlyLauncher]::Start($user, $domain, $script:Cred.Password, $app, $cmd.Trim(), (Get-EnvironmentBlock), $sys)
    }
    catch {
        if ($_.Exception.InnerException -and $_.Exception.InnerException.NativeErrorCode -eq 740) {
            throw "$Target needs elevation. Close this tool and start it again with 'Run as administrator'."
        }
        throw
    }
    Write-Log "Opened $Target (process $procId); network access uses $($script:Cred.UserName)"
}

function Expand-ConsoleArgs([string]$Template) {
    if (-not $Template) { return '' }
    $dc = Resolve-Fqdn $ui.txtDC.Text
    $dns = Resolve-Fqdn $ui.txtDns.Text
    if (-not $dns) { $dns = $dc }
    $out = $Template.Replace('{domain}', $ui.txtDomain.Text.Trim()).Replace('{dc}', $dc).Replace('{dns}', $dns)
    # Drop switches whose value is still empty (for example /server= when no DC is set yet).
    ($out -replace '/\w+=(?=\s|$)', '' -replace '/ComputerName\s*$', '').Trim()
}

function Initialize-ConsoleButtons {
    $sys = [Environment]::GetFolderPath('System')
    $ui.pnlConsoles.Children.Clear()
    foreach ($c in $script:Consoles) {
        $b = New-Object Windows.Controls.Button
        $b.Width = 230; $b.Height = 34; $b.Margin = '0,0,10,10'; $b.Tag = $c
        $installed = Test-Path (Join-Path $sys $c.Target)
        $b.Content = if ($installed) { $c.Label } else { "$($c.Label) (not installed)" }
        $b.IsEnabled = $installed
        $b.Add_Click({
            param($sender, $e)
            $c = $sender.Tag
            Invoke-Safe -What "Open $($c.Label)" -Action { Start-NetOnly $c.Target (Expand-ConsoleArgs $c.Args) }
        })
        [void]$ui.pnlConsoles.Children.Add($b)
    }
}
#endregion

#region Build window --------------------------------------------------------------------------------
$script:Window = [Windows.Markup.XamlReader]::Parse($xaml)
$ui = @{}
foreach ($m in [regex]::Matches($xaml, 'x:Name="(\w+)"')) {
    $n = $m.Groups[1].Value
    $ui[$n] = $script:Window.FindName($n)
}

foreach ($g in 'gridZones', 'gridDns', 'gridScopes', 'gridLeases', 'gridRes') {
    $ui[$g].Add_AutoGeneratingColumn($script:GridColumnHandler)
}
foreach ($t in 'All', 'Users', 'Computers', 'Groups', 'Contacts', 'OUs') { [void]$ui.cmbAdType.Items.Add($t) }
$ui.cmbAdType.SelectedIndex = 0
foreach ($t in 'All', 'A', 'AAAA', 'CNAME', 'PTR', 'MX', 'TXT', 'SRV', 'NS', 'SOA') { [void]$ui.cmbDnsType.Items.Add($t) }
$ui.cmbDnsType.SelectedIndex = 0

Set-ToolButton $ui.btnAdUp 0xE74A ''
Set-ToolButton $ui.btnAdRefresh 0xE72C ''
Set-ToolButton $ui.btnAdProps 0xE946 'Properties'
Set-ToolButton $ui.btnAdDelete 0xE74D ''
Set-ToolButton $ui.btnAdNewUser 0xE8FA 'User'
Set-ToolButton $ui.btnAdNewGroup 0xE716 'Group'
Set-ToolButton $ui.btnAdNewOU 0xE8F4 'OU'
Set-ToolButton $ui.btnAdNewComputer 0xE7F4 'Computer'
Set-ToolButton $ui.btnAdFind 0xE721 'Find'
Set-ToolButton $ui.btnAdClearFind 0xE711 ''
Set-ToolButton $ui.btnAdLocked 0xE72E 'Locked out'

$script:Settings = Get-ToolSettings
$ui.txtDomain.Text = $script:Settings.Domain
$ui.txtDC.Text = $script:Settings.DC
$ui.txtDns.Text = $script:Settings.Dns
$ui.cmbDhcp.Text = $script:Settings.Dhcp
Initialize-ConsoleButtons

# ---- AD / DNS / DHCP connections: each part connects the first time its tab is opened (lazy loading).
# The tab header shows a dot: grey = not connected, yellow = connecting, green = connected, red = failed.
$script:SvcColors = @{ Off = '#A0AEC0'; Busy = '#D69E2E'; On = '#38A169'; Error = '#E53E3E' }

function Set-ServiceState([string]$Key, [string]$State, [string]$Detail) {
    $s = $script:Svc[$Key]
    $s.State = $State
    $tab = $ui[$s.Tab]

    $sp = New-Object Windows.Controls.StackPanel
    $sp.Orientation = 'Horizontal'
    $sp.Background = 'Transparent'   # so the whole header takes clicks
    $sp.Tag = $Key
    $dot = New-Object Windows.Controls.TextBlock
    $dot.Text = [string][char]0x25CF; $dot.Foreground = $script:SvcColors[$State]
    $dot.Margin = '0,0,6,0'; $dot.VerticalAlignment = 'Center'
    $txt = New-Object Windows.Controls.TextBlock
    $txt.Text = $s.Header; $txt.VerticalAlignment = 'Center'
    [void]$sp.Children.Add($dot); [void]$sp.Children.Add($txt)
    $sp.ToolTip = switch ($State) {
        'Off'   { 'Not connected. Connects when you open this tab.' }
        'Busy'  { 'Connecting...' }
        'On'    { "Connected to $($s.Server). Right-click to reconnect or disconnect." }
        'Error' { "Could not connect: $Detail`nClick the tab to try again." }
    }
    # Clicking the header of the open tab retries a part that is not connected.
    $sp.Add_MouseLeftButtonUp({ param($sender, $e) Request-ServiceConnect $sender.Tag })

    $menu = New-Object Windows.Controls.ContextMenu
    $items = switch ($State) { 'On' { @('Reconnect', 'Disconnect') } 'Busy' { @() } default { @('Connect') } }
    foreach ($op in $items) {
        $mi = New-Object Windows.Controls.MenuItem
        $mi.Header = $op; $mi.Tag = @{ Key = $Key; Op = $op }
        $mi.Add_Click({
            param($sender, $e)
            $t = $sender.Tag
            Invoke-Safe -What "$($t.Op) $($t.Key)" -Action {
                if ($t.Op -ne 'Connect') { Disconnect-Service $t.Key }
                if ($t.Op -ne 'Disconnect') { Connect-Service $t.Key } else { Set-Status "$($script:Svc[$t.Key].Label) disconnected." }
            }
        })
        [void]$menu.Items.Add($mi)
    }
    if ($menu.Items.Count) { $sp.ContextMenu = $menu }

    $tab.Header = $sp
    if ($tab.Content) { $tab.Content.IsEnabled = ($State -eq 'On') }
    Update-Ui
}

# Queues a connection so the tab switch is drawn first; several requests for the same part run once.
function Request-ServiceConnect([string]$Key) {
    $s = $script:Svc[$Key]
    if (-not $s -or $s.State -notin 'Off', 'Error' -or $script:PendingConnect -eq $Key) { return }
    if ($ui.tabs.SelectedItem -ne $ui[$s.Tab]) { return }
    $script:PendingConnect = $Key
    [void]$script:Window.Dispatcher.BeginInvoke([Action] {
        $k = $script:PendingConnect
        $script:PendingConnect = $null
        if ($k -and $script:Svc[$k].State -in 'Off', 'Error') { Invoke-Safe -What "Connect $k" -Action { Connect-Service $k } }
    }, [Windows.Threading.DispatcherPriority]::Background)
}

function Update-DhcpServerListQuietly {
    $script:Connecting = $true
    try { Update-DhcpServerList } finally { $script:Connecting = $false }
}

function Connect-Service([string]$Key) {
    $s = $script:Svc[$Key]
    if ($s.State -in 'Busy', 'On') { return }
    if (-not $script:Cred) {
        if (-not (Request-Credential)) { Set-Status 'Not connected: no credentials entered. Click the tab to try again.'; return }
    }
    Set-ServiceState $Key 'Busy'
    try {
        switch ($Key) {
            'AD' {
                $s.Server = Get-DcName
                Set-Status "Connecting to Active Directory on $($s.Server) ..."
                $script:DomainInfo = Invoke-Remote $s.Server $script:sbAdInfo
                if (-not $ui.txtDomain.Text.Trim()) { $ui.txtDomain.Text = $script:DomainInfo.DNSRoot }
                Initialize-AdTree
            }
            'DNS' {
                $s.Server = Get-DnsServerName
                Set-Status "Connecting to DNS on $($s.Server) ..."
                Update-DnsZones
            }
            'DHCP' {
                # Only ask AD for the list of DHCP servers when none is filled in (it costs a connection to the DC).
                if (-not $ui.cmbDhcp.Text.Trim()) { Set-Status 'Finding DHCP servers ...'; Update-DhcpServerListQuietly }
                $s.Server = Get-DhcpServerName
                Set-Status "Connecting to DHCP on $($s.Server) ..."
                Update-DhcpScopes
            }
        }
        Set-ServiceState $Key 'On'
        Save-ToolSettings
        if ($Key -eq 'AD') { Set-Status "Active Directory: connected to $($script:DomainInfo.DNSRoot) via $($s.Server) as $($script:Cred.UserName)." }
    }
    catch {
        Set-ServiceState $Key 'Error' ($_.Exception.Message -replace '\s+', ' ')
        throw
    }
}

function Disconnect-Service([string]$Key, [switch]$KeepSessions) {
    $s = $script:Svc[$Key]
    $srv = $s.Server
    switch ($Key) {
        'AD' {
            $ui.treeAd.Items.Clear()
            $ui.gridAd.ItemsSource = $null
            $script:AdCurrent = $null; $script:AdFind = $null; $script:DomainInfo = $null
            $ui.txtAdPath.Text = 'Not connected.'; $ui.txtAdPath.ToolTip = $null; $ui.txtAdCount.Text = ''
        }
        'DNS' {
            $ui.gridZones.ItemsSource = $null; $ui.gridDns.ItemsSource = $null
            $script:DnsRecords = @(); $ui.txtDnsCount.Text = ''
        }
        'DHCP' {
            $ui.gridScopes.ItemsSource = $null; $ui.gridLeases.ItemsSource = $null; $ui.gridRes.ItemsSource = $null
            $script:Leases = @(); $ui.txtLeaseCount.Text = ''
        }
    }
    $s.Server = ''
    Set-ServiceState $Key 'Off'
    # Close the remote session unless another connected part (AD and DNS often share the DC) still uses it.
    if (-not $KeepSessions -and $srv) {
        if (-not @($script:Svc.Values | Where-Object { $_.State -eq 'On' -and $_.Server -eq $srv }).Count) { Remove-RemoteSession $srv }
    }
}

foreach ($k in @($script:Svc.Keys)) { Set-ServiceState $k 'Off' }

function Get-SelectedServiceKey {
    @($script:Svc.Values | Where-Object { $ui[$_.Tab] -eq $ui.tabs.SelectedItem } | ForEach-Object { $_.Key })[0]
}

$ui.btnCred.Add_Click({
    Invoke-Safe -What 'Credentials' -Action {
        if (Request-Credential) {
            Set-Status "Credentials set for $($script:Cred.UserName)."
            $k = Get-SelectedServiceKey
            if ($k) { Request-ServiceConnect $k }
        }
    }
})
$ui.tabs.Add_SelectionChanged({
    param($sender, $e)
    if ($e.OriginalSource -ne $ui.tabs) { return }
    $k = Get-SelectedServiceKey
    if ($k) { Request-ServiceConnect $k }
})
$ui.cmbDhcp.Add_DropDownOpened({
    if ($ui.cmbDhcp.Items.Count -eq 0 -and $script:Cred) { Invoke-Safe -What 'Find DHCP servers' -Action { Update-DhcpServerListQuietly } }
})
$ui.cmbDhcp.Add_SelectionChanged({
    param($sender, $e)
    if ($e.AddedItems.Count -and -not $script:Connecting) {
        $ui.cmbDhcp.Text = [string]$e.AddedItems[0]
        if ($script:Svc.DHCP.State -eq 'On') {
            # Switch the DHCP tab to the newly picked server.
            Invoke-Safe -What 'Load DHCP scopes' -Action {
                $old = $script:Svc.DHCP.Server
                Update-DhcpScopes
                $script:Svc.DHCP.Server = Get-DhcpServerName
                Set-ServiceState 'DHCP' 'On'
                if ($old -and $old -ne $script:Svc.DHCP.Server -and -not @($script:Svc.Values | Where-Object { $_.State -eq 'On' -and $_.Server -eq $old }).Count) { Remove-RemoteSession $old }
            }
        }
    }
})

# ---- AD: tree
$ui.treeAd.AddHandler([Windows.Controls.TreeViewItem]::ExpandedEvent, $script:TreeExpandedHandler)
$ui.treeAd.Add_SelectedItemChanged({
    param($sender, $e)
    $item = $e.NewValue
    if ($item -is [Windows.Controls.TreeViewItem]) { Invoke-Safe -What 'Open container' -Action { Show-AdList $item.Tag.DN $item.Tag.Name } }
})
$ui.treeAd.Add_PreviewMouseRightButtonDown({
    param($sender, $e)
    $it = Find-VisualParent $e.OriginalSource ([Windows.Controls.TreeViewItem])
    if ($it) { $it.IsSelected = $true; [void]$it.Focus(); $e.Handled = $true }
})
$ui.treeAd.AddHandler([Windows.UIElement]::MouseRightButtonUpEvent, [Windows.Input.MouseButtonEventHandler] {
    param($sender, $e)
    $it = Find-VisualParent $e.OriginalSource ([Windows.Controls.TreeViewItem])
    if (-not $it) { return }
    $e.Handled = $true
    Invoke-Safe -What 'Menu' -Action { Open-AdTreeMenu $it }
}, $true)
$ui.treeAd.Add_PreviewKeyDown({
    param($sender, $e)
    $it = $ui.treeAd.SelectedItem
    if ($it -isnot [Windows.Controls.TreeViewItem]) { return }
    $row = Get-AdTreeRow $it
    switch ($e.Key) {
        'Delete' { if ($row.Class -eq 'organizationalUnit') { $e.Handled = $true; Invoke-Safe -What 'Delete' -Action { Remove-AdRows @($row) } } }
        'F2'     { if ($row.Class -eq 'organizationalUnit') { $e.Handled = $true; Invoke-Safe -What 'Rename' -Action { Rename-AdRowDialog $row } } }
    }
})
# Drag objects from the list onto a container in the tree to move them.
$ui.treeAd.Add_DragOver({
    param($sender, $e)
    $it = Find-VisualParent $e.OriginalSource ([Windows.Controls.TreeViewItem])
    $e.Effects = if ($it -and $script:AdDragRows) { [Windows.DragDropEffects]::Move } else { [Windows.DragDropEffects]::None }
    $e.Handled = $true
})
$ui.treeAd.Add_Drop({
    param($sender, $e)
    $it = Find-VisualParent $e.OriginalSource ([Windows.Controls.TreeViewItem])
    if ($it -and $script:AdDragRows) { $script:AdDropTarget = $it.Tag }
    $e.Handled = $true
})

# ---- AD: list
$ui.gridAd.Add_MouseDoubleClick({
    param($sender, $e)
    if (-not (Find-VisualParent $e.OriginalSource ([Windows.Controls.DataGridRow]))) { return }
    Invoke-Safe -What 'Open' -Action { Open-AdRow $ui.gridAd.SelectedItem }
})
$ui.gridAd.Add_PreviewKeyDown({
    param($sender, $e)
    switch ($e.Key) {
        'Delete' { $e.Handled = $true; Invoke-Safe -What 'Delete' -Action { Remove-AdRows (Get-SelectedAdRows) } }
        'Return' { $e.Handled = $true; Invoke-Safe -What 'Open' -Action { Open-AdRow $ui.gridAd.SelectedItem } }
        'F2'     {
            $e.Handled = $true
            Invoke-Safe -What 'Rename' -Action {
                $sel = @(Get-SelectedAdRows)
                if ($sel.Count -eq 1 -and $sel[0].Class -in 'user', 'inetOrgPerson', 'group', 'contact', 'organizationalUnit') { Rename-AdRowDialog $sel[0] }
            }
        }
        'Back'   { $e.Handled = $true; Invoke-Safe -What 'Up' -Action { Move-AdUp } }
    }
})
$ui.gridAd.Add_PreviewMouseRightButtonDown({
    param($sender, $e)
    $row = Find-VisualParent $e.OriginalSource ([Windows.Controls.DataGridRow])
    if ($row) {
        if (-not $row.IsSelected) { $ui.gridAd.SelectedItems.Clear(); $row.IsSelected = $true }
    }
    elseif (-not (Find-VisualParent $e.OriginalSource ([Windows.Controls.Primitives.DataGridColumnHeader]))) { $ui.gridAd.UnselectAll() }
})
$ui.gridAd.AddHandler([Windows.UIElement]::MouseRightButtonUpEvent, [Windows.Input.MouseButtonEventHandler] {
    param($sender, $e)
    if (Find-VisualParent $e.OriginalSource ([Windows.Controls.Primitives.DataGridColumnHeader])) { return }
    $row = Find-VisualParent $e.OriginalSource ([Windows.Controls.DataGridRow])
    $rows = @()
    if ($row) { $rows = @(Get-SelectedAdRows) }
    $e.Handled = $true
    Invoke-Safe -What 'Menu' -Action { Open-AdContextMenu $ui.gridAd $rows }
}, $true)
$ui.gridAd.Add_PreviewMouseLeftButtonDown({
    param($sender, $e)
    $script:AdDragStart = $null
    if (Find-VisualParent $e.OriginalSource ([Windows.Controls.DataGridRow])) { $script:AdDragStart = $e.GetPosition($sender) }
})
$ui.gridAd.Add_PreviewMouseMove({
    param($sender, $e)
    if ($null -eq $script:AdDragStart -or $e.LeftButton -ne [Windows.Input.MouseButtonState]::Pressed) { return }
    $p = $e.GetPosition($sender)
    if ([math]::Abs($p.X - $script:AdDragStart.X) -lt 8 -and [math]::Abs($p.Y - $script:AdDragStart.Y) -lt 8) { return }
    $script:AdDragStart = $null
    $rows = @(Get-SelectedAdRows)
    if (-not $rows.Count) { return }
    $script:AdDragRows = $rows
    $script:AdDropTarget = $null
    try { [void][Windows.DragDrop]::DoDragDrop($ui.gridAd, 'ad-objects', [Windows.DragDropEffects]::Move) }
    finally { $script:AdDragRows = $null }
    $target = $script:AdDropTarget
    $script:AdDropTarget = $null
    if ($target) { Invoke-Safe -What 'Move' -Action { Move-AdRows $rows $target.DN $target.Name -Confirm } }
})

# ---- AD: toolbar
$ui.btnAdUp.Add_Click({ Invoke-Safe -What 'Up' -Action { Move-AdUp } })
$ui.btnAdRefresh.Add_Click({
    Invoke-Safe -What 'Refresh' -Action {
        if ($script:AdCurrent) { Reset-AdTreeItem (Find-AdTreeItem $script:AdCurrent.DN) }
        Update-AdView
    }
})
$ui.btnAdProps.Add_Click({
    Invoke-Safe -What 'Properties' -Action {
        $sel = @(Get-SelectedAdRows)
        if ($sel.Count -gt 1) { throw 'Select just one object.' }
        if ($sel.Count -eq 1) { Show-AdObjectProperties $sel[0].DN }
        elseif ($script:AdCurrent) { Show-AdObjectProperties $script:AdCurrent.DN }
    }
})
$ui.btnAdDelete.Add_Click({ Invoke-Safe -What 'Delete' -Action { Remove-AdRows (Get-SelectedAdRows) } })
$ui.btnAdNewUser.Add_Click({ Invoke-Safe -What 'New user' -Action { New-AdObjectFromDialog 'user' } })
$ui.btnAdNewGroup.Add_Click({ Invoke-Safe -What 'New group' -Action { New-AdObjectFromDialog 'group' } })
$ui.btnAdNewOU.Add_Click({ Invoke-Safe -What 'New OU' -Action { New-AdObjectFromDialog 'ou' } })
$ui.btnAdNewComputer.Add_Click({ Invoke-Safe -What 'New computer' -Action { New-AdObjectFromDialog 'computer' } })
$ui.btnAdFind.Add_Click({ Invoke-Safe -What 'Find' -Action { Find-AdObjects } })
$ui.txtAdFind.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return') { Invoke-Safe -What 'Find' -Action { Find-AdObjects } } })
$ui.btnAdClearFind.Add_Click({
    Invoke-Safe -What 'Back' -Action {
        $ui.txtAdFind.Text = ''
        if ($script:AdCurrent) { Show-AdList $script:AdCurrent.DN $script:AdCurrent.Name }
    }
})
$ui.btnAdLocked.Add_Click({ Invoke-Safe -What 'Locked-out users' -Action { Find-AdObjects -Locked } })
$ui.chkAdAdvanced.Add_Click({
    Invoke-Safe -What 'Advanced features' -Action {
        if (-not $script:DomainInfo) { return }
        $keep = if ($script:AdCurrent) { $script:AdCurrent.DN } else { $null }
        Reset-AdTreeAndSelect $keep
    }
})
$script:Window.Add_PreviewKeyDown({
    param($sender, $e)
    if ($ui.tabs.SelectedItem -ne $ui.tabAd) { return }
    $ctrl = ([Windows.Input.Keyboard]::Modifiers -band [Windows.Input.ModifierKeys]::Control) -ne 0
    if ($ctrl -and $e.Key -eq 'F') { $e.Handled = $true; [void]$ui.txtAdFind.Focus(); $ui.txtAdFind.SelectAll() }
    elseif ($e.Key -eq 'F5') {
        $e.Handled = $true
        Invoke-Safe -What 'Refresh' -Action {
            if ($script:AdCurrent) { Reset-AdTreeItem (Find-AdTreeItem $script:AdCurrent.DN) }
            Update-AdView
        }
    }
})

# ---- DNS
$ui.btnDnsZones.Add_Click({ Invoke-Safe -What 'Load DNS zones' -Action { Update-DnsZones } })
$ui.gridZones.Add_SelectionChanged({ Invoke-Safe -What 'Load DNS records' -Action { Update-DnsRecords } })
$ui.btnDnsRefresh.Add_Click({ Invoke-Safe -What 'Load DNS records' -Action { Update-DnsRecords } })
$ui.txtDnsFilter.Add_TextChanged({ Update-DnsView })
$ui.cmbDnsType.Add_SelectionChanged({ if ($script:Window.IsLoaded) { Update-DnsView } })
$ui.btnDnsAdd.Add_Click({ Invoke-Safe -What 'Add DNS record' -Action { Add-DnsRecordFromDialog } })
$ui.btnDnsEdit.Add_Click({ Invoke-Safe -What 'Edit DNS record' -Action { Edit-DnsRecordFromDialog } })
$ui.gridDns.Add_MouseDoubleClick({ Invoke-Safe -What 'Edit DNS record' -Action { if ($ui.gridDns.SelectedItem) { Edit-DnsRecordFromDialog } } })
$ui.btnDnsDelete.Add_Click({ Invoke-Safe -What 'Delete DNS records' -Action { Remove-DnsRecordsSelected } })

# ---- DHCP
$ui.btnDhcpScopes.Add_Click({ Invoke-Safe -What 'Load DHCP scopes' -Action { Update-DhcpScopes } })
$ui.gridScopes.Add_SelectionChanged({ Invoke-Safe -What 'Load scope' -Action { Update-DhcpScopeDetail } })
$ui.txtLeaseFilter.Add_TextChanged({ Update-LeaseView })
$ui.btnLeaseReserve.Add_Click({ Invoke-Safe -What 'Make reservation' -Action { Convert-LeasesToReservations @($ui.gridLeases.SelectedItems); Update-DhcpScopeDetail } })
$ui.btnLeaseDelete.Add_Click({ Invoke-Safe -What 'Delete lease' -Action { if ((Remove-Leases @($ui.gridLeases.SelectedItems)) -ne $false) { Update-DhcpScopeDetail } } })
$ui.btnResAdd.Add_Click({ Invoke-Safe -What 'Add reservation' -Action { Add-DhcpReservationFromDialog } })
$ui.btnResDelete.Add_Click({
    Invoke-Safe -What 'Delete reservation' -Action {
        $sel = @($ui.gridRes.SelectedItems)
        if (-not $sel.Count) { throw 'Select one or more reservations first.' }
        if (-not (Confirm-Action "Delete $($sel.Count) reservation(s)?`n`n$(($sel | ForEach-Object { "$($_.IPAddress)  $($_.Name)  $($_.ClientId)" }) -join "`n")")) { return }
        foreach ($x in $sel) { Invoke-DhcpChange 'RemoveReservation' @{ IPAddress = $x.IPAddress; ScopeId = $x.ScopeId } "delete reservation $($x.IPAddress) ($($x.Name), $($x.ClientId))" }
        Update-DhcpScopeDetail
    }
})
$ui.btnDhcpFind.Add_Click({
    Invoke-Safe -What 'Find lease' -Action {
        $t = $ui.txtDhcpFind.Text.Trim()
        if (-not $t) { throw 'Type an IP address, MAC address or part of a host name.' }
        $srv = Get-DhcpServerName
        Show-ListWindow -Title "Leases matching '$t' on $srv" -Loader { Invoke-Remote $srv $script:sbDhcpLeases @($null, $t) } -Actions @(
            @{ Label = 'Make reservation'; NeedsSelection = $true; Handler = { param($sel) Convert-LeasesToReservations $sel } },
            @{ Label = 'Delete lease'; NeedsSelection = $true; Handler = { param($sel) Remove-Leases $sel } })
    }
})
$ui.txtDhcpFind.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return') { $ui.btnDhcpFind.RaiseEvent((New-Object Windows.RoutedEventArgs([Windows.Controls.Primitives.ButtonBase]::ClickEvent))) } })
$ui.btnScopeOptions.Add_Click({
    Invoke-Safe -What 'Scope options' -Action {
        $sc = Get-SelectedScope
        $srv = Get-DhcpServerName
        Show-ListWindow -Title "Options for scope $($sc.ScopeId) ($($sc.Name))" -Width 800 -Loader { Invoke-Remote $srv $script:sbDhcpOptions @($sc.ScopeId) } `
            -Note 'Server-level options apply to every scope unless the scope sets the same option. Change options in the DHCP console (Consoles tab).'
    }
})
$ui.btnScopeToggle.Add_Click({
    Invoke-Safe -What 'Activate / deactivate scope' -Action {
        $sc = Get-SelectedScope
        $new = if ($sc.State -eq 'Active') { 'InActive' } else { 'Active' }
        $verb = if ($new -eq 'Active') { 'Activate' } else { 'DEACTIVATE (clients will stop getting addresses from it)' }
        if (-not (Confirm-Action "$verb scope $($sc.ScopeId) ($($sc.Name))?")) { return }
        Invoke-DhcpChange 'SetScopeState' @{ ScopeId = $sc.ScopeId; State = $new } "set scope $($sc.ScopeId) to $new"
        Update-DhcpScopes
    }
})
$ui.btnScopeReplicate.Add_Click({
    Invoke-Safe -What 'Replicate scope' -Action {
        $sc = Get-SelectedScope
        if (-not $sc.Failover) { throw "Scope $($sc.ScopeId) is not in a failover relationship." }
        if (-not (Confirm-Action "Replicate scope $($sc.ScopeId) to its failover partner? The partner's copy of this scope is overwritten.")) { return }
        Invoke-DhcpChange 'Replicate' @{ ScopeId = $sc.ScopeId } "replicate scope $($sc.ScopeId) to failover partner"
        Set-Status "Scope $($sc.ScopeId) replicated."
    }
})

# ---- RSAT
$ui.btnInstallRsat.Add_Click({
    Invoke-Safe -What 'Install RSAT' -Action {
        $cmd = @'
$ProgressPreference = 'SilentlyContinue'
$caps = Get-WindowsCapability -Online | Where-Object { $_.Name -match '^Rsat\.(ActiveDirectory|Dns|DHCP|GroupPolicy)' -and $_.State -ne 'Installed' }
if (-not $caps) { Write-Host 'All the RSAT tools are already installed.' -ForegroundColor Green }
foreach ($c in $caps) {
    Write-Host "Installing $($c.Name) ..." -ForegroundColor Cyan
    try { Add-WindowsCapability -Online -Name $c.Name -ErrorAction Stop | Out-Null; Write-Host '  done' -ForegroundColor Green }
    catch { Write-Host "  failed: $($_.Exception.Message)" -ForegroundColor Red }
}
Read-Host 'Finished. Press Enter to close'
'@
        $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $enc"
        Set-Status 'RSAT install started in a separate window. Restart this tool when it finishes.'
    }
})

# ---- window lifetime
$script:Window.Add_ContentRendered({
    Write-Log "Started. Settings: $script:SettingsFile  Log: $script:LogFile"
    # Lazy loading: only the tab that is open connects now; the others connect when you first open them.
    $k = Get-SelectedServiceKey
    if ($k) { Request-ServiceConnect $k }
})
$script:Window.Add_Closing({
    Save-ToolSettings
    Clear-RemoteSessions
})
$script:Window.Dispatcher.Add_UnhandledException({
    param($sender, $e)
    $e.Handled = $true
    Write-Log "ERROR (unhandled): $($e.Exception.Message)"
    [void][Windows.MessageBox]::Show($e.Exception.Message, 'Error', 'OK', 'Error')
})
#endregion

if ($SmokeTest) {
    $missing = @($ui.Keys | Where-Object { $null -eq $ui[$_] })
    if ($missing.Count) { Write-Output "SMOKE FAIL: missing controls $($missing -join ', ')"; exit 1 }
    Write-Output "SMOKE OK: $($ui.Count) controls, $($ui.pnlConsoles.Children.Count) console buttons, domain '$($ui.txtDomain.Text)'"
    exit 0
}

[void]$script:Window.ShowDialog()
