<#
.SYNOPSIS
    AD / DNS / DHCP / Group Policy admin tool for Entra-joined (Intune) workstations.

.DESCRIPTION
    The Microsoft RSAT consoles (ADUC, DNS, DHCP...) use the identity you signed in to Windows with.
    On an Entra-joined PC that signs in with Windows Hello, that identity often cannot authenticate to
    on-prem AD, so the consoles fail.

    This tool never uses the signed-in identity. You give it an on-prem admin account once per run and:
      * the AD, DNS, DHCP and Group Policy tabs run every command on the servers over PowerShell remoting (WinRM)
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

# The AD / DNS / DHCP / Group Policy tabs. Each part connects the first time its tab is opened (lazy loading),
# and its tab header shows a status dot.
$script:Svc = [ordered]@{
    AD   = @{ Key = 'AD'; Label = 'AD'; Header = 'Active Directory Users and Computers'; Tab = 'tabAd'; State = 'Off'; Server = '' }
    DNS  = @{ Key = 'DNS'; Label = 'DNS'; Header = 'DNS'; Tab = 'tabDns'; State = 'Off'; Server = '' }
    DHCP = @{ Key = 'DHCP'; Label = 'DHCP'; Header = 'DHCP'; Tab = 'tabDhcp'; State = 'Off'; Server = '' }
    GP   = @{ Key = 'GP'; Label = 'Group Policy'; Header = 'Group Policy'; Tab = 'tabGp'; State = 'Off'; Server = '' }
}
$script:PendingConnect = $null

$script:AdContainerClasses = @('domainDNS', 'organizationalUnit', 'container', 'builtinDomain', 'lostAndFound',
    'msDS-QuotaContainer', 'msTPM-InformationObjectsContainer', 'msDS-PasswordSettingsContainer', 'msImaging-PSPs')
$script:AdListMax = 5000       # most objects listed for one container (ADUC's default is 2000)
$script:AdCurrent = $null      # @{ DN; Name } of the container shown on the right
$script:AdFind = $null         # @{ Locked } while search results are shown
$script:AdDragStart = $null
$script:AdDragRows = $null
$script:AdDropTarget = $null
#endregion

#region runas /netonly launcher ---------------------------------------------------------------------
# Compiled the first time a console is opened, not at start-up (compiling takes about half a second).
function Initialize-NetOnlyLauncher {
    if ('NetOnlyLauncher' -as [type]) { return }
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
    # -NoFolder skips canonicalName (a computed attribute that costs the DC extra work) when it is not shown.
    function global:Get-AdRowObjects([hashtable]$P, [switch]$NoFolder) {
        $props = @($global:AdRowProps | Where-Object { -not $NoFolder -or $_ -ne 'canonicalName' })
        try { Get-ADObject @P -Properties $props }
        catch {
            if ($_.Exception.Message -match 'msDS-User-Account-Control-Computed') {
                Get-ADObject @P -Properties ($props | Where-Object { $_ -ne 'msDS-User-Account-Control-Computed' })
            }
            else { throw }
        }
    }

    # Escapes a value for use inside an LDAP filter (RFC 4515). Find keeps * as a wildcard by passing -KeepWildcard.
    function global:ConvertTo-LdapValue([string]$Value, [switch]$KeepWildcard) {
        $v = $Value -replace '\\', '\5c' -replace '\(', '\28' -replace '\)', '\29' -replace "`0", '\00'
        if (-not $KeepWildcard) { $v = $v -replace '\*', '\2a' }
        $v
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
    param($DN, $ContainersOnly, $Advanced, $Max)
    Import-Module ActiveDirectory
    $f = if ($ContainersOnly) {
        '(|' + (($global:AdContainerClasses | Where-Object { $_ -ne 'domainDNS' } | ForEach-Object { "(objectClass=$_)" }) -join '') + ')'
    }
    else { '(objectClass=*)' }
    if (-not $Advanced) { $f = "(&$f(!(showInAdvancedViewOnly=TRUE)))" }
    # $Max + 1 rows at most, so the caller can tell the container holds more than it shows.
    $size = if ($Max) { [int]$Max + 1 } else { $null }
    Get-AdRowObjects @{ SearchBase = $DN; SearchScope = 'OneLevel'; LDAPFilter = $f; ResultPageSize = 1000; ResultSetSize = $size } -NoFolder |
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
        $esc = ConvertTo-LdapValue $Text -KeepWildcard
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
        $e = ConvertTo-LdapValue $n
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
        # Looked up 200 at a time: a big group takes a few queries instead of hundreds.
        for ($i = 0; $i -lt $dns.Count; $i += 200) {
            $chunk = @($dns[$i..([math]::Min($i + 199, $dns.Count - 1))])
            $f = '(|' + (($chunk | ForEach-Object { '(distinguishedName=' + (ConvertTo-LdapValue $_) + ')' }) -join '') + ')'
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
    $e = ConvertTo-LdapValue $Address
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
        # A FileTime worked out on the admin's PC, so the DC's time zone cannot move the date.
        if ($F.AccountExpires) { Set-ADObject -Identity $DN -Replace @{ accountExpires = [int64]$F.AccountExpires } }
        else { Clear-ADAccountExpiration -Identity $DN }
    }
    if ($F.ContainsKey('Protected')) { Set-ADObject -Identity $DN -ProtectedFromAccidentalDeletion ([bool]$F.Protected) }
    if ($F.GroupScope) {
        # AD only converts Global <-> Domain local through Universal.
        $cur = [string](Get-ADGroup -Identity $DN).GroupScope
        if (($cur -eq 'Global' -and $F.GroupScope -eq 'DomainLocal') -or ($cur -eq 'DomainLocal' -and $F.GroupScope -eq 'Global')) {
            Set-ADGroup -Identity $DN -GroupScope Universal
        }
        Set-ADGroup -Identity $DN -GroupScope $F.GroupScope
    }
    if ($F.GroupCategory) { Set-ADGroup -Identity $DN -GroupCategory $F.GroupCategory }
    # Membership changes that are already in place (for example after a save that failed half-way) are fine.
    $member = {
        param($Group, $Op, $Who)
        try { if ($Op -eq 'Add') { Set-ADObject -Identity $Group -Add @{ member = $Who } } else { Set-ADObject -Identity $Group -Remove @{ member = $Who } } }
        catch { if ($_.Exception.Message -notmatch 'already a member|already exists|not a member|does not exist|no such attribute|ENTRY_EXISTS|NO_SUCH_ATTRIBUTE') { throw } }
    }
    foreach ($g in @($AddMemberOf)) { if ($g) { & $member $g 'Add' $DN } }
    foreach ($g in @($RemoveMemberOf)) { if ($g) { & $member $g 'Remove' $DN } }
    foreach ($m in @($AddMembers)) { if ($m) { & $member $DN 'Add' $m } }
    foreach ($m in @($RemoveMembers)) { if ($m) { & $member $DN 'Remove' $m } }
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

# Deletes many objects in one round trip. Objects that still contain others are reported, not deleted,
# unless $Tree is set.
$script:sbAdDelete = {
    param($DNs, $Tree)
    Import-Module ActiveDirectory
    foreach ($dn in @($DNs)) {
        try {
            # Never recursive on the first try: a computer can hold BitLocker recovery keys and a user can hold
            # phone (ActiveSync) objects, and like ADUC that needs its own "delete subtree" question.
            if ($Tree) { Remove-ADObject -Identity $dn -Recursive -Confirm:$false }
            else { Remove-ADObject -Identity $dn -Confirm:$false }
            [pscustomobject]@{ DN = [string]$dn; Result = 'Deleted'; Error = '' }
        }
        catch {
            $m = $_.Exception.Message
            [pscustomobject]@{ DN = [string]$dn; Result = $(if ($m -match 'leaf|child objects') { 'HasChildren' } else { 'Failed' }); Error = $m }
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
                    # Only a whole path part that is the old username, e.g. \\srv\home\jdoe -> \\srv\home\jsmith.
                    if ($t.$a) {
                        $rep[$a] = [regex]::Replace([string]$t.$a, '(?<=^|\\)' + [regex]::Escape($t.SamAccountName) + '(?=\\|$)',
                            [Text.RegularExpressions.MatchEvaluator] { param($m) $P.Sam }, 'IgnoreCase')
                    }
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
        # Expire whichever LAPS actually manages this computer (the one whose expiry attribute is set).
        $has = @{}
        foreach ($a in 'msLAPS-PasswordExpirationTime', 'ms-Mcs-AdmPwdExpirationTime') {
            try { $has[$a] = [bool](Get-ADObject -Identity $DN -Properties $a).$a } catch { $has[$a] = $false }
        }
        $done = @()
        if ($has['msLAPS-PasswordExpirationTime']) {
            if (-not $hasWinLaps) { throw 'This computer uses Windows LAPS, but the LAPS PowerShell module is not on the server.' }
            Set-LapsADPasswordExpirationTime -Identity $DN -WhenEffective (Get-Date) | Out-Null
            $done += 'Windows LAPS'
        }
        if ($has['ms-Mcs-AdmPwdExpirationTime']) {
            Set-ADObject -Identity $DN -Replace @{ 'ms-Mcs-AdmPwdExpirationTime' = 0 }
            $done += 'Legacy LAPS'
        }
        if (-not $done) { throw 'No LAPS password is managed for this computer, so there is nothing to expire.' }
        return "$($done -join ' and ') password set to expire now."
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
            Where-Object { (ConvertTo-RRDataString $_) -ceq $P.Data })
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

# Deletes several records in one round trip; one result per record.
$script:sbDnsRemove = {
    param($Zone, $Records)
    foreach ($p in @($Records)) {
        try {
            $recs = @(Get-DnsServerResourceRecord -ZoneName $Zone -Name $p.Name -RRType $p.Type |
                Where-Object { (ConvertTo-RRDataString $_) -ceq $p.Data })
            if ($recs.Count -eq 0) { throw 'It was not found (it may already have changed). Reload and try again.' }
            $recs | Remove-DnsServerResourceRecord -ZoneName $Zone -Force
            [pscustomobject]@{ Name = $p.Name; Type = $p.Type; Data = $p.Data; Ok = $true; Error = '' }
        }
        catch { [pscustomobject]@{ Name = $p.Name; Type = $p.Type; Data = $p.Data; Ok = $false; Error = $_.Exception.Message } }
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
        # Something that looks like an IP address is matched as an IP only, not as part of a MAC address.
        $isIp = $t -match '^\d{1,3}(\.\d{1,3}){0,3}$'
        $mac = if ($isIp) { '' } else { ($t -replace '[:\.\-\s]', '').ToLower() }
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
        'SetScopeState' { Set-DhcpServerv4Scope -ScopeId $P.ScopeId -State $P.State }
        'Replicate'     { Invoke-DhcpServerv4FailoverReplication -ScopeId $P.ScopeId -Force | Out-Null; 'Replicated to the failover partner.' }
        default         { throw "Unknown action $Action" }
    }
}

# Reservation and lease changes for many addresses in one round trip; one result per address.
# Each failover scope that changed is replicated once at the end. Replication goes from this server to its
# partner, a second network hop that the remoting credentials often cannot make; when it fails the result
# names the partner, so the tool can make the same change there directly.
$script:sbDhcpBatch = {
    param($Action, $Items, $NoReplicate)
    $scopes = @{}
    foreach ($i in @($Items)) {
        try {
            switch ($Action) {
                'AddReservation' {
                    $a = @{ ScopeId = $i.ScopeId; IPAddress = $i.IPAddress; ClientId = $i.ClientId }
                    if ($i.Name) { $a.Name = $i.Name }
                    if ($i.Description) { $a.Description = $i.Description }
                    Add-DhcpServerv4Reservation @a
                }
                'LeaseToReservation' {
                    $l = Get-DhcpServerv4Lease -IPAddress $i.IPAddress
                    $a = @{ ScopeId = $l.ScopeId; IPAddress = $l.IPAddress; ClientId = $l.ClientId }
                    if ($l.HostName) { $a.Name = $l.HostName }
                    if ($l.Description) { $a.Description = $l.Description }
                    Add-DhcpServerv4Reservation @a
                }
                'RemoveLease'        { Remove-DhcpServerv4Lease -IPAddress $i.IPAddress }
                'RemoveReservation'  { Remove-DhcpServerv4Reservation -IPAddress $i.IPAddress }
                default              { throw "Unknown action $Action" }
            }
            if ($Action -ne 'RemoveLease' -and $i.ScopeId) { $scopes["$($i.ScopeId)"] = $true }
            [pscustomobject]@{ IP = [string]$i.IPAddress; Ok = $true; Text = ''; Partner = ''; ScopeId = [string]$i.ScopeId }
        }
        catch { [pscustomobject]@{ IP = [string]$i.IPAddress; Ok = $false; Text = $_.Exception.Message; Partner = ''; ScopeId = [string]$i.ScopeId } }
    }
    if ($NoReplicate) { return }
    foreach ($sc in @($scopes.Keys)) {
        $fo = $null
        try { $fo = Get-DhcpServerv4Failover -ScopeId $sc -ErrorAction Stop } catch { }
        if (-not $fo) { continue }
        try {
            Invoke-DhcpServerv4FailoverReplication -ScopeId $sc -Force | Out-Null
            [pscustomobject]@{ IP = ''; Ok = $true; Text = "Scope $sc replicated to the failover partner $($fo.PartnerServer)."; Partner = ''; ScopeId = $sc }
        }
        catch {
            [pscustomobject]@{ IP = ''; Ok = $false; Text = $_.Exception.Message; Partner = [string]$fo.PartnerServer; ScopeId = $sc }
        }
    }
}

# ---- Group Policy (on the domain controller)
# Every GPO and every link in one round trip, read straight from AD: fast, and no SYSVOL access needed.
# Rows have a Kind: Domain (one), Ou, Wmi, Gpo, Link. Link order 1 wins; in gPLink it is the last entry.
$script:sbGpoList = {
    Import-Module ActiveDirectory
    $dom = Get-ADDomain
    $dn = $dom.DistinguishedName
    $dopt = [int](Get-ADObject -Identity $dn -Properties gPOptions).gPOptions
    [pscustomobject]@{ Kind = 'Domain'; DN = $dn; DNSRoot = $dom.DNSRoot; Forest = $dom.Forest; Blocked = [bool]($dopt -band 1) }
    Get-ADObject -SearchBase $dn -LDAPFilter '(objectClass=organizationalUnit)' -Properties gPOptions | ForEach-Object {
        [pscustomobject]@{ Kind = 'Ou'; DN = [string]$_.DistinguishedName; Name = [string]$_.Name; Blocked = [bool]([int]$_.gPOptions -band 1) }
    }
    $wmi = @{}
    try {
        Get-ADObject -SearchBase "CN=SOM,CN=WMIPolicy,CN=System,$dn" -LDAPFilter '(objectClass=msWMI-Som)' -Properties 'msWMI-ID', 'msWMI-Name', 'msWMI-Parm1', 'msWMI-Parm2' |
            ForEach-Object {
                $wid = ([string]$_.'msWMI-ID').Trim('{}').ToUpper()
                $wmi["{$wid}"] = [string]$_.'msWMI-Name'
                # msWMI-Parm2 holds the queries as "count;...;WQL;namespace;query;" (repeated).
                $q = @([regex]::Matches([string]$_.'msWMI-Parm2', '(?i);WQL;([^;]*);([^;]*);') | ForEach-Object { "$($_.Groups[1].Value): $($_.Groups[2].Value)" }) -join '  |  '
                [pscustomobject]@{ Kind = 'Wmi'; Id = $wid; Name = [string]$_.'msWMI-Name'; Description = [string]$_.'msWMI-Parm1'; Query = $q }
            }
    }
    catch { }
    $status = @('Enabled', 'User settings disabled', 'Computer settings disabled', 'All settings disabled')
    Get-ADObject -SearchBase "CN=Policies,CN=System,$dn" -SearchScope OneLevel -LDAPFilter '(objectClass=groupPolicyContainer)' `
        -Properties displayName, flags, versionNumber, gPCWQLFilter, whenCreated, whenChanged | ForEach-Object {
            $v = [int]$_.versionNumber
            $f = [int]$_.flags -band 3
            $wf = ''; $wfId = ''
            if ("$($_.gPCWQLFilter)" -match '\{([0-9A-Fa-f\-]+)\}') {
                $wfId = $Matches[1].ToUpper()
                $wf = $wmi["{$wfId}"]; if (-not $wf) { $wf = '(missing filter)' }
            }
            [pscustomobject]@{
                Kind            = 'Gpo'
                Id              = ([string]$_.Name).Trim('{}').ToUpper()
                Name            = [string]$_.displayName
                Status          = $status[$f]
                StatusCode      = $f
                UserVersion     = $v -shr 16
                ComputerVersion = $v -band 0xFFFF
                WmiFilter       = $wf
                WmiId           = $wfId
                Created        = if ($_.whenCreated) { $_.whenCreated.ToString('yyyy-MM-dd HH:mm') } else { '' }
                Modified        = if ($_.whenChanged) { $_.whenChanged.ToString('yyyy-MM-dd HH:mm') } else { '' }
            }
        }
    $soms = @(Get-ADObject -SearchBase $dn -LDAPFilter '(&(gPLink=*)(|(objectClass=organizationalUnit)(objectClass=domainDNS)))' -Properties gPLink, canonicalName)
    try {
        $cfg = (Get-ADRootDSE).configurationNamingContext
        $soms += @(Get-ADObject -SearchBase "CN=Sites,$cfg" -LDAPFilter '(&(objectClass=site)(gPLink=*))' -Properties gPLink)
    }
    catch { }
    foreach ($o in $soms) {
        $loc = if ($o.ObjectClass -eq 'site') { "Site: $($o.Name)" } elseif ($o.canonicalName) { ([string]$o.canonicalName).TrimEnd('/') } else { [string]$o.DistinguishedName }
        $m = [regex]::Matches([string]$o.gPLink, '(?i)\[LDAP://cn=\{([0-9a-f\-]+)\},[^;\]]*;(\d+)\]')
        for ($i = 0; $i -lt $m.Count; $i++) {
            $fl = [int]$m[$i].Groups[2].Value
            [pscustomobject]@{
                Kind     = 'Link'
                GpoId    = $m[$i].Groups[1].Value.ToUpper()
                Target   = [string]$o.DistinguishedName
                Location = $loc
                Enabled  = if ($fl -band 1) { 'No' } else { 'Yes' }
                Enforced = if ($fl -band 2) { 'Yes' } else { 'No' }
                Order    = $m.Count - $i
            }
        }
    }
}

# Owner, comment, SYSVOL versions and permissions of one GPO. Kind: Info (one), Perm.
$script:sbGpoDetail = {
    param($Id)
    Import-Module GroupPolicy
    $g = Get-GPO -Guid $Id -Server $env:COMPUTERNAME
    $sv = { param($part) try { [string]$part.SysvolVersion } catch { '?' } }
    [pscustomobject]@{
        Kind = 'Info'; Owner = [string]$g.Owner; Comment = [string]$g.Description
        UserSysvol = (& $sv $g.User); ComputerSysvol = (& $sv $g.Computer)
    }
    Get-GPPermission -Guid $Id -All -Server $env:COMPUTERNAME | ForEach-Object {
        $t = $_.Trustee
        $n = if ($t.Name) { [string]$t.Name } else { [string]$t.Sid }
        [pscustomobject]@{
            Kind       = 'Perm'
            Name       = if ($t.Domain -and $t.Name) { "$($t.Domain)\$($t.Name)" } else { $n }
            Account    = $n
            Type       = "$($t.SidType)"
            Permission = "$($_.Permission)"
            Denied     = [bool]$_.Denied
            Inherited  = if ($_.Inherited) { 'Yes' } else { 'No' }
            Sid        = "$($t.Sid)"
        }
    }
}

$script:sbGpoChange = {
    param($Action, $P)
    Import-Module GroupPolicy
    $ConfirmPreference = 'None'
    $srv = $env:COMPUTERNAME
    switch ($Action) {
        'New' {
            $a = @{ Name = $P.Name; Server = $srv }
            if ($P.Comment) { $a.Comment = $P.Comment }
            $g = New-GPO @a
            if ($P.LinkTo) { New-GPLink -Guid $g.Id -Target $P.LinkTo -LinkEnabled Yes -Server $srv | Out-Null }
            "$($g.Id)"
        }
        'Rename'  { Rename-GPO -Guid $P.Id -TargetName $P.Name -Server $srv | Out-Null }
        'Copy'    { $g = Copy-GPO -SourceGuid $P.Id -TargetName $P.Name -CopyAcl -SourceDomainController $srv -TargetDomainController $srv; "$($g.Id)" }
        'Delete'  { Remove-GPO -Guid $P.Id -Server $srv }
        'Status'  { (Get-GPO -Guid $P.Id -Server $srv).GpoStatus = $P.Status }
        'Comment' { (Get-GPO -Guid $P.Id -Server $srv).Description = $P.Text }
        'Link'    { New-GPLink -Guid $P.Id -Target $P.Target -LinkEnabled Yes -Server $srv | Out-Null }
        'Unlink'  { Remove-GPLink -Guid $P.Id -Target $P.Target -Server $srv | Out-Null }
        'SetLink' {
            $a = @{ Guid = $P.Id; Target = $P.Target; Server = $srv }
            if ($P.Enabled) { $a.LinkEnabled = $P.Enabled }
            if ($P.Enforced) { $a.Enforced = $P.Enforced }
            if ($P.Order) { $a.Order = [int]$P.Order }
            Set-GPLink @a | Out-Null
        }
        'Permission' {
            $a = @{ Guid = $P.Id; TargetName = $P.TargetName; TargetType = $P.TargetType; PermissionLevel = $P.Level; Server = $srv }
            if ($P.Replace) { $a.Replace = $true }
            Set-GPPermission @a | Out-Null
        }
        'Block'   { Set-GPInheritance -Target $P.Target -IsBlocked $P.Blocked -Server $srv | Out-Null }
        default   { throw "Unknown action $Action" }
    }
}

# What applies to one OU (or the domain): its own links, and everything inherited in order of precedence.
$script:sbGpoInheritance = {
    param($Target)
    Import-Module GroupPolicy
    $i = Get-GPInheritance -Target $Target -Server $env:COMPUTERNAME
    [pscustomobject]@{ Kind = 'Info'; Blocked = [bool]$i.GpoInheritanceBlocked }
    foreach ($l in @($i.GpoLinks)) {
        [pscustomobject]@{
            Kind = 'Linked'; Order = [int]$l.Order; Name = [string]$l.DisplayName; Id = "$($l.GpoId)".ToUpper(); Target = [string]$l.Target
            Enforced = if ($l.Enforced) { 'Yes' } else { 'No' }; Enabled = if ($l.Enabled) { 'Yes' } else { 'No' }
        }
    }
    foreach ($l in @($i.InheritedGpoLinks)) {
        [pscustomobject]@{
            Kind = 'Inherited'; Precedence = [int]$l.Order; Name = [string]$l.DisplayName; Id = "$($l.GpoId)".ToUpper(); Target = [string]$l.Target
            Enforced = if ($l.Enforced) { 'Yes' } else { 'No' }
        }
    }
}

# The enabled computers in an OU and below, for "Group Policy Update..." on an OU.
$script:sbGpOuComputers = {
    param($DN)
    Import-Module ActiveDirectory
    Get-ADComputer -SearchBase $DN -LDAPFilter '(!(userAccountControl:1.2.840.113556.1.4.803:=2))' -Properties dNSHostName | ForEach-Object {
        [pscustomobject]@{ Name = $(if ($_.dNSHostName) { [string]$_.dNSHostName } else { [string]$_.Name }); Class = 'computer' }
    }
}

$script:sbGpoReport = {
    param($Id)
    Import-Module GroupPolicy
    Get-GPOReport -Guid $Id -ReportType Html -Server $env:COMPUTERNAME
}

# Backs a GPO up into a temporary folder on the DC and sends it back as one zip (base64).
$script:sbGpoBackup = {
    param($Id)
    Import-Module GroupPolicy
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('ADAdminTool-' + [guid]::NewGuid().ToString('N'))
    $zip = "$dir.zip"
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        Backup-GPO -Guid $Id -Path $dir -Server $env:COMPUTERNAME -Comment 'Backed up with ADAdminTool' | Out-Null
        [IO.Compression.ZipFile]::CreateFromDirectory($dir, $zip)
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($zip))
    }
    finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
    }
}

# Imports the settings of one backup from a zip into a GPO (created if there is none with that name).
$script:sbGpoImport = {
    param($ZipBase64, $BackupId, $TargetName)
    Import-Module GroupPolicy
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $ConfirmPreference = 'None'
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('ADAdminTool-' + [guid]::NewGuid().ToString('N'))
    $zip = "$dir.zip"
    try {
        [IO.File]::WriteAllBytes($zip, [Convert]::FromBase64String($ZipBase64))
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $dir)
        $bk = Get-ChildItem -LiteralPath $dir -Recurse -Directory | Where-Object { $_.Name -eq "{$BackupId}" } | Select-Object -First 1
        if (-not $bk) { throw "Backup {$BackupId} was not found in the file." }
        $g = Import-GPO -BackupId $BackupId -Path $bk.Parent.FullName -TargetName $TargetName -CreateIfNeeded -Server $env:COMPUTERNAME
        "$($g.Id)"
    }
    finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
    }
}

# ---- Group Policy refresh (on a computer)
# Computer policy is refreshed directly. User policy has to run in each signed-in user's own session, so (like
# Invoke-GPUpdate) a one-off scheduled task runs gpupdate for the local Users group, then is removed.
$script:sbGpUpdate = {
    param($User)
    $gp = Join-Path $env:SystemRoot 'System32\gpupdate.exe'
    $out = (& $gp /target:computer /force 2>&1 | Out-String).Trim()
    if ($User) {
        $name = 'ADAdminTool gpupdate ' + [guid]::NewGuid().ToString('N')
        try {
            $act = New-ScheduledTaskAction -Execute $gp -Argument '/target:user /force'
            $who = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545'
            Register-ScheduledTask -TaskName $name -Action $act -Principal $who | Out-Null
            Start-ScheduledTask -TaskName $name
            $until = (Get-Date).AddSeconds(90)
            do { Start-Sleep -Seconds 2 } while ((Get-ScheduledTask -TaskName $name).State -eq 'Running' -and (Get-Date) -lt $until)
            $out += "`n`nUser policy was refreshed for the users signed in (if any)."
        }
        catch { $out += "`n`nCould not refresh user policy: $($_.Exception.Message)" }
        finally { try { Unregister-ScheduledTask -TaskName $name -Confirm:$false } catch { } }
    }
    $out
}
#endregion

#region XAML ----------------------------------------------------------------------------------------
#region Look and feel (Windows 11 Fluent style) --------------------------------------------------
# Shared by the main window (copied into its XAML) and every dialog and menu built in code (Get-Theme).
# Colours, sizes and templates follow the WinUI/Fluent light theme.
$script:ThemeBody = @'
    <FontFamily x:Key="IconFont">Segoe Fluent Icons, Segoe MDL2 Assets</FontFamily>
    <CornerRadius x:Key="ControlRadius">4</CornerRadius>
    <CornerRadius x:Key="OverlayRadius">8</CornerRadius>
    <SolidColorBrush x:Key="TextPrimary" Color="#E4000000"/>
    <SolidColorBrush x:Key="TextSecondary" Color="#9E000000"/>
    <SolidColorBrush x:Key="TextDisabled" Color="#5C000000"/>
    <SolidColorBrush x:Key="WindowBase" Color="#F3F3F3"/>
    <SolidColorBrush x:Key="LayerFill" Color="#80FFFFFF"/>
    <SolidColorBrush x:Key="FlyoutFill" Color="#F9F9F9"/>
    <SolidColorBrush x:Key="ControlFill" Color="#B3FFFFFF"/>
    <SolidColorBrush x:Key="ControlFillHover" Color="#80F9F9F9"/>
    <SolidColorBrush x:Key="ControlFillPress" Color="#4DF9F9F9"/>
    <SolidColorBrush x:Key="SubtleHover" Color="#09000000"/>
    <SolidColorBrush x:Key="SubtlePress" Color="#06000000"/>
    <SolidColorBrush x:Key="Stroke" Color="#0F000000"/>
    <SolidColorBrush x:Key="StrokeControl" Color="#29000000"/>
    <SolidColorBrush x:Key="StrokeStrong" Color="#72000000"/>
    <SolidColorBrush x:Key="Accent" Color="#0067C0"/>
    <SolidColorBrush x:Key="AccentHover" Color="#E60067C0"/>
    <SolidColorBrush x:Key="AccentPress" Color="#CC0067C0"/>
    <SolidColorBrush x:Key="RowSelected" Color="#1F0067C0"/>
    <SolidColorBrush x:Key="RowSelectedHover" Color="#2B0067C0"/>
    <LinearGradientBrush x:Key="ControlBorder" MappingMode="Absolute" StartPoint="0,0" EndPoint="0,3">
      <LinearGradientBrush.RelativeTransform><ScaleTransform ScaleY="-1" CenterY="0.5"/></LinearGradientBrush.RelativeTransform>
      <GradientStop Offset="0.33" Color="#29000000"/><GradientStop Offset="1.0" Color="#0F000000"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="AccentBorder" MappingMode="Absolute" StartPoint="0,0" EndPoint="0,3">
      <LinearGradientBrush.RelativeTransform><ScaleTransform ScaleY="-1" CenterY="0.5"/></LinearGradientBrush.RelativeTransform>
      <GradientStop Offset="0.33" Color="#66000000"/><GradientStop Offset="1.0" Color="#14FFFFFF"/>
    </LinearGradientBrush>

    <Style x:Key="FocusRing">
      <Setter Property="Control.Template"><Setter.Value><ControlTemplate>
        <Border Margin="-3" CornerRadius="7" BorderThickness="2" BorderBrush="#E4000000">
          <Border CornerRadius="5" BorderThickness="1" BorderBrush="#B3FFFFFF"/></Border>
      </ControlTemplate></Setter.Value></Setter>
    </Style>

    <!-- Buttons. States live in Style.Triggers so the variants below can override them. -->
    <Style x:Key="BtnBase" TargetType="ButtonBase">
      <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
      <Setter Property="Background" Value="{StaticResource ControlFill}"/>
      <Setter Property="BorderBrush" Value="{StaticResource ControlBorder}"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="11,4,11,5"/>
      <Setter Property="MinHeight" Value="30"/>
      <Setter Property="HorizontalContentAlignment" Value="Center"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="ButtonBase">
          <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                  BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="{StaticResource ControlRadius}" SnapsToDevicePixels="True">
            <ContentPresenter Margin="{TemplateBinding Padding}" RecognizesAccessKey="True"
                 HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
          </Border>
        </ControlTemplate></Setter.Value></Setter>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="{StaticResource ControlFillHover}"/></Trigger>
        <Trigger Property="IsPressed" Value="True">
          <Setter Property="Background" Value="{StaticResource ControlFillPress}"/>
          <Setter Property="BorderBrush" Value="{StaticResource Stroke}"/>
          <Setter Property="Foreground" Value="{StaticResource TextSecondary}"/></Trigger>
        <Trigger Property="IsEnabled" Value="False">
          <Setter Property="Background" Value="{StaticResource ControlFillPress}"/>
          <Setter Property="BorderBrush" Value="{StaticResource Stroke}"/>
          <Setter Property="Foreground" Value="{StaticResource TextDisabled}"/></Trigger>
      </Style.Triggers>
    </Style>
    <!-- Every Button; the default button of a dialog (OK) is drawn in the accent colour. -->
    <Style TargetType="Button" BasedOn="{StaticResource BtnBase}">
      <Style.Triggers>
        <Trigger Property="IsDefault" Value="True">
          <Setter Property="Background" Value="{StaticResource Accent}"/>
          <Setter Property="BorderBrush" Value="{StaticResource AccentBorder}"/>
          <Setter Property="Foreground" Value="White"/></Trigger>
        <MultiTrigger><MultiTrigger.Conditions><Condition Property="IsDefault" Value="True"/><Condition Property="IsMouseOver" Value="True"/></MultiTrigger.Conditions>
          <Setter Property="Background" Value="{StaticResource AccentHover}"/></MultiTrigger>
        <MultiTrigger><MultiTrigger.Conditions><Condition Property="IsDefault" Value="True"/><Condition Property="IsPressed" Value="True"/></MultiTrigger.Conditions>
          <Setter Property="Background" Value="{StaticResource AccentPress}"/><Setter Property="Foreground" Value="#B3FFFFFF"/></MultiTrigger>
        <MultiTrigger><MultiTrigger.Conditions><Condition Property="IsDefault" Value="True"/><Condition Property="IsEnabled" Value="False"/></MultiTrigger.Conditions>
          <Setter Property="Background" Value="#37000000"/><Setter Property="BorderBrush" Value="Transparent"/></MultiTrigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="AccentButton" TargetType="Button" BasedOn="{StaticResource BtnBase}">
      <Setter Property="Background" Value="{StaticResource Accent}"/>
      <Setter Property="BorderBrush" Value="{StaticResource AccentBorder}"/>
      <Setter Property="Foreground" Value="White"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="{StaticResource AccentHover}"/></Trigger>
        <Trigger Property="IsPressed" Value="True"><Setter Property="Background" Value="{StaticResource AccentPress}"/>
          <Setter Property="BorderBrush" Value="Transparent"/><Setter Property="Foreground" Value="#B3FFFFFF"/></Trigger>
        <Trigger Property="IsEnabled" Value="False"><Setter Property="Background" Value="#37000000"/>
          <Setter Property="BorderBrush" Value="Transparent"/><Setter Property="Foreground" Value="White"/></Trigger>
      </Style.Triggers>
    </Style>
    <!-- Command-bar button: no fill until hovered. -->
    <Style x:Key="ToolButton" TargetType="Button" BasedOn="{StaticResource BtnBase}">
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="BorderBrush" Value="Transparent"/>
      <Setter Property="Padding" Value="8,4"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="{StaticResource SubtleHover}"/></Trigger>
        <Trigger Property="IsPressed" Value="True"><Setter Property="Background" Value="{StaticResource SubtlePress}"/>
          <Setter Property="BorderBrush" Value="Transparent"/></Trigger>
        <Trigger Property="IsEnabled" Value="False"><Setter Property="Background" Value="Transparent"/>
          <Setter Property="BorderBrush" Value="Transparent"/></Trigger>
      </Style.Triggers>
    </Style>

    <!-- Text input. The grey hint comes from AutomationProperties.HelpText (also read by screen readers). -->
    <Style TargetType="TextBox">
      <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
      <Setter Property="Background" Value="{StaticResource ControlFill}"/>
      <Setter Property="BorderBrush" Value="{StaticResource StrokeControl}"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="8,4,6,5"/>
      <Setter Property="MinHeight" Value="30"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="SelectionBrush" Value="{StaticResource Accent}"/>
      <Setter Property="CaretBrush" Value="{StaticResource TextPrimary}"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="TextBox">
          <Grid>
            <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                    BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="{StaticResource ControlRadius}"/>
            <Border x:Name="Line" BorderBrush="{StaticResource StrokeStrong}" BorderThickness="0,0,0,1" CornerRadius="0,0,4,4"/>
            <ScrollViewer x:Name="PART_ContentHost" Focusable="False" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
            <TextBlock x:Name="Hint" Text="{Binding Path=(AutomationProperties.HelpText), RelativeSource={RelativeSource TemplatedParent}}"
                       Foreground="{StaticResource TextSecondary}" Margin="{TemplateBinding Padding}" Padding="2,0,0,0"
                       VerticalAlignment="{TemplateBinding VerticalContentAlignment}" IsHitTestVisible="False" Visibility="Collapsed"/>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="Text" Value=""><Setter TargetName="Hint" Property="Visibility" Value="Visible"/></Trigger>
            <Trigger Property="AcceptsReturn" Value="True"><Setter TargetName="PART_ContentHost" Property="VerticalAlignment" Value="Stretch"/></Trigger>
            <Trigger Property="IsReadOnly" Value="True"><Setter TargetName="Line" Property="Visibility" Value="Collapsed"/></Trigger>
            <MultiTrigger><MultiTrigger.Conditions><Condition Property="IsMouseOver" Value="True"/><Condition Property="IsReadOnly" Value="False"/></MultiTrigger.Conditions>
              <Setter TargetName="Bd" Property="Background" Value="{StaticResource ControlFillHover}"/></MultiTrigger>
            <MultiTrigger><MultiTrigger.Conditions><Condition Property="IsKeyboardFocused" Value="True"/><Condition Property="IsReadOnly" Value="False"/></MultiTrigger.Conditions>
              <Setter TargetName="Bd" Property="Background" Value="White"/>
              <Setter TargetName="Line" Property="BorderThickness" Value="0,0,0,2"/>
              <Setter TargetName="Line" Property="BorderBrush" Value="{StaticResource Accent}"/></MultiTrigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Foreground" Value="{StaticResource TextDisabled}"/>
              <Setter TargetName="Line" Property="Visibility" Value="Collapsed"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="PasswordBox">
      <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
      <Setter Property="Background" Value="{StaticResource ControlFill}"/>
      <Setter Property="BorderBrush" Value="{StaticResource StrokeControl}"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="8,4,6,5"/>
      <Setter Property="MinHeight" Value="30"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="SelectionBrush" Value="{StaticResource Accent}"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="PasswordBox">
          <Grid>
            <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                    BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="{StaticResource ControlRadius}"/>
            <Border x:Name="Line" BorderBrush="{StaticResource StrokeStrong}" BorderThickness="0,0,0,1" CornerRadius="0,0,4,4"/>
            <ScrollViewer x:Name="PART_ContentHost" Focusable="False" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Background" Value="{StaticResource ControlFillHover}"/></Trigger>
            <Trigger Property="IsKeyboardFocused" Value="True">
              <Setter TargetName="Bd" Property="Background" Value="White"/>
              <Setter TargetName="Line" Property="BorderThickness" Value="0,0,0,2"/>
              <Setter TargetName="Line" Property="BorderBrush" Value="{StaticResource Accent}"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Foreground" Value="{StaticResource TextDisabled}"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate></Setter.Value></Setter>
    </Style>

    <!-- Drop-downs (plain and editable). -->
    <Style TargetType="ComboBoxItem">
      <Setter Property="Padding" Value="10,5"/><Setter Property="Margin" Value="4,1"/>
      <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="ComboBoxItem">
          <Grid>
            <Border x:Name="Bd" Background="Transparent" CornerRadius="{StaticResource ControlRadius}" Padding="{TemplateBinding Padding}"><ContentPresenter/></Border>
            <Border x:Name="Pill" Width="3" Height="16" CornerRadius="1.5" Background="{StaticResource Accent}" HorizontalAlignment="Left" Visibility="Collapsed"/>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="IsHighlighted" Value="True"><Setter TargetName="Bd" Property="Background" Value="{StaticResource SubtleHover}"/></Trigger>
            <Trigger Property="IsSelected" Value="True"><Setter TargetName="Bd" Property="Background" Value="{StaticResource SubtleHover}"/>
              <Setter TargetName="Pill" Property="Visibility" Value="Visible"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="ComboBox">
      <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
      <Setter Property="MinHeight" Value="30"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
      <Setter Property="ItemsPanel"><Setter.Value><ItemsPanelTemplate><VirtualizingStackPanel/></ItemsPanelTemplate></Setter.Value></Setter>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="ComboBox">
          <Grid>
            <ToggleButton Focusable="False" ClickMode="Press"
                IsChecked="{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}">
              <ToggleButton.Template><ControlTemplate TargetType="ToggleButton">
                <Border x:Name="Bd" Background="{StaticResource ControlFill}" BorderBrush="{StaticResource ControlBorder}"
                        BorderThickness="1" CornerRadius="{StaticResource ControlRadius}">
                  <TextBlock Text="&#xE70D;" FontFamily="{StaticResource IconFont}" FontSize="11" Foreground="{StaticResource TextSecondary}"
                             HorizontalAlignment="Right" VerticalAlignment="Center" Margin="0,0,10,0"/></Border>
                <ControlTemplate.Triggers>
                  <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Background" Value="{StaticResource ControlFillHover}"/></Trigger>
                  <Trigger Property="IsChecked" Value="True"><Setter TargetName="Bd" Property="Background" Value="{StaticResource ControlFillPress}"/></Trigger>
                </ControlTemplate.Triggers>
              </ControlTemplate></ToggleButton.Template>
            </ToggleButton>
            <ContentPresenter x:Name="Content" Margin="10,0,30,0" VerticalAlignment="Center" IsHitTestVisible="False"
                Content="{TemplateBinding SelectionBoxItem}" ContentTemplate="{TemplateBinding SelectionBoxItemTemplate}"
                ContentStringFormat="{TemplateBinding SelectionBoxItemStringFormat}"/>
            <TextBox x:Name="PART_EditableTextBox" Style="{x:Null}" Margin="1,1,28,1" Padding="8,0,0,0" Visibility="Collapsed"
                     Background="Transparent" BorderThickness="0" Foreground="{TemplateBinding Foreground}" VerticalContentAlignment="Center"
                     SelectionBrush="{StaticResource Accent}" IsReadOnly="{Binding IsReadOnly, RelativeSource={RelativeSource TemplatedParent}}">
              <TextBox.Template><ControlTemplate TargetType="TextBox">
                <ScrollViewer x:Name="PART_ContentHost" Focusable="False" VerticalAlignment="Center" Background="Transparent"
                              HorizontalScrollBarVisibility="Hidden" VerticalScrollBarVisibility="Hidden"/>
              </ControlTemplate></TextBox.Template>
            </TextBox>
            <Popup x:Name="PART_Popup" Placement="Bottom" HorizontalOffset="-12" AllowsTransparency="True" Focusable="False" PopupAnimation="Slide"
                   IsOpen="{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}">
              <Grid Margin="12,4,12,12" MinWidth="{Binding ActualWidth, RelativeSource={RelativeSource TemplatedParent}}">
                <Border Background="{StaticResource FlyoutFill}" CornerRadius="{StaticResource OverlayRadius}">
                  <Border.Effect><DropShadowEffect BlurRadius="16" ShadowDepth="4" Direction="270" Opacity="0.14"/></Border.Effect></Border>
                <Border BorderBrush="{StaticResource Stroke}" BorderThickness="1" CornerRadius="{StaticResource OverlayRadius}" Padding="0,4">
                  <ScrollViewer MaxHeight="{TemplateBinding MaxDropDownHeight}"><ItemsPresenter KeyboardNavigation.DirectionalNavigation="Contained"/></ScrollViewer>
                </Border>
              </Grid>
            </Popup>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="IsEditable" Value="True">
              <Setter TargetName="PART_EditableTextBox" Property="Visibility" Value="Visible"/>
              <Setter TargetName="Content" Property="Visibility" Value="Hidden"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.55"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate></Setter.Value></Setter>
    </Style>

    <!-- Check boxes and option buttons. -->
    <Style TargetType="CheckBox">
      <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="CheckBox">
          <Grid Background="Transparent" MinHeight="24">
            <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
            <Border x:Name="Box" Width="18" Height="18" CornerRadius="4" Background="{StaticResource ControlFill}"
                    BorderBrush="{StaticResource StrokeStrong}" BorderThickness="1" VerticalAlignment="Center"/>
            <TextBlock x:Name="Mark" Text="&#xE73E;" FontFamily="{StaticResource IconFont}" FontSize="12" Foreground="White"
                       HorizontalAlignment="Center" VerticalAlignment="Center" Visibility="Collapsed"/>
            <ContentPresenter Grid.Column="1" Margin="8,0,0,0" VerticalAlignment="Center" RecognizesAccessKey="True"/>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Box" Property="Background" Value="{StaticResource ControlFillHover}"/></Trigger>
            <Trigger Property="IsChecked" Value="True">
              <Setter TargetName="Box" Property="Background" Value="{StaticResource Accent}"/>
              <Setter TargetName="Box" Property="BorderBrush" Value="{StaticResource Accent}"/>
              <Setter TargetName="Mark" Property="Visibility" Value="Visible"/></Trigger>
            <Trigger Property="IsChecked" Value="{x:Null}">
              <Setter TargetName="Box" Property="Background" Value="{StaticResource Accent}"/>
              <Setter TargetName="Box" Property="BorderBrush" Value="{StaticResource Accent}"/>
              <Setter TargetName="Mark" Property="Text" Value="&#xE738;"/>
              <Setter TargetName="Mark" Property="Visibility" Value="Visible"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.5"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="RadioButton">
      <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="RadioButton">
          <Grid Background="Transparent" MinHeight="24">
            <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
            <Border x:Name="Ring" Width="18" Height="18" CornerRadius="9" Background="{StaticResource ControlFill}"
                    BorderBrush="{StaticResource StrokeStrong}" BorderThickness="1" VerticalAlignment="Center"/>
            <Ellipse x:Name="Dot" Width="8" Height="8" Fill="White" HorizontalAlignment="Center" VerticalAlignment="Center" Visibility="Collapsed"/>
            <ContentPresenter Grid.Column="1" Margin="8,0,0,0" VerticalAlignment="Center" RecognizesAccessKey="True"/>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Ring" Property="Background" Value="{StaticResource ControlFillHover}"/></Trigger>
            <Trigger Property="IsChecked" Value="True">
              <Setter TargetName="Ring" Property="Background" Value="{StaticResource Accent}"/>
              <Setter TargetName="Ring" Property="BorderBrush" Value="{StaticResource Accent}"/>
              <Setter TargetName="Dot" Property="Visibility" Value="Visible"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.5"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate></Setter.Value></Setter>
    </Style>

    <!-- Lists. Fixed row height and recycling keep big lists fast. -->
    <Style x:Key="HeaderGrip" TargetType="Thumb">
      <Setter Property="Width" Value="8"/><Setter Property="Cursor" Value="SizeWE"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Thumb"><Border Background="Transparent"/></ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="DataGrid">
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="RowBackground" Value="Transparent"/>
      <Setter Property="BorderBrush" Value="{StaticResource Stroke}"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
      <Setter Property="RowHeight" Value="28"/>
      <Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/>
      <Setter Property="HorizontalGridLinesBrush" Value="{StaticResource Stroke}"/>
      <Setter Property="VerticalGridLinesBrush" Value="{StaticResource Stroke}"/>
      <Setter Property="CanUserResizeRows" Value="False"/>
      <Setter Property="EnableRowVirtualization" Value="True"/>
      <Setter Property="EnableColumnVirtualization" Value="True"/>
      <Setter Property="VirtualizingPanel.IsVirtualizing" Value="True"/>
      <Setter Property="VirtualizingPanel.VirtualizationMode" Value="Recycling"/>
      <Setter Property="ScrollViewer.CanContentScroll" Value="True"/>
    </Style>
    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Foreground" Value="{StaticResource TextSecondary}"/><Setter Property="Background" Value="Transparent"/>
      <Setter Property="Padding" Value="8,0"/><Setter Property="Height" Value="32"/>
      <Setter Property="HorizontalContentAlignment" Value="Left"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="DataGridColumnHeader">
          <Grid Background="{TemplateBinding Background}">
            <Border BorderBrush="{StaticResource StrokeControl}" BorderThickness="0,0,0,1"/>
            <StackPanel Orientation="Horizontal" Margin="{TemplateBinding Padding}" VerticalAlignment="Center">
              <ContentPresenter VerticalAlignment="Center"/>
              <TextBlock x:Name="Sort" FontFamily="{StaticResource IconFont}" FontSize="9" Margin="6,0,0,0" VerticalAlignment="Center" Visibility="Collapsed"/>
            </StackPanel>
            <Border Width="1" Margin="0,8" HorizontalAlignment="Right" Background="{StaticResource Stroke}"/>
            <Thumb x:Name="PART_LeftHeaderGripper" HorizontalAlignment="Left" Style="{StaticResource HeaderGrip}"/>
            <Thumb x:Name="PART_RightHeaderGripper" HorizontalAlignment="Right" Style="{StaticResource HeaderGrip}"/>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="{StaticResource SubtleHover}"/>
              <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/></Trigger>
            <Trigger Property="SortDirection" Value="Ascending"><Setter TargetName="Sort" Property="Text" Value="&#xE70E;"/>
              <Setter TargetName="Sort" Property="Visibility" Value="Visible"/></Trigger>
            <Trigger Property="SortDirection" Value="Descending"><Setter TargetName="Sort" Property="Text" Value="&#xE70D;"/>
              <Setter TargetName="Sort" Property="Visibility" Value="Visible"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="DataGridRow">
      <Setter Property="Background" Value="Transparent"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="{StaticResource SubtleHover}"/></Trigger>
        <Trigger Property="IsSelected" Value="True"><Setter Property="Background" Value="{StaticResource RowSelected}"/></Trigger>
        <MultiTrigger><MultiTrigger.Conditions><Condition Property="IsSelected" Value="True"/><Condition Property="IsMouseOver" Value="True"/></MultiTrigger.Conditions>
          <Setter Property="Background" Value="{StaticResource RowSelectedHover}"/></MultiTrigger>
      </Style.Triggers>
    </Style>
    <Style TargetType="DataGridCell">
      <Setter Property="Padding" Value="8,0"/><Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="DataGridCell">
        <Border Background="Transparent" Padding="{TemplateBinding Padding}"><ContentPresenter VerticalAlignment="Center"/></Border>
      </ControlTemplate></Setter.Value></Setter>
    </Style>

    <!-- Tabs: underline pill that grows in on the Fluent "fast out, slow in" curve. -->
    <Style TargetType="TabControl">
      <Setter Property="Background" Value="{StaticResource LayerFill}"/>
      <Setter Property="BorderBrush" Value="{StaticResource Stroke}"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="0"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="TabControl">
        <Grid KeyboardNavigation.TabNavigation="Local">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
          <TabPanel IsItemsHost="True" Margin="4,0,4,4"/>
          <Border Grid.Row="1" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                  BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="{StaticResource OverlayRadius}">
            <ContentPresenter x:Name="PART_SelectedContentHost" ContentSource="SelectedContent" Margin="{TemplateBinding Padding}"/></Border>
        </Grid>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="TabItem">
      <Setter Property="Foreground" Value="{StaticResource TextSecondary}"/>
      <Setter Property="Padding" Value="12,6,12,9"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="TabItem">
        <Grid Margin="0,0,2,0">
          <Border x:Name="Bg" Background="Transparent" CornerRadius="{StaticResource ControlRadius}" Margin="0,3,0,4"/>
          <ContentPresenter ContentSource="Header" Margin="{TemplateBinding Padding}" RecognizesAccessKey="True"/>
          <Border x:Name="Pill" Width="16" Height="3" CornerRadius="1.5" Background="{StaticResource Accent}"
                  VerticalAlignment="Bottom" Margin="0,0,0,2" RenderTransformOrigin="0.5,0.5">
            <Border.RenderTransform><ScaleTransform ScaleX="0"/></Border.RenderTransform></Border>
        </Grid>
        <ControlTemplate.Triggers>
          <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bg" Property="Background" Value="{StaticResource SubtleHover}"/>
            <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/></Trigger>
          <Trigger Property="IsSelected" Value="True">
            <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
            <Trigger.EnterActions><BeginStoryboard><Storyboard>
              <DoubleAnimationUsingKeyFrames Storyboard.TargetName="Pill" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)">
                <SplineDoubleKeyFrame KeyTime="0:0:0.25" Value="1" KeySpline="0,0 0,1"/></DoubleAnimationUsingKeyFrames>
            </Storyboard></BeginStoryboard></Trigger.EnterActions>
            <Trigger.ExitActions><BeginStoryboard><Storyboard>
              <DoubleAnimation Storyboard.TargetName="Pill" To="0" Duration="0:0:0.083" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)"/>
            </Storyboard></BeginStoryboard></Trigger.ExitActions>
          </Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>

    <!-- Tree. -->
    <Style TargetType="TreeView">
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Padding" Value="2"/>
    </Style>
    <Style x:Key="TreeChevron" TargetType="ToggleButton">
      <Setter Property="Focusable" Value="False"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="ToggleButton">
        <Border Background="Transparent" Width="20" Height="20">
          <TextBlock x:Name="G" Text="&#xE76C;" FontFamily="{StaticResource IconFont}" FontSize="9" Foreground="{StaticResource TextSecondary}"
                     HorizontalAlignment="Center" VerticalAlignment="Center"/></Border>
        <ControlTemplate.Triggers><Trigger Property="IsChecked" Value="True"><Setter TargetName="G" Property="Text" Value="&#xE70D;"/></Trigger></ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="TreeViewItem">
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="TreeViewItem">
        <Grid>
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition/></Grid.RowDefinitions>
          <Border x:Name="Bd" Background="Transparent" CornerRadius="{StaticResource ControlRadius}" MinHeight="28" Margin="0,1">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="22"/><ColumnDefinition/></Grid.ColumnDefinitions>
              <ToggleButton x:Name="Exp" Style="{StaticResource TreeChevron}" IsChecked="{Binding IsExpanded, RelativeSource={RelativeSource TemplatedParent}}"/>
              <ContentPresenter x:Name="PART_Header" Grid.Column="1" ContentSource="Header" VerticalAlignment="Center" Margin="0,0,8,0"/>
              <Border x:Name="Pill" Width="3" Height="16" CornerRadius="1.5" Background="{StaticResource Accent}" HorizontalAlignment="Left" Visibility="Collapsed"/>
            </Grid>
          </Border>
          <ItemsPresenter x:Name="ItemsHost" Grid.Row="1" Margin="14,0,0,0" Visibility="Collapsed"/>
        </Grid>
        <ControlTemplate.Triggers>
          <Trigger Property="IsExpanded" Value="True"><Setter TargetName="ItemsHost" Property="Visibility" Value="Visible"/></Trigger>
          <Trigger Property="HasItems" Value="False"><Setter TargetName="Exp" Property="Visibility" Value="Hidden"/></Trigger>
          <Trigger SourceName="Bd" Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Background" Value="{StaticResource SubtleHover}"/></Trigger>
          <Trigger Property="IsSelected" Value="True"><Setter TargetName="Bd" Property="Background" Value="{StaticResource RowSelected}"/>
            <Setter TargetName="Pill" Property="Visibility" Value="Visible"/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>

    <!-- Menus and tooltips: rounded flyouts with a soft shadow. -->
    <Style TargetType="ContextMenu">
      <Setter Property="FontFamily" Value="Segoe UI"/><Setter Property="FontSize" Value="13"/>
      <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
      <Setter Property="HasDropShadow" Value="True"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="ContextMenu">
        <Grid Margin="12,4,12,12" MinWidth="180">
          <Border Background="{StaticResource FlyoutFill}" CornerRadius="{StaticResource OverlayRadius}">
            <Border.Effect><DropShadowEffect BlurRadius="16" ShadowDepth="4" Direction="270" Opacity="0.14"/></Border.Effect></Border>
          <Border BorderBrush="{StaticResource Stroke}" BorderThickness="1" CornerRadius="{StaticResource OverlayRadius}" Padding="4">
            <StackPanel IsItemsHost="True" KeyboardNavigation.DirectionalNavigation="Cycle"/></Border>
        </Grid>
      </ControlTemplate></Setter.Value></Setter>
      <Style.Resources>
        <Style x:Key="{x:Static MenuItem.SeparatorStyleKey}" TargetType="Separator">
          <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Separator">
            <Border Height="1" Margin="-4,4" Background="{StaticResource Stroke}"/></ControlTemplate></Setter.Value></Setter>
        </Style>
        <Style TargetType="MenuItem">
          <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="MenuItem">
            <Border x:Name="Bd" Background="Transparent" CornerRadius="{StaticResource ControlRadius}" MinHeight="30" Padding="10,0">
              <Grid>
                <Grid.ColumnDefinitions><ColumnDefinition Width="28"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="16"/></Grid.ColumnDefinitions>
                <ContentPresenter ContentSource="Icon" VerticalAlignment="Center" HorizontalAlignment="Left"/>
                <ContentPresenter Grid.Column="1" ContentSource="Header" RecognizesAccessKey="True" VerticalAlignment="Center"/>
                <TextBlock Grid.Column="2" Text="{TemplateBinding InputGestureText}" Margin="24,0,0,0" Foreground="{StaticResource TextSecondary}" VerticalAlignment="Center"/>
                <TextBlock x:Name="Arrow" Grid.Column="3" Text="&#xE76C;" FontFamily="{StaticResource IconFont}" FontSize="10" VerticalAlignment="Center" HorizontalAlignment="Right" Visibility="Collapsed"/>
                <Popup x:Name="PART_Popup" Placement="Right" AllowsTransparency="True" Focusable="False" PopupAnimation="Fade"
                       IsOpen="{Binding IsSubmenuOpen, RelativeSource={RelativeSource TemplatedParent}}">
                  <Border Background="{StaticResource FlyoutFill}" BorderBrush="{StaticResource Stroke}" BorderThickness="1"
                          CornerRadius="{StaticResource OverlayRadius}" Padding="4" MinWidth="160"><StackPanel IsItemsHost="True"/></Border>
                </Popup>
              </Grid>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsHighlighted" Value="True"><Setter TargetName="Bd" Property="Background" Value="{StaticResource SubtleHover}"/></Trigger>
              <Trigger Property="Role" Value="SubmenuHeader"><Setter TargetName="Arrow" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Foreground" Value="{StaticResource TextDisabled}"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate></Setter.Value></Setter>
        </Style>
      </Style.Resources>
    </Style>
    <Style TargetType="ToolTip">
      <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
      <Setter Property="FontFamily" Value="Segoe UI"/><Setter Property="FontSize" Value="12"/>
      <Setter Property="HasDropShadow" Value="True"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="ToolTip">
        <Grid Margin="8,2,8,10">
          <Border Background="{StaticResource FlyoutFill}" CornerRadius="{StaticResource ControlRadius}">
            <Border.Effect><DropShadowEffect BlurRadius="10" ShadowDepth="2" Direction="270" Opacity="0.14"/></Border.Effect></Border>
          <Border BorderBrush="{StaticResource Stroke}" BorderThickness="1" CornerRadius="{StaticResource ControlRadius}" Padding="8,5">
            <ContentPresenter MaxWidth="420"><ContentPresenter.Resources>
              <Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/></Style></ContentPresenter.Resources></ContentPresenter></Border>
        </Grid>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="Separator">
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Separator">
        <Border Height="1" Background="{StaticResource Stroke}" Margin="{TemplateBinding Padding}"/></ControlTemplate></Setter.Value></Setter>
    </Style>

    <!-- Thin scroll bars with a rounded thumb. -->
    <Style x:Key="ScrollPage" TargetType="RepeatButton">
      <Setter Property="Focusable" Value="False"/><Setter Property="IsTabStop" Value="False"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="RepeatButton"><Border Background="Transparent"/></ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style x:Key="ScrollThumb" TargetType="Thumb">
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Thumb">
        <Border x:Name="T" CornerRadius="3" Background="{StaticResource StrokeStrong}" Opacity="0.55"/>
        <ControlTemplate.Triggers>
          <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="T" Property="Opacity" Value="0.9"/></Trigger>
          <Trigger Property="IsDragging" Value="True"><Setter TargetName="T" Property="Opacity" Value="1"/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="ScrollBar">
      <Setter Property="MinWidth" Value="0"/><Setter Property="Width" Value="10"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="ScrollBar">
        <Track x:Name="PART_Track" IsDirectionReversed="True" Margin="2,2">
          <Track.DecreaseRepeatButton><RepeatButton Style="{StaticResource ScrollPage}" Command="{x:Static ScrollBar.PageUpCommand}"/></Track.DecreaseRepeatButton>
          <Track.Thumb><Thumb Style="{StaticResource ScrollThumb}"/></Track.Thumb>
          <Track.IncreaseRepeatButton><RepeatButton Style="{StaticResource ScrollPage}" Command="{x:Static ScrollBar.PageDownCommand}"/></Track.IncreaseRepeatButton>
        </Track>
      </ControlTemplate></Setter.Value></Setter>
      <Style.Triggers>
        <Trigger Property="Orientation" Value="Horizontal">
          <Setter Property="Width" Value="Auto"/><Setter Property="MinHeight" Value="0"/><Setter Property="Height" Value="10"/>
          <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="ScrollBar">
            <Track x:Name="PART_Track" Margin="2,2">
              <Track.DecreaseRepeatButton><RepeatButton Style="{StaticResource ScrollPage}" Command="{x:Static ScrollBar.PageLeftCommand}"/></Track.DecreaseRepeatButton>
              <Track.Thumb><Thumb Style="{StaticResource ScrollThumb}"/></Track.Thumb>
              <Track.IncreaseRepeatButton><RepeatButton Style="{StaticResource ScrollPage}" Command="{x:Static ScrollBar.PageRightCommand}"/></Track.IncreaseRepeatButton>
            </Track>
          </ControlTemplate></Setter.Value></Setter>
        </Trigger>
      </Style.Triggers>
    </Style>

    <!-- Busy bar: one accent sweep; it only animates while visible. -->
    <ControlTemplate x:Key="BusyBar" TargetType="ProgressBar">
      <Grid Height="3" ClipToBounds="True" Background="Transparent">
        <Border x:Name="Dot" Width="180" CornerRadius="1.5" Background="{StaticResource Accent}" HorizontalAlignment="Left">
          <Border.RenderTransform><TranslateTransform X="-180"/></Border.RenderTransform></Border>
      </Grid>
      <ControlTemplate.Triggers>
        <Trigger Property="IsVisible" Value="True">
          <Trigger.EnterActions><BeginStoryboard Name="Run"><Storyboard RepeatBehavior="Forever">
            <DoubleAnimation Storyboard.TargetName="Dot" From="-180" To="2600" Duration="0:0:2"
                             Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.X)"/>
          </Storyboard></BeginStoryboard></Trigger.EnterActions>
          <Trigger.ExitActions><StopStoryboard BeginStoryboardName="Run"/></Trigger.ExitActions>
        </Trigger>
      </ControlTemplate.Triggers>
    </ControlTemplate>
'@
$script:Theme = $null
function Get-Theme {
    if (-not $script:Theme) {
        $script:Theme = [Windows.Markup.XamlReader]::Parse('<ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" ' +
            'xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">' + $script:ThemeBody + '</ResourceDictionary>')
        # Frozen brushes are cheaper to draw and share.
        foreach ($k in @($script:Theme.Keys)) { $r = $script:Theme[$k]; if ($r -is [Windows.Freezable] -and $r.CanFreeze) { $r.Freeze() } }
    }
    $script:Theme
}

# Code-built context menus are not part of any window, so they get the theme's menu style directly.
function New-ContextMenu {
    $m = New-Object Windows.Controls.ContextMenu
    $m.Style = (Get-Theme)[[Windows.Controls.ContextMenu]]
    $m
}
#endregion

$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="AD / DNS / DHCP / Group Policy Admin" Width="1320" Height="840" MinWidth="900" MinHeight="560"
        WindowStartupLocation="CenterScreen" FontFamily="Segoe UI" FontSize="13" Background="#F3F3F3" Foreground="#E4000000"
        UseLayoutRounding="True" TextOptions.TextFormattingMode="Display">
  <Window.Resources>
<!--THEME-->
  </Window.Resources>

  <DockPanel>
    <DockPanel.Resources>
      <Style TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
        <Setter Property="Margin" Value="0,0,6,6"/>
      </Style>
      <Style TargetType="TextBox" BasedOn="{StaticResource {x:Type TextBox}}">
        <Setter Property="Margin" Value="0,0,6,6"/>
      </Style>
      <Style TargetType="ComboBox" BasedOn="{StaticResource {x:Type ComboBox}}">
        <Setter Property="Margin" Value="0,0,6,6"/>
      </Style>
      <Style TargetType="DataGrid" BasedOn="{StaticResource {x:Type DataGrid}}">
        <Setter Property="AutoGenerateColumns" Value="True"/>
        <Setter Property="IsReadOnly" Value="True"/>
        <Setter Property="CanUserAddRows" Value="False"/>
        <Setter Property="SelectionMode" Value="Extended"/>
      </Style>
      <Style x:Key="FieldLabel" TargetType="TextBlock">
        <Setter Property="Foreground" Value="{StaticResource TextSecondary}"/>
        <Setter Property="VerticalAlignment" Value="Center"/>
        <Setter Property="Margin" Value="8,0,6,6"/>
      </Style>
      <Style x:Key="BarDivider" TargetType="Border">
        <Setter Property="Width" Value="1"/>
        <Setter Property="Background" Value="{StaticResource StrokeControl}"/>
        <Setter Property="Margin" Value="4,6,10,12"/>
      </Style>
    </DockPanel.Resources>

    <Border DockPanel.Dock="Top" Padding="10,10,10,4">
      <WrapPanel>
        <TextBlock Text="Domain" Style="{StaticResource FieldLabel}" Margin="0,0,6,6"/>
        <TextBox x:Name="txtDomain" Width="140" AutomationProperties.HelpText="contoso.com"/>
        <TextBlock Text="Domain controller" Style="{StaticResource FieldLabel}"/>
        <TextBox x:Name="txtDC" Width="190" ToolTip="Blank = find one automatically" AutomationProperties.HelpText="Find automatically"/>
        <TextBlock Text="DNS server" Style="{StaticResource FieldLabel}"/>
        <TextBox x:Name="txtDns" Width="190" ToolTip="Blank = use the domain controller" AutomationProperties.HelpText="Same as domain controller"/>
        <TextBlock Text="DHCP server" Style="{StaticResource FieldLabel}"/>
        <ComboBox x:Name="cmbDhcp" Width="200" IsEditable="True" ToolTip="Authorized DHCP servers are listed after you connect"/>
        <Button x:Name="btnCred" Content="Credentials..." Margin="6,0,6,6"/>
        <TextBlock x:Name="txtWho" Foreground="{StaticResource TextSecondary}" VerticalAlignment="Center" Margin="4,0,0,6"/>
      </WrapPanel>
    </Border>

    <ProgressBar x:Name="busyBar" DockPanel.Dock="Top" Template="{StaticResource BusyBar}" IsIndeterminate="True" Visibility="Hidden" Margin="8,0"/>

    <StatusBar DockPanel.Dock="Bottom" Background="Transparent" Padding="10,2,10,4" Foreground="{StaticResource TextSecondary}">
      <StatusBarItem DockPanel.Dock="Right">
        <TextBlock x:Name="txtBusy" Text="Working...  Esc cancels" Foreground="{StaticResource Accent}" Visibility="Collapsed"/>
      </StatusBarItem>
      <TextBlock x:Name="txtStatus" Text="Not connected."/>
    </StatusBar>

    <TabControl x:Name="tabs" Margin="8,2,8,0">

      <TabItem x:Name="tabAd" Header="Active Directory Users and Computers">
        <DockPanel Margin="8,8,8,4">
          <WrapPanel DockPanel.Dock="Top" Margin="0,0,0,2">
            <Button x:Name="btnAdUp" ToolTip="Up one level (Backspace)"/>
            <Button x:Name="btnAdRefresh" ToolTip="Refresh (F5)"/>
            <Button x:Name="btnAdProps" ToolTip="Properties (Enter)"/>
            <Button x:Name="btnAdDelete" ToolTip="Delete (Del)"/>
            <Border Style="{StaticResource BarDivider}"/>
            <Button x:Name="btnAdNewUser" ToolTip="Create a new user in the current container"/>
            <Button x:Name="btnAdNewGroup" ToolTip="Create a new group in the current container"/>
            <Button x:Name="btnAdNewOU" ToolTip="Create a new organizational unit in the current container"/>
            <Button x:Name="btnAdNewComputer" ToolTip="Create a new computer in the current container"/>
            <Border Style="{StaticResource BarDivider}"/>
            <TextBox x:Name="txtAdFind" Width="220" AutomationProperties.HelpText="Find (Ctrl+F)"
                     ToolTip="Find users, computers, groups... in the current container and below (Ctrl+F). * wildcards allowed."/>
            <ComboBox x:Name="cmbAdType" Width="110"/>
            <Button x:Name="btnAdFind" ToolTip="Find in the current container and below"/>
            <Button x:Name="btnAdClearFind" ToolTip="Back to the container contents"/>
            <Button x:Name="btnAdLocked" ToolTip="All locked-out users in the domain"/>
            <CheckBox x:Name="chkAdAdvanced" Content="Advanced features" VerticalAlignment="Center" Margin="8,0,0,6"
                      ToolTip="Show System, LostAndFound and other advanced containers, like View > Advanced Features in ADUC"/>
          </WrapPanel>
          <Grid>
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width="300" MinWidth="150"/>
              <ColumnDefinition Width="9"/>
              <ColumnDefinition Width="*"/>
            </Grid.ColumnDefinitions>
            <TreeView x:Name="treeAd" Grid.Column="0" AllowDrop="True"/>
            <GridSplitter Grid.Column="1" Width="9" HorizontalAlignment="Stretch" Background="Transparent"/>
            <Border Grid.Column="1" Width="1" HorizontalAlignment="Center" Background="{StaticResource Stroke}" IsHitTestVisible="False"/>
            <DockPanel Grid.Column="2">
              <Border DockPanel.Dock="Top" Padding="8,4,8,6">
                <DockPanel>
                  <TextBlock x:Name="txtAdCount" DockPanel.Dock="Right" Foreground="{StaticResource TextSecondary}"/>
                  <TextBlock x:Name="txtAdPath" FontWeight="SemiBold" FontSize="14" TextTrimming="CharacterEllipsis" Text="Not connected."/>
                </DockPanel>
              </Border>
              <DataGrid x:Name="gridAd" AutoGenerateColumns="False" GridLinesVisibility="Horizontal">
                <DataGrid.RowStyle>
                  <Style TargetType="DataGridRow" BasedOn="{StaticResource {x:Type DataGridRow}}">
                    <Style.Triggers>
                      <DataTrigger Binding="{Binding Disabled}" Value="Y">
                        <Setter Property="Foreground" Value="#8A8F98"/>
                      </DataTrigger>
                    </Style.Triggers>
                  </Style>
                </DataGrid.RowStyle>
                <DataGrid.Columns>
                  <DataGridTemplateColumn Width="34" CanUserResize="False" CanUserSort="False">
                    <DataGridTemplateColumn.CellTemplate>
                      <DataTemplate>
                        <TextBlock FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" FontSize="15" Text="{Binding Glyph}" Foreground="{Binding GlyphColor}"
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
        <Grid Margin="8,8,8,4">
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width="360"/>
            <ColumnDefinition Width="9"/>
            <ColumnDefinition Width="*"/>
          </Grid.ColumnDefinitions>
          <DockPanel Grid.Column="0">
            <WrapPanel DockPanel.Dock="Top">
              <Button x:Name="btnDnsZones" Content="Refresh zones"/>
            </WrapPanel>
            <DataGrid x:Name="gridZones" SelectionMode="Single"/>
          </DockPanel>
          <GridSplitter Grid.Column="1" Width="9" HorizontalAlignment="Stretch" Background="Transparent"/>
          <Border Grid.Column="1" Width="1" HorizontalAlignment="Center" Background="{StaticResource Stroke}" IsHitTestVisible="False"/>
          <DockPanel Grid.Column="2">
            <WrapPanel DockPanel.Dock="Top">
              <TextBox x:Name="txtDnsFilter" Width="240" ToolTip="Filter by name or data" AutomationProperties.HelpText="Filter by name or data"/>
              <ComboBox x:Name="cmbDnsType" Width="100"/>
              <Button x:Name="btnDnsRefresh" Content="Reload records"/>
              <TextBlock x:Name="txtDnsCount" VerticalAlignment="Center" Margin="4,0,0,6" Foreground="{StaticResource TextSecondary}"/>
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
        <Grid Margin="8,8,8,4">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="2*"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="8"/>
            <RowDefinition Height="3*"/>
          </Grid.RowDefinitions>
          <WrapPanel Grid.Row="0">
            <Button x:Name="btnDhcpScopes" Content="Refresh scopes"/>
            <TextBox x:Name="txtDhcpFind" Width="230" ToolTip="IP address, MAC address or part of a host name" AutomationProperties.HelpText="IP, MAC or host name"/>
            <Button x:Name="btnDhcpFind" Content="Find lease in all scopes"/>
          </WrapPanel>
          <DataGrid Grid.Row="1" x:Name="gridScopes" SelectionMode="Single"/>
          <WrapPanel Grid.Row="2" Margin="0,6,0,0">
            <Button x:Name="btnScopeOptions" Content="Scope options..."/>
            <Button x:Name="btnScopeToggle" Content="Activate / deactivate"/>
            <Button x:Name="btnScopeReplicate" Content="Replicate to failover partner"/>
          </WrapPanel>
          <GridSplitter Grid.Row="3" Height="8" HorizontalAlignment="Stretch" Background="Transparent"/>
          <TabControl Grid.Row="4">
            <TabItem Header="Leases">
              <DockPanel Margin="8">
                <WrapPanel DockPanel.Dock="Top">
                  <TextBox x:Name="txtLeaseFilter" Width="240" ToolTip="Filter by IP, name or MAC" AutomationProperties.HelpText="Filter by IP, name or MAC"/>
                  <TextBlock x:Name="txtLeaseCount" VerticalAlignment="Center" Margin="4,0,0,6" Foreground="{StaticResource TextSecondary}"/>
                </WrapPanel>
                <WrapPanel DockPanel.Dock="Bottom" Margin="0,6,0,0">
                  <Button x:Name="btnLeaseReserve" Content="Make reservation"/>
                  <Button x:Name="btnLeaseDelete" Content="Delete lease"/>
                </WrapPanel>
                <DataGrid x:Name="gridLeases"/>
              </DockPanel>
            </TabItem>
            <TabItem Header="Reservations">
              <DockPanel Margin="8">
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

      <TabItem x:Name="tabGp" Header="Group Policy">
        <Grid Margin="8,8,8,4">
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width="330" MinWidth="200"/>
            <ColumnDefinition Width="9"/>
            <ColumnDefinition Width="*" MinWidth="360"/>
          </Grid.ColumnDefinitions>
          <DockPanel Grid.Column="0">
            <WrapPanel DockPanel.Dock="Top" Margin="0,0,0,2">
              <Button x:Name="btnGpRefresh" ToolTip="Refresh (F5)"/>
              <Button x:Name="btnGpNew" ToolTip="Create a new Group Policy Object in Group Policy Objects (not linked anywhere yet)"/>
              <Button x:Name="btnGpEdit" ToolTip="Edit the settings in the Group Policy Management Editor (needs the RSAT Group Policy tools on this PC)"/>
              <Button x:Name="btnGpDelete" ToolTip="Delete the selected GPO, or the selected link (Del)"/>
            </WrapPanel>
            <TreeView x:Name="treeGp"/>
          </DockPanel>
          <GridSplitter Grid.Column="1" Width="9" HorizontalAlignment="Stretch" Background="Transparent"/>
          <Border Grid.Column="1" Width="1" HorizontalAlignment="Center" Background="{StaticResource Stroke}" IsHitTestVisible="False"/>
          <Grid Grid.Column="2">
            <StackPanel x:Name="pnlGpInfo" Margin="8,4,8,8">
              <TextBlock x:Name="txtGpInfoTitle" FontWeight="SemiBold" FontSize="14" Text="Group Policy Management"/>
              <TextBlock x:Name="txtGpInfoText" Foreground="{StaticResource TextSecondary}" TextWrapping="Wrap" Margin="0,6,0,0"
                         Text="Pick a domain or an OU to see the GPOs linked there, a GPO to see its scope, details, settings and delegation, or Group Policy Objects for the list of every GPO."/>
            </StackPanel>
            <DockPanel x:Name="pnlGpSom" Visibility="Collapsed">
              <StackPanel DockPanel.Dock="Top" Margin="8,4,8,8">
                <TextBlock x:Name="txtGpSomName" FontWeight="SemiBold" FontSize="14" TextTrimming="CharacterEllipsis"/>
                <TextBlock x:Name="txtGpSomInfo" Foreground="{StaticResource TextSecondary}" TextTrimming="CharacterEllipsis" Margin="0,2,0,0"/>
              </StackPanel>
              <TabControl x:Name="tabsGpSom">
                <TabItem Header="Linked Group Policy Objects">
                  <DockPanel Margin="8">
                    <WrapPanel DockPanel.Dock="Top">
                      <Button x:Name="btnGpSomLink" Content="Link an Existing GPO..."/>
                      <Button x:Name="btnGpSomNew" Content="Create a GPO here..." ToolTip="Create a GPO in this domain and link it here"/>
                      <Border Style="{StaticResource BarDivider}"/>
                      <Button x:Name="btnGpSomUp" Content="Move up" ToolTip="Link order 1 is applied last, so it wins"/>
                      <Button x:Name="btnGpSomDown" Content="Move down"/>
                      <Border Style="{StaticResource BarDivider}"/>
                      <Button x:Name="btnGpSomEnable" Content="Link Enabled" ToolTip="Turn the selected links on or off. A disabled link keeps its place but does not apply."/>
                      <Button x:Name="btnGpSomEnforce" Content="Enforced" ToolTip="An enforced link also applies below OUs that block inheritance, and wins over GPOs linked lower down"/>
                      <Button x:Name="btnGpSomUnlink" Content="Delete link" ToolTip="Removes the link only; the GPO is kept (Del)"/>
                    </WrapPanel>
                    <DataGrid x:Name="gridGpSomLinks" AutoGenerateColumns="False" GridLinesVisibility="Horizontal">
                      <DataGrid.Columns>
                        <DataGridTextColumn Header="Link Order" Binding="{Binding Order}" Width="80"/>
                        <DataGridTextColumn Header="GPO" Binding="{Binding Name}" Width="*" MinWidth="160"/>
                        <DataGridTextColumn Header="Enforced" Binding="{Binding Enforced}" Width="75"/>
                        <DataGridTextColumn Header="Link Enabled" Binding="{Binding Enabled}" Width="95"/>
                        <DataGridTextColumn Header="GPO Status" Binding="{Binding Status}" Width="160"/>
                        <DataGridTextColumn Header="WMI Filter" Binding="{Binding WmiFilter}" Width="110"/>
                        <DataGridTextColumn Header="Modified" Binding="{Binding Modified}" Width="125"/>
                      </DataGrid.Columns>
                    </DataGrid>
                  </DockPanel>
                </TabItem>
                <TabItem x:Name="tabGpInherit" Header="Group Policy Inheritance">
                  <DockPanel Margin="8">
                    <CheckBox x:Name="chkGpBlock" DockPanel.Dock="Top" Margin="0,0,0,6"
                              Content="Block inheritance (GPOs linked above do not apply here, except enforced ones)"/>
                    <TextBlock DockPanel.Dock="Top" Foreground="{StaticResource TextSecondary}" TextWrapping="Wrap" Margin="0,0,0,8"
                               Text="Every GPO that applies here, in order of precedence: 1 wins."/>
                    <DataGrid x:Name="gridGpInherit" AutoGenerateColumns="False" GridLinesVisibility="Horizontal">
                      <DataGrid.Columns>
                        <DataGridTextColumn Header="Precedence" Binding="{Binding Precedence}" Width="85"/>
                        <DataGridTextColumn Header="GPO" Binding="{Binding Name}" Width="*" MinWidth="160"/>
                        <DataGridTextColumn Header="Location" Binding="{Binding Location}" Width="200"/>
                        <DataGridTextColumn Header="Enforced" Binding="{Binding Enforced}" Width="75"/>
                        <DataGridTextColumn Header="GPO Status" Binding="{Binding Status}" Width="160"/>
                        <DataGridTextColumn Header="WMI Filter" Binding="{Binding WmiFilter}" Width="110"/>
                      </DataGrid.Columns>
                    </DataGrid>
                  </DockPanel>
                </TabItem>
              </TabControl>
            </DockPanel>
            <DockPanel x:Name="pnlGpList" Visibility="Collapsed">
              <StackPanel DockPanel.Dock="Top" Margin="8,4,8,8">
                <TextBlock x:Name="txtGpListName" FontWeight="SemiBold" FontSize="14" Text="Group Policy Objects"/>
                <TextBlock x:Name="txtGpCount" Foreground="{StaticResource TextSecondary}" Margin="0,2,0,0"/>
              </StackPanel>
              <WrapPanel DockPanel.Dock="Top" Margin="0,0,0,2">
                <TextBox x:Name="txtGpFilter" Width="220" ToolTip="Filter by name (Ctrl+F)" AutomationProperties.HelpText="Filter by name"/>
                <CheckBox x:Name="chkGpUnlinked" Content="Not linked" VerticalAlignment="Center" Margin="4,0,10,6" ToolTip="Only GPOs that are not linked anywhere"/>
              </WrapPanel>
              <DataGrid x:Name="gridGpo" AutoGenerateColumns="False" SelectionMode="Single" GridLinesVisibility="Horizontal">
                <DataGrid.RowStyle>
                  <Style TargetType="DataGridRow" BasedOn="{StaticResource {x:Type DataGridRow}}">
                    <Style.Triggers>
                      <DataTrigger Binding="{Binding Dim}" Value="Y">
                        <Setter Property="Foreground" Value="#8A8F98"/>
                      </DataTrigger>
                    </Style.Triggers>
                  </Style>
                </DataGrid.RowStyle>
                <DataGrid.Columns>
                  <DataGridTemplateColumn Width="34" CanUserResize="False" CanUserSort="False">
                    <DataGridTemplateColumn.CellTemplate>
                      <DataTemplate>
                        <TextBlock FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" FontSize="15" Text="{Binding Glyph}" Foreground="{Binding GlyphColor}"
                                   HorizontalAlignment="Center" VerticalAlignment="Center"/>
                      </DataTemplate>
                    </DataGridTemplateColumn.CellTemplate>
                  </DataGridTemplateColumn>
                  <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="*" MinWidth="200"/>
                  <DataGridTextColumn Header="GPO Status" Binding="{Binding Status}" Width="170"/>
                  <DataGridTextColumn Header="Links" Binding="{Binding Links}" Width="60"/>
                  <DataGridTextColumn Header="WMI Filter" Binding="{Binding WmiFilter}" Width="120"/>
                  <DataGridTextColumn Header="Modified" Binding="{Binding Modified}" Width="130"/>
                </DataGrid.Columns>
              </DataGrid>
            </DockPanel>
            <DockPanel x:Name="pnlGpWmi" Visibility="Collapsed">
              <StackPanel DockPanel.Dock="Top" Margin="8,4,8,8">
                <TextBlock FontWeight="SemiBold" FontSize="14" Text="WMI Filters"/>
                <TextBlock Foreground="{StaticResource TextSecondary}" TextWrapping="Wrap" Margin="0,2,0,0"
                           Text="A GPO with a WMI filter only applies to computers where the query finds something. Create and edit filters in Group Policy Management (Consoles tab)."/>
              </StackPanel>
              <DataGrid x:Name="gridGpWmi" AutoGenerateColumns="False" GridLinesVisibility="Horizontal">
                <DataGrid.Columns>
                  <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="180"/>
                  <DataGridTextColumn Header="Description" Binding="{Binding Description}" Width="*" MinWidth="120"/>
                  <DataGridTextColumn Header="Query" Binding="{Binding Query}" Width="2*" MinWidth="160"/>
                  <DataGridTextColumn Header="Used by" Binding="{Binding UsedBy}" Width="180"/>
                </DataGrid.Columns>
              </DataGrid>
            </DockPanel>
            <DockPanel x:Name="pnlGpGpo" Visibility="Collapsed">
              <StackPanel DockPanel.Dock="Top" Margin="8,4,8,8">
                <TextBlock x:Name="txtGpName" FontWeight="SemiBold" FontSize="14" TextTrimming="CharacterEllipsis" Text="Select a Group Policy Object."/>
                <TextBlock x:Name="txtGpInfo" Foreground="{StaticResource TextSecondary}" TextTrimming="CharacterEllipsis" Margin="0,2,0,0"/>
              </StackPanel>
              <TabControl x:Name="tabsGp">
                <TabItem Header="Scope">
                  <Grid Margin="8">
                    <Grid.RowDefinitions>
                      <RowDefinition Height="Auto"/>
                      <RowDefinition Height="3*"/>
                      <RowDefinition Height="Auto"/>
                      <RowDefinition Height="2*"/>
                      <RowDefinition Height="Auto"/>
                    </Grid.RowDefinitions>
                    <WrapPanel Grid.Row="0">
                      <TextBlock Text="Links" FontWeight="SemiBold" VerticalAlignment="Center" Margin="0,0,12,6"/>
                      <Button x:Name="btnGpLink" Content="Link to OU..."/>
                      <Button x:Name="btnGpLinkEnable" Content="Link Enabled" ToolTip="Turn the selected links on or off. A disabled link keeps its place but does not apply."/>
                      <Button x:Name="btnGpEnforce" Content="Enforced" ToolTip="An enforced link also applies below OUs that block inheritance, and wins over GPOs linked lower down"/>
                      <Button x:Name="btnGpUnlink" Content="Delete link" ToolTip="Removes the link only; the GPO is kept"/>
                    </WrapPanel>
                    <DataGrid Grid.Row="1" x:Name="gridGpLinks" AutoGenerateColumns="False" GridLinesVisibility="Horizontal">
                      <DataGrid.Columns>
                        <DataGridTextColumn Header="Location" Binding="{Binding Leaf}" Width="140"/>
                        <DataGridTextColumn Header="Enforced" Binding="{Binding Enforced}" Width="75"/>
                        <DataGridTextColumn Header="Link Enabled" Binding="{Binding Enabled}" Width="95"/>
                        <DataGridTextColumn Header="Path" Binding="{Binding Location}" Width="*" MinWidth="160"/>
                      </DataGrid.Columns>
                    </DataGrid>
                    <WrapPanel Grid.Row="2" Margin="0,14,0,0">
                      <TextBlock Text="Security Filtering" FontWeight="SemiBold" VerticalAlignment="Center" Margin="0,0,12,6"
                                 ToolTip="The settings apply only to these users and computers, and to members of these groups"/>
                      <Button x:Name="btnGpFilterAdd" Content="Add..."/>
                      <Button x:Name="btnGpFilterRemove" Content="Remove"/>
                    </WrapPanel>
                    <DataGrid Grid.Row="3" x:Name="gridGpFilter" AutoGenerateColumns="False" GridLinesVisibility="Horizontal">
                      <DataGrid.Columns>
                        <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="*"/>
                        <DataGridTextColumn Header="Type" Binding="{Binding TypeText}" Width="120"/>
                      </DataGrid.Columns>
                    </DataGrid>
                    <TextBlock Grid.Row="4" x:Name="txtGpWmi" Margin="0,8,0,0" Foreground="{StaticResource TextSecondary}"/>
                  </Grid>
                </TabItem>
                <TabItem Header="Details">
                  <ScrollViewer VerticalScrollBarVisibility="Auto">
                    <StackPanel Margin="12">
                      <Grid x:Name="pnlGpDetails"/>
                      <WrapPanel Margin="0,8,0,0">
                        <TextBlock Text="GPO Status" Style="{StaticResource FieldLabel}" Margin="0,0,10,6"/>
                        <ComboBox x:Name="cmbGpStatus" Width="240"/>
                      </WrapPanel>
                      <WrapPanel Margin="0,8,0,0">
                        <Button x:Name="btnGpRename" Content="Rename..."/>
                        <Button x:Name="btnGpCopy" Content="Copy..."/>
                        <Button x:Name="btnGpComment" Content="Comment..."/>
                        <Button x:Name="btnGpBackup" Content="Back Up..." ToolTip="Save a backup of this GPO as a .zip file on this PC"/>
                        <Button x:Name="btnGpImport" Content="Import Settings..." ToolTip="Replace this GPO's settings with the ones in a backup .zip"/>
                      </WrapPanel>
                    </StackPanel>
                  </ScrollViewer>
                </TabItem>
                <TabItem x:Name="tabGpSettings" Header="Settings">
                  <DockPanel Margin="8">
                    <WrapPanel DockPanel.Dock="Top">
                      <Button x:Name="btnGpReportOpen" Content="Open in browser"/>
                      <Button x:Name="btnGpReportSave" Content="Save Report..."/>
                      <TextBlock x:Name="txtGpSettingsNote" VerticalAlignment="Center" Margin="6,0,0,6" Foreground="{StaticResource TextSecondary}"/>
                    </WrapPanel>
                    <Border BorderBrush="{StaticResource Stroke}" BorderThickness="1">
                      <WebBrowser x:Name="webGpSettings"/>
                    </Border>
                  </DockPanel>
                </TabItem>
                <TabItem Header="Delegation">
                  <DockPanel Margin="8">
                    <TextBlock DockPanel.Dock="Top" TextWrapping="Wrap" Margin="0,0,0,8" Foreground="{StaticResource TextSecondary}"
                               Text="Who can read, apply, edit or change the security of this GPO. Change delegation in Group Policy Management (Consoles tab)."/>
                    <DataGrid x:Name="gridGpPerm" AutoGenerateColumns="False" GridLinesVisibility="Horizontal">
                      <DataGrid.Columns>
                        <DataGridTextColumn Header="Groups and users" Binding="{Binding Name}" Width="*"/>
                        <DataGridTextColumn Header="Allowed Permissions" Binding="{Binding Allowed}" Width="230"/>
                        <DataGridTextColumn Header="Inherited" Binding="{Binding Inherited}" Width="75"/>
                      </DataGrid.Columns>
                    </DataGrid>
                  </DockPanel>
                </TabItem>
              </TabControl>
            </DockPanel>
          </Grid>
        </Grid>
      </TabItem>
      <TabItem Header="Consoles (RSAT)">
        <StackPanel Margin="16">
          <TextBlock TextWrapping="Wrap" MaxWidth="900" HorizontalAlignment="Left" Margin="0,0,0,12" Foreground="{StaticResource TextSecondary}">
            Opens the normal Microsoft consoles. They run as you on this PC but use the admin credentials above for
            everything on the network, which is what "runas /netonly" does. In ADUC and GPMC you may still need to
            pick the domain once (right-click the root, then Change Domain or Add Forest).
          </TextBlock>
          <WrapPanel x:Name="pnlConsoles"/>
          <Button x:Name="btnInstallRsat" Content="Install missing RSAT tools (needs local admin)" HorizontalAlignment="Left" Margin="0,14,0,0"/>
        </StackPanel>
      </TabItem>

      <TabItem Header="Log">
        <TextBox x:Name="txtLog" IsReadOnly="True" FontFamily="Consolas" FontSize="12" Margin="8" Background="Transparent" BorderThickness="0"
                 VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"
                 TextWrapping="NoWrap" VerticalContentAlignment="Top" AcceptsReturn="True"/>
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
    # Another copy of the tool may be writing at the same moment: retry briefly rather than lose an audit line.
    for ($try = 0; $try -lt 5; $try++) {
        try { [IO.File]::AppendAllText($script:LogFile, $line + "`r`n", [Text.Encoding]::UTF8); break }
        catch [IO.DirectoryNotFoundException] { break }
        catch [IO.IOException] { Start-Sleep -Milliseconds 40 }
        catch { break }
    }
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
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord] -and $ErrorRecord.Exception -is [OperationCanceledException]) {
        Write-Log "Cancelled: $What"
        $ui.txtStatus.Text = "Cancelled: $What"
        return
    }
    $msg =if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception.Message } else { "$ErrorRecord" }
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

# Type-to-filter boxes wait until typing pauses, so long lists are not filtered again on every key.
function New-DebounceTimer([scriptblock]$Action, [int]$Milliseconds = 180) {
    $t = New-Object Windows.Threading.DispatcherTimer
    $t.Interval = [TimeSpan]::FromMilliseconds($Milliseconds)
    $t.Tag = $Action
    $t.Add_Tick({ param($sender, $e) $sender.Stop(); & $sender.Tag })
    $t
}
function Start-Debounced($Timer) { $Timer.Stop(); $Timer.Start() }

function Show-Message([string]$Text, [string]$Title = 'Active Directory Domain Services', [string]$Icon = 'Information') {
    [void][Windows.MessageBox]::Show($Text, $Title, 'OK', $Icon)
}

function Confirm-Action([string]$Message, [string]$Title = 'Please confirm') {
    [Windows.MessageBox]::Show($Message, $Title, 'YesNo', 'Warning') -eq 'Yes'
}

function Test-Contains([string]$Text, [string]$Find) {
    $Text.IndexOf($Find, [StringComparison]::OrdinalIgnoreCase) -ge 0
}

function Test-SecureStringEqual([Security.SecureString]$A, [Security.SecureString]$B) {
    # Compared character by character in unmanaged memory, so no plain-text copy is left behind in .NET strings.
    if ($A.Length -ne $B.Length) { return $false }
    $pa = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($A)
    $pb = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($B)
    try {
        $same = $true
        for ($i = 0; $i -lt $A.Length * 2; $i += 2) {
            if ([Runtime.InteropServices.Marshal]::ReadInt16($pa, $i) -ne [Runtime.InteropServices.Marshal]::ReadInt16($pb, $i)) { $same = $false }
        }
        $same
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pa)
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pb)
    }
}

# Rows from the server are used as they are (no copying), minus any remoting bookkeeping properties.
$script:RemotingProps = @('PSComputerName', 'RunspaceId', 'PSShowComputerName')
function ConvertTo-Rows([object[]]$Rows) {
    foreach ($o in $Rows) {
        if ($null -eq $o) { continue }
        $props = $o.PSObject.Properties
        foreach ($n in $script:RemotingProps) { if ($props[$n]) { $props.Remove($n) } }
        $o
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

# The first RDN is "attr=" plus characters that are not a comma, or any backslash-escaped character.
function Get-ParentDN([string]$DN) { $DN -replace '^[^=]+=(?:[^,\\]|\\.)*,', '' }

function Split-DN([string]$DN) { @([regex]::Matches($DN, '[^=,]+=(?:[^,\\]|\\.)*') | ForEach-Object { $_.Value }) }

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

# While a part is connected, its actions always go to the server its data was loaded from, never to
# whatever has since been typed in the box at the top (see Sync-ServerBox).
function Get-DcName {
    if ($script:Svc.AD.State -eq 'On' -and $script:Svc.AD.Server) { return $script:Svc.AD.Server }
    $dc = Resolve-Fqdn $ui.txtDC.Text
    if (-not $dc) { $dc = Find-DomainController; $ui.txtDC.Text = $dc }
    Assert-HostName $dc 'Domain controller'
    $dc
}

# Server and domain names are only letters, digits, dots and hyphens. Anything else (spaces, quotes) would
# also slip extra arguments into the console command lines.
function Assert-HostName([string]$Name, [string]$What) {
    if ($Name -and $Name -notmatch '^[A-Za-z0-9][A-Za-z0-9.\-]*$') { throw "$What '$Name' is not a valid server or domain name." }
}

function Get-DnsServerName {
    if ($script:Svc.DNS.State -eq 'On' -and $script:Svc.DNS.Server) { return $script:Svc.DNS.Server }
    $n = Resolve-Fqdn $ui.txtDns.Text
    if (-not $n) { $n = Get-DcName; $ui.txtDns.Text = $n }
    $n
}

function Get-DhcpServerName {
    if ($script:Svc.DHCP.State -eq 'On' -and $script:Svc.DHCP.Server) { return $script:Svc.DHCP.Server }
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
    $t.FontFamily = 'Segoe Fluent Icons, Segoe MDL2 Assets'; $t.Text = $Glyph; $t.FontSize = $Size; $t.VerticalAlignment = 'Center'
    if ($Color) { $t.Foreground = $Color }
    $t
}

function Set-ToolButton($Button, [int]$Glyph, [string]$Text) {
    $sp = New-Object Windows.Controls.StackPanel
    $sp.Orientation = 'Horizontal'
    [void]$sp.Children.Add((New-GlyphText ([string][char]$Glyph) '#E4000000' 15))
    if ($Text) {
        $t = New-Object Windows.Controls.TextBlock
        $t.Text = $Text; $t.Margin = '6,0,0,0'; $t.VerticalAlignment = 'Center'
        [void]$sp.Children.Add($t)
    }
    $Button.Content = $sp; $Button.MinWidth = 0; $Button.Margin = '0,0,2,6'
    $Button.SetResourceReference([Windows.FrameworkElement]::StyleProperty, 'ToolButton')
}
#endregion

#region Dialogs -------------------------------------------------------------------------------------
function New-DialogWindow([string]$Title) {
    $w = New-Object Windows.Window
    $w.Title = $Title
    $w.FontFamily = 'Segoe UI'
    $w.FontSize = 13
    $w.Background = '#F3F3F3'
    $w.Foreground = '#E4000000'
    $w.UseLayoutRounding = $true
    [Windows.Media.TextOptions]::SetTextFormattingMode($w, 'Display')
    $w.Resources.MergedDictionaries.Add((Get-Theme))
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
        $tb.Text = $Note; $tb.TextWrapping = 'Wrap'; $tb.MaxWidth = 480; $tb.Margin = '0,0,0,12'; $tb.Foreground = '#9E000000'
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
            'Password' { $c = New-Object Windows.Controls.PasswordBox }
            'Check' {
                $c = New-Object Windows.Controls.CheckBox
                $c.Content = $f.Label; $c.IsChecked = [bool]$f.Default
            }
            'Combo' {
                $c = New-Object Windows.Controls.ComboBox
                $c.IsEditable = [bool]$f.Editable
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
                $c.Text = [string]$f.Default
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
        $tb.Text = $Note; $tb.TextWrapping = 'Wrap'; $tb.Margin = '0,0,0,8'; $tb.Foreground = '#9E000000'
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
                # Reload even when the action fails part-way, so the list shows what really happened.
                $changed = $true
                try { $changed = & $act.Handler $sel }
                catch { if ($_.Exception -is [OperationCanceledException]) { $changed = $false }; throw }
                finally { if ($changed -ne $false) { try { $grid.ItemsSource = @(ConvertTo-Rows @(& $Loader)) } catch { Write-Log "Reload failed: $($_.Exception.Message)" } } }
            }
        })
        [void]$bp.Children.Add($b)
    }
    $close = New-Object Windows.Controls.Button
    $close.Content = 'Close'; $close.IsCancel = $true; $close.Margin = '12,0,0,0'; $close.Padding = '10,3'; $close.MinWidth = 70
    [void]$bp.Children.Add($close)

    $w.Content = $dock
    Invoke-Safe -What $Title -Action { $grid.ItemsSource = @(ConvertTo-Rows @(& $Loader)) }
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
# Every server call runs in the background while the window keeps drawing and can still be moved. While a
# call runs, clicks and keys are ignored (so nothing starts twice), and Esc cancels the call.
$script:BusyDepth = 0
$script:CancelRequested = $false
$script:BlockedInput = @(
    [Windows.Input.Mouse]::PreviewMouseDownEvent, [Windows.Input.Mouse]::PreviewMouseUpEvent,
    [Windows.Input.Keyboard]::PreviewKeyDownEvent, [Windows.Input.Keyboard]::PreviewKeyUpEvent,
    [Windows.Input.TextCompositionManager]::PreviewTextInputEvent)
$script:InputFilter = [Windows.Input.PreProcessInputEventHandler] {
    param($sender, $e)
    $in = $e.StagingItem.Input
    if ($script:BlockedInput -notcontains $in.RoutedEvent) { return }
    if ($in.RoutedEvent -eq [Windows.Input.Keyboard]::PreviewKeyDownEvent -and $in.Key -eq [Windows.Input.Key]::Escape) {
        $script:CancelRequested = $true
    }
    $e.Cancel()
}

function New-CancelledError { New-Object OperationCanceledException('Cancelled.') }

function Enter-Busy {
    $script:BusyDepth++
    if ($script:BusyDepth -gt 1) { return }
    $script:CancelRequested = $false
    [Windows.Input.InputManager]::Current.add_PreProcessInput($script:InputFilter)
    [Windows.Input.Mouse]::OverrideCursor = [Windows.Input.Cursors]::AppStarting
}

function Exit-Busy {
    $script:BusyDepth--
    if ($script:BusyDepth -gt 0) { return }
    $script:BusyDepth = 0
    [Windows.Input.InputManager]::Current.remove_PreProcessInput($script:InputFilter)
    [Windows.Input.Mouse]::OverrideCursor = $null
    if ($ui -and $ui.busyBar) { $ui.busyBar.Visibility = 'Hidden'; $ui.txtBusy.Visibility = 'Collapsed' }
}

# Keeps the window alive until $Done returns true. Esc runs $OnCancel once (the caller then waits for the
# operation to stop); without $OnCancel, Esc throws straight away.
function Wait-Until([scriptblock]$Done, [scriptblock]$OnCancel, [Threading.WaitHandle]$Handle) {
    Enter-Busy
    try {
        $waitClock = [Diagnostics.Stopwatch]::StartNew()
        $cancelSent = $false
        while (-not (& $Done)) {
            if ($script:CancelRequested -and -not $cancelSent) {
                $cancelSent = $true
                if ($OnCancel) { & $OnCancel } else { throw (New-CancelledError) }
            }
            # A short call never shows the progress bar, so quick actions do not flicker.
            if ($waitClock.ElapsedMilliseconds -ge 250 -and $ui -and $ui.busyBar -and $ui.busyBar.Visibility -ne 'Visible') {
                $ui.busyBar.Visibility = 'Visible'; $ui.txtBusy.Visibility = 'Visible'
            }
            if ($Handle) { [void]$Handle.WaitOne(15) } else { Start-Sleep -Milliseconds 15 }
            if ($script:Window) { $script:Window.Dispatcher.Invoke([Action] {}, [Windows.Threading.DispatcherPriority]::Background) }
        }
    }
    finally { Exit-Busy }
}

function Close-RemoteRunspace($Runspace) {
    if (-not $Runspace) { return }
    try { $Runspace.CloseAsync() } catch { try { $Runspace.Dispose() } catch { } }
}

function Clear-RemoteSessions([switch]$Wait) {
    $all = @($script:Sessions.Values)
    $script:Sessions = @{}
    foreach ($s in $all) { Close-RemoteRunspace $s }
    if ($Wait -and $all.Count) {
        # Give the servers a moment to close their end, so no shells are left behind on them.
        $until = [DateTime]::UtcNow.AddSeconds(2)
        while ([DateTime]::UtcNow -lt $until -and @($all | Where-Object { $_.RunspaceStateInfo.State -eq 'Closing' }).Count) { Start-Sleep -Milliseconds 25 }
    }
}

function Remove-RemoteSession([string]$ComputerName) {
    $key = $ComputerName.ToLowerInvariant()
    $s = $script:Sessions[$key]
    if ($s) {
        Close-RemoteRunspace $s
        $script:Sessions.Remove($key)
        Write-Log "Disconnected from $ComputerName"
    }
}

# A quick TCP check first, so a server that is off or unreachable fails in seconds instead of after
# WinRM's own long retry.
function Test-WinRmPort([string]$ComputerName) {
    $tcp = New-Object Net.Sockets.TcpClient
    try {
        $connect = $tcp.ConnectAsync($ComputerName, 5985)
        $giveUp = [DateTime]::UtcNow.AddSeconds(6)
        Wait-Until -Done { $connect.IsCompleted -or [DateTime]::UtcNow -gt $giveUp }
        if (-not $connect.IsCompleted) {
            throw "$ComputerName did not answer on port 5985 (WinRM). Check the name, that the server is running, and that PowerShell remoting is enabled on it."
        }
        if ($connect.IsFaulted) {
            throw "Cannot reach $ComputerName on port 5985 (WinRM): $($connect.Exception.GetBaseException().Message)"
        }
    }
    finally { $tcp.Close() }
}

function Open-RemoteRunspace([string]$ComputerName) {
    Test-WinRmPort $ComputerName
    $ci = New-Object Management.Automation.Runspaces.WSManConnectionInfo($false, $ComputerName, 5985, '/wsman',
        'http://schemas.microsoft.com/powershell/Microsoft.PowerShell', $script:Cred)
    $ci.AuthenticationMechanism = [Management.Automation.Runspaces.AuthenticationMechanism]::Negotiate
    $ci.OpenTimeout = 20000
    $ci.OperationTimeout = 600000
    $rs = [runspacefactory]::CreateRunspace($ci)
    $rs.OpenAsync()
    try { Wait-Until -Done { $rs.RunspaceStateInfo.State -notin 'BeforeOpen', 'Opening' } }
    catch { Close-RemoteRunspace $rs; throw }
    if ($rs.RunspaceStateInfo.State -ne 'Opened') {
        $why = $rs.RunspaceStateInfo.Reason
        Close-RemoteRunspace $rs
        throw $(if ($why) { $why.Message } else { "The connection ended ($($rs.RunspaceStateInfo.State))." })
    }
    $rs
}

function Get-RemoteSession([string]$ComputerName) {
    if (-not $script:Cred) {
        if (-not (Request-Credential)) { throw 'No credentials entered.' }
    }
    if (-not $ComputerName) { throw 'No server name given.' }
    $key = $ComputerName.ToLowerInvariant()
    $s = $script:Sessions[$key]
    if ($s -and $s.RunspaceStateInfo.State -eq 'Opened') { return $s }
    if ($s) { Close-RemoteRunspace $s; $script:Sessions.Remove($key) }

    Set-Status "Connecting to $ComputerName ..."
    try { $s = Open-RemoteRunspace $ComputerName }
    catch {
        if ($_.Exception -is [OperationCanceledException]) { throw }
        $m = $_.Exception.Message
        if ($m -match 'TrustedHosts') {
            $m += "`n`nHint: use the server's full DNS name (for example dc01.$($ui.txtDomain.Text)) so Kerberos is used, and enter the username as DOMAIN\user."
        }
        elseif ($m -match 'Access is denied|logon failure|user name or password|credentials') {
            $m += "`n`nHint: check the username (DOMAIN\user) and password, and that this account is allowed to use PowerShell remoting on that server."
        }
        throw "Could not connect to $ComputerName.`n`n$m"
    }
    try { [void](Invoke-RemoteRunspace $s $script:RemoteBootstrap @()) }
    catch { Close-RemoteRunspace $s; throw }
    $script:Sessions[$key] = $s
    Write-Log "Connected to $ComputerName as $($script:Cred.UserName)"
    $s
}

# Runs a script block on the server without freezing the window. Errors come back as they were thrown there.
function Invoke-RemoteRunspace($Runspace, [scriptblock]$ScriptBlock, [object[]]$ArgumentList) {
    $pipe = [powershell]::Create()
    try {
        $pipe.Runspace = $Runspace
        [void]$pipe.AddScript($ScriptBlock.ToString())
        foreach ($a in @($ArgumentList)) { [void]$pipe.AddArgument($a) }
        $call = $pipe.BeginInvoke()
        Wait-Until -Done { $call.IsCompleted } -OnCancel { [void]$pipe.BeginStop($null, $null) } -Handle $call.AsyncWaitHandle
        $info = $pipe.InvocationStateInfo
        if ($info.State -eq 'Stopped') { throw (New-CancelledError) }
        if ($info.State -eq 'Failed') {
            if ($info.Reason -is [Management.Automation.RuntimeException] -and $info.Reason.ErrorRecord) { throw $info.Reason.ErrorRecord }
            throw $info.Reason
        }
        $out = $pipe.EndInvoke($call)
        if ($pipe.Streams.Error.Count) { throw $pipe.Streams.Error[0] }
        foreach ($o in $out) { $o }
    }
    finally { $pipe.Dispose() }
}

function Invoke-Remote {
    param([string]$ComputerName, [scriptblock]$ScriptBlock, [object[]]$ArgumentList = @())
    $s = Get-RemoteSession $ComputerName
    Invoke-RemoteRunspace $s $ScriptBlock $ArgumentList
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

$script:GlyphCache = @{}
function Get-AdGlyphInfo([string]$Class, [string]$Disabled, [string]$Locked) {
    $key = "$Class|$Disabled|$Locked"
    $hit = $script:GlyphCache[$key]
    if ($hit) { return $hit }
    $g = $script:AdGlyphs[$Class]
    if (-not $g) { $g = if ($script:AdContainerClasses -contains $Class) { @(0xE8B7, '#7A8899') } else { @(0xE7C3, '#718096') } }
    $glyph = [int]$g[0]; $color = [string]$g[1]
    if ($Class -in 'user', 'inetOrgPerson') {
        if ($Locked) { $glyph = 0xE72E; $color = '#C53030' }
        elseif ($Disabled) { $glyph = 0xE8F8; $color = '#9AA5B1' }
    }
    elseif ($Disabled) { $color = '#9AA5B1' }
    $brush = New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($color))
    $brush.Freeze()
    $info = @{ Glyph = [string][char]$glyph; Color = $color; Brush = $brush }
    $script:GlyphCache[$key] = $info
    $info
}

# Adds the icon to each row in place. Thousands of rows convert in a fraction of a second.
function ConvertTo-AdRows([object[]]$Rows) {
    foreach ($o in $Rows) {
        if ($null -eq $o) { continue }
        $props = $o.PSObject.Properties
        foreach ($n in $script:RemotingProps) { if ($props[$n]) { $props.Remove($n) } }
        $g = $script:GlyphCache["$($o.Class)|$($o.Disabled)|$($o.Locked)"]
        if (-not $g) { $g = Get-AdGlyphInfo $o.Class $o.Disabled $o.Locked }
        if ($props['Glyph']) { $props.Remove('Glyph'); $props.Remove('GlyphColor') }
        $props.Add([Management.Automation.PSNoteProperty]::new('Glyph', $g.Glyph))
        $props.Add([Management.Automation.PSNoteProperty]::new('GlyphColor', $g.Brush))
        $o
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
    $rows = @(ConvertTo-AdRows @(Invoke-Remote (Get-DcName) $script:sbAdChildren @($Item.Tag.DN, $true, [bool]$ui.chkAdAdvanced.IsChecked)))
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
    # The Group Policy tab can pick OUs while the AD tab is not connected; it knows the domain too.
    $info = if ($script:DomainInfo) { $script:DomainInfo } else { $script:GpDomain }
    if (-not $info) { throw 'Connect to Active Directory first.' }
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
    $rdns = @(if ($rel) { Split-DN $rel })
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
    $max = $script:AdListMax
    $rows = @(ConvertTo-AdRows @(Invoke-Remote (Get-DcName) $script:sbAdChildren @($DN, $false, [bool]$ui.chkAdAdvanced.IsChecked, $max)))
    $more = $rows.Count -gt $max
    if ($more) { $rows = $rows[0..($max - 1)] }
    $ui.gridAd.ItemsSource = $rows
    $ui.gridAd.Columns[4].Visibility = 'Collapsed'
    $ui.txtAdPath.Text = $Name
    $ui.txtAdPath.ToolTip = $DN
    # Like ADUC, a huge container shows its first objects only; Find reaches the rest.
    $ui.txtAdCount.Text = if ($more) { "first $max objects (more: use Find)" } else { "$($rows.Count) objects" }
    Set-Status "$Name - $($ui.txtAdCount.Text)"
}

function Find-AdObjects([switch]$Locked) {
    if (-not $script:AdCurrent) { throw 'Connect first.' }
    $text = $ui.txtAdFind.Text.Trim()
    $type = [string]$ui.cmbAdType.SelectedItem
    if (-not $Locked -and -not $text) { throw 'Type a name to find.' }
    $base = if ($Locked) { $script:DomainInfo.DN } else { $script:AdCurrent.DN }
    Set-Status 'Searching...'
    $rows = @(ConvertTo-AdRows @(Invoke-Remote (Get-DcName) $script:sbAdSearch @($text, $type, $base, [bool]$Locked)))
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
$script:GlyphTemplateXaml = '<DataTemplate xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"><TextBlock FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" FontSize="15" Text="{Binding Glyph}" Foreground="{Binding GlyphColor}" HorizontalAlignment="Center" VerticalAlignment="Center"/></DataTemplate>'

function New-AdObjectGrid([switch]$ShowFolder) {
    $g = New-Object Windows.Controls.DataGrid
    $g.AutoGenerateColumns = $false; $g.IsReadOnly = $true; $g.CanUserAddRows = $false
    $g.HeadersVisibility = 'Column'; $g.SelectionMode = 'Extended'
    $gc = New-Object Windows.Controls.DataGridTemplateColumn
    $gc.CellTemplate = [Windows.Markup.XamlReader]::Parse($script:GlyphTemplateXaml)
    $gc.Width = 34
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
    $rows = @(ConvertTo-AdRows @(Invoke-Remote (Get-DcName) $script:sbAdResolve @($list, $Classes)))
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
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $Rows.Count) { throw 'Select something to delete.' }
    $label = Get-RowsLabel $Rows
    $q = if ($Rows.Count -eq 1) { "Are you sure you want to delete $label?" } else { "Are you sure you want to delete $label" }
    if (-not (Confirm-Action $q 'Active Directory Domain Services')) { return }
    $dc = Get-DcName
    $byDN = @{}
    foreach ($r in $Rows) { $byDN[[string]$r.DN] = $r }
    $done = New-Object Collections.ArrayList
    $failed = New-Object Collections.ArrayList
    $collect = {
        param($Results)
        $nested = @()
        foreach ($x in @($Results)) {
            $row = $byDN[[string]$x.DN]
            switch ($x.Result) {
                'Deleted'     { Write-Audit "Deleted $($row.TypeText) $($x.DN)"; [void]$done.Add($row) }
                'HasChildren' { $nested += $row }
                default       { [void]$failed.Add("$($row.Name): $($x.Error)") }
            }
        }
        $nested
    }
    try {
        # One round trip for all of them; containers that still hold objects come back for a second question.
        $nested = @(& $collect @(Invoke-Remote $dc $script:sbAdDelete @(@($Rows | ForEach-Object { [string]$_.DN }), $false)))
        if ($nested.Count) {
            $what = if ($nested.Count -eq 1) { "'$($nested[0].Name)' contains" } else { "These $($nested.Count) containers contain" }
            $names = if ($nested.Count -gt 1) { "`n`n" + (($nested | Select-Object -First 15 | ForEach-Object { $_.Name }) -join "`n") } else { '' }
            if (Confirm-Action "$what other objects.$names`n`nDelete them and everything in them? This cannot be undone." 'Delete subtree') {
                [void](& $collect @(Invoke-Remote $dc $script:sbAdDelete @(@($nested | ForEach-Object { [string]$_.DN }), $true)))
            }
        }
    }
    finally {
        if ($done.Count) { Update-AfterChange $done.ToArray(); Set-Status "Deleted $($done.Count) object(s)." }
    }
    if ($failed.Count) { throw "Could not delete $($failed.Count) object(s):`n`n$(($failed | Select-Object -First 15) -join "`n")" }
}

function Move-AdRows([object[]]$Rows, [string]$TargetDN, [string]$TargetName, [switch]$Confirm) {
    $Rows = @($Rows | Where-Object { $null -ne $_ })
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
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $Rows.Count) { throw 'Select one or more objects first.' }
    [void](Invoke-Remote (Get-DcName) $script:sbAdAction @($Action, @($Rows | ForEach-Object { $_.DN }), $null))
    Write-Audit "${Action}: $(($Rows | ForEach-Object { $_.Name }) -join ', ')"
    $past = switch ($Action) { 'Enable' { 'enabled' } 'Disable' { 'disabled' } 'Unlock' { 'unlocked' } default { $Action } }
    Update-AdView
    $msg = if ($Rows.Count -eq 1) { "Object $($Rows[0].Name) has been $past." } else { "$($Rows.Count) objects have been $past." }
    Set-Status $msg
    if ($Action -ne 'Unlock') { Show-Message $msg }
}

function Reset-AdPasswordDialog([object[]]$Rows) {
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $Rows.Count) { throw 'Select one or more objects first.' }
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
    Show-Message 'The password has been changed.'
}

function Add-AdRowsToGroup([object[]]$Rows) {
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $Rows.Count) { throw 'Select one or more objects first.' }
    $groups = @(Show-SelectObjects -Title 'Select Groups' -Classes 'group')
    if (-not $groups.Count) { return }
    [void](Invoke-Remote (Get-DcName) $script:sbAdAction @('AddToGroup', @($Rows | ForEach-Object { $_.DN }), @($groups | ForEach-Object { $_.DN })))
    Write-Audit "Added $(($Rows | ForEach-Object { $_.Name }) -join ', ') to $(($groups | ForEach-Object { $_.Name }) -join ', ')"
    Show-Message 'The Add to Group operation was successfully completed.'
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
# ISO 3166 numeric codes (AD's countryCode attribute) for the countries most often used.
$script:CountryCodes = @{
    US = 840; CA = 124; MX = 484; GB = 826; IE = 372; DE = 276; FR = 250; NL = 528; BE = 56; LU = 442; CH = 756; AT = 40
    ES = 724; PT = 620; IT = 380; DK = 208; SE = 752; NO = 578; FI = 246; IS = 352; PL = 616; CZ = 203; SK = 703; HU = 348
    RO = 642; BG = 100; GR = 300; TR = 792; IL = 376; AE = 784; SA = 682; ZA = 710; EG = 818; NG = 566; KE = 404
    IN = 356; PK = 586; CN = 156; HK = 344; TW = 158; JP = 392; KR = 410; SG = 702; MY = 458; TH = 764; VN = 704; PH = 608
    ID = 360; AU = 36; NZ = 554; BR = 76; AR = 32; CL = 152; CO = 170; PE = 604; UA = 804; RU = 643; PR = 630; CR = 188
}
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
        if ($x.PSObject.Properties['Link']) { [void]$links[[string]$x.Link].Add($x) }
        else { $A[[string]$x.A] = [string]$x.V; $M[[string]$x.A] = [bool]$x.M }
    }
    foreach ($l in $links.Values) { [void]@(ConvertTo-AdRows $l.ToArray()) }   # adds the icons in place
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
    $cb.IsEnabled = $Enabled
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
    $tb.IsReadOnly = $true; $tb.Background = '#0A000000'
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
    $grid.SelectionMode = 'Single'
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
    if ($Name -eq 'userAccountControl') { return '{0}   (0x{1:X})' -f $Raw, (ConvertTo-Int64 $Raw) }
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

# Names the AD module adds for convenience (not real attributes) and attributes the directory maintains itself.
# Writing them fails on the server, or (name, memberOf, protection) is done properly elsewhere in the dialog.
$script:ReadOnlyAttributes = @(
    'CanonicalName', 'Created', 'Modified', 'Deleted', 'LastKnownParent', 'ProtectedFromAccidentalDeletion', 'sDRightsEffective',
    'name', 'cn', 'distinguishedName', 'objectClass', 'objectCategory', 'objectGUID', 'objectSid', 'instanceType', 'isDeleted',
    'whenCreated', 'whenChanged', 'createTimeStamp', 'modifyTimeStamp', 'uSNCreated', 'uSNChanged', 'dSCorePropagationData',
    'nTSecurityDescriptor', 'memberOf', 'lastLogon', 'lastLogonTimestamp', 'logonCount', 'badPwdCount', 'badPasswordTime',
    'sAMAccountType', 'tokenGroups', 'msDS-User-Account-Control-Computed', 'msDS-UserPasswordExpiryTimeComputed', 'primaryGroupToken')

function Assert-EditableAttribute([string]$Name) {
    if ($Name -and $Name -in $script:ReadOnlyAttributes) {
        $hint = switch ($Name) {
            { $_ -in 'name', 'cn' } { ' Use Rename in the list instead.' }
            'memberOf' { ' Use the Member Of tab instead.' }
            'ProtectedFromAccidentalDeletion' { ' Use the Object tab instead.' }
            default { '' }
        }
        throw "$Name is maintained by Active Directory and cannot be edited here.$hint"
    }
}

function Edit-PropAttribute($Ctx) {
    $st = $Ctx.State
    $cur = $Ctx.Grid.SelectedItem
    $name = if ($cur) { [string]$cur.Attribute } else { '' }
    $value = if ($name -and $st.AttrEdits.ContainsKey($name)) { [string]$st.AttrEdits[$name] } elseif ($name) { [string]$st.A[$name] } else { '' }
    if ($value -match '^\(binary') { throw 'Binary attributes cannot be edited here.' }
    Assert-EditableAttribute $name
    $r = Show-InputDialog -Title 'Attribute Editor' -FieldWidth 380 -Note ('Changes are saved when you click OK or Apply. ' +
        'For a multi-valued attribute put one value per line. Leave the value empty to clear the attribute. You can also type the name of an attribute that has no value yet.') -Fields @(
        @{ Name = 'Name'; Label = 'Attribute:'; Default = $name },
        @{ Name = 'Value'; Label = 'Value:'; Type = 'Multiline'; Default = $value })
    if (-not $r) { return }
    $n = $r.Name.Trim()
    if (-not $n) { throw 'The attribute name is required.' }
    Assert-EditableAttribute $n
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
    $note.TextWrapping = 'Wrap'; $note.Margin = '0,0,0,8'; $note.Foreground = '#9E000000'
    $note.Text = ('The primary SMTP address is the reply address people see; the other SMTP addresses are aliases that also receive mail. ' +
        'Making an address primary also updates the E-mail field on the General tab. Changes are saved when you click OK or Apply.')
    [Windows.Controls.DockPanel]::SetDock($note, 'Top'); [void]$dock.Children.Add($note)

    $grid = New-Object Windows.Controls.DataGrid
    $grid.AutoGenerateColumns = $false; $grid.IsReadOnly = $true; $grid.CanUserAddRows = $false; $grid.HeadersVisibility = 'Column'
    $grid.SelectionMode = 'Extended'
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
            Prefix  = $prefix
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
        # An edited entry keeps its exact prefix (for SIP/X500 etc. upper case also means "primary of that type");
        # a new one is written in upper case.
        if (-not ($Replace -and $Replace.StartsWith("${Type}:", [StringComparison]::Ordinal))) { $Type = $Type.ToUpperInvariant() }
        [void]$Ctx.List.Add($(if ($isSmtp) { "smtp:$Address" } else { "${Type}:$Address" }))
        Repair-ProxyPrimary $Ctx
    }
}

# After an address is removed or changed away from SMTP: if no primary SMTP address is left, promote the
# first remaining SMTP address, or clear the E-mail field when there is none.
function Repair-ProxyPrimary($Ctx) {
    $smtp = @($Ctx.List | Where-Object { $_ -like 'smtp:*' })
    if ($smtp.Count -and -not @($smtp | Where-Object { $_.StartsWith('SMTP:', [StringComparison]::Ordinal) }).Count) {
        Set-ProxyPrimary $Ctx $smtp[0].Substring(5)
        return
    }
    if (-not $smtp.Count) {
        $mail = @($Ctx.State.Bindings | Where-Object { $_.Kind -eq 'Attr' -and $_.Attr -eq 'mail' })[0]
        if ($mail) { $mail.Control.Text = '' }
    }
    Update-ProxyGrid $Ctx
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
    Repair-ProxyPrimary $Ctx
}

function Add-ProxyAddressDialog($Ctx, $Row) {
    $editing = [bool]$Row
    $hasPrimary = @($Ctx.List | Where-Object { $_.StartsWith('SMTP:', [StringComparison]::Ordinal) }).Count -gt 0
    $r = Show-InputDialog -Title $(if ($editing) { 'Edit E-mail Address' } else { 'New E-mail Address' }) -Fields @(
        @{ Name = 'Type'; Label = 'Type:'; Type = 'Combo'; Editable = $true; Items = @('SMTP', 'SIP', 'X500', 'X400'); Default = $(if ($editing) { $Row.Type } else { 'SMTP' }) },
        @{ Name = 'Address'; Label = 'Address:'; Default = $(if ($editing) { $Row.Address } else { '' }) },
        @{ Name = 'Primary'; Label = 'Make this the primary SMTP address'; Type = 'Check'; Default = $(if ($editing) { [bool]$Row.Primary } else { -not $hasPrimary }) })
    if (-not $r) { return }
    $type = $r.Type.Trim().TrimEnd(':')
    # Keep an existing entry's prefix exactly (sip: vs SIP:); a new or changed type is written in upper case.
    $type = if ($editing -and $type -ieq $Row.Type -and $Row.Prefix) { $Row.Prefix } else { $type.ToUpperInvariant() }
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
        $tb.IsReadOnly = $true; $tb.Background = '#0A000000'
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
    $n.TextWrapping = 'Wrap'; $n.Foreground = '#9E000000'; $n.Margin = '0,10,0,0'
    Add-PropRow $p $null $n
    [void]$Tabs.Items.Add($p.Tab)
}

# Copies a secret so Windows keeps it out of clipboard history and cloud clipboard sync, then clears it
# after 30 seconds unless something else has been copied since.
function Set-SecretClipboard([string]$Text) {
    $data = New-Object Windows.DataObject
    $data.SetData([Windows.DataFormats]::UnicodeText, $Text)
    $zero = { New-Object IO.MemoryStream(, [byte[]](0, 0, 0, 0)) }
    $data.SetData('ExcludeClipboardContentFromMonitorProcessing', (& $zero))
    $data.SetData('CanIncludeInClipboardHistory', (& $zero))
    $data.SetData('CanUploadToCloudClipboard', (& $zero))
    # The clipboard can be briefly locked by another program.
    for ($i = 0; ; $i++) {
        try { [Windows.Clipboard]::SetDataObject($data, $true); break }
        catch [Runtime.InteropServices.COMException] { if ($i -ge 9) { throw 'The clipboard is in use by another program. Try again.' }; Start-Sleep -Milliseconds 50 }
    }
    if ($script:ClipTimer) { $script:ClipTimer.Stop() }
    $script:ClipTimer = New-Object Windows.Threading.DispatcherTimer
    $script:ClipTimer.Interval = [TimeSpan]::FromSeconds(30)
    $script:ClipTimer.Tag = $Text
    $script:ClipTimer.Add_Tick({
        param($sender, $e)
        $sender.Stop()
        try { if ([Windows.Clipboard]::ContainsText() -and [Windows.Clipboard]::GetText() -ceq $sender.Tag) { [Windows.Clipboard]::Clear() } } catch { }
        $sender.Tag = $null
    })
    $script:ClipTimer.Start()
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
            Set-SecretClipboard $Ctx.Boxes.Password.Text
            Write-Audit "Copied LAPS password of $($st.A['name'])"
            Set-Status 'LAPS password copied. The clipboard is cleared in 30 seconds.'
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
    $suf.IsEditable = $true; $suf.Width = 170
    foreach ($s in Get-UpnSuffixes) { [void]$suf.Items.Add($s) }
    $suf.Text = if ($at -ge 0) { $upn.Substring($at + 1) } else { @(Get-UpnSuffixes)[0] }
    [Windows.Controls.DockPanel]::SetDock($suf, 'Right')
    $atLbl = New-Object Windows.Controls.TextBlock
    $atLbl.Text = '@'; $atLbl.Margin = '4,0,4,0'; $atLbl.VerticalAlignment = 'Center'
    [Windows.Controls.DockPanel]::SetDock($atLbl, 'Right')
    $pre = New-Object Windows.Controls.TextBox
    $pre.Text = if ($at -ge 0) { $upn.Substring(0, $at) } else { $upn }
    [void]$dp.Children.Add($suf); [void]$dp.Children.Add($atLbl); [void]$dp.Children.Add($pre)
    [void]$State.Bindings.Add(@{ Kind = 'UPN'; Prefix = $pre; Suffix = $suf; Orig = $upn })
    Add-PropRow $p 'User logon name:' $dp

    $dp2 = New-Object Windows.Controls.DockPanel
    $nb = New-Object Windows.Controls.TextBlock
    $nb.Text = "$(Get-NetBiosName)\"; $nb.VerticalAlignment = 'Center'; $nb.Margin = '0,0,4,0'
    [Windows.Controls.DockPanel]::SetDock($nb, 'Left')
    $sam = New-Object Windows.Controls.TextBox
    $sam.Text = [string]$A['sAMAccountName']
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
                # Compare like with like, so a stored value with stray spaces is not rewritten on every OK.
                $new = if ($b.Multi) { $b.Control.Text } else { $b.Control.Text.Trim() }
                $orig = if ($b.Multi) { [string]$b.Orig } else { ([string]$b.Orig).Trim() }
                if ($new -cne $orig) {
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
                        # countryCode is a number; when it is not known, clear it rather than leave the old country's code.
                        if ($script:CountryCodes.ContainsKey($Matches[2])) { $rep.countryCode = [int]$script:CountryCodes[$Matches[2]] }
                        elseif ($State.A.ContainsKey('countryCode')) { [void]$clr.Add('countryCode') }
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
                    if ($b.OrigNever -or $d.Date -ne $b.OrigDate) {
                        # "End of" the day = midnight at the start of the next day, local time on this PC (as ADUC does).
                        $end = New-Object DateTime($d.Year, $d.Month, $d.Day, 0, 0, 0, [DateTimeKind]::Local)
                        $flags.AccountExpires = $end.AddDays(1).ToFileTime()
                        [void]$changedNames.Add('accountExpires')
                    }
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

    $parts = @()
    if ($changedNames.Count) { $parts += "changed $(($changedNames | Select-Object -Unique) -join ', ')" }
    if ($addMO.Count) { $parts += "added to $(($State.Pending.memberOf.Adds | ForEach-Object { $_.Name }) -join ', ')" }
    if ($delMO.Count) { $parts += "removed from $(($delMO | ForEach-Object { Get-CNFromDN $_ }) -join ', ')" }
    if ($addM.Count) { $parts += "added members $(($State.Pending.member.Adds | ForEach-Object { $_.Name }) -join ', ')" }
    if ($delM.Count) { $parts += "removed members $(($delM | ForEach-Object { Get-CNFromDN $_ }) -join ', ')" }

    try { [void](Invoke-Remote (Get-DcName) $script:sbAdSave @($State.DN, $rep, [string[]]$clr.ToArray(), $flags, $addMO, $delMO, $addM, $delM)) }
    catch {
        # The save runs in steps, so part of it may already be in AD: record what was attempted.
        if ($_.Exception -isnot [OperationCanceledException]) {
            Write-Audit "Properties of $($State.DN): FAILED, may be partly applied ($($_.Exception.Message)): tried to $($parts -join '; ')"
            $State.Changed = $true
        }
        throw
    }
    Write-Audit "Properties of $($State.DN): $($parts -join '; ')"
    $State.Changed = $true
    $true
}

function Show-AdObjectProperties {
    param([string]$DN, [string]$StartTab)
    $state = @{ DN = $DN; Changed = $false; StartTab = $StartTab; TabIndex = 0 }
    Initialize-AdPropState $state
    $w = New-DialogWindow 'Properties'
    $w.Width = 620; $w.Height = 720; $w.MinWidth = 500; $w.MinHeight = 500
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
    if ($Glyph) { $mi.Icon = New-GlyphText ([string][char]$Glyph) '#9E000000' 14 }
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
    $m = New-ContextMenu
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
        if (-not @($classes | Where-Object { $_ -ne 'computer' }).Count) {
            [void]$m.Items.Add((New-CtxItem 'Update Group Policy...' { param($c) Invoke-GpUpdateOnComputers $c.Rows } $ctx 0xE895))
        }
        if ($one -and $r.Class -in 'organizationalUnit', 'domainDNS') {
            [void]$m.Items.Add((New-CtxItem 'Group Policy...' { param($c) Show-GpInheritanceWindow $c.Rows[0].DN $c.Rows[0].Name } $ctx 0xE8A5))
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
    $m = New-ContextMenu
    [void]$m.Items.Add((New-CtxNewMenu $row.DN $row.Name))
    [void]$m.Items.Add((New-CtxItem 'Find...' { param($c) [void]$ui.txtAdFind.Focus() } $ctx 0xE721))
    [void]$m.Items.Add((New-CtxItem 'Refresh' { param($c) Reset-AdTreeItem (Find-AdTreeItem $c.Rows[0].DN); Update-AdView } $ctx 0xE72C))
    if ($row.Class -in 'organizationalUnit', 'domainDNS') {
        [void]$m.Items.Add((New-CtxItem 'Group Policy...' { param($c) Show-GpInheritanceWindow $c.Rows[0].DN $c.Rows[0].Name } $ctx 0xE8A5))
    }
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
    $rows = @(ConvertTo-Rows @(Invoke-Remote (Get-DnsServerName) $script:sbDnsZones))
    $ui.gridZones.ItemsSource = $rows
    Set-Status "$($rows.Count) DNS zone(s) on $(Get-DnsServerName)."
}

function Update-DnsRecords {
    $z = $ui.gridZones.SelectedItem
    if (-not $z) { return }
    Set-Status "Loading records in $($z.Zone) ..."
    $script:DnsRecords = @(ConvertTo-Rows @(Invoke-Remote (Get-DnsServerName) $script:sbDnsRecords @($z.Zone)))
    Update-DnsView
    Set-Status "$($script:DnsRecords.Count) record(s) in $($z.Zone)."
}

function Update-DnsView {
    $t = $ui.txtDnsFilter.Text.Trim()
    $type = [string]$ui.cmbDnsType.SelectedItem
    $rows = @($script:DnsRecords)
    $ic = [StringComparison]::OrdinalIgnoreCase
    if ($type -and $type -ne 'All') { $rows = $rows.Where({ [string]$_.Type -eq $type }) }
    if ($t) { $rows = $rows.Where({ ([string]$_.Name).IndexOf($t, $ic) -ge 0 -or ([string]$_.Data).IndexOf($t, $ic) -ge 0 }) }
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
    $recs = @($sel | ForEach-Object { @{ Name = [string]$_.Name; Type = [string]$_.Type; Data = [string]$_.Data } })
    $results = @(Invoke-Remote (Get-DnsServerName) $script:sbDnsRemove @($zone, $recs))
    $failed = @()
    foreach ($x in $results) {
        if ($x.Ok) { Write-Audit "DNS delete $($x.Type) $($x.Name).$zone ($($x.Data))" }
        else { $failed += "$($x.Name) $($x.Type) $($x.Data): $($x.Error)" }
    }
    Update-DnsRecords
    if ($failed.Count) { throw "Could not delete $($failed.Count) record(s):`n`n$(($failed | Select-Object -First 15) -join "`n")" }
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
    $rows = @(ConvertTo-Rows @(Invoke-Remote $srv $script:sbDhcpScopes))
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
    $script:Leases = @(ConvertTo-Rows @(Invoke-Remote $srv $script:sbDhcpLeases @($sc.ScopeId, $null)))
    Update-LeaseView
    $ui.gridRes.ItemsSource = @(ConvertTo-Rows @(Invoke-Remote $srv $script:sbDhcpReservations @($sc.ScopeId)))
    Set-Status "Scope $($sc.ScopeId) ($($sc.Name)): $($script:Leases.Count) lease(s), $(@($ui.gridRes.ItemsSource).Count) reservation(s)."
}

function Update-LeaseView {
    $t = $ui.txtLeaseFilter.Text.Trim()
    $rows = @($script:Leases)
    if ($t) {
        $mac = $t -replace '[:\.\-]', ''
        $ic = [StringComparison]::OrdinalIgnoreCase
        $rows = $rows.Where({
            ([string]$_.IPAddress).IndexOf($t, $ic) -ge 0 -or ([string]$_.HostName).IndexOf($t, $ic) -ge 0 -or
            ($mac -and ([string]$_.ClientId).Replace('-', '').IndexOf($mac, $ic) -ge 0)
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

function ConvertTo-DhcpItem($Row) {
    @{
        IPAddress = [string]$Row.IPAddress; ScopeId = [string]$Row.ScopeId; ClientId = [string]$Row.ClientId
        Name = [string]$(if ($Row.PSObject.Properties['HostName']) { $Row.HostName } else { $Row.Name }); Description = [string]$Row.Description
    }
}

# Runs one lease/reservation action on many rows in a single call. $Describe turns a row into audit text.
# If the server cannot replicate a failover scope to its partner, the same change is made on the partner
# directly (this PC can reach it with the same credentials; the server itself often cannot).
function Invoke-DhcpBatch([string]$Action, [object[]]$Rows, [scriptblock]$Describe) {
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    $items = @($Rows | ForEach-Object { ConvertTo-DhcpItem $_ })
    $byIP = @{}
    foreach ($r in $Rows) { $byIP[[string]$r.IPAddress] = $r }
    $failed = @(); $warn = @(); $ok = 0; $partners = @{}
    foreach ($x in @(Invoke-Remote (Get-DhcpServerName) $script:sbDhcpBatch @($Action, $items, $false))) {
        if ($x.IP) {
            if ($x.Ok) { $ok++; Write-Audit "DHCP $(& $Describe $byIP[$x.IP])" } else { $failed += "$($x.IP): $($x.Text)" }
        }
        elseif ($x.Ok) { Write-Log $x.Text }
        elseif ($x.Partner) { $partners[$x.Partner] = @($partners[$x.Partner]) + @($x.ScopeId) | Where-Object { $_ } }
        else { $warn += $x.Text }
    }
    foreach ($partner in @($partners.Keys)) {
        # On the partner a lease becomes a plain reservation with the same address, MAC and name.
        $pAction = if ($Action -eq 'LeaseToReservation') { 'AddReservation' } else { $Action }
        $pItems = @($items | Where-Object { @($partners[$partner]) -contains $_.ScopeId -and $byIP.ContainsKey($_.IPAddress) })
        try {
            $bad = @(Invoke-Remote $partner $script:sbDhcpBatch @($pAction, $pItems, $true) | Where-Object { -not $_.Ok -and $_.Text -notmatch 'already exists|does not exist|not found' })
            if ($bad.Count) { $warn += "Failover partner ${partner}: $(($bad | ForEach-Object { "$($_.IP): $($_.Text)" }) -join '; ')" }
            else { Write-Log "Made the same change on failover partner $partner." }
        }
        catch { $warn += "Could not update failover partner ${partner}: $($_.Exception.Message)" }
    }
    if ($warn.Count) {
        Write-Log "WARNING: $($warn -join ' | ')"
        Show-Message "The change was made, but the failover partner may not have it:`n`n$($warn -join "`n`n")`n`nUse 'Replicate to failover partner' or the DHCP console to sync it.", 'Failover partner' 'Warning'
    }
    if ($failed.Count) { throw "$($failed.Count) of $($Rows.Count) failed:`n`n$(($failed | Select-Object -First 15) -join "`n")" }
    $ok
}

function Convert-LeasesToReservations([object[]]$Rows) {
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $Rows.Count) { throw 'Select one or more leases first.' }
    $n = Invoke-DhcpBatch 'LeaseToReservation' $Rows { param($l) "reserve $($l.IPAddress) for $($l.ClientId) ($($l.HostName))" }
    Set-Status "Created $n reservation(s)."
}

function Remove-Leases([object[]]$Rows) {
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $Rows.Count) { throw 'Select one or more leases first.' }
    if (-not (Confirm-Action "Delete $($Rows.Count) lease(s)?`n`n$(($Rows | Select-Object -First 20 | ForEach-Object { "$($_.IPAddress)  $($_.HostName)" }) -join "`n")")) { return $false }
    $n = Invoke-DhcpBatch 'RemoveLease' $Rows { param($l) "delete lease $($l.IPAddress) ($($l.HostName))" }
    Set-Status "Deleted $n lease(s)."
}

function Add-DhcpReservationFromDialog {
    $sc = Get-SelectedScope
    $r = Show-InputDialog -Title "Add reservation in $($sc.ScopeId)" -Fields @(
        @{ Name = 'IPAddress'; Label = 'IP address' },
        @{ Name = 'ClientId'; Label = 'MAC address'; ToolTip = 'For example 00-11-22-33-44-55' },
        @{ Name = 'Name'; Label = 'Name' },
        @{ Name = 'Description'; Label = 'Description' })
    if (-not $r) { return }
    # Any common MAC format: 00-11-22-33-44-55, 00:11:22:33:44:55, 0011.2233.4455 or 001122334455.
    $hex = ($r.ClientId.Trim() -replace '[:\.\-\s]', '').ToLower()
    $mac = if ($hex -match '^[0-9a-f]{12}$') { ($hex -split '(..)' | Where-Object { $_ }) -join '-' } else { $r.ClientId.Trim() }
    if (-not $r.IPAddress.Trim() -or -not $mac) { throw 'IP address and MAC address are required.' }
    $row = [pscustomobject]@{ ScopeId = $sc.ScopeId; IPAddress = $r.IPAddress.Trim(); ClientId = $mac; Name = $r.Name.Trim(); Description = $r.Description.Trim() }
    try { [void](Invoke-DhcpBatch 'AddReservation' @($row) { param($x) "add reservation $($x.IPAddress) -> $($x.ClientId) ($($x.Name))" }) }
    finally { Update-DhcpScopeDetail }
}
#endregion

#region Group Policy tab ----------------------------------------------------------------------------
$script:GpoStatusNames = [ordered]@{
    AllSettingsEnabled       = 'Enabled'
    UserSettingsDisabled     = 'User settings disabled'
    ComputerSettingsDisabled = 'Computer settings disabled'
    AllSettingsDisabled      = 'All settings disabled'
}
$script:GpPermNames = @{
    GpoRead = 'Read'; GpoApply = 'Read, Apply (security filtering)'; GpoEdit = 'Edit settings'
    GpoEditDeleteModifySecurity = 'Edit settings, delete, modify security'; GpoCustom = 'Custom'; None = 'None'
}
# Default Domain Policy and Default Domain Controllers Policy: every domain needs them.
$script:GpoBuiltIn = @('31B2F340-016D-11D2-945F-00C04FB984F9', '6AC1786C-016F-11D2-945F-00C04FB984F9')
$script:Gpos = @()          # GPO rows from the DC
$script:GpLinks = @()       # every link of every GPO
$script:GpDomain = $null    # @{ DN; DNSRoot }
$script:GpDetailFor = $null # Id whose permissions are shown
$script:GpInfo = $null      # owner/comment/SYSVOL versions of that GPO
$script:GpKeepId = $null    # GPO to select after the next reload
$script:GpLoading = $false
$script:GpoById = @{}       # Id -> GPO row
$script:GpOuKids = @{}      # parent DN (lower case) -> child OU rows, by name
$script:GpOus = @{}         # DN (lower case) -> OU row
$script:GpLinksAt = @{}     # target DN (lower case) -> links there, by link order
$script:GpWmi = @()         # WMI filter rows
$script:GpBuilding = $false # the tree is being rebuilt: ignore its selection events
$script:GpExpandKeys = $null
$script:GpReportFor = $null # "Id|Modified" of the report file made last

function New-FrozenBrush([string]$Color) {
    $b = New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($Color))
    $b.Freeze()
    $b
}
$script:GpBrushes = @{ On = (New-FrozenBrush '#2B6CB0'); Part = (New-FrozenBrush '#C9921A'); Off = (New-FrozenBrush '#9AA5B1') }

function Get-GpServerName {
    if ($script:Svc.GP.State -eq 'On' -and $script:Svc.GP.Server) { return $script:Svc.GP.Server }
    Get-DcName
}

# "OU=Sales,OU=Staff,DC=contoso,DC=com" -> "contoso.com/Staff/Sales"
function ConvertTo-CanonicalPath([string]$DN) {
    $parts = @(Split-DN $DN)
    $dom = @($parts | Where-Object { $_ -match '^DC=' } | ForEach-Object { $_.Substring(3) }) -join '.'
    $rest = @($parts | Where-Object { $_ -notmatch '^DC=' } | ForEach-Object { ($_ -replace '^[^=]+=', '') -replace '\\(.)', '$1' })
    [array]::Reverse($rest)
    (@($dom) + $rest | Where-Object { $_ }) -join '/'
}

function Get-GpoLinksOf([string]$Id) { @($script:GpLinks.Where({ $_.GpoId -eq $Id }) | Sort-Object Location) }

function Get-GpDnKey([string]$DN) { $DN.ToLowerInvariant() }

function Update-GpoList {
    $srv = Get-GpServerName
    Set-Status "Loading Group Policy Objects from $srv ..."
    $all = @(ConvertTo-Rows @(Invoke-Remote $srv $script:sbGpoList))
    $script:GpDomain = @($all.Where({ $_.Kind -eq 'Domain' }))[0]
    $script:GpLinks = @($all.Where({ $_.Kind -eq 'Link' }))
    # Indexes for the tree: OUs by parent, links by where they are.
    $script:GpOus = @{}; $script:GpOuKids = @{}; $script:GpLinksAt = @{}
    foreach ($o in @($all.Where({ $_.Kind -eq 'Ou' }) | Sort-Object Name)) {
        $script:GpOus[(Get-GpDnKey $o.DN)] = $o
        $pk = Get-GpDnKey (Get-ParentDN $o.DN)
        if (-not $script:GpOuKids.ContainsKey($pk)) { $script:GpOuKids[$pk] = New-Object Collections.ArrayList }
        [void]$script:GpOuKids[$pk].Add($o)
    }
    foreach ($l in @($script:GpLinks | Sort-Object { [int]$_.Order })) {
        $leaf = if ($l.Location -like 'Site: *') { $l.Location } else { @(([string]$l.Location).Split('/'))[-1] }
        $l.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('Leaf', $leaf))
        $tk = Get-GpDnKey $l.Target
        if (-not $script:GpLinksAt.ContainsKey($tk)) { $script:GpLinksAt[$tk] = New-Object Collections.ArrayList }
        [void]$script:GpLinksAt[$tk].Add($l)
    }
    $count = @{}
    foreach ($l in $script:GpLinks) { $count[$l.GpoId] = 1 + [int]$count[$l.GpoId] }
    $glyph = [string][char]0xE8A5
    $gpos = @($all.Where({ $_.Kind -eq 'Gpo' }) | Sort-Object Name)
    foreach ($g in $gpos) {
        $n = [int]$count[$g.Id]
        $brush = if ($g.StatusCode -eq 3 -or $n -eq 0) { $script:GpBrushes.Off } elseif ($g.StatusCode) { $script:GpBrushes.Part } else { $script:GpBrushes.On }
        $props = $g.PSObject.Properties
        $props.Add([Management.Automation.PSNoteProperty]::new('Links', $n))
        $props.Add([Management.Automation.PSNoteProperty]::new('Dim', $(if ($g.StatusCode -eq 3) { 'Y' } else { '' })))
        $props.Add([Management.Automation.PSNoteProperty]::new('Glyph', $glyph))
        $props.Add([Management.Automation.PSNoteProperty]::new('GlyphColor', $brush))
    }
    $script:Gpos = $gpos
    $script:GpoById = @{}
    foreach ($g in $gpos) { $script:GpoById[$g.Id] = $g }
    $script:GpWmi = @($all.Where({ $_.Kind -eq 'Wmi' }) | Sort-Object Name)
    foreach ($w in $script:GpWmi) {
        $used = @($gpos.Where({ $_.WmiId -eq $w.Id }) | ForEach-Object { $_.Name }) -join ', '
        $w.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('UsedBy', $used))
    }
    # Stay where we were; after New / Copy / Import on a GPO, go to the new one.
    $keep = Get-GpNodeKey
    if ($script:GpKeepId -and ($keep -like 'gpo|*' -or $keep -eq 'gpos')) { $keep = "gpo|$($script:GpKeepId)" }
    Update-GpoView
    Initialize-GpTree $keep
    Set-Status "$($gpos.Count) Group Policy Objects and $($script:GpLinks.Count) links in $($script:GpDomain.DNSRoot) (from $srv)."
}

function Update-GpoView {
    $sel = $ui.gridGpo.SelectedItem
    $keep = if ($script:GpKeepId) { $script:GpKeepId } elseif ($sel) { $sel.Id } else { $null }
    $script:GpKeepId = $null
    $rows = @($script:Gpos)
    $t = $ui.txtGpFilter.Text.Trim()
    if ($t) { $ic = [StringComparison]::OrdinalIgnoreCase; $rows = @($rows.Where({ ([string]$_.Name).IndexOf($t, $ic) -ge 0 })) }
    if ($ui.chkGpUnlinked.IsChecked) { $rows = @($rows.Where({ $_.Links -eq 0 })) }
    $ui.gridGpo.ItemsSource = $rows
    if ($keep) {
        $hit = @($rows.Where({ $_.Id -eq $keep }, 'First'))
        if ($hit.Count) { $ui.gridGpo.SelectedItem = $hit[0]; $ui.gridGpo.ScrollIntoView($hit[0]) }
    }
    $ui.txtGpCount.Text = if ($rows.Count -eq $script:Gpos.Count) { "$($rows.Count) GPOs in $($script:GpDomain.DNSRoot)" } else { "$($rows.Count) of $($script:Gpos.Count) GPOs" }
}

# The GPO being worked on: the GPO or link picked in the tree, or the row picked in a list on the right.
function Get-CurrentGpo {
    $it = $ui.treeGp.SelectedItem
    if ($it -isnot [Windows.Controls.TreeViewItem]) { return }
    switch ($it.Tag.Kind) {
        { $_ -in 'Gpo', 'Link' } { return $script:GpoById[$it.Tag.Id] }
        'Gpos' { return $ui.gridGpo.SelectedItem }
        'Som'  { $r = $ui.gridGpSomLinks.SelectedItem; if ($r) { return $script:GpoById[$r.Id] } }
    }
}

function Get-SelectedGpo {
    $g = Get-CurrentGpo
    if ($g) { return $g }
    $it = $ui.treeGp.SelectedItem
    if ($it -is [Windows.Controls.TreeViewItem] -and $it.Tag.Kind -eq 'Link') { throw "This link points to a GPO that does not exist any more ({$($it.Tag.Id)}). Delete the link." }
    throw 'Select a Group Policy Object first.'
}

function Clear-GpoDetail {
    $ui.txtGpName.Text = 'Select a Group Policy Object.'; $ui.txtGpInfo.Text = ''; $ui.txtGpWmi.Text = ''
    $ui.gridGpLinks.ItemsSource = $null; $ui.gridGpFilter.ItemsSource = $null; $ui.gridGpPerm.ItemsSource = $null
    $ui.pnlGpDetails.Children.Clear(); $ui.pnlGpDetails.RowDefinitions.Clear()
    $script:GpLoading = $true
    try { $ui.cmbGpStatus.SelectedIndex = -1 } finally { $script:GpLoading = $false }
    $script:GpDetailFor = $null; $script:GpInfo = $null
}

function Set-GpDetailRows([object[]]$Pairs) {
    $g = $ui.pnlGpDetails
    $g.Children.Clear(); $g.RowDefinitions.Clear()
    if (-not $g.ColumnDefinitions.Count) {
        $c0 = New-Object Windows.Controls.ColumnDefinition; $c0.Width = [Windows.GridLength]::Auto
        [void]$g.ColumnDefinitions.Add($c0); [void]$g.ColumnDefinitions.Add((New-Object Windows.Controls.ColumnDefinition))
    }
    $i = 0
    foreach ($p in $Pairs) {
        $rd = New-Object Windows.Controls.RowDefinition; $rd.Height = [Windows.GridLength]::Auto
        [void]$g.RowDefinitions.Add($rd)
        $l = New-Object Windows.Controls.TextBlock
        $l.Text = $p[0]; $l.Foreground = '#9E000000'; $l.Margin = '0,3,16,4'; $l.VerticalAlignment = 'Top'
        $v = New-Object Windows.Controls.TextBox
        $v.Text = [string]$p[1]; $v.IsReadOnly = $true; $v.BorderThickness = '0'; $v.Background = 'Transparent'; $v.TextWrapping = 'Wrap'; $v.Margin = '0,0,0,2'
        [Windows.Controls.Grid]::SetRow($l, $i); [Windows.Controls.Grid]::SetRow($v, $i); [Windows.Controls.Grid]::SetColumn($v, 1)
        [void]$g.Children.Add($l); [void]$g.Children.Add($v)
        $i++
    }
}

function Format-GpVersion([int]$Ad, [string]$Sysvol) {
    if (-not $Sysvol -or $Sysvol -eq '?') { return "$Ad" }
    if ([string]$Ad -eq $Sysvol) { return "$Ad (AD and SYSVOL match)" }
    "AD $Ad, SYSVOL $Sysvol - not in sync yet (replication may still be running)"
}

# Shows the selected GPO. Links come from the list already loaded; permissions and owner need one call,
# made only when a different GPO is selected (or -Force after a change).
function Update-GpoDetail([switch]$Force, [switch]$LocalOnly) {
    if ($ui.pnlGpGpo.Visibility -ne 'Visible') { return }
    $g = Get-CurrentGpo
    if (-not $g) { Clear-GpoDetail; return }
    $ui.txtGpName.Text = $g.Name
    $ui.txtGpInfo.Text = "$($g.Status)  -  $($g.Links) link(s)  -  modified $($g.Modified)"
    $links = @(Get-GpoLinksOf $g.Id)
    $ui.gridGpLinks.ItemsSource = $links
    # Opened from a link in the tree: that link is selected.
    $it = $ui.treeGp.SelectedItem
    if ($it -is [Windows.Controls.TreeViewItem] -and $it.Tag.Kind -eq 'Link') {
        $hit = @($links.Where({ $_.Target -eq $it.Tag.DN }, 'First'))
        if ($hit.Count) { $ui.gridGpLinks.SelectedItem = $hit[0] }
    }
    $ui.txtGpWmi.Text = if ($g.WmiFilter) { "WMI filter: $($g.WmiFilter)" } else { 'WMI filter: none' }
    $script:GpLoading = $true
    try { $ui.cmbGpStatus.SelectedItem = $g.Status } finally { $script:GpLoading = $false }
    if ($LocalOnly -and $script:GpDetailFor -ne $g.Id) {
        # Another GPO: the owner, filtering and permissions follow in a moment.
        $ui.gridGpFilter.ItemsSource = $null; $ui.gridGpPerm.ItemsSource = $null; $script:GpInfo = $null
    }
    elseif (-not $LocalOnly -and ($Force -or $script:GpDetailFor -ne $g.Id)) {
        $script:GpDetailFor = $null
        try { $rows = @(ConvertTo-Rows @(Invoke-Remote (Get-GpServerName) $script:sbGpoDetail @($g.Id))) }
        catch {
            if ($_.Exception -is [OperationCanceledException]) { throw }
            if ($_.Exception.Message -match "'GroupPolicy'") { throw 'The Group Policy PowerShell module is not on this domain controller (install the Group Policy Management feature there).' }
            throw
        }
        $script:GpInfo = @($rows.Where({ $_.Kind -eq 'Info' }))[0]
        $perms = @($rows.Where({ $_.Kind -eq 'Perm' }) | Sort-Object Name)
        foreach ($p in $perms) {
            $txt = $script:GpPermNames[$p.Permission]; if (-not $txt) { $txt = $p.Permission }
            if ($p.Denied) { $txt = "Deny: $txt" }
            $p.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('Allowed', $txt))
            $kind = switch ($p.Type) { 'WellKnownGroup' { 'Built-in group' } 'Alias' { 'Local group' } default { $p.Type } }
            $p.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('TypeText', $kind))
        }
        $ui.gridGpFilter.ItemsSource = @($perms.Where({ $_.Permission -eq 'GpoApply' -and -not $_.Denied }))
        $ui.gridGpPerm.ItemsSource = $perms
        $script:GpDetailFor = $g.Id
    }
    $i = $script:GpInfo
    Set-GpDetailRows @(
        @('Name', $g.Name), @('Unique ID', "{$($g.Id)}"), @('Domain', $script:GpDomain.DNSRoot), @('Owner', $i.Owner),
        @('Created', $g.Created), @('Modified', $g.Modified),
        @('User version', (Format-GpVersion $g.UserVersion $i.UserSysvol)), @('Computer version', (Format-GpVersion $g.ComputerVersion $i.ComputerSysvol)),
        @('WMI filter', $(if ($g.WmiFilter) { $g.WmiFilter } else { 'none' })), @('Comment', $i.Comment))
}

function Invoke-GpoChange([string]$Action, [hashtable]$P, [string]$AuditText) {
    $out = @(Invoke-Remote (Get-GpServerName) $script:sbGpoChange @($Action, $P))
    Write-Audit "GPO $AuditText"
    $out
}

function Update-GpoListIfOn { if ($script:Svc.GP.State -eq 'On') { Update-GpoList } }

function New-GpoFromDialog([string]$LinkTo, [string]$LinkName) {
    $title = if ($LinkTo) { "New GPO linked to $LinkName" } else { 'New Group Policy Object' }
    $note = if ($LinkTo) { "Creates an empty GPO in $(if ($script:GpDomain) { $script:GpDomain.DNSRoot } else { 'the domain' }) and links it to $LinkName. Edit its settings afterwards." }
            else { 'Creates an empty GPO that is not linked anywhere yet, so it does nothing until you link it.' }
    $r = Show-InputDialog -Title $title -Note $note -Fields @(@{ Name = 'Name'; Label = 'Name' }, @{ Name = 'Comment'; Label = 'Comment (optional)' })
    if (-not $r) { return }
    $name = $r.Name.Trim()
    if (-not $name) { throw 'Enter a name.' }
    $id = [string]@(Invoke-GpoChange 'New' @{ Name = $name; Comment = $r.Comment.Trim(); LinkTo = $LinkTo } "create '$name'$(if ($LinkTo) { " linked to $LinkTo" })")[0]
    Write-Log "New GPO '$name' has ID {$id}."
    $script:GpKeepId = $id.ToUpper()
    if (-not $LinkTo) { Update-GpoListIfOn }   # the OU window reloads everything when it closes
    Set-Status "Created the GPO '$name'."
    $true
}

function Rename-GpoSelected {
    $g = Get-SelectedGpo
    $r = Show-InputDialog -Title 'Rename GPO' -Fields @(@{ Name = 'Name'; Label = 'New name'; Default = $g.Name })
    if (-not $r -or $r.Name.Trim() -eq $g.Name) { return }
    if (-not $r.Name.Trim()) { throw 'Enter a name.' }
    [void](Invoke-GpoChange 'Rename' @{ Id = $g.Id; Name = $r.Name.Trim() } "rename '$($g.Name)' to '$($r.Name.Trim())' ($($g.Id))")
    $script:GpKeepId = $g.Id
    Update-GpoList
}

function Copy-GpoSelected {
    $g = Get-SelectedGpo
    $r = Show-InputDialog -Title 'Copy GPO' -Note 'Makes a new GPO with the same settings and permissions. Links are not copied.' -Fields @(
        @{ Name = 'Name'; Label = 'Name of the copy'; Default = "Copy of $($g.Name)" })
    if (-not $r) { return }
    if (-not $r.Name.Trim()) { throw 'Enter a name.' }
    $id = [string]@(Invoke-GpoChange 'Copy' @{ Id = $g.Id; Name = $r.Name.Trim() } "copy '$($g.Name)' to '$($r.Name.Trim())'")[0]
    $script:GpKeepId = $id.ToUpper()
    Update-GpoList
}

function Set-GpoComment {
    $g = Get-SelectedGpo
    $cur = if ($script:GpInfo -and $script:GpDetailFor -eq $g.Id) { [string]$script:GpInfo.Comment } else { '' }
    $r = Show-InputDialog -Title "Comment for $($g.Name)" -Fields @(@{ Name = 'Text'; Label = 'Comment'; Type = 'Multiline'; Default = $cur })
    if (-not $r -or $r.Text -eq $cur) { return }
    [void](Invoke-GpoChange 'Comment' @{ Id = $g.Id; Text = $r.Text.Trim() } "comment of '$($g.Name)' set")
    Update-GpoDetail -Force
}

function Remove-GpoSelected {
    $g = Get-SelectedGpo
    if ($script:GpoBuiltIn -contains $g.Id) { throw "'$($g.Name)' is one of the two default GPOs every domain needs, so it cannot be deleted here." }
    $where = @(Get-GpoLinksOf $g.Id | ForEach-Object { "    $($_.Location)" })
    $msg = "Delete the GPO '$($g.Name)'?"
    if ($where.Count) { $msg += "`n`nIt is linked in $($where.Count) place(s), and those links are deleted too:`n$(($where | Select-Object -First 15) -join "`n")" }
    $msg += "`n`nThis cannot be undone. Use 'Back up...' on the Details tab first if you may want it back."
    if (-not (Confirm-Action $msg 'Delete Group Policy Object')) { return }
    [void](Invoke-GpoChange 'Delete' @{ Id = $g.Id } "delete '$($g.Name)' ($($g.Id))")
    Update-GpoList
    Set-Status "Deleted the GPO '$($g.Name)'."
}

function Set-GpoStatus($Gpo, [string]$StatusKey) {
    $text = $script:GpoStatusNames[$StatusKey]
    if (-not $text) { throw "Unknown status $StatusKey" }
    if ($Gpo.Status -eq $text) { return $true }
    $msg = "Set '$($Gpo.Name)' to: $text?"
    if ($Gpo.Links) { $msg += "`n`nIt is linked in $($Gpo.Links) place(s); computers pick this up at their next policy refresh." }
    if (-not (Confirm-Action $msg 'GPO status')) { return $false }
    [void](Invoke-GpoChange 'Status' @{ Id = $Gpo.Id; Status = $StatusKey } "status of '$($Gpo.Name)' set to $StatusKey")
    $script:GpKeepId = $Gpo.Id
    Update-GpoList
    $true
}

function Add-GpoLinkWithPicker {
    $g = Get-SelectedGpo
    $t = Show-ContainerPicker -Title 'Link GPO' -Note "Link '$($g.Name)' to:"
    if (-not $t) { return }
    if ($t.Class -notin 'organizationalUnit', 'domainDNS') { throw "GPOs can only be linked to the domain or to an organizational unit, not to '$($t.Name)'." }
    if (@($script:GpLinks.Where({ $_.GpoId -eq $g.Id -and $_.Target -eq $t.DN })).Count) { throw "'$($g.Name)' is already linked to $($t.Name)." }
    [void](Invoke-GpoChange 'Link' @{ Id = $g.Id; Target = $t.DN } "link '$($g.Name)' to $($t.DN)")
    $script:GpKeepId = $g.Id
    Update-GpoList
}

# A link as both views use it: which GPO, where (DN and readable), and its flags.
function New-GpLinkItem([string]$GpoId, [string]$GpoName, [string]$Target, [string]$Where, [string]$Enabled, [string]$Enforced) {
    [pscustomobject]@{ GpoId = $GpoId; GpoName = $GpoName; Target = $Target; Where = $Where; Enabled = $Enabled; Enforced = $Enforced }
}

# Flag: Enabled or Enforced. Several links are all switched the same way: on, unless all are on already.
function Switch-GpoLinkFlag([object[]]$Links, [string]$Flag) {
    $Links = @($Links | Where-Object { $null -ne $_ })
    if (-not $Links.Count) { throw 'Select one or more links first.' }
    $new = if (@($Links | Where-Object { $_.$Flag -ne 'Yes' }).Count) { 'Yes' } else { 'No' }
    $verb = switch ("$Flag$new") { 'EnabledYes' { 'Enable' } 'EnabledNo' { 'Disable' } 'EnforcedYes' { 'Enforce' } default { 'Stop enforcing' } }
    $list = ($Links | ForEach-Object { "'$($_.GpoName)' at $($_.Where)" }) -join "`n    "
    if (-not (Confirm-Action "$verb the link(s):`n    $list")) { return $false }
    foreach ($l in $Links) {
        $p = @{ Id = $l.GpoId; Target = $l.Target }
        $p[$Flag] = $new
        [void](Invoke-GpoChange 'SetLink' $p "link of '$($l.GpoName)' at $($l.Target): $Flag=$new")
    }
    $true
}

function Remove-GpoLinks([object[]]$Links) {
    $Links = @($Links | Where-Object { $null -ne $_ })
    if (-not $Links.Count) { throw 'Select one or more links first.' }
    $list = ($Links | ForEach-Object { "'$($_.GpoName)' at $($_.Where)" }) -join "`n    "
    if (-not (Confirm-Action "Delete the link(s):`n    $list`n`nThe GPOs themselves are kept.")) { return $false }
    foreach ($l in $Links) { [void](Invoke-GpoChange 'Unlink' @{ Id = $l.GpoId; Target = $l.Target } "unlink '$($l.GpoName)' from $($l.Target)") }
    $true
}

# The links selected on the GP tab, for the GPO selected there.
function Get-SelectedGpLinkItems {
    $g = Get-SelectedGpo
    @($ui.gridGpLinks.SelectedItems | Where-Object { $null -ne $_ } | ForEach-Object { New-GpLinkItem $g.Id $g.Name $_.Target $_.Location $_.Enabled $_.Enforced })
}

function Invoke-GpTabLinkAction([string]$Op) {
    $g = Get-SelectedGpo
    $items = Get-SelectedGpLinkItems
    $done = switch ($Op) { 'Unlink' { Remove-GpoLinks $items } default { Switch-GpoLinkFlag $items $Op } }
    if ($done) { $script:GpKeepId = $g.Id; Update-GpoList }
}

function Add-GpoFilter {
    $g = Get-SelectedGpo
    $picked = @(Show-SelectObjects -Title 'Security filtering: add' -Classes @('user', 'group', 'computer'))
    if (-not $picked.Count) { return }
    foreach ($o in $picked) {
        $type = switch ($o.Class) { 'computer' { 'Computer' } 'group' { 'Group' } default { 'User' } }
        $name = if ($type -eq 'Computer' -or -not $o.SamAccountName) { [string]$o.Name } else { [string]$o.SamAccountName }
        [void](Invoke-GpoChange 'Permission' @{ Id = $g.Id; TargetName = $name; TargetType = $type; Level = 'GpoApply' } "security filtering of '$($g.Name)': add $name")
    }
    Update-GpoDetail -Force
}

function Remove-GpoFilter([object[]]$Rows) {
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $Rows.Count) { throw 'Select one or more entries first.' }
    $g = Get-SelectedGpo
    $msg = "Remove from the security filtering of '$($g.Name)':`n    $(($Rows | ForEach-Object { $_.Name }) -join "`n    ")"
    if ($Rows.Count -ge @($ui.gridGpFilter.ItemsSource).Count) { $msg += "`n`nNothing is left in the list then, so the GPO applies to no one." }
    if (@($Rows | Where-Object { $_.Sid -eq 'S-1-5-11' }).Count) {
        $msg += "`n`nAuthenticated Users keeps Read permission, so computers can still read the GPO (needed since the MS16-072 update)."
    }
    if (-not (Confirm-Action $msg 'Security filtering')) { return }
    foreach ($r in $Rows) {
        $type = switch ($r.Type) { 'Computer' { 'Computer' } 'User' { 'User' } default { 'Group' } }
        $name = if ($type -eq 'Computer') { ([string]$r.Account).TrimEnd('$') } else { [string]$r.Account }
        $level = if ($r.Sid -eq 'S-1-5-11') { 'GpoRead' } else { 'None' }
        [void](Invoke-GpoChange 'Permission' @{ Id = $g.Id; TargetName = $name; TargetType = $type; Level = $level; Replace = $true } "security filtering of '$($g.Name)': remove $($r.Name)")
    }
    Update-GpoDetail -Force
}

# File pickers and opening a file are separate so they can be replaced in tests.
function Select-SaveFile([string]$Filter, [string]$FileName) {
    $d = New-Object Microsoft.Win32.SaveFileDialog
    $d.Filter = $Filter; $d.FileName = $FileName; $d.OverwritePrompt = $true
    if ($d.ShowDialog($script:Window)) { $d.FileName }
}
function Select-OpenFile([string]$Filter) {
    $d = New-Object Microsoft.Win32.OpenFileDialog
    $d.Filter = $Filter; $d.CheckFileExists = $true
    if ($d.ShowDialog($script:Window)) { $d.FileName }
}
function Open-File([string]$Path) { Start-Process -FilePath $Path }

# The settings report of a GPO as a file in the temp folder. Made again only when the GPO changed.
function Get-GpoReportFile($Gpo) {
    # .NET file calls rather than the PowerShell ones: the temp path can be a short 8.3 name, which
    # PowerShell's path matching does not always find.
    $dir = [IO.Path]::Combine([IO.Path]::GetTempPath(), 'ADAdminTool')
    [void][IO.Directory]::CreateDirectory($dir)
    $file = [IO.Path]::Combine($dir, "gpo-$($Gpo.Id).html")
    if ($script:GpReportFor -eq "$($Gpo.Id)|$($Gpo.Modified)" -and [IO.File]::Exists($file)) { return $file }
    # Old reports are tidied away after a day.
    foreach ($f in [IO.Directory]::GetFiles($dir, 'gpo-*.html')) {
        if ([IO.File]::GetLastWriteTime($f) -lt (Get-Date).AddDays(-1)) { try { [IO.File]::Delete($f) } catch { } }
    }
    Set-Status "Building the settings report for $($Gpo.Name) ..."
    $html = (@(Invoke-Remote (Get-GpServerName) $script:sbGpoReport @($Gpo.Id)) | ForEach-Object { [string]$_ }) -join ''
    [IO.File]::WriteAllText($file, $html, [Text.Encoding]::Unicode)   # the report says it is UTF-16
    $script:GpReportFor = "$($Gpo.Id)|$($Gpo.Modified)"
    Set-Status "Settings report for $($Gpo.Name) is ready."
    $file
}

function Show-GpoReport {
    $g = Get-SelectedGpo
    Open-File (Get-GpoReportFile $g)
    Set-Status "Opened the settings report for $($g.Name)."
}

function Save-GpoReport {
    $g = Get-SelectedGpo
    $to = Select-SaveFile 'HTML file (*.html)|*.html' ("$($g.Name).html" -replace '[\\/:*?"<>|]', '_')
    if (-not $to) { return }
    [IO.File]::Copy((Get-GpoReportFile $g), $to, $true)
    Set-Status "Saved the settings report for $($g.Name) to $to."
}

# The Settings tab shows the same report GPMC shows, in a browser control. Made when the tab is opened.
function Update-GpoSettingsTab {
    if ($ui.pnlGpGpo.Visibility -ne 'Visible' -or -not $ui.tabGpSettings.IsSelected) { return }
    $g = Get-CurrentGpo
    if (-not $g) { return }
    if ($ui.webGpSettings.Tag -eq "$($g.Id)|$($g.Modified)") { return }
    $file = Get-GpoReportFile $g
    Set-WebSilent $ui.webGpSettings
    $ui.webGpSettings.Navigate([Uri]::new($file))
    $ui.webGpSettings.Tag = "$($g.Id)|$($g.Modified)"
    $ui.txtGpSettingsNote.Text = "Report made $(Get-Date -Format 'HH:mm')"
}

# No script error pop-ups from the report page.
function Set-WebSilent($Browser) {
    try {
        $f = [Windows.Controls.WebBrowser].GetField('_axIWebBrowser2', [Reflection.BindingFlags]'Instance, NonPublic')
        $ax = if ($f) { $f.GetValue($Browser) }
        if ($ax) { [void]$ax.GetType().InvokeMember('Silent', [Reflection.BindingFlags]::SetProperty, $null, $ax, @($true)) }
    }
    catch { }
}

function Edit-GpoSettings {
    $g = Get-SelectedGpo
    $dc = Get-GpServerName
    Assert-HostName $dc 'Domain controller'
    $dn = [string]$script:GpDomain.DN
    if ($g.Id -notmatch '^[0-9A-F\-]{36}$' -or $dn -notmatch '^(DC=[A-Za-z0-9\-]+,)*DC=[A-Za-z0-9\-]+$') { throw 'Unexpected GPO ID or domain name.' }
    Start-NetOnly 'gpme.msc' "/gpobject:`"LDAP://$dc/CN={$($g.Id)},CN=Policies,CN=System,$dn`""
    Write-Audit "GPO editor opened for '$($g.Name)' ($($g.Id))"
}

function Backup-GpoToFile {
    $g = Get-SelectedGpo
    $file = Select-SaveFile 'Zip file (*.zip)|*.zip' ("GPO backup - $($g.Name) - $(Get-Date -Format 'yyyy-MM-dd').zip" -replace '[\\/:*?"<>|]', '_')
    if (-not $file) { return }
    Set-Status "Backing up $($g.Name) ..."
    $b64 = [string]@(Invoke-Remote (Get-GpServerName) $script:sbGpoBackup @($g.Id))[0]
    [IO.File]::WriteAllBytes($file, [Convert]::FromBase64String($b64))
    Write-Audit "GPO backup of '$($g.Name)' ($($g.Id)) saved to $file"
    Set-Status "Backed up $($g.Name) to $file."
}

# Lists the GPO backups in a zip (each is a {backup id} folder with a bkupInfo.xml), without unpacking it.
function Get-GpoBackupsInZip([string]$Path) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        foreach ($e in $zip.Entries) {
            if ($e.FullName -notmatch '(?:^|[\\/])\{([0-9A-Fa-f\-]{36})\}[\\/]bkupInfo\.xml$') { continue }
            $id = $Matches[1]
            $r = New-Object IO.StreamReader($e.Open())
            try { $x = New-Object Xml.XmlDocument; $x.XmlResolver = $null; $x.LoadXml($r.ReadToEnd()) } finally { $r.Dispose() }
            $get = { param($n) $node = $x.SelectSingleNode("//*[local-name()='$n']"); if ($node) { $node.InnerText.Trim() } else { '' } }
            $when = & $get 'BackupTime'
            try { $when = ([datetime]$when).ToString('yyyy-MM-dd HH:mm') } catch { }
            [pscustomobject]@{ Name = (& $get 'GPODisplayName'); BackedUp = $when; Domain = (& $get 'GPODomain'); Comment = (& $get 'Comment'); BackupId = $id }
        }
    }
    finally { $zip.Dispose() }
}

# Into the selected GPO (-Selected), or into a new / named GPO.
function Import-GpoFromFile([switch]$Selected) {
    $target = if ($Selected) { Get-SelectedGpo } else { $null }
    $path = Select-OpenFile 'Zip file (*.zip)|*.zip'
    if (-not $path) { return }
    if ((New-Object IO.FileInfo($path)).Length -gt 7MB) { throw 'That file is too big to send over PowerShell remoting (over 7 MB).' }
    $list = @(Get-GpoBackupsInZip $path)
    if (-not $list.Count) { throw "No GPO backup was found in $path.`n`nUse a .zip made with 'Back up...', or a GPMC backup folder zipped up." }
    $pick = $list[0]
    if ($list.Count -gt 1) {
        $pick = @(Show-GridPick -Title 'Pick a backup' -Rows $list -Columns @('Name', 'BackedUp', 'Domain', 'Comment') -Single -Note 'The file has more than one GPO backup. Pick the one to import:')[0]
        if (-not $pick) { return }
    }
    if ($target) { $name = $target.Name }
    else {
        $r = Show-InputDialog -Title 'Import GPO backup' -Note ("Makes a GPO with the settings in the backup of '$($pick.Name)' ($($pick.BackedUp)). " +
            "If a GPO with this name exists, its settings are replaced. Links and security filtering are not part of a backup.") -Fields @(
            @{ Name = 'Name'; Label = 'GPO name'; Default = $pick.Name })
        if (-not $r) { return }
        $name = $r.Name.Trim()
        if (-not $name) { throw 'Enter a name.' }
    }
    if ($target -or @($script:Gpos.Where({ $_.Name -eq $name })).Count) {
        if (-not (Confirm-Action ("Replace ALL settings of the GPO '$name' with the ones in the backup of '$($pick.Name)' taken $($pick.BackedUp)?`n`n" +
            'Its links, security filtering and delegation stay as they are.') 'Import settings')) { return }
    }
    Set-Status "Importing into $name ..."
    $b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($path))
    $id = [string]@(Invoke-Remote (Get-GpServerName) $script:sbGpoImport @($b64, $pick.BackupId, $name))[0]
    Write-Audit "GPO import into '$name' ($id) from backup of '$($pick.Name)' $($pick.BackedUp) ($path)"
    $script:GpKeepId = $id.ToUpper()
    Update-GpoListIfOn
    if ($Selected) { Update-GpoDetail -Force }
    Set-Status "Imported the settings into $name."
}

function Get-GpoRowsForPick {
    if ($script:Gpos.Count) { return $script:Gpos }
    @(ConvertTo-Rows @(Invoke-Remote (Get-GpServerName) $script:sbGpoList) | Where-Object { $_.Kind -eq 'Gpo' } | Sort-Object Name)
}

# A list to pick from, with a filter box on the first column. Returns the selected rows, or nothing.
function Show-GridPick {
    param([string]$Title, [object[]]$Rows, [string[]]$Columns, [string]$Note, [switch]$Single)
    $w = New-DialogWindow $Title
    $w.Width = 640; $w.Height = 500
    $dock = New-Object Windows.Controls.DockPanel
    $dock.Margin = '12'
    if ($Note) {
        $tb = New-Object Windows.Controls.TextBlock
        $tb.Text = $Note; $tb.TextWrapping = 'Wrap'; $tb.Margin = '0,0,0,8'
        [Windows.Controls.DockPanel]::SetDock($tb, 'Top'); [void]$dock.Children.Add($tb)
    }
    $filter = New-Object Windows.Controls.TextBox
    $filter.Margin = '0,0,0,8'
    [Windows.Automation.AutomationProperties]::SetHelpText($filter, 'Filter')
    [Windows.Controls.DockPanel]::SetDock($filter, 'Top'); [void]$dock.Children.Add($filter)
    $btns = New-DialogButtons
    [Windows.Controls.DockPanel]::SetDock($btns.Panel, 'Bottom'); [void]$dock.Children.Add($btns.Panel)
    $grid = New-Object Windows.Controls.DataGrid
    $grid.AutoGenerateColumns = $false; $grid.IsReadOnly = $true; $grid.CanUserAddRows = $false
    $grid.HeadersVisibility = 'Column'; $grid.GridLinesVisibility = 'Horizontal'
    $grid.SelectionMode = if ($Single) { 'Single' } else { 'Extended' }
    $first = $true
    foreach ($c in $Columns) {
        $tc = New-Object Windows.Controls.DataGridTextColumn
        $tc.Header = $c; $tc.Binding = New-Object Windows.Data.Binding($c)
        if ($first) { $tc.Width = New-Object Windows.Controls.DataGridLength(1, [Windows.Controls.DataGridLengthUnitType]::Star); $first = $false }
        [void]$grid.Columns.Add($tc)
    }
    $grid.ItemsSource = @($Rows)
    [void]$dock.Children.Add($grid)
    $key = $Columns[0]
    $filter.Add_TextChanged({
        $t = $filter.Text.Trim()
        $grid.ItemsSource = @($Rows | Where-Object { -not $t -or (Test-Contains ([string]$_.$key) $t) })
    })
    $btns.Ok.Add_Click({ if ($grid.SelectedItems.Count) { $w.DialogResult = $true } })
    $grid.Add_MouseDoubleClick({ if ($grid.SelectedItem) { $w.DialogResult = $true } })
    $w.Content = $dock
    $w.Add_ContentRendered({ [void]$filter.Focus() })
    if (-not $w.ShowDialog()) { return }
    @($grid.SelectedItems)
}

# ---- One OU (or the domain): its links in order, what it inherits, and block inheritance (like GPMC).
function New-PlainGrid([object[]]$Columns) {
    $g = New-Object Windows.Controls.DataGrid
    $g.AutoGenerateColumns = $false; $g.IsReadOnly = $true; $g.CanUserAddRows = $false
    $g.HeadersVisibility = 'Column'; $g.GridLinesVisibility = 'Horizontal'; $g.SelectionMode = 'Extended'
    foreach ($c in $Columns) {
        $tc = New-Object Windows.Controls.DataGridTextColumn
        $tc.Header = $c[0]; $tc.Binding = New-Object Windows.Data.Binding($c[1])
        $tc.Width = if ($c[2] -eq '*') { New-Object Windows.Controls.DataGridLength(1, [Windows.Controls.DataGridLengthUnitType]::Star) } else { New-Object Windows.Controls.DataGridLength([double]$c[2]) }
        [void]$g.Columns.Add($tc)
    }
    $g
}

function Update-GpInheritance($Ctx) {
    $rows = @(ConvertTo-Rows @(Invoke-Remote $Ctx.Server $script:sbGpoInheritance @($Ctx.DN)))
    $info = @($rows.Where({ $_.Kind -eq 'Info' }))[0]
    $keep = @($Ctx.Linked.SelectedItems | ForEach-Object { $_.Id })
    $script:GpLoading = $true
    try { $Ctx.Block.IsChecked = [bool]$info.Blocked } finally { $script:GpLoading = $false }
    $Ctx.Linked.ItemsSource = @($rows.Where({ $_.Kind -eq 'Linked' }) | Sort-Object Order)
    foreach ($r in @($Ctx.Linked.ItemsSource)) { if ($keep -contains $r.Id) { [void]$Ctx.Linked.SelectedItems.Add($r) } }
    $inh = @($rows.Where({ $_.Kind -eq 'Inherited' }) | Sort-Object Precedence)
    foreach ($r in $inh) { $r.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('Location', (ConvertTo-CanonicalPath $r.Target))) }
    $Ctx.Inherited.ItemsSource = $inh
}

function Invoke-GpInheritanceAction($Ctx, [string]$Op) {
    $sel = @($Ctx.Linked.SelectedItems)
    $changed = $false
    switch ($Op) {
        'LinkExisting' {
            $here = @($Ctx.Linked.ItemsSource | ForEach-Object { $_.Id })
            $choices = @(Get-GpoRowsForPick | Where-Object { $here -notcontains $_.Id })
            $picked = @(Show-GridPick -Title "Link GPOs to $($Ctx.Name)" -Rows $choices -Columns @('Name', 'Status') -Note 'Select one or more GPOs to link here:')
            foreach ($g in $picked) { [void](Invoke-GpoChange 'Link' @{ Id = $g.Id; Target = $Ctx.DN } "link '$($g.Name)' to $($Ctx.DN)"); $changed = $true }
        }
        'New' { $changed = [bool](New-GpoFromDialog $Ctx.DN $Ctx.Name) }
        'Up' {
            if ($sel.Count -ne 1) { throw 'Select one link.' }
            if ($sel[0].Order -le 1) { return }
            [void](Invoke-GpoChange 'SetLink' @{ Id = $sel[0].Id; Target = $Ctx.DN; Order = $sel[0].Order - 1 } "link order of '$($sel[0].Name)' at $($Ctx.DN): $($sel[0].Order - 1)")
            $changed = $true
        }
        'Down' {
            if ($sel.Count -ne 1) { throw 'Select one link.' }
            if ($sel[0].Order -ge @($Ctx.Linked.ItemsSource).Count) { return }
            [void](Invoke-GpoChange 'SetLink' @{ Id = $sel[0].Id; Target = $Ctx.DN; Order = $sel[0].Order + 1 } "link order of '$($sel[0].Name)' at $($Ctx.DN): $($sel[0].Order + 1)")
            $changed = $true
        }
        { $_ -in 'Enabled', 'Enforced', 'Unlink' } {
            $items = @($sel | ForEach-Object { New-GpLinkItem $_.Id $_.Name $Ctx.DN $Ctx.Name $_.Enabled $_.Enforced })
            $changed = [bool]$(if ($Op -eq 'Unlink') { Remove-GpoLinks $items } else { Switch-GpoLinkFlag $items $Op })
        }
        'Block' {
            $want = [bool]$Ctx.Block.IsChecked
            $msg = if ($want) { "Block inheritance at $($Ctx.Name)? GPOs linked above it stop applying here, except enforced ones." }
                   else { "Stop blocking inheritance at $($Ctx.Name)? GPOs linked above it apply here again." }
            if (-not (Confirm-Action $msg 'Block inheritance')) {
                $script:GpLoading = $true
                try { $Ctx.Block.IsChecked = -not $want } finally { $script:GpLoading = $false }
                return
            }
            [void](Invoke-GpoChange 'Block' @{ Target = $Ctx.DN; Blocked = $(if ($want) { 'Yes' } else { 'No' }) } "block inheritance at $($Ctx.DN): $want")
            $changed = $true
        }
    }
    if ($changed) { $Ctx.Changed = $true }
    if ($Ctx.Inline) { if ($changed) { Update-GpoList } }
    else { Update-GpInheritance $Ctx }
}

function Show-GpInheritanceWindow([string]$DN, [string]$Name) {
    $w = New-DialogWindow "Group Policy - $Name"
    $w.Width = 880; $w.Height = 660
    $ctx = @{ DN = $DN; Name = $Name; Server = (Get-GpServerName); Changed = $false }

    $dock = New-Object Windows.Controls.DockPanel
    $dock.Margin = '14'
    $top = New-Object Windows.Controls.StackPanel
    $top.Margin = '0,0,0,10'
    $path = New-Object Windows.Controls.TextBlock
    $path.Text = ConvertTo-CanonicalPath $DN; $path.FontSize = 14; $path.FontWeight = 'SemiBold'; $path.Margin = '0,0,0,8'
    $block = New-Object Windows.Controls.CheckBox
    $block.Content = 'Block inheritance (GPOs linked above do not apply here, except enforced ones)'
    [void]$top.Children.Add($path); [void]$top.Children.Add($block)
    [Windows.Controls.DockPanel]::SetDock($top, 'Top'); [void]$dock.Children.Add($top)

    $bottom = New-Object Windows.Controls.StackPanel
    $bottom.Orientation = 'Horizontal'; $bottom.HorizontalAlignment = 'Right'; $bottom.Margin = '0,10,0,0'
    $close = New-Object Windows.Controls.Button
    $close.Content = 'Close'; $close.IsCancel = $true; $close.MinWidth = 80; $close.Padding = '10,3'
    [void]$bottom.Children.Add($close)
    [Windows.Controls.DockPanel]::SetDock($bottom, 'Bottom'); [void]$dock.Children.Add($bottom)

    $g = New-Object Windows.Controls.Grid
    foreach ($h in 'Auto', '*', 'Auto', '*') {
        $rd = New-Object Windows.Controls.RowDefinition
        $rd.Height = if ($h -eq '*') { New-Object Windows.GridLength(1, 'Star') } else { [Windows.GridLength]::Auto }
        [void]$g.RowDefinitions.Add($rd)
    }
    $bar = New-Object Windows.Controls.WrapPanel
    $lbl = New-Object Windows.Controls.TextBlock
    $lbl.Text = 'Linked Group Policy Objects'; $lbl.FontWeight = 'SemiBold'; $lbl.VerticalAlignment = 'Center'; $lbl.Margin = '0,0,12,6'
    [void]$bar.Children.Add($lbl)
    $ctx.Linked = New-PlainGrid @(@('Link order', 'Order', 80), @('GPO', 'Name', '*'), @('Enforced', 'Enforced', 75), @('Link enabled', 'Enabled', 95))
    foreach ($b in @(@('Link an existing GPO...', 'LinkExisting'), @('New GPO here...', 'New'), @('Move up', 'Up'), @('Move down', 'Down'),
                     @('Enable / disable', 'Enabled'), @('Enforce', 'Enforced'), @('Delete link', 'Unlink'))) {
        $btn = New-Object Windows.Controls.Button
        $btn.Content = $b[0]; $btn.Tag = $b[1]; $btn.Margin = '0,0,6,6'
        $btn.Add_Click({ param($sender, $e) $op = $sender.Tag; Invoke-Safe -What $sender.Content -Action { Invoke-GpInheritanceAction $ctx $op } })
        [void]$bar.Children.Add($btn)
    }
    [Windows.Controls.Grid]::SetRow($bar, 0); [void]$g.Children.Add($bar)
    [Windows.Controls.Grid]::SetRow($ctx.Linked, 1); [void]$g.Children.Add($ctx.Linked)
    $lbl2 = New-Object Windows.Controls.TextBlock
    $lbl2.Text = 'What applies here, strongest first (Group Policy Inheritance)'; $lbl2.FontWeight = 'SemiBold'; $lbl2.Margin = '0,14,0,6'
    [Windows.Controls.Grid]::SetRow($lbl2, 2); [void]$g.Children.Add($lbl2)
    $ctx.Inherited = New-PlainGrid @(@('Precedence', 'Precedence', 85), @('GPO', 'Name', '*'), @('Location', 'Location', 260), @('Enforced', 'Enforced', 75))
    [Windows.Controls.Grid]::SetRow($ctx.Inherited, 3); [void]$g.Children.Add($ctx.Inherited)
    [void]$dock.Children.Add($g)
    $ctx.Block = $block
    $block.Add_Click({ if (-not $script:GpLoading) { Invoke-Safe -What 'Block inheritance' -Action { Invoke-GpInheritanceAction $ctx 'Block' } } })
    $w.Content = $dock

    Update-GpInheritance $ctx
    [void]$w.ShowDialog()
    if ($ctx.Changed) { Invoke-Safe -What 'Reload Group Policy' -Action { Update-GpoListIfOn } }
}

# GPMC's menu for a GPO.
function Add-GpoMenuItems($m, $Gpo) {
    $ctx = @{ Gpo = $Gpo }
        [void]$m.Items.Add((New-CtxItem 'Edit...' { param($c) Edit-GpoSettings } $ctx 0xE70F -Bold))
        [void]$m.Items.Add((New-CtxItem 'Save Report...' { param($c) Save-GpoReport } $ctx 0xE74E))
        [void]$m.Items.Add((New-CtxItem 'Link to OU...' { param($c) Add-GpoLinkWithPicker } $ctx 0xE71B))
        $st = New-Object Windows.Controls.MenuItem
        $st.Header = 'GPO Status'
        foreach ($k in $script:GpoStatusNames.Keys) {
            $mi = New-CtxItem $script:GpoStatusNames[$k] { param($c) [void](Set-GpoStatus $c.Gpo $c.Key) } @{ Gpo = $Gpo; Key = $k }
            $mi.IsChecked = ($Gpo.Status -eq $script:GpoStatusNames[$k])
            [void]$st.Items.Add($mi)
        }
        [void]$m.Items.Add($st)
        Add-CtxSeparator $m
        [void]$m.Items.Add((New-CtxItem 'Back Up...' { param($c) Backup-GpoToFile } $ctx 0xE74E))
        [void]$m.Items.Add((New-CtxItem 'Import Settings...' { param($c) Import-GpoFromFile -Selected } $ctx 0xE8B5))
        Add-CtxSeparator $m
        [void]$m.Items.Add((New-CtxItem 'Copy...' { param($c) Copy-GpoSelected } $ctx 0xE8C8))
        [void]$m.Items.Add((New-CtxItem 'Delete' { param($c) Remove-GpoSelected } $ctx 0xE74D -Enabled ($script:GpoBuiltIn -notcontains $Gpo.Id)))
        [void]$m.Items.Add((New-CtxItem 'Rename...' { param($c) Rename-GpoSelected } $ctx 0xE8AC))
}

function Add-GpoContainerMenuItems($m) {
    [void]$m.Items.Add((New-CtxItem 'New...' { param($c) [void](New-GpoFromDialog) } @{} 0xE710))
    [void]$m.Items.Add((New-CtxItem 'Import a backup as a GPO...' { param($c) Import-GpoFromFile } @{} 0xE8B5))
}

function Open-GpoContextMenu($Gpo) {
    $m = New-ContextMenu
    if ($Gpo) { Add-GpoMenuItems $m $Gpo } else { Add-GpoContainerMenuItems $m }
    Add-CtxSeparator $m
    [void]$m.Items.Add((New-CtxItem 'Refresh' { param($c) Update-GpoList } @{} 0xE72C))
    $m.PlacementTarget = $ui.gridGpo
    $m.Placement = 'MousePoint'
    $m.IsOpen = $true
}

# ---- The tree on the left, laid out like Group Policy Management (GPMC):
#   Forest > Domains > domain > its links, its OUs (each with its links and sub-OUs), Group Policy Objects, WMI Filters.
# Everything comes from the one list call, so opening nodes never waits for the DC.
# Node keys: forest, domains, som|<dn>, link|<gpo id>|<dn>, gpos, gpo|<id>, wmis, wmi|<id> (DNs in lower case).
function New-GpTreeHeader([int]$Glyph, [string]$Color, [string]$Text, [bool]$Dim, [int]$Badge, [string]$BadgeTip, [string]$BadgeColor = '#5A6B7D') {
    $sp = New-Object Windows.Controls.StackPanel
    $sp.Orientation = 'Horizontal'
    $g = New-GlyphText ([string][char]$Glyph) $Color 14
    $g.Margin = '0,0,6,0'
    $t = New-Object Windows.Controls.TextBlock
    $t.Text = $Text; $t.VerticalAlignment = 'Center'
    if ($Dim) { $t.Foreground = '#8A8F98' }
    [void]$sp.Children.Add($g); [void]$sp.Children.Add($t)
    if ($Badge) {
        $b = New-GlyphText ([string][char]$Badge) $BadgeColor 11
        $b.Margin = '5,1,0,0'; $b.ToolTip = $BadgeTip
        [void]$sp.Children.Add($b)
    }
    $sp
}

function New-GpNode([string]$Kind, [string]$Key, [string]$Name, [string]$DN, [string]$Id, $Header, [bool]$HasKids) {
    $i = New-Object Windows.Controls.TreeViewItem
    $i.Header = $Header
    $i.Tag = [pscustomobject]@{ Kind = $Kind; Key = $Key; Name = $Name; DN = $DN; Id = $Id; Loaded = (-not $HasKids) }
    if ($HasKids) { [void]$i.Items.Add('Loading...') }
    $i
}

function New-GpFolderNode([string]$Kind, [string]$Key, [string]$Name, [bool]$HasKids) {
    New-GpNode $Kind $Key $Name '' '' (New-GpTreeHeader 0xE8B7 '#7A8899' $Name $false 0 '') $HasKids
}

function New-GpSomNode([string]$DN, [string]$Name, [bool]$Blocked, [bool]$IsDomain) {
    $k = Get-GpDnKey $DN
    $kids = $IsDomain -or $script:GpLinksAt.ContainsKey($k) -or $script:GpOuKids.ContainsKey($k)
    $glyph = if ($IsDomain) { 0xE774 } else { 0xE8B7 }
    $color = if ($IsDomain) { '#2B6CB0' } else { '#C9921A' }
    $badge = if ($Blocked) { 0xE783 } else { 0 }   # GPMC shows a blue '!'
    New-GpNode 'Som' "som|$k" $Name $DN '' (New-GpTreeHeader $glyph $color $Name $false $badge 'Inheritance is blocked here' '#2B6CB0') $kids
}

function New-GpLinkNode($Link) {
    $g = $script:GpoById[$Link.GpoId]
    $name = if ($g) { $g.Name } else { "{$($Link.GpoId)}" }
    $dim = $Link.Enabled -ne 'Yes' -or ($g -and $g.StatusCode -eq 3)
    $badge = if ($Link.Enforced -eq 'Yes') { 0xE72E } else { 0 }
    $h = New-GpTreeHeader 0xE71B '#2B6CB0' $name $dim $badge 'Enforced'
    $tip = @()
    if ($Link.Enabled -ne 'Yes') { $tip += 'Link disabled' }
    if ($Link.Enforced -eq 'Yes') { $tip += 'Enforced' }
    if (-not $g) { $tip += 'The GPO does not exist any more' }
    elseif ($g.StatusCode) { $tip += $g.Status }
    if ($tip.Count) { $h.ToolTip = $tip -join ', ' }
    New-GpNode 'Link' "link|$($Link.GpoId)|$(Get-GpDnKey $Link.Target)" $name $Link.Target $Link.GpoId $h $false
}

function New-GpGpoNode($Gpo) {
    $color = if ($Gpo.StatusCode -eq 3 -or -not $Gpo.Links) { '#9AA5B1' } elseif ($Gpo.StatusCode) { '#C9921A' } else { '#2B6CB0' }
    $h = New-GpTreeHeader 0xE8A5 $color $Gpo.Name ($Gpo.StatusCode -eq 3) 0 ''
    $tip = @($Gpo.Status)
    if (-not $Gpo.Links) { $tip += 'not linked anywhere' }
    $h.ToolTip = $tip -join ', '
    New-GpNode 'Gpo' "gpo|$($Gpo.Id)" $Gpo.Name '' $Gpo.Id $h $false
}

function Expand-GpTreeItem($Item) {
    $t = $Item.Tag
    if ($t.Loaded) { return }
    $Item.Items.Clear()
    $d = $script:GpDomain
    switch ($t.Kind) {
        'Forest'  { [void]$Item.Items.Add((New-GpFolderNode 'Domains' 'domains' 'Domains' $true)) }
        'Domains' { [void]$Item.Items.Add((New-GpSomNode $d.DN $d.DNSRoot ([bool]$d.Blocked) $true)) }
        'Som' {
            $k = Get-GpDnKey $t.DN
            if ($script:GpLinksAt.ContainsKey($k)) { foreach ($l in $script:GpLinksAt[$k]) { [void]$Item.Items.Add((New-GpLinkNode $l)) } }
            if ($script:GpOuKids.ContainsKey($k)) { foreach ($o in $script:GpOuKids[$k]) { [void]$Item.Items.Add((New-GpSomNode $o.DN $o.Name ([bool]$o.Blocked) $false)) } }
            if ($t.DN -eq $d.DN) {
                [void]$Item.Items.Add((New-GpFolderNode 'Gpos' 'gpos' 'Group Policy Objects' ($script:Gpos.Count -gt 0)))
                [void]$Item.Items.Add((New-GpFolderNode 'Wmis' 'wmis' 'WMI Filters' ($script:GpWmi.Count -gt 0)))
            }
        }
        'Gpos' { foreach ($g in $script:Gpos) { [void]$Item.Items.Add((New-GpGpoNode $g)) } }
        'Wmis' {
            foreach ($w in $script:GpWmi) {
                [void]$Item.Items.Add((New-GpNode 'Wmi' "wmi|$($w.Id)" $w.Name '' $w.Id (New-GpTreeHeader 0xE71C '#4A5568' $w.Name $false 0 '') $false))
            }
        }
    }
    $t.Loaded = $true
    # Rebuilding after a refresh: open again what was open.
    if ($script:GpExpandKeys) {
        foreach ($c in @($Item.Items)) {
            if ($c -is [Windows.Controls.TreeViewItem] -and $script:GpExpandKeys.Contains($c.Tag.Key)) { Expand-GpTreeItem $c; $c.IsExpanded = $true }
        }
    }
}

function Add-GpExpandedKeys($Items, $Set) {
    foreach ($i in $Items) {
        if ($i -is [Windows.Controls.TreeViewItem] -and $i.IsExpanded -and $i.Tag.Loaded) { [void]$Set.Add($i.Tag.Key); Add-GpExpandedKeys $i.Items $Set }
    }
}

function Get-GpNodeKey {
    $it = $ui.treeGp.SelectedItem
    if ($it -is [Windows.Controls.TreeViewItem]) { $it.Tag.Key }
}

# som|<domain>, som|<ou>, ... down to the OU with this DN.
function Get-GpSomChain([string]$DnKey) {
    $dom = Get-GpDnKey $script:GpDomain.DN
    $chain = New-Object Collections.ArrayList
    $cur = $DnKey
    while ($cur -and $cur -ne $dom -and $cur.Length -gt $dom.Length) { $chain.Insert(0, "som|$cur"); $cur = Get-ParentDN $cur }
    $chain.Insert(0, "som|$dom")
    @($chain)
}

function Get-GpNodePath([string]$Key) {
    $dk = "som|$(Get-GpDnKey $script:GpDomain.DN)"
    $base = @('forest', 'domains')
    if ($Key -eq 'forest') { return @('forest') }
    if ($Key -eq 'domains') { return $base }
    if ($Key -in 'gpos', 'wmis') { return $base + $dk + $Key }
    if ($Key -like 'gpo|*') { return $base + $dk + 'gpos' + $Key }
    if ($Key -like 'wmi|*') { return $base + $dk + 'wmis' + $Key }
    if ($Key -match '^som\|(.+)$') { return $base + @(Get-GpSomChain $Matches[1]) }
    if ($Key -match '^link\|[^|]*\|(.+)$') { return $base + @(Get-GpSomChain $Matches[1]) + $Key }
    $base + $dk
}

# Opens the tree down to a node and selects it. If it is gone (deleted), the nearest node above it is selected.
function Select-GpNode([string]$Key) {
    $items = $ui.treeGp.Items
    $last = $null
    $path = @(Get-GpNodePath $Key)
    for ($i = 0; $i -lt $path.Count; $i++) {
        $hit = $null
        foreach ($c in $items) { if ($c -is [Windows.Controls.TreeViewItem] -and $c.Tag.Key -eq $path[$i]) { $hit = $c; break } }
        if (-not $hit) { break }
        $last = $hit
        if ($i -lt $path.Count - 1) { Expand-GpTreeItem $hit; $hit.IsExpanded = $true; $items = $hit.Items }
    }
    if (-not $last) { return }
    if ($last.IsSelected) { Show-GpNode } else { $last.IsSelected = $true }
    $last.BringIntoView()
}

function Initialize-GpTree([string]$Key) {
    $set = New-Object 'Collections.Generic.HashSet[string]'
    Add-GpExpandedKeys $ui.treeGp.Items $set
    if (-not $set.Count) { foreach ($k in 'forest', 'domains', "som|$(Get-GpDnKey $script:GpDomain.DN)") { [void]$set.Add($k) } }
    $script:GpBuilding = $true
    try {
        $ui.treeGp.Items.Clear()
        $script:GpExpandKeys = $set
        $forest = if ($script:GpDomain.Forest) { $script:GpDomain.Forest } else { $script:GpDomain.DNSRoot }
        $root = New-GpNode 'Forest' 'forest' "Forest: $forest" '' '' (New-GpTreeHeader 0xE909 '#2B6CB0' "Forest: $forest" $false 0 '') $true
        [void]$ui.treeGp.Items.Add($root)
        Expand-GpTreeItem $root
        $root.IsExpanded = $true
    }
    finally { $script:GpExpandKeys = $null; $script:GpBuilding = $false }
    if (-not $Key) { $Key = "som|$(Get-GpDnKey $script:GpDomain.DN)" }
    Select-GpNode $Key
}

function Clear-GpTree {
    $script:GpBuilding = $true
    try { $ui.treeGp.Items.Clear() } finally { $script:GpBuilding = $false }
    $script:GpSomCtx = $null
    $ui.gridGpSomLinks.ItemsSource = $null; $ui.gridGpInherit.ItemsSource = $null; $ui.gridGpInherit.Tag = $null; $ui.gridGpWmi.ItemsSource = $null
    $ui.webGpSettings.Tag = $null
    Set-GpPane 'Info'
}

# ---- The right side shows one pane, picked by the kind of node selected.
function Set-GpPane([string]$Name) {
    foreach ($p in 'Info', 'Som', 'List', 'Gpo', 'Wmi') { $ui["pnlGp$p"].Visibility = if ($p -eq $Name) { 'Visible' } else { 'Collapsed' } }
}

function Show-GpNode {
    $it = $ui.treeGp.SelectedItem
    if ($it -isnot [Windows.Controls.TreeViewItem]) { Set-GpPane 'Info'; return }
    $t = $it.Tag
    switch ($t.Kind) {
        'Forest' {
            Set-GpPane 'Info'
            $ui.txtGpInfoTitle.Text = $t.Name
            $ui.txtGpInfoText.Text = "Open Domains > $($script:GpDomain.DNSRoot) to see the domain's OUs and the GPOs linked to each, or Group Policy Objects for every GPO."
        }
        'Domains' {
            Set-GpPane 'Info'
            $ui.txtGpInfoTitle.Text = 'Domains'
            $ui.txtGpInfoText.Text = "$($script:GpDomain.DNSRoot): $($script:Gpos.Count) GPOs, $($script:GpLinks.Count) links, $($script:GpOus.Count) OUs."
        }
        'Som'  { Set-GpPane 'Som'; Show-GpSom $t }
        'Gpos' { Set-GpPane 'List' }
        { $_ -in 'Gpo', 'Link' } {
            Set-GpPane 'Gpo'
            if ($script:GpoById[$t.Id]) { Update-GpoDetail -LocalOnly }
            else {
                Clear-GpoDetail
                $ui.txtGpName.Text = $t.Name
                $ui.txtGpInfo.Text = 'This link points to a GPO that does not exist any more. Delete the link (right-click it).'
            }
        }
        { $_ -in 'Wmis', 'Wmi' } {
            Set-GpPane 'Wmi'
            $ui.gridGpWmi.ItemsSource = @($script:GpWmi)
            if ($t.Kind -eq 'Wmi') { $ui.gridGpWmi.SelectedItem = @($script:GpWmi.Where({ $_.Id -eq $t.Id }, 'First'))[0] }
        }
    }
    Start-Debounced $script:GpDetailTimer
}

# The GPOs linked at an OU (or the domain), from the list already loaded.
function Get-GpSomLinkRows([string]$DN) {
    $k = Get-GpDnKey $DN
    if (-not $script:GpLinksAt.ContainsKey($k)) { return }
    foreach ($l in $script:GpLinksAt[$k]) {
        $g = $script:GpoById[$l.GpoId]
        [pscustomobject]@{
            Order = [int]$l.Order; Name = $(if ($g) { $g.Name } else { "{$($l.GpoId)} (GPO not found)" }); Id = $l.GpoId; Target = $l.Target
            Enforced = $l.Enforced; Enabled = $l.Enabled; Status = $g.Status; WmiFilter = $g.WmiFilter; Modified = $g.Modified
        }
    }
}

function Show-GpSom($Tag) {
    $isDomain = $Tag.DN -eq $script:GpDomain.DN
    $row = if ($isDomain) { $script:GpDomain } else { $script:GpOus[(Get-GpDnKey $Tag.DN)] }
    $same = $script:GpSomCtx -and $script:GpSomCtx.DN -eq $Tag.DN
    $keep = if ($same) { @($ui.gridGpSomLinks.SelectedItems | ForEach-Object { $_.Id }) } else { @() }
    # The same shape the OU window uses, so both share Invoke-GpInheritanceAction.
    $script:GpSomCtx = @{
        DN = $Tag.DN; Name = $Tag.Name; Server = (Get-GpServerName); Inline = $true; Changed = $false
        Linked = $ui.gridGpSomLinks; Inherited = $ui.gridGpInherit; Block = $ui.chkGpBlock
    }
    $links = @(Get-GpSomLinkRows $Tag.DN)
    $ui.txtGpSomName.Text = $Tag.Name
    $kind = if ($isDomain) { 'Domain' } else { 'Organizational unit' }
    $ui.txtGpSomInfo.Text = "$kind  -  $(ConvertTo-CanonicalPath $Tag.DN)  -  $($links.Count) linked GPO(s)$(if ($row.Blocked) { '  -  inheritance blocked' })"
    $ui.gridGpSomLinks.ItemsSource = $links
    foreach ($r in $links) { if ($keep -contains $r.Id) { [void]$ui.gridGpSomLinks.SelectedItems.Add($r) } }
    $script:GpLoading = $true
    try { $ui.chkGpBlock.IsChecked = [bool]$row.Blocked } finally { $script:GpLoading = $false }
    if (-not $same) { $ui.gridGpInherit.ItemsSource = $null }
    $ui.gridGpInherit.Tag = $null   # loaded again when the Group Policy Inheritance tab is shown
}

# The Group Policy Inheritance tab needs the DC to work out precedence, so it loads only when shown.
function Update-GpSomInheritance {
    $c = $script:GpSomCtx
    if (-not $c -or $ui.pnlGpSom.Visibility -ne 'Visible' -or -not $ui.tabGpInherit.IsSelected) { return }
    if ($ui.gridGpInherit.Tag -eq $c.DN) { return }
    $rows = @(ConvertTo-Rows @(Invoke-Remote (Get-GpServerName) $script:sbGpoInheritance @($c.DN)))
    $inh = @($rows.Where({ $_.Kind -eq 'Inherited' }) | Sort-Object Precedence)
    foreach ($r in $inh) {
        $g = $script:GpoById[$r.Id]
        $r.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('Location', (ConvertTo-CanonicalPath $r.Target)))
        $r.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('Status', $g.Status))
        $r.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('WmiFilter', $g.WmiFilter))
    }
    $ui.gridGpInherit.ItemsSource = $inh
    $ui.gridGpInherit.Tag = $c.DN
}

# After the selection settles: whatever the shown pane needs from the DC.
function Update-GpPaneRemote {
    if ($ui.pnlGpGpo.Visibility -eq 'Visible') { Update-GpoDetail; Update-GpoSettingsTab }
    elseif ($ui.pnlGpSom.Visibility -eq 'Visible') { Update-GpSomInheritance }
}

function Invoke-GpSomAction([string]$Op) {
    if (-not $script:GpSomCtx -or $ui.pnlGpSom.Visibility -ne 'Visible') { throw 'Select the domain or an OU first.' }
    Invoke-GpInheritanceAction $script:GpSomCtx $Op
}

# A link picked in the tree, as the link actions take it.
function Get-GpLinkNodeItem {
    $it = $ui.treeGp.SelectedItem
    if ($it -isnot [Windows.Controls.TreeViewItem] -or $it.Tag.Kind -ne 'Link') { throw 'Select a link first.' }
    $t = $it.Tag
    $l = @($script:GpLinks.Where({ $_.GpoId -eq $t.Id -and $_.Target -eq $t.DN }, 'First'))[0]
    $where = if ($l) { $l.Location } else { ConvertTo-CanonicalPath $t.DN }
    New-GpLinkItem $t.Id $t.Name $t.DN $where $l.Enabled $l.Enforced
}

function Invoke-GpLinkNodeAction([string]$Op) {
    $item = Get-GpLinkNodeItem
    $done = if ($Op -eq 'Unlink') { Remove-GpoLinks @($item) } else { Switch-GpoLinkFlag @($item) $Op }
    if ($done) { Update-GpoList }
}

# Delete (toolbar or Del key): a link in the tree deletes the link, a GPO deletes the GPO.
function Remove-GpTreeSelection {
    $it = $ui.treeGp.SelectedItem
    if ($it -is [Windows.Controls.TreeViewItem]) {
        switch ($it.Tag.Kind) {
            'Link' { Invoke-GpLinkNodeAction 'Unlink'; return }
            'Som'  { if ($ui.gridGpSomLinks.SelectedItems.Count) { Invoke-GpSomAction 'Unlink'; return } throw 'Select the links to delete on the right, or a GPO.' }
        }
    }
    Remove-GpoSelected
}

function Open-GpTreeMenu($Item) {
    $t = $Item.Tag
    $m = New-ContextMenu
    $ctx = @{ DN = $t.DN; Name = $t.Name }
    switch ($t.Kind) {
        'Som' {
            [void]$m.Items.Add((New-CtxItem 'Create a GPO in this domain, and Link it here...' { param($c) Invoke-GpSomAction 'New' } $ctx 0xE710))
            [void]$m.Items.Add((New-CtxItem 'Link an Existing GPO...' { param($c) Invoke-GpSomAction 'LinkExisting' } $ctx 0xE71B))
            $bi = New-CtxItem 'Block Inheritance' { param($c) $ui.chkGpBlock.IsChecked = -not [bool]$ui.chkGpBlock.IsChecked; Invoke-GpSomAction 'Block' } $ctx
            $bi.IsChecked = [bool]$ui.chkGpBlock.IsChecked
            [void]$m.Items.Add($bi)
            Add-CtxSeparator $m
            [void]$m.Items.Add((New-CtxItem 'Group Policy Update...' { param($c) Invoke-GpUpdateOnOu $c.DN $c.Name } $ctx 0xE895))
        }
        'Link' {
            $g = $script:GpoById[$t.Id]
            $l = @($script:GpLinks.Where({ $_.GpoId -eq $t.Id -and $_.Target -eq $t.DN }, 'First'))[0]
            [void]$m.Items.Add((New-CtxItem 'Edit...' { param($c) Edit-GpoSettings } $ctx 0xE70F -Bold -Enabled ([bool]$g)))
            $en = New-CtxItem 'Enforced' { param($c) Invoke-GpLinkNodeAction 'Enforced' } $ctx
            $en.IsChecked = $l.Enforced -eq 'Yes'
            $le = New-CtxItem 'Link Enabled' { param($c) Invoke-GpLinkNodeAction 'Enabled' } $ctx
            $le.IsChecked = $l.Enabled -eq 'Yes'
            [void]$m.Items.Add($en); [void]$m.Items.Add($le)
            [void]$m.Items.Add((New-CtxItem 'Save Report...' { param($c) Save-GpoReport } $ctx 0xE74E -Enabled ([bool]$g)))
            Add-CtxSeparator $m
            [void]$m.Items.Add((New-CtxItem 'Delete' { param($c) Invoke-GpLinkNodeAction 'Unlink' } $ctx 0xE74D))
            [void]$m.Items.Add((New-CtxItem 'Rename...' { param($c) Rename-GpoSelected } $ctx 0xE8AC -Enabled ([bool]$g)))
        }
        'Gpos' { Add-GpoContainerMenuItems $m }
        'Gpo'  { Add-GpoMenuItems $m $script:GpoById[$t.Id] }
    }
    Add-CtxSeparator $m
    [void]$m.Items.Add((New-CtxItem 'Refresh' { param($c) Update-GpoList } $ctx 0xE72C))
    $m.PlacementTarget = $ui.treeGp
    $m.Placement = 'MousePoint'
    $m.IsOpen = $true
}

# Right-click on a row of the Linked Group Policy Objects list.
function Open-GpSomLinkMenu {
    $rows = @($ui.gridGpSomLinks.SelectedItems)
    $m = New-ContextMenu
    $ctx = @{}
    if ($rows.Count) {
        $one = $rows.Count -eq 1
        $g = if ($one) { $script:GpoById[$rows[0].Id] }
        [void]$m.Items.Add((New-CtxItem 'Edit...' { param($c) Edit-GpoSettings } $ctx 0xE70F -Bold -Enabled ([bool]$g)))
        [void]$m.Items.Add((New-CtxItem 'Open' { param($c) $r = $ui.gridGpSomLinks.SelectedItem; Select-GpNode "link|$($r.Id)|$(Get-GpDnKey $r.Target)" } $ctx 0xE8A7 -Enabled $one))
        $en = New-CtxItem 'Enforced' { param($c) Invoke-GpSomAction 'Enforced' } $ctx
        $en.IsChecked = -not @($rows | Where-Object { $_.Enforced -ne 'Yes' }).Count
        $le = New-CtxItem 'Link Enabled' { param($c) Invoke-GpSomAction 'Enabled' } $ctx
        $le.IsChecked = -not @($rows | Where-Object { $_.Enabled -ne 'Yes' }).Count
        [void]$m.Items.Add($en); [void]$m.Items.Add($le)
        Add-CtxSeparator $m
        [void]$m.Items.Add((New-CtxItem 'Move up' { param($c) Invoke-GpSomAction 'Up' } $ctx 0xE70E -Enabled $one))
        [void]$m.Items.Add((New-CtxItem 'Move down' { param($c) Invoke-GpSomAction 'Down' } $ctx 0xE70D -Enabled $one))
        Add-CtxSeparator $m
        [void]$m.Items.Add((New-CtxItem 'Delete link' { param($c) Invoke-GpSomAction 'Unlink' } $ctx 0xE74D))
    }
    else {
        [void]$m.Items.Add((New-CtxItem 'Link an Existing GPO...' { param($c) Invoke-GpSomAction 'LinkExisting' } $ctx 0xE71B))
        [void]$m.Items.Add((New-CtxItem 'Create a GPO here...' { param($c) Invoke-GpSomAction 'New' } $ctx 0xE710))
    }
    $m.PlacementTarget = $ui.gridGpSomLinks
    $m.Placement = 'MousePoint'
    $m.IsOpen = $true
}

# GPMC's "Group Policy Update..." on an OU: every enabled computer in it and below.
function Invoke-GpUpdateOnOu([string]$DN, [string]$Name) {
    Set-Status "Finding the computers in $Name ..."
    $rows = @(ConvertTo-Rows @(Invoke-Remote (Get-GpServerName) $script:sbGpOuComputers @($DN)) | Sort-Object Name)
    if (-not $rows.Count) { throw "There are no enabled computers in $Name or below it." }
    Invoke-GpUpdateOnComputers $rows
}

# ---- gpupdate on computers (from the AD tab). Talks to each computer directly over WinRM.
function Invoke-GpUpdateOnComputers([object[]]$Rows) {
    $Rows = @($Rows | Where-Object { $null -ne $_ -and $_.Class -eq 'computer' })
    if (-not $Rows.Count) { throw 'Select one or more computers.' }
    $names = ($Rows | Select-Object -First 10 | ForEach-Object { $_.Name }) -join ', '
    if ($Rows.Count -gt 10) { $names += ", ... ($($Rows.Count) in all)" }
    $r = Show-InputDialog -Title 'Update Group Policy' -Note ("Runs gpupdate /force on $names. PowerShell remoting (WinRM) has to be on for those computers. " +
        'Esc stops after the current computer.') -Fields @(
        @{ Name = 'Users'; Label = 'Also refresh user policy for the users signed in'; Type = 'Check'; Default = $true })
    if (-not $r) { return }
    $done = @(); $failed = @()
    foreach ($row in $Rows) {
        $target = Resolve-Fqdn $row.Name
        Assert-HostName $target 'Computer'
        Set-Status "Running gpupdate on $target ..."
        try {
            $out = (@(Invoke-Remote $target $script:sbGpUpdate @([bool]$r.Users)) | ForEach-Object { [string]$_ }) -join "`n"
            $done += "${target}:`n$out"
            Write-Audit "gpupdate /force on $target$(if ($r.Users) { ' (computer and user)' })"
        }
        catch {
            if ($_.Exception -is [OperationCanceledException]) { throw }
            $failed += "${target}: $($_.Exception.Message -replace '\s+', ' ')"
        }
        finally {
            # Workstations are not kept connected, unless a tab of this tool is using the same server.
            if (-not @($script:Svc.Values | Where-Object { $_.State -ne 'Off' -and (Test-SameHost $_.Server $target) }).Count) { Remove-RemoteSession $target }
        }
    }
    Set-Status "gpupdate finished on $($done.Count) of $($Rows.Count) computer(s)."
    if ($done.Count) { Show-Message (($done | Select-Object -First 5) -join "`n`n") 'Group Policy update' }
    if ($failed.Count) { throw "gpupdate failed on $($failed.Count) computer(s):`n`n$(($failed | Select-Object -First 15) -join "`n")" }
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
    @{ Label = 'PowerShell (network as admin)'; Target = 'WindowsPowerShell\v1.0\powershell.exe'; Args = '-NoExit -NoLogo -Command "$Host.UI.RawUI.WindowTitle = ''PowerShell - network access uses admin credentials''"' }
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
    Initialize-NetOnlyLauncher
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
    $start = { param($u, $d) [NetOnlyLauncher]::Start($u, $d, $script:Cred.Password, $app, $cmd.Trim(), (Get-EnvironmentBlock), $sys) }
    $code = { param($err) $x = $err.Exception; while ($x.InnerException) { $x = $x.InnerException }; if ($x -is [ComponentModel.Win32Exception]) { $x.NativeErrorCode } }
    try { $procId = & $start $user $domain }
    catch {
        $n = & $code $_
        # 1348 "The validation information class requested was invalid": on Entra-joined PCs Windows can refuse
        # DOMAIN\user here (seen with the on-prem domain's own name). The same account as user@dns.domain works.
        $dns = if ($script:DomainInfo) { $script:DomainInfo.DNSRoot } elseif ($script:GpDomain) { $script:GpDomain.DNSRoot } else { $ui.txtDomain.Text.Trim() }
        if ($n -eq 1348 -and $domain -and $dns) {
            try { $procId = & $start "$user@$dns" $null }
            catch { $n = & $code $_; if ($n -ne 740) { throw } }
        }
        if ($n -eq 740) { throw "$Target needs elevation. Close this tool and start it again with 'Run as administrator'." }
        if (-not $procId) { throw }
    }
    Write-Log "Opened $Target (process $procId); network access uses $($script:Cred.UserName)"
}

function Expand-ConsoleArgs([string]$Template) {
    if (-not $Template) { return '' }
    $dc = Resolve-Fqdn $ui.txtDC.Text
    $dns = Resolve-Fqdn $ui.txtDns.Text
    if (-not $dns) { $dns = $dc }
    Assert-HostName $dc 'Domain controller'; Assert-HostName $dns 'DNS server'; Assert-HostName $ui.txtDomain.Text.Trim() 'Domain'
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
$script:Window = [Windows.Markup.XamlReader]::Parse($xaml.Replace('<!--THEME-->', $script:ThemeBody))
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
Set-ToolButton $ui.btnGpRefresh 0xE72C ''
Set-ToolButton $ui.btnGpNew 0xE710 'New GPO'
Set-ToolButton $ui.btnGpEdit 0xE70F 'Edit'
Set-ToolButton $ui.btnGpDelete 0xE74D ''
foreach ($t in $script:GpoStatusNames.Values) { [void]$ui.cmbGpStatus.Items.Add($t) }

$script:Settings = Get-ToolSettings
$ui.txtDomain.Text = $script:Settings.Domain
$ui.txtDC.Text = $script:Settings.DC
$ui.txtDns.Text = $script:Settings.Dns
$ui.cmbDhcp.Text = $script:Settings.Dhcp
Initialize-ConsoleButtons

# ---- AD / DNS / DHCP / Group Policy connections: each part connects the first time its tab is opened (lazy loading).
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

    $menu = New-ContextMenu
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
    [void]$script:Window.Dispatcher.BeginInvoke($script:PendingConnectAction, [Windows.Threading.DispatcherPriority]::Background)
}

$script:PendingConnectAction = [Action] {
    # Another call is still running (the window pumps while it waits): try again once it is done.
    if ($script:BusyDepth -gt 0) {
        [void]$script:Window.Dispatcher.BeginInvoke($script:PendingConnectAction, [Windows.Threading.DispatcherPriority]::Background)
        return
    }
    $k = $script:PendingConnect
    $script:PendingConnect = $null
    # Only if its tab is still the one open (switching quickly through tabs connects just the last one).
    if ($k -and $script:Svc[$k].State -in 'Off', 'Error' -and $ui.tabs.SelectedItem -eq $ui[$script:Svc[$k].Tab]) {
        Invoke-Safe -What "Connect $k" -Action { Connect-Service $k }
    }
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
            'GP' {
                $s.Server = Get-DcName
                Set-Status "Connecting to Group Policy on $($s.Server) ..."
                Update-GpoList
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
        'GP' {
            $script:GpDetailTimer.Stop()
            $script:Gpos = @(); $script:GpLinks = @(); $script:GpDomain = $null; $script:GpKeepId = $null
            $ui.gridGpo.ItemsSource = $null; $ui.txtGpCount.Text = ''
            Clear-GpoDetail
            Clear-GpTree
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
        Invoke-Safe -What 'Change DHCP server' -Action { Sync-ServerBox 'DHCP' }
    }
})

# A server name changed while that part is connected: drop the old connection (and its data, so nothing
# can act on the old server by mistake) and connect to the new one if its tab is open.
# "dc1" and "dc1.contoso.com" are the same server (the domain may only have been filled in after connecting).
function Test-SameHost([string]$A, [string]$B) {
    if ($A -eq $B) { return $true }
    if (-not $A -or -not $B -or ($A.Contains('.') -and $B.Contains('.'))) { return $false }
    $A.Split('.')[0] -eq $B.Split('.')[0]
}

function Sync-ServerBox([string]$Key) {
    $s = $script:Svc[$Key]
    if ($s.State -ne 'On') { return }
    $want = switch ($Key) {
        'AD'   { Resolve-Fqdn $ui.txtDC.Text }
        'DNS'  { $n = Resolve-Fqdn $ui.txtDns.Text; if ($n) { $n } else { Resolve-Fqdn $ui.txtDC.Text } }
        'DHCP' { Resolve-Fqdn $ui.cmbDhcp.Text }
        'GP'   { Resolve-Fqdn $ui.txtDC.Text }
    }
    if (-not $want -or (Test-SameHost $want $s.Server)) { return }
    Disconnect-Service $Key
    Set-Status "$($s.Label): switching to $want ..."
    Request-ServiceConnect $Key
}
foreach ($spec in @(@('txtDC', @('AD', 'DNS', 'GP')), @('txtDns', @('DNS')), @('cmbDhcp', @('DHCP')))) {
    $box = $ui[$spec[0]]
    $box.Tag = $spec[1]
    $box.Add_LostKeyboardFocus({
        param($sender, $e)
        if ($sender.IsKeyboardFocusWithin -or ($sender -is [Windows.Controls.ComboBox] -and $sender.IsDropDownOpen)) { return }
        $keys = $sender.Tag
        Invoke-Safe -What 'Change server' -Action { foreach ($k in $keys) { Sync-ServerBox $k } }
    })
    $box.Add_KeyDown({
        param($sender, $e)
        if ($e.Key -ne 'Return') { return }
        $keys = $sender.Tag
        Invoke-Safe -What 'Change server' -Action { foreach ($k in $keys) { Sync-ServerBox $k } }
    })
}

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
    if ($ui.tabs.SelectedItem -eq $ui.tabGp -and $script:Svc.GP.State -eq 'On') {
        $ctrl = ([Windows.Input.Keyboard]::Modifiers -band [Windows.Input.ModifierKeys]::Control) -ne 0
        if ($e.Key -eq 'F5') { $e.Handled = $true; Invoke-Safe -What 'Load GPOs' -Action { $script:GpDetailFor = $null; Update-GpoList } }
        elseif ($ctrl -and $e.Key -eq 'F') {
            $e.Handled = $true
            Invoke-Safe -What 'Filter' -Action { Select-GpNode 'gpos'; $script:Window.UpdateLayout(); [void]$ui.txtGpFilter.Focus(); $ui.txtGpFilter.SelectAll() }
        }
        return
    }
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
$script:DnsFilterTimer = New-DebounceTimer { Update-DnsView }
$script:LeaseFilterTimer = New-DebounceTimer { Update-LeaseView }
$ui.btnDnsZones.Add_Click({ Invoke-Safe -What 'Load DNS zones' -Action { Update-DnsZones } })
$ui.gridZones.Add_SelectionChanged({ Invoke-Safe -What 'Load DNS records' -Action { Update-DnsRecords } })
$ui.btnDnsRefresh.Add_Click({ Invoke-Safe -What 'Load DNS records' -Action { Update-DnsRecords } })
$ui.txtDnsFilter.Add_TextChanged({ Start-Debounced $script:DnsFilterTimer })
$ui.cmbDnsType.Add_SelectionChanged({ if ($script:Window.IsLoaded) { Update-DnsView } })
$ui.btnDnsAdd.Add_Click({ Invoke-Safe -What 'Add DNS record' -Action { Add-DnsRecordFromDialog } })
$ui.btnDnsEdit.Add_Click({ Invoke-Safe -What 'Edit DNS record' -Action { Edit-DnsRecordFromDialog } })
$ui.gridDns.Add_MouseDoubleClick({ Invoke-Safe -What 'Edit DNS record' -Action { if ($ui.gridDns.SelectedItem) { Edit-DnsRecordFromDialog } } })
$ui.btnDnsDelete.Add_Click({ Invoke-Safe -What 'Delete DNS records' -Action { Remove-DnsRecordsSelected } })

# ---- DHCP
$ui.btnDhcpScopes.Add_Click({ Invoke-Safe -What 'Load DHCP scopes' -Action { Update-DhcpScopes } })
$ui.gridScopes.Add_SelectionChanged({ Invoke-Safe -What 'Load scope' -Action { Update-DhcpScopeDetail } })
$ui.txtLeaseFilter.Add_TextChanged({ Start-Debounced $script:LeaseFilterTimer })
$ui.btnLeaseReserve.Add_Click({
    Invoke-Safe -What 'Make reservation' -Action {
        $sel = @($ui.gridLeases.SelectedItems)
        try { Convert-LeasesToReservations $sel } finally { if ($sel.Count) { Update-DhcpScopeDetail } }
    }
})
$ui.btnLeaseDelete.Add_Click({ Invoke-Safe -What 'Delete lease' -Action { if ((Remove-Leases @($ui.gridLeases.SelectedItems)) -ne $false) { Update-DhcpScopeDetail } } })
$ui.btnResAdd.Add_Click({ Invoke-Safe -What 'Add reservation' -Action { Add-DhcpReservationFromDialog } })
$ui.btnResDelete.Add_Click({
    Invoke-Safe -What 'Delete reservation' -Action {
        $sel = @($ui.gridRes.SelectedItems)
        if (-not $sel.Count) { throw 'Select one or more reservations first.' }
        if (-not (Confirm-Action "Delete $($sel.Count) reservation(s)?`n`n$(($sel | ForEach-Object { "$($_.IPAddress)  $($_.Name)  $($_.ClientId)" }) -join "`n")")) { return }
        try { $n = Invoke-DhcpBatch 'RemoveReservation' $sel { param($x) "delete reservation $($x.IPAddress) ($($x.Name), $($x.ClientId))" } }
        finally { Update-DhcpScopeDetail }
        Set-Status "Deleted $n reservation(s)."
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
        try { Invoke-DhcpChange 'Replicate' @{ ScopeId = $sc.ScopeId } "replicate scope $($sc.ScopeId) to failover partner" }
        catch {
            if ($_.Exception -is [OperationCanceledException]) { throw }
            throw ("$($_.Exception.Message)`n`nThe DHCP server copies the scope to its partner itself, so it has to sign in to the partner. " +
                "Over PowerShell remoting that second hop is often refused. If so, replicate from the DHCP console on the Consoles tab.")
        }
        Set-Status "Scope $($sc.ScopeId) replicated."
    }
})

# ---- Group Policy
$script:GpFilterTimer = New-DebounceTimer { Update-GpoView }
# What the DC has to tell (permissions, inheritance, the report) loads shortly after the selection settles,
# so arrowing through the tree does not call the DC for every node.
$script:GpDetailTimer = New-DebounceTimer {
    if ($script:BusyDepth -gt 0) { Start-Debounced $script:GpDetailTimer; return }
    Invoke-Safe -What 'Load Group Policy' -Action { Update-GpPaneRemote }
} 150
$ui.treeGp.AddHandler([Windows.Controls.TreeViewItem]::ExpandedEvent, [Windows.RoutedEventHandler] {
    param($sender, $e)
    $item = $e.OriginalSource
    if ($item -is [Windows.Controls.TreeViewItem] -and -not $item.Tag.Loaded) { Invoke-Safe -What 'Expand' -Action { Expand-GpTreeItem $item } }
})
$ui.treeGp.Add_SelectedItemChanged({ if (-not $script:GpBuilding) { Invoke-Safe -What 'Open' -Action { Show-GpNode } } })
$ui.treeGp.Add_PreviewMouseRightButtonDown({
    param($sender, $e)
    $it = Find-VisualParent $e.OriginalSource ([Windows.Controls.TreeViewItem])
    if ($it) { $it.IsSelected = $true; [void]$it.Focus(); $e.Handled = $true }
})
$ui.treeGp.AddHandler([Windows.UIElement]::MouseRightButtonUpEvent, [Windows.Input.MouseButtonEventHandler] {
    param($sender, $e)
    $it = Find-VisualParent $e.OriginalSource ([Windows.Controls.TreeViewItem])
    if (-not $it) { return }
    $e.Handled = $true
    Invoke-Safe -What 'Menu' -Action { Open-GpTreeMenu $it }
}, $true)
$ui.treeGp.Add_PreviewKeyDown({
    param($sender, $e)
    $it = $ui.treeGp.SelectedItem
    if ($it -isnot [Windows.Controls.TreeViewItem] -or $it.Tag.Kind -notin 'Gpo', 'Link') { return }
    switch ($e.Key) {
        'Delete' { $e.Handled = $true; Invoke-Safe -What 'Delete' -Action { Remove-GpTreeSelection } }
        'F2'     { $e.Handled = $true; Invoke-Safe -What 'Rename GPO' -Action { Rename-GpoSelected } }
    }
})
# Switching tabs on the right loads what that tab needs (inheritance, the settings report).
foreach ($tc in @($ui.tabsGp, $ui.tabsGpSom)) {
    $tc.Add_SelectionChanged({ param($sender, $e) if ($e.OriginalSource -eq $sender) { Start-Debounced $script:GpDetailTimer } })
}
$ui.txtGpFilter.Add_TextChanged({ Start-Debounced $script:GpFilterTimer })
$ui.chkGpUnlinked.Add_Click({ Update-GpoView })
$ui.btnGpRefresh.Add_Click({ Invoke-Safe -What 'Load GPOs' -Action { $script:GpDetailFor = $null; $script:GpReportFor = $null; $ui.webGpSettings.Tag = $null; Update-GpoList } })
$ui.btnGpNew.Add_Click({ Invoke-Safe -What 'New GPO' -Action { [void](New-GpoFromDialog) } })
$ui.btnGpEdit.Add_Click({ Invoke-Safe -What 'Edit GPO' -Action { Edit-GpoSettings } })
$ui.btnGpDelete.Add_Click({ Invoke-Safe -What 'Delete' -Action { Remove-GpTreeSelection } })
$ui.btnGpLink.Add_Click({ Invoke-Safe -What 'Link GPO' -Action { Add-GpoLinkWithPicker } })
$ui.btnGpLinkEnable.Add_Click({ Invoke-Safe -What 'Link Enabled' -Action { Invoke-GpTabLinkAction 'Enabled' } })
$ui.btnGpEnforce.Add_Click({ Invoke-Safe -What 'Enforced' -Action { Invoke-GpTabLinkAction 'Enforced' } })
$ui.btnGpUnlink.Add_Click({ Invoke-Safe -What 'Delete link' -Action { Invoke-GpTabLinkAction 'Unlink' } })
$ui.btnGpFilterAdd.Add_Click({ Invoke-Safe -What 'Security filtering' -Action { Add-GpoFilter } })
$ui.btnGpFilterRemove.Add_Click({ Invoke-Safe -What 'Security filtering' -Action { Remove-GpoFilter @($ui.gridGpFilter.SelectedItems) } })
$ui.btnGpRename.Add_Click({ Invoke-Safe -What 'Rename GPO' -Action { Rename-GpoSelected } })
$ui.btnGpCopy.Add_Click({ Invoke-Safe -What 'Copy GPO' -Action { Copy-GpoSelected } })
$ui.btnGpComment.Add_Click({ Invoke-Safe -What 'GPO comment' -Action { Set-GpoComment } })
$ui.btnGpBackup.Add_Click({ Invoke-Safe -What 'Back up GPO' -Action { Backup-GpoToFile } })
$ui.btnGpImport.Add_Click({ Invoke-Safe -What 'Import settings' -Action { Import-GpoFromFile -Selected } })
$ui.btnGpReportOpen.Add_Click({ Invoke-Safe -What 'Settings report' -Action { Show-GpoReport } })
$ui.btnGpReportSave.Add_Click({ Invoke-Safe -What 'Save report' -Action { Save-GpoReport } })
foreach ($b in @(@('btnGpSomLink', 'LinkExisting'), @('btnGpSomNew', 'New'), @('btnGpSomUp', 'Up'), @('btnGpSomDown', 'Down'),
                 @('btnGpSomEnable', 'Enabled'), @('btnGpSomEnforce', 'Enforced'), @('btnGpSomUnlink', 'Unlink'))) {
    $ui[$b[0]].Tag = $b[1]
    $ui[$b[0]].Add_Click({ param($sender, $e) $op = $sender.Tag; Invoke-Safe -What $sender.Content -Action { Invoke-GpSomAction $op } })
}
$ui.chkGpBlock.Add_Click({ if (-not $script:GpLoading) { Invoke-Safe -What 'Block inheritance' -Action { Invoke-GpSomAction 'Block' } } })
$ui.gridGpSomLinks.Add_MouseDoubleClick({
    param($sender, $e)
    $row = Find-VisualParent $e.OriginalSource ([Windows.Controls.DataGridRow])
    if ($row) { $r = $row.Item; Invoke-Safe -What 'Open' -Action { Select-GpNode "link|$($r.Id)|$(Get-GpDnKey $r.Target)" } }
})
$ui.gridGpSomLinks.Add_PreviewKeyDown({ param($s, $e) if ($e.Key -eq 'Delete') { $e.Handled = $true; Invoke-Safe -What 'Delete link' -Action { Invoke-GpSomAction 'Unlink' } } })
$ui.gridGpSomLinks.Add_PreviewMouseRightButtonDown({
    param($sender, $e)
    $row = Find-VisualParent $e.OriginalSource ([Windows.Controls.DataGridRow])
    if ($row -and -not $row.IsSelected) { $ui.gridGpSomLinks.SelectedItems.Clear(); $row.IsSelected = $true }
})
$ui.gridGpSomLinks.AddHandler([Windows.UIElement]::MouseRightButtonUpEvent, [Windows.Input.MouseButtonEventHandler] {
    param($sender, $e)
    if (Find-VisualParent $e.OriginalSource ([Windows.Controls.Primitives.DataGridColumnHeader])) { return }
    if (-not (Find-VisualParent $e.OriginalSource ([Windows.Controls.DataGridRow]))) { $ui.gridGpSomLinks.SelectedItems.Clear() }
    $e.Handled = $true
    Invoke-Safe -What 'Menu' -Action { Open-GpSomLinkMenu }
}, $true)
$ui.cmbGpStatus.Add_SelectionChanged({
    param($sender, $e)
    if ($script:GpLoading -or -not $e.AddedItems.Count) { return }
    $g = Get-CurrentGpo
    if (-not $g) { return }
    $want = [string]$e.AddedItems[0]
    $key = @($script:GpoStatusNames.Keys | Where-Object { $script:GpoStatusNames[$_] -eq $want })[0]
    $script:GpStatusSet = $false
    Invoke-Safe -What 'GPO status' -Action { $script:GpStatusSet = [bool](Set-GpoStatus $g $key) }
    # Cancelled or failed: show the real status again.
    if (-not $script:GpStatusSet) { $script:GpLoading = $true; try { $ui.cmbGpStatus.SelectedItem = $g.Status } finally { $script:GpLoading = $false } }
})
# In the Group Policy Objects list, double-click (or Enter) opens the GPO in the tree, as in GPMC.
$ui.gridGpo.Add_MouseDoubleClick({
    param($sender, $e)
    $row = Find-VisualParent $e.OriginalSource ([Windows.Controls.DataGridRow])
    if ($row) { $id = $row.Item.Id; Invoke-Safe -What 'Open GPO' -Action { Select-GpNode "gpo|$id" } }
})
$ui.gridGpo.Add_PreviewKeyDown({
    param($sender, $e)
    switch ($e.Key) {
        'Delete' { $e.Handled = $true; Invoke-Safe -What 'Delete GPO' -Action { Remove-GpoSelected } }
        'F2'     { $e.Handled = $true; Invoke-Safe -What 'Rename GPO' -Action { Rename-GpoSelected } }
        'Return' { $e.Handled = $true; $g = $ui.gridGpo.SelectedItem; if ($g) { Invoke-Safe -What 'Open GPO' -Action { Select-GpNode "gpo|$($g.Id)" } } }
    }
})
$ui.gridGpo.Add_PreviewMouseRightButtonDown({
    param($sender, $e)
    $row = Find-VisualParent $e.OriginalSource ([Windows.Controls.DataGridRow])
    if ($row) { $row.IsSelected = $true }
})
$ui.gridGpo.AddHandler([Windows.UIElement]::MouseRightButtonUpEvent, [Windows.Input.MouseButtonEventHandler] {
    param($sender, $e)
    if (Find-VisualParent $e.OriginalSource ([Windows.Controls.Primitives.DataGridColumnHeader])) { return }
    $row = Find-VisualParent $e.OriginalSource ([Windows.Controls.DataGridRow])
    $e.Handled = $true
    Invoke-Safe -What 'Menu' -Action { Open-GpoContextMenu $(if ($row) { $row.Item }) }
}, $true)
$ui.gridGpLinks.Add_PreviewKeyDown({ param($s, $e) if ($e.Key -eq 'Delete') { $e.Handled = $true; Invoke-Safe -What 'Delete link' -Action { Invoke-GpTabLinkAction 'Unlink' } } })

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
        Start-Process -FilePath (Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe') -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $enc"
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
    param($sender, $e)
    # Closing while a call runs: cancel the call first; the window can be closed once it has stopped.
    if ($script:BusyDepth -gt 0) { $e.Cancel = $true; $script:CancelRequested = $true; return }
    Save-ToolSettings
    Clear-RemoteSessions -Wait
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
