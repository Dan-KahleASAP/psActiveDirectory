# AD / DNS / DHCP Admin Tool

A single PowerShell script (WPF window) for managing Active Directory, DNS and DHCP from
Intune / Entra-joined PCs that sign in with Windows Hello.

## Why the normal consoles fail

ADUC, DNS Manager and the DHCP console use the identity you signed in to Windows with. On an Entra-joined
PC that is not domain-joined, that identity often can't authenticate to on-prem AD. On a test PC,
`Get-ADDomain` returned *Authentication failed*. WinRM refused with *"Kerberos authentication
cannot be used with implicit credentials if the client computer is not joined to a domain"*.

Explicit credentials work. This tool always uses them.

## Start it

Double-click `Start-ADAdminTool.cmd`, or run:

```powershell
powershell.exe -STA -ExecutionPolicy Bypass -File .\ADAdminTool.ps1
```

Each part connects the first time you open its tab (lazy loading), so you only wait for what you use. At
start only the Active Directory tab connects. A dot on each tab shows its state:

- Grey: not connected yet. Yellow: connecting. Green: connected. Red: the connection failed. Hover over
  the tab for the reason, and click it to try again.
- Right-click a connected tab to **Reconnect** or **Disconnect** it.
- AD and DNS share one connection when the DNS server is the domain controller.

The first connection asks for an on-prem admin account (`CONTOSO\adminuser` or `adminuser@contoso.local`). The
password stays in memory only. The domain controller is found automatically. If no DHCP server is filled
in, the authorized DHCP servers are read from AD; the drop-down lists them too.

## What it does

| Tab | What you can do | How |
|---|---|---|
| Active Directory Users and Computers | Works like ADUC (see below). | PowerShell remoting to the DC |
| DNS | List zones and records, filter, add A/AAAA (with PTR), CNAME, PTR, TXT and MX records. Edit the data and TTL, delete records. | PowerShell remoting to the DNS server (defaults to the DC) |
| DHCP | List scopes with usage and failover. View leases and reservations. Find a lease in all scopes by IP, MAC or host name. Turn leases into reservations, add and delete reservations, delete leases. View scope options, activate or deactivate a scope, replicate to the failover partner (done automatically after reservation changes). | PowerShell remoting to the DHCP server |
| Consoles (RSAT) | Opens ADUC, AD Admin Center, DNS, DHCP, GPMC, Sites and Services, Domains and Trusts, ADSI Edit, or a PowerShell window. They run as you on the PC but use the admin account for all network access (what `runas /netonly` does). | `CreateProcessWithLogonW` with `LOGON_NETCREDENTIALS_ONLY` |
| Log | Every change made, with the admin account that made it. | Also written to `%APPDATA%\ADAdminTool\actions.log` |

### The Active Directory tab

It is laid out and behaves like ADUC:

- **Tree and contents.** The domain's OUs and containers are on the left and expand as you open them. The
  selected container's contents are on the right, with ADUC's icons and type names. Disabled accounts are
  greyed out and locked-out users show a red padlock. **Advanced features** shows the System, LostAndFound
  and other hidden containers, like *View > Advanced Features* in ADUC.
- **Right-click menus.** Users get Copy, Add to a group, Enable/Disable Account, Reset Password, Unlock
  Account, Move, Delete, Rename and Properties. Computers also get their LAPS password. OUs and containers
  get Open, New and Find. Empty space gets New, Find and Refresh. Several selected objects can be enabled,
  disabled, moved, deleted or added to a group at once.
- **New** (right-click, or the toolbar): User, Group, Computer, Organizational Unit and Contact, with ADUC's
  fields. The full name and pre-Windows 2000 name fill themselves in as you type. **Copy...** on a user
  copies groups, address (not street), profile paths, department, company, manager and expiry, as ADUC does.
- **Properties** (double-click or Enter) opens tabbed pages like ADUC's:
  - User: General, Address, Account (logon names, unlock, account options, expiry), Profile, Telephones,
    Organization (manager, direct reports), Member Of (with Set Primary Group).
  - Group: General (scope and type), Members, Member Of, Managed By.
  - Computer: General, Operating System, Member Of, Location, Managed By, LAPS.
  - Contact and OU pages match ADUC as well.
  - Every object has **Object** (canonical name, dates, protect from accidental deletion) and
    **Attribute Editor** (every attribute; edit any of them).
  - Nothing is saved until **OK** or **Apply**.
- **E-mail Addresses** (a Properties tab for users, contacts and groups, also on the right-click menu)
  edits the `proxyAddresses` aliases:
  - Add, edit and remove SMTP aliases and SIP or X500 addresses, and choose the primary SMTP address.
  - Making an address primary also updates the E-mail field.
  - Adding an address that another object already uses shows a warning first, since duplicates break mail
    and Entra Connect sync.
- **Drag and drop** objects from the list onto a container in the tree to move them. ADUC's warning is
  shown first.
- **Find** searches the current container and everything below it by name, username, display name or
  e-mail (`*` allowed). **Locked out** lists every locked-out user in the domain.
- **Keys:** Enter = Properties or open, Delete, F2 = Rename, Backspace = up one level, F5 = refresh,
  Ctrl+F = find.

## Requirements

- Windows PowerShell 5.1 (built in). PowerShell 7 also works.
- The AD, DNS and DHCP tabs need **no RSAT** on the PC. They need WinRM (PowerShell remoting) on the DC and the
  DHCP server, which is on by default on Windows Server. The admin account needs remoting rights there.
  Domain Admins have them by default.
- Use full server names (`dc01.contoso.local`). Short names get the domain added automatically. IP addresses
  force NTLM, which WinRM rejects unless the server is in TrustedHosts.
- The Consoles tab needs RSAT on the PC. The **Install missing RSAT tools** button installs the AD, DNS,
  DHCP and Group Policy tools (it needs local admin rights).

Settings (domain, servers, last username; never the password) are saved in
`%APPDATA%\ADAdminTool\settings.json`.

## No-code alternative

To open just one console with admin network credentials, without the tool:

```powershell
runas /netonly /user:CONTOSO\adminuser "mmc.exe dsa.msc /domain=contoso.local"
```

If that fails with error 740 (elevation required), run it from an elevated prompt.

## License

MIT. See [LICENSE](LICENSE).
