# AD / DNS / DHCP / Group Policy Admin Tool

A single PowerShell script (WPF window) for managing Active Directory, DNS, DHCP and Group Policy from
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
- AD, DNS and Group Policy share one connection when they use the same domain controller.

The first connection asks for an on-prem admin account (`CONTOSO\adminuser` or `adminuser@contoso.local`). The
password stays in memory only. The domain controller is found automatically. If no DHCP server is filled
in, the authorized DHCP servers are read from AD; the drop-down lists them too.

While a part is connected, everything it does goes to the server it connected to. If you change a server
name at the top, that part reconnects to the new server (when you leave the box or press Enter).

### Working with it

- **The window never freezes.** Remote calls run in the background. A thin blue bar shows that something
  is running, and **Esc cancels** it. Clicks and typing are ignored until it finishes, so nothing runs twice.
- **An unreachable server fails in about 2 seconds** instead of the usual 20 or more.
- **Changes to many objects go in one call.** Deleting 50 objects, records or leases takes one round trip,
  and every result is reported. If some fail, the rest still happen and you see which ones failed and why.
- **Big lists stay quick.** Filters wait until you stop typing. A container with more than 5,000 objects
  shows the first 5,000 (ADUC stops at 2,000); use **Find** for the rest.
- **Look.** The window follows the Windows 11 (Fluent) style: rounded controls, a command bar and an accent
  colour for the main button in each dialog.

## What it does

| Tab | What you can do | How |
|---|---|---|
| Active Directory Users and Computers | Works like ADUC (see below). | PowerShell remoting to the DC |
| DNS | List zones and records, filter, add A/AAAA (with PTR), CNAME, PTR, TXT and MX records. Edit the data and TTL, delete records. | PowerShell remoting to the DNS server (defaults to the DC) |
| DHCP | List scopes with usage and failover. View leases and reservations. Find a lease in all scopes by IP, MAC or host name. Turn leases into reservations, add and delete reservations, delete leases. View scope options, activate or deactivate a scope, replicate to the failover partner. After a reservation or lease change, the scope is replicated automatically. If the DHCP server can't reach its partner (remoting often blocks that second hop), the tool makes the same change on the partner directly. | PowerShell remoting to the DHCP server |
| Group Policy | Works like Group Policy Management (see below). | PowerShell remoting to the DC |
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
  disabled, moved, deleted or added to a group at once. Deleting an OU that still contains objects asks
  again before deleting everything in it.
- **LAPS.** Copying a LAPS password keeps it out of Windows clipboard history and cloud clipboard sync,
  clears the clipboard after 30 seconds, and writes the copy to the log.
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
    **Attribute Editor** (every attribute; edit any that AD lets you change).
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
- **Group Policy...** on an OU or the domain (right-click) shows what is linked there and what it inherits.
  **Update Group Policy...** on one or more computers runs `gpupdate /force` on them (see below).

### The Group Policy tab

It is laid out and behaves like Group Policy Management (GPMC):

- **The tree** on the left: *Forest > Domains > your domain*. Under the domain and each OU are the GPOs
  linked there (in link order), then the child OUs, then **Group Policy Objects** and **WMI Filters**, as
  in GPMC. A disabled link is greyed out, an enforced link has a padlock, and an OU that blocks inheritance
  has a blue **!**. Everything in the tree comes from AD in one call, so it opens instantly, even with
  hundreds of GPOs and OUs.
- **The domain or an OU** shows two tabs:
  - **Linked Group Policy Objects**: link order, enforced, link enabled, GPO status, WMI filter. **Link an
    Existing GPO...**, **Create a GPO here...**, **Move up** / **Move down**, turn links on or off, enforce
    them, or delete them (the GPO stays). Double-click a row to open that GPO.
  - **Group Policy Inheritance**: everything that applies there, in order of precedence, with **Block
    inheritance**. It is loaded from the DC only when you open the tab.
- **A GPO** (under Group Policy Objects, or a link under an OU) shows four tabs:
  - **Scope**: where it is linked (**Link to OU...**, link enabled, enforced, delete link), and **Security
    Filtering** (add or remove users, groups and computers). Removing *Authenticated Users* keeps its Read
    permission, so computers can still read the GPO (needed since the MS16-072 update). Opened from a link,
    that link is already selected.
  - **Details**: ID, owner, dates, comment, and the AD and SYSVOL versions of the user and computer parts
    (a mismatch means replication has not finished). Set the **GPO Status**, **Rename**, **Copy**, edit the
    **Comment**, **Back Up...** to a .zip on this PC, or **Import Settings...** from a backup.
  - **Settings**: the settings report, as on GPMC's Settings tab. **Open in browser** or **Save Report...**.
  - **Delegation**: who can read, apply, edit or change the GPO (view only).
- **Group Policy Objects** lists every GPO with a filter box and **Not linked** (GPOs that do nothing).
- **WMI Filters** lists the filters, their queries and which GPOs use them (view only).
- **Right-click menus** match GPMC's:
  - domain and OUs: Create a GPO in this domain, and Link it here; Link an Existing GPO; Block Inheritance;
    Group Policy Update.
  - links: Edit, Enforced, Link Enabled, Save Report, Delete (the link), Rename.
  - GPOs: Edit, GPO Status, Back Up, Import Settings, Save Report, Copy, Delete, Rename.
  - Group Policy Objects: New, and import a backup as a new GPO.
- **Edit** opens the Group Policy Management Editor for the GPO with the admin account, the same way the
  Consoles tab opens consoles. This needs the RSAT Group Policy tools on the PC.
- **Delete** asks first and lists the links that go with the GPO. The Default Domain Policy and Default
  Domain Controllers Policy cannot be deleted here. Links and security filtering are not part of a backup,
  as in GPMC.
- **Group Policy Update...** (right-click an OU here, or computers on the Active Directory tab) runs
  `gpupdate /force` on each computer, over PowerShell remoting straight to the computer, so WinRM has to be
  on there. User policy is refreshed for whoever is signed in, the way `Invoke-GPUpdate` does it: a one-off
  scheduled task. Computers are done one after the other; Esc stops after the current one.
- **Group Policy...** on an OU or the domain on the Active Directory tab opens the same view of that OU in
  a window.
- **Keys:** Delete (a GPO, or a link), F2 = Rename, F5 = refresh, Ctrl+F = filter the GPO list.

Every change is written to the log.

## Requirements

- Windows PowerShell 5.1 (built in). PowerShell 7 also works.
- The AD, DNS, DHCP and Group Policy tabs need **no RSAT** on the PC. They need WinRM (PowerShell remoting)
  on the DC and the DHCP server, which is on by default on Windows Server. The Group Policy tab also needs the
  Group Policy Management feature on the DC (domain controllers have it by default). The admin account needs remoting rights there.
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
