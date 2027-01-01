# Security model

The design of NT security in gala: tokens, elevation, security
descriptors, the access check, accounts and logons, sessions, remote
sessions from a browser, integrity levels and UIPI.
The implementation detail (layouts, the groups each token gets, every
service's rules) is in ARCHITECTURE: "Access tokens", "Security
descriptors", "Access checks", "Accounts and logon", "Windows across
processes: UIPI", "Plan: sessions and remote desktops".

Clean-room sources: Microsoft's documentation (Access Control, the
security descriptor and ACE formats, AccessCheck's algorithm, the SDDL
format, token information classes, privileges, LogonUser/LsaLogonUser),
"Windows Internals" (chapter on security), Wine and ReactOS behaviour,
and black-box results on Windows. No Windows code.

## Status

The model is built in phases S1-S6, each from a test program with
Windows' results. (These are security phases; ROADMAP's SMP items S1-S4
are unrelated.)

| Phase | Tests | State | Left |
|---|---|---|---|
| **S1** Tokens in the kernel, elevation | `token_test`, `runas_test`, `runas_declined`, `uac_test`, `uac_consent_yes`, `uac_consent_no`, `uac_manifest_test`, `uac_manifest_user`, `uac_manifest_yes` | done | NtAccessCheck, NtImpersonateThread, NtAdjustGroupsToken; the credentials prompt, COM elevation ("Elevation") |
| **S2** Descriptors kept on objects | `security_test` | done | SetSecurityInfo of an unprotected DACL does not re-apply inheritance; SACLs kept, no auditing |
| **S3** Access checks at open, a second account | `access_test`, `procsec_test`, `procsec_lx`, `acl_test`, `acl_admin`, `acl_system` | done for files, keys, named objects, processes, threads and tokens; impersonation's rules; Linux signals between users (kill(2)'s permission); the system's files and keys with Windows' DACLs | pipes and other devices, traversal; object directories' own descriptors (only the sessions' BaseNamedObjects rules hold); UAC virtualization (a legacy program writing Program Files or HKLM\SOFTWARE is refused, ROADMAP UAC); gala's own programs (`gala.exe`, `installer.exe`) in the run directory `C:\gala`, which users write, rather than in a directory only administrators write (ROADMAP SEC) |
| **S4** Logons and per-user processes | `logon_test`, `system_test`, `lsa_test`, `profile_test`; `sshd_login`, `sshd_password` | sshd's key and password logins work; the account database (HKLM\SAM) is SYSTEM's, its names answered to anyone by the kernel | logon rights enforced for ordinary accounts; NetUserAdd; KERB_S4U_LOGON; untrusted callers' S4U tokens should be identification-level; changes to account rights and SID mappings are made in the caller, so only SYSTEM makes them (an elevated administrator's are refused, where Windows' LSA makes them) |
| **S5** Restricted tokens and integrity | `restricted_test`, `label_test`, `appcontainer_test` | done | |
| **S6** The desktop's windows (UIPI, sessions) | `uipi_test`, `gala_cli_test`, `session_test`, `procsec_test` | UIPI and per-session desktops done; a session's named objects and consoles are its own; SeCreateGlobalPrivilege for `Global\` file mappings | uiAccess; hooks across levels; window handle validation from lower levels |

Persistence (the disk items): D1 virtio-blk (`disk_test`;
`\\.\PhysicalDrive0` for Administrators and SYSTEM only), D2 a file
system that keeps descriptors (boot option `persist`: changes to C:,
descriptors included, are a log on the disk replayed at boot;
`persist_test`), D3 the registry kept (its changes, key descriptors
included, are a log in `C:\Windows\System32\config\gala.reglog`,
replayed after the seed; not Windows' hive format), D4 files' contents
in the disk's data area (a disk-backed C:; `volume_test`): a cluster a
file gives up is not handed to another file before the record giving
it up is on the disk, so no crash replays one file's page with
another's data (ARCHITECTURE "A disk-backed C:").

## Driving programs

- **Win32-OpenSSH (sshd)**: checks that its host keys and
  `authorized_keys` are owned by the user, Administrators or SYSTEM and
  writable by nobody else (GetNamedSecurityInfo, ACEs), so the answers
  must be the real descriptors. A login needs a token for the user
  (LogonUserW with a password, or an S4U logon through LsaLogonUser for
  key authentication, after LsaRegisterLogonProcess), CreateProcessAsUserW
  of the session process under it, impersonation while reading the
  user's files, per-user profile directories, and a virtual account for
  its privilege-separation child.
- **The RDP server (rdpsrv.exe)**: network level authentication before
  anything is shown, as Windows' default: CredSSP over TLS, its public
  key proofs binding the NTLM exchange to the TLS connection (a proxy
  between the two fails them); inside SPNEGO (mstsc's Negotiate) the
  mechListMICs protect the mechanism list from a downgrade, required
  when NTLM was not the client's first choice; the delegated credentials' user the one
  NTLM authenticated, a blank password refused (Windows'
  LimitBlankPasswordUse: the boot user `gala` cannot log on over RDP),
  then LogonUserW for the session's token and a session of its own
  (SeTcbPrivilege, as SYSTEM). TLS without NLA and RDP's own RC4
  security are never offered. Its certificate's private key is in
  `%ProgramData%\gala\rdp`, a directory for SYSTEM and Administrators
  alone (protected DACL). Not yet: the Remote Desktop Users group (any
  account with a password may log on), REMOTE INTERACTIVE logons, a
  lockout after failed tries (ARCHITECTURE "The RDP server").
- **PostgreSQL**: refuses to run with administrative rights and drops
  them with CreateRestrictedToken (pg_ctl's CreateRestrictedProcess);
  checks its data directory's permissions; needs a persistent disk.
- **SQL Server LocalDB kept across reboots**: the instance's files and
  registration on a disk; SqlUserInstance sets ACLs on the instance
  folders.

## Tokens

A `Token` kernel object type, as documented in "Access Tokens": user
SID; groups (SID and attributes: mandatory, enabled, owner, logon id,
deny-only, integrity); privileges (LUID and attributes); owner and
primary group; default DACL; integrity level (the mandatory label
group, which TokenIntegrityLevel reports with SE_GROUP_INTEGRITY |
SE_GROUP_INTEGRITY_ENABLED); logon session (AuthenticationId LUID); type (primary,
impersonation) and impersonation level; token and modified ids;
restricting SIDs (CreateRestrictedToken); source; elevation type.

- A process holds a primary token: inherited from its creator unless
  created with one (CreateProcessAsUserW). Processes started at boot run
  as the boot user `gala`; the boot option `as=system` starts the `run=`
  programs as SYSTEM.
- A thread may hold an impersonation token
  (NtSetInformationThread(ThreadImpersonationToken), or a pipe server
  impersonating its client). As ImpersonateLoggedOnUser,
  ImpersonateNamedPipeClient and SetThreadToken document, it holds one
  at impersonation level or above only if its process has
  SeImpersonatePrivilege enabled, or the token is its own user's at or
  below its integrity level, or the token comes from a logon with
  explicit credentials (LogonUserW) by a process in its logon session;
  otherwise it gets the token at identification level, which opens
  nothing. A pipe client's context is at the level its
  SECURITY_QUALITY_OF_SERVICE allows (CreateFile's SECURITY_SQOS_PRESENT
  flags; without them, impersonation).
- An identification-level (or anonymous) impersonation token holds no
  privileges and no elevation for the system's checks (the firmware's
  variables, the REALTIME class, symbolic links, SeTcbPrivilege's
  gates): its holder may identify the client, not act as it.
- OpenProcessToken and OpenThreadToken need
  PROCESS_QUERY_LIMITED_INFORMATION (THREAD_QUERY_LIMITED_INFORMATION) on
  the process (thread), then pass the token's own descriptor: a token
  nothing assigned one to (a logon's, a process's) has its own owner,
  default DACL and a label of its integrity level, a duplicate or
  filtered copy its creator's defaults (DuplicateTokenEx). OpenAsSelf
  checks with the process's primary token, otherwise with the effective
  token.
- Tokens carry their lineage (the logon token they derive from).
  Creating a process with a token needs either the caller's own lineage
  or SeAssignPrimaryTokenPrivilege, as CreateProcessAsUser documents.
- System calls, at gala numbers until verified against the pinned
  build: NtOpenProcessToken(Ex), NtOpenThreadToken(Ex),
  NtQueryInformationToken, NtAdjustPrivilegesToken, NtDuplicateToken,
  NtFilterToken, NtPrivilegeCheck (0x7f16-0x7f1e), NtCreateLowBoxToken
  (0x7f57), NtAccessCheck (0x7f59), NtImpersonateAnonymousToken (0x7f66),
  NtSetInformationToken (0x7f23), NtAllocateLocallyUniqueId (0x7f22), and gala's GalaLogonUser
  (0x7f21) in the role of NtCreateToken. advapi32's token functions are
  wrappers over them (`user/advapi32/src/token.rs`).
- SeShutdownPrivilege (LUID 19) guards turning the machine off,
  restarting it and putting it to sleep: NtShutdownSystem
  (ExitWindowsEx's) and NtInitiatePowerAction (SetSuspendState's)
  refuse a caller without it enabled with STATUS_PRIVILEGE_NOT_HELD,
  logged. Every
  token holds it disabled (a standard user's too, as on Windows' client
  editions), so a program enables it first (`shutdown_test`). The
  installer's ACTION_RESTART is a separate path, for an elevated caller.
- SeSystemEnvironmentPrivilege (LUID 22) guards the firmware's
  variables: NtQuerySystemEnvironmentValueEx and
  NtSetSystemEnvironmentValueEx refuse a caller without it enabled with
  STATUS_PRIVILEGE_NOT_HELD, reads as well as writes, as Microsoft
  documents for Get/SetFirmwareEnvironmentVariableEx. SYSTEM's and an
  administrator's full token hold it disabled; the installer enables it
  before it makes the boot entry (ARCHITECTURE "UEFI runtime services").
  A machine without the variables answers STATUS_NOT_IMPLEMENTED before
  the privilege is looked at, which is how a program tells a BIOS
  machine (`fwenv_bios`).

## Elevation

User Account Control as Microsoft documents it ("How User Account
Control works", TOKEN_ELEVATION, TOKEN_ELEVATION_TYPE, ShellExecuteEx),
for the accounts gala has:

- **The boot user's split token.** Windows gives an administrator who
  logs on with UAC on two linked tokens in two logon sessions, a
  filtered one (TokenElevationTypeLimited, 3: Administrators deny-only,
  Medium) and the full one (TokenElevationTypeFull, 2: Administrators
  enabled, High, an administrator's privileges), each reaching the other
  through TokenLinkedToken. The boot user `gala` is such an
  administrator: its programs run with the filtered token. Without
  SeTcbPrivilege, TokenLinkedToken gives an identification-level token,
  which cannot open anything, start a program or lend its privileges
  (enabled on it and impersonated, they count for nothing), so the only
  way to the full token is an elevation. The elevated program's process
  is the full token's: its DACL (Administrators and SYSTEM, read and
  execute for the logon SID) and High label give the filtered side's
  programs PROCESS_QUERY_LIMITED_INFORMATION and SYNCHRONIZE, never its
  memory, threads or token for writing. Scenario accounts (LogonUserW's) are
  standard users and SYSTEM (`as=system`) is not split: their tokens are
  TokenElevationTypeDefault (1), with no linked token. An account whose
  SAM entry has `Admin` = 1 is an administrator whose logons (SSH's
  included) get an unsplit elevated token: Administrators enabled (and
  owner), High, an administrator's privileges, TokenElevationTypeDefault
  -- what Windows gives a network logon of an administrator. `gala
  kiosk` and `gala kiosk off` need such a token (ARCHITECTURE "Kiosk
  mode"). UAC counts as on
  (EnableLUA's default; gala seeds no policy). Tests: `uac_test` (the
  boot user), `uac_system`.
- **TokenElevation** is 1 for a token holding BUILTIN\Administrators
  enabled (not deny-only): SYSTEM's, a copy or duplicate of it; 0 for a
  standard user's and for a restricted token whose Administrators group
  was made deny-only (PostgreSQL's CreateRestrictedToken).
- **ShellExecute(Ex)'s "runas"** (the elevation programs ask for):
  - an elevated caller starts the program with its own token, with no
    prompt, as Windows does for an elevated administrator (or with UAC
    off): the child is elevated with the caller's elevation type;
  - a caller with the boot user's filtered token gets UAC's consent
    prompt ("The consent prompt" below): on Yes the program starts with
    the full token (TokenElevation 1, TokenElevationType 2, High) and
    the caller gets its process handle (SEE_MASK_NOCLOSEPROCESS); on No,
    ERROR_CANCELLED with hInstApp SE_ERR_ACCESSDENIED, as Windows
    answers a cancelled prompt. The call waits for the answer, as
    ShellExecuteEx does. shell32 asks through GalaElevate (0x7f6d), in
    the role of AppInfo's RAiLaunchAdminProcess;
  - a standard user (no linked token) would get the credentials prompt,
    which gala does not have: declined the same way, recorded
    (`shell32.dll!ShellExecute(runas: credentials prompt)`), and so is
    a request no prompt can be shown for (`... (runas: no screen for the
    prompt)`) and a document's program (`... (runas: a document)`).
  - An installer that needs an administrator therefore runs elevated:
    with the boot user's full token (`as=admin`, what Yes to the
    prompt gives) or as SYSTEM (`as=system`), as Configuration Manager
    and Intune run them. As
    SYSTEM it is in session 0, whose desktop nothing shows; to be seen
    it is started on the console's desktop by `consolerun.exe`, as
    `psexec -s -i` and MDT's ServiceUI do: SYSTEM's token duplicated,
    moved to the console's session (SetTokenInformation TokenSessionId,
    SeTcbPrivilege) and given to CreateProcessAsUserW with
    `winsta0\default` (`office_install_gui`). It is still SYSTEM, an
    administrator, elevated; no UAC prompt is stood in for.
- **Run levels in manifests** (requestedExecutionLevel): CreateProcess
  cannot elevate, so a program whose manifest asks for
  `requireAdministrator` is refused with ERROR_ELEVATION_REQUIRED (740)
  unless the token it would run with is elevated, and one asking for
  `highestAvailable` unless that token is not an administrator's
  filtered one (a standard user's highest is what it has). ShellExecute
  ("open" or no verb) answers that error as "runas": UAC's prompt for
  the boot user, the program started elevated on Yes. kernel32 reads the
  manifest (ARCHITECTURE "Processes started by programs"), records the
  refusal with the program's file name, and the kernel checks the token
  of every start as before: the check is a program's convenience, not a
  boundary (a program that skips it gets the caller's token, no more).
- **The consent prompt** is drawn by the desktop shell
  (`kernel/src/nt/desktop/consent.rs`) where Windows runs consent.exe on
  the secure desktop, with what that buys: the screen dims behind it,
  and while it is up every key and click goes to it alone (no shortcut,
  no window, no start menu), and input a program injects (GalaSession's
  SESSION_INPUT) is refused with STATUS_ACCESS_DENIED, so no program can
  answer it for the user. The focus starts on No; Left/Right/Tab move
  it, Enter or Space answer with it, Y is yes, N and Esc are no, and a
  click answers with the button it was pressed and released on. The
  requests (`kernel/src/nt/elevate.rs`) are shown one at a time per
  session, in order. A request is declined at once where no prompt can
  be shown: a machine with no screen (`noscreen`, the server profile),
  a desktop the console does not show, a test presenter's (its input is
  all injected), the web build's (the page's input reaches the desktop
  the way a program's does). The elevated program is a new process
  started by the kernel (as AppInfo starts it, not by its asker), in
  the asker's session, with a token of its own lineage (the full half,
  primary); a console program gets a console window of its own whose
  conhost runs with the same token, as on Windows. The asker's handle
  has SYNCHRONIZE and PROCESS_QUERY_LIMITED_INFORMATION. A thread that
  ends while it waits withdraws its request (the prompt goes). The
  start menu asks too, for its "Install gala" (`gala setup` elevated;
  nobody waits on the outcome, which the log and events say;
  `install_from_menu`).
- **Observability**: the `process ... starting at` line names an
  elevated primary token (`, elevated token`), the `process start` event
  carries `"elevated"`. Each request logs `elevate: request <n>: <path>
  for pid <pid> on session <s>: asking the user`, `... the consent
  prompt is up`, then `allowed by the user (a key, after <ms> ms)` (or
  `a click`), `declined ...`, `withdrawn`, or `no prompt can be shown
  ... (<why>)`, with a `logon` event `elevation` (`op` asked, allowed,
  declined, withdrawn, no prompt; the target, the asker's pid, the
  milliseconds and the status). Injected input refused while it is up
  logs `injected input refused: the elevation prompt (request <n>) is
  up`.
  A start CreateProcess refused for its manifest's run level leaves the
  ledger row `kernel32.dll!CreateProcessW: elevation required (<file>)`.
- Not modelled: the credentials prompt (a standard user's elevation),
  the prompt's "Show more details" and verified publishers (gala checks
  no signatures: every program is "Publisher: Unknown"), a logon
  of an administrator other than the boot user as a split token (an
  `Admin` account's logons are elevated, never filtered), the boot user's membership of Administrators in the
  account database (its tokens carry it; NetUserGetLocalGroups does
  not), "Local account and member of Administrators group" (S-1-5-114), COM's
  elevation moniker, UAC virtualization: ROADMAP "UAC" plans them.

Tests: `runas_test` (x64) and `wow64_runas_test` (x86) as SYSTEM;
`runas_declined` as the boot user with no screen; `uac_consent_yes`
and `uac_consent_no` as the boot user with the prompt answered from
the keyboard and the mouse (screen checks: the dimmed taskbar, the
band, the focus); `uac_manifest_test` (SYSTEM), `uac_manifest_user`
(the boot user, no screen) and `uac_manifest_yes` (the prompt answered
Yes) for manifests' run levels; host tests for the dialog and the desktop's routing
(`desktop::consent`, `the_consent_prompt_takes_every_key_and_click`).

## Accounts and logon

A local account database in the SAM's role, kept by the kernel in the
registry (`kernel/src/nt/accounts.rs`): users under
`\Registry\Machine\SAM\Gala\Users\<name>` (`Rid`, `NtHash`: MD4 of the
UTF-16LE password, the hash NTLM uses too; `Admin` = 1 for an
administrator), the well-known groups and
aliases (Administrators, Users, ...) and service identities (SYSTEM,
LocalService, NetworkService). Virtual-account mappings and account
rights live beside them (`HKLM\SAM\Gala\Mappings`, `HKLM\SAM\Gala\Rights`).
With `persist` the registry log keeps them across reboots.

- The boot user is `gala` (RID 1001, empty password). Scenarios add
  accounts with a `registry` module; there is no NetUserAdd yet.
- LogonUserW and LsaLogonUser (interactive, network, batch, service,
  S4U; MSV1_0/Negotiate) check the password, or for S4U and virtual
  accounts the caller's SeTcbPrivilege, and make a logon session and a
  primary token through the kernel, with the groups Windows gives that
  logon type.
- NTLM's server side (secur32; inside SPNEGO for Negotiate) asks the kernel to check a client's
  NTLMv2 response (GalaLogonNetwork): the kernel computes the proof from
  the account's NT hash and gives back only the session key and a
  NETWORK logon's token, so the hashes never reach a program.
- There is no LSA process: secur32's and advapi32's LSA functions run in
  the caller, over GalaLogonUser and the registry keys above. The keys
  are SYSTEM's alone (HKLM\SAM, "Security descriptors on objects"), so
  the lookups anyone may make (LookupAccountNameW, LookupAccountSidW,
  NetUserGetInfo) get the accounts' names, RIDs and the SID-to-name
  mappings from the kernel (GalaAccountNames, in LSA's role); nothing
  else of an account leaves it. Changes (LsaAddAccountRights,
  LsaManageSidNameMapping) are still written by the caller, which takes
  SYSTEM ("Status").

## Security descriptors on objects

Every securable object keeps a self-relative descriptor in the kernel:
named objects (events, mutants, semaphores, sections, timers,
directories, symbolic links), files and directories (on the ramfs node,
and on disk with `persist`), registry keys, processes, threads, tokens,
window stations and desktops (ARCHITECTURE "Window stations and desktops
(B3a)").

- Processes and threads get theirs at creation from the process's
  primary token, as CreateProcess, CreateProcessAsUser and CreateThread
  document ("the ACLs in the default security descriptor ... come from
  the primary token"): owner and group the token's, its default DACL,
  and a mandatory label of its integrity level with no-write-up and
  no-read-up (Mandatory Integrity Control's policy for processes). A
  standard user's process is its user's and SYSTEM's; SYSTEM's is
  SYSTEM's, with reading and executing for Administrators; an elevated one is
  Administrators' and SYSTEM's, with reading and executing for the logon
  SID. Tokens: see "Tokens".

- At creation the descriptor is the caller's (SECURITY_ATTRIBUTES),
  completed by the documented inheritance rules: the parent's
  inheritable ACEs (OI/CI/NP/IO, CREATOR OWNER/GROUP replaced, the
  auto-inheritance flags: INHERITED_ACE only under an auto-inherited
  parent DACL), else the creator token's default DACL; owner
  and group from the token.
- NtQuerySecurityObject and NtSetSecurityObject (0x7f1f, 0x7f20) read
  and change them (READ_CONTROL, WRITE_DAC, WRITE_OWNER,
  ACCESS_SYSTEM_SECURITY for the SACL). advapi32's
  Get/SetFileSecurity, Get/SetSecurityInfo, Get/SetNamedSecurityInfo,
  Get/SetKernelObjectSecurity and Reg{Get,Set}KeySecurity use them.
- Private objects (a resource manager's own: the offline registry
  library's keys) get their descriptors from the same inheritance code
  through gala's GalaNewSecurityObject and GalaSetSecurityObject
  (0x7f28, 0x7f29; advapi32's CreatePrivateObjectSecurity* and
  SetPrivateObjectSecurity*), the rules chosen by the caller's SEF_*
  flags and checked against the client token it names (ARCHITECTURE
  "Security descriptors").
- Files, directories and keys the boot made have no descriptor stored;
  they have Windows' layout (`security_calls::FILE_ANCHORS`,
  `KEY_ANCHORS`): each place where Windows sets an explicit DACL has it,
  and everything below inherits it, as if the boot had made it there,
  so what such a file reports is what it is checked against:
  - `C:\Windows` (and below it), `C:\Program Files` and `C:\Program
    Files (x86)`: full control for TrustedInstaller, SYSTEM and
    Administrators, reading and executing for Users. The boot user's
    filtered token (Administrators deny-only) adds, changes and deletes
    nothing there; its elevated token does. `C:\Windows\Temp`: Users
    make files there (theirs, by CREATOR OWNER) without listing it.
    `C:\Windows\System32\config` (the registry's log, which holds the
    accounts' hashes, and SYSTEM's profile): SYSTEM and Administrators
    only.
  - `C:\`: Windows' root: Administrators and SYSTEM full control, Users
    read, Authenticated Users make folders (not files) and may change
    what is in a folder made there (Modify, inherited). The run
    directory `C:\gala` (the programs and data a run is given, and the
    programs' default current directory) and the trees scenarios unpack
    at the root are such folders, as a user's own working folder at the
    root is on Windows.
  - `C:\ProgramData` and `C:\Users\Public`: Users read and make files
    and folders, each keeping what they made (CREATOR OWNER).
    `C:\Users`: read by everyone. A profile (`C:\Users\<name>`) is its
    user's, SYSTEM's and Administrators' (`accounts::assign_boot_profiles`,
    LoadUserProfileW).
  - The registry: HKLM\SOFTWARE and HKLM\SYSTEM full control for SYSTEM,
    Administrators and TrustedInstaller, reading for Users; HKLM\SAM and
    HKLM\SECURITY SYSTEM's alone (Administrators READ_CONTROL and
    WRITE_DAC, to change the DACL); HKLM and HKEY_USERS themselves read
    by everyone; a user's hive (HKEY_USERS\<SID>, `<SID>_Classes`) its
    user's, SYSTEM's and Administrators'; `.DEFAULT` read by Users.
  - The boot's program files (modules not marked writable) report a
    Windows system file's: owner and full control NT
    SERVICE\TrustedInstaller, reading and executing for Administrators,
    SYSTEM and Users. So no program writes one; a delete needs
    FILE_DELETE_CHILD on its directory (which Modify does not give); a
    copy (whose descriptor is inherited where it goes) is its copier's,
    as on Windows. Their attributes are Windows' (FILE_ATTRIBUTE_ARCHIVE).

  So a program the boot user starts unelevated writes per-user state
  (its profile, HKCU, `C:\ProgramData`, a folder at the root) and nothing
  of the machine's (`acl_test`); one that writes machine state (an
  installer, a COM server registering itself in HKLM\SOFTWARE\Classes)
  runs elevated, as on Windows: its manifest's `requireAdministrator`,
  "runas" through the consent prompt, or a scenario's `as=admin` (the
  boot user's full token, what Yes to the prompt gives) or `as=system`.
  HKEY_CURRENT_USER is the process's own user's hive (HKEY_USERS\.DEFAULT
  for a user whose hive is not loaded: SYSTEM, service accounts), so a
  process of another user does not reach the boot user's. Every refusal
  of a file or key is a `security:` line and an `access denied` event
  naming the object, the token and the access (ARCHITECTURE "Access
  checks"). The kernel's own boot writes do not pass the check.
- The disk keeps descriptors with their objects: the file system stores
  one per file or directory, the registry log each key's. A format that
  stores files stores their descriptor from the start (shared ones once
  by id, as NTFS's $Secure does).

## The access check

One function, `access_check(descriptor, token, desired, mapping) ->
Result<granted>` (`security::access_check`), from AccessCheck's
documented algorithm:

1. Generic rights mapped first; MAXIMUM_ALLOWED grants all the DACL
   allows.
2. The mandatory label first: a token below the object's integrity level
   may read and execute, as far as the label lets it, and nothing else,
   whatever the label says of writing. An app container's token counts as
   Medium here at least: its package's entries say what it may have.
   An object's label is the first in its SACL that is not only for what
   inherits it; without one it is Medium with no write up.
3. A NULL DACL grants all, an empty one nothing; ACEs in order,
   inherit-only ones skipped; a deny ACE wins for rights not yet granted;
   deny-only groups match deny ACEs only.
4. Restricted tokens are checked twice (both must grant).
   An app container's token has one check more, which must grant too: the
   entries allowing its package, all packages (S-1-15-2-1; not for a less
   privileged container, whose is S-1-15-2-2) or a capability it holds.
   Nothing denies there, the owner has no rights of its own, and an object
   without a DACL grants nothing. An ordinary token below Medium gets
   nothing from a DACL that lets any package in.
5. The owner gets READ_CONTROL and WRITE_DAC implicitly (unless an
   OWNER RIGHTS ACE says otherwise).
6. Privileges: SeBackup (read) and SeRestore (write) with backup intent,
   SeTakeOwnership (WRITE_OWNER), SeSecurity (ACCESS_SYSTEM_SECURITY).

A program asks the same of a descriptor of its own with AccessCheck
(NtAccessCheck, `security::check_as_written`): with an impersonation token
at identification level or above, and with the generic rights in the
entries left generic, since Windows maps those when an object gets its
descriptor. The answers were measured (`appcontainer_test`).

The effective token is the thread's impersonation token if any (below
impersonation level: STATUS_BAD_IMPERSONATION_LEVEL), else the
process's. The check runs wherever an object is opened by name or id:
NtCreateFile and NtOpenFile (and the parent directory for creation and
deletion: FILE_ADD_FILE, FILE_DELETE_CHILD), NtCreateKey/NtOpenKey, the
NtOpen* of named objects and NtCreate* opening an existing one, the
service control manager's connections and service handles (the SCM's
and each service's documented descriptors, SC_MANAGER_* and SERVICE_*
rights: a standard user connects, enumerates and queries but creates,
starts and stops nothing; ARCHITECTURE "The service control manager"),
NtOpenProcess and NtOpenThread (by client id; SeDebugPrivilege enabled
opens any process or thread, "Privilege Constants"), and
NtOpenProcessToken/NtOpenThreadToken. The handle gets the rights
granted; services then check the handle's access mask. Duplicating a
handle (NtDuplicateObject) keeps its rights, or a subset of them; more
than the source handle has goes through the same check against the
object's own descriptor, so it never adds what an open would not have
granted (processes, threads and tokens always have one; an unnamed
object of another type created without one has none, as on Windows,
and only its handles reach it). The handle a process's creator gets
(CreateProcess) has every right, as on Windows.

## A shared GPU resource

`\\.\SharedGpuResource` (ARCHITECTURE "Sharing a texture") is the one
place in gala where a 32-bit number, and not a handle, is what reaches
another program's memory: a global handle names a registered section,
or the fence a shared timeline semaphore stands on, and any program
that opens the device and sends the number gets the object -- a
resource's metadata through DXVK's requests, its section through the
layer's, and a fence's value to read, to move or to wait on. There is no owner recorded and no check against the
caller, and that is faithful: Windows' legacy D3DKMT share is exactly
this, a global handle with nothing on it, which is why Windows grew
`D3D11_RESOURCE_MISC_SHARED_NTHANDLE` (a real NT handle with a
descriptor on the object) and why its documentation says to prefer it.
Office asks for the legacy kind, so the legacy kind is what gala
implements.

What bounds it: the number is a counter under one fixed instance bit
(the shape a Direct3D runtime expects of a global handle, ARCHITECTURE
"The meeting place"), never reused within a boot, so a program cannot
wait for a handle it once knew to come round again; an unknown number
is refused (STATUS_INVALID_HANDLE),
and `vk_share_test` holds to that; a released resource cannot be opened
even while its pages live on in whoever mapped them; a fence's value
only ever rises, and a request to move it to where it stands or below
is refused, so neither side can take a hand-over back or make a wait
that has already been answered wait again; and the tables are bounded
(256 resources with 256 metadata bytes and 512 description bytes each,
256 fences with 64 waiters each), so a program cannot exhaust the
kernel through it. Guessing is a small space -- the counter
under the instance bit starts low -- and nothing here hides that: a
run's events name every
registration, open and release with its global handle, and every fence
with the value it starts at, so a resource or a fence opened by a
program that never registered one is visible in the log. A wait is the
one request here that blocks, and it blocks alertably with the
caller's own timeout, so a program cannot be held in the kernel by
another that never signals.
When gala has a Direct3D of its own, the device and this section of the
model go with it.

## GPU objects

The kernel's amdgpu interface (ARCHITECTURE "The kernel interface
(A4)") holds a program's GPU memory, its GPU address space and its
fences, so who may reach whose is the question, and the answer is
Linux's for DRM render nodes, on both of its doors (the Linux node
`/dev/dri/renderD128` and Windows' `\Device\Gpu0`, ARCHITECTURE "The
NT side"):

- **Per open, nothing shared by name.** Each open of
  `/dev/dri/renderD128` or `\Device\Gpu0` has its own tables (buffer objects, contexts,
  BO lists, sync objects) and its own GPU VM; a handle is a small
  number that means something in that open only. A process that opens
  the node itself names none of another's objects (`lx_drm`'s child:
  ENOENT, EINVAL, EACCES for each; `gpu_test`'s child: NOT_FOUND,
  INVALID_PARAMETER, ACCESS_DENIED). What is shared is shared as a file
  is: fork and dup hand on the same open, as on Linux, and on Windows
  an inherited or duplicated handle.
- **Crossing is by descriptor.** An object reaches another open only
  as a file descriptor its owner made and passed (a PRIME dma-buf, a
  sync object's fd, a sync file), through fork, SCM_RIGHTS or a
  descriptor inherited at exec (on Windows a handle: a buffer as a
  Section handle granting map-read, map-write only if exported with
  DRM_RDWR, inheritable unless DRM_CLOEXEC; a sync object or sync file
  as a handle that is never inherited and travels by DuplicateHandle),
  never by a global name: GEM_FLINK and
  GEM_OPEN (DRM's global names) are EACCES, as on a Linux render node.
  An mmap offset is device-wide, as DRM's are, but an offset names
  nothing to an open that does not hold the object (EACCES).
- **Resources are charged.** A buffer object's pages are charged to
  the creating process's nonpaged-pool quota (R6) for the object's
  life, wherever its handles or dma-bufs went; a handle table holds at
  most 2^20 entries; an ioctl's argument copy is bounded (4 MiB);
  SYNCOBJ_EVENTFD registrations are at most 4096 a device and 256 a
  process, and notify only a descriptor or event handle the caller
  itself passed (an event handle needs EVENT_MODIFY_STATE). A
  program cannot exhaust the kernel through the device beyond its
  quota.
- **Privilege**: a context above NORMAL priority needs root (Linux's
  CAP_SYS_NICE; on Windows an elevated token or SYSTEM's); SCHED
  (another process's priority) is EACCES.
- **Who may open**: one security descriptor on the device decides, for
  both doors (`nt::gpu::descriptor`): owner Administrators, group
  SYSTEM, DACL SYSTEM and Administrators FILE_ALL_ACCESS, BUILTIN\Users
  FILE_GENERIC_READ | FILE_GENERIC_WRITE, no explicit label (so the
  default Medium no-write-up applies). An open needs FILE_READ_DATA and
  FILE_WRITE_DATA (every ioctl needs both), checked by the ordinary
  access check against the caller's effective token: on Windows the
  thread's impersonation token or the process's (ACCESS_DENIED), on
  Linux the process's NT token whatever the open's O_ACCMODE (EACCES).
  So a standard user's program opens it, and a Low-integrity or
  AppContainer one, or a token holding none of the three groups, is
  refused (`gpu_test` refuses a Low-integrity copy of its own token).
  The Linux node's owner, group and mode are read from the same DACL
  (`nt::gpu::linux_mode`: Administrators' rights become the owner's,
  root; Users' the group's, users (100); nothing for others: 0660), so
  `ls -l` says what the check does (`lx_drm` prints them).

Every refusal is a `gpu: pid N NAME (0xNR) -> errno E` line (the first
eight of an open, then counted in its close line), so a program probing
another's objects is visible in the log; a refused open is a `gpu: open
refused: pid P (name) NODE: why` warning naming the token's integrity,
the DACL or the check's status.

## Devices' memory access (DMA)

A device writes and reads memory itself, below every check above: a
device driven for a program (a GPU running its shaders, a network
card) or a buggy device reaches whatever its addresses name. Where the
machine has an AMD-Vi IOMMU (ARCHITECTURE "DMA remapping (AMD-Vi)")
gala confines a device to what its driver gave it: each virtio device
and the AHCI, NVMe and xHCI controllers are in a domain of their own
whose page tables map only their queues and buffers (and the IVMD
ranges the firmware says a device must reach), a page leaves the
domain (and the IOMMU's caches) before the allocator gets it back, a
device never leaves its domain while memory it was given is still
mapped, and an access to anything else is refused by the IOMMU and
logged (`iommu: fault: ...`). That is what makes a program's data
unreachable to a device that was never given it. The domain is set on
the id the IOMMU sees the device's requests with, from the IVRS (behind
a PCI bridge, the bridge's alias): devices behind one conventional
bridge cannot be told apart by any IOMMU, so they share one domain and
each reaches what the others were given (the log says which).

A device's interrupts are writes too: without remapping, a device that
writes a message of its own choosing to the interrupt range raises any
vector on any CPU, which is a way into the kernel's handlers and other
drivers' completions. So the same devices' interrupts are remapped: a
translated device's entry names an interrupt remapping table of its
domain's, the kernel gives the device the index of an entry naming one
vector it lent for that device, and any other message (another vector's
own, an index it was not given, an NMI, INIT or ExtInt) is refused by
the IOMMU and logged. Invariant: a translated device raises only the
vectors the kernel routed for it. The I/O APIC and the HPET are left
unmapped: they do no DMA and their messages are the kernel's own.

Not yet confined: a device no gala driver takes (in passthrough, as
with no IOMMU, like every device on a machine whose IVRS has more IVMD
blocks than gala keeps), a device no IOMMU's IVRS entries name (or
whose entries gala did not keep), and any
machine without an AMD-Vi IOMMU (Intel's VT-d has no driver). Their
interrupts are not remapped either, nor anyone's with `iommu=nointremap`
or where the IVRS names no I/O APIC (taken as an IOMMU that does not
remap: QEMU's without `intremap=on`). The AMD card's driver is to allocate through its own domain
before untrusted programs submit work to the card (ROADMAP AMD A6).

## Sessions

A process's session is its primary token's TokenSessionId at creation,
fixed for its life: SYSTEM is session 0, the boot user session 1, a
logon takes its caller's session. Moving a token to another session
(SetTokenInformation(TokenSessionId)) needs SeTcbPrivilege; a service
starts a program in the console's session by CreateProcessAsUserW with
such a token. `Local\` named objects are per session, `Global\` ones
shared. Each session has its own desktop: windows, hooks and the shell
are per session, and another session's HWND is invalid to a process
(ROADMAP RS steps B1, B2; ARCHITECTURE "Plan: sessions and remote
shasha").

## Remote sessions from a browser

`gala remote allow` (galaremote.exe; ROADMAP RS step B6, ARCHITECTURE
"Remote sessions from a browser") lets someone on another network see
and control the owner's own screen from a browser - remote assistance,
the console session as it is - with no server of anyone's in between.
Its rules:

- **The helper sees everything on the screen and can do whatever the
  owner can.** What is shown is the console session itself: every
  window, notification, password field typed into in view, and the
  owner's programs, which the helper's keyboard and mouse drive with
  the owner's rights (an administrator's session is an administrator's
  to the helper). The owner's Y is consent to exactly that, and the
  prompt says so ("Let them see and control this screen, everything on
  it?"). Two limits hold: the helper cannot answer UAC's prompt (their
  input is refused while it is up, as no program's reaches Windows'
  secure desktop; it is still shown to them), and an amber banner at the
  top of the screen names them ("Remote session: <name> is connected and
  sees and controls this screen") for as long as they are there, with
  an End button that ends it at once. The owner's End, Esc or Ctrl+C in
  galaremote's window, the console moving to another session, or the
  helper leaving ends it; the helper's view ends with it.

- **One offer, one session, the owner's yes every time.** An offer is
  opened by an administrator at the computer (the key below needs one)
  and ends with the session, at its expiry (`--expires`, 10 minutes by
  default, 10 s to 1 hour), when the owner presses Esc or Ctrl+C, or
  after three wrong codes. Nothing is left listening: the UDP port is
  closed and the router's mapping removed (PCP or NAT-PMP with lifetime
  0; the mapping's own lifetime is 120 s, renewed while the offer
  stands, so a crash leaves it at most two minutes). A remote user who
  pairs is let in only when the owner presses Y at the console within
  60 s; anything else refuses.
- **What the QR code reveals.** The link `https://gala-os.com/connect/#<link>`
  carries the public address and port, the SHA-256 fingerprint of gala's
  remote certificate and a 128-bit secret made for this offer. All of it
  is in the URL's fragment, which a browser never sends to gala-os.com:
  the page is static, carries no analytics tag, sends no referrer and is
  not indexed (website.yml checks all four). Whoever holds the link can
  reach the computer's port and start a pairing, nothing more.
- **The secret keeps strangers out of the handshake.** ICE's
  credentials (ufrag and password) are derived from the secret (HMAC),
  so gala answers only checks from a browser that holds the link; a port
  scanner gets no reply. DTLS 1.2 then runs with both certificates
  checked: the browser against the link's fingerprint (a man in the
  middle, or a stale link, fails there: `remote_bad_fingerprint`), gala
  recording the browser's.
- **The pairing code proves the person, not the link.** gala shows a
  six-digit code (uniform, 10^6) on its screen, which the owner reads to
  the remote user over a channel they trust (a call). The browser and
  gala run SPAKE2 (Ed25519) on it, its transcript bound to both DTLS
  fingerprints, then exchange key confirmations: a wrong code reveals
  nothing an attacker could test offline, each guess costs a live
  attempt, and three attempts per offer end it (one chance in 333,333
  for a guesser). A browser that leaves before it is let in can come
  back while attempts remain (a new tab, the same offer).
- **Only the owner's yes shows the screen.** After the Y, galaremote
  writes a one-use ticket (a fresh 256-bit secret and the console
  session's id) in `C:\ProgramData\gala\remote`, which only SYSTEM and
  Administrators can write, and sends its secret ahead of the RDP bytes;
  rdpsrv accepts that line only from the loopback address, deletes the
  ticket as it reads it and compares the secrets in constant time. A
  process that cannot write there - any non-administrator, or anyone
  on the network - cannot have rdpsrv show the console: its connection
  is refused and logged. Without a ticket rdpsrv does what any RDP
  server does, a session of the user's own.
- **The helper still logs on.** The browser's RDP client runs TLS and
  CredSSP (NLA) end to end with rdpsrv through gala's bridge, which only
  copies bytes between the data channel and 127.0.0.1:3389: the helper
  logs on with an account of this computer ("Accounts and logon" above),
  whose name the banner shows. The account's own rights do not limit
  what they do on the owner's screen: the owner's do.
- **Keys.** gala's remote certificate (ECDSA P-256, ten years) and its
  key are kept in `C:\ProgramData\gala\remote` under a DACL of SYSTEM
  and Administrators only; the same fingerprint across offers lets a
  user recognise a known computer. Each offer's secret and pairing code
  live only in memory.
- **What is not covered yet.** The helper needs an account here (a
  helper with none, authenticated by the pairing alone, is to come); the
  banner is gala's shell's, so a full-screen program could cover it (the
  End in galaremote's window still works). A network that takes no incoming
  connections (carrier-grade NAT, no port mapping) gets no session:
  galaremote says so and why and stops; no relay is used (a TURN relay
  is ROADMAP RS step B6's next). A compromised browser or page sees the
  session, as with any RDP client. The page's code is what gala-os.com
  serves: a user who distrusts the site cannot check it in the browser.

## Integrity levels and UIPI

Integrity levels come from the token's mandatory label group (Medium
without one); SetTokenInformation(TokenIntegrityLevel) lowers it
(raising needs SeTcbPrivilege). What a token below Medium makes is
labelled with its level unless its directory or key passes a label on,
and nobody labels an object above its own level without
SeRelabelPrivilege (ARCHITECTURE "Security descriptors"; `label_test`).
User Interface Privilege Isolation (S6)
follows Microsoft's documentation for PostMessage, PostThreadMessage,
SendMessage and ChangeWindowMessageFilter(Ex):

- A process may post or send to another process's windows and threads
  only at an equal or higher integrity level (its primary token's
  label), except the messages that always pass and those the receiver
  lets through, for one window (ChangeWindowMessageFilterEx) or
  process-wide (ChangeWindowMessageFilter). A blocked message fails with
  ERROR_ACCESS_DENIED.
- Always passing: WM_NULL, WM_MOVE, WM_SIZE, WM_GETTEXT,
  WM_GETTEXTLENGTH, WM_GETHOTKEY, WM_GETICON, WM_RENDERFORMAT,
  WM_DRAWCLIPBOARD, WM_CHANGECBCHAIN, WM_THEMECHANGED. Microsoft says
  only "certain messages below WM_USER"; this commonly given list is
  still to verify on Windows.
- SetWindowPos and ShowWindow of another process's window (sent as
  user32's own messages) are blocked the same way, and no filter opens
  them. Processes at or below Low may not change filters, nor may anyone
  change another process's window's (ERROR_ACCESS_DENIED).
- The shell's actions for other programs (GalaDesktopAction: activate,
  minimize, close, snap, move, ...) need the same level as the window's
  process (STATUS_ACCESS_DENIED; `gala` says "access denied", exit 4);
  shasha's own mouse and keys act on any window, as Windows' taskbar
  does. `gala start` runs the program under a copy of the caller's
  primary token, as CreateProcess would; shasha's start menu starts
  programs as the boot user.
