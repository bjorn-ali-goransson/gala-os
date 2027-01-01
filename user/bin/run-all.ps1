<#
.SYNOPSIS
Runs gala-os's test programs on Windows and writes a report for
`cargo xtask compare`.

.DESCRIPTION
Runs every *.exe next to this script (PowerShell 5 or later, no admin
rights needed, except for schannel_test, which is skipped without them;
four programs are skipped *with* them, see $standardUserOnly), captures
each program's output, exit status and how long it took, and
writes them as JSON in the schema of `cargo xtask report` (see
xtask/src/report.rs). Programs report through their exit status: 0, the
number of the failing check, or an NTSTATUS if they crash.

The results are meant for the pinned build (Windows 11 24H2, 26100): the
programs use its raw system call numbers.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\run-all.ps1 -Out windows.json
#>
param(
    [string]$Out = (Join-Path (Get-Location) "windows.json"),
    [int]$TimeoutSeconds = 60
)
Set-StrictMode -Version 2
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
# `-Out windows.json`, the documented form, has no directory part, and
# Split-Path would give an empty string for it: resolve it against the
# current directory, so the files written beside the report have a path.
if (-not [IO.Path]::IsPathRooted($Out)) { $Out = Join-Path (Get-Location).Path $Out }
$outDir = Split-Path -Parent $Out
# Every program's whole output, beside the report. The report keeps one line
# per program, which is the failing check and nothing else; triaging a
# divergence often needs what the program printed before it (which call it
# had reached, the values it had found), and asking for that one program at
# a time costs a round trip each. One file per run, replaced at the start.
$outAll = Join-Path $outDir "windows-output.txt"
Remove-Item $outAll -ErrorAction SilentlyContinue

# Whether this run is elevated decides five programs' results, so it is
# decided once here, recorded in both files a run leaves, and never
# guessed from them afterwards: schannel_test (and so winhttp_test and
# wininet_test) needs an administrator, and the four programs in
# $standardUserOnly need the opposite.
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$who = if ($admin) { "elevated" } else { "standard user" }
# Programs whose checks are what a *standard* user gets, which an elevated
# run contradicts. Their checks are right -- a program on gala has a
# standard user's token -- so it is the elevated run that cannot answer for
# them, and a skip saying so beats a failing check number that means
# nothing but "this run was elevated". Measured both ways on 26200 and
# against CI's elevated 26100.
$standardUserOnly = [ordered]@{
    token_test         = "an administrator's token holds SeDebugPrivilege, which its checks assert is absent"
    kernel32_file_test = "an administrator may open \\.\C: for reading, which its checks expect to be ERROR_ACCESS_DENIED"
    kernel32_pool_test = "an administrator holds SeCreateSymbolicLinkPrivilege, which its checks assert is not held"
    disk_test          = "an administrator opens PhysicalDrive0, which is not xtask's 16 MiB scratch disk"
    partition_test     = "an administrator opens PhysicalDrive0, which is not xtask's empty 64 MiB scratch disk"
    mbr_partition_test = "an administrator opens PhysicalDrive0, which is not xtask's empty 64 MiB scratch disk"
    multi_disk_test    = "an administrator opens every PhysicalDrive, and none holds the marks of xtask's four scratch disks"
    disk_stress_test   = "an administrator opens PhysicalDrive0, which is not xtask's marked 16 MiB scratch disk"
}
("# run-all.ps1 as $who" + [Environment]::NewLine) | Set-Content -Path $outAll -Encoding UTF8

# A crashing program (crash.exe crashes on purpose) must not open a Windows
# Error Reporting dialog; the error mode is inherited by child processes.
Add-Type -Namespace Gala -Name Native -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern uint SetErrorMode(uint mode);
'@
# SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
[void][Gala.Native]::SetErrorMode(0x0001 -bor 0x0002 -bor 0x8000)

$runStart = Get-Date
# Kills what a program left running. Kill() reaches the program itself, not
# the children it started, and those keep its standard output open (below).
# Only processes started after this run began, so that a process which has
# since taken a dead one's id is left alone.
function Stop-Descendants([int]$parent, [datetime]$since) {
    $all = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    foreach ($p in @($all | Where-Object {
        $_.ParentProcessId -eq $parent -and $null -ne $_.CreationDate -and $_.CreationDate -ge $since
    })) {
        Stop-Descendants $p.ProcessId $since
        Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    }
}

# Where a crashed program faulted: module, offset and exception code.
# Windows Error Reporting's event 1000 is never written for these, because
# the runner sets SEM_NOGPFAULTERRORBOX above and a process with that error
# mode does not report its fault to WER at all -- so the Application log has
# nothing to find, and the field used to read "no Application Error event
# found" for every crash. user/windows/fault.py gets the same three facts by
# being the debugger instead (CreateProcess with DEBUG_ONLY_THIS_PROCESS, the
# second-chance EXCEPTION_DEBUG_EVENT, VirtualQueryEx and
# GetModuleFileNameExW for the module): it runs the program a second time.
# Its first line is the `fault` field; the lines after it (every thread's
# stack at the fault) go to windows-output.txt with the program's output.
function Invoke-FaultPy([string[]]$arguments) {
    $script = Join-Path $here "..\windows\fault.py"
    if (-not (Test-Path $script)) { return @("no ..\windows\fault.py beside user/bin") }
    $python = Get-Command python -ErrorAction SilentlyContinue
    if ($null -eq $python) { return @("no python on PATH to run fault.py") }
    $before = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = & $python.Source -I $script @arguments 2>&1 | Out-String
    $ErrorActionPreference = $before
    $lines = @($out.TrimEnd() -split "`r?`n" | Where-Object { $_.Trim() -ne "" })
    if ($lines.Count -eq 0) { return @("fault.py printed nothing") }
    return $lines
}
function Get-Fault([string]$exePath) {
    $lines = @(Invoke-FaultPy @($exePath))
    # "<name>.exe   0xc0000005 STATUS_ACCESS_VIOLATION at ntdll.dll+0x1fb5c ..."
    $lines[0] = ($lines[0] -replace '^\S+\s+', '').Trim()
    return $lines
}
# Where a program that hangs is, read just before it is killed at the
# timeout: fault.py --stacks suspends all of its threads, then
# walks each one's stack (dbghelp's StackWalk64), so the report says what every
# thread was waiting in, not only that the program ran out of time. A
# hang that happens one run in many is only seen here: running it again
# would most likely not hang. The first line is the summary (the
# `stacks` field), the rest go to stacks\<program>.txt and
# windows-output.txt.
function Get-Stacks([int]$processId) {
    return @(Invoke-FaultPy @("--stacks", "$processId"))
}

# Command lines that scenarios pass (gala: `args=` in xtask/src/main.rs).
# nginx.exe would serve until stopped: -v prints its version and exits.
$arguments = @{ "args_test" = 'alpha "beta gamma"'; "wow64_crt_test" = 'one "two three"'; "go_http" = 'self'; "handover_net_test" = 'self'; "nginx" = '-v'; "busybox" = 'sh -c "echo hello | cat; echo pipe=$?; echo abc | sed s/b/X/; echo count=$(printf ''x\ny\nx\n'' | grep -c x); exit 3"' }
# smp_test takes an expected processor count (cpus=N); none on Windows.

# cab_probe (a probe, on no required list) verifies Microsoft's signed
# cabinets and altered copies of them: two from the Office CDN, the
# version descriptor ODT's setup.exe downloads and the release history
# (Microsoft replaces them with each release; any current ones do).
# Without them it probes only the self-signed cabinet it embeds.
if (Test-Path (Join-Path $here "cab_probe.exe")) {
    $cabDir = Join-Path $env:TEMP "gala-cab-probe"
    New-Item -ItemType Directory -Force -Path $cabDir | Out-Null
    $cabs = @()
    foreach ($u in @(
        "http://officecdn.microsoft.com/pr/492350f6-3a01-4f97-b9c0-c7c6ddf67d60/Office/Data/v64.cab",
        "http://officecdn.microsoft.com/pr/wsus/releasehistory.cab")) {
        $f = Join-Path $cabDir ([IO.Path]::GetFileName($u))
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $u -OutFile $f -TimeoutSec 60
            $cabs += '"' + $f + '"'
        } catch {
            Write-Host ("cab_probe: {0} not downloaded: {1}" -f $u, $_.Exception.Message.Trim())
        }
    }
    if ($cabs.Count -gt 0) { $arguments["cab_probe"] = $cabs -join " " }
}

# Programs whose non-zero exit is the answer, not a failure, so that a
# reader (and `cargo xtask compare`) can tell the two apart. Each value is
# what Windows gives; where xtask's scenario says the same for gala, its
# `exited with status 0x...` line agrees.
#
# Written in decimal because PowerShell 5.1 reads a hex literal above
# 0x7fffffff as a signed Int32.
$expected = @{
    "go_exit"             = 3           # 0x3: it prints "exiting with 3" and does
    "busybox"             = 3           # 0x3: its command line here ends `exit 3`
    "busybox_script"      = 4           # 0x4: script.sh ends `exit 4`
    "crash"               = 3221225477  # 0xc0000005: it crashes on purpose
    "cxx_throw"           = 3765269347  # 0xe06d7363: a C++ throw nothing catches, on purpose
    "unimplemented_test"  = 3           # 0x3 is Windows' own answer (gala: 0xc0000002)
    "missing_import_test" = 3221225785  # 0xc0000139 STATUS_ENTRYPOINT_NOT_FOUND, the point of it
    "consolerun"          = 2           # a tool (user/consolerun): no program named, its usage
    # gala's own programs (user/cmd, user/conhost, user/gala, user/wsl,
    # user/explorer), not tests:
    # they import ntdll!GalaRecordMissing, which the real ntdll has not, so
    # Windows refuses to load them. 0xc0000139.
    "cmd"                 = 3221225785
    "conhost"             = 3221225785
    "gala"                = 3221225785
    "wsl"                 = 3221225785  # gala's wsl.exe (user/wsl): ntdll!GalaLx*
    "explorer"            = 3221225785  # gala's explorer.exe (user/explorer): ntdll!GalaRecordMissing
}

$results = @()

# schannel_test talks TLS to Nginx on 127.0.0.1:8443-8447 (its scenario
# starts Nginx with `start=`): Nginx runs from a prefix made in TEMP with
# ..\schannel_test\nginx.conf and its certificates, and the test CA must be
# a trusted root of the machine, which only an administrator can make it
# (then it is removed again). Without that the test is skipped.
$schannelSkip = $null
$schannelNginx = $null
$schannelCa = $null
$schannelDir = Join-Path $here "..\schannel_test"
if (-not (Test-Path (Join-Path $here "schannel_test.exe"))) {
    $schannelSkip = "no schannel_test.exe"
} elseif (-not $admin) {
    $schannelSkip = "needs an administrator (the test CA goes into LocalMachine\Root)"
} elseif (-not (Test-Path (Join-Path $here "nginx.exe"))) {
    $schannelSkip = "no nginx.exe"
} else {
    $prefix = Join-Path $env:TEMP "gala-schannel-nginx"
    foreach ($d in @("conf", "html", "logs", "temp")) {
        New-Item -ItemType Directory -Force -Path (Join-Path $prefix $d) | Out-Null
    }
    Copy-Item (Join-Path $schannelDir "nginx.conf") (Join-Path $prefix "conf")
    Copy-Item (Join-Path $schannelDir "certs\*.crt") (Join-Path $prefix "conf")
    Copy-Item (Join-Path $schannelDir "certs\*.key") (Join-Path $prefix "conf")
    Copy-Item (Join-Path $here "..\nginx\html\index.html") (Join-Path $prefix "html")
    # The test CA's CRL at the distribution point its revocation
    # certificates name (http://127.0.0.1:8080/ca.crl): Windows fetches it.
    Copy-Item (Join-Path $schannelDir "certs\ca.crl") (Join-Path $prefix "html")
    $schannelCa = Import-Certificate -FilePath (Join-Path $schannelDir "certs\ca.cer") `
        -CertStoreLocation Cert:\LocalMachine\Root
    $schannelNginx = Start-Process -FilePath (Join-Path $here "nginx.exe") -PassThru -WindowStyle Hidden `
        -ArgumentList @("-p", "$prefix\", "-c", "conf/nginx.conf")
}

# shutdown_test runs without an argument here: `poweroff` and `reboot`
# (gala's shutdown_poweroff and shutdown_reboot) would end the run with
# the machine, and `refused` asks a shutdown of a machine that, if
# Windows granted it, would go down. Without one it checks only that its
# token holds SeShutdownPrivilege (enabled and disabled again).

# power_test runs without an argument too: it accepts a machine with a
# battery or without one and prints what GetSystemPowerStatus and
# CallNtPowerInformation(SystemBatteryState) answer (`button` would wait
# a minute for the power button).

# serial_test needs a serial port whose transmit line is wired to its
# receive line (under gala xtask's peer answers on COM2 instead): name it
# in GALA_SERIAL_PORT (e.g. COM3, a USB adapter with TX and RX jumpered).
# Without one the test is skipped; CI's machines have no serial port.
# The `hotplug` argument (gala's usb_serial scenario unplugs the adapter
# through QEMU's monitor) is not passed here: on a PC it needs a person to
# pull the adapter and put it back when the test says so.
$serialSkip = $null
if ($env:GALA_SERIAL_PORT) {
    $arguments["serial_test"] = "$($env:GALA_SERIAL_PORT) loopback"
} else {
    $serialSkip = "needs a serial port with TX wired to RX, named in GALA_SERIAL_PORT"
}

foreach ($exe in Get-ChildItem -Path $here -Filter *.exe | Sort-Object Name) {
    $name = [IO.Path]::GetFileNameWithoutExtension($exe.Name)
    # Driven by flaui_test (a .NET program: docs/WORKFLOW.md, "FlaUI");
    # alone it waits for its window to be closed.
    if ($name -eq "flaui_target") { continue }
    # winhttp_test, winhttp_cb_test and wininet_test (and their WOW64 twins)
    # fetch from the Nginx that the schannel_test setup above starts (plain
    # HTTP on 127.0.0.1:8080, TLS on 8443 with the test CA's certificate
    # for localhost), and that setup
    # needs an administrator. Without it they wait for a server that is not
    # there and are killed at the timeout, a minute each.
    if (($name -eq "winhttp_test" -or $name -eq "winhttp_cb_test" -or $name -eq "wow64_winhttp_cb_test" -or
         $name -eq "wininet_test" -or $name -eq "wow64_wininet_test") -and $null -ne $schannelSkip) {
        $why = "no Nginx: " + $schannelSkip
        $results += [ordered]@{ program = $name; exit = $null; line = ""; skipped = $why }
        Write-Host ("{0,-18} skipped: {1}" -f $name, $why)
        continue
    }
    if (($name -eq "schannel_test" -or $name -eq "wow64_schannel_test") -and $null -ne $schannelSkip) {
        $results += [ordered]@{ program = $name; exit = $null; line = ""; skipped = $schannelSkip }
        Write-Host ("{0,-18} skipped: {1}" -f $name, $schannelSkip)
        continue
    }
    # touch_test waits for touches and a click at points it names, which
    # gala's `touch` and `usb_tablet` scenarios send through QEMU; on a PC
    # nothing touches the screen, and CI's machines have no touch screen.
    if ($name -eq "touch_test") {
        $why = "needs a touch screen touched where it says (gala's touch scenario drives QEMU's)"
        $results += [ordered]@{ program = $name; exit = $null; line = ""; skipped = $why }
        Write-Host ("{0,-18} skipped: {1}" -f $name, $why)
        continue
    }
    if ($name -eq "serial_test" -and $null -ne $serialSkip) {
        $results += [ordered]@{ program = $name; exit = $null; line = ""; skipped = $serialSkip }
        Write-Host ("{0,-18} skipped: {1}" -f $name, $serialSkip)
        continue
    }
    # The other direction: what an elevated run cannot answer for
    # ($standardUserOnly). Skipped rather than run, because the check
    # number such a run reports says nothing about the program -- only
    # that the run was elevated.
    if ($admin -and $standardUserOnly.Contains($name)) {
        $why = "needs a standard user: " + $standardUserOnly[$name]
        $results += [ordered]@{ program = $name; exit = $null; line = ""; skipped = $why }
        Write-Host ("{0,-18} skipped: {1}" -f $name, $why)
        continue
    }
    # persist_test's second run checks what survives a reboot (its volatile
    # key and temporary files are gone), which a second run in the same
    # boot cannot show: clear any state from an earlier round so the run
    # is always its first.
    if ($name -eq "persist_test") {
        Remove-Item -Recurse -Force "C:\persist" -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force "HKCU:\Software\GalaPersist" -ErrorAction SilentlyContinue
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe.FullName
    # import_test and loader_test load testdll*.dll from the executable's
    # directory.
    $psi.WorkingDirectory = $here
    if ($arguments.ContainsKey($name)) { $psi.Arguments = $arguments[$name] }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.CreateNoWindow = $true
    # Antivirus can refuse to start a program, and may have taken the file
    # between Get-ChildItem and here: the test binaries are unsigned and
    # freshly built, which Microsoft Defender's machine-learning heuristic
    # takes for malware (bench.exe as Trojan:Win32/Bearfoos.A!ml). Record
    # why and go on; one program the machine will not run must not cost
    # every other program's result.
    $process = $null
    try {
        $process = [System.Diagnostics.Process]::Start($psi)
    } catch {
        # A .NET method's exception reaches us inside a
        # MethodInvocationException, so look for the Win32 one.
        $ex = $_.Exception
        while ($ex -isnot [ComponentModel.Win32Exception] -and $null -ne $ex.InnerException) {
            $ex = $ex.InnerException
        }
        $errno = if ($ex -is [ComponentModel.Win32Exception]) { $ex.NativeErrorCode } else { 0 }
        $why = switch ($errno) {
            225 { "antivirus blocked it (ERROR_VIRUS_INFECTED)" }      # 0xe1
            226 { "antivirus deleted it (ERROR_VIRUS_DELETED)" }       # 0xe2
            default { "did not start: " + $ex.Message.Trim() }
        }
        $results += [ordered]@{ program = $name; exit = $null; line = ""; skipped = $why }
        Write-Host ("{0,-18} skipped: {1}" -f $name, $why)
    }
    if ($null -eq $process) { continue }
    # How long the program took, as `ms` in the report. On Windows this is
    # the program itself; under gala a program is a whole machine boot, so
    # the two are not a ratio (xtask's own summary separates firmware,
    # bootloader and kernel). It is here to find what is slow or hanging,
    # and as the baseline for how long the work itself takes.
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $stdout = $process.StandardOutput.ReadToEndAsync()
    if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
        $sw.Stop()
        $stacks = @(Get-Stacks $process.Id)
        # TerminateProcess is refused (access denied) for a process that
        # is already on its way out at the timeout: that is not the run's
        # end, and the program is reported with what the kill said.
        $killed = ""
        try {
            $process.Kill()
        } catch {
            $killed = "; the kill failed: " + $_.Exception.Message.Trim()
        }
        if (-not $process.WaitForExit(10000)) {
            $killed += "; still running 10 s after"
        }
        Stop-Descendants $process.Id $runStart
        # What it printed before it stopped (the pipe ends with the kill,
        # and with the children Stop-Descendants ended): a program that
        # prints its steps says here which one it had reached.
        [void]$stdout.Wait(5000)
        $text = if ($stdout.Status -eq [Threading.Tasks.TaskStatus]::RanToCompletion) { $stdout.Result } else { "" }
        $line = @($text -split "`r?`n") | Where-Object { $_ -like "${name}: *" } | Select-Object -Last 1
        if ($null -eq $line) { $line = "" }
        $entry = [ordered]@{
            program = $name; exit = $null; line = $line
            ms = [int]$sw.Elapsed.TotalMilliseconds
            skipped = "timed out after $TimeoutSeconds s$killed"
            stacks = $stacks[0]
        }
        $stacksDir = Join-Path $outDir "stacks"
        New-Item -ItemType Directory -Force -Path $stacksDir | Out-Null
        $stacks | Set-Content -Path (Join-Path $stacksDir "$name.txt") -Encoding UTF8
        ("== {0}  timed out after {1} s{2}  {3} ms" -f $name, $TimeoutSeconds, $killed, $entry.ms) |
            Add-Content -Path $outAll -Encoding UTF8
        if ($text) { $text.TrimEnd() | Add-Content -Path $outAll -Encoding UTF8 }
        "-- its threads at the timeout (fault.py --stacks): " + $stacks[0] | Add-Content -Path $outAll -Encoding UTF8
        if ($stacks.Count -gt 1) { $stacks[1..($stacks.Count - 1)] | Add-Content -Path $outAll -Encoding UTF8 }
        $results += $entry
        Write-Host ("{0,-18} timed out{1}: {2}" -f $name, $killed, $stacks[0])
        continue
    }
    $sw.Stop()
    $process.WaitForExit()
    # ReadToEndAsync ends at EOF, and that needs every handle on the write
    # end of the pipe closed: a program that leaves a child of its own
    # running keeps one open (quota_test creates its children suspended and
    # leaks them when a check fails before it resumes them), and waiting
    # for the text would then hang for good, past the timeout above, which
    # waited only for the program itself. So bound this wait too, clear the
    # children out, and go on with what arrived.
    if (-not $stdout.Wait($TimeoutSeconds * 1000)) {
        Write-Host ("{0,-18} its output is held open by a child it left running" -f $name)
        Stop-Descendants $process.Id $runStart
        [void]$stdout.Wait(5000)
    }
    $lost = $stdout.Status -ne [Threading.Tasks.TaskStatus]::RanToCompletion
    $text = if ($lost) { "" } else { $stdout.Result }
    # ExitCode is signed; report the 32-bit value as unsigned (NTSTATUS).
    $code = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$process.ExitCode), 0)
    $lines = @($text -split "`r?`n")
    # The last such line, not the first: a program that prints anything of
    # its own before failing (quota_test prints the handle limit it found)
    # would otherwise report that instead of the check that failed.
    $line = $lines | Where-Object { $_ -like "${name}: *" } | Select-Object -Last 1
    if ($null -eq $line) { $line = $lines | Select-Object -First 1 }
    if ($null -eq $line) { $line = "" }
    if ($lost) { $line = "(output lost: a child it left running held the pipe open)" }
    $entry = [ordered]@{
        program = $name; exit = $code; line = $line; ms = [int]$sw.Elapsed.TotalMilliseconds
    }
    # A program whose exit is what it is for is not a failure: record what
    # was expected beside what happened, so neither a reader nor
    # `cargo xtask compare` has to know the list.
    $want = 0
    if ($expected.ContainsKey($name)) { $want = [uint32]$expected[$name] }
    if ($want -ne 0) { $entry.expected = $want }
    ("== {0}  exit 0x{1:x8}  {2} ms" -f $name, $code, $entry.ms) |
        Add-Content -Path $outAll -Encoding UTF8
    if ($text) { $text.TrimEnd() | Add-Content -Path $outAll -Encoding UTF8 }
    # A crash (an NTSTATUS error as the exit code: 0xC0000005 and the like)
    # leaves only its code here; Windows Error Reporting logs where it
    # happened (Application log, event 1000, readable without
    # administrator rights): the faulting module, exception code and
    # offset, which `cargo xtask symbolize`-style lookups map to a function
    # through the build's PDB. WER may take a moment to write it.
    # A crash (an NTSTATUS as the exit code) that was not the point of the
    # program: find where it faulted. Not for `crash`, which crashes on
    # purpose and would only be run twice for nothing.
    # 3221225472 is 0xc0000000 in decimal: PowerShell 5.1 reads a hex
    # literal that large as a negative Int32, so `-ge 0xC0000000` was true
    # for every program and the field used to be filled in for passing ones.
    if ($code -ge 3221225472 -and $code -ne $want) {
        $fault = @(Get-Fault $exe.FullName)
        $entry.fault = $fault[0]
        "-- again under the debugger (fault.py): " + $fault[0] | Add-Content -Path $outAll -Encoding UTF8
        if ($fault.Count -gt 1) { $fault[1..($fault.Count - 1)] | Add-Content -Path $outAll -Encoding UTF8 }
        Write-Host ("{0,-18} crashed: {1}" -f $name, $entry.fault)
    }
    $results += $entry
    # The benchmarks' numbers: bench-windows.txt for `cargo xtask bench <this
    # file>`, iobench-windows.txt to read beside gala's.
    if ($name -eq "bench" -or $name -eq "iobench") {
        $text | Set-Content -Path (Join-Path $outDir "$name-windows.txt") -Encoding UTF8
    }
    Write-Host ("{0,-18} {1:x8} {2,7} ms  {3}" -f $name, $code, $entry.ms, $line)
}

if ($null -ne $schannelNginx) { Stop-Process -Id $schannelNginx.Id -Force -ErrorAction SilentlyContinue }
if ($null -ne $schannelCa) { $schannelCa | Remove-Item -ErrorAction SilentlyContinue }

# A quarantined program is gone from the directory, so the loop above never
# saw it and the report would just lack it, with nothing to say why.
# Microsoft Defender's own history names the file and the threat; this is
# best-effort (another antivirus, or no Defender module, leaves it out).
try {
    $threatNames = @{}
    foreach ($t in Get-MpThreat -ErrorAction Stop) {
        $threatNames[[string]$t.ThreatID] = $t.ThreatName
    }
    foreach ($d in Get-MpThreatDetection -ErrorAction Stop) {
        foreach ($res in @($d.Resources)) {
            # Resources read "file:_C:\path\to\it.exe".
            if ($res -notlike "file:_*") { continue }
            $path = $res.Substring(6)
            if ([IO.Path]::GetDirectoryName($path) -ne $here) { continue }
            if ([IO.Path]::GetExtension($path) -ne ".exe") { continue }
            if (Test-Path $path) { continue }
            $gone = [IO.Path]::GetFileNameWithoutExtension($path)
            if ($results | Where-Object { $_.program -eq $gone }) { continue }
            $threat = $threatNames[[string]$d.ThreatID]
            if (-not $threat) { $threat = "threat $($d.ThreatID)" }
            $why = "quarantined by Microsoft Defender as $threat"
            $results += [ordered]@{ program = $gone; exit = $null; line = ""; skipped = $why }
            Write-Host ("{0,-18} skipped: {1}" -f $gone, $why)
        }
    }
} catch {
    Write-Host ("note: no antivirus detections read ({0})" -f $_.Exception.Message.Trim())
}

# Scripts run by busybox sh (the busybox_files, busybox_script and tcc
# scenarios): their full output goes to <name>-windows.txt next to the
# report, to compare with the scenario's expected lines. tcc.sh unpacks
# tcc.tar (user/tcc/build.sh), builds TinyCC's runtime with it, compiles
# hello.c and runs it; self.sh then has tcc compile itself (tcc2.exe), and
# tcc2 compile hello.c and msvcrt_test's main.c; make.sh builds
# user/tcc/make/ with busybox's make and tcc; lua.sh builds Lua from
# source with them and runs user/lua/test.lua; sqlite.sh builds SQLite
# with tcc and runs user/sqlite/test.sql and reopen.sql.
$scripts = @(
    @{ name = "busybox_files"; path = "..\busybox\files.sh"; args = @() },
    @{ name = "busybox_script"; path = "..\busybox\script.sh"; args = @() },
    @{ name = "tcc"; path = "..\tcc\tcc.sh"; args = @((Join-Path $here "tcc.tar")) },
    @{ name = "tcc_make"; path = "..\tcc\make.sh"; args = @((Join-Path $here "tcc.tar")) },
    @{ name = "lua"; path = "..\lua\lua.sh"; args = @((Join-Path $here "tcc.tar"), (Join-Path $here "lua.tar")) },
    @{ name = "sqlite"; path = "..\sqlite\sqlite.sh"; args = @((Join-Path $here "tcc.tar"), (Join-Path $here "sqlite-amalgamation.zip")) },
    @{ name = "tcc_self"; path = "..\tcc\self.sh"; args = @((Join-Path $here "tcc.tar"), (Join-Path $here "..\msvcrt_test\main.c")) }
)
foreach ($s in $scripts) {
    $path = Join-Path $here $s.path
    # A scenario that cannot run leaves a record saying why. It used to
    # `continue` silently, so copying only user/bin (which is what the
    # procedure in docs/WORKFLOW used to say) reported 169 programs instead
    # of 176 with nothing to explain the seven that were gone.
    $missing = $null
    if (-not (Test-Path (Join-Path $here "busybox.exe"))) {
        $missing = "no busybox.exe (quarantined, or not exported)"
    } elseif (-not (Test-Path $path)) {
        $missing = "its script $($s.path) is not beside user/bin (copy user/busybox, user/tcc, user/lua, user/sqlite and user/msvcrt_test too)"
    }
    if ($null -ne $missing) {
        $results += [ordered]@{ program = $s.name; exit = $null; line = ""; skipped = $missing }
        Write-Host ("{0,-18} skipped: {1}" -f $s.name, $missing)
        continue
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    # PowerShell 5.1 turns each line a native program writes to stderr into
    # an ErrorRecord when stderr is redirected, so with $ErrorActionPreference
    # of "Stop" one such line ends the whole run: a script that printed
    # anything to stderr (busybox reporting "./tcc.exe: Invalid argument")
    # took the report with it, after every program had already run. The
    # script's own failure belongs in the report, not in the exit path.
    $before = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $text = & (Join-Path $here "busybox.exe") sh $path @($s.args) 2>&1 | Out-String
    $code = $LASTEXITCODE
    $ErrorActionPreference = $before
    $sw.Stop()
    $text | Set-Content -Path (Join-Path $outDir "$($s.name)-windows.txt") -Encoding UTF8
    ("== {0}  exit 0x{1:x8}  {2} ms" -f $s.name, $code, [int]$sw.Elapsed.TotalMilliseconds) |
        Add-Content -Path $outAll -Encoding UTF8
    if ($text) { $text.TrimEnd() | Add-Content -Path $outAll -Encoding UTF8 }
    $last = @($text -split "`r?`n" | Where-Object { $_ -ne "" }) | Select-Object -Last 1
    $entry = [ordered]@{
        program = $s.name; exit = $code; line = $last; ms = [int]$sw.Elapsed.TotalMilliseconds
    }
    if ($expected.ContainsKey($s.name)) { $entry.expected = [uint32]$expected[$s.name] }
    $results += $entry
    Write-Host ("{0,-18} {1:x8} {2,7} ms  {3}" -f $s.name, $code, [int]$sw.Elapsed.TotalMilliseconds, $last)
}

$os = Get-CimInstance Win32_OperatingSystem
$report = [ordered]@{ platform = "windows " + $os.Version + " " + $who; results = $results }
$report | ConvertTo-Json -Depth 4 | Set-Content -Path $Out -Encoding UTF8
Write-Host "wrote $Out"
