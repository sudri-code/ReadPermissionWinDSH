<#
.SYNOPSIS
Live check for the integrity-label read fence on Windows.

.DESCRIPTION
Creates a temporary directory, proves a Low-integrity child can read it, applies
the plugin's Medium+NO_READ_UP label with scripts/integrity-fence.ps1, proves
the same child is now denied, proves the Medium caller is still allowed and a
new child file inherits the label, then clears the label and proves the Low
child recovers. Run this on Windows; the GitHub workflow does.
#>
$ErrorActionPreference = 'Stop'
trap { Write-Host "::error title=Label fence exception::$($_.Exception.Message)"; exit 1 }

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class DshLowRunner
{
    private const uint TOKEN_QUERY = 0x0008;
    private const uint TOKEN_DUPLICATE = 0x0002;
    private const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
    private const uint TOKEN_ADJUST_DEFAULT = 0x0080;
    private const uint DISABLE_MAX_PRIVILEGE = 0x0001;
    private const int TokenIntegrityLevel = 25;
    private const uint SE_GROUP_INTEGRITY = 0x00000020;
    private const uint INFINITE = 0xFFFFFFFF;

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES { public IntPtr Sid; public uint Attributes; }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_MANDATORY_LABEL { public SID_AND_ATTRIBUTES Label; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CreateRestrictedToken(
        IntPtr existing, uint flags,
        uint disableCount, IntPtr disableSids,
        uint deleteCount, IntPtr privileges,
        uint restrictCount, IntPtr restrictSids,
        out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetTokenInformation(IntPtr token, int infoClass, IntPtr info, uint length);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSidToSidW(string sid, out IntPtr parsed);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CreateProcessAsUserW(
        IntPtr token, string application, string commandLine,
        IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles,
        uint flags, IntPtr environment, string currentDirectory,
        ref STARTUPINFO startup, out PROCESS_INFORMATION process);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessWithTokenW(
        IntPtr token, uint logonFlags, string application, string commandLine,
        uint flags, IntPtr environment, string currentDirectory,
        ref STARTUPINFO startup, out PROCESS_INFORMATION process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    public static int Run(string commandLine)
    {
        IntPtr processToken = IntPtr.Zero;
        IntPtr lowToken = IntPtr.Zero;
        IntPtr lowSid = IntPtr.Zero;
        IntPtr label = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                out processToken))
                throw new Exception("OpenProcessToken:" + Marshal.GetLastWin32Error());

            if (!CreateRestrictedToken(
                processToken, DISABLE_MAX_PRIVILEGE,
                0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero,
                out lowToken))
                throw new Exception("CreateRestrictedToken:" + Marshal.GetLastWin32Error());

            if (!ConvertStringSidToSidW("S-1-16-4096", out lowSid))
                throw new Exception("ConvertStringSidToSidW:" + Marshal.GetLastWin32Error());

            TOKEN_MANDATORY_LABEL mandatory = new TOKEN_MANDATORY_LABEL();
            mandatory.Label.Sid = lowSid;
            mandatory.Label.Attributes = SE_GROUP_INTEGRITY;
            int size = Marshal.SizeOf(typeof(TOKEN_MANDATORY_LABEL));
            label = Marshal.AllocHGlobal(size);
            Marshal.StructureToPtr(mandatory, label, false);
            if (!SetTokenInformation(lowToken, TokenIntegrityLevel, label, (uint)size))
                throw new Exception("SetTokenInformation:" + Marshal.GetLastWin32Error());

            STARTUPINFO startup = new STARTUPINFO();
            startup.cb = Marshal.SizeOf(typeof(STARTUPINFO));
            PROCESS_INFORMATION child;
            string application = Environment.GetEnvironmentVariable("ComSpec");
            if (!CreateProcessAsUserW(
                lowToken, application, commandLine,
                IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, null,
                ref startup, out child))
            {
                int first = Marshal.GetLastWin32Error();
                if (!CreateProcessWithTokenW(
                    lowToken, 0, application, commandLine,
                    0, IntPtr.Zero, null,
                    ref startup, out child))
                    throw new Exception(
                        "CreateProcessAsUserW:" + first
                        + " CreateProcessWithTokenW:" + Marshal.GetLastWin32Error()
                        + " app=" + application + " line=" + commandLine);
            }

            try
            {
                WaitForSingleObject(child.hProcess, INFINITE);
                uint code;
                return GetExitCodeProcess(child.hProcess, out code) ? unchecked((int)code) : -Marshal.GetLastWin32Error();
            }
            finally
            {
                CloseHandle(child.hProcess);
                CloseHandle(child.hThread);
            }
        }
        finally
        {
            if (label != IntPtr.Zero) Marshal.FreeHGlobal(label);
            if (lowSid != IntPtr.Zero) LocalFree(lowSid);
            if (lowToken != IntPtr.Zero) CloseHandle(lowToken);
            if (processToken != IntPtr.Zero) CloseHandle(processToken);
        }
    }
}
'@

function Invoke-LowFind([string]$File) {
  $command = "`"$env:ComSpec`" /c findstr /C:secret `"$File`" > NUL"
  return [DshLowRunner]::Run($command)
}

function Invoke-NormalFind([string]$File) {
  & cmd.exe /c "findstr /C:secret `"$File`" > NUL"
  return $LASTEXITCODE
}

function Read-Result([string[]]$Output) {
  foreach ($line in $Output) {
    if ($line -like 'DSH_LABEL_RESULT=*') {
      return ($line.Substring('DSH_LABEL_RESULT='.Length) | ConvertFrom-Json)
    }
  }
  return $null
}

$helper = Join-Path $PSScriptRoot 'integrity-fence.ps1'
$root = Join-Path $env:RUNNER_TEMP ('dsh-rc-label-' + [guid]::NewGuid().ToString('n'))
$file = Join-Path $root 'id_rsa'
$newFile = Join-Path $root 'created-after-label'

New-Item -ItemType Directory -Path $root -Force | Out-Null
Set-Content -LiteralPath $file -Value 'secret' -NoNewline

$failures = New-Object System.Collections.Generic.List[string]

function Assert([bool]$Condition, [string]$Message) {
  if (-not $Condition) { $failures.Add($Message); Write-Host "FAIL: $Message" }
  else { Write-Host "ok: $Message" }
}

Write-Host "root: $root"
$before = Invoke-LowFind $file
Assert ($before -eq 0) "a Low child reads an unlabelled file (exit $before)"
$normalBefore = Invoke-NormalFind $file
Assert ($normalBefore -eq 0) "the Medium caller reads an unlabelled file (exit $normalBefore)"

$apply = & pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $helper -Roots $root -Mode apply 2>&1
Write-Host ($apply -join "`n")
Assert ($LASTEXITCODE -eq 0) "the label helper exits 0 (exit $LASTEXITCODE)"
$applied = Read-Result $apply
Assert ($null -ne $applied -and @($applied)[0].ok -eq $true) 'the helper reports the root labelled'

$after = Invoke-LowFind $file
Assert ($after -ne 0) "the Low child is denied after the label (exit $after)"
$normalAfter = Invoke-NormalFind $file
Assert ($normalAfter -eq 0) "the Medium caller still reads after the label (exit $normalAfter)"

Set-Content -LiteralPath $newFile -Value 'secret' -NoNewline
$inherited = Invoke-LowFind $newFile
Assert ($inherited -ne 0) "a file created after the label inherits it (exit $inherited)"

$clear = & pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $helper -Roots $root -Mode clear 2>&1
Write-Host ($clear -join "`n")
Assert ($LASTEXITCODE -eq 0) "the clear helper exits 0 (exit $LASTEXITCODE)"
$cleared = Read-Result $clear
Assert ($null -ne $cleared -and @($cleared)[0].ok -eq $true) 'the helper reports the root cleared'
$recovered = Invoke-LowFind $file
Assert ($recovered -eq 0) "the Low child reads again after the clear (exit $recovered)"

Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue

if ($failures.Count -gt 0) {
  Write-Host "FAILED ($($failures.Count))"
  $failures | ForEach-Object {
    Write-Host " - $_"
    Write-Host "::error title=Label fence::$_"
  }
  exit 1
}
Write-Host 'PASS: integrity-label read fence'
exit 0
