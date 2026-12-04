<#
.SYNOPSIS
Apply, verify or clear a Medium mandatory-integrity label with NO_READ_UP.

.DESCRIPTION
The Windows harness lowers a confined child to Low integrity. A Medium label
with SYSTEM_MANDATORY_LABEL_NO_READ_UP therefore denies that child read access
while Medium and higher subjects (the user, the harness host) keep it. This
script is the only Windows-specific piece of the `deny-list` shell posture.

Roots arrive either as -Roots or, for the plugin's encoded-command invocation,
as a JSON array in $env:DSH_RC_LABEL_ROOTS. The result is one JSON line prefixed
with `DSH_LABEL_RESULT=`; the exit code is 0 only when every existing root has
the requested label.

Writing a label needs WRITE_OWNER on the object, not SeSecurityPrivilege, which
is why an ordinary user can label files it owns. A root it cannot write is
reported per root; the caller must fail the shell closed in that case.
#>
param(
  [string[]]$Roots = @(),
  [ValidateSet('apply', 'verify', 'clear')]
  [string]$Mode = 'apply'
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }

if ($env:DSH_RC_LABEL_ROOTS) {
  $parsed = @($env:DSH_RC_LABEL_ROOTS | ConvertFrom-Json)
  if ($parsed.Count -gt 0) { $Roots = $parsed }
  if ($env:DSH_RC_LABEL_MODE) { $Mode = $env:DSH_RC_LABEL_MODE }
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class DshIntegrityFence
{
    private const uint SE_FILE_OBJECT = 1;
    private const uint LABEL_SECURITY_INFORMATION = 0x10;

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string sddl, uint revision, out IntPtr descriptor, out uint size);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorSacl(
        IntPtr descriptor,
        [MarshalAs(UnmanagedType.Bool)] out bool present,
        out IntPtr sacl,
        [MarshalAs(UnmanagedType.Bool)] out bool defaulted);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint SetNamedSecurityInfoW(
        string name, uint objectType, uint securityInfo,
        IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetNamedSecurityInfoW(
        string name, uint objectType, uint securityInfo,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr text);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    // One label ACE: "medium-integrity-no-read-up" when apply, the default
    // medium no-write-up policy when clear.
    private const string ApplySddl = "S:(ML;OICI;NWNR;;;ME)";
    private const string ClearSddl = "S:(ML;OICI;NW;;;ME)";
    private const string MediumSid = "S-1-16-8192";
    private const int LabelAceType = 0x11;
    private const int NoReadUp = 0x2;

    public static string Apply(string path, bool noReadUp)
    {
        string sddl = noReadUp ? ApplySddl : ClearSddl;
        IntPtr descriptor;
        uint size;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out descriptor, out size))
            return "sddl:" + Marshal.GetLastWin32Error();
        try
        {
            bool present, defaulted;
            IntPtr sacl;
            if (!GetSecurityDescriptorSacl(descriptor, out present, out sacl, out defaulted) || !present)
                return "sacl:missing";
            uint result = SetNamedSecurityInfoW(
                path, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, sacl);
            return result == 0 ? null : "set:" + result;
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    // "sid|mask|flags", "none", or a diagnostic. Missing/foreign labels read as
    // a string that the caller treats as a mismatch, never as success.
    public static string Inspect(string path)
    {
        IntPtr owner, group, dacl, sacl, descriptor;
        uint result = GetNamedSecurityInfoW(
            path, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
            out owner, out group, out dacl, out sacl, out descriptor);
        if (result != 0) return "get:" + result;
        try
        {
            bool present, defaulted;
            IntPtr acl;
            if (!GetSecurityDescriptorSacl(descriptor, out present, out acl, out defaulted) || !present || acl == IntPtr.Zero)
                return "none";
            int size = Marshal.ReadInt16(acl, 2) & 0xffff;
            int count = Marshal.ReadInt16(acl, 4) & 0xffff;
            if (size < 8 || size > 1048576) return "badacl";
            int offset = 8;
            for (int index = 0; index < count; index++)
            {
                int aceSize = Marshal.ReadInt16(acl, offset + 2) & 0xffff;
                if (aceSize < 8 || offset + aceSize > size) return "badace";
                if (Marshal.ReadByte(acl, offset) == LabelAceType)
                {
                    int mask = Marshal.ReadInt32(acl, offset + 4);
                    int flags = Marshal.ReadByte(acl, offset + 1);
                    IntPtr sidPointer = new IntPtr(acl.ToInt64() + offset + 8);
                    IntPtr sidText;
                    string sid = "?";
                    if (ConvertSidToStringSidW(sidPointer, out sidText))
                    {
                        sid = Marshal.PtrToStringUni(sidText);
                        LocalFree(sidText);
                    }
                    return sid + "|" + mask.ToString() + "|" + flags.ToString();
                }
                offset += aceSize;
            }
            return "none";
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    public static string Check(string path, bool noReadUp)
    {
        string label = Inspect(path);
        if (label == "none") return "label:none";
        if (label.StartsWith("get:") || label.StartsWith("bad") || label.StartsWith("label:")) return label;
        string[] parts = label.Split('|');
        if (parts.Length != 3) return "label:" + label;
        if (parts[0] != MediumSid) return "label:" + label;
        int mask;
        if (!Int32.TryParse(parts[1], out mask)) return "label:" + label;
        bool hasNoReadUp = (mask & NoReadUp) != 0;
        if (hasNoReadUp != noReadUp) return "label:" + label;
        return null;
    }
}
'@

function Test-ExistingRoot([string]$Path) {
  if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
  return Test-Path -LiteralPath $Path
}

$results = @()
$failed = $false
foreach ($root in @($Roots)) {
  $entry = [pscustomobject]@{
    path  = [string]$root
    ok    = $true
    state = 'ok'
    detail = $null
  }
  try {
    if (-not (Test-ExistingRoot $root)) {
      $entry.state = 'absent'
    }
    elseif ($Mode -eq 'verify') {
      $problem = [DshIntegrityFence]::Check($root, $true)
      if ($problem) { $entry.ok = $false; $entry.state = 'unlabeled'; $entry.detail = $problem }
      else { $entry.state = 'labeled' }
    }
    else {
      $want = $Mode -eq 'apply'
      $problem = [DshIntegrityFence]::Check($root, $want)
      if ($null -eq $problem) {
        $entry.state = if ($want) { 'already' } else { 'already-cleared' }
      }
      else {
        $applyError = [DshIntegrityFence]::Apply($root, $want)
        if ($applyError) { throw $applyError }
        $verify = [DshIntegrityFence]::Check($root, $want)
        if ($verify) { throw "verify:" + $verify }
        $entry.state = if ($want) { 'labeled' } else { 'cleared' }
      }
    }
  }
  catch {
    $entry.ok = $false
    $entry.state = 'failed'
    $entry.detail = $_.Exception.Message
  }
  if (-not $entry.ok) { $failed = $true }
  $results += $entry
}

Write-Output ("DSH_LABEL_RESULT=" + (ConvertTo-Json -InputObject @($results) -Compress -Depth 4))
exit ([int]$failed)
