param(
    [string]$ProcessName = "pc-detective-x",
    [string]$OutputPath = "artifacts\verification\command_center.png",
    [int]$TargetPid = 0,
    [int]$ResizeWidth = 0,
    [int]$ResizeHeight = 0,
    [int]$WaitMs = 450
)
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

if ($TargetPid -gt 0) {
    $proc = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
} else {
    $proc = Get-Process -Name $ProcessName -ErrorAction SilentlyContinue | Sort-Object StartTime -Descending | Select-Object -First 1
}
if (-not $proc) {
    Write-Error "Target process ($ProcessName / PID $TargetPid) not found"
    exit 1
}

Add-Type -Name Win32Window -Namespace PInvoke -MemberDefinition @"
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    public static extern bool SetProcessDPIAware();
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);
    [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    public static extern int GetWindowTextLength(IntPtr hWnd);
    [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    public static extern int GetWindowText(IntPtr hWnd, System.Text.StringBuilder lpString, int nMaxCount);
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBmp, uint nFlags);
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    public struct RECT {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }
"@

[void][PInvoke.Win32Window]::SetProcessDPIAware()

$targetPidUint = [uint32]$proc.Id
$candidates = New-Object System.Collections.Generic.List[object]
$enumCb = [PInvoke.Win32Window+EnumWindowsProc]{
    param([IntPtr]$hWnd, [IntPtr]$lParam)
    [uint32]$winPid = 0
    [void][PInvoke.Win32Window]::GetWindowThreadProcessId($hWnd, [ref]$winPid)
    if ($winPid -eq $targetPidUint -and [PInvoke.Win32Window]::IsWindowVisible($hWnd)) {
        $r = New-Object PInvoke.Win32Window+RECT
        [void][PInvoke.Win32Window]::GetWindowRect($hWnd, [ref]$r)
        $w = $r.Right - $r.Left
        $h = $r.Bottom - $r.Top
        $len = [PInvoke.Win32Window]::GetWindowTextLength($hWnd)
        $sb = New-Object System.Text.StringBuilder ($len + 2)
        [void][PInvoke.Win32Window]::GetWindowText($hWnd, $sb, $sb.Capacity)
        $title = $sb.ToString()
        if ($w -gt 100 -and $h -gt 100) {
            $candidates.Add([PSCustomObject]@{
                Hwnd = $hWnd
                Title = $title
                Area = $w * $h
                Preferred = ($title -match "PC DETECTIVE X")
            })
        }
    }
    return $true
}
[void][PInvoke.Win32Window]::EnumWindows($enumCb, [IntPtr]::Zero)
[GC]::KeepAlive($enumCb)

$chosen = $candidates | Sort-Object Preferred, Area -Descending | Select-Object -First 1
$hwnd = if ($chosen) { $chosen.Hwnd } else { $proc.MainWindowHandle }
$chosenTitle = if ($chosen) { $chosen.Title } else { $proc.MainWindowTitle }

if ($hwnd -eq [IntPtr]::Zero) {
    Write-Error "No visible window found for PID $($proc.Id)"
    exit 1
}

if ($ResizeWidth -gt 0 -and $ResizeHeight -gt 0) {
    $primary = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $posX = if ($ResizeWidth + 40 -gt $primary.Width) { $primary.X } else { $primary.X + 40 }
    $posY = if ($ResizeHeight + 40 -gt $primary.Height) { $primary.Y } else { $primary.Y + 40 }
    [void][PInvoke.Win32Window]::SetWindowPos($hwnd, [IntPtr]::Zero, $posX, $posY, $ResizeWidth, $ResizeHeight, 0x0004)
    Start-Sleep -Milliseconds $WaitMs
}

$rect = New-Object PInvoke.Win32Window+RECT
[void][PInvoke.Win32Window]::GetWindowRect($hwnd, [ref]$rect)

$width = $rect.Right - $rect.Left
$height = $rect.Bottom - $rect.Top

if ($width -le 0 -or $height -le 0) {
    $width = 1480
    $height = 900
}

$bitmap = New-Object System.Drawing.Bitmap $width, $height
$graphics = [System.Drawing.Graphics]::FromImage($bitmap)
$hdc = $graphics.GetHdc()

$PW_RENDERFULLCONTENT = 2
$success = [PInvoke.Win32Window]::PrintWindow($hwnd, $hdc, $PW_RENDERFULLCONTENT)
$graphics.ReleaseHdc($hdc)

$outDir = Split-Path $OutputPath -Parent
if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Force $outDir | Out-Null }

if ($success) {
    $bitmap.Save($OutputPath, [System.Drawing.Imaging.ImageFormat]::Png)
    Write-Host "Window capture succeeded: $OutputPath ($width x $height) HWND=$hwnd Title='$chosenTitle'"
} else {
    throw "PrintWindow failed for HWND=$hwnd; no new capture was produced"
}

$graphics.Dispose()
$bitmap.Dispose()
