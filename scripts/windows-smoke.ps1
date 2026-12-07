$ErrorActionPreference = 'Stop'
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class Window {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int width, int height, bool repaint);
}
'@
$logs = Join-Path $env:LOCALAPPDATA 'dev.perfhelf.govault\Logs\crashes'
if (Test-Path $logs) { Remove-Item $logs -Recurse -Force }
$p = Start-Process .\govault.exe --demo -PassThru
try {
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 200
        $p.Refresh()
        if ($p.HasExited) { throw "Demo exited during startup: $($p.ExitCode)" }
        $window = $p.MainWindowHandle
    } until ($window -ne 0 -or [DateTime]::UtcNow -gt $deadline)
    if (!$window.ToInt64()) { throw 'Demo window did not appear' }
    Start-Sleep -Seconds 2
    $shell = New-Object -ComObject WScript.Shell
    if (!$shell.AppActivate($p.Id)) { throw 'Could not activate demo' }
    Start-Sleep -Milliseconds 300
    if ([Window]::GetForegroundWindow() -ne $window) { throw 'Demo does not have focus' }
    $shell.SendKeys('^,') # GoVault binds mod+, to Settings
    Start-Sleep -Milliseconds 500
    foreach ($width in 900,1100) {
        if (![Window]::MoveWindow($window, 30, 30, $width, 700, $true)) { throw 'Resize failed' }
        Start-Sleep -Milliseconds 500
    }
    if ($p.HasExited) { throw 'Demo exited during repaint' }
    # Locate the actual Settings switch via UI Automation. Turning off the
    # tray makes closing the last window quit instead of running in background.
    Add-Type -AssemblyName UIAutomationClient
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($window)
    $byId = [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::AutomationIdProperty, 'settings-show-tray')
    $tray = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $byId)
    if (!$tray) { throw 'Settings tray switch not found after Ctrl+comma' }
    $toggle = $tray.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
    if ($toggle.Current.ToggleState -eq 'On') { $toggle.Toggle() }
    Start-Sleep -Milliseconds 500
    if (!$p.CloseMainWindow() -or !$p.WaitForExit(10000)) { throw 'Demo did not exit after close' }
    if ($p.ExitCode -ne 0) { throw "Demo exited with $($p.ExitCode)" }
} finally {
    if (!$p.HasExited) { $p.Kill(); $p.WaitForExit() }
    if (Test-Path $logs) {
        $reports = @(Get-ChildItem $logs -File -Recurse)
        foreach ($report in $reports) { Get-Content -LiteralPath $report.FullName }
        if ($reports.Count) { throw "Found $($reports.Count) crash report(s)" }
    }
}
