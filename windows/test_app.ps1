# Opens the finished NetworkMap.exe, clicks through it as a person would, and checks what it shows.
# Usage: pwsh test_app.ps1 -Exe path\NetworkMap.exe [-Shots folder] [-Capture]
# -Capture also tries a real capture, which needs admin rights.
param([Parameter(Mandatory)] [string]$Exe, [string]$Shots = "shots", [switch]$Capture)
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class Win {
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int w, int t, uint flags);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SystemParametersInfo(uint action, uint a, IntPtr value, uint flags);
}
"@
[void][Win]::SetProcessDPIAware()
[void][Win]::SystemParametersInfo(0x1043, 0, [IntPtr]1, 0)  # Animations are off on servers.
New-Item -ItemType Directory -Force $Shots | Out-Null
$auto = [System.Windows.Automation.AutomationElement]
$tree = [System.Windows.Automation.TreeScope]

function Find($property, $value, $seconds = 10) {
    $condition = New-Object System.Windows.Automation.PropertyCondition($property, $value)
    foreach ($try in 1..($seconds * 5)) {
        $found = $script:window.FindFirst($tree::Descendants, $condition)
        if ($found) { return $found }
        Start-Sleep -Milliseconds 200
    }
    throw "Not found in the window: $value"
}
function Press($name) {
    (Find $auto::NameProperty $name).GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
}
function Status { (Find $auto::AutomationIdProperty "Status").Current.Name }
function WaitFor($what, [scriptblock]$check, $seconds = 20) {
    foreach ($try in 1..($seconds * 2)) { if (& $check) { return }; Start-Sleep -Milliseconds 500 }
    Shot "failed"
    throw "This didn't happen in $seconds seconds: $what. Status: $(Status)"
}
function Shot($name) {
    $area = $script:window.Current.BoundingRectangle
    $picture = New-Object System.Drawing.Bitmap([int]$area.Width, [int]$area.Height)
    $drawing = [System.Drawing.Graphics]::FromImage($picture)
    $drawing.CopyFromScreen([int]$area.X, [int]$area.Y, 0, 0, $picture.Size)
    $picture.Save((Join-Path (Resolve-Path $Shots) "$name.png"))
}
function Open($arguments) {
    $script:process = if ($arguments) { Start-Process $Exe -ArgumentList $arguments -PassThru } else { Start-Process $Exe -PassThru }
    foreach ($try in 1..120) {
        Start-Sleep -Milliseconds 500
        $process.Refresh()
        if ($process.HasExited) { throw "The app closed by itself with code $($process.ExitCode)." }
        if ($process.MainWindowHandle -ne 0) { break }
    }
    if ($process.MainWindowHandle -eq 0) { throw "No window appeared." }
    $script:window = $auto::FromHandle($process.MainWindowHandle)
    $screen = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    [void][Win]::SetWindowPos($process.MainWindowHandle, [IntPtr](-1), 0, 0, [Math]::Min(1360, $screen.Width), [Math]::Min(920, $screen.Height), 0)
    Start-Sleep 1
}
function UseDialog($title, $path) {
    $dialog = $null
    foreach ($try in 1..50) {
        Start-Sleep -Milliseconds 200
        $condition = New-Object System.Windows.Automation.PropertyCondition($auto::ClassNameProperty, "#32770")
        $dialog = $window.FindFirst($tree::Descendants, $condition)
        if (-not $dialog) { $dialog = $auto::RootElement.FindFirst($tree::Children, $condition) }
        if ($dialog) { break }
    }
    if (-not $dialog) { Shot "failed"; throw "The $title window didn't open." }
    Start-Sleep 1
    [System.Windows.Forms.SendKeys]::SendWait("%n")
    [System.Windows.Forms.SendKeys]::SendWait("^a$path{ENTER}")
}
function CloseApp {
    [void]$process.CloseMainWindow()
    if (-not $process.WaitForExit(10000)) { throw "The app didn't close." }
}

Write-Host "== The sample"
Open "--sample"
WaitFor "packets from the sample" { (Status) -match "invented sample.* \d+ packets" }
Shot "sample"
WaitFor "three warnings" { $window.FindAll($tree::Descendants, [System.Windows.Automation.Condition]::TrueCondition) |
    Where-Object { $_.Current.Name -match "^Warnings \(3" } } 60
$tab = $window.FindAll($tree::Descendants, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.Name -match "^Warnings \(3" } | Select-Object -First 1
$tab.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
Start-Sleep 1
$item = (Find $auto::NameProperty "Port scan of file-server")
$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
while ($item.Current.ControlType -ne [System.Windows.Automation.ControlType]::ListItem) { $item = $walker.GetParent($item) }
$item.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
[void](Find $auto::NameProperty "What to do")
Start-Sleep 1
Shot "warnings"
Press "Show the packets"
Start-Sleep 1
Shot "packets"
Press "Stop"
WaitFor "stopping" { (Status) -match "^Stopped" }

Write-Host "== The packets of one device"
$device = $window.FindAll($tree::Descendants, [System.Windows.Automation.Condition]::TrueCondition) |
    Where-Object { $_.Current.Name -match "^db-server, " } | Select-Object -First 1
$device.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
[void](Find $auto::NameProperty "VLAN")
[void](Find $auto::NameProperty "02:00:5e:00:0a:0c")
$item = $null
WaitFor "readable text in a packet" { $script:item = $window.FindAll($tree::Descendants, [System.Windows.Automation.Condition]::TrueCondition) |
    Where-Object { $_.Current.Name -match "^Text: Q.*SELECT name" } | Select-Object -Last 1; $script:item }
Shot "device"
while ($item.Current.ControlType -ne [System.Windows.Automation.ControlType]::ListItem) { $item = $walker.GetParent($item) }
$item.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
[void](Find $auto::NameProperty "From MAC")
[void](Find $auto::NameProperty "Payload")
Start-Sleep 1
Shot "inspect"
Write-Host (Status)
$before = (Status) -replace ".*network\. "

Write-Host "== Saving and opening"
$file = Join-Path ([IO.Path]::GetTempPath()) "network-map-test.pcapng"
Remove-Item $file -ErrorAction Ignore
[void][Win]::SetForegroundWindow($process.MainWindowHandle)
Press "Save capture"
UseDialog "Save" $file
WaitFor "the saved file" { (Test-Path $file) -and (Get-Item $file).Length -gt 1000 }
Press "Open capture"
UseDialog "Open" $file
WaitFor "the opened file" { (Status) -match "^Showing network-map-test.pcapng" }
if (((Status) -replace ".*pcapng\. ") -ne $before) { throw "It opened something else than it saved: $(Status), not $before" }
Shot "file"
CloseApp
Open $file
WaitFor "the file from the command line" { (Status) -match "^Showing network-map-test.pcapng" }
CloseApp

if ($Capture) {
    Write-Host "== A real capture"
    Open
    Press "Start"
    WaitFor "the capture to start" { (Status) -match "^Capturing on" }
    $router = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Sort-Object { $_.RouteMetric + $_.InterfaceMetric })[0].NextHop
    WaitFor "the router $router" { $window.FindAll($tree::Descendants, [System.Windows.Automation.Condition]::TrueCondition) |
        Where-Object { $_.Current.Name -match ", $([regex]::Escape($router))(,|$)|^Router, " } }
    $window.FindAll($tree::Descendants, [System.Windows.Automation.Condition]::TrueCondition) |
        Where-Object { $_.Current.Name -match [regex]::Escape($router) } | ForEach-Object { Write-Host "On the map: $($_.Current.Name)" }
    foreach ($site in "https://github.com", "https://www.nuget.org", "https://pypi.org") {
        try { Invoke-WebRequest $site -UseBasicParsing | Out-Null } catch { Write-Host "$site didn't answer" }
    }
    WaitFor "real packets" { (Status) -match " \d+ packets" }
    [void](Find $auto::NameProperty "github.com")

    # This address is never asked for by name, so only a lookup can name it.
    1..3 | ForEach-Object { Test-Connection 8.8.8.8 -Count 1 -ErrorAction Ignore | Out-Null
        try { $tcp = [System.Net.Sockets.TcpClient]::new(); [void]$tcp.ConnectAsync("8.8.8.8", 443).Wait(1500); $tcp.Dispose() } catch { } }
    [void](Find $auto::NameProperty "dns.google" 15)
    Start-Sleep 1
    Shot "live"
    Write-Host (Status)
    Press "Stop"
    WaitFor "stopping" { (Status) -match "^Stopped" }
    CloseApp
}
Write-Host "All checks passed."
