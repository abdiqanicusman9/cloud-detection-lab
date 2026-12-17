<#
.SYNOPSIS
  Export recent Windows security events in the format detlab reads.
.EXAMPLE
  # Run PowerShell as Administrator (the Security log needs it)
  .\scripts\export_windows_logs.ps1 -Hours 24 -Out my_logs\windows.jsonl
  python -m detlab --logs my_logs
#>
param(
    [int]$Hours = 24,
    [string]$Out = "my_logs\windows_security.jsonl"
)

$since = (Get-Date).AddHours(-$Hours)
$events = @()
$events += Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102, 4624, 4625, 4688, 4720, 4732; StartTime = $since } -ErrorAction SilentlyContinue
$events += Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $since } -ErrorAction SilentlyContinue

$lines = foreach ($e in $events) {
    $xml = [xml]$e.ToXml()
    $data = [ordered]@{}
    foreach ($d in $xml.Event.EventData.Data) { if ($d.Name) { $data[$d.Name] = $d.'#text' } }
    foreach ($d in $xml.Event.UserData.ChildNodes.ChildNodes) { $data[$d.LocalName] = $d.InnerText }
    [ordered]@{
        TimeCreated = $e.TimeCreated.ToUniversalTime().ToString('o')
        EventID     = $e.Id
        Computer    = $e.MachineName
        EventData   = $data
    } | ConvertTo-Json -Compress -Depth 4
}

New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
$lines | Out-File -Encoding utf8 $Out
Write-Host "Exported $($lines.Count) events to $Out"
