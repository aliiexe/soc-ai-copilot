# Forward a read-only selection of new local Windows Event Log records to JSONL.
param(
    [string] $Output = "data/live/windows.jsonl",
    [ValidateRange(1, 60)]
    [int] $PollSeconds = 1
)

$channels = [ordered]@{
    "Microsoft-Windows-Sysmon/Operational" = @(1, 3, 7, 10, 12, 13, 14, 22)
    "Security" = @(4624, 4697)
    "System" = @(7045)
    "Microsoft-Windows-PowerShell/Operational" = @(4103, 4104)
}
$fields = @(
    "ProcessGuid", "SourceProcessGuid", "TargetProcessGuid",
    "ProcessId", "SourceProcessId", "Image", "SourceImage", "TargetImage",
    "GrantedAccess", "ServiceName", "SubjectLogonId", "TargetLogonId",
    "LogonType", "DestinationIp", "DestinationPort"
)
$cursors = @{}
foreach ($channel in $channels.Keys) {
    try {
        $latest = Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction Stop
        $cursors[$channel] = [long] $latest.RecordId
    } catch {
        if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") {
            $cursors[$channel] = [long] 0
        } else {
            Write-Warning "Canal indisponible ou non lisible : $channel"
        }
    }
}
if ($cursors.Count -eq 0) {
    throw "Aucun canal Windows lisible avec ce compte."
}

$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
[System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($target)) | Out-Null
$writer = [System.IO.StreamWriter]::new($target, $true, [System.Text.UTF8Encoding]::new($false))
$writer.AutoFlush = $true
Write-Host "Collecte des nouveaux événements locaux : $target"
try {
    while ($true) {
        foreach ($channel in @($cursors.Keys)) {
            $cursor = $cursors[$channel]
            $eventIds = ($channels[$channel] | ForEach-Object { "EventID=$_" }) -join " or "
            $query = "*[System[(EventRecordID > $cursor) and ($eventIds)]]"
            try {
                $events = Get-WinEvent -LogName $channel -FilterXPath $query -Oldest -MaxEvents 512 -ErrorAction Stop
                foreach ($event in $events) {
                    $record = [ordered]@{
                        EventID = $event.Id
                        Channel = $event.LogName
                        Hostname = $event.MachineName
                        RecordNumber = $event.RecordId
                        UtcTime = $event.TimeCreated.ToUniversalTime().ToString("o")
                        "@timestamp" = [DateTime]::UtcNow.ToString("o")
                    }
                    $xml = [xml] $event.ToXml()
                    foreach ($item in $xml.Event.EventData.Data) {
                        if ($item.Name -in $fields) {
                            $record[$item.Name] = $item."#text"
                        }
                    }
                    $writer.WriteLine(($record | ConvertTo-Json -Compress))
                    $cursors[$channel] = [long] $event.RecordId
                }
            } catch {
                if ($_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*") {
                    Write-Warning "Lecture interrompue pour $channel : $($_.Exception.Message)"
                }
            }
        }
        Start-Sleep -Seconds $PollSeconds
    }
} finally {
    $writer.Dispose()
}
