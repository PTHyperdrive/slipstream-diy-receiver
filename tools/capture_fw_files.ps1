# Copy every firmware-like file that appears under iCUE's folders while a firmware update runs,
# before iCUE deletes it. Copies land in -Out as <HHmmss_fff>_<size>_<name>; events go to watch.log.
param([int]$Minutes = 40, [string]$Out = (Join-Path $PSScriptRoot '..\corsair\captured'))

New-Item -ItemType Directory -Force $Out | Out-Null
$log = Join-Path $Out 'watch.log'
$roots = @('C:\ProgramData\Corsair', 'C:\Program Files\Corsair', "$env:LOCALAPPDATA\Corsair", "$env:APPDATA\Corsair",
           $env:TEMP, 'C:\Windows\Temp') | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
$i = 0
$watchers = foreach ($r in $roots) {
    $w = New-Object IO.FileSystemWatcher $r
    $w.IncludeSubdirectories = $true
    $w.InternalBufferSize = 65536
    $w.NotifyFilter = [IO.NotifyFilters]'FileName, LastWrite, Size, CreationTime'
    foreach ($e in 'Created', 'Changed', 'Renamed') { Register-ObjectEvent $w $e -SourceIdentifier "fw$i$e" | Out-Null }
    $w.EnableRaisingEvents = $true
    $i++
    $w
}
"$(Get-Date -f o) START watching: $($roots -join '; ')" | Add-Content $log

$interesting = '\.(zip|bin|fw|hex|json|dat|img|cfw|fwp|cuepkg|pkg|enc|ota|dfu|tmp|part|download)$'
$skip = '\\Logs\\|\.log$|\\qmlcache\\|\\CrashData\\|\.qmlc$|\\captured\\'
$saved = @{}
$pending = @{}
$end = (Get-Date).AddMinutes($Minutes)
while ((Get-Date) -lt $end) {
    $null = Wait-Event -Timeout 1
    foreach ($ev in @(Get-Event)) {
        $p = $ev.SourceEventArgs.FullPath
        if ($p) { $pending[$p] = 1 }
        Remove-Event -EventIdentifier $ev.EventIdentifier
    }
    foreach ($p in @($pending.Keys)) {
        $pending.Remove($p)
        if ($p -match $skip) { continue }
        $fi = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
        if (-not $fi -or $fi.PSIsContainer) { continue }
        if (-not ($fi.Name -match $interesting -or $fi.Length -ge 16KB)) { continue }
        $key = "$p|$($fi.Length)|$($fi.LastWriteTimeUtc.Ticks)"
        if ($saved.ContainsKey($key)) { continue }
        $dst = Join-Path $Out ('{0:HHmmss_fff}_{1}_{2}' -f (Get-Date), $fi.Length, $fi.Name)
        try {
            Copy-Item -LiteralPath $p -Destination $dst -ErrorAction Stop
            $saved[$key] = 1
            "$(Get-Date -f o) COPIED $($fi.Length) $p" | Add-Content $log
        } catch {
            "$(Get-Date -f o) RETRY $($fi.Length) $p : $($_.Exception.Message)" | Add-Content $log
            $pending[$p] = 1
        }
    }
}
"$(Get-Date -f o) STOP" | Add-Content $log
