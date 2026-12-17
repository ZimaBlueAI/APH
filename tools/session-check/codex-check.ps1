param([int]$Hours=48,[ValidateRange(1,16)][int]$MiB=2,[int]$Seconds=20,[int]$MaxFiles=30,[switch]$Stop)
$ErrorActionPreference='Stop'
$homeDir=if($env:CODEX_HOME){$env:CODEX_HOME}else{Join-Path $HOME '.codex'}
$clock=[Diagnostics.Stopwatch]::StartNew()
$p=@(Get-Process -Name codex -ErrorAction SilentlyContinue)
Write-Host "Codex 巡检 / Codex check | $(Get-Date) | $homeDir"
$p | Select-Object Id,ProcessName,StartTime | Format-Table -AutoSize
if($Stop){if($p.Count -and (Read-Host '停止本地 Codex 进程？/ Stop local Codex processes? (y/N)') -eq 'y'){$p | Stop-Process};return}
Write-Host "本地 codex 进程数 / Local codex processes: $($p.Count)"
$partial=$false;$files=New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
$root=Join-Path $homeDir 'sessions'
if(Test-Path $root){foreach($path in [IO.Directory]::EnumerateFiles($root,'*.jsonl',[IO.SearchOption]::AllDirectories)){if($clock.Elapsed.TotalSeconds -ge $Seconds){$partial=$true;break};$f=New-Object IO.FileInfo($path);if($f.LastWriteTime -ge (Get-Date).AddHours(-$Hours)){$files.Add($f)}}}
$latest=$null;$latestTime=[datetimeoffset]::MinValue
$selected=@($files | Sort-Object LastWriteTime -Descending | Select-Object -First $MaxFiles)
if($files.Count -gt $MaxFiles){$partial=$true}
foreach($f in $selected){
 if($clock.Elapsed.TotalSeconds -ge $Seconds){$partial=$true;break}
 Write-Host "正在扫描 / Scanning: $($f.Name)"
 $open=@{};$goal=0;$last=$null;$err=$null;$skipped=0;$truncated=$false
 try{
  $s=[IO.File]::Open($f.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
  try{$n=[int][Math]::Min($s.Length,$MiB*1MB);$offset=$s.Length-$n;[void]$s.Seek($offset,[IO.SeekOrigin]::Begin);$b=New-Object byte[] $n;$read=0;while($read -lt $n){$k=$s.Read($b,$read,$n-$read);if(!$k){break};$read+=$k};$raw=[Text.Encoding]::UTF8.GetString($b,0,$read)}finally{$s.Dispose()}
  $lines=$raw -split "`n"; $start=0;if($offset -gt 0){$start=1;$truncated=$true}
  for($i=$start;$i -lt $lines.Count;$i++){
   if($clock.Elapsed.TotalSeconds -ge $Seconds){$partial=$true;break}
   $line=$lines[$i];if($line.Length -gt 131072){$skipped++;continue};if($line -notmatch 'token_count|task_started|task_complete|turn_aborted'){continue}
   try{$j=ConvertFrom-Json -InputObject $line;$v=$j.payload;$t=[datetimeoffset]::Parse($j.timestamp);switch($v.type){
    'task_started'{if($v.turn_id){$open[[string]$v.turn_id]=$t};if($v.turn_attribution.turn_trigger -eq 'goal'){$goal++}}
    'task_complete'{if($v.turn_id){$open.Remove([string]$v.turn_id)};$err=$v.error.codex_error_info}
    'turn_aborted'{if($v.turn_id){$open.Remove([string]$v.turn_id)}}
    'token_count'{$last=$t;$r=$v.rate_limits;if($r.limit_id -eq 'codex' -and $r.primary.window_minutes -eq 10080 -and $t -gt $latestTime){$latest=$r;$latestTime=$t}}
   }}catch{$skipped++}
  }
 }catch{Write-Warning $_.Exception.Message;$partial=$true;continue}
 if($skipped -or $truncated){$partial=$true}
 [pscustomobject]@{Session=$f.BaseName;UnmatchedStarts=$open.Count;GoalStarts=$goal;LastToken=$last;LastError=$err;Skipped=$skipped;TailOnly=$truncated} | Format-List
}
if($latest){Write-Host "七天已用额度 / Weekly used: $($latest.primary.used_percent)% | 快照时间 / snapshot: $latestTime";if($latest.primary.resets_at){Write-Host "预计重置时间 / Reset: $([datetimeoffset]::FromUnixTimeSeconds([long]$latest.primary.resets_at).ToLocalTime())"}}
if($partial){Write-Warning '部分扫描：可能遗漏事件 / PARTIAL scan: missing events possible.'}
Write-Host '完成：Goal 历史不代表实时 Goal 状态；未闭合启动不等于任务仍在运行；不覆盖云端任务，请在客户端核对活跃 Goal。 / Done. Goal history is not live Goal state. Unmatched starts are not proof of running tasks. Cloud tasks not covered. Check active Goals in the app.'
