param(
  [string]$Session = (Get-ChildItem C:\Users\nilsb\Desktop\BA\session_logs -Directory |
      Sort-Object LastWriteTime | Select-Object -Last 1).FullName,
  [switch]$Summary,
  [string]$SlotsUrl = 'http://127.0.0.1:8001/slots'
)

$src = Join-Path $Session 'mcp\mcp-tools.jsonl'
$out = Join-Path $Session 'run-live.log'
$testTools = 'run_pytest','run_task_acceptance','run_quality_gates','collect_tests','check_python_syntax'
$byId = @{}; $files = @{}; $runs = [ordered]@{}; $done = @{}
$t0 = $null; $lastTs = $null; $n = 0; $edits = 0; $blocked = 0; $totalChars = 0; $lastCallId = ''; $lastCtx = -1; $lastCtxMax = 0

function Write-Both([string]$text, [string]$color) {
  if ($Summary) { return }
  Write-Host $text -ForegroundColor $color
  Add-Content -Path $out -Value $text -Encoding utf8
}

function Get-Strings($o) {
  if ($null -eq $o) { return }
  if ($o -is [string]) { $o; return }
  if ($o -is [System.Collections.IDictionary]) { foreach ($v in $o.Values) { Get-Strings $v }; return }
  if ($o -is [pscustomobject]) { foreach ($p in $o.PSObject.Properties) { Get-Strings $p.Value }; return }
  if ($o -is [System.Collections.IEnumerable]) { foreach ($v in $o) { Get-Strings $v } }
}

function Format-K([int]$chars) {
  if ($chars -ge 1000) { return ('{0:N1}k' -f ($chars / 1000.0)) }
  return "$chars"
}

function Get-CtxTag([datetime]$eventTs) {
  if ($Summary -or -not $SlotsUrl) { return '' }
  if ([Math]::Abs(((Get-Date) - $eventTs).TotalSeconds) -gt 15) { return '' }
  try {
    $s = (Invoke-RestMethod -Uri $SlotsUrl -TimeoutSec 1)[0]
    if ($s -and $s.n_ctx -gt 0) {
      $dec  = if ($s.next_token -and $s.next_token.Count -gt 0) { [int]$s.next_token[0].n_decoded } else { 0 }
      $used = [int]$s.n_prompt_tokens + $dec
      $pct  = [int][Math]::Round(100.0 * $used / [double]$s.n_ctx)
      $delta = ''
      if ($script:lastCtx -ge 0) {
        $d = $used - $script:lastCtx
        if ($d -gt 0) { $delta = " +$(Format-K $d)" }
        elseif ($d -lt 0) { $delta = " -$(Format-K ([Math]::Abs($d)))" }
      }
      $script:lastCtx = $used
      $script:lastCtxMax = [int]$s.n_ctx
      return " [ctx=$(Format-K $used)$delta ($pct%)]"
    }
  } catch {}
  return ''
}

function Get-ArgSummary([string]$tool, $a) {
  if ($null -eq $a) { return '' }
  switch ($tool) {
    'read_file' {
      $p = [string]$a.path
      $s = if ($a.start_line) { [int]$a.start_line } else { 1 }
      $m = if ($a.max_lines) { [int]$a.max_lines } else { 250 }
      return "$p (L$s..$($s + $m - 1))"
    }
    'edit_file' { return "$($a.path) [$($a.mode)]" }
    'create_file' { return [string]$a.path }
    'delete_file' { return [string]$a.path }
    'move_file' { return "$($a.path) -> $($a.destination)" }
    'list_directory' { return "$($a.path) (d=$($a.max_depth))" }
    'find_files' { return "$($a.pattern) in $($a.scope)" }
    'search_text' { return "'$($a.query)' in $($a.scope)" }
    'session_log' { return "action=$($a.action)" }
    'inspect_python' { return [string]$a.path }
    'check_python_syntax' { return [string]$a.scope }
    'run_task_acceptance' {
      if ($a.include_regression) { return 'include_regression=true' }
      return ''
    }
    'run_pytest' {
      $t = @()
      if ($a.test_target) { $t += [string]$a.test_target }
      if ($a.test_targets) { $t += @($a.test_targets) }
      if ($t.Count -le 2) { return ($t -join ', ') }
      return "$($t[0]) (+$($t.Count - 1) weitere)"
    }
    'collect_tests' {
      $t = @($a.test_targets)
      if ($t.Count -le 2) { return ($t -join ', ') }
      return "$($t.Count) targets"
    }
    'read_output' { return "$($a.stream) L$($a.start_line)+$($a.max_lines)" }
    default {
      foreach ($k in 'path','file_path','file','module','query','pattern','scope') {
        if ($a.PSObject.Properties[$k] -and $a.$k) { return [string]$a.$k }
      }
      return ''
    }
  }
}

function Get-DiffDelta([string]$diff) {
  if (-not $diff) { return '' }
  $add = 0; $del = 0
  foreach ($ln in ($diff -split "`r?`n")) {
    if ($ln.StartsWith('+') -and -not $ln.StartsWith('+++')) { $add++ }
    elseif ($ln.StartsWith('-') -and -not $ln.StartsWith('---')) { $del++ }
  }
  if ($add -or $del) { return " (+$add/-$del)" }
  return ''
}

function Get-TestInfo([string]$text) {
  $text = $text -replace "`r", ''
  $r = [System.Collections.Generic.List[string]]::new()
  $m = [regex]::Matches($text, '(?m)^=+ (.*?\b(?:passed|failed|errors?|no tests ran)\b.*?) =+\s*$')
  if ($m.Count) { $r.Add('pytest: ' + $m[$m.Count - 1].Groups[1].Value) }
  $c = [regex]::Matches($text, '(?m)^(?:FAILED|ERROR) (\S+)(?: - (.*))?$')
  foreach ($x in ($c | Select-Object -First 6)) {
    $msg = ''
    if ($x.Groups[2].Success) { $v = $x.Groups[2].Value; $msg = ' - ' + $v.Substring(0, [Math]::Min(100, $v.Length)) }
    $r.Add('  ' + $x.Groups[1].Value + $msg)
  }
  if ($c.Count -gt 6) { $r.Add("  ... +$($c.Count - 6) weitere") }
  $ex = [regex]::Matches($text, '\b(?:ModuleNotFoundError|ImportError|AttributeError|NameError|SyntaxError|IndentationError|TypeError|AssertionError|ValueError|KeyError)\b[:\s].{0,120}')
  $seen = @{}
  foreach ($x in $ex) {
    $v = $x.Value.Trim()
    if (-not $seen.ContainsKey($v) -and $seen.Count -lt 3) { $seen[$v] = 1; $r.Add('  ! ' + $v) }
  }
  $ru = [regex]::Matches($text, '(?m)^(?:\S+?:\d+:\d+: )?([A-Z]{1,4}\d{3})\b')
  if ($ru.Count) {
    $g = $ru | Group-Object { $_.Groups[1].Value } | Sort-Object Count -Descending | ForEach-Object { "$($_.Name)x$($_.Count)" }
    $r.Add("ruff: $($ru.Count) Meldungen ($($g -join ', '))")
  } elseif ($text -match 'All checks passed') { $r.Add('ruff: ok') }
  $my = [regex]::Match($text, 'Found (\d+) errors? in (\d+) files?')
  if ($my.Success) { $r.Add("mypy: $($my.Groups[1].Value) Fehler in $($my.Groups[2].Value) Dateien") }
  elseif ($text -match 'Success: no issues found') { $r.Add('mypy: ok') }
  return $r.ToArray()
}

function Write-ActionPreview([string]$tool, $a, $res) {
  switch ($tool) {
    'session_log' {
      $act = if ($a -and $a.PSObject.Properties['action']) { [string]$a.action } else { '' }
      if ($act -eq 'read') { return }
      if ($act -in 'delete','clear','overwrite','replace') {
        Write-Both ("    ! session_log [$act] (Inhalt entfernt/ueberschrieben)") 'Magenta'
      }
      $txt = ''
      foreach ($k in 'content','text','entry','body') {
        if ($a -and $a.PSObject.Properties[$k] -and $a.$k) { $txt = [string]$a.$k; break }
      }
      if (-not $txt) { return }
      $lines = @($txt -replace "`r", '' -split "`n" | Where-Object { $_.Trim() -ne '' })
      $max = 8
      foreach ($ln in ($lines | Select-Object -First $max)) {
        $s = if ($ln.Length -gt 110) { $ln.Substring(0, 107) + '...' } else { $ln }
        Write-Both ("    | $s") 'DarkCyan'
      }
      if ($lines.Count -gt $max) {
        Write-Both ("    | ... (+$($lines.Count - $max) weitere Zeilen)") 'DarkGray'
      }
    }
    { $_ -in 'edit_file','create_file' } {
      if (-not ($res -and $res.PSObject.Properties['diff'] -and $res.diff)) { return }
      $dLines = @(([string]$res.diff) -replace "`r", '' -split "`n")
      $delShown = 0; $delMore = 0; $addShown = 0; $addMore = 0
      foreach ($ln in $dLines) {
        if ($ln.StartsWith('@@')) {
          Write-Both ("    $ln") 'DarkGray'
        } elseif ($ln.StartsWith('-') -and -not $ln.StartsWith('---')) {
          if ($delShown -lt 10) {
            $s = if ($ln.Length -gt 110) { $ln.Substring(0, 107) + '...' } else { $ln }
            Write-Both ("    $s") 'Red'
            $delShown++
          } else { $delMore++ }
        } elseif ($ln.StartsWith('+') -and -not $ln.StartsWith('+++')) {
          if ($addShown -lt 6) {
            $s = if ($ln.Length -gt 110) { $ln.Substring(0, 107) + '...' } else { $ln }
            Write-Both ("    $s") 'DarkGreen'
            $addShown++
          } else { $addMore++ }
        }
      }
      if ($delMore -gt 0) { Write-Both ("    - ... (+$delMore weitere entfernte Zeilen)") 'DarkRed' }
      if ($addMore -gt 0) { Write-Both ("    + ... (+$addMore weitere neue Zeilen)") 'DarkGray' }
    }
    'delete_file' {
      Write-Both ("    ! GELOESCHT: $($a.path)") 'Red'
    }
    'move_file' {
      Write-Both ("    ! VERSCHOBEN: $($a.path) -> $($a.destination)") 'DarkYellow'
    }
  }
}

function Handle([string]$raw) {
  if (-not $raw.Trim()) { return }
  $e = $raw | ConvertFrom-Json
  $id = $e.call_id ?? $e.id ?? $e.request_id
  $key = if ($id) { [string]$id } else { '' }

  if ($e.event -eq 'started') {
    if ($key) {
      $byId[$key] = @{
        Arg  = Get-ArgSummary $e.tool $e.arguments
        Path = if ($e.arguments -and $e.arguments.PSObject.Properties['path']) { [string]$e.arguments.path } else { '' }
        Args = $e.arguments
      }
    }
    return
  }

  if ($e.event -eq 'delivered') {
    $ch = if ($e.PSObject.Properties['chars']) { [int]$e.chars } else { 0 }
    if ($ch -gt 0) {
      $script:totalChars += $ch
      $tokEst = [int][Math]::Round($script:totalChars / 4.0)
      if ($ch -ge 4000) {
        Write-Both ("    ! grosser Tool-Output: $(Format-K $ch) chars") 'DarkYellow'
      }
    }
    return
  }

  if ($e.event -ne 'finished') { return }

  $meta = if ($key -and $byId.ContainsKey($key)) { $byId[$key] } else { @{ Arg = ''; Path = ''; Args = $null } }
  $argText = $meta.Arg
  $p = $meta.Path

  $ts = [datetime]$e.timestamp
  if (-not $script:t0) { $script:t0 = $ts }
  $el = $ts - $script:t0
  $elapsed = '{0:00}:{1:00}' -f [int][Math]::Floor($el.TotalMinutes), $el.Seconds

  $gap = if ($script:lastTs) { [int][Math]::Round(($ts - $script:lastTs).TotalSeconds) } else { 0 }
  $script:lastTs = $ts
  if ($gap -ge 10) {
    Write-Both ("         ... LLM-Pause: ${gap}s") 'DarkGray'
  }

  $script:n++
  $st = [string]$e.result.status
  if ($st -eq 'blocked') { $script:blocked++ }

  if ($e.tool -in 'read_file','create_file','edit_file' -and $st -eq 'passed' -and $p) {
    if (-not $files.ContainsKey($e.tool)) { $files[$e.tool] = @{} }
    $files[$e.tool][$p] = 1 + [int]$files[$e.tool][$p]
  }
  if ($e.tool -in 'create_file','edit_file' -and $st -eq 'passed') { $script:edits++ }

  $dur = if ($e.PSObject.Properties['duration_seconds']) { '{0,5:N1}s' -f [double]$e.duration_seconds } else { '     ' }
  $extra = ''
  if ($e.result.PSObject.Properties['unchanged'] -and $e.result.unchanged) {
    $extra = ' [unchanged/guard]'
  } elseif ($e.tool -in 'create_file','edit_file' -and $st -eq 'passed' -and $e.result.PSObject.Properties['diff']) {
    $extra = Get-DiffDelta ([string]$e.result.diff)
  } elseif ($e.tool -eq 'read_file' -and $st -eq 'passed' -and $e.result.PSObject.Properties['total_lines']) {
    $extra = " / $($e.result.total_lines)L"
  } elseif ($e.tool -eq 'session_log' -and $st -eq 'passed' -and $e.result.PSObject.Properties['total_lines']) {
    $extra = " ($($e.result.total_lines)L)"
  } elseif ($e.tool -eq 'search_text' -and $st -eq 'passed' -and $e.result.PSObject.Properties['matches']) {
    $extra = " -> $(@($e.result.matches).Count) Treffer"
  } elseif ($e.tool -eq 'check_workspace_changes' -and $e.result.PSObject.Properties['changes']) {
    $miss = if ($e.result.PSObject.Properties['missing_modules'] -and @($e.result.missing_modules).Count) {
      ", missing=$(@($e.result.missing_modules).Count)"
    } else { '' }
    $extra = " ($(@($e.result.changes).Count) Dateien, scope=$($e.result.scope_passed)$miss)"
  } elseif ($e.tool -eq 'check_python_syntax' -and $e.result.PSObject.Properties['checked_files']) {
    $extra = " ($($e.result.checked_files) Dateien, $(@($e.result.errors).Count) Fehler)"
  } elseif ($e.tool -in 'run_pytest','run_task_acceptance','collect_tests' -and $e.result.PSObject.Properties['test_summary']) {
    $s = $e.result.test_summary
    $extra = " [col=$($s.collected) pass=$($s.passed) fail=$($s.failed_test_bodies) err=$($s.collection_errors + $s.setup_errors)]"
  } elseif ($e.tool -eq 'run_quality_gates' -and $e.result.PSObject.Properties['source_file_count']) {
    $rad = $e.result.results.radon
    $radTxt = if ($rad -and $rad.average_rank) {
      $avg = '{0:N2}' -f [double]$rad.average_complexity
      " radon=$($rad.average_rank)($avg)"
    } else { '' }
    $extra = " [$($e.result.source_file_count) Dateien$radTxt]"
  }

  $r = [string]$e.result.reason
  $reason = if ($r -and $st -ne 'passed') { ' | ' + $r.Substring(0, [Math]::Min(110, $r.Length)) } else { '' }

  $ctxTag = Get-CtxTag $ts
  $line = '{0:HH:mm:ss} +{1} {2} #{3,-3} {4,-22} {5,-7} {6}{7}{8}{9}' -f $ts, $elapsed, $dur, $script:n, $e.tool, $st, $argText, $extra, $ctxTag, $reason
  $color = switch ($st) { 'passed' { 'Green' } 'blocked' { 'Yellow' } default { 'Red' } }
  Write-Both $line $color

  if ($st -eq 'passed') {
    Write-ActionPreview $e.tool $meta.Args $e.result
  }

  if ($e.tool -in $testTools) {
    $k = if ($key) { $key } else { "n$script:n" }
    $runs[$k] = [pscustomobject]@{ Zeit = $ts.ToString('HH:mm:ss'); Tool = $e.tool; Status = $st; Info = $extra.Trim() }
    $info = @(Get-TestInfo ((Get-Strings $e.result) -join "`n"))
    if ($info.Count) {
      foreach ($l in $info) { Write-Both ('    > ' + $l) 'Gray' }
      $runs[$k].Info = $info[0]
      if ($key) { $done[$key] = 1 }
    }
  }

  if ($e.tool -in 'run_task_acceptance','run_quality_gates') {
    $cnt = { param($t) if ($files.ContainsKey($t)) { $files[$t].Count } else { 0 } }
    $tokEst = [int][Math]::Round($script:totalChars / 4.0)
    $ctxSum = if ($script:lastCtx -ge 0 -and $script:lastCtxMax -gt 0) { " | Ctx: $(Format-K $script:lastCtx)/$(Format-K $script:lastCtxMax) ($([int][Math]::Round(100.0 * $script:lastCtx / [double]$script:lastCtxMax))%)" } else { '' }
    Write-Both ("--- Summe: $n Calls, $edits Writes, $blocked blocked | Dateien: read=$(& $cnt 'read_file') create=$(& $cnt 'create_file') edit=$(& $cnt 'edit_file') | Tool-Output: $(Format-K $script:totalChars) ch$ctxSum") 'Cyan'
  }
}

if ($Summary) {
  Get-Content -LiteralPath $src | ForEach-Object { Handle $_ }
  foreach ($t in 'read_file','create_file','edit_file') {
    "`n== $t ($(if ($files.ContainsKey($t)) { $files[$t].Count } else { 0 }) verschiedene Dateien) =="
    if ($files.ContainsKey($t)) { $files[$t].GetEnumerator() | Sort-Object Name | ForEach-Object { '{0,3}x  {1}' -f $_.Value, $_.Name } }
  }
  "`n== Testlaeufe =="
  $runs.Values | Format-Table -AutoSize -Wrap
  $tokEst = [int][Math]::Round($script:totalChars / 4.0)
  "`n== Tool-Output gesamt: $(Format-K $script:totalChars) chars (~$(Format-K $tokEst) Tokens) =="
  return
}

while (-not (Test-Path -LiteralPath $src)) {
  Write-Host "Warte auf $src ..." -ForegroundColor DarkGray
  Start-Sleep -Seconds 2
}

$existing = @(Get-Content -LiteralPath $src).Count
"== Watching $src ($existing Zeilen vorhanden)" | Tee-Object -FilePath $out
Get-Content -LiteralPath $src -Wait | ForEach-Object { Handle $_ }
