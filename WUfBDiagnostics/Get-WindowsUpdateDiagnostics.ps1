# V3
<#
.SYNOPSIS
    Collect bounded, locally readable Windows Update evidence without starting a scan.
.DESCRIPTION
    Run locally, elevated, in Windows PowerShell 5.1 x64 (including ISE).
    Only the report directory and its diagnostic files are written. No cloud API,
    update search, service/task action, policy change, download or reboot is used.
    Reports can contain internal host names, policy IDs and update history. Review
    them before sharing. Missing evidence is never a successful health assessment.
#>
# No public parameters. Output placement is automatic.

function Protect-DiagnosticText {
    param([AllowNull()][object]$Value, [int]$Limit = 1200)
    if ($null -eq $Value) { return $null }
    $text = [string]$Value
    # Strip credentials, URL query/fragment/userinfo, command-style secrets and JWTs.
    $text = [regex]::Replace($text, '(?i)(https?://)[^\s/@]+:[^\s/@]+@', '$1[redacted]@')
    $text = [regex]::Replace($text, '(?i)(https?://[^\s?#]+)[?#][^\s]*', '$1[redacted-query]')
    $text = [regex]::Replace($text, '(?i)(bearer\s+)\S+', '$1[redacted]')
    $text = [regex]::Replace($text, '(?i)((?:password|passwd|secret|token|api[-_]?key|authorization|credential)\s*["'']?\s*[:=]\s*|--?(?:password|secret|token)\s+)(?:"[^"]*"|''[^'']*''|[^\s;,]+)', '$1[redacted]')
    $text = [regex]::Replace($text, '\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b', '[redacted-jwt]')
    $text = [regex]::Replace($text, '(?<![A-Za-z0-9])[A-Za-z0-9+/_=-]{96,}(?![A-Za-z0-9])', '[redacted-opaque]')
    $text = [regex]::Replace($text, '[\x00-\x08\x0B\x0C\x0E-\x1F]', '')
    if ($text.Length -gt $Limit) { return $text.Substring(0,$Limit) + ' [TRUNCATED]' }
    return $text
}

function Get-DiagnosticError {
    param($Record)
    $state = 'Error'
    if ($Record.Exception -is [System.Management.Automation.ItemNotFoundException] -or
        $Record.Exception -is [System.IO.FileNotFoundException] -or
        $Record.FullyQualifiedErrorId -match 'PathNotFound|NoMatchingEventsFound') { $state = 'Missing' }
    if ($Record.Exception -is [System.UnauthorizedAccessException] -or
        $Record.Exception -is [System.Security.SecurityException] -or
        $Record.CategoryInfo.Category -eq 'PermissionDenied') { $state = 'AccessDenied' }
    [pscustomobject]@{
        Status = $state
        ErrorId = Protect-DiagnosticText (($Record.FullyQualifiedErrorId -split ',')[0]) 160
        HResult = ('0x{0:X8}' -f ($Record.Exception.HResult -band 4294967295L))
        ExceptionType = $Record.Exception.GetType().FullName
    }
}

function Read-DiagnosticRegistryNode {
    param([string]$Path)
    $key = $null
    try {
        $key = Get-Item -LiteralPath ("Registry::{0}" -f $Path) -ErrorAction Stop
        $names = @($key.GetValueNames() | Sort-Object)
        $values = @(foreach ($name in @($names | Select-Object -First 150)) {
            $kind = [string]$key.GetValueKind($name)
            $value = $null
            $state = 'Collected'
            if ($kind -in @('Binary','None','Unknown')) {
                $state = 'OmittedBinaryOrProtected'; $value = '[not exported]'
            } elseif ($name -match '(?i)password|secret|token|credential|certificate|privatekey|authorization') {
                $state = 'Redacted'; $value = '[redacted]'
            } elseif ($name -match '^PendingFileRenameOperations') {
                $v = @($key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames))
                $value = [pscustomobject]@{ Entries = $v.Count; Pairs = [math]::Ceiling($v.Count / 2.0) }
                $state = 'CountOnly'
            } else {
                $v = $key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($kind -eq 'MultiString') {
                    $value = @($v | Select-Object -First 20 | ForEach-Object { Protect-DiagnosticText $_ 1024 })
                    if (@($v).Count -gt 20) { $state = 'Truncated' }
                } elseif ($v -is [string]) {
                    $value = Protect-DiagnosticText $v 1024
                    if ($v.Length -gt 1024) { $state = 'Truncated' }
                } else { $value = $v }
            }
            [pscustomobject]@{ Name = Protect-DiagnosticText $name 200; Kind = $kind; Status = $state; Value = $value }
        })
        $children = @($key.GetSubKeyNames() | Sort-Object)
        [pscustomobject]@{
            Path = $Path; Status = 'Collected'; Values = @($values)
            ValueCount = $names.Count; ChildCount = $children.Count
            Children = @($children | Select-Object -First 150)
            Truncated = ($names.Count -gt 150 -or $children.Count -gt 150 -or @($values | Where-Object Status -eq 'Truncated').Count -gt 0)
            Error = $null
        }
    } catch {
        $failure = Get-DiagnosticError $_
        [pscustomobject]@{ Path = $Path; Status = $failure.Status; Values = @(); Children = @()
            ValueCount = $null; ChildCount = $null; Truncated = $false; Error = $failure }
    } finally { if ($null -ne $key) { $key.Close() } }
}

function Read-DiagnosticRegistryTree {
    param([string]$Path, [int]$Depth = 3, [int]$MaxKeys = 120)
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue(@{ Path = $Path; Level = 0 })
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $truncated = $false
    while ($queue.Count -gt 0 -and $rows.Count -lt $MaxKeys) {
        $next = $queue.Dequeue()
        $node = Read-DiagnosticRegistryNode $next.Path
        $rows.Add($node)
        if ($node.Truncated) { $truncated = $true }
        if ($next.Level -lt $Depth) {
            foreach ($child in $node.Children) { $queue.Enqueue(@{Path = "$($next.Path)\$child"; Level = $next.Level + 1}) }
        } elseif ($node.ChildCount -gt 0) { $truncated = $true }
    }
    if ($queue.Count -gt 0) { $truncated = $true }
    $bad = @($rows | Where-Object { $_.Status -notin @('Collected','Missing') })
    $status = 'Collected'
    if ($rows[0].Status -eq 'Missing') { $status = 'Missing' }
    if ($bad.Count -gt 0) { $status = 'Partial' }
    if ($truncated) { $status = 'Truncated' }
    [pscustomobject]@{ Source = $Path; Status = $status; KeyCap = $MaxKeys; DepthCap = $Depth
        Truncated = $truncated; Nodes = @($rows.ToArray()) }
}

function Get-DiagnosticRegistryEvidence {
    $roots = @(
        'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate',
        'HKEY_CURRENT_USER\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate',
        'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization',
        'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy',
        'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\WindowsUpdate\Orchestrator',
        'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\UX\Settings',
        'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update',
        'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress'
    )
    foreach ($root in $roots) { Read-DiagnosticRegistryTree $root 3 100 }
    # Only update-related areas; never enumerate enrollment/account/certificate stores.
    $pm = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\PolicyManager'
    $areas = @('Update','ADMX_WindowsUpdate','ControlPolicyConflict','DeliveryOptimization')
    foreach ($area in $areas) { Read-DiagnosticRegistryTree "$pm\current\device\$area" 2 50 }
    $current = Read-DiagnosticRegistryNode "$pm\current"
    [pscustomobject]@{Source="$pm\current (container metadata only)";Status=$current.Status
        Truncated=($current.Truncated -or @($current.Children | Where-Object {$_ -match '^S-1-'}).Count -gt 16)
        Nodes=@([pscustomobject]@{Path=$current.Path;Status=$current.Status;Values=@();Error=$current.Error})}
    # User policy areas can be under SID containers. Device and default user are handled separately.
    $containers = @('user') + @($current.Children | Where-Object { $_ -match '^S-1-' } | Select-Object -First 16)
    foreach ($container in $containers) {
        foreach ($area in $areas) { Read-DiagnosticRegistryTree "$pm\current\$container\$area" 1 20 }
    }
    $providers = Read-DiagnosticRegistryNode "$pm\providers"
    [pscustomobject]@{ Source = "$pm\providers (container metadata only)"; Status = $providers.Status
        Truncated = ($providers.Truncated -or $providers.ChildCount -gt 24); Nodes = @(
            [pscustomobject]@{Path=$providers.Path;Status=$providers.Status;Values=@();Error=$providers.Error}
        ) }
    foreach ($provider in @($providers.Children | Select-Object -First 24)) {
        foreach ($area in $areas) {
            Read-DiagnosticRegistryTree "$pm\providers\$provider\default\Device\$area" 1 20
            Read-DiagnosticRegistryTree "$pm\providers\$provider\default\User\$area" 1 20
        }
    }
    # Session Manager is NOT recursively exported; report rename existence/count only.
    $key = $null
    try {
        $path = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager'
        $key = Get-Item -LiteralPath "Registry::$path" -ErrorAction Stop
        $names = @($key.GetValueNames())
        $values = @(foreach ($name in @('PendingFileRenameOperations','PendingFileRenameOperations2')) {
            $present = $name -in $names
            $count = $null
            if ($present) { $count = @($key.GetValue($name)).Count }
            [pscustomobject]@{ Name=$name;Kind='CountOnly';Status=$(if($present){'CountOnly'}else{'Missing'});Value=$count }
        })
        [pscustomobject]@{Source=$path;Status='Collected';Truncated=$false;Nodes=@(
            [pscustomobject]@{Path=$path;Status='Collected';Values=@($values);Error=$null}
        )}
    } catch {
        $e = Get-DiagnosticError $_
        [pscustomobject]@{Source=$path;Status=$e.Status;Truncated=$false;Nodes=@(
            [pscustomobject]@{Path=$path;Status=$e.Status;Values=@();Error=$e}
        )}
    } finally { if($null -ne $key){$key.Close()} }
}

function Get-DiagnosticUsoDecisionSpans {
    param([AllowNull()][object]$Payload)
    $candidates=New-Object 'System.Collections.Generic.List[string]'
    $status='Decoded';$truncated=$false
    if($null -eq $Payload){$status='Empty'}
    elseif($Payload -is [byte[]]){
        if($Payload.Length -gt 8192){$status='SkippedOversize';$truncated=$true}
        else {
            $candidates.Add([Text.Encoding]::Unicode.GetString($Payload))
            $candidates.Add([Text.Encoding]::UTF8.GetString($Payload))
        }
    } elseif($Payload -is [string] -and [string]::IsNullOrWhiteSpace($Payload)){$status='Empty'}
    elseif($Payload -is [string]){
        if($Payload.Length -gt 16384){$status='SkippedOversize';$truncated=$true}
        else {
            $hex=($Payload.Trim() -replace '^0x','') -replace '[\s-]',''
            if($hex.Length -gt 0 -and $hex.Length % 2 -eq 0 -and $hex -match '^[0-9a-fA-F]+$'){
                # Convert.FromHexString is not available in Windows PowerShell 5.1.
                $bytes=New-Object byte[] ($hex.Length/2)
                for($i=0;$i -lt $bytes.Length;$i++){
                    $bytes[$i]=[byte]::Parse($hex.Substring($i*2,2),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture)
                }
                $candidates.Add([Text.Encoding]::Unicode.GetString($bytes))
                $candidates.Add([Text.Encoding]::UTF8.GetString($bytes))
            } elseif($Payload.Length -gt 8192){$status='SkippedOversize';$truncated=$true}
            else {$candidates.Add($Payload)}
        }
    } else {$status='UnsupportedType'}
    $spans=New-Object 'System.Collections.Generic.List[string]'
    $seen=New-Object 'System.Collections.Generic.HashSet[string]'
    # Export ONLY these allowlisted decision tokens, never adjacent payload text.
    $pattern='(?i)\bPolicy\s+AutoUpdate\s+Disabled(?:\([A-Za-z0-9_-]{1,24}\))?\s*=\s*(?:true|false|0|1)(?:\s*->\s*(?:true|false|0|1))?|\bStart\s+(?:scan|action)\b(?:\s*[:=]\s*[A-Za-z0-9_.-]{1,60})?'
    foreach($text in $candidates){
        foreach($match in [regex]::Matches($text,$pattern)){
            $span=($match.Value -replace '\s+',' ').Trim()
            if($seen.Add($span)){
                if($spans.Count -ge 6){$truncated=$true;break}
                $spans.Add($span)
            }
        }
    }
    [pscustomobject]@{Status=$status;Truncated=$truncated;Spans=@($spans.ToArray())}
}

function Select-DiagnosticUsoFiles {
    param([string]$Path, $Clock, $Enumerator, [int]$CandidateCap=256,
        [scriptblock]$Metadata={param($p) [IO.FileInfo]::new($p)})
    if($null -eq $Clock){$Clock=[Diagnostics.Stopwatch]::StartNew()}
    $top=New-Object 'System.Collections.Generic.List[object]'
    $count=0;$state='Complete';$errorInfo=$null
    try {
        if($null -eq $Enumerator){$Enumerator=[IO.Directory]::EnumerateFiles($Path,'UpdateSessionOrchestration*.etl').GetEnumerator()}
        while($true){
            if($Clock.Elapsed.TotalSeconds -ge 5){$state='DiscoveryTimeout';break}
            if($count -ge $CandidateCap){$state='CandidateLimit';break}
            if(-not $Enumerator.MoveNext()){break}
            $count++
            $item=& $Metadata $Enumerator.Current
            if(-not $item.Exists){throw 'ETL candidate disappeared or is inaccessible.'}
            if($top.Count -lt 3){$top.Add($item)}
            else {
                $oldest=0
                for($i=1;$i -lt 3;$i++){if($top[$i].LastWriteTimeUtc -lt $top[$oldest].LastWriteTimeUtc){$oldest=$i}}
                if($item.LastWriteTimeUtc -gt $top[$oldest].LastWriteTimeUtc){$top[$oldest]=$item}
            }
        }
    } catch {$state='DiscoveryError';$errorInfo=Get-DiagnosticError $_}
    finally {if($Enumerator -is [IDisposable]){$Enumerator.Dispose()}}
    [pscustomobject]@{Status=$state;Examined=$count;CandidateCap=$CandidateCap;DiscoverySeconds=5;Error=$errorInfo
        NewestGlobalKnown=($state -eq 'Complete');Truncated=($state -ne 'Complete' -or $count -gt 3)
        Files=@($top.ToArray() | Sort-Object LastWriteTimeUtc -Descending)}
}

function Get-DiagnosticResetMarker {
    param([string]$Line, [int]$Ordinal)
    $marker=[regex]::Match($Line,'(?i)RESET WUfB\|[A-Za-z0-9_.-]{1,64}\|V\d+|RESULTAT\s*:\s*branche Windows Update et sous-cles supprimees\.|MDM\s*:\s*AllowAutoUpdate=\d+,\s*Quality deadline=\d+\.?')
    if(-not $marker.Success){return}
    $time=[regex]::Match($Line,'(?i)\btime="([0-9:.+-]{1,40})"')
    $date=[regex]::Match($Line,'(?i)\bdate="([0-9/-]{1,24})"')
    [pscustomobject]@{Marker=$marker.Value;TailLineOrdinal=$Ordinal;DateOriginal=$date.Groups[1].Value
        TimeOriginal=$time.Groups[1].Value;TimestampInterpretation='Raw CMTrace date/time text; not normalized or assumed to identify a reset transaction.'}
}

function Invoke-DiagnosticWorker {
    param([string]$Name, [scriptblock]$Body, [int]$TimeoutSeconds = 35)
    # A separate, specifically owned native process bounds COM/CIM/event/task reads.
    # No -ExecutionPolicy override, script file, remote session or external helper.
    $helper = "function Protect-DiagnosticText {${function:Protect-DiagnosticText}}`n" +
              "function Get-DiagnosticError {${function:Get-DiagnosticError}}`n"
    if($Name -eq 'USOPolicyDecisions'){
        $helper+="function Get-DiagnosticUsoDecisionSpans {${function:Get-DiagnosticUsoDecisionSpans}}`n"
        $helper+="function Select-DiagnosticUsoFiles {${function:Select-DiagnosticUsoFiles}}`n"
    }
    if($Name -eq 'ResetMarkers'){
        $helper+="function Get-DiagnosticResetMarker {${function:Get-DiagnosticResetMarker}}`n"
    }
    $command = $helper + @"
`$ErrorActionPreference='Stop'
`$ProgressPreference='SilentlyContinue'
try {
    `$data = @(& {
$($Body.ToString())
    })
    [pscustomobject]@{Status='Collected';Data=@(`$data);Error=`$null} | ConvertTo-Json -Depth 16 -Compress
} catch {
    [pscustomobject]@{Status='Error';Data=@();Error=(Get-DiagnosticError `$_)} | ConvertTo-Json -Depth 6 -Compress
    exit 1
}
"@
    $p = New-Object System.Diagnostics.Process
    $started = $false
    $code = $null
    try {
        $p.StartInfo.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $p.StartInfo.Arguments = '-NoLogo -NoProfile -NonInteractive -EncodedCommand ' +
            [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $p.StartInfo.UseShellExecute = $false
        $p.StartInfo.CreateNoWindow = $true
        $p.StartInfo.RedirectStandardOutput = $true
        $p.StartInfo.RedirectStandardError = $true
        if (-not $p.Start()) { throw 'Worker failed to start.' }
        $started = $true
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $stderr = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
            # Kill only this process, never by process name. Worker launches no descendants.
            $p.Kill()
            [void]$p.WaitForExit(5000)
            return [pscustomobject]@{Name=$Name;Status='Timeout';Data=@();Error='Worker timeout';ExitCode=$null;TimeoutSeconds=$TimeoutSeconds}
        }
        $code = $p.ExitCode
        $out = $stdout.GetAwaiter().GetResult()
        $err = $stderr.GetAwaiter().GetResult()
        if ($out.Length -gt 8MB) { throw 'Worker output exceeded 8 MiB limit.' }
        $result = $out | ConvertFrom-Json -ErrorAction Stop
        if ($code -ne 0 -or $err.Length -gt 0 -or $result.Status -ne 'Collected') {
            return [pscustomobject]@{Name=$Name;Status='Error';Data=@($result.Data);Error=$result.Error
                ExitCode=$code;StderrPresent=($err.Length -gt 0);TimeoutSeconds=$TimeoutSeconds}
        }
        [pscustomobject]@{Name=$Name;Status='Collected';Data=@($result.Data);Error=$null;ExitCode=$code;TimeoutSeconds=$TimeoutSeconds}
    } catch {
        $failure=Get-DiagnosticError $_
        $cleanup='NotNeeded'
        if ($started -and -not $p.HasExited) {
            try { $p.Kill(); $cleanup=if($p.WaitForExit(5000)){'StoppedOwnedProcess'}else{'OwnedProcessExitUnconfirmed'} }
            catch { $cleanup='OwnedProcessCleanupFailed: '+(Get-DiagnosticError $_).HResult }
        }
        [pscustomobject]@{Name=$Name;Status='Error';Data=@();Error=$failure;Cleanup=$cleanup;ExitCode=$code;TimeoutSeconds=$TimeoutSeconds}
    } finally { $p.Dispose() }
}

function Get-DiagnosticWorkerDefinitions {
    [ordered]@{
        Platform = {
            $os = Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 12
            $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
            [pscustomobject]@{Source='Win32_OperatingSystem/CurrentVersion';Status='Collected';Edition=$cv.EditionID
                Caption=$os.Caption;Build=$os.BuildNumber;UBR=$cv.UBR;DisplayVersion=$cv.DisplayVersion
                Version=$os.Version;LastBoot=$os.LastBootUpTime.ToString('o')
                UptimeHours=[math]::Round(((Get-Date)-$os.LastBootUpTime).TotalHours,2)}
        }
        CPU = {
            Get-CimInstance Win32_Processor -OperationTimeoutSec 12 | Select-Object -First 8 |
                ForEach-Object { [pscustomobject]@{Source='Win32_Processor';Status='Collected';Name=$_.Name;Architecture=$_.Architecture;Cores=$_.NumberOfCores} }
        }
        InstalledKB = {
            $all=@(Get-CimInstance Win32_QuickFixEngineering -OperationTimeoutSec 15)
            [pscustomobject]@{Status='Collected';Source='Win32_QuickFixEngineering';Total=$all.Count;Cap=300;Truncated=($all.Count -gt 300)
                Note='Installed hotfix inventory is incomplete by design of QFE; not all update types appear. No claim these are the latest available.'
                Items=@($all | Sort-Object InstalledOn -Descending | Select-Object -First 300 | ForEach-Object {
                    [pscustomobject]@{HotFixID=$_.HotFixID;Description=Protect-DiagnosticText $_.Description;InstalledOn=[string]$_.InstalledOn}
                })}
        }
        TPM = {
            Get-CimInstance -Namespace root\cimv2\Security\MicrosoftTpm -ClassName Win32_Tpm -OperationTimeoutSec 12 |
                Select-Object -First 1 | ForEach-Object {
                    [pscustomobject]@{Status='Collected';Source='Win32_Tpm';SpecVersion=$_.SpecVersion
                        Enabled=$_.IsEnabled_InitialValue;Activated=$_.IsActivated_InitialValue;Owned=$_.IsOwned_InitialValue}
                }
        }
        SecureBoot = {
            [pscustomobject]@{Source='Confirm-SecureBootUEFI';Status='Collected';Enabled=(Confirm-SecureBootUEFI -ErrorAction Stop)}
        }
        Services = {
            $all=@(Get-CimInstance Win32_Service -Filter "Name='wuauserv' OR Name='BITS' OR Name='UsoSvc' OR Name='WaaSMedicSvc' OR Name='DoSvc' OR Name='IntuneManagementExtension' OR Name='CcmExec' OR Name LIKE '%Ninja%'" -OperationTimeoutSec 15)
            $all | Select-Object -First 40 | ForEach-Object {
                    # Do not export PathName, command lines or service-account credentials.
                    [pscustomobject]@{Name=Protect-DiagnosticText $_.Name;DisplayName=Protect-DiagnosticText $_.DisplayName
                        State=$_.State;StartMode=$_.StartMode;ProcessId=$_.ProcessId;Source='Win32_Service'}
                }
            [pscustomobject]@{Source='Win32_Service coverage';Status='Collected';Truncated=($all.Count -gt 40)
                MissingServiceNames=@(@('wuauserv','BITS','UsoSvc','WaaSMedicSvc','DoSvc','IntuneManagementExtension','CcmExec') | Where-Object {$_ -notin @($all.Name)})
                NinjaPresence=(@($all | Where-Object Name -match 'Ninja').Count -gt 0)
                Note='Stopped is not necessarily disabled. Optional products may legitimately be absent.'}
        }
        Tasks = {
            $all = @(Get-ScheduledTask -ErrorAction Stop | Where-Object {
                $_.TaskPath -match '\\Microsoft\\Windows\\(WindowsUpdate|UpdateOrchestrator|WaaSMedic|InstallService|DeliveryOptimization)\\' -or
                $_.TaskName -match '(?i)Ninja|Windows.?Update|WUfB'
            })
            $rows = @(foreach ($task in @($all | Select-Object -First 160)) {
                $actions = @(foreach ($action in $task.Actions) {
                    $sha = [Security.Cryptography.SHA256]::Create()
                    try { $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$action.Arguments))).Replace('-','') }
                    finally { $sha.Dispose() }
                    $leaf = [IO.Path]::GetFileName([string]$action.Execute)
                    $category = 'OtherOrCOM'
                    if ($leaf -match '^(?i:usoclient|musnotification|sihclient|wuauclt|powershell|pwsh|cmd|cscript|wscript)(\.exe)?$') { $category = $leaf.ToLowerInvariant() }
                    [pscustomobject]@{CommandClassification=$category;ArgumentsSHA256=$hash;ArgumentsExported=$false}
                })
                $last = $null; $next = $null; $result = $null; $infoError = $null
                try { $info = $task | Get-ScheduledTaskInfo -ErrorAction Stop
                    $last=$info.LastRunTime.ToString('o');$next=$info.NextRunTime.ToString('o');$result=$info.LastTaskResult
                } catch { $infoError=Get-DiagnosticError $_ }
                [pscustomobject]@{TaskPath=Protect-DiagnosticText $task.TaskPath;TaskName=Protect-DiagnosticText $task.TaskName
                    State=[string]$task.State;LastRun=$last;NextRun=$next;LastResult=$result;InfoError=$infoError;Actions=@($actions)}
            })
            [pscustomobject]@{Status='Collected';Source='ScheduledTasks metadata';Total=$all.Count;Cap=160;Truncated=($all.Count -gt 160);Items=@($rows)}
        }
        MdmBridge = {
            $ns = 'root\cimv2\mdm\dmmap'
            $classes = @(Get-CimClass -Namespace $ns -ClassName 'MDM_Policy_*Update*' -OperationTimeoutSec 12 |
                Where-Object { $_.CimClassName -match '^MDM_Policy_(Config|Result)\d*_(Update|ADMX_WindowsUpdate)\d*$' })
            [pscustomobject]@{Status='Collected';Source=$ns;TotalClasses=$classes.Count;Cap=16;Truncated=($classes.Count -gt 16)
                Visibility='Local execution identity only. Some device classes require SYSTEM; empty admin results do not prove no MDM policy.'}
            foreach ($class in @($classes | Select-Object -First 16)) {
                try {
                    $instances = @(Get-CimInstance -Namespace $ns -ClassName $class.CimClassName -OperationTimeoutSec 10)
                    $items = @(foreach ($instance in @($instances | Select-Object -First 8)) {
                        $properties = @(foreach ($property in @($instance.CimInstanceProperties | Select-Object -First 180)) {
                            if ($property.Value -is [string] -or $property.Value -is [ValueType]) {
                                $value = Protect-DiagnosticText $property.Value 1024
                                if ($property.Name -match '(?i)token|secret|password|credential') { $value='[redacted]' }
                                [pscustomobject]@{Name=$property.Name;Value=$value}
                            }
                        })
                        [pscustomobject]@{Properties=@($properties);PropertyCap=180;Truncated=($instance.CimInstanceProperties.Count -gt 180)}
                    })
                    [pscustomobject]@{Source=$class.CimClassName;Status='Collected';InstanceCount=$instances.Count;Truncated=($instances.Count -gt 8);Items=@($items)}
                } catch { [pscustomobject]@{Source=$class.CimClassName;Status='Error';Error=(Get-DiagnosticError $_)} }
            }
        }
        RSoP = {
            $ns='root\rsop\computer'
            $settings = @(Get-CimInstance -Namespace $ns -ClassName RSOP_RegistryPolicySetting -Filter "keyName LIKE '%WindowsUpdate%'" -OperationTimeoutSec 15)
            $relevant = @($settings | Where-Object { $_.keyName -match '(?i)(^|\\)Software\\Policies\\Microsoft\\Windows\\WindowsUpdate(\\|$)' })
            $ids = @($relevant | Select-Object -ExpandProperty GPOID -Unique)
            $gpos = @()
            if ($ids.Count -gt 0) {
                $gpos = @(Get-CimInstance -Namespace $ns -ClassName RSOP_GPO -OperationTimeoutSec 10 |
                    Where-Object { $_.id -in $ids } | Select-Object -First 40 | ForEach-Object {
                        [pscustomobject]@{Id=$_.id;Name=Protect-DiagnosticText $_.name;GuidName=$_.guidName
                            FileSystemPath=Protect-DiagnosticText $_.fileSystemPath;Enabled=$_.enabled}
                    })
            }
            [pscustomobject]@{Status='Collected';Source=$ns;Total=$relevant.Count;Cap=200;Truncated=($relevant.Count -gt 200);GPOs=@($gpos)
                Settings=@($relevant | Select-Object -First 200 | ForEach-Object {
                    [pscustomobject]@{KeyName=$_.keyName;ValueName=$_.valueName;ValueType=$_.valueType
                        Value='[RSoP raw value omitted; compare materialized registry]';GPOID=$_.GPOID;Precedence=$_.precedence}
                })}
        }
        WuaHistory = {
            $session=New-Object -ComObject Microsoft.Update.Session
            $searcher=$session.CreateUpdateSearcher()
            # QueryHistory is a local database read. Search/BeginSearch are NEVER called.
            $total=$searcher.GetTotalHistoryCount()
            $cap=[math]::Min(1000,$total)
            $rows=@()
            $cutoff=[datetime]::UtcNow.AddDays(-30)
            if($cap -gt 0) {
                $rows=@($searcher.QueryHistory(0,$cap) | Where-Object { $_.Date -ge $cutoff } | ForEach-Object {
                    $title=Protect-DiagnosticText $_.Title
                    $kind='Other'
                    if($title -match '(?i)Defender|Security Intelligence|intelligence de s.curit.'){ $kind='Defender' }
                    elseif($title -match '(?i)\.NET'){ $kind='.NET' }
                    elseif($title -match '(?i)driver|pilote|firmware'){ $kind='Driver' }
                    elseif($title -match '(?i)feature update|mise . jour de fonctionnalit|Windows 11.*2\dH[12]' -and $title -notmatch '(?i)KB\d+|cumulativ'){ $kind='Feature' }
                    elseif($title -match '(?i)cumulativ|security update|s.curit.|hotpatch|monthly rollup'){ $kind='Quality' }
                    [pscustomobject]@{Title=$title;Classification=$kind;ClassificationBasis='Title heuristic; not cloud deployment identity'
                        DateOriginal=$_.Date.ToString('o');DateKind=[string]$_.Date.Kind
                        Operation=[int]$_.Operation;ResultCode=[int]$_.ResultCode
                        HResult=('0x{0:X8}' -f ($_.HResult -band 4294967295L))
                        UpdateId=$_.UpdateIdentity.UpdateID;Revision=$_.UpdateIdentity.RevisionNumber
                        ClientApplicationID=Protect-DiagnosticText $_.ClientApplicationID;ServerSelection=[int]$_.ServerSelection;ServiceID=$_.ServiceID}
                })
            }
            [pscustomobject]@{Status='Collected';Source='WUA QueryHistory (no search)';TotalHistory=$total;ReadCount=$cap;Cap=1000
                WindowDays=30;CutoffUtc=$cutoff.ToString('o');Truncated=($total -gt $cap)
                RetentionNote='Local retention and 1000-entry cap may cover less than 30 days. Earliest record is NOT first discovery.'
                Items=@($rows)}
        }
        WuaReboot = {
            $info=New-Object -ComObject Microsoft.Update.SystemInfo
            [pscustomobject]@{Status='Collected';Source='Microsoft.Update.SystemInfo';RebootRequired=[bool]$info.RebootRequired}
        }
        WuaServices = {
            $manager=New-Object -ComObject Microsoft.Update.ServiceManager
            $items=@($manager.Services | Select-Object -First 32 | ForEach-Object {
                [pscustomobject]@{Name=Protect-DiagnosticText $_.Name;ServiceID=$_.ServiceID;IsManaged=$_.IsManaged
                    IsDefaultAUService=$_.IsDefaultAUService;IsRegisteredWithAU=$_.IsRegisteredWithAU;OffersWindowsUpdates=$_.OffersWindowsUpdates}
            })
            [pscustomobject]@{Status='Collected';Source='WUA ServiceManager';Cap=32;Truncated=($manager.Services.Count -gt 32);Items=@($items)}
        }
        Events = {
            $channels=@('Microsoft-Windows-WindowsUpdateClient/Operational','Microsoft-Windows-UpdateOrchestrator/Operational',
                'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin',
                'Microsoft-Windows-GroupPolicy/Operational','Setup')
            foreach($channel in $channels) {
                try {
                    $events=@(Get-WinEvent -FilterHashtable @{LogName=$channel;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 151 -ErrorAction Stop)
                    $items=@(foreach($event in @($events | Select-Object -First 150)) {
                        $message=$null; $formatError=$null
                        try { $message=$event.Message } catch { $formatError=Get-DiagnosticError $_ }
                        $errorCodes=@([regex]::Matches([string]$message,'(?i)\b0x[0-9a-f]{8}\b') |
                            ForEach-Object {$_.Value.ToUpperInvariant()} | Select-Object -Unique)
                        if($channel -match 'DeviceManagement') {
                            # Do not export raw MDM messages/XML: unrelated CSP payloads can contain secrets.
                            $uris=@([regex]::Matches([string]$message,'(?i)(?:\./)?(?:Device|User)/Vendor/MSFT/Policy/(?:Config|Result)/(?:Update|ADMX_WindowsUpdate)/[A-Za-z0-9_]+') |
                                ForEach-Object {$_.Value} | Select-Object -Unique)
                            if($uris.Count -eq 0){continue}
                            $message='Update URI references only: '+($uris -join '; ')
                        } else { $message=Protect-DiagnosticText $message 1200 }
                        [pscustomobject]@{TimeCreated=$event.TimeCreated.ToString('o');RecordId=$event.RecordId;Id=$event.Id
                            Level=$event.Level;Provider=$event.ProviderName;Message=$message;ErrorCodes=@($errorCodes);MessageError=$formatError}
                    })
                    [pscustomobject]@{Source=$channel;Status='Collected';WindowDays=30;Cap=150;Examined=$events.Count
                        Truncated=($events.Count -gt 150);Total=$null;Items=@($items)
                        FilterNote='Newest 150 events examined per channel; MDM retains only Update/ADMX_WindowsUpdate URI references, not payloads.'}
                } catch {
                    $e=Get-DiagnosticError $_
                    $status=$e.Status
                    if($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound'){$status='NoEvents'}
                    [pscustomobject]@{Source=$channel;Status=$status;Error=$e;Items=@()}
                }
            }
        }
        USOPolicyDecisions = {
            $clock=[Diagnostics.Stopwatch]::StartNew()
            $path=Join-Path $env:ProgramData 'USOShared\Logs\System'
            $discovery=Select-DiagnosticUsoFiles -Path $path -Clock $clock
            $files=@($discovery.Files)
            $rows=New-Object 'System.Collections.Generic.List[object]'
            $seen=New-Object 'System.Collections.Generic.Dictionary[string,object]'
            $duplicates=0;$globalTruncated=$discovery.Truncated
            foreach($file in $files){
                if($clock.Elapsed.TotalSeconds -ge 25 -or $rows.Count -ge 60){$globalTruncated=$true;break}
                if($file.Length -gt 33554432){
                    [pscustomobject]@{Source=$file.FullName;Status='SkippedOversize';Length=$file.Length;FileByteCap=33554432;Truncated=$true}
                    continue
                }
                try {
                    $events=@(Get-WinEvent -Path $file.FullName -Oldest -MaxEvents 301 -ErrorAction Stop)
                    $truncated=($events.Count -gt 300);$examined=0;$formatFailures=0;$payloadSkips=0;$decodedPayloads=0
                    foreach($event in @($events | Select-Object -First 300)){
                        if($clock.Elapsed.TotalSeconds -ge 25 -or $rows.Count -ge 60){$truncated=$true;break}
                        $examined++;$payloads=New-Object 'System.Collections.Generic.List[object]'
                        try {
                            $message=[string]$event.Message
                            if(-not [string]::IsNullOrWhiteSpace($message)){$payloads.Add($message)}
                        }catch{$formatFailures++}
                        try {
                            $properties=@($event.Properties)
                            if($properties.Count -gt 8){$truncated=$true}
                            foreach($property in @($properties | Select-Object -First 8)){
                                if($property.Value -is [string] -or $property.Value -is [byte[]]){$payloads.Add($property.Value)}
                            }
                        } catch {$formatFailures++}
                        $eventSpans=New-Object 'System.Collections.Generic.HashSet[string]'
                        foreach($payload in $payloads){
                            $decoded=Get-DiagnosticUsoDecisionSpans $payload
                            if($decoded.Status -eq 'Decoded'){$decodedPayloads++}
                            if($decoded.Truncated){$truncated=$true;$payloadSkips++}
                            foreach($span in $decoded.Spans){[void]$eventSpans.Add($span)}
                        }
                        $time=$null
                        if($null -ne $event.TimeCreated){$time=$event.TimeCreated.ToString('o')}
                        foreach($span in $eventSpans){
                            if($rows.Count -ge 60){$truncated=$true;break}
                            $key='{0}|{1}|{2}|{3}|{4}' -f $time,$event.ProviderName,$event.Id,$event.ActivityId,$span
                            if($null -eq $time){$key=$file.FullName+'|'+$examined+'|'+$key}
                            if($seen.ContainsKey($key)){$seen[$key].DuplicateCount++;$duplicates++;continue}
                            $row=[pscustomobject]@{SourceFile=$file.FullName;RecordId=$event.RecordId;RecordOrdinal=$examined
                                TimeOriginal=$time;Provider=$event.ProviderName;EventId=$event.Id;ActivityId=[string]$event.ActivityId
                                DecisionSpan=$span;DuplicateCount=0
                                Meaning='Historical decision text only; not proof of current policy/writer, recovery or recurrence.'}
                            $seen.Add($key,$row);$rows.Add($row)
                        }
                    }
                    [pscustomobject]@{Source=$file.FullName;Status=$(if($examined -gt 0 -and $decodedPayloads -eq 0){'UnsupportedPayload'}elseif($formatFailures){'Partial'}else{'Collected'})
                        FileLastWriteUtc=$file.LastWriteTimeUtc.ToString('o');FileLength=$file.Length
                        Examined=$examined;RecordCap=300;DecodedPayloads=$decodedPayloads;MessageOrPropertyFailures=$formatFailures;OversizePayloads=$payloadSkips
                        Truncated=$truncated;Note='File time is NOT event freshness; message/UTF16/hex fallback is not full ETL decoding.'}
                } catch {
                    [pscustomobject]@{Source=$file.FullName;Status='UnsupportedOrInaccessible';Error=(Get-DiagnosticError $_);Truncated=$false}
                }
            }
            [pscustomobject]@{Source=$path;Status=$(if($discovery.Status -ne 'Complete'){'Partial'}elseif($files.Count -eq 0){'NoFiles'}else{'Collected'})
                FileCap=3;RecordCapPerFile=300;SignalCap=60;PayloadByteCap=8192;InternalTimeCapSeconds=25
                DiscoveryStatus=$discovery.Status;DiscoveryCandidates=$discovery.Examined;DiscoveryCandidateCap=256;DiscoverySeconds=5
                NewestGlobalKnown=$discovery.NewestGlobalKnown;DiscoveryError=$discovery.Error
                Truncated=$globalTruncated;DuplicatesSkipped=$duplicates;Items=@($rows.ToArray())
                Note='Capped discovery: newest among examined candidates ONLY. Zero signals is not health. Duplicate keys retain first source; untimed records are not cross-file deduplicated. No reset timeline inferred.'}
        }
        ResetMarkers = {
            $path=Join-Path $env:ProgramData 'Microsoft\IntuneManagementExtension\Logs\AgentExecutor.log'
            $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
            try {
                $length=$stream.Length;$offset=[math]::Max(0,$length-131072)
                [void]$stream.Seek($offset,[IO.SeekOrigin]::Begin)
                $buffer=New-Object byte[] ([math]::Min(131072,$length))
                $read=$stream.Read($buffer,0,$buffer.Length)
                $tail=[Text.Encoding]::UTF8.GetString($buffer,0,$read)
            } finally {$stream.Dispose()}
            $lines=@($tail -split '\r?\n')
            if($offset -gt 0){$lines=@($lines | Select-Object -Skip 1)}
            $truncated=($offset -gt 0 -or $lines.Count -gt 1000)
            $items=@();$ordinal=0
            foreach($line in @($lines | Select-Object -Last 1000)){
                $ordinal++
                $marker=Get-DiagnosticResetMarker -Line $line -Ordinal $ordinal
                if($null -eq $marker){continue}
                if($items.Count -ge 30){$truncated=$true;break}
                $items+= $marker
            }
            [pscustomobject]@{Source=$path;Status='Collected';FileLength=$length;TailByteOffset=$offset;ByteCap=131072;BytesRead=$read
                LineCap=1000;MarkerCap=30;Truncated=$truncated;Items=@($items)
                Note='Narrow literal marker matches only; log text may include script text. Not standalone proof of execution/success or orchestration recovery. No full IME output exported; no post-reset recurrence calculation.'}
        }
        FileMetadata = {
            $paths=@(
                (Join-Path $env:ProgramData 'NinjaRMMAgent\logs'),
                (Join-Path $env:ProgramFiles 'NinjaRMMAgent'),
                (Join-Path ${env:ProgramFiles(x86)} 'NinjaRMMAgent'),
                (Join-Path $env:ProgramData 'WUfB-LegacyPolicyReset')
            )
            foreach($path in $paths) {
                try {
                    $root=Get-Item -LiteralPath $path -ErrorAction Stop
                    $files=@(Get-ChildItem -LiteralPath $root.FullName -File -ErrorAction Stop | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 81)
                    [pscustomobject]@{Source=$path;Status='Collected';Cap=80;Truncated=($files.Count -gt 80)
                        Note='Metadata only. Presence/file names are NOT proof of patch ownership or successful reset.'
                        Items=@($files | Select-Object -First 80 | ForEach-Object {
                            $version=$null
                            if($_.Extension -eq '.exe'){$version=$_.VersionInfo.FileVersion}
                            [pscustomobject]@{Name=Protect-DiagnosticText $_.Name;Length=$_.Length;LastWriteUtc=$_.LastWriteTimeUtc.ToString('o');FileVersion=$version}
                        })}
                } catch { [pscustomobject]@{Source=$path;Status=(Get-DiagnosticError $_).Status;Error=(Get-DiagnosticError $_);Items=@()} }
            }
            # Known reset tool path: only backup metadata, never .reg contents.
            $path=Join-Path $env:SystemRoot 'Logs'
            try {
                $dirs=@(Get-ChildItem -LiteralPath $path -Directory -Filter 'WUfB-Reset-*' -ErrorAction Stop |
                    Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 21)
                $items=@(foreach($dir in @($dirs | Select-Object -First 20)){
                    try {
                        $backup=Get-Item -LiteralPath (Join-Path $dir.FullName 'WindowsUpdate-Policies.reg') -ErrorAction Stop
                        [pscustomobject]@{Directory=$dir.Name;BackupName=$backup.Name;Length=$backup.Length
                            LastWriteUtc=$backup.LastWriteTimeUtc.ToString('o');Status='Collected'}
                    } catch { [pscustomobject]@{Directory=$dir.Name;Status=(Get-DiagnosticError $_).Status;Error=(Get-DiagnosticError $_)} }
                })
                [pscustomobject]@{Source='%SystemRoot%\Logs\WUfB-Reset-*';Status='Collected';Cap=20
                    Truncated=($dirs.Count -gt 20);Items=@($items)
                    Note='Backup existence is NOT reset success. This reset version has no durable success marker; its console/IME evidence is outside this metadata read.'}
            } catch { [pscustomobject]@{Source=$path;Status=(Get-DiagnosticError $_).Status;Error=(Get-DiagnosticError $_)} }
            $path=Join-Path $env:SystemRoot 'SoftwareDistribution\ReportingEvents.log'
            try {
                $file=Get-Item -LiteralPath $path -ErrorAction Stop
                # Avoid loading an unbounded line/file. Read at most the last 128 KiB.
                $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
                try {
                    $offset=[math]::Max(0,$stream.Length-131072)
                    [void]$stream.Seek($offset,[IO.SeekOrigin]::Begin)
                    $reader=New-Object IO.StreamReader($stream)
                    try { $tail=$reader.ReadToEnd() } finally { $reader.Dispose() }
                } finally { $stream.Dispose() }
                $lines=@($tail -split '\r?\n')
                if($offset -gt 0){$lines=@($lines | Select-Object -Skip 1)}
                [pscustomobject]@{Source=$path;Status='Collected';Length=$file.Length;ByteCap=131072;LineCap=200
                    Truncated=($offset -gt 0 -or $lines.Count -gt 200)
                    TimestampNote='Original log text; not normalized or proof of first discovery.'
                    Lines=@($lines | Select-Object -Last 200 | ForEach-Object {Protect-DiagnosticText $_ 1200})}
            } catch { [pscustomobject]@{Source=$path;Status=(Get-DiagnosticError $_).Status;Error=(Get-DiagnosticError $_);Lines=@()} }
        }
        NinjaMetadata = {
            foreach($path in @('HKLM:\SOFTWARE\NinjaRMM LLC\NinjaRMMAgent','HKLM:\SOFTWARE\WOW6432Node\NinjaRMM LLC\NinjaRMMAgent')){
                $key=$null
                try {
                    $key=Get-Item -LiteralPath $path -ErrorAction Stop
                    $names=@($key.GetValueNames())
                    $versions=@(foreach($name in @('Version','ProductVersion','DisplayVersion')){
                        if($name -in $names){
                            [pscustomobject]@{Name=$name;Value=Protect-DiagnosticText $key.GetValue($name) 80}
                        }
                    })
                    [pscustomobject]@{Source=$path;Status='Collected';VersionValues=@($versions)
                        Note='Only version allowlist read. Agent configs, credentials and arbitrary subkeys are NOT exported. Presence is not patch ownership.'}
                } catch { [pscustomobject]@{Source=$path;Status=(Get-DiagnosticError $_).Status;Error=(Get-DiagnosticError $_)} }
                finally {if($null -ne $key){$key.Close()}}
            }
            foreach($base in @($env:ProgramFiles,${env:ProgramFiles(x86)}) | Select-Object -Unique){
                try {
                    $dirs=@(Get-ChildItem -LiteralPath $base -Directory -Filter 'NinjaRMMAgent*' -ErrorAction Stop | Select-Object -First 11)
                    $items=@(foreach($dir in @($dirs | Select-Object -First 10)){
                        $files=@(Get-ChildItem -LiteralPath $dir.FullName -File -Filter '*.exe' -ErrorAction Stop | Select-Object -First 11)
                        [pscustomobject]@{Directory=$dir.Name;Truncated=($files.Count -gt 10)
                            Files=@($files | Select-Object -First 10 | ForEach-Object {
                                [pscustomobject]@{Name=$_.Name;Version=$_.VersionInfo.FileVersion;LastWriteUtc=$_.LastWriteTimeUtc.ToString('o')}
                            })}
                    })
                    [pscustomobject]@{Source="$base\NinjaRMMAgent*";Status='Collected';Truncated=($dirs.Count -gt 10);Items=@($items)}
                } catch { [pscustomobject]@{Source='Ninja executable metadata';Status=(Get-DiagnosticError $_).Status;Error=(Get-DiagnosticError $_)} }
            }
        }
    }
}

function Get-DiagnosticInterpretation {
    param([object[]]$Registry, [object[]]$Sections)
    $settings = @(foreach($tree in $Registry){foreach($node in $tree.Nodes){foreach($v in $node.Values){
        [pscustomobject]@{Source=$node.Path;Name=$v.Name;Value=$v.Value;Status=$v.Status}
    }}})
    $findings = New-Object 'System.Collections.Generic.List[object]'
    foreach($s in $settings) {
        $reason=$null; $severity='Information'
        if($s.Name -eq 'NoAutoUpdate' -and "$($s.Value)" -eq '1'){$reason='Legacy automatic update disable is materialized; origin/precedence not proven.';$severity='Warning'}
        elseif($s.Name -in @('WUServer','WUStatusServer','UseWUServer') -and "$($s.Value)" -notin @('','0')){$reason='WSUS-related configuration present; not proof of current scan service.'}
        elseif($s.Name -match '^SetPolicyDrivenUpdateSourceFor'){$reason='Per-class scan-source input. Correlate UseUpdateClassPolicySource and registered WUA source; no routing guarantee.'}
        elseif($s.Name -match 'Pause' -and "$($s.Value)" -notin @('','0')){$reason='Pause-related input present; dates/enable flags must be evaluated together.'}
        if($reason){$findings.Add([pscustomobject]@{Severity=$severity;Evidence=$s;Meaning=$reason})}
    }
    foreach($group in @($settings | Where-Object { $_.Name -notmatch '_WinningProvider|_ProviderSet' } | Group-Object Name)) {
        $distinct=@($group.Group | ForEach-Object { "$($_.Value)" } | Select-Object -Unique)
        if($distinct.Count -gt 1){$findings.Add([pscustomobject]@{Severity='Review';Evidence=@($group.Group)
            Meaning='Different materialized values with the same name across stores; possible overlap, NOT proof of effective conflict. AUOptions and AllowAutoUpdate use different encodings and are never compared.'})}
    }
    foreach($section in @($Sections | Where-Object Name -eq 'Services')) {
        foreach($service in $section.Data) {
            if($service.StartMode -eq 'Disabled'){$findings.Add([pscustomobject]@{Severity='Warning';Evidence=$service;Meaning='Relevant service is disabled. Read-only observation, not an instruction to start/change it.'})}
        }
    }
    # Only known Update CSP setting names become URIs. Other local metadata stays
    # in Registry: do not invent CSP nodes from arbitrary registry value names.
    $cspNames=@(
        'AllowAutoUpdate','AllowMUUpdateService','AllowUpdateService',
        'AllowAutoWindowsUpdateDownloadOverMeteredNetwork','AllowNonMicrosoftSignedUpdate',
        'UpdateServiceUrl','UpdateServiceUrlAlternate','ExcludeWUDriversInQualityUpdate',
        'DeferFeatureUpdatesPeriodInDays','DeferQualityUpdatesPeriodInDays',
        'PauseFeatureUpdates','PauseFeatureUpdatesStartTime','PauseQualityUpdates','PauseQualityUpdatesStartTime',
        'BranchReadinessLevel','ManagePreviewBuilds','ConfigureFeatureUpdateUninstallPeriod',
        'ConfigureDeadlineForFeatureUpdates','ConfigureDeadlineForQualityUpdates',
        'ConfigureDeadlineGracePeriod','ConfigureDeadlineGracePeriodForFeatureUpdates',
        'ConfigureDeadlineNoAutoReboot','ConfigureDeadlineNoAutoRebootForFeatureUpdates','ConfigureDeadlineNoAutoRebootForQualityUpdates',
        'ActiveHoursStart','ActiveHoursEnd','ActiveHoursMaxRange','SetActiveHours',
        'SetDisableUXWUAccess','SetDisablePauseUXAccess','UpdateNotificationLevel','NoUpdateNotificationsDuringActiveHours',
        'SetPolicyDrivenUpdateSourceForFeatureUpdates','SetPolicyDrivenUpdateSourceForQualityUpdates',
        'SetPolicyDrivenUpdateSourceForDriverUpdates','SetPolicyDrivenUpdateSourceForOtherUpdates',
        'TargetReleaseVersion','ProductVersion','DisableWUfBSafeguards',
        'DetectionFrequency','ScheduledInstallDay','ScheduledInstallTime',
        'AutoRestartDeadlinePeriodInDays','AutoRestartNotificationSchedule','AutoRestartRequiredNotificationDismissal','RequireUpdateApproval'
    )
    $mappings=@(foreach($s in $settings | Where-Object { $_.Source -match '\\PolicyManager\\current\\.*\\Update$' -and $_.Name -in $cspNames }) {
        $scope='Device';if($s.Source -notmatch '\\current\\device\\'){$scope='User'}
        $winner=@($settings | Where-Object { $_.Source -eq $s.Source -and $_.Name -eq ($s.Name+'_WinningProvider') } | ForEach-Object {$_.Value})
        [pscustomobject]@{DerivedOMAURI="./$scope/Vendor/MSFT/Policy/Config/Update/$($s.Name)"
            Value=$s.Value;Source=$s.Source;WinningProviders=@($winner)
            Meaning='Derived known-name mapping from local Update area; not proof of original Custom profile, cloud name/assignment or applicability on this OS.'}
    })
    $deadlineInputs=@($settings | Where-Object {$_.Name -match '(?i)deadline|grace|reboot|restart|deferr|discovery|install.*time|pause'})
    [pscustomobject]@{
        Findings=@($findings.ToArray());DerivedUpdateCSPMappings=@($mappings)
        Deadlines=[pscustomobject]@{
            CalculatedDeadline=$null;CalculationStatus='Unknown'
            Reason='No authoritative paired per-update first-discovery and restart-required timestamps established. Retained history is not first discovery. No deadline is invented.'
            FeatureInputs=@($deadlineInputs | Where-Object {$_.Name -match '(?i)Feature'})
            QualityInputs=@($deadlineInputs | Where-Object {$_.Name -match '(?i)Quality'})
            SharedOrUnclassifiedInputs=@($deadlineInputs | Where-Object {$_.Name -notmatch '(?i)Feature|Quality'})
            FormulaReference='For Windows 11 22H2+ with applicable policies: later of initial client scan discovery + class deadline, and restart-required + class grace. Older versions differ.'
            Interpretation='Deferral/availability, install deadline and restart grace are distinct. Required/ImmediateStart is availability, not immediate forced restart. Restart pending is not deferred download.'
        }
    }
}

function Get-DiagnosticContext {
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=New-Object Security.Principal.WindowsPrincipal($identity)
    [pscustomobject]@{ComputerName=$env:COMPUTERNAME;Identity=$identity.Name;SID=$identity.User.Value
        IsAdministrator=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        IsSystem=($identity.User.Value -eq 'S-1-5-18');PSVersion=$PSVersionTable.PSVersion.ToString()
        PSEdition=$PSVersionTable.PSEdition;Is64BitProcess=[Environment]::Is64BitProcess
        LocalTime=(Get-Date).ToString('o');UtcTime=[datetime]::UtcNow.ToString('o')
        HKCUContext='HKCU is the actual execution identity, NOT necessarily the signed-in user. SYSTEM HKCU is SYSTEM.'}
}

function New-DiagnosticOutputAcl {
    # Callers are already required to be elevated Administrators or SYSTEM.
    # No per-user ACE is needed; these two principals also allow later collection
    # under a different administrator without exposing reports to ordinary users.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach($sid in @('S-1-5-18','S-1-5-32-544')){
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),
            [Security.AccessControl.FileSystemRights]::FullControl,
            ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
        [void]$acl.AddAccessRule($rule)
    }
    return $acl
}

function Assert-DiagnosticOutputAcl {
    param([Security.AccessControl.DirectorySecurity]$Acl, [switch]$Private)
    $administrators='S-1-5-32-544'; $system='S-1-5-18'
    $trustedInstaller='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $trusted=@($system,$administrators)
    if(-not $Private){$trusted+= $trustedInstaller}
    $owner=$Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if($owner -notin $trusted){throw 'Output path has an unexpected owner; no permissions changed.'}
    $raw=[Security.AccessControl.RawSecurityDescriptor]::new($Acl.GetSecurityDescriptorBinaryForm(),0)
    if($null -eq $raw.DiscretionaryAcl -or -not $Acl.AreAccessRulesCanonical){
        throw 'Output path has a null or noncanonical DACL; no permissions changed.'
    }
    $rules=@($Acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if($Private){
        if(-not $Acl.AreAccessRulesProtected){throw 'Existing output directory inherits permissions; no permissions changed.'}
        $required=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
        $found=@()
        foreach($rule in $rules){
            $sid=$rule.IdentityReference.Value
            if($rule.IsInherited -or $sid -notin $trusted -or
                $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
                $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl -or
                $rule.InheritanceFlags -ne $required -or
                $rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None){
                throw 'Existing output directory is not the recognized private ACL; no permissions changed.'
            }
            $found+= $sid
        }
        if($system -notin $found -or $administrators -notin $found){
            throw 'Private output directory lacks required SYSTEM/Administrators access.'
        }
    } else {
        # ProgramData normally permits ordinary users to create subdirectories.
        # That alone is safe with atomic protected-DACL creation of our child.
        # It must NOT permit them to rewrite/reparse/delete existing ancestors or
        # delete protected children via the parent's DELETE_CHILD permission.
        $unsafe=[Security.AccessControl.FileSystemRights]::WriteData -bor
            [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
            [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
            [Security.AccessControl.FileSystemRights]::Delete -bor
            [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
            [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [Security.AccessControl.FileSystemRights]::TakeOwnership
        foreach($rule in $rules){
            if($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
                $rule.IdentityReference.Value -notin $trusted -and
                -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
                ($rule.FileSystemRights -band $unsafe)){
                throw 'Output ancestor grants untrusted write/delete/control access; no permissions changed.'
            }
        }
    }
}

function New-DiagnosticOutputNativeType {
    # In-memory P/Invoke only: unlike Add-Type/CodeDOM this creates no compiler
    # scratch files outside the private directory we are establishing.
    $assembly=[AppDomain]::CurrentDomain.DefineDynamicAssembly(
        [Reflection.AssemblyName]::new('WUOutput-'+[guid]::NewGuid().ToString('N')),
        [Reflection.Emit.AssemblyBuilderAccess]::Run)
    $module=$assembly.DefineDynamicModule('NativeOutput')
    $builder=$module.DefineType('NativeOutput',[Reflection.TypeAttributes]'Public,Abstract,Sealed')
    $ptr=[IntPtr]; $ptrRef=$ptr.MakeByRefType()
    $specs=@(
        @{Name='CreateFileW';Dll='kernel32.dll';Return=$ptr;Args=[type[]]@([string],[uint32],[uint32],$ptr,[uint32],[uint32],$ptr)},
        @{Name='GetFileInformationByHandleEx';Dll='kernel32.dll';Return=[bool];Args=[type[]]@($ptr,[int],[byte[]],[uint32])},
        @{Name='GetSecurityInfo';Dll='advapi32.dll';Return=[uint32];Args=[type[]]@($ptr,[int],[uint32],$ptrRef,$ptrRef,$ptrRef,$ptrRef,$ptrRef)},
        @{Name='GetSecurityDescriptorLength';Dll='advapi32.dll';Return=[uint32];Args=[type[]]@($ptr)},
        @{Name='LocalFree';Dll='kernel32.dll';Return=$ptr;Args=[type[]]@($ptr)},
        @{Name='CloseHandle';Dll='kernel32.dll';Return=[bool];Args=[type[]]@($ptr)}
    )
    $import=[Runtime.InteropServices.DllImportAttribute]
    $fields=[Reflection.FieldInfo[]]@(
        $import.GetField('EntryPoint'),$import.GetField('SetLastError'),
        $import.GetField('CharSet'),$import.GetField('CallingConvention'),$import.GetField('PreserveSig'),$import.GetField('ExactSpelling'))
    foreach($spec in $specs){
        $method=$builder.DefineMethod($spec.Name,[Reflection.MethodAttributes]'Public,Static,PinvokeImpl',$spec.Return,$spec.Args)
        $attribute=[Reflection.Emit.CustomAttributeBuilder]::new(
            $import.GetConstructor([type[]]@([string])),[object[]]@($spec.Dll),$fields,
            [object[]]@($spec.Name,$true,[Runtime.InteropServices.CharSet]::Unicode,[Runtime.InteropServices.CallingConvention]::Winapi,$true,$true))
        $method.SetCustomAttribute($attribute)
        $method.SetImplementationFlags([Reflection.MethodImplAttributes]::PreserveSig)
        if($spec.Name -eq 'GetFileInformationByHandleEx'){
            [void]$method.DefineParameter(3,[Reflection.ParameterAttributes]'In,Out','buffer')
        }
    }
    return $builder.CreateType()
}

function Get-DiagnosticDirectorySecurity {
    param([string]$Path, $Session)
    $native=$Session.NativeType
    # READ_CONTROL | FILE_READ_ATTRIBUTES, share read/write but NOT delete.
    # OPEN_REPARSE_POINT opens the directory entry itself, never a junction's
    # target. Retained handles pin ancestors/root/run against rename/deletion.
    $handle=$native::CreateFileW($Path,0x20080,3,[IntPtr]::Zero,3,0x02200000,[IntPtr]::Zero)
    if($handle -eq [IntPtr]::new(-1)){throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())}
    $Session.Handles.Add($handle)
    $buffer=New-Object byte[] 8
    if(-not $native::GetFileInformationByHandleEx($handle,9,$buffer,8)){
        throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
    }
    $attributes=[IO.FileAttributes][BitConverter]::ToUInt32($buffer,0)
    if(-not ($attributes -band [IO.FileAttributes]::Directory) -or ($attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'Output path must be an ordinary directory, never a reparse point.'
    }
    $owner=[IntPtr]::Zero;$group=[IntPtr]::Zero;$dacl=[IntPtr]::Zero;$sacl=[IntPtr]::Zero;$descriptor=[IntPtr]::Zero
    try {
        # SE_FILE_OBJECT; OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
        $status=$native::GetSecurityInfo($handle,1,5,[ref]$owner,[ref]$group,[ref]$dacl,[ref]$sacl,[ref]$descriptor)
        if($status -ne 0){throw [ComponentModel.Win32Exception]::new([int]$status)}
        $length=$native::GetSecurityDescriptorLength($descriptor)
        if($length -eq 0 -or $length -gt 65536){throw 'Unexpected output security descriptor length.'}
        $bytes=New-Object byte[] $length
        [Runtime.InteropServices.Marshal]::Copy($descriptor,$bytes,0,[int]$length)
        $acl=New-Object Security.AccessControl.DirectorySecurity
        $acl.SetSecurityDescriptorBinaryForm($bytes)
        return [pscustomobject]@{Attributes=$attributes;Acl=$acl}
    } finally {
        if($descriptor -ne [IntPtr]::Zero -and $native::LocalFree($descriptor) -ne [IntPtr]::Zero){
            throw 'Cannot release output security descriptor memory.'
        }
    }
}

function Assert-DiagnosticOutputDirectory {
    param([string]$Path, $Session, [switch]$Private)
    $state=Get-DiagnosticDirectorySecurity -Path $Path -Session $Session
    if(-not ($state.Attributes -band [IO.FileAttributes]::Directory) -or ($state.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'Output path must be an ordinary directory, never a reparse point.'
    }
    Assert-DiagnosticOutputAcl -Acl $state.Acl -Private:$Private
}

function Close-DiagnosticOutputDirectory {
    param($Session)
    if($null -eq $Session -or $Session.Handles.Count -eq 0){return}
    $native=$Session.NativeType
    $failures=0
    for($i=$Session.Handles.Count-1;$i -ge 0;$i--){
        if(-not $native::CloseHandle($Session.Handles[$i])){$failures++}
    }
    $Session.Handles.Clear()
    if($failures -gt 0){Write-Warning ("[WARNING] {0} output-directory safety handle(s) could not be released." -f $failures)}
}

function New-DiagnosticDirectoryWithAcl {
    param([string]$Path, [Security.AccessControl.DirectorySecurity]$Acl)
    # Windows/.NET Framework passes SECURITY_ATTRIBUTES at creation, eliminating
    # an inherited/public-ACL window. Never Set-Acl an existing directory.
    [void][IO.Directory]::CreateDirectory($Path,$Acl)
}

function New-DiagnosticPrivateOutputDirectory {
    param([string]$OutputDirectory)
    $ErrorActionPreference='Stop'
    $programData=[Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
    $expected=[IO.Path]::GetFullPath((Join-Path $programData 'WindowsUpdateDiagnostics')).TrimEnd('\')
    $root=[IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
    if($root -notmatch '^[A-Za-z]:\\' -or $root -ne $expected){
        throw 'Output must use the local Windows common-application-data diagnostic directory.'
    }
    $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
    if($drive.DriveType -ne [IO.DriveType]::Fixed){throw 'Output requires a fixed local filesystem volume.'}
    # Validate from the volume root downward, before attempting any creation.
    # Each ancestor must be trusted-owned, non-reparse and without applicable
    # untrusted write/delete/control allow grants. Never alter those ancestors.
    $ancestors=New-Object 'System.Collections.Generic.List[string]'
    $parent=[IO.DirectoryInfo]::new($programData)
    while($null -ne $parent){$ancestors.Insert(0,$parent.FullName);$parent=$parent.Parent}
    $session=[pscustomobject]@{NativeType=(New-DiagnosticOutputNativeType);Handles=(New-Object 'System.Collections.Generic.List[IntPtr]');Path=$null}
    try {
    foreach($ancestor in $ancestors){Assert-DiagnosticOutputDirectory -Path $ancestor -Session $session}
    $acl=New-DiagnosticOutputAcl
    $existing=$null
    try { $existing=Get-Item -LiteralPath $root -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { $existing=$null }
    if($null -eq $existing){New-DiagnosticDirectoryWithAcl -Path $root -Acl $acl}
    # CreateDirectory may observe an already-existing racing entry. Always
    # validate ownership, reparse state and the exact private DACL afterwards.
    Assert-DiagnosticOutputDirectory -Path $root -Session $session -Private
    $runName='WU-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'),([guid]::NewGuid().ToString('N'))
    $runPath=Join-Path $root $runName
    try {
        [void](Get-Item -LiteralPath $runPath -Force -ErrorAction Stop)
        throw 'Unique private output directory already exists.'
    } catch [System.Management.Automation.ItemNotFoundException] {
        New-DiagnosticDirectoryWithAcl -Path $runPath -Acl $acl
    }
    Assert-DiagnosticOutputDirectory -Path $runPath -Session $session -Private
    $session.Path=$runPath
    return $session
    } catch { Close-DiagnosticOutputDirectory $session; throw }
}

function Invoke-WindowsUpdateDiagnostic {
    param([string]$OutputDirectory = (Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'WindowsUpdateDiagnostics'))
    $ErrorActionPreference='Stop'
    $privateOutput=$null
    try {
    $context=Get-DiagnosticContext
    Write-Host "`nWINDOWS UPDATE DIAGNOSTICS | READ-ONLY | V3" -ForegroundColor Cyan
    Write-Host ("Host: {0} | Identity: {1} | SID: {2}" -f $context.ComputerName,$context.Identity,$context.SID)
    Write-Host ("Runtime: {0} {1} | x64: {2} | Admin: {3} | SYSTEM: {4}" -f $context.PSEdition,$context.PSVersion,$context.Is64BitProcess,$context.IsAdministrator,$context.IsSystem)
    Write-Host ("Local: {0} | UTC: {1}" -f $context.LocalTime,$context.UtcTime)
    if($context.PSEdition -ne 'Desktop' -or $context.PSVersion -notmatch '^5\.1\.' -or -not $context.Is64BitProcess){throw 'Use Windows PowerShell 5.1 Desktop x64. No collection performed.'}
    if(-not $context.IsAdministrator){throw 'Run elevated as administrator or SYSTEM. No collection performed.'}
    if([string]::IsNullOrWhiteSpace($OutputDirectory) -or -not [IO.Path]::IsPathRooted($OutputDirectory)){
        throw 'OutputDirectory must be a non-empty absolute filesystem directory.'
    }
    if($OutputDirectory -match '[\x00-\x1F*?]' -or $OutputDirectory -match '^[A-Za-z]+::'){throw 'Invalid OutputDirectory.'}
    try {
        $privateOutput=New-DiagnosticPrivateOutputDirectory -OutputDirectory $OutputDirectory
        $runPath=$privateOutput.Path
    } catch {
        Write-Host '[FAILED] Output privacy/path validation. No collection performed; no existing permissions changed.' -ForegroundColor Red
        throw ("Cannot create verified private diagnostic output directory. {0}" -f (Protect-DiagnosticText $_.Exception.Message 300))
    }
    Write-Host 'Collecting local evidence. No update scan or settings changes.'
    $definitions=Get-DiagnosticWorkerDefinitions
    $stage=1
    $stageCount=$definitions.Count+2
    Write-Progress -Id 41 -Activity 'Windows Update diagnostics | Read-only' -Status 'Reading local update policy' -PercentComplete 0
    try { $registry=@(Get-DiagnosticRegistryEvidence) }
    catch {
        $registry=@([pscustomobject]@{Source='Registry collector';Status='Error';Truncated=$false
            Nodes=@([pscustomobject]@{Path='Registry collector';Status='Error';Values=@();Error=(Get-DiagnosticError $_)})})
    }
    $sections=@(foreach($entry in $definitions.GetEnumerator()){
        $stage++
        Write-Progress -Id 41 -Activity 'Windows Update diagnostics | Read-only' `
            -Status ("{0}/{1}: {2} (maximum 35 seconds)" -f $stage,$stageCount,$entry.Key) `
            -PercentComplete ([int](100*($stage-1)/$stageCount))
        Invoke-DiagnosticWorker -Name $entry.Key -Body $entry.Value
    })
    $issues=New-Object 'System.Collections.Generic.List[object]'
    foreach($tree in $registry) {
        if($tree.Status -ne 'Collected' -or $tree.Truncated){
            $issues.Add([pscustomobject]@{Section='Registry';Source=$tree.Source;Status=$tree.Status;Detail='Missing, unreadable or bounded/truncated evidence; not healthy/default.'})
        }
        foreach($node in $tree.Nodes | Where-Object {$_.Status -notin @('Collected','Missing')}){
            $issues.Add([pscustomobject]@{Section='Registry';Source=$node.Path;Status=$node.Status;Detail=$node.Error})
        }
    }
    foreach($section in $sections) {
        $before=$issues.Count
        if($section.Status -ne 'Collected'){$issues.Add([pscustomobject]@{Section=$section.Name;Source='Worker';Status=$section.Status;Detail=$section.Error})}
        if($section.Data.Count -eq 0){$issues.Add([pscustomobject]@{Section=$section.Name;Source='Worker';Status='NoData';Detail='No evidence returned; capability/applicability not established.'})}
        foreach($item in $section.Data){
            if(($item.Status -and $item.Status -ne 'Collected') -or $item.Truncated){
                $issues.Add([pscustomobject]@{Section=$section.Name;Source=$item.Source;Status=$(if($item.Truncated){'Truncated'}else{$item.Status});Detail=$item.Error})
            }
            foreach($task in $item.Items){if($task.InfoError -or $task.MessageError -or $task.Error -or $task.Truncated){
                $issues.Add([pscustomobject]@{Section=$section.Name;Source=$item.Source;Status='Partial';Detail='Nested metadata failed or was truncated; inspect section.'})
            }}
        }
        if($issues.Count -gt $before -and $section.Status -eq 'Collected'){$section.Status='Partial'}
    }
    $interpretation=Get-DiagnosticInterpretation $registry $sections
    $exclusions=@(
        'Cloud assignments, Intune profile friendly names, NinjaOne policy/override/status and policy writer identity are not locally verified.',
        'No active WUA search/scan (including offline search); cached pending offers skipped because a reliable bounded, side-effect-free offer enumeration is not asserted.',
        'No full ETL conversion, CAB/MDM diagnostic export, full agent logs/configs, enrollment/OMADM/certificate/protected stores or arbitrary registry/software exports. USO ETL sampling is strictly bounded and best effort.',
        'NinjaOne presence/version is metadata only; no assertion of patch ownership. Reset files alone are not verified success.',
        'No complete historical per-update deadline timeline. Opaque/binary state omitted. Event/history retention, localization, caps and privilege limit coverage.',
        'PolicyManager provider IDs and winning-provider values are local origin references only, not cloud assignment/provenance proof.'
    )
    $report=[pscustomobject]@{
        SchemaVersion=1;CollectorVersion='3';Mode='ReadOnly-NoScan';Context=$context
        CollectionStatus=$(if($issues.Count -gt 0){'IncompleteEvidence'}else{'CollectedNotHealthVerdict'})
        Limits=[pscustomobject]@{RegistryDepth=3;RegistryKeysPerRoot=100;RegistryValuesPerKey=150;StringChars=1024
            HistoryDays=30;HistoryEntries=1000;WorkerTimeoutSeconds=35;Note='Individual PolicyManager roots use smaller caps; see each section.'}
        Registry=@($registry);Sections=@($sections);Interpretation=$interpretation
        CollectionIssues=@($issues.ToArray());Exclusions=@($exclusions)
    }
    $summary=New-Object 'System.Collections.Generic.List[string]'
    $summary.Add('WINDOWS UPDATE DIAGNOSTICS V3 - READ ONLY / NO SCAN')
    $summary.Add(("Host: {0} | Identity: {1} | Runtime: {2} {3} x64={4}" -f $context.ComputerName,$context.Identity,$context.PSEdition,$context.PSVersion,$context.Is64BitProcess))
    $summary.Add(("Local: {0} | UTC: {1}" -f $context.LocalTime,$context.UtcTime))
    $summary.Add($context.HKCUContext)
    $summary.Add(("Collection: {0}; Issues: {1}; Findings: {2}. NOT a health/compliance verdict." -f $report.CollectionStatus,$issues.Count,$interpretation.Findings.Count))
    foreach($section in $sections){$summary.Add(("SECTION {0}: {1}; records={2}; native exit={3}" -f $section.Name,$section.Status,$section.Data.Count,$section.ExitCode))}
    foreach($section in $sections | Where-Object Name -in @('Platform','WuaReboot')){
        foreach($item in $section.Data){$summary.Add(("CURRENT {0}: {1}" -f $section.Name,($item | ConvertTo-Json -Compress -Depth 4)))}
    }
    $summary.Add('QUALITY: Compare current OS build/UBR and InstalledKB with an explicitly chosen release reference. InstalledKB/QFE is not exhaustive. WUA history separates Quality, Feature, Defender, .NET, Driver and Other by title heuristic.')
    $summary.Add('HISTORY: ResultCode 2=Succeeded, 3=SucceededWithErrors, 4=Failed, 5=Aborted; Operation 1=Installation, 2=Uninstallation. Compare timestamps and later successes; no events is not proof of health or staleness.')
    foreach($issue in $issues){$summary.Add(("ISSUE {0} | {1} | {2}" -f $issue.Section,$issue.Status,$issue.Source))}
    foreach($finding in $interpretation.Findings){$summary.Add(("FINDING {0}: {1} | {2}" -f $finding.Severity,$finding.Meaning,($finding.Evidence | ConvertTo-Json -Compress -Depth 6)))}
    $summary.Add('DEADLINE: Unknown. Feature and Quality deadline/deferral/grace inputs are separate in Report.json. Do not infer first discovery from earliest retained history.')
    $summary.Add($interpretation.Deadlines.Interpretation)
    foreach($excluded in $exclusions){$summary.Add('LIMIT: '+$excluded)}
    $jsonPath=Join-Path $runPath 'Report.json'
    $summaryPath=Join-Path $runPath 'Summary.txt'
    $zipPath=Join-Path $runPath 'Diagnostics.zip'
    Write-Progress -Id 41 -Activity 'Windows Update diagnostics | Read-only' -Status 'Writing and verifying reports' -PercentComplete 95
    try {
        $report | ConvertTo-Json -Depth 24 | Set-Content -LiteralPath $jsonPath -Encoding UTF8 -ErrorAction Stop
        $readback=Get-Content -LiteralPath $jsonPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if($readback.SchemaVersion -ne 1 -or $readback.Mode -ne 'ReadOnly-NoScan' -or
            $readback.Registry -isnot [array] -or $readback.Sections -isnot [array] -or
            $readback.CollectionIssues -isnot [array] -or $readback.CollectionIssues.Count -ne $issues.Count){
            throw 'JSON readback/schema validation failed.'
        }
        $summary.ToArray() | Set-Content -LiteralPath $summaryPath -Encoding UTF8 -ErrorAction Stop
        # Exact two-file allowlist, not a directory wildcard (even if other files appear).
        Compress-Archive -LiteralPath @($jsonPath,$summaryPath) -DestinationPath $zipPath -ErrorAction Stop
        foreach($path in @($jsonPath,$summaryPath,$zipPath)){
            if((Get-Item -LiteralPath $path -ErrorAction Stop).Length -eq 0){throw 'An output file is empty.'}
        }
    } catch {
        Write-Host ("[FAILED] Report writing/verification. Collection issues: {0}." -f $issues.Count) -ForegroundColor Red
        Write-Host "Incomplete outputs (if any) retained at: $runPath" -ForegroundColor Yellow
        throw "Diagnostic report write/archive failed. $($_.Exception.GetType().Name)"
    }
    Write-Host ''
    $registryIssues=@($issues | Where-Object Section -eq 'Registry').Count
    if($registryIssues -gt 0){Write-Host ("[INCOMPLETE] Registry: {0} bounded roots; {1} issues" -f $registry.Count,$registryIssues) -ForegroundColor Yellow}
    else {Write-Host ("[COLLECTED] Registry: {0} bounded roots" -f $registry.Count)}
    foreach($section in $sections){
        $label='[COLLECTED]'; $color='Gray'
        if($section.Status -ne 'Collected'){$label='[INCOMPLETE]';$color='Yellow'}
        Write-Host ("{0} {1}: {2}" -f $label,$section.Name,$section.Status) -ForegroundColor $color
    }
    Write-Host ("[SAVED] Collection={0} | Issues={1} | Findings={2}" -f $report.CollectionStatus,$issues.Count,$interpretation.Findings.Count) -ForegroundColor Cyan
    Write-Host 'Not a health verdict. Missing/denied/timeout/truncation details are in the reports.'
    Write-Host "Summary: $summaryPath"
    Write-Host "JSON (attach this for analysis): $jsonPath" -ForegroundColor Cyan
    Write-Host "ZIP: $zipPath"
    [pscustomobject]@{SummaryPath=$summaryPath;ReportPath=$jsonPath;ZipPath=$zipPath;CollectionStatus=$report.CollectionStatus;IssueCount=$issues.Count}
    } finally {
        try { Close-DiagnosticOutputDirectory $privateOutput }
        finally { Write-Progress -Id 41 -Activity 'Windows Update diagnostics | Read-only' -Completed }
    }
}

# No top-level exit: safe for an operator's ISE session, including early guard failure.
[void](Invoke-WindowsUpdateDiagnostic)
