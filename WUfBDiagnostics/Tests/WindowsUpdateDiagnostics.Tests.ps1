# V3
# Pester 3.4.0 / Windows PowerShell 5.1. No real endpoint probes.
# Fixture outputs are retained beneath Tests, not TestDrive (no cleanup/deletion).
$source=Join-Path (Split-Path $PSScriptRoot -Parent) 'Get-WindowsUpdateDiagnostics.ps1'
$tokens=$null; $parseErrors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$parseErrors)
if($parseErrors.Count -gt 0){throw 'Collector did not parse.'}
# Import function definitions ONLY. Never invoke the script's top-level collector.
$definitions=@($ast.EndBlock.Statements | Where-Object {$_ -is [System.Management.Automation.Language.FunctionDefinitionAst]})
. ([scriptblock]::Create(($definitions.Extent.Text -join "`r`n")))
$fixtureRoot=Join-Path $PSScriptRoot ('Results-'+[datetime]::UtcNow.ToString('yyyyMMddTHHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))

Describe 'Read-only Windows Update diagnostic focused contracts' {
    It 'distinguishes missing from access denied without defaulting values' {
        Mock Get-Item { throw (New-Object System.Management.Automation.ItemNotFoundException 'fixture missing') } -ParameterFilter {$LiteralPath -like 'Registry::*'}
        $missing=Read-DiagnosticRegistryNode 'HKEY_LOCAL_MACHINE\Fixture'
        $missing.Status | Should Be 'Missing'
        @($missing.Values).Count | Should Be 0
        Mock Get-Item { throw (New-Object System.UnauthorizedAccessException 'fixture denied') } -ParameterFilter {$LiteralPath -like 'Registry::*'}
        $denied=Read-DiagnosticRegistryNode 'HKEY_LOCAL_MACHINE\Fixture'
        $denied.Status | Should Be 'AccessDenied'
        $denied.Error.HResult | Should Match '^0x'
    }

    It 'bounds registry traversal and preserves denied child evidence' {
        Mock Read-DiagnosticRegistryNode {
            param($Path)
            if($Path -match '\\denied$'){
                return [pscustomobject]@{Path=$Path;Status='AccessDenied';Values=@();Children=@();ChildCount=0;Truncated=$false;Error='fixture'}
            }
            [pscustomobject]@{Path=$Path;Status='Collected';Values=@();Children=@('denied','more');ChildCount=2;Truncated=$false;Error=$null}
        }
        $tree=Read-DiagnosticRegistryTree 'HKEY_LOCAL_MACHINE\Fixture' 4 2
        $tree.Status | Should Be 'Truncated'
        $tree.Nodes.Count | Should Be 2
        $tree.Nodes[1].Status | Should Be 'AccessDenied'
    }

    It 'redacts token-like strings and bounds text; task arguments are never exported' {
        $safe=Protect-DiagnosticText 'password=bad-value token="bad token" --secret abc Bearer eyJbad https://user:pass@example.invalid/path?key=unsafe'
        $safe | Should Not Match 'bad-value|bad token|\babc\b|eyJbad|user:pass|key=unsafe'
        $safe | Should Match 'redacted'
        (Protect-DiagnosticText ('x'*2000) 80).Length | Should BeLessThan 100
        $taskBody=(Get-DiagnosticWorkerDefinitions)['Tasks'].ToString()
        $taskBody | Should Match 'ArgumentsSHA256'
        $taskBody | Should Not Match 'Arguments\s*=\s*\$action\.Arguments'
        $key=New-Object PSObject
        $key | Add-Member ScriptMethod GetValueNames { @('ApiToken','Opaque','WSUS') }
        $key | Add-Member ScriptMethod GetSubKeyNames { @() }
        $key | Add-Member ScriptMethod GetValueKind {param($Name) if($Name -eq 'Opaque'){'Binary'}else{'String'} }
        $key | Add-Member ScriptMethod GetValue {
            param($Name,$Default,$Options)
            if($Name -in @('ApiToken','Opaque')){throw 'Sensitive/binary values must not be read'}
            'https://user:pass@example.invalid/wsus?token=unsafe'
        }
        $key | Add-Member ScriptMethod Close {}
        Mock Get-Item { $key } -ParameterFilter {$LiteralPath -like 'Registry::*'}
        $node=Read-DiagnosticRegistryNode 'HKEY_LOCAL_MACHINE\Fixture'
        $node.Status | Should Be 'Collected'
        ($node.Values | ConvertTo-Json -Depth 6) | Should Not Match 'user:pass|token=unsafe'
        @($node.Values | Where-Object Status -eq 'OmittedBinaryOrProtected').Count | Should Be 1
        @($node.Values | Where-Object Status -eq 'Redacted').Count | Should Be 1
        Mock Get-ScheduledTask {
            [pscustomobject]@{TaskPath='\Microsoft\Windows\WindowsUpdate\';TaskName='Fixture';State='Ready'
                Actions=@([pscustomobject]@{Execute='powershell.exe';Arguments='-Command password=DO-NOT-EXPORT'})}
        }
        Mock Get-ScheduledTaskInfo {
            [pscustomobject]@{LastRunTime=[datetime]'2026-12-01';NextRunTime=[datetime]'2026-12-02';LastTaskResult=0}
        }
        $taskOutput=@(& (Get-DiagnosticWorkerDefinitions)['Tasks'])
        $serialized=$taskOutput | ConvertTo-Json -Depth 12
        $serialized | Should Not Match 'DO-NOT-EXPORT|-Command password'
        $taskOutput[0].Items[0].Actions[0].ArgumentsSHA256 | Should Match '^[A-F0-9]{64}$'
    }

    It 'keeps Feature and Quality deadline/deferral inputs separate and never invents deadlines' {
        $values=@(
            [pscustomobject]@{Name='ConfigureDeadlineForFeatureUpdates';Value=15;Status='Collected'},
            [pscustomobject]@{Name='ConfigureDeadlineForQualityUpdates';Value=1;Status='Collected'},
            [pscustomobject]@{Name='ConfigureDeadlineGracePeriodForFeatureUpdates';Value=3;Status='Collected'},
            [pscustomobject]@{Name='ConfigureDeadlineGracePeriod';Value=3;Status='Collected'},
            [pscustomobject]@{Name='DeferQualityUpdatesPeriodInDays';Value=3;Status='Collected'},
            [pscustomobject]@{Name='ConfigureDeadlineForQualityUpdates_WinningProvider';Value='{fixture-provider}';Status='Collected'}
        )
        $r=@([pscustomobject]@{Nodes=@([pscustomobject]@{Path='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\PolicyManager\current\device\Update';Values=@($values)})})
        $i=Get-DiagnosticInterpretation $r @()
        $i.Deadlines.CalculationStatus | Should Be 'Unknown'
        ($null -eq $i.Deadlines.CalculatedDeadline) | Should Be $true
        @($i.Deadlines.FeatureInputs | Where-Object Name -match 'Quality').Count | Should Be 0
        @($i.Deadlines.QualityInputs | Where-Object Name -match 'Feature').Count | Should Be 0
        @($i.DerivedUpdateCSPMappings | Where-Object DerivedOMAURI -match '_WinningProvider').Count | Should Be 0
        $map=@($i.DerivedUpdateCSPMappings | Where-Object DerivedOMAURI -match '/ConfigureDeadlineForQualityUpdates$')[0]
        $map.WinningProviders[0] | Should Be '{fixture-provider}'
    }

    It 'does not compare unrelated AUOptions and AllowAutoUpdate numeric codes' {
        $r=@([pscustomobject]@{Nodes=@([pscustomobject]@{Path='fixture';Values=@(
            [pscustomobject]@{Name='AUOptions';Value=4;Status='Collected'},
            [pscustomobject]@{Name='AllowAutoUpdate';Value=1;Status='Collected'}
        )})})
        $i=Get-DiagnosticInterpretation $r @()
        @($i.Findings).Count | Should Be 0
    }

    It 'runs main with mocked probes and roundtrips actual summary JSON and two-file ZIP' {
        Mock Write-Host {}
        Mock Write-Progress {}
        # Output-contract fixture only; ACL/native path behavior has separate
        # tests below. Do not touch the real ProgramData diagnostic directory.
        Mock New-DiagnosticPrivateOutputDirectory {
            param($OutputDirectory)
            $path=Join-Path $OutputDirectory ('Fixture-'+[guid]::NewGuid().ToString('N'))
            [void](New-Item -ItemType Directory -Path $path -Force -ErrorAction Stop)
            [pscustomobject]@{Path=$path;NativeType=$null;Handles=@()}
        }
        Mock Get-DiagnosticContext {
            [pscustomobject]@{ComputerName='FIXTURE-PC';Identity='Fixture\Admin';SID='S-1-5-21-0';IsAdministrator=$true
                IsSystem=$false;PSVersion='5.1.26100.10068';PSEdition='Desktop';Is64BitProcess=$true
                LocalTime='2026-12-01T10:00:00-05:00';UtcTime='2026-12-01T15:00:00Z';HKCUContext='Fixture execution identity only'}
        }
        Mock Get-DiagnosticRegistryEvidence {
            [pscustomobject]@{Source='fixture-policy';Status='Partial';Truncated=$false;Nodes=@(
                [pscustomobject]@{Path='fixture-policy';Status='Collected';Values=@(
                    [pscustomobject]@{Name='NoAutoUpdate';Kind='DWord';Value=1;Status='Collected'}
                );Error=$null},
                [pscustomobject]@{Path='fixture-denied';Status='AccessDenied';Values=@();Error='fixture'}
            )}
        }
        Mock Get-DiagnosticWorkerDefinitions { [ordered]@{Fixture={};Failed={};History={}} }
        Mock Invoke-DiagnosticWorker {
            param($Name,$Body,$TimeoutSeconds)
            if($Name -eq 'Failed'){return [pscustomobject]@{Name=$Name;Status='Timeout';Data=@();Error='fixture timeout';ExitCode=$null}}
            if($Name -eq 'History'){return [pscustomobject]@{Name=$Name;Status='Collected';Data=@(
                [pscustomobject]@{Status='Collected';Source='fixture-history';Truncated=$true;Items=@(
                    [pscustomobject]@{Title='Fixture cumulative';Classification='Quality';ResultCode=4;Time='2026-11-02'},
                    [pscustomobject]@{Title='Fixture cumulative';Classification='Quality';ResultCode=2;Time='2026-12-01'}
                )}
            );Error=$null;ExitCode=0}}
            [pscustomobject]@{Name=$Name;Status='Collected';Data=@(
                [pscustomobject]@{Status='Collected';Source='fixture';Items=@();Nested=[pscustomobject]@{Inner=@('only-one')}}
            );Error=$null;ExitCode=0}
        }
        ($null -eq $ast.ParamBlock) | Should Be $true
        $result=Invoke-WindowsUpdateDiagnostic -OutputDirectory $fixtureRoot
        $result.CollectionStatus | Should Be 'IncompleteEvidence'
        $json=Get-Content -LiteralPath $result.ReportPath -Raw
        $report=$json | ConvertFrom-Json
        ($report.Registry -is [array]) | Should Be $true
        ($report.Sections -is [array]) | Should Be $true
        ($report.Registry[0].Nodes[0].Values -is [array]) | Should Be $true
        ($report.Sections[0].Data[0].Items -is [array]) | Should Be $true
        $report.Sections[0].Data[0].Items.Count | Should Be 0
        $report.Sections[0].Data[0].Nested.Inner[0] | Should Be 'only-one'
        $report.Sections[2].Status | Should Be 'Partial'
        @($report.CollectionIssues).Count | Should BeGreaterThan 2
        $summary=Get-Content -LiteralPath $result.SummaryPath -Raw
        $summary | Should Match 'fixture-denied|fixture-policy'
        $summary | Should Match 'Timeout'
        $summary | Should Match 'NOT a health/compliance verdict'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip=[IO.Compression.ZipFile]::OpenRead($result.ZipPath)
        try {
            @($zip.Entries).Count | Should Be 2
            (@($zip.Entries | ForEach-Object {$_.FullName} | Sort-Object) -join ',') | Should Be 'Report.json,Summary.txt'
            $entry=$zip.GetEntry('Report.json')
            $reader=New-Object IO.StreamReader($entry.Open())
            try {($reader.ReadToEnd() | ConvertFrom-Json).Mode | Should Be 'ReadOnly-NoScan'} finally {$reader.Dispose()}
        } finally {$zip.Dispose()}
        Write-Host "Retained mocked report evidence: $($result.ReportPath)"
        Assert-MockCalled Get-DiagnosticRegistryEvidence -Times 1 -Exactly
        Assert-MockCalled Invoke-DiagnosticWorker -Times 3 -Exactly
        Assert-MockCalled Write-Progress -ParameterFilter {$Completed} -Times 1 -Exactly
        Assert-MockCalled Write-Host -ParameterFilter {$Object -like 'JSON (attach this for analysis): *Report.json'} -Times 1 -Exactly
        Mock Compress-Archive {throw 'fixture archive write failure'}
        {Invoke-WindowsUpdateDiagnostic -OutputDirectory $fixtureRoot} | Should Throw 'report write/archive failed'
        Assert-MockCalled Write-Progress -ParameterFilter {$Completed} -Times 2 -Exactly
    }

    It 'fails before probes on invalid runtime/output and fails explicitly on write error' {
        Mock Write-Host {}
        Mock Write-Progress {}
        Mock Get-DiagnosticContext {
            [pscustomobject]@{ComputerName='FIXTURE-PC';Identity='Fixture\Admin';SID='fixture';IsAdministrator=$true
                IsSystem=$false;PSVersion='5.1.26100.10068';PSEdition='Desktop';Is64BitProcess=$true;LocalTime='fixture';UtcTime='fixture'}
        }
        Mock Get-DiagnosticRegistryEvidence {throw 'REAL PROBE MUST NOT RUN'}
        {Invoke-WindowsUpdateDiagnostic 'relative-path'} | Should Throw 'absolute'
        {Invoke-WindowsUpdateDiagnostic ''} | Should Throw 'absolute'
        Mock New-DiagnosticPrivateOutputDirectory {throw (New-Object System.UnauthorizedAccessException 'fixture output denied')}
        {Invoke-WindowsUpdateDiagnostic (Join-Path $fixtureRoot 'Denied')} | Should Throw 'Cannot create verified private diagnostic output'
        Mock Get-DiagnosticContext {
            [pscustomobject]@{ComputerName='FIXTURE-PC';Identity='Fixture\Admin';SID='fixture';IsAdministrator=$true
                IsSystem=$false;PSVersion='7.6.6';PSEdition='Core';Is64BitProcess=$true;LocalTime='fixture';UtcTime='fixture'}
        }
        {Invoke-WindowsUpdateDiagnostic $fixtureRoot} | Should Throw 'Windows PowerShell 5.1'
        Assert-MockCalled Get-DiagnosticRegistryEvidence -Times 0 -Exactly
        Assert-MockCalled Write-Progress -ParameterFilter {$Completed} -Times 4 -Exactly
    }

    It 'runs only synthetic worker code and preserves native error and timeout states' {
        $ok=Invoke-DiagnosticWorker 'Synthetic' { [pscustomobject]@{Values=@('one');Empty=@()} } 10
        $ok.Status | Should Be 'Collected'
        $ok.ExitCode | Should Be 0
        ($ok.Data -is [array]) | Should Be $true
        $ok.Data[0].Values[0] | Should Be 'one'
        $bad=Invoke-DiagnosticWorker 'SyntheticError' {throw 'fixture error'} 10
        $bad.Status | Should Be 'Error'
        $bad.ExitCode | Should Be 1
        $slow=Invoke-DiagnosticWorker 'SyntheticTimeout' {Start-Sleep -Seconds 8} 1
        $slow.Status | Should Be 'Timeout'
        $slow.Data.Count | Should Be 0
    }

    It 'accepts private descriptors and rejects extra readers owners inheritance and unsafe ancestors' {
        $acl=New-DiagnosticOutputAcl
        {Assert-DiagnosticOutputAcl -Acl $acl -Private} | Should Not Throw
        $acl.AreAccessRulesProtected | Should Be $true
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value | Should Be 'S-1-5-32-544'
        $users=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
        $read=[Security.AccessControl.FileSystemAccessRule]::new($users,[Security.AccessControl.FileSystemRights]::ReadAndExecute,[Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($read)
        {Assert-DiagnosticOutputAcl -Acl $acl -Private} | Should Throw 'recognized private ACL'
        $acl=New-DiagnosticOutputAcl
        $acl.SetOwner($users)
        {Assert-DiagnosticOutputAcl -Acl $acl -Private} | Should Throw 'unexpected owner'
        $acl=New-DiagnosticOutputAcl
        $acl.SetAccessRuleProtection($false,$false)
        {Assert-DiagnosticOutputAcl -Acl $acl -Private} | Should Throw 'inherits'
        $create=[Security.AccessControl.FileSystemAccessRule]::new($users,[Security.AccessControl.FileSystemRights]::CreateDirectories,[Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($create)
        {Assert-DiagnosticOutputAcl -Acl $acl} | Should Not Throw
        $delete=[Security.AccessControl.FileSystemAccessRule]::new($users,[Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles,[Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($delete)
        {Assert-DiagnosticOutputAcl -Acl $acl} | Should Throw 'untrusted write/delete/control'
    }

    It 'rejects reparse directory state before trusting its ACL' {
        Mock Get-DiagnosticDirectorySecurity {
            [pscustomobject]@{Attributes=([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint);Acl=(New-DiagnosticOutputAcl)}
        }
        Mock Assert-DiagnosticOutputAcl {throw 'ACL acceptance must not run for a link'}
        {Assert-DiagnosticOutputDirectory -Path 'C:\Fixture' -Session ([pscustomobject]@{}) -Private} | Should Throw 'reparse'
        Assert-MockCalled Assert-DiagnosticOutputAcl -Times 0 -Exactly
    }

    It 'rejects an unsafe pre-existing output root without creating or rewriting anything' {
        Mock New-DiagnosticOutputNativeType {$null}
        Mock Get-Item {[pscustomobject]@{PSIsContainer=$true;Attributes=[IO.FileAttributes]::Directory}}
        Mock Assert-DiagnosticOutputDirectory {
            param($Path,$Session,$Private)
            if($Private){throw 'fixture unsafe existing root'}
        }
        Mock New-DiagnosticDirectoryWithAcl {}
        $root=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'WindowsUpdateDiagnostics'
        {New-DiagnosticPrivateOutputDirectory -OutputDirectory $root} | Should Throw 'unsafe existing root'
        Assert-MockCalled New-DiagnosticDirectoryWithAcl -Times 0 -Exactly
    }

    It 'creates new root and run with protected ACLs and validates both before returning' {
        Mock New-DiagnosticOutputNativeType {$null}
        Mock Get-Item {throw (New-Object System.Management.Automation.ItemNotFoundException 'fixture missing')}
        Mock Assert-DiagnosticOutputDirectory {}
        Mock New-DiagnosticDirectoryWithAcl {
            param($Path,$Acl)
            Assert-DiagnosticOutputAcl -Acl $Acl -Private
        }
        $root=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'WindowsUpdateDiagnostics'
        $session=New-DiagnosticPrivateOutputDirectory -OutputDirectory $root
        (Split-Path $session.Path -Leaf) | Should Match '^WU-\d{8}-\d{6}-[0-9a-f]{32}$'
        Assert-MockCalled New-DiagnosticDirectoryWithAcl -Times 2 -Exactly
        Assert-MockCalled Assert-DiagnosticOutputDirectory -ParameterFilter {$Private} -Times 2 -Exactly
    }

    It 'extracts only allowlisted USO spans from synthetic UTF16 hex and byte payloads on 5.1' {
        $text='Policy AutoUpdate Disabled(true)=true->false; token=DO-NOT-EXPORT; Start scan; Start scan'
        $bytes=[Text.Encoding]::Unicode.GetBytes($text)
        $hex=[BitConverter]::ToString($bytes).Replace('-','')
        foreach($payload in @($text,$bytes,$hex)){
            $result=Get-DiagnosticUsoDecisionSpans -Payload $payload
            $result.Status | Should Be 'Decoded'
            $result.Spans.Count | Should Be 2
            ($result.Spans -join '; ') | Should Match 'Policy AutoUpdate Disabled\(true\)=true->false'
            ($result | ConvertTo-Json -Depth 4) | Should Not Match 'DO-NOT-EXPORT|token='
        }
        $large=Get-DiagnosticUsoDecisionSpans -Payload (New-Object byte[] 8193)
        $large.Status | Should Be 'SkippedOversize'
        $large.Truncated | Should Be $true
        $large.Spans.Count | Should Be 0
    }

    It 'bounds streaming discovery and never claims global newest files after candidate or time caps' {
        $metadata={
            param($p)
            [pscustomobject]@{Exists=$true;FullName="ETL-$p";Length=100;LastWriteTimeUtc=([datetime]'2026-01-01').AddDays([int]$p)}
        }
        $clock=[pscustomobject]@{Elapsed=[pscustomobject]@{TotalSeconds=0}}
        $result=Select-DiagnosticUsoFiles -Enumerator (@('1','2','3','4','5').GetEnumerator()) -Clock $clock -CandidateCap 4 -Metadata $metadata
        $result.Status | Should Be 'CandidateLimit'
        $result.Examined | Should Be 4
        $result.Files.Count | Should Be 3
        $result.Files[0].FullName | Should Be 'ETL-4'
        $result.NewestGlobalKnown | Should Be $false
        $result.Truncated | Should Be $true
        $expired=[pscustomobject]@{Elapsed=[pscustomobject]@{TotalSeconds=6}}
        $result=Select-DiagnosticUsoFiles -Enumerator (@('1').GetEnumerator()) -Clock $expired -Metadata {throw 'Metadata must not be read after timeout'}
        $result.Status | Should Be 'DiscoveryTimeout'
        $result.Examined | Should Be 0
        $result.NewestGlobalKnown | Should Be $false
        $result=Select-DiagnosticUsoFiles -Enumerator (@('1','2').GetEnumerator()) -Clock $clock -Metadata $metadata
        $result.Status | Should Be 'Complete'
        $result.Examined | Should Be 2
        $result.NewestGlobalKnown | Should Be $true
    }

    It 'exports only reset allowlist markers and safe timestamp characters without adjacent secrets' {
        $line='<![LOG[RESET WUfB|FIXTURE-PC|V2 password=DO-NOT-EXPORT]LOG]!><time="06:07:48.845+300" date="12-03-2026" token="DO-NOT-EXPORT">'
        $result=Get-DiagnosticResetMarker -Line $line -Ordinal 7
        $result.Marker | Should Be 'RESET WUfB|FIXTURE-PC|V2'
        $result.TailLineOrdinal | Should Be 7
        $result.TimeOriginal | Should Be '06:07:48.845+300'
        $result.DateOriginal | Should Be '12-03-2026'
        ($result | ConvertTo-Json -Depth 4) | Should Not Match 'password|token|DO-NOT-EXPORT'
        $result=Get-DiagnosticResetMarker -Line 'MDM : AllowAutoUpdate=1, Quality deadline=1. secret=DO-NOT-EXPORT' -Ordinal 8
        $result.Marker | Should Be 'MDM : AllowAutoUpdate=1, Quality deadline=1.'
        ($result | ConvertTo-Json -Depth 4) | Should Not Match 'secret|DO-NOT-EXPORT'
        $result=Get-DiagnosticResetMarker -Line 'RESULTAT : branche Windows Update et sous-cles supprimees. <time="token=DO-NOT-EXPORT" date="secret=DO-NOT-EXPORT">' -Ordinal 9
        $result.TimeOriginal | Should Be ''
        $result.DateOriginal | Should Be ''
        ($result | ConvertTo-Json -Depth 4) | Should Not Match 'DO-NOT-EXPORT'
        ($null -eq (Get-DiagnosticResetMarker -Line 'Unrelated script password=DO-NOT-EXPORT' -Ordinal 10)) | Should Be $true
    }
}
