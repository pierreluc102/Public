# V2
<#
.SYNOPSIS
    Diagnostique la migration de NinjaRMM à Windows Update for Business sur le poste local.
.DESCRIPTION
    Exécuter sous Windows PowerShell 5.1 x64 en administrateur ou sous SYSTEM.
    Lance un scan en ligne sur la source configurée et enregistre un rapport JSON local.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw 'Exécuter dans Windows PowerShell 64 bits.'
}
$historyWindowDays = 30
$sinceUtc = [datetime]::UtcNow.AddDays(-$historyWindowDays)
$scanTimeoutSeconds = 180

Write-Output ''
Write-Output "WINDOWS UPDATE | $env:COMPUTERNAME | Diagnostic WUfB V2"
Write-Output '======================================================'
Write-Output '[1/2] Collecte des stratégies, de l''historique et des événements...'

$issues = New-Object 'System.Collections.Generic.List[object]'
$findings = New-Object 'System.Collections.Generic.List[object]'
$cloudServices = @{
    '9482f4b4-e343-43b6-b170-9a65bc822c77' = 'WindowsUpdate'
    '7971f918-a847-4430-9279-4a52d1efe18d' = 'MicrosoftUpdate'
}
$updateClasses = 'Feature','Quality','Driver','Other'
$sourceKeys = @($updateClasses | ForEach-Object { "SetPolicyDrivenUpdateSourceFor$($_)Updates" })
$resultNames = 'NotStarted','InProgress','Succeeded','SucceededWithErrors','Failed','Aborted'
$ringExpected = [ordered]@{
    AllowAutoUpdate = 1
    AllowMUUpdateService = 1
    ExcludeWUDriversInQualityUpdate = 0
    DeferQualityUpdatesPeriodInDays = 3
    DeferFeatureUpdatesPeriodInDays = 30
    ConfigureFeatureUpdateUninstallPeriod = 60
    ActiveHoursStart = 8
    ActiveHoursEnd = 15
    SetDisablePauseUXAccess = 1
    SetDisableUXWUAccess = 1
    UpdateNotificationLevel = 0
    ConfigureDeadlineForQualityUpdates = 1
    ConfigureDeadlineForFeatureUpdates = 15
    ConfigureDeadlineGracePeriod = 3
}

function Format-HResult($Code) {
    if ($null -eq $Code -or "$Code" -eq '') { return }
    if ("$Code" -match '^0x[0-9a-f]{1,8}$') {
        return ('0x{0:X8}' -f [Convert]::ToUInt32("$Code".Substring(2),16))
    }
    $number = 0L
    if ([long]::TryParse("$Code",[ref]$number) -and $number -ge -2147483648 -and $number -le 4294967295) {
        return ('0x{0:X8}' -f ($number -band 4294967295L))
    }
}

function Add-Issue([string]$Check, $Record) {
    $exception = $Record.Exception
    while ($exception.InnerException) { $exception = $exception.InnerException }
    $issues.Add([pscustomobject]@{
        Check = $Check
        ErrorId = ($Record.FullyQualifiedErrorId -split ',')[0]
        HResult = if ($Record.FullyQualifiedErrorId -match 'HRESULT (0x[0-9A-F]{8})') { Format-HResult $Matches[1] }
            else { Format-HResult $exception.HResult }
    })
}

function Add-Finding([string]$Code, [string]$Why) {
    $findings.Add([pscustomobject]@{ Code = $Code; Why = $Why })
}

function Read-Registry([string]$Path, [string[]]$Names) {
    $values = @{}
    try {
        $key = Get-Item -LiteralPath $Path
        $existing = $key.GetValueNames()
        foreach ($name in $Names) {
            if ($name -notin $existing) { continue }
            $value = $key.GetValue($name)
            if ($name -in 'WUServer','WUStatusServer','UpdateServiceUrl','UpdateServiceUrlAlternate') {
                if ([string]::IsNullOrWhiteSpace([string]$value)) { continue }
                $uri = $null
                $value = if ([uri]::TryCreate([string]$value,[UriKind]::Absolute,[ref]$uri) -and
                             $uri.Scheme -in 'https','http' -and $uri.Host) {
                    '{0}://{1}:{2}' -f $uri.Scheme,$uri.Host,$uri.Port
                } else { '<configured>' }
            }
            $values[$name] = $value
        }
        $state = 'Present'
    } catch [System.Management.Automation.ItemNotFoundException] {
        $state = 'Absent'
    } catch {
        $state = 'Error'
        Add-Issue $Path $_
    }
    [pscustomobject]@{ Path = $Path; State = $state; Values = $values }
}

function Get-KB([string]$Title) {
    [regex]::Matches($Title,'(?i)\bKB\d{6,8}\b') | ForEach-Object { $_.Value.ToUpperInvariant() } |
        Select-Object -Unique
}

function Get-UpdateKind([string]$Title) {
    # Match classic English/French OS titles and simplified Windows titles carrying an OS build.
    if ($Title -match '\.NET|Defender|Office|Visual Studio|Servicing Stack|pile de maintenance|Dynamic Update|mise . jour dynamique|Safe OS|malicious software|logiciels malveillants') {
        return 'Other'
    }
    if ($Title -match '\bWindows (10|11)\b.*\b(2\dH[12])\b' -and $Title -notmatch '\bKB\d{6,8}\b|cumulativ') {
        return 'Feature'
    }
    if ($Title -match '\bKB\d{6,8}\b' -and
        ($Title -match '\bWindows (10|11)\b' -or $Title -match '\(\d{5}\.\d{2,6}\)') -and
        $Title -match 'cumulativ|security update|s.curit.|preview update|aper.u|monthly rollup|hotpatch') {
        return 'OSQuality'
    }
    return 'OtherOrUnclassified'
}

function Get-WuaDate($Value) {
    if ($Value -and ([datetime]$Value).Year -ge 2000) {
        [datetime]::SpecifyKind([datetime]$Value,[DateTimeKind]::Utc)
    }
}

function Get-ServiceSource([string]$Id) {
    $lookup = $Id.Trim().Trim('{}').ToLowerInvariant()
    if ($cloudServices.ContainsKey($lookup)) { return $cloudServices[$lookup] }
    return 'Unknown'
}

function Get-Reason([string]$Code) {
    switch ($Code) {
        '0x80070422' { 'Service désactivé. Vérifier Services et la stratégie de démarrage.' }
        '0x80240025' { 'Accès désactivé par stratégie. Vérifier les réglages Windows Update et le Computer RSoP.' }
        '0x8024002E' { 'Accès au service non géré bloqué. Vérifier la source du scan et la stratégie d''accès Internet.' }
        '0x8024002F' { 'Appel WUA annulé par DisableWindowsUpdateAccess. Vérifier l''historique de recherche automatique.' }
        '0x8024402C' { 'Impossible de résoudre le nom du proxy ou du serveur de mises à jour.' }
        '0x8024401C' { 'Délai de réponse du serveur de mises à jour ou du proxy dépassé (HTTP 408).' }
        '0x80244022' { 'Serveur de mises à jour ou proxy indisponible (HTTP 503).' }
        '0x80244017' { 'Accès refusé par le serveur de mises à jour ou le proxy (HTTP 401).' }
        '0x80072EE2' { 'Délai de connexion dépassé. Vérifier les endpoints Windows Update et le proxy système.' }
        '0x80072EFD' { 'Connexion impossible. Vérifier le serveur de mises à jour, le proxy et le réseau.' }
        '0x80072F8F' { 'Échec de connexion sécurisée. Vérifier l''heure, les certificats et l''inspection TLS.' }
        '0x80070070' { 'Espace disque insuffisant.' }
        default { 'Vérifier le HRESULT Windows Update et les détails de l''événement.' }
    }
}

$baseWindows = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate'
$basePolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$ringKeys = @($ringExpected.Keys)
$policyKeys = $ringKeys + $sourceKeys + @(
    'BranchReadinessLevel','ConfigureDeadlineGracePeriodForFeatureUpdates',
    'ConfigureDeadlineNoAutoReboot','ConfigureDeadlineNoAutoRebootForQualityUpdates',
    'ConfigureDeadlineNoAutoRebootForFeatureUpdates','PauseQualityUpdatesStartTime','PauseFeatureUpdatesStartTime',
    'PauseQualityUpdates','PauseFeatureUpdates','TargetReleaseVersion','TargetReleaseVersionInfo','ProductVersion',
    'DisableWUfBSafeguards','UpdateServiceUrl','UpdateServiceUrlAlternate'
)
$mdmKeys = $policyKeys + @($policyKeys | ForEach-Object { "$($_)_WinningProvider" })
$mdm = Read-Registry 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update' $mdmKeys
$policy = Read-Registry $basePolicy ($policyKeys + @(
    'WUServer','WUStatusServer','DoNotConnectToWindowsUpdateInternetLocations','DisableWindowsUpdateAccess',
    'DisableUXWUAccess','DisableDualScan','UseUpdateClassPolicySource','SetComplianceDeadline'
))
$au = Read-Registry "$basePolicy\AU" @('UseWUServer','UseUpdateClassPolicySource','NoAutoUpdate','AUOptions')
$runtime = Read-Registry 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\PolicyState' ($policyKeys + @(
    'UseUpdateClassPolicySource','IsWUfBDualScanActive','IsDeferralIsActive','PausedQualityStatus',
    'PausedFeatureStatus','PausedQualityDate','PausedFeatureDate'
))
$ux = Read-Registry "$baseWindows\UX\Settings" @(
    'PauseUpdatesExpiryTime','PauseQualityUpdatesStartTime','PauseQualityUpdatesEndTime',
    'PauseFeatureUpdatesStartTime','PauseFeatureUpdatesEndTime','ActiveHoursStart','ActiveHoursEnd'
)
$telemetry = Read-Registry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' @('AllowTelemetry')
$telemetryMdm = Read-Registry 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\System' @('AllowTelemetry')
$os = (Read-Registry 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' @('EditionID','DisplayVersion','CurrentBuildNumber','UBR','InstallationType')).Values
$build = if ($os.ContainsKey('CurrentBuildNumber') -and $os.ContainsKey('UBR')) { '{0}.{1}' -f $os.CurrentBuildNumber,$os.UBR }
$buildDisplay = if ($build) { "build $build" }
$windowsDisplay = @($os.DisplayVersion; $buildDisplay; $os.EditionID) | Where-Object { $_ }
if ($windowsDisplay) { Write-Output ("      Windows {0}" -f ($windowsDisplay -join " | ")) }
$ringChecks = @(foreach ($name in $ringKeys) {
    $state = if ($mdm.State -eq 'Error') { 'Unavailable' }
        elseif (-not $mdm.Values.ContainsKey($name)) { 'Missing' }
        elseif ("$($mdm.Values[$name])" -eq "$($ringExpected[$name])") { 'Match' }
        else { 'Different' }
    [pscustomobject]@{ Setting = $name; Expected = $ringExpected[$name]; PolicyManager = $mdm.Values[$name]; State = $state }
})
$ringMatches = @($ringChecks | Where-Object State -eq 'Match').Count
if ($ringMatches -lt $ringKeys.Count) {
    Add-Finding 'RingValuesToVerify' "Vérifier les affectations du ring Production et les stratégies concurrentes."
}

$services = @()
try {
    $filter = "Name='wuauserv' OR Name='UsoSvc' OR Name='BITS' OR Name='WaaSMedicSvc' OR Name='DoSvc' OR Name='wlidsvc' OR Name='DiagTrack' OR Name LIKE '%Ninja%' OR DisplayName LIKE '%Ninja%'"
    $services = @(Get-CimInstance -ClassName Win32_Service -Filter $filter | Select-Object Name,DisplayName,State,StartMode)
} catch { Add-Issue 'WindowsServices' $_ }
foreach ($service in $services | Where-Object { $_.Name -in 'wuauserv','UsoSvc' -and $_.StartMode -eq 'Disabled' }) {
    Add-Finding 'CoreServiceDisabled' "$($service.Name) est désactivé. Vérifier la stratégie ou le logiciel qui définit son démarrage."
}
if ($services | Where-Object { $_.Name -eq 'wlidsvc' -and $_.StartMode -eq 'Disabled' }) {
    Add-Finding 'FeatureOfferServiceDisabled' 'Microsoft Account Sign-in Assistant (wlidsvc) est désactivé. Cela peut empêcher les offres Feature.'
}
if ($services | Where-Object { $_.Name -eq 'DiagTrack' -and $_.StartMode -eq 'Disabled' }) {
    Add-Finding 'DiagnosticServiceDisabled' 'DiagTrack est désactivé. Vérifier les prérequis des rapports cloud.'
}
if ($services | Where-Object { $_.Name -match 'Ninja' -or $_.DisplayName -match 'Ninja' }) {
    Add-Finding 'NinjaServicePresent' 'Un service Ninja est présent. Vérifier le mode Windows Patches effectif et les automatisations.'
}

$rsop = @()
try {
    $rsop = @(Get-CimInstance -Namespace 'root\RSOP\Computer' -ClassName RSOP_RegistryPolicySetting -Filter "registryKey LIKE '%WindowsUpdate%'" |
        Select-Object registryKey,valueName,GPOID,precedence)
} catch { Add-Issue 'ComputerRSoP' $_ }

$wsusConfigured = $au.Values.UseWUServer -eq 1 -and $policy.Values.WUServer
if ($wsusConfigured -or $mdm.Values.UpdateServiceUrl) {
    Add-Finding 'WSUSConfigured' 'Un serveur de mises à jour intranet est configuré. Vérifier la source par type de mise à jour.'
}
if ($au.Values.UseWUServer -eq 1 -and -not $policy.Values.WUServer -and -not $mdm.Values.UpdateServiceUrl) {
    Add-Finding 'WSUSUrlMissing' 'UseWUServer=1 est présent. Aucune URL WSUS n''a été lue.'
}
$gpoCount = @($sourceKeys | Where-Object { $policy.Values.ContainsKey($_) }).Count
$mdmCount = @($sourceKeys | Where-Object { $mdm.Values.ContainsKey($_) }).Count
if ($au.Values.UseUpdateClassPolicySource -eq 1 -and $gpoCount -lt 4) {
    Add-Finding 'PartialGpoScanSource' "Le réglage GPO de source par classe est activé avec $gpoCount/4 classes configurées."
}
if ($policy.Values.UseUpdateClassPolicySource -eq 1 -and $au.Values.UseUpdateClassPolicySource -ne 1) {
    Add-Finding 'ScanSourceSwitchWrongPath' 'UseUpdateClassPolicySource is set at the WindowsUpdate root. The GPO switch belongs under AU.'
}
if ($mdmCount -in 1,2,3) { Add-Finding 'PartialMdmScanSource' "$mdmCount/4 sources de scan sont configurées dans MDM." }

$sources = [ordered]@{}
foreach ($class in $updateClasses) {
    $name = "SetPolicyDrivenUpdateSourceFor$($class)Updates"
    $resolved = $runtime.Values[$name]
    $source = 'Unknown'
    $basis = 'No conclusive resolved class value'
    if ($runtime.Values.UseUpdateClassPolicySource -eq 1 -and "$resolved" -in '0','1') {
        $source = if ($resolved -eq 0) { 'WindowsUpdate' } else { 'WSUS' }
        $basis = 'Windows Update PolicyState'
    } elseif ($class -in 'Quality','Feature' -and $runtime.Values.IsWUfBDualScanActive -eq 1) {
        $source = 'WindowsUpdate'
        $basis = 'PolicyState.IsWUfBDualScanActive=1'
    } elseif ($wsusConfigured -and [int]$os.CurrentBuildNumber -ge 22000 -and
              $policy.State -ne 'Error' -and $au.State -ne 'Error' -and $mdm.State -ne 'Error' -and $runtime.State -ne 'Error' -and
              $runtime.Values.UseUpdateClassPolicySource -ne 1 -and $au.Values.UseUpdateClassPolicySource -ne 1 -and $mdmCount -eq 0) {
        $source = 'WSUSLikely'
        $basis = 'Windows 11 default with WSUS and no active class policy detected'
    }
    $sources[$class] = [pscustomobject]@{ Source = $source; Basis = $basis; PolicyStateValue = $resolved }
    if ($class -in 'Quality','Feature' -and $source -in 'WSUS','WSUSLikely') {
        Add-Finding "$($class)MayUseWSUS" "La source $class est $source. Vérifier EffectiveScanSources dans le JSON."
    }
}
if ($au.Values.NoAutoUpdate -eq 1 -or $mdm.Values.AllowAutoUpdate -eq 5 -or $runtime.Values.AllowAutoUpdate -eq 5) {
    Add-Finding 'AutomaticUpdatesDisabledSetting' 'Une stratégie désactive les mises à jour automatiques (NoAutoUpdate=1 ou AllowAutoUpdate=5). Vérifier sa priorité.'
}
if ($policy.Values.DoNotConnectToWindowsUpdateInternetLocations -eq 1 -or $policy.Values.DisableWindowsUpdateAccess -eq 1) {
    Add-Finding 'WindowsUpdateAccessPolicy' 'Une stratégie restreint l''accès à Windows Update. Vérifier la source configurée et le HRESULT du scan.'
}
if ($mdm.Values.SetDisableUXWUAccess -eq 1 -or $policy.Values.DisableUXWUAccess -eq 1) {
    Add-Finding 'InteractiveCheckDisabled' 'Le bouton de recherche est désactivé dans Settings conformément au ring Production. Les recherches automatiques restent possibles.'
}
if ($mdm.Values.DeferFeatureUpdatesPeriodInDays -gt 0 -or $policy.Values.DeferFeatureUpdatesPeriodInDays -gt 0) {
    Add-Finding 'FeatureDeferralPresent' 'Le deferral Feature peut retarder l''offre. Vérifier OfferReady, les safeguards et l''admissibilité dans Intune.'
}
if ($policy.Values.TargetReleaseVersion -eq 1 -or $mdm.Values.TargetReleaseVersionInfo -or $mdm.Values.TargetReleaseVersion) {
    Add-Finding 'FeatureTargetPolicyPresent' 'Une version Feature cible est configurée localement. La comparer au déploiement 26H2.'
}
if (($telemetry.Values.ContainsKey('AllowTelemetry') -and $telemetry.Values.AllowTelemetry -eq 0) -or
    ($telemetryMdm.Values.ContainsKey('AllowTelemetry') -and $telemetryMdm.Values.AllowTelemetry -eq 0)) {
    Add-Finding 'DiagnosticDataPolicyZero' 'AllowTelemetry=0 est configuré. Vérifier les prérequis de diagnostic et de rapports cloud.'
}
foreach ($name in 'PauseUpdatesExpiryTime','PauseQualityUpdatesEndTime','PauseFeatureUpdatesEndTime') {
    $date = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse([string]$ux.Values[$name],[ref]$date) -and $date -gt [datetimeoffset]::Now) {
        Add-Finding 'PauseExpiryInFuture' "$name=$($date.ToString('o')). Vérifier la pause correspondante."
    }
}
foreach ($class in 'Quality','Feature') {
    $name = "Pause$($class)UpdatesStartTime"
    foreach ($store in $mdm,$policy) {
        $date = [datetime]::MinValue
        if ([datetime]::TryParse([string]$store.Values[$name],[ref]$date) -and
            $date.Date -le [datetime]::Today -and $date.Date.AddDays(35) -gt [datetime]::Today) {
            Add-Finding 'RecentPausePolicy' "$($store.Path) contient $name=$($date.ToString('yyyy-MM-dd')). Vérifier Pause/Resume."
        }
    }
}

$reboot = [ordered]@{}
foreach ($path in "$baseWindows\Auto Update\RebootRequired",'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
    $reboot[$path] = (Read-Registry $path @()).State
}
$wuaReboot = $null
try { $wuaReboot = (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired }
catch { Add-Issue 'WUA.RebootRequired' $_ }
if ($wuaReboot -or $reboot.Values -contains 'Present') {
    Add-Finding 'RestartPending' 'Windows signale un redémarrage en attente. Comparer le dernier correctif au build après redémarrage.'
}

$lastAutoSearch = $null
$lastAutoInstall = $null
try {
    $auResults = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results
    $lastAutoSearch = Get-WuaDate $auResults.LastSearchSuccessDate
    $lastAutoInstall = Get-WuaDate $auResults.LastInstallationSuccessDate
} catch { Add-Issue 'WUA.AutomaticUpdates.Results' $_ }

$registered = @()
try {
    $wuaServices = (New-Object -ComObject Microsoft.Update.ServiceManager).Services
    $registered = @(for ($i=0; $i -lt $wuaServices.Count; $i++) {
        $item = $wuaServices.Item($i)
        [pscustomobject]@{
            Name = $item.Name; ServiceId = $item.ServiceId; Source = Get-ServiceSource $item.ServiceId
            IsManaged = $item.IsManaged; IsRegisteredWithAU = $item.IsRegisteredWithAU
            IsDefaultAUService = $item.IsDefaultAUService
        }
    })
} catch { Add-Issue 'WUA.RegisteredServices' $_ }


$defaultService = $registered | Where-Object IsDefaultAUService | Select-Object -First 1
if ($defaultService.Source -in 'WindowsUpdate','MicrosoftUpdate' -and $defaultService.IsManaged -eq $false -and
    -not $wsusConfigured -and -not $mdm.Values.UpdateServiceUrl -and $au.Values.UseWUServer -ne 1 -and
    $gpoCount -eq 0 -and $mdmCount -eq 0 -and
    ($mdm,$policy,$au,$runtime | Where-Object State -eq 'Error' | Measure-Object).Count -eq 0) {
    foreach ($class in $updateClasses) {
        if ($sources[$class].Source -eq 'Unknown') {
            $sources[$class].Source = 'WindowsUpdateDefaultLikely'
            $sources[$class].Basis = 'WUA default AU service is Microsoft-hosted with no alternative or class policy detected'
        }
    }
}

$eventRows = @()
$eventLimit = 600
$eventFilter = @{
    LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'
    Id = 19,20,21,25,31,43
    StartTime = $sinceUtc.ToLocalTime()
}
try {
    $eventRows = @(foreach ($event in Get-WinEvent -FilterHashtable $eventFilter -MaxEvents $eventLimit) {
        $xml = [xml]$event.ToXml()
        $fields = @{}
        foreach ($field in $xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
            if ($field.GetAttribute('Name')) { $fields[$field.GetAttribute('Name')] = $field.InnerText }
        }
        $date = $event.TimeCreated.ToUniversalTime()
        if ($date -lt $sinceUtc) { continue }
        $title = [string]$fields['updateTitle']
        [pscustomobject]@{
            DateUtc = $date; Id = $event.Id; RecordId = $event.RecordId
            Title = $title; KB = @(Get-KB $title); Kind = Get-UpdateKind $title
            UpdateId = ([string]$fields['updateGuid']).Trim('{}')
            Revision = $fields['updateRevisionNumber']; ServiceId = $fields['serviceGuid']
            Source = Get-ServiceSource $fields['serviceGuid']; HResult = Format-HResult $fields['errorCode']
        }
    })
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Add-Issue 'WindowsUpdateClient.Operational' $_ }
}

$history = @()
$historyLimit = 1000
$historyTotal = $null
$priorQuality = $null
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $historyTotal = $searcher.GetTotalHistoryCount()
    if ($historyTotal -gt 0) {
        $entries = $searcher.QueryHistory(0,[Math]::Min($historyTotal,$historyLimit))
        $history = @(for ($i=0; $i -lt $entries.Count; $i++) {
            $item = $entries.Item($i)
            $date = Get-WuaDate $item.Date
            if (-not $date) { continue }
            if ($date -lt $sinceUtc) {
                if ($priorQuality -or $item.Operation -ne 1 -or $item.ResultCode -ne 2 -or
                    (Get-UpdateKind $item.Title) -ne 'OSQuality') { continue }
                $priorQuality = [pscustomobject]@{
                    DateUtc = $date; Title = $item.Title; KB = @(Get-KB $item.Title)
                    Client = $item.ClientApplicationID
                }
                continue
            }
            $source = switch ([int]$item.ServerSelection) {
                1 { 'ManagedServer' }
                2 { 'WindowsUpdate' }
                3 { Get-ServiceSource $item.ServiceID }
                default { 'DefaultUnspecified' }
            }
            [pscustomobject]@{
                DateUtc = $date; Title = $item.Title; KB = @(Get-KB $item.Title); Kind = Get-UpdateKind $item.Title
                Operation = [int]$item.Operation; ResultCode = [int]$item.ResultCode
                Result = $resultNames[[int]$item.ResultCode]; HResult = Format-HResult $item.HResult
                Client = $item.ClientApplicationID; Source = $source; ServerSelection = [int]$item.ServerSelection
                UpdateId = ([string]$item.UpdateIdentity.UpdateID).Trim('{}'); Revision = $item.UpdateIdentity.RevisionNumber
            }
        })
    }
} catch { Add-Issue 'WUA.QueryHistory' $_ }
if (($historyTotal -gt $historyLimit -and $history.Count -eq $historyLimit) -or $eventRows.Count -eq $eventLimit) {
    Add-Finding 'EvidenceLimitReached' 'La limite de collecte peut masquer des entrées plus anciennes dans la période.'
}

$qualityHistory = @($history | Where-Object { $_.Kind -eq 'OSQuality' -and $_.Operation -eq 1 })
$qualityEvents = @($eventRows | Where-Object { $_.Id -eq 19 -and $_.Kind -eq 'OSQuality' })
$lastQuality = $qualityHistory | Where-Object ResultCode -eq 2 | Select-Object -First 1
$lastQualityEvent = $qualityEvents | Select-Object -First 1
$cloudHistory = $qualityHistory | Where-Object { $_.ResultCode -eq 2 -and $_.Source -in 'WindowsUpdate','MicrosoftUpdate' } | Select-Object -First 1
$cloudEvent = $qualityEvents | Where-Object { $_.Source -in 'WindowsUpdate','MicrosoftUpdate' } | Select-Object -First 1
$cloudCaller = $null
if ($cloudHistory -and (-not $cloudEvent -or $cloudHistory.DateUtc -ge $cloudEvent.DateUtc)) {
    $cloudCaller = $cloudHistory.Client
} elseif ($cloudEvent -and $cloudEvent.UpdateId -and $cloudEvent.Revision) {
    $correlated = $qualityHistory | Where-Object {
        $_.ResultCode -eq 2 -and $_.UpdateId -eq $cloudEvent.UpdateId -and "$($_.Revision)" -eq "$($cloudEvent.Revision)" -and
        [Math]::Abs(($_.DateUtc - $cloudEvent.DateUtc).TotalMinutes) -le 10
    } | Sort-Object { [Math]::Abs(($_.DateUtc - $cloudEvent.DateUtc).TotalSeconds) } | Select-Object -First 1
    if ($correlated) { $cloudCaller = $correlated.Client }
}
$installStatus = if ($cloudHistory -or $cloudEvent) { 'CloudOSQualityInstallObserved' }
    elseif ($lastQuality -or $lastQualityEvent) { 'OSQualityInstallObserved_SourceUnconfirmedOrManaged' }
    else { 'NoOSQualityInstallEvidenceInWindow' }
if ($cloudCaller -match 'Ninja') {
    Add-Finding 'NinjaCallerForCloudInstall' 'L''historique associe Ninja à une installation cloud. Vérifier sa stratégie et ses automatisations.'
}
$lastScanError = $eventRows | Where-Object Id -eq 25 | Select-Object -First 1
if ($lastScanError -and (-not $lastAutoSearch -or $lastScanError.DateUtc -gt $lastAutoSearch)) {
    Add-Finding 'RecentScanError' ("{0} le {1:o}. {2}" -f $lastScanError.HResult,$lastScanError.DateUtc,(Get-Reason $lastScanError.HResult))
}
$installErrors = @($qualityHistory | Group-Object UpdateId | ForEach-Object {
    $newest = $_.Group | Select-Object -First 1
    if ($newest.ResultCode -in 3,4,5) { $newest }
} | Sort-Object DateUtc -Descending | Select-Object -First 5)
$failureEvents = @($eventRows | Where-Object { $_.Id -in 20,31 -and $_.Kind -eq 'OSQuality' } | ForEach-Object {
    $failure = $_
    $laterHistory = $qualityHistory | Where-Object { $_.UpdateId -and $_.UpdateId -eq $failure.UpdateId -and $_.ResultCode -eq 2 -and $_.DateUtc -ge $failure.DateUtc } | Select-Object -First 1
    $laterEvent = $qualityEvents | Where-Object { $_.UpdateId -and $_.UpdateId -eq $failure.UpdateId -and $_.DateUtc -ge $failure.DateUtc } | Select-Object -First 1
    if (-not $laterHistory -and -not $laterEvent) { $failure }
} | Select-Object -First 5)
$newestError = @($installErrors; $failureEvents) | Sort-Object DateUtc -Descending | Select-Object -First 1
if ($newestError) {
    Add-Finding 'OSQualityDownloadOrInstallError' ("{0} {1}. {2}" -f ($newestError.KB -join ','),$newestError.HResult,(Get-Reason $newestError.HResult))
}
if (-not $lastAutoSearch -or $lastAutoSearch -lt $sinceUtc) {
    Add-Finding 'NoAutomaticSearchSuccessInWindow' 'Aucune recherche automatique réussie n''est datée dans la période observée.'
}

$scanResult = [ordered]@{
    Status = 'NoResult'; RequestedServer = 'DefaultConfiguredService'; ResultCode = $null
    SoftwareOffers = $null; OSQualityOffers = $null; FeatureOffers = $null; HResult = $null; Warnings = @(); Updates = @()
}
Write-Output "[2/2] Scan en ligne sur la source configurée (attente maximale de $scanTimeoutSeconds s)..."
$job = $null
try {
    $job = Start-Job -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        try {
            $session = New-Object -ComObject Microsoft.Update.Session
            $session.ClientApplicationID = 'WUfB-EndpointDiagnostic'
            $search = $session.CreateUpdateSearcher()
            $search.ServerSelection = 0
            $search.Online = $true
            $response = $search.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
            $warnings = @(for ($i=0; $i -lt $response.Warnings.Count; $i++) { $response.Warnings.Item($i).HResult })
            $updates = @(for ($i=0; $i -lt $response.Updates.Count; $i++) {
                $update = $response.Updates.Item($i)
                [pscustomobject]@{ Title = $update.Title; Downloaded = $update.IsDownloaded; RebootRequired = $update.RebootRequired }
            })
            [pscustomobject]@{ ResultCode = [int]$response.ResultCode; Warnings = $warnings; Updates = $updates; HResult = $null }
        } catch {
            $exception = $_.Exception
            while ($exception.InnerException) { $exception = $exception.InnerException }
            [pscustomobject]@{ ResultCode = $null; Warnings = @(); Updates = @(); HResult = $exception.HResult }
        }
    }
    if (Wait-Job -Job $job -Timeout $scanTimeoutSeconds) {
        $result = Receive-Job -Job $job
        if ($result) {
            $scanResult.ResultCode = $result.ResultCode
            $scanResult.HResult = Format-HResult $result.HResult
            $scanResult.Status = if ($null -eq $result.ResultCode) { 'Failed' } else { $resultNames[$result.ResultCode] }
            $scanResult.Warnings = @($result.Warnings | ForEach-Object { Format-HResult $_ })
            if ($result.ResultCode -in 2,3) {
                $scanResult.Updates = @(foreach ($offer in $result.Updates) {
                    [pscustomobject]@{
                        Title = $offer.Title; KB = @(Get-KB $offer.Title); Kind = Get-UpdateKind $offer.Title
                        Downloaded = $offer.Downloaded; RebootRequired = $offer.RebootRequired
                    }
                })
                $scanResult.SoftwareOffers = $scanResult.Updates.Count
                $scanResult.OSQualityOffers = @($scanResult.Updates | Where-Object Kind -eq 'OSQuality').Count
                $scanResult.FeatureOffers = @($scanResult.Updates | Where-Object Kind -eq 'Feature').Count
            }
        } else { $scanResult.Status = 'NoResult' }
    } else { $scanResult.Status = 'TimedOut' }
} catch {
    $scanResult.Status = 'CollectionError'
    Add-Issue 'WUA.OnlineSearchJob' $_
} finally {
    if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
}
if ($scanResult.Status -eq 'Succeeded' -and $scanResult.OSQualityOffers -gt 0) {
    Add-Finding 'OSQualityOffered' 'Un correctif Windows est offert. Vérifier son installation automatique lors d''une prochaine collecte.'
} elseif ($scanResult.Status -eq 'Succeeded') {
    Add-Finding 'NoOSQualityOffer' 'Aucun correctif Windows offert. Comparer le build au niveau attendu et vérifier l''offre Intune si le poste est en retard.'
} else {
    $code = @($scanResult.HResult; $scanResult.Warnings) | Where-Object { $_ } | Select-Object -First 1
    $detail = if ($code) { "$code. $(Get-Reason $code)" } else { 'Vérifier les détails du scan et les événements WindowsUpdateClient.' }
    Add-Finding 'DiagnosticScanIncomplete' "Scan WUA sur la source configurée : $detail"
}

foreach ($entry in @($history; $eventRows; $priorQuality)) {
    if ($entry) { $entry.DateUtc = $entry.DateUtc.ToString('o') }
}

$lastAutoSearchText = if ($lastAutoSearch) { $lastAutoSearch.ToString('o') }
$lastAutoInstallText = if ($lastAutoInstall) { $lastAutoInstall.ToString('o') }
$report = [ordered]@{
    ScriptVersion = 2; Device = $env:COMPUTERNAME; CollectedAtUtc = [datetime]::UtcNow.ToString('o')
    SinceUtc = $sinceUtc.ToString('o'); ExplicitCutover = $false; HistoryWindowDays = $historyWindowDays
    OS = $os; OSBuild = $build
    Summary = [ordered]@{
        InstallEvidence = $installStatus; QualitySource = $sources.Quality.Source; FeatureSource = $sources.Feature.Source
        ProductionRingMatches = "$ringMatches/$($ringKeys.Count)"
        LastAutomaticSearchSuccessUtc = $lastAutoSearchText; LastAutomaticAnyInstallSuccessUtc = $lastAutoInstallText
        LastOSQualityHistory = $lastQuality; LastOSQualityEvent = $lastQualityEvent
        CloudOSQualityHistory = $cloudHistory; CloudOSQualityEvent = $cloudEvent; CloudInstallCaller = $cloudCaller
        RebootRequiredByWUA = $wuaReboot; DiagnosticScanStatus = $scanResult.Status
    }
    Findings = @($findings.ToArray()); CollectionIssues = @($issues.ToArray()); RingComparison = $ringChecks
    Registries = @($mdm,$policy,$au,$runtime,$ux,$telemetry,$telemetryMdm)
    EffectiveScanSources = $sources; WindowsServices = $services; ComputerRSoP = $rsop
    RegisteredUpdateServices = $registered; RebootMarkers = $reboot
    LastScanError = $lastScanError; RecentQualityInstallErrors = $installErrors; RecentQualityFailureEvents = $failureEvents
    WuaHistoryTotal = $historyTotal; WuaHistoryLimit = $historyLimit; EventLimit = $eventLimit
    History = $history; Events = $eventRows; DiagnosticScan = $scanResult
    LastPriorOSQualityHistory = $priorQuality
}
function Format-LocalDate($UtcDate) {
    if (-not $UtcDate) { return 'Aucune date observée' }
    ([datetimeoffset]$UtcDate).ToLocalTime().ToString('yyyy-MM-dd HH:mm zzz')
}

function Format-ScanSource([string]$Source) {
    switch ($Source) {
        'WindowsUpdate' { 'Windows Update' }
        'MicrosoftUpdate' { 'Microsoft Update' }
        'WindowsUpdateDefaultLikely' { 'Windows Update ou Microsoft Update (probable)' }
        'WSUSLikely' { 'WSUS (probable)' }
        'ManagedServer' { 'Serveur géré (WSUS ou équivalent)' }
        'WSUS' { 'WSUS' }
        default { 'Indéterminée' }
    }
}

$scanLabel = switch ($scanResult.Status) {
    'Succeeded' { 'Réussi' }
    'SucceededWithErrors' { 'Partiel, erreurs signalées' }
    'TimedOut' { "Délai de $scanTimeoutSeconds s dépassé" }
    'CollectionError' { 'Erreur de collecte' }
    'NoResult' { 'Aucun résultat renvoyé' }
    'Aborted' { 'Interrompu' }
    default { "Échec ($($scanResult.Status))" }
}
$installLabel = switch ($installStatus) {
    'CloudOSQualityInstallObserved' { 'Correctif Windows installé depuis le cloud Microsoft' }
    'OSQualityInstallObserved_SourceUnconfirmedOrManaged' { 'Correctif Windows installé, source gérée ou indéterminée' }
    default { "Aucune installation de correctif Windows observée sur $historyWindowDays jours" }
}
$bootLabel = if ($wuaReboot -or $reboot.Values -contains 'Present') { 'En attente' }
    elseif ($null -eq $wuaReboot -or $reboot.Values -contains 'Error') { 'Indéterminé' }
    else { 'Aucun redémarrage signalé' }

Write-Output ''
Write-Output 'RÉSULTAT DU SCAN'
Write-Output ("  Statut             : {0}" -f $scanLabel)
Write-Output ("  Source Quality     : {0}" -f (Format-ScanSource $sources.Quality.Source))
Write-Output ("  Source Feature     : {0}" -f (Format-ScanSource $sources.Feature.Source))
if ($null -ne $scanResult.SoftwareOffers) {
    Write-Output ("  Offres trouvées    : {0} Quality Windows | {1} Feature | total {2}" -f $scanResult.OSQualityOffers,$scanResult.FeatureOffers,$scanResult.SoftwareOffers)
    $osOffers = @($scanResult.Updates | Where-Object { $_.Kind -in 'OSQuality','Feature' })
    foreach ($offer in $osOffers | Select-Object -First 5) {
        Write-Output ("    - {0}" -f $offer.Title)
    }
    if ($osOffers.Count -gt 5) {
        Write-Output ("    + {0} autre(s) dans le JSON" -f ($osOffers.Count - 5))
    }
}

Write-Output ''
Write-Output 'INSTALLATION ET STRATÉGIES'
Write-Output ("  Historique         : {0} jours, depuis {1}" -f $historyWindowDays,(Format-LocalDate $sinceUtc))
Write-Output ("  Installation       : {0}" -f $installLabel)
$latestQuality = @($lastQuality; $lastQualityEvent) | Where-Object { $_ } | Sort-Object DateUtc -Descending | Select-Object -First 1
$lastRecordedQuality = if ($latestQuality) { $latestQuality } else { $priorQuality }
if ($lastRecordedQuality) {
    $label = if ($latestQuality) { 'Dernier correctif' } else { 'Avant la période' }
    Write-Output ("  {0,-19}: {1} | {2}" -f $label,($lastRecordedQuality.KB -join ', '),(Format-LocalDate $lastRecordedQuality.DateUtc))
}
$latestCloud = @($cloudHistory; $cloudEvent) | Where-Object { $_ } | Sort-Object DateUtc -Descending | Select-Object -First 1
if ($latestCloud) {
    Write-Output ("  Dernier KB cloud   : {0} | {1} | {2}" -f ($latestCloud.KB -join ', '),(Format-LocalDate $latestCloud.DateUtc),(Format-ScanSource $latestCloud.Source))
    if ($cloudCaller) { Write-Output ("  Processus appelant : {0}" -f $cloudCaller) }
}
Write-Output ("  Dernier scan auto  : {0}" -f (Format-LocalDate $lastAutoSearch))
Write-Output ("  Ring Production    : {0}/{1} réglages comparés concordent" -f $ringMatches,$ringKeys.Count)
Write-Output ("  Redémarrage        : {0}" -f $bootLabel)
if ($mdm.Values.SetDisableUXWUAccess -eq 1 -or $policy.Values.DisableUXWUAccess -eq 1) {
    Write-Output '  Bouton de scan     : Désactivé dans Settings par stratégie'
}

Write-Output ''
Write-Output 'POINTS À VÉRIFIER'
$actionable = @($findings | Where-Object Code -ne 'InteractiveCheckDisabled')
if ($actionable.Count -eq 0 -and $issues.Count -eq 0) {
    Write-Output '  Aucun point signalé par cette collecte.'
}
foreach ($finding in $actionable) { Write-Output ("  - {0}" -f $finding.Why) }
foreach ($issue in $issues) {
    Write-Output ("  - Collecte incomplète : {0} [{1}] {2}" -f $issue.Check,$issue.ErrorId,$issue.HResult)
}
Write-Output ''

$directory = Join-Path $env:ProgramData 'WUfB-Diagnostics'
$reportName = 'WUfB-{0}-{1}-{2}.json' -f $env:COMPUTERNAME,[datetime]::UtcNow.ToString('yyyyMMdd-HHmmss'),[guid]::NewGuid().ToString('N').Substring(0,8)
$reportPath = Join-Path $directory $reportName
try {
    $null = [IO.Directory]::CreateDirectory($directory)
    $report | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $reportPath -Encoding UTF8
} catch {
    throw ("Impossible d'enregistrer le rapport JSON dans {0} ({1})." -f $directory,(Format-HResult $_.Exception.HResult))
}
Write-Output ("Rapport JSON : {0}" -f $reportPath)
