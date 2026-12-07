# Windows Update diagnostics

## Comprehensive read-only collector (new)

Use [Get-WindowsUpdateDiagnostics.ps1](Get-WindowsUpdateDiagnostics.ps1) locally
on the affected Windows device, as administrator in **Windows PowerShell 5.1
Desktop x64**, including ISE. No arguments or external modules are needed.
The host, execution identity, runtime and local/UTC time print before collection
or a runtime guard failure. **There are no user-supplied parameters**: verify the
displayed host is the intended device. The script does **not** search/scan, download,
install, change settings/services/tasks, contact cloud APIs or reboot.

```powershell
.\Get-WindowsUpdateDiagnostics.ps1
```

Default output: a unique `WU-<time>-<id>` directory beneath
`%ProgramData%\WindowsUpdateDiagnostics`, containing **Summary.txt**, **Report.json**
and **Diagnostics.zip**. The ZIP includes only those first two files. Exact paths
print at completion. **Attach the standalone Report.json for analysis** (the ZIP
is optional for sharing). JSON is read back and checked in PowerShell before
archiving. A stage progress bar is cleared in `finally`, including failures;
the console shows concise collection statuses/counts rather than a raw dump.
Report/ZIP write failure throws explicitly; partial files
are retained and their directory prints. There is no fallback to another path.
Collection success is **not** a health/compliance verdict. Review `CollectionIssues`
and section statuses; missing, denied, timed-out and truncated evidence is explicit.
ISE remains open on failure (no script-level `exit`).

### Private output boundary

The root is resolved from Windows' **CommonApplicationData known folder**, not
an arbitrary environment override, and must be on a fixed local volume.
New root and run directories are created with a protected (non-inherited) DACL:
**SYSTEM and BUILTIN\Administrators only, FullControl**, inherited by their child
files/directories. The directory owner is BUILTIN\Administrators. The caller is
already required to be elevated/SYSTEM, so no additional per-user ACE is needed.

An existing root is accepted only with the recognized protected private DACL
and SYSTEM/Administrators ownership. Extra readers, inherited rules, deny/custom
rules, unexpected owners and reparse points are rejected. Ancestors are checked
from the volume root downward for trusted ownership (SYSTEM, Administrators or
TrustedInstaller), non-reparse state and no applicable untrusted write/delete/
permission-control allow grants. ProgramData's ordinary create-subdirectory
permission alone is permitted: creation supplies the protected DACL atomically.
Custom/unrecognized ancestor permissions can conservatively stop collection.

Native directory handles open the entry itself (not a junction target), read
attributes and security from that same handle, and stay open without delete
sharing through report creation. This prevents path substitution during the run.
The small P/Invoke layer is emitted in memory; no compiler/source/DLL scratch
files, downloads or execution-policy overrides are used. Workers use in-memory
redirected streams, not scratch files. All diagnostic files are in the verified
private run directory. Handles are released in `finally`.

**No existing ACL is repaired or rewritten.** An old inherited/public output
folder, inaccessible/custom path or failed native check stops before collection,
with a concise error. Resolving such a folder requires a separate authorized
operator action; there is no alternate-path fallback. This protects against
ordinary-user path control, not malicious SYSTEM/administrator activity.
Native handle/ACL behavior remains untested at runtime on this author host.

### Coverage and limits

- All values in bounded local legacy HKLM/HKCU WindowsUpdate/AU policy trees;
  update-related PolicyManager current device/user and provider areas, including
  winning-provider references; UpdatePolicy PolicyState/Settings/GPCache,
  WindowsUpdate UX/Auto Update and bounded Orchestrator state. HKCU belongs to the
  actual execution identity, **not necessarily the signed-in user**; SYSTEM HKCU
  is SYSTEM. Provider/current container enumeration and each subtree are capped.
- Derived known-name Update CSP OMA-URI mappings include materialized values, paths and
  winning providers. They do **not** identify original Intune Custom profiles,
  friendly names, assignments, OS applicability or the process that wrote a value.
  Other registry metadata remains raw safe evidence, not an invented CSP URI. MDM bridge
  Update configuration/result classes and filtered computer RSoP/GPO references
  add local origin clues. Admin bridge visibility can differ from SYSTEM.
- OS edition/build/UBR/display version, last boot/uptime, CPU, TPM, Secure Boot;
  installed KB inventory (QFE, not exhaustive), reboot evidence, registered WUA
  services and up to 1,000 local history entries within 30 days. History retention
  and caps can cover less than 30 days. Feature, Quality, Defender, .NET, Driver
  and Other are separate title-based classifications, not cloud policy identities.
  Build/UBR/KB evidence does not establish "latest" without a release reference.
  Historical failures and later successes remain individual timestamped records;
  no retained events does not prove healthy, stale or failed patching.
- Update/BITS/USO/WaaSMedic/DoSvc/IME/Ninja/ConfigMgr service metadata and relevant
  task metadata, without raw task arguments, scripts, process/service command
  lines or credentials. Task arguments are represented only by SHA-256.
  Ninja version/path/log **metadata only**, never full logs/configs. Presence is
  not patch-management ownership. Known reset backup metadata beneath
  `%SystemRoot%\Logs\WUfB-Reset-*` is not proof of success; the inspected reset
  version has no durable success marker. Its script is not executed or changed.
- Bounded recent WU/USO/MDM/GroupPolicy/Setup events and the last 128 KiB/200 lines
  of ReportingEvents. MDM messages export only update-related OMA-URI references,
  **not payloads**. Events examine the newest 150 per channel; a saturated MDM
  channel can hide older update events. Raw timestamps/source pointers remain.
- `USOPolicyDecisions` streams
  `%ProgramData%\USOShared\Logs\System\UpdateSessionOrchestration*.etl` discovery,
  retaining only the top three candidates in memory. Discovery stops at
  **256 candidates or five seconds**, with the shared sampling clock started
  before enumeration. Only the retained three are sorted. Capping, timeout or
  discovery error makes `NewestGlobalKnown=false`, marks partial/truncated
  evidence and selects newest **among examined candidates only**, never claims
  a globally newest sample. A blocked individual filesystem call is bounded
  by the outer 35-second worker timeout. The selected files are sampled
  at most 32 MiB/file and the **first 300 oldest-first records/file**, with a
  25-second internal budget inside the 35-second worker. At most 60 signal rows,
  eight properties/record and 8 KiB/decoded payload are considered. Only
  `Policy AutoUpdate Disabled(...)=...`, `Start scan` and `Start action` tokens
  are exported, with original event time, provider/event/activity, file and
  record/ordinal pointers. Message/property UTF-16/hex fallback is best effort;
  inaccessible, unsupported, oversized and truncated reads are explicit.
  This is **not a full ETL decoder or a latest-event guarantee**. The newest
  file's write time is not event freshness. Identical timestamp/provider/event/
  activity/span signals are deduplicated across files (first source retained,
  duplicate count preserved); missing-time records are not cross-file deduplicated.
- `ResetMarkers` reads only a UTF-8 tail of the last 128 KiB/1,000 lines of the known IME
  `AgentExecutor.log`, returning at most 30 narrowly allowlisted own-reset
  header/MDM-summary/deletion-result text matches and raw CMTrace date/time.
  It does not export full script/log output, assume a time zone, or prove
  execution/success from a literal match (script text can appear in the log).
  Backup/deletion evidence is not proof update orchestration recovered.
  No post-reset recurrence or cross-device reset correlation is computed.
- Legacy disable, WSUS, per-class source and pause inputs, differing same-name
  values and disabled services produce evidence-backed review findings. There
  is no automatic blame assignment, naive AUOptions/CSP code comparison or
  missing-value-equals-healthy default.

Each external reader runs in an owned Windows PowerShell child process with a
35-second timeout; only that process is stopped on timeout. No execution-policy
override is used. Registry reads use bounded direct local access, not workers.
Per-root caps/depth and truncation appear in JSON; binaries/protected values are
omitted, strings and multi-strings capped, credential-like values redacted.
This is comprehensive **locally readable update-related evidence**, not literally
every possible setting or exhaustive cloud state. No Intune/Ninja cloud login,
cached-offer search, enrollment/OMADM/certificate export, whole-corpus ETL conversion,
diagnostic CAB extraction or arbitrary whole-system dump is performed.

Reports may still contain internal hostnames, user identity/SIDs, provider/GPO IDs
and update history. Protect them as internal diagnostics and review before sharing;
redaction is best effort, not a guarantee of anonymous output.

### Quality troubleshooting and deadlines

Compare current build/UBR, installed KBs, **Quality** history, source-policy
inputs, failures/later successes and collection gaps. A pending Feature update
is not by itself a missing Quality update. "Restart pending" means installation
awaits restart, not download deferred until the displayed date.

Deferral/availability, Feature deadline, Quality deadline and restart grace are
distinct. Required/ImmediateStart means availability, not immediate forced reboot.
The JSON separates Feature, Quality and shared/legacy deadline inputs, including
split grace/no-auto-reboot settings and locally materialized timestamps. No
deadline is calculated: authoritative per-update first discovery/restart
timestamps and applicable semantics are not established. For applicable Windows
11 22H2+ policies, Microsoft documents the later of discovery + class deadline
and restart-required + class grace; **do not simply add deadline + grace**.
Earlier versions differ.

Sources: [Microsoft deadline semantics](https://learn.microsoft.com/en-us/windows/deployment/update/wufb-compliancedeadlines)
(updated 2026-11-21), [Windows Update policies and OMA-URI](https://learn.microsoft.com/en-us/windows/deployment/update/waas-configure-wufb),
[NinjaOne OS patch guide](https://www.ninjaone.com/docs/patch-management/os-patch-guide/).
NinjaOne OS patching Status and Configure Windows Update mode are separate:
an agent's presence or a screenshot alone cannot prove effective local ownership.

### Focused validation

`Tests/WindowsUpdateDiagnostics.Tests.ps1` imports only collector function
definitions and mocks all endpoint probes for the main output test. Its native
workers run **synthetic code only** for success/error/timeout tests. It retains
mocked report fixtures under `Tests/Results-*`; it does not run the real collector.
Run with the installed Pester 3.4.0 in Windows PowerShell 5.1, from this folder:

```powershell
Import-Module Pester -RequiredVersion 3.4.0
$result = Invoke-Pester -Script .\Tests\WindowsUpdateDiagnostics.Tests.ps1 -PassThru
if (-not $result -or $result.TotalCount -ne 15 -or $result.FailedCount -gt 0) {
    throw 'Focused validation failed or did not run all fifteen tests.'
}
```

Static and mocked tests do not establish actual endpoint/ISE/SYSTEM visibility,
real COM/provider behavior or completeness. Independent review and an authorized
affected-device run remain necessary. No installation or policy-control changes
are needed for these tests.

**Current validation:** 5.1 syntax checks passed, but this author host
blocked file-based Pester execution before test entry on the original revision.
The revised fifteen-case suite has not executed. No
execution-policy change or bypass was used. See [the exact validation record](Tests/Validation.md);
the collector is not yet runtime-qualified.

## Historical online-scan V2 (not the new read-only collector)

Exécuter [Test-WUfB.ps1](Test-WUfB.ps1) depuis son dossier dans Windows PowerShell 5.1 x64 en administrateur, ou sous SYSTEM x64.

```powershell
.\Test-WUfB.ps1
```

La V2 lance automatiquement un scan en ligne et recueille l’historique des 30 derniers jours. Le résumé console affiche la progression, le résultat du scan, les sources Quality et Feature, les offres Windows, les derniers KB observés, le ring Production, le redémarrage et les points à vérifier. Les dates du résumé suivent le fuseau du poste et le JSON utilise UTC. Un rapport JSON par exécution est enregistré dans `%ProgramData%\WUfB-Diagnostics`. Pour une collecte centralisée, exécuter le script localement via l’outil de gestion et récupérer le JSON. Un statut d’exécution réussi indique que le rapport a été créé.

Le scan WUA utilise le service par défaut configuré (`ServerSelection=0`) pour rechercher les offres logicielles applicables et non masquées. Il peut générer du trafic et des événements Windows Update. Le script ne modifie ni stratégie ni service, ne lance aucune installation et ne redémarre pas. Il attend jusqu’à 180 secondes pour le résultat du scan. Windows Update peut poursuivre le traitement côté service après ce délai. La récupération consiste à retirer la copie du script et le JSON local si leur conservation n’est pas requise. [Microsoft WUA Search](https://learn.microsoft.com/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-search) · [ServerSelection](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/aa387280(v=vs.85))

## Lire le rapport

| Signal | Interprétation |
| --- | --- |
| `ProductionRingMatches` et `RingComparison` | Comparaison de 14 valeurs sélectionnées du ring Production avec PolicyManager. Un écart peut signaler une affectation, une valeur par défaut non matérialisée, une priorité ou une autre stratégie. PolicyState, registre de stratégie, RSoP et `CollectionIssues` complètent la lecture. |
| `QualitySource` / `FeatureSource` | Source par classe lorsque PolicyState donne un signal interprétable. `WSUSLikely` et `WindowsUpdateDefaultLikely` sont des inférences documentées dans `EffectiveScanSources`. Comparer au service WUA enregistré et à la source de chaque événement. |
| `DiagnosticScan.Status = Succeeded` | La recherche WUA sur le service configuré a abouti. Le nombre et les titres des offres sont visibles. Un scan à zéro peut être normal si le build est courant. Contrôler l’offre Intune si le build est en retard. |
| `CloudOSQualityInstallObserved` | Une installation de qualité OS avec source Windows Update ou Microsoft Update est enregistrée durant la période. Contrôler le KB, le caller lorsqu’identifié, le build et `RebootRequiredByWUA`. Le même service cloud peut être utilisé par Ninja, par une opération manuelle ou par Windows Update. Confirmer la politique Intune exacte dans le rapport par appareil. |
| `OSQualityInstallObserved_SourceUnconfirmedOrManaged` | Une installation de qualité OS est visible. Le service enregistré est géré ou reste non identifié. |
| `NoOSQualityInstallEvidenceInWindow` | Examiner `LastPriorOSQualityHistory`, le build, les erreurs et la dernière recherche automatique. Une rétention limitée ou un titre non reconnu peut masquer une installation. |
| `Findings` et `CollectionIssues` | Indices de service désactivé, accès bloqué, WSUS, GPO/RSoP, pause, deferral, Ninja, HRESULT de scan/download/install et redémarrage. Un service Ninja présent ne suffit pas à attribuer une stratégie. |

Le scan WUA couvre les offres logicielles. Les offres de pilotes se vérifient dans le rapport Driver. Les titres sont classés par indices anglais/français et le KB. .NET et Defender sont exclus du verdict OS. Le script lit jusqu’à 1 000 entrées WUA et 600 événements. Il compare séparément l’état d’aujourd’hui et l’historique. Un échec antérieur suivi d’un succès peut être récupéré, et un succès antérieur ne valide pas le routage courant. [Scan source et WSUS](https://learn.microsoft.com/en-us/windows/deployment/update/wufb-wsus) · [PolicyState par classe](https://learn.microsoft.com/en-us/intune/configmgr/sum/deploy-use/integrate-windows-update-client-policies) · [HRESULT Windows Update](https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference)

## Recoupement avec les captures du 2 décembre

- **Quality.** La mise à jour de sécurité B-week du 10 novembre 2026 était déjà publiée avant la fenêtre de bascule estimée du 11 au 18 novembre. Pour Windows 11 24H2, 25H2 et 26H2, comparer avec KB5132061 et builds 26100.9974, 26200.9974 et 26300.9974, ou avec le hotpatch KB5132043 et builds .9911 lorsqu’applicable. Utiliser le build et l’édition exacts pour les autres branches. Si le poste avait déjà le correctif avant la bascule, un scan réussi sans offre OS attendue est cohérent. La preview D-week requiert une approbation manuelle d’après la capture. [Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information)
- **Délais Quality.** Sur un appareil assujetti à Production et à Quality, le délai cloud B-week d’un jour prévaut sur les trois jours du ring. Sur un appareil qui reçoit seulement le ring, le délai local peut encore s’appliquer. Le deadline qualité d’un jour et la période de grâce du ring restent distincts de la mise à disposition. Vérifier dans `Reports > Windows Autopatch > Windows quality updates` l’état et le build du même appareil. [Quality update policies](https://learn.microsoft.com/en-us/windows/deployment/windows-autopatch/manage/windows-autopatch-windows-quality-update-overview) · [Quality update status report](https://learn.microsoft.com/en-us/windows/deployment/windows-autopatch/monitor/windows-autopatch-windows-quality-update-status-report)
- **Feature.** Windows 11 26H2 est publié et disponible aux appareils admissibles. Vérifier le membership dans `Intune_Win_Wu4B_FeatureUpdate`, l’OS et `Windows feature updates (Organizational)`. En cas de cohorte couverte par la politique dédiée, Microsoft recommande d’attendre `OfferReady` avant de mettre son Feature deferral du ring à 0. Identifier séparément tout safeguard hold ou problème d’admissibilité. `Upgrade Windows 10 to Windows 11 = No` dans le ring ne neutralise pas une politique Feature dédiée appliquée à un Windows 10 admissible. [Windows 11 26H2 Release Health](https://learn.microsoft.com/en-us/windows/release-health/status-windows-11-26h2) · [Feature update policy](https://learn.microsoft.com/en-us/intune/device-updates/windows/configure-feature-update-policy) · [Upgrade Windows 10 via Feature policy](https://learn.microsoft.com/en-us/intune/device-updates/windows/upgrade-to-windows-11)
- **Driver.** Le délai de 30 jours concerne les pilotes recommandés approuvés automatiquement dans `Driver`. Vérifier l’appareil et le pilote dans cette politique.
- **Defender.** Les 150/167 appareils Windows 11 exposés dans `Software inventory` donnent une population à examiner. Ouvrir la recommandation de remédiation pour obtenir les appareils, KB ou builds réellement concernés, puis les comparer au rapport du poste et à Intune. L’agent Ninja peut rester présent et ses modes peuvent gérer ou écrire les paramètres Windows Update. Vérifier la provenance des valeurs avant toute correction. [Defender Software inventory](https://learn.microsoft.com/en-us/defender-vulnerability-management/tvm-software-inventory) · [NinjaOne Windows Patch Management](https://www.ninjaone.com/docs/patch-management/os-patch-guide/)

Les paramètres affichés, la fenêtre de migration rapportée et les limites des captures sont consignés dans [data.md](../../../data.md). Les validations et les opérations restent dans le [journal du 2 décembre](../../../Documentation/Logs/ACTIVITY-20261202.md).

## Correction pilote

Pour la branche Windows Update héritée observée sur L1309, voir le [Platform script de reset](../../PlatformScripts/ResetWUfBLegacyPolicies/README.md) et son plan de validation.
