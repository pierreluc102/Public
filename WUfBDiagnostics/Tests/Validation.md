# Validation record - 2026-12-07

## Revision and environment

- Collector: `../Get-WindowsUpdateDiagnostics.ps1`, V3.
- SHA-256: `1AD9205A22EEBADD2D4D8BD4BDCFDFDFAFFA259614932EB839417C6964C7739C`.
- Test source: `WindowsUpdateDiagnostics.Tests.ps1`.
- Test SHA-256: `4459AD256ED1A100B1C271D7DFDBE6DFA6C582060E57BB0D14ABF9BE0AB46504`.
- Author host verified as SHALCODE, Windows, interactive non-SYSTEM author identity.
  Canonical SMB target and its existing drive mapping were verified. No client
  endpoint or tenant was accessed.
- Checks used the actual `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`,
  **5.1.26100.10068 Desktop x64**. Pester **3.4.0** is installed.
  PSScriptAnalyzer is absent; nothing was installed/downloaded.
- Effective Windows PowerShell execution policy observed as **Restricted**.
  No execution policy or other control was changed.

## Observed results

| Check | Result |
| --- | --- |
| Final collector `Parser.ParseFile` in Windows PowerShell 5.1 | PASS, 0 syntax errors |
| Final test file `Parser.ParseFile` in Windows PowerShell 5.1 | PASS, 0 syntax errors |
| Public collector parameters (AST) | 0 |
| Declared Pester cases (AST) | 15 |
| All 17 assembled worker payloads, `Parser.ParseInput` in 5.1 | PASS, 0 syntax errors |
| Static screen for active Search/BeginSearch/Download/Install/Reboot method calls | 0 matches |
| Static screen for service/registry-policy/task mutations, network requests and execution-policy changes | 0 matches |
| Collector byte encoding | ASCII-only; no non-ASCII decoding dependency in 5.1 |
| Incompatible `Convert.FromHexString` calls | 0 |
| Required atomic DirectorySecurity overload / native attribute constructor | Both present (reflection only) |
| All 17 encoded worker argument lengths | PASS; largest 31,931 characters, below the 32,000-character safety budget and Windows limit with executable-path allowance |
| Final static native-process exit codes | 0 |
| Pester file-based runtime attempt on an earlier revision | BLOCKED before test entry |
| Fifteen focused mocked cases | **0 executed; no pass claim** |
| Real collector / affected-device / ISE / SYSTEM execution | NOT RUN |

The Pester launcher reported one harness failure (`TotalCount=1, FailedCount=1`),
not executed behavioral tests. Its error was `PSSecurityException` /
`UnauthorizedAccessException`: the test file "cannot be loaded because running
scripts is disabled on this system." The outer Windows PowerShell validation
command returned **1**. The final revised test file was parsed, but not retried
through another execution path. No in-memory replay of the refused test file,
policy override, unblock, signing change, alternate-runtime retry or staging copy
was used.

Two preliminary `-Command` static launches returned exit 0 without useful output;
their counts were not treated as evidence. Final static checks used
`-NoLogo -NoProfile -EncodedCommand` to transport **parser commands only**, with
explicit output and immediate native exit-code capture. This did not execute the
collector or its workers. Assembled-worker parsing reconstructed the helper and
wrapper strings from the AST and substituted each script-block's source text,
without invoking those script blocks.

## Reproducible checks

In Windows PowerShell 5.1, from the diagnostic folder:

```powershell
foreach ($file in @(
    '.\Get-WindowsUpdateDiagnostics.ps1',
    '.\Tests\WindowsUpdateDiagnostics.Tests.ps1'
)) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PWD $file), [ref]$tokens, [ref]$errors)
    '{0}: ParseErrors={1}' -f $file, $errors.Count
    $errors
    if ($errors.Count) { throw 'Syntax validation failed.' }
}
Get-FileHash -LiteralPath .\Get-WindowsUpdateDiagnostics.ps1 -Algorithm SHA256
```

The fifteen-case Pester command is in the parent README. Run it only in an
authorized environment whose existing controls permit the test file; do not
change/bypass controls to run it. The tests import function definitions only,
mock endpoint readers, test actual output files/ZIP/JSON readback in a retained
fixture, and run only synthetic success/error/timeout worker bodies. They cover
missing versus denied, binary/credential omission, argument hashing, caps,
deadline class separation, partial failure, progress completion, no public
parameters, invalid input/runtime and output failure. V2 adds in-memory
private/unsafe descriptor checks, reparse rejection, refusal of an unsafe
pre-existing root without permission rewrites, mocked protected-DACL creation
and synthetic UTF-16/hex USO decision extraction. The output-contract fixture
mocks the private-directory boundary; it is not a real native ACL/handle test.
V3 adds one streaming-discovery candidate/time-bound case and one reset-marker
allowlist/adjacent-secret/malformed-timestamp case. They are parsed, not executed.

## Bounded V2 correction and additions

The output-path finding from independent review was addressed in code by
atomic protected-DACL directory creation, strict existing-root ACL/owner checks,
trusted/non-reparse ancestor validation and retained no-delete-share native
directory handles. Native checks read ACL/attributes on the opened entry itself,
not a junction's target. The in-memory P/Invoke layer does not invoke a compiler
or write scratch files. Existing ACLs/owners are never changed. Unknown/custom
paths fail closed; this does not protect against already-trusted administrators.
The collection guard, ACL creation, native marshaling and handle cleanup have
**not** executed on this host. Reflection-only checks found the required .NET
Framework atomic DirectorySecurity creation overload and CustomAttributeBuilder
constructor; that is compatibility screening, not native runtime evidence.

The separately authorized USO sample reads no more than three recent ETLs,
300 oldest-first records/file, 32 MiB/file, eight properties/record and 60 safe
decision rows with original event/source pointers. Its worker is limited to
35 seconds (25-second internal budget). A narrow 128 KiB IME reset-marker tail
adds literal marker timestamps only. No raw binary/script/log dump or inferred
post-reset recurrence, recovery, provenance or device association was added.
Current legacy/MDM stores and the NoAutoUpdate finding remain unchanged.

No client-specific diagnostic bundle was investigated for these additions;
machine-specific reports supplied in chat remain attributed context only.

## Bounded V3 discovery correction

The same-task reviewer found the V2 output-path fix statically closed, but
identified an unbounded sort during ETL discovery. V3 uses lazy enumeration with
only three retained FileInfo candidates plus the current candidate, a
256-candidate bound and a five-second discovery check using the sampling clock
started before enumeration. The 25-second internal sampling and 35-second native
worker bounds remain. A blocked filesystem operation is interruptible only by
the outer worker timeout. Discovery cap/time/error is explicit, truncation is
flagged and `NewestGlobalKnown` is false; the sample is newest only among examined
candidates. Only the retained three are sorted. The same-feature ETL discovery
was inspected: this is its sole enumeration path.

Reset-marker parsing was factored into the existing worker's pure helper for
focused testing. Its date/time fields now accept only numeric timestamp
characters rather than arbitrary attribute text. No raw neighboring log text or
secrets are exported. No new native helper, remediation or unrelated collection
behavior was added.

A preliminary V3 static transport check returned 3 at 32,287 argument characters,
above the conservative 32,000-character safety budget (not a runtime launch
failure). Repeated USO explanatory strings were shortened to restore margin;
no process transport, policy or runtime-control workaround was used.

No `Results-*` fixtures exist from this attempt: the runtime gate stopped before
test setup. Any future fixture outputs are deliberately retained under `Tests`.
No cleanup/deletion was performed.

## Preservation and release limit

The historical online-scan V2 and source JSON were neither executed nor modified.
Their before/after SHA-256 values match:

- `Test-WUfB.ps1`:
  `AB19EC255BEDF19E174E2B324F4EDC4F952A51AD3291304108112D637D5F58F3`
- Historical source JSON:
  `1408D08732E76785791260044CF9B02A6C936E998431DE21CE10ADC5D4F49775`

The reset script was read only to identify backup metadata paths; it was not
executed or changed. No journal/data/current-state documentation was written.
The original design received independent read-only review; its output-path
finding prompted V2. The same-task reviewer subsequently found that path fix
statically closed and requested this V3 discovery bound and two focused cases.
V3 has not yet been independently reviewed. There was no real endpoint collection.

**Implementation is statically checked, not runtime-qualified.** Output JSON
readback, ZIP membership, native output ACL/handle and timeout/error behavior,
USO extraction/reset-marker behavior, real provider/COM access and ISE rendering
remain unverified until the mocked tests and an authorized
affected-device run can execute. No successful local test is substituted for
that endpoint evidence.
