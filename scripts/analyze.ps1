# Run the cppcheck static analyzer on Windows (PowerShell). Mirrors analyze.sh.
#
#   .\scripts\analyze.ps1          # scan the production library (should be clean)
#   .\scripts\analyze.ps1 -Demo    # scan the hands-on demo (shows findings to fix)
#   .\scripts\analyze.ps1 -More    # second exercise: many kinds of findings
#
# Install cppcheck:  winget install Cppcheck.Cppcheck
# (then reopen PowerShell, or add C:\Program Files\Cppcheck to PATH)
param([switch]$Demo, [switch]$More)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

if (-not (Get-Command cppcheck -ErrorAction SilentlyContinue)) {
  Write-Error "cppcheck not found. Install it (see examples/analyze_demo/README.md) and retry."
  exit 1
}
$common = @("--suppressions-list=.cppcheck-suppressions", "--inline-suppr", "--error-exitcode=1")

if ($Demo) {
  cppcheck --enable=warning,style,performance,portability --language=c --std=c11 `
    @common examples/analyze_demo/ie_parse.c
} elseif ($More) {
  cppcheck --enable=warning,style,performance,portability --language=c --std=c11 `
    @common examples/analyze_demo/many_findings.c
} else {
  cppcheck --enable=warning,performance,portability --language=c++ --std=c++17 `
    -I lib/sentry_core/include @common lib/sentry_core/src
}
exit $LASTEXITCODE
