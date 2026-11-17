# Read-only checks. Does not create/reinstall Docker, Kind or Falco.
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$Context
)
$ErrorActionPreference = 'Stop'
Write-Host 'Phase 2 read-only preflight. No setup, scans, test attacks or cluster writes.'
Write-Host "Explicit context: $Context"
python --version
Get-Command docker, kubectl, kind, trivy, cosign, aws -ErrorAction SilentlyContinue | Select-Object Name, Source
if (-not (Get-Command kubectl -ErrorAction SilentlyContinue)) {
    throw 'kubectl is not on PATH. Stop here; do not reinstall the existing cluster.'
}
$knownContexts = @(kubectl config get-contexts -o name)
if ($LASTEXITCODE -ne 0 -or $Context -notin $knownContexts) {
    throw 'Context not found in existing kubeconfig. No cluster reads attempted.'
}
function Read-Cluster {
    param([string[]]$Arguments)
    & kubectl --context $Context --request-timeout=10s @Arguments
    if ($LASTEXITCODE -ne 0) { throw 'Read-only kubectl check failed. Stop and inspect the error; no setup was attempted.' }
}
Read-Cluster -Arguments @('get', 'nodes', '-o', 'wide')
Read-Cluster -Arguments @('-n', 'secure-container-sandbox', 'get', 'deployment,pods,service')
Read-Cluster -Arguments @('-n', 'monitoring', 'get', 'pods')
Write-Host 'Preflight reads complete. This does not prove Falco event flow or safe enforcement.'
Write-Host 'Keep SCS_ENABLE_ENFORCEMENT unset. No tokens, kubeconfig or secret values are printed by this script.'
Write-Host 'Next: review namespace/pod identity and genuine event metadata before any live response.'
