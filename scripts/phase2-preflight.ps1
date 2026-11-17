# Read-only checks. Does not create/reinstall Docker, Kind or Falco.
$ErrorActionPreference = 'Continue'
Write-Host 'Phase 2 read-only environment preflight. No setup or cluster writes.'
python --version
Get-Command docker, kubectl, kind, trivy, cosign, aws -ErrorAction SilentlyContinue | Select-Object Name, Source
kubectl config current-context
kubectl get nodes
kubectl -n secure-container-sandbox get deployment,pods,service
kubectl -n monitoring get pods
Write-Host 'Check the context against policies/phase2.json before enabling enforcement.'
Write-Host 'NetworkPolicy CNI enforcement, pod UID metadata, image digest and recovery need explicit live validation.'
