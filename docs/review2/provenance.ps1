# Re-captures the multi-command provenance/evidence steps whose output went to the console only.
$Root = (Resolve-Path "$PSScriptRoot\..\..").Path; Set-Location $Root
$Out = Join-Path $Root 'docs\review2\evidence-logs'
function Cap([string]$Name, [string]$Cmd) {
  $log = Join-Path $Out "$Name.log"; "`$ $Cmd" | Out-File $log -Encoding utf8
  cmd /c "($Cmd) >> `"$log`" 2>&1"; "[exit=$LASTEXITCODE]" | Out-File $log -Append -Encoding utf8
  Get-Content $log | Write-Host
}
Cap '01-git-head'        'git rev-parse HEAD && git branch --show-current && git log -3 --oneline && git status --short'
Cap '02-toolchain'       'node -v && corepack pnpm -v && docker version --format "client={{.Client.Version}} server={{.Server.Version}}"'
Cap '08-engine-versions' 'docker exec sug-clamav clamscan --version && docker exec sug-scanner yr --version && docker exec sug-scanner node -v && docker exec sug-postgres postgres --version && docker image inspect docker-scanner --format "scanner image created={{.Created}}"'
Cap '42-scanner-hardening' 'docker inspect sug-scanner --format "User={{.Config.User}} ReadOnlyRootfs={{.HostConfig.ReadonlyRootfs}} CapDrop={{.HostConfig.CapDrop}} SecurityOpt={{.HostConfig.SecurityOpt}} Networks={{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}" && docker network inspect sug-scan --format "sug-scan internal={{.Internal}}"'
