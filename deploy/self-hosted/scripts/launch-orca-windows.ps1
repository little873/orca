param(
  [Parameter(Mandatory = $true)]
  [string]$Url,
  [string]$OrcaExe = "$env:LOCALAPPDATA\Programs\Orca\Orca.exe"
)

$CleanUrl = $Url.TrimEnd('/')
if (-not (Test-Path $OrcaExe)) {
  Write-Error "Orca.exe not found at $OrcaExe. Pass -OrcaExe <path> if installed elsewhere."
  exit 1
}

$env:ORCA_CLOUD_API_URL = $CleanUrl
$env:ORCA_RELAY_URL = $CleanUrl
if (-not $env:ORCA_CONNECTOR_URL) {
  $env:ORCA_CONNECTOR_URL = $CleanUrl
}
if (-not $env:ORCA_MOBILE_PUSH_MODE) {
  $env:ORCA_MOBILE_PUSH_MODE = "disabled"
}

Write-Host "Launching Orca Desktop -> $CleanUrl (connector=$env:ORCA_CONNECTOR_URL, push=$env:ORCA_MOBILE_PUSH_MODE)"
Start-Process -FilePath $OrcaExe
