param(
  [string]$Base = "http://localhost:3001",
  [string]$Email = "you@example.com",
  [string]$Password = "YourStrongPass1!",
  [string]$OutDir = ".",
  [int]$TimeoutSec = 60,
  [switch]$AutoUnzip,
  [switch]$OpenFolder
)

$ErrorActionPreference = "Stop"

# login
$login = Invoke-RestMethod -Method Post -Uri "$Base/auth/login" -ContentType "application/json" `
  -Body (@{ email=$Email; password=$Password } | ConvertTo-Json)
$h = @{ Authorization = "Bearer " + $login.accessToken; "Content-Type"="application/json" }

# ensure export
$st = Invoke-RestMethod -Method Get -Uri "$Base/privacy/data-export/status" -Headers $h
if ($st.export.status -ne 'READY') {
  Invoke-RestMethod -Method Post -Uri "$Base/privacy/data-export/request" -Headers $h -Body "{}" | Out-Null
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  do {
    Start-Sleep -Seconds 2
    $st = Invoke-RestMethod -Method Get -Uri "$Base/privacy/data-export/status" -Headers $h
    if ($st.export.status -in @('FAILED','CANCELED')) { throw "Export failed: $($st.export.status)" }
  } while (@('PENDING','PROCESSING') -contains $st.export.status -and (Get-Date) -lt $deadline)
}
if ($st.export.status -ne 'READY' -or -not $st.export.storageKey) { throw "Export ไม่พร้อม: $($st.export.status)" }

# download
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Force -Path $OutDir | Out-Null }
$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$OutDir = (Resolve-Path $OutDir).Path
$outZip = Join-Path $OutDir "export-$ts.zip"
Invoke-WebRequest -Uri ("$Base/uploads/" + $st.export.storageKey) -OutFile $outZip
Write-Host "saved: $outZip"

# quick ZIP signature check
try {
  $fs=[IO.File]::OpenRead($outZip); $buf=New-Object byte[] 2
  [void]$fs.Read($buf,0,2); $fs.Close()
  if ([Text.Encoding]::ASCII.GetString($buf) -ne 'PK') { Write-Warning "Downloaded file may not be a valid ZIP." }
} catch { Write-Warning $_.Exception.Message }

# auto unzip
if ($AutoUnzip) {
  $dest = Join-Path $OutDir ("export_preview_" + $ts)
  Expand-Archive $outZip -DestinationPath $dest -Force
  Write-Host "unzipped: $dest"
  if ($OpenFolder) { Start-Process explorer.exe $dest }
}
