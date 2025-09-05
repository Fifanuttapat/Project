# auth-session.ps1
$ErrorActionPreference = 'Stop'
if ($PSScriptRoot) { Set-Location $PSScriptRoot }

# --- CONFIG (override ได้ด้วย ENV: AUTH_BASE, AUTH_EMAIL, AUTH_PASS, AUTH_DEVICE) ---
$BASE   = $env:AUTH_BASE   ; if (-not $BASE)   { $BASE   = 'http://localhost:3001' }
$EMAIL  = $env:AUTH_EMAIL  ; if (-not $EMAIL)  { $EMAIL  = 'you@example.com' }
$PASS   = $env:AUTH_PASS   ; if (-not $PASS)   { $PASS   = 'Dev12345!' }
$DEVICE = $env:AUTH_DEVICE ; if (-not $DEVICE) { $DEVICE = "dev-$env:COMPUTERNAME-$PID" }

# token file path (รองรับ dot-source และรันจากคอนโซล)
$TokenRoot = if ($PSScriptRoot) { $PSScriptRoot } else { $PWD.Path }
$script:TokenFile = Join-Path $TokenRoot '.tokens.json'

function Invoke-JsonPost { param($url, $headers, $bodyObj)
  $json = $bodyObj | ConvertTo-Json -Depth 10
  try { Invoke-RestMethod -Method Post -Uri $url -Headers $headers -Body $json }
  catch {
    $resp = $_.Exception.Response
    if ($resp) {
      $reader = New-Object IO.StreamReader($resp.GetResponseStream())
      $txt = $reader.ReadToEnd()
      throw "POST $url => $txt"
    }
    throw
  }
}

# เขียน .mjs ชั่วคราวแล้วรัน (ใช้กับ TOTP helper)
function Run-Mjs { param([string]$name,[string[]]$lines,[string[]]$argv)
  $root = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
  $path = Join-Path $root $name
  $code = ($lines -join "`n")
  Set-Content -Path $path -Value $code -Encoding utf8
  try { & node $path @argv } finally { Remove-Item $path -ErrorAction SilentlyContinue }
}

# ดึง TOTP จาก DB (ต้องมี ./src/prisma.js, ./src/security/crypto.js และติดตั้ง otplib)
function Get-TotpForEmail([string]$email) {
  $lines = @(
    'import { prisma } from "./src/prisma.js";'
    'import { decrypt } from "./src/security/crypto.js";'
    'import { authenticator } from "otplib";'
    'authenticator.options = { step:30, digits:6, algorithm:"sha1", window:1 };'
    'const [email] = process.argv.slice(2);'
    'if (!email) { console.error("MISSING_EMAIL"); process.exit(1); }'
    '(async () => {'
    '  const user = await prisma.user.findUnique({ where: { email }, select: { id: true }});'
    '  if (!user) { console.log("NO_USER"); process.exit(1); }'
    '  const rec = await prisma.mfaTotpSecret.findUnique({ where: { userId: user.id }});'
    '  if (!rec?.secretEnc) { console.log("NO_SECRET"); process.exit(1); }'
    '  const secret = decrypt(rec.secretEnc);'
    '  console.log(authenticator.generate(secret));'
    '  await prisma.$disconnect();'
    '})().catch(e => { console.error(e?.stack ?? e); process.exit(1); });'
  )
  (Run-Mjs "__tmp_get-totp.mjs" $lines @($email)) -replace '\r|\n',''
}

# --- token cache helpers ---
function Save-Tokens { param($Access,$Refresh)
  @{accessToken=$Access;refreshToken=$Refresh;deviceId=$DEVICE;issuedAt=(Get-Date).ToString('s')} |
    ConvertTo-Json | Set-Content -Encoding utf8 $script:TokenFile
}
function Load-Tokens {
  if (Test-Path $script:TokenFile) { Get-Content $script:TokenFile | ConvertFrom-Json }
}

# เอา access token ให้พร้อมใช้: refresh ก่อน ถ้าไม่ได้ค่อย login (+MFA) แล้วบันทึก
function Refresh-Access {
  if (-not $REFRESH) {
    $t = Load-Tokens
    if ($t) { $global:ACCESS = $t.accessToken; $global:REFRESH = $t.refreshToken }
  }

  $didRefresh = $false
  try {
    $resp = Invoke-RestMethod -Method Post "$BASE/auth/refresh" `
      -Headers @{ "Content-Type"="application/json"; "X-Device-Id"=$DEVICE } `
      -Body (@{ refreshToken=$REFRESH } | ConvertTo-Json)

    $global:ACCESS  = $resp.accessToken
    $global:REFRESH = $resp.refreshToken
    Save-Tokens -Access $ACCESS -Refresh $REFRESH
    $didRefresh = $true
  } catch { }

  if (-not $didRefresh) {
    $login = Invoke-JsonPost "$BASE/auth/login" `
      @{ "Content-Type"="application/json"; "X-Device-Id"=$DEVICE } `
      @{ email=$EMAIL; password=$PASS }

    if ($login.mfaRequired) {
      $CODE = Get-TotpForEmail $EMAIL
      $step2 = Invoke-JsonPost "$BASE/auth/mfa/confirm" `
        @{ "Content-Type"="application/json"; "X-Device-Id"=$DEVICE } `
        @{ mfaToken=$login.mfaToken; codeOrBackup=$CODE; deviceId=$DEVICE }

      $global:ACCESS  = $step2.accessToken
      $global:REFRESH = $step2.refreshToken
    } else {
      $global:ACCESS  = $login.accessToken
      $global:REFRESH = $login.refreshToken
    }
    Save-Tokens -Access $ACCESS -Refresh $REFRESH
  }
}

# ยิง API แล้ว auto-retry ถ้า access token หมดอายุ
function Invoke-Api {
  param(
    [ValidateSet('Get','Post','Put','Patch','Delete')] [string]$Method,
    [string]$Path,
    $Body = $null
  )
  $headers = @{ Authorization = "Bearer $ACCESS" }
  $uri = "$BASE$Path"
  try {
    if ($Body -ne $null) {
      return Invoke-RestMethod -Method $Method -Uri $uri -Headers ($headers + @{ "Content-Type"="application/json" }) -Body ($Body | ConvertTo-Json -Depth 10)
    } else {
      return Invoke-RestMethod -Method $Method -Uri $uri -Headers $headers
    }
  } catch {
    $shouldRetry = $false
    try {
      $reader = New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())
      $txt = $reader.ReadToEnd() | ConvertFrom-Json
      if ($txt.message -match 'Access token expired|Invalid or expired token') { $shouldRetry = $true }
    } catch { }
    if ($shouldRetry) {
      Refresh-Access
      if ($Body -ne $null) {
        return Invoke-RestMethod -Method $Method -Uri $uri -Headers @{ Authorization = "Bearer $ACCESS"; "Content-Type"="application/json" } -Body ($Body | ConvertTo-Json -Depth 10)
      } else {
        return Invoke-RestMethod -Method $Method -Uri $uri -Headers @{ Authorization = "Bearer $ACCESS" }
      }
    }
    throw
  }
}

function Logout-ThisDevice {
  if (-not $REFRESH) { $t = Load-Tokens; if ($t) { $global:REFRESH = $t.refreshToken } }
  Invoke-RestMethod -Method Post "$BASE/auth/logout" `
    -Headers @{ "Content-Type"="application/json"; "X-Device-Id"=$DEVICE } `
    -Body (@{ refreshToken = $REFRESH } | ConvertTo-Json) | Out-Null
  $global:ACCESS = $null; $global:REFRESH = $null
  if (Test-Path $script:TokenFile) { Remove-Item $script:TokenFile -Force }
}

function Use-TokensFromFile {
  $t = Load-Tokens
  if ($t) { $global:ACCESS = $t.accessToken; $global:REFRESH = $t.refreshToken }
  else { Write-Host "No .tokens.json found" -ForegroundColor Yellow }
}
