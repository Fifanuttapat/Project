$ErrorActionPreference = "Stop"
if ($PSScriptRoot) { Set-Location $PSScriptRoot }  # ให้ import ./src/... และ node_modules เจอแน่

# --- CONFIG ---
$BASE   = "http://localhost:3001"
$DEVICE = "device-01"
$EMAIL  = "you@example.com"
$PASS   = "Dev12345!"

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

# เขียน .mjs ชั่วคราวไว้ในโฟลเดอร์โปรเจกต์ แล้วรันด้วย args ที่ส่งเข้าไป
function Run-Mjs { param([string]$name,[string[]]$lines,[string[]]$argv)
  $root = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
  $path = Join-Path $root $name
  $code = ($lines -join "`n")
  Set-Content -Path $path -Value $code -Encoding utf8
  try { & node $path @argv } finally { Remove-Item $path -ErrorAction SilentlyContinue }
}

function Set-UserPass([string]$email,[string]$pass) {
  $lines = @(
    'import { prisma } from "./src/prisma.js";'
    'import bcrypt from "bcryptjs";'
    'const [email, pass] = process.argv.slice(2);'
    'if (!email || !pass) { console.error("MISSING_CRED"); process.exit(1); }'
    '(async () => {'
    '  const hash = await bcrypt.hash(pass, 12);'
    '  const user = await prisma.user.upsert({'
    '    where:  { email },'
    '    update: { passwordHash: hash, deletedAt: null, status: "ACTIVE" },'
    '    create: { email, passwordHash: hash }'
    '  });'
    '  console.log(user.id);'
    '  await prisma.$disconnect();'
    '})().catch(e => { console.error(e?.stack ?? e); process.exit(1); });'
  )
  Run-Mjs "__tmp_set-pass.mjs" $lines @($email,$pass) | Out-Null
}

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

function New-TotpFromSecret([string]$b32) {
  $lines = @(
    'import { authenticator } from "otplib";'
    'authenticator.options = { step:30, digits:6, algorithm:"sha1", window:1 };'
    'const [b32] = process.argv.slice(2);'
    'if (!b32) { console.error("MISSING_SECRET"); process.exit(1); }'
    'console.log(authenticator.generate(b32));'
  )
  (Run-Mjs "__tmp_otp.mjs" $lines @($b32)) -replace '\r|\n',''
}

# 1) ensure user/password
Set-UserPass $EMAIL $PASS

# 2) login
$login = Invoke-JsonPost "$BASE/auth/login" @{ "Content-Type"="application/json"; "X-Device-Id"=$DEVICE } @{ email=$EMAIL; password=$PASS }

# 3) handle MFA
if ($login.accessToken -and -not $login.mfaRequired) {
  # 3A) enable
  $ACCESS  = $login.accessToken
  $REFRESH = $login.refreshToken

  $init   = Invoke-RestMethod -Method Post "$BASE/auth/mfa/totp/initiate" -Headers @{ Authorization = "Bearer $ACCESS" }
  $secret = ([regex]::Match($init.otpauthUrl, 'secret=([^&]+)')).Groups[1].Value
  $code   = (New-TotpFromSecret $secret).Trim()

  $null = Invoke-JsonPost "$BASE/auth/mfa/totp/verify" `
    @{ Authorization = "Bearer $ACCESS"; "Content-Type"="application/json" } `
    @{ enrollmentId="$($init.enrollmentId)"; code=$code }

  $null  = Invoke-JsonPost "$BASE/auth/logout" `
    @{ Authorization = "Bearer $ACCESS"; "Content-Type"="application/json"; "X-Device-Id"=$DEVICE } `
    @{ refreshToken=$REFRESH }

  $login = Invoke-JsonPost "$BASE/auth/login" @{ "Content-Type"="application/json"; "X-Device-Id"=$DEVICE } @{ email=$EMAIL; password=$PASS }
}

if ($login.mfaRequired) {
  # 3B) confirm
  $CODE  = Get-TotpForEmail $EMAIL
  $step2 = Invoke-JsonPost "$BASE/auth/mfa/confirm" `
    @{ "Content-Type"="application/json"; "X-Device-Id"=$DEVICE } `
    @{ mfaToken=$login.mfaToken; codeOrBackup=$CODE; deviceId=$DEVICE }
  $ACCESS  = $step2.accessToken
  $REFRESH = $step2.refreshToken
} elseif ($login.accessToken) {
  $ACCESS  = $login.accessToken
  $REFRESH = $login.refreshToken
} else {
  throw "Unexpected login response: $(($login | ConvertTo-Json -Depth 5))"
}

# 4) smoke test + summary
$me = Invoke-RestMethod -Method Get "$BASE/users/me" -Headers @{ Authorization = "Bearer $ACCESS" }
$bc = Invoke-RestMethod -Method Get "$BASE/auth/mfa/backup-codes" -Headers @{ Authorization = "Bearer $ACCESS" }
Write-Host ("OK - user={0} backupCodesRemaining={1}" -f $me.user.email, $bc.remaining)
