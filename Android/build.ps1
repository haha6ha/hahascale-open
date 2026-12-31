[CmdletBinding()]
param([switch]$WithSmokeTest,[switch]$WithLoopbackTest,[switch]$Release,[string]$ReleaseDirectory)
$ErrorActionPreference = 'Stop'
if ($Release -and $WithSmokeTest) {throw 'Use the debug variant for instrumentation.'}
$local = Join-Path (Split-Path -Parent $PSScriptRoot) '.tools\android'
$java = Join-Path $local 'jdk\bin'
$tools = Join-Path $local 'sdk\build-tools\35.0.0'
$platform = Join-Path $local 'sdk\platforms\android-35\android.jar'
$apiLevels = Join-Path $local 'sdk\platforms\android-35\data\api-versions.xml'
if (!(Test-Path -LiteralPath "$java\javac.exe") -or !(Test-Path -LiteralPath $platform) -or !(Test-Path -LiteralPath $apiLevels)) {
    & (Join-Path $PSScriptRoot 'Setup.ps1')
}
$job = Join-Path $local ('build-' + [Guid]::NewGuid().ToString('N'))
$src = Join-Path $PSScriptRoot 'app\src\main'
$bin = Join-Path $PSScriptRoot 'bin'
$variant=if($Release){'release'}else{'debug'}
$apk = Join-Path $bin "hahascale-Android-2.2.0-$variant.apk"
if ($ReleaseDirectory) {
    $dist = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\dist'))
    $bin = [IO.Path]::GetFullPath($ReleaseDirectory)
    if (!$Release -or [IO.Path]::GetDirectoryName($bin) -ne $dist) { throw 'Choose a release directory under dist.' }
    $apk = Join-Path $bin ([IO.Path]::GetFileName($apk))
}
if ($Release -and (Test-Path -LiteralPath $apk)) {throw 'Existing release preserved.'}
foreach ($path in "$local\debug","$local\home","$local\tmp","$job\classes","$job\dex","$job\gen","$job\test",$bin) {
    New-Item -ItemType Directory -Force -Path $path | Out-Null
}
function Invoke-BuildStep {
    $exe, $options = $args
    & $exe @options
    if ($LASTEXITCODE -ne 0) {throw "$exe failed ($LASTEXITCODE)"}
}
$opts = @("-Djava.io.tmpdir=$local\tmp","-Duser.home=$local\home",'-Dfile.encoding=UTF-8','-XX:-UsePerfData')
$compiler = @('-encoding','UTF-8',"-J-Djava.io.tmpdir=$local\tmp","-J-Duser.home=$local\home",'-J-XX:-UsePerfData')
$ks = Join-Path $local 'debug\android.p12'
$prevPass = $env:HAHA_APK_DEBUG_PASS
$prevReleasePass = $env:HAHA_SIGN_RELEASE
$signerPass = if ($Release) {'env:HAHA_SIGN_RELEASE'} else {'env:HAHA_APK_DEBUG_PASS'}
function Initialize-ReleaseSigner {
    if (!$ks -or !(Test-Path -LiteralPath $ks -PathType Leaf)) {throw 'Set HAHA_KEYSTORE to your own PKCS12 keystore.'}
    if (!$env:HAHA_SIGN_RELEASE) {throw 'Set HAHA_SIGN_RELEASE to the password of the keystore.'}
}
function Invoke-AndroidPackageSigning([string]$folder) {
    try {
        Invoke-BuildStep "$java\java.exe" @opts -jar "$tools\lib\apksigner.jar" sign --ks $ks --ks-pass $signerPass --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true --v4-signing-enabled false --out "$folder\signed.apk" "$folder\aligned.apk"
    } finally {
        if ($Release) {$env:HAHA_SIGN_RELEASE=$prevReleasePass}
    }
}
function Assert-ReleaseSignature([string]$package) {
    $result = Invoke-BuildStep "$java\java.exe" @opts -jar "$tools\lib\apksigner.jar" verify --verbose --print-certs $package
    if (!($result -match '^Verified using v2 scheme .*: true$') -or !($result -match '^Verified using v3 scheme .*: true$')) {
        throw 'The package signature is not complete.'
    }
}
function Complete-Package([string]$folder, [string]$expectedClass, [string]$outputPath, [hashtable]$files = @{}) {
    [System.IO.Compression.ZipFile]::CreateFromDirectory("$folder\classes", "$folder\classes.jar")
    Invoke-BuildStep "$java\java.exe" @opts -cp "$tools\lib\d8.jar" com.android.tools.r8.D8 --lib $platform --min-api 21 --output "$folder\dex" "$folder\classes.jar"
    $dexText = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes("$folder\dex\classes.dex"))
    if (!$dexText.StartsWith("dex`n035`0") -or !$dexText.Contains($expectedClass) -or $dexText -match 'Llink/haha/p2p/(ClientTest|ApiLevelTest);') {
        throw 'Expected DEX 035 without host tests and with the APK entry class.'
    }
    if ($Release -and (!$dexText.Contains('clientVersion') -or !$dexText.Contains('versionName') -or !$dexText.Contains('getPackageInfo'))) {
        throw 'Missing Android ticket version metadata.'
    }
    $zip = [System.IO.Compression.ZipFile]::Open("$folder\raw.apk", [System.IO.Compression.ZipArchiveMode]::Update)
    try {
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$folder\dex\classes.dex", 'classes.dex') | Out-Null
        foreach ($name in $files.Keys) {
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $files[$name], $name) | Out-Null
        }
    } finally {$zip.Dispose()}
    Invoke-BuildStep "$tools\zipalign.exe" -P 16 -f 4 "$folder\raw.apk" "$folder\aligned.apk"
    if ($Release) {Initialize-ReleaseSigner}
    Invoke-AndroidPackageSigning $folder
    if ($Release) {Assert-ReleaseSignature "$folder\signed.apk"}
    # Android 5.x/6.x only understands the original JAR signature.
    Invoke-BuildStep "$java\java.exe" @opts -jar "$tools\lib\apksigner.jar" verify --min-sdk-version 21 --max-sdk-version 23 "$folder\signed.apk"
    Invoke-BuildStep "$java\java.exe" @opts -jar "$tools\lib\apksigner.jar" verify --verbose "$folder\signed.apk"
    Invoke-BuildStep "$tools\zipalign.exe" -c -P 16 4 "$folder\signed.apk"
    $metadata = Invoke-BuildStep "$tools\aapt.exe" dump badging "$folder\signed.apk"
    if($Release -and (!($metadata -match "^package: name='link\.haha\.p2p\.app'") -or
        !($metadata -match "^launchable-activity: name='link\.haha\.p2p\.MainActivity'"))) {throw 'Invalid release package or launcher'}
    if (!($metadata -match "versionCode='2200' versionName='2.2.0'") -or
        !($metadata -match "^sdkVersion:'21'") -or !($metadata -match "^targetSdkVersion:'35'")) {throw 'Unexpected APK version or SDK'}
    Invoke-BuildStep "$java\java.exe" @opts -cp "$job\test;$tools\lib\d8.jar" link.haha.p2p.ApiLevelTest $apiLevels $platform "$tools\core-lambda-stubs.jar" "$folder\signed.apk"
    $metadata | Select-String 'package:|sdkVersion:|targetSdkVersion:|uses-permission:|launchable-activity:'
    if ($files.Count) {Invoke-BuildStep python -B -X utf8 "$PSScriptRoot\package.py" --check "$folder\signed.apk" @releaseOption}
    [System.IO.File]::Copy("$folder\signed.apk",$outputPath,(-not $Release))
    Write-Output ("Built " + $outputPath + "   SHA256 " + (Get-FileHash -LiteralPath $outputPath).Hash)
}
try {
    # Host-side tests do not depend on an emulator, an account, or an Android device.
    Invoke-BuildStep "$java\javac.exe" @compiler -cp "$tools\lib\d8.jar" -d "$job\test" "$src\java\link\haha\p2p\I18n.java" "$src\java\link\haha\p2p\Rules.java" "$src\java\link\haha\p2p\Transport.java" "$PSScriptRoot\tests\ClientTest.java" "$PSScriptRoot\tests\ApiLevelTest.java" "$PSScriptRoot\tests\LanguageTest.java"
    Invoke-BuildStep "$java\java.exe" @opts -cp "$job\test" link.haha.p2p.LanguageTest
    Invoke-BuildStep "$java\java.exe" @opts -cp "$job\test" link.haha.p2p.ClientTest
    Invoke-BuildStep "$java\javac.exe" @compiler -cp "$job\test" -d "$job\test" "$src\java\link\haha\p2p\DirectConsent.java" "$PSScriptRoot\tests\DirectConsentTest.java"
    Invoke-BuildStep "$java\java.exe" @opts -cp "$job\test" link.haha.p2p.DirectConsentTest
    Invoke-BuildStep "$java\javac.exe" @compiler -cp "$job\test" -d "$job\test" "$src\java\link\haha\p2p\ReleaseCheck.java" "$PSScriptRoot\tests\ReleaseCheckTest.java"
    Invoke-BuildStep "$java\java.exe" @opts -cp "$job\test" link.haha.p2p.ReleaseCheckTest '2.2.0'
    foreach ($name in 'ReconnectPolicy','PeerSeal') {
        Invoke-BuildStep "$java\javac.exe" @compiler -cp "$job\test" -d "$job\test" "$src\java\link\haha\p2p\$name.java" "$PSScriptRoot\tests\${name}Test.java"
        Invoke-BuildStep "$java\java.exe" @opts -cp "$job\test" "link.haha.p2p.${name}Test"
    }
    Invoke-BuildStep "$java\javac.exe" @compiler -cp "$job\test" -d "$job\test" "$src\java\link\haha\p2p\PeerPresence.java" "$PSScriptRoot\tests\PeerPresenceTest.java"
    Invoke-BuildStep "$java\java.exe" @opts -cp "$job\test" link.haha.p2p.PeerPresenceTest
    Invoke-BuildStep "$java\javac.exe" @compiler -d "$job\test" "$src\java\link\haha\p2p\PeerService.java" "$PSScriptRoot\tests\ServiceTest.java"
    if ($WithLoopbackTest) { Invoke-BuildStep "$java\java.exe" @opts -cp "$job\test" link.haha.p2p.ServiceTest }
    Invoke-BuildStep "$tools\aapt2.exe" compile --dir "$src\res" -o "$job\resources.zip"
    $packageArgs=@()
    if ($Release) {$packageArgs=@('--rename-manifest-package','link.haha.p2p.app','--custom-package','link.haha.p2p')}
    Invoke-BuildStep "$tools\aapt2.exe" link -I $platform --manifest "$src\AndroidManifest.xml" @packageArgs -A "$src\assets" -o "$job\raw.apk" --java "$job\gen" "$job\resources.zip"
    # The Rust engine, from Android 5.0.
    $native = Join-Path (Split-Path -Parent $PSScriptRoot) 'Native\Android'
    Invoke-BuildStep "$PSHOME\pwsh.exe" -NoProfile -File "$native\build.ps1"
    $parts = Join-Path $job 'src'
    New-Item -ItemType Directory -Path $parts | Out-Null
    $releaseOption = @(if ($Release) {'--release'})
    Invoke-BuildStep python -B -X utf8 "$PSScriptRoot\package.py" --parts $parts @releaseOption
    $sources = @(Get-ChildItem -Path $parts,"$job\gen" -Filter '*.java' -Recurse -File | ForEach-Object {$_.FullName})
    $extra = @{'assets/THIRD-PARTY.txt' = "$parts\THIRD-PARTY.txt"}
    foreach ($abi in 'arm64-v8a','armeabi-v7a','x86','x86_64') {
        $extra["lib/$abi/libhahascale_net.so"] = "$native\target\jni\$abi\libhahascale_net.so"
    }
    Invoke-BuildStep "$java\javac.exe" @compiler -source 8 -target 8 -bootclasspath "$tools\core-lambda-stubs.jar;$platform" -d "$job\classes" @sources
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if ($Release) {
        $ks=$env:HAHA_KEYSTORE
    } else {
    # The debug build has its own disposable signing identity.
    $passwordFile = Join-Path $local 'debug\pass.txt'
    if (!(Test-Path -LiteralPath $ks)) {
        $env:HAHA_APK_DEBUG_PASS = [Guid]::NewGuid().ToString('N')
        [System.IO.File]::WriteAllText($passwordFile, $env:HAHA_APK_DEBUG_PASS)
        Invoke-BuildStep "$java\keytool.exe" "-J-Djava.io.tmpdir=$local\tmp" '-J-XX:-UsePerfData' -genkeypair -keystore $ks -storetype PKCS12 '-storepass:env' HAHA_APK_DEBUG_PASS -alias androiddebugkey -dname 'CN=Android Debug,O=hahascale,C=CN' -keyalg RSA -keysize 3072 -validity 10000 -noprompt
    }
    $env:HAHA_APK_DEBUG_PASS = [System.IO.File]::ReadAllText($passwordFile)
    }
    Complete-Package $job 'Llink/haha/p2p/MainActivity;' $apk $extra
    if ($WithSmokeTest) {
        $smoke = Join-Path $job 'smoke'
        New-Item -ItemType Directory -Path "$smoke\classes","$smoke\dex" -Force | Out-Null
        Invoke-BuildStep "$tools\aapt2.exe" link -I $platform --manifest "$PSScriptRoot\tests\AndroidManifest.xml" -o "$smoke\raw.apk"
        Invoke-BuildStep "$java\javac.exe" @compiler -source 8 -target 8 -bootclasspath "$tools\core-lambda-stubs.jar;$platform" -d "$smoke\classes" "$PSScriptRoot\tests\SmokeTest.java"
        Complete-Package $smoke 'Llink/haha/p2p/smoke/SmokeTest;' "$bin\hahascale-Android-2.2.0-smoke.apk"
    }
} finally {
    $env:HAHA_SIGN_RELEASE = $prevReleasePass
    $env:HAHA_APK_DEBUG_PASS = $prevPass
    $work = (Resolve-Path -LiteralPath $job).Path
    if ((Split-Path -Parent $work) -eq (Resolve-Path -LiteralPath $local).Path -and (Split-Path -Leaf $work) -match '^build-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
