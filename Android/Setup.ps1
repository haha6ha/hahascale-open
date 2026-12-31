# Works with Windows PowerShell 5.1 and PowerShell 7. Never changes machine settings.
[CmdletBinding()]
param(
    [string]$JdkSource = 'C:\Program Files (x86)\Android\openjdk\jdk-17.0.14',
    [string]$SdkSource = 'C:\Program Files (x86)\Android\android-sdk'
)
$ErrorActionPreference = 'Stop'
$local = Join-Path (Split-Path -Parent $PSScriptRoot) '.tools\android'
$bt = 'build-tools\35.0.0'
$platform = 'platforms\android-35'
function Copy-BuildFile([string]$source, [string]$out, [string]$relative) {
    $file = Join-Path $source $relative
    $dest = Join-Path $out $relative
    $destDir = Split-Path -Parent $dest
    if (!(Test-Path -LiteralPath $file)) {throw "Missing required input: $file"}
    New-Item -ItemType Directory -Force -Path $destDir | Out-Null
    Copy-Item -LiteralPath $file -Destination $destDir -Recurse -Force
}
if (!(Test-Path -LiteralPath (Join-Path $JdkSource 'bin\javac.exe'))) {throw "Set -JdkSource to the directory of JDK 17."}
if (!(Test-Path -LiteralPath (Join-Path $SdkSource "$platform\android.jar"))) {throw "Set -SdkSource to the directory of Android SDK 35."}
foreach ($name in 'bin','conf','legal','lib','release') {
    Copy-BuildFile $JdkSource "$local\jdk" $name
}
foreach ($name in 'aapt.exe','aapt2.exe','zipalign.exe','core-lambda-stubs.jar','libwinpthread-1.dll','lib64\libwinpthread-1.dll','lib\apksigner.jar','lib\d8.jar','NOTICE.txt','source.properties') {
    Copy-BuildFile $SdkSource "$local\sdk" "$bt\$name"
}
foreach ($name in 'android.jar','source.properties','data\api-versions.xml') {
    Copy-BuildFile $SdkSource "$local\sdk" "$platform\$name"
}
Write-Output "Android build tools are ready in $local"
