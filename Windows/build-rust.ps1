#requires -Version 7.4
# Windows 10/11 x64 only: the client, its installer and the portable package.
# The edition for older systems is in LegacyWin.
[CmdletBinding()]
param([switch]$CheckOnly,[switch]$Test,[string]$Destination)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
$target='x86_64-pc-windows-msvc'
$client=Join-Path $PSScriptRoot 'client'
$setup=Join-Path $PSScriptRoot 'setup'
$versions=foreach($crate in $client,$setup){
    if((Get-Content -Raw -LiteralPath "$crate\Cargo.toml") -notmatch '(?m)^version = "(\d+\.\d+\.\d+)"'){throw "No version in $crate"}
    $Matches[1]
}
if($versions[0] -ne $versions[1]){throw 'Client and installer versions differ.'}
$version=$versions[0]
$stem="hahascale-Windows-x64-$version"
if(!$Destination){$Destination=Join-Path $root "dist\hahascale-$version-windows"}
$Destination=[IO.Path]::GetFullPath($Destination)
if(!$Destination.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Output must be inside the project directory.'}
if(!$CheckOnly -and (Test-Path -LiteralPath $Destination)){throw 'Choose a new output directory. Existing builds are preserved.'}

function Invoke-Cargo([string]$Crate,[string]$Command,[string[]]$More){
    & cargo $Command --manifest-path "$Crate\Cargo.toml" --locked --offline @More
    if($LASTEXITCODE){throw "cargo $Command failed in $Crate"}
}
# Each program is x64 and starts on a clean machine, without the test bridge.
# It carries every picture of the original icon.
function Test-Program([string]$Path){
    $data=[IO.File]::ReadAllBytes($Path)
    $pe=[BitConverter]::ToInt32($data,60)
    if([BitConverter]::ToUInt32($data,$pe) -ne 0x4550 -or [BitConverter]::ToUInt16($data,$pe+4) -ne 0x8664){throw "Not an x64 program: $Path"}
    $text=[Text.Encoding]::Latin1.GetString($data)
    if($text -match '(?i)vcruntime\d+(_\d+)?\.dll|--fixture'){throw "Unexpected runtime or test feature in $Path"}
    $ico=[IO.File]::ReadAllBytes("$PSScriptRoot\src\Link.ico")
    for($i=0;$i -lt [BitConverter]::ToUInt16($ico,4);$i++){
        $size=[BitConverter]::ToInt32($ico,6+16*$i+8)
        $from=[BitConverter]::ToInt32($ico,6+16*$i+12)
        if(!$text.Contains([Text.Encoding]::Latin1.GetString($ico,$from,$size),[StringComparison]::Ordinal)){throw "Icon changed in $Path"}
    }
}
# The notices of every crate in the two programs. Equal texts are written once.
function Get-Notices{
    $texts=[Collections.Generic.SortedDictionary[string,Collections.Generic.SortedSet[string]]]::new([StringComparer]::Ordinal)
    $crates=[Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach($crate in $client,$setup){
        $list=(Invoke-Cargo $crate metadata @('--format-version','1','--filter-platform',$target)) | ConvertFrom-Json -Depth 50
        $used=Invoke-Cargo $crate tree @('--target',$target,'--prefix','none','--edges','normal,build','--format','{p}') | ForEach-Object {$_ -replace ' \(\*\)$',''}
        foreach($p in $list.packages){
            $name="$($p.name) $($p.version)"
            if(!$p.source -or "$($p.name) v$($p.version)" -notin $used -or !$crates.Add("$name  $($p.license)  $($p.repository)")){continue}
            $files=@(Get-ChildItem -LiteralPath (Split-Path -Parent $p.manifest_path) -File | Where-Object Name -match '^(LICENSE|COPYING|UNLICENSE|NOTICE)')
            # A crate that comes without one.
            if(!$files.Count){$files=@(Get-Item -LiteralPath $(
                if($p.license -in 'Apache-2.0','MIT OR Apache-2.0'){"$(Split-Path -Parent (Split-Path -Parent $p.manifest_path))\aead-0.6.1\LICENSE-APACHE"}
                else{"$PSScriptRoot\..\Native\licenses\$($p.name)-$($p.version).txt"}
            ))}
            foreach($f in $files){
                $text=(Get-Content -Raw -LiteralPath $f.FullName).ReplaceLineEndings("`n").Trim()
                if(!$texts.ContainsKey($text)){$texts[$text]=[Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)}
                [void]$texts[$text].Add($name)
            }
        }
    }
    $line='='*72
    "Third-party components of hahascale $version for Windows`n`n"+($crates -join "`n")+"`n"+(-join ($texts.GetEnumerator() | ForEach-Object {
        "`n$line`n"+($_.Value -join ', ')+"`n$line`n`n"+$_.Key+"`n"
    }))
}

$saved=@{}
foreach($name in 'PATH','CARGO_HOME','RUSTUP_HOME','RUSTC_BOOTSTRAP','CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS'){$saved[$name]=[Environment]::GetEnvironmentVariable($name)}
try{
if(Test-Path -LiteralPath "$root\.tools\cargo\bin\cargo.exe"){
    $env:CARGO_HOME="$root\.tools\cargo"
    $env:RUSTUP_HOME="$root\.tools\rustup"
    $env:PATH="$env:CARGO_HOME\bin;$env:PATH"
}
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS='-C target-feature=+crt-static'
if($Test -or $CheckOnly){
    Invoke-Cargo $client test @('--target',$target)
    Invoke-Cargo $setup test @('--target',$target)
}
if($CheckOnly){Write-Output 'Offline Windows compilation and tests complete.';return}

Invoke-Cargo $setup build @('--target',$target,'--example','pack')
# Release programs carry a standard library built for size, from the rust-src
# component. A panic ends the program at once, without a message. The stable
# compiler allows this only with RUSTC_BOOTSTRAP.
if(!(Test-Path -LiteralPath "$(& rustc --print sysroot)\lib\rustlib\src\rust\library")){throw 'Run: rustup component add rust-src'}
$env:RUSTC_BOOTSTRAP='1'
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS+=' -Zunstable-options -Cpanic=immediate-abort'
$slim=@('-Zbuild-std=std,panic_abort','-Zbuild-std-features=optimize_for_size')
Invoke-Cargo $client build (@('--target',$target,'--release')+$slim)
Invoke-Cargo $setup build (@('--target',$target,'--release')+$slim)
$env:RUSTC_BOOTSTRAP=$null
$work=Join-Path $PSScriptRoot ('obj\app-'+[guid]::NewGuid().ToString('N'))
$pkg=Join-Path $work 'payload'
$outDir=Join-Path $work 'release'
$null=New-Item -ItemType Directory -Path $outDir,"$pkg\cli","$pkg\Licenses\wintun-0.14.1"
Copy-Item -LiteralPath "$client\target\$target\release\hahascale.exe" -Destination $pkg
# The command line has the same name, in a folder of its own for PATH.
Copy-Item -LiteralPath "$client\target\$target\release\hahascale-cli.exe" -Destination "$pkg\cli\hahascale.exe"
$installer="$setup\target\$target\release\hahascale-setup.exe"
Test-Program "$pkg\hahascale.exe"
Test-Program "$pkg\cli\hahascale.exe"
Test-Program $installer
# The unmodified official x64 DLL, with its license.
$wintun=Join-Path $PSScriptRoot 'Wintun'
if((Get-FileHash -LiteralPath "$wintun\wintun.dll").Hash -ne 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'){throw 'Unexpected Wintun component.'}
Copy-Item -LiteralPath "$wintun\wintun.dll" -Destination $pkg
Copy-Item -LiteralPath "$wintun\LICENSE.txt" -Destination "$pkg\Licenses\wintun-0.14.1"
Copy-Item -LiteralPath "$PSScriptRoot\README.md" -Destination $pkg
[IO.File]::WriteAllText("$pkg\Licenses\THIRD-PARTY.txt",(Get-Notices))
$files='hahascale.exe','cli/hahascale.exe','wintun.dll','README.md','Licenses/THIRD-PARTY.txt','Licenses/wintun-0.14.1/LICENSE.txt'

$zip=Join-Path $outDir "$stem.zip"
$archive=[IO.Compression.ZipFile]::Open($zip,[IO.Compression.ZipArchiveMode]::Create)
try{
    foreach($f in $files){[void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,"$pkg\$f",$f,[IO.Compression.CompressionLevel]::SmallestSize)}
}finally{$archive.Dispose()}
$exe=Join-Path $outDir "$stem-Setup.exe"
& "$setup\target\$target\debug\examples\pack.exe" $installer $pkg $exe @files
if($LASTEXITCODE){throw 'Could not pack the installer.'}
$check=Start-Process -FilePath $exe -ArgumentList '--verify' -Wait -PassThru
if($check.ExitCode){throw 'The installer did not verify its own files.'}
$hashes=Get-ChildItem -LiteralPath $outDir -File | Sort-Object Name | ForEach-Object {
    (Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant()+'  '+$_.Name
}
[IO.File]::WriteAllLines("$outDir\SHA256SUMS.txt",[string[]]$hashes,[Text.Encoding]::ASCII)
$null=New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Destination)
[IO.Directory]::Move($outDir,$Destination)
Write-Output $Destination
}finally{
    foreach($name in $saved.Keys){[Environment]::SetEnvironmentVariable($name,$saved[$name])}
}
