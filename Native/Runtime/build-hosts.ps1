#requires -Version 7.2
# Run from the prepared Windows workspace. Only Cargo target folders are written.
[CmdletBinding()]
param([switch]$Test, [string]$ClangBin, [string]$ZigInclude)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$targets = @('x86_64-unknown-linux-musl', 'i686-unknown-linux-musl', 'armv7-unknown-linux-musleabihf', 'aarch64-unknown-linux-musl')
if (!$ClangBin) {
    $ClangBin = (Get-ChildItem "$root\.tools\windows\native-net\*\bin\clang.exe" | Select-Object -First 1).DirectoryName
}
if (!$ZigInclude) {
    $ZigInclude = "$root\.tools\zig-cross\ziglang\lib\libc\include"
}
$headers = (Resolve-Path -LiteralPath $ZigInclude).Path.Replace('\','/')
foreach ($file in @("$ClangBin\clang.exe", "$ClangBin\llvm-ar.exe", "$headers/generic-musl/stdint.h")) {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing build dependency $file" }
}
$names = @('CARGO_HOME','RUSTUP_HOME','PATH','TARGET_CC','TARGET_AR','CFLAGS_x86_64_unknown_linux_musl','CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS')
$names += $targets | ForEach-Object { 'CARGO_TARGET_' + $_.ToUpperInvariant().Replace('-','_') + '_LINKER' }
$saved = @{}
foreach ($name in $names) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
function Invoke-HahascaleCargo {
    & cargo @args
    if ($LASTEXITCODE) { throw "Cargo failed ($LASTEXITCODE)" }
}
Push-Location -LiteralPath $PSScriptRoot
try {
    if (Test-Path "$root\.tools\cargo\bin\cargo.exe") {
        $env:CARGO_HOME = "$root\.tools\cargo"
        $env:RUSTUP_HOME = "$root\.tools\rustup"
        $env:PATH = "$env:CARGO_HOME\bin;$env:PATH"
    }
    if ($Test) {
        Invoke-HahascaleCargo test --locked --offline --all-targets
        Invoke-HahascaleCargo test --locked --offline --features modern --manifest-path ../Cargo.toml
    }
    $env:PATH = "$ClangBin;$env:PATH"
    $env:TARGET_CC = 'clang'
    $env:TARGET_AR = 'llvm-ar'
    $env:CFLAGS_x86_64_unknown_linux_musl = "-isystem $headers/x86_64-linux-musl -isystem $headers/generic-musl"
    foreach ($target in $targets) {
        [Environment]::SetEnvironmentVariable('CARGO_TARGET_' + $target.ToUpperInvariant().Replace('-','_') + '_LINKER','rust-lld')
        $options = @('--locked','--offline','--target',$target,'--bin','hahascale-linux','--bin','hahascale-server','--release')
        if ($Test) { Invoke-HahascaleCargo clippy @options '--' '-D' 'warnings' }
        Invoke-HahascaleCargo build @options
    }
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = '-C target-feature=+crt-static'
    Invoke-HahascaleCargo build --locked --offline --target x86_64-pc-windows-msvc --bin hahascale-server --release
    & "$PSScriptRoot\target\x86_64-pc-windows-msvc\release\hahascale-server.exe" --version
    if ($LASTEXITCODE) {throw "Windows Server smoke test failed"}
} finally {
    Pop-Location
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name,$saved[$name]) }
}
