[CmdletBinding()]
param([switch]$HostTest, [string]$Ndk = $env:ANDROID_NDK_HOME)
$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$tools = Join-Path $project '.tools'
if(Test-Path "$tools\cargo\bin\rustup.exe"){
    $env:RUSTUP_HOME = "$tools\rustup"
    $env:CARGO_HOME = "$tools\cargo"
    $env:PATH = "$tools\cargo\bin;$env:PATH"
}
$env:CARGO_TARGET_DIR = Join-Path $PSScriptRoot target
function Invoke-AndroidNativeStep {
    $exe, $options = $args
    & $exe @options
    if ($LASTEXITCODE) { throw "Native command failed: $exe" }
}
# Release programs carry a standard library built for size, from the rust-src
# component. A panic ends the program at once, without a message. The stable
# compiler allows this only with RUSTC_BOOTSTRAP.
if(!(Test-Path -LiteralPath "$(& rustc --print sysroot)\lib\rustlib\src\rust\library")){throw 'Run: rustup component add rust-src'}
$slim=@('-Zbuild-std=std,panic_abort','-Zbuild-std-features=optimize_for_size')
$abort = '-Zunstable-options -Cpanic=immediate-abort'
if($HostTest) {
    $target = "x86_64-pc-windows-msvc"
    Invoke-AndroidNativeStep cargo test --locked --offline --manifest-path "$PSScriptRoot\Cargo.toml"
    # The connection tests use the same small library as the phone.
    $env:RUSTC_BOOTSTRAP = '1'
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = $abort
    Invoke-AndroidNativeStep cargo build --locked --offline --manifest-path "$PSScriptRoot\Cargo.toml" --target $target --release @slim
    return
}
$env:RUSTC_BOOTSTRAP = '1'
if(!$Ndk){$Ndk = Join-Path $tools 'android\android-ndk-r30'}
$llvm = "$Ndk\toolchains\llvm\prebuilt\windows-x86_64\bin"
if(!(Test-Path "$llvm\clang.exe")){throw 'Install NDK r30 or set ANDROID_NDK_HOME.'}
foreach($target in @(
    @('arm64-v8a','aarch64-linux-android','aarch64-linux-android21'),
    @('armeabi-v7a','armv7-linux-androideabi','armv7a-linux-androideabi21'),
    @('x86_64','x86_64-linux-android','x86_64-linux-android21'),
    @('x86','i686-linux-android','i686-linux-android21')
)){
    $abi, $rust, $triple = $target
    $bin = "$env:CARGO_TARGET_DIR\jni\$abi"
    $file = "$bin\libhahascale_net.so"
    $null=New-Item -ItemType Directory -Path $bin -Force
    # The NDK supplies the linker, the platform libraries and the 16 KB page size.
    # A panic aborts at once, so the unwind tables would never be read.
    $key = 'CARGO_TARGET_' + $rust.ToUpper().Replace('-','_')
    Set-Item "env:${key}_LINKER" "$llvm\clang.exe"
    # The cipher library contains some C and assembly.
    $cc = $rust.Replace('-','_')
    Set-Item "env:CC_$cc" "$llvm\clang.exe"
    Set-Item "env:AR_$cc" "$llvm\llvm-ar.exe"
    Set-Item "env:CFLAGS_$cc" "--target=$triple"
    Set-Item "env:${key}_RUSTFLAGS" ((@("--target=$triple",'-Wl,-soname,libhahascale_net.so',
        '-Wl,-z,max-page-size=16384','-Wl,-z,relro,-z,now,-z,defs','-Wl,--gc-sections,--icf=all'|ForEach-Object {"-Clink-arg=$_"}) -join ' ') + " -Cforce-unwind-tables=no $abort")
    Invoke-AndroidNativeStep cargo build --locked --offline --manifest-path "$PSScriptRoot\Cargo.toml" --release --target $rust @slim
    Copy-Item -LiteralPath "$env:CARGO_TARGET_DIR\$rust\release\libhahascale_net.so" -Destination $file -Force
    $symbols = Invoke-AndroidNativeStep "$llvm\llvm-nm.exe" --dynamic --defined-only $file
    foreach($method in 'open','close','call','run','directory','feed','output'){
        if(!($symbols -match "Java_link_haha_p2p_NativeMesh_$method$")){throw "Missing JNI export $method on $abi"}
    }
    $headers = Invoke-AndroidNativeStep "$llvm\llvm-readelf.exe" -lW $file
    $loads = @($headers|Where-Object {$_ -match '^\s*LOAD\s'})
    if(!$loads.Count -or ($loads -notmatch '0x4000\s*$')){throw "Unexpected ELF alignment for $abi"}
    # Android 5 finds symbols only through the older hash table. The linker leaves it out for API 23 and later.
    if(!((Invoke-AndroidNativeStep "$llvm\llvm-readelf.exe" -d $file) -match '\(HASH\)')){throw "Android 5 cannot load $abi"}
    Write-Output ("Built " + $abi + " " + (Get-Item -LiteralPath $file).Length + " bytes")
}
