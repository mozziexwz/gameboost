<#
.SYNOPSIS
  Build ProxyBridgeCore.dll (x64) from the pinned ProxyBridge submodule.

.DESCRIPTION
  1. Runs prepare-core-src.ps1: copies the pinned sources to .cache\core-src (the
     submodule stays pristine), normalizes line endings, applies and verifies
     every third_party\patches\*.patch.
  2. Compiles with the same cl.exe flags as upstream compile.ps1 and links against WinDivert.
  3. Writes ProxyBridgeCore.dll, WinDivert.dll and WinDivert64.sys to build\core\.

  Requires WinDivert from scripts\fetch-windivert.ps1. The default compiler
  is MSVC from Visual Studio 2022. Pass -ZigPath for a local Zig/MinGW build.
#>
[CmdletBinding()]
param(
    [string]$OutputDir = (Join-Path $PSScriptRoot '..\build\core'),
    [string]$ZigPath,
    [switch]$Test
)

$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$upstreamSrc = Join-Path $root 'third_party\ProxyBridge\Windows\src'
$workDir = Join-Path $root '.cache\core-src'
$winDivert = Join-Path $root '.cache\windivert\WinDivert-2.2.2-A'
$OutputDir = [IO.Path]::GetFullPath($OutputDir)

if (-not (Test-Path -LiteralPath (Join-Path $upstreamSrc 'ProxyBridge.c'))) {
    throw "ProxyBridge sources not found. Run: git submodule update --init"
}
if (-not (Test-Path -LiteralPath (Join-Path $winDivert 'x64\WinDivert.lib'))) {
    throw "WinDivert not found. Run: .\scripts\fetch-windivert.ps1"
}

if ($ZigPath) {
    if ($Test) { throw 'The native core tests require MSVC.' }
    $ZigPath = (Resolve-Path -LiteralPath $ZigPath).Path
} else {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere)) {
        throw 'MSVC not found. Install Visual Studio 2022 with the C++ workload, or specify -ZigPath.'
    }
    $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vsPath) { throw 'Visual Studio with the C++ x64 toolset was not found.' }
    $vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvarsall.bat'
}

# Fresh copy of the pinned sources with local patches applied and verified.
& (Join-Path $PSScriptRoot 'prepare-core-src.ps1')

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$sources = @(Get-ChildItem -LiteralPath $workDir -Filter '*.c' | Select-Object -ExpandProperty FullName)
$dll = Join-Path $OutputDir 'ProxyBridgeCore.dll'
$exports = Join-Path $workDir 'ProxyBridgeCore.def'

if ($ZigPath) {
    # The MinGW macro includes extern, which conflicts with the core's static
    # inline functions. Adjust it after the SDK headers have been included.
    $compat = Join-Path $workDir 'zig-mingw-inline.h'
    @'
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windivert.h>
#undef __forceinline
#define __forceinline __inline__ __attribute__((__always_inline__))
'@ | Set-Content -LiteralPath $compat -Encoding ascii
    $zigDLL = Join-Path $workDir 'ProxyBridgeCore.dll'
    $zigArgs = @('cc', '-target', 'x86_64-windows-gnu', '-O2', '-shared', '-DNDEBUG', '-DPROXYBRIDGE_EXPORTS',
        '-D_CRT_SECURE_NO_WARNINGS', '-D_WINSOCK_DEPRECATED_NO_WARNINGS', '-I', (Join-Path $winDivert 'include'),
        '-include', $compat, '-DPROXYBRIDGE_DEF', $exports) + $sources + @((Join-Path $winDivert 'x64\WinDivert.lib'),
        '-lws2_32', '-liphlpapi', '-o', $zigDLL)
    $zigCacheBefore = $env:ZIG_GLOBAL_CACHE_DIR
    if (-not $zigCacheBefore) { $env:ZIG_GLOBAL_CACHE_DIR = Join-Path $root '.cache\zig-global' }
    try {
        & $ZigPath @zigArgs
        if ($LASTEXITCODE -ne 0) { throw "zig cc failed with exit code $LASTEXITCODE" }
    } finally {
        $env:ZIG_GLOBAL_CACHE_DIR = $zigCacheBefore
    }
    if ($zigDLL -ne $dll) { Copy-Item -LiteralPath $zigDLL -Destination $dll -Force }
} else {
    # Flags mirror upstream Windows\compile.ps1 (v4.4.0).
    $quotedSources = ($sources | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $clArgs = '/nologo /utf-8 /O2 /Ot /GL /Gy /W4 /wd4100 /wd4189 /wd4267 /wd4244 /wd4996 ' +
        '/D_CRT_SECURE_NO_WARNINGS /D_WINSOCK_DEPRECATED_NO_WARNINGS /DPROXYBRIDGE_EXPORTS /DPROXYBRIDGE_DEF /DNDEBUG ' +
        '/arch:SSE2 /fp:fast /GS /guard:cf /Qpar ' +
        "/I`"$winDivert\include`" $quotedSources /LD " +
        "/Fo`"$workDir\\`" " +
        '/link /LTCG /OPT:REF /OPT:ICF /RELEASE /DYNAMICBASE /NXCOMPAT /guard:cf ' +
        "/DEF:`"$exports`" /LIBPATH:`"$winDivert\x64`" WinDivert.lib ws2_32.lib iphlpapi.lib " +
        "/IMPLIB:`"$workDir\ProxyBridgeCore.lib`" /OUT:`"$dll`""

    $cmd = "`"$vcvars`" x64 >nul && cl.exe $clArgs"
    cmd /c $cmd
    if ($LASTEXITCODE -ne 0) { throw "cl.exe failed with exit code $LASTEXITCODE" }

    if ($Test) {
        $objects = ($sources | ForEach-Object { '"' + [IO.Path]::ChangeExtension($_, '.obj') + '"' }) -join ' '
        $testExe = Join-Path $workDir 'core-test.exe'
        $argsTest = "/nologo /utf-8 /W4 /DPROXYBRIDGE_EXPORTS /DPROXYBRIDGE_DEF /I`"$workDir`" /I`"$winDivert\include`" " +
            "/Fo`"$workDir\core-test.obj`" `"$PSScriptRoot\tests\core.c`" $objects /link /LTCG /OUT:`"$testExe`" " +
            "/LIBPATH:`"$winDivert\x64`" WinDivert.lib ws2_32.lib iphlpapi.lib"
        cmd /c "`"$vcvars`" x64 >nul && cl.exe $argsTest"
        if ($LASTEXITCODE -ne 0) { throw 'Native test build failed' }
        Copy-Item -LiteralPath (Join-Path $winDivert 'x64\WinDivert.dll') -Destination $workDir
        & $testExe
        if ($LASTEXITCODE -ne 0) { throw "Native tests failed with exit code $LASTEXITCODE" }
    }
}

Copy-Item -LiteralPath (Join-Path $winDivert 'x64\WinDivert.dll') -Destination $OutputDir -Force
Copy-Item -LiteralPath (Join-Path $winDivert 'x64\WinDivert64.sys') -Destination $OutputDir -Force
Get-ChildItem -LiteralPath $OutputDir | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.Name
}
