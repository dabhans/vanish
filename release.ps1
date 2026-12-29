# Builds the exe to publish: target\release\Vanish.exe
# Rust writes source paths into programs, and those contain the Windows user
# name of whoever builds them. This replaces them, then checks that it worked.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$flag = "target.x86_64-pc-windows-msvc.rustflags=['--remap-path-prefix=$env:USERPROFILE=~']"
cargo build --release --config $flag
if ($LASTEXITCODE -ne 0) { exit 1 }

$exe = Join-Path $PSScriptRoot 'target\release\Vanish.exe'
$bytes = [IO.File]::ReadAllBytes($exe)
$home_name = Split-Path $env:USERPROFILE -Leaf
foreach ($encoding in [Text.Encoding]::GetEncoding(28591), [Text.Encoding]::Unicode) {
    if ($encoding.GetString($bytes).IndexOf("Users\$home_name", [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        Write-Error "The exe still contains your user name. Do not publish it."
    }
}
$version = (Get-Item $exe).VersionInfo
"Built $exe"
"Version $($version.FileVersion) by $($version.CompanyName), $([math]::Round($bytes.Length / 1MB, 1)) MB"
