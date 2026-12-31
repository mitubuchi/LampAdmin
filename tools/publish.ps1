<#
.SYNOPSIS
    ほかの Windows PC に渡すための ZIP を作る。

.DESCRIPTION
    LampAdmin.exe を .NET 10 の実行環境ごとまとめて（自己完結型）、ZIP にする。受け取った PC に .NET は要らない。
    同梱する実行環境は、公式の一覧で見た最新の修正版にする。.NET にセキュリティ修正が出たら作り直すこと。
    結果は artifacts\publish\ に置く（git には入れない）。版は LampAdmin.Wpf.csproj の <Version> から取る。

.EXAMPLE
    pwsh -File tools\publish.ps1
#>
$ErrorActionPreference = 'Stop'
$runtime = 'win-x64'
$root = Split-Path $PSScriptRoot -Parent

# PATH の dotnet が 10 でなければ、ユーザーのフォルダーに入れたものを使う
$dotnet = @((Get-Command dotnet -ErrorAction SilentlyContinue).Source, "$env:LOCALAPPDATA\Programs\dotnet10\dotnet.exe") |
    Where-Object { $_ -and (Test-Path $_) -and (@(& $_ --list-sdks 2>$null) -match '^10\.') } | Select-Object -First 1
if (-not $dotnet) { throw '.NET 10 の SDK が見つかりません。https://dotnet.microsoft.com/download/dotnet/10.0 から入れてください' }

$net = Invoke-RestMethod 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json'
if ($net.'support-phase' -eq 'eol') { throw '.NET 10 のサポートが終わっています。新しい版に移してから作ってください' }
$netVersion = $net.'latest-runtime'

$project = Join-Path $root 'src\LampAdmin.Wpf\LampAdmin.Wpf.csproj'
[xml]$csproj = [System.IO.File]::ReadAllText($project)
$version = @($csproj.Project.PropertyGroup.Version | Where-Object { $_ })[0]
if (-not $version) { throw 'LampAdmin.Wpf.csproj に <Version> がありません' }

$name = "LampAdmin-$version-$runtime"
$publishRoot = Join-Path $root 'artifacts\publish'
$out = Join-Path $publishRoot $name
$zip = "$out.zip"
$hashFile = "$zip.sha256.txt"
New-Item -ItemType Directory -Force $publishRoot | Out-Null
foreach ($old in $out, $zip, $hashFile) { if (Test-Path $old) { Remove-Item $old -Recurse -Force } }

Write-Host "発行しています（.NET $netVersion を同梱）"
& $dotnet publish $project -c Release -r $runtime --self-contained true -o $out `
    "-p:RuntimeFrameworkVersion=$netVersion" -p:SatelliteResourceLanguages=ja -p:DebugType=none -p:DebugSymbols=false --nologo -v q
if ($LASTEXITCODE -ne 0) { throw "dotnet publish が失敗しました（終了コード $LASTEXITCODE）" }

# 頼んだ版が本当に入ったかを、できたもので確かめる
$included = ([System.IO.File]::ReadAllText((Join-Path $out 'LampAdmin.runtimeconfig.json')) | ConvertFrom-Json).runtimeOptions.includedFrameworks
if (@($included | Where-Object version -ne $netVersion).Count -or -not $included) { throw ".NET $netVersion が同梱されていません" }

# メモ帳で読めるよう、BOM 付きの UTF-8 と CRLF にする
function Write-Doc([string]$file, [string]$text) {
    [System.IO.File]::WriteAllText((Join-Path $out $file), ($text -replace "`r?`n", "`r`n"), (New-Object System.Text.UTF8Encoding $true))
}
$readme = [System.IO.File]::ReadAllText((Join-Path $root 'dist\README.txt'))
Write-Doc 'README.txt' $readme.Replace('{{VERSION}}', $version).Replace('{{NET}}', $netVersion)
$license = [System.IO.File]::ReadAllText((Join-Path $root 'LICENSE')) -replace "`r?`n", "`n"
Write-Doc 'LICENSE.txt' $license

# ライセンスの表示。実際に同梱したもの（deps.json）から拾うので、依存が増えても漏れない
$nuget = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { Join-Path $HOME '.nuget\packages' }
$deps = [System.IO.File]::ReadAllText((Join-Path $out 'LampAdmin.deps.json')) | ConvertFrom-Json
$n = New-Object System.Collections.Generic.List[string]
$n.Add("LampAdmin $version に同梱している、ほかの人が作ったもの")
$n.Add('')
$n.Add('LampAdmin 自身のライセンスは LICENSE.txt（MIT）。次のものも、それぞれの著作権者が MIT で公開している。')
$n.Add('MIT の全文は、このあとにある。.NET が含むほかの人の成果物の表示は、最後に付けた。')
$n.Add('')
$n.Add(".NET $netVersion（https://github.com/dotnet/runtime 、https://github.com/dotnet/wpf）")
$n.Add('  Copyright (c) .NET Foundation and Contributors')
foreach ($library in $deps.libraries.PSObject.Properties | Where-Object { $_.Value.type -eq 'package' } | Sort-Object Name) {
    $id, $packageVersion = $library.Name -split '/'
    $spec = Join-Path $nuget "$($id.ToLowerInvariant())\$packageVersion\$($id.ToLowerInvariant()).nuspec"
    [xml]$nuspec = [System.IO.File]::ReadAllText($spec)
    $meta = $nuspec.package.metadata
    # MIT 以外が入ってきたら、表示の書き方を確かめるまで作らない
    if ($meta.license.type -ne 'expression' -or $meta.license.'#text' -ne 'MIT') { throw "MIT と確かめられないパッケージ: $($library.Name)" }
    if (-not $meta.copyright) { throw "著作権の表示が無いパッケージ: $($library.Name)" }
    $n.Add('')
    $url = @($meta.projectUrl, $meta.repository.url) | Where-Object { $_ } | Select-Object -First 1
    $n.Add("$id $packageVersion" + $(if ($url) { "（$url）" }))
    $n.Add('  ' + ($meta.copyright -replace '\s+', ' ').Trim())
}
$n.Add('')
$n.Add('──────── MIT License ────────')
$n.Add('')
$n.Add($license.Substring($license.IndexOf('Permission is hereby granted')).TrimEnd())
foreach ($pack in 'microsoft.netcore.app.runtime', 'microsoft.windowsdesktop.app.runtime') {
    $dir = Join-Path $nuget "$pack.$runtime\$netVersion"
    $file = Get-ChildItem $dir -File -ErrorAction SilentlyContinue | Where-Object Name -eq 'THIRD-PARTY-NOTICES.TXT' | Select-Object -First 1
    if ($file) {
        $n.Add(''); $n.Add("──────── $pack の THIRD-PARTY-NOTICES ────────"); $n.Add('')
        $n.Add([System.IO.File]::ReadAllText($file.FullName).TrimEnd())
    }
    elseif ($pack -like '*netcore*') { throw ".NET のライセンスの表示が見つかりません: $dir" }
}
Write-Doc 'THIRD-PARTY-NOTICES.txt' (($n -join "`n") + "`n")

Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($out, $zip, [System.IO.Compression.CompressionLevel]::Optimal, $true)
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash
[System.IO.File]::WriteAllText($hashFile, "$hash  $name.zip`r`n", (New-Object System.Text.UTF8Encoding $false))

$files = Get-ChildItem $out -Recurse -File
Write-Host "作りました: $zip"
Write-Host ("  ZIP {0:N1} MB / 展開すると {1:N1} MB（{2} ファイル）" -f ((Get-Item $zip).Length / 1MB), (($files | Measure-Object Length -Sum).Sum / 1MB), $files.Count)
Write-Host "  SHA-256 $hash"
