# Builds the PenRep Burp Suite extension (requires JDK 17+). Output: dist\penrep-burp.jar,
# also copied to frontend\public\downloads so users can download it from PenRep.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$api = "lib\montoya-api.jar"
if (-not (Test-Path $api)) {
    New-Item -ItemType Directory -Force lib | Out-Null
    curl.exe -sfL -o $api "https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/2026.7/montoya-api-2026.7.jar"
    if ($LASTEXITCODE -ne 0) { throw "Could not download the Montoya API" }
}

Remove-Item -Recurse -Force build -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force build\classes, dist | Out-Null
$sources = Get-ChildItem -Recurse src\main\java -Filter *.java | ForEach-Object { $_.FullName }
javac --release 17 -encoding UTF-8 -Xlint:all -cp $api -d build\classes $sources
if ($LASTEXITCODE -ne 0) { throw "javac failed" }
jar --create --file dist\penrep-burp.jar -C build\classes .
if ($LASTEXITCODE -ne 0) { throw "jar failed" }

$downloads = Join-Path $PSScriptRoot "..\frontend\public\downloads"
New-Item -ItemType Directory -Force $downloads | Out-Null
Copy-Item dist\penrep-burp.jar $downloads -Force
Write-Host "Built dist\penrep-burp.jar"
