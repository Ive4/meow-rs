param(
    [Parameter(Mandatory)][string]$CoreLibrary,
    [Parameter(Mandatory)][string]$SharedRuntime,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$TestKey,
    [string]$AndroidSdk = "$env:LOCALAPPDATA/Android/Sdk"
)

$ErrorActionPreference = 'Stop'
$core = (Resolve-Path -LiteralPath $CoreLibrary).Path
$runtime = (Resolve-Path -LiteralPath $SharedRuntime).Path
$manifest = Join-Path $PSScriptRoot 'AndroidManifest.xml'
$tools = Join-Path $AndroidSdk 'build-tools/36.0.0'
$platform = Join-Path $AndroidSdk 'platforms/android-36/android.jar'
$out = New-Item -ItemType Directory -Force -Path $OutputDirectory
$classes = New-Item -ItemType Directory -Force -Path (Join-Path $out.FullName 'classes')
$dex = New-Item -ItemType Directory -Force -Path (Join-Path $out.FullName 'dex')
$javaFiles = @(Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -Filter '*.java' |
    Select-Object -ExpandProperty FullName)

& javac.exe --release 8 -cp $platform -d $classes.FullName @javaFiles
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$classFiles = @(Get-ChildItem -LiteralPath $classes.FullName -Recurse -Filter '*.class' |
    Select-Object -ExpandProperty FullName)
& "$tools/d8.bat" --min-api 24 --lib $platform --output $dex.FullName @classFiles
if ($LASTEXITCODE) { exit $LASTEXITCODE }

$unsigned = Join-Path $out.FullName 'unsigned.apk'
$aligned = Join-Path $out.FullName 'aligned.apk'
$signed = Join-Path $out.FullName 'fixture.apk'
& "$tools/aapt2.exe" link --manifest $manifest -I $platform --min-sdk-version 24 --target-sdk-version 36 -o $unsigned
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$zip = [IO.Compression.ZipFile]::Open($unsigned, [IO.Compression.ZipArchiveMode]::Update)
try {
    $entries = @{
        'classes.dex' = Join-Path $dex.FullName 'classes.dex'
        'lib/x86_64/libflclash_rust.so' = $core
        'lib/x86_64/libc++_shared.so' = $runtime
    }
    foreach ($entry in $entries.GetEnumerator()) {
        $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $zip, $entry.Value, $entry.Key
        )
    }
} finally {
    $zip.Dispose()
}
& "$tools/zipalign.exe" -f -P 16 4 $unsigned $aligned
if ($LASTEXITCODE) { exit $LASTEXITCODE }

if (!(Test-Path -LiteralPath $TestKey)) {
    $javaHome = (& java.exe -XshowSettings:properties -version 2>&1 |
        Select-String '^\s*java\.home\s*=\s*(.*)$').Matches[0].Groups[1].Value
    & "$javaHome/bin/keytool.exe" -genkeypair -noprompt -storetype PKCS12 `
        -keystore $TestKey -storepass android -keypass android -alias fixture `
        -keyalg RSA -keysize 2048 -validity 3650 -dname 'CN=meow-rs VPN fixture'
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
& "$tools/apksigner.bat" sign --ks $TestKey --ks-key-alias fixture --ks-pass pass:android `
    --key-pass pass:android --out $signed $aligned
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& "$tools/apksigner.bat" verify $signed
if ($LASTEXITCODE) { exit $LASTEXITCODE }
Write-Output $signed
