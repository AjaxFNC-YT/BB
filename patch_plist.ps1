# patch_plist.ps1 - Patches Info.plist to enable Files app access on iOS
# Run this on the extracted IPA BEFORE re-signing
#
# Usage: .\patch_plist.ps1 -PlistPath ".\Payload\fangkuaipintu-mobile.app\Info.plist"

param(
    [Parameter(Mandatory=$true)]
    [string]$PlistPath
)

if (-not (Test-Path $PlistPath)) {
    Write-Host "Error: $PlistPath not found" -ForegroundColor Red
    exit 1
}

$content = Get-Content $PlistPath -Raw

# Check if keys already exist
if ($content -match "UIFileSharingEnabled") {
    Write-Host "UIFileSharingEnabled already exists in plist" -ForegroundColor Yellow
} else {
    # Insert before closing </dict>
    $insertBlock = @"
	<key>UIFileSharingEnabled</key>
	<true/>
	<key>LSSupportsOpeningDocumentsInPlace</key>
	<true/>
"@
    $content = $content -replace '</dict>\s*</plist>', "$insertBlock`n</dict>`n</plist>"
    Set-Content -Path $PlistPath -Value $content -NoNewline
    Write-Host "Patched $PlistPath" -ForegroundColor Green
    Write-Host "  - UIFileSharingEnabled = YES"
    Write-Host "  - LSSupportsOpeningDocumentsInPlace = YES"
}

Write-Host ""
Write-Host "After installing, open Files app > On My iPhone > the app" -ForegroundColor Cyan
Write-Host "Dumped JS will be in the 'BBDump' folder" -ForegroundColor Cyan
