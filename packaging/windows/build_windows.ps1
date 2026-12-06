$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Resolve-Path "$ScriptDir\..\.."

Push-Location $ScriptDir
try {
    & "$ScriptDir\check_dependencies.ps1"
    python -m PyInstaller --noconfirm --clean "$ScriptDir\netmon_ui.spec"
    python -m PyInstaller --noconfirm --clean --onefile "$ScriptDir\netmon_privileged_helper.spec"
    $Iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($Iscc) {
        & $Iscc.Source "$ScriptDir\netmon_ui.iss"
        Write-Host "Built Windows installer in $ScriptDir\dist"
    } else {
        Write-Host "Inno Setup (ISCC.exe) not found; standalone app bundle created in $ScriptDir\dist\Netmon_UI"
    }
} finally {
    Pop-Location
}
