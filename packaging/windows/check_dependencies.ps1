$ErrorActionPreference = "Stop"

Write-Host "Checking Netmon_UI Windows 11 dependencies..."
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
    Write-Error "Python 3.11+ not found on PATH."
    exit 1
}

python -c "import sys; assert sys.version_info >= (3, 11), 'Python 3.11+ required'"
python -c "import PyQt5, psutil, httpx, websockets; print('Core Python GUI dependencies verified.')"

$vcReg = "HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64"
if (Test-Path $vcReg) {
    Write-Host "Microsoft Visual C++ x64 Runtime detected."
} else {
    Write-Warning "VC++ x64 Runtime registry key not found; PyInstaller bundles Qt runtime DLLs, or install Microsoft VC++ Redistributable if prompted."
}
