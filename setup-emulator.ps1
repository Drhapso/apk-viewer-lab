# Script opcional para instalar el emulador Android y crear un dispositivo virtual ligero (AVD)
# NOTA: La descarga inicial del emulador + imagen de sistema es aprox. 1.5 - 2.5 GB.

$ErrorActionPreference = 'Stop'
$sdkRoot = "$env:LOCALAPPDATA\Android\Sdk"

Write-Host "=== Configuracion de Emulador Android para APK Lab ===" -ForegroundColor Cyan

if (-not (Test-Path "$sdkRoot\emulator\emulator.exe")) {
    Write-Host "1) Instalando paquete emulator..." -ForegroundColor Yellow
    android sdk install emulator
} else {
    Write-Host "1) emulator ya esta instalado." -ForegroundColor Green
}

if (-not (Test-Path "$sdkRoot\system-images\android-35\google_apis\x86_64")) {
    Write-Host "2) Instalando imagen de sistema API 35 (x86_64 google_apis)..." -ForegroundColor Yellow
    android sdk install "system-images/android-35/google_apis/x86_64"
} else {
    Write-Host "2) Imagen android-35/google_apis/x86_64 ya esta instalada." -ForegroundColor Green
}

Write-Host "3) Creando dispositivo virtual con perfil 'medium_phone'..." -ForegroundColor Yellow
Write-Host "   (Perfiles disponibles: android emulator create --list-profiles)" -ForegroundColor DarkGray
android emulator create medium_phone

Write-Host ""
Write-Host "Listo. Ya puedes iniciar el emulador desde APK Lab (pestana 'Emulador / ADB')" -ForegroundColor Green
Write-Host "o manualmente con:" -ForegroundColor Green
Write-Host "  android emulator list"
Write-Host "  android emulator start <nombre_avd>"
