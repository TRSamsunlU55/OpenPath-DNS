@echo off
setlocal
set "CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" (
    echo [HATA] .NET Framework 4.x csc.exe bulunamadi.
    pause
    exit /b 1
)
"%CSC%" /nologo /target:winexe /platform:x64 /optimize+ /win32manifest:"%~dp0dns.manifest" /out:"%~dp0dns.exe" /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll "%~dp0Program.cs"
if %errorlevel% neq 0 (
    echo [HATA] Derleme basarisiz oldu.
    pause
    exit /b 1
)
echo [TAMAM] dns.exe basariyla derlendi.
endlocal
