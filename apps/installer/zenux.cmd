@setlocal & set "ZENUX_VIA_SHIM=1" & node "%~dp0..\bin\znxr-cli.js" %*
@if exist "%~dp0uninstalled" (cd /d "%TEMP%" & rmdir /s /q "%~dp0." & exit /b 0) else exit /b %ERRORLEVEL%
