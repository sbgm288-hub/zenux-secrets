@setlocal & set "ZENUX_VIA_SHIM=1" & node "%~dp0..\bin\znxr-wincli.js" %*
@if exist "%~dp0uninstalled" (cd /d "%TEMP%" & (goto) 2>nul & rmdir /s /q "%~dp0.") else exit /b %ERRORLEVEL%
