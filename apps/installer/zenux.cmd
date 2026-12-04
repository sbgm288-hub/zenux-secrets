@setlocal & set "ZENUX_VIA_SHIM=1" & set "ZENUX_SHIM_DIR=%~dp0" & node "%~dp0..\bin\znxr-wincli.js" %*
@if exist "%~dp0uninstalled" if /i "%ZENUX_SHIM_DIR:~-5%"=="\cli\" (cd /d "%TEMP%" & (goto) 2>nul & rmdir /s /q "%~dp0.")
@exit /b %ERRORLEVEL%
