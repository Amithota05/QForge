@echo off
setlocal
cd /d "%~dp0"
set "QFORGE_HOME=%CD%\.qforge"
set "QFORGE_MASTER_FILE="
if not exist "bin\qforge.exe" (
  echo Build first with Go 1.27.5 or later using go build -trimpath -o bin\qforge.exe ./cmd/qforge
  pause
  exit /b 1
)
if not exist ".qforge" (
  "bin\qforge.exe" init
  if errorlevel 1 goto failed
)
echo Open http://127.0.0.1:8787 in your browser.
echo Choose .qforge\tokens\atelier\admin to create your first project.
echo Press Ctrl+C here to stop the service.
"bin\qforge.exe" serve
if errorlevel 1 goto failed
exit /b 0
:failed
echo Startup failed. Check the error above. Do not delete an existing workspace.
pause
exit /b 1
