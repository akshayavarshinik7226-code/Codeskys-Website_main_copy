@echo off
setlocal
cd /d "%~dp0kova"
set "CTL=powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0kova\tools\local_ctl.ps1""

rem One server only: if Codeskys already answers, open it; if another program holds port 5000, say which.
%CTL% status
if %errorlevel%==0 (
  echo Codeskys is already running at http://127.0.0.1:5000
  start "" "http://127.0.0.1:5000/"
  exit /b 0
)
if %errorlevel%==2 (
  echo Codeskys was not started.
  pause
  exit /b 1
)

call "%~dp0SETUP-CODESKYS.bat"
if errorlevel 1 (
  echo Setup failed: see the messages above.
  pause
  exit /b 1
)

set "KOVA_ENV=local"
set "KOVA_HOST=127.0.0.1"
set "KOVA_PORT=5000"
set "KOVA_PUBLIC_URL=http://127.0.0.1:5000"
set "KOVA_INSTANCE_DIR=%CD%\instance-local"
set "KOVA_INLINE_WORKER=1"
set "KOVA_GIT_LOOKUPS=1"
set "KOVA_LOCAL_DOCKER=1"
set "KOVA_SITES_DOMAIN="
set "KOVA_STATIC_SITES_DOMAIN="
set "KOVA_MANAGED_DATABASES=0"
rem Persistent volumes: Docker named volumes kept across deployments (kova.volumes, kova.localdocker.sync_volumes).
set "KOVA_VOLUMES=1"
rem Sign-up codes are emailed (Brevo SMTP from instance-local\smtp.env, private and git-ignored).
set "KOVA_EMAIL_OTP=1"
if exist "%CD%\instance-local\smtp.env" (
  for /f "usebackq eol=# tokens=1,* delims==" %%A in ("%CD%\instance-local\smtp.env") do set "%%A=%%B"
  echo Email: verification codes are emailed with the settings in instance-local\smtp.env.
) else (
  echo Email: instance-local\smtp.env not found - verification codes are shown in the server window.
)

rem Managed databases: the shared local PostgreSQL server (container codeskys-local-postgres, data in the
rem codeskys-local-pg volume). Its admin URL lives in instance-local\dbservice.env (private and git-ignored).
if exist "%CD%\instance-local\dbservice.env" (
  docker start codeskys-local-postgres >nul 2>&1
  for /f "usebackq eol=# tokens=1,* delims==" %%A in ("%CD%\instance-local\dbservice.env") do set "%%A=%%B"
  echo Databases: shared PostgreSQL from instance-local\dbservice.env.
) else (
  echo Databases: instance-local\dbservice.env not found - managed databases are unavailable.
)

rem Storage: the local Garage S3 server (container codeskys-garage from kova\infra\storage, data in the
rem codeskys-storage_garage-* volumes). The website's settings live in instance-local\storage.env (private and git-ignored).
if exist "%CD%\instance-local\storage.env" (
  docker start codeskys-garage >nul 2>&1
  for /f "usebackq eol=# tokens=1,* delims==" %%A in ("%CD%\instance-local\storage.env") do set "%%A=%%B"
  echo Storage: Garage from instance-local\storage.env.
) else (
  echo Storage: instance-local\storage.env not found - object storage is unavailable.
)

rem Functions: the isolated function runner (kova\infra\functions\runner.py, 127.0.0.1:8790) runs each invocation
rem in a locked-down container. Its URL and token live in instance-local\functions.env (private and git-ignored).
if exist "%CD%\instance-local\functions.env" (
  for /f "usebackq eol=# tokens=1,* delims==" %%A in ("%CD%\instance-local\functions.env") do set "%%A=%%B"
  %CTL% runner
) else (
  echo Functions: instance-local\functions.env not found - functions are unavailable.
)

rem The server runs in its own window, independent of this one. cmd /k keeps that window open if the server
rem stops, so its error can be read. Close the window or run STOP-CODESKYS.bat to stop Codeskys.
start "Codeskys server - http://127.0.0.1:5000" cmd /k ""%CD%\.venv\Scripts\python.exe" tools\local_server.py"

echo Waiting for Codeskys to answer on http://127.0.0.1:5000 ...
%CTL% wait
if errorlevel 1 (
  pause
  exit /b 1
)
echo Codeskys is running at http://127.0.0.1:5000
start "" "http://127.0.0.1:5000/"
exit /b 0
