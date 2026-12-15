@echo off
rem Starts the PenRep backend (FastAPI :8000) and frontend (Next.js :3000) in their own windows.
rem   run.bat        development mode (hot reload)
rem   run.bat prod   production build of the frontend, then start
setlocal
cd /d "%~dp0"

set "MODE=%~1"
if "%MODE%"=="" set "MODE=dev"

where python >nul 2>&1 || (echo Python 3.11+ is required and must be on PATH. & goto :fail)
where npm >nul 2>&1 || (echo Node.js 20+ is required and must be on PATH. & goto :fail)

if not exist "backend\.venv\Scripts\python.exe" (
    echo Creating backend virtual environment...
    python -m venv backend\.venv || goto :fail
    backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt || goto :fail
)

if not exist "frontend\node_modules" (
    echo Installing frontend packages...
    pushd frontend
    call npm install || (popd & goto :fail)
    popd
)

echo Starting backend on http://127.0.0.1:8000 ...
start "PenRep backend" /D "%~dp0backend" cmd /k ".venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000"

if /i "%MODE%"=="prod" (
    echo Building and starting frontend on http://localhost:3000 ...
    start "PenRep frontend" /D "%~dp0frontend" cmd /k "npm run build && npm run start"
) else (
    echo Starting frontend on http://localhost:3000 ...
    start "PenRep frontend" /D "%~dp0frontend" cmd /k "npm run dev"
)

echo Waiting for the web app...
set /a TRIES=0
:wait
set /a TRIES+=1
curl -s -o nul http://localhost:3000/login && goto :open
if %TRIES% geq 90 (echo The frontend did not answer yet; check the "PenRep frontend" window. & goto :end)
ping -n 3 127.0.0.1 >nul
goto :wait

:open
start "" http://localhost:3000
echo PenRep is running. Close the two windows to stop it.
goto :end

:fail
echo.
echo Startup failed.
pause
exit /b 1

:end
endlocal