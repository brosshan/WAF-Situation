@echo off
chcp 65001 >nul
setlocal
pushd "%~dp0"

echo ==================================================
echo   WAF 資安戰情中心 — Phase 1/2 本機啟動器
echo ==================================================
echo.

if not exist ".venv\Scripts\python.exe" (
    echo [錯誤] 找不到專案虛擬環境 .venv\Scripts\python.exe
    echo 請先於專案根目錄建立 .venv 並安裝 backend\requirements.txt
    echo.
    popd
    endlocal
    pause
    exit /b 1
)

if not exist "frontend\node_modules" (
    echo [錯誤] 找不到前端依賴目錄 frontend\node_modules
    echo 請先執行：cd frontend ^&^& npm install
    echo.
    popd
    endlocal
    pause
    exit /b 1
)

set "NEED_WAIT=0"

netstat -ano | findstr /R /C:":8000 .*LISTENING" >nul
if errorlevel 1 (
    echo [1/3] 啟動後端 FastAPI（.venv，僅綁定 127.0.0.1:8000）...
    start "WAF SOC Backend (127.0.0.1:8000)" /D "%~dp0" cmd /k ".venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000"
    set "NEED_WAIT=1"
) else (
    echo [1/3] 後端 FastAPI 已在 127.0.0.1:8000 執行中，略過重複啟動。
)

netstat -ano | findstr /R /C:":5173 .*LISTENING" >nul
if errorlevel 1 (
    echo [2/3] 啟動前端 Vite（僅綁定 127.0.0.1:5173）...
    start "WAF SOC Frontend (127.0.0.1:5173)" /D "%~dp0frontend" cmd /k "npm run dev"
    set "NEED_WAIT=1"
) else (
    echo [2/3] 前端 Vite 已在 127.0.0.1:5173 執行中，略過重複啟動。
)

if "%NEED_WAIT%"=="1" (
    echo [3/3] 等待服務啟動後開啟瀏覽器...
    timeout /t 3 /nobreak >nul
) else (
    echo [3/3] 服務皆已在背景執行，直接開啟瀏覽器...
)

start "" "http://127.0.0.1:5173"

echo.
echo 已就緒！
echo   前端戰情牆：http://127.0.0.1:5173
echo   後端 API 文件：http://127.0.0.1:8000/docs
echo.
echo 停止服務方式：直接關閉對應的 Backend 與 Frontend 終端視窗。
echo.

popd
endlocal
pause
