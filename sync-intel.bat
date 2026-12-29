@echo off
chcp 65001 >nul
setlocal
pushd "%~dp0"

echo ==================================================
echo   WAF 資安戰情中心 — 手動立即同步真實情資與 DB-IP
echo ==================================================
echo   提示：透過 start-waf-soc.bat 啟動後，後端已內建
echo         每 15 分鐘自動於背景同步外部情資/KEV/TWCERT。
echo         本批次檔用於「立即強制手動更新（含 DB-IP）」。
echo ==================================================
echo.

if not exist ".venv\Scripts\python.exe" (
    echo [錯誤] 找不到專案虛擬環境 .venv\Scripts\python.exe
    popd
    endlocal
    pause
    exit /b 1
)

".venv\Scripts\python.exe" -m pipeline.sync_all --enrich-events
echo.
echo 手動同步完成！戰情牆會自動重新整理顯示最新真實資料。
popd
endlocal
pause
