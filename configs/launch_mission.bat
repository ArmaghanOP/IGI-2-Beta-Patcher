@echo off
echo [ Toolset by Armaghan OP Org. ]
cd /d "%~dp0"

if not "%~1"=="" (
    start "" "igi2.exe" Level%~1
    exit /b
)

:menu
cls
echo ========================================
echo   IGI 2 - Direct Mission Launcher
echo ========================================
echo.
echo   [1] Mission 11 (location1\level1)
echo   [2] Mission 13 (location1\level3)
echo   [3] Mission 14 (location1\level4)
echo   [4] Mission 16 (location1\LEVEL6)
echo   [5] Mission 25 (location2\LEVEL5)
echo.
echo   [0] Launch normally (Main Menu)
echo.
set "OPT="
set /p OPT=Select an option [1-5, 0]: 

if "%OPT%"=="1" set "MISSION=11" & goto launch_mission
if "%OPT%"=="2" set "MISSION=13" & goto launch_mission
if "%OPT%"=="3" set "MISSION=14" & goto launch_mission
if "%OPT%"=="4" set "MISSION=16" & goto launch_mission
if "%OPT%"=="5" set "MISSION=25" & goto launch_mission
if "%OPT%"=="11" set "MISSION=11" & goto launch_mission
if "%OPT%"=="13" set "MISSION=13" & goto launch_mission
if "%OPT%"=="14" set "MISSION=14" & goto launch_mission
if "%OPT%"=="16" set "MISSION=16" & goto launch_mission
if "%OPT%"=="25" set "MISSION=25" & goto launch_mission
if "%OPT%"=="0" goto launch_menu
goto menu

:launch_mission
start "" "igi2.exe" Level%MISSION%
exit /b

:launch_menu
start "" "igi2.exe"
exit /b
