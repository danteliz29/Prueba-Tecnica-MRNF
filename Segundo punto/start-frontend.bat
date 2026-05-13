@echo off
REM Set Node.js path
set NODE_PATH=C:\Users\danteliz\tools\nodejs\node-v20.19.2-win-x64
set PATH=%NODE_PATH%;%PATH%

REM Navigate to the Angular project directory
cd "C:\Users\danteliz\Documents\Prueba_Tecnica_MRNF\Segundo punto\vuln-frontend"

REM Start the development server
echo Starting Angular development server on http://localhost:4200
echo Make sure the backend is running on http://localhost:8080
echo.
call npm start
