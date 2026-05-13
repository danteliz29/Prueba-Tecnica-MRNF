@echo off
REM Set Java path
set JAVA_HOME=C:\Users\danteliz\tools\jdk17\jdk-17.0.19+10
set PATH=%JAVA_HOME%\bin;%PATH%

REM Navigate to the Spring Boot project directory
cd "C:\Users\danteliz\Documents\Prueba_Tecnica_MRNF\Segundo punto\vuln-api"

REM Start the backend server
echo Starting Spring Boot backend on http://localhost:8080
echo.
java -jar target/vuln-api-0.0.1-SNAPSHOT.jar
