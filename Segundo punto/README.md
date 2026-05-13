# Vulnerability Management System

A complete full-stack application for managing and visualizing CVE/CWE vulnerabilities from CISA KEV and Nuclei catalogs.

## Project Structure

```
Segundo punto/
├── vuln-api/                 # Spring Boot 3.5.0 REST API Backend
│   ├── src/
│   │   └── main/java/com/mrnf/vulnapi/
│   │       ├── entity/          # JPA Entity (Vulnerability.java)
│   │       ├── repository/      # Data Access Layer (VulnerabilityRepository.java)
│   │       ├── service/         # Business Logic (VulnerabilityService.java)
│   │       ├── controller/      # REST API Endpoints (VulnerabilityController.java)
│   │       ├── config/          # CORS Configuration (CorsConfig.java)
│   │       └── VulnApiApplication.java
│   ├── pom.xml                  # Maven Dependencies
│   ├── target/
│   │   └── vuln-api-0.0.1-SNAPSHOT.jar
│   ├── vuln-db.h2.db           # H2 File-based Database
│   └── application.properties   # Server Configuration
│
├── vuln-frontend/              # Angular 19 Web Frontend
│   ├── src/app/
│   │   ├── components/
│   │   │   └── vulnerability-list/
│   │   │       ├── vulnerability-list.ts    # Component Logic
│   │   │       ├── vulnerability-list.html  # Template
│   │   │       └── vulnerability-list.css   # Styles
│   │   ├── services/
│   │   │   └── vulnerability.ts             # HTTP Service
│   │   ├── app.ts                           # Root Component
│   │   └── app.html
│   ├── package.json
│   ├── angular.json
│   └── dist/                    # Production Build Output
│
├── start-backend.bat            # Startup Script for Backend
├── start-frontend.bat           # Startup Script for Frontend
├── cwe_analysis.json            # CWE Metrics & Rankings
├── cpe_ranking.json             # CPE Vendor/Product Rankings
├── trend_analysis.json          # Monthly CVE Trend Analysis
└── enriched_vulnerabilities.csv # Vulnerabilities with CVSS, CWE, Description
```

## Technology Stack

### Backend
- **Framework:** Spring Boot 3.5.0
- **Language:** Java 17 (OpenJDK)
- **Database:** H2 (File-based, auto-persisted)
- **Build:** Maven 3 (Maven Wrapper)
- **API:** REST with JPA/Hibernate
- **CORS:** Enabled for localhost:4200

### Frontend
- **Framework:** Angular 19 (Standalone Components)
- **Language:** TypeScript
- **Build Tool:** ng (Angular CLI)
- **Runtime:** Node.js 20.19.2
- **Styling:** CSS3 with responsive design

### Development Environment
- **JDK:** OpenJDK 17.0.19 (Portable)
- **Node.js:** 20.19.2 (Portable)
- **Python:** For data analysis (Phase 1)

## Features

### Backend API (`http://localhost:8080/api/vulnerabilities`)

#### Endpoints

1. **Search Vulnerabilities (GET)**
   ```
   GET /api/vulnerabilities?page=0&size=20&sort=cveId,desc
   Query Parameters:
   - search: CVE ID or description text
   - severity: CRITICAL | HIGH | MEDIUM | LOW
   - inNuclei: true/false
   - inKev: true/false
   - page: Page number (0-indexed)
   - size: Results per page
   - sort: Sort by field (e.g., cveId,desc)
   ```
   Returns: Page<Vulnerability> with pagination metadata

2. **Get Vulnerability by ID (GET)**
   ```
   GET /api/vulnerabilities/{id}
   ```
   Returns: Single Vulnerability object

3. **Create Vulnerability (POST)**
   ```
   POST /api/vulnerabilities
   Body: { cveId, description, severity, inNuclei, inKev, ... }
   ```
   Returns: Created Vulnerability with ID

4. **Update Vulnerability (PUT)**
   ```
   PUT /api/vulnerabilities/{id}
   Body: Updated Vulnerability object
   ```

5. **Delete Vulnerability (DELETE)**
   ```
   DELETE /api/vulnerabilities/{id}
   ```

6. **Bulk Import (POST)**
   ```
   POST /api/vulnerabilities/batch
   Body: Array of Vulnerability objects
   ```

### Frontend UI (`http://localhost:4200`)

#### Components
- **Vulnerability List Component**
  - Responsive data table with 7 columns:
    - CVE ID (monospace font, clickable)
    - Severity badge (color-coded: CRITICAL=red, HIGH=orange, MEDIUM=yellow, LOW=green)
    - CVSS 3.1 Score (formatted to 1 decimal place)
    - CISA KEV indicator (pink badge)
    - Nuclei Template indicator (green badge)
    - Vendor/Product (truncated)
    - Description (first 80 characters)

#### Features
- **Search:** By CVE ID or description
- **Filtering:**
  - Severity Level (CRITICAL, HIGH, MEDIUM, LOW, All)
  - CISA KEV Membership (Yes/No/All)
  - Nuclei Template (Yes/No/All)
- **Sorting:**
  - CVE ID (ascending/descending)
  - CVSS Score (highest/lowest)
- **Pagination:**
  - Dynamic page size (10, 20, 50, 100)
  - Previous/Next navigation
  - Page indicator (e.g., "Page 1 of 10")
- **Visual Design:**
  - Modern, clean interface
  - Color-coded severity badges
  - Hover effects on table rows
  - Responsive grid layout for filters
  - Professional typography

## Running the Application

### 1. Start Backend

**Option A:** Using provided batch file
```cmd
cd "C:\Users\danteliz\Documents\Prueba_Tecnica_MRNF\Segundo punto"
start-backend.bat
```

**Option B:** Manual
```powershell
$env:JAVA_HOME = "C:\Users\danteliz\tools\jdk17\jdk-17.0.19+10"
$env:Path = "$env:JAVA_HOME\bin;" + $env:Path
cd "C:\Users\danteliz\Documents\Prueba_Tecnica_MRNF\Segundo punto\vuln-api"
java -jar target/vuln-api-0.0.1-SNAPSHOT.jar
```

Backend will start on: **http://localhost:8080**

### 2. Start Frontend

**Option A:** Using provided batch file (in new terminal)
```cmd
cd "C:\Users\danteliz\Documents\Prueba_Tecnica_MRNF\Segundo punto"
start-frontend.bat
```

**Option B:** Manual
```powershell
$env:Path = "C:\Users\danteliz\tools\nodejs\node-v20.19.2-win-x64\bin;" + $env:Path
cd "C:\Users\danteliz\Documents\Prueba_Tecnica_MRNF\Segundo punto\vuln-frontend"
npm start
```

Frontend will start on: **http://localhost:4200**

## Database

### H2 Console (for debugging)
- URL: `http://localhost:8080/h2-console`
- JDBC URL: `jdbc:h2:file:./vuln-db`
- User: `SA`
- Password: (leave blank)

### Database File
- Location: `./vuln-api/vuln-db.h2.db`
- Auto-created from JPA entities on first run
- Auto-updated schema with `spring.jpa.hibernate.ddl-auto=update`

## API Response Examples

### Get Vulnerabilities (Success)
```json
{
  "content": [
    {
      "id": 1,
      "cveId": "CVE-2024-1234",
      "description": "SQL Injection vulnerability in...",
      "severity": "CRITICAL",
      "cvssV31BaseScore": 9.8,
      "inNuclei": true,
      "inKev": true,
      "vendor": "Microsoft",
      "product": "Windows Server",
      "nvdCweValues": "CWE-89"
    }
  ],
  "totalElements": 441,
  "totalPages": 23,
  "size": 20,
  "number": 0
}
```


