# Prueba Técnica: API de Vulnerabilidades de NVD

## Descripción General

Este proyecto enriquece datos de vulnerabilidades provenientes de dos fuentes públicas:
- **Nuclei**: Templates de prueba de vulnerabilidades (proyecto discovery)
- **CISA KEV**: Catálogo de vulnerabilidades conocidas y explotadas

Utilizando la **API de NVD (National Institute of Standards and Technology)**, el script obtiene y enriquece esos datos con información detallada sobre métricas de severidad (CVSS), debilidades de seguridad (CWE) y estimaciones de impacto.

---

## ¿Qué Hace el Script?

1. **Lee dos archivos CSV locales**:
   - `cves.csv` (Nuclei templates)
   - `known_exploited_vulnerabilities.csv` (CISA KEV catalog)

2. **Identifica intersecciones y cruces** entre las dos fuentes

3. **Consulta la API de NVD** por cada CVE encontrado

4. **Extrae información detallada** de NVD:
   - Descripción oficial
   - Métricas CVSS v3.1 (versión actual)
   - Métricas CVSS v2.0 (versión legacy)
   - CWE (debilidades de seguridad)
   - Información CISA KEV (si aplica)

5. **Genera analítica de tendencias** de vulnerabilidades por mes

---

## Cómo Ejecutar en Spyder

### Configuración Rápida

1. **Abre el archivo**:
   ```
   C:\Users\danteliz\Documents\Prueba_Tecnica_MRNF\prueba_tecnica_nvd.py
   ```

2. **En Spyder**: Presiona `F5` o usa el botón de "Run"

3. **Espera a que termine** (o interrumpe con `Ctrl+C`)

### Si Quieres Probar Primero (Recomendado)

Edita la línea `SPYDER_CONFIG` (línea ~114):

```python
SPYDER_CONFIG = RunConfig(
    base_dir=Path(__file__).resolve().parent,
    scope="intersection",
    sample_size=20,  # ← Cambia esto a 20 para una prueba rápida
    api_key=os.getenv("NVD_API_KEY", ""),
    request_delay_seconds=None,
    save_every=5,
    show_progress_every=5,
)
```

Con `sample_size=20`, tardará unos **2-3 minutos** en lugar de 48 minutos.

### Con API Key de NVD (Más Rápido)

Si tienes una API key gratuita de NVD:

**Opción 1**: Agrégala al script
```python
SPYDER_CONFIG = RunConfig(
    ...
    api_key="tu_api_key_aqui",
    ...
)
```

**Opción 2**: Variable de entorno
```powershell
$env:NVD_API_KEY = "tu_api_key"
# Luego abre Spyder
```

---

## Archivos de Salida

### 1. `enriched_vulnerabilities.csv`
**El archivo principal con todos los datos enriquecidos**

**Contenido**: Combinación de todas las fuentes + datos de NVD

**Columnas principales**:
```
cve_id                          → ID de la vulnerabilidad (ej: CVE-2026-42208)
in_nuclei                       → ¿Está en templates de Nuclei? (yes/no)
in_kev                          → ¿Está en CISA KEV? (yes/no)
nuclei_name                     → Nombre según Nuclei
nuclei_severity                 → Severidad en Nuclei (low/medium/high/critical)
nuclei_cvss_score               → CVSS score de Nuclei (si existe)
nuclei_description              → Descripción técnica de Nuclei
kev_vendor_project              → Vendedor según CISA (ej: "Microsoft")
kev_product                     → Producto afectado (ej: "Windows 11")
kev_vulnerability_name          → Nombre oficial CISA
kev_date_added                  → Fecha cuando CISA lo añadió al catálogo
kev_required_action             → Acción recomendada por CISA
kev_due_date                    → Fecha límite para remediar (BOD 22-01)
nvd_found                       → ¿Se encontró en NVD? (yes/no)
nvd_description                 → Descripción oficial de NVD
nvd_published                   → Fecha cuando se publicó en NVD
nvd_last_modified               → Última actualización en NVD
nvd_vuln_status                 → Estado (Analyzed/Awaiting Analysis/Rejected)
nvd_source_identifier           → Quién reportó la vulnerabilidad
nvd_cwe_values                  → CWE asociados (ej: CWE-89, CWE-200)
cvss_v31_base_score             → CVSS 3.1 score (0-10)
cvss_v31_base_severity          → CVSS 3.1 severidad (LOW/MEDIUM/HIGH/CRITICAL)
cvss_v31_vector_string          → Vector CVSS 3.1 completo
cvss_v31_exploitability_score   → Qué tan fácil es explotar (0-3.9)
cvss_v31_impact_score           → Impacto si se explota (0-5.9)
cvss_v2_base_score              → CVSS 2.0 score (legacy)
cvss_v2_base_severity           → CVSS 2.0 severidad (LOW/MEDIUM/HIGH)
cvss_v2_vector_string           → Vector CVSS 2.0
cvss_v2_exploitability_score    → Score de explotabilidad CVSS 2.0
cvss_v2_impact_score            → Score de impacto CVSS 2.0
```

**Ejemplo de fila**:
```
CVE-2026-42208,yes,yes,"BerriAI LiteLLM SQL Injection",critical,9...
```

---

### 2. `intersection_vulnerabilities.csv`
**Solo vulnerabilidades que existen EN AMBAS fuentes (Nuclei AND CISA KEV)**

**Columnas**: Las mismas que arriba PERO sin las columnas de NVD

**Casos de uso**:
- Identificar vulnerabilidades más críticas (están en dos catálogos)
- Vulnerabilidades conocidas y activamente explotadas
- Priorizar remedios

**Tamaño esperado**: ~441 registros (del universo de 4094 Nuclei + 1590 CISA)

---

### 3. `trend_analysis.json`
**Análisis de tendencias de nuevas vulnerabilidades por mes**

**Estructura**:
```json
{
  "scope": "intersection",
  "selected_records": 441,
  "intersection_records": 441,
  "kev_trend": {
    "label": "CISA KEV additions",
    "monthly_counts": [
      {"month": "2022-04", "count": 12},
      {"month": "2022-05", "count": 8},
      ...
    ],
    "trend_signals": [
      {
        "month": "2023-06",
        "current_count": 45,
        "previous_3_month_average": 20.5,
        "ratio_vs_previous_average": 2.19
      }
    ]
  },
  "nvd_trend": {...}
}
```

**Qué significa "trend_signals"**:
- Meses donde las nuevas vulnerabilidades aumentaron **significativamente** (≥50% más que el promedio anterior)
- Indica cambios en la tendencia que pueden reflejar **cambios en el panorama de amenazas**

**Ejemplo de interpretación**:
```
Si ves trend_signals en 2023-06 con ratio 2.19:
- Ese mes hubo 2.19x más vulnerabilidades que los 3 meses anteriores
- Señal de un aumento en amenazas o descubrimientos
```

---

### 4. `nvd_cache.json`
**Caché local de respuestas de la API de NVD**

**Para qué sirve**:
- Si interrumpes el script, lo reanudas sin perder consultas anteriores
- Acelera futuras corridas
- Reduce carga en la API de NVD

**Contenido**: Respuestas JSON completas de NVD (internas del script, no necesitas leerlo)

---

## Interpretación de Resultados

### Análisis Rápido por Columnas CVSS

**CVSS 3.1 (la métrica actual)**:
- `cvss_v31_base_score`: El número de severidad (0-10)
  - 0.0-3.9: **LOW**
  - 4.0-6.9: **MEDIUM**
  - 7.0-8.9: **HIGH**
  - 9.0-10.0: **CRITICAL**

- `cvss_v31_exploitability_score` (0-3.9):
  - Cuán fácil es explotar la vulnerabilidad
  - Score alto = fácil de explotar = **prioritario**

- `cvss_v31_impact_score` (0-5.9):
  - Daño potencial si se explota
  - Score alto = mucho daño posible = **crítico para el negocio**

**CWE (Common Weakness Enumeration)**:
- El "tipo" de defecto de seguridad
- Ejemplos:
  - **CWE-89**: SQL Injection
  - **CWE-79**: Cross-Site Scripting (XSS)
  - **CWE-287**: Improper Authentication
  - **CWE-200**: Exposure of Sensitive Information

---

## Ejemplo: Cómo Leer un Registro

```
CVE-2026-42208
├─ in_nuclei: yes          → Nuclei tiene un template de prueba
├─ in_kev: yes             → CISA lo marcó como activamente explotado
├─ nuclei_severity: critical
├─ kev_date_added: 2026-05-08 → Hace poco fue agregado al catálogo CISA
├─ kev_vendor_project: BerriAI
├─ nvd_description: "LiteLLM SQL Injection..."
├─ cvss_v31_base_score: 9.8  → CRITICAL (casi máximo)
├─ cvss_v31_exploitability_score: 3.9  → Muy fácil de explotar
├─ cvss_v31_impact_score: 5.9  → Máximo impacto posible
├─ cvss_v31_vector_string: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
│   ├─ AV:N → Accesible desde la red (network attack)
│   ├─ AC:L → Complejidad baja (fácil)
│   ├─ PR:N → Sin privilegios requeridos
│   ├─ UI:N → Sin interacción del usuario
│   ├─ S:U → Confidenciality/Integrity/Availability: TODAS HIGH
│   └─ → **RIESGO MÁXIMO**
└─ nvd_cwe_values: "CWE-89"  → Es una inyección SQL
```

**Conclusión**: Esta es una vulnerabilidad **CRÍTICA** que **DEBE remediar URGENTE**.

---

## Vista General de Configuración

| Parámetro | Significado | Rango |
|-----------|-------------|-------|
| `scope` | Qué registros procesar | `intersection`, `kev`, `nuclei`, `union` |
| `sample_size` | Límite de registros (0 = todos) | 0-4094 |
| `api_key` | API key de NVD (opcional) | string |
| `request_delay_seconds` | Segundos entre consultas | 0-10 |
| `save_every` | Guardar cada N consultas | 1-100 |

---

