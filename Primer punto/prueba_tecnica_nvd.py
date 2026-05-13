from __future__ import annotations

import csv
import json
import os
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen


NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
DEFAULT_SLEEP_WITH_API_KEY = 0.75
DEFAULT_SLEEP_WITHOUT_API_KEY = 6.5
MAX_RETRIES = 5
REQUEST_TIMEOUT = 60

CSV_COLUMNS = [
    "cve_id",
    "in_nuclei",
    "in_kev",
    "nuclei_name",
    "nuclei_severity",
    "nuclei_cvss_score",
    "nuclei_description",
    "nuclei_file_path",
    "kev_vendor_project",
    "kev_product",
    "kev_vulnerability_name",
    "kev_date_added",
    "kev_short_description",
    "kev_required_action",
    "kev_due_date",
    "kev_known_ransomware_campaign_use",
    "kev_notes",
    "kev_cwes",
    "nvd_found",
    "nvd_description",
    "nvd_published",
    "nvd_last_modified",
    "nvd_vuln_status",
    "nvd_source_identifier",
    "nvd_cisa_exploit_add",
    "nvd_cisa_action_due",
    "nvd_cisa_required_action",
    "nvd_cisa_vulnerability_name",
    "nvd_cwe_values",
    "cvss_v31_exploitability_score",
    "cvss_v31_impact_score",
    "cvss_v31_base_score",
    "cvss_v31_base_severity",
    "cvss_v31_vector_string",
    "cvss_v2_exploitability_score",
    "cvss_v2_impact_score",
    "cvss_v2_base_score",
    "cvss_v2_base_severity",
    "cvss_v2_vector_string",
    "nvd_cpe_values",
]

INTERSECTION_COLUMNS = [
    "cve_id",
    "in_nuclei",
    "in_kev",
    "nuclei_name",
    "nuclei_severity",
    "nuclei_cvss_score",
    "nuclei_description",
    "nuclei_file_path",
    "kev_vendor_project",
    "kev_product",
    "kev_vulnerability_name",
    "kev_date_added",
    "kev_short_description",
    "kev_required_action",
    "kev_due_date",
    "kev_known_ransomware_campaign_use",
    "kev_notes",
    "kev_cwes",
]


@dataclass(frozen=True)
class RunConfig:
    base_dir: Path
    nuclei_file: str = "cves.csv"
    kev_file: str = "known_exploited_vulnerabilities.csv"
    output_file: str = "enriched_vulnerabilities.csv"
    intersection_file: str = "intersection_vulnerabilities.csv"
    trend_file: str = "trend_analysis.json"
    cache_file: str = "nvd_cache.json"
    scope: str = "intersection"
    sample_size: int = 0
    api_key: str = os.getenv("NVD_API_KEY", "")
    request_delay_seconds: Optional[float] = None
    save_every: int = 10
    show_progress_every: int = 10
    cwe_analysis_file: str = "cwe_analysis.json"
    cpe_ranking_file: str = "cpe_ranking.json"

    @property
    def nuclei_path(self) -> Path:
        return self.base_dir / self.nuclei_file

    @property
    def kev_path(self) -> Path:
        return self.base_dir / self.kev_file

    @property
    def output_path(self) -> Path:
        return self.base_dir / self.output_file

    @property
    def intersection_path(self) -> Path:
        return self.base_dir / self.intersection_file

    @property
    def trend_path(self) -> Path:
        return self.base_dir / self.trend_file

    @property
    def cache_path(self) -> Path:
        return self.base_dir / self.cache_file

    @property
    def cwe_analysis_path(self) -> Path:
        return self.base_dir / self.cwe_analysis_file

    @property
    def cpe_ranking_path(self) -> Path:
        return self.base_dir / self.cpe_ranking_file


SPYDER_CONFIG = RunConfig(
    base_dir=Path(__file__).resolve().parent,
    scope="intersection",
    sample_size=0,
    api_key=os.getenv("NVD_API_KEY", ""),
    request_delay_seconds=None,
    save_every=10,
    show_progress_every=10,
)


def normalize_cve_id(value: Any) -> str:
    if value is None:
        return ""
    match = CVE_RE.search(str(value).strip())
    return match.group(0).upper() if match else str(value).strip().upper()


def safe_text(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).replace("\r", " ").replace("\n", " ")
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def parse_date(value: str) -> Optional[datetime]:
    value = safe_text(value)
    if not value:
        return None
    value = value.replace("Z", "")
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def read_csv_by_key(path: Path, key_field: str) -> Dict[str, Dict[str, str]]:
    rows: Dict[str, Dict[str, str]] = {}
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            key = normalize_cve_id(row.get(key_field, ""))
            if key:
                rows[key] = row
    return rows


def load_cache(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def save_cache(path: Path, cache: Dict[str, Any]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        json.dump(cache, handle, ensure_ascii=False, indent=2, sort_keys=True)


def write_csv(path: Path, rows: List[Dict[str, str]], fieldnames: List[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def write_json(path: Path, payload: Dict[str, Any]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)


def pick_primary_metric(metrics: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not metrics:
        return None
    for item in metrics:
        if safe_text(item.get("type")).lower() == "primary":
            return item
    return metrics[0]


def extract_description(descriptions: Iterable[Dict[str, Any]]) -> str:
    english = None
    fallback = None
    for item in descriptions or []:
        value = safe_text(item.get("value"))
        if not value:
            continue
        if fallback is None:
            fallback = value
        if safe_text(item.get("lang")).lower() == "en":
            english = value
            break
    return english or fallback or ""


def extract_cwe_values(weaknesses: Iterable[Dict[str, Any]]) -> str:
    values: List[str] = []
    for weakness in weaknesses or []:
        for item in weakness.get("description", []) or []:
            value = safe_text(item.get("value"))
            if value and value not in values:
                values.append(value)
    return " | ".join(values)


def extract_cpe_values(configurations: List[Dict[str, Any]]) -> str:
    """Extract vulnerable CPE criteria strings from NVD configurations."""
    cpes: List[str] = []
    for conf in configurations or []:
        for node in conf.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if match.get("vulnerable", True):
                    criteria = safe_text(match.get("criteria"))
                    if criteria and criteria not in cpes:
                        cpes.append(criteria)
    return " | ".join(cpes)


def parse_cpe(cpe_string: str) -> Optional[Dict[str, str]]:
    """Parse a CPE 2.3 formatted string into its components."""
    parts = cpe_string.split(":")
    if len(parts) < 5 or parts[0] != "cpe":
        return None
    return {
        "part": parts[2],
        "vendor": parts[3],
        "product": parts[4],
        "version": parts[5] if len(parts) > 5 else "*",
    }


def metric_to_columns(metric: Optional[Dict[str, Any]], prefix: str) -> Dict[str, str]:
    result = {
        f"{prefix}_exploitability_score": "",
        f"{prefix}_impact_score": "",
        f"{prefix}_base_score": "",
        f"{prefix}_base_severity": "",
        f"{prefix}_vector_string": "",
    }
    if not metric:
        return result

    cvss_data = metric.get("cvssData") or {}
    result[f"{prefix}_exploitability_score"] = safe_text(metric.get("exploitabilityScore"))
    result[f"{prefix}_impact_score"] = safe_text(metric.get("impactScore"))
    result[f"{prefix}_base_score"] = safe_text(cvss_data.get("baseScore"))
    result[f"{prefix}_base_severity"] = safe_text(cvss_data.get("baseSeverity") or metric.get("baseSeverity"))
    result[f"{prefix}_vector_string"] = safe_text(cvss_data.get("vectorString"))
    return result


def extract_nvd_fields(nvd_payload: Dict[str, Any], cve_id: str) -> Dict[str, str]:
    vulnerabilities = nvd_payload.get("vulnerabilities") or []
    if not vulnerabilities:
        return {
            "cve_id": cve_id,
            "nvd_found": "no",
            "nvd_description": "",
            "nvd_published": "",
            "nvd_last_modified": "",
            "nvd_vuln_status": "",
            "nvd_source_identifier": "",
            "nvd_cisa_exploit_add": "",
            "nvd_cisa_action_due": "",
            "nvd_cisa_required_action": "",
            "nvd_cisa_vulnerability_name": "",
            "nvd_cwe_values": "",
            "nvd_cpe_values": "",
            **metric_to_columns(None, "cvss_v31"),
            **metric_to_columns(None, "cvss_v2"),
        }

    cve = vulnerabilities[0].get("cve") or {}
    metrics = cve.get("metrics") or {}
    v31 = pick_primary_metric(metrics.get("cvssMetricV31") or [])
    v2 = pick_primary_metric(metrics.get("cvssMetricV2") or [])

    extracted = {
        "cve_id": safe_text(cve.get("id") or cve_id),
        "nvd_found": "yes",
        "nvd_description": extract_description(cve.get("descriptions") or []),
        "nvd_published": safe_text(cve.get("published")),
        "nvd_last_modified": safe_text(cve.get("lastModified")),
        "nvd_vuln_status": safe_text(cve.get("vulnStatus")),
        "nvd_source_identifier": safe_text(cve.get("sourceIdentifier")),
        "nvd_cisa_exploit_add": safe_text(cve.get("cisaExploitAdd")),
        "nvd_cisa_action_due": safe_text(cve.get("cisaActionDue")),
        "nvd_cisa_required_action": safe_text(cve.get("cisaRequiredAction")),
        "nvd_cisa_vulnerability_name": safe_text(cve.get("cisaVulnerabilityName")),
        "nvd_cwe_values": extract_cwe_values(cve.get("weaknesses") or []),
        "nvd_cpe_values": extract_cpe_values(cve.get("configurations") or []),
    }
    extracted.update(metric_to_columns(v31, "cvss_v31"))
    extracted.update(metric_to_columns(v2, "cvss_v2"))
    return extracted


def build_source_row(cve_id: str, nuclei_row: Optional[Dict[str, str]], kev_row: Optional[Dict[str, str]]) -> Dict[str, str]:
    return {
        "cve_id": cve_id,
        "in_nuclei": "yes" if nuclei_row else "no",
        "in_kev": "yes" if kev_row else "no",
        "nuclei_name": safe_text((nuclei_row or {}).get("Name")),
        "nuclei_severity": safe_text((nuclei_row or {}).get("Severity")),
        "nuclei_cvss_score": safe_text((nuclei_row or {}).get("CVSSScore")),
        "nuclei_description": safe_text((nuclei_row or {}).get("Description")),
        "nuclei_file_path": safe_text((nuclei_row or {}).get("file_path")),
        "kev_vendor_project": safe_text((kev_row or {}).get("vendorProject")),
        "kev_product": safe_text((kev_row or {}).get("product")),
        "kev_vulnerability_name": safe_text((kev_row or {}).get("vulnerabilityName")),
        "kev_date_added": safe_text((kev_row or {}).get("dateAdded")),
        "kev_short_description": safe_text((kev_row or {}).get("shortDescription")),
        "kev_required_action": safe_text((kev_row or {}).get("requiredAction")),
        "kev_due_date": safe_text((kev_row or {}).get("dueDate")),
        "kev_known_ransomware_campaign_use": safe_text((kev_row or {}).get("knownRansomwareCampaignUse")),
        "kev_notes": safe_text((kev_row or {}).get("notes")),
        "kev_cwes": safe_text((kev_row or {}).get("cwes")),
    }


def select_source_rows(
    nuclei_rows: Dict[str, Dict[str, str]],
    kev_rows: Dict[str, Dict[str, str]],
    scope: str,
    sample_size: int,
) -> List[Dict[str, str]]:
    nuclei_ids = set(nuclei_rows)
    kev_ids = set(kev_rows)

    if scope == "intersection":
        selected_ids = sorted(nuclei_ids & kev_ids)
    elif scope == "kev":
        selected_ids = sorted(kev_ids)
    elif scope == "nuclei":
        selected_ids = sorted(nuclei_ids)
    elif scope == "union":
        selected_ids = sorted(nuclei_ids | kev_ids)
    else:
        raise ValueError(f"Unsupported scope: {scope}")

    if sample_size > 0:
        selected_ids = selected_ids[:sample_size]

    return [build_source_row(cve_id, nuclei_rows.get(cve_id), kev_rows.get(cve_id)) for cve_id in selected_ids]


def detect_trend_signals(records: List[Dict[str, str]], date_field: str, label: str) -> Dict[str, Any]:
    monthly_counts: Counter[str] = Counter()
    for row in records:
        parsed = parse_date(row.get(date_field, ""))
        if parsed:
            monthly_counts[parsed.strftime("%Y-%m")] += 1

    months = sorted(monthly_counts)
    series = [{"month": month, "count": monthly_counts[month]} for month in months]
    signals: List[Dict[str, Any]] = []

    for index in range(3, len(months)):
        current_month = months[index]
        previous_window = [monthly_counts[months[index - offset]] for offset in range(1, 4)]
        previous_average = sum(previous_window) / 3
        current_count = monthly_counts[current_month]
        if previous_average <= 0:
            continue
        if current_count >= max(3, previous_average * 1.5):
            signals.append(
                {
                    "label": label,
                    "month": current_month,
                    "date": f"{current_month}-01",
                    "current_count": current_count,
                    "previous_3_month_average": round(previous_average, 2),
                    "ratio_vs_previous_average": round(current_count / previous_average, 2),
                }
            )

    return {"label": label, "monthly_counts": series, "trend_signals": signals}


def resolve_sleep_seconds(config: RunConfig) -> float:
    if config.request_delay_seconds is not None:
        return config.request_delay_seconds
    if config.api_key:
        return DEFAULT_SLEEP_WITH_API_KEY
    return DEFAULT_SLEEP_WITHOUT_API_KEY


def fetch_nvd_record(cve_id: str, api_key: str, cache: Dict[str, Any], sleep_seconds: float) -> Tuple[Dict[str, Any], bool]:
    if cve_id in cache:
        return cache[cve_id], True

    query = urlencode({"cveId": cve_id}, quote_via=quote)
    url = f"{NVD_BASE_URL}?{query}"
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Python NVD client"}
    if api_key:
        headers["apiKey"] = api_key

    last_error: Optional[str] = None
    for attempt in range(1, MAX_RETRIES + 1):
        if sleep_seconds > 0:
            time.sleep(sleep_seconds)
        request = Request(url, headers=headers)
        try:
            with urlopen(request, timeout=REQUEST_TIMEOUT) as response:
                payload = json.loads(response.read().decode("utf-8"))
                cache[cve_id] = payload
                return payload, False
        except HTTPError as exc:
            last_error = f"HTTP {exc.code}: {exc.reason}"
            if exc.code in {429, 500, 502, 503, 504} and attempt < MAX_RETRIES:
                time.sleep(2 ** attempt)
                continue
            break
        except URLError as exc:
            last_error = f"URL error: {exc.reason}"
            if attempt < MAX_RETRIES:
                time.sleep(2 ** attempt)
                continue
            break
        except Exception as exc:
            last_error = f"Unexpected error: {exc}"
            if attempt < MAX_RETRIES:
                time.sleep(2 ** attempt)
                continue
            break

    cache[cve_id] = {"error": last_error or "unknown error", "vulnerabilities": []}
    return cache[cve_id], False


def analyze_cwe_metrics(enriched_rows: List[Dict[str, str]]) -> Dict[str, Any]:
    """Compute CVE vs CWE relationship metrics."""
    IGNORED_CWE = {"NVD-CWE-noinfo", "NVD-CWE-Other"}
    cwe_cve_sets: Dict[str, set] = defaultdict(set)
    cwe_scores: Dict[str, List[float]] = defaultdict(list)
    cwe_exploitability: Dict[str, List[float]] = defaultdict(list)
    cwe_impact: Dict[str, List[float]] = defaultdict(list)
    cwe_severity_counter: Dict[str, Any] = defaultdict(Counter)
    cves_with_cwe = 0
    cves_without_cwe = 0
    cves_with_multiple = 0

    for row in enriched_rows:
        if row.get("nvd_found") != "yes":
            continue
        cwe_raw = row.get("nvd_cwe_values", "")
        cwe_list = [
            c.strip() for c in cwe_raw.split("|")
            if c.strip() and c.strip() not in IGNORED_CWE
        ]
        cve_id = row.get("cve_id", "")
        if not cwe_list:
            cves_without_cwe += 1
            continue
        cves_with_cwe += 1
        if len(cwe_list) > 1:
            cves_with_multiple += 1
        try:
            score: Optional[float] = float(row.get("cvss_v31_base_score", ""))
        except (ValueError, TypeError):
            score = None
        try:
            exp: Optional[float] = float(row.get("cvss_v31_exploitability_score", ""))
        except (ValueError, TypeError):
            exp = None
        try:
            imp: Optional[float] = float(row.get("cvss_v31_impact_score", ""))
        except (ValueError, TypeError):
            imp = None
        severity = row.get("cvss_v31_base_severity", "")
        for cwe in cwe_list:
            cwe_cve_sets[cwe].add(cve_id)
            if score is not None:
                cwe_scores[cwe].append(score)
            if exp is not None:
                cwe_exploitability[cwe].append(exp)
            if imp is not None:
                cwe_impact[cwe].append(imp)
            if severity:
                cwe_severity_counter[cwe][severity] += 1

    total = len(enriched_rows) or 1
    cwe_ranking = sorted(
        [
            {
                "cwe": cwe,
                "cve_count": len(cve_set),
                "pct_of_total": round(len(cve_set) / total * 100, 1),
                "avg_cvss_v31_base_score": round(sum(cwe_scores[cwe]) / len(cwe_scores[cwe]), 2) if cwe_scores[cwe] else None,
                "avg_exploitability_score": round(sum(cwe_exploitability[cwe]) / len(cwe_exploitability[cwe]), 2) if cwe_exploitability[cwe] else None,
                "avg_impact_score": round(sum(cwe_impact[cwe]) / len(cwe_impact[cwe]), 2) if cwe_impact[cwe] else None,
                "severity_distribution": dict(cwe_severity_counter[cwe]),
            }
            for cwe, cve_set in cwe_cve_sets.items()
        ],
        key=lambda x: x["cve_count"],
        reverse=True,
    )
    return {
        "summary": {
            "total_cves_analyzed": len(enriched_rows),
            "cves_with_cwe": cves_with_cwe,
            "cves_without_cwe": cves_without_cwe,
            "unique_cwes_found": len(cwe_cve_sets),
            "cves_with_multiple_cwes": cves_with_multiple,
        },
        "cwe_ranking": cwe_ranking,
    }


def analyze_cpe_ranking(cache: Dict[str, Any], scope_ids: Optional[set] = None) -> Dict[str, Any]:
    """Build CPE platform ranking from cached NVD records."""
    vendor_cve_sets: Dict[str, set] = defaultdict(set)
    vendor_product_sets: Dict[str, set] = defaultdict(set)
    product_cve_sets: Dict[Tuple[str, str, str], set] = defaultdict(set)
    part_counter: Counter = Counter()
    all_cpe_strings: set = set()
    cves_with_cpe = 0
    cves_without_cpe = 0

    for cve_id, payload in cache.items():
        if scope_ids is not None and cve_id not in scope_ids:
            continue
        vulnerabilities = payload.get("vulnerabilities") or []
        if not vulnerabilities:
            cves_without_cpe += 1
            continue
        cve = vulnerabilities[0].get("cve") or {}
        configurations = cve.get("configurations") or []
        found = False
        for conf in configurations:
            for node in conf.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    if not match.get("vulnerable", True):
                        continue
                    criteria = safe_text(match.get("criteria"))
                    if not criteria:
                        continue
                    parsed = parse_cpe(criteria)
                    if not parsed:
                        continue
                    found = True
                    all_cpe_strings.add(criteria)
                    vendor = parsed["vendor"]
                    product = parsed["product"]
                    part = parsed["part"]
                    vendor_cve_sets[vendor].add(cve_id)
                    vendor_product_sets[vendor].add(product)
                    product_cve_sets[(vendor, product, part)].add(cve_id)
                    part_counter[part] += 1
        if found:
            cves_with_cpe += 1
        else:
            cves_without_cpe += 1

    part_label = {"a": "Application", "o": "Operating System", "h": "Hardware"}
    vendor_ranking = sorted(
        [
            {
                "vendor": vendor,
                "cve_count": len(cve_set),
                "unique_products_affected": len(vendor_product_sets[vendor]),
            }
            for vendor, cve_set in vendor_cve_sets.items()
        ],
        key=lambda x: x["cve_count"],
        reverse=True,
    )[:20]

    product_ranking = sorted(
        [
            {
                "vendor": key[0],
                "product": key[1],
                "part": key[2],
                "part_label": part_label.get(key[2], key[2]),
                "cve_count": len(cve_set),
            }
            for key, cve_set in product_cve_sets.items()
        ],
        key=lambda x: x["cve_count"],
        reverse=True,
    )[:30]

    return {
        "summary": {
            "total_cves_in_scope": cves_with_cpe + cves_without_cpe,
            "cves_with_cpe_data": cves_with_cpe,
            "cves_without_cpe_data": cves_without_cpe,
            "unique_cpe_entries": len(all_cpe_strings),
            "unique_vendors": len(vendor_cve_sets),
            "unique_products": len(product_cve_sets),
        },
        "part_distribution": {
            part_label.get(part, part): count for part, count in part_counter.most_common()
        },
        "vendor_ranking": vendor_ranking,
        "product_ranking": product_ranking,
    }


def build_trend_payload(
    scope: str,
    selected_output_rows: List[Dict[str, str]],
    intersection_rows: List[Dict[str, str]],
) -> Dict[str, Any]:
    return {
        "scope": scope,
        "selected_records": len(selected_output_rows),
        "intersection_records": len(intersection_rows),
        "kev_trend": detect_trend_signals(intersection_rows, "kev_date_added", "CISA KEV additions"),
        "nvd_trend": detect_trend_signals(selected_output_rows, "nvd_published", "NVD published dates"),
    }


def persist_outputs(
    config: RunConfig,
    selected_output_rows: List[Dict[str, str]],
    intersection_rows: List[Dict[str, str]],
    cache: Dict[str, Any],
) -> None:
    save_cache(config.cache_path, cache)
    write_csv(config.output_path, selected_output_rows, CSV_COLUMNS)
    write_csv(config.intersection_path, intersection_rows, INTERSECTION_COLUMNS)
    write_json(config.trend_path, build_trend_payload(config.scope, selected_output_rows, intersection_rows))
    scope_ids = {row["cve_id"] for row in selected_output_rows}
    write_json(config.cwe_analysis_path, analyze_cwe_metrics(selected_output_rows))
    write_json(config.cpe_ranking_path, analyze_cpe_ranking(cache, scope_ids))


def print_run_summary(config: RunConfig, selected_rows: List[Dict[str, str]], cache: Dict[str, Any]) -> None:
    sleep_seconds = resolve_sleep_seconds(config)
    cached_records = sum(1 for row in selected_rows if row["cve_id"] in cache)
    missing_records = len(selected_rows) - cached_records
    estimated_minutes = round((missing_records * sleep_seconds) / 60, 1)

    print("Configuracion de ejecucion")
    print(f"- Carpeta base: {config.base_dir}")
    print(f"- Scope: {config.scope}")
    print(f"- Registros seleccionados: {len(selected_rows)}")
    print(f"- Registros en cache: {cached_records}")
    print(f"- Registros por consultar en NVD: {missing_records}")
    print(f"- Delay por peticion: {sleep_seconds} segundos")
    print(f"- Tiempo estimado restante: {estimated_minutes} minutos")
    if not config.api_key:
        print("- API key NVD: no configurada")
        print("- Sin API key la ejecucion completa puede tardar bastante")
    else:
        print("- API key NVD: configurada")


def enrich_selected_rows(
    selected_rows: List[Dict[str, str]],
    config: RunConfig,
    cache: Dict[str, Any],
    intersection_rows: List[Dict[str, str]],
) -> List[Dict[str, str]]:
    sleep_seconds = resolve_sleep_seconds(config)
    enriched_rows: List[Dict[str, str]] = []
    downloaded_since_save = 0

    for index, source_row in enumerate(selected_rows, start=1):
        cve_id = source_row["cve_id"]
        nvd_payload, from_cache = fetch_nvd_record(cve_id, config.api_key, cache, sleep_seconds)
        nvd_fields = extract_nvd_fields(nvd_payload, cve_id)
        enriched_rows.append({**source_row, **nvd_fields})

        if not from_cache:
            downloaded_since_save += 1

        if index % config.show_progress_every == 0 or index == len(selected_rows):
            print(f"Procesados {index}/{len(selected_rows)} registros")

        if downloaded_since_save >= config.save_every:
            persist_outputs(config, enriched_rows, intersection_rows, cache)
            downloaded_since_save = 0
            print(f"Progreso guardado en disco: {len(enriched_rows)} registros enriquecidos")

    return enriched_rows


def run_pipeline(config: RunConfig) -> int:
    nuclei_rows = read_csv_by_key(config.nuclei_path, "ID")
    kev_rows = read_csv_by_key(config.kev_path, "cveID")
    cache = load_cache(config.cache_path)

    selected_rows = select_source_rows(nuclei_rows, kev_rows, config.scope, config.sample_size)
    intersection_rows = select_source_rows(nuclei_rows, kev_rows, "intersection", config.sample_size)

    print_run_summary(config, selected_rows, cache)

    enriched_rows: List[Dict[str, str]] = []
    try:
        enriched_rows = enrich_selected_rows(selected_rows, config, cache, intersection_rows)
    except KeyboardInterrupt:
        print("Ejecucion interrumpida por el usuario. Guardando progreso parcial...")
        persist_outputs(config, enriched_rows, intersection_rows, cache)
        print("Progreso parcial guardado correctamente")
        return 1

    persist_outputs(config, enriched_rows, intersection_rows, cache)

    print("Ejecucion finalizada")
    print(f"- Output CSV: {config.output_path}")
    print(f"- Interseccion CSV: {config.intersection_path}")
    print(f"- Tendencias JSON: {config.trend_path}")
    print(f"- CWE Analisis: {config.cwe_analysis_path}")
    print(f"- CPE Ranking: {config.cpe_ranking_path}")
    print(f"- Cache NVD: {config.cache_path}")
    return 0


def run_for_spyder() -> int:
    return run_pipeline(SPYDER_CONFIG)


if __name__ == "__main__":
    raise SystemExit(run_for_spyder())
