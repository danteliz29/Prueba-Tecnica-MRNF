package com.mrnf.vulnapi.config;

import com.mrnf.vulnapi.entity.Vulnerability;
import com.mrnf.vulnapi.repository.VulnerabilityRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;

@Component
public class DataLoader implements CommandLineRunner {
    private static final Logger logger = LoggerFactory.getLogger(DataLoader.class);
    private final VulnerabilityRepository repository;

    public DataLoader(VulnerabilityRepository repository) {
        this.repository = repository;
    }

    @Override
    public void run(String... args) throws Exception {
        // Check if data already exists
        if (repository.count() > 0) {
            logger.info("Database already populated. Skipping data load.");
            return;
        }

        try {
            logger.info("Starting to load vulnerability data from CSV...");
            ClassPathResource resource = new ClassPathResource("data.csv");

            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(resource.getInputStream()))) {

                String line;
                String headerLine = reader.readLine(); // Skip header
                int count = 0;
                List<Vulnerability> batch = new ArrayList<>();

                while ((line = reader.readLine()) != null) {
                    try {
                        Vulnerability vuln = parseCSVLine(line);
                        if (vuln != null) {
                            batch.add(vuln);
                            count++;

                            // Save in batches of 50
                            if (batch.size() >= 50) {
                                repository.saveAll(batch);
                                batch.clear();
                            }
                        }
                    } catch (Exception e) {
                        logger.warn("Error parsing line: {}. Error: {}", line.substring(0, Math.min(50, line.length())), e.getMessage());
                    }
                }

                // Save remaining batch
                if (!batch.isEmpty()) {
                    repository.saveAll(batch);
                }

                logger.info("Successfully loaded {} vulnerabilities from CSV", count);
            }
        } catch (Exception e) {
            logger.error("Error loading vulnerability data", e);
        }
    }

    private Vulnerability parseCSVLine(String line) {
        String[] values = parseCSVValues(line);

        if (values.length < 5) {
            return null;
        }

        Vulnerability vuln = new Vulnerability();

        try {
            // Correctamente mapeado según el order del CSV
            vuln.setCveId(values[0]); // [0] cve_id

            vuln.setInNuclei("yes".equalsIgnoreCase(values[1])); // [1] in_nuclei

            vuln.setInKev("yes".equalsIgnoreCase(values[2])); // [2] in_kev

            // [3] nuclei_name
            if (values.length > 3 && !values[3].isEmpty()) {
                vuln.setNucleiName(values[3]);
            }

            // [4] nuclei_severity
            if (values.length > 4 && !values[4].isEmpty()) {
                vuln.setNucleiSeverity(values[4]);
            }

            // [5] nuclei_cvss_score
            if (values.length > 5 && !values[5].isEmpty()) {
                vuln.setNucleiCvssScore(values[5]);
            }

            // [6] nuclei_description
            if (values.length > 6 && !values[6].isEmpty()) {
                String desc = values[6];
                if (desc.length() > 2000) {
                    desc = desc.substring(0, 2000);
                }
                vuln.setNucleiDescription(desc);
            }

            // [8] kev_vendor_project
            if (values.length > 8 && !values[8].isEmpty()) {
                vuln.setKevVendorProject(values[8]);
            }

            // [9] kev_product
            if (values.length > 9 && !values[9].isEmpty()) {
                vuln.setKevProduct(values[9]);
            }

            // Additional fields from KEV and NVD (mapped to basic entity fields where applicable)

            // [31] cvss_v31_base_score
            if (values.length > 31 && !values[31].isEmpty()) {
                vuln.setCvssV31BaseScore(values[31]);
            }

            // [32] cvss_v31_base_severity
            if (values.length > 32 && !values[32].isEmpty()) {
                vuln.setCvssV31BaseSeverity(values[32]);
            }

            // [33] cvss_v31_vector_string
            if (values.length > 33 && !values[33].isEmpty()) {
                vuln.setCvssV31VectorString(values[33]);
            }

            return vuln;
        } catch (Exception e) {
            logger.warn("Error mapping CVE {} to entity: {}", values.length > 0 ? values[0] : "unknown", e.getMessage());
            return null;
        }
    }

    /**
     * Parse CSV line handling quoted values with embedded commas
     */
    private String[] parseCSVValues(String line) {
        List<String> values = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean inQuotes = false;

        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);

            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == ',' && !inQuotes) {
                values.add(current.toString().trim());
                current = new StringBuilder();
            } else {
                current.append(c);
            }
        }

        // Add last value
        if (current.length() > 0 || line.endsWith(",")) {
            values.add(current.toString().trim());
        }

        return values.toArray(new String[0]);
    }
}
