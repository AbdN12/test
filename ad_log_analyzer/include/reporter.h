#ifndef REPORTER_H
#define REPORTER_H

#include "common.h"
#include "log_entry.h"
#include "analyzer.h"

/* Formats de rapport */
typedef enum {
    REPORT_FORMAT_CSV,
    REPORT_FORMAT_JSON,
    REPORT_FORMAT_HTML,
    REPORT_FORMAT_SYSLOG,
    REPORT_FORMAT_TEXT
} report_format_t;

/* Handle pour le reporter */
typedef struct reporter reporter_t;

/* Configuration du reporter */
typedef struct {
    report_format_t format;
    char output_path[MAX_PATH_LENGTH];
    bool include_raw_logs;
    bool sanitize_output;       /* Nettoyer les données sensibles */
    bool pretty_print;
} reporter_config_t;

/* Création/destruction */
reporter_t* reporter_create(const reporter_config_t *config);
void reporter_destroy(reporter_t *reporter);

/* Configuration par défaut */
void reporter_config_default(reporter_config_t *config);

/* Génération de rapports */
error_code_t reporter_generate_alert_report(reporter_t *reporter, const alert_list_t *alerts);
error_code_t reporter_generate_summary_report(reporter_t *reporter, const analyzer_t *analyzer);
error_code_t reporter_generate_full_report(reporter_t *reporter, const log_entry_t *entries, uint32_t entry_count, const alert_list_t *alerts);

/* Export direct */
error_code_t reporter_export_alerts_csv(const char *path, const alert_list_t *alerts);
error_code_t reporter_export_alerts_json(const char *path, const alert_list_t *alerts);

/* Utilitaires */
error_code_t reporter_write_header(reporter_t *reporter);
error_code_t reporter_write_footer(reporter_t *reporter);

#endif /* REPORTER_H */