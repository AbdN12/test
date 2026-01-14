#include <stdio.h>
#include <time.h>
#include <string.h>     // pour memset
#include "common.h"
#include "reporter.h"
#include "log_entry.h"
#include "analyzer.h"   // pour alert_list_t

int main(void) {
    reporter_config_t cfg;
    reporter_config_default(&cfg);

    // Pour les tests, on utilise ./test_reports
    safe_strncpy(cfg.output_path, "./test_reports", sizeof(cfg.output_path));
    cfg.format = REPORT_FORMAT_JSON;
    cfg.pretty_print = true;

    reporter_t *rep = reporter_create(&cfg);
    if (!rep) {
        fprintf(stderr, "reporter_create failed\n");
        return 1;
    }

    // Quelques log entries factices
    log_entry_t entries[3];
    for (int i = 0; i < 3; ++i) {
        log_entry_init(&entries[i]);
        entries[i].record_id = (uint64_t)(i + 1);
        entries[i].timestamp = time(NULL);
        safe_strncpy(entries[i].username, "user", sizeof(entries[i].username));
        safe_strncpy(entries[i].domain, "DOMAIN", sizeof(entries[i].domain));
        safe_strncpy(entries[i].source_ip, "192.168.0.10", sizeof(entries[i].source_ip));
        safe_strncpy(entries[i].target_computer, "DC01", sizeof(entries[i].target_computer));
        entries[i].logon_type = LOGON_TYPE_REMOTE_INTERACTIVE;
    }

    entries[0].event_id = EVENT_LOGIN_SUCCESS;
    entries[1].event_id = EVENT_LOGIN_FAILED;
    entries[2].event_id = EVENT_LOGIN_FAILED;

    if (!log_entry_validate(&entries[0]) ||
        !log_entry_validate(&entries[1]) ||
        !log_entry_validate(&entries[2])) {
        fprintf(stderr, "log_entry_validate failed on test data\n");
        reporter_destroy(rep);
        return 1;
    }

    // Dummy alert_list_t : count = 0 car alerts.alerts est NULL
    alert_list_t alerts;
    memset(&alerts, 0, sizeof(alerts));
    alerts.count = 0; // pas d'alertes (sinon segfault car alerts.alerts est NULL)

    error_code_t err;

    // Rapport d'alertes
    err = reporter_generate_alert_report(rep, &alerts);
    if (err != SUCCESS) {
        fprintf(stderr, "reporter_generate_alert_report failed: %d\n", err);
        reporter_destroy(rep);
        return 1;
    }

    // Rapport complet
    err = reporter_generate_full_report(rep, entries, 3, &alerts);
    if (err != SUCCESS) {
        fprintf(stderr, "reporter_generate_full_report failed: %d\n", err);
        reporter_destroy(rep);
        return 1;
    }

    // Summary (on passe NULL, accepté en bêta)
    err = reporter_generate_summary_report(rep, NULL);
    if (err != SUCCESS) {
        fprintf(stderr, "reporter_generate_summary_report failed: %d\n", err);
        reporter_destroy(rep);
        return 1;
    }

    // Export direct JSON/CSV
    err = reporter_export_alerts_json("./test_reports/alerts_export.json", &alerts);
    if (err != SUCCESS) {
        fprintf(stderr, "reporter_export_alerts_json failed: %d\n", err);
        reporter_destroy(rep);
        return 1;
    }

    err = reporter_export_alerts_csv("./test_reports/alerts_export.csv", &alerts);
    if (err != SUCCESS) {
        fprintf(stderr, "reporter_export_alerts_csv failed: %d\n", err);
        reporter_destroy(rep);
        return 1;
    }

    reporter_destroy(rep);

    printf("Test reporter OK. Regarde le dossier ./test_reports\n");
    return 0;
}
