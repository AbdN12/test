#include "../include/analyzer.h"
#include "../include/common.h"
#include "../include/log_entry.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <time.h>

/* Compteurs de tests */
static int tests_passed = 0;
static int tests_failed = 0;

/* Macro pour les assertions */
#define TEST_ASSERT(condition, message) do { \
    if (condition) { \
        tests_passed++; \
        printf("  ✓ %s\n", message); \
    } else { \
        tests_failed++; \
        printf("  ✗ %s\n", message); \
    } \
} while(0)

/* Test: Création et destruction de l'analyzer */
static void test_analyzer_create_destroy(void) {
    printf("\n=== Test: Analyzer Create/Destroy ===\n");
    
    analyzer_config_t config;
    analyzer_config_default(&config);
    
    analyzer_t *analyzer = analyzer_create(&config);
    TEST_ASSERT(analyzer != NULL, "Analyzer created successfully");
    
    TEST_ASSERT(analyzer_get_processed_count(analyzer) == 0, 
                "Initial processed count is 0");
    TEST_ASSERT(analyzer_get_alert_count(analyzer) == 0, 
                "Initial alert count is 0");
    
    analyzer_destroy(analyzer);
    printf("  ✓ Analyzer destroyed successfully\n");
    tests_passed++;
}

/* Test: Détection de brute force */
static void test_brute_force_detection(void) {
    printf("\n=== Test: Brute Force Detection ===\n");
    
    analyzer_config_t config;
    analyzer_config_default(&config);
    config.brute_force_threshold = 3;
    config.brute_force_window_sec = 60;
    
    analyzer_t *analyzer = analyzer_create(&config);
    TEST_ASSERT(analyzer != NULL, "Analyzer created");
    
    /* Simuler plusieurs échecs de connexion */
    time_t now = time(NULL);
    for (int i = 0; i < 5; i++) {
        log_entry_t entry;
        memset(&entry, 0, sizeof(log_entry_t));
        
        entry.record_id = (uint64_t)(i + 1);
        entry.event_id = EVENT_LOGIN_FAILED;
        entry.timestamp = now + i;
        strcpy(entry.username, "test_user");
        strcpy(entry.source_ip, "192.168.1.100");
        
        error_code_t result = analyzer_process_entry(analyzer, &entry);
        TEST_ASSERT(result == SUCCESS, "Entry processed successfully");
    }
    
    TEST_ASSERT(analyzer_get_processed_count(analyzer) == 5, 
                "5 entries processed");
    
    const alert_list_t *alerts = analyzer_get_alerts(analyzer);
    TEST_ASSERT(alerts != NULL, "Alert list retrieved");
    TEST_ASSERT(alerts->count > 0, "Brute force alert generated");
    
    if (alerts->count > 0) {
        TEST_ASSERT(alerts->alerts[0].type == ALERT_BRUTE_FORCE, 
                   "Alert type is BRUTE_FORCE");
        TEST_ASSERT(alerts->alerts[0].severity == SEVERITY_HIGH, 
                   "Alert severity is HIGH");
        printf("  ℹ Alert description: %s\n", alerts->alerts[0].description);
    }
    
    analyzer_destroy(analyzer);
}

/* Test: Détection d'accès hors heures */
static void test_off_hours_detection(void) {
    printf("\n=== Test: Off-Hours Access Detection ===\n");
    
    analyzer_config_t config;
    analyzer_config_default(&config);
    config.detect_off_hours = true;
    config.off_hours_start = 22;
    config.off_hours_end = 6;
    
    analyzer_t *analyzer = analyzer_create(&config);
    TEST_ASSERT(analyzer != NULL, "Analyzer created");
    
    /* Créer une connexion à 23h */
    struct tm tm_info = {0};
    tm_info.tm_year = 125;  /* 2025 */
    tm_info.tm_mon = 9;     /* Octobre */
    tm_info.tm_mday = 23;
    tm_info.tm_hour = 23;   /* 23h - hors heures */
    tm_info.tm_min = 30;
    
    log_entry_t entry;
    memset(&entry, 0, sizeof(log_entry_t));
    entry.record_id = 1;
    entry.event_id = EVENT_LOGIN_SUCCESS;
    entry.timestamp = mktime(&tm_info);
    strcpy(entry.username, "night_user");
    strcpy(entry.source_ip, "192.168.1.200");
    
    error_code_t result = analyzer_process_entry(analyzer, &entry);
    TEST_ASSERT(result == SUCCESS, "Entry processed successfully");
    
    const alert_list_t *alerts = analyzer_get_alerts(analyzer);
    TEST_ASSERT(alerts != NULL && alerts->count > 0, 
                "Off-hours alert generated");
    
    if (alerts->count > 0) {
        TEST_ASSERT(alerts->alerts[0].type == ALERT_OFF_HOURS_ACCESS, 
                   "Alert type is OFF_HOURS_ACCESS");
        printf("  ℹ Alert description: %s\n", alerts->alerts[0].description);
    }
    
    analyzer_destroy(analyzer);
}

/* Test: Détection d'élévation de privilèges */
static void test_privilege_escalation_detection(void) {
    printf("\n=== Test: Privilege Escalation Detection ===\n");
    
    analyzer_t *analyzer = analyzer_create(NULL);
    TEST_ASSERT(analyzer != NULL, "Analyzer created");
    
    log_entry_t entry;
    memset(&entry, 0, sizeof(log_entry_t));
    entry.record_id = 1;
    entry.event_id = EVENT_PRIVILEGE_USE;
    entry.timestamp = time(NULL);
    entry.is_privileged = false;  /* Utilisateur non privilégié */
    strcpy(entry.username, "standard_user");
    strcpy(entry.source_ip, "192.168.1.50");
    
    error_code_t result = analyzer_process_entry(analyzer, &entry);
    TEST_ASSERT(result == SUCCESS, "Entry processed successfully");
    
    const alert_list_t *alerts = analyzer_get_alerts(analyzer);
    TEST_ASSERT(alerts != NULL && alerts->count > 0, 
                "Privilege escalation alert generated");
    
    if (alerts->count > 0) {
        TEST_ASSERT(alerts->alerts[0].type == ALERT_PRIVILEGE_ESCALATION, 
                   "Alert type is PRIVILEGE_ESCALATION");
        TEST_ASSERT(alerts->alerts[0].severity == SEVERITY_CRITICAL, 
                   "Alert severity is CRITICAL");
        printf("  ℹ Alert description: %s\n", alerts->alerts[0].description);
    }
    
    analyzer_destroy(analyzer);
}

/* Test: Détection de manipulation de logs */
static void test_log_tampering_detection(void) {
    printf("\n=== Test: Log Tampering Detection ===\n");
    
    analyzer_t *analyzer = analyzer_create(NULL);
    TEST_ASSERT(analyzer != NULL, "Analyzer created");
    
    log_entry_t entry;
    memset(&entry, 0, sizeof(log_entry_t));
    entry.record_id = 1;
    entry.event_id = EVENT_SECURITY_LOG_CLEARED;
    entry.timestamp = time(NULL);
    strcpy(entry.username, "admin_user");
    strcpy(entry.source_ip, "192.168.1.10");
    
    error_code_t result = analyzer_process_entry(analyzer, &entry);
    TEST_ASSERT(result == SUCCESS, "Entry processed successfully");
    
    const alert_list_t *alerts = analyzer_get_alerts(analyzer);
    TEST_ASSERT(alerts != NULL && alerts->count > 0, 
                "Log tampering alert generated");
    
    if (alerts->count > 0) {
        TEST_ASSERT(alerts->alerts[0].type == ALERT_SECURITY_LOG_TAMPERING, 
                   "Alert type is SECURITY_LOG_TAMPERING");
        TEST_ASSERT(alerts->alerts[0].severity == SEVERITY_CRITICAL, 
                   "Alert severity is CRITICAL");
        printf("  ℹ Alert description: %s\n", alerts->alerts[0].description);
    }
    
    analyzer_destroy(analyzer);
}

/* Test: Traitement par batch */
static void test_batch_processing(void) {
    printf("\n=== Test: Batch Processing ===\n");
    
    analyzer_t *analyzer = analyzer_create(NULL);
    TEST_ASSERT(analyzer != NULL, "Analyzer created");
    
    #define BATCH_SIZE 100
    log_entry_t entries[BATCH_SIZE];
    
    time_t now = time(NULL);
    for (int i = 0; i < BATCH_SIZE; i++) {
        memset(&entries[i], 0, sizeof(log_entry_t));
        entries[i].record_id = (uint64_t)(i + 1);
        entries[i].event_id = (i % 2 == 0) ? EVENT_LOGIN_SUCCESS : EVENT_LOGIN_FAILED;
        entries[i].timestamp = now + i;
        snprintf(entries[i].username, sizeof(entries[i].username), "user_%d", i % 10);
        strcpy(entries[i].source_ip, "192.168.1.100");
    }
    
    error_code_t result = analyzer_process_batch(analyzer, entries, BATCH_SIZE);
    TEST_ASSERT(result == SUCCESS, "Batch processed successfully");
    TEST_ASSERT(analyzer_get_processed_count(analyzer) == BATCH_SIZE, 
                "All entries processed");
    
    printf("  ℹ Processed %lu entries in batch\n", 
           analyzer_get_processed_count(analyzer));
    printf("  ℹ Generated %lu alerts\n", 
           analyzer_get_alert_count(analyzer));
    
    analyzer_destroy(analyzer);
}

/* Test: Utilitaires d'alertes */
static void test_alert_utilities(void) {
    printf("\n=== Test: Alert Utilities ===\n");
    
    TEST_ASSERT(strcmp(alert_type_to_string(ALERT_BRUTE_FORCE), "BRUTE_FORCE") == 0,
               "alert_type_to_string works correctly");
    TEST_ASSERT(strcmp(alert_severity_to_string(SEVERITY_CRITICAL), "CRITICAL") == 0,
               "alert_severity_to_string works correctly");
    
    alert_list_t *list = alert_list_create();
    TEST_ASSERT(list != NULL, "Alert list created");
    TEST_ASSERT(list->count == 0, "Initial count is 0");
    
    alert_t alert;
    memset(&alert, 0, sizeof(alert_t));
    alert.alert_id = 1;
    alert.type = ALERT_BRUTE_FORCE;
    alert.severity = SEVERITY_HIGH;
    strcpy(alert.username, "test_user");
    strcpy(alert.description, "Test alert");
    
    error_code_t result = alert_list_add(list, &alert);
    TEST_ASSERT(result == SUCCESS, "Alert added to list");
    TEST_ASSERT(list->count == 1, "List count is 1");
    
    alert_list_destroy(list);
    printf("  ✓ Alert list destroyed successfully\n");
    tests_passed++;
}

/* Main des tests */
int main(void) {
    printf("╔══════════════════════════════════════════════╗\n");
    printf("║  AD Log Analyzer - Analyzer Module Tests    ║\n");
    printf("╚══════════════════════════════════════════════╝\n");
    
    test_analyzer_create_destroy();
    test_brute_force_detection();
    test_off_hours_detection();
    test_privilege_escalation_detection();
    test_log_tampering_detection();
    test_batch_processing();
    test_alert_utilities();
    
    printf("\n╔══════════════════════════════════════════════╗\n");
    printf("║  Test Results                                 ║\n");
    printf("╚══════════════════════════════════════════════╝\n");
    printf("  Tests passed: %d\n", tests_passed);
    printf("  Tests failed: %d\n", tests_failed);
    
    if (tests_failed == 0) {
        printf("\n  ✓ ALL TESTS PASSED\n\n");
        return 0;
    } else {
        printf("\n  ✗ SOME TESTS FAILED\n\n");
        return 1;
    }
}