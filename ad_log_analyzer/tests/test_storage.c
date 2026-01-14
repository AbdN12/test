#include <stdio.h>
#include <time.h>
#include "common.h"
#include "storage.h"
#include "log_entry.h"

int main(void) {
    storage_config_t cfg;
    storage_config_default(&cfg);

    // Pour le test, on force un chemin clair
    safe_strncpy(cfg.path, "./test_storage.log", sizeof(cfg.path));
    cfg.encrypt = false;
    cfg.compress = false;
    cfg.max_entries = 10;

    storage_t *st = storage_create(&cfg);
    if (!st) {
        fprintf(stderr, "storage_create failed\n");
        return 1;
    }

    log_entry_t entry;
    log_entry_init(&entry);

    entry.record_id = 1;
    entry.event_id = EVENT_LOGIN_FAILED;
    entry.timestamp = time(NULL);
    safe_strncpy(entry.username, "testuser", sizeof(entry.username));
    safe_strncpy(entry.domain, "TESTDOMAIN", sizeof(entry.domain));
    safe_strncpy(entry.source_ip, "10.0.0.1", sizeof(entry.source_ip));
    safe_strncpy(entry.target_computer, "SERVER01", sizeof(entry.target_computer));
    entry.logon_type = LOGON_TYPE_REMOTE_INTERACTIVE;
    entry.failure_reason = 0xdeadbeef;
    entry.is_admin = false;
    entry.is_privileged = false;

    if (!log_entry_validate(&entry)) {
        fprintf(stderr, "log_entry_validate failed (test entry invalid)\n");
        storage_destroy(st);
        return 1;
    }

    error_code_t err = storage_save_entry(st, &entry);
    if (err != SUCCESS) {
        fprintf(stderr, "storage_save_entry failed: %d\n", err);
        storage_destroy(st);
        return 1;
    }

    // On force le flush sur disque
    err = storage_flush(st);
    if (err != SUCCESS) {
        fprintf(stderr, "storage_flush failed: %d\n", err);
        storage_destroy(st);
        return 1;
    }

    uint64_t count = storage_get_entry_count(st);
    printf("entry_count = %llu\n", (unsigned long long)count);

    if (count != 1) {
        fprintf(stderr, "Expected entry_count = 1, got %llu\n",
                (unsigned long long)count);
        storage_destroy(st);
        return 1;
    }

    storage_destroy(st);

    printf("Test storage OK. Regarde le fichier ./test_storage.log\n");
    return 0;
}
