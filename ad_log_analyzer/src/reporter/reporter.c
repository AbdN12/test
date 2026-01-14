#include "../../include/reporter.h"
#include "../../include/common.h"
#include "../../include/log_entry.h"
#include "../../include/analyzer.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <sys/stat.h>   // chmod
#include <unistd.h>     // access
#include <time.h>

// Petit module qui génère des rapports JSON/Texte à partir des logs.

struct reporter {
    report_format_t format;
    char output_path[MAX_PATH_LENGTH];
    bool include_raw_logs;
    bool sanitize_output;
    bool pretty_print;
};

/* structure locale pour compter les événements */
typedef struct {
    unsigned int login_success;
    unsigned int login_failed;
    unsigned int account_locked;
    unsigned int password_change;
    unsigned int password_reset;
    unsigned int user_created;
    unsigned int user_enabled;
    unsigned int user_disabled;
    unsigned int group_member_added;
    unsigned int group_member_removed;
    unsigned int privilege_use;
    unsigned int security_log_cleared;
    unsigned int audit_policy_change;
    unsigned int unknown;
} event_stats_t;

/* ============================================================
 *  helpers fichiers / JSON
 * ============================================================ */

// Crée le dossier si besoin.
static int ensure_directory(const char *path) {
    if (!path || path[0] == '\0') {
        return -1;
    }

    struct stat st;
    if (stat(path, &st) == 0) {
        if (S_ISDIR(st.st_mode)) {
            return 0;
        }
        return -1;
    }

    if (mkdir(path, 0700) != 0) {
        if (errno == EEXIST) {
            return 0;
        }
        return -1;
    }

    return 0;
}

// Ouvre un fichier de rapport et applique 0600 sur son chemin.
static FILE *open_report_file(const char *dir,
                              const char *filename,
                              char *final_path,
                              size_t final_path_len) {
    if (!dir || !filename || !final_path || final_path_len == 0) {
        return NULL;
    }

    if (ensure_directory(dir) != 0) {
        log_message(LOG_LEVEL_ERROR,
                    "reporter: failed to create directory %s",
                    dir);
        return NULL;
    }

    int n = snprintf(final_path, final_path_len, "%s/%s", dir, filename);
    if (n <= 0 || (size_t)n >= final_path_len) {
        log_message(LOG_LEVEL_ERROR,
                    "reporter: output path too long");
        return NULL;
    }

    FILE *fp = fopen(final_path, "w");
    if (!fp) {
        log_message(LOG_LEVEL_ERROR,
                    "reporter: failed to open %s: %s",
                    final_path, strerror(errno));
        return NULL;
    }

    // tentative de mettre le fichier en 0600
    if (chmod(final_path, S_IRUSR | S_IWUSR) != 0) {
        log_message(LOG_LEVEL_WARNING,
                    "reporter: could not set 600 permissions on %s",
                    final_path);
    }

    return fp;
}

/* ✅ NOUVELLE FONCTION AJOUTÉE POUR ÉCHAPPEMENT JSON */
static void write_json_string_escaped(FILE *fp, const char *str) {
    if (!str) {
        fprintf(fp, "null");
        return;
    }
    
    fprintf(fp, "\"");
    for (const char *p = str; *p; p++) {
        switch (*p) {
            case '"':  fprintf(fp, "\\\""); break;
            case '\\': fprintf(fp, "\\\\"); break;
            case '\n': fprintf(fp, "\\n"); break;
            case '\r': fprintf(fp, "\\r"); break;
            case '\t': fprintf(fp, "\\t"); break;
            case '\b': fprintf(fp, "\\b"); break;
            case '\f': fprintf(fp, "\\f"); break;
            default:
                if ((unsigned char)*p < 0x20) {
                    // Caractères de contrôle
                    fprintf(fp, "\\u%04x", (unsigned char)*p);
                } else {
                    fputc(*p, fp);
                }
        }
    }
    fprintf(fp, "\"");
}

/* ✅ FONCTION MODIFIÉE POUR UTILISER L'ÉCHAPPEMENT */
static void write_json_kv_string(FILE *fp,
                                 const char *key,
                                 const char *value,
                                 bool last,
                                 const char *indent) {
    fprintf(fp, "%s\"%s\": ", indent, key);
    write_json_string_escaped(fp, value);
    fprintf(fp, "%s\n", last ? "" : ",");
}

static void write_json_kv_uint(FILE *fp,
                               const char *key,
                               unsigned int value,
                               bool last,
                               const char *indent) {
    fprintf(fp, "%s\"%s\": %u%s\n",
            indent, key, value, last ? "" : ",");
}

/* ============================================================
 *  helpers pour les stats d'événements
 * ============================================================ */

static void reporter_init_event_stats(event_stats_t *s) {
    if (!s) {
        return;
    }
    memset(s, 0, sizeof(*s));
}

// Met à jour les compteurs selon l'event_id.
static void reporter_update_event_stats(event_stats_t *s,
                                        const log_entry_t *entry) {
    if (!s || !entry) {
        return;
    }

    switch (entry->event_id) {
    case EVENT_LOGIN_SUCCESS:
        s->login_success++;
        break;
    case EVENT_LOGIN_FAILED:
        s->login_failed++;
        break;
    case EVENT_ACCOUNT_LOCKED:
        s->account_locked++;
        break;
    case EVENT_PASSWORD_CHANGE:
        s->password_change++;
        break;
    case EVENT_PASSWORD_RESET:
        s->password_reset++;
        break;
    case EVENT_USER_CREATED:
        s->user_created++;
        break;
    case EVENT_USER_ENABLED:
        s->user_enabled++;
        break;
    case EVENT_USER_DISABLED:
        s->user_disabled++;
        break;
    case EVENT_GROUP_MEMBER_ADDED:
        s->group_member_added++;
        break;
    case EVENT_GROUP_MEMBER_REMOVED:
        s->group_member_removed++;
        break;
    case EVENT_PRIVILEGE_USE:
        s->privilege_use++;
        break;
    case EVENT_SECURITY_LOG_CLEARED:
        s->security_log_cleared++;
        break;
    case EVENT_AUDIT_POLICY_CHANGE:
        s->audit_policy_change++;
        break;
    default:
        s->unknown++;
        break;
    }
}

// Parcourt le tableau et cumule les stats.
static void reporter_compute_stats(const log_entry_t *entries,
                                   uint32_t entry_count,
                                   event_stats_t *stats) {
    reporter_init_event_stats(stats);

    for (uint32_t i = 0; i < entry_count; ++i) {
        if (!log_entry_validate(&entries[i])) {
            continue;
        }
        reporter_update_event_stats(stats, &entries[i]);
    }
}

// Écrit la section "events_by_type" en JSON.
static void reporter_write_events_by_type_json(FILE *fp,
                                               const event_stats_t *s,
                                               const char *i2) {
    int first = 1;

#define EMIT_EVENT_IF_NON_ZERO(eid, name, value)                        \
    do {                                                                \
        if ((value) > 0) {                                              \
            fprintf(fp, "%s%s{\"event_id\": %d, \"name\": \"%s\", \"count\": %u}", \
                    first ? "" : ",\n",                                 \
                    i2, (int)(eid), (name), (value));                   \
            first = 0;                                                  \
        }                                                               \
    } while (0)

    EMIT_EVENT_IF_NON_ZERO(EVENT_LOGIN_SUCCESS,        "LOGIN_SUCCESS",        s->login_success);
    EMIT_EVENT_IF_NON_ZERO(EVENT_LOGIN_FAILED,         "LOGIN_FAILED",         s->login_failed);
    EMIT_EVENT_IF_NON_ZERO(EVENT_ACCOUNT_LOCKED,       "ACCOUNT_LOCKED",       s->account_locked);
    EMIT_EVENT_IF_NON_ZERO(EVENT_PASSWORD_CHANGE,      "PASSWORD_CHANGE",      s->password_change);
    EMIT_EVENT_IF_NON_ZERO(EVENT_PASSWORD_RESET,       "PASSWORD_RESET",       s->password_reset);
    EMIT_EVENT_IF_NON_ZERO(EVENT_USER_CREATED,         "USER_CREATED",         s->user_created);
    EMIT_EVENT_IF_NON_ZERO(EVENT_USER_ENABLED,         "USER_ENABLED",         s->user_enabled);
    EMIT_EVENT_IF_NON_ZERO(EVENT_USER_DISABLED,        "USER_DISABLED",        s->user_disabled);
    EMIT_EVENT_IF_NON_ZERO(EVENT_GROUP_MEMBER_ADDED,   "GROUP_MEMBER_ADDED",   s->group_member_added);
    EMIT_EVENT_IF_NON_ZERO(EVENT_GROUP_MEMBER_REMOVED, "GROUP_MEMBER_REMOVED", s->group_member_removed);
    EMIT_EVENT_IF_NON_ZERO(EVENT_PRIVILEGE_USE,        "PRIVILEGE_USE",        s->privilege_use);
    EMIT_EVENT_IF_NON_ZERO(EVENT_SECURITY_LOG_CLEARED, "SECURITY_LOG_CLEARED", s->security_log_cleared);
    EMIT_EVENT_IF_NON_ZERO(EVENT_AUDIT_POLICY_CHANGE,  "AUDIT_POLICY_CHANGE",  s->audit_policy_change);
    EMIT_EVENT_IF_NON_ZERO(0,                          "UNKNOWN",              s->unknown);

#undef EMIT_EVENT_IF_NON_ZERO
}

/* ============================================================
 *  configuration du reporter
 * ============================================================ */

void reporter_config_default(reporter_config_t *config) {
    if (!config) {
        return;
    }

    config->format           = REPORT_FORMAT_JSON;
    safe_strncpy(config->output_path, "./reports",
                 sizeof(config->output_path));
    config->include_raw_logs = false;
    config->sanitize_output  = true;
    config->pretty_print     = true;
}

reporter_t* reporter_create(const reporter_config_t *config) {
    reporter_t *reporter = calloc(1, sizeof(reporter_t));
    if (!reporter) {
        log_message(LOG_LEVEL_ERROR,
                    "reporter: failed to allocate reporter");
        return NULL;
    }

    if (config) {
        reporter->format           = config->format;
        safe_strncpy(reporter->output_path, config->output_path,
                     sizeof(reporter->output_path));
        reporter->include_raw_logs = config->include_raw_logs;
        reporter->sanitize_output  = config->sanitize_output;
        reporter->pretty_print     = config->pretty_print;
    } else {
        reporter_config_t def;
        reporter_config_default(&def);
        reporter->format           = def.format;
        safe_strncpy(reporter->output_path, def.output_path,
                     sizeof(reporter->output_path));
        reporter->include_raw_logs = def.include_raw_logs;
        reporter->sanitize_output  = def.sanitize_output;
        reporter->pretty_print     = def.pretty_print;
    }

    log_message(LOG_LEVEL_INFO,
                "reporter: initialized (format=%d, output_path=%s)",
                (int)reporter->format, reporter->output_path);

    return reporter;
}

void reporter_destroy(reporter_t *reporter) {
    if (!reporter) {
        return;
    }
    secure_zero(reporter, sizeof(reporter_t));
    free(reporter);
}

/* ============================================================
 *  rapports
 * ============================================================ */
error_code_t reporter_generate_alert_report(reporter_t *reporter,
                                            const alert_list_t *alerts) {
    if (!reporter || !alerts) {
        return ERROR_INVALID_ARGS;
    }

    char path[MAX_PATH_LENGTH];
    FILE *fp = NULL;

    switch (reporter->format) {
    case REPORT_FORMAT_JSON:
        fp = open_report_file(reporter->output_path,
                              "alerts.json", path, sizeof(path));
        break;
    case REPORT_FORMAT_TEXT:
        fp = open_report_file(reporter->output_path,
                              "alerts.txt", path, sizeof(path));
        break;
    default:
        log_message(LOG_LEVEL_WARNING,
                    "reporter_generate_alert_report: format %d not implemented in beta",
                    (int)reporter->format);
        return ERROR_INVALID_FORMAT;
    }

    if (!fp) {
        return ERROR_INVALID_FORMAT;
    }

    log_message(LOG_LEVEL_INFO,
                "reporter: generating alert report at %s", path);

    if (reporter->format == REPORT_FORMAT_JSON) {
        const char *indent1 = reporter->pretty_print ? "  " : "";
        const char *indent2 = reporter->pretty_print ? "    " : "";
        
        fprintf(fp, "{\n");
        fprintf(fp, "%s\"alert_count\": %u", indent1, alerts->count);
        
        if (alerts->count > 0) {
            fprintf(fp, ",\n%s\"alerts\": [\n", indent1);
            
            for (uint32_t i = 0; i < alerts->count; i++) {
                const alert_t *a = &alerts->alerts[i];
                fprintf(fp, "%s{\n", indent2);
                fprintf(fp, "%s  \"id\": %lu,\n", indent2, a->alert_id);
                fprintf(fp, "%s  \"type\": \"%s\",\n", indent2, alert_type_to_string(a->type));
                fprintf(fp, "%s  \"severity\": \"%s\",\n", indent2, alert_severity_to_string(a->severity));
                fprintf(fp, "%s  \"username\": \"%s\",\n", indent2, a->username);
                fprintf(fp, "%s  \"source_ip\": \"%s\",\n", indent2, a->source_ip);
                fprintf(fp, "%s  \"description\": \"%s\",\n", indent2, a->description);
                fprintf(fp, "%s  \"event_count\": %u\n", indent2, a->event_count);
                fprintf(fp, "%s}%s\n", indent2, (i < alerts->count - 1) ? "," : "");
            }
            
            fprintf(fp, "%s]\n", indent1);
        } else {
            fprintf(fp, "\n");
        }
        
        fprintf(fp, "}\n");
    } else {
        fprintf(fp, "Alert report\n");
        fprintf(fp, "============\n");
        fprintf(fp, "Alert count: %u\n\n", alerts->count);
        
        for (uint32_t i = 0; i < alerts->count; i++) {
            const alert_t *a = &alerts->alerts[i];
            fprintf(fp, "Alert #%u:\n", i + 1);
            fprintf(fp, "  Type: %s\n", alert_type_to_string(a->type));
            fprintf(fp, "  Severity: %s\n", alert_severity_to_string(a->severity));
            fprintf(fp, "  User: %s\n", a->username);
            fprintf(fp, "  IP: %s\n", a->source_ip);
            fprintf(fp, "  Description: %s\n", a->description);
            fprintf(fp, "\n");
        }
    }

    fclose(fp);
    return SUCCESS;
}

error_code_t reporter_generate_summary_report(reporter_t *reporter,
                                              const analyzer_t *analyzer) {
    if (!reporter) {
        return ERROR_INVALID_ARGS;
    }

    // pour la bêta on ne lit pas encore analyzer
    (void)analyzer;

    char path[MAX_PATH_LENGTH];
    FILE *fp = NULL;

    switch (reporter->format) {
    case REPORT_FORMAT_JSON:
        fp = open_report_file(reporter->output_path,
                              "summary.json", path, sizeof(path));
        break;
    case REPORT_FORMAT_TEXT:
        fp = open_report_file(reporter->output_path,
                              "summary.txt", path, sizeof(path));
        break;
    default:
        log_message(LOG_LEVEL_WARNING,
                    "reporter_generate_summary_report: format %d not implemented in beta",
                    (int)reporter->format);
        return ERROR_INVALID_FORMAT;
    }

    if (!fp) {
        return ERROR_INVALID_FORMAT;
    }

    log_message(LOG_LEVEL_INFO,
                "reporter: generating summary report at %s", path);

    if (reporter->format == REPORT_FORMAT_JSON) {
        const char *indent1 = reporter->pretty_print ? "  " : "";
        fprintf(fp, "{\n");
        write_json_kv_string(fp,
                             "status",
                             "summary report not fully implemented in beta",
                             true,
                             indent1);
        fprintf(fp, "}\n");
    } else {
        fprintf(fp, "Summary report (beta)\n");
        fprintf(fp, "=====================\n");
        fprintf(fp, "- Analyzer-based statistics will be implemented in version 1.0\n");
    }

    fclose(fp);
    return SUCCESS;
}

error_code_t reporter_generate_full_report(reporter_t *reporter,
                                           const log_entry_t *entries,
                                           uint32_t entry_count,
                                           const alert_list_t *alerts) {
    if (!reporter || !entries || !alerts) {
        return ERROR_INVALID_ARGS;
    }

    unsigned int total        = entry_count;
    unsigned int total_alerts = alerts->count;
    event_stats_t stats;

    reporter_compute_stats(entries, entry_count, &stats);

    char path[MAX_PATH_LENGTH];
    FILE *fp = NULL;

    switch (reporter->format) {
    case REPORT_FORMAT_JSON:
        fp = open_report_file(reporter->output_path,
                              "full_report.json", path, sizeof(path));
        break;
    case REPORT_FORMAT_TEXT:
        fp = open_report_file(reporter->output_path,
                              "full_report.txt", path, sizeof(path));
        break;
    default:
        log_message(LOG_LEVEL_WARNING,
                    "reporter_generate_full_report: format %d not implemented in beta",
                    (int)reporter->format);
        return ERROR_INVALID_FORMAT;
    }

    if (!fp) {
        return ERROR_INVALID_FORMAT;
    }

    log_message(LOG_LEVEL_INFO,
                "reporter: generating full report at %s", path);

    if (reporter->format == REPORT_FORMAT_JSON) {
        const char *i1 = reporter->pretty_print ? "  " : "";
        const char *i2 = reporter->pretty_print ? "    " : "";

        fprintf(fp, "{\n");
        write_json_kv_uint(fp, "total_entries", total, false, i1);
        write_json_kv_uint(fp, "total_alerts", total_alerts, false, i1);

        fprintf(fp, "%s\"events_by_type\": [\n", i1);
        reporter_write_events_by_type_json(fp, &stats, i2);
        fprintf(fp, "\n%s]\n", i1);
        fprintf(fp, "}\n");
    } else {
        fprintf(fp, "Full report\n");
        fprintf(fp, "===========\n\n");
        fprintf(fp, "Total entries : %u\n", total);
        fprintf(fp, "Total alerts  : %u\n\n", total_alerts);

        fprintf(fp, "Events by type:\n");
        fprintf(fp, "  LOGIN_SUCCESS (4624)       : %u\n", stats.login_success);
        fprintf(fp, "  LOGIN_FAILED (4625)        : %u\n", stats.login_failed);
        fprintf(fp, "  ACCOUNT_LOCKED (4740)      : %u\n", stats.account_locked);
        fprintf(fp, "  PASSWORD_CHANGE (4723)     : %u\n", stats.password_change);
        fprintf(fp, "  PASSWORD_RESET (4724)      : %u\n", stats.password_reset);
        fprintf(fp, "  USER_CREATED (4720)        : %u\n", stats.user_created);
        fprintf(fp, "  USER_ENABLED (4722)        : %u\n", stats.user_enabled);
        fprintf(fp, "  USER_DISABLED (4725)       : %u\n", stats.user_disabled);
        fprintf(fp, "  GROUP_MEMBER_ADDED (4728)  : %u\n", stats.group_member_added);
        fprintf(fp, "  GROUP_MEMBER_REMOVED (4729): %u\n", stats.group_member_removed);
        fprintf(fp, "  PRIVILEGE_USE (4672)       : %u\n", stats.privilege_use);
        fprintf(fp, "  SECURITY_LOG_CLEARED (1102): %u\n", stats.security_log_cleared);
        fprintf(fp, "  AUDIT_POLICY_CHANGE (4719) : %u\n", stats.audit_policy_change);
        fprintf(fp, "  UNKNOWN                    : %u\n", stats.unknown);
    }

    fclose(fp);
    return SUCCESS;
}

/* ============================================================
 *  export direct d'alertes
 * ============================================================ */

error_code_t reporter_export_alerts_csv(const char *path,
                                        const alert_list_t *alerts) {
    if (!path || !alerts) {
        return ERROR_INVALID_ARGS;
    }

    FILE *fp = fopen(path, "w");
    if (!fp) {
        log_message(LOG_LEVEL_ERROR,
                    "reporter_export_alerts_csv: failed to open %s: %s",
                    path, strerror(errno));
        return ERROR_INVALID_FORMAT;
    }

    if (chmod(path, S_IRUSR | S_IWUSR) != 0) {
        log_message(LOG_LEVEL_WARNING,
                    "reporter_export_alerts_csv: could not set 600 on %s",
                    path);
    }

    fprintf(fp, "alert_count\n");
    fprintf(fp, "%u\n", alerts->count);

    fclose(fp);
    log_message(LOG_LEVEL_INFO,
                "reporter_export_alerts_csv: exported alerts summary to %s",
                path);
    return SUCCESS;
}

error_code_t reporter_export_alerts_json(const char *path,
                                         const alert_list_t *alerts) {
    if (!path || !alerts) {
        return ERROR_INVALID_ARGS;
    }

    FILE *fp = fopen(path, "w");
    if (!fp) {
        log_message(LOG_LEVEL_ERROR,
                    "reporter_export_alerts_json: failed to open %s: %s",
                    path, strerror(errno));
        return ERROR_INVALID_FORMAT;
    }

    if (chmod(path, S_IRUSR | S_IWUSR) != 0) {
        log_message(LOG_LEVEL_WARNING,
                    "reporter_export_alerts_json: could not set 600 on %s",
                    path);
    }

    fprintf(fp, "{\n");
    fprintf(fp, "  \"alert_count\": %u\n", alerts->count);
    fprintf(fp, "}\n");

    fclose(fp);
    log_message(LOG_LEVEL_INFO,
                "reporter_export_alerts_json: exported alerts summary to %s",
                path);
    return SUCCESS;
}

/* ============================================================
 *  petits utilitaires
 * ============================================================ */

error_code_t reporter_write_header(reporter_t *reporter) {
    if (!reporter) {
        return ERROR_INVALID_ARGS;
    }
    return SUCCESS;
}

error_code_t reporter_write_footer(reporter_t *reporter) {
    if (!reporter) {
        return ERROR_INVALID_ARGS;
    }
    return SUCCESS;
}
