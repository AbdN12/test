#include "../../include/analyzer.h"
#include "../../include/common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Structure de tracking pour brute force */
typedef struct {
    char username[MAX_USERNAME_LENGTH];
    char source_ip[MAX_IP_LENGTH];
    uint32_t failed_attempts;
    time_t first_attempt;
    time_t last_attempt;
    uint64_t record_ids[100];
    uint32_t record_count;
} brute_force_tracker_t;

/* Structure de tracking pour password spray */
typedef struct {
    char source_ip[MAX_IP_LENGTH];
    char usernames[50][MAX_USERNAME_LENGTH];
    uint32_t username_count;
    time_t first_attempt;
    time_t last_attempt;
} password_spray_tracker_t;

/* Structure interne de l'analyzer */
struct analyzer {
    analyzer_config_t config;
    
    /* Compteurs */
    uint64_t processed_count;
    uint64_t alert_count;
    
    /* Tracking */
    brute_force_tracker_t *bf_trackers;
    uint32_t bf_tracker_count;
    uint32_t bf_tracker_capacity;
    
    password_spray_tracker_t *ps_trackers;
    uint32_t ps_tracker_count;
    uint32_t ps_tracker_capacity;
    
    /* Alertes générées */
    alert_list_t *alerts;
};

/* Configuration par défaut */
void analyzer_config_default(analyzer_config_t *config) {
    if (!config) return;
    
    config->brute_force_threshold = 5;
    config->brute_force_window_sec = 300;  /* 5 minutes */
    config->password_spray_threshold = 5;
    config->password_spray_window_sec = 600;  /* 10 minutes */
    config->detect_off_hours = true;
    config->off_hours_start = 22;  /* 22h */
    config->off_hours_end = 6;     /* 6h */
    config->detect_geo_anomalies = false;
    config->strict_mode = false;
}

/* Création de l'analyzer */
analyzer_t* analyzer_create(const analyzer_config_t *config) {
    analyzer_t *analyzer = calloc(1, sizeof(analyzer_t));
    if (!analyzer) {
        log_message(LOG_LEVEL_ERROR, "Failed to allocate analyzer");
        return NULL;
    }
    
    if (config) {
        analyzer->config = *config;
    } else {
        analyzer_config_default(&analyzer->config);
    }
    
    /* Initialiser les capacités de tracking */
    analyzer->bf_tracker_capacity = 1000;
    analyzer->bf_trackers = calloc(analyzer->bf_tracker_capacity, sizeof(brute_force_tracker_t));
    
    analyzer->ps_tracker_capacity = 500;
    analyzer->ps_trackers = calloc(analyzer->ps_tracker_capacity, sizeof(password_spray_tracker_t));
    
    if (!analyzer->bf_trackers || !analyzer->ps_trackers) {
        log_message(LOG_LEVEL_ERROR, "Failed to allocate tracking structures");
        analyzer_destroy(analyzer);
        return NULL;
    }
    
    /* Créer la liste d'alertes */
    analyzer->alerts = alert_list_create();
    if (!analyzer->alerts) {
        log_message(LOG_LEVEL_ERROR, "Failed to create alert list");
        analyzer_destroy(analyzer);
        return NULL;
    }
    
    log_message(LOG_LEVEL_INFO, "Analyzer created with brute force threshold: %u", 
                analyzer->config.brute_force_threshold);
    
    return analyzer;
}

/* Destruction de l'analyzer */
void analyzer_destroy(analyzer_t *analyzer) {
    if (!analyzer) return;
    
    if (analyzer->bf_trackers) {
        secure_zero(analyzer->bf_trackers, 
                   analyzer->bf_tracker_capacity * sizeof(brute_force_tracker_t));
        free(analyzer->bf_trackers);
    }
    
    if (analyzer->ps_trackers) {
        secure_zero(analyzer->ps_trackers,
                   analyzer->ps_tracker_capacity * sizeof(password_spray_tracker_t));
        free(analyzer->ps_trackers);
    }
    
    if (analyzer->alerts) {
        alert_list_destroy(analyzer->alerts);
    }
    
    secure_zero(analyzer, sizeof(analyzer_t));
    free(analyzer);
}

/* Trouver ou créer un tracker brute force */
static brute_force_tracker_t* find_or_create_bf_tracker(analyzer_t *analyzer, 
                                                         const char *username, 
                                                         const char *source_ip) {
    /* Chercher un tracker existant */
    for (uint32_t i = 0; i < analyzer->bf_tracker_count; i++) {
        brute_force_tracker_t *t = &analyzer->bf_trackers[i];
        if (strcmp(t->username, username) == 0 && strcmp(t->source_ip, source_ip) == 0) {
            return t;
        }
    }
    
    /* Créer un nouveau tracker */
    if (analyzer->bf_tracker_count >= analyzer->bf_tracker_capacity) {
        log_message(LOG_LEVEL_WARNING, "Brute force tracker capacity reached");
        return NULL;
    }
    
    brute_force_tracker_t *t = &analyzer->bf_trackers[analyzer->bf_tracker_count++];
    memset(t, 0, sizeof(brute_force_tracker_t));
    safe_strncpy(t->username, username, sizeof(t->username));
    safe_strncpy(t->source_ip, source_ip, sizeof(t->source_ip));
    
    return t;
}

/* Créer une alerte */
static error_code_t create_alert(analyzer_t *analyzer, alert_type_t type, 
                                alert_severity_t severity, const log_entry_t *entry, 
                                const char *description) {
    alert_t alert;
    memset(&alert, 0, sizeof(alert_t));
    
    alert.alert_id = analyzer->alert_count++;
    alert.type = type;
    alert.severity = severity;
    alert.detected_at = time(NULL);
    
    safe_strncpy(alert.username, entry->username, sizeof(alert.username));
    safe_strncpy(alert.source_ip, entry->source_ip, sizeof(alert.source_ip));
    safe_strncpy(alert.description, description, sizeof(alert.description));
    
    alert.event_count = 1;
    alert.first_occurrence = entry->timestamp;
    alert.last_occurrence = entry->timestamp;
    
    if (alert.related_count < 10) {
        alert.related_record_ids[alert.related_count++] = entry->record_id;
    }
    
    error_code_t result = alert_list_add(analyzer->alerts, &alert);
    if (result == SUCCESS) {
        log_message(LOG_LEVEL_INFO, "Alert created: %s - %s", 
                   alert_type_to_string(type), description);
    }
    
    return result;
}

/* Détecter brute force */
static error_code_t detect_brute_force(analyzer_t *analyzer, const log_entry_t *entry) {
    if (entry->event_id != EVENT_LOGIN_FAILED) {
        return SUCCESS;
    }
    
    brute_force_tracker_t *tracker = find_or_create_bf_tracker(analyzer, 
                                                               entry->username, 
                                                               entry->source_ip);
    if (!tracker) {
        return ERROR_MEMORY;
    }
    
    /* Mise à jour du tracker */
    if (tracker->failed_attempts == 0) {
        tracker->first_attempt = entry->timestamp;
    }
    tracker->last_attempt = entry->timestamp;
    tracker->failed_attempts++;
    
    if (tracker->record_count < 100) {
        tracker->record_ids[tracker->record_count++] = entry->record_id;
    }
    
    /* Vérifier la fenêtre de temps */
    time_t time_diff = tracker->last_attempt - tracker->first_attempt;
    
    if (time_diff > analyzer->config.brute_force_window_sec) {
        /* Réinitialiser si hors fenêtre */
        tracker->failed_attempts = 1;
        tracker->first_attempt = entry->timestamp;
        tracker->record_count = 1;
        tracker->record_ids[0] = entry->record_id;
        return SUCCESS;
    }
    
    /* Déclencher une alerte si seuil atteint */
    if (tracker->failed_attempts >= analyzer->config.brute_force_threshold) {
        char desc[MAX_STRING_LENGTH];
        snprintf(desc, sizeof(desc), 
                "Brute force detected: %u failed login attempts for user '%s' from IP '%s' in %ld seconds",
                tracker->failed_attempts, entry->username, entry->source_ip, (long)time_diff);
        
        create_alert(analyzer, ALERT_BRUTE_FORCE, SEVERITY_HIGH, entry, desc);
        
        /* Réinitialiser le tracker après alerte */
        tracker->failed_attempts = 0;
        tracker->record_count = 0;
    }
    
    return SUCCESS;
}

/* Détecter accès hors heures */
static error_code_t detect_off_hours_access(analyzer_t *analyzer, const log_entry_t *entry) {
    if (!analyzer->config.detect_off_hours) {
        return SUCCESS;
    }
    
    if (entry->event_id != EVENT_LOGIN_SUCCESS) {
        return SUCCESS;
    }
    
    struct tm tm_info_buf;
    struct tm *tm_info = localtime_r(&entry->timestamp, &tm_info_buf);
    if (!tm_info) {
        return ERROR_IO;
    }
    
    uint32_t hour = (uint32_t)tm_info->tm_hour;
    
    bool is_off_hours = false;
    if (analyzer->config.off_hours_start > analyzer->config.off_hours_end) {
        /* Par exemple 22h-6h (traverse minuit) */
        is_off_hours = (hour >= analyzer->config.off_hours_start || 
                       hour < analyzer->config.off_hours_end);
    } else {
        /* Par exemple 12h-14h (ne traverse pas minuit) */
        is_off_hours = (hour >= analyzer->config.off_hours_start && 
                       hour < analyzer->config.off_hours_end);
    }
    
    if (is_off_hours) {
        char desc[MAX_STRING_LENGTH];
        snprintf(desc, sizeof(desc), 
                "Off-hours access detected: user '%s' logged in at %02d:00 from IP '%s'",
                entry->username, hour, entry->source_ip);
        
        create_alert(analyzer, ALERT_OFF_HOURS_ACCESS, SEVERITY_MEDIUM, entry, desc);
    }
    
    return SUCCESS;
}

/* Détecter élévation de privilèges */
static error_code_t detect_privilege_escalation(analyzer_t *analyzer, const log_entry_t *entry) {
    if (entry->event_id == EVENT_PRIVILEGE_USE && !entry->is_privileged) {
        char desc[MAX_STRING_LENGTH];
        snprintf(desc, sizeof(desc), 
                "Privilege escalation detected: non-privileged user '%s' used privileged access",
                entry->username);
        
        create_alert(analyzer, ALERT_PRIVILEGE_ESCALATION, SEVERITY_CRITICAL, entry, desc);
    }
    
    if (entry->event_id == EVENT_USER_ENABLED || entry->event_id == EVENT_GROUP_MEMBER_ADDED) {
        if (entry->is_admin) {
            char desc[MAX_STRING_LENGTH];
            snprintf(desc, sizeof(desc), 
                    "Admin activity detected: user '%s' performed administrative action",
                    entry->username);
            
            create_alert(analyzer, ALERT_ADMIN_ACTIVITY, SEVERITY_INFO, entry, desc);
        }
    }
    
    return SUCCESS;
}

/* Détecter effacement de logs */
static error_code_t detect_log_tampering(analyzer_t *analyzer, const log_entry_t *entry) {
    if (entry->event_id == EVENT_SECURITY_LOG_CLEARED || 
        entry->event_id == EVENT_AUDIT_POLICY_CHANGE) {
        char desc[MAX_STRING_LENGTH];
        snprintf(desc, sizeof(desc), 
                "Security log tampering detected: user '%s' cleared security logs or modified audit policy",
                entry->username);
        
        create_alert(analyzer, ALERT_SECURITY_LOG_TAMPERING, SEVERITY_CRITICAL, entry, desc);
    }
    
    return SUCCESS;
}

/* Détecter connexions suspectes */
static error_code_t detect_suspicious_logon(analyzer_t *analyzer, const log_entry_t *entry) {
    if (entry->event_id != EVENT_LOGIN_SUCCESS) {
        return SUCCESS;
    }
    
    /* Connexions réseau en clair suspectes */
    if (entry->logon_type == LOGON_TYPE_NETWORK_CLEARTEXT) {
        char desc[MAX_STRING_LENGTH];
        snprintf(desc, sizeof(desc), 
                "Suspicious logon type detected: user '%s' used network cleartext authentication from IP '%s'",
                entry->username, entry->source_ip);
        
        create_alert(analyzer, ALERT_SUSPICIOUS_LOGON, SEVERITY_MEDIUM, entry, desc);
    }
    
    return SUCCESS;
}

/* Traiter une entrée */
error_code_t analyzer_process_entry(analyzer_t *analyzer, const log_entry_t *entry) {
    if (!analyzer || !entry) {
        return ERROR_INVALID_ARGS;
    }
    
    analyzer->processed_count++;
    
    error_code_t result;
    
    /* Exécuter toutes les détections */
    result = detect_brute_force(analyzer, entry);
    if (result != SUCCESS) return result;
    
    result = detect_off_hours_access(analyzer, entry);
    if (result != SUCCESS) return result;
    
    result = detect_privilege_escalation(analyzer, entry);
    if (result != SUCCESS) return result;
    
    result = detect_log_tampering(analyzer, entry);
    if (result != SUCCESS) return result;
    
    result = detect_suspicious_logon(analyzer, entry);
    if (result != SUCCESS) return result;
    
    return SUCCESS;
}

/* Traiter un batch */
error_code_t analyzer_process_batch(analyzer_t *analyzer, const log_entry_t *entries, uint32_t count) {
    if (!analyzer || !entries) {
        return ERROR_INVALID_ARGS;
    }
    
    for (uint32_t i = 0; i < count; i++) {
        error_code_t result = analyzer_process_entry(analyzer, &entries[i]);
        if (result != SUCCESS) {
            log_message(LOG_LEVEL_WARNING, "Failed to process entry %u: %s", 
                       i, error_string(result));
        }
    }
    
    return SUCCESS;
}

/* Finaliser l'analyse */
error_code_t analyzer_finalize(analyzer_t *analyzer) {
    if (!analyzer) {
        return ERROR_INVALID_ARGS;
    }
    
    log_message(LOG_LEVEL_INFO, "Analysis finalized: %lu entries processed, %lu alerts generated",
               analyzer->processed_count, analyzer->alert_count);
    
    return SUCCESS;
}

/* Récupérer les alertes */
const alert_list_t* analyzer_get_alerts(const analyzer_t *analyzer) {
    if (!analyzer) return NULL;
    return analyzer->alerts;
}

/* Statistiques */
uint64_t analyzer_get_processed_count(const analyzer_t *analyzer) {
    return analyzer ? analyzer->processed_count : 0;
}

uint64_t analyzer_get_alert_count(const analyzer_t *analyzer) {
    return analyzer ? analyzer->alert_count : 0;
}