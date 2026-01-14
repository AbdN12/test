#ifndef ANALYZER_H
#define ANALYZER_H

#include "common.h"
#include "log_entry.h"

/* Types d'alertes */
typedef enum {
    ALERT_NONE = 0,
    ALERT_BRUTE_FORCE,
    ALERT_ACCOUNT_ENUMERATION,
    ALERT_PRIVILEGE_ESCALATION,
    ALERT_SUSPICIOUS_LOGON,
    ALERT_MULTIPLE_FAILED_LOGONS,
    ALERT_LOGON_FROM_UNUSUAL_LOCATION,
    ALERT_OFF_HOURS_ACCESS,
    ALERT_SECURITY_LOG_TAMPERING,
    ALERT_ADMIN_ACTIVITY,
    ALERT_PASSWORD_SPRAY,
    ALERT_LATERAL_MOVEMENT,
    ALERT_ANOMALY
} alert_type_t;

/* Sévérité de l'alerte */
typedef enum {
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL
} alert_severity_t;

/* Structure d'alerte */
typedef struct {
    uint64_t alert_id;
    alert_type_t type;
    alert_severity_t severity;
    time_t detected_at;
    
    char username[MAX_USERNAME_LENGTH];
    char source_ip[MAX_IP_LENGTH];
    char description[MAX_STRING_LENGTH];
    
    uint32_t event_count;
    time_t first_occurrence;
    time_t last_occurrence;
    
    uint64_t related_record_ids[10];
    uint32_t related_count;
} alert_t;

/* Liste d'alertes */
typedef struct {
    alert_t *alerts;
    uint32_t count;
    uint32_t capacity;
} alert_list_t;

/* Handle pour l'analyzer */
typedef struct analyzer analyzer_t;

/* Configuration de l'analyzer */
typedef struct {
    uint32_t brute_force_threshold;      /* Nombre d'échecs avant alerte */
    uint32_t brute_force_window_sec;     /* Fenêtre de temps en secondes */
    uint32_t password_spray_threshold;   /* Nombre de comptes différents */
    uint32_t password_spray_window_sec;
    bool detect_off_hours;               /* Détecter accès hors heures bureau */
    uint32_t off_hours_start;            /* 22h par défaut */
    uint32_t off_hours_end;              /* 6h par défaut */
    bool detect_geo_anomalies;           /* Détecter connexions de lieux inhabituels */
    bool strict_mode;                    /* Mode strict avec plus d'alertes */
} analyzer_config_t;

/* Création/destruction */
analyzer_t* analyzer_create(const analyzer_config_t *config);
void analyzer_destroy(analyzer_t *analyzer);

/* Configuration par défaut */
void analyzer_config_default(analyzer_config_t *config);

/* Analyse */
error_code_t analyzer_process_entry(analyzer_t *analyzer, const log_entry_t *entry);
error_code_t analyzer_process_batch(analyzer_t *analyzer, const log_entry_t *entries, uint32_t count);

/* Finalisation et récupération des alertes */
error_code_t analyzer_finalize(analyzer_t *analyzer);
const alert_list_t* analyzer_get_alerts(const analyzer_t *analyzer);

/* Statistiques */
uint64_t analyzer_get_processed_count(const analyzer_t *analyzer);
uint64_t analyzer_get_alert_count(const analyzer_t *analyzer);

/* Utilitaires pour les alertes */
alert_list_t* alert_list_create(void);
void alert_list_destroy(alert_list_t *list);
error_code_t alert_list_add(alert_list_t *list, const alert_t *alert);
const char* alert_type_to_string(alert_type_t type);
const char* alert_severity_to_string(alert_severity_t severity);

#endif /* ANALYZER_H */