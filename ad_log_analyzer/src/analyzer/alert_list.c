#include "../../include/analyzer.h"
#include "../../include/common.h"
#include <stdlib.h>
#include <string.h>

/* Créer une liste d'alertes */
alert_list_t* alert_list_create(void) {
    alert_list_t *list = calloc(1, sizeof(alert_list_t));
    if (!list) {
        log_message(LOG_LEVEL_ERROR, "Failed to allocate alert list");
        return NULL;
    }
    
    list->capacity = 1000;
    list->alerts = calloc(list->capacity, sizeof(alert_t));
    if (!list->alerts) {
        log_message(LOG_LEVEL_ERROR, "Failed to allocate alert array");
        free(list);
        return NULL;
    }
    
    list->count = 0;
    
    return list;
}

/* Détruire une liste d'alertes */
void alert_list_destroy(alert_list_t *list) {
    if (!list) return;
    
    if (list->alerts) {
        secure_zero(list->alerts, list->capacity * sizeof(alert_t));
        free(list->alerts);
    }
    
    secure_zero(list, sizeof(alert_list_t));
    free(list);
}

/* Ajouter une alerte à la liste */
error_code_t alert_list_add(alert_list_t *list, const alert_t *alert) {
    if (!list || !alert) {
        return ERROR_INVALID_ARGS;
    }
    
    /* Vérifier la capacité */
    if (list->count >= list->capacity) {
        /* Doubler la capacité */
        uint32_t new_capacity = list->capacity * 2;
        alert_t *new_alerts = realloc(list->alerts, new_capacity * sizeof(alert_t));
        
        if (!new_alerts) {
            log_message(LOG_LEVEL_ERROR, "Failed to expand alert list");
            return ERROR_MEMORY;
        }
        
        list->alerts = new_alerts;
        list->capacity = new_capacity;
        
        /* Initialiser la nouvelle zone */
        memset(&list->alerts[list->count], 0, 
               (new_capacity - list->count) * sizeof(alert_t));
    }
    
    /* Copier l'alerte */
    memcpy(&list->alerts[list->count], alert, sizeof(alert_t));
    list->count++;
    
    return SUCCESS;
}

/* Convertir type d'alerte en string */
const char* alert_type_to_string(alert_type_t type) {
    static const char *type_strings[] = {
        "NONE",
        "BRUTE_FORCE",
        "ACCOUNT_ENUMERATION",
        "PRIVILEGE_ESCALATION",
        "SUSPICIOUS_LOGON",
        "MULTIPLE_FAILED_LOGONS",
        "LOGON_FROM_UNUSUAL_LOCATION",
        "OFF_HOURS_ACCESS",
        "SECURITY_LOG_TAMPERING",
        "ADMIN_ACTIVITY",
        "PASSWORD_SPRAY",
        "LATERAL_MOVEMENT",
        "ANOMALY"
    };
    
    if (type >= 0 && type <= ALERT_ANOMALY) {
        return type_strings[type];
    }
    
    return "UNKNOWN";
}

/* Convertir sévérité en string */
const char* alert_severity_to_string(alert_severity_t severity) {
    static const char *severity_strings[] = {
        "INFO",
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL"
    };
    
    if (severity >= 0 && severity <= SEVERITY_CRITICAL) {
        return severity_strings[severity];
    }
    
    return "UNKNOWN";
}