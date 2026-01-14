#ifndef LOG_ENTRY_H
#define LOG_ENTRY_H

#include "common.h"

/* Types d'événements AD */
typedef enum {
    EVENT_UNKNOWN = 0,
    EVENT_LOGIN_SUCCESS = 4624,
    EVENT_LOGIN_FAILED = 4625,
    EVENT_ACCOUNT_LOCKED = 4740,
    EVENT_PASSWORD_CHANGE = 4723,
    EVENT_PASSWORD_RESET = 4724,
    EVENT_USER_CREATED = 4720,
    EVENT_USER_ENABLED = 4722,
    EVENT_USER_DISABLED = 4725,
    EVENT_GROUP_MEMBER_ADDED = 4728,
    EVENT_GROUP_MEMBER_REMOVED = 4729,
    EVENT_PRIVILEGE_USE = 4672,
    EVENT_SECURITY_LOG_CLEARED = 1102,
    EVENT_AUDIT_POLICY_CHANGE = 4719
} event_type_t;

/* Type de connexion */
typedef enum {
    LOGON_TYPE_UNKNOWN = 0,
    LOGON_TYPE_INTERACTIVE = 2,
    LOGON_TYPE_NETWORK = 3,
    LOGON_TYPE_BATCH = 4,
    LOGON_TYPE_SERVICE = 5,
    LOGON_TYPE_UNLOCK = 7,
    LOGON_TYPE_NETWORK_CLEARTEXT = 8,
    LOGON_TYPE_NEW_CREDENTIALS = 9,
    LOGON_TYPE_REMOTE_INTERACTIVE = 10
} logon_type_t;

/* Structure d'une entrée de log */
typedef struct {
    uint64_t record_id;
    event_type_t event_id;
    time_t timestamp;
    
    char username[MAX_USERNAME_LENGTH];
    char domain[MAX_DOMAIN_LENGTH];
    char source_ip[MAX_IP_LENGTH];
    char target_computer[MAX_STRING_LENGTH];
    
    logon_type_t logon_type;
    uint32_t failure_reason;
    
    bool is_admin;
    bool is_privileged;
    
    char raw_message[MAX_STRING_LENGTH];
} log_entry_t;

/* Initialisation sécurisée */
void log_entry_init(log_entry_t *entry);
void log_entry_free(log_entry_t *entry);

/* Validation */
bool log_entry_validate(const log_entry_t *entry);

#endif /* LOG_ENTRY_H */