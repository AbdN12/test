#include "log_entry.h"
#include "common.h"
#include <string.h>

/* Initialisation sécurisée d'une entrée de log */
void log_entry_init(log_entry_t *entry) {
    if (!entry) return;

    memset(entry, 0, sizeof(*entry));
    entry->event_id   = EVENT_UNKNOWN;
    entry->logon_type = LOGON_TYPE_UNKNOWN;
}

/* Nettoyage sécurisé : efface la structure de la mémoire */
void log_entry_free(log_entry_t *entry) {
    if (!entry) return;
    secure_zero(entry, sizeof(*entry));
}

/* Validation basique pour la bêta */
bool log_entry_validate(const log_entry_t *entry) {
    if (!entry) {
        return false;
    }

    /* Username obligatoire */
    if (entry->username[0] == '\0') {
        return false;
    }

    /* Timestamp non nul */
    if (entry->timestamp == 0) {
        return false;
    }

    /* Sanity checks sur la longueur des champs (éviter les non-terminés) */
    if (strnlen(entry->username, MAX_USERNAME_LENGTH) >= MAX_USERNAME_LENGTH) {
        return false;
    }
    if (strnlen(entry->domain, MAX_DOMAIN_LENGTH) >= MAX_DOMAIN_LENGTH) {
        return false;
    }
    if (strnlen(entry->source_ip, MAX_IP_LENGTH) >= MAX_IP_LENGTH) {
        return false;
    }
    if (strnlen(entry->target_computer, MAX_STRING_LENGTH) >= MAX_STRING_LENGTH) {
        return false;
    }

    /* Pour la bêta on ne fait pas plus de checks (IP valide, etc.) */
    return true;
}
