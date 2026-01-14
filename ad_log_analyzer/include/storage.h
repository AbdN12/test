#ifndef STORAGE_H
#define STORAGE_H

#include "common.h"
#include "log_entry.h"
#include "analyzer.h"

/* Types de stockage */
typedef enum {
    STORAGE_TYPE_FILE,
    STORAGE_TYPE_SQLITE,
    STORAGE_TYPE_MEMORY
} storage_type_t;

/* Handle pour le storage */
typedef struct storage storage_t;

/* Configuration du storage */
typedef struct {
    storage_type_t type;
    char path[MAX_PATH_LENGTH];
    bool encrypt;               /* Chiffrement des données */
    bool compress;              /* Compression */
    uint32_t max_entries;       /* Limite d'entrées */
} storage_config_t;

/* Création/destruction */
storage_t* storage_create(const storage_config_t *config);
void storage_destroy(storage_t *storage);

/* Configuration par défaut */
void storage_config_default(storage_config_t *config);

/* Stockage des données */
error_code_t storage_save_entry(storage_t *storage, const log_entry_t *entry);
error_code_t storage_save_alert(storage_t *storage, const alert_t *alert);
error_code_t storage_save_batch(storage_t *storage, const log_entry_t *entries, uint32_t count);

/* Récupération */
error_code_t storage_load_entry(storage_t *storage, uint64_t id, log_entry_t *entry);
error_code_t storage_query_entries(storage_t *storage, const char *filter, log_entry_t **entries, uint32_t *count);

/* Gestion */
error_code_t storage_flush(storage_t *storage);
error_code_t storage_clear(storage_t *storage);

/* Statistiques */
uint64_t storage_get_entry_count(const storage_t *storage);
uint64_t storage_get_alert_count(const storage_t *storage);

#endif /* STORAGE_H */