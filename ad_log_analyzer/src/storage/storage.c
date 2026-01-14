#include "../../include/storage.h"
#include "../../include/common.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <sys/stat.h>   // chmod()
#include <fcntl.h>      // open()
#include <unistd.h>     // access()

// Stockage simple dans un fichier texte. Version bêta.

struct storage {
    storage_type_t type;
    char path[MAX_PATH_LENGTH];
    bool encrypt;
    bool compress;
    uint32_t max_entries;

    uint64_t entry_count;
    uint64_t alert_count;

    FILE *fp;
};

/* ----------------------------------------------------
 *  Fonctions internes
 * ---------------------------------------------------- */

// Remplace les caractères gênants dans les champs texte
static void sanitize_text_field(const char *in, char *out, size_t out_size) {
    if (!in || !out || out_size == 0) return;

    size_t j = 0;
    for (size_t i = 0; in[i] && j + 1 < out_size; ++i) {
        unsigned char c = (unsigned char)in[i];
        if (c == '\n' || c == '\r' || c == '|' || c < 0x20)
            out[j++] = '_';
        else
            out[j++] = (char)c;
    }
    out[j] = '\0';
}

// Ouvre le fichier de stockage
static error_code_t storage_open_file(storage_t *storage) {
    if (!storage) return ERROR_INVALID_ARGS;

    if (storage->type != STORAGE_TYPE_FILE) {
        log_message(LOG_LEVEL_ERROR,
                    "storage: only FILE backend is implemented in beta");
        return ERROR_INVALID_FORMAT;
    }

    if (storage->fp)
        return SUCCESS;

    // Ouverture avec permissions atomiques pour éviter TOCTOU
    int fd = open(storage->path, O_RDWR | O_CREAT | O_APPEND, S_IRUSR | S_IWUSR);
    if (fd == -1) {
        log_message(LOG_LEVEL_ERROR,
                    "storage: failed to open %s: %s",
                    storage->path, strerror(errno));
        return ERROR_INVALID_FORMAT;
    }

    storage->fp = fdopen(fd, "a+");
    if (!storage->fp) {
        close(fd);
        log_message(LOG_LEVEL_ERROR,
                    "storage: failed to fdopen %s: %s",
                    storage->path, strerror(errno));
        return ERROR_INVALID_FORMAT;
    }

    return SUCCESS;
}

// Vérifie si la log_entry est valide et si la limite n'est pas dépassée
static error_code_t storage_check_entry(storage_t *storage,
                                        const log_entry_t *entry) {
    if (storage->max_entries > 0 &&
        storage->entry_count >= storage->max_entries) {

        log_message(LOG_LEVEL_WARNING,
                    "storage: max_entries limit reached (%u)",
                    storage->max_entries);
        return ERROR_INVALID_FORMAT;
    }

    if (!log_entry_validate(entry)) {
        log_message(LOG_LEVEL_WARNING,
                    "storage: refused invalid log_entry");
        return ERROR_INVALID_FORMAT;
    }

    return SUCCESS;
}

// Prépare les champs texte nettoyés
static void storage_prepare_entry_strings(const log_entry_t *entry,
                                          char *username,
                                          char *domain,
                                          char *source_ip,
                                          char *target_computer) {
    sanitize_text_field(entry->username, username, MAX_USERNAME_LENGTH);
    sanitize_text_field(entry->domain, domain, MAX_DOMAIN_LENGTH);
    sanitize_text_field(entry->source_ip, source_ip, MAX_IP_LENGTH);
    sanitize_text_field(entry->target_computer, target_computer,
                        MAX_STRING_LENGTH);
}

// Écrit une entrée "ENTRY|..." dans le fichier
static error_code_t storage_write_entry_line(storage_t *storage,
                                             const log_entry_t *entry) {
    if (!storage || !entry) return ERROR_INVALID_ARGS;

    error_code_t err = storage_open_file(storage);
    if (err != SUCCESS) return err;

    err = storage_check_entry(storage, entry);
    if (err != SUCCESS) return err;

    char username[MAX_USERNAME_LENGTH];
    char domain[MAX_DOMAIN_LENGTH];
    char source_ip[MAX_IP_LENGTH];
    char target_computer[MAX_STRING_LENGTH];

    storage_prepare_entry_strings(entry,
                                  username,
                                  domain,
                                  source_ip,
                                  target_computer);

    int ret = fprintf(storage->fp,
                      "ENTRY|%llu|%d|%ld|%s|%s|%s|%s|%d|%u|%d|%d\n",
                      (unsigned long long)entry->record_id,
                      (int)entry->event_id,
                      (long)entry->timestamp,
                      username,
                      domain,
                      source_ip,
                      target_computer,
                      (int)entry->logon_type,
                      entry->failure_reason,
                      entry->is_admin ? 1 : 0,
                      entry->is_privileged ? 1 : 0);

    if (ret < 0) {
        log_message(LOG_LEVEL_ERROR,
                    "storage: failed to write entry: %s",
                    strerror(errno));
        return ERROR_INVALID_FORMAT;
    }

    storage->entry_count++;
    return SUCCESS;
}

// Écrit un marqueur "ALERT|"
static error_code_t storage_write_alert_line(storage_t *storage) {
    if (!storage) return ERROR_INVALID_ARGS;

    error_code_t err = storage_open_file(storage);
    if (err != SUCCESS) return err;

    int ret = fprintf(storage->fp, "ALERT|\n");
    if (ret < 0) {
        log_message(LOG_LEVEL_ERROR,
                    "storage: failed to write alert marker: %s",
                    strerror(errno));
        return ERROR_INVALID_FORMAT;
    }

    storage->alert_count++;
    return SUCCESS;
}

/* ----------------------------------------------------
 *  API publique
 * ---------------------------------------------------- */

void storage_config_default(storage_config_t *config) {
    if (!config) return;

    config->type        = STORAGE_TYPE_FILE;
    safe_strncpy(config->path, "./storage.log", sizeof(config->path));
    config->encrypt     = false;
    config->compress    = false;
    config->max_entries = 1000000;
}

storage_t* storage_create(const storage_config_t *config) {
    storage_t *storage = calloc(1, sizeof(storage_t));
    if (!storage) {
        log_message(LOG_LEVEL_ERROR,
                    "storage: failed to allocate storage");
        return NULL;
    }

    if (config) {
        storage->type        = config->type;
        safe_strncpy(storage->path, config->path, sizeof(storage->path));
        storage->encrypt     = config->encrypt;
        storage->compress    = config->compress;
        storage->max_entries = config->max_entries;
    } else {
        storage_config_t def;
        storage_config_default(&def);
        storage->type        = def.type;
        safe_strncpy(storage->path, def.path, sizeof(storage->path));
        storage->encrypt     = def.encrypt;
        storage->compress    = def.compress;
        storage->max_entries = def.max_entries;
    }

    if (storage->encrypt) {
        log_message(LOG_LEVEL_WARNING,
                    "storage: encryption is enabled but not implemented in beta");
    }

    log_message(LOG_LEVEL_INFO,
                "storage: initialized with path=%s, max_entries=%u",
                storage->path, storage->max_entries);

    return storage;
}

void storage_destroy(storage_t *storage) {
    if (!storage) return;

    if (storage->fp) {
        fflush(storage->fp);
        fclose(storage->fp);
        storage->fp = NULL;
    }

    secure_zero(storage, sizeof(storage_t));
    free(storage);
}

error_code_t storage_save_entry(storage_t *storage,
                                const log_entry_t *entry) {
    if (!storage || !entry) return ERROR_INVALID_ARGS;

    if (storage->type != STORAGE_TYPE_FILE) {
        log_message(LOG_LEVEL_ERROR,
                    "storage_save_entry: unsupported storage type in beta");
        return ERROR_INVALID_FORMAT;
    }

    return storage_write_entry_line(storage, entry);
}

error_code_t storage_save_alert(storage_t *storage,
                                const alert_t *alert) {
    if (!storage || !alert) return ERROR_INVALID_ARGS;

    if (storage->type != STORAGE_TYPE_FILE) {
        log_message(LOG_LEVEL_ERROR,
                    "storage_save_alert: unsupported storage type in beta");
        return ERROR_INVALID_FORMAT;
    }

    return storage_write_alert_line(storage);
}

error_code_t storage_save_batch(storage_t *storage,
                                const log_entry_t *entries,
                                uint32_t count) {
    if (!storage || !entries || count == 0)
        return ERROR_INVALID_ARGS;

    for (uint32_t i = 0; i < count; ++i) {
        error_code_t err = storage_save_entry(storage, &entries[i]);
        if (err != SUCCESS) return err;
    }

    return SUCCESS;
}

error_code_t storage_load_entry(storage_t *storage,
                                uint64_t id,
                                log_entry_t *entry) {
    (void)id;
    (void)entry;

    if (!storage || !entry) return ERROR_INVALID_ARGS;

    log_message(LOG_LEVEL_WARNING,
                "storage_load_entry: not implemented in beta");
    return ERROR_INVALID_FORMAT;
}

error_code_t storage_query_entries(storage_t *storage,
                                   const char *filter,
                                   log_entry_t **entries,
                                   uint32_t *count) {
    (void)filter;

    if (!storage || !entries || !count)
        return ERROR_INVALID_ARGS;

    *entries = NULL;
    *count   = 0;

    log_message(LOG_LEVEL_WARNING,
                "storage_query_entries: not implemented in beta");
    return ERROR_INVALID_FORMAT;
}

error_code_t storage_flush(storage_t *storage) {
    if (!storage) return ERROR_INVALID_ARGS;

    if (storage->fp) {
        if (fflush(storage->fp) != 0) {
            log_message(LOG_LEVEL_ERROR,
                        "storage_flush: fflush failed: %s",
                        strerror(errno));
            return ERROR_INVALID_FORMAT;
        }
    }

    return SUCCESS;
}

error_code_t storage_clear(storage_t *storage) {
    if (!storage) return ERROR_INVALID_ARGS;

    if (storage->fp) {
        FILE *fp = freopen(storage->path, "w+", storage->fp);
        if (!fp) {
            log_message(LOG_LEVEL_ERROR,
                        "storage_clear: failed to truncate %s: %s",
                        storage->path, strerror(errno));
            return ERROR_INVALID_FORMAT;
        }
        storage->fp = fp;
    }

    storage->entry_count = 0;
    storage->alert_count = 0;

    return SUCCESS;
}

uint64_t storage_get_entry_count(const storage_t *storage) {
    return storage ? storage->entry_count : 0;
}

uint64_t storage_get_alert_count(const storage_t *storage) {
    return storage ? storage->alert_count : 0;
}

