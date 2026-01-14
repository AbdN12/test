#ifndef LOG_READER_H
#define LOG_READER_H

#include "common.h"
#include "log_entry.h"

/* Types de fichiers supportés */
typedef enum {
    LOG_FORMAT_EVTX,
    LOG_FORMAT_TEXT,
    LOG_FORMAT_CSV,
    LOG_FORMAT_SYSLOG
} log_format_t;

/* Handle pour le lecteur */
typedef struct log_reader log_reader_t;

/* Création/destruction */
log_reader_t* log_reader_create(const char *path, log_format_t format);
void log_reader_destroy(log_reader_t *reader);

/* Lecture des logs */
error_code_t log_reader_read_next(log_reader_t *reader, log_entry_t *entry);
bool log_reader_has_more(log_reader_t *reader);
error_code_t log_reader_reset(log_reader_t *reader);

/* Statistiques */
uint64_t log_reader_get_count(const log_reader_t *reader);
const char* log_reader_get_path(const log_reader_t *reader);

#endif /* LOG_READER_H */