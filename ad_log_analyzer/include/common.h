#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>

/* Version du projet */
#define VERSION "1.0.0"

/* Limites de sécurité */
#define MAX_PATH_LENGTH 4096
#define MAX_STRING_LENGTH 1024
#define MAX_IP_LENGTH 46  /* IPv6 */
#define MAX_USERNAME_LENGTH 256
#define MAX_DOMAIN_LENGTH 256
#define MAX_LOG_ENTRIES 100000

/* Codes de retour */
typedef enum {
    SUCCESS = 0,
    ERROR_INVALID_ARGS = 1,
    ERROR_FILE_NOT_FOUND = 2,
    ERROR_PERMISSION_DENIED = 3,
    ERROR_INVALID_FORMAT = 4,
    ERROR_MEMORY = 5,
    ERROR_IO = 6,
    ERROR_OVERFLOW = 7,
    ERROR_SECURITY = 8,
    ERROR_UNKNOWN = 99
} error_code_t;

/* Niveaux de log */
typedef enum {
    LOG_LEVEL_DEBUG,
    LOG_LEVEL_INFO,
    LOG_LEVEL_WARNING,
    LOG_LEVEL_ERROR,
    LOG_LEVEL_CRITICAL
} log_level_t;

/* Configuration globale */
typedef struct {
    log_level_t log_level;
    bool verbose;
    bool strict_mode;
    char output_dir[MAX_PATH_LENGTH];
    uint32_t max_entries;
} config_t;

/* Fonctions utilitaires */
void safe_strncpy(char *dest, const char *src, size_t size);
bool validate_path(const char *path);
bool validate_ip(const char *ip);
bool validate_username(const char *username);
void secure_zero(void *ptr, size_t size);
void log_message(log_level_t level, const char *format, ...);
const char* error_string(error_code_t code);

#endif /* COMMON_H */