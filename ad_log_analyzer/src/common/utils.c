#include "../../include/common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#include <sys/stat.h>
#include <unistd.h>

/* Copie sécurisée */
void safe_strncpy(char *dest, const char *src, size_t size) {
    if (!dest || !src || size == 0) {
        return;
    }
    
    strncpy(dest, src, size - 1);
    dest[size - 1] = '\0';
}

/* Validation du path */
bool validate_path(const char *path) {
    if (!path || strlen(path) == 0 || strlen(path) >= MAX_PATH_LENGTH) {
        return false;
    }
    
    /* Vérifier les caractères dangereux */
    if (strstr(path, "..") != NULL || strstr(path, "//") != NULL) {
        return false;
    }
    
    /* Vérifier que le chemin ne commence pas par des caractères bizarres */
    if (path[0] != '/' && path[0] != '.') {
        /* Chemin relatif acceptable */
    }
    
    return true;
}

/* Validation d'adresse IP */
bool validate_ip(const char *ip) {
    if (!ip || strlen(ip) == 0 || strlen(ip) >= MAX_IP_LENGTH) {
        return false;
    }
    
    /* IPv4 simple check */
    int dots = 0;
    int colons = 0;
    
    for (const char *p = ip; *p; p++) {
        if (*p == '.') dots++;
        else if (*p == ':') colons++;
        else if (!isxdigit(*p) && *p != '-') {
            return false;
        }
    }
    
    /* IPv4 ou IPv6 */
    return (dots == 3 && colons == 0) || (colons > 0 && dots == 0);
}

/* Validation de nom d'utilisateur */
bool validate_username(const char *username) {
    if (!username || strlen(username) == 0 || strlen(username) >= MAX_USERNAME_LENGTH) {
        return false;
    }
    
    /* Vérifier les caractères acceptables */
    for (const char *p = username; *p; p++) {
        if (!isalnum(*p) && *p != '_' && *p != '-' && *p != '.' && *p != '@' && *p != '\\') {
            return false;
        }
    }
    
    return true;
}

/* Effacement sécurisé de mémoire */
void secure_zero(void *ptr, size_t size) {
    if (!ptr || size == 0) {
        return;
    }
    
    volatile unsigned char *p = ptr;
    while (size--) {
        *p++ = 0;
    }
}

/* Logging avec niveaux */
void log_message(log_level_t level, const char *format, ...) {
    static const char *level_strings[] = {
        "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"
    };
    
    FILE *output = (level >= LOG_LEVEL_ERROR) ? stderr : stdout;
    
    fprintf(output, "[%s] ", level_strings[level]);
    
    va_list args;
    va_start(args, format);
    vfprintf(output, format, args);
    va_end(args);
    
    fprintf(output, "\n");
    fflush(output);
}

/* Conversion code d'erreur en string */
const char* error_string(error_code_t code) {
    static const char *error_strings[] = {
        "Success",
        "Invalid arguments",
        "File not found",
        "Permission denied",
        "Invalid format",
        "Memory error",
        "I/O error",
        "Buffer overflow",
        "Security error"
    };
    
    if (code >= 0 && code <= ERROR_SECURITY) {
        return error_strings[code];
    }
    
    return "Unknown error";
}