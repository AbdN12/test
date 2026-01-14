#define _XOPEN_SOURCE 700

#include "../../include/parser.h"
#include "../../include/common.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <arpa/inet.h>
#include <time.h>
#include <stdio.h>

/* ---- Ajouts pour la version bêta ---- */

/* Taille max d'une ligne lue dans les logs (si pas déjà définie) */
#ifndef MAX_LINE_LENGTH
#define MAX_LINE_LENGTH 2048
#endif

/* Taille max d'un message / champ texte (placeholder pour la bêta) */
#ifndef MAX_MESSAGE_LENGTH
#define MAX_MESSAGE_LENGTH 1024
#endif

/* Format "auto" : utilisé seulement à l'intérieur du parser */
#ifndef LOG_FORMAT_AUTO
#define LOG_FORMAT_AUTO ((log_format_t)-1)
#endif

/* Format JSON (pas forcément pleinement géré dans la bêta) */
#ifndef LOG_FORMAT_JSON
#define LOG_FORMAT_JSON ((log_format_t)3)
#endif

/* Prototypes des fonctions locales utilisées avant leur définition */
bool parser_validate_ip(const char *ip);
log_format_t parser_detect_format(const char *line);

/* ---- fin des ajouts ---- */

struct parser {
    log_format_t format;
    uint64_t parsed_count;
    uint64_t error_count;
    char work_buffer[MAX_LINE_LENGTH];
};

static const uint32_t VALID_AD_EVENT_IDS[] = {
    4624, 4625, 4634, 4672, 4720, 4740, 4768, 4769, 4771, 4776
};
#define NUM_VALID_EVENT_IDS (sizeof(VALID_AD_EVENT_IDS) / sizeof(VALID_AD_EVENT_IDS[0]))

static error_code_t parse_text_format(parser_t *parser, const char *line, log_entry_t *entry);
static error_code_t parse_timestamp(const char *ts_str, time_t *timestamp);
static error_code_t parse_event_id(const char *id_str, uint32_t *event_id);
static bool validate_string_length(const char *str, size_t max_len);
static bool is_valid_event_id(uint32_t event_id);
static void sanitize_string(char *str, size_t max_len);

parser_t* parser_create(log_format_t format) {
    parser_t *parser = calloc(1, sizeof(parser_t));
    if (!parser) {
        log_message(LOG_LEVEL_ERROR, "Failed to allocate parser");
        return NULL;
    }
    
    parser->format = format;
    log_message(LOG_LEVEL_INFO, "Parser created");
    
    return parser;
}

void parser_destroy(parser_t *parser) {
    if (!parser) return;
    
    log_message(LOG_LEVEL_INFO, "Parser destroyed - Parsed: %lu, Errors: %lu", 
                (unsigned long)parser->parsed_count, (unsigned long)parser->error_count);
    
    secure_zero(parser, sizeof(parser_t));
    free(parser);
}

error_code_t parser_parse_line(parser_t *parser, const char *line, log_entry_t *entry) {
    if (!parser || !line || !entry) {
        return ERROR_INVALID_ARGS;
    }
    
    size_t line_len = strlen(line);
    if (line_len > MAX_LINE_LENGTH) {
        parser->error_count++;
        return ERROR_INVALID_FORMAT;
    }
    
    log_format_t actual_format = parser->format;
    if (actual_format == LOG_FORMAT_AUTO) {
        actual_format = parser_detect_format(line);
    }
    
    error_code_t result = ERROR_INVALID_FORMAT;
    
    if (actual_format == LOG_FORMAT_TEXT || actual_format == LOG_FORMAT_CSV) {
        result = parse_text_format(parser, line, entry);
    } else {
        log_message(LOG_LEVEL_WARNING, "Format JSON non implémenté dans Beta");
        parser->error_count++;
        return ERROR_INVALID_FORMAT;
    }
    
    if (result != SUCCESS) {
        parser->error_count++;
        return result;
    }
    
    result = parser_validate_entry(entry);
    if (result != SUCCESS) {
        parser->error_count++;
        return result;
    }
    
    result = parser_normalize_entry(entry);
    if (result != SUCCESS) {
        parser->error_count++;
        return result;
    }
    
    parser->parsed_count++;
    return SUCCESS;
}

static error_code_t parse_text_format(parser_t *parser, const char *line, log_entry_t *entry) {
    if (!line || !entry) {
        return ERROR_INVALID_ARGS;
    }
    
    int ret = snprintf(parser->work_buffer, sizeof(parser->work_buffer), "%s", line);
    if (ret < 0 || (size_t)ret >= sizeof(parser->work_buffer)) {
        return ERROR_INVALID_FORMAT;
    }
    
    char *saveptr = NULL;
    char *token = strtok_r(parser->work_buffer, ",", &saveptr);
    int field = 0;
    
    while (token != NULL && field < 5) {
        while (isspace((unsigned char)*token)) token++;
        char *end = token + strlen(token) - 1;
        while (end > token && isspace((unsigned char)*end)) *end-- = '\0';
        
        switch (field) {
            case 0:
                if (parse_timestamp(token, &entry->timestamp) != SUCCESS) {
                    return ERROR_INVALID_FORMAT;
                }
                break;
                
            case 1:
                if (parse_event_id(token, &entry->event_id) != SUCCESS) {
                    return ERROR_INVALID_FORMAT;
                }
                break;
                
            case 2:
                if (validate_string_length(token, MAX_USERNAME_LENGTH)) {
                    strncpy(entry->username, token, sizeof(entry->username) - 1);
                    entry->username[sizeof(entry->username) - 1] = '\0';
                    sanitize_string(entry->username, sizeof(entry->username));
                }
                break;
                
            case 3:
                if (parser_validate_ip(token)) {
                    strncpy(entry->source_ip, token, sizeof(entry->source_ip) - 1);
                    entry->source_ip[sizeof(entry->source_ip) - 1] = '\0';
                }
                break;
                
            case 4:
                if (validate_string_length(token, MAX_MESSAGE_LENGTH)) {
                    strncpy(entry->raw_message, token, sizeof(entry->raw_message) - 1);
                    entry->raw_message[sizeof(entry->raw_message) - 1] = '\0';
                    sanitize_string(entry->raw_message, sizeof(entry->raw_message));
                }
                break;
        }
        
        field++;
        token = strtok_r(NULL, ",", &saveptr);
    }
    
    if (field < 3) {
        return ERROR_INVALID_FORMAT;
    }
    
    return SUCCESS;
}

/* ✅ FONCTION CORRIGÉE */
static error_code_t parse_timestamp(const char *ts_str, time_t *timestamp) {
    if (!ts_str || !timestamp) {
        return ERROR_INVALID_ARGS;
    }
    
    struct tm tm_time = {0};
    char *result = strptime(ts_str, "%Y-%m-%d %H:%M:%S", &tm_time);
    
    if (result != NULL) {
        *timestamp = mktime(&tm_time);
        if (*timestamp != (time_t)-1) {
            return SUCCESS;
        }
    }
    
    /* ✅ CORRECTION : Ne plus masquer l'erreur avec time(NULL) */
    log_message(LOG_LEVEL_ERROR, "Failed to parse timestamp: %s", ts_str);
    return ERROR_INVALID_FORMAT;
}

static error_code_t parse_event_id(const char *id_str, uint32_t *event_id) {
    if (!id_str || !event_id) {
        return ERROR_INVALID_ARGS;
    }
    
    char *endptr = NULL;
    errno = 0;
    long val = strtol(id_str, &endptr, 10);
    
    if (errno != 0 || endptr == id_str || *endptr != '\0') {
        return ERROR_INVALID_FORMAT;
    }
    
    if (val < 0 || val > (long)UINT32_MAX) {
        return ERROR_INVALID_FORMAT;
    }
    
    *event_id = (uint32_t)val;
    return SUCCESS;
}

error_code_t parser_validate_entry(const log_entry_t *entry) {
    if (!entry) {
        return ERROR_INVALID_ARGS;
    }
    
    if (entry->timestamp == 0 || entry->timestamp == (time_t)-1) {
        return ERROR_INVALID_FORMAT;
    }
    
    if (!is_valid_event_id(entry->event_id)) {
        log_message(LOG_LEVEL_WARNING, "Unknown event ID: %u", entry->event_id);
    }
    
    return SUCCESS;
}

error_code_t parser_normalize_entry(log_entry_t *entry) {
    if (!entry) {
        return ERROR_INVALID_ARGS;
    }
    
    if (entry->username[0] != '\0') {
        sanitize_string(entry->username, sizeof(entry->username));
    }
    
    if (entry->raw_message[0] != '\0') {
        sanitize_string(entry->raw_message, sizeof(entry->raw_message));
    }
    
    return SUCCESS;
}

bool parser_validate_username(const char *username) {
    if (!username || username[0] == '\0') return false;
    
    if (!validate_string_length(username, MAX_USERNAME_LENGTH)) {
        return false;
    }
    
    for (size_t i = 0; username[i] != '\0'; i++) {
        unsigned char c = (unsigned char)username[i];
        if (!isalnum(c) && c != '@' && c != '\\' && c != '-' && 
            c != '_' && c != '.') {
            return false;
        }
    }
    
    return true;
}

bool parser_validate_ip(const char *ip) {
    if (!ip || ip[0] == '\0') return false;
    
    struct in_addr addr4;
    struct in6_addr addr6;
    
    return (inet_pton(AF_INET, ip, &addr4) == 1 || 
            inet_pton(AF_INET6, ip, &addr6) == 1);
}

bool parser_validate_event_id(uint32_t event_id) {
    return is_valid_event_id(event_id);
}

log_format_t parser_detect_format(const char *line) {
    if (!line || line[0] == '\0') {
        return LOG_FORMAT_TEXT;
    }
    
    if (line[0] == '{') {
        return LOG_FORMAT_JSON;
    }
    
    return LOG_FORMAT_TEXT;
}

uint64_t parser_get_parsed_count(const parser_t *parser) {
    return parser ? parser->parsed_count : 0;
}

uint64_t parser_get_error_count(const parser_t *parser) {
    return parser ? parser->error_count : 0;
}

static bool validate_string_length(const char *str, size_t max_len) {
    if (!str) return false;
    size_t len = strlen(str);
    return (len <= max_len);
}

static bool is_valid_event_id(uint32_t event_id) {
    for (size_t i = 0; i < NUM_VALID_EVENT_IDS; i++) {
        if (event_id == VALID_AD_EVENT_IDS[i]) {
            return true;
        }
    }
    return false;
}

static void sanitize_string(char *str, size_t max_len) {
    if (!str) return;
    
    size_t len = strlen(str);
    if (len > max_len) len = max_len;
    
    size_t start = 0;
    while (start < len && isspace((unsigned char)str[start])) {
        start++;
    }
    
    if (start > 0) {
        memmove(str, str + start, len - start + 1);
        len -= start;
    }
    
    while (len > 0 && isspace((unsigned char)str[len - 1])) {
        str[--len] = '\0';
    }
    
    for (size_t i = 0; i < len; i++) {
        if (iscntrl((unsigned char)str[i]) && str[i] != '\n' && str[i] != '\t') {
            str[i] = ' ';
        }
    }
}
