#include "../../include/log_reader.h"
#include "../../include/parser.h"
#include "../../include/common.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

struct log_reader {
    char path[MAX_PATH_LENGTH];
    log_format_t format;
    FILE *file;
    parser_t *parser;
    uint64_t count;
    uint64_t line_number;
    bool has_more;
};

log_reader_t* log_reader_create(const char *path, log_format_t format) {
    if (!path || !validate_path(path)) {
        log_message(LOG_LEVEL_ERROR, "Invalid path for log_reader");
        return NULL;
    }
    
    log_reader_t *reader = calloc(1, sizeof(log_reader_t));
    if (!reader) {
        log_message(LOG_LEVEL_ERROR, "Failed to allocate log_reader");
        return NULL;
    }
    
    safe_strncpy(reader->path, path, sizeof(reader->path));
    reader->format = format;
    reader->line_number = 0;
    
    reader->file = fopen(path, "r");
    if (!reader->file) {
        log_message(LOG_LEVEL_ERROR, "Failed to open file: %s", path);
        free(reader);
        return NULL;
    }
    
    reader->parser = parser_create(format);
    if (!reader->parser) {
        log_message(LOG_LEVEL_ERROR, "Failed to create parser");
        fclose(reader->file);
        free(reader);
        return NULL;
    }
    
    reader->has_more = true;
    
    log_message(LOG_LEVEL_INFO, "Log reader created for: %s (format: %d)", path, format);
    
    return reader;
}

void log_reader_destroy(log_reader_t *reader) {
    if (!reader) return;
    
    if (reader->parser) {
        parser_destroy(reader->parser);
    }
    
    if (reader->file) {
        fclose(reader->file);
    }
    
    secure_zero(reader, sizeof(log_reader_t));
    free(reader);
}

error_code_t log_reader_read_next(log_reader_t *reader, log_entry_t *entry) {
    if (!reader || !entry) {
        return ERROR_INVALID_ARGS;
    }
    
    if (!reader->file || !reader->has_more) {
        return ERROR_IO;
    }
    
    char line[2048];
    
    while (fgets(line, sizeof(line), reader->file)) {
        reader->line_number++;
        
        if (line[0] == '\n' || line[0] == '#' || line[0] == '\0') {
            continue;
        }
        
        size_t len = strlen(line);
        if (len > 0 && line[len - 1] == '\n') {
            line[len - 1] = '\0';
        }
        
        error_code_t result = parser_parse_line(reader->parser, line, entry);
        
        if (result == SUCCESS) {
            entry->record_id = reader->line_number;
            reader->count++;
            return SUCCESS;
        }
        
        log_message(LOG_LEVEL_WARNING, "Failed to parse line %lu: %s", 
                   reader->line_number, line);
    }
    
    reader->has_more = false;
    return ERROR_IO;
}

bool log_reader_has_more(log_reader_t *reader) {
    if (!reader) return false;
    
    if (!reader->has_more) return false;
    
    if (reader->file) {
        if (feof(reader->file)) {
            reader->has_more = false;
            return false;
        }
    }
    
    return reader->has_more;
}

error_code_t log_reader_reset(log_reader_t *reader) {
    if (!reader || !reader->file) {
        return ERROR_INVALID_ARGS;
    }
    
    if (fseek(reader->file, 0, SEEK_SET) != 0) {
        log_message(LOG_LEVEL_ERROR, "Failed to reset file");
        return ERROR_IO;
    }
    
    reader->line_number = 0;
    reader->has_more = true;
    
    return SUCCESS;
}

uint64_t log_reader_get_count(const log_reader_t *reader) {
    return reader ? reader->count : 0;
}

const char* log_reader_get_path(const log_reader_t *reader) {
    return reader ? reader->path : NULL;
}
