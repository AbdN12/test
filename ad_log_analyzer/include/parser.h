#ifndef PARSER_H
#define PARSER_H

#include "common.h"
#include "log_entry.h"
#include "log_reader.h"

/* Handle pour le parser */
typedef struct parser parser_t;

/* Création/destruction */
parser_t* parser_create(log_format_t format);
void parser_destroy(parser_t *parser);

/* Parsing */
error_code_t parser_parse_line(parser_t *parser, const char *line, log_entry_t *entry);
error_code_t parser_parse_evtx(parser_t *parser, const void *evtx_data, size_t size, log_entry_t *entry);

/* Validation et normalisation */
error_code_t parser_validate_entry(const log_entry_t *entry);
error_code_t parser_normalize_entry(log_entry_t *entry);

/* Statistiques de parsing */
uint64_t parser_get_parsed_count(const parser_t *parser);
uint64_t parser_get_error_count(const parser_t *parser);

#endif /* PARSER_H */