#include "../include/common.h"
#include "../include/log_entry.h"
#include "../include/log_reader.h"
#include "../include/analyzer.h"
#include "../include/storage.h"
#include "../include/reporter.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <unistd.h>

/* Options du programme */
typedef struct {
    char input_path[MAX_PATH_LENGTH];
    char output_dir[MAX_PATH_LENGTH];
    log_format_t format;
    report_format_t report_format;
    bool auto_mode;
    bool verbose;
    bool strict_mode;
    uint32_t brute_force_threshold;
    bool encrypt_storage;
} program_options_t;

/* Afficher l'aide */
static void print_usage(const char *program_name) {
    printf("AD Log Analyzer v%s\n", VERSION);
    printf("Usage: %s [options]\n\n", program_name);
    printf("Options:\n");
    printf("  -f, --file PATH         Input log file path\n");
    printf("  -d, --directory PATH    Input directory for auto mode\n");
    printf("  -o, --output PATH       Output directory (default: ./reports)\n");
    printf("  -t, --format FORMAT     Log format: evtx, text, csv, syslog (default: evtx)\n");
    printf("  -r, --report FORMAT     Report format: csv, json, html, text (default: json)\n");
    printf("  -a, --auto              Enable auto mode (monitor directory)\n");
    printf("  -v, --verbose           Verbose output\n");
    printf("  -s, --strict            Strict security mode\n");
    printf("  -b, --brute-force N     Brute force threshold (default: 5)\n");
    printf("  -e, --encrypt           Encrypt stored data\n");
    printf("  -h, --help              Show this help message\n");
    printf("\nExamples:\n");
    printf("  %s -f /var/log/security.evtx -o ./reports\n", program_name);
    printf("  %s -d /var/ftps/logs -a -v -s\n", program_name);
    printf("  %s -f logs.csv -t csv -r html -b 3\n", program_name);
}

/* Parser les arguments */
static error_code_t parse_arguments(int argc, char *argv[], program_options_t *options) {
    static struct option long_options[] = {
        {"file", required_argument, 0, 'f'},
        {"directory", required_argument, 0, 'd'},
        {"output", required_argument, 0, 'o'},
        {"format", required_argument, 0, 't'},
        {"report", required_argument, 0, 'r'},
        {"auto", no_argument, 0, 'a'},
        {"verbose", no_argument, 0, 'v'},
        {"strict", no_argument, 0, 's'},
        {"brute-force", required_argument, 0, 'b'},
        {"encrypt", no_argument, 0, 'e'},
        {"help", no_argument, 0, 'h'},
        {0, 0, 0, 0}
    };
    
    /* Valeurs par défaut */
    memset(options, 0, sizeof(program_options_t));
    safe_strncpy(options->output_dir, "./reports", sizeof(options->output_dir));
    options->format = LOG_FORMAT_EVTX;
    options->report_format = REPORT_FORMAT_JSON;
    options->brute_force_threshold = 5;
    
    int opt;
    int option_index = 0;
    
    while ((opt = getopt_long(argc, argv, "f:d:o:t:r:avsb:eh", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'f':
                safe_strncpy(options->input_path, optarg, sizeof(options->input_path));
                if (!validate_path(options->input_path)) {
                    log_message(LOG_LEVEL_ERROR, "Invalid input path: %s", optarg);
                    return ERROR_INVALID_ARGS;
                }
                break;
            
            case 'd':
                safe_strncpy(options->input_path, optarg, sizeof(options->input_path));
                options->auto_mode = true;
                if (!validate_path(options->input_path)) {
                    log_message(LOG_LEVEL_ERROR, "Invalid directory path: %s", optarg);
                    return ERROR_INVALID_ARGS;
                }
                break;
            
            case 'o':
                safe_strncpy(options->output_dir, optarg, sizeof(options->output_dir));
                if (!validate_path(options->output_dir)) {
                    log_message(LOG_LEVEL_ERROR, "Invalid output path: %s", optarg);
                    return ERROR_INVALID_ARGS;
                }
                break;
            
            case 't':
                if (strcmp(optarg, "evtx") == 0) {
                    options->format = LOG_FORMAT_EVTX;
                } else if (strcmp(optarg, "text") == 0) {
                    options->format = LOG_FORMAT_TEXT;
                } else if (strcmp(optarg, "csv") == 0) {
                    options->format = LOG_FORMAT_CSV;
                } else if (strcmp(optarg, "syslog") == 0) {
                    options->format = LOG_FORMAT_SYSLOG;
                } else {
                    log_message(LOG_LEVEL_ERROR, "Unknown format: %s", optarg);
                    return ERROR_INVALID_ARGS;
                }
                break;
            
            case 'r':
                if (strcmp(optarg, "csv") == 0) {
                    options->report_format = REPORT_FORMAT_CSV;
                } else if (strcmp(optarg, "json") == 0) {
                    options->report_format = REPORT_FORMAT_JSON;
                } else if (strcmp(optarg, "html") == 0) {
                    options->report_format = REPORT_FORMAT_HTML;
                } else if (strcmp(optarg, "text") == 0) {
                    options->report_format = REPORT_FORMAT_TEXT;
                } else {
                    log_message(LOG_LEVEL_ERROR, "Unknown report format: %s", optarg);
                    return ERROR_INVALID_ARGS;
                }
                break;
            
            case 'a':
                options->auto_mode = true;
                break;
            
            case 'v':
                options->verbose = true;
                break;
            
            case 's':
                options->strict_mode = true;
                break;
            
            case 'b':
                options->brute_force_threshold = (uint32_t)atoi(optarg);
                if (options->brute_force_threshold == 0 || options->brute_force_threshold > 100) {
                    log_message(LOG_LEVEL_ERROR, "Invalid brute force threshold: %s", optarg);
                    return ERROR_INVALID_ARGS;
                }
                break;
            
            case 'e':
                options->encrypt_storage = true;
                break;
            
            case 'h':
                print_usage(argv[0]);
                exit(0);
            
            default:
                print_usage(argv[0]);
                return ERROR_INVALID_ARGS;
        }
    }
    
    /* Vérifier qu'un fichier/directory est spécifié */
    if (strlen(options->input_path) == 0) {
        log_message(LOG_LEVEL_ERROR, "No input file or directory specified");
        print_usage(argv[0]);
        return ERROR_INVALID_ARGS;
    }
    
    return SUCCESS;
}

/* Traiter un fichier */
static error_code_t process_file(const program_options_t *options) {
    error_code_t result = SUCCESS;
    
    log_message(LOG_LEVEL_INFO, "Starting analysis of: %s", options->input_path);
    
    /* Créer le log reader */
    log_reader_t *reader = log_reader_create(options->input_path, options->format);
    if (!reader) {
        log_message(LOG_LEVEL_ERROR, "Failed to create log reader");
        return ERROR_FILE_NOT_FOUND;
    }
    
    /* Créer l'analyzer */
    analyzer_config_t analyzer_config;
    analyzer_config_default(&analyzer_config);
    analyzer_config.brute_force_threshold = options->brute_force_threshold;
    analyzer_config.strict_mode = options->strict_mode;
    
    analyzer_t *analyzer = analyzer_create(&analyzer_config);
    if (!analyzer) {
        log_message(LOG_LEVEL_ERROR, "Failed to create analyzer");
        log_reader_destroy(reader);
        return ERROR_MEMORY;
    }
    
    /* Créer le storage */
    storage_config_t storage_config;
    storage_config_default(&storage_config);
    storage_config.encrypt = options->encrypt_storage;
    char storage_path[MAX_PATH_LENGTH];
    int n = snprintf(storage_path, sizeof(storage_path), "%s/storage.log", options->output_dir);
    if (n < 0 || (size_t)n >= sizeof(storage_path)) {
        log_message(LOG_LEVEL_ERROR, "Storage path too long");
        log_reader_destroy(reader);
        analyzer_destroy(analyzer);
        return ERROR_INVALID_ARGS;
    }
    safe_strncpy(storage_config.path, storage_path, sizeof(storage_config.path));
    
    storage_t *storage = storage_create(&storage_config);
    if (!storage) {
        log_message(LOG_LEVEL_ERROR, "Failed to create storage");
        analyzer_destroy(analyzer);
        log_reader_destroy(reader);
        return ERROR_MEMORY;
    }
    
    /* Traiter les logs */
    log_entry_t entry;
    uint64_t processed = 0;
    uint64_t errors = 0;
    
    while (log_reader_has_more(reader)) {
        result = log_reader_read_next(reader, &entry);
        
        if (result != SUCCESS) {
            errors++;
            if (options->verbose) {
                log_message(LOG_LEVEL_WARNING, "Failed to read entry: %s", error_string(result));
            }
            continue;
        }
        
        /* Analyser l'entrée */
        result = analyzer_process_entry(analyzer, &entry);
        if (result != SUCCESS) {
            errors++;
            if (options->verbose) {
                log_message(LOG_LEVEL_WARNING, "Failed to analyze entry: %s", error_string(result));
            }
        }
        
        /* Stocker l'entrée */
        result = storage_save_entry(storage, &entry);
        if (result != SUCCESS && options->verbose) {
            log_message(LOG_LEVEL_WARNING, "Failed to store entry: %s", error_string(result));
        }
        
        processed++;
        
        if (options->verbose && processed % 1000 == 0) {
            log_message(LOG_LEVEL_INFO, "Processed %lu entries...", processed);
        }
    }
    
    /* Finaliser l'analyse */
    analyzer_finalize(analyzer);
    
    log_message(LOG_LEVEL_INFO, "Analysis complete: %lu entries processed, %lu errors", 
               processed, errors);
    log_message(LOG_LEVEL_INFO, "Alerts generated: %lu", analyzer_get_alert_count(analyzer));
    
    /* Sauvegarder les alertes */
    const alert_list_t *alerts = analyzer_get_alerts(analyzer);
    if (alerts && alerts->count > 0) {
        for (uint32_t i = 0; i < alerts->count; i++) {
            storage_save_alert(storage, &alerts->alerts[i]);
        }
    }
    
    storage_flush(storage);
    
    /* Générer le rapport */
    reporter_config_t reporter_config;
    reporter_config_default(&reporter_config);
    reporter_config.format = options->report_format;
    safe_strncpy(reporter_config.output_path, options->output_dir, sizeof(reporter_config.output_path));
    
    reporter_t *reporter = reporter_create(&reporter_config);
    if (reporter) {
        log_message(LOG_LEVEL_INFO, "Generating report...");
        reporter_generate_alert_report(reporter, alerts);
        reporter_generate_summary_report(reporter, analyzer);
        reporter_destroy(reporter);
        log_message(LOG_LEVEL_INFO, "Report saved to: %s", options->output_dir);
    }
    
    /* Nettoyage */
    storage_destroy(storage);
    analyzer_destroy(analyzer);
    log_reader_destroy(reader);
    
    return SUCCESS;
}

/* Point d'entrée principal */
int main(int argc, char *argv[]) {
    program_options_t options;
    
    printf("======================================\n");
    printf("  AD Log Analyzer v%s\n", VERSION);
    printf("======================================\n\n");
    
    /* Parser les arguments */
    error_code_t result = parse_arguments(argc, argv, &options);
    if (result != SUCCESS) {
        return result;
    }
    
    /* Configurer le niveau de log */
    if (options.verbose) {
        log_message(LOG_LEVEL_INFO, "Verbose mode enabled");
    }
    
    if (options.strict_mode) {
        log_message(LOG_LEVEL_INFO, "Strict security mode enabled");
    }
    
    /* Traiter le fichier */
    result = process_file(&options);
    
    if (result == SUCCESS) {
        printf("\n✓ Analysis completed successfully\n");
        return 0;
    } else {
        printf("\n✗ Analysis failed: %s\n", error_string(result));
        return result;
    }
}
