# Variables
CC = gcc
OBJS = obj/common/utils.o \
       obj/common/log_entry.o \
       obj/analyzer/analyzer.o \
       obj/analyzer/alert_list.o \
       obj/log_reader/log_reader.o \
       obj/parser/parser.o \
       obj/storage/storage.o \
       obj/reporter/reporter.o \
       obj/main.o
LDFLAGS = -pie -Wl,-z,relro,-z,now
INCLUDES = -Iinclude
LIBS = -lm

# Répertoires
SRC_DIR = src
OBJ_DIR = obj
BIN_DIR = bin
TEST_DIR = tests
LIB_DIR = lib
INCLUDE_DIR = include

# Nom de l'exec
TARGET = $(BIN_DIR)/ad_log_analyzer

# Fichiers sources
COMMON_SRCS = $(SRC_DIR)/common/utils.c \
              $(SRC_DIR)/common/log_entry.c
ANALYZER_SRCS = $(SRC_DIR)/analyzer/analyzer.c \
                $(SRC_DIR)/analyzer/alert_list.c
LOG_READER_SRCS = $(SRC_DIR)/log_reader/log_reader.c
PARSER_SRCS = $(SRC_DIR)/parser/parser.c
STORAGE_SRCS = $(SRC_DIR)/storage/storage.c
REPORTER_SRCS = $(SRC_DIR)/reporter/reporter.c
MAIN_SRC = $(SRC_DIR)/main.c

# Tous les sources
SRCS = $(COMMON_SRCS) $(ANALYZER_SRCS) $(LOG_READER_SRCS) $(PARSER_SRCS) $(STORAGE_SRCS) $(REPORTER_SRCS) $(MAIN_SRC)

# Fichiers objets
COMMON_OBJS = $(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$(COMMON_SRCS))
ANALYZER_OBJS = $(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$(ANALYZER_SRCS))
LOG_READER_OBJS = $(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$(LOG_READER_SRCS))
PARSER_OBJS = $(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$(PARSER_SRCS))
STORAGE_OBJS = $(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$(STORAGE_SRCS))
REPORTER_OBJS = $(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$(REPORTER_SRCS))
MAIN_OBJ = $(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$(MAIN_SRC))
OBJS = $(COMMON_OBJS) $(ANALYZER_OBJS) $(LOG_READER_OBJS) $(PARSER_OBJS) $(STORAGE_OBJS) $(REPORTER_OBJS) $(MAIN_OBJ)

# Tests
TEST_SRCS = $(wildcard $(TEST_DIR)/*.c)
TEST_BINS = $(patsubst $(TEST_DIR)/%.c,$(BIN_DIR)/test_%,$(TEST_SRCS))

# Couleurs
COLOR_RESET = \033[0m
COLOR_BOLD = \033[1m
COLOR_GREEN = \033[32m
COLOR_YELLOW = \033[33m
COLOR_BLUE = \033[34m
COLOR_RED = \033[31m

# Règle par défaut
.PHONY: all
all: info directories $(TARGET)
	@printf "$(COLOR_GREEN)$(COLOR_BOLD)✓ Build completed successfully$(COLOR_RESET)\n"

# Afficher les infos de compilation
.PHONY: info
info:
	@printf "$(COLOR_BLUE)$(COLOR_BOLD)===================================$(COLOR_RESET)\n"
	@printf "$(COLOR_BLUE)$(COLOR_BOLD)  AD Log Analyzer - Build Infos  $(COLOR_RESET)\n"
	@printf "$(COLOR_BLUE)$(COLOR_BOLD)===================================$(COLOR_RESET)\n"
	@printf "Compiler: $(CC)\n"
	@printf "Flags: $(CFLAGS)\n\n"

# Créer les répertoires nécessaires
.PHONY: directories
directories:
	@mkdir -p $(OBJ_DIR)/common $(OBJ_DIR)/analyzer $(OBJ_DIR)/log_reader $(OBJ_DIR)/parser $(OBJ_DIR)/storage $(OBJ_DIR)/reporter $(BIN_DIR) $(LIB_DIR)

# Compilation de l'exécutable principal
$(TARGET): $(OBJS)
	@printf "$(COLOR_YELLOW)Linking $@...$(COLOR_RESET)\n"
	$(CC) $(LDFLAGS) -o $@ $^ $(LIBS)
	@chmod +x $@
	@printf "$(COLOR_GREEN)✓ Executable created: $@$(COLOR_RESET)\n"

# Compilation des fichiers objets
$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c
	@printf "$(COLOR_YELLOW)Compiling $<...$(COLOR_RESET)\n"
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Règle pour les tests
.PHONY: tests
tests: directories $(TEST_BINS)
	@printf "$(COLOR_GREEN)$(COLOR_BOLD)✓ All tests compiled$(COLOR_RESET)\n"

# Compilation d'un test
$(BIN_DIR)/test_%: $(TEST_DIR)/%.c $(COMMON_OBJS) $(ANALYZER_OBJS) $(LOG_READER_OBJS) $(PARSER_OBJS) $(STORAGE_OBJS) $(REPORTER_OBJS)
	@printf "$(COLOR_YELLOW)Compiling test $<...$(COLOR_RESET)\n"
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $< $(COMMON_OBJS) $(ANALYZER_OBJS) $(LOG_READER_OBJS) $(PARSER_OBJS) $(STORAGE_OBJS) $(REPORTER_OBJS) $(LIBS)
	@chmod +x $@

# Exécuter les tests
.PHONY: run-tests
run-tests: tests
	@printf "$(COLOR_BLUE)$(COLOR_BOLD)Running tests...$(COLOR_RESET)\n"
	@for test in $(TEST_BINS); do \
		printf "$(COLOR_YELLOW)Running $$test...$(COLOR_RESET)\n"; \
		$$test && printf "$(COLOR_GREEN)✓ PASS$(COLOR_RESET)\n" || printf "$(COLOR_RED)✗ FAIL$(COLOR_RESET)\n"; \
	done

# Nettoyage
.PHONY: clean
clean:
	@printf "$(COLOR_YELLOW)Cleaning build artifacts...$(COLOR_RESET)\n"
	rm -rf $(OBJ_DIR) $(BIN_DIR)/*.o
	@printf "$(COLOR_GREEN)✓ Clean completed$(COLOR_RESET)\n"
	rm -rf test_reports/
	rm test_storage.log

# Nettoyage complet
.PHONY: fclean
fclean: clean
	@printf "$(COLOR_YELLOW)Removing executables...$(COLOR_RESET)\n"
	rm -rf $(BIN_DIR) $(LIB_DIR)
	@printf "$(COLOR_GREEN)✓ Full clean completed$(COLORRESET)\n"

# Rebuild complet
.PHONY: re
re: fclean all

# Installation
.PHONY: install
install: all
	@printf "$(COLOR_YELLOW)Installing to /usr/local/bin...$(COLOR_RESET)\n"
	@sudo install -m 755 $(TARGET) /usr/local/bin/
	@printf "$(COLOR_GREEN)✓ Installation completed$(COLOR_RESET)\n"

# Désinstallation
.PHONY: uninstall
uninstall:
	@printf "$(COLOR_YELLOW)Uninstalling...$(COLOR_RESET)\n"
	@sudo rm -f /usr/local/bin/ad_log_analyzer
	@printf "$(COLOR_GREEN)✓ Uninstallation completed$(COLOR_RESET)\n"

# Analyse statique avec cppcheck
.PHONY: check
check:
	@printf "$(COLOR_YELLOW)Running static analysis...$(COLOR_RESET)\n"
	@which cppcheck > /dev/null 2>&1 && \
		cppcheck --enable=all --suppress=missingIncludeSystem $(SRC_DIR) || \
		printf "$(COLOR_YELLOW)cppcheck not found, skipping static analysis$(COLOR_RESET)\n"

# Formater le code avec clang-format
.PHONY: format
format:
	@printf "$(COLOR_YELLOW)Formatting code...$(COLOR_RESET)\n"
	@which clang-format > /dev/null 2>&1 && \
		find $(SRC_DIR) $(INCLUDE_DIR) -name "*.c" -o -name "*.h" | xargs clang-format -i || \
		printf "$(COLOR_YELLOW)clang-format not found, skipping formatting$(COLOR_RESET)\n"

# Générer la documentation
.PHONY: doc
doc:
	@printf "$(COLOR_YELLOW)Generating documentation...$(COLOR_RESET)\n"
	@which doxygen > /dev/null 2>&1 && \
		doxygen Doxyfile || \
		printf "$(COLOR_YELLOW)doxygen not found, skipping documentation$(COLOR_RESET)\n"

# Afficher l'aide
.PHONY: help
help:
	@printf "$(COLOR_BOLD)AD Log Analyzer - Makefile Help$(COLOR_RESET)\n"
	@printf "\n"
	@printf "\nAvailable targets:\n"
		@printf "  $(COLOR_GREEN)all$(COLOR_RESET)         - Build the project (default)\n"
		@printf "  $(COLOR_GREEN)clean$(COLOR_RESET)       - Remove object files\n"
		@printf "  $(COLOR_GREEN)fclean$(COLOR_RESET)      - Remove all build artifacts\n"
		@printf "  $(COLOR_GREEN)re$(COLOR_RESET)          - Rebuild everything\n"
		@printf "  $(COLOR_GREEN)tests$(COLOR_RESET)       - Compile tests\n"
		@printf "  $(COLOR_GREEN)run-tests$(COLOR_RESET)   - Compile and run tests\n"
		@printf "  $(COLOR_GREEN)install$(COLOR_RESET)     - Install to /usr/local/bin\n"
		@printf "  $(COLOR_GREEN)uninstall$(COLOR_RESET)   - Uninstall from system\n"
		@printf "  $(COLOR_GREEN)check$(COLOR_RESET)       - Run static analysis\n"
		@printf "  $(COLOR_GREEN)format$(COLOR_RESET)      - Format source code\n"
		@printf "  $(COLOR_GREEN)doc$(COLOR_RESET)         - Generate documentation\n"
		@printf "  $(COLOR_GREEN)help$(COLOR_RESET)        - Show this help\n"
	@printf "\n"

-include $(OBJS:.o=.d)

# Règle pour générer les dépendances
$(OBJ_DIR)/%.d: $(SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	@$(CC) $(CFLAGS) $(INCLUDES) -MM -MT '$(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$<)' $< > $@

.PHONY: deps
deps:
	@printf "$(COLOR_YELLOW)Generating dependencies...$(COLOR_RESET)\n"
	@for src in $(SRCS); do \
		$(CC) $(CFLAGS) $(INCLUDES) -MM -MT "$$(echo $$src | sed 's|$(SRC_DIR)|$(OBJ_DIR)|' | sed 's|\.c|\.o|')" $$src >> $(OBJ_DIR)/deps.mk; \
	done
	@printf "$(COLOR_GREEN)✓ Dependencies generated$(COLOR_RESET)\n"


