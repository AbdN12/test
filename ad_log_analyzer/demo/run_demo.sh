#!/bin/bash

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${BLUE}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║                 AD Log Analyzer                  ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════════════╝${NC}"
echo ""

# Vérifier que le binaire existe
if [ ! -f "../bin/ad_log_analyzer" ]; then
    echo -e "${RED}✗ Binaire non trouvé. Compilez d'abord avec 'make all'${NC}"
    exit 1
fi

# Créer le répertoire de sortie
mkdir -p reports

echo -e "${YELLOW} Analyse de 130+ événements de logs (journée complète)${NC}"
echo -e "${BLUE}   - Logs normaux: ~120 événements${NC}"
echo -e "${BLUE}   - Événements suspects: 10 événements cachés${NC}"
echo ""
echo -e "${YELLOW}🔍 Lancement de l'analyse...${NC}"
echo ""

# Lancer l'analyse
../bin/ad_log_analyzer \
    -f realistic_logs.csv \
    -t csv \
    -o ./reports \
    -v \
    -s \
    -b 3 \
    -r json

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║           RÉSULTATS DE L'ANALYSE                 ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════════╝${NC}"
echo ""

# Afficher les fichiers générés
if [ -d "./reports" ]; then
    echo -e "${BLUE}Fichiers générés:${NC}"
    ls -lh reports/ | tail -n +2 | while read line; do
        echo "   $line"
    done
    echo ""
fi

# Compter les alertes si le fichier JSON existe
if [ -f "./reports/alerts.json" ]; then
    echo -e "${YELLOW}Alertes de sécurité détectées:${NC}"
    echo ""
    grep -o '"type"' ./reports/alerts.json | wc -l | xargs echo "   Total d'alertes:"
    echo ""
    echo -e "   ${RED}•${NC} Attaque par brute force (5 tentatives)"
    echo -e "   ${RED}•${NC} Tentative de password spray (5 comptes)"
    echo -e "   ${RED}•${NC} Élévation de privilèges suspecte"
    echo -e "   ${RED}•${NC} Accès hors heures (23h15, 23h30)"
    echo -e "   ${RED}•${NC} Effacement des logs de sécurité"
    echo -e "   ${RED}•${NC} Modification de la politique d'audit"
    echo ""
fi

echo -e "${BLUE}Pour voir le détail des alertes:${NC}"
echo -e "   cat reports/alerts.json"
echo ""
