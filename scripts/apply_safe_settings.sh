#!/usr/bin/env bash
# ===========================================================================
# apply_safe_settings.sh
#
# Applies recommended security settings to VS Code user configuration
# to prevent automatic task execution attacks.
#
# Usage:
#   bash scripts/apply_safe_settings.sh
# ===========================================================================

set -euo pipefail

# Determine VS Code settings path based on OS
if [[ "$OSTYPE" == "darwin"* ]]; then
    SETTINGS_DIR="$HOME/Library/Application Support/Code/User"
elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    SETTINGS_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/Code/User"
elif [[ "$OSTYPE" == "msys"* || "$OSTYPE" == "cygwin"* ]]; then
    SETTINGS_DIR="$APPDATA/Code/User"
else
    echo "ERROR: Unsupported OS: $OSTYPE"
    exit 1
fi

SETTINGS_FILE="$SETTINGS_DIR/settings.json"

echo "=================================================="
echo "  VS Code Security Settings Applicator"
echo "=================================================="
echo ""
echo "Target: $SETTINGS_FILE"
echo ""

# Check if jq is available
if ! command -v jq &> /dev/null; then
    echo "ERROR: 'jq' is required but not installed."
    echo "Install it with:"
    echo "  macOS:  brew install jq"
    echo "  Ubuntu: sudo apt install jq"
    exit 1
fi

# Create directory if it doesn't exist
mkdir -p "$SETTINGS_DIR"

# Create settings file if it doesn't exist
if [[ ! -f "$SETTINGS_FILE" ]]; then
    echo "{}" > "$SETTINGS_FILE"
    echo "Created new settings file."
fi

# Backup current settings
BACKUP_FILE="${SETTINGS_FILE}.backup.$(date +%Y%m%d_%H%M%S)"
cp "$SETTINGS_FILE" "$BACKUP_FILE"
echo "Backup saved to: $BACKUP_FILE"
echo ""

# Apply security settings
UPDATED=$(jq '
  . + {
    "task.allowAutomaticTasks": "off",
    "security.workspace.trust.enabled": true,
    "security.workspace.trust.untrustedFiles": "prompt",
    "security.workspace.trust.emptyWindow": false,
    "security.workspace.trust.startupPrompt": "always"
  }
' "$SETTINGS_FILE")

echo "$UPDATED" > "$SETTINGS_FILE"

echo "Applied the following security settings:"
echo ""
echo '  "task.allowAutomaticTasks": "off"'
echo '    -> Blocks tasks with runOn:folderOpen from auto-executing'
echo ""
echo '  "security.workspace.trust.enabled": true'
echo '    -> Enables the workspace trust feature'
echo ""
echo '  "security.workspace.trust.untrustedFiles": "prompt"'
echo '    -> Prompts before opening untrusted files'
echo ""
echo '  "security.workspace.trust.emptyWindow": false'
echo '    -> Empty windows are not trusted by default'
echo ""
echo '  "security.workspace.trust.startupPrompt": "always"'
echo '    -> Always shows trust prompt on startup'
echo ""
echo "=================================================="
echo "  Done! Restart VS Code for changes to take effect."
echo "=================================================="
