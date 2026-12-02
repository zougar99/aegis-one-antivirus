# -*- coding: utf-8 -*-
"""
Aegis One Antivirus Configuration

Project: Antivirus-AI-Scanner
Description: Windows antivirus/anti-malware suite combining signature-based
detection with AI/ML-enhanced threat detection.

Configuration options:
- use_ai_detection: Enable AI-powered threat detection (default: True)
- ai_security_pack_licensed: Whether the AI security pack is licensed
- sandboxie_launch_tools: Path to Sandboxie launch tools
- sandboxie_box: Sandboxie box path
- sandboxie_start_exe: Sandboxie start executable
- quarantine_dir: Directory for quarantined files
- scan_extensions: File extensions to scan
- max_file_size_mb: Maximum file size for AI analysis (50MB)
"""

# Scan settings
use_ai_detection = True
ai_security_pack_licensed = True
quarantine_dir = "quarantine"
max_file_size_mb = 50

# File extensions covered for AI scanning (.exe through .reg)
scan_extensions = [
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs",
    ".js", ".jse", ".wsf", ".wsh", ".msi", ".scr",
    ".com", ".pif", ".hta", ".cpl", ".jar", ".reg"
]

# AI fusion weights (v2 algorithm)
# Signature: 38%, AI Risk: 24%, Deep Learning: 22%, Advanced AI: 16%
FUSION_WEIGHTS = {
    "signature": 0.38,
    "ai_risk": 0.24,
    "deep_learning": 0.22,
    "advanced_ai": 0.16
}

# Tier thresholds (balanced profile)
# Aggressive: critical=70, high=52, medium=35
# Balanced: critical=82, high=65, medium=45
TIER_THRESHOLDS = {
    "critical": 82,
    "high": 65,
    "medium": 45
}