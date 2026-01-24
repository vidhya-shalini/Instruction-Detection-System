# Hybrid ML-IDS Dashboard

**Hybrid Machine Learning Intrusion Detection System (ML-IDS)** dashboard prototype. Combines rule-based detection with RandomForest ML classifier for low false positives on flow-level network data.

## Key Metrics (CIC-IDS Dataset)

| Metric              | Value    |
|---------------------|----------|
| Total Flows Analyzed| 166,166 |
| Attack Flows        | 128,027 |
| Benign Flows        | 38,139  |
| Attack Ratio        | 77.05%  |
| Baseline Accuracy   | 0.9847  |
| Hybrid Accuracy     | 0.9912  |
| False Positive Rate | 0.0023  |
| Detection Rate      | 0.9934% |

## Features

- **Interactive Sidebar**: Navigate Overview, Alerts 🚨, Feedback 💬, Settings ⚙️, Reports 📊
- **Overview**: Live metrics cards (total flows, detection rate) and summary table
- **Alerts**: Risk-scored hybrid alerts with source/dest IP, protocol, top features (e.g., flow_duration, pkt_rate)
  - Badges: HIGH (>0.8), MEDIUM (0.5–0.8), LOW (<0.5)
- **Feedback Loop**: Analyst marks (T/F) with notes; drives auto-retrain
- **Settings**:
  - Risk threshold slider (0–1)
  - Toggles: Rule-based, ML detection, Auto-retrain
- **Reports**: Generate/download PDF/Excel/CSV; novelty list

## Project Novelty

1. **Hybrid Detection**: Rule + RandomForest reduces FPs
2. **Encrypted-Friendly**: Flow metadata only (no payloads)  
3. **Explainable**: Risk score + top features per alert
4. **Feedback-Driven**: T/F marks tune thresholds/models
5. **Lab-Ready**: Lightweight for demos/teaching

## Quick Demo

- Total alerts: 12, mean risk 0.786, max 0.978
- Sample alert: `ID:1, TCP, src:192.168.1.105→10.0.0.50, risk:0.934 (HIGH), DDoS`

## Tech Highlights

- **Dark theme**: Cyan accents (#38bdf8), glow effects, responsive grids
- **Fonts**: Inter (UI), JetBrains Mono (metrics)
- **UX**: Animations (fade-in, pulse-glow), sticky tables, mobile sidebar
- **Mock Data**: 12 alerts + 8 feedback entries for instant preview

## Developed By

**VIDHYASHALINI**

---

⭐ **Star this repo** | 🐛 **Issues welcome** | 📄 **License: MIT**
