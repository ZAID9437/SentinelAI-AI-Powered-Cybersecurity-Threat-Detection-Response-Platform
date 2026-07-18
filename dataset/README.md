# Sentinel AI Training Datasets

This folder is designed to house any training CSV or raw logs files used to train/retrain the phishing URL, email classifiers, and anomaly detectors.

## 📂 Directories Layout
- `raw/`: Directory for un-preprocessed emails, URL blacklist registers, or authentication events logs.
- `processed/`: Formatted training datasets mapped to numerical feature vectors.

## ⚙️ In-Memory Generation (Demo Pipeline)
For demonstration and evaluation simplicity, `ai_model/train_models.py` uses high-fidelity programmatic dataset generators that compile phishing indicators and safe data points in memory. This guarantees the platform functions instantly without external data dependencies or large file transfers.
