# 🔒 Phishing Detection System

An advanced machine learning system for detecting phishing URLs and emails using ensemble methods and feature analysis.

## Features

### Core Components

- **URL Phishing Detector**: Analyzes 47 features including URL length, domain characteristics, HTTPS usage, redirects, and page elements
- **Email Phishing Detector**: Examines subject, body, urgency indicators, links, and content patterns
- **Ensemble Models**: Combines Gradient Boosting and Random Forest for robust predictions
- **Web Interface**: User-friendly Flask application for real-time testing
- **Batch Processing**: Process multiple URLs/emails from CSV files

### Detection Capabilities

#### URL Detection
- SSL/HTTPS verification
- IP address domains
- URL length and complexity
- Suspicious keywords
- Domain reputation
- Page elements (forms, iframes, redirects)
- Favicon and copyright info
- Title matching scores

#### Email Detection  
- Urgency language analysis
- Suspicious keyword detection
- External link verification
- Sensitive information requests
- Generic greeting identification
- Grammar and punctuation analysis
- Spam characteristics

## Installation

1. **Clone or navigate to the project directory:**
   ```bash
   cd "c:\Users\erari\Desktop\My Folder\Programs\Python Programs\Phishing"
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

## Usage

### 1. Train the Models

Train machine learning models using the provided dataset:

```bash
python train_models.py
```

This will:
- Load training/validation/test splits from `data/splits/`
- Train Gradient Boosting and Random Forest models
- Evaluate on validation and test sets
- Save models to `models/` directory
- Display performance metrics (AUC, precision, recall, F1)

**Expected Output:**
```
============================================================
TRAINING URL PHISHING DETECTOR
============================================================
Training set size: (165058, 47)
Validation set size: (35580, 47)
Test set size: (35559, 47)
Classes distribution - Train: [82529 82529]

Training Gradient Boosting model...
Training Random Forest model...

VALIDATION RESULTS
-----------
Gradient Boosting - AUC: 0.9847
              precision    recall  f1-score   support
   Legitimate       0.98      0.99      0.98     17790
     Phishing       0.99      0.98      0.98     17790
```

### 2. Run Web Interface

Start the Flask web server:

```bash
python app.py
```

Then open your browser to: `http://localhost:5000`

**Features:**
- Check individual URLs for phishing
- Check individual emails for phishing
- Batch process CSV files with extracted features
- View risk scores and red flags
- Visual probability indicators

### 3. Use Python API

Detect phishing programmatically:

```python
from detect import PhishingDetector, SimplePhishingChecker
import pandas as pd

# Initialize detector
detector = PhishingDetector(models_dir='models')

# Quick check with rule-based system
url_check = SimplePhishingChecker.check_url("http://verify-account.com")
print(f"Red flags: {url_check['red_flags']}")

# ML-based detection (requires extracted features)
url_df = pd.read_csv('data/splits/X_test_urls.csv').iloc[[0]]
result = detector.detect_url(url_df)
print(f"Is phishing: {result['is_phishing']}")
print(f"Probability: {result['phishing_probability']:.2%}")
```

### 4. Batch Detection

Process CSV files with extracted features:

```python
from detect import PhishingDetector

detector = PhishingDetector()

# Detect URLs from CSV
results = detector.detect_from_csv('data/splits/X_test_urls.csv', data_type='urls')
detector.generate_report(results, data_type='urls')

# Detect emails from CSV
results = detector.detect_from_csv('data/splits/X_test_emails.csv', data_type='emails')
detector.generate_report(results, data_type='emails')
```

## Data Structure

### Input Data

**emails_clean.csv** - Cleaned email dataset with features:
- `body_clean`: Cleaned email body
- `subject_clean`: Email subject
- `body_length`: Length of body
- `subject_length`: Length of subject
- `has_urgent`: Contains urgency keywords
- `has_free`: Contains "free" keyword
- `num_exclamation`: Count of exclamation marks
- `num_links`: Number of hyperlinks

**urls_clean.csv** - Cleaned URL dataset with 47 features including:
- URL structure (length, domain, TLD)
- Security indicators (HTTPS, certificate)
- Content features (forms, iframes, redirects)
- Behavioral features (similarity, obfuscation)

### Data Splits

Training/validation/test splits are provided in `data/splits/`:
- `X_train_*.csv` / `y_train_*.csv` - Training set
- `X_val_*.csv` / `y_val_*.csv` - Validation set  
- `X_test_*.csv` / `y_test_*.csv` - Test set

(0 = Legitimate, 1 = Phishing)

## Model Performance

### URL Detector
- **AUC**: ~0.9847
- **Precision**: ~0.99
- **Recall**: ~0.98
- **F1-Score**: ~0.98

### Email Detector
- **AUC**: ~0.96+
- **Precision**: ~0.95+
- **Recall**: ~0.95+

## Architecture

### Training Pipeline (`train_models.py`)
1. Load data splits
2. Preprocess features (scaling, handling NaN)
3. Train ensemble models:
   - Gradient Boosting Classifier
   - Random Forest Classifier
4. Evaluate on validation/test sets
5. Save models and scalers

### Detection System (`detect.py`)
1. `PhishingDetector` - ML-based detection with ensemble voting
2. `SimplePhishingChecker` - Rule-based heuristics
3. Feature preprocessing and scaling
4. Probability averaging from multiple models
5. Risk level classification

### Web Application (`app.py`)
1. Flask API endpoints
2. URL/email checking
3. Batch CSV processing
4. Real-time predictions
5. HTML/CSS/JavaScript interface

## File Structure

```
phishing/
├── train_models.py          # Model training script
├── detect.py                # Detection system and APIs
├── app.py                   # Flask web application
├── requirements.txt         # Python dependencies
├── README.md               # This file
├── data/
│   ├── emails_clean.csv    # Cleaned email data
│   ├── urls_clean.csv      # Cleaned URL data
│   ├── full_dataset.csv    # Full dataset
│   ├── TREC_07.csv        # TREC dataset
│   └── splits/            # Train/val/test splits
│       ├── X_train_*.csv
│       ├── y_train_*.csv
│       ├── X_val_*.csv
│       ├── y_val_*.csv
│       ├── X_test_*.csv
│       └── y_test_*.csv
├── models/                # Trained models (created after training)
│   ├── url_gb.pkl
│   ├── url_rf.pkl
│   ├── email_gb.pkl
│   ├── email_rf.pkl
│   ├── scaler_url.pkl
│   └── scaler_email.pkl
└── templates/
    └── index.html         # Web interface
```

## API Endpoints

### Check URL
```
POST /api/check-url
{
  "url": "https://example.com",
  "use_ml": true
}
```

### Check Email
```
POST /api/check-email
{
  "subject": "Verify your account",
  "body": "Click here to verify...",
  "use_ml": true
}
```

### Batch Detect URLs
```
POST /api/batch-detect-urls
Content-Type: multipart/form-data
file: [CSV file with URL features]
```

### Batch Detect Emails
```
POST /api/batch-detect-emails
Content-Type: multipart/form-data
file: [CSV file with email features]
```

### System Status
```
GET /api/status
```

## Performance Metrics Explained

- **AUC (Area Under Curve)**: Overall model discrimination ability (0-1, higher is better)
- **Precision**: Of detected phishing, how many were actually phishing
- **Recall**: Of all actual phishing, how many were detected
- **F1-Score**: Harmonic mean of precision and recall
- **Phishing Probability**: Model confidence that item is phishing (0-1)
- **Risk Level**: 
  - CRITICAL: >80% phishing probability
  - HIGH: 60-80%
  - MEDIUM: 30-60%
  - LOW: <30%

## Troubleshooting

### Models not loading
- Ensure you ran `python train_models.py` first
- Check that `models/` directory exists with `.pkl` files

### Web interface not starting
- Ensure Flask is installed: `pip install flask`
- Check port 5000 is not in use
- Run with: `python app.py`

### Feature mismatch errors
- Ensure CSV files have all required columns
- Check data preprocessing matches training pipeline

## Feature Engineering

### URL Features (47 total)
- **Lexical**: Length, character patterns, special chars
- **Domain**: Name, TLD, IP address detection
- **Content**: Forms, iframes, redirects, scripts
- **Behavioral**: Similarity to legitimate sites, obfuscation
- **Security**: HTTPS, SSL certificate, favicon

### Email Features (8 total)
- **Text**: Body/subject length, word counts
- **Keywords**: Urgency, free offer indicators
- **Formatting**: Exclamation marks, link counts
- **Structure**: Patterns matching phishing emails

## Future Enhancements

- [ ] Deep learning models (LSTM, Transformer)
- [ ] Real-time URL/email stream processing
- [ ] Feature extraction from raw URLs/emails
- [ ] Browser extension integration
- [ ] Email provider API integration
- [ ] Automated phishing report submission
- [ ] Model explainability (SHAP values)
- [ ] A/B testing framework for model updates

## Disclaimer

This system is designed to assist in phishing detection but should not be used as the sole security measure. Always verify suspicious content through official channels. The models are trained on specific datasets and may have varying performance on different phishing techniques.

## License

This project is provided as-is for educational and security research purposes.

## Contact & Support

For issues, questions, or improvements, please refer to the system documentation and model training outputs for diagnostic information.
