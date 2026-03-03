"""
Train machine learning models for phishing URL and email detection.
"""

import pandas as pd
import numpy as np
import pickle
import os
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.metrics import classification_report, roc_auc_score
import warnings

warnings.filterwarnings('ignore')


class PhishingDetectionTrainer:
    def __init__(self, data_dir='data'):
        self.data_dir = data_dir
        self.models = {}
        self.scalers = {}
        
    def load_data(self, data_type='urls'):
        """Load train/val/test data splits."""
        split_dir = os.path.join(self.data_dir, 'splits')
        
        X_train = pd.read_csv(os.path.join(split_dir, f'X_train_{data_type}.csv'))
        y_train = pd.read_csv(os.path.join(split_dir, f'y_train_{data_type}.csv')).values.ravel()
        
        X_val = pd.read_csv(os.path.join(split_dir, f'X_val_{data_type}.csv'))
        y_val = pd.read_csv(os.path.join(split_dir, f'y_val_{data_type}.csv')).values.ravel()
        
        X_test = pd.read_csv(os.path.join(split_dir, f'X_test_{data_type}.csv'))
        y_test = pd.read_csv(os.path.join(split_dir, f'y_test_{data_type}.csv')).values.ravel()
        
        return X_train, y_train, X_val, y_val, X_test, y_test
    
    def preprocess_urls(self, X):
        """Preprocess URL features."""
        # Drop URL and Domain columns as they are categorical and we'll use numeric features
        cols_to_drop = ['URL', 'Domain', 'Title']
        X = X.drop(columns=[col for col in cols_to_drop if col in X.columns])
        
        # Fill NaN values
        X = X.fillna(0)
        
        # Convert all columns to numeric, coercing errors to NaN then filling
        X = X.apply(pd.to_numeric, errors='coerce')
        X = X.fillna(0)
        
        return X
    
    def preprocess_emails(self, X):
        """Preprocess email features."""
        # Email features are already processed
        X = X.fillna(0)
        
        # Convert all columns to numeric, coercing errors to NaN then filling
        X = X.apply(pd.to_numeric, errors='coerce')
        X = X.fillna(0)
        
        return X
    
    def train_url_detector(self):
        """Train URL phishing detector."""
        print("\n" + "="*60)
        print("TRAINING URL PHISHING DETECTOR")
        print("="*60)
        
        # Load data
        X_train, y_train, X_val, y_val, X_test, y_test = self.load_data('urls')
        
        # Preprocess
        X_train = self.preprocess_urls(X_train)
        X_val = self.preprocess_urls(X_val)
        X_test = self.preprocess_urls(X_test)
        
        print(f"Training set size: {X_train.shape}")
        print(f"Validation set size: {X_val.shape}")
        print(f"Test set size: {X_test.shape}")
        print(f"Classes distribution - Train: {np.bincount(y_train)}")
        
        # Scale features
        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_val_scaled = scaler.transform(X_val)
        X_test_scaled = scaler.transform(X_test)
        
        # Train Gradient Boosting model (simplified for speed)
        print("\nTraining Gradient Boosting model...")
        gb_model = GradientBoostingClassifier(
            n_estimators=30,
            learning_rate=0.1,
            max_depth=5,
            random_state=42
        )
        gb_model.fit(X_train_scaled, y_train)
        
        # Train Random Forest as ensemble
        print("Training Random Forest model...")
        rf_model = RandomForestClassifier(
            n_estimators=50,
            max_depth=15,
            random_state=42,
            n_jobs=-1
        )
        rf_model.fit(X_train_scaled, y_train)
        
        # Evaluate on validation set
        print("\n" + "-"*60)
        print("VALIDATION RESULTS")
        print("-"*60)
        
        gb_pred = gb_model.predict(X_val_scaled)
        gb_auc = roc_auc_score(y_val, gb_model.predict_proba(X_val_scaled)[:, 1])
        print(f"\nGradient Boosting - AUC: {gb_auc:.4f}")
        print(classification_report(y_val, gb_pred, target_names=['Legitimate', 'Phishing']))
        
        rf_pred = rf_model.predict(X_val_scaled)
        rf_auc = roc_auc_score(y_val, rf_model.predict_proba(X_val_scaled)[:, 1])
        print(f"\nRandom Forest - AUC: {rf_auc:.4f}")
        print(classification_report(y_val, rf_pred, target_names=['Legitimate', 'Phishing']))
        
        # Evaluate on test set
        print("\n" + "-"*60)
        print("TEST RESULTS")
        print("-"*60)
        
        gb_test_pred = gb_model.predict(X_test_scaled)
        gb_test_auc = roc_auc_score(y_test, gb_model.predict_proba(X_test_scaled)[:, 1])
        print(f"\nGradient Boosting - AUC: {gb_test_auc:.4f}")
        print(classification_report(y_test, gb_test_pred, target_names=['Legitimate', 'Phishing']))
        
        # Save models
        self.models['url_gb'] = gb_model
        self.models['url_rf'] = rf_model
        self.scalers['url'] = scaler
        
        return gb_model, rf_model, scaler
    
    def train_email_detector(self):
        """Train email phishing detector."""
        print("\n" + "="*60)
        print("TRAINING EMAIL PHISHING DETECTOR")
        print("="*60)
        
        # Load data
        X_train, y_train, X_val, y_val, X_test, y_test = self.load_data('emails')
        
        # Preprocess
        X_train = self.preprocess_emails(X_train)
        X_val = self.preprocess_emails(X_val)
        X_test = self.preprocess_emails(X_test)
        
        print(f"Training set size: {X_train.shape}")
        print(f"Validation set size: {X_val.shape}")
        print(f"Test set size: {X_test.shape}")
        print(f"Classes distribution - Train: {np.bincount(y_train)}")
        
        # Scale features
        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_val_scaled = scaler.transform(X_val)
        X_test_scaled = scaler.transform(X_test)
        
        # Train Gradient Boosting model (simplified for speed)
        print("\nTraining Gradient Boosting model...")
        gb_model = GradientBoostingClassifier(
            n_estimators=30,
            learning_rate=0.1,
            max_depth=5,
            random_state=42
        )
        gb_model.fit(X_train_scaled, y_train)
        
        # Train Random Forest as ensemble
        print("Training Random Forest model...")
        rf_model = RandomForestClassifier(
            n_estimators=50,
            max_depth=15,
            random_state=42,
            n_jobs=-1
        )
        rf_model.fit(X_train_scaled, y_train)
        
        # Evaluate on validation set
        print("\n" + "-"*60)
        print("VALIDATION RESULTS")
        print("-"*60)
        
        gb_pred = gb_model.predict(X_val_scaled)
        gb_auc = roc_auc_score(y_val, gb_model.predict_proba(X_val_scaled)[:, 1])
        print(f"\nGradient Boosting - AUC: {gb_auc:.4f}")
        print(classification_report(y_val, gb_pred, target_names=['Legitimate', 'Phishing']))
        
        rf_pred = rf_model.predict(X_val_scaled)
        rf_auc = roc_auc_score(y_val, rf_model.predict_proba(X_val_scaled)[:, 1])
        print(f"\nRandom Forest - AUC: {rf_auc:.4f}")
        print(classification_report(y_val, rf_pred, target_names=['Legitimate', 'Phishing']))
        
        # Evaluate on test set
        print("\n" + "-"*60)
        print("TEST RESULTS")
        print("-"*60)
        
        gb_test_pred = gb_model.predict(X_test_scaled)
        gb_test_auc = roc_auc_score(y_test, gb_model.predict_proba(X_test_scaled)[:, 1])
        print(f"\nGradient Boosting - AUC: {gb_test_auc:.4f}")
        print(classification_report(y_test, gb_test_pred, target_names=['Legitimate', 'Phishing']))
        
        # Save models
        self.models['email_gb'] = gb_model
        self.models['email_rf'] = rf_model
        self.scalers['email'] = scaler
        
        return gb_model, rf_model, scaler
    
    def save_models(self, output_dir='models'):
        """Save trained models and scalers."""
        os.makedirs(output_dir, exist_ok=True)
        
        # Save models
        for name, model in self.models.items():
            with open(os.path.join(output_dir, f'{name}.pkl'), 'wb') as f:
                pickle.dump(model, f)
        
        # Save scalers
        for name, scaler in self.scalers.items():
            with open(os.path.join(output_dir, f'scaler_{name}.pkl'), 'wb') as f:
                pickle.dump(scaler, f)
        
        print(f"\nModels saved to {output_dir}/")
    
    def train_all(self):
        """Train all models."""
        self.train_url_detector()
        self.train_email_detector()
        self.save_models()


if __name__ == '__main__':
    trainer = PhishingDetectionTrainer(data_dir='data')
    trainer.train_all()
    print("\n" + "="*60)
    print("TRAINING COMPLETE!")
    print("="*60)
