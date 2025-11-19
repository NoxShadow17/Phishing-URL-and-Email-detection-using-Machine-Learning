import pandas as pd
import matplotlib.pyplot as plt

# Load URLs dataset
urls_df = pd.read_csv('data/full_dataset.csv')
print("URLs Dataset Info:")
print("Shape:", urls_df.shape)
print("Columns:", urls_df.columns.tolist())
print("Label distribution (0=phish, 1=legit):")
print(urls_df['label'].value_counts())
print("Data types:")
print(urls_df.dtypes.value_counts())
print("Missing values:")
print(urls_df.isnull().sum().sum())

# Load Emails dataset
emails_df = pd.read_csv('data/TREC_07.csv')
print("\nEmails Dataset Info:")
print("Shape:", emails_df.shape)
print("Columns:", emails_df.columns.tolist())
if 'label' in emails_df.columns:
    print("Label distribution (0=legit, 1=phish):")
    print(emails_df['label'].value_counts())
print("Missing values:")
print(emails_df.isnull().sum().sum())

# Check if TREC_07 has email text
if 'text' in emails_df.columns or 'email' in emails_df.columns or len(emails_df.columns) == 2:  # assume second column is text
    text_col = [col for col in emails_df.columns if col != 'label'][0]
    print(f"Sample {text_col} lengths:")
    print(emails_df[text_col].str.len().describe())

print("Exploration complete.")
