import pandas as pd
import nltk
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize
import string

# Download NLTK if needed
nltk.download('punkt')
nltk.download('stopwords')

stop_words = set(stopwords.words('english'))

def preprocess_text(text):
    if pd.isnull(text):
        return ""
    text = text.lower()
    text = text.translate(str.maketrans('', '', string.punctuation))
    tokens = word_tokenize(text)
    tokens = [word for word in tokens if word not in stop_words]
    return ' '.join(tokens)

# URLs: Minimal cleaning, already pre-feature engineered
urls_df = pd.read_csv('data/full_dataset.csv')
# Drop object columns that may not be needed, but since all are features, keep all except label for X
# For now, keep as is (drop label later for training)
urls_clean = urls_df.copy()
# Optionally, handle any remaining cleaning: already no missing

# Emails: Preprocess and extract features
emails_df = pd.read_csv('data/TREC_07.csv')
emails_df = emails_df.dropna(subset=['body'])  # Drop missing bodies
emails_df['body_clean'] = emails_df['body'].apply(preprocess_text)
emails_df['subject_clean'] = emails_df['subject'].fillna('').apply(preprocess_text)
emails_df['body_length'] = emails_df['body'].str.len()
emails_df['subject_length'] = emails_df['subject'].str.len()
emails_df['has_urgent'] = emails_df['body_clean'].str.contains('urgent', case=False).astype(int)
emails_df['has_free'] = emails_df['body_clean'].str.contains(r'\bfree\b', case=False).astype(int)
emails_df['num_exclamation'] = emails_df['body'].str.count('!')
emails_df['num_links'] = emails_df['urls'].fillna('').astype(str).str.count('http')
# Save cleaned emails with new features
emails_clean = emails_df[['body_clean', 'subject_clean', 'body_length', 'subject_length', 'has_urgent', 'has_free', 'num_exclamation', 'num_links', 'label']].copy()

# Save cleaned datasets
urls_clean.to_csv('data/urls_clean.csv', index=False)
emails_clean.to_csv('data/emails_clean.csv', index=False)

print("Cleaning complete. Cleaned files saved.")
