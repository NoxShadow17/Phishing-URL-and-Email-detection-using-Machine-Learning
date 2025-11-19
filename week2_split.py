import pandas as pd
from sklearn.model_selection import train_test_split
import os

# Ensure splits directory
os.makedirs('data/splits', exist_ok=True)

# URLs: Features are columns except label
urls_df = pd.read_csv('data/urls_clean.csv')
X_urls = urls_df.drop(columns=['label'])
y_urls = urls_df['label']

X_train_urls, X_temp_urls, y_train_urls, y_temp_urls = train_test_split(X_urls, y_urls, test_size=0.3, random_state=42, stratify=y_urls)
X_val_urls, X_test_urls, y_val_urls, y_test_urls = train_test_split(X_temp_urls, y_temp_urls, test_size=0.333, random_state=42, stratify=y_temp_urls)  # 70-20-10 approx

# Save URLs splits
X_train_urls.to_csv('data/splits/X_train_urls.csv', index=False)
X_val_urls.to_csv('data/splits/X_val_urls.csv', index=False)
X_test_urls.to_csv('data/splits/X_test_urls.csv', index=False)
pd.DataFrame(y_train_urls).to_csv('data/splits/y_train_urls.csv', index=False)
pd.DataFrame(y_val_urls).to_csv('data/splits/y_val_urls.csv', index=False)
pd.DataFrame(y_test_urls).to_csv('data/splits/y_test_urls.csv', index=False)

# Emails: Features are columns except label
emails_df = pd.read_csv('data/emails_clean.csv')
X_emails = emails_df.drop(columns=['label'])
y_emails = emails_df['label']

X_train_emails, X_temp_emails, y_train_emails, y_temp_emails = train_test_split(X_emails, y_emails, test_size=0.3, random_state=42, stratify=y_emails)
X_val_emails, X_test_emails, y_val_emails, y_test_emails = train_test_split(X_temp_emails, y_temp_emails, test_size=0.333, random_state=42, stratify=y_temp_emails)

# Save emails splits
X_train_emails.to_csv('data/splits/X_train_emails.csv', index=False)
X_val_emails.to_csv('data/splits/X_val_emails.csv', index=False)
X_test_emails.to_csv('data/splits/X_test_emails.csv', index=False)
pd.DataFrame(y_train_emails).to_csv('data/splits/y_train_emails.csv', index=False)
pd.DataFrame(y_val_emails).to_csv('data/splits/y_val_emails.csv', index=False)
pd.DataFrame(y_test_emails).to_csv('data/splits/y_test_emails.csv', index=False)

print(f"URLs - Train: {len(y_train_urls)}, Val: {len(y_val_urls)}, Test: {len(y_test_urls)}")
print(f"Emails - Train: {len(y_train_emails)}, Val: {len(y_val_emails)}, Test: {len(y_test_emails)}")
print("Splitting complete. Files saved in /data/splits/")
