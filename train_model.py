#!/usr/bin/env python3
"""
Malicious Packet Detection Model Training
Trains a Logistic Regression model to detect malicious packets
"""

import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score
import joblib
import json

print("="*60)
print("PACKET DETECTION MODEL TRAINING")
print("="*60)

# Step 1: Load dataset
print("\n1. Loading dataset...")
df = pd.read_csv('dataset/packets_dataset.csv')
print(f"   Dataset shape: {df.shape}")

# Check class distribution
print("\n2. Class distribution:")
print(df['is_malicious'].value_counts())

# Step 2: Split data
print("\n3. Splitting dataset...")
X_train, X_test, y_train, y_test = train_test_split(
    df['packet_data'], 
    df['is_malicious'], 
    test_size=0.2, 
    random_state=42
)
print(f"   Training set: {len(X_train)}")
print(f"   Testing set: {len(X_test)}")

# Step 3: Vectorize packets using TF-IDF
print("\n4. Vectorizing packets using TF-IDF...")
vectorizer = TfidfVectorizer(max_features=500, ngram_range=(1, 2))
X_train_vec = vectorizer.fit_transform(X_train)
X_test_vec = vectorizer.transform(X_test)
print(f"   Feature matrix shape: {X_train_vec.shape}")
print(f"   Total features: {X_train_vec.shape[1]}")

# Step 4: Train Logistic Regression model
print("\n5. Training Logistic Regression model...")
model = LogisticRegression(max_iter=1000)
model.fit(X_train_vec, y_train)
print("   Model trained successfully!")

# Step 5: Evaluate
print("\n6. Model evaluation:")
y_pred = model.predict(X_test_vec)

precision = precision_score(y_test, y_pred)
recall = recall_score(y_test, y_pred)
f1 = f1_score(y_test, y_pred)
training_accuracy = model.score(X_train_vec, y_train)
testing_accuracy = model.score(X_test_vec, y_test)

print(f"   Training Accuracy: {training_accuracy:.4f}")
print(f"   Testing Accuracy: {testing_accuracy:.4f}")
print(f"   Precision: {precision:.4f}")
print(f"   Recall: {recall:.4f}")
print(f"   F1-Score: {f1:.4f}")

# Confusion Matrix
tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
print(f"\n   Confusion Matrix:")
print(f"   True Negatives: {tn}")
print(f"   False Positives: {fp}")
print(f"   False Negatives: {fn}")
print(f"   True Positives: {tp}")

# Step 6: Save model and vectorizer
print("\n7. Saving model and vectorizer...")
joblib.dump(model, 'models/packet_model.pkl')
joblib.dump(vectorizer, 'models/vectorizer.pkl')
print("   Model saved to models/packet_model.pkl")
print("   Vectorizer saved to models/vectorizer.pkl")

# Save metadata
metadata = {
    'type': 'logistic_regression',
    'features': len(vectorizer.vocabulary_),
    'intercept': float(model.intercept_[0]),
    'training_accuracy': training_accuracy,
    'testing_accuracy': testing_accuracy,
    'precision': precision,
    'recall': recall,
    'f1_score': f1,
    'threshold': 0.5
}

with open('models/model_metadata.json', 'w') as f:
    json.dump(metadata, f, indent=2)
print("   Metadata saved to models/model_metadata.json")

print("\n" + "="*60)
print("TRAINING COMPLETE!")
print("="*60)
print("\nNext step: Run detector.py to test packets")
print("Usage: python detector.py")
