"""
Multi-class attack classification trainer
Classifies: Normal, DoS, R2L, U2R, Probe
Outputs probability for each attack type
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import json
import os

print("=" * 50)
print("MULTI-CLASS ATTACK CLASSIFICATION TRAINING")
print("=" * 50)

# 1. Load dataset
print("\n1. Loading UNSW-NB15 dataset...")
csv_path = 'dataset/unsw_nb15_processed.csv'

if not os.path.exists(csv_path):
    print(f"   Creating synthetic dataset...")
    # Create synthetic if not downloaded
    from download_unsw_dataset import create_synthetic_unsw_dataset, process_dataset, save_dataset
    df_raw = create_synthetic_unsw_dataset()
    df = process_dataset(df_raw)
    save_dataset(df, csv_path)
else:
    df = pd.read_csv(csv_path)

print(f"   Dataset shape: {df.shape}")
print(f"   Columns: {list(df.columns)}")

# 2. Show class distribution
print("\n2. Attack type distribution:")
print(df['attack_type'].value_counts())
attack_types = df['attack_type'].unique()
print(f"   Total attack types: {len(attack_types)}")

# 3. Split dataset
print("\n3. Splitting dataset (80/20)...")
X_train, X_test, y_train, y_test = train_test_split(
    df['packet_data'],
    df['attack_type'],
    test_size=0.2,
    random_state=42,
    stratify=df['attack_type']
)
print(f"   Training set: {len(X_train)}")
print(f"   Testing set: {len(X_test)}")

# 4. Vectorize using TF-IDF
print("\n4. Vectorizing packets using TF-IDF...")
vectorizer = TfidfVectorizer(
    max_features=500,
    ngram_range=(1, 2),
    min_df=2,
    max_df=0.8
)
X_train_vec = vectorizer.fit_transform(X_train)
X_test_vec = vectorizer.transform(X_test)
print(f"   Feature matrix shape: {X_train_vec.shape}")
print(f"   Total features: {X_train_vec.shape[1]}")

# 5. Train multi-class classifier
print("\n5. Training Logistic Regression (multi-class)...")
model = LogisticRegression(
    max_iter=1000,
    multi_class='multinomial',
    solver='lbfgs',
    random_state=42
)
model.fit(X_train_vec, y_train)
print(f"   ✓ Model trained successfully!")

# 6. Evaluate model
print("\n6. Model Evaluation:")
y_pred_train = model.predict(X_train_vec)
y_pred_test = model.predict(X_test_vec)

train_acc = accuracy_score(y_train, y_pred_train)
test_acc = accuracy_score(y_test, y_pred_test)
precision = precision_score(y_test, y_pred_test, average='weighted', zero_division=0)
recall = recall_score(y_test, y_pred_test, average='weighted', zero_division=0)
f1 = f1_score(y_test, y_pred_test, average='weighted', zero_division=0)

print(f"   Training Accuracy: {train_acc:.4f}")
print(f"   Testing Accuracy: {test_acc:.4f}")
print(f"   Weighted Precision: {precision:.4f}")
print(f"   Weighted Recall: {recall:.4f}")
print(f"   Weighted F1-Score: {f1:.4f}")

# Classification report
print("\n   Detailed Classification Report:")
print(classification_report(y_test, y_pred_test))

# Confusion matrix
print("   Confusion Matrix:")
cm = confusion_matrix(y_test, y_pred_test, labels=sorted(attack_types))
df_cm = pd.DataFrame(cm, index=sorted(attack_types), columns=sorted(attack_types))
print(df_cm)

# 7. Save model, vectorizer, and metadata
print("\n7. Saving model and artifacts...")

# Create models directory if not exists
os.makedirs('models', exist_ok=True)

# Save model
model_path = 'models/multiclass_model.pkl'
joblib.dump(model, model_path)
print(f"   ✓ Model saved to {model_path}")

# Save vectorizer
vec_path = 'models/multiclass_vectorizer.pkl'
joblib.dump(vectorizer, vec_path)
print(f"   ✓ Vectorizer saved to {vec_path}")

# Save metadata
metadata = {
    "type": "logistic_regression_multiclass",
    "attack_types": sorted(attack_types),
    "features_count": X_train_vec.shape[1],
    "training_samples": len(X_train),
    "testing_samples": len(X_test),
    "training_accuracy": float(train_acc),
    "testing_accuracy": float(test_acc),
    "precision": float(precision),
    "recall": float(recall),
    "f1_score": float(f1),
    "classes": model.classes_.tolist(),
    "intercepts": model.intercept_.tolist()
}

metadata_path = 'models/multiclass_metadata.json'
with open(metadata_path, 'w') as f:
    json.dump(metadata, f, indent=2)
print(f"   ✓ Metadata saved to {metadata_path}")

print("\n" + "=" * 50)
print("TRAINING COMPLETE!")
print("=" * 50)
print("\nNext step: python multiclass_detector.py")
print("Usage: Type packets to analyze attack type probabilities")
