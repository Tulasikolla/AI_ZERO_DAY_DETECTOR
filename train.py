"""
Autoencoder-based Anomaly Detection
Dataset: data/DrDoS_DNS.csv
"""

import os
import numpy as np
import pandas as pd
import joblib

from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score

import tensorflow as tf
from tensorflow.keras.models import Model
from tensorflow.keras.layers import Input, Dense
from tensorflow.keras.callbacks import EarlyStopping

# ===============================
# Create Model Directory
# ===============================
os.makedirs("model", exist_ok=True)

# ===============================
# Load Dataset
# ===============================
print("Loading dataset...")
data = pd.read_csv("data/DrDoS_DNS.csv")

# Convert labels
data["label"] = data["label"].apply(lambda x: 0 if x == "BENIGN" else 1)

# Separate features and labels
X = data.drop("label", axis=1)
y = data["label"].values

print(f"Total samples: {len(X)}")
print(f"Normal samples: {np.sum(y == 0)}")
print(f"Attack samples: {np.sum(y == 1)}")

# ===============================
# Normalize
# ===============================
scaler = MinMaxScaler()
X_scaled = scaler.fit_transform(X)

joblib.dump(scaler, "model/scaler.save")
print("Scaler saved.")

# ===============================
# Train only on BENIGN
# ===============================
X_train = X_scaled[y == 0]

input_dim = X_train.shape[1]

# ===============================
# Build Autoencoder
# ===============================
input_layer = Input(shape=(input_dim,))
encoder = Dense(32, activation="relu")(input_layer)
encoder = Dense(16, activation="relu")(encoder)
encoder = Dense(8, activation="relu")(encoder)

decoder = Dense(16, activation="relu")(encoder)
decoder = Dense(32, activation="relu")(decoder)
output_layer = Dense(input_dim, activation="sigmoid")(decoder)

autoencoder = Model(inputs=input_layer, outputs=output_layer)

autoencoder.compile(optimizer="adam", loss="mse")

autoencoder.summary()

# ===============================
# Train
# ===============================
print("\nTraining Autoencoder...")

early_stop = EarlyStopping(monitor="loss", patience=3, restore_best_weights=True)

autoencoder.fit(
    X_train,
    X_train,
    epochs=20,
    batch_size=256,
    shuffle=True,
    callbacks=[early_stop],
    verbose=1
)

# ===============================
# Calculate Threshold
# ===============================
train_pred = autoencoder.predict(X_train)
train_error = np.mean(np.square(X_train - train_pred), axis=1)

threshold = np.mean(train_error) + 3 * np.std(train_error)
# Save threshold for production use
with open("model/threshold.txt", "w") as f:
    f.write(str(threshold))

print("Threshold saved to model/threshold.txt")
print(f"\nAnomaly Threshold: {threshold}")

# ===============================
# Evaluate
# ===============================
full_pred = autoencoder.predict(X_scaled)
reconstruction_error = np.mean(np.square(X_scaled - full_pred), axis=1)

y_pred = (reconstruction_error > threshold).astype(int)

cm = confusion_matrix(y, y_pred)
precision = precision_score(y, y_pred)
recall = recall_score(y, y_pred)
f1 = f1_score(y, y_pred)

print("\n===== Evaluation Results =====")
print("Confusion Matrix:")
print(cm)
print(f"Precision : {precision:.4f}")
print(f"Recall    : {recall:.4f}")
print(f"F1-Score  : {f1:.4f}")

# ===============================
# Save Model (Modern Format)
# ===============================
autoencoder.save("model/autoencoder.keras")
print("\nModel saved as model/autoencoder.keras")

print("\n✅ Training Completed Successfully.")