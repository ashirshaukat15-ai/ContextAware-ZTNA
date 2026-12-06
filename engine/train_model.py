import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
import joblib

print("1. Loading dataset...")
# In Colab, the file you uploaded is in the current directory
df = pd.read_csv("train_data.csv")

# Clean up column names (sometimes they have leading spaces)
df.columns = df.columns.str.strip()

# 2. Select the features
features = ['dur', 'sbytes', 'dbytes', 'spkts', 'dpkts']
target = 'label' # 0 = Normal, 1 = Attack

X = df[features]
y = df[target]

print(f"   Total rows: {len(df)}")
print(f"   Attack rows: {sum(y == 1)}")
print(f"   Normal rows: {sum(y == 0)}")

# 3. Split into training and testing data
print("\n2. Splitting data into train/test sets...")
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# 4. Train the Random Forest Model
print("\n3. Training Random Forest (this may take a few seconds)...")
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# 5. Evaluate the model
print("\n4. Evaluating model on test data...")
y_pred = model.predict(X_test)

print("\n--- RESULTS TABLE (for your report) ---")
print(classification_report(y_test, y_pred, target_names=['Normal', 'Attack']))

# 6. Save the model to a file
model_filename = "random_forest_model.joblib"
joblib.dump(model, model_filename)
print(f"\n5. Success! Model saved as '{model_filename}'")
