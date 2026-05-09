import pandas as pd
import numpy as np
import os
import joblib

from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.naive_bayes import BernoulliNB

from xgboost import XGBClassifier
from lightgbm import LGBMClassifier



DATASET_PATH = r"C:\Users\hp\Downloads\MAJOR PROJECT-1\dataset\binary_permission_dataset_12000.csv"

df = pd.read_csv(DATASET_PATH)

df["Label"] = df["Label"].map({"Benign":0, "Malware":1})

X = df.drop("Label", axis=1)
y = df["Label"]

print("Dataset Loaded")
print("Dataset Shape:", X.shape)



X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42
)



os.makedirs("model1", exist_ok=True)



models = {

    "Random Forest": RandomForestClassifier(
        n_estimators=200,
        random_state=42
    ),

    "Logistic Regression": LogisticRegression(
        max_iter=1000
    ),

    "SVM": SVC(
        probability=True
    ),

    "Gradient Boosting": GradientBoostingClassifier(),

    "KNN": KNeighborsClassifier(
        n_neighbors=5
    ),

    "Naive Bayes": BernoulliNB(),

    "XGBoost": XGBClassifier(
        n_estimators=200,
        max_depth=6,
        learning_rate=0.1,
        use_label_encoder=False,
        eval_metric="logloss"
    ),

    "LightGBM": LGBMClassifier(
        n_estimators=200,
        learning_rate=0.05
    )
}

results = []



for name, model in models.items():

    print(f"\nTraining {name}...")

    model.fit(X_train, y_train)

    preds = model.predict(X_test)

    acc = accuracy_score(y_test, preds)
    prec = precision_score(y_test, preds)
    rec = recall_score(y_test, preds)
    f1 = f1_score(y_test, preds)

    print(f"Accuracy : {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall   : {rec:.4f}")
    print(f"F1 Score : {f1:.4f}")

    file_name = name.lower().replace(" ", "_") + ".pkl"

    save_path = f"model1/{file_name}"

    joblib.dump(model, save_path)

    print(f"Saved -> {save_path}")

    results.append([name, acc, prec, rec, f1])



results_df = pd.DataFrame(
    results,
    columns=["Model", "Accuracy", "Precision", "Recall", "F1 Score"]
)

print("\n==============================")
print("MODEL PERFORMANCE COMPARISON")
print("==============================")

print(results_df.sort_values(by="Accuracy", ascending=False))