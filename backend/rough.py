from flask import Flask, render_template, request, jsonify
import os
import tempfile
import pandas as pd
import joblib
from tensorflow.keras.models import load_model
from sklearn.preprocessing import StandardScaler
from zipfile import ZipFile
import re

# --------------------------------------------------------
# INITIAL SETUP
# --------------------------------------------------------
app = Flask(__name__, template_folder="templates", static_folder="static")
UPLOAD_FOLDER = os.path.join(app.static_folder, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

DATASET_PATH = r"C:\Users\hp\Downloads\MAJOR PROJECT-1\dataset\reduced_dataset.csv"
MODEL_PATHS = {
    "RandomForest": r"C:\Users\hp\Downloads\MAJOR PROJECT-1\model1\rf.pkl",
    "SVM": r"C:\Users\hp\Downloads\MAJOR PROJECT-1\model1\svm.pkl",
    "LogisticRegression": r"C:\Users\hp\Downloads\MAJOR PROJECT-1\model1\log.pkl",
    "GradientBoosting": r"C:\Users\hp\Downloads\MAJOR PROJECT-1\model1\gb.pkl",
    "NeuralNet": r"C:\Users\hp\Downloads\MAJOR PROJECT-1\model1\neural_net_model.h5"
}

# --------------------------------------------------------
# LOAD MODELS AND DATA
# --------------------------------------------------------
df = pd.read_csv(DATASET_PATH).dropna(subset=["Label"])

for col in df.columns:
    if df[col].dtype == 'object':
        df[col] = pd.factorize(df[col])[0]

df["Label"] = df["Label"].replace(
    {"Benign": 1, "Malicious": 0, "malware": 0, "benign": 1}
).astype(int)

X = df.drop(columns=["Label"])
feature_list = list(X.columns)

rf = joblib.load(MODEL_PATHS["RandomForest"])
svm_lr = joblib.load(MODEL_PATHS["SVM"])
log_lr = joblib.load(MODEL_PATHS["LogisticRegression"])
gb = joblib.load(MODEL_PATHS["GradientBoosting"])
nn = load_model(MODEL_PATHS["NeuralNet"])

models = {
    "RandomForest": rf,
    "SVM": svm_lr,
    "LogisticRegression": log_lr,
    "GradientBoosting": gb,
    "NeuralNet": nn
}

scaler = StandardScaler().fit(X)

# --------------------------------------------------------
# EXTRACT PERMISSIONS (explicit + implicit)
# --------------------------------------------------------
def extract_permissions(apk_path):
    explicit_perms, implicit_perms = set(), set()

    # -------------------------------
    # 1️⃣ Try ANDROGUARD (Best API-level info)
    # -------------------------------
    try:
        from androguard.core.bytecodes.apk import APK as AndroAPK
        a = AndroAPK(apk_path)

        explicit_perms = set(a.get_permissions() or [])
        features = a.get_features() or []
        receivers = a.get_receivers() or []
        services = a.get_services() or []
        activities = a.get_activities() or []

        # Infer implicit permissions from features
        for f in features:
            f = f.lower()
            if "camera" in f:
                implicit_perms.add("android.permission.CAMERA")
            if "location" in f:
                implicit_perms.add("android.permission.ACCESS_FINE_LOCATION")
            if "bluetooth" in f:
                implicit_perms.add("android.permission.BLUETOOTH")
            if "microphone" in f or "audio" in f:
                implicit_perms.add("android.permission.RECORD_AUDIO")

        # BOOT Completed
        if any("BOOT_COMPLETED" in r for r in receivers):
            implicit_perms.add("android.permission.RECEIVE_BOOT_COMPLETED")

        # GPS
        if any(("gps" in s.lower() or "location" in s.lower()) for s in services):
            implicit_perms.add("android.permission.ACCESS_FINE_LOCATION")

        # SMS
        if any("sms" in a_.lower() for a_ in activities):
            implicit_perms.add("android.permission.SEND_SMS")

        # SUCCESS → skip fallback
        return sorted(explicit_perms.union(implicit_perms)), sorted(explicit_perms), sorted(implicit_perms)

    except Exception as e:
        print("[!] Androguard failed, using apkutils2:", e)

    # -------------------------------
    # 2️⃣ Try APKUTILS (More robust manifest extraction)
    # -------------------------------
    try:
        from apkutils2 import APK

        apk = APK(apk_path)
        manifest = apk.get_manifest()

        # Extract permissions
        if "uses-permission" in manifest:
            for item in manifest["uses-permission"]:
                name = item.get("@android:name") or item.get("@name")
                if name:
                    explicit_perms.add(name)

        # Extract implicit permissions based on components
        components = apk.get_app_name()

        # Extra inference (apkutils does not give full-feature list)
        if "camera" in str(manifest).lower():
            implicit_perms.add("android.permission.CAMERA")
        if "location" in str(manifest).lower():
            implicit_perms.add("android.permission.ACCESS_FINE_LOCATION")
        if "bluetooth" in str(manifest).lower():
            implicit_perms.add("android.permission.BLUETOOTH")

        return sorted(explicit_perms.union(implicit_perms)), sorted(explicit_perms), sorted(implicit_perms)

    except Exception as e:
        print("[!] apkutils2 failed, using regex:", e)

    # -------------------------------
    # 3️⃣ LAST FALLBACK — REGEX SCAN
    # -------------------------------
    try:
        PERM_REGEX = re.compile(r'android\.permission\.[A-Z0-9_]+', re.IGNORECASE)
        with ZipFile(apk_path, 'r') as z:
            for name in z.namelist():
                if 'AndroidManifest.xml' in name:
                    manifest_text = z.read(name).decode('utf-8', errors='ignore')
                    explicit_perms.update(PERM_REGEX.findall(manifest_text))
                    break
    except Exception:
        pass

    return sorted(explicit_perms.union(implicit_perms)), sorted(explicit_perms), sorted(implicit_perms)

# --------------------------------------------------------
# FEATURE VECTOR BUILDER
# --------------------------------------------------------
def build_feature_vector(perms, features):
    short_perms = {p.split('.')[-1].upper() for p in perms}
    vector = {f: 1 if f.split('.')[-1].upper() in short_perms else 0 for f in features}
    return pd.DataFrame([vector])

# --------------------------------------------------------
# APP TYPE + LEGITIMACY
# --------------------------------------------------------
APP_TYPE_PERMISSIONS = {
    # 📸 Camera & Media Apps
    "Camera": [
        "CAMERA", "RECORD_AUDIO", "ACCESS_MEDIA_LOCATION", "WRITE_EXTERNAL_STORAGE",
        "READ_EXTERNAL_STORAGE", "FOREGROUND_SERVICE", "ACCESS_NETWORK_STATE",
        "INTERNET", "POST_NOTIFICATIONS", "VIBRATE"
    ],

    # 💬 Social Media / Communication Apps
    "SocialMedia": [
        "INTERNET", "ACCESS_NETWORK_STATE", "CAMERA", "RECORD_AUDIO",
        "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "READ_CONTACTS",
        "WRITE_EXTERNAL_STORAGE", "READ_EXTERNAL_STORAGE", "POST_NOTIFICATIONS",
        "VIBRATE", "FOREGROUND_SERVICE", "WAKE_LOCK", "ACCESS_WIFI_STATE"
    ],

    # 🗨️ Messaging / Chat Apps
    "Messaging": [
        "INTERNET", "ACCESS_NETWORK_STATE", "READ_CONTACTS", "SEND_SMS", "RECEIVE_SMS",
        "RECEIVE_MMS", "READ_SMS", "WRITE_EXTERNAL_STORAGE", "READ_EXTERNAL_STORAGE",
        "VIBRATE", "POST_NOTIFICATIONS", "FOREGROUND_SERVICE", "WAKE_LOCK"
    ],

    # 🗺️ Navigation / Map Apps
    "Navigation": [
        "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
        "INTERNET", "ACCESS_NETWORK_STATE", "WAKE_LOCK", "VIBRATE", "FOREGROUND_SERVICE",
        "ACCESS_WIFI_STATE", "CHANGE_WIFI_STATE", "BLUETOOTH", "BLUETOOTH_CONNECT",
        "BLUETOOTH_SCAN"
    ],

    # 💳 Finance / Banking / Wallet Apps
    "Finance": [
        "INTERNET", "ACCESS_NETWORK_STATE", "USE_BIOMETRIC", "USE_FINGERPRINT",
        "RECEIVE_SMS", "READ_SMS", "READ_PHONE_STATE", "CAMERA",
        "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "WAKE_LOCK",
        "POST_NOTIFICATIONS", "FOREGROUND_SERVICE", "VIBRATE"
    ],

    # 🛍️ Shopping / E-commerce Apps
    "Shopping": [
        "INTERNET", "ACCESS_NETWORK_STATE", "CAMERA", "ACCESS_FINE_LOCATION",
        "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "POST_NOTIFICATIONS",
        "WAKE_LOCK", "FOREGROUND_SERVICE", "VIBRATE"
    ],

    # 🏋️ Health & Fitness Apps
    "HealthFitness": [
        "INTERNET", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
        "BODY_SENSORS", "ACTIVITY_RECOGNITION", "FOREGROUND_SERVICE",
        "VIBRATE", "POST_NOTIFICATIONS", "BLUETOOTH_CONNECT", "WAKE_LOCK"
    ],

    # 🎮 Gaming Apps
    "Game": [
        "INTERNET", "ACCESS_NETWORK_STATE", "WRITE_EXTERNAL_STORAGE", "READ_EXTERNAL_STORAGE", "VIBRATE", "WAKE_LOCK", 
         "FOREGROUND_SERVICE", "BILLING", "GET_ACCOUNTS", "RECEIVE", "C2D_MESSAGE", "REGISTRATION"
    ],

    # 🧰 Utility / Tools (File Manager, Cleaner, etc.)
    "Utility": [
        "INTERNET", "ACCESS_NETWORK_STATE", "WRITE_EXTERNAL_STORAGE",
        "READ_EXTERNAL_STORAGE", "REQUEST_INSTALL_PACKAGES",
        "FOREGROUND_SERVICE", "RECEIVE_BOOT_COMPLETED", "WAKE_LOCK",
        "POST_NOTIFICATIONS", "ACCESS_WIFI_STATE"
    ],

    # 🎵 Music & Audio Apps
    "MusicAudio": [
        "INTERNET", "ACCESS_NETWORK_STATE", "RECORD_AUDIO", "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE", "BLUETOOTH", "BLUETOOTH_CONNECT",
        "FOREGROUND_SERVICE", "VIBRATE", "WAKE_LOCK", "POST_NOTIFICATIONS"
    ],

    # 🎬 Video Streaming / OTT Apps
    "VideoStreaming": [
        "INTERNET", "ACCESS_NETWORK_STATE", "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE", "CAMERA", "RECORD_AUDIO", "FOREGROUND_SERVICE",
        "WAKE_LOCK", "VIBRATE", "ACCESS_WIFI_STATE", "POST_NOTIFICATIONS"
    ],

    # 📅 Productivity / Office / Note Apps
    "Productivity": [
        "INTERNET", "ACCESS_NETWORK_STATE", "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE", "CAMERA", "RECORD_AUDIO", "READ_CALENDAR",
        "WRITE_CALENDAR", "POST_NOTIFICATIONS", "FOREGROUND_SERVICE",
        "WAKE_LOCK", "VIBRATE"
    ],

    # 🏠 Smart Home / IoT Control Apps
    "SmartHome": [
        "INTERNET", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "BLUETOOTH",
        "BLUETOOTH_ADMIN", "BLUETOOTH_CONNECT", "BLUETOOTH_SCAN", "ACCESS_WIFI_STATE",
        "CHANGE_WIFI_STATE", "CAMERA", "RECORD_AUDIO", "FOREGROUND_SERVICE",
        "WAKE_LOCK", "POST_NOTIFICATIONS"
    ],

    # ⚙️ System / Device Admin / Security Apps
    "SystemAdmin": [
        "INTERNET", "ACCESS_NETWORK_STATE", "RECEIVE_BOOT_COMPLETED",
        "WAKE_LOCK", "REQUEST_DELETE_PACKAGES", "PACKAGE_USAGE_STATS",
        "WRITE_SETTINGS", "SYSTEM_ALERT_WINDOW", "POST_NOTIFICATIONS"
    ],

    # 🧭 Travel & Transport Apps
    "Travel": [
        "INTERNET", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION", "POST_NOTIFICATIONS",
        "ACCESS_NETWORK_STATE", "WAKE_LOCK", "VIBRATE", "FOREGROUND_SERVICE"
    ],

    # 🍔 Food Delivery Apps
    "FoodDelivery": [
        "INTERNET", "ACCESS_NETWORK_STATE", "ACCESS_FINE_LOCATION",
        "ACCESS_COARSE_LOCATION", "CAMERA", "POST_NOTIFICATIONS",
        "WAKE_LOCK", "FOREGROUND_SERVICE", "VIBRATE"
    ]
}

def classify_app_type(permissions):
    short_perms = {p.split('.')[-1].upper() for p in permissions}
    best_match, best_score = None, 0

    for app_type, perms in APP_TYPE_PERMISSIONS.items():
        overlap = len(short_perms.intersection(perms))
        if overlap > best_score:
            best_match, best_score = app_type, overlap

    return best_match if best_match else "Unknown"

def analyze_permission_legitimacy(app_type, permissions):
    short_perms = {p.split('.')[-1].upper() for p in permissions}
    allowed = set(APP_TYPE_PERMISSIONS.get(app_type, []))
    excessive = list(short_perms - allowed)

    return {
        "AppType": app_type,
        "ExcessivePermissions": excessive,
        "LegitUsage": len(excessive) == 0
    }

# --------------------------------------------------------
# FULL APK CLASSIFICATION PIPELINE
# --------------------------------------------------------
def classify_apk(apk_path):
    permissions, explicit_perms, implicit_perms = extract_permissions(apk_path)

    # App category & over-permission detection
    app_type = classify_app_type(permissions)
    legit = analyze_permission_legitimacy(app_type, permissions)

    # Model predictions
    X_test = build_feature_vector(permissions, feature_list)
    model_scores = {}

    for name, model in models.items():
        df_model = X_test.reindex(columns=feature_list, fill_value=0)

        try:
            if name == "NeuralNet":
                X_scaled = scaler.transform(df_model)
                proba = float(model.predict(X_scaled, verbose=0)[0][0])
            elif hasattr(model, "predict_proba"):
                proba = model.predict_proba(df_model)[0][1]
            else:
                pred = model.predict(df_model)[0]
                proba = 1.0 if pred == 1 else 0.0
        except:
            proba = 0.0

        model_scores[name] = round(float(proba), 4)

    avg_score = sum(model_scores.values()) / len(model_scores)

    # Final verdict logic
    LOW = 0.4
    MID = 0.7
    TRUSTED = ["whatsapp", "instagram", "facebook", "snapchat", "telegram", "youtube", "maps", "google"]

    apk_name = os.path.basename(apk_path).lower()

    if legit["LegitUsage"] and avg_score < LOW:
        final = "✅ Benign (Trusted & Legit permissions)"
        label = "safe"
    elif any(k in apk_name for k in TRUSTED) and avg_score < MID:
        final = "🟢 Popular App (Permissions Justified)"
        label = "safe"
    elif legit["LegitUsage"] and avg_score >= LOW:
        final = "🟡 Benign but Permission-Heavy"
        label = "safe"
    elif not legit["LegitUsage"] and avg_score < LOW:
        final = "🟠 Over-Permissioned (Privacy Risk)"
        label = "safe"
    elif avg_score < MID:
        final = "🔶 Potentially Unwanted / Grayware"
        label = "suspicious"
    else:
        final = "☠️ Malicious (Excessive permissions)"
        label = "malicious"

    return {
    "permissions": permissions,
    "explicit_permissions": explicit_perms,
    "implicit_permissions": implicit_perms,
    "app_type": app_type,
    "excessive_permissions": legit["ExcessivePermissions"],
    "model_scores": model_scores,
    "average_score": round(avg_score, 3),
    "verdict": final,
    "label": label
}


# --------------------------------------------------------
# ROUTES
# --------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    file = request.files.get("apkFile")
    if not file:
        return jsonify({"error": "No file uploaded"}), 400

    filepath = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(filepath)

    try:
        result = classify_apk(filepath)
        os.remove(filepath)
        return jsonify(result)

    except Exception as e:
        return jsonify({"error": str(e)}), 500

# --------------------------------------------------------
# RUN SERVER
# --------------------------------------------------------
if __name__ == "__main__":
    app.run(debug=True)
