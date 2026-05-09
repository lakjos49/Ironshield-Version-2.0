import os
import io
import re
import tempfile
import base64
from urllib.parse import urlparse, parse_qs
from datetime import datetime
import pandas as pd
import numpy as np
import joblib
from zipfile import ZipFile
from flask import Flask, render_template, request, jsonify, send_file # type: ignore
from flask_cors import CORS # type: ignore
import google.generativeai as genai # type: ignore
from sklearn.preprocessing import StandardScaler
from sklearn.feature_selection import mutual_info_classif
from skrebate import ReliefF # type: ignore
from tensorflow.keras.models import load_model # type: ignore
import matplotlib # type: ignore
matplotlib.use("Agg")
import matplotlib.pyplot as plt # type: ignore
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Image, Table, TableStyle # type: ignore
from reportlab.lib import colors # type: ignore
from reportlab.lib.pagesizes import A4 # type: ignore
from reportlab.lib.styles import getSampleStyleSheet # type: ignore
from reportlab.lib.units import inch # type: ignore
from google_play_scraper import app as play_app, permissions as play_perms # type: ignore
from db import save_analysis, compute_sha256   # local module

app = Flask(__name__, template_folder="templates", static_folder="static")

CORS(app)

UPLOAD_FOLDER = os.path.join(app.static_folder, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# ==========================================
# CONFIG & MODEL LOADING
# ==========================================
DATASET_PATH = r"C:\Users\hp\Downloads\MAJOR PROJECT-1\dataset\reduced_dataset.csv"

MODEL_PATHS = {
    "RandomForest": r"C:\Users\hp\apk-analyzer-frontend\backend\model1\random_forest.pkl",
    "SVM": r"C:\Users\hp\apk-analyzer-frontend\backend\model1\svm.pkl",
    "LogisticRegression": r"C:\Users\hp\apk-analyzer-frontend\backend\model1\logistic_regression.pkl",
    "GradientBoosting": r"C:\Users\hp\apk-analyzer-frontend\backend\model1\gradient_boosting.pkl",
    "KNN": r"C:\Users\hp\apk-analyzer-frontend\backend\model1\knn.pkl",
    "NaiveBayes": r"C:\Users\hp\apk-analyzer-frontend\backend\model1\naive_bayes.pkl",
    "XGBoost": r"C:\Users\hp\apk-analyzer-frontend\backend\model1\xgboost.pkl",
    "LightGBM": r"C:\Users\hp\apk-analyzer-frontend\backend\model1\lightgbm.pkl",
    "Discriminator": r"C:\Users\hp\apk-analyzer-frontend\backend\models\discriminator_model1.keras"
}

# LOAD DATASET
df = pd.read_csv(DATASET_PATH).dropna(subset=["Label"])

for col in df.columns:
    if df[col].dtype == "object":
        df[col] = pd.factorize(df[col])[0]

df["Label"] = df["Label"].replace({
    "Benign": 1, "Malicious": 0, "malware": 0, "benign": 1
}).astype(int)

X = df.drop(columns=["Label"])
y = df["Label"]
feature_list = list(X.columns)

# FEATURE RANKING
info_gain_scores = mutual_info_classif(X, y)
info_gain_dict = dict(zip(feature_list, info_gain_scores))

relief = ReliefF(n_neighbors=20)
relief.fit(X.values, y.values)
relief_scores = relief.feature_importances_
relief_dict = dict(zip(feature_list, relief_scores))

corr_scores = df.corr()["Label"].abs().drop("Label")
corr_dict = corr_scores.to_dict()

def rank_dict(d):
    return {k: r for r, k in enumerate(sorted(d, key=d.get, reverse=True), 1)}

r1 = rank_dict(info_gain_dict)
r2 = rank_dict(relief_dict)
r3 = rank_dict(corr_dict)
borda_scores = {f: r1[f] + r2[f] + r3[f] for f in feature_list}

# LOAD MODELS
models = {
    "RandomForest": joblib.load(MODEL_PATHS["RandomForest"]),
    "SVM": joblib.load(MODEL_PATHS["SVM"]),
    "LogisticRegression": joblib.load(MODEL_PATHS["LogisticRegression"]),
    "GradientBoosting": joblib.load(MODEL_PATHS["GradientBoosting"]),
    "KNN": joblib.load(MODEL_PATHS["KNN"]),
    "NaiveBayes": joblib.load(MODEL_PATHS["NaiveBayes"]),
    "XGBoost": joblib.load(MODEL_PATHS["XGBoost"]),
    "LightGBM": joblib.load(MODEL_PATHS["LightGBM"]),
    "Discriminator": load_model(MODEL_PATHS["Discriminator"])
}

scaler = StandardScaler().fit(X)

# ==========================================
# CHART HELPERS
# ==========================================
def fig_to_base64():
    buf = io.BytesIO()
    plt.savefig(buf, format="png", dpi=120, bbox_inches="tight")
    plt.close()
    buf.seek(0)
    return base64.b64encode(buf.read()).decode("utf-8")

def apply_cyber_style():
    plt.style.use('dark_background')
    plt.rcParams.update({
        "figure.facecolor": "#0f0f0f", "axes.facecolor": "#0f0f0f",
        "axes.edgecolor": "#00ffff", "grid.color": "#222222",
        "font.family": "sans-serif", "font.size": 10,
        "text.color": "#ffffff", "axes.labelcolor": "#ffffff",
        "axes.spines.top": False, "axes.spines.right": False,
        "axes.titleweight": "bold", "axes.labelpad": 8
    })

apply_cyber_style()

def plot_model_scores(model_scores):
    sorted_scores = dict(sorted(model_scores.items(), key=lambda item: item[1], reverse=True))
    colors = ["#ff4444" if v > 0.7 else "#ffaa00" if v > 0.4 else "#00ff9c" for v in sorted_scores.values()]
    plt.figure(figsize=(7, 4))
    bars = plt.bar(sorted_scores.keys(), sorted_scores.values(), color=colors, edgecolor="white", linewidth=0.5)
    for bar in bars:
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height + 0.02, f'{height:.2f}', 
                 ha='center', va='bottom', color='white', fontsize=9)
    plt.title("Model Individual Confidence", pad=15, color="#00e5ff")
    plt.ylim(0, 1.1)
    plt.xticks(rotation=45, ha='right')
    plt.grid(axis='y', linestyle='--', alpha=0.3)
    return fig_to_base64()

def plot_permission_pie(sizes, labels):
    plt.figure(figsize=(5, 5))
    pie_colors = ["#00ffff", "#ffaa00", "#ff4444"]

    # Guard: matplotlib pie crashes with NaN when total == 0.
    # This happens for obfuscated/packed APKs where no permissions are extractable.
    total = sum(sizes)
    if total == 0:
        # Show a neutral placeholder chart instead of crashing
        ax = plt.gca()
        ax.text(0, 0, "No permissions\nextracted", ha='center', va='center',
                fontsize=13, color='white', fontweight='bold')
        ax.set_xlim(-1, 1)
        ax.set_ylim(-1, 1)
        ax.axis('off')
        plt.title("Permission Breakdown", color="#00e5ff")
        return fig_to_base64()

    wedges, texts, autotexts = plt.pie(sizes, labels=labels, autopct="%1.1f%%", colors=pie_colors,
                                       startangle=140, pctdistance=0.85,
                                       wedgeprops={'width': 0.4, 'edgecolor': '#0f0f0f'})
    plt.setp(autotexts, size=10, weight="bold", color="white")
    plt.setp(texts, size=11, color="#00ffff")
    plt.text(0, 0, f"{total}\nPermissions", ha='center', va='center',
             fontsize=12, color='white', fontweight='bold')
    plt.title("Permission Breakdown", color="#00e5ff")
    return fig_to_base64()

def plot_feature_ranking(score_dict, title):
    items = sorted(score_dict.items(), key=lambda x: x[1], reverse=True)[:10]
    labels = [i[0].split('.')[-1] for i in items]
    values = [i[1] for i in items]
    plt.figure(figsize=(6, 4))
    bars = plt.barh(labels, values, color="#00ffff", alpha=0.8)
    plt.gca().invert_yaxis()
    for bar in bars:
        plt.text(bar.get_width(), bar.get_y() + bar.get_height()/2, f'{bar.get_width():.2f}', 
                 va='center', color='white')
    plt.title(title, color="#00e5ff")
    plt.xlabel("Importance Score")
    plt.tight_layout()
    plt.grid(axis='x', linestyle=':', alpha=0.4)
    return fig_to_base64()

def plot_risk_meter(avg_score):
    fig, ax = plt.subplots(figsize=(6, 1.8))
    ax.axvspan(0, 0.4, color='green', alpha=0.2)
    ax.axvspan(0.4, 0.7, color='orange', alpha=0.2)
    ax.axvspan(0.7, 1, color='red', alpha=0.2)
    ax.barh([0], [avg_score], color="#00ffff")
    ax.set_xlim(0, 1)
    ax.set_yticks([])
    ax.set_title("Risk Meter", color="#00e5ff")
    ax.text(avg_score + 0.02, 0, f"{avg_score:.2f}", va='center', color='white')
    return fig_to_base64()


# PHYSICAL APK ANALYSIS LOGIC
import os
import tempfile
from zipfile import ZipFile
from apkutils2 import APK as APKUTILS # type: ignore

def extract_permissions(apk_path):
    explicit, implicit = set(), set()
    apk_to_parse = apk_path
    temp_base = None


    try:
        with ZipFile(apk_path, 'r') as z:
            if "base.apk" in z.namelist():
                temp_base = tempfile.NamedTemporaryFile(delete=False, suffix=".apk")
                temp_base.write(z.read("base.apk"))
                temp_base.close()
                apk_to_parse = temp_base.name
    except Exception:
        pass

    androguard_ok = False
    try:
       
        from androguard.core.bytecodes.apk import APK as AndroAPK
        a = AndroAPK(apk_to_parse)

        
        for perm in a.get_permissions():
            explicit.add(perm)

        # IMPLICIT
        
        xml_node = a.get_android_manifest_xml()
        if xml_node is not None:
            manifest_text = str(xml_node.toxml()).lower()
            if "camera" in manifest_text:
                implicit.add("android.permission.CAMERA")
            if "location" in manifest_text:
                implicit.add("android.permission.ACCESS_FINE_LOCATION")
            if "mediarecorder" in manifest_text or "audiorecord" in manifest_text or "microphone" in manifest_text:
                implicit.add("android.permission.RECORD_AUDIO")
            if "smsmanager" in manifest_text:
                implicit.add("android.permission.SEND_SMS")
            if "bluetooth" in manifest_text:
                implicit.add("android.permission.BLUETOOTH")
            if "contactscontract" in manifest_text or "contacts" in manifest_text:
                implicit.add("android.permission.READ_CONTACTS")
            if "telephonymanager" in manifest_text:
                implicit.add("android.permission.READ_PHONE_STATE")

        androguard_ok = True

    except Exception as e:
        print("Androguard fast-parse failed, trying apkutils2 fallback:", e)

    # apkutils2 fallback — runs when Androguard could not parse the manifest
    if not androguard_ok:
        try:
            apk = APKUTILS(apk_to_parse)
            m = apk.get_manifest()
            if m and "uses-permission" in m:
                for perm in m["uses-permission"]:
                    p = perm.get("@android:name") or perm.get("@name")
                    if p:
                        explicit.add(p)

            if explicit:
                text = str(m).lower()
                if "camera" in text:    implicit.add("android.permission.CAMERA")
                if "location" in text:  implicit.add("android.permission.ACCESS_FINE_LOCATION")
                if "microphone" in text or "audio" in text: implicit.add("android.permission.RECORD_AUDIO")
                if "bluetooth" in text: implicit.add("android.permission.BLUETOOTH")
        except Exception as e2:
            print("apkutils2 fallback also failed:", e2)

    
        if temp_base and os.path.exists(temp_base.name):
            try:
                os.remove(temp_base.name)
            except Exception:
                pass

    explicit_clean = {p.replace("android.permission.", "") for p in explicit if isinstance(p, str)}
    implicit_clean = {p.replace("android.permission.", "") for p in implicit if isinstance(p, str)}

    return sorted(explicit_clean | implicit_clean), sorted(explicit_clean), sorted(implicit_clean)
def analyze_apk(filepath):
    """
    Entry point for physical APK analysis.
    Delegates to classify_apk which runs the full multi-model pipeline.
    """
    try:
        return classify_apk(filepath)
    except Exception as e:
        raise RuntimeError(f"APK Analysis failed: {str(e)}")
def build_feature_vector(perms):
    normalized = {p.replace("android.permission.", "") for p in perms}
    vec = {f: (1 if f in normalized else 0) for f in feature_list}
    return pd.DataFrame([vec])

APP_TYPE_PERMISSIONS = {
    "Camera": ["CAMERA","RECORD_AUDIO","ACCESS_MEDIA_LOCATION","WRITE_EXTERNAL_STORAGE","READ_EXTERNAL_STORAGE","FOREGROUND_SERVICE","ACCESS_NETWORK_STATE","INTERNET","POST_NOTIFICATIONS","VIBRATE"],
    "SocialMedia": [
    "INTERNET","ACCESS_NETWORK_STATE","ACCESS_WIFI_STATE","ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION",
    "CAMERA","RECORD_AUDIO","READ_CONTACTS","WRITE_CONTACTS","READ_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE",
    "READ_MEDIA_AUDIO","READ_MEDIA_IMAGES","READ_MEDIA_VIDEO","POST_NOTIFICATIONS","VIBRATE","WAKE_LOCK",
    "FOREGROUND_SERVICE","FOREGROUND_SERVICE_CAMERA","FOREGROUND_SERVICE_MICROPHONE","FOREGROUND_SERVICE_LOCATION",
    "FOREGROUND_SERVICE_DATA_SYNC","GET_ACCOUNTS","AUTHENTICATE_ACCOUNTS","USE_CREDENTIALS","MANAGE_ACCOUNTS",
    "READ_PHONE_STATE","READ_PHONE_NUMBERS","READ_PROFILE","SEND_SMS","RECEIVE_SMS","NFC","BLUETOOTH",
    "BLUETOOTH_CONNECT","BLUETOOTH_SCAN","CHANGE_WIFI_STATE","CHANGE_NETWORK_STATE","RECEIVE_BOOT_COMPLETED",
    "AD_ID","REQUEST_INSTALL_PACKAGES","INSTALL_SHORTCUT","UNINSTALL_SHORTCUT",
    "DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION","BIND_GET_INSTALL_REFERRER_SERVICE"
    ],

    "Messaging": ["INTERNET","ACCESS_NETWORK_STATE","READ_CONTACTS","SEND_SMS","RECEIVE_SMS","RECEIVE_MMS","READ_SMS","WRITE_EXTERNAL_STORAGE","READ_EXTERNAL_STORAGE","VIBRATE","POST_NOTIFICATIONS","FOREGROUND_SERVICE","WAKE_LOCK"],
    "Navigation": ["ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","ACCESS_BACKGROUND_LOCATION","INTERNET","ACCESS_NETWORK_STATE","WAKE_LOCK","VIBRATE","FOREGROUND_SERVICE","ACCESS_WIFI_STATE","CHANGE_WIFI_STATE","BLUETOOTH","BLUETOOTH_CONNECT","BLUETOOTH_SCAN"],
    "Finance": ["INTERNET","ACCESS_NETWORK_STATE","USE_BIOMETRIC","USE_FINGERPRINT","RECEIVE_BOOT_COMPLETED","REQUEST_IGNORE_BATTERY_OPTIMIZATIONS","WAKE_LOCK","WRITE_EXTERNAL_STORAGE","READ_EXTERNAL_STORAGE","POST_NOTIFICATIONS","FOREGROUND_SERVICE","RECEIVE","BIND_GET_INSTALL_REFERRER_SERVICE"],

    "Shopping": ["INTERNET","ACCESS_NETWORK_STATE","ACCESS_WIFI_STATE","GET_ACCOUNTS","AUTHENTICATE_ACCOUNTS","USE_CREDENTIALS","MANAGE_ACCOUNTS","POST_NOTIFICATIONS","READ_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE","MANAGE_EXTERNAL_STORAGE","FOREGROUND_SERVICE","ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","CAMERA","RECORD_AUDIO","REQUEST_INSTALL_PACKAGES","REQUEST_DELETE_PACKAGES","DELETE_PACKAGES","RECEIVE_BOOT_COMPLETED","WAKE_LOCK",
                 "AD_ID","COM.GOOGLE.ANDROID.C2DM.PERMISSION.RECEIVE","BIND_GET_INSTALL_REFERRER_SERVICE","QUERY_ALL_PACKAGES","PACKAGE_USAGE_STATS","INSTALL_PACKAGES","GET_PACKAGE_SIZE"],

    "HealthFitness": ["INTERNET","ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","BODY_SENSORS","ACTIVITY_RECOGNITION","FOREGROUND_SERVICE","VIBRATE","POST_NOTIFICATIONS","BLUETOOTH_CONNECT","WAKE_LOCK"],
    "Game":["INTERNET","ACCESS_NETWORK_STATE","ACCESS_WIFI_STATE","CHANGE_WIFI_STATE","READ_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE","VIBRATE","WAKE_LOCK","FOREGROUND_SERVICE","BILLING","COM.ANDROID.VENDING.BILLING","C2D_MESSAGE","RECEIVE","REGISTRATION","COM.GOOGLE.ANDROID.C2DM.PERMISSION.RECEIVE","BIND_GET_INSTALL_REFERRER_SERVICE","GET_ACCOUNTS","ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","POST_NOTIFICATIONS"],

    "Utility": ["INTERNET","ACCESS_NETWORK_STATE","WRITE_EXTERNAL_STORAGE","READ_EXTERNAL_STORAGE","REQUEST_INSTALL_PACKAGES","FOREGROUND_SERVICE","RECEIVE_BOOT_COMPLETED","WAKE_LOCK","POST_NOTIFICATIONS","ACCESS_WIFI_STATE"],
    "MusicAudio": [ "INTERNET", "ACCESS_NETWORK_STATE", "ACCESS_WIFI_STATE", "NEARBY_WIFI_DEVICES", "BLUETOOTH", "BLUETOOTH_ADMIN", "BLUETOOTH_CONNECT", "BLUETOOTH_SCAN", "BLUETOOTH_ADVERTISE", "RECORD_AUDIO", "READ_MEDIA_AUDIO", "MODIFY_AUDIO_SETTINGS", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "FOREGROUND_SERVICE", "FOREGROUND_SERVICE_MEDIA_PLAYBACK", "FOREGROUND_SERVICE_DATA_SYNC", "FOREGROUND_SERVICE_CONNECTED_DEVICE", "POST_NOTIFICATIONS", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "WAKE_LOCK", "VIBRATE", "RECEIVE_BOOT_COMPLETED", "GET_ACCOUNTS", "USE_CREDENTIALS", "BILLING", "COM.ANDROID.VENDING.BILLING", "AD_ID", "C2D_MESSAGE", "COM.GOOGLE.ANDROID.C2DM.PERMISSION.RECEIVE", "BIND_GET_INSTALL_REFERRER_SERVICE", "READ_PHONE_STATE", "READ_GSERVICES", "NFC" ],
    "VideoStreaming": [
    "INTERNET","ACCESS_NETWORK_STATE","ACCESS_WIFI_STATE","READ_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE",
    "ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","BLUETOOTH","RECORD_AUDIO","CAMERA",
    "POST_NOTIFICATIONS","WAKE_LOCK","VIBRATE","FOREGROUND_SERVICE","FOREGROUND_SERVICE_MEDIA_PLAYBACK",
    "FOREGROUND_SERVICE_DATA_SYNC","RECEIVE_BOOT_COMPLETED","REQUEST_INSTALL_PACKAGES","REQUEST_DELETE_PACKAGES",
    "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS","SYSTEM_ALERT_WINDOW","ACCESS_ALL_DOWNLOADS","AD_ID",
    "ACCESS_ADSERVICES_AD_ID","ACCESS_ADSERVICES_ATTRIBUTION","ACCESS_ADSERVICES_TOPICS",
    "COM.GOOGLE.ANDROID.C2DM.PERMISSION.RECEIVE","BIND_GET_INSTALL_REFERRER_SERVICE","INSTALL_SHORTCUT",
    "DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
],

    "Productivity": ["INTERNET","ACCESS_NETWORK_STATE","READ_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE","CAMERA","RECORD_AUDIO","READ_CALENDAR","WRITE_CALENDAR","POST_NOTIFICATIONS","FOREGROUND_SERVICE","WAKE_LOCK","VIBRATE"],
    "SmartHome": ["INTERNET","ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","BLUETOOTH","BLUETOOTH_ADMIN","BLUETOOTH_CONNECT","BLUETOOTH_SCAN","ACCESS_WIFI_STATE","CHANGE_WIFI_STATE","CAMERA","RECORD_AUDIO","FOREGROUND_SERVICE","WAKE_LOCK","POST_NOTIFICATIONS"],
    "SystemAdmin": ["INTERNET","ACCESS_NETWORK_STATE","RECEIVE_BOOT_COMPLETED","WAKE_LOCK","REQUEST_DELETE_PACKAGES","PACKAGE_USAGE_STATS","WRITE_SETTINGS","SYSTEM_ALERT_WINDOW","POST_NOTIFICATIONS"],
    "Travel": ["INTERNET","ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","ACCESS_BACKGROUND_LOCATION","POST_NOTIFICATIONS","ACCESS_NETWORK_STATE","WAKE_LOCK","VIBRATE","FOREGROUND_SERVICE"],
    "FoodDelivery": ["ACCESS_NETWORK_STATE","ACCESS_WIFI_STATE","AUTHENTICATE_ACCOUNTS","CAMERA","CHANGE_WIFI_MULTICAST_STATE","FOREGROUND_SERVICE","GET_ACCOUNTS","INSTALL_PACKAGES","INTERNET","MANAGE_ACCOUNTS","QUERY_ALL_PACKAGES","READ_EXTERNAL_STORAGE","READ_SYNC_SETTINGS","READ_SYNC_STATS","RECEIVE_BOOT_COMPLETED","REQUEST_DELETE_PACKAGES","REQUEST_INSTALL_PACKAGES","USE_CREDENTIALS","WAKE_LOCK","WRITE_EXTERNAL_STORAGE","WRITE_SYNC_SETTINGS","com.android.launcher.permission.INSTALL_SHORTCUT","com.google.android.c2dm.permission.RECEIVE","com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE","com.google.android.gms.permission.AD_ID","RECEIVE"],
    "Spyware": [
        "ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION", "ACCESS_NOTIFICATION_POLICY", 
        "ACCESS_SUPERUSER", "BIND_ACCESSIBILITY_SERVICE", "CALL_PHONE", "CAMERA", 
        "CAPTURE_AUDIO_OUTPUT", "CHANGE_NETWORK_STATE", "CHANGE_WIFI_STATE", "INTERNET", 
        "READ_CALENDAR", "READ_CALL_LOG", "READ_CLIPBOARD", "READ_CONTACTS", 
        "READ_EXTERNAL_STORAGE", "READ_PHONE_STATE", "READ_SMS", "RECEIVE_BOOT_COMPLETED", 
        "RECORD_AUDIO", "REQUEST_INSTALL_PACKAGES", "SEND_SMS", "SYSTEM_ALERT_WINDOW", 
        "WRITE_CALENDAR", "WRITE_EXTERNAL_STORAGE", "WRITE_SETTINGS"
    ],
    
    "Malware": [
        "ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION", "ACCESS_NETWORK_STATE", 
        "ACCESS_SUPERUSER", "BIND_ACCESSIBILITY_SERVICE", "CALL_PHONE", "CAMERA", 
        "CHANGE_WIFI_STATE", "GET_ACCOUNTS", "INTERNET", "MANAGE_EXTERNAL_STORAGE", 
        "READ_CALL_LOG", "READ_CLIPBOARD", "READ_CONTACTS", "READ_EXTERNAL_STORAGE", 
        "READ_PHONE_STATE", "READ_SMS", "RECEIVE_BOOT_COMPLETED", "RECORD_AUDIO", 
        "REQUEST_INSTALL_PACKAGES", "SEND_SMS", "SET_WALLPAPER", "SYSTEM_ALERT_WINDOW", 
        "WRITE_EXTERNAL_STORAGE", "WRITE_SETTINGS"
    ]
}

def classify_app_type(permissions):
    short = {p.split(".")[-1].upper() for p in permissions}
    best_type, best_score = "Unknown", 0
    for cat, perms in APP_TYPE_PERMISSIONS.items():
        score = len(short.intersection(perms))
        if score > best_score:
            best_type, best_score = cat, score
    return best_type

def analyze_permission_legitimacy(app_type, permissions):
    short = {p.split(".")[-1].upper() for p in permissions}
    allowed = set(APP_TYPE_PERMISSIONS.get(app_type, []))
    excessive = list(short - allowed)
    return {
        "AppType": app_type,
        "ExcessivePermissions": excessive,
        "LegitUsage": len(excessive) == 0
    }

def classify_apk(apk_path):
    permissions, explicit_p, implicit_p = extract_permissions(apk_path)
    app_type = classify_app_type(permissions)
    legit = analyze_permission_legitimacy(app_type, permissions)

    X_test = build_feature_vector(permissions)
    model_scores = {}

    for name, model in models.items():
        df_model = X_test.reindex(columns=feature_list, fill_value=0)
        try:
            if name == "Discriminator":
                proba = float(model.predict(scaler.transform(df_model), verbose=0)[0][0])
            elif hasattr(model, "predict_proba"):
                proba = model.predict_proba(df_model)[0][1]
            else:
                proba = float(model.predict(df_model)[0])
        except:
            proba = 0.0
        model_scores[name] = round(float(proba), 4)

    avg_score = sum(model_scores.values()) / len(model_scores) if model_scores else 0.0

    
    if not permissions:
        avg_score = max(avg_score, 0.85)

    danger_scores = {}
    for perm in permissions:
        short = perm.replace("android.permission.", "").upper()
        ig = info_gain_dict.get(short, 0)
        rf = relief_dict.get(short, 0)
        co = corr_dict.get(short, 0)
        danger_scores[short] = ig * 0.5 + rf * 0.3 + co * 0.2

    if danger_scores:
        max_val = max(danger_scores.values())
        danger_scores = {k: v / max_val for k, v in danger_scores.items()} if max_val > 0 else {k: 0.0 for k in danger_scores}

    top5_risky = sorted(danger_scores.items(), key=lambda x: x[1], reverse=True)[:5]
    if not top5_risky:
        top5_risky = [("Hidden/Obfuscated Manifest", 1.0)]

    LOW, MID = 0.4, 0.7
    TRUSTED = ["whatsapp", "instagram", "facebook", "telegram", "snapchat", "google", "youtube"]
    apk_lower = os.path.basename(apk_path).lower()

    if not permissions:
        # Obfuscated APK with no readable manifest — treat as suspicious
        verdict, label = "Suspicious [Obfuscated/Packed]", "dangerous"
    elif app_type in ["Spyware", "Malware"]:
        verdict, label = f"Malicious [{app_type}]", "dangerous"
    elif legit["LegitUsage"] and avg_score < LOW:
        verdict, label = "Benign", "safe"
    elif any(t in apk_lower for t in TRUSTED) and avg_score < MID:
        verdict, label = "Benign", "safe"
    elif legit["LegitUsage"] and avg_score >= LOW:
        verdict, label = "Benign but Permission-Heavy", "safe"
    elif not legit["LegitUsage"] and avg_score < LOW:
        verdict, label = "Benign but Over-Permissioned [manually check permissions]", "safe"
    elif avg_score < MID:
        verdict, label = "Greyware: Potentially Unwanted", "dangerous"
    else:
        verdict, label = "Malicious", "dangerous"

    return {
        "permissions": permissions,
        "explicit_permissions": explicit_p,
        "implicit_permissions": implicit_p,
        "app_type": app_type,
        "excessive_permissions": legit["ExcessivePermissions"],
        "model_scores": model_scores,
        "average_score": round(avg_score, 3),
        "threat_score": round(avg_score, 3),
        "verdict": verdict,
        "label": label,
        "charts": {
            "model_scores": plot_model_scores(model_scores),
            "permission_pie": plot_permission_pie([len(explicit_p), len(implicit_p), len(legit["ExcessivePermissions"])], ["Explicit", "Implicit", "Excessive"]),
            "risk_meter": plot_risk_meter(avg_score)
        },
        "feature_selection": {
            "info_gain": plot_feature_ranking(info_gain_dict, "Info Gain Ranking"),
            "relief_f": plot_feature_ranking(relief_dict, "ReliefF Ranking"),
            "borda_count": plot_feature_ranking(borda_scores, "Borda Count Ranking")
        },
        "top_risky_permissions": top5_risky
    }



# PLAY STORE - ANDROID MANIFEST TRANSLATOR

PLAYSTORE_PERMISSION_MAP = {

    # Contacts
    "read your contacts": "android.permission.READ_CONTACTS",
    "modify your contacts": "android.permission.WRITE_CONTACTS",
    "find accounts on the device": "android.permission.GET_ACCOUNTS",
    "read sync contacts": "android.permission.READ_SYNC_SETTINGS",
    "write sync contacts": "android.permission.WRITE_SYNC_SETTINGS",

    # Location
    "approximate location (network-based)": "android.permission.ACCESS_COARSE_LOCATION",
    "precise location (gps and network-based)": "android.permission.ACCESS_FINE_LOCATION",
    "access background location": "android.permission.ACCESS_BACKGROUND_LOCATION",
    "access extra location commands": "android.permission.ACCESS_LOCATION_EXTRA_COMMANDS",
    "mock location sources": "android.permission.ACCESS_MOCK_LOCATION",

    # Camera
    "take pictures and videos": "android.permission.CAMERA",
    "capture video output": "android.permission.CAPTURE_VIDEO_OUTPUT",
    "capture secure video output": "android.permission.CAPTURE_SECURE_VIDEO_OUTPUT",

    # Microphone
    "record audio": "android.permission.RECORD_AUDIO",
    "capture audio output": "android.permission.CAPTURE_AUDIO_OUTPUT",

    # Phone
    "read phone status and identity": "android.permission.READ_PHONE_STATE",
    "directly call phone numbers": "android.permission.CALL_PHONE",
    "read call log": "android.permission.READ_CALL_LOG",
    "write call log": "android.permission.WRITE_CALL_LOG",
    "add voicemail": "com.android.voicemail.permission.ADD_VOICEMAIL",
    "use sip": "android.permission.USE_SIP",
    "process outgoing calls": "android.permission.PROCESS_OUTGOING_CALLS",
    "answer phone calls": "android.permission.ANSWER_PHONE_CALLS",
    "read phone numbers": "android.permission.READ_PHONE_NUMBERS",

    # SMS
    "read your text messages (sms or mms)": "android.permission.READ_SMS",
    "receive text messages (sms)": "android.permission.RECEIVE_SMS",
    "send sms messages": "android.permission.SEND_SMS",
    "receive mms": "android.permission.RECEIVE_MMS",
    "receive wap push": "android.permission.RECEIVE_WAP_PUSH",
    "send wap push received": "android.permission.BROADCAST_WAP_PUSH",

    # Storage
    "read the contents of your usb storage": "android.permission.READ_EXTERNAL_STORAGE",
    "modify or delete the contents of your usb storage": "android.permission.WRITE_EXTERNAL_STORAGE",
    "access media location": "android.permission.ACCESS_MEDIA_LOCATION",
    "manage external storage": "android.permission.MANAGE_EXTERNAL_STORAGE",
    "mount and unmount file systems": "android.permission.MOUNT_UNMOUNT_FILESYSTEMS",
    "format external storage": "android.permission.FORMAT_EXTERNAL_STORAGE",
    "read logs": "android.permission.READ_LOGS",

    # Network
    "view network connections": "android.permission.ACCESS_NETWORK_STATE",
    "full network access": "android.permission.INTERNET",
    "change network connectivity": "android.permission.CHANGE_NETWORK_STATE",
    "connect and disconnect from wi-fi": "android.permission.CHANGE_WIFI_STATE",
    "view wi-fi connections": "android.permission.ACCESS_WIFI_STATE",
    "create wifi connections": "android.permission.CHANGE_WIFI_MULTICAST_STATE",
    "download files without notification": "android.permission.DOWNLOAD_WITHOUT_NOTIFICATION",

    # Bluetooth
    "pair with bluetooth devices": "android.permission.BLUETOOTH",
    "access bluetooth settings": "android.permission.BLUETOOTH_ADMIN",
    "connect to bluetooth devices": "android.permission.BLUETOOTH_CONNECT",
    "scan for bluetooth devices": "android.permission.BLUETOOTH_SCAN",
    "advertise bluetooth devices": "android.permission.BLUETOOTH_ADVERTISE",

    # NFC
    "control near field communication": "android.permission.NFC",
    "communicate via nfc": "android.permission.NFC_TRANSACTION_EVENT",

    # System
    "prevent device from sleeping": "android.permission.WAKE_LOCK",
    "run at startup": "android.permission.RECEIVE_BOOT_COMPLETED",
    "control vibration": "android.permission.VIBRATE",
    "draw over other apps": "android.permission.SYSTEM_ALERT_WINDOW",
    "modify system settings": "android.permission.WRITE_SETTINGS",
    "change your audio settings": "android.permission.MODIFY_AUDIO_SETTINGS",
    "read google service configuration": "com.google.android.providers.gsf.permission.READ_GSERVICES",
    "measure app storage space": "android.permission.GET_PACKAGE_SIZE",
    "retrieve running apps": "android.permission.GET_TASKS",
    "reorder running apps": "android.permission.REORDER_TASKS",
    "close other apps": "android.permission.KILL_BACKGROUND_PROCESSES",
    "expand status bar": "android.permission.EXPAND_STATUS_BAR",
    "set wallpaper": "android.permission.SET_WALLPAPER",
    "set wallpaper hints": "android.permission.SET_WALLPAPER_HINTS",

    # Calendar
    "read calendar events": "android.permission.READ_CALENDAR",
    "write calendar events": "android.permission.WRITE_CALENDAR",

    # Sensors
    "access body sensors": "android.permission.BODY_SENSORS",
    "activity recognition": "android.permission.ACTIVITY_RECOGNITION",
    "access accelerometer": "android.permission.BODY_SENSORS",
    "access step counter": "android.permission.ACTIVITY_RECOGNITION",

    # Accounts
    "add or remove accounts": "android.permission.MANAGE_ACCOUNTS",
    "use accounts on the device": "android.permission.GET_ACCOUNTS",
    "create accounts and set passwords": "android.permission.ACCOUNT_MANAGER",

    # Shortcuts
    "install shortcuts": "com.android.launcher.permission.INSTALL_SHORTCUT",
    "uninstall shortcuts": "com.android.launcher.permission.UNINSTALL_SHORTCUT",

    # Package / Apps
    "query installed apps": "android.permission.QUERY_ALL_PACKAGES",
    "install packages": "android.permission.REQUEST_INSTALL_PACKAGES",
    "delete packages": "android.permission.DELETE_PACKAGES",

    # Alarm / Notifications
    "set alarm": "com.android.alarm.permission.SET_ALARM",
    "post notifications": "android.permission.POST_NOTIFICATIONS",

    # Biometrics
    "use fingerprint": "android.permission.USE_FINGERPRINT",
    "use biometrics": "android.permission.USE_BIOMETRIC"
}

def translate_playstore_permissions(play_perms_dict):
    translated_perms = set()
    raw_display_perms = []
    
    for cat, perms_list in play_perms_dict.items():
        for p in perms_list:
            raw_display_perms.append(f"[{cat}] {p}")
            p_lower = p.lower().strip()
            
            # 1. Exact Match Mapping
            if p_lower in PLAYSTORE_PERMISSION_MAP:
                translated_perms.add(PLAYSTORE_PERMISSION_MAP[p_lower])
            # 2. Fuzzy Keyword Fallbacks (for updates in Play Store text)
            else:
                if "location" in p_lower: translated_perms.add("android.permission.ACCESS_FINE_LOCATION")
                elif "camera" in p_lower or "pictures" in p_lower: translated_perms.add("android.permission.CAMERA")
                elif "audio" in p_lower or "microphone" in p_lower: translated_perms.add("android.permission.RECORD_AUDIO")
                elif "sms" in p_lower: translated_perms.add("android.permission.READ_SMS")
                elif "storage" in p_lower or "sd card" in p_lower: translated_perms.add("android.permission.WRITE_EXTERNAL_STORAGE")
                elif "network access" in p_lower or "internet" in p_lower: translated_perms.add("android.permission.INTERNET")
                elif "contacts" in p_lower: translated_perms.add("android.permission.READ_CONTACTS")
                elif "accounts" in p_lower: translated_perms.add("android.permission.GET_ACCOUNTS")
                
    # Ensure INTERNET is practically always there if they have network access
    if "android.permission.ACCESS_NETWORK_STATE" in translated_perms:
        translated_perms.add("android.permission.INTERNET")

    return list(translated_perms), raw_display_perms



# PLAY STORE URL ANALYSIS LOGIC

from urllib.parse import urlparse, parse_qs
from google_play_scraper import app as play_app # type: ignore
from datetime import datetime

def get_package_from_url(url):
    parsed = urlparse(url)
    return parse_qs(parsed.query).get("id", [None])[0]


def classify_playstore_url(url):
    # Catch event URLs
    if "eventdetails" in url.lower():
        raise ValueError(
            "You provided an Event URL. Please navigate to the main App page and copy the URL containing '?id=...'"
        )

    pkg_id = get_package_from_url(url)
    if not pkg_id:
        raise ValueError("Invalid URL format. Could not extract the package ID.")

    try:
        app_info = play_app(pkg_id, lang="en", country="us")
    except Exception as e:
        raise ValueError(f"Could not fetch data from Play Store for {pkg_id}. {e}")


   
    # Extract Meta
    genre = app_info.get('genre', 'Unknown')
    rating = app_info.get('score', 0.0) or 0.0
    reviews_count = app_info.get('reviews', 0) or 0
    installs_clean = int(''.join(filter(str.isdigit, str(app_info.get('installs', '0')))) or 0)

    developer = app_info.get('developer', 'Unknown')
    developer_email = app_info.get('developerEmail', '')
    developer_website = app_info.get('developerWebsite', '')

    content_rating = app_info.get('contentRating', 'Unknown')
    privacy_policy = app_info.get('privacyPolicy', None)

    released = app_info.get('released', '')
    updated = app_info.get('updated', '')
    genre = app_info.get("genre", "Unknown")

    # Map raw Play Store genre strings → internal APP_TYPE_PERMISSIONS keys.
    # Without this, genres like "Food & Drink" never match any key, making every
    # permission appear "excessive" and corrupting the verdict.
    GENRE_MAP = {
        "social":        "SocialMedia",
        "communication": "Messaging",
        "maps":          "Navigation",
        "navigation":    "Navigation",
        "finance":       "Finance",
        "banking":       "Finance",
        "shopping":      "Shopping",
        "health":        "HealthFitness",
        "fitness":       "HealthFitness",
        "game":          "Game",
        "casual":        "Game",
        "puzzle":        "Game",
        "action":        "Game",
        "arcade":        "Game",
        "music":         "MusicAudio",
        "audio":         "MusicAudio",
        "video":         "VideoStreaming",
        "entertainment": "VideoStreaming",
        "productivity":  "Productivity",
        "tools":         "Utility",
        "utility":       "Utility",
        "smart":         "SmartHome",
        "home":          "SmartHome",
        "travel":        "Travel",
        "food":          "FoodDelivery",
        "dining":        "FoodDelivery",
        "camera":        "Camera",
        "photography":   "Camera",
        "business":      "Productivity",
        "education":     "Productivity",
    }
    genre_lower = genre.lower()
    app_type = next(
        (v for k, v in GENRE_MAP.items() if k in genre_lower),
        "Utility"   # safe default — has a broad allowed-permission set
    )
    # Convert dates → app age
    def get_days_old(date_str):
        try:
            d = datetime.strptime(date_str, "%b %d, %Y")
            return (datetime.now() - d).days
        except:
            return 0

    app_age_days = get_days_old(released)
    last_update_days = get_days_old(updated)

    # Derived features
    has_privacy_policy = privacy_policy is not None
    has_email = developer_email != ''
    has_website = developer_website != ''

    # If you scraped developer apps count
    developer_app_count = app_info.get('developerApps', 1)

    # 2. Fetch and Translate Permissions
    try:
        p_dict = play_perms(pkg_id, lang='en', country='us')
        translated_perms, display_perms = translate_playstore_permissions(p_dict)
    except:
        translated_perms, display_perms = [], ["Could not fetch Play Store permissions"]

    # 3. GET REAL MODEL SCORES
    model_scores = {}
    if translated_perms:
        X_test = build_feature_vector(translated_perms)
        for name, model in models.items():
            df_model = X_test.reindex(columns=feature_list, fill_value=0)
            try:
                if name == "Discriminator":
                    proba = float(model.predict(scaler.transform(df_model), verbose=0)[0][0])
                elif hasattr(model, "predict_proba"):
                    proba = model.predict_proba(df_model)[0][1]
                else:
                    proba = float(model.predict(df_model)[0])
            except:
                proba = 0.0
            model_scores[name] = round(float(proba), 4)
    else:
        # Fallback to 0 if no permissions could be extracted
        model_scores = {name: 0.0 for name in models.keys()}

    avg_ml_score = sum(model_scores.values()) / len(model_scores) if model_scores else 0.0

    # 4. OSINT / Metadata Reputation Risk Logic

    rep_score = 0.5  # default medium risk

    # Install count + Rating
    if installs_clean > 10000000 and rating >= 4.2:
        rep_score = 0.05

    elif installs_clean > 1000000 and rating >= 4.0:
        rep_score = 0.1

    elif installs_clean > 500000 and rating >= 3.8:
        rep_score = 0.2

    elif installs_clean > 100000 and rating >= 3.5:
        rep_score = 0.3

    elif installs_clean > 50000 and rating >= 3.2:
        rep_score = 0.4

    elif installs_clean < 10000 and rating < 3.5:
        rep_score = 0.8

    elif installs_clean < 5000 and rating < 3.0:
        rep_score = 0.9

    elif installs_clean < 1000:
        rep_score = 0.95

    # Reviews count
    if reviews_count < 50:
        rep_score += 0.1
    elif reviews_count > 10000:
        rep_score -= 0.05

# App age (days since release)
    if app_age_days < 30:
        rep_score += 0.15
    elif app_age_days > 365:
        rep_score -= 0.05

    # Developer apps count
    if developer_app_count <= 1:
        rep_score += 0.1
    elif developer_app_count >= 10:
        rep_score -= 0.05

    # Contains website / privacy policy
    if not has_privacy_policy:
        rep_score += 0.1

    # Clamp score between 0 and 1
    rep_score = max(0, min(rep_score, 1))
    # Combine ML output and Reputation (weighted 70% ML, 30% Reputation)
    final_threat_score = (avg_ml_score * 0.7) + (rep_score * 0.3)

    # 5. FEATURE SELECTION: Calculate Danger Scores for Translated Perms
    danger_scores = {}
    for perm in translated_perms:
        short = perm.replace("android.permission.", "").upper()
        ig = info_gain_dict.get(short, 0)
        rf = relief_dict.get(short, 0)
        co = corr_dict.get(short, 0)
        danger_scores[short] = ig * 0.5 + rf * 0.3 + co * 0.2

    if danger_scores:
        max_val = max(danger_scores.values())
        danger_scores = {k: v / max_val for k, v in danger_scores.items()} if max_val > 0 else {k: 0.0 for k in danger_scores}
    top5_risky = sorted(danger_scores.items(), key=lambda x: x[1], reverse=True)[:5]
    
    # Check for excessive perms
    legit = analyze_permission_legitimacy(app_type, translated_perms)

    # 6. Verdict Logic
    LOW, MID = 0.4, 0.7
    TRUSTED = ["whatsapp", "instagram", "facebook", "google", "youtube"]
    
    if final_threat_score < 0.2:
     threat_label = "Very Safe"
     verdict = "This application appears to be safe with minimal security risks."

    elif final_threat_score < 0.4:
        threat_label = "Safe"
        verdict = "This application is generally safe but should still be reviewed for permissions."

    elif final_threat_score < 0.6:
        threat_label = "Medium Risk"
        verdict = "This application shows some suspicious indicators. Review recommended."

    elif final_threat_score < 0.8:
        threat_label = "High Risk"
        verdict = "This application shows multiple risk indicators and may be unsafe."

    else:
        threat_label = "Malicious"
        verdict = "This application is likely malicious and should not be installed."

    # Prepare chart inputs
    sizes = [len(translated_perms), 0, len(legit["ExcessivePermissions"])]
    labels_pie = ["Extracted Perms", "Implicit (N/A)", "Excessive"]

    return {
        "permissions": translated_perms,
        "explicit_permissions": translated_perms, # Send translated manifest strings back
        "implicit_permissions": display_perms,    # Send the raw english strings here just to show them to the user
        "app_type": app_type,
        "excessive_permissions": legit["ExcessivePermissions"],
        "model_scores": model_scores,
        "average_score": round(avg_ml_score, 3),
        "threat_score": round(final_threat_score, 3),
        "verdict": verdict,
        "label": threat_label,
        "charts": {
            "model_scores": plot_model_scores(model_scores),
            "permission_pie": plot_permission_pie(sizes, labels_pie),
            "risk_meter": plot_risk_meter(final_threat_score)
        },
        "feature_selection": {
            "info_gain": plot_feature_ranking(info_gain_dict, "Info Gain Ranking"),
            "relief_f": plot_feature_ranking(relief_dict, "ReliefF Ranking"),
            "borda_count": plot_feature_ranking(borda_scores, "Borda Count Ranking")
        },
        "top_risky_permissions": top5_risky if top5_risky else [("No High Risk Perms", 0.0)]
    }

# GEMINI AI

GEMINI_API_KEY = "AIzaSyB95jtYrBdZsa5zFQEw_jzdCywWcomxwKA" # API-Key
genai.configure(api_key=GEMINI_API_KEY)
gemini_model = genai.GenerativeModel("gemini-2.5-flash")

def generate_ai_analysis(result):
    prompt = f"""
                You are a cybersecurity malware analyst.
                Analyze this Android app report.
                Verdict: {result['verdict']}
                Threat Score: {result['threat_score']}
                App Type: {result['app_type']}
                Model Scores: {result['model_scores']}
                Top Risky Permissions: {result['top_risky_permissions']}

                Explain the risk and give a short recommendation. Keep the text normal without bold/italics. Be concise.
                """
    try:
        response = gemini_model.generate_content(prompt)
        return response.text if hasattr(response, "text") else "AI analysis unavailable"
    except Exception as e:
        return f"AI analysis unavailable: {str(e)}"


# ROUTES

@app.route("/")
def index():
    return render_template("index.html")


import os
from werkzeug.utils import secure_filename
from flask import jsonify, request

@app.route("/analyze", methods=["POST"])
def analyze():
    print("FORM:", request.form)
    print("FILES:", request.files)

    playstore_url = request.form.get("playStoreUrl")

    
    if playstore_url:
        try:
            result = classify_playstore_url(playstore_url)
            result["ai_analysis"] = generate_ai_analysis(result)

            # ── DB: store URL tuple (Completed) ────────────────────────
            save_analysis(
                input_type    = "URL",
                source        = playstore_url,
                result        = result,
                status        = "Completed",
                file_hash     = None,
                error_message = None,
            )

            return jsonify(result)

        except Exception as e:
            import traceback
            traceback.print_exc()
            print("PLAYSTORE ERROR:", e)

            # ── DB: store URL tuple (Failed) ───────────────────────────
            save_analysis(
                input_type    = "URL",
                source        = playstore_url,
                result        = None,
                status        = "Failed",
                file_hash     = None,
                error_message = str(e),
            )

            return jsonify({"error": str(e)}), 500

    # ── APK flow ───────────────────────────────────────────────────────
    file = request.files.get("apkFile")
    if not file:
        return jsonify({"error": "No file or Play Store URL provided"}), 400

    temp_dir = "temp"
    os.makedirs(temp_dir, exist_ok=True)
    filename = secure_filename(file.filename)
    filepath = os.path.join(temp_dir, filename)

    try:
        file.save(filepath)
    except Exception as e:
        return jsonify({"error": f"Failed to save file: {str(e)}"}), 500

    # Compute hash immediately after save so we can record it even on failure
    file_hash = compute_sha256(filepath)

    import concurrent.futures
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(analyze_apk, filepath)
            try:
                result = future.result(timeout=120)
            except concurrent.futures.TimeoutError:
                # ── DB: APK timeout tuple (Failed) ─────────────────────
                save_analysis(
                    input_type    = "APK",
                    source        = filename,
                    result        = None,
                    status        = "Failed",
                    file_hash     = file_hash,
                    error_message = "Timeout during feature extraction",
                )
                return jsonify({"error": "APK analysis timed out. The file may be too large or complex."}), 504

        result["ai_analysis"] = generate_ai_analysis(result)

        # ── DB: APK tuple (Completed) ──────────────────────────────────
        save_analysis(
            input_type    = "APK",
            source        = filename,
            result        = result,
            status        = "Completed",
            file_hash     = file_hash,
            error_message = None,
        )

        return jsonify(result)

    except Exception as e:
        import traceback
        traceback.print_exc()

        # ── DB: APK tuple (Failed) ─────────────────────────────────────
        save_analysis(
            input_type    = "APK",
            source        = filename,
            result        = None,
            status        = "Failed",
            file_hash     = file_hash,
            error_message = str(e),
        )

        return jsonify({"error": str(e)}), 500

    finally:
        # Always clean up the temp file
        if os.path.exists(filepath):
            try:
                os.remove(filepath)
            except Exception:
                pass


# ── DB 
from db import get_all_analyses, get_db_stats  # noqa: E402

@app.route("/analyses", methods=["GET"])
def analyses_history():
    """Return the last 100 stored analysis tuples (for history / audit view)."""
    try:
        limit = int(request.args.get("limit", 100))
        records = get_all_analyses(limit=limit)
        return jsonify(records)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/db_stats", methods=["GET"])
def db_stats():
    """Return aggregate counts: total, completed, failed, apk/url breakdown."""
    try:
        return jsonify(get_db_stats())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/download_report", methods=["POST"])
def download_report():
    try:
        data = request.json
        if not data: return "No data provided", 400

        pdf_path = os.path.join(tempfile.gettempdir(), "apk_analysis_report.pdf")
        styles = getSampleStyleSheet()
        doc = SimpleDocTemplate(pdf_path, pagesize=A4)
        story = []

        story.append(Paragraph("<b>Android Analysis Report</b>", styles["Title"]))
        story.append(Spacer(1, 12))
        story.append(Paragraph(f"<b>Verdict:</b> {data['verdict']}", styles["Normal"]))
        story.append(Paragraph(f"<b>Label:</b> {data['label']}", styles["Normal"]))
        story.append(Paragraph(f"<b>Threat Score:</b> {round(data['threat_score'],3)}", styles["Normal"]))
        story.append(Spacer(1, 16))

        if "ai_analysis" in data:
            story.append(Paragraph("<b>AI Security Analysis</b>", styles["Heading2"]))
            story.append(Paragraph(data["ai_analysis"], styles["Normal"]))
            story.append(Spacer(1, 20))

        story.append(Paragraph("<b>Top Risky Metrics</b>", styles["Heading2"]))
        risky = data.get("top_risky_permissions", [])

        if risky:
            table_data = [["Metric / Permission", "Score"]]
            for perm, score in risky: table_data.append([perm, round(score, 3)])
            table = Table(table_data, colWidths=[3*inch, 1.5*inch])
            table.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (-1,0), colors.cyan),
                ("TEXTCOLOR", (0,0), (-1,0), colors.black),
                ("BACKGROUND", (0,1), (-1,-1), colors.darkgray),
                ("TEXTCOLOR", (0,1), (-1,-1), colors.white),
                ("GRID", (0,0), (-1,-1), 1, colors.white),
                ("FONTNAME", (0,0), (-1,-1), "Helvetica-Bold"),
            ]))
            story.append(table)
        else:
            story.append(Paragraph("No risky metrics detected.", styles["Normal"]))

        story.append(Spacer(1, 20))

        def decode_and_save(base64_str, filename):
            img_path = os.path.join(tempfile.gettempdir(), filename)
            with open(img_path, "wb") as f: f.write(base64.b64decode(base64_str))
            return img_path

        if "charts" in data:
            model_chart_path = decode_and_save(data["charts"]["model_scores"], "model_chart.png")
            story.append(Paragraph("<b>Confidence Scores</b>", styles["Heading2"]))
            story.append(Image(model_chart_path, width=400, height=250))
            story.append(Spacer(1, 20))

            pie_chart_path = decode_and_save(data["charts"]["permission_pie"], "pie_chart.png")
            story.append(Paragraph("<b>Distribution</b>", styles["Heading2"]))
            story.append(Image(pie_chart_path, width=350, height=250))
            story.append(Spacer(1, 20))

            risk_chart_path = decode_and_save(data["charts"]["risk_meter"], "risk_chart.png")
            story.append(Paragraph("<b>Risk Meter</b>", styles["Heading2"]))
            story.append(Image(risk_chart_path, width=400, height=120))
            story.append(Spacer(1, 20))

        doc.build(story)
        return send_file(pdf_path, as_attachment=True, download_name="analysis_report.pdf", mimetype="application/pdf")

    except Exception as e:
        return str(e), 500

if __name__ == "__main__":
    app.run(debug=True, threaded=True)