

import hashlib
import json
import os
from datetime import datetime, timezone

from pymongo import MongoClient, DESCENDING
from pymongo.errors import DuplicateKeyError, ConnectionFailure



MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017")
DB_NAME   = "apk_analyzer"
COL_NAME  = "analyses"

_client: MongoClient | None = None
_col = None


def _get_col():
    """Lazy-init: connect once, reuse the collection handle."""
    global _client, _col
    if _col is None:
        _client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
        _client.admin.command("ping")         
        db   = _client[DB_NAME]
        _col = db[COL_NAME]
        _ensure_indexes(_col)
    return _col


def _ensure_indexes(col):
    """
    Create the uniqueness constraints described in the spec:
      • file_hash  (unique, sparse) — deduplicates APK re-submissions
      • source     (unique, sparse) — deduplicates URL re-submissions
      • created_at (descending)     — speeds up history queries
    Sparse indexes skip NULL/missing documents, so both constraints
    can coexist without conflicting.
    """
    col.create_index("file_hash", unique=True, sparse=True,
                     name="unique_file_hash")
    col.create_index("source",    unique=True, sparse=True,
                     name="unique_source")
    col.create_index([("created_at", DESCENDING)],
                     name="idx_created_at")




def compute_sha256(filepath: str) -> str | None:
    """Return the SHA-256 hex digest of a file, or None on error."""
    try:
        h = hashlib.sha256()
        with open(filepath, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def _build_tuple(
    input_type: str,           
    source: str,               
    file_hash: str | None,     
    result: dict | None,       
    status: str,               
    error_message: str | None = None,
) -> dict:
    """
    Assemble the canonical tuple document from raw inputs.
    Fields that cannot be derived are stored as None (→ MongoDB null).
    """
    features         = None
    classification_score = None
    classification_label = None

    if result is not None:
        
        feat_payload: dict = {}

        perms = result.get("permissions") or result.get("explicit_permissions")
        if perms:
            feat_payload["permissions"] = perms

        model_scores = result.get("model_scores")
        if model_scores:
            feat_payload["model_scores"] = model_scores

        app_type = result.get("app_type")
        if app_type:
            feat_payload["app_type"] = app_type

        avg_score = result.get("average_score")
        if avg_score is not None:
            feat_payload["average_score"] = avg_score

        top_risky = result.get("top_risky_permissions")
        if top_risky:
           
            feat_payload["top_risky_permissions"] = [
                {"permission": p, "score": round(float(s), 6)}
                for p, s in top_risky
            ]

        features = json.dumps(feat_payload, default=str) if feat_payload else None

       
        threat_score = result.get("threat_score")
        if threat_score is not None:
            classification_score = round(float(threat_score), 6)

        label = result.get("label", "")
        
        label_lower = str(label).lower()
        if any(w in label_lower for w in ("malicious", "dangerous", "malware",
                                          "spyware", "high risk")):
            classification_label = "Malicious"
        elif any(w in label_lower for w in ("benign", "safe", "very safe",
                                             "medium risk")):
            classification_label = "Benign"
        else:
            classification_label = label  

    return {
       
        "input_type":            input_type,
        "source":                source,
        "file_hash":             file_hash,
        "features":              features,
        "classification_score":  classification_score,
        "classification_label":  classification_label,
        "processing_status":     status,
        "error_message":         error_message,
        "created_at":            datetime.now(timezone.utc),
    }




def save_analysis(
    input_type: str,
    source: str,
    result: dict | None,
    status: str,
    file_hash: str | None = None,
    error_message: str | None = None,
) -> str | None:
   
    try:
        col = _get_col()
        doc = _build_tuple(input_type, source, file_hash,
                           result, status, error_message)
        inserted = col.insert_one(doc)
        print(f"[DB] Saved analysis → _id={inserted.inserted_id}  "
              f"type={input_type}  status={status}")
        return str(inserted.inserted_id)

    except DuplicateKeyError:
        print(f"[DB] Duplicate skipped — {input_type} '{source}' already stored.")
        return None

    except ConnectionFailure as exc:
        print(f"[DB] MongoDB connection failed: {exc}")
        return None

    except Exception as exc:
        print(f"[DB] Unexpected error in save_analysis: {exc}")
        return None


def get_all_analyses(limit: int = 100) -> list[dict]:
    """
    Return the most recent `limit` analysis records as plain dicts,
    with _id converted to a string for JSON serialisation.
    """
    try:
        col   = _get_col()
        docs  = col.find({}, {"_id": 1, "input_type": 1, "source": 1,
                               "file_hash": 1, "classification_score": 1,
                               "classification_label": 1,
                               "processing_status": 1, "created_at": 1}) \
                   .sort("created_at", DESCENDING) \
                   .limit(limit)
        return [_serialise(d) for d in docs]
    except Exception as exc:
        print(f"[DB] get_all_analyses error: {exc}")
        return []


def get_analysis_by_hash(file_hash: str) -> dict | None:
    """Look up an APK record by its SHA-256 hash."""
    try:
        col = _get_col()
        doc = col.find_one({"file_hash": file_hash})
        return _serialise(doc) if doc else None
    except Exception as exc:
        print(f"[DB] get_analysis_by_hash error: {exc}")
        return None


def get_analysis_by_source(source: str) -> dict | None:
    """Look up a URL record by its Play Store URL."""
    try:
        col = _get_col()
        doc = col.find_one({"source": source})
        return _serialise(doc) if doc else None
    except Exception as exc:
        print(f"[DB] get_analysis_by_source error: {exc}")
        return None


def get_db_stats() -> dict:
    """Return aggregate counts useful for the dashboard."""
    try:
        col = _get_col()
        pipeline = [
            {"$group": {
                "_id": "$processing_status",
                "count": {"$sum": 1}
            }}
        ]
        status_counts = {d["_id"]: d["count"] for d in col.aggregate(pipeline)}
        return {
            "total":     col.count_documents({}),
            "completed": status_counts.get("Completed", 0),
            "failed":    status_counts.get("Failed", 0),
            "pending":   status_counts.get("Pending", 0),
            "apk_count": col.count_documents({"input_type": "APK"}),
            "url_count": col.count_documents({"input_type": "URL"}),
        }
    except Exception as exc:
        print(f"[DB] get_db_stats error: {exc}")
        return {}



def _serialise(doc: dict) -> dict:
    """Convert MongoDB-specific types so the dict is JSON-safe."""
    if doc is None:
        return {}
    doc = dict(doc)
    doc["_id"] = str(doc["_id"])
    if isinstance(doc.get("created_at"), datetime):
        doc["created_at"] = doc["created_at"].isoformat()
    return doc
