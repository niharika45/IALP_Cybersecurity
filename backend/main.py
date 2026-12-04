
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import joblib
import pandas as pd
from xgboost import XGBClassifier

app = FastAPI(
    title="IALP Cybersecurity Attack Detection API",
    version="2.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load trained XGBoost model
model = XGBClassifier()
model.load_model("xgboost_kdd_model.json")

# Load preprocessing information
preprocessing = joblib.load("preprocessing_components.pkl")
label_encoder = preprocessing["label_encoder"]

# Model feature columns
feature_columns = model.get_booster().feature_names

# Original 41 KDD features
feature_names = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment",
    "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate"
]


class PredictionInput(BaseModel):
    features: list


class BatchPredictionInput(BaseModel):
    records: list


def predict_records(records):
    if not records:
        raise ValueError("No records provided.")

    for index, record in enumerate(records):
        if len(record) != 41:
            raise ValueError(
                f"Record {index + 1} must contain 41 features; "
                f"received {len(record)}."
            )

    input_df = pd.DataFrame(records, columns=feature_names)

    input_encoded = pd.get_dummies(
        input_df,
        columns=["protocol_type", "service", "flag"],
        dtype=int
    )

    input_encoded = input_encoded.reindex(
        columns=feature_columns,
        fill_value=0
    )

    predictions = model.predict(input_encoded)

    return label_encoder.inverse_transform(
        [int(value) for value in predictions]
    ).tolist()


@app.get("/")
def home():
    return {
        "message": "IALP Cybersecurity Attack Detection API is running"
    }


@app.post("/predict")
def predict(data: PredictionInput):
    try:
        results = predict_records([data.features])
        return {"prediction": results[0]}

    except Exception as e:
        return {
            "error": type(e).__name__,
            "details": str(e)
        }


@app.post("/predict/batch")
def predict_batch(data: BatchPredictionInput):
    try:
        results = predict_records(data.records)

        attack_count = sum(
            1 for result in results
            if str(result).strip().lower() != "normal"
        )

        normal_count = len(results) - attack_count

        return {
            "total_records": len(results),
            "attack_count": attack_count,
            "normal_count": normal_count,
            "predictions": results
        }

    except Exception as e:
        return {
            "error": type(e).__name__,
            "details": str(e)
        }
