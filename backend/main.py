from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import joblib
import pandas as pd
from xgboost import XGBClassifier

app = FastAPI(
    title="IALP Cybersecurity Attack Detection API",
    version="1.0"
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load XGBoost model
model = XGBClassifier()
model.load_model("xgboost_kdd_model.json")

# Load preprocessing information
preprocessing = joblib.load("preprocessing_components.pkl")

label_encoder = preprocessing["label_encoder"]
print("Label encoder classes:", label_encoder.classes_)
print("Number of classes:", len(label_encoder.classes_))

# Use the exact feature names stored in the trained XGBoost model
feature_columns = model.get_booster().feature_names

print("Model expects", len(feature_columns), "features")


# Original 41 KDD features
feature_names = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate"
]


class PredictionInput(BaseModel):
    features: list


@app.get("/")
def home():
    return {
        "message": "IALP Cybersecurity Attack Detection API is running"
    }


@app.post("/predict")
def predict(data: PredictionInput):

    try:
        # Check that exactly 41 raw features were received
        if len(data.features) != 41:
            return {
                "error": f"Expected 41 features, but received {len(data.features)}"
            }

        # Create DataFrame from raw input
        input_df = pd.DataFrame(
            [data.features],
            columns=feature_names
        )

        # One-hot encode categorical features
        input_encoded = pd.get_dummies(
            input_df,
            columns=["protocol_type", "service", "flag"],
            dtype=int
        )

        # Match the 116 training columns
        input_encoded = input_encoded.reindex(
            columns=feature_columns,
            fill_value=0
        )

        # Make prediction
        prediction = model.predict(input_encoded)[0]

        # Convert prediction to attack name
        attack_type = label_encoder.inverse_transform(
            [int(prediction)]
        )[0]

        return {
            "prediction": attack_type
        }

    except Exception as e:
        return {
            "error": type(e).__name__,
            "details": str(e)
        }