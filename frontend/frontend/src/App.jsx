
import React, { useMemo, useRef, useState } from "react";
import "./App.css";
import confusionData from "./confusion_matrix.json";

function App() {
  const [features, setFeatures] = useState(Array(41).fill(""));
  const [prediction, setPrediction] = useState("");
  const [history, setHistory] = useState([]);
  const [classCounts, setClassCounts] = useState({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const featureNames = [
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
    "dst_host_srv_rerror_rate",
  ];

  const handleChange = (index, value) => {
    const updated = [...features];
    updated[index] = value;
    setFeatures(updated);
  };

  const loadTestData = () => {
    setFeatures([
      0,
      "tcp",
      "http",
      "SF",
      181,
      5450,
      0,
      0,
      0,
      1,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      2,
      2,
      0.0,
      0.0,
      0.0,
      0.0,
      1.0,
      0.0,
      0.0,
      255,
      255,
      1.0,
      0.0,
      0.0,
      0.0,
      0.0,
      0.0,
      0.0,
    ]);

    setPrediction("");
    setError("");
  };

  const predictAttack = async () => {
    setLoading(true);
    setError("");
    setPrediction("");

    try {
      const response = await fetch("http://127.0.0.1:8000/predict", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          features: features.map((value, index) => {
            if (index === 1 || index === 2 || index === 3) {
              return value;
            }

            return Number(value);
          }),
        }),
      });

      const data = await response.json();

      if (data.error) {
        setError(data.details || data.error);
      } else {
        setPrediction(data.prediction);

        setHistory((prev) => [
          {
            time: new Date().toLocaleTimeString(),
            prediction: data.prediction,
          },
          ...prev,
        ]);
        setClassCounts((prev) => ({
  ...prev,
  [data.prediction]: (prev[data.prediction] || 0) + 1,
}));
      }
    } catch (err) {
      setError(
        "Could not connect to the FastAPI backend. Make sure the backend is running."
      );
    }

    setLoading(false);
  };
  const fileInputRef = useRef(null);

  const handleCSVUpload = (event) => {
  const file = event.target.files[0];

  if (!file) return;

  if (!file.name.toLowerCase().endsWith(".csv")) {
    setError("Please upload a CSV file.");
    return;
  }

  setError("");
  setPrediction("");

  const reader = new FileReader();

  reader.onload = (e) => {
    const text = e.target.result.trim();

    if (!text) {
      setError("CSV file is empty.");
      return;
    }

    const rows = text
      .split(/\r?\n/)
      .filter((row) => row.trim() !== "");

    let dataRow;

    if (rows.length === 1) {
      dataRow = rows[0];
    } else {
      dataRow = rows[1];
    }

    const values = dataRow
      .split(",")
      .map((value) => value.trim().replace(/^"|"$/g, ""));

    if (values.length !== 41) {
      setError(
        `CSV must contain exactly 41 feature values. Found ${values.length}.`
      );
      return;
    }

    setFeatures(values);
  };

  reader.readAsText(file);  
};

  const clearAll = () => {
    setFeatures(Array(41).fill(""));
    setPrediction("");
    setError("");
  };

  const isNormal = prediction === "normal";
  const totalDetections = history.length;
  const attackClasses = [
  "back",
  "buffer_overflow",
  "ftp_write",
  "guess_passwd",
  "imap",
  "ipsweep",
  "land",
  "loadmodule",
  "multihop",
  "neptune",
  "nmap",
  "normal",
  "perl",
  "phf",
  "pod",
  "portsweep",
  "rootkit",
  "satan",
  "smurf",
  "spy",
  "teardrop",
  "warezclient",
  "warezmaster",
];
  const modelStats = [
  {
    label: "TEST ACCURACY",
    value: "98.81%",
  },
  {
    label: "MODEL",
    value: "XGBoost",
  },
  {
    label: "CLASSES",
    value: "23",
  },
  {
    label: "ENCODED FEATURES",
    value: "116",
  },
];

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <div className="shield">🛡️</div>

          <div>
            <h1>IALP Cybersecurity</h1>
            <p>Intelligent Attack Detection System</p>
          </div>
        </div>

        <div className="api-status">
          <span></span>
          API Connected
        </div>
      </header>

      <main className="dashboard">
        <section className="hero">
          <div>
            <p className="eyebrow">REAL-TIME THREAT ANALYSIS</p>

            <h2>Network Attack Detection</h2>

            <p className="hero-text">
              Analyze network traffic using Isolation Forest filtering and
              XGBoost-based attack classification.
            </p>
          </div>

          <div className="model-box">
            <strong>XGBoost</strong>
            <span>23 Classes</span>
            <span>116 Features</span>
          </div>
        </section>

        <section className="stats">
          <div className="stat-card">
            <span className="stat-icon">◈</span>

            <div>
              <small>MODEL</small>
              <strong>XGBoost</strong>
            </div>
          </div>

          <div className="stat-card">
            <span className="stat-icon">◇</span>

            <div>
              <small>CLASSES</small>
              <strong>23</strong>
            </div>
          </div>

          <div className="stat-card">
            <span className="stat-icon">▣</span>

            <div>
              <small>INPUT FEATURES</small>
              <strong>41</strong>
            </div>
          </div>

          <div className="stat-card">
  <span className="stat-icon">✓</span>

  <div>
    <small>TOTAL DETECTIONS</small>
    <strong>{totalDetections}</strong>
  </div>
</div>
         </section>

        <section className="performance-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">MODEL PERFORMANCE</p>
              <h3>Experiment Results</h3>
            </div>

            <span className="feature-count">XGBOOST</span>
          </div>

          <div className="performance-grid">
            {modelStats.map((stat) => (
              <div className="performance-item" key={stat.label}>
                <small>{stat.label}</small>
                <strong>{stat.value}</strong>
              </div>
            ))}
          </div>

          <p className="performance-note">
            Test accuracy from the current KDD Cup 1999 experiment.
          </p>
        </section>


        <section className="content-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">MODEL INFORMATION</p>
              <h3>XGBoost Network Attack Classification</h3>
            </div>

            <span className="feature-count">23 CLASSES</span>
          </div>

          <div className="model-info-grid">
            <div className="model-info-card">
              <h4>⚡ XGBoost</h4>
              <p>
                Gradient-boosting based machine-learning model used for
                multi-class network attack detection.
              </p>
              <strong>98.81%</strong>
              <span>Test Accuracy</span>
            </div>

            <div className="model-info-card">
              <h4>🔎 Isolation Forest</h4>
              <p>
                Used as the filtering stage to identify anomalous training
                records before XGBoost model training.
              </p>
              <strong>5%</strong>
              <span>Contamination Setting</span>
            </div>

            <div className="model-info-card">
              <h4>📊 Classification</h4>
              <p>
                The trained model classifies network traffic into the attack
                classes learned from the KDD Cup 1999 dataset.
              </p>
              <strong>23</strong>
              <span>Target Classes</span>
            </div>
          </div>
        </section>
            
                <section className="content-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">ABOUT THE PROJECT</p>
              <h3>Understanding Our Network Attack Detection System</h3>
            </div>

            <span className="feature-count">CYBERGUARD</span>
          </div>

          <div className="about-content">
            <h4>🛡️ What is this project?</h4>
            <p>
              This project uses machine learning to classify network traffic
              as normal traffic or a possible network attack.
            </p>

            <h4>📚 Dataset</h4>
            <p>
              The system uses the KDD Cup 1999 network intrusion dataset
              for training and evaluation.
            </p>

            <h4>🤖 Machine Learning</h4>
            <p>
              The current implementation uses Isolation Forest filtering
              and XGBoost for network attack classification.
            </p>

            <h4>💻 Technologies</h4>
            <p>
              Python, Pandas, NumPy, Scikit-learn, XGBoost, FastAPI,
              React and CSS are used in the current implementation.
            </p>
          </div>
        </section>
                <section className="content-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">DATASET & ATTACK TYPES</p>
              <h3>KDD Cup 1999 Dataset</h3>
            </div>

            <span className="feature-count">NETWORK SECURITY</span>
          </div>

          <p className="section-description">
            The KDD Cup 1999 dataset is used for network intrusion detection
            and machine-learning based attack classification.
          </p>

          <div className="dataset-stats">
            <div className="stat-card">
              <span className="stat-icon">▣</span>
              <div>
                <small>FEATURES</small>
                <strong>41</strong>
              </div>
            </div>

            <div className="stat-card">
              <span className="stat-icon">⚠</span>
              <div>
                <small>ATTACK TYPES</small>
                <strong>40+</strong>
              </div>
            </div>

            <div className="stat-card">
              <span className="stat-icon">◈</span>
              <div>
                <small>ATTACK CATEGORIES</small>
                <strong>4</strong>
              </div>
            </div>
          </div>

          <div className="attack-category-grid">
            <div className="attack-category">
              <h4>🔴 DoS</h4>
              <p>
                Denial of Service attacks that attempt to make a network
                service unavailable.
              </p>
            </div>

            <div className="attack-category">
              <h4>🟠 Probe</h4>
              <p>
                Attacks involving scanning or observing a network to gather
                information.
              </p>
            </div>

            <div className="attack-category">
              <h4>🟡 U2R</h4>
              <p>
                User to Root attacks involving attempts to gain higher
                privileges on a system.
              </p>
            </div>

            <div className="attack-category">
              <h4>🟢 R2L</h4>
              <p>
                Remote to Local attacks involving attempts to gain local
                access from a remote system.
              </p>
            </div>
          </div>
        </section>
                <section className="content-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">HOW IT WORKS</p>
              <h3>From Network Data to Machine-Learning Prediction</h3>
            </div>

            <span className="feature-count">4 STEPS</span>
          </div>

          <div className="workflow-grid">
            <div className="workflow-step">
              <span className="step-number">1</span>
              <h4>Dataset</h4>
              <p>
                Network traffic records are collected from the KDD Cup 1999
                dataset.
              </p>
            </div>

            <div className="workflow-step">
              <span className="step-number">2</span>
              <h4>Preprocessing</h4>
              <p>
                The data is cleaned and categorical features are converted
                into numerical features.
              </p>
            </div>

            <div className="workflow-step">
              <span className="step-number">3</span>
              <h4>ML Model</h4>
              <p>
                Isolation Forest filtering and the trained XGBoost model
                analyze the processed network traffic.
              </p>
            </div>

            <div className="workflow-step">
              <span className="step-number">4</span>
              <h4>Prediction</h4>
              <p>
                The system classifies records as NORMAL or a possible
                network ATTACK.
              </p>
            </div>
          </div>
        </section>
                <section className="content-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">IALP & IFF MODELING</p>
              <h3>Intelligent and Adaptive Network Attack Detection</h3>
            </div>

            <span className="feature-count">IALP + IFF</span>
          </div>

          <div className="modeling-grid">
            <div className="modeling-card">
              <div className="modeling-icon">🧠</div>

              <h4>IALP</h4>
              <h5>Intelligent Adaptive Learning Process</h5>

              <p>
                IALP represents an intelligent and adaptive learning approach
                used to improve the ability of the detection system to identify
                different types of network attacks.
              </p>

              <ul>
                <li>Learns patterns from network traffic data</li>
                <li>Adapts to different attack patterns</li>
                <li>Supports intelligent classification</li>
                <li>Helps improve network attack detection</li>
              </ul> 
            </div>

            <div className="modeling-card">
              <div className="modeling-icon">🔍</div>

              <h4>IFF</h4>
              <h5>Isolation Forest Filtering</h5>
 
              <p>
                IFF represents the filtering component of the proposed
                approach. Isolation Fores t is used to identify anomalous
                records before the refined data is provided to XGBoost.
              </p>

              <ul>
                <li>Identifies anomalous network records</li>
                <li>Filters noisy training data</li>
                <li>Supports feature-based classification</li>
                <li>Helps reduce misclassification</li>
              </ul>
            </div>
          </div>
        </section>
                <section className="content-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">PROJECT WORKFLOW</p>
              <h3>IALP–IFF–XGBoost Attack Detection Workflow</h3>
            </div>

            <span className="feature-count">8 STEPS</span>
          </div>

          <div className="workflow-list">

            <div className="workflow-item">
              <span className="step-number">1</span>
              <div>
                <h4>Data Collection</h4>
                <p>
                  The KDD Cup 1999 dataset containing network traffic
                  records and attack labels is used as the input dataset.
                </p>
              </div>
            </div>

            <div className="workflow-item">
              <span className="step-number">2</span>
              <div>
                <h4>Pre-processing</h4>
                <p>
                  Network data is cleaned and prepared by performing the
                  required preprocessing steps.
                </p>
              </div>
            </div>

            <div className="workflow-item">
              <span className="step-number">3</span>
              <div>
                <h4>Feature Reduction</h4>
                <p>
                  Duplicate and less useful information is reduced to
                  prepare the data for modelling.
                </p>
              </div>
            </div>

            <div className="workflow-item">
              <span className="step-number">4</span>
              <div>
                <h4>Feature Extraction</h4>
                <p>
                  Relevant characteristics of network traffic are prepared
                  for machine-learning classification.
                </p>
              </div>
            </div>

            <div className="workflow-item">
              <span className="step-number">5</span>
              <div>
                <h4>IALP & IFF</h4>
                <p>
                  The intelligent adaptive approach and Isolation Forest
                  filtering support network attack detection.
                </p>
              </div>
            </div>

            <div className="workflow-item">
              <span className="step-number">6</span>
              <div>
                <h4>Model Training</h4>
                <p>
                  The processed network traffic is used to train the
                  XGBoost classification model.
                </p>
              </div>
            </div>

            <div className="workflow-item">
              <span className="step-number">7</span>
              <div>
                <h4>Attack Detection</h4>
                <p>
                  The trained model analyzes new network traffic records
                  and classifies them as NORMAL or ATTACK.
                </p>
              </div>
            </div>

            <div className="workflow-item">
              <span className="step-number">8</span>
              <div>
                <h4>Result Analysis</h4>
                <p>
                  Model predictions and detection history are displayed
                  through the CyberGuard web interface.
                </p>
              </div>
            </div>

          </div>
        </section>
                <section className="content-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">ATTACK DETECTION</p>
              <h3>Network Attack Detection</h3>
            </div>

            <span className="feature-count">REAL-TIME</span>
          </div>

          <div className="detection-content">
            <div className="detection-card">
              <div className="detection-icon">📄</div>
              <h4>Upload Network Traffic</h4>
              <p>
                Upload a CSV file containing network traffic features
                generated from the supported dataset format.
              </p>
            </div>

            <div className="detection-arrow">→</div>

            <div className="detection-card">
              <div className="detection-icon">🔍</div>
              <h4>Analyze Traffic</h4>
              <p>
                The FastAPI backend processes the input and sends the
                prepared features to the trained XGBoost model.
              </p>
            </div>

            <div className="detection-arrow">→</div>

            <div className="detection-card">
              <div className="detection-icon">🛡️</div>
              <h4>Detect Attack</h4>
              <p>
                The system returns the predicted network attack class
                and displays the result in the CyberGuard dashboard.
              </p>
            </div>
          </div>
        </section>

        <section className="content-card">
  <div className="section-title">
    <div>
      <p className="eyebrow">NETWORK INPUT</p>
      <h3>CSV Traffic Analysis</h3>
    </div>

    <span className="feature-count">CSV FILE</span>
  </div>

  <div className="upload-area">
    <p>
      Upload a CSV file containing network traffic features.
    </p>

    <p className="upload-info">
      The system will process the traffic data and classify it using
      the XGBoost model.
    </p>
  </div>

  <div className="actions">
    <input
      type="file"
      accept=".csv"
      ref={fileInputRef}
      onChange={handleCSVUpload}
      style={{ display: "none" }}
    />

    <button
      className="upload-button"
      onClick={() => fileInputRef.current?.click()}
    >
      UPLOAD CSV
    </button>

    <button
      className="detect-button"
      onClick={predictAttack}
      disabled={loading}
    >
      {loading ? "ANALYZING..." : "DETECT ATTACK"}
    </button>

    <button
      className="clear-button"
      onClick={clearAll}
    >
      CLEAR
    </button>
  </div>
</section>

        {prediction && (
          <section
            className={`result-card ${
              isNormal ? "normal-result" : "attack-result"
            }`}
          >
            <div className="result-icon">
              {isNormal ? "✓" : "!"}
            </div>

            <div className="result-content">
              <p className="eyebrow">DETECTION RESULT</p>

              <h3>
                {isNormal ? "Normal Traffic" : "Attack Detected"}
              </h3>

              <div className="prediction-name">
                {prediction}
              </div>

              <p>
                The XGBoost model classified the submitted network
                traffic as <strong>{prediction}</strong>.
              </p>
            </div>
          </section>
        )}

        {history.length > 0 && (
          <section className="history-card">
            <div className="section-title">
              <div>
                <p className="eyebrow">ACTIVITY</p>
                <h3>Detection History</h3>
              </div>

              <span className="feature-count">
                {history.length} DETECTIONS
              </span>
            </div>

            <div className="history-list">
              {history.map((item, index) => (
                <div className="history-row" key={index}>
                  <span>{item.time}</span>

                  <strong>{item.prediction}</strong>

                  <span
                    className={
                      item.prediction === "normal"
                        ? "history-normal"
                        : "history-attack"
                    }
                  >
                    {item.prediction === "normal"
                      ? "NORMAL"
                      : "ATTACK"}
                  </span>
                </div>
              ))}
            </div>
          </section>
        )}

        {error && (
          <section className="error-card">
            <strong>Prediction Error</strong>

            <p>{error}</p>
          </section>
        )}
      </main>

      <footer>
        <span>IALP Cybersecurity Attack Detection</span>
        <span>FastAPI + XGBoost</span>
      </footer>
    </div>
  );
}

export default App;