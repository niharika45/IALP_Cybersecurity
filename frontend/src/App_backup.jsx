import { useState } from "react";
import "./App.css";

function App() {
  const [features, setFeatures] = useState(
    Array(41).fill("")
  );

  const [prediction, setPrediction] = useState("");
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
            if (
              index === 1 ||
              index === 2 ||
              index === 3
            ) {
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
      }
    } catch (err) {
      setError(
        "Could not connect to the FastAPI backend. Make sure the backend is running."
      );
    }

    setLoading(false);
  };

  const clearAll = () => {
    setFeatures(Array(41).fill(""));
    setPrediction("");
    setError("");
  };

  return (
    <div className="app">
      <header className="header">
        <div>
          <h1>IALP Cybersecurity</h1>
          <p>Attack Detection Dashboard</p>
        </div>

        <div className="status">
          <span className="status-dot"></span>
          API Ready
        </div>
      </header>

      <main>
        <section className="intro">
          <h2>Network Attack Detection</h2>
          <p>
            Enter the 41 network traffic features and use the trained
            XGBoost model to classify the traffic.
          </p>
        </section>

        <section className="card">
          <div className="card-header">
            <h2>Network Traffic Features</h2>
            <span>41 Features</span>
          </div>

          <div className="feature-grid">
            {featureNames.map((name, index) => (
              <div className="feature" key={name}>
                <label>
                  {index + 1}. {name}
                </label>

                <input
                  type="text"
                  value={features[index]}
                  onChange={(e) =>
                    handleChange(index, e.target.value)
                  }
                  placeholder={
                    index === 1
                      ? "tcp"
                      : index === 2
                      ? "http"
                      : index === 3
                      ? "SF"
                      : "Enter value"
                  }
                />
              </div>
            ))}
          </div>

          <div className="buttons">
            <button
              className="predict"
              onClick={predictAttack}
              disabled={loading}
            >
              {loading ? "Analyzing..." : "Detect Attack"}
            </button>

            <button className="clear" onClick={clearAll}>
              Clear
            </button>
          </div>
        </section>

        {prediction && (
          <section className="result success">
            <h2>Detection Result</h2>
            <div className="prediction">
              {prediction}
            </div>
            <p>
              The XGBoost model classified the submitted network
              traffic as <strong>{prediction}</strong>.
            </p>
          </section>
        )}

        {error && (
          <section className="result error">
            <h2>Prediction Error</h2>
            <p>{error}</p>
          </section>
        )}
      </main>
    </div>
  );
}

export default App;