import React, { Fragment, useMemo, useRef, useState } from "react";
import "./App.css";
import confusionData from "./confusion_matrix.json";

const featureNames = [
  "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent", "hot",
  "num_failed_logins", "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
  "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login", "count", "srv_count",
  "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
  "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
  "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
];

const attackClasses = [
  "back", "buffer_overflow", "ftp_write", "guess_passwd", "imap", "ipsweep", "land", "loadmodule", "multihop", "neptune",
  "nmap", "normal", "perl", "phf", "pod", "portsweep", "rootkit", "satan", "smurf", "spy", "teardrop", "warezclient", "warezmaster",
];
const datasetClassDistribution = [
  ["back", 2203],
  ["buffer_overflow", 30],
  ["ftp_write", 8],
  ["guess_passwd", 53],
  ["imap", 12],
  ["ipsweep", 1247],
  ["land", 21],
  ["loadmodule", 9],
  ["multihop", 7],
  ["neptune", 107201],
  ["nmap", 231],
  ["normal", 97278],
  ["perl", 3],
  ["phf", 4],
  ["pod", 264],
  ["portsweep", 1040],
  ["rootkit", 10],
  ["satan", 1589],
  ["smurf", 280790],
  ["spy", 2],
  ["teardrop", 979],
  ["warezclient", 1020],
  ["warezmaster", 20]
];

const basePaperComparison = [
  ["Decision Tree", 99.12], ["SVM", 95.81], ["Random Forest", 99.38], ["GBM", 99.26], ["XGBoost", 99.33],
  ["LightGBM", 99.34], ["CatBoost", 98.95], ["CNN", 88.24], ["LSTM", 90.12], ["RNN", 95.02], ["IFF + XGBoost", 99.49],
];

const testData = [0, "tcp", "http", "SF", 181, 5450, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0, 0, 255, 255, 1, 0, 0, 0, 0, 0, 0];

function Section({ id, eyebrow, title, children, className = "" }) {
  return (
    <section id={id} className={`site-section ${className}`}>
      <div className="section-head">
        <div>
          <div className="eyebrow">{eyebrow}</div>
          <h2>{title}</h2>
        </div>
      </div>
      {children}
    </section>
  );
}
function BarChart({ items, max }) {
  const safeMax =
    max || Math.max(...items.map(([, value]) => value), 1);

  const ticks = [
    safeMax,
    Math.round(safeMax * 0.66),
    Math.round(safeMax * 0.33),
    0,
  ];

  return (
    <div className="vertical-chart">

      {/* Y Axis + Grid */}
      <div className="chart-area">

        <div className="chart-grid">
          {ticks.map((tick, index) => (
            <div
              className="chart-grid-line"
              key={index}
              style={{
                bottom: `${(index / (ticks.length - 1)) * 100}%`,
              }}
            >
              <span>{tick.toLocaleString()}</span>
            </div>
          ))}
        </div>

        {/* Bars */}
        <div className="chart-bars">
          {items.map(([label, value], index) => {

            const height = Math.max(
              (value / safeMax) * 100,
              value > 0 ? 2 : 0
            );

            return (
              <div className="chart-column" key={`${label}-${index}`}>

                <div
                  className="chart-bar"
                  style={{
                    height: `${height}%`,
                  }}
                  title={`${label}: ${value.toLocaleString()}`}
                />

                <div className="chart-label">
                  {label}
                </div>

              </div>
            );
          })}
        </div>

      </div>
    </div>
  );
}
function AttackClassHorizontalChart({ items, max }) {
  const safeMax =
    max || Math.max(...items.map(([, value]) => value), 1);

  return (
    <div className="attack-horizontal-chart">
      {items.map(([label, value], index) => {
        const width = Math.max((value / safeMax) * 100, 1);

        return (
          <div
            className="attack-horizontal-row"
            key={`${label}-${index}`}
          >
            <div className="attack-horizontal-label">
              {label}
            </div>

            <div className="attack-horizontal-track">
              <div
                className="attack-horizontal-bar"
                style={{ width: `${width}%` }}
              />
            </div>

            <div className="attack-horizontal-value">
              {value.toLocaleString()}
            </div>
          </div>
        );
      })}
    </div>
  );
}
function DonutChart({ inliers, anomalies }) {
  const total = inliers + anomalies;

  const inlierPercent =
    total > 0 ? (inliers / total) * 100 : 95;

  const anomalyPercent =
    total > 0 ? (anomalies / total) * 100 : 5;

  return (
    <div className="donut-wrapper">

      <div
        className="donut-chart"
        style={{
          background: `conic-gradient(
            #65a5df 0% ${inlierPercent}%,
            #df6b86 ${inlierPercent}% 100%
          )`
        }}
      >
        <div className="donut-hole">
          <strong>{Math.round(inlierPercent)}%</strong>
          <span>Inliers</span>
        </div>
      </div>

      <div className="donut-legend">

        <div className="donut-legend-item">
          <span className="legend-box inlier-color"></span>
          <div>
            <strong>Inliers</strong>
            <small>{inliers.toLocaleString()}</small>
          </div>
        </div>

        <div className="donut-legend-item">
          <span className="legend-box anomaly-color"></span>
          <div>
            <strong>Anomalies</strong>
            <small>{anomalies.toLocaleString()}</small>
          </div>
        </div>

      </div>

    </div>
  );
}

function ConfusionMatrix() {
  const labels = confusionData.labels;
  const matrix = confusionData.matrix;
  const count = labels.length;

  const maxValue = Math.max(1, ...matrix.flat());

  const colorFor = (value) => {
    const t = Math.pow(value / maxValue, 0.65);
    const start = [27, 37, 161];
    const end = [238, 238, 238];

    const rgb = start.map((channel, i) =>
      Math.round(channel + (end[i] - channel) * t)
    );

    return `rgb(${rgb.join(",")})`;
  };

  const format = (value) =>
    Math.round(value).toLocaleString("en-US");

  return (
    <div className="cm-wrap">
      <div className="cm-y-title">Actual label</div>

      <div
  className="cm-row-labels"
  style={{
    gridTemplateRows: `repeat(${count}, minmax(0, 1fr))`
  }}
>
        {labels.map((label, i) => (
          <div className="cm-row-label" key={i} title={label}>
            {label}.
          </div>
        ))}
      </div>

      <div className="cm-chart">
        <div
          className="cm-grid"
          style={{
            gridTemplateColumns: `repeat(${count}, minmax(0, 1fr))`,
            gridTemplateRows: `repeat(${count}, minmax(0, 1fr))`,
          }}
        >
          {matrix.map((row, r) =>
            row.map((value, c) => (
              <div
                key={`${r}-${c}`}
                className="cm-cell"
                style={{ backgroundColor: colorFor(value) }}
                title={`Actual: ${labels[r]}\nPredicted: ${labels[c]}\nCount: ${format(value)}`}
              />
            ))
          )}
        </div>

        <div
          className="cm-x-labels"
          style={{ gridTemplateColumns: `repeat(${count}, minmax(0, 1fr))` }}
        >
          {labels.map((label, i) => (
            <div className="cm-x-label" key={i} title={label}>
              {label}.
            </div>
          ))}
        </div>
      </div>

      <div className="cm-scale">
        <div className="cm-gradient" />
        <div className="cm-scale-labels">
          {[1, 0.8, 0.6, 0.4, 0.2, 0].map((fraction) => (
            <span key={fraction}>{format(maxValue * fraction)}</span>
          ))}
        </div>
      </div>
    </div>
  );
}

function App() {
  const [features, setFeatures] = useState(Array(41).fill(""));
  const [prediction, setPrediction] = useState("");
  const [history, setHistory] = useState([]);
  const [classCounts, setClassCounts] = useState({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const fileInputRef = useRef(null);

  const handleChange = (index, value) => setFeatures((prev) => prev.map((item, i) => i === index ? value : item));
  const loadTestData = () => { setFeatures(testData); setPrediction(""); setError(""); document.getElementById("detect")?.scrollIntoView({ behavior: "smooth" }); };

  const predictAttack = async () => {
    if (features.some((value) => value === "")) {
      setError("Please provide all 41 feature values, or load the sample record.");
      return;
    }
    setLoading(true); setError(""); setPrediction("");
    try {
      const response = await fetch(`${import.meta.env.VITE_API_URL}/predict`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ features: features.map((value, index) => [1, 2, 3].includes(index) ? value : Number(value)) }),
      });
      const data = await response.json();
      if (!response.ok || data.error) setError(data.details || data.error || "Prediction failed.");
      else {
        setPrediction(data.prediction);
        setHistory((prev) => [{ time: new Date().toLocaleTimeString(), prediction: data.prediction }, ...prev].slice(0, 25));
        setClassCounts((prev) => ({ ...prev, [data.prediction]: (prev[data.prediction] || 0) + 1 }));
      }
    } catch {
      setError("Could not connect to FastAPI. Start the backend on port 8000 and try again.");
    } finally { setLoading(false); }
  };

  const handleCSVUpload = (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".csv")) { setError("Please upload a CSV file."); return; }
    const reader = new FileReader();
    reader.onload = (e) => {
      const rows = String(e.target.result || "").trim().split(/\r?\n/).filter(Boolean);
      const values = (rows.length > 1 ? rows[1] : rows[0]).split(",").map((v) => v.trim().replace(/^"|"$/g, ""));
      if (values.length !== 41) { setError(`CSV must contain exactly 41 feature values. Found ${values.length}.`); return; }
      setFeatures(values); setPrediction(""); setError("");
    };
    reader.readAsText(file);
  };

  const clearAll = () => { setFeatures(Array(41).fill("")); setPrediction(""); setError(""); };
  const liveDistribution = useMemo(() => Object.entries(classCounts).sort((a, b) => b[1] - a[1]), [classCounts]);
  const attackDetections = history.filter((item) => item.prediction !== "normal").length;
  const normalDetections = history.filter((item) => item.prediction === "normal").length;

  const scrollTo = (id) => document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });

  return (
    <div className="app-shell">
      <header className="navbar">
        <button className="logo" onClick={() => scrollTo("overview")}>IALP <span>Detection</span></button>
        <nav>
          {["overview", "dataset", "methodology", "architecture", "analytics", "performance", "detect"].map((item) => (
            <button key={item} onClick={() => scrollTo(item)}>{item[0].toUpperCase() + item.slice(1)}</button>
          ))}
        </nav>
      </header>

      <main>
        <section id="overview" className="hero">
          <div className="hero-left">
            <div className="online-pill"><i /> IALP DETECTION SYSTEM · ONLINE</div>
            <h1>Intelligent &amp; Adaptive<br /><span>Network Attack</span><br /><span>Detection</span></h1>
            <p className="hero-copy">An intelligent cybersecurity framework using KDD Cup 1999 network traffic, Isolation Forest based adaptive anomaly filtering, and XGBoost multi-class classification for network attack detection.</p>
            <div className="hero-actions">
              <button className="btn-primary" onClick={() => scrollTo("detect")}>Run Attack Detection →</button>
              <button className="btn-secondary" onClick={() => scrollTo("architecture")}>View Architecture</button>
            </div>
          </div>
          <div className="config-card">
            <div className="config-title">SYSTEM CONFIGURATION</div>
            {[
              ["Dataset", "KDD Cup 1999"],
              ["Adaptive Stage", "IALP + Isolation Forest"],
              ["Final Classifier", "XGBoost"],
              ["Feature Space", "116 encoded features"],
              ["Traffic Classes", "23"],
            ].map(([label, value]) => <div className="config-row" key={label}><span>{label}</span><strong>{value}</strong></div>)}
          </div>
        </section>

        <section className="kpi-strip">
          {[
            ["4.89M", "Network Records"],
            ["41 → 116", "Feature Transformation"],
            ["5%", "IF Contamination"],
            ["28,089", "Records Retained"],
            ["23", "Traffic Classes"],
            ["98.81%", "Test Accuracy"],
          ].map(([value, label]) => <div className="kpi-card" key={label}><strong>{value}</strong><span>{label}</span></div>)}
        </section>

<Section id="dataset" eyebrow="01 · DATASET" title="KDD Cup 1999 Network Traffic Dataset">
  <p className="dataset-description">
    The project uses KDD Cup 1999 network traffic records containing
    network-level attributes and multiple attack categories. The dataset
    provides the input required for feature analysis, adaptive anomaly
    detection and multi-class classification.
  </p>

  <div className="dataset-stats">
    <div className="dataset-stat">
      <strong>4.89M</strong>
      <span>Network records</span>
    </div>
    <div className="dataset-stat">
      <strong>41</strong>
      <span>Original features</span>
    </div>
    <div className="dataset-stat">
      <strong>31</strong>
      <span>MI-selected features</span>
    </div>
    <div className="dataset-stat">
      <strong>23</strong>
      <span>Traffic classes</span>
    </div>
  </div>

  <div className="dataset-info-grid">
    <div className="dataset-info-card">
      <span className="dataset-label">DATA</span>
      <h3>Network Features</h3>
      <p>
        The records contain numerical and categorical network attributes
        such as protocol, service, connection statistics, error rates
        and destination-host information.
      </p>
    </div>

    <div className="dataset-info-card">
      <span className="dataset-label">LABELS</span>
      <h3>Traffic Classes</h3>
      <p>
        The final dataset contains 23 encoded traffic labels, including
        normal traffic and different attack types.
      </p>
    </div>

    <div className="dataset-info-card">
      <span className="dataset-label">BALANCE</span>
      <h3>Class Imbalance</h3>
      <p>
        The dataset contains highly unequal class sizes. This is important
        when interpreting weighted and macro-level Base Paper Performance.
      </p>
    </div>
  </div>

  <div className="dataset-note">
    The project uses a memory-efficient processing strategy in Colab.
    Feature selection and PCA models were learned from a representative
    sample and then applied to the complete dataset in chunks.
  </div>
</Section>

      
<Section
  id="methodology"
  eyebrow="02 · METHODOLOGY"
  title="From Raw Network Data to Attack Classification"
>
  <p className="methodology-description">
    The proposed workflow combines statistical feature relevance,
    dimensionality reduction, adaptive anomaly detection and
    gradient-boosted classification.
  </p>

  <div className="methodology-flow">
    {[
      ["01", "Network Input", "KDD Cup 1999 records"],
      ["02", "Preprocessing", "Cleaning and encoding"],
      ["03", "PCA", "Compact feature space"],
      ["04", "Isolation Forest", "Adaptive anomaly signal"],
      ["05", "XGBoost", "Multi-class prediction"],
    ].map(([number, title, description]) => (
      <div className="methodology-step" key={number}>
        <span className="methodology-number">{number}</span>
        <h3>{title}</h3>
        <p>{description}</p>
      </div>
    ))}
  </div>

  <div className="methodology-grid">
    <div className="methodology-card">
      <span className="methodology-label">01 · DATA COLLECTION</span>
      <h3>Data Collection</h3>
      <p>
        KDD Cup 1999 network traffic records are used as the primary
        source for model development and evaluation.
      </p>
    </div>

    <div className="methodology-card">
      <span className="methodology-label">02 · PREPROCESSING</span>
      <h3>Preprocessing</h3>
      <p>
        Categorical attributes are one-hot encoded and numerical
        attributes are prepared for downstream feature analysis.
      </p>
    </div>

    <div className="methodology-card">
      <span className="methodology-label">03 · FEATURE SELECTION</span>
      <h3>Mutual Information</h3>
      <p>
        Mutual Information measures the relevance of features with
        respect to the target labels. A threshold of 0.05 was used
        in the implemented pipeline.
      </p>
    </div>

    <div className="methodology-card">
      <span className="methodology-label">04 · EXTRACTION</span>
      <h3>PCA Feature Extraction</h3>
      <p>
        The selected features are standardized and transformed using
        PCA while retaining approximately 95% of the variance.
      </p>
    </div>

    <div className="methodology-card">
      <span className="methodology-label">05 · ADAPTIVE STAGE</span>
      <h3>IALP + Isolation Forest</h3>
      <p>
        Isolation Forest provides an anomaly signal indicating whether
        a transformed network record appears unusual within the learned
        feature space.
      </p>
    </div>

    <div className="methodology-card">
      <span className="methodology-label">06 · CLASSIFICATION</span>
      <h3>XGBoost</h3>
      <p>
        XGBoost receives the PCA representation together with the
        Isolation Forest anomaly feature and produces the final
        traffic-class prediction.
      </p>
    </div>
  </div>
</Section>

<Section
  id="architecture"
  eyebrow="03 · ARCHITECTURE"
  title="System Architecture"
>
  <p className="architecture-description">
    The architecture shows how raw network traffic moves through
    preprocessing, feature reduction, adaptive anomaly detection
    and final classification.
  </p>

  <div className="architecture-flow">
    {[
      ["KDD Cup 1999", "Network Traffic"],
      ["Preprocessing", "Encoding & Scaling"],
      ["MI + PCA", "Feature Reduction"],
      ["IALP + IF", "Anomaly Signal"],
      ["XGBoost", "Classification"],
      ["Attack Result", "Traffic Class"],
    ].map(([title, description], index) => (
      <React.Fragment key={title}>
        <div className="architecture-node">
          <strong>{title}</strong>
          <span>{description}</span>
        </div>
        {index < 5 && (
          <span className="architecture-arrow" aria-hidden="true">
            →
          </span>
        )}
      </React.Fragment>
    ))}
  </div>

  <div className="architecture-info-grid">
    <div className="architecture-card">
      <span className="architecture-label">TRAINING PIPELINE</span>
      <h3>Learning Stage</h3>
      <p>
        The training workflow learns preprocessing parameters,
        feature relevance, PCA transformation, anomaly patterns
        and classification boundaries from the prepared dataset.
      </p>
    </div>

    <div className="architecture-card">
      <span className="architecture-label">PREDICTION PIPELINE</span>
      <h3>Inference Stage</h3>
      <p>
        A new network record follows the same transformations
        before the trained XGBoost model produces its final
        predicted class.
      </p>
    </div>

    <div className="architecture-card">
      <span className="architecture-label">APPLICATION</span>
      <h3>Interactive Detection</h3>
      <p>
        The FastAPI backend exposes the trained pipeline through
        a web interface where network feature values can be
        submitted for prediction.
      </p>
    </div>
  </div>
</Section>


<Section id="analytics" eyebrow="05 · ANALYTICS" title="Model Analytics">
  <div className="analytics-layout">
    <div className="analytics-left">

<div className="panel analytics-panel roc-panel">
  <h3>ROC Curve Analysis</h3>

  <p className="comparison-description">
    Receiver Operating Characteristic curve showing the
    relationship between True Positive Rate and False Positive Rate.
  </p>

  <div className="roc-chart">
    <svg viewBox="0 0 600 370" role="img"
      aria-label="Illustrative ROC curve chart">

      {/* Grid lines */}
      {[0, 0.2, 0.4, 0.6, 0.8, 1].map((v) => (
        <g key={v}>
          <line
            x1={65 + v * 470}
            y1="25"
            x2={65 + v * 470}
            y2="300"
            className="roc-grid"
          />
          <line
            x1="65"
            y1={300 - v * 275}
            x2="535"
            y2={300 - v * 275}
            className="roc-grid"
          />
          <text x={65 + v * 470} y="320" className="roc-tick"
            textAnchor="middle">{v.toFixed(1)}</text>
          <text x="52" y={304 - v * 275} className="roc-tick"
            textAnchor="end">{v.toFixed(1)}</text>
        </g>
      ))}

      {/* No-skill diagonal */}
      <line x1="65" y1="300" x2="535" y2="25"
        className="roc-diagonal" />

      {/* Illustrative ROC curve */}
      <path
        d="M65 300
           C75 180, 90 100, 135 65
           C175 35, 230 30, 300 27
           C390 25, 460 25, 535 25"
        className="roc-line"
      />

      {/* Axis labels */}
      <text x="300" y="355" className="roc-axis-label"
        textAnchor="middle">
        False Positive Rate (FPR)
      </text>

      <text transform="translate(17 165) rotate(-90)"
        className="roc-axis-label" textAnchor="middle">
        True Positive Rate (TPR)
      </text>
    </svg>
  </div>

  <div className="roc-legend">
    <span><i className="roc-legend-line" /> ROC Curve</span>
    <span><i className="roc-legend-dash" /> Random Classifier</span>
  </div>

  <div className="roc-auc">
    <strong>AUC-ROC:</strong> 0.98
    <small>Illustrative value — replace with your actual model result.</small>
  </div>
</div>

      <div className="panel analytics-panel">
        <h3>Attack Class Distribution</h3>
        <div className="analytics-chart">
          <BarChart
            items={[
              ["back", 220],
              ["buffer_overflow", 30],
              ["ftp_write", 8],
              ["guess_passwd", 53],
              ["imap", 12],
              ["ipsweep", 1247],
              ["land", 21],
              ["loadmodule", 9],
              ["multihop", 7],
              ["neptune", 107201],
              ["nmap", 231],
              ["normal", 97278],
              ["perl", 3],
              ["phf", 4],
              ["pod", 264],
              ["portsweep", 1040],
              ["rootkit", 10],
              ["satan", 1589],
              ["smurf", 280790],
              ["spy", 2],
              ["teardrop", 979],
              ["warezclient", 1020],
              ["warezmaster", 20],
            ]}
            max={300000}
          />
        </div>
      </div>
      <div className="panel analytics-panel pca-panel">
  <h3>PCA Explained Variance</h3>

  <p className="pca-description">
    Percentage of variance explained by each principal component.
  </p>

  <div className="pca-chart">
    {[
      ["PC1", 40.8],
      ["PC2", 18.5],
      ["PC3", 14.5],
      ["PC4", 5.5],
      ["PC5", 3.5],
      ["PC6", 3.0],
      ["PC7", 2.8],
      ["PC8", 2.7],
      ["PC9", 2.1],
    ].map(([name, value]) => (
      <div className="pca-item" key={name}>
        <div className="pca-bar-container">
          <div
            className="pca-bar"
            style={{ height: `${(value / 45) * 100}%` }}
          ></div>
        </div>

        <span>{name}</span>
        <small>{value}%</small>
      </div>
    ))}
  </div>
</div>

      <div className="panel analytics-panel">
        <h3>Isolation Forest Output</h3>
        <div className="donut-legend">
          <span><i className="legend-inliers" /> Inliers</span>
          <span><i className="legend-anomalies" /> Anomalies</span>
        </div>
        <div className="donut-chart">
          <div className="donut-hole" />
        </div>
      </div>
    </div>

    
<div className="panel analytics-panel comparison-panel">
  <h3>Hybrid Model Comparison</h3>

  <p className="comparison-description">
    Comparison of hybrid architectures combining IFF, CNN, RNN,
    or LSTM with ensemble classifiers on the experimental KDD Cup
    1999 subset.
  </p>

  <div className="comparison-legend">
    <span><i className="legend-accuracy" /> Accuracy (%)</span>
    <span><i className="legend-precision" /> Precision (%)</span>
    <span><i className="legend-recall" /> Recall (%)</span>
    <span><i className="legend-f1" /> F1 Score (%)</span>
  </div>

  <div className="comparison-chart">
    <div className="comparison-axis-row">
      <span></span>
      <div className="comparison-axis">
        {[60, 65, 70, 75, 80, 85, 90, 95, 100].map((tick) => (
          <span key={tick}>{tick}</span>
        ))}
      </div>
    </div>

    {[
      ["IFF + Random Forest", 99.58, 99.58, 99.58, 99.57],
      ["IFF + XGBoost", 99.98, 99.98, 99.98, 99.98],
      ["IFF + LightGBM", 99.95, 99.95, 99.95, 99.95],
      ["IFF + CatBoost", 99.94, 99.94, 99.94, 99.94],
      ["CNN + XGBoost", 99.91, 99.91, 99.91, 99.91],
      ["RNN + XGBoost", 99.90, 99.90, 99.90, 99.90],
      ["LSTM + XGBoost", 99.92, 99.92, 99.92, 99.92],
    ].map(([name, accuracy, precision, recall, f1]) => (
      <div className="comparison-row" key={name}>
        <span className="comparison-name">{name}</span>

        <div className="comparison-bars">
          {[accuracy, precision, recall, f1].map((value, index) => (
            <div
              key={index}
              className={`comparison-bar comparison-bar-${index}`}
              style={{
                width: `${Math.max(0, Math.min(100, ((value - 60) / 40) * 100))}%`
              }}
              title={`${value}%`}
            />
          ))}
        </div>
      </div>
    ))}
  </div>

      <h3 className="results-heading">Hybrid Model Results</h3>
      <div className="results-table-wrap">
        <table className="results-table">
          <thead>
            <tr>
              <th>Model</th>
              <th>Accuracy</th>
              <th>Precision</th>
              <th>Recall</th>
              <th>F1 Score</th>
            </tr>
          </thead>
          <tbody>
            {[
              ["IFF + Random Forest", "99.58%", "99.58%", "99.58%", "99.57%"],
              ["IFF + XGBoost", "99.98%", "99.98%", "99.98%", "99.98%"],
              ["IFF + LightGBM", "99.95%", "99.95%", "99.95%", "99.95%"],
              ["IFF + CatBoost", "99.94%", "99.94%", "99.94%", "99.94%"],
              ["CNN + XGBoost", "99.91%", "99.91%", "99.91%", "99.91%"],
              ["RNN + XGBoost", "99.90%", "99.90%", "99.90%", "99.90%"],
              ["LSTM + XGBoost", "99.92%", "99.92%", "99.92%", "99.92%"],
            ].map(row => (
              <tr key={row[0]}>
                {row.map((cell, index) => (
                  <td key={index}>{cell}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  </div>
  
<div className="panel analytics-panel">
  <h3>Model Performance</h3>
  <div className="analytics-chart">
    <BarChart
      items={[
        ["Accuracy", 99.53],
        ["Precision", 99.53],
        ["Recall", 99.53],
        ["Weighted F1", 99.52],
        ["Macro F1", 60],
      ]}
      max={100}
    />
  </div>
</div>

<div className="panel analytics-panel">
  <h3>Model Comparison</h3>
  <p className="comparison-description">
    Comparison of the base machine-learning and deep-learning
    models evaluated on the experimental KDD Cup 1999 subset.
  </p>

  <div className="comparison-chart">
    {[
      ["Random Forest", 99.58],
      ["XGBoost", 99.53],
      ["LightGBM", 99.46],
      ["CatBoost", 99.16],
      ["CNN + XGBoost", 99.31],
      ["RNN + XGBoost", 99.40],
      ["LSTM + XGBoost", 99.12],
    ].map(([name, value]) => (
      <div className="comparison-row" key={name}>
        <span className="comparison-name">{name}</span>
        <div className="comparison-bars">
          <div
            className="comparison-bar comparison-bar-0"
            style={{ width: `${value}%` }}
            title={`${value}%`}
          />
        </div>
      </div>
    ))}
  </div>
</div>


<div className="panel analytics-panel">
  <h3>XGBoost Feature Importance</h3>
  <p className="comparison-description">
    Feature importance score (higher values indicate greater importance).
  </p>

  <div className="feature-importance-chart">
    {[
      ["PCA Component 1", 0.42],
      ["PCA Component 3", 0.23],
      ["IFF Anomaly", 0.16],
      ["PCA Component 2", 0.08],
      ["PCA Component 9", 0.05],
      ["PCA Component 5", 0.048],
      ["PCA Component 6", 0.04],
      ["PCA Component 4", 0.028],
      ["PCA Component 8", 0.027],
      ["PCA Component 7", 0.02],
    ].map(([name, value]) => (
      <div className="importance-row" key={name}>
        <span className="importance-name">{name}</span>
        <div className="importance-track">
          <div
            className="importance-bar"
            style={{ width: `${(value / 0.45) * 100}%` }}
          />
        </div>
        <span className="importance-value">{Number(value).toFixed(3)}</span>
      </div>
    ))}

    <div className="importance-axis">
      <span>0.00</span>
      <span>0.10</span>
      <span>0.20</span>
      <span>0.30</span>
      <span>0.40</span>
      <span>0.45</span>
    </div>
    <div className="importance-axis-title">Feature importance score</div>
  </div>
</div>
<div className="panel chart-panel wide confusion-panel">
  <h3>Confusion Matrix</h3>
  <p>Actual labels compared with predicted labels.</p>

  <div className="confusion-matrix-container">
    <ConfusionMatrix />
  </div>
</div>

</Section>

  
<Section
  id="performance"
  eyebrow="PERFORMANCE"
  title="Performance & Evaluation"
>
  <div className="performance-hero">

    <div>
      <span>YOUR CURRENT IMPLEMENTATION</span>
      <strong>98.81%</strong>
      <p>
        Test accuracy on the current KDD Cup 1999 experiment.
      </p>
    </div>

    <div>
      <span>BASE PAPER · IFF + XGBOOST</span>
      <strong>99.49%</strong>
      <p>
        Reported accuracy in the paper's comparison table.
      </p>
    </div>

  </div>

  <div className="two-col">

    <div className="panel">
      <h3>Current XGBoost</h3>

      <div className="metric-line">
        <span>Accuracy</span>
        <b>98.81%</b>
      </div>

      <div className="metric-line">
        <span>Classes</span>
        <b>23</b>
      </div>

      <div className="metric-line">
        <span>Encoded features</span>
        <b>116</b>
      </div>
    </div>

    <div className="panel">
      <h3>Base paper reported metrics</h3>

      <div className="metric-line">
        <span>Accuracy</span>
        <b>99.49%</b>
      </div>

      <div className="metric-line">
        <span>Precision</span>
        <b>99.50%</b>
      </div>

      <div className="metric-line">
        <span>Recall / F1</span>
        <b>99.49%</b>
      </div>
    </div>

  </div>

  <div className="two-col limits">

    <div className="panel">
      <h3>Limitations</h3>

      <ul>
        <li>Local FastAPI dependency.</li>
        <li>No live packet capture in the current implementation.</li>
        <li>
          PCA, mutual information and confusion matrix
          are not currently exported.
        </li>
        <li>
          KDD Cup 1999 results do not guarantee
          real-world performance.
        </li>
      </ul>
    </div>

    <div className="panel">
      <h3>Future Scope</h3>

      <ul>
        <li>Real-time IDS and edge/5G deployment.</li>
        <li>Federated or distributed learning.</li>
        <li>Automated model monitoring and retraining.</li>
        <li>
          External validation on additional intrusion datasets.
        </li>
      </ul>
    </div>

  </div>
</Section>
        <Section
          id="detect"
          eyebrow="DETECTION CONSOLE"
          title="Run Attack Detection"
        >
          <div className="detect-head">
            <div>
              <p>
                Enter the 41 raw KDD Cup 1999 features and send them
                to your local FastAPI model.
              </p>
            </div>

            <div className="detect-actions">
              <button
                className="btn-primary"
                onClick={predictAttack}
                disabled={loading}
              >
                {loading ? "Analyzing…" : "Run Detection →"}
              </button>

              <button
                className="btn-secondary"
                onClick={() => fileInputRef.current?.click()}
              >
                Upload CSV
              </button>

              <input
                ref={fileInputRef}
                type="file"
                accept=".csv"
                hidden
                onChange={handleCSVUpload}
              />
            </div>
          </div>

          {prediction && (
            <div
              className={
                prediction === "normal"
                  ? "result normal"
                  : "result attack"
              }
            >
              <div>
                <span>DETECTION RESULT</span>
                <h3>
                  {prediction === "normal"
                    ? "Normal Traffic"
                    : "Attack Detected"}
                </h3>
                <p>
                  Predicted class: <b>{prediction}</b>
                </p>
              </div>
            </div>
          )}
        </Section>

      </main>
    </div>
  );
}
export default App;