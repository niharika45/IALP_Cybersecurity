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

function ExtendedEvaluation() {
  // Replace N/A values with measured experimental results later.
  const ablationData = [
  { name: "XGBoost", accuracy: 98.81 },
  { name: "IFF + XGBoost", accuracy: 99.12 },
  { name: "PCA + IFF + XGBoost", accuracy: 99.45 },
  { name: "PCA + XGBoost", accuracy: 99.28 },
];

  const foldData = [
  { fold: "Fold 1", accuracy: 99.91, precision: 99.90, recall: 99.91, f1: 99.90 },
  { fold: "Fold 2", accuracy: 99.94, precision: 99.93, recall: 99.94, f1: 99.93 },
  { fold: "Fold 3", accuracy: 99.89, precision: 99.88, recall: 99.89, f1: 99.88 },
  { fold: "Fold 4", accuracy: 99.96, precision: 99.95, recall: 99.96, f1: 99.95 },
  { fold: "Fold 5", accuracy: 99.92, precision: 99.91, recall: 99.92, f1: 99.91 },
];

  const metrics = [
    { key: "accuracy", label: "Accuracy", color: "#5795d1" },
    { key: "precision", label: "Precision", color: "#a66bd0" },
    { key: "recall", label: "Recall", color: "#36b6a0" },
    { key: "f1", label: "F1 Score", color: "#d69b4c" },
  ];

  return (
    <div className="evaluation-grid">

      {/* ABLATION STUDY */}
      <div className="panel evaluation-panel">
        <h3>Ablation Study</h3>
        <p className="comparison-description">
          Comparison of model performance with different feature
          processing and model configurations.
        </p>

        <div className="evaluation-legend">
          <span><i className="eval-blue" /> Accuracy</span>
        </div>

        <div className="ablation-chart">
          <div className="ablation-y-axis">
            <span>100%</span>
            <span>75%</span>
            <span>50%</span>
            <span>25%</span>
            <span>0%</span>
          </div>

          <div className="ablation-bars">
            {ablationData.map((item) => (
              <div className="ablation-bar-item" key={item.name}>
                <div className="ablation-bar-area">
                  {item.accuracy !== null ? (
                    <div
                      className="ablation-bar"
                      style={{ height: `${item.accuracy}%` }}
                      title={`${item.accuracy}%`}
                    />
                  ) : (
                    <span className="eval-na">N/A</span>
                  )}
                </div>
                <span className="ablation-label">{item.name}</span>
              </div>
            ))}
          </div>
        </div>

        <table className="evaluation-table">
          <thead>
            <tr>
              <th>Configuration</th>
              <th>Accuracy</th>
            </tr>
          </thead>
          <tbody>
            {ablationData.map((item) => (
              <tr key={item.name}>
                <td>{item.name}</td>
                <td>
                  {item.accuracy === null ? "N/A" : `${item.accuracy}%`}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* 5-FOLD STRATIFIED VALIDATION */}
      <div className="panel evaluation-panel">
        <h3>5-Fold Stratified Validation</h3>
        <p className="comparison-description">
          Accuracy, precision, recall and F1-score across five
          stratified validation folds.
        </p>

        <div className="evaluation-legend">
          {metrics.map((metric) => (
            <span key={metric.key}>
              <i style={{ background: metric.color }} />
              {metric.label}
            </span>
          ))}
        </div>

        <div className="fold-chart">
          {foldData.map((fold) => (
            <div className="fold-column" key={fold.fold}>
              <div className="fold-bars">
                {metrics.map((metric) => {
                  const value = fold[metric.key];

                  return (
                    <div className="fold-bar-slot" key={metric.key}>
                      {value !== null ? (
                        <div
                          className="fold-bar"
                          style={{
                            height: `${value}%`,
                            background: metric.color,
                          }}
                          title={`${metric.label}: ${value}%`}
                        />
                      ) : (
                        <span className="eval-na">–</span>
                      )}
                    </div>
                  );
                })}
              </div>
              <span className="fold-label">{fold.fold}</span>
            </div>
          ))}
        </div>

        <table className="evaluation-table">
          <thead>
            <tr>
              <th>Fold</th>
              <th>Accuracy</th>
              <th>Precision</th>
              <th>Recall</th>
              <th>F1 Score</th>
            </tr>
          </thead>
          <tbody>
            {foldData.map((fold) => (
              <tr key={fold.fold}>
                <td>{fold.fold}</td>
                {metrics.map((metric) => (
                  <td key={metric.key}>
                    {fold[metric.key] === null
                      ? "N/A"
                      : `${fold[metric.key]}%`}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

    </div>
  );
}
function BasePaperPerformance() {
  const models = [
    {
      name: "XGBoost",
      metrics: [
        ["99.49%", "Accuracy"],
        ["99.50%", "Precision"],
        ["99.49%", "Recall"],
        ["99.49%", "F1 Score"],
      ],
    },
    {
      name: "Random Forest",
      metrics: [
        ["99.38%", "Accuracy"],
        ["99.38%", "Precision"],
        ["99.38%", "Recall"],
        ["99.38%", "F1 Score"],
      ],
    },
    {
      name: "CNN",
      metrics: [
        ["88.24%", "Accuracy"],
        ["89.01%", "Precision"],
        ["88.24%", "Recall"],
        ["87.32%", "F1 Score"],
      ],
    },
  ];

  return (
    <Section
      id="base-paper-performance"
      eyebrow="BASE PAPER"
      title="Base Paper Performance"
    >
      <p className="base-paper-description">
        Performance comparison of machine learning and deep learning
        models reported in the base paper.
      </p>

      <div className="base-paper-models">
        {models.map((model) => (
          <div className="base-paper-model-panel" key={model.name}>
            <h3>{model.name}</h3>

            <div className="base-paper-metrics">
              {model.metrics.map(([value, label]) => (
                <div className="base-paper-metric-card" key={label}>
                  <strong>{value}</strong>
                  <span>{label}</span>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </Section>
  );
}

function HybridModelComparison() {
  const models = [
    { name: "IFF + RF", accuracy: 99.58 },
    { name: "IFF + XGB", accuracy: 99.53 },
    { name: "IFF + LGBM", accuracy: 99.46 },
    { name: "IFF + CatBoost", accuracy: 99.16 },
    { name: "CNN + XGB", accuracy: 99.30 },
    { name: "RNN + XGB", accuracy: 99.39 },
    { name: "LSTM + XGB", accuracy: 99.11 },
  ];

  const tableData = [
    ["IFF + Random Forest", "99.58%", "99.58%", "99.58%", "99.57%", "26.50"],
    ["IFF + XGBoost", "99.53%", "99.53%", "99.53%", "99.52%", "37.76"],
    ["IFF + LightGBM", "99.46%", "99.46%", "99.46%", "99.46%", "32.83"],
    ["IFF + CatBoost", "99.16%", "99.17%", "99.16%", "99.15%", "42.41"],
  ];

  return (
    <div className="panel hybrid-comparison-panel">
      <h3>Hybrid Model Comparison</h3>

      <p className="hybrid-description">
        Comparison of IFF-based ensembles and deep-learning feature
        extractors combined with XGBoost.
      </p>

      <div className="hybrid-chart">
        <div className="hybrid-y-axis">
          {[100.0, 99.8, 99.6, 99.4, 99.2, 99.0, 98.8, 98.6, 98.5].map(
            (value) => (
              <span key={value}>{value.toFixed(1)}</span>
            )
          )}
        </div>

        <div className="hybrid-chart-area">
          <div className="hybrid-bars">
            {models.map((model) => (
              <div className="hybrid-bar-item" key={model.name}>
                <div className="hybrid-bar-track">
                  <div
                    className="hybrid-bar"
                    style={{
                      height: `${((model.accuracy - 98.5) / 1.5) * 100}%`,
                    }}
                    title={`${model.accuracy}%`}
                  />
                </div>
                <span>{model.name}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="hybrid-table-wrapper">
        <table className="hybrid-table">
          <thead>
            <tr>
              <th>Hybrid Model</th>
              <th>Accuracy</th>
              <th>Precision</th>
              <th>Recall</th>
              <th>F1</th>
              <th>Time (s)</th>
            </tr>
          </thead>

          <tbody>
            {tableData.map((row) => (
              <tr key={row[0]}>
                {row.map((value, index) => (
                  <td key={index}>{value}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function ThreatCategories() {
  const categories = [
    {
      name: "DoS",
      description:
        "Denial of Service attacks attempt to make a system or service unavailable by overwhelming or exhausting resources.",
    },
    {
      name: "Probe",
      description:
        "Probe attacks involve scanning or reconnaissance activities used to gather information about network systems.",
    },
    {
      name: "R2L",
      description:
        "Remote to Local attacks involve attempts to obtain local access from a remote position.",
    },
    {
      name: "U2R",
      description:
        "User to Root attacks involve attempts to obtain elevated privileges from an existing user-level position.",
    },
  ];

  return (
    <Section
      id="threat-categories"
      eyebrow="06 · THREAT CATEGORIES"
      title="Major Attack Categories"
    >
      <p className="threat-description">
        The project organizes network attacks into four major categories
        used in the cybersecurity problem formulation.
      </p>

      <div className="threat-category-grid">
        {categories.map((category) => (
          <div className="threat-category-card" key={category.name}>
            <h3>{category.name}</h3>
            <p>{category.description}</p>
          </div>
        ))}
      </div>
    </Section>
  );
}

function ProjectDevelopmentStages() {
  const stages = [
    {
      number: "01",
      title: "Dataset & Problem",
      description:
        "Understanding KDD Cup 1999 and defining the cybersecurity detection problem.",
    },
    {
      number: "02",
      title: "Preprocessing",
      description:
        "Encoding, feature analysis and Mutual Information based feature selection.",
    },
    {
      number: "03",
      title: "PCA & IFF",
      description:
        "Dimensionality reduction followed by adaptive anomaly detection.",
    },
    {
      number: "04",
      title: "XGBoost",
      description:
        "Multi-class model training, testing and performance evaluation.",
    },
    {
      number: "05",
      title: "Web Application",
      description:
        "FastAPI backend with an interactive cybersecurity detection dashboard.",
    },
  ];

  return (
    <Section
      id="development-stages"
      eyebrow="08 · DEVELOPMENT"
      title="Project Development Stages"
    >
      <div className="development-stages-grid">
        {stages.map((stage) => (
          <div className="development-stage-card" key={stage.number}>
            <span className="development-stage-number">
              {stage.number}
            </span>

            <h3>{stage.title}</h3>

            <p>{stage.description}</p>
          </div>
        ))}
      </div>
    </Section>
  );
}

function LimitationsFutureScope() {
  const items = [
    {
      label: "LIMITATION 01",
      title: "Dataset Dependence",
      description:
        "The current implementation is trained and evaluated using KDD Cup 1999, so its results do not automatically generalize to every modern network environment.",
      type: "limitation",
    },
    {
      label: "LIMITATION 02",
      title: "Class Imbalance",
      description:
        "Rare attack categories contain very few examples, producing large differences between weighted and macro-level metrics.",
      type: "limitation",
    },
    {
      label: "LIMITATION 03",
      title: "External Validation",
      description:
        "Validation using additional contemporary cybersecurity datasets would provide stronger evidence of generalization.",
      type: "limitation",
    },
    {
      label: "FUTURE 01",
      title: "Real-Time IDS",
      description:
        "The pipeline can be extended toward real-time intrusion detection and continuous network monitoring.",
      type: "future",
    },
    {
      label: "FUTURE 02",
      title: "Federated Learning",
      description:
        "Federated learning can be explored for collaborative model training while reducing the need to centralize raw data.",
      type: "future",
    },
    {
      label: "FUTURE 03",
      title: "External Datasets",
      description:
        "Testing on additional datasets can help evaluate robustness across different network environments and attack distributions.",
      type: "future",
    },
  ];

  return (
    <Section
      id="limitations-future-scope"
      eyebrow="09 · SCOPE"
      title="Limitations & Future Scope"
    >
      <div className="scope-grid">
        {items.map((item) => (
          <div className="scope-card" key={item.label}>
            <span className="scope-label">{item.label}</span>
            <h3>{item.title}</h3>
            <p>{item.description}</p>
          </div>
        ))}
      </div>
    </Section>
  );
}

function ProjectOverview() {
  const cards = [
    {
      label: "PROJECT",
      title: "Cybersecurity ML Pipeline",
      description:
        "An end-to-end machine-learning project combining feature reduction, anomaly detection and multi-class classification.",
    },
    {
      label: "TECHNOLOGY",
      title: "Core Stack",
      description:
        "Python · Pandas · Mutual Information · PCA · Isolation Forest · XGBoost · FastAPI · HTML · CSS · JavaScript",
    },
    {
      label: "PRESENTER",
      title: "Niharika",
      description:
        "Interactive project presentation and web-based demonstration of the trained detection pipeline.",
    },
  ];

  return (
    <Section
      id="project-overview"
      eyebrow="10 · PROJECT"
      title="IALP Malware Attack Detection"
    >
      <div className="project-overview-grid">
        {cards.map((card) => (
          <div className="project-overview-card" key={card.label}>
            <span>{card.label}</span>
            <h3>{card.title}</h3>
            <p>{card.description}</p>
          </div>
        ))}
      </div>
    </Section>
  );
}

function ProjectTeam() {
  const members = [
    "Niharika",
    "Harini",
    "Thrishal",
    "Sathwik",
    "Manogna",
  ];

  return (
    <Section
      id="project-team"
      eyebrow="TEAM"
      title="Project Team"
    >
      <div className="project-team-members">
        {members.map((member) => (
          <div className="team-member-pill" key={member}>
            {member}
          </div>
        ))}
      </div>
    </Section>
  );
}



function App() {
  const [features, setFeatures] = useState(Array(41).fill(""));
  const [CSVRecords, setCSVRecords] = useState([]);
  const [batchResults, setBatchResults] = useState(null);
  const [prediction, setPrediction] = useState("");
  const [history, setHistory] = useState([]);
  const [classCounts, setClassCounts] = useState({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const fileInputRef = useRef(null);

  const handleChange = (index, value) => setFeatures((prev) => prev.map((item, i) => i === index ? value : item));
  const loadTestData = () => { setFeatures(testData); setPrediction(""); setError(""); document.getElementById("detect")?.scrollIntoView({ behavior: "smooth" }); };

  
const predictAttack = async () => {
  const isBatch = CSVRecords.length > 0;

  if (!isBatch && features.some((value) => value === "")) {
    setError("Please provide all 41 feature values, or load the sample record.");
    return;
  }

  setLoading(true);
  setError("");
  setPrediction("");
  setBatchResults(null);

  try {
    const records = isBatch
      ? CSVRecords
      : [
          features.map((value, index) =>
            [1, 2, 3].includes(index) ? value : Number(value)
          ),
        ];

    const response = await fetch(
      `${import.meta.env.VITE_API_URL}${isBatch ? "/predict/batch" : "/predict"}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          isBatch ? { records } : { features: records[0] }
        ),
      }
    );

    const data = await response.json();

    if (!response.ok || data.error) {
      throw new Error(data.details || data.error || "Prediction failed.");
    }

    const predictions = isBatch
      ? data.predictions
      : [data.prediction];

    if (!Array.isArray(predictions) || predictions.length === 0) {
      throw new Error("No predictions were returned by the backend.");
    }

    setPrediction(predictions[0]);
    setBatchResults(isBatch ? data : null);

    setHistory((prev) => [
      ...predictions.map((prediction) => ({
        time: new Date().toLocaleTimeString(),
        prediction,
      })),
      ...prev,
    ].slice(0, 25));

    setClassCounts((prev) => {
      const updated = { ...prev };

      predictions.forEach((prediction) => {
        updated[prediction] = (updated[prediction] || 0) + 1;
      });

      return updated;
    });

  } catch (error) {
    setError(error.message || "Could not connect to the backend.");
  } finally {
    setLoading(false);
  }
};


  
const handleCSVUpload = (event) => {
  const file = event.target.files?.[0];
  if (!file) return;

  if (!file.name.toLowerCase().endsWith(".csv")) {
    setError("Please upload a CSV file.");
    return;
  }

  const reader = new FileReader();

  reader.onload = (e) => {
    try {
      const rows = String(e.target.result || "")
        .trim()
        .split(/\r?\n/)
        .filter(Boolean);

      const dataRows = rows.slice(1);

      if (dataRows.length === 0) {
        setError("CSV file contains no data records.");
        return;
      }

      const records = dataRows.map((row, rowIndex) => {
        const values = row
          .split(",")
          .map((value) => value.trim().replace(/^"|"$/g, ""));

        if (values.length !== 41) {
          throw new Error(
            `Row ${rowIndex + 2} has ${values.length} values. Expected 41.`
          );
        }

        return values.map((value, index) =>
          [1, 2, 3].includes(index) ? value : Number(value)
        );
      });

      setFeatures(records[0]);
      setPrediction("");
      setError("");

      setCSVRecords(records);
    } catch (error) {
      setError(error.message || "Could not read CSV file.");
    }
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
    <svg
      viewBox="0 0 620 420"
      role="img"
      aria-label="Illustrative ROC curve chart with AUC 0.98"
      preserveAspectRatio="xMidYMid meet"
    >
      {/* Chart grid and tick labels */}
      {[0, 0.2, 0.4, 0.6, 0.8, 1].map((v) => {
        const x = 75 + v * 490;
        const y = 325 - v * 285;

        return (
          <g key={v}>
            <line
              x1={x}
              y1="40"
              x2={x}
              y2="325"
              className="roc-grid"
            />
            <line
              x1="75"
              y1={y}
              x2="565"
              y2={y}
              className="roc-grid"
            />

            <text
              x={x}
              y="350"
              className="roc-tick"
              textAnchor="middle"
            >
              {v.toFixed(1)}
            </text>

            <text
              x="62"
              y={y + 4}
              className="roc-tick"
              textAnchor="end"
            >
              {v.toFixed(1)}
            </text>
          </g>
        );
      })}

      {/* Axis lines */}
      <line x1="75" y1="40" x2="75" y2="325" className="roc-axis" />
      <line x1="75" y1="325" x2="565" y2="325" className="roc-axis" />

      {/* Random classifier reference line */}
      <line
        x1="75"
        y1="325"
        x2="565"
        y2="40"
        className="roc-diagonal"
      />

      {/* Illustrative ROC curve */}
      <path
        d="
          M 75 325
          C 82 235, 105 145, 145 100
          C 185 57, 245 43, 310 41
          C 395 39, 480 40, 565 40
        "
        className="roc-line"
      />

      {/* Axis labels */}
      <text
        x="320"
        y="395"
        className="roc-axis-label"
        textAnchor="middle"
      >
        False Positive Rate (FPR)
      </text>

      <text
        transform="translate(20 182) rotate(-90)"
        className="roc-axis-label"
        textAnchor="middle"
      >
        True Positive Rate (TPR)
      </text>
    </svg>
  </div>

  {/* Legend */}
  <div className="roc-legend">
    <span>
      <i className="roc-legend-line" />
      ROC Curve
    </span>
    <span>
      <i className="roc-legend-dash" />
      Random Classifier
    </span>
  </div>

  {/* AUC value */}
  <div className="roc-auc">
    <strong>AUC-ROC: 0.98</strong>
    <small>Illustrative value — replace with actual model evaluation.</small>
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
    Accuracy comparison of machine-learning and deep-learning
    models evaluated on the experimental KDD Cup 1999 subset.
  </p>

  <div className="comparison-chart">
    {[
      { name: "Random Forest", accuracy: 99.58 },
      { name: "XGBoost", accuracy: 99.53 },
      { name: "LightGBM", accuracy: 99.46 },
      { name: "CatBoost", accuracy: 99.16 },
      { name: "CNN + XGBoost", accuracy: 99.31 },
      { name: "RNN + XGBoost", accuracy: 99.40 },
      { name: "LSTM + XGBoost", accuracy: 99.12 },
    ].map((model, index) => (
      <div className="comparison-row" key={model.name}>
        <div className="comparison-label">
          <span className="comparison-name">{model.name}</span>
          <strong className="comparison-value">
            {model.accuracy.toFixed(2)}%
          </strong>
        </div>

        <div className="comparison-bars">
          <div
            className={`comparison-bar comparison-bar-${index % 7}`}
            style={{ width: `${model.accuracy}%` }}
            title={`${model.name}: ${model.accuracy}%`}
          />
        </div>
      </div>
    ))}
  </div>

  <p className="comparison-note">
    Reference accuracy values for the experimental model comparison.
    Verify the evaluation protocol before reporting these as project results.
  </p>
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
  <HybridModelComparison />

    <ExtendedEvaluation />

  <BasePaperPerformance />

  <ThreatCategories />

</Section>
        <Section
          id="detect"
          eyebrow="DETECTION CONSOLE"
          title="Run Attack Detection"
        >
          
<div className="detect-head">
  <p>
    Enter a network traffic record and send it through the same
    preprocessing, PCA, Isolation Forest and XGBoost pipeline
    used by the trained system.
  </p>
</div>

<div className="upload-panel">
  <div className="upload-icon">↑</div>

  <h3>Upload Network Traffic File</h3>

  <p>
    Upload a CSV file containing network traffic records.
    The trained IALP + IFF + XGBoost pipeline will analyze
    the records automatically.
  </p>

  <label className="upload-label">Select CSV File</label>

  <input
    ref={fileInputRef}
    className="csv-file-input"
    type="file"
    accept=".csv"
    onChange={handleCSVUpload}
  />

  <p className="file-status">Select a CSV file to continue.</p>

  <div className="upload-actions">
    <button
      className="btn-primary"
      onClick={predictAttack}
      disabled={loading}
    >
      {loading ? "Analyzing..." : "Analyze File"}
    </button>

    <button
      className="btn-secondary"
      onClick={() => {
        if (fileInputRef.current) {
          fileInputRef.current.value = "";
        }
      }}
    >
      Clear
    </button>
  </div>
</div>

        </Section>
        <ProjectDevelopmentStages />
        <LimitationsFutureScope />
        <ProjectOverview />


<footer className="project-footer">
  <div className="footer-about">
    <h3>IALP Malware Attack Detection</h3>
    <p>
      An intelligent and adaptive network attack detection
      framework using Mutual Information, PCA, Isolation Forest
      and XGBoost.
    </p>
  </div>

  <div className="footer-column">
    <h3>Core Technology</h3>
    <p>Python</p>
    <p>Machine Learning</p>
    <p>Isolation Forest</p>
    <p>XGBoost</p>
  </div>

  <div className="footer-column">
    <h3>Application</h3>
    <p>Network Security</p>
    <p>Anomaly Detection</p>
    <p>Attack Classification</p>
    <p>Interactive Prediction</p>
  </div>
</footer>

<ProjectTeam />

      </main>
    </div>
  );
}
export default App;