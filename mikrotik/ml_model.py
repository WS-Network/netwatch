"""
MikroTik Configuration ML Model
Machine-learning based misconfiguration detection using Isolation Forest
and feature engineering from RouterOS configuration data.

Two approaches:
1. Anomaly detection (unsupervised) - learns "normal" config patterns, flags outliers
2. Rule-confidence scoring - ML model weights rule-based findings by severity patterns

The model improves as more device configurations are collected and stored.
"""

import os
import json
import numpy as np
from datetime import datetime

try:
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    import joblib
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    print("[!] scikit-learn not installed. ML features will be limited.")


# Features used by the ML model - must match config_parser.extract_config_features output
NUMERIC_FEATURES = [
    "firewall_rule_count",
    "has_input_chain",
    "has_forward_chain",
    "has_drop_rule",
    "has_reject_rule",
    "input_accept_count",
    "input_drop_count",
    "forward_drop_count",
    "nat_rule_count",
    "has_masquerade",
    "has_dst_nat",
    "dst_nat_count",
    "total_services",
    "enabled_services",
    "telnet_enabled",
    "ftp_enabled",
    "www_enabled",
    "api_enabled",
    "ssh_enabled",
    "winbox_enabled",
    "user_count",
    "has_admin_user",
    "dns_allow_remote",
    "has_dhcp_server",
    "interface_count",
    "running_interfaces",
    "snmp_enabled",
    "bandwidth_server_enabled",
    "proxy_enabled",
    "socks_enabled",
    "has_wireless",
    "ip_address_count",
    "route_count",
    "has_default_route",
    "ntp_enabled",
    "logging_rule_count",
    "cpu_load_pct",
    "total_memory_mb",
    "free_memory_mb",
]


def features_to_vector(features_dict):
    """Convert a features dict to a numeric numpy array."""
    vec = []
    for name in NUMERIC_FEATURES:
        val = features_dict.get(name, 0)
        if isinstance(val, bool):
            val = int(val)
        elif isinstance(val, str):
            try:
                val = float(val)
            except (ValueError, TypeError):
                val = 0
        vec.append(float(val))
    return np.array(vec).reshape(1, -1)


class MikroTikMLModel:
    """ML model for MikroTik misconfiguration detection."""

    def __init__(self, model_dir=None):
        self.model_dir = model_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "output", "models"
        )
        os.makedirs(self.model_dir, exist_ok=True)

        self.anomaly_model = None
        self.scaler = None
        self.training_data = []
        self.model_path = os.path.join(self.model_dir, "mikrotik_anomaly_model.joblib")
        self.scaler_path = os.path.join(self.model_dir, "mikrotik_scaler.joblib")
        self.training_data_path = os.path.join(self.model_dir, "mikrotik_training_data.json")

        # Load existing model and data if available
        self._load_model()
        self._load_training_data()

    def _load_model(self):
        """Load a previously trained model from disk."""
        if not SKLEARN_AVAILABLE:
            return
        try:
            if os.path.exists(self.model_path) and os.path.exists(self.scaler_path):
                self.anomaly_model = joblib.load(self.model_path)
                self.scaler = joblib.load(self.scaler_path)
                print(f"[ML] Loaded existing model from {self.model_path}")
        except Exception as e:
            print(f"[ML] Could not load existing model: {e}")

    def _load_training_data(self):
        """Load previously stored training data."""
        try:
            if os.path.exists(self.training_data_path):
                with open(self.training_data_path, "r") as f:
                    self.training_data = json.load(f)
                print(f"[ML] Loaded {len(self.training_data)} stored config profiles")
        except Exception as e:
            print(f"[ML] Could not load training data: {e}")

    def _save_training_data(self):
        """Save training data to disk."""
        try:
            with open(self.training_data_path, "w") as f:
                json.dump(self.training_data, f, indent=2, default=str)
        except Exception as e:
            print(f"[ML] Could not save training data: {e}")

    def add_config_sample(self, features_dict, device_ip="unknown"):
        """
        Add a configuration feature set to the training data pool.
        Called every time a new device is analyzed.
        """
        sample = {
            "timestamp": datetime.now().isoformat(),
            "device_ip": device_ip,
            "features": {k: v for k, v in features_dict.items()
                        if k in NUMERIC_FEATURES or k == "routeros_version"},
        }
        self.training_data.append(sample)
        self._save_training_data()

    def train(self, min_samples=3):
        """
        Train (or retrain) the anomaly detection model on collected data.
        Requires at least min_samples configurations to train meaningfully.
        """
        if not SKLEARN_AVAILABLE:
            print("[ML] scikit-learn not available. Cannot train.")
            return False

        if len(self.training_data) < min_samples:
            print(f"[ML] Not enough data to train ({len(self.training_data)}/{min_samples}). "
                  f"Collect more device configs first.")
            return False

        print(f"[ML] Training anomaly model on {len(self.training_data)} configuration profiles...")

        # Build feature matrix
        X = []
        for sample in self.training_data:
            vec = features_to_vector(sample["features"])
            X.append(vec.flatten())
        X = np.array(X)

        # Scale features
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)

        # Train Isolation Forest
        # contamination = expected proportion of anomalies
        # With few samples, use a conservative contamination
        contamination = min(0.1, 1.0 / len(self.training_data))
        self.anomaly_model = IsolationForest(
            contamination=contamination,
            n_estimators=100,
            random_state=42,
        )
        self.anomaly_model.fit(X_scaled)

        # Save model
        joblib.dump(self.anomaly_model, self.model_path)
        joblib.dump(self.scaler, self.scaler_path)
        print(f"[ML] Model trained and saved to {self.model_path}")

        return True

    def predict(self, features_dict):
        """
        Run anomaly detection on a single configuration.
        
        Returns:
            dict with:
                - is_anomaly: bool
                - anomaly_score: float (-1 = anomaly, 1 = normal, higher = more normal)
                - feature_contributions: dict of feature -> deviation_score
        """
        if not SKLEARN_AVAILABLE or self.anomaly_model is None or self.scaler is None:
            return {"is_anomaly": False, "anomaly_score": 0, "feature_contributions": {},
                    "message": "ML model not available or not trained yet"}

        try:
            vec = features_to_vector(features_dict)
            vec_scaled = self.scaler.transform(vec)

            # Get prediction
            prediction = self.anomaly_model.predict(vec_scaled)[0]  # -1 = anomaly, 1 = normal
            score = self.anomaly_model.score_samples(vec_scaled)[0]

            # Compute feature contributions
            # Z-score of each feature compared to the training mean
            contributions = {}
            for i, name in enumerate(NUMERIC_FEATURES):
                if i < vec_scaled.shape[1]:
                    z = abs(vec_scaled[0][i])
                    if z > 1.5:  # Only report features that deviate significantly
                        contributions[name] = round(float(z), 2)

            return {
                "is_anomaly": prediction == -1,
                "anomaly_score": round(float(score), 4),
                "feature_contributions": contributions,
                "message": "Anomaly detected" if prediction == -1 else "Configuration within normal range",
            }
        except Exception as e:
            return {"is_anomaly": False, "anomaly_score": 0, "feature_contributions": {},
                    "message": f"ML prediction error: {e}"}


# Module-level singleton
_model_instance = None


def get_model(model_dir=None):
    """Get or create the singleton ML model instance."""
    global _model_instance
    if _model_instance is None:
        _model_instance = MikroTikMLModel(model_dir)
    return _model_instance


def detect_anomalies(features_dict):
    """
    Run ML anomaly detection on config features.
    Returns a list of anomaly descriptions (empty if no anomalies detected).
    """
    model = get_model()
    
    # Add this config to training data
    model.add_config_sample(features_dict)
    
    # Retrain if we have enough data
    if len(model.training_data) >= 3 and (
        model.anomaly_model is None or len(model.training_data) % 5 == 0
    ):
        model.train()

    # Run prediction
    result = model.predict(features_dict)
    
    anomalies = []
    if result["is_anomaly"]:
        anomalies.append({
            "type": "anomaly_detection",
            "severity": "medium",
            "title": "ML Model: Configuration anomaly detected",
            "details": result["message"],
            "anomaly_score": result["anomaly_score"],
            "contributing_features": result["feature_contributions"],
        })

        # Add specific anomaly descriptions based on contributing features
        for feature, z_score in result.get("feature_contributions", {}).items():
            human_name = feature.replace("_", " ").title()
            anomalies.append({
                "type": "feature_anomaly",
                "severity": "low",
                "title": f"ML Model: Unusual value for '{human_name}'",
                "details": f"Feature '{feature}' deviates {z_score:.1f} standard deviations from the norm.",
                "feature": feature,
                "z_score": z_score,
            })

    return anomalies
