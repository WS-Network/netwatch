"""
NetWatch DL Training Pipeline
==============================
Manages training the autoencoder on synthetic + real device data,
persists models, and provides inference API for the web app.
"""

import os
import json
import numpy as np
from datetime import datetime

from .autoencoder import (
    ConfigAutoencoder,
    generate_synthetic_configs,
    dicts_to_matrix,
    features_dict_to_array,
    FEATURE_NAMES,
)

MODEL_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "output", "dl_model",
)


class DLPipeline:
    """
    End-to-end deep-learning pipeline for config anomaly detection.
    Manages the autoencoder, synthetic pre-training, incremental training,
    and inference.
    """

    def __init__(self, model_dir=None):
        self.model_dir = model_dir or MODEL_DIR
        os.makedirs(self.model_dir, exist_ok=True)

        self.model = ConfigAutoencoder(input_dim=len(FEATURE_NAMES), latent_dim=8)
        self.real_samples = []     # list of feature dicts from real devices
        self._samples_path = os.path.join(self.model_dir, "real_samples.json")
        self._load_state()

    # ------------------------------------------------------------------ io

    def _load_state(self):
        """Load saved model weights and sample history."""
        if self.model.load(self.model_dir):
            pass  # weights loaded
        # Load real samples
        if os.path.exists(self._samples_path):
            try:
                with open(self._samples_path, "r") as f:
                    self.real_samples = json.load(f)
            except Exception:
                self.real_samples = []

    def _save_state(self):
        self.model.save(self.model_dir)
        with open(self._samples_path, "w") as f:
            json.dump(self.real_samples, f, indent=2, default=str)

    # ------------------------------------------------------------------ train

    def bootstrap_train(self, n_synthetic=200, epochs=250, verbose=True):
        """
        Train on synthetic data to establish a baseline.
        Called once when no real data is available yet.
        """
        if verbose:
            print("[DL] Generating synthetic training data...")
        synth = generate_synthetic_configs(n=n_synthetic)
        X = dicts_to_matrix(synth)

        # Also include any real samples we've seen
        if self.real_samples:
            X_real = dicts_to_matrix([s["features"] for s in self.real_samples])
            X = np.vstack([X, X_real])

        if verbose:
            print(f"[DL] Training autoencoder on {X.shape[0]} samples ({n_synthetic} synthetic + {len(self.real_samples)} real)...")

        history = self.model.fit(X, epochs=epochs, batch_size=32, verbose=verbose)
        self._save_state()

        return {
            "status": "trained",
            "samples": X.shape[0],
            "synthetic": n_synthetic,
            "real": len(self.real_samples),
            "final_loss": history[-1] if history else None,
            "epochs": epochs,
        }

    def incremental_train(self, epochs=200, verbose=True):
        """
        Retrain model incorporating new real device data.
        Falls back to bootstrap if model isn't trained yet.
        Uses 200 epochs with cosine LR schedule for thorough training.
        """
        if not self.model.trained or len(self.real_samples) < 1:
            return self.bootstrap_train(verbose=verbose)

        synth = generate_synthetic_configs(n=150)
        X_synth = dicts_to_matrix(synth)
        X_real = dicts_to_matrix([s["features"] for s in self.real_samples])

        # Weight real data more heavily by repeating it
        repeat = max(1, 150 // max(len(self.real_samples), 1))
        X_real_weighted = np.tile(X_real, (repeat, 1))

        X = np.vstack([X_synth, X_real_weighted])

        if verbose:
            print(f"[DL] Incremental training on {X.shape[0]} samples ({epochs} epochs)...")

        history = self.model.fit(X, epochs=epochs, batch_size=32, verbose=verbose)
        self._save_state()

        return {
            "status": "retrained",
            "samples": X.shape[0],
            "real": len(self.real_samples),
            "final_loss": history[-1] if history else None,
            "epochs": epochs,
        }

    # ------------------------------------------------------------------ infer

    def add_real_sample(self, features_dict, device_ip="unknown"):
        """Store a real device's config features for future training."""
        self.real_samples.append({
            "ip": device_ip,
            "timestamp": datetime.now().isoformat(),
            "features": {k: v for k, v in features_dict.items() if k in FEATURE_NAMES},
        })
        self._save_state()

    def analyze(self, features_dict):
        """
        Run DL anomaly detection on a single device config.
        Returns a rich result dict with per-feature breakdown.
        """
        if not self.model.trained:
            # Auto-bootstrap on first run
            self.bootstrap_train(verbose=False)

        vec = features_dict_to_array(features_dict).reshape(1, -1)
        results = self.model.predict(vec)
        result = results[0]

        # Map per-feature errors to names
        feature_errors = {}
        for i, err in enumerate(result["per_feature_error"]):
            if i < len(FEATURE_NAMES) and err > 0.05:
                feature_errors[FEATURE_NAMES[i]] = round(err, 4)

        # Sort by error magnitude
        top_anomalies = sorted(feature_errors.items(), key=lambda x: -x[1])[:10]

        return {
            "is_anomaly": result["is_anomaly"],
            "reconstruction_error": round(result["reconstruction_error"], 6),
            "threshold": round(result["threshold"], 6),
            "anomaly_ratio": round(result["reconstruction_error"] / max(result["threshold"], 1e-8), 3),
            "top_feature_anomalies": [
                {"feature": name, "error": err, "human_name": name.replace("_", " ").title()}
                for name, err in top_anomalies
            ],
            "latent_vector": self.model.encode(vec).flatten().tolist(),
        }

    # ------------------------------------------------------------------ import

    def import_config_text(self, export_text, label="imported"):
        """
        Import a RouterOS /export text as a real training sample.
        Parses the export, extracts 39 ML features, stores the sample.
        Returns a dict with extracted features and sample count.
        """
        from mikrotik.config_parser import extract_features_from_export_only
        features = extract_features_from_export_only(export_text)
        self.add_real_sample(features, device_ip=label)
        return {
            "status": "imported",
            "label": label,
            "features_extracted": len([v for v in features.values() if v]),
            "total_real_samples": len(self.real_samples),
            "features": {k: v for k, v in features.items() if k in FEATURE_NAMES},
        }

    # ------------------------------------------------------------------ augment

    def augment_samples(self, multiplier=5, noise_std=0.05):
        """
        Generate augmented training data from existing real samples.
        
        For each real sample, creates `multiplier` variants with:
          - Gaussian noise on continuous features
          - Random bit-flip on binary features
          - Bounded clamping to valid ranges
        
        Returns the number of augmented samples added to the training set.
        """
        if not self.real_samples:
            return {"status": "error", "message": "No real samples to augment. Import or scan a device first."}

        rng = np.random.default_rng()
        binary_features = {
            "has_input_chain", "has_forward_chain", "has_drop_rule", "has_reject_rule",
            "has_masquerade", "has_dst_nat", "telnet_enabled", "ftp_enabled",
            "www_enabled", "api_enabled", "ssh_enabled", "winbox_enabled",
            "has_admin_user", "dns_allow_remote", "has_dhcp_server",
            "snmp_enabled", "bandwidth_server_enabled", "proxy_enabled",
            "socks_enabled", "has_wireless", "has_default_route", "ntp_enabled",
        }

        new_samples = []
        for sample in self.real_samples:
            orig = sample["features"]
            for _ in range(multiplier):
                aug = {}
                for feat in FEATURE_NAMES:
                    val = float(orig.get(feat, 0))
                    if feat in binary_features:
                        # 10 % chance of flipping a binary feature
                        if rng.random() < 0.10:
                            aug[feat] = 1 - int(val)
                        else:
                            aug[feat] = int(val)
                    else:
                        # Add proportional Gaussian noise (minimum ±1)
                        scale = max(abs(val) * noise_std, 1.0)
                        noisy = val + rng.normal(0, scale)
                        # Keep non-negative and rounded for counts
                        aug[feat] = max(0, round(noisy)) if val == int(val) else max(0.0, round(noisy, 2))
                new_samples.append(aug)

        count_before = len(self.real_samples)
        for i, aug in enumerate(new_samples):
            self.real_samples.append({
                "ip": "augmented",
                "timestamp": datetime.now().isoformat(),
                "features": aug,
            })
        self._save_state()

        return {
            "status": "ok",
            "original_samples": count_before,
            "augmented_created": len(new_samples),
            "total_real_samples": len(self.real_samples),
        }

    def get_status(self):
        """Return current model status for the UI."""
        real_count = sum(1 for s in self.real_samples if s.get("ip") != "augmented")
        aug_count = sum(1 for s in self.real_samples if s.get("ip") == "augmented")
        return {
            "trained": self.model.trained,
            "real_samples": len(self.real_samples),
            "real_device_samples": real_count,
            "augmented_samples": aug_count,
            "threshold": self.model._threshold,
            "input_dim": self.model.input_dim,
            "latent_dim": self.model.latent_dim,
            "loss_history": self.model.training_loss_history[-50:],  # last 50 points
            "model_dir": self.model_dir,
        }


# ---------------------------------------------------------------------------
# Module singleton
# ---------------------------------------------------------------------------
_pipeline = None

def get_pipeline(model_dir=None):
    global _pipeline
    if _pipeline is None:
        _pipeline = DLPipeline(model_dir)
    return _pipeline
