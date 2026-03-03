"""
NetWatch Deep Learning Autoencoder — Pure NumPy Implementation
==============================================================
A custom-built autoencoder neural network for MikroTik configuration anomaly
detection.  No PyTorch / TensorFlow dependency — this is entirely our own code.

Architecture:
    Encoder:  input_dim → 32 → 16 → 8  (latent space)
    Decoder:  8 → 16 → 32 → input_dim
    Activation: LeakyReLU (hidden), Linear (output)
    Optimizer:  Adam with cosine-annealing LR schedule
    Loss:       Mean Squared Error (reconstruction loss)
    Regularisation: Gradient clipping (max-norm 5.0)

Anomaly detection:
    reconstruction_error > threshold  →  anomaly
    Per-feature error highlights WHICH config values are unusual.
"""

import os
import json
import numpy as np
from datetime import datetime

# ---------------------------------------------------------------------------
# Activation helpers
# ---------------------------------------------------------------------------

def leaky_relu(x, alpha=0.01):
    return np.where(x > 0, x, alpha * x)

def leaky_relu_deriv(x, alpha=0.01):
    return np.where(x > 0, 1.0, alpha)

def sigmoid(x):
    x = np.clip(x, -500, 500)
    return 1.0 / (1.0 + np.exp(-x))

def sigmoid_deriv(output):
    return output * (1.0 - output)


# ---------------------------------------------------------------------------
# Adam Optimizer (custom implementation)
# ---------------------------------------------------------------------------

class AdamOptimizer:
    """Adam optimiser with cosine-annealing LR and gradient clipping."""

    def __init__(self, lr=0.001, beta1=0.9, beta2=0.999, eps=1e-8,
                 max_grad_norm=5.0):
        self.base_lr = lr
        self.lr = lr
        self.beta1 = beta1
        self.beta2 = beta2
        self.eps = eps
        self.max_grad_norm = max_grad_norm
        self.t = 0          # timestep
        self.m = {}          # first moments
        self.v = {}          # second moments

    def set_lr(self, lr):
        """Update learning rate (called by scheduler)."""
        self.lr = lr

    def _clip_grad(self, grad):
        """Clip gradient by max-norm to prevent exploding gradients."""
        grad_norm = np.sqrt(np.sum(grad ** 2))
        if grad_norm > self.max_grad_norm:
            grad = grad * (self.max_grad_norm / (grad_norm + 1e-8))
        return grad

    def step(self, param_id, param, grad):
        """Return the updated parameter value."""
        grad = self._clip_grad(grad)

        if param_id not in self.m:
            self.m[param_id] = np.zeros_like(param)
            self.v[param_id] = np.zeros_like(param)

        self.t += 1
        self.m[param_id] = self.beta1 * self.m[param_id] + (1 - self.beta1) * grad
        self.v[param_id] = self.beta2 * self.v[param_id] + (1 - self.beta2) * (grad ** 2)

        m_hat = self.m[param_id] / (1 - self.beta1 ** self.t)
        v_hat = self.v[param_id] / (1 - self.beta2 ** self.t)

        return param - self.lr * m_hat / (np.sqrt(v_hat) + self.eps)


# ---------------------------------------------------------------------------
# Dense Layer
# ---------------------------------------------------------------------------

class DenseLayer:
    """Fully-connected layer with appropriate weight initialisation."""

    def __init__(self, in_features, out_features, activation="leaky_relu"):
        if activation == "linear":
            # Xavier (Glorot) init for linear output layers
            scale = np.sqrt(2.0 / (in_features + out_features))
        else:
            # He (Kaiming) init for ReLU-family activations
            scale = np.sqrt(2.0 / in_features)
        self.W = np.random.randn(in_features, out_features).astype(np.float64) * scale
        self.b = np.zeros((1, out_features), dtype=np.float64)
        self.activation = activation

        # Cache for backprop
        self._input = None
        self._z = None
        self._a = None

    def forward(self, x):
        self._input = x
        self._z = x @ self.W + self.b
        if self.activation == "leaky_relu":
            self._a = leaky_relu(self._z)
        elif self.activation == "sigmoid":
            self._a = sigmoid(self._z)
        elif self.activation == "linear":
            self._a = self._z.copy()
        return self._a

    def backward(self, d_out):
        """Compute gradients and return d_input for previous layer."""
        if self.activation == "leaky_relu":
            d_act = d_out * leaky_relu_deriv(self._z)
        elif self.activation == "sigmoid":
            d_act = d_out * sigmoid_deriv(self._a)
        elif self.activation == "linear":
            d_act = d_out
        else:
            d_act = d_out

        batch = self._input.shape[0]
        self.dW = (self._input.T @ d_act) / batch
        self.db = np.mean(d_act, axis=0, keepdims=True)
        d_input = d_act @ self.W.T
        return d_input


# ---------------------------------------------------------------------------
# Autoencoder Network
# ---------------------------------------------------------------------------

class ConfigAutoencoder:
    """
    Autoencoder for MikroTik configuration feature vectors.
    Learns to reconstruct normal configs; high reconstruction error = anomaly.
    """

    def __init__(self, input_dim=39, latent_dim=8):
        self.input_dim = input_dim
        self.latent_dim = latent_dim

        # Encoder
        self.enc1 = DenseLayer(input_dim, 32, "leaky_relu")
        self.enc2 = DenseLayer(32, 16, "leaky_relu")
        self.enc3 = DenseLayer(16, latent_dim, "leaky_relu")

        # Decoder
        self.dec1 = DenseLayer(latent_dim, 16, "leaky_relu")
        self.dec2 = DenseLayer(16, 32, "leaky_relu")
        self.dec3 = DenseLayer(32, input_dim, "linear")

        self.layers = [self.enc1, self.enc2, self.enc3,
                       self.dec1, self.dec2, self.dec3]

        self.optimizer = AdamOptimizer(lr=0.001, max_grad_norm=5.0)
        self.trained = False
        self.training_loss_history = []
        self._best_loss = float("inf")
        self._best_weights = None

        # Normalisation stats (computed during fit)
        self._mean = None
        self._std = None
        self._threshold = None  # reconstruction error threshold

    # ---- Forward / Backward -------------------------------------------

    def _forward(self, x):
        h = x
        for layer in self.layers:
            h = layer.forward(h)
        return h  # reconstruction

    def _backward(self, d_loss):
        d = d_loss
        for layer in reversed(self.layers):
            d = layer.backward(d)

    def _update_params(self):
        for i, layer in enumerate(self.layers):
            layer.W = self.optimizer.step(f"W{i}", layer.W, layer.dW)
            layer.b = self.optimizer.step(f"b{i}", layer.b, layer.db)

    # ---- Normalisation ------------------------------------------------

    def _normalize(self, X):
        if self._mean is None:
            return X
        std = self._std.copy()
        std[std < 1e-8] = 1.0  # avoid division by zero
        return (X - self._mean) / std

    def _fit_normalizer(self, X):
        self._mean = np.mean(X, axis=0)
        self._std = np.std(X, axis=0)

    # ---- Public API ---------------------------------------------------

    def _cosine_lr(self, epoch, total_epochs, warmup=5):
        """Cosine annealing LR with linear warmup."""
        if epoch < warmup:
            # Linear warmup from 10% to 100% of base_lr
            return self.optimizer.base_lr * (0.1 + 0.9 * epoch / warmup)
        # Cosine decay to 10% of base_lr
        progress = (epoch - warmup) / max(total_epochs - warmup, 1)
        return self.optimizer.base_lr * (0.1 + 0.9 * 0.5 * (1 + np.cos(np.pi * progress)))

    def _snapshot_weights(self):
        """Save a copy of current layer weights (for best-model tracking)."""
        return [(layer.W.copy(), layer.b.copy()) for layer in self.layers]

    def _restore_weights(self, snapshot):
        """Restore layer weights from a snapshot."""
        for layer, (W, b) in zip(self.layers, snapshot):
            layer.W = W
            layer.b = b

    def fit(self, X, epochs=200, batch_size=32, verbose=True):
        """
        Train the autoencoder on configuration feature matrix X.
        X: np.ndarray of shape (n_samples, input_dim)

        Includes: cosine LR annealing, gradient clipping, best-model tracking.
        """
        X = np.asarray(X, dtype=np.float64)
        if X.ndim == 1:
            X = X.reshape(1, -1)

        # Fit normaliser on training data
        self._fit_normalizer(X)
        X_norm = self._normalize(X)

        n = X_norm.shape[0]
        self.training_loss_history = []
        self._best_loss = float("inf")
        self._best_weights = None

        for epoch in range(epochs):
            # Cosine LR schedule with warmup
            lr = self._cosine_lr(epoch, epochs)
            self.optimizer.set_lr(lr)

            # Shuffle
            idx = np.random.permutation(n)
            X_shuffled = X_norm[idx]

            epoch_losses = []
            for start in range(0, n, batch_size):
                batch = X_shuffled[start:start + batch_size]

                # Forward
                reconstruction = self._forward(batch)

                # MSE loss
                diff = reconstruction - batch
                loss = np.mean(diff ** 2)
                epoch_losses.append(loss)

                # Backward
                d_loss = 2.0 * diff / batch.shape[1]
                self._backward(d_loss)
                self._update_params()

            avg_loss = np.mean(epoch_losses)
            self.training_loss_history.append(float(avg_loss))

            # Track best model
            if avg_loss < self._best_loss:
                self._best_loss = avg_loss
                self._best_weights = self._snapshot_weights()

            if verbose and (epoch + 1) % 20 == 0:
                print(f"  [DL] Epoch {epoch+1}/{epochs}  loss={avg_loss:.6f}  lr={lr:.6f}")

        # Restore best weights
        if self._best_weights is not None:
            self._restore_weights(self._best_weights)
            if verbose:
                print(f"  [DL] Restored best weights (loss={self._best_loss:.6f})")

        # Compute anomaly threshold using percentile (more robust than mean+2*std)
        recon = self._forward(X_norm)
        errors = np.mean((recon - X_norm) ** 2, axis=1)
        p95 = float(np.percentile(errors, 95))
        mean_2std = float(np.mean(errors) + 2.0 * np.std(errors))
        self._threshold = max(p95, mean_2std)  # use the more conservative of the two
        self.trained = True

        if verbose:
            print(f"  [DL] Training complete. threshold={self._threshold:.6f}  best_loss={self._best_loss:.6f}")

        return self.training_loss_history

    def predict(self, X):
        """
        Compute reconstruction error for each sample.
        Returns dict with anomaly flags & per-feature errors.
        """
        X = np.asarray(X, dtype=np.float64)
        if X.ndim == 1:
            X = X.reshape(1, -1)

        X_norm = self._normalize(X)
        recon = self._forward(X_norm)

        per_feature_error = (recon - X_norm) ** 2
        total_errors = np.mean(per_feature_error, axis=1)

        results = []
        for i in range(X.shape[0]):
            is_anomaly = bool(total_errors[i] > (self._threshold or 0.5))
            results.append({
                "reconstruction_error": float(total_errors[i]),
                "is_anomaly": is_anomaly,
                "threshold": float(self._threshold or 0.5),
                "per_feature_error": per_feature_error[i].tolist(),
            })
        return results

    def encode(self, X):
        """Return the latent-space representation."""
        X = np.asarray(X, dtype=np.float64).reshape(-1, self.input_dim)
        X_norm = self._normalize(X)
        h = X_norm
        for layer in [self.enc1, self.enc2, self.enc3]:
            h = layer.forward(h)
        return h

    # ---- Persistence --------------------------------------------------

    def save(self, path):
        """Save model weights and normalisation stats to a directory."""
        os.makedirs(path, exist_ok=True)
        state = {
            "input_dim": self.input_dim,
            "latent_dim": self.latent_dim,
            "threshold": self._threshold,
            "mean": self._mean.tolist() if self._mean is not None else None,
            "std": self._std.tolist() if self._std is not None else None,
            "trained": self.trained,
            "loss_history": self.training_loss_history,
        }
        with open(os.path.join(path, "autoencoder_meta.json"), "w") as f:
            json.dump(state, f, indent=2)

        for i, layer in enumerate(self.layers):
            np.save(os.path.join(path, f"layer_{i}_W.npy"), layer.W)
            np.save(os.path.join(path, f"layer_{i}_b.npy"), layer.b)

    def load(self, path):
        """Load model weights from a directory."""
        meta_path = os.path.join(path, "autoencoder_meta.json")
        if not os.path.exists(meta_path):
            return False

        with open(meta_path) as f:
            state = json.load(f)

        self._threshold = state.get("threshold")
        self._mean = np.array(state["mean"]) if state.get("mean") else None
        self._std = np.array(state["std"]) if state.get("std") else None
        self.trained = state.get("trained", False)
        self.training_loss_history = state.get("loss_history", [])

        for i, layer in enumerate(self.layers):
            w_path = os.path.join(path, f"layer_{i}_W.npy")
            b_path = os.path.join(path, f"layer_{i}_b.npy")
            if os.path.exists(w_path) and os.path.exists(b_path):
                layer.W = np.load(w_path)
                layer.b = np.load(b_path)

        return True


# ---------------------------------------------------------------------------
# Synthetic training data generator
# ---------------------------------------------------------------------------

def generate_synthetic_configs(n=200, seed=42):
    """
    Generate synthetic MikroTik-like feature vectors representing
    'reasonably configured' routers.  Used to bootstrap the autoencoder
    when we have very few real samples.

    Profiles: secure, moderate, default, isp_edge, vpn_hub, wisp, hotspot, insecure
    """
    rng = np.random.RandomState(seed)
    samples = []

    profiles = ["secure", "moderate", "default", "isp_edge", "vpn_hub",
                "wisp", "hotspot", "insecure"]

    for _ in range(n):
        profile = rng.choice(profiles)
        f = {}

        if profile == "secure":
            f["firewall_rule_count"] = rng.randint(8, 30)
            f["has_input_chain"] = 1
            f["has_forward_chain"] = 1
            f["has_drop_rule"] = 1
            f["has_reject_rule"] = rng.choice([0, 1])
            f["input_accept_count"] = rng.randint(2, 8)
            f["input_drop_count"] = rng.randint(1, 4)
            f["forward_drop_count"] = rng.randint(1, 3)
            f["nat_rule_count"] = rng.randint(1, 5)
            f["has_masquerade"] = 1
            f["has_dst_nat"] = rng.choice([0, 1])
            f["dst_nat_count"] = rng.randint(0, 3)
            f["total_services"] = 7
            f["enabled_services"] = rng.randint(1, 3)
            f["telnet_enabled"] = 0
            f["ftp_enabled"] = 0
            f["www_enabled"] = 0
            f["api_enabled"] = 0
            f["ssh_enabled"] = 1
            f["winbox_enabled"] = 1
            f["user_count"] = rng.randint(1, 4)
            f["has_admin_user"] = 1
            f["dns_allow_remote"] = 0
            f["has_dhcp_server"] = rng.choice([0, 1])
            f["interface_count"] = rng.randint(3, 10)
            f["running_interfaces"] = f["interface_count"] - rng.randint(0, 2)
            f["snmp_enabled"] = 0
            f["bandwidth_server_enabled"] = 0
            f["proxy_enabled"] = 0
            f["socks_enabled"] = 0
            f["has_wireless"] = rng.choice([0, 1])
            f["ip_address_count"] = rng.randint(2, 8)
            f["route_count"] = rng.randint(1, 10)
            f["has_default_route"] = 1
            f["ntp_enabled"] = 1
            f["logging_rule_count"] = rng.randint(1, 5)
            f["cpu_load_pct"] = rng.randint(1, 40)
            f["total_memory_mb"] = rng.choice([64, 128, 256, 512, 1024])
            f["free_memory_mb"] = int(f["total_memory_mb"] * rng.uniform(0.4, 0.8))

        elif profile == "moderate":
            f["firewall_rule_count"] = rng.randint(3, 12)
            f["has_input_chain"] = 1
            f["has_forward_chain"] = rng.choice([0, 1])
            f["has_drop_rule"] = rng.choice([0, 1])
            f["has_reject_rule"] = 0
            f["input_accept_count"] = rng.randint(1, 5)
            f["input_drop_count"] = rng.randint(0, 2)
            f["forward_drop_count"] = rng.randint(0, 1)
            f["nat_rule_count"] = rng.randint(0, 3)
            f["has_masquerade"] = rng.choice([0, 1])
            f["has_dst_nat"] = 0
            f["dst_nat_count"] = 0
            f["total_services"] = 7
            f["enabled_services"] = rng.randint(3, 6)
            f["telnet_enabled"] = rng.choice([0, 1])
            f["ftp_enabled"] = rng.choice([0, 1])
            f["www_enabled"] = 1
            f["api_enabled"] = rng.choice([0, 1])
            f["ssh_enabled"] = 1
            f["winbox_enabled"] = 1
            f["user_count"] = rng.randint(1, 3)
            f["has_admin_user"] = 1
            f["dns_allow_remote"] = rng.choice([0, 1])
            f["has_dhcp_server"] = 1
            f["interface_count"] = rng.randint(3, 8)
            f["running_interfaces"] = f["interface_count"] - rng.randint(0, 2)
            f["snmp_enabled"] = rng.choice([0, 1])
            f["bandwidth_server_enabled"] = rng.choice([0, 1])
            f["proxy_enabled"] = 0
            f["socks_enabled"] = 0
            f["has_wireless"] = rng.choice([0, 1])
            f["ip_address_count"] = rng.randint(1, 5)
            f["route_count"] = rng.randint(1, 6)
            f["has_default_route"] = 1
            f["ntp_enabled"] = rng.choice([0, 1])
            f["logging_rule_count"] = rng.randint(0, 3)
            f["cpu_load_pct"] = rng.randint(5, 60)
            f["total_memory_mb"] = rng.choice([64, 128, 256])
            f["free_memory_mb"] = int(f["total_memory_mb"] * rng.uniform(0.3, 0.7))

        elif profile == "default":  # default / unconfigured
            f["firewall_rule_count"] = 0
            f["has_input_chain"] = 0
            f["has_forward_chain"] = 0
            f["has_drop_rule"] = 0
            f["has_reject_rule"] = 0
            f["input_accept_count"] = 0
            f["input_drop_count"] = 0
            f["forward_drop_count"] = 0
            f["nat_rule_count"] = 0
            f["has_masquerade"] = 0
            f["has_dst_nat"] = 0
            f["dst_nat_count"] = 0
            f["total_services"] = 7
            f["enabled_services"] = 7
            f["telnet_enabled"] = 1
            f["ftp_enabled"] = 1
            f["www_enabled"] = 1
            f["api_enabled"] = 1
            f["ssh_enabled"] = 1
            f["winbox_enabled"] = 1
            f["user_count"] = 1
            f["has_admin_user"] = 1
            f["dns_allow_remote"] = 1
            f["has_dhcp_server"] = rng.choice([0, 1])
            f["interface_count"] = rng.randint(3, 6)
            f["running_interfaces"] = f["interface_count"]
            f["snmp_enabled"] = 0
            f["bandwidth_server_enabled"] = 1
            f["proxy_enabled"] = 0
            f["socks_enabled"] = 0
            f["has_wireless"] = rng.choice([0, 1])
            f["ip_address_count"] = rng.randint(1, 3)
            f["route_count"] = rng.randint(0, 2)
            f["has_default_route"] = rng.choice([0, 1])
            f["ntp_enabled"] = 0
            f["logging_rule_count"] = 0
            f["cpu_load_pct"] = rng.randint(1, 100)
            f["total_memory_mb"] = rng.choice([64, 128, 256])
            f["free_memory_mb"] = int(f["total_memory_mb"] * rng.uniform(0.2, 0.9))

        elif profile == "isp_edge":
            # ISP edge / aggregation router — many rules, high-spec
            f["firewall_rule_count"] = rng.randint(15, 60)
            f["has_input_chain"] = 1
            f["has_forward_chain"] = 1
            f["has_drop_rule"] = 1
            f["has_reject_rule"] = rng.choice([0, 1])
            f["input_accept_count"] = rng.randint(3, 10)
            f["input_drop_count"] = rng.randint(2, 6)
            f["forward_drop_count"] = rng.randint(1, 4)
            f["nat_rule_count"] = rng.randint(2, 10)
            f["has_masquerade"] = 1
            f["has_dst_nat"] = rng.choice([0, 1])
            f["dst_nat_count"] = rng.randint(0, 5)
            f["total_services"] = 7
            f["enabled_services"] = rng.randint(1, 3)
            f["telnet_enabled"] = 0
            f["ftp_enabled"] = 0
            f["www_enabled"] = 0
            f["api_enabled"] = rng.choice([0, 1])
            f["ssh_enabled"] = 1
            f["winbox_enabled"] = 1
            f["user_count"] = rng.randint(2, 6)
            f["has_admin_user"] = 1
            f["dns_allow_remote"] = 0
            f["has_dhcp_server"] = 0
            f["interface_count"] = rng.randint(6, 20)
            f["running_interfaces"] = f["interface_count"] - rng.randint(0, 3)
            f["snmp_enabled"] = rng.choice([0, 1])
            f["bandwidth_server_enabled"] = 0
            f["proxy_enabled"] = 0
            f["socks_enabled"] = 0
            f["has_wireless"] = 0
            f["ip_address_count"] = rng.randint(4, 15)
            f["route_count"] = rng.randint(5, 30)
            f["has_default_route"] = 1
            f["ntp_enabled"] = 1
            f["logging_rule_count"] = rng.randint(2, 8)
            f["cpu_load_pct"] = rng.randint(10, 70)
            f["total_memory_mb"] = rng.choice([512, 1024, 2048, 4096])
            f["free_memory_mb"] = int(f["total_memory_mb"] * rng.uniform(0.3, 0.7))

        elif profile == "vpn_hub":
            # VPN concentrator
            f["firewall_rule_count"] = rng.randint(8, 20)
            f["has_input_chain"] = 1
            f["has_forward_chain"] = 1
            f["has_drop_rule"] = 1
            f["has_reject_rule"] = 0
            f["input_accept_count"] = rng.randint(3, 8)
            f["input_drop_count"] = rng.randint(1, 3)
            f["forward_drop_count"] = rng.randint(1, 3)
            f["nat_rule_count"] = rng.randint(1, 4)
            f["has_masquerade"] = 1
            f["has_dst_nat"] = 0
            f["dst_nat_count"] = 0
            f["total_services"] = 7
            f["enabled_services"] = rng.randint(2, 4)
            f["telnet_enabled"] = 0
            f["ftp_enabled"] = 0
            f["www_enabled"] = 0
            f["api_enabled"] = 0
            f["ssh_enabled"] = 1
            f["winbox_enabled"] = 1
            f["user_count"] = rng.randint(1, 3)
            f["has_admin_user"] = 1
            f["dns_allow_remote"] = 0
            f["has_dhcp_server"] = rng.choice([0, 1])
            f["interface_count"] = rng.randint(3, 8)
            f["running_interfaces"] = f["interface_count"] - rng.randint(0, 1)
            f["snmp_enabled"] = 0
            f["bandwidth_server_enabled"] = 0
            f["proxy_enabled"] = 0
            f["socks_enabled"] = 0
            f["has_wireless"] = 0
            f["ip_address_count"] = rng.randint(2, 6)
            f["route_count"] = rng.randint(2, 8)
            f["has_default_route"] = 1
            f["ntp_enabled"] = 1
            f["logging_rule_count"] = rng.randint(1, 4)
            f["cpu_load_pct"] = rng.randint(5, 50)
            f["total_memory_mb"] = rng.choice([256, 512, 1024])
            f["free_memory_mb"] = int(f["total_memory_mb"] * rng.uniform(0.3, 0.6))

        elif profile == "wisp":
            # Wireless ISP tower / sector AP
            f["firewall_rule_count"] = rng.randint(5, 15)
            f["has_input_chain"] = 1
            f["has_forward_chain"] = 1
            f["has_drop_rule"] = 1
            f["has_reject_rule"] = 0
            f["input_accept_count"] = rng.randint(2, 6)
            f["input_drop_count"] = rng.randint(1, 3)
            f["forward_drop_count"] = rng.randint(1, 2)
            f["nat_rule_count"] = rng.randint(1, 3)
            f["has_masquerade"] = 1
            f["has_dst_nat"] = 0
            f["dst_nat_count"] = 0
            f["total_services"] = 7
            f["enabled_services"] = rng.randint(2, 4)
            f["telnet_enabled"] = 0
            f["ftp_enabled"] = 0
            f["www_enabled"] = rng.choice([0, 1])
            f["api_enabled"] = rng.choice([0, 1])
            f["ssh_enabled"] = 1
            f["winbox_enabled"] = 1
            f["user_count"] = rng.randint(1, 3)
            f["has_admin_user"] = 1
            f["dns_allow_remote"] = 1
            f["has_dhcp_server"] = 1
            f["interface_count"] = rng.randint(4, 12)
            f["running_interfaces"] = f["interface_count"] - rng.randint(0, 2)
            f["snmp_enabled"] = rng.choice([0, 1])
            f["bandwidth_server_enabled"] = 0
            f["proxy_enabled"] = 0
            f["socks_enabled"] = 0
            f["has_wireless"] = 1
            f["ip_address_count"] = rng.randint(2, 6)
            f["route_count"] = rng.randint(2, 8)
            f["has_default_route"] = 1
            f["ntp_enabled"] = 1
            f["logging_rule_count"] = rng.randint(0, 3)
            f["cpu_load_pct"] = rng.randint(10, 60)
            f["total_memory_mb"] = rng.choice([64, 128, 256])
            f["free_memory_mb"] = int(f["total_memory_mb"] * rng.uniform(0.3, 0.7))

        elif profile == "hotspot":
            # Hotspot / captive portal gateway
            f["firewall_rule_count"] = rng.randint(5, 15)
            f["has_input_chain"] = 1
            f["has_forward_chain"] = 1
            f["has_drop_rule"] = 1
            f["has_reject_rule"] = 0
            f["input_accept_count"] = rng.randint(2, 5)
            f["input_drop_count"] = rng.randint(1, 2)
            f["forward_drop_count"] = rng.randint(0, 2)
            f["nat_rule_count"] = rng.randint(1, 4)
            f["has_masquerade"] = 1
            f["has_dst_nat"] = rng.choice([0, 1])
            f["dst_nat_count"] = rng.randint(0, 2)
            f["total_services"] = 7
            f["enabled_services"] = rng.randint(2, 5)
            f["telnet_enabled"] = 0
            f["ftp_enabled"] = 0
            f["www_enabled"] = 1
            f["api_enabled"] = 0
            f["ssh_enabled"] = 1
            f["winbox_enabled"] = 1
            f["user_count"] = rng.randint(1, 3)
            f["has_admin_user"] = 1
            f["dns_allow_remote"] = 1
            f["has_dhcp_server"] = 1
            f["interface_count"] = rng.randint(3, 8)
            f["running_interfaces"] = f["interface_count"] - rng.randint(0, 1)
            f["snmp_enabled"] = 0
            f["bandwidth_server_enabled"] = 0
            f["proxy_enabled"] = 0
            f["socks_enabled"] = 0
            f["has_wireless"] = 1
            f["ip_address_count"] = rng.randint(2, 5)
            f["route_count"] = rng.randint(1, 4)
            f["has_default_route"] = 1
            f["ntp_enabled"] = 1
            f["logging_rule_count"] = rng.randint(0, 2)
            f["cpu_load_pct"] = rng.randint(15, 70)
            f["total_memory_mb"] = rng.choice([64, 128, 256])
            f["free_memory_mb"] = int(f["total_memory_mb"] * rng.uniform(0.2, 0.6))

        elif profile == "insecure":
            # Intentionally insecure / misconfigured device
            f["firewall_rule_count"] = rng.randint(0, 2)
            f["has_input_chain"] = rng.choice([0, 1])
            f["has_forward_chain"] = 0
            f["has_drop_rule"] = 0
            f["has_reject_rule"] = 0
            f["input_accept_count"] = rng.randint(0, 2)
            f["input_drop_count"] = 0
            f["forward_drop_count"] = 0
            f["nat_rule_count"] = rng.randint(0, 1)
            f["has_masquerade"] = rng.choice([0, 1])
            f["has_dst_nat"] = 0
            f["dst_nat_count"] = 0
            f["total_services"] = 7
            f["enabled_services"] = rng.randint(5, 7)
            f["telnet_enabled"] = 1
            f["ftp_enabled"] = 1
            f["www_enabled"] = 1
            f["api_enabled"] = 1
            f["ssh_enabled"] = 1
            f["winbox_enabled"] = 1
            f["user_count"] = 1
            f["has_admin_user"] = 1
            f["dns_allow_remote"] = 1
            f["has_dhcp_server"] = rng.choice([0, 1])
            f["interface_count"] = rng.randint(2, 6)
            f["running_interfaces"] = f["interface_count"]
            f["snmp_enabled"] = rng.choice([0, 1])
            f["bandwidth_server_enabled"] = 1
            f["proxy_enabled"] = rng.choice([0, 1])
            f["socks_enabled"] = rng.choice([0, 1])
            f["has_wireless"] = rng.choice([0, 1])
            f["ip_address_count"] = rng.randint(1, 3)
            f["route_count"] = rng.randint(0, 2)
            f["has_default_route"] = rng.choice([0, 1])
            f["ntp_enabled"] = 0
            f["logging_rule_count"] = 0
            f["cpu_load_pct"] = rng.randint(1, 100)
            f["total_memory_mb"] = rng.choice([64, 128, 256])
            f["free_memory_mb"] = int(f["total_memory_mb"] * rng.uniform(0.2, 0.9))

        samples.append(f)

    return samples


# ---------------------------------------------------------------------------
# Feature-name list (must match mikrotik/ml_model.py NUMERIC_FEATURES)
# ---------------------------------------------------------------------------
FEATURE_NAMES = [
    "firewall_rule_count", "has_input_chain", "has_forward_chain",
    "has_drop_rule", "has_reject_rule", "input_accept_count",
    "input_drop_count", "forward_drop_count", "nat_rule_count",
    "has_masquerade", "has_dst_nat", "dst_nat_count",
    "total_services", "enabled_services", "telnet_enabled",
    "ftp_enabled", "www_enabled", "api_enabled", "ssh_enabled",
    "winbox_enabled", "user_count", "has_admin_user",
    "dns_allow_remote", "has_dhcp_server", "interface_count",
    "running_interfaces", "snmp_enabled", "bandwidth_server_enabled",
    "proxy_enabled", "socks_enabled", "has_wireless",
    "ip_address_count", "route_count", "has_default_route",
    "ntp_enabled", "logging_rule_count", "cpu_load_pct",
    "total_memory_mb", "free_memory_mb",
]


def features_dict_to_array(features_dict):
    """Convert a features dict to a numpy array matching FEATURE_NAMES order."""
    vec = []
    for name in FEATURE_NAMES:
        val = features_dict.get(name, 0)
        if isinstance(val, bool):
            val = int(val)
        try:
            vec.append(float(val))
        except (ValueError, TypeError):
            vec.append(0.0)
    return np.array(vec, dtype=np.float64)


def dicts_to_matrix(feature_dicts):
    """Convert list of feature dicts to numpy matrix."""
    rows = [features_dict_to_array(d) for d in feature_dicts]
    return np.vstack(rows)
