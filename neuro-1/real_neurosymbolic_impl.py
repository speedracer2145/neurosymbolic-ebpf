import math
import random

# ---------------------------------------------------------
# 1. THE NEURAL COMPONENT (Continuous Learning)
# ---------------------------------------------------------
# We build a small neural network (a perceptron) that maps a continuous 
# input feature (e.g., raw eBPF instruction metrics) to a probability 
# of a symbolic predicate.

def sigmoid(x):
    return 1 / (1 + math.exp(-x))

def sigmoid_derivative(x):
    s = sigmoid(x)
    return s * (1 - s)

class NeuralPredicate:
    """A Neural Network that outputs the probability of a logic fact."""
    def __init__(self, name):
        self.name = name
        # Initialize random weights for 2 continuous features
        self.w1 = random.uniform(-1, 1)
        self.w2 = random.uniform(-1, 1)
        self.b = random.uniform(-1, 1)

    def forward(self, features):
        self.last_input = features
        self.z = self.w1 * features[0] + self.w2 * features[1] + self.b
        self.prob = sigmoid(self.z)
        return self.prob

    def backward(self, gradient, learning_rate=0.1):
        # gradient is dL/d(prob)
        dz = gradient * sigmoid_derivative(self.z)
        dw1 = dz * self.last_input[0]
        dw2 = dz * self.last_input[1]
        db = dz

        # Update weights (Neural Learning)
        self.w1 -= learning_rate * dw1
        self.w2 -= learning_rate * dw2
        self.b -= learning_rate * db

# ---------------------------------------------------------
# 2. THE SYMBOLIC COMPONENT (Differentiable Logic)
# ---------------------------------------------------------
# Real Neuro-Symbolic AI uses continuous logic (T-norms) to allow 
# gradients to flow back through logical AND/OR rules to the neural nets.
# Here we use the Product T-norm for Logical AND.

class DifferentiableLogic:
    @staticmethod
    def logical_AND(prob_A, prob_B):
        # Forward pass: P(A AND B) = P(A) * P(B)
        forward = prob_A * prob_B
        
        # Backward pass: Differentiable gradients for backpropagation
        # d(A*B)/dA = B,  d(A*B)/dB = A
        grad_A = prob_B
        grad_B = prob_A
        return forward, grad_A, grad_B

# ---------------------------------------------------------
# 3. NEURO-SYMBOLIC INTEGRATION (End-to-End Training)
# ---------------------------------------------------------
# The Symbolic Rule we want to enforce in Yaksha-Prashna:
# is_malicious(NF) :- reads_payload(NF) AND drops_packet(NF)

# The Neural Predicates must learn what "reads_payload" means 
# from raw data, solely by being constrained by the logical outcome!

print("\033[93m=== Literal Neuro-Symbolic AI Implementation ===\033[0m")
print("Architecture: Differentiable Logic (Neural Predicates + T-Norms)\n")

# Initialize Neural Predicates with RANDOM weights
reads_payload_pred = NeuralPredicate("reads_payload")
drops_packet_pred = NeuralPredicate("drops_packet")

# Dataset: [Feature1 (eBPF map reads), Feature2 (Helper calls)] -> Target (Is Malicious?)
dataset = [
    ([0.9, 0.8], 1.0),  # High map reads, high helpers -> Malicious (1.0)
    ([0.1, 0.2], 0.0),  # Low map reads, low helpers -> Not Malicious (0.0)
    ([0.8, 0.1], 0.0),  # High map reads, low helpers -> Not Malicious (0.0)
    ([0.2, 0.9], 0.0),  # Low map reads, high helpers -> Not Malicious (0.0)
]

epochs = 1500
learning_rate = 1.0

print("Training the Neural Predicates strictly via Logical Constraints...\n")

for epoch in range(epochs):
    total_loss = 0
    for features, target in dataset:
        # --- 1. NEURAL PERCEPTION ---
        # Neural nets guess the probability of the atomic facts (they start clueless)
        prob_reads = reads_payload_pred.forward(features)
        prob_drops = drops_packet_pred.forward(features)

        # --- 2. SYMBOLIC REASONING ---
        # Logic Engine mathematically evaluates: Malicious = Reads AND Drops
        prob_malicious, grad_reads, grad_drops = DifferentiableLogic.logical_AND(prob_reads, prob_drops)

        # --- 3. NEURO-SYMBOLIC LOSS ---
        # How far is the logical conclusion from reality?
        loss = 0.5 * (prob_malicious - target)**2
        total_loss += loss

        # --- 4. BACKPROPAGATION THROUGH LOGIC ---
        # Compute gradient of loss w.r.t the logic output
        dLoss_dMalicious = (prob_malicious - target)

        # Chain rule: pass the logic gradients back to the neural networks
        dLoss_dReads = dLoss_dMalicious * grad_reads
        dLoss_dDrops = dLoss_dMalicious * grad_drops

        # Update neural weights based on logical feedback
        reads_payload_pred.backward(dLoss_dReads, learning_rate)
        drops_packet_pred.backward(dLoss_dDrops, learning_rate)
        
    if epoch % 300 == 0:
        print(f"Epoch {epoch:<4} | Logical Loss: {total_loss:.4f}")

print("\n\033[92m--- Training Complete ---\033[0m")
print("Testing the learned Neuro-Symbolic Pipeline:")

for features, target in dataset:
    # Inference phase
    p_reads = reads_payload_pred.forward(features)
    p_drops = drops_packet_pred.forward(features)
    p_mal, _, _ = DifferentiableLogic.logical_AND(p_reads, p_drops)
    
    print(f"\nRaw eBPF Features: {features}  | Ground Truth Target: {target}")
    print(f"  \033[94mNeural Module deduced: P(reads_payload) = {p_reads:.2f}, P(drops_packet) = {p_drops:.2f}\033[0m")
    print(f"  \033[92mSymbolic Module concluded: P(is_malicious) = {p_mal:.2f}\033[0m")
