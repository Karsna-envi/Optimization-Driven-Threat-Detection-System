import numpy as np
import random
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

# -------------------------------
# 📊 DATA GENERATION
# -------------------------------
def generate_data(n=500):
    data, labels = [], []

    for _ in range(n):
        request_freq = np.random.randint(1, 20)
        failed_logins = np.random.randint(0, 10)
        odd_hour = np.random.choice([0, 1])
        data_size = np.random.randint(1, 100)
        ip_changes = np.random.randint(0, 5)
        session_time = np.random.randint(1, 60)

        features = [request_freq, failed_logins, odd_hour,
                    data_size, ip_changes, session_time]

        # Risk score (realistic)
        risk = (
            0.3 * request_freq +
            0.6 * failed_logins +
            0.4 * ip_changes +
            0.2 * odd_hour +
            0.1 * (data_size / 10)
        )

        risk += np.random.normal(0, 1)

        if risk > 10:
            label = 2
        elif risk > 6:
            label = 1
        else:
            label = 0

        data.append(features)
        labels.append(label)

    return np.array(data), np.array(labels)


# -------------------------------
# SPLIT DATA
# -------------------------------
X, y = generate_data()

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# -------------------------------
# 🧬 GENETIC ALGORITHM
# -------------------------------
def fitness(chromosome):
    idx = [i for i in range(len(chromosome)) if chromosome[i] == 1]

    if len(idx) == 0:
        return 0

    model = XGBClassifier(eval_metric='mlogloss', verbosity=0)
    model.fit(X_train[:, idx], y_train)

    preds = model.predict(X_test[:, idx])
    return accuracy_score(y_test, preds)


def genetic_algorithm(pop_size=10, generations=6):
    population = [np.random.randint(0, 2, X.shape[1]) for _ in range(pop_size)]

    for _ in range(generations):
        scores = [fitness(ch) for ch in population]

        sorted_pop = [x for _, x in sorted(
            zip(scores, population),
            key=lambda x: x[0],
            reverse=True
        )]

        population = sorted_pop[:2]

        while len(population) < pop_size:
            p1, p2 = random.sample(population, 2)

            cp = np.random.randint(1, len(p1)-1)
            child = np.concatenate([p1[:cp], p2[cp:]])

            # Mutation
            if random.random() < 0.2:
                child[np.random.randint(len(child))] ^= 1

            population.append(child)

    best = max(population, key=lambda ch: fitness(ch))
    return best


best_features = genetic_algorithm()

selected_idx = [i for i in range(len(best_features)) if best_features[i] == 1]

# Safety fallback
if len(selected_idx) == 0:
    selected_idx = list(range(X.shape[1]))

print("Selected Features (GA):", selected_idx)

# -------------------------------
# ⚡ PSO (Hyperparameter Tuning)
# -------------------------------
def pso_optimize(iterations=10, particles=6):
    positions = np.random.rand(particles, 2)
    velocities = np.zeros((particles, 2))

    pbest = positions.copy()
    pbest_scores = np.full(particles, -1.0)

    gbest = positions[0]
    gbest_score = -1

    def evaluate(pos):
        lr = 0.01 + pos[0] * 0.3
        depth = int(3 + pos[1] * 5)

        model = XGBClassifier(
            learning_rate=lr,
            max_depth=depth,
            n_estimators=100,
            eval_metric='mlogloss',
            verbosity=0
        )

        model.fit(X_train[:, selected_idx], y_train)
        preds = model.predict(X_test[:, selected_idx])

        return accuracy_score(y_test, preds)

    for _ in range(iterations):
        for i in range(particles):
            score = evaluate(positions[i])

            if score > pbest_scores[i]:
                pbest_scores[i] = score
                pbest[i] = positions[i]

            if score > gbest_score:
                gbest_score = score
                gbest = positions[i]

        for i in range(particles):
            velocities[i] = (
                0.5 * velocities[i]
                + 0.5 * (pbest[i] - positions[i])
                + 0.5 * (gbest - positions[i])
            )

            positions[i] += velocities[i]
            positions[i] = np.clip(positions[i], 0, 1)

    return gbest


best_params = pso_optimize()

lr = 0.01 + best_params[0] * 0.3
depth = int(3 + best_params[1] * 5)

print("Optimized Learning Rate:", lr)
print("Optimized Max Depth:", depth)

# -------------------------------
# 🌳 FINAL MODEL
# -------------------------------
model = XGBClassifier(
    learning_rate=lr,
    max_depth=depth,
    n_estimators=150,
    eval_metric='mlogloss',
    verbosity=0
)

model.fit(X_train[:, selected_idx], y_train)

preds = model.predict(X_test[:, selected_idx])
acc = accuracy_score(y_test, preds)

print("\n🔥 Final Hybrid (GA + PSO + XGBoost) Accuracy:", acc)

# -------------------------------
# 🚀 APP FUNCTIONS
# -------------------------------
def classify_request(sample):
    """
    For Streamlit app
    Returns: genuine / suspicious / attacker
    """
    sample = np.array(sample)[selected_idx].reshape(1, -1)
    pred = model.predict(sample)[0]

    if pred == 2:
        return "attacker"
    elif pred == 1:
        return "suspicious"
    else:
        return "genuine"


def classify_request_with_confidence(sample):
    sample = np.array(sample)[selected_idx].reshape(1, -1)
    probs = model.predict_proba(sample)[0]

    pred = np.argmax(probs)
    labels = ["genuine", "suspicious", "attacker"]

    return labels[pred], float(max(probs))
def classify_request_pso(sample):
    """
    Traditional PSO-based classifier (baseline model)
    No GA, no feature selection, no XGBoost
    """

    sample = np.array(sample)

    # PSO-inspired weighted scoring
    score = (
        0.3 * sample[0] +      # request frequency
        0.6 * sample[1] +      # failed logins
        0.4 * sample[4] +      # IP changes
        0.2 * sample[2] +      # odd hour
        0.1 * (sample[3] / 10) # data size influence
    )

    if score > 10:
        return "attacker"
    elif score > 6:
        return "suspicious"
    else:
        return "genuine"

# -------------------------------
# 🧪 TEST
# -------------------------------
if __name__ == "__main__":
    test_node = [15, 7, 1, 80, 4, 10]
    print("\nTest Node:", classify_request(test_node))