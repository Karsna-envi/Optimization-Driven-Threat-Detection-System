import numpy as np

def generate_request():
    """
    Simulates user or attacker behavior
    """
    return {
        "frequency": np.random.randint(1, 20),
        "anomaly": np.random.rand()
    }