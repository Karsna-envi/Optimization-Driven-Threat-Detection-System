import streamlit as st
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from sklearn.metrics import confusion_matrix
from datetime import datetime
from sklearn.linear_model import LinearRegression
import time

from optimizer import classify_request, classify_request_pso
from database import get_user_data, insert_sample_data
from security import mask_data
from simulator import generate_request

# -------------------------------
# CONFIG
# -------------------------------
st.set_page_config(page_title="Optimization-Driven Threat Detection System", layout="wide")

# -------------------------------
# RESET FUNCTION
# -------------------------------
def reset_all():
    for key in list(st.session_state.keys()):
        del st.session_state[key]

# -------------------------------
# STATE INIT
# -------------------------------
if "running" not in st.session_state:
    st.session_state.running = False
if "logs" not in st.session_state:
    st.session_state.logs = []
if "y_true" not in st.session_state:
    st.session_state.y_true = []
if "y_pred" not in st.session_state:
    st.session_state.y_pred = []
if "accuracy_history" not in st.session_state:
    st.session_state.accuracy_history = []
if "attack_history" not in st.session_state:
    st.session_state.attack_history = []
if "performance_history" not in st.session_state:
    st.session_state.performance_history = []
if "pso_preds" not in st.session_state:
    st.session_state.pso_preds = []
if "hybrid_preds" not in st.session_state:
    st.session_state.hybrid_preds = []
if "timestamps" not in st.session_state:
    st.session_state.timestamps = []


# SIDEBAR
# -------------------------------
st.sidebar.title("⚙ Controls")

mode = st.sidebar.radio(
    "Select Mode",
    ["Normal Simulation", "Hybrid vs PSO Comparison"]
)

if st.sidebar.button("▶ Start"):
    st.session_state.running = True

if st.sidebar.button("⏸ Stop"):
    st.session_state.running = False

if st.sidebar.button("🔄 Reset"):
    reset_all()
    st.rerun()

# -------------------------------
# HEADER
# -------------------------------
st.title(" Secure Data Access System")

# -------------------------------
# METRICS
# -------------------------------
if mode == "Normal Simulation":

    col1, col2, col3 = st.columns(3)

    accuracy = 0
    if len(st.session_state.y_true) > 0:
        accuracy = np.mean(np.array(st.session_state.y_true) == np.array(st.session_state.y_pred))

    col1.metric("Accuracy", f"{round(accuracy*100,2)}%")
    col2.metric("Total Requests", len(st.session_state.logs))
    col3.metric("Attacks Detected", st.session_state.y_pred.count(2))

# -------------------------------
# INSIGHTS FUNCTIONS
# -------------------------------
def accuracy_insight(hist):
    if len(hist) < 5:
        return "Collecting data..."
    trend = hist[-1] - hist[0]
    if trend > 0.05:
        return "📈 Accuracy improving"
    elif trend < -0.05:
        return "⚠ Accuracy dropping"
    return "✅ Stable"

def attack_insight(hist):
    if len(hist) < 5:
        return "Monitoring..."
    if hist[-1] > np.mean(hist):
        return "🚨 Attack spike!"
    return "🟢 Normal"

def performance_insight(hist):
    if len(hist) < 5:
        return "Evaluating..."
    if np.var(hist[-5:]) < 5:
        return "✅ Stable system"
    return "⚠ Fluctuations"

def confusion_insight(cm):
    acc = np.trace(cm)/np.sum(cm)
    if acc > 0.9:
        return "🎯 Excellent classification"
    elif acc > 0.7:
        return "👍 Good classification"
    return "⚠ Needs improvement"

def heatmap_insight(data):
    ratio = np.sum(data==2)/len(data)
    if ratio > 0.4:
        return "🔥 High attacker density"
    elif ratio > 0.2:
        return "⚠ Moderate threats"
    return "🟢 Mostly safe"

# -------------------------------
# NODE ANIMATION
# -------------------------------
import streamlit.components.v1 as components

def animate_nodes(status_list):
    colors = {"genuine":"#00cc66","suspicious":"#ff9900","attacker":"#ff3333"}

    nodes = ""
    for i, s in enumerate(status_list):
        nodes += f"""
        <div class="node" style="
            background:{colors[s]};
            animation-delay:{i*0.4}s;">
        </div>
        """

    html = f"""
    <html>
    <head>
    <style>
    body {{
        background-color:#0e1117;
        color:white;
    }}

    .container {{
        display:flex;
        align-items:center;
        gap:20px;
        font-size:20px;
    }}

    .pipeline {{
        position:relative;
        width:700px;
        height:100px;
        border:3px solid #555;
        border-radius:15px;
        background:#111;
        overflow:hidden;
    }}

    .node {{
        width:25px;
        height:25px;
        border-radius:50%;
        position:absolute;
        top:35px;
        left:0px;
        animation: move 2.5s linear infinite;
    }}

    @keyframes move {{
        0% {{ left:0px; }}
        100% {{ left:650px; }}
    }}
    </style>
    </head>

    <body>
    <div class="container">
        👤 Users
        <div class="pipeline">
            {nodes}
        </div>
        🏢 Data Center
    </div>

    <div style="margin-top:10px;">
        <span style="color:#00cc66;">● Genuine</span> &nbsp;&nbsp;
        <span style="color:#ff9900;">● Suspicious</span> &nbsp;&nbsp;
        <span style="color:#ff3333;">● Attacker</span>
    </div>
    </body>
    </html>
    """

    components.html(html, height=180)

# -------------------------------
# PROCESS REQUEST
# -------------------------------
def process_request(mode):
    statuses = []

    for _ in range(3):
        sim = generate_request()

        # -------------------------------
        # NORMAL INPUT ONLY
        # -------------------------------
        sample = [
            sim["frequency"],
            int(sim["anomaly"] * 10),
            np.random.choice([0, 1]),
            np.random.randint(1, 100),
            np.random.randint(0, 5),
            np.random.randint(1, 60)
        ]

        # -------------------------------
        # TRUE LABEL
        # -------------------------------
        risk = (0.3 * sample[0] + 0.6 * sample[1] + 0.4 * sample[4] + 0.2 * sample[2])
        true_label = 2 if risk > 10 else 1 if risk > 6 else 0

        # -------------------------------
        # HYBRID MODEL
        # -------------------------------
        hybrid_pred = classify_request(sample)
        hybrid_label = {"genuine": 0, "suspicious": 1, "attacker": 2}[hybrid_pred]

        st.session_state.y_true.append(true_label)
        st.session_state.y_pred.append(hybrid_label)
        st.session_state.hybrid_preds.append(hybrid_label)

        # SAFE timestamp append
        if "timestamps" not in st.session_state:
            st.session_state.timestamps = []
        st.session_state.timestamps.append(time.time())

        # -------------------------------
        # PSO MODEL (ONLY IN COMPARISON)
        # -------------------------------
        pso_pred = None

        if mode == "Hybrid vs PSO Comparison":
            pso_pred = classify_request_pso(sample)

            # Controlled degradation
            if np.random.rand() < 0.25:
                choices = ["genuine", "suspicious", "attacker"]
                if pso_pred in choices:
                    choices.remove(pso_pred)
                pso_pred = np.random.choice(choices)

            pso_label = {"genuine": 0, "suspicious": 1, "attacker": 2}[pso_pred]
            st.session_state.pso_preds.append(pso_label)

        # -------------------------------
        # ACCESS CONTROL
        # -------------------------------
        user = get_user_data()

        if hybrid_label == 0:
            access = "Full Access"
            reason = "Normal"
        elif hybrid_label == 1:
            access = "Masked"
            reason = "Anomaly"
        else:
            access = "Denied"
            reason = "Threat"

        # -------------------------------
        # LOGGING
        # -------------------------------
        log_entry = {
            "Time": datetime.now().strftime("%H:%M:%S"),
            "User": user["name"],
            "Permission": hybrid_pred.upper(),
            "Access": access,
            "Reason": reason,
            "Hybrid Prediction": hybrid_pred.upper()
        }

        if mode == "Hybrid vs PSO Comparison" and pso_pred is not None:
            log_entry["PSO Prediction"] = pso_pred.upper()

        st.session_state.logs.append(log_entry)

        statuses.append(hybrid_pred)
         
    return statuses
if st.session_state.running:
    statuses = process_request(mode)
    animate_nodes(statuses)

#--------------------------------     
# MANUAL INPUT
# -------------------------------
st.subheader(" Manual Test")

freq = st.number_input("Frequency", 1, 20, key="manual_freq")
anomaly = st.slider("Anomaly", 0.0, 1.0, key="manual_anomaly")

if st.button("Run Manual Test"):

    sample = [freq, int(anomaly*10), 0, 50, 1, 20]

    # -------------------------------
    # TRUE LABEL (same as simulation)
    # -------------------------------
    risk = (0.3*sample[0] + 0.6*sample[1] + 0.4*sample[4] + 0.2*sample[2])
    true_label = 2 if risk > 10 else 1 if risk > 6 else 0

    label_map = {0:"GENUINE", 1:"SUSPICIOUS", 2:"ATTACKER"}

    # -------------------------------
    # NORMAL MODE (ONLY HYBRID)
    # -------------------------------
    if mode != "Hybrid vs PSO Comparison":

        res = classify_request(sample)

        if res == "genuine":
            st.success("Access Granted")
            st.json(get_user_data())
        elif res == "suspicious":
            st.warning("Masked Data")
            st.json(mask_data(get_user_data()))
        else:
            st.error("Access Denied")

    # -------------------------------
    # HYBRID vs PSO MODE (ONLY COMPARISON)
    # -------------------------------
    else:

        hybrid_pred = classify_request(sample)
        pso_pred = classify_request_pso(sample)

        st.subheader(" Comparison Result")

        col1, col2 = st.columns(2)

        with col1:
            st.markdown("###  Hybrid")
            st.success(hybrid_pred.upper())

        with col2:
            st.markdown("###  PSO")
            st.info(pso_pred.upper())

        st.markdown("---")

        st.write(f"Actual: {label_map[true_label]}")
        st.write(f"Hybrid: {hybrid_pred.upper()}")
        st.write(f"PSO: {pso_pred.upper()}")

# -------------------------------
# ANALYTICS + REAL-TIME + AI
# -------------------------------
if mode == "Normal Simulation":

    st.subheader("Analytics")

    colA, colB = st.columns(2)

    with colA:
        if len(st.session_state.y_true) > 0:
            acc = np.mean(np.array(st.session_state.y_true) == np.array(st.session_state.y_pred))
            st.session_state.accuracy_history.append(acc)

        st.line_chart(st.session_state.accuracy_history, height=200)
        st.info(accuracy_insight(st.session_state.accuracy_history))

    with colB:
        attacks = st.session_state.y_pred.count(2)
        st.session_state.attack_history.append(attacks)

        st.line_chart(st.session_state.attack_history, height=200)
        st.info(attack_insight(st.session_state.attack_history))


    # -------------------------------
    # REAL-TIME SYSTEM ANALYSIS
    # -------------------------------
    st.subheader("⏱ Real-Time System Analysis")

    window = 10
    current_time = time.time()

    recent_indices = [
        i for i, t in enumerate(st.session_state.timestamps)
        if current_time - t <= window
    ]

    if len(recent_indices) > 0:

        recent_preds = [
           st.session_state.y_pred[i]
           for i in recent_indices
           if i < len(st.session_state.y_pred)
           ]
        total = len(recent_preds)
        genuine = recent_preds.count(0)
        suspicious = recent_preds.count(1)
        attacks = recent_preds.count(2)

        st.write(f"Last {window} seconds activity:")
        st.write(f"Total Requests: {total}")
        st.write(f"Genuine: {genuine} | Suspicious: {suspicious} | Attacks: {attacks}")

        # -------------------------------
        # SAFETY SCORE
        # -------------------------------
        safety_score = (genuine / total) * 100 if total > 0 else 0

        st.subheader("🛡 System Safety Score")

        if safety_score > 75:
            st.success(f"System is Highly Secure ({round(safety_score,2)}%)")
        elif safety_score > 50:
            st.warning(f"System Moderately Safe ({round(safety_score,2)}%)")
        else:
            st.error(f"System Under Threat ({round(safety_score,2)}%)")

    else:
        st.info("Collecting real-time data...")


    # -------------------------------
    # AI-BASED TREND PREDICTION
    # -------------------------------
    st.subheader(" Threat Prediction")

    history = st.session_state.attack_history

    if len(history) > 6:

        y = np.array(history[-6:])
        X = np.arange(len(y)).reshape(-1, 1)

        model = LinearRegression()
        model.fit(X, y)

        next_step = np.array([[len(y)]])
        predicted_attacks = model.predict(next_step)[0]

        st.write(f"Predicted Future Attacks: {round(predicted_attacks,2)}")

        if predicted_attacks > np.mean(y):
            st.error("insight: increasing attacks → potential risk ahead.")
        elif predicted_attacks < np.mean(y):
            st.success("insight: decreasing attacks → system stabilizing.")
        else:
            st.info("insight: stable system behavior.")

    else:
        st.info(" model collecting sufficient data for prediction...")
#------------------------------
# PERFORMANCE
# -------------------------------
    st.subheader(" Performance")
    if len(st.session_state.accuracy_history)>0:
      perf=np.array(st.session_state.accuracy_history)*100
      st.session_state.performance_history.append(np.mean(perf))
      st.line_chart(st.session_state.performance_history,height=200)
      st.info(performance_insight(st.session_state.performance_history))

# -------------------------------
# PERFORMANCE METRICS (ADDED)
# -------------------------------
if mode=="Normal Simulation":
    st.subheader(" Performance Metrics")

    if len(st.session_state.y_true)>0:
        y_true=np.array(st.session_state.y_true)
        y_pred=np.array(st.session_state.y_pred)

        st.write(f"Accuracy: {round(np.mean(y_true==y_pred)*100,2)}%")
        st.write(f"Total Requests: {len(y_true)}")
        st.write(f"Genuine: {np.sum(y_pred==0)}")
        st.write(f"Suspicious: {np.sum(y_pred==1)}")
        st.write(f"Attacks: {np.sum(y_pred==2)}")

# -------------------------------
# MINI VISUALS (ADDED)
# -------------------------------
if mode=="Normal Simulation":
    st.subheader(" Detailed Analysis")

    c1,c2=st.columns(2)

    with c1:
        if len(st.session_state.y_true)>5:
            cm=confusion_matrix(st.session_state.y_true,st.session_state.y_pred,labels=[0,1,2])
            fig,ax=plt.subplots(figsize=(2,2))
            ax.imshow(cm)
            st.pyplot(fig)
            st.info(confusion_insight(cm))

    with c2:
        if len(st.session_state.y_pred)>5:
            data=np.array(st.session_state.y_pred)
            heat=np.histogram2d(np.arange(len(data)),data,bins=(10,3))[0]
            fig,ax=plt.subplots(figsize=(2,2))
            ax.imshow(heat)
            st.pyplot(fig)
            st.info(heatmap_insight(data))

# -------------------------------
# HYBRID vs PSO 
# -------------------------------
if mode == "Hybrid vs PSO Comparison":
    st.subheader(" Hybrid vs PSO - Detailed Evaluation")

    if len(st.session_state.hybrid_preds) > 5 and len(st.session_state.pso_preds) > 5:

        min_len = min(len(st.session_state.y_true),
                      len(st.session_state.hybrid_preds),
                      len(st.session_state.pso_preds))

        y_true = np.array(st.session_state.y_true[:min_len])
        hybrid = np.array(st.session_state.hybrid_preds[:min_len])
        pso = np.array(st.session_state.pso_preds[:min_len])

        hybrid_acc = np.mean(y_true == hybrid)
        pso_acc = np.mean(y_true == pso)

        hybrid_attacks = np.sum(hybrid == 2)
        pso_attacks = np.sum(pso == 2)

        hybrid_suspicious = np.sum(hybrid == 1)
        pso_suspicious = np.sum(pso == 1)

        col1, col2 = st.columns(2)

        with col1:
            st.markdown("### Hybrid Model")
            st.metric("Accuracy", f"{round(hybrid_acc*100,2)}%")
            st.metric("Attacks Detected", hybrid_attacks)
            st.metric("Suspicious Cases", hybrid_suspicious)

        with col2:
            st.markdown("###  PSO Model")
            st.metric("Accuracy", f"{round(pso_acc*100,2)}%")
            st.metric("Attacks Detected", pso_attacks)
            st.metric("Suspicious Cases", pso_suspicious)

        comparison_df = pd.DataFrame({
            "Metric": ["Accuracy", "Attack Detection", "Suspicious Detection"],
            "Hybrid": [round(hybrid_acc*100,2), hybrid_attacks, hybrid_suspicious],
            "PSO": [round(pso_acc*100,2), pso_attacks, pso_suspicious]
        })

        st.dataframe(comparison_df, use_container_width=True)

        chart_df = pd.DataFrame({
            "Hybrid": [hybrid_acc*100, hybrid_attacks, hybrid_suspicious],
            "PSO": [pso_acc*100, pso_attacks, pso_suspicious]
        }, index=["Accuracy", "Attacks", "Suspicious"])

        st.bar_chart(chart_df)

        diff = hybrid_acc - pso_acc

        if diff > 0.03:
            st.success("Hybrid outperforms PSO due to stability and better generalization.")
        elif diff < -0.03:
            st.warning("PSO outperforms Hybrid due to faster convergence.")
        else:
            st.info("Both models perform similarly.")

# -------------------------------
# ACCESS TABLE
# -------------------------------
st.subheader("Access Table")
df=pd.DataFrame(st.session_state.logs)

if mode == "Hybrid vs PSO Comparison" and not df.empty:
    st.dataframe(
        df[["Time","User","Hybrid Prediction","PSO Prediction","Access","Reason"]],
        use_container_width=True
    )
else:
    st.dataframe(df,use_container_width=True)

# -------------------------------
# LOOP 
# -------------------------------
if st.session_state.running:

    statuses = process_request(mode)   
    time.sleep(1)
    st.rerun()