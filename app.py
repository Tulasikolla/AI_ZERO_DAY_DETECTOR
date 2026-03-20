# ===============================================
# AI ZERO DAY DETECTOR - ENTERPRISE FINAL VERSION
# ===============================================

import streamlit as st
import pandas as pd
import numpy as np
import sqlite3
import hashlib
import joblib
import plotly.graph_objects as go
import seaborn as sns
import matplotlib.pyplot as plt
import datetime
import smtplib
import random
import time
import socket
import os

from tensorflow.keras.models import load_model
from sklearn.metrics import (
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
    roc_curve,
    auc
)

from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

# ================= CONFIG =================

MODEL_PATH = "model/autoencoder.keras"
SCALER_PATH = "model/scaler.save"
THRESHOLD_PATH = "model/threshold.txt"

EMAIL_ADDRESS = "tulasikolla.3@gmail.com"
EMAIL_PASSWORD = "xbediumcfmcypikx"

OTP_EXPIRY = 300
MAX_OTP_ATTEMPTS = 3
MAX_PASSWORD_ATTEMPTS = 5

st.set_page_config(page_title="AI Zero-Day Detector", layout="wide")

# ================= DATABASE =================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
db_path = os.path.join(BASE_DIR, "users.db")

conn = sqlite3.connect(db_path, check_same_thread=False)
conn.row_factory = sqlite3.Row
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE,
    password TEXT,
    role TEXT,
    locked INTEGER DEFAULT 0,
    failed_attempts INTEGER DEFAULT 0
)
""")

cursor.execute("""
CREATE TABLE IF NOT EXISTS login_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT,
    ip TEXT,
    status TEXT,
    timestamp TEXT
)
""")

conn.commit()

# ================= UTILITIES =================

def hash_password(p):
    return hashlib.sha256(p.encode()).hexdigest()

def get_ip():
    try:
        return socket.gethostbyname(socket.gethostname())
    except:
        return "Unknown"

def log_login(email, status):
    cursor.execute(
        "INSERT INTO login_history (email, ip, status, timestamp) VALUES (?, ?, ?, ?)",
        (email, get_ip(), status, str(datetime.datetime.now()))
    )
    conn.commit()

def send_email(receiver, subject, body):
    msg = MIMEMultipart()
    msg["From"] = EMAIL_ADDRESS
    msg["To"] = receiver
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))

    server = smtplib.SMTP("smtp.gmail.com", 587)
    server.starttls()
    server.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
    server.send_message(msg)
    server.quit()

def send_alert_email(percent, total):
    subject = "🚨 HIGH THREAT ALERT"
    body = f"""
High Threat Detected!

Total Samples: {total}
Anomaly Percentage: {percent:.2f}%

Immediate investigation required.
"""
    send_email(st.session_state.user, subject, body)

# ================= SESSION =================

if "auth" not in st.session_state:
    st.session_state.auth = False
    st.session_state.user = None
    st.session_state.role = None
    st.session_state.otp = None
    st.session_state.otp_time = None
    st.session_state.otp_attempts = 0
    st.session_state.reset_mode = False
    st.session_state.reset_otp = None
    st.session_state.reset_email = None
    st.session_state.reset_otp_time = None

# ================= MENU =================

if not st.session_state.auth:
    menu = st.sidebar.selectbox("Menu", ["Login", "Register"])
else:
    menu = None

# ================= REGISTER =================

if menu == "Register":
    st.title("Register")

    email = st.text_input("Email")
    password = st.text_input("Password", type="password")
    role = st.selectbox("Role", ["Admin", "Analyst", "Viewer"])

    if st.button("Create Account"):
        if not email or not password:
            st.error("Email and Password cannot be empty")
        else:
            try:
                cursor.execute(
                    "INSERT INTO users (email,password,role) VALUES (?,?,?)",
                    (email, hash_password(password), role)
                )
                conn.commit()
                st.success("Account Created Successfully")
            except:
                st.error("User already exists")

# ================= LOGIN =================

if menu == "Login":

    st.title("Secure Login")

    email = st.text_input("Email")
    password = st.text_input("Password", type="password")

    if st.button("Login"):

        cursor.execute("SELECT * FROM users WHERE email=?", (email,))
        user = cursor.fetchone()

        if not user:
            st.error("User not found")

        elif user["locked"] == 1:
            st.error("Account Locked")

        elif user["password"] != hash_password(password):

            failed = user["failed_attempts"] + 1

            if failed >= MAX_PASSWORD_ATTEMPTS:
                cursor.execute("UPDATE users SET locked=1 WHERE email=?", (email,))
                st.error("Account locked due to multiple failures")
            else:
                cursor.execute(
                    "UPDATE users SET failed_attempts=? WHERE email=?",
                    (failed, email)
                )
                st.error("Incorrect Password")

            conn.commit()

        else:
            cursor.execute(
                "UPDATE users SET failed_attempts=0 WHERE email=?",
                (email,))
            conn.commit()

            otp = str(random.randint(100000, 999999))
            st.session_state.otp = otp
            st.session_state.otp_time = time.time()
            st.session_state.user = email
            st.session_state.role = user["role"]

            send_email(email, "Your OTP Code",
                       f"Your OTP is {otp}\nValid for 5 minutes.")

            st.success("OTP sent to email")

    if st.session_state.otp and not st.session_state.auth:

        entered = st.text_input("Enter OTP")

        if st.button("Verify OTP"):

            if time.time() - st.session_state.otp_time > OTP_EXPIRY:
                st.error("OTP expired")

            elif entered == st.session_state.otp:
                st.session_state.auth = True
                st.success("Login Successful")
                st.rerun()

            else:
                st.error("Incorrect OTP")

    if st.button("Forgot Password?"):
        st.session_state.reset_mode = True

    if st.session_state.reset_mode:

        st.subheader("Reset Password")

        reset_email = st.text_input("Enter Registered Email")

        if st.button("Send Reset OTP"):

            cursor.execute("SELECT * FROM users WHERE email=?", (reset_email,))
            user = cursor.fetchone()

            if not user:
                st.error("Email not registered")
            else:
                otp = str(random.randint(100000, 999999))
                st.session_state.reset_otp = otp
                st.session_state.reset_email = reset_email
                st.session_state.reset_otp_time = time.time()

                send_email(reset_email, "Password Reset OTP",
                           f"Your reset OTP is {otp}\nValid for 5 minutes.")

                st.success("Reset OTP sent")

        if st.session_state.reset_otp:

            entered_otp = st.text_input("Enter Reset OTP")
            new_password = st.text_input("Enter New Password", type="password")

            if st.button("Update Password"):

                if time.time() - st.session_state.reset_otp_time > OTP_EXPIRY:
                    st.error("OTP expired")

                elif entered_otp != st.session_state.reset_otp:
                    st.error("Invalid OTP")

                else:
                    cursor.execute(
                        "UPDATE users SET password=?, locked=0, failed_attempts=0 WHERE email=?",
                        (hash_password(new_password),
                         st.session_state.reset_email)
                    )
                    conn.commit()

                    st.success("Password Updated Successfully")
                    st.session_state.reset_mode = False

# ================= PROTECT =================

if not st.session_state.auth:
    st.stop()

# ================= SIDEBAR =================

st.sidebar.success(f"Logged in: {st.session_state.user}")
st.sidebar.info(f"Role: {st.session_state.role}")

if st.sidebar.button("Logout"):
    for key in list(st.session_state.keys()):
        del st.session_state[key]
    st.rerun()

# ================= LOAD MODEL =================

@st.cache_resource
def load_resources():
    model = load_model(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    with open(THRESHOLD_PATH) as f:
        threshold = float(f.read())
    return model, scaler, threshold

model, scaler, threshold = load_resources()

# ================= DASHBOARD =================

st.header("🧠 AI Zero-Day Detection")

if st.session_state.role == "Viewer":
    st.warning("Viewer Mode: Read-only access.")
    st.stop()

uploaded_file = st.file_uploader("Upload CSV", type=["csv"])

if uploaded_file:

    df = pd.read_csv(uploaded_file)
    original_df = df.copy()

    if "label" in df.columns:
        true_labels = df["label"].apply(lambda x: 0 if x == "BENIGN" else 1)
        df = df.drop("label", axis=1)
    else:
        true_labels = None

    df = df.select_dtypes(include=[np.number])

    X_scaled = scaler.transform(df)
    reconstructions = model.predict(X_scaled, verbose=0)
    reconstruction_error = np.mean(np.square(X_scaled - reconstructions), axis=1)
    predictions = (reconstruction_error > threshold).astype(int)

    total_samples = len(predictions)
    anomaly_count = np.sum(predictions)
    anomaly_percent = (anomaly_count / total_samples) * 100

    # Threat Level
    if anomaly_percent < 5:
        threat = "🟢 LOW"
    elif anomaly_percent <= 20:
        threat = "🟡 MEDIUM"
    else:
        threat = "🔴 HIGH"
        send_alert_email(anomaly_percent, total_samples)

    col1, col2, col3 = st.columns(3)
    col1.metric("Total Samples", total_samples)
    col2.metric("Anomalies", anomaly_count)
    col3.metric("Threat Level", threat)

    # Threat Meter
    # ===============================
# THREAT METER (Dynamic Colors)
# ===============================

    st.markdown("## 🚨 Threat Meter")

    if anomaly_percent < 5:
        threat_color = "green"
    elif anomaly_percent <= 20:
        threat_color = "orange"
    else:
        threat_color = "red"

    gauge = go.Figure(go.Indicator(
        mode="gauge+number",
        value=anomaly_percent,
        title={'text': "Anomaly %"},
        gauge={
            'axis': {'range': [0, 100]},
            'bar': {'color': threat_color},
            'steps': [
                {'range': [0, 5], 'color': "#00ff99"},
                {'range': [5, 20], 'color': "#ffa500"},
                {'range': [20, 100], 'color': "#ff3300"}
        ],
        }
    ))

    gauge.update_layout(template="plotly_dark")
    st.plotly_chart(gauge, use_container_width=True)
    # Risk Score
    st.markdown("## ⚡ Risk Score")
    risk_score = min(100, anomaly_percent * 1.2)
    st.progress(int(risk_score))
    st.write(f"Risk Score: {risk_score:.2f}%")

    # Reconstruction Graph
    st.markdown("## 📈 Reconstruction Error")
    fig_error = go.Figure()
    fig_error.add_trace(go.Scatter(y=reconstruction_error, mode='lines'))
    fig_error.add_trace(go.Scatter(y=[threshold]*len(reconstruction_error),
                                   mode='lines', line=dict(color='red', dash='dash', width=3)))
    st.plotly_chart(fig_error, use_container_width=True)

    # Performance Metrics
    if true_labels is not None:

        st.markdown("## 📊 Model Performance")

        cm = confusion_matrix(true_labels, predictions)
        precision = precision_score(true_labels, predictions, zero_division=0)
        recall = recall_score(true_labels, predictions, zero_division=0)
        f1 = f1_score(true_labels, predictions, zero_division=0)

        col1, col2, col3 = st.columns(3)
        col1.metric("Precision", f"{precision:.4f}")
        col2.metric("Recall", f"{recall:.4f}")
        col3.metric("F1 Score", f"{f1:.4f}")

        fig_cm, ax = plt.subplots()
        sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", ax=ax)
        st.pyplot(fig_cm)

        st.markdown("## 📈 ROC Curve")
        fpr, tpr, _ = roc_curve(true_labels, reconstruction_error)
        roc_auc = auc(fpr, tpr)

        roc_fig = go.Figure()
        roc_fig.add_trace(go.Scatter(x=fpr, y=tpr,
                                     mode='lines',
                                     name=f"AUC={roc_auc:.4f}"))
        roc_fig.add_trace(go.Scatter(x=[0, 1], y=[0, 1],
                                     mode='lines',
                                     line=dict(dash='dash')))
        st.plotly_chart(roc_fig, use_container_width=True)

    # Suspicious Data
    st.markdown("## 🚨 Suspicious Samples")
    suspicious = original_df[predictions == 1]
    if len(suspicious) > 0:
        st.dataframe(suspicious.head(50))
    else:
        st.success("No anomalies detected.")

    # Download Report
    report = f"""
AI Zero-Day Detection Report
Date: {datetime.datetime.now()}
Total Samples: {total_samples}
Anomalies: {anomaly_count}
Anomaly %: {anomaly_percent:.2f}%
Threat Level: {threat}
"""

    st.download_button("Download Report", report,
                       "security_report.txt", "text/plain")

else:
    st.info("Upload CSV to begin detection.")