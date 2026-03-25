# 🔐 Log Analyzer with AI Detection

## 📌 Description
This project is a Python-based log analyzer that detects suspicious activities like brute-force attacks using rule-based, time-based, and AI-based detection.

---

## 🚀 Features
- Detects brute-force attacks (failed login attempts)
- Time-based attack detection (multiple attempts in short time)
- AI-based anomaly detection (Isolation Forest)
- Real-time monitoring
- Email alert system
- Generates CSV report

---

## 🛠️ Technologies Used
- Python
- Pandas
- Scikit-learn
- Streamlit (optional)

---

## 📂 Project Structure

log_analyzer/
│── log_analyzer_full.py
│── logs.txt
│── report.csv
│── README.md


---

## ▶️ How to Run

### 1. Install libraries
pip install pandas scikit-learn


### 2. Run project
python log_analyzer_full.py


---

## 📧 Email Setup (Optional)
- Enable 2-step verification in Gmail
- Generate App Password
- Replace in code:

sender = "your_email@gmail.com
"
password = "your_app_password"
receiver = "receiver@gmail.com"



---

## 📊 Output
- Alerts printed in terminal
- CSV report generated (`report.csv`)

---

## 🎯 Use Case
This project can be used in SOC environments to detect suspicious login activity and potential attacks.

---

## 💼 Resume Project
**Log Analyzer with AI Detection**
- Built a Python-based tool to detect brute-force attacks
- Implemented time-based and AI-based anomaly detection
- Added real-time monitoring and email alerts

---

## 👨‍💻 Author
Kartik Deshmukh


