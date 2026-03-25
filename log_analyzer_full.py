import pandas as pd
from collections import defaultdict
from datetime import datetime
from sklearn.ensemble import IsolationForest
import csv
import time
import smtplib
from email.mime.text import MIMEText

LOG_FILE = "logs.txt"

failed_attempts = defaultdict(int)
successful_logins = defaultdict(int)
time_based_attempts = defaultdict(list)


def analyze_logs():
    failed_attempts.clear()
    successful_logins.clear()
    time_based_attempts.clear()

    with open(LOG_FILE, "r") as file:
        for line in file:
            parts = line.split()

            if len(parts) < 6:
                continue

            date_time = parts[0] + " " + parts[1]
            time_obj = datetime.strptime(date_time, "%Y-%m-%d %H:%M:%S")

            status = parts[3]
            ip = parts[5]

            if status == "FAILED":
                failed_attempts[ip] += 1
                time_based_attempts[ip].append(time_obj)

            elif status == "SUCCESS":
                successful_logins[ip] += 1



def detect_bruteforce():
    alerts = []
    for ip, count in failed_attempts.items():
        if count >= 3:
            alerts.append(f"⚠️ Brute force detected from {ip} (fails: {count})")
    return alerts


# 🔹 Step 3: Time-based detection
def detect_time_attack():
    alerts = []

    for ip, times in time_based_attempts.items():
        times.sort()

        for i in range(len(times) - 3):
            if (times[i+3] - times[i]).seconds < 60:
                alerts.append(f"⏱ Fast attack from {ip}")
                break

    return alerts


# 🔹 Step 4: AI detection
def ai_detection():
    alerts = []

    if len(failed_attempts) == 0:
        return alerts

    df = pd.DataFrame(list(failed_attempts.items()), columns=["IP", "fail_count"])

    model = IsolationForest(contamination=0.3)
    model.fit(df[["fail_count"]])

    df["anomaly"] = model.predict(df[["fail_count"]])

    anomalies = df[df["anomaly"] == -1]

    for _, row in anomalies.iterrows():
        alerts.append(f"🤖 AI Alert: {row['IP']} suspicious (fails: {row['fail_count']})")

    return alerts


# 🔹 Step 5: Save report
def save_report():
    with open("report.csv", "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["IP", "Failed Attempts"])

        for ip, count in failed_attempts.items():
            writer.writerow([ip, count])


# 🔹 Step 6: Email alert (optional)
def send_email(alerts):
    sender = "your_email@gmail.com"
    password = "your_app_password"
    receiver = "receiver@gmail.com"

    message = MIMEText("\n".join(alerts))
    message["Subject"] = "🚨 Security Alert"
    message["From"] = sender
    message["To"] = receiver

    try:
        server = smtplib.SMTP("smtp.gmail.com", 587)
        server.starttls()
        server.login(sender, password)
        server.send_message(message)
        server.quit()
        print("📧 Email sent!")
    except Exception as e:
        print("Email error:", e)


# 🔹 Main function
def main():
    analyze_logs()

    rule_alerts = detect_bruteforce()
    time_alerts = detect_time_attack()
    ai_alerts = ai_detection()

    all_alerts = rule_alerts + time_alerts + ai_alerts

    print("\n🚨 ALERTS:")
    for alert in all_alerts:
        print(alert)

    print("\n📊 SUMMARY:")
    print("Failed Attempts:", dict(failed_attempts))
    print("Successful Logins:", dict(successful_logins))

    save_report()

    # send email if alerts found
    if all_alerts:
        send_email(all_alerts)


# 🔹 Real-time monitoring
if __name__ == "__main__":
    while True:
        main()
        time.sleep(10)  # runs every 10 sec