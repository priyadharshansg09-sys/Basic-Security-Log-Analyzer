"""
SecureLog - Basic Security Log Analyzer
A small student project that analyzes login logs (CSV) with Streamlit and Pandas.
Expected CSV columns: timestamp, username, ip_address, status (SUCCESS or FAILED)
"""

import io

import pandas as pd
import streamlit as st

# ---------- Page setup ----------
st.set_page_config(page_title="SecureLog", page_icon="🛡️", layout="wide")

REQUIRED_COLUMNS = ["timestamp", "username", "ip_address", "status"]

# ---------- Sample data (so the app can be tested immediately) ----------
SAMPLE_CSV = """timestamp,username,ip_address,status
2026-12-01 09:00:12,alice,192.168.1.10,SUCCESS
2026-12-01 09:02:45,bob,192.168.1.11,SUCCESS
2026-12-01 09:15:03,admin,203.0.113.45,FAILED
2026-12-01 09:15:09,admin,203.0.113.45,FAILED
2026-12-01 09:15:15,root,203.0.113.45,FAILED
2026-12-01 09:15:21,admin,203.0.113.45,FAILED
2026-12-01 09:15:27,administrator,203.0.113.45,FAILED
2026-12-01 09:15:33,admin,203.0.113.45,FAILED
2026-12-01 09:30:40,carol,192.168.1.12,SUCCESS
2026-12-01 09:41:10,alice,192.168.1.10,FAILED
2026-12-01 09:41:25,alice,192.168.1.10,SUCCESS
2026-12-01 10:05:02,dave,198.51.100.23,FAILED
2026-12-01 10:05:20,dave,198.51.100.23,FAILED
2026-12-01 10:05:41,dave,198.51.100.23,FAILED
2026-12-01 10:06:02,dave,198.51.100.23,FAILED
2026-12-01 10:06:30,dave,198.51.100.23,SUCCESS
2026-12-01 10:20:00,bob,192.168.1.11,SUCCESS
2026-12-01 11:00:15,test,192.0.2.77,FAILED
2026-12-01 11:00:25,guest,192.0.2.77,FAILED
2026-12-01 11:00:35,user,192.0.2.77,FAILED
2026-12-01 11:30:00,carol,192.168.1.12,SUCCESS
2026-12-01 12:10:10,eve,192.168.1.13,SUCCESS
2026-12-01 12:45:50,eve,192.168.1.13,FAILED
2026-12-01 13:00:00,alice,192.168.1.10,SUCCESS
"""


# ---------- Helper functions ----------
def load_data(source):
    """Read a CSV (file or text), check the columns and clean the data."""
    df = pd.read_csv(source)
    df.columns = df.columns.str.strip().str.lower()

    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"Missing column(s): {', '.join(missing)}")

    df["status"] = df["status"].astype(str).str.strip().str.upper()
    df["ip_address"] = df["ip_address"].astype(str).str.strip()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


def find_suspicious_ips(df, threshold):
    """Return a table of IPs with failed logins >= threshold."""
    failed = df[df["status"] == "FAILED"]
    counts = failed.groupby("ip_address").size()
    suspicious = counts[counts >= threshold].sort_values(ascending=False)

    rows = []
    for ip, fail_count in suspicious.items():
        ip_rows = df[df["ip_address"] == ip]
        rows.append({
            "IP Address": ip,
            "Failed Attempts": fail_count,
            "Successful Logins": int((ip_rows["status"] == "SUCCESS").sum()),
            "Usernames Tried": ", ".join(sorted(ip_rows["username"].astype(str).unique())),
        })
    return pd.DataFrame(rows)


# ---------- Sidebar ----------
st.sidebar.title("🛡️ SecureLog")
st.sidebar.caption("Basic Security Log Analyzer")

page = st.sidebar.radio("Navigation", ["Dashboard", "Suspicious IPs", "Recommendations"])

st.sidebar.markdown("---")
source_choice = st.sidebar.radio("Data source", ["Use sample data", "Upload CSV file"])
threshold = st.sidebar.slider("Failed attempts to flag an IP", 2, 10, 3)

st.sidebar.download_button(
    "⬇️ Download sample CSV", SAMPLE_CSV, file_name="sample_logs.csv", mime="text/csv"
)

# ---------- Load the data ----------
df = None
if source_choice == "Use sample data":
    df = load_data(io.StringIO(SAMPLE_CSV))
else:
    uploaded = st.sidebar.file_uploader("Upload login log (CSV)", type="csv")
    if uploaded is not None:
        try:
            df = load_data(uploaded)
        except Exception as error:
            st.error(f"Could not read the file: {error}")
            st.info("Your CSV needs these columns: " + ", ".join(REQUIRED_COLUMNS))

st.title("🛡️ SecureLog – Security Log Analyzer")

if df is None:
    st.info("Upload a CSV file in the sidebar, or switch to the sample data.")
    st.stop()

# ---------- Calculations used by all pages ----------
total = len(df)
success = int((df["status"] == "SUCCESS").sum())
failed = int((df["status"] == "FAILED").sum())
suspicious_df = find_suspicious_ips(df, threshold)

# ---------- Page 1: Dashboard ----------
if page == "Dashboard":
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Attempts", total)
    c2.metric("Successful Logins", success)
    c3.metric("Failed Logins", failed)
    c4.metric("Suspicious IPs", len(suspicious_df))

    left, right = st.columns(2)
    with left:
        st.subheader("Successful vs Failed")
        st.bar_chart(df["status"].value_counts())
    with right:
        st.subheader("Top IPs by Failed Logins")
        top_failed = df[df["status"] == "FAILED"]["ip_address"].value_counts().head(10)
        st.bar_chart(top_failed)

    st.subheader("Failed Logins by Hour")
    failed_times = df[(df["status"] == "FAILED") & df["timestamp"].notna()]
    if failed_times.empty:
        st.caption("No valid timestamps available for this chart.")
    else:
        st.line_chart(failed_times.groupby(failed_times["timestamp"].dt.hour).size())

    st.subheader("Log Data")
    st.dataframe(df, use_container_width=True)

# ---------- Page 2: Suspicious IPs and alerts ----------
elif page == "Suspicious IPs":
    st.subheader("🚨 Security Alerts")
    if suspicious_df.empty:
        st.success(f"No IP reached {threshold} failed attempts. Nothing suspicious found.")
    else:
        for _, row in suspicious_df.iterrows():
            message = f"{row['IP Address']} had {row['Failed Attempts']} failed login attempts."
            if row["Successful Logins"] > 0:
                st.error(message + " It also logged in successfully - the account may be compromised!")
            else:
                st.warning(message + " Possible brute-force attack.")
        st.subheader("Suspicious IP Table")
        st.dataframe(suspicious_df, use_container_width=True)

# ---------- Page 3: Recommendations ----------
else:
    st.subheader("✅ Security Recommendations")
    st.markdown(
        """
- **Use strong passwords** – long, unique, and hard to guess.
- **Enable multi-factor authentication (MFA)** wherever possible.
- **Lock accounts temporarily** after several failed login attempts.
- **Block or rate-limit** IP addresses that fail repeatedly.
- **Rename or disable default accounts** such as `admin` and `root`.
- **Review logs regularly** so attacks are noticed early.
        """
    )
    if not suspicious_df.empty:
        st.warning(
            f"In this log, {len(suspicious_df)} IP(s) were flagged. "
            "Check those accounts and consider blocking the IPs."
        )
        if (suspicious_df["Successful Logins"] > 0).any():
            st.error("A flagged IP also logged in successfully. Reset those passwords now.")
    else:
        st.success("No suspicious activity found in this log. Keep monitoring regularly.")
