import streamlit as st
import pandas as pd
import json
import os
import time
import altair as alt

st.set_page_config(page_title="NetGuard-Lite", page_icon="🛡️", layout="wide")

# Theme & CSS
st.markdown("""
<style>
    .metric-card {
        background-color: #1e1e1e;
        padding: 20px;
        border-radius: 10px;
        border: 1px solid #333;
        text-align: center;
    }
    .metric-value {
        font-size: 2.5rem;
        font-weight: bold;
        color: #4CAF50;
    }
    .metric-label {
        font-size: 1rem;
        color: #aaa;
    }
</style>
""", unsafe_allow_html=True)

# Constants
LOG_FILE = "netguard_idps/logs/security_actions.log"
TRAFFIC_LOG = "netguard_idps/logs/traffic_stats.log"

# --- Data Loading ---
# Helper to decode attack types if they come through as numbers
ATTACK_MAP = {
    "0": "Normal",
    "1": "Anomaly",
    "2": "SYN Flood",
    "3": "UDP Flood",
    "4": "Port Scan",
    "5": "R2L Attack",
    "6": "U2R Attack"
}

def decode_attack(val):
    v_str = str(val)
    return ATTACK_MAP.get(v_str, v_str)

def load_security_logs():
    if not os.path.exists(LOG_FILE):
        return pd.DataFrame()
    data = []
    try:
        with open(LOG_FILE, "r") as f:
            for line in f:
                try:
                    item = json.loads(line)
                    # Use fallback decoder for clean UI
                    if 'attack_type' in item:
                        item['attack_type'] = decode_attack(item['attack_type'])
                    data.append(item)
                except: continue
        if not data: return pd.DataFrame()
        df = pd.DataFrame(data)
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
            df = df.sort_values(by='timestamp', ascending=False)
        return df
    except: return pd.DataFrame()

def load_traffic_stats():
    if not os.path.exists(TRAFFIC_LOG):
        return pd.DataFrame()
    try:
        # File has header: timestamp,packet_count,tcp,udp,icmp,other
        df = pd.read_csv(TRAFFIC_LOG)
        
        # Sanity check columns
        required = ['timestamp', 'packet_count', 'tcp', 'udp', 'icmp']
        if not all(col in df.columns for col in required):
             # Fallback if header is missing (e.g. old file)
             df = pd.read_csv(TRAFFIC_LOG, names=["timestamp", "packet_count", "tcp", "udp", "icmp", "other"])
        
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
        df = df.dropna(subset=['timestamp'])
        df = df.fillna(0) 
        return df
    except Exception as e:
        return pd.DataFrame()

# --- Sidebar ---
st.sidebar.title("🛡️ NetGuard-Lite")
st.sidebar.markdown("LLM-Assisted Real-Time Network Intrusion Detection System")
st.sidebar.write("---")

st.sidebar.header("⚙️ Live Capture Control")

# Interface Selection
interface_list = ["Wi-Fi", "eth0", "Ethernet", "Loopback Pseudo-Interface 1"]
interface = st.sidebar.selectbox("Network Interface", interface_list)

# Control Logic
CONTROL_FILE = "netguard_idps/capture_control.json"

def set_capture_state(active, iface):
    with open(CONTROL_FILE, "w") as f:
        json.dump({"active": active, "interface": iface}, f)

# Read current state
current_state = {"active": False, "interface": "Wi-Fi"}
if os.path.exists(CONTROL_FILE):
    try:
        with open(CONTROL_FILE, "r") as f:
            current_state = json.load(f)
    except: pass

col_s1, col_s2 = st.sidebar.columns(2)

if col_s1.button("Start Capture"):
    set_capture_state(True, interface)
    st.toast(f"Starting Capture on {interface}...", icon="🟢")
    time.sleep(0.5)
    st.rerun()

if col_s2.button("Stop Capture"):
    set_capture_state(False, interface)
    st.toast("Stopping Capture...", icon="🔴")
    time.sleep(0.5)
    st.rerun()

status_text = "Running 🟢" if current_state.get("active") else "Stopped 🔴"
st.sidebar.markdown(f"**Status:** {status_text}")
st.sidebar.info(f"Target Interface: **{current_state.get('interface')}**")

auto_refresh = st.sidebar.checkbox("Auto Refresh", value=True)

def render_comparison_chart(access_df, security_df):
    """Reusable chart to show Success (Normal) vs Blocked (Attacks)."""
    success_count = len(access_df) if not access_df.empty else 0
    blocked_count = len(security_df[security_df['action'] == 'Blocked IP']) if not security_df.empty else 0
    
    comp_df = pd.DataFrame({
        'Status': ['Success', 'Blocked'],
        'Count': [success_count, blocked_count]
    })
    
    chart = alt.Chart(comp_df).mark_bar().encode(
        x=alt.X('Status:N', axis=alt.Axis(labelAngle=0)),
        y='Count:Q',
        color=alt.Color('Status:N', scale=alt.Scale(domain=['Success', 'Blocked'], range=['#2ecc71', '#e74c3c'])),
        tooltip=['Status', 'Count']
    ).properties(height=300)
    
    st.altair_chart(chart, use_container_width=True)

# --- Main Layout ---
st.title("NetGuard-Lite Dashboard")

# Tabs
tab_overview, tab_alerts, tab_flows, tab_stats = st.tabs(["📊 Overview", "🚨 Alerts", "🌐 Flows", "📈 Statistics"])

security_df = load_security_logs()
traffic_df = load_traffic_stats()

ACCESS_LOG = "netguard_idps/logs/access.log"
def load_access_logs():
    if not os.path.exists(ACCESS_LOG):
        return pd.DataFrame()
    try:
        # File has header: timestamp,src_ip,dst_ip,port,protocol,request_type,payload_size,user_agent,status
        df = pd.read_csv(ACCESS_LOG) 
        # Sanitize columns just in case
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
            df = df.dropna(subset=['timestamp']) # valid rows only
            df = df.sort_values(by='timestamp', ascending=False)
            
            # Formatting for display
            # Mappings for user UI: Source_IP, Destination_IP, Port, Request_Type, Protocol, Payload_Size, User_Agent, Status
            display_cols = {
                'src_ip': 'Source_IP',
                'dst_ip': 'Destination_IP',
                'port': 'Port',
                'request_type': 'Request_Type',
                'protocol': 'Protocol',
                'payload_size': 'Payload_Size',
                'user_agent': 'User_Agent',
                'status': 'Status'
            }
            # Only keep available columns
            avail_cols = [c for c in display_cols.keys() if c in df.columns]
            df_display = df[avail_cols].rename(columns=display_cols)
            return df_display
            
        return df
    except: return pd.DataFrame()

# --- Tab: Overview ---
with tab_overview:
    st.subheader("Live System Overview")
    
    # Calculate Metrics
    total_packets = int(traffic_df['packet_count'].sum()) if not traffic_df.empty else 0
    total_tcp = int(traffic_df['tcp'].sum()) if not traffic_df.empty else 0
    total_udp = int(traffic_df['udp'].sum()) if not traffic_df.empty else 0
    total_icmp = int(traffic_df['icmp'].sum()) if not traffic_df.empty else 0
    total_other = int(traffic_df['other'].sum()) if not traffic_df.empty and 'other' in traffic_df.columns else (total_packets - total_tcp - total_udp - total_icmp)
    
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Packets", f"{total_packets:,}")
    c2.metric("TCP", f"{total_tcp:,}")
    c3.metric("UDP", f"{total_udp:,}")
    c4.metric("ICMP", f"{total_icmp:,}")
    c5.metric("Other (ARP/LLC)", f"{total_other:,}")
    
    st.write("---")
    
    col_chart, col_recent = st.columns([2, 1])
    
    with col_chart:
        st.subheader("Traffic Velocity (Packets/sec)")
        if not traffic_df.empty and 'timestamp' in traffic_df.columns:
            # Fixed: use '1s' instead of '1S' for deprecation
            recent_traffic = traffic_df.set_index('timestamp').resample('1s').sum().tail(60)
            st.area_chart(recent_traffic[['tcp', 'udp', 'icmp']])
        else:
            st.info("Waiting for traffic data...")
            
    with col_recent:
        st.subheader("Recent Alerts")
        if not security_df.empty:
            for i, row in security_df.head(5).iterrows():
                st.error(f"{row['attack_type']} ({row.get('src_ip', '?')} -> {row.get('dst_ip', '?')})")
        else:
            st.success("No recent threats.")

# --- Tab: Alerts ---
with tab_alerts:
    st.subheader("Security Event Log")
    if not security_df.empty:
        # Define columns and pretty names
        col_map = {
            'timestamp': 'Timestamp',
            'severity': 'Severity',
            'attack_type': 'Attack Type',
            'src_ip': 'Source IP',
            'dst_ip': 'Destination IP',
            'dst_port': 'Port',
            'action': 'Action Taken',
            'reasoning': 'LLM Reasoning'
        }
        
        # Filter and rename
        avail_cols = [c for c in col_map.keys() if c in security_df.columns]
        display_df = security_df[avail_cols].rename(columns=col_map)
        
        st.dataframe(display_df, use_container_width=True)
    else:
        st.info("No security events logged yet.")
    
    st.markdown("---")
    st.subheader("Security Efficacy (Success vs Blocked)")
    render_comparison_chart(load_access_logs(), security_df)

# --- Tab: Flows (Mock/Active) ---
# --- Tab: Flows (Mock/Active) ---
with tab_flows:
    st.subheader("Allowed / Normal Traffic")
    access_df = load_access_logs()
    
    if not access_df.empty:
         st.dataframe(access_df.head(50), width='stretch')
         
         st.subheader("Top Talkers (Normal)")
         top_ips = access_df['Source_IP'].value_counts().head(10)
         st.bar_chart(top_ips)
    else:
        st.info("No normal traffic logged yet (or logging is pending).")
        
    st.markdown("---")
    st.subheader("Traffic Impact (Success vs Blocked)")
    render_comparison_chart(access_df, security_df)
        
    st.markdown("---")
    st.subheader("Suspicious Traffic Sources")
    if not security_df.empty:
         suspicious_ips = security_df['src_ip'].value_counts()
         st.bar_chart(suspicious_ips)
    else:
        st.write("No suspicious flows tracked yet.")

# --- Tab: Statistics ---
with tab_stats:
    st.subheader("Protocol Distribution")
    if not traffic_df.empty:
        # donut chart
        proto_counts = pd.DataFrame({
            'Protocol': ['TCP', 'UDP', 'ICMP', 'Other'],
            'Count': [total_tcp, total_udp, total_icmp, int(traffic_df['other'].sum())]
        })
        
        chart = alt.Chart(proto_counts).mark_arc(innerRadius=50).encode(
            theta=alt.Theta("Count", stack=True),
            color=alt.Color("Protocol"),
            tooltip=["Protocol", "Count"]
        )
        st.altair_chart(chart, use_container_width=True)
    
    st.markdown("---")
    st.subheader("Security Efficacy (Success vs Blocked)")
    render_comparison_chart(load_access_logs(), security_df)
# Auto Refresh
if auto_refresh:
    time.sleep(1)
    st.rerun()
