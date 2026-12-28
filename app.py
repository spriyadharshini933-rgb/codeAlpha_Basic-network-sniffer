import pandas as pd
import plotly.express as px
import streamlit as st

from src.packet_capture import (
    get_interfaces,
    get_packets,
    get_status,
    start_capture,
    stop_capture,
)

st.set_page_config(
    page_title="Advanced Network Sniffer",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ Advanced Network Sniffer")
st.caption("Authorized network monitoring using Scapy")

st.warning(
    "Capture only traffic on your own device or a network you are authorized to monitor. "
    "This dashboard records packet metadata, not decrypted HTTPS content."
)

# Capture controls
interfaces = ["Default interface"] + get_interfaces()
selected = st.selectbox("Network interface", interfaces)

col1, col2, col3 = st.columns([1, 1, 3])
with col1:
    if st.button("▶ Start capture", type="primary", use_container_width=True):
        ok, message = start_capture(None if selected == "Default interface" else selected)
        if not ok:
            st.error(message)
        else:
            st.success(message)
with col2:
    if st.button("■ Stop capture", use_container_width=True):
        stop_capture()
        st.info("Capture stop requested.")

status = get_status()
with col3:
    st.metric("Capture status", "RUNNING" if status["running"] else "STOPPED")

st.divider()

@st.fragment(run_every=1)
def live_dashboard():
    packets = get_packets()
    df = pd.DataFrame(packets)

    total = len(df)
    tcp_count = int((df["protocol"] == "TCP").sum()) if total else 0
    udp_count = int((df["protocol"] == "UDP").sum()) if total else 0
    other_count = total - tcp_count - udp_count

    a, b, c, d = st.columns(4)
    a.metric("Packets stored", total)
    b.metric("TCP packets", tcp_count)
    c.metric("UDP packets", udp_count)
    d.metric("Other protocols", other_count)

    if df.empty:
        st.info("No packets captured yet. Start capture and generate normal network activity, such as opening a website.")
        return

    left, right = st.columns(2)
    with left:
        protocol_counts = df["protocol"].value_counts().rename_axis("Protocol").reset_index(name="Packets")
        fig = px.pie(protocol_counts, names="Protocol", values="Packets", title="Protocol distribution")
        st.plotly_chart(fig, use_container_width=True)
    with right:
        top_destinations = (
            df["destination_ip"].replace("", "Unknown").value_counts().head(10)
            .rename_axis("Destination IP").reset_index(name="Packets")
        )
        fig = px.bar(top_destinations, x="Destination IP", y="Packets", title="Top destination IPs")
        st.plotly_chart(fig, use_container_width=True)

    st.subheader("Captured packet details")
    display_columns = [
        "time", "source_ip", "destination_ip", "protocol",
        "source_port", "destination_port", "packet_size", "info"
    ]
    st.dataframe(
        df[display_columns].iloc[::-1],
        use_container_width=True,
        hide_index=True,
    )

    csv = df.to_csv(index=False).encode("utf-8")
    st.download_button(
        "⬇ Download packet data (CSV)",
        data=csv,
        file_name="captured_packets.csv",
        mime="text/csv",
    )

live_dashboard()
