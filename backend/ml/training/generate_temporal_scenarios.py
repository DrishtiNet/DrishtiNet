# NETSENTINEL AI v0.1 - temporal scenario generator v2 (250 episodes, 7 phases, jitter)
from __future__ import annotations
import os
from pathlib import Path
import random
import numpy as np
import pandas as pd

def _j(v, s=0.08):
    return float(max(0.0, v * (1.0 + np.random.normal(0, s))))

def generate_scenario_records(num_episodes=250):
    random.seed(42); np.random.seed(42)
    rows = []
    dev = '192.168.1.105'; gw = '192.168.1.1'
    inet = ['142.250.190.46','1.1.1.1','8.8.8.8','104.18.0.1']
    c2 = ['185.220.101.5','91.134.185.7','45.142.212.100']
    subnet = [f'192.168.1.{i}' for i in range(10,60)]
    snames = ['lab_v2_baseline','lab_v2_recon','lab_v2_lateral','lab_v2_bruteforce',
              'lab_v2_dos','lab_v2_c2','lab_v2_recovery']
    scan_ports = [21,22,23,25,53,80,110,135,139,443,445,1433,3306,3389,8080,8443]

    for ep in range(num_episodes):
        # Phase A: Benign (20)
        for _ in range(20):
            d = random.choice(inet+[gw]); dp = random.choice([80,443,53,8080])
            pr = 17 if dp==53 else 6; fp = random.randint(4,35); bp = random.randint(3,32)
            dur = _j(random.uniform(0.1,2.5))
            rows.append({
                'src_ip':dev,'dst_ip':d,'src_port':random.randint(49152,65535),'dst_port':dp,
                'protocol':pr,'flow_duration':dur,
                'total_fwd_packets':fp,'total_bwd_packets':bp,
                'total_fwd_bytes':fp*random.randint(60,1400),'total_bwd_bytes':bp*random.randint(60,1400),
                'flow_bytes_per_sec':_j(random.uniform(2000,25000)),
                'flow_packets_per_sec':_j((fp+bp)/max(0.1,dur)),
                'fwd_iat_mean':_j(random.uniform(0.01,0.2)),'fwd_iat_std':_j(random.uniform(0.005,0.05)),
                'fwd_iat_max':_j(random.uniform(0.05,0.4)),'fwd_iat_min':_j(random.uniform(0.001,0.02)),
                'bwd_iat_mean':_j(random.uniform(0.01,0.2)),'bwd_iat_std':_j(random.uniform(0.005,0.05)),
                'flag_syn_count':1 if pr==6 else 0,'flag_ack_count':random.randint(3,20) if pr==6 else 0,
                'flag_fin_count':1 if pr==6 else 0,'flag_rst_count':0,
                'flag_psh_count':random.randint(1,5),'flag_urg_count':0,
                'fwd_avg_bytes_per_pkt':_j(random.uniform(100,800)),'bwd_avg_bytes_per_pkt':_j(random.uniform(100,1000)),
                'active_mean':_j(random.uniform(0.05,1.0)),'idle_mean':_j(random.uniform(0.5,4.0)),
                'port_scan_score':1,'mean_ttl':64.0,'mean_tcp_window':64240.0 if pr==6 else 0.0,
                'payload_entropy':_j(random.uniform(3.5,6.2)),'label':'BENIGN','dataset_source':snames[0]
            })
        # Phase B: PortScan (14)
        st = random.choices(subnet,k=14)
        for idx in range(14):
            dp2 = scan_ports[idx%len(scan_ports)]; dur2 = _j(random.uniform(0.005,0.15))
            rows.append({
                'src_ip':dev,'dst_ip':st[idx],'src_port':random.randint(49152,65535),'dst_port':dp2,
                'protocol':6,'flow_duration':dur2,
                'total_fwd_packets':random.randint(1,3),'total_bwd_packets':random.randint(0,1),
                'total_fwd_bytes':random.randint(44,180),'total_bwd_bytes':random.randint(0,60),
                'flow_bytes_per_sec':_j(random.uniform(800,4000)),
                'flow_packets_per_sec':_j(random.uniform(20,200)),
                'fwd_iat_mean':_j(random.uniform(0.0005,0.015)),'fwd_iat_std':_j(random.uniform(0.0002,0.004)),
                'fwd_iat_max':_j(random.uniform(0.005,0.04)),'fwd_iat_min':_j(random.uniform(0.0001,0.002)),
                'bwd_iat_mean':0.0,'bwd_iat_std':0.0,
                'flag_syn_count':random.randint(1,4),'flag_ack_count':0,'flag_fin_count':0,
                'flag_rst_count':random.randint(0,2),'flag_psh_count':0,'flag_urg_count':0,
                'fwd_avg_bytes_per_pkt':54.0,'bwd_avg_bytes_per_pkt':0.0,
                'active_mean':0.008,'idle_mean':0.04,'port_scan_score':idx+1,
                'mean_ttl':64.0,'mean_tcp_window':1024.0,'payload_entropy':_j(random.uniform(0.3,2.0)),
                'label':'PortScan','dataset_source':snames[1]
            })
        # Phase C: Lateral/Infiltration (12)
        for _ in range(12):
            dur3=_j(random.uniform(0.5,5.0)); fp3=random.randint(25,100); bp3=random.randint(20,90)
            rows.append({
                'src_ip':dev,'dst_ip':f'192.168.1.{random.randint(110,125)}',
                'src_port':random.randint(49152,65535),'dst_port':random.choice([445,22,3389,135,139]),
                'protocol':6,'flow_duration':dur3,
                'total_fwd_packets':fp3,'total_bwd_packets':bp3,
                'total_fwd_bytes':fp3*random.randint(700,1100),'total_bwd_bytes':bp3*random.randint(800,1200),
                'flow_bytes_per_sec':_j(random.uniform(40000,110000)),
                'flow_packets_per_sec':_j(random.uniform(60,250)),
                'fwd_iat_mean':_j(random.uniform(0.004,0.04)),'fwd_iat_std':_j(random.uniform(0.001,0.015)),
                'fwd_iat_max':_j(random.uniform(0.01,0.08)),'fwd_iat_min':_j(random.uniform(0.0005,0.008)),
                'bwd_iat_mean':_j(random.uniform(0.004,0.04)),'bwd_iat_std':_j(random.uniform(0.001,0.015)),
                'flag_syn_count':2,'flag_ack_count':random.randint(20,80),
                'flag_fin_count':1,'flag_rst_count':0,'flag_psh_count':random.randint(8,30),'flag_urg_count':0,
                'fwd_avg_bytes_per_pkt':_j(random.uniform(650,1300)),'bwd_avg_bytes_per_pkt':_j(random.uniform(750,1400)),
                'active_mean':0.6,'idle_mean':1.5,'port_scan_score':2,'mean_ttl':64.0,'mean_tcp_window':65535.0,
                'payload_entropy':_j(random.uniform(7.0,7.9)),'label':'Infiltration','dataset_source':snames[2]
            })
        # Phase D: BruteForce (12)
        for _ in range(12):
            dur4=_j(random.uniform(0.04,0.20))
            rows.append({
                'src_ip':dev,'dst_ip':'192.168.1.115',
                'src_port':random.randint(49152,65535),'dst_port':random.choice([22,3389,21,25]),
                'protocol':6,'flow_duration':dur4,
                'total_fwd_packets':random.randint(6,15),'total_bwd_packets':random.randint(2,7),
                'total_fwd_bytes':random.randint(350,950),'total_bwd_bytes':random.randint(150,550),
                'flow_bytes_per_sec':_j(random.uniform(5000,22000)),
                'flow_packets_per_sec':_j(random.uniform(45,140)),
                'fwd_iat_mean':_j(random.uniform(0.003,0.018)),'fwd_iat_std':_j(random.uniform(0.001,0.008)),
                'fwd_iat_max':_j(random.uniform(0.015,0.04)),'fwd_iat_min':0.001,
                'bwd_iat_mean':_j(random.uniform(0.003,0.018)),'bwd_iat_std':0.002,
                'flag_syn_count':random.randint(5,12),'flag_ack_count':random.randint(1,4),
                'flag_fin_count':0,'flag_rst_count':random.randint(2,6),
                'flag_psh_count':random.randint(1,4),'flag_urg_count':0,
                'fwd_avg_bytes_per_pkt':82.0,'bwd_avg_bytes_per_pkt':62.0,
                'active_mean':0.04,'idle_mean':0.08,'port_scan_score':1,'mean_ttl':64.0,'mean_tcp_window':8192.0,
                'payload_entropy':_j(random.uniform(4.5,6.2)),'label':'BruteForce','dataset_source':snames[3]
            })
        # Phase E: DoS (16)
        for _ in range(16):
            dur5=_j(random.uniform(0.03,0.4)); fp5=random.randint(300,1000)
            rows.append({
                'src_ip':dev,'dst_ip':gw,'src_port':random.randint(1024,65535),
                'dst_port':random.choice([80,443,53,8080]),'protocol':6,'flow_duration':dur5,
                'total_fwd_packets':fp5,'total_bwd_packets':random.randint(0,4),
                'total_fwd_bytes':fp5*60,'total_bwd_bytes':0,
                'flow_bytes_per_sec':_j(random.uniform(80000,350000)),
                'flow_packets_per_sec':_j(fp5/max(0.03,dur5)),
                'fwd_iat_mean':_j(random.uniform(0.00005,0.0008)),'fwd_iat_std':_j(random.uniform(0.00002,0.0004)),
                'fwd_iat_max':0.002,'fwd_iat_min':0.00003,'bwd_iat_mean':0.0,'bwd_iat_std':0.0,
                'flag_syn_count':random.randint(280,950),'flag_ack_count':0,'flag_fin_count':0,
                'flag_rst_count':0,'flag_psh_count':0,'flag_urg_count':0,
                'fwd_avg_bytes_per_pkt':60.0,'bwd_avg_bytes_per_pkt':0.0,
                'active_mean':0.08,'idle_mean':0.008,'port_scan_score':1,'mean_ttl':64.0,'mean_tcp_window':1024.0,
                'payload_entropy':_j(random.uniform(0.8,2.8)),'label':'DoS','dataset_source':snames[4]
            })
        # Phase F: Botnet C2 (8)
        for _ in range(8):
            dur6=_j(random.uniform(0.05,0.3))
            rows.append({
                'src_ip':dev,'dst_ip':random.choice(c2),
                'src_port':random.randint(49152,65535),'dst_port':random.choice([443,8080,4444,1337,6667]),
                'protocol':6,'flow_duration':dur6,
                'total_fwd_packets':random.randint(3,10),'total_bwd_packets':random.randint(2,8),
                'total_fwd_bytes':random.randint(200,1200),'total_bwd_bytes':random.randint(150,1000),
                'flow_bytes_per_sec':_j(random.uniform(3000,15000)),
                'flow_packets_per_sec':_j(random.uniform(20,80)),
                'fwd_iat_mean':_j(random.uniform(0.02,0.15)),'fwd_iat_std':_j(random.uniform(0.005,0.04)),
                'fwd_iat_max':_j(random.uniform(0.1,0.5)),'fwd_iat_min':_j(random.uniform(0.002,0.02)),
                'bwd_iat_mean':_j(random.uniform(0.02,0.15)),'bwd_iat_std':_j(random.uniform(0.005,0.04)),
                'flag_syn_count':1,'flag_ack_count':random.randint(2,8),'flag_fin_count':0,
                'flag_rst_count':0,'flag_psh_count':random.randint(1,4),'flag_urg_count':0,
                'fwd_avg_bytes_per_pkt':_j(random.uniform(80,300)),'bwd_avg_bytes_per_pkt':_j(random.uniform(80,300)),
                'active_mean':_j(0.12),'idle_mean':_j(random.uniform(1.0,3.5)),'port_scan_score':1,'mean_ttl':64.0,'mean_tcp_window':65535.0,
                'payload_entropy':_j(random.uniform(5.5,7.5)),'label':'Botnet','dataset_source':snames[5]
            })
        # Phase G: Recovery (10)
        for _ in range(10):
            d7=random.choice(inet); fp7=random.randint(5,25); bp7=random.randint(4,22)
            dur7=_j(random.uniform(0.2,3.0))
            rows.append({
                'src_ip':dev,'dst_ip':d7,'src_port':random.randint(49152,65535),'dst_port':443,
                'protocol':6,'flow_duration':dur7,
                'total_fwd_packets':fp7,'total_bwd_packets':bp7,
                'total_fwd_bytes':fp7*random.randint(80,900),'total_bwd_bytes':bp7*random.randint(80,900),
                'flow_bytes_per_sec':_j(random.uniform(3000,20000)),
                'flow_packets_per_sec':_j((fp7+bp7)/max(0.1,dur7)),
                'fwd_iat_mean':_j(random.uniform(0.02,0.3)),'fwd_iat_std':_j(random.uniform(0.008,0.08)),
                'fwd_iat_max':_j(random.uniform(0.08,0.5)),'fwd_iat_min':_j(random.uniform(0.003,0.03)),
                'bwd_iat_mean':_j(random.uniform(0.02,0.3)),'bwd_iat_std':_j(random.uniform(0.008,0.08)),
                'flag_syn_count':1,'flag_ack_count':random.randint(4,20),'flag_fin_count':1,
                'flag_rst_count':0,'flag_psh_count':random.randint(1,6),'flag_urg_count':0,
                'fwd_avg_bytes_per_pkt':_j(random.uniform(120,700)),'bwd_avg_bytes_per_pkt':_j(random.uniform(120,900)),
                'active_mean':_j(random.uniform(0.05,1.2)),'idle_mean':_j(random.uniform(0.5,5.0)),
                'port_scan_score':1,'mean_ttl':64.0,'mean_tcp_window':64240.0,
                'payload_entropy':_j(random.uniform(3.8,6.0)),'label':'BENIGN','dataset_source':snames[6]
            })
    return pd.DataFrame(rows)

def main():
    workspace_root = Path(__file__).resolve().parent.parent.parent.parent
    out_path = workspace_root / 'datasets' / 'network_scenarios_sequential.csv'
    df = generate_scenario_records(num_episodes=250)
    df.to_csv(out_path, index=False)
    print(f'Generated {len(df)} flows -> {out_path}')
    print(df['label'].value_counts())

if __name__ == '__main__':
    main()
