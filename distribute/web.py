import streamlit as st
import requests
import json
import pandas as pd
import time

# 默认后端 Master 的 API 地址
MASTER_URL = "http://127.0.0.1:8000"

st.set_page_config(page_title="ZMap 分布式管理台", layout="wide", page_icon="📡")

st.title("📡 ZMap 分布式扫描控制台")

# 使用 Tabs 将功能分为“提交任务”和“监控”
tab1, tab2, tab3 = st.tabs(["🚀 创建分发任务", "📊 实时监控看板", "📅 历史任务和结果"])

with tab1:
    st.header("创建新扫描任务")
    
    col1, col2 = st.columns(2)
    with col1:
        task_id = st.text_input("任务名称 (Task ID)", value="scan-task-001")
        port = st.number_input("目标端口 (Port)", min_value=1, max_value=65535, value=80)
        
    with col2:
        limit_type = st.radio("限速机制 (二选一)", ["按带宽 (Bandwidth)", "按速率 (Packets/s)"])
        rate = None
        bandwidth = None
        if limit_type == "按速率 (Packets/s)":
            rate = st.number_input("发包速率 (Rate p/s)", min_value=1, value=1000)
        else:
            bandwidth = st.text_input("带宽限制 (Bandwidth, 例: 10M, 1G)", value="10M")
            
    st.subheader("Worker 分工指派")
    st.info("在此分配各个 Worker 需要扫描的目标 IP 范围")
    default_assignment = '''[
    {"worker_id": "worker_node_1", "target_range": "192.168.1.0/24"},
    {"worker_id": "worker_node_2", "target_range": "10.0.0.0/8"}
]'''
    assignments_str = st.text_area("分配策略 (JSON 格式)", value=default_assignment, height=150)
    
    if st.button("提交任务至 Master", type="primary"):
        try:
            assignments = json.loads(assignments_str)
            data = {
                "task_id": task_id,
                "port": int(port),
                "assignments": assignments
            }
            if rate:
                data["rate"] = rate
            if bandwidth:
                data["bandwidth"] = bandwidth
                
            resp = requests.post(f"{MASTER_URL}/tasks/", json=data)
            if resp.status_code == 200:
                st.success(f"🎉 提交成功: {resp.json().get('msg')}")
            else:
                st.error(f"❌ 提交失败: {resp.text}")
        except json.JSONDecodeError:
            st.error("❌ 分配策略的 JSON 格式解析失败，请检查。")
        except requests.exceptions.ConnectionError:
            st.error(f"❌ 无法连接到 Master 节点 ({MASTER_URL})，请确认 Master 已启动。")

with tab2:
    st.header("Worker 性能与进度大盘")
    watch_task_id = st.text_input("输入要监控的任务 ID", value="scan-task-001")
    
    col_btn1, col_btn2, _ = st.columns([1, 1, 8])
    with col_btn1:
        refresh_btn = st.button("🔄 手动刷新")
    with col_btn2:
        auto_refresh = st.checkbox("⚙️ 自动刷新 (每2秒)")
    
    placeholder = st.empty()
    
    def fetch_status():
        try:
            resp = requests.get(f"{MASTER_URL}/status/{watch_task_id}")
            if resp.status_code == 200:
                data = resp.json()
                workers_data = data.get("workers", {})
                total_ips = data.get("total_ips_found", 0)
                
                # 顶部宏观统计展示
                st.metric("总计探测成功 IP 数", f"{total_ips} 个 🎉")
                
                if not workers_data:
                    placeholder.warning(f"目前没有任务 `{watch_task_id}` 的 Worker 活跃数据。已开启轮询等待...")
                    return
                
                # 提取数据装入 DataFrame 进行可视化展示
                df_data = []
                for k, v in workers_data.items():
                    worker_id = k.split("_", 1)[1] if "_" in k else k
                    df_data.append({
                        "🚀 Worker ID": worker_id,
                        "🚦 状态": v.get("status", "N/A"),
                        "📈 进度": v.get("progress", "N/A"),
                        "☄️ 实时速率": v.get("current_rate", "N/A"),
                        "🎯 实时命中率": v.get("hit_rate", "N/A"),
                        "⏱️ 最后更新": v.get("last_seen", "N/A")[:19].replace("T", " ")
                    })
                df = pd.DataFrame(df_data)
                
                # 高亮特殊状态
                def highlight_status(val):
                    color = '#28a745' if val == 'COMPLETED' else '#007bff' if val == 'RUNNING' else 'grey'
                    return f'color: {color}'
                    
                st_styled = df.style.map(highlight_status, subset=['🚦 状态'])
                placeholder.dataframe(st_styled, use_container_width=True)
            else:
                placeholder.error("查询失败，API 异常")
        except requests.exceptions.ConnectionError:
            placeholder.error(f"无法连接到 Backend API ({MASTER_URL})。")
        except Exception as e:
            placeholder.error(f"未知异常: {e}")

    # 实现自动刷新逻辑
    if auto_refresh:
        fetch_status()
        time.sleep(2)
        st.rerun()
    elif refresh_btn or not auto_refresh:
        fetch_status()

with tab3:
    st.header("历史任务归档")
    st.toast("所有生成的任务及其发现的 IP 指纹已永久保存在 SQLite 数据库中。")
    
    if st.button("刷新历史记录"):
        pass # trigger API Reload
        
    try:
        resp = requests.get(f"{MASTER_URL}/history/tasks")
        if resp.status_code == 200:
            tasks = resp.json()
            if not tasks:
                st.info("当前没有任何历史任务")
            for t in tasks:
                with st.expander(f"💼 任务ID: {t['task_id']}  ({t['created_at'][:19].replace('T', ' ')})"):
                    col_info, col_res = st.columns(2)
                    with col_info:
                        st.write("任务细节：")
                        limit_txt = f"Bandwidth: {t['bandwidth']}" if t['bandwidth'] else f"Rate: {t['rate']} p/s"
                        st.code(f"端口: {t['port']} \n限速: {limit_txt}\n状态: {t['status']}", language="yaml")
                        st.json(json.loads(t['assignments_json']), expanded=False)
                    
                    with col_res:
                        # 请求对应的扫描出的IP数据
                        res_resp = requests.get(f"{MASTER_URL}/history/results/{t['task_id']}")
                        if res_resp.status_code == 200:
                            ip_list = res_resp.json()
                            st.metric("找出的有效 IP 总计", f"{len(ip_list)}")
                            if ip_list:
                                df_ips = pd.DataFrame(ip_list)
                                st.dataframe(df_ips, height=200, use_container_width=True)
                            else:
                                st.write("尚无探测结果返回...")
    except requests.exceptions.ConnectionError:
        st.error("无法拉取历史数据，请检查 Master 是否运行。")
