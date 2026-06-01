import os, sys

with open("distribute/master.py", "r") as f:
    lines = f.readlines()

content = "".join(lines)

init_db_old = """        c.execute('''CREATE TABLE IF NOT EXISTS results (
            task_id TEXT,
            ip_address TEXT,
            worker_id TEXT,
            UNIQUE(task_id, ip_address)
        )''')
        conn.commit()"""

init_db_new = """        c.execute('''CREATE TABLE IF NOT EXISTS results (
            task_id TEXT,
            ip_address TEXT,
            worker_id TEXT,
            UNIQUE(task_id, ip_address)
        )''')
        try: c.execute("ALTER TABLE tasks ADD COLUMN survival_rate TEXT")
        except: pass
        try: c.execute("ALTER TABLE tasks ADD COLUMN live_count INTEGER DEFAULT 0")
        except: pass
        try: c.execute("ALTER TABLE tasks ADD COLUMN average_speed TEXT")
        except: pass
        conn.commit()"""

content = content.replace(init_db_old, init_db_new)

create_task_old = """    # 存入数据库
    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        c.execute('''
            INSERT OR REPLACE INTO tasks (task_id, port, rate, bandwidth, assignments_json, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', ("""

create_task_new = """    # 存入数据库
    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        table_name = f"live_ips_{task.task_id.replace('-', '_')}"
        c.execute(f'''CREATE TABLE IF NOT EXISTS {table_name} (
            ip_address TEXT PRIMARY KEY,
            worker_id TEXT
        )''')
        c.execute('''
            INSERT OR REPLACE INTO tasks (task_id, port, rate, bandwidth, assignments_json, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', ("""

content = content.replace(create_task_old, create_task_new)

report_status_old = """    key = f"{status.task_id}_{status.worker_id}"
    worker_status[key] = {
        "status": status.status,
        "current_rate": status.current_rate,
        "hit_rate": status.hit_rate,
        "progress": status.progress,
        "last_seen": datetime.now().isoformat()
    }"""

report_status_new = """    key = f"{status.task_id}_{status.worker_id}"
    last_rate = status.current_rate
    last_hit = status.hit_rate
    if key in worker_status:
        w = worker_status[key]
        if "0 p/s" in status.current_rate and w.get("last_valid_rate", "0") != "0": 
            last_rate = w["last_valid_rate"]
        if "Final" in status.hit_rate and w.get("last_valid_hit", "0") != "0": 
            last_hit = w["last_valid_hit"]
            
    worker_status[key] = {
        "status": status.status,
        "current_rate": status.current_rate,
        "hit_rate": status.hit_rate,
        "progress": status.progress,
        "last_seen": datetime.now().isoformat(),
        "last_valid_rate": last_rate,
        "last_valid_hit": last_hit
    }"""

content = content.replace(report_status_old, report_status_new)

submit_results_old = """        for ip in result.ips:
            if ip not in task_results[result.task_id]:
                task_results[result.task_id].append(ip)
            try:
                c.execute("INSERT OR IGNORE INTO results (task_id, ip_address, worker_id) VALUES (?, ?, ?)",
                          (result.task_id, ip, result.worker_id))
                total_added += c.rowcount
            except sqlite3.Error:
                pass
        
        # 更新该 Task 在数据库里的状态
        c.execute("UPDATE tasks SET status = 'COMPLETED' WHERE task_id = ?", (result.task_id,))"""

submit_results_new = """        import re
        table_name = f"live_ips_{result.task_id.replace('-', '_')}"
        for ip in result.ips:
            if ip not in task_results[result.task_id]:
                task_results[result.task_id].append(ip)
            try:
                c.execute(f"INSERT OR IGNORE INTO {table_name} (ip_address, worker_id) VALUES (?, ?)", (ip, result.worker_id))
                total_added += c.rowcount
            except sqlite3.Error:
                pass
        
        # 计算速率和存活率
        live_count = len(task_results[result.task_id])
        task_workers = [v for k, v in worker_status.items() if k.startswith(f"{result.task_id}_")]
        avg_speed = "0 p/s"
        avg_survival = "0.00%"
        
        if task_workers:
            rates = []
            for w in task_workers:
                rate_str = w.get("last_valid_rate", "0").strip()
                if "Kp/s" in rate_str:
                    rates.append(float(re.sub(r'[^0-9.]', '', rate_str)) * 1000)
                elif "Mp/s" in rate_str:
                    rates.append(float(re.sub(r'[^0-9.]', '', rate_str)) * 1000000)
                else:
                    try: rates.append(float(re.sub(r'[^0-9.]', '', rate_str)))
                    except: pass
            if rates:
                avg_speed = f"{sum(rates)/len(rates):.2f} p/s"
                
            survivals = []
            for w in task_workers:
                hit_str = w.get("last_valid_hit", "0").strip()
                try: survivals.append(float(re.sub(r'[^0-9.]', '', hit_str)))
                except: pass
            if survivals:
                avg_survival = f"{sum(survivals)/len(survivals):.4f}%"
                
        # 更新该 Task 在数据库里的状态
        c.execute(\"""UPDATE tasks 
                     SET status = 'COMPLETED',
                         live_count = ?,
                         survival_rate = ?,
                         average_speed = ?
                     WHERE task_id = ?\""", (live_count, avg_survival, avg_speed, result.task_id))"""

content = content.replace(submit_results_old, submit_results_new)

history_old = """    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        c.execute("SELECT ip_address, worker_id FROM results WHERE task_id = ?", (task_id,))
        return [{"ip": r[0], "worker_id": r[1]} for r in c.fetchall()]"""

history_new = """    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        table_name = f"live_ips_{task_id.replace('-', '_')}"
        try:
            c.execute(f"SELECT ip_address, worker_id FROM {table_name}")
            return [{"ip": r[0], "worker_id": r[1]} for r in c.fetchall()]
        except sqlite3.OperationalError:
            # Fallback if specific table doesnt exist (useful for backwards compatibility)
            c.execute("SELECT ip_address, worker_id FROM results WHERE task_id = ?", (task_id,))
            return [{"ip": r[0], "worker_id": r[1]} for r in c.fetchall()]"""

content = content.replace(history_old, history_new)


with open("distribute/master.py", "w") as f:
    f.write(content)

