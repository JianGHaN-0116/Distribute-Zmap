import re

with open("distribute/master.py", "r") as f:
    text = f.read()

text = text.replace('''        c.execute(\'\'\'CREATE TABLE IF NOT EXISTS results (
            task_id TEXT,
            ip_address TEXT,
            worker_id TEXT,
            UNIQUE(task_id, ip_address)
        )\'\'\')
        conn.commit()''', '''        c.execute(\'\'\'CREATE TABLE IF NOT EXISTS results (
            task_id TEXT,
            ip_address TEXT,
            worker_id TEXT,
            UNIQUE(task_id, ip_address)
        )\'\'\')
        try: c.execute("ALTER TABLE tasks ADD COLUMN survival_rate TEXT")
        except: pass
        try: c.execute("ALTER TABLE tasks ADD COLUMN live_count INTEGER DEFAULT 0")
        except: pass
        try: c.execute("ALTER TABLE tasks ADD COLUMN average_speed TEXT")
        except: pass
        conn.commit()''')

text = text.replace('''    # 存入数据库
    with sqlite3.connect(DB_FILE) as conn:''', '''    # 存入数据库
    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        table_name = f"live_ips_{task.task_id.replace('-', '_')}"
        c.execute(f\'\'\'CREATE TABLE IF NOT EXISTS {table_name} (
            ip_address TEXT PRIMARY KEY,
            worker_id TEXT
        )\'\'\')''')

text = text.replace('''    key = f"{status.task_id}_{status.worker_id}"
    worker_status[key] = {
        "status": status.status,
        "current_rate": status.current_rate,
        "hit_rate": status.hit_rate,
        "progress": status.progress,
        "last_seen": datetime.now().isoformat()
    }''', '''    key = f"{status.task_id}_{status.worker_id}"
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
    }''')

text = text.replace('''        for ip in result.ips:
            if ip not in task_results[result.task_id]:
                task_results[result.task_id].append(ip)
            try:
                c.execute("INSERT OR IGNORE INTO results (task_id, ip_address, worker_id) VALUES (?, ?, ?)",
                          (result.task_id, ip, result.worker_id))
                total_added += c.rowcount
            except sqlite3.Error:
                pass
        
        # 更新该 Task 在数据库里的状态
        c.execute("UPDATE tasks SET status = 'COMPLETED' WHERE task_id = ?", (result.task_id,))''', '''        table_name = f"live_ips_{result.task_id.replace('-', '_')}"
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
        c.execute("""UPDATE tasks 
                     SET status = 'COMPLETED',
                         live_count = ?,
                         survival_rate = ?,
                         average_speed = ?
                     WHERE task_id = ?""", (live_count, avg_survival, avg_speed, result.task_id))''')

text = text.replace('''        c.execute("SELECT ip_address, worker_id FROM results WHERE task_id = ?", (task_id,))
        return [{"ip": r[0], "worker_id": r[1]} for r in c.fetchall()]''', '''        table_name = f"live_ips_{task_id.replace('-', '_')}"
        try:
            c.execute(f"SELECT ip_address, worker_id FROM {table_name}")
            return [{"ip": r[0], "worker_id": r[1]} for r in c.fetchall()]
        except sqlite3.OperationalError:
            return []''')

with open("distribute/master.py", "w") as f:
    f.write(text)

