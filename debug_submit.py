import sqlite3
import re

DB_FILE = "zmap_distribute.db"
task_results = {'scan-task-001': []}
worker_status = {'scan-task-001_worker_node_1': {'last_valid_rate': '100 p/s', 'last_valid_hit': '5.0%'}}
result_ips = ['1.1.1.1']
result_task_id = 'scan-task-001'
result_worker_id = 'worker_node_1'

total_added = 0
with sqlite3.connect(DB_FILE) as conn:
    c = conn.cursor()
    table_name = f"live_ips_{result_task_id.replace('-', '_')}"
    for ip in result_ips:
        if ip not in task_results[result_task_id]:
            task_results[result_task_id].append(ip)
        try:
            c.execute(f"INSERT OR IGNORE INTO {table_name} (ip_address, worker_id) VALUES (?, ?)", (ip, result_worker_id))
            print("INSERT worked!")
            total_added += c.rowcount
            print("total_added", total_added)
        except sqlite3.Error as e:
            print(f'DB Insert Error: {e}')
    
    live_count = len(task_results[result_task_id])
    task_workers = [v for k, v in worker_status.items() if k.startswith(f"{result_task_id}_")]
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
            
    c.execute("""UPDATE tasks 
                 SET status = 'COMPLETED',
                     live_count = ?,
                     survival_rate = ?,
                     average_speed = ?
                 WHERE task_id = ?""", (live_count, avg_survival, avg_speed, result_task_id))
    print("UPDATE worked!")
    conn.commit()
    print("COMMIT worked!")
