from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List, Optional, Dict
import uvicorn
import sqlite3
from datetime import datetime
import json
import re

app = FastAPI(title="Zmap Distributed Master")

DB_FILE = "zmap_distribute.db"

def init_db():
    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS tasks (
            task_id TEXT PRIMARY KEY,
            port INTEGER,
            rate INTEGER,
            bandwidth TEXT,
            assignments_json TEXT,
            status TEXT,
            created_at TEXT
        )''')
        c.execute('''CREATE TABLE IF NOT EXISTS results (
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
        conn.commit()

init_db()

class TaskAssignment(BaseModel):
    worker_id: str
    target_range: str

class TaskCreate(BaseModel):
    task_id: str
    port: int
    rate: Optional[int] = None
    bandwidth: Optional[str] = None
    assignments: List[TaskAssignment]

class WorkerStatus(BaseModel):
    task_id: str
    worker_id: str
    status: str
    current_rate: str
    hit_rate: str
    progress: str

class WorkerResult(BaseModel):
    task_id: str
    worker_id: str
    ips: List[str]

# In-memory storage for simplicity
tasks = {}
worker_status = {}
task_results = {}

@app.post("/tasks/")
async def create_task(task: TaskCreate):
    if task.rate and task.bandwidth:
        raise HTTPException(status_code=400, detail="Cannot specify both rate and bandwidth")
    if not task.rate and not task.bandwidth:
        raise HTTPException(status_code=400, detail="Must specify either rate or bandwidth")
    
    task_dict = task.model_dump()
    task_dict["status"] = "PENDING"
    for a in task_dict["assignments"]:
        a["status"] = "PENDING"
    tasks[task.task_id] = task_dict
    
    # 存入数据库
    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        table_name = f"live_ips_{task.task_id.replace('-', '_')}"
        c.execute(f'''CREATE TABLE IF NOT EXISTS {table_name} (
            ip_address TEXT PRIMARY KEY,
            worker_id TEXT
        )''')
        c = conn.cursor()
        c.execute('''
            INSERT OR REPLACE INTO tasks (task_id, port, rate, bandwidth, assignments_json, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            task.task_id,
            task.port,
            task.rate,
            task.bandwidth,
            json.dumps([a.model_dump() for a in task.assignments]),
            "PENDING",
            datetime.now().isoformat()
        ))
        conn.commit()

    return {"msg": "Task created successfully", "task_id": task.task_id}

@app.get("/workers/{worker_id}/pending")
async def get_pending_assignment(worker_id: str):
    for task_id, task in tasks.items():
        for assignment in task["assignments"]:
            if assignment["worker_id"] == worker_id and assignment.get("status", "PENDING") == "PENDING":
                assignment["status"] = "RUNNING"
                return {
                    "task_id": task_id,
                    "port": task["port"],
                    "rate": task.get("rate"),
                    "bandwidth": task.get("bandwidth"),
                    "target_range": assignment["target_range"]
                }
    raise HTTPException(status_code=404, detail="No pending tasks")

@app.get("/tasks/{task_id}/{worker_id}")
@app.post("/workers/report")
async def report_status(status: WorkerStatus):
    key = f"{status.task_id}_{status.worker_id}"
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
    }
    if status.status == "COMPLETED" and status.task_id in tasks:
        for a in tasks[status.task_id]["assignments"]:
            if a["worker_id"] == status.worker_id:
                a["status"] = "COMPLETED"
    return {"msg": "Status recorded"}

@app.post("/workers/results")
async def submit_results(result: WorkerResult):
    if result.task_id not in task_results:
        task_results[result.task_id] = []
    
    # 将找到的活跃 IP 去重并录入数据库
    total_added = 0
    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        table_name = f"live_ips_{result.task_id.replace('-', '_')}"
        for ip in result.ips:
            if ip not in task_results[result.task_id]:
                task_results[result.task_id].append(ip)
            try:
                c.execute(f"INSERT OR IGNORE INTO {table_name} (ip_address, worker_id) VALUES (?, ?)", (ip, result.worker_id))
                total_added += c.rowcount
            except sqlite3.Error as e:
                print(f'DB Insert Error: {e}')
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
                     WHERE task_id = ?""", (live_count, avg_survival, avg_speed, result.task_id))
        conn.commit()

    return {"msg": "Results saved to DB", "total_hits": len(task_results[result.task_id])}

@app.get("/history/tasks")
async def get_task_history():
    with sqlite3.connect(DB_FILE) as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM tasks ORDER BY created_at DESC LIMIT 50")
        return [dict(row) for row in c.fetchall()]

@app.get("/history/results/{task_id}")
async def get_task_results_db(task_id: str):
    with sqlite3.connect(DB_FILE) as conn:
        c = conn.cursor()
        table_name = f"live_ips_{task_id.replace('-', '_')}"
        try:
            c.execute(f"SELECT ip_address, worker_id FROM {table_name}")
            return [{"ip": r[0], "worker_id": r[1]} for r in c.fetchall()]
        except sqlite3.OperationalError:
            return []

@app.get("/status/{task_id}")
async def get_task_status(task_id: str):
    task_workers = {k: v for k, v in worker_status.items() if k.startswith(f"{task_id}_")}
    hits_count = len(task_results.get(task_id, []))
    return {
        "workers": task_workers,
        "total_ips_found": hits_count
    }

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
