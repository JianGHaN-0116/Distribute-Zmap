import sys
import time
import subprocess
import requests
import re
import argparse
import os

MASTER_URL = "http://127.0.0.1:8000"

def get_pending_assignment(worker_id):
    try:
        r = requests.get(f"{MASTER_URL}/workers/{worker_id}/pending")
        if r.status_code == 200:
            return r.json()
        return None
    except Exception as e:
        return None

def report_status(task_id, worker_id, status_dict):
    try:
        data = {
            "task_id": task_id,
            "worker_id": worker_id,
            "status": "RUNNING",
            "current_rate": status_dict.get("rate", "0 p/s"),
            "hit_rate": status_dict.get("hits", "0.00%"),
            "progress": status_dict.get("progress", "0%")
        }
        requests.post(f"{MASTER_URL}/workers/report", json=data)
    except Exception as e:
        print(f"Error reporting status: {e}")

def run_zmap(assignment, worker_id):
    task_id = assignment['task_id']
    output_file = f"output_{task_id}_{worker_id}.txt"
    log_file = f"worker_{task_id}_{worker_id}.log"
    
    cmd = ["sudo", "zmap", "-p", str(assignment["port"])]
    if assignment.get("rate"):
        cmd.extend(["-r", str(assignment["rate"])])
    elif assignment.get("bandwidth"):
        cmd.extend(["-B", assignment["bandwidth"]])
    
    cmd.extend(["-o", output_file])
    cmd.append(assignment["target_range"])
    print(f"Running command: {' '.join(cmd)}")
    print(f"Logging output to: {log_file}")
    
    # Run zmap and parse stderr continuously (zmap prints status to stderr)
    process = subprocess.Popen(cmd, stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True, bufsize=1)
    
    # regex for parsing progress, rate, hits:
    # Example format: 0:00 0%; send: 3 1 p/s (220 p/s avg); recv: 0 0 p/s (0 p/s avg); drops: 0 p/s (0 p/s avg); hitrate: 0.00%
    status_regex = re.compile(r"(\d+%)\s*(?:\(.*?\))?.*?send:\s+.*?([\d.]+\s+[KMG]?p/s).*?hitrate:\s+([\d.]+%?)")

    buffer = ""
    with open(log_file, "w") as lf:
        while True:
            char = process.stderr.read(1)
            if not char:
                break
            
            lf.write(char)
            lf.flush()
            
            if char == '\r' or char == '\n':
                line = buffer.strip()
                buffer = ""
                if line:
                    # 打印真实原始输出，方便拍错（排查它到底说了什么导致正则没匹配上）
                    print(f"[{task_id}] {line}")
                    match = status_regex.search(line)
                    if match:
                        status_dict = {
                            "progress": match.group(1),
                            "rate": match.group(2),
                            "hits": match.group(3)
                        }
                        report_status(task_id, worker_id, status_dict)
                    else:
                        # 也能捕获并上报一些启动过程中的探测状态，比如 zmap 的初始化 log
                        report_status(task_id, worker_id, {
                            "progress": "INIT",
                            "rate": "0 p/s",
                            "hits": "0%"
                        })
            else:
                buffer += char
            
    process.wait()
    
    # Send actual IP results back to Master
    results = []
    if os.path.exists(output_file):
        with open(output_file, 'r') as f:
            results = [line.strip() for line in f if line.strip()]
        
        # 回传扫描结果
        try:
            print(f"Uploading {len(results)} found IPs to Master...")
            requests.post(f"{MASTER_URL}/workers/results", json={
                "task_id": assignment["task_id"],
                "worker_id": worker_id,
                "ips": results
            })
        except Exception as e:
            print(f"Failed to upload results: {e}")

    # Final turn update
    requests.post(f"{MASTER_URL}/workers/report", json={
        "task_id": assignment["task_id"],
        "worker_id": worker_id,
        "status": "COMPLETED",
        "current_rate": "0 p/s",
        "hit_rate": "Final",
        "progress": "100%"
    })

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker-id", required=True)
    args = parser.parse_args()
    
    print(f"Worker {args.worker_id} starting up in daemon mode, waiting for new tasks...")
    while True:
        assignment = get_pending_assignment(args.worker_id)
        if assignment is not None:
            print(f"\n[+] Received new assignment for task: {assignment['task_id']}")
            run_zmap(assignment, args.worker_id)
            print(f"[-] Task {assignment['task_id']} completed. Returning to idle state.\n")
            print(f"Worker {args.worker_id} is waiting for new tasks...")
        else:
            # 打印一个点来证明进程依然存活且正在轮询
            print(".", end="", flush=True)
            time.sleep(5)
