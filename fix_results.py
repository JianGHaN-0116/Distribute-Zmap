import os, glob, requests
for f in glob.glob("output_scan-task-*.txt"):
    parts = f.replace(".txt", "").split("_")
    # e.g. output_scan-task-001_worker_node_1.txt
    # parts: ['output', 'scan-task-001', 'worker', 'node', '1']
    # better split logic:
    base = f[7:-4] # remove 'output_' and '.txt'
    # base = 'scan-task-001_worker_node_1'
    task_id = base.split("_worker_")[0]
    worker_id = "worker_" + base.split("_worker_")[1]
    
    with open(f, "r") as fh:
        ips = [l.strip() for l in fh if l.strip()]
    
    if ips:
        print(f"Resubmitting {len(ips)} IPs for {task_id} on {worker_id}")
        requests.post('http://127.0.0.1:8000/workers/results', json={'task_id': task_id, 'worker_id': worker_id, 'ips': ips})

