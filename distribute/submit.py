import argparse
import requests
import json

MASTER_URL = "http://127.0.0.1:8000"

def submit_task(task_id, port, rate, bandwidth, assignments_json):
    """
    Submits a task with specific worker assignments.
    assignments_json is a JSON string or file path containing:
    [
        {"worker_id": "worker1", "target_range": "192.168.1.0/24"},
        {"worker_id": "worker2", "target_range": "10.0.0.0/8"}
    ]
    """
    # Load JSON assignments
    try:
        with open(assignments_json, 'r') as f:
            assignments = json.load(f)
    except FileNotFoundError:
        assignments = json.loads(assignments_json)
        
    data = {
        "task_id": str(task_id),
        "port": int(port),
        "assignments": assignments
    }
    
    if rate:
        data["rate"] = int(rate)
    elif bandwidth:
        data["bandwidth"] = str(bandwidth)
        
    response = requests.post(f"{MASTER_URL}/tasks/", json=data)
    if response.status_code == 200:
        print(f"Task {task_id} successfully submitted!")
        print(json.dumps(response.json(), indent=2))
    else:
        print(f"Failed: {response.status_code} - {response.text}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ZMap Distributed Task Submitter")
    parser.add_argument("--task-id", required=True, help="Unique task identifier")
    parser.add_argument("--port", required=True, type=int, help="Target port to scan")
    
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--rate", type=int, help="Packets per second rate")
    group.add_argument("--bandwidth", type=str, help="Bandwidth (e.g., 10M, 1G)")
    
    parser.add_argument("--assignments", required=True, 
                        help="JSON string or path to JSON file allocating targets per worker_id")
    
    args = parser.parse_args()
    
    submit_task(args.task_id, args.port, args.rate, args.bandwidth, args.assignments)
