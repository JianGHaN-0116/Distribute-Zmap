import requests
print(requests.post('http://127.0.0.1:8000/workers/results', json={'task_id':'scan-task-001', 'worker_id':'worker_node_1', 'ips':['1.1.1.1']}).text)
