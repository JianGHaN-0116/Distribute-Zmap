import re
with open("distribute/master.py", "r") as f: content = f.read()
content = content.replace("except sqlite3.Error:", "except sqlite3.Error as e:\n                print(f'DB Insert Error: {e}')")
with open("distribute/master.py", "w") as f: f.write(content)
