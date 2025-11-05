import sqlite3
import os
from typing import Dict

DB_PATH = os.environ.get('HONEYPOT_DB', '/var/log/honeypot/requests.db')

SCHEMA = '''
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT,
    src_ip TEXT,
    method TEXT,
    uri TEXT,
    headers TEXT,
    body TEXT,
    score INTEGER,
    matched TEXT,
    malicious INTEGER
);
'''

def init_db(path: str = DB_PATH):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path)
    c = conn.cursor()
    c.executescript(SCHEMA)
    conn.commit()
    conn.close()

def insert_log(entry: Dict[str, object], path: str = DB_PATH):
    conn = sqlite3.connect(path)
    c = conn.cursor()
    c.execute('''INSERT INTO logs (ts, src_ip, method, uri, headers, body, score, matched, malicious)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''', (
        entry.get('ts'), entry.get('src_ip'), entry.get('method'), entry.get('uri'),
        entry.get('headers'), entry.get('body'), entry.get('score'), ','.join(entry.get('matched', [])), int(entry.get('malicious'))
    ))
    conn.commit()
    conn.close()

if __name__ == '__main__':
    print(f"Database path is: {DB_PATH}")
    init_db()
