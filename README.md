# Decoy Web Server Honeypot (Mini Project)

## Overview

Small Flask-based honeypot that logs all HTTP requests, runs a simple rule-based detection engine, and stores records in SQLite.

## Files

* `app.py` — main honeypot server
* `detectors.py` — rule-based detection
* `db.py` — SQLite logger
* `requirements.txt` — dependencies
* `docker-compose.yml` — optional Docker setup

---

## Quick Start (Windows)

**Make sure to run all the below commands in Command Prompt (CMD).**

1. Create a Python virtual environment and install dependencies:

   ```cmd
   python -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   ```

2. Set up the environment and run the app:

   ```cmd
   mkdir data
   set HONEYPOT_DB=data\requests.db
   python app.py
   ```

---

## Viewing Logs

* Open `data\requests.db` in **VS Code** using the extension **SQLite Viewer (by Florian Klampfer)**
  or use the SQLite CLI:

  ```cmd
  sqlite3 data\requests.db
  SELECT * FROM logs ORDER BY id DESC LIMIT 50;
  ```
